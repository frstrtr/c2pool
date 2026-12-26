// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ===========================================================================
// src/c2pool/v37/test/v37_xmr_stratum_resume_kat.cpp   (STRATUM-RESUME)
//
// Cold-boot smoke D3: while the lane was SUSPENDED (or before the first
// template) a miner's login was PARKED, then EXPIRED with "No job available".
// With a single pool xmrig treats that login error as non-fatal: it keeps the
// connection open, never logs in again and idles forever -- after the lane
// resumed nothing could reach it (the session was never logged in and was no
// longer parked). Proves, over a real loopback socket with a fake template
// provider that goes unavailable -> available:
//   SR1  a login with NO template is parked and is never answered with an
//        error, however long it waits (base: "No job available" after the TTL);
//   SR2  the first template (notify_new_template) completes that parked login
//        with a real login result carrying a job (base: nothing, ever);
//   SR3  the D3 shape: a miner mining before the suspension (hold() rises:
//        disconnected on the suspend edge, reconnects) and a miner logging in
//        DURING the suspension both wait parked, with no error, past the TTL;
//   SR4  the RESUME edge (hold() clears) hands BOTH of them a login result with
//        a job;
//   SR5  a template gap that ends WITHOUT a notify (same template id) still
//        serves a parked login (the idle-tick re-probe);
//   SR6  no job storm: the idle tick never re-pushes logged-in sessions, and one
//        template change is exactly one job per connected miner.
//   SR7  with the DEFAULT options a parked login is sent a benign keepalive
//        (unknown id 0, no error, no job) within 10 s -- xmrig 6.22 drops a login
//        unanswered for 20 s, and any received line resets that timer -- and is
//        still served its login result afterwards.
//   SR8  getjob, the served-template gate: a session that holds the template id
//        of the listener's last template read gets one OK line per getjob and no
//        job line (job_pushes unchanged, no template source call); a session
//        behind that id gets one job line, then none. The id is the one of the
//        last read: the template push (SR8a), a login's probe (SR8b, a second
//        client logs in at a new id), the idle-tick re-probe (SR8c, a parked
//        login whose own probe gets no job).
//   SR9  the Path B job source's re-issue (the current template with a new
//        carried list under a new template id) and the template push: one job
//        line to each logged-in session; a push with no new id (the list
//        unchanged): none.
//   SR10 a login whose own job read finds no job after its probe found one (a
//        template with no seed set, a clear, or a failed build in between):
//        no reply, parked, tried again at another template id in a template
//        signal's turn (SR10a-SR10f); a keepalive across retries (SR10g); the
//        signal's pushes before those tries and a first park's try before the
//        pushes (SR10h, SR10i); a login sent again while so parked is a retry
//        (SR10j); the retry compares with the last template id the listener
//        saw (SR10k). Real Path B job source with a stub make function; the
//        legs set the order through the session binder, a template source that
//        forwards to the job source, and the template hook.
//   SR11 the arrival rule over the listener, the stratum and the job source: a
//        submit in its verification and one queued when the job is withdrawn
//        are answered OK and reach the sink as shares that count; one read
//        after the withdrawal is answered "Stale share", and OK while the late
//        rule says that it counts.
//   SR12 the suspend edge over the job source. Held: a submit in its
//        verification, a queued one and one its socket still holds: the first
//        two count, the third by the late rule, and the Monero block of each
//        goes out. The launch order over: none counts, no Monero block; the one
//        in its verification is answered "Stale share" as well, the two not
//        verified yet are refused unhashed.
//   SR13 a job that later templates without a job do not push out: a share on
//        it is answered OK after four of them and counts; with its RandomX key
//        no longer held it is answered "Couldn't check PoW" and the session
//        lives on, unbanned.
//   SR14 a Monero block found on a withdrawn job goes to the sink before the
//        late rule is asked whether its share counts: a rule that waits holds
//        no block up.
//   SR15 the life of a job by time: five templates pushed one after another,
//        and a share and a Monero block on the job before them are taken; once
//        three times --poll-ms have passed the next job takes that one, a share
//        on it is answered "Stale share", and one on a younger job is OK. A job
//        the source dropped before the session was given its next one: "Stale
//        share" too.
//   SR16 a job whose time passes while 24 good shares on it wait in the
//        listener's queue: they hold it, so each is hashed, answered OK and
//        counted. It goes with the last of them: a share on it that comes then
//        is answered "Stale share" without a hash, and the next good share, on
//        the next job, is OK: no ban.
//   SR17 the node's work mark moves while no new template came: a login gets
//        no job of the template held, is parked with no error, and has its
//        login result of the next pass's template; that pass comes at the
//        move, though the loop rests a --poll-ms (5 s, the default). The
//        login's time is printed; the leg judges passes alone. A miner logged
//        in before keeps its connection and has one job push. Real Path B job
//        source, wake and pass decision; the stub build, a mark of the leg's.
//   SF1  five shares of one miner on one job over one connection, five
//        nonces, the template replaced after the second: each is answered OK
//        and reaches the sink on that job; so does a sixth when three
//        templates have come since; when four have, the job is gone and a
//        share on it is refused (this source keeps a job by the number of the
//        newer ones alone; the life by time is SR15's). Real Path B job
//        source, a verifier whose every hash meets the share's difficulty.
// Stub verifier (no RandomX), no monerod. Ephemeral loopback port.
// Nonzero exit on any failure.
// ===========================================================================
#include <arpa/inet.h>
#include <linux/sockios.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "c2pool/v37/xmr/pathb/pathb_job_source.hpp"
#include "c2pool/v37/xmr/pathb/pathb_serve_decision.hpp"
#include "c2pool/v37/xmr/pathb/pathb_serve_wake.hpp"
#include "c2pool/v37/xmr/xmr_lane_resume_fresh.hpp"
#include "c2pool/v37/xmr/xmr_lane_suspend_state.hpp"
#include "c2pool/v37/xmr/xmr_stratum_listener.hpp"

namespace strat = ::v37::xmr::stratum;
namespace pb = ::c2pool::xmr::pathb;
using Clock = std::chrono::steady_clock;

namespace {

// The fake provider: a template exists only while `available`. Every get_job
// call is counted; with `fail_probe` set, the next call with extra nonce 0 (a
// login's probe after a peek) gets no job; the template hook sets it while `trap`.
struct ToggleTemplates final : strat::ITemplateSource {
    std::atomic<bool> available{false};
    std::atomic<std::uint32_t> tid{1};
    std::atomic<std::uint64_t> calls{0};
    std::atomic<bool> trap{false};
    std::atomic<bool> fail_probe{false};
    std::atomic<std::uint64_t> probe_fails{0};
    bool get_job(std::uint32_t extra_nonce, strat::TemplateJob& out) override {
        calls.fetch_add(1);
        if (!available.load()) return false;
        if (extra_nonce == 0 && fail_probe.exchange(false)) {
            probe_fails.fetch_add(1);
            return false;
        }
        out.blob.assign(76, 0);
        out.blob[0] = 16;
        out.blob[70] = static_cast<std::uint8_t>(extra_nonce);
        out.template_id = tid.load();
        out.height = 100 + tid.load();
        out.mainchain_target = 1;
        out.lane_target = 1;
        out.monero_major_version = 16;
        return true;
    }
    bool rebuild_blob(std::uint32_t, std::uint32_t en, strat::TemplateJob& out) override { return get_job(en, out); }
    std::uint32_t max_extra_nonces() const override { return 64; }
};
// A template source that forwards every call to a Path B job source. While `armed`, the next get_job with extra nonce
// 0 (a peek) clears the arm, runs `action` and answers no job without reading the job source.
struct ArmedSource final : strat::ITemplateSource {
    explicit ArmedSource(pb::PathbJobSource& js) : js_(js) {}
    std::atomic<bool> armed{false};
    std::function<void()> action;   // set before the arm
    bool get_job(std::uint32_t extra_nonce, strat::TemplateJob& out) override {
        if (extra_nonce == 0 && armed.exchange(false)) {
            if (action) action();
            return false;
        }
        return js_.get_job(extra_nonce, out);
    }
    bool rebuild_blob(std::uint32_t template_id, std::uint32_t extra_nonce, strat::TemplateJob& out) override {
        return js_.rebuild_blob(template_id, extra_nonce, out);
    }
    bool holds_job(std::uint32_t template_id, std::uint32_t extra_nonce) override {
        return js_.holds_job(template_id, extra_nonce);
    }
    std::uint32_t max_extra_nonces() const override { return js_.max_extra_nonces(); }

private:
    pb::PathbJobSource& js_;
};
struct StubVerifier final : strat::IPowVerifier {
    bool randomx_hash(const std::uint8_t*, std::size_t, std::uint64_t, const std::array<std::uint8_t, strat::HASH_SIZE>&,
                      std::array<std::uint8_t, strat::HASH_SIZE>& out, bool) override { out.fill(0xff); return true; }
    bool meets_target(const std::array<std::uint8_t, strat::HASH_SIZE>&, std::uint64_t) const override { return false; }
};
struct NullSink final : strat::IShareSink {
    void on_accepted_share(const strat::AcceptedShare&) override {}
    void submit_network_block(std::uint32_t, std::uint32_t, std::uint32_t) override {}
};
// Every hash meets every target; the hashes up to the n-th may end, every later one waits. -1: none waits.
struct HeldVerifier final : strat::IPowVerifier {
    std::atomic<int> hashes{0};
    std::atomic<bool> keyed{true};   // false: the job's seed has no key here, so no hash is computed
    void allow(int n) {
        { std::lock_guard<std::mutex> lk(m_); let_ = n; }
        cv_.notify_all();
    }
    bool randomx_hash(const std::uint8_t*, std::size_t, std::uint64_t, const std::array<std::uint8_t, strat::HASH_SIZE>&,
                      std::array<std::uint8_t, strat::HASH_SIZE>& out, bool) override {
        if (!keyed.load()) return false;
        const int at = ++hashes;
        std::unique_lock<std::mutex> lk(m_);
        cv_.wait(lk, [&] { return let_ < 0 || at <= let_; });
        out.fill(0);
        return true;
    }
    bool meets_target(const std::array<std::uint8_t, strat::HASH_SIZE>&, std::uint64_t) const override { return true; }

private:
    std::mutex m_;
    std::condition_variable cv_;
    int let_ = -1;   // guarded by m_
};
// Main's share sink over a Path B job source: a share counts when the source still names its job for it, a Monero block
// is one the source still holds the job of.
struct JobSink final : strat::IShareSink {
    explicit JobSink(const pb::PathbJobSource& js) : js_(js) {}
    std::atomic<int> counted{0}, stale{0}, blocks{0}, blocks_gone{0};
    void on_accepted_share(const strat::AcceptedShare& s) override {
        if (js_.issued(s.template_id, s.extra_nonce, s.arrival).has_value()) ++counted;
        else ++stale;
    }
    void submit_network_block(std::uint32_t template_id, std::uint32_t, std::uint32_t extra_nonce) override {
        if (js_.network_job(template_id, extra_nonce).has_value()) ++blocks;
        else ++blocks_gone;
    }

private:
    const pb::PathbJobSource& js_;
};
// A stub build of a job, a template of Monero height h and its network values (difficulty 0: no Monero block).
std::optional<pb::PathbJob> stub_make(const pb::PathbTemplate& t, const pb::PathbSession&) {
    pb::PathbJob j;
    j.body.blob.major = 16;
    j.body.blob.minor = 16;
    j.body.blob.timestamp = 1700000000ull + t.h;
    std::copy(t.p_r.begin(), t.p_r.end(), j.body.blob.prev_id.begin());
    j.body.blob.tree_root.fill(0x5a);
    j.body.blob.tx_count = 1;
    j.h = t.h;
    j.d = t.d;
    return j;
}
pb::PathbTemplate stub_template(std::uint64_t h) {
    pb::PathbTemplate t;
    t.status = pb::TemplateStatus::Ok;
    t.h = h;
    t.hf = 16;
    t.d = 16;
    t.p_r.fill(static_cast<std::uint8_t>(h));
    return t;
}
pb::JobNetwork stub_network(const pb::PathbTemplate& t, std::uint64_t difficulty) {
    pb::JobNetwork n;
    n.known = difficulty != 0;
    n.difficulty_lo = difficulty;
    n.seed = t.p_r;  // a job needs a seed; these tests read none
    return n;
}

int connect_to(std::uint16_t port) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(port); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) { ::close(fd); return -1; }
    return fd;
}
void send_line(int fd, const std::string& s) { const std::string l = s + "\n"; (void)!::write(fd, l.data(), l.size()); }
// Read one line: "" on timeout, "<EOF>" on close.
std::string read_line(int fd, int timeout_ms) {
    std::string buf;
    const auto until = Clock::now() + std::chrono::milliseconds(timeout_ms);
    while (Clock::now() < until) {
        pollfd p{fd, POLLIN, 0};
        if (::poll(&p, 1, 20) <= 0) continue;
        char c;
        const ssize_t n = ::read(fd, &c, 1);
        if (n <= 0) return buf.empty() ? "<EOF>" : buf;
        if (c == '\n') return buf;
        buf.push_back(c);
    }
    return buf;
}
// Every line that arrives within the window (stops early on EOF).
std::string read_all(int fd, int window_ms, int* lines = nullptr) {
    std::string got; int n = 0;
    const auto until = Clock::now() + std::chrono::milliseconds(window_ms);
    while (Clock::now() < until) {
        const int left = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(until - Clock::now()).count());
        const std::string l = read_line(fd, left > 0 ? left : 1);
        if (l == "<EOF>") { got += "<EOF>"; break; }
        if (!l.empty()) { got += l + "\n"; ++n; }
    }
    if (lines) *lines = n;
    return got;
}
const char* kLogin = R"({"id":1,"jsonrpc":"2.0","method":"login","params":{"login":"4TESTADDRESS.w1","pass":"x","agent":"XMRig/6.22.2"}})";
bool is_login_result(const std::string& l) {   // what xmrig needs: the reply to request id 1 with result.job
    return l.find("\"id\":1") != std::string::npos && l.find("\"result\"") != std::string::npos &&
           l.find("\"job\"") != std::string::npos && l.find("\"error\":{") == std::string::npos;
}
bool has_error(const std::string& s) { return s.find("\"error\":{") != std::string::npos; }
int count_job_pushes(const std::string& s) {
    int n = 0; std::size_t p = 0;
    while ((p = s.find("\"method\":\"job\"", p)) != std::string::npos) { ++n; ++p; }
    return n;
}
long ms_since(Clock::time_point t) {
    return static_cast<long>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t).count());
}
std::string first_line(const std::string& s) { return s.substr(0, std::min<std::size_t>(s.find('\n'), 90)); }
template <class Pred>
bool comes_true(Pred p) {
    for (int i = 0; i < 300; ++i) {   // test input: up to 300 waits of 10 ms
        if (p()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return p();
}
// All that `fd` sent is in the listener's socket: its side has confirmed every byte (as in v37_xmr_stratum_dos_kat).
bool arrived(int fd) {
    return comes_true([&] {
        int left = -1;
        return ::ioctl(fd, SIOCOUTQ, &left) == 0 && left == 0;
    });
}
std::string job_id_of(const std::string& line) {
    const std::string k = "\"job_id\":\"";
    const std::size_t p = line.find(k);
    if (p == std::string::npos) return "";
    const std::size_t b = p + k.size(), e = line.find('"', b);
    return e == std::string::npos ? "" : line.substr(b, e - b);
}
std::string submit_line(std::uint32_t id, const std::string& jid, std::uint32_t nonce) {
    char n[16];
    std::snprintf(n, sizeof n, "%08x", static_cast<unsigned>(nonce));
    return R"({"id":)" + std::to_string(id) + R"(,"jsonrpc":"2.0","method":"submit","params":{"id":"1","job_id":")" + jid +
           R"(","nonce":")" + n + R"(","result":")" + std::string(64, '0') + R"("}})";
}
bool ok_to(const std::string& l, std::uint32_t id) {
    return l.find("\"id\":" + std::to_string(id) + ",") != std::string::npos && !has_error(l);
}

} // namespace

int main() {
    ToggleTemplates tpl; StubVerifier ver; NullSink sink;
    c2pool::v37n::xmr::o2::StratumListenerOptions lo;
    lo.bind_host = "127.0.0.1"; lo.bind_port = 0;
    lo.parked_login_ttl_ms = 200;          // short: the pre-fix expiry fires inside the waits below
    c2pool::v37n::xmr::o2::StratumListener L(tpl, ver, sink, lo);
    L.set_template_hook([&tpl](const strat::TemplateJob&) { if (tpl.trap.load()) tpl.fail_probe.store(true); });   // SR8c
    int fails = 0, n = 0;
    auto check = [&](const char* name, bool ok, const std::string& detail = {}) {
        ++n; if (!ok) ++fails;
        std::printf("  [%s] %s%s%s\n", ok ? "PASS" : "FAIL", name, detail.empty() ? "" : "  -- ", detail.c_str());
    };
    std::printf("== v37_xmr_stratum_resume_kat ==\n");
    if (std::string e = L.bind(); !e.empty()) { std::printf("  [FAIL] bind: %s\n", e.c_str()); return 1; }
    L.start();

    // ── SR1/SR2: cold boot -- no template, then the first one ─────────────
    const int a = connect_to(L.bound_port());
    send_line(a, kLogin);
    const std::string waitA = read_all(a, 1000);            // 5x the TTL
    check("SR1 a login with NO template is parked and never answered with an error (kept open past the TTL)",
          waitA.empty(), "read='" + first_line(waitA) + "'");
    tpl.available = true;
    auto t0 = Clock::now();
    L.notify_new_template();
    const std::string gotA = read_line(a, 3000);
    const long dA = ms_since(t0);
    check("SR2 the first template completes the parked login with a real login result + job",
          is_login_result(gotA), "after " + std::to_string(dA) + " ms: '" + gotA.substr(0, 90) + "'");

    // ── SR3/SR4: the D3 shape -- suspend, reconnect + fresh login, resume ──
    // The serve loop's pass: hold() -> LaneSuspendState -> apply_lane_gate.
    c2pool::v37n::xmr::LaneSuspendState lane;
    auto hold_pass = [&](bool hold) {
        const auto e = lane.update(hold, false);
        (void)c2pool::v37n::xmr::apply_lane_gate(L, lane.suspended(), [] { return true; });
        return e;
    };
    const bool held_edge = hold_pass(true).suspend_edge;
    const std::string dropA = read_all(a, 1000);
    ::close(a);
    const int a2 = connect_to(L.bound_port());   // the miner that was mining before: reconnects
    const int b  = connect_to(L.bound_port());   // a miner that logs in during the suspension
    send_line(a2, kLogin);
    send_line(b, kLogin);
    const std::string waitA2 = read_all(a2, 1000);
    const std::string waitB  = read_all(b, 1000);
    check("SR3 while SUSPENDED (hold) the reconnected miner and the new miner wait PARKED -- no error, no job, connection open, past the TTL",
          held_edge && dropA.find("<EOF>") != std::string::npos && waitA2.empty() && waitB.empty(),
          "drop='" + first_line(dropA) + "' a2='" + first_line(waitA2) + "' b='" + first_line(waitB) + "'");
    tpl.tid = 2;
    t0 = Clock::now();
    const bool resume_edge = hold_pass(false).resume_edge;   // the resume edge (hold cleared)
    const std::string gotA2 = read_line(a2, 3000);
    const long dA2 = ms_since(t0);
    const std::string gotB = read_line(b, 3000);
    const long dB = ms_since(t0);
    check("SR4 the RESUME edge (hold cleared) hands BOTH parked miners a login result + job (no reconnect needed)",
          resume_edge && is_login_result(gotA2) && is_login_result(gotB),
          "a2 " + std::to_string(dA2) + " ms '" + gotA2.substr(0, 60) + "' / b " + std::to_string(dB) + " ms '" +
              gotB.substr(0, 60) + "'");

    // ── SR5: a template gap that ends without a notify ────────────────────
    tpl.available = false;
    const int c = connect_to(L.bound_port());
    send_line(c, kLogin);
    const std::string waitC = read_all(c, 800);
    tpl.available = true;                         // same template id: the main loop would not signal
    t0 = Clock::now();
    const std::string gotC = read_line(c, 3000);
    const long dC = ms_since(t0);
    check("SR5 a template gap that ends WITHOUT a notify still serves the parked login (idle-tick re-probe), no error while waiting",
          waitC.empty() && is_login_result(gotC),
          "wait='" + first_line(waitC) + "' then " + std::to_string(dC) + " ms '" + gotC.substr(0, 60) + "'");

    // ── SR6: no job storm ──────────────────────────────────────────────────
    const auto p0 = L.stats().job_pushes;
    int la = 0, lb = 0, lc = 0;
    const std::string idleA = read_all(a2, 800, &la);
    const std::string idleB = read_all(b, 1, &lb);
    const std::string idleC = read_all(c, 1, &lc);
    const auto p1 = L.stats().job_pushes;
    tpl.tid = 3;
    L.notify_new_template();
    const std::string jA = read_all(a2, 800, &la), jB = read_all(b, 300, &lb), jC = read_all(c, 300, &lc);
    const auto p2 = L.stats().job_pushes;
    const int ja = count_job_pushes(jA), jb = count_job_pushes(jB), jc = count_job_pushes(jC);
    check("SR6 no job storm: the idle tick pushes nothing to logged-in sessions; one template change = exactly one job per connected miner",
          idleA.empty() && idleB.empty() && idleC.empty() && p1 == p0 && ja == 1 && jb == 1 && jc == 1 && p2 - p1 == 3,
          "idle pushes " + std::to_string(p1 - p0) + ", jobs per miner " + std::to_string(ja) + "/" + std::to_string(jb) + "/" +
              std::to_string(jc) + ", pushes " + std::to_string(p2 - p1));

    // ── SR8: getjob, the served-template gate ──────────────────────────────
    int gid = 100;
    auto getjob = [&](int fd) {
        send_line(fd, "{\"id\":" + std::to_string(++gid) + ",\"jsonrpc\":\"2.0\",\"method\":\"getjob\",\"params\":{}}");
    };
    auto ok_lines = [](const std::string& s) {
        int k = 0; std::size_t p = 0;
        while ((p = s.find("\"result\":{\"status\":\"OK\"}", p)) != std::string::npos) { ++k; ++p; }
        return k;
    };
    // SR8a: a2, b, c hold template 3 (SR6's push). Three getjob from a2.
    {
        const auto q0 = L.stats().job_pushes;
        const auto g0 = tpl.calls.load();
        getjob(a2); getjob(a2); getjob(a2);
        int l8 = 0;
        const std::string r8 = read_all(a2, 800, &l8);
        const auto q1 = L.stats().job_pushes;
        const auto g1 = tpl.calls.load();
        check("SR8a getjob from a session holding the last template id (3, the template push): 3 OK lines, 0 job lines, job_pushes unchanged, no template source call",
              ok_lines(r8) == 3 && count_job_pushes(r8) == 0 && !has_error(r8) && q1 == q0 && g1 == g0,
              std::to_string(l8) + " line(s), " + std::to_string(ok_lines(r8)) + " OK, " +
                  std::to_string(count_job_pushes(r8)) + " job, pushes +" + std::to_string(q1 - q0) + ", source calls +" +
                  std::to_string(g1 - g0));
    }
    // SR8b: template 4 with no notify; a second client logs in (its probe reads 4); a2 (holding 3) sends getjob twice.
    tpl.tid = 4;
    const int d8 = connect_to(L.bound_port());
    send_line(d8, kLogin);
    const std::string gotD = read_line(d8, 3000);
    {
        const auto q0 = L.stats().job_pushes;
        getjob(a2);
        const std::string r1 = read_all(a2, 800);
        const auto q1 = L.stats().job_pushes;
        getjob(a2);
        const std::string r2 = read_all(a2, 800);
        const auto q2 = L.stats().job_pushes;
        check("SR8b after a second client's login at template 4: a2 (holding 3) gets 1 job line from its first getjob, 0 from the next; job_pushes +1 then +0",
              is_login_result(gotD) && ok_lines(r1) == 1 && count_job_pushes(r1) == 1 && ok_lines(r2) == 1 &&
                  count_job_pushes(r2) == 0 && q1 - q0 == 1 && q2 == q1,
              "d '" + gotD.substr(0, 40) + "', jobs " + std::to_string(count_job_pushes(r1)) + " then " +
                  std::to_string(count_job_pushes(r2)) + ", pushes +" + std::to_string(q1 - q0) + " then +" +
                  std::to_string(q2 - q1));
    }
    // SR8c: template 5 after a gap with no notify; a parked login's probe gets no job (the trap), so only the idle-tick
    // re-probe reads 5; a2 (holding 4) sends getjob twice; then the trap is lifted and the parked login is served.
    tpl.available = false;
    tpl.tid = 5;
    const auto parked0 = L.stats().parked_logins;
    const int e8 = connect_to(L.bound_port());
    send_line(e8, kLogin);
    const auto park_until = Clock::now() + std::chrono::milliseconds(5000);
    while (L.stats().parked_logins == parked0 && Clock::now() < park_until)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    const bool e_parked = L.stats().parked_logins > parked0;
    tpl.trap = true;
    tpl.available = true;
    const auto trap_until = Clock::now() + std::chrono::milliseconds(5000);
    while (tpl.probe_fails.load() < 2 && Clock::now() < trap_until) std::this_thread::sleep_for(std::chrono::milliseconds(20));
    const auto fails_seen = tpl.probe_fails.load();
    {
        const auto q0 = L.stats().job_pushes;
        getjob(a2);
        const std::string r1 = read_all(a2, 800);
        const auto q1 = L.stats().job_pushes;
        getjob(a2);
        const std::string r2 = read_all(a2, 800);
        const auto q2 = L.stats().job_pushes;
        tpl.trap = false;
        const std::string gotE = read_all(e8, 3000);
        bool e_served = false;
        for (std::size_t p = 0; p < gotE.size();) {
            const std::size_t nl = gotE.find('\n', p);
            const std::string line = gotE.substr(p, nl == std::string::npos ? std::string::npos : nl - p);
            e_served = e_served || is_login_result(line);
            if (nl == std::string::npos) break;
            p = nl + 1;
        }
        check("SR8c after the idle-tick re-probe read template 5 (the parked login's own probe got no job): a2 (holding 4) gets 1 job line, then 0; the parked login is served once its probe gets a job",
              e_parked && fails_seen >= 2 && ok_lines(r1) == 1 && count_job_pushes(r1) == 1 && ok_lines(r2) == 1 &&
                  count_job_pushes(r2) == 0 && q1 - q0 == 1 && q2 == q1 && e_served,
              std::string("login parked ") + (e_parked ? "yes" : "no") + ", probe misses " + std::to_string(fails_seen) +
                  ", jobs " + std::to_string(count_job_pushes(r1)) + " then " +
                  std::to_string(count_job_pushes(r2)) + ", pushes +" + std::to_string(q1 - q0) + " then +" +
                  std::to_string(q2 - q1) + ", parked login served " + (e_served ? "yes" : "no"));
    }

    ::close(a2); ::close(b); ::close(c); ::close(d8); ::close(e8);
    L.stop();

    // ── SR7: parked keepalive with the default options ─────────────────────
    long d7 = -1;
    {
        ToggleTemplates t7; StubVerifier v7; NullSink s7;
        c2pool::v37n::xmr::o2::StratumListenerOptions o7;   // defaults (keepalive + TTL as shipped)
        o7.bind_host = "127.0.0.1"; o7.bind_port = 0;
        c2pool::v37n::xmr::o2::StratumListener L7(t7, v7, s7, o7);
        if (std::string e = L7.bind(); !e.empty()) { check("SR7 bind", false, e); return 1; }
        L7.start();
        const int k = connect_to(L7.bound_port());
        send_line(k, kLogin);
        int nk = 0;
        const std::string waitK = read_all(k, 11500, &nk);
        const bool only_keepalive = nk >= 1 && !has_error(waitK) && waitK.find("\"job\"") == std::string::npos &&
                                    waitK.find("\"id\":0,") != std::string::npos && waitK.find("KEEPALIVED") != std::string::npos &&
                                    waitK.find("<EOF>") == std::string::npos;
        t7.available = true;
        const auto t7s = Clock::now();
        L7.notify_new_template();
        const std::string gotK = read_line(k, 3000);
        d7 = ms_since(t7s);
        check("SR7 default options: a parked login gets a benign keepalive (id 0, no error, no job) within 10 s and is still served its login result",
              only_keepalive && is_login_result(gotK),
              std::to_string(nk) + " line(s) in 11.5 s: '" + first_line(waitK) + "' then " + std::to_string(d7) + " ms '" +
                  gotK.substr(0, 50) + "'");
        ::close(k);
        L7.stop();
    }
    // ── SR9: the job source's re-issue and the template push ─────────────
    {
        pb::PathbJobSource js9([](const pb::PathbTemplate& t, const pb::PathbSession&) -> std::optional<pb::PathbJob> {
            pb::PathbJob j;
            j.body.blob.major = 16;
            j.body.blob.minor = 16;
            j.body.blob.timestamp = 1700000000ull + t.h;
            std::copy(t.p_r.begin(), t.p_r.end(), j.body.blob.prev_id.begin());
            j.body.blob.tree_root.fill(0x5a);
            j.body.blob.tx_count = 1;
            j.h = t.h;
            j.d = t.d;
            if (t.carried) {
                j.carried = t.carried->bodies;
                j.carried_seq = t.carried->seq;
            }
            return j;
        });
        pb::PathbTemplate t9;
        t9.status = pb::TemplateStatus::Ok;
        t9.h = 3000;
        t9.hf = 16;
        t9.d = 16;
        t9.p_r.fill(0x31);
        auto set1 = std::make_shared<pb::CarriedSet>();
        set1->seq = 1;
        t9.carried = set1;
        pb::JobNetwork net9;
        net9.seed = t9.p_r;  // a job needs a seed; this test reads none (an id its own lines hold)
        const std::uint32_t tid1 = js9.set_template(t9, net9);
        StubVerifier v9; NullSink s9;
        c2pool::v37n::xmr::o2::StratumListenerOptions o9;
        o9.bind_host = "127.0.0.1"; o9.bind_port = 0;
        c2pool::v37n::xmr::o2::StratumListener L9(js9, v9, s9, o9);
        L9.set_session_binder([&js9](std::uint32_t en, const std::string&, const std::optional<std::uint32_t>&) {
            js9.bind(en, pb::PathbSession{});
        });
        if (std::string e = L9.bind(); !e.empty()) { check("SR9 bind", false, e); return 1; }
        L9.start();
        int k9[3];
        bool logged = true;
        for (int i = 0; i < 3; ++i) {
            k9[i] = connect_to(L9.bound_port());
            send_line(k9[i], kLogin);
            logged = is_login_result(read_line(k9[i], 3000)) && logged;
        }
        auto set2 = std::make_shared<pb::CarriedSet>();
        set2->seq = 2;
        const auto q0 = L9.stats().job_pushes;
        const std::uint32_t tid2 = js9.reissue(set2);
        L9.notify_new_template();
        int jobs = 0;
        for (int i = 0; i < 3; ++i) jobs += count_job_pushes(read_all(k9[i], 600)) == 1 ? 1 : 0;
        const auto q1 = L9.stats().job_pushes;
        L9.notify_new_template();   // the list unchanged: no new id
        int quiet = 0;
        for (int i = 0; i < 3; ++i) quiet += count_job_pushes(read_all(k9[i], 400));
        const auto q2 = L9.stats().job_pushes;
        const std::optional<pb::PathbTemplate> cur9 = js9.current();
        check("SR9 a re-issue (a new template id, the carried list replaced) pushes one job to each of 3 sessions; a push "
              "with no new id pushes none",
              logged && tid2 != 0 && tid2 != tid1 && cur9 && cur9->carried == set2 && jobs == 3 && q1 - q0 == 3 &&
                  quiet == 0 && q2 == q1,
              "ids " + std::to_string(tid1) + " -> " + std::to_string(tid2) + ", sessions with one job " +
                  std::to_string(jobs) + ", pushes +" + std::to_string(q1 - q0) + " then +" + std::to_string(q2 - q1));
        for (int i = 0; i < 3; ++i) ::close(k9[i]);
        L9.stop();
    }
    // ── SR10: a login whose own job read finds no job after its probe found one ──
    {
        // The rig: the stub make function's fail flag, call counter and call log (per call, the address the session
        // binder was given last); the binder's one-shot action, run at its first call with the named address. Every
        // login line of the block carries its own address part.
        struct Rig10 {
            std::mutex mu;
            std::string addr;
            std::vector<std::string> calls;
            std::string once_addr;
            std::function<void()> once;
        } r10;
        std::atomic<bool> fail10{false};
        std::atomic<std::uint64_t> made10{0};
        pb::PathbJobSource js10([&r10, &fail10, &made10](const pb::PathbTemplate& t,
                                                        const pb::PathbSession&) -> std::optional<pb::PathbJob> {
            {
                std::lock_guard<std::mutex> g(r10.mu);
                r10.calls.push_back(r10.addr);
            }
            made10.fetch_add(1);
            if (fail10.load()) return std::nullopt;
            pb::PathbJob j;   // as SR9's stub
            j.body.blob.major = 16;
            j.body.blob.minor = 16;
            j.body.blob.timestamp = 1700000000ull + t.h;
            std::copy(t.p_r.begin(), t.p_r.end(), j.body.blob.prev_id.begin());
            j.body.blob.tree_root.fill(0x5a);
            j.body.blob.tx_count = 1;
            j.h = t.h;
            j.d = t.d;
            if (t.carried) {
                j.carried = t.carried->bodies;
                j.carried_seq = t.carried->seq;
            }
            return j;
        });
        pb::PathbTemplate t10;   // as SR9's t9
        t10.status = pb::TemplateStatus::Ok;
        t10.h = 3000;
        t10.hf = 16;
        t10.d = 16;
        t10.p_r.fill(0x31);
        auto set10 = std::make_shared<pb::CarriedSet>();
        set10->seq = 1;
        t10.carried = set10;
        pb::JobNetwork net10;
        net10.seed = t10.p_r;   // a job needs a seed; no leg reads it (an id its own lines hold)
        pb::JobNetwork net_none;   // no seed: get_job answers no job
        js10.set_template(t10, net10);
        ArmedSource fwd10(js10);
        StubVerifier v10; NullSink s10;
        c2pool::v37n::xmr::o2::StratumListenerOptions o10;   // defaults (keepalive + TTL as shipped)
        o10.bind_host = lo.bind_host; o10.bind_port = 0;
        c2pool::v37n::xmr::o2::StratumListener L10(fwd10, v10, s10, o10);
        L10.set_session_binder([&r10, &js10](std::uint32_t en, const std::string& address, const std::optional<std::uint32_t>&) {
            std::function<void()> act;
            {
                std::lock_guard<std::mutex> g(r10.mu);
                r10.addr = address;
                if (r10.once && address == r10.once_addr) act.swap(r10.once);
            }
            js10.bind(en, pb::PathbSession{});
            if (act) act();
        });
        // SR10k's hook: once, while armed: a new template id and the fail flag set
        std::atomic<bool> hook_arm{false};
        L10.set_template_hook([&hook_arm, &js10, &fail10](const strat::TemplateJob&) {
            if (!hook_arm.exchange(false)) return;
            js10.reissue(std::make_shared<pb::CarriedSet>());
            fail10 = true;
        });
        if (std::string e = L10.bind(); !e.empty()) { check("SR10 bind", false, e); return 1; }
        L10.start();
        auto login10 = [](const std::string& addr) {
            return std::string(R"({"id":1,"jsonrpc":"2.0","method":"login","params":{"login":")") + addr +
                   R"(.w1","pass":"x","agent":"XMRig/6.22.2"}})";
        };
        auto login_at = [&L10](const std::string& line) {
            const int fd = connect_to(L10.bound_port());
            send_line(fd, line);
            return fd;
        };
        auto arm_once = [&r10](const std::string& addr, std::function<void()> f) {
            std::lock_guard<std::mutex> g(r10.mu);
            r10.once_addr = addr;
            r10.once = std::move(f);
        };
        auto log_mark = [&r10]() {
            std::lock_guard<std::mutex> g(r10.mu);
            return r10.calls.size();
        };
        auto calls_of = [&r10](std::size_t from, const std::string& addr) {
            std::lock_guard<std::mutex> g(r10.mu);
            std::size_t k = 0;
            for (std::size_t i = from; i < r10.calls.size(); ++i) k += r10.calls[i] == addr ? 1 : 0;
            return k;
        };
        auto first_of = [&r10](std::size_t from, const std::string& addr) -> std::optional<std::size_t> {
            std::lock_guard<std::mutex> g(r10.mu);
            for (std::size_t i = from; i < r10.calls.size(); ++i)
                if (r10.calls[i] == addr) return i;
            return std::nullopt;
        };
        auto first_before = [&first_of](std::size_t from, const std::string& x, const std::string& y) {
            const std::optional<std::size_t> x_at = first_of(from, x), y_at = first_of(from, y);
            return x_at && y_at && *x_at < *y_at;
        };
        auto wait_park = [&L10](std::uint64_t before) {   // RESUME's SR8c wait
            const auto until = Clock::now() + std::chrono::milliseconds(5000);
            while (L10.stats().parked_logins == before && Clock::now() < until)
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            return L10.stats().parked_logins > before;
        };
        auto quiet = [](const std::string& r) { return r.empty(); };   // no line and no EOF in the window
        auto set_noseed = [&js10, &t10, &net_none]() { js10.set_template(t10, net_none); };
        const pb::SeedAnswer seed10(t10.p_r, std::nullopt);   // as net10's; no leg here reads a time
        auto set_fail = [&fail10]() { fail10 = true; };
        auto new_id = [&js10]() { return js10.reissue(std::make_shared<pb::CarriedSet>()); };
        auto set_seeded_and_signal = [&js10, &t10, &net10, &L10]() {
            js10.set_template(t10, net10);
            L10.notify_new_template();
        };

        // SR10a: a template with no seed set between the probe and the session's own read
        const std::string aA = "4TESTSR10A";
        arm_once(aA, set_noseed);
        const int fa = login_at(login10(aA));
        const std::string ra = read_all(fa, 800);
        const std::size_t ma = log_mark();
        const bool gave_a = js10.give_seed(seed10);
        L10.notify_new_template();
        const std::string ga = read_line(fa, 3000);
        check("SR10a the session's own read finds no job after the probe found one (no seed): parked, no error; the give's "
              "signal serves it, the binder given the login's own address at that try",
              quiet(ra) && gave_a && is_login_result(ga) && calls_of(ma, aA) >= 1,
              "window '" + first_line(ra) + "', then '" + ga.substr(0, 50) + "', calls " + std::to_string(calls_of(ma, aA)));

        // SR10b: the give with no signal serves nothing; the signal serves it
        const std::string aB = "4TESTSR10B";
        arm_once(aB, set_noseed);
        const int fb = login_at(login10(aB));
        const std::string rb = read_all(fb, 800);
        const bool gave_b = js10.give_seed(seed10);
        const std::string rb2 = read_all(fb, 800);
        L10.notify_new_template();
        const std::string gb = read_line(fb, 3000);
        check("SR10b a login parked after a failed own read rides the template signal: nothing after the give alone, a "
              "login result after the signal",
              quiet(rb) && gave_b && quiet(rb2) && is_login_result(gb),
              "windows '" + first_line(rb) + "' / '" + first_line(rb2) + "', then '" + gb.substr(0, 50) + "'");

        // SR10c: a failed build under an unchanged template id
        const std::string aC = "4TESTSR10C";
        arm_once(aC, set_fail);
        const std::uint64_t c0 = made10.load();
        const int fc = login_at(login10(aC));
        const std::string rc1 = read_all(fc, 800);
        const std::uint64_t c1 = made10.load();
        fail10 = false;
        L10.notify_new_template();   // the same template id
        const std::string rc2 = read_all(fc, 800);
        const std::uint64_t c2 = made10.load();
        new_id();
        L10.notify_new_template();
        const std::string gc = read_line(fc, 3000);
        check("SR10c a failed build under an unchanged id: parked, no error, one build; no retry under that id; served at "
              "a new id",
              quiet(rc1) && c1 - c0 == 1 && quiet(rc2) && c2 == c1 && is_login_result(gc),
              "builds +" + std::to_string(c1 - c0) + " then +" + std::to_string(c2 - c1) + ", windows '" +
                  first_line(rc1) + "' / '" + first_line(rc2) + "', then '" + gc.substr(0, 50) + "'");

        // SR10d: a clear between the probe and the session's own read
        const std::string aD = "4TESTSR10D";
        arm_once(aD, [&js10]() { js10.clear(); });
        const int fdd = login_at(login10(aD));
        const std::string rd = read_all(fdd, 800);
        js10.set_template(t10, net10);
        L10.notify_new_template();
        const std::string gd = read_line(fdd, 3000);
        check("SR10d a clear between the probe and the session's own read: parked, no error; a set and its signal serve it",
              !has_error(rd) && rd.find("<EOF>") == std::string::npos && is_login_result(gd),
              "window '" + first_line(rd) + "', then '" + gd.substr(0, 50) + "'");

        // SR10e: a first park (no seed at the login's peek) served into a failed build
        const std::string aE = "4TESTSR10E";
        js10.set_template(t10, net_none);
        const auto pe0 = L10.stats().parked_logins;
        const int fe = login_at(login10(aE));
        const bool e10_parked = wait_park(pe0);
        fail10 = true;
        const bool gave_e = js10.give_seed(seed10);
        L10.notify_new_template();
        const std::string re = read_all(fe, 800);
        fail10 = false;
        new_id();
        L10.notify_new_template();
        const std::string ge = read_line(fe, 3000);
        check("SR10e a first park served into a failed build: parked again, no error; served at a new id",
              e10_parked && gave_e && quiet(re) && is_login_result(ge),
              "window '" + first_line(re) + "', then '" + ge.substr(0, 50) + "'");

        // SR10f: as SR10a, the build failing at the give's signal
        const std::string aF = "4TESTSR10F";
        arm_once(aF, set_noseed);
        const int ff = login_at(login10(aF));
        const std::string rf1 = read_all(ff, 800);
        fail10 = true;
        const bool gave_f = js10.give_seed(seed10);
        L10.notify_new_template();
        const std::string rf2 = read_all(ff, 800);
        fail10 = false;
        new_id();
        L10.notify_new_template();
        const std::string gf = read_line(ff, 3000);
        check("SR10f a login parked after a failed own read, its try at the give's signal failing: parked again, no "
              "error; served at a new id",
              quiet(rf1) && gave_f && quiet(rf2) && is_login_result(gf),
              "windows '" + first_line(rf1) + "' / '" + first_line(rf2) + "', then '" + gf.substr(0, 50) + "'");

        // SR10g: a keepalive across retries (default options): four reads, a new id and a signal before the last three
        const std::string aG = "4TESTSR10G";
        arm_once(aG, set_fail);
        const int fg = login_at(login10(aG));
        std::string rg = read_all(fg, 3000);
        for (int i = 0; i < 3; ++i) {
            new_id();
            L10.notify_new_template();
            rg += read_all(fg, 3000);
        }
        fail10 = false;   // no signal: this login stays parked until SR10h's
        check("SR10g a login parked after failed own reads gets a keepalive (id 0) across the retries; no error, no job, "
              "no close",
              rg.find("\"id\":0,") != std::string::npos && rg.find("KEEPALIVED") != std::string::npos && !has_error(rg) &&
                  rg.find("\"job\"") == std::string::npos && rg.find("<EOF>") == std::string::npos,
              "reads '" + first_line(rg) + "'");

        // SR10h: the signal's pushes come before the retry of a login parked after a failed own read
        const std::string aHQ = "4TESTSR10HQ", aHP = "4TESTSR10HP";
        const int fhq = login_at(login10(aHQ));
        const std::string ghq = read_line(fhq, 3000);
        arm_once(aHP, set_fail);
        const int fhp = login_at(login10(aHP));
        const std::string rhp = read_all(fhp, 800);
        const std::size_t mh = log_mark();
        fail10 = false;
        new_id();
        L10.notify_new_template();
        const std::string ghp = read_line(fhp, 3000);
        const std::string rhq = read_all(fhq, 800);
        check("SR10h the push before the retry: Q one job push, P its login result; Q's build before P's",
              is_login_result(ghq) && quiet(rhp) && is_login_result(ghp) && count_job_pushes(rhq) == 1 &&
                  first_before(mh, aHQ, aHP),
              "P '" + first_line(rhp) + "' then '" + ghp.substr(0, 40) + "', Q pushes " +
                  std::to_string(count_job_pushes(rhq)));

        // SR10i: a first park's try comes before the signal's pushes (the signal raised by the armed peek)
        const std::string aIQ = "4TESTSR10IQ", aIM = "4TESTSR10IM";
        const int fiq = login_at(login10(aIQ));
        const std::string giq = read_line(fiq, 3000);
        js10.clear();
        const auto pi0 = L10.stats().parked_logins;
        const int fim = login_at(login10(aIM));
        const bool i_parked = wait_park(pi0);
        fwd10.action = set_seeded_and_signal;
        const std::size_t mi = log_mark();
        fwd10.armed = true;
        const std::string gim = read_line(fim, 3000);
        const std::string riq = read_all(fiq, 800);
        check("SR10i a first park before the push: M its login result, Q one job push; M's build before Q's (from the arm)",
              is_login_result(giq) && i_parked && is_login_result(gim) && count_job_pushes(riq) == 1 &&
                  first_before(mi, aIM, aIQ),
              "M '" + gim.substr(0, 40) + "', Q pushes " + std::to_string(count_job_pushes(riq)));

        // SR10j: a login sent again while parked after a failed own read is a retry
        const std::string aJ = "4TESTSR10J";
        arm_once(aJ, set_fail);
        const int fj = login_at(login10(aJ));
        const std::string rj = read_all(fj, 800);
        fail10 = false;   // the same template id, no signal
        send_line(fj, login10(aJ));
        const std::string gj = read_line(fj, 3000);
        check("SR10j a login sent again while parked after a failed own read: a login result, no close",
              quiet(rj) && is_login_result(gj),
              "window '" + first_line(rj) + "', then '" + gj.substr(0, 50) + "'");

        // SR10k: the retry compares with the last template id the listener saw (the hook moves it after the signal's
        // peek); one build of M's from the arm
        const std::string aK = "4TESTSR10K";
        js10.clear();
        const auto pk0 = L10.stats().parked_logins;
        const int fk = login_at(login10(aK));
        const bool k_parked = wait_park(pk0);
        hook_arm = true;
        fwd10.action = set_seeded_and_signal;
        const std::size_t mk = log_mark();
        fwd10.armed = true;
        const std::string rk = read_all(fk, 800);
        const std::size_t k_calls = calls_of(mk, aK);
        const bool hooked = !hook_arm.load();
        fail10 = false;
        new_id();
        L10.notify_new_template();
        const std::string gk = read_line(fk, 3000);
        check("SR10k the retry compares with the last id the listener saw: one build of M's, no line in the window; served "
              "at a new id",
              k_parked && hooked && quiet(rk) && k_calls == 1 && is_login_result(gk),
              "builds " + std::to_string(k_calls) + ", window '" + first_line(rk) + "', then '" + gk.substr(0, 50) + "'");

        for (int fd : {fa, fb, fc, fdd, fe, ff, fg, fhq, fhp, fiq, fim, fj, fk}) ::close(fd);
        L10.stop();
    }
    // ── SR11: the arrival rule through the listener, the stratum and the job source ──
    {
        pb::PathbJobSource js11(stub_make);
        std::atomic<bool> may{false};
        js11.set_late_rule([&may](const pb::Hash32&) { return may.load(); });
        const pb::PathbTemplate t11 = stub_template(41);
        (void)js11.set_template(t11, stub_network(t11, 0));
        HeldVerifier v11;
        JobSink s11(js11);
        c2pool::v37n::xmr::o2::StratumListenerOptions o11;
        o11.bind_host = "127.0.0.1"; o11.bind_port = 0;
        c2pool::v37n::xmr::o2::StratumListener L11(js11, v11, s11, o11);
        L11.set_session_binder([&js11](std::uint32_t en, const std::string&, const std::optional<std::uint32_t>&) {
            js11.bind(en, pb::PathbSession{});
        });
        if (std::string e = L11.bind(); !e.empty()) { check("SR11 bind", false, e); return 1; }
        L11.start();
        const int c = connect_to(L11.bound_port());
        send_line(c, kLogin);
        const std::string jid = job_id_of(read_line(c, 3000));
        v11.allow(0);
        // read together: the newer one, 3, is in its verification, 2 is queued
        send_line(c, submit_line(2, jid, 1) + "\n" + submit_line(3, jid, 2));
        const bool held = comes_true([&] { return v11.hashes.load() == 1; });
        js11.clear();
        v11.allow(-1);
        const std::string r3 = read_line(c, 3000), r2 = read_line(c, 3000);
        const int before = s11.counted.load();
        check("SR11 a submit in its verification and one queued when the job is withdrawn are answered OK, and both count at "
              "the sink; the newer one is answered first",
              !jid.empty() && held && ok_to(r2, 2) && ok_to(r3, 3) && before == 2 && s11.stale.load() == 0,
              "r3='" + r3.substr(0, 60) + "' r2='" + r2.substr(0, 60) + "' counted " + std::to_string(before));
        send_line(c, submit_line(4, jid, 3));
        const std::string r4 = read_line(c, 3000);
        may = true;
        send_line(c, submit_line(5, jid, 4));
        const std::string r5 = read_line(c, 3000);
        check("SR11 one read after the withdrawal is answered \"Stale share\"; while the late rule says yes it is answered OK "
              "and counts",
              r4.find("Stale share") != std::string::npos && ok_to(r5, 5) && s11.counted.load() == 3 && s11.stale.load() == 0,
              "r4='" + r4.substr(0, 80) + "' r5='" + r5.substr(0, 60) + "' counted " + std::to_string(s11.counted.load()));
        ::close(c);
        L11.stop();
    }
    // ── SR12: the suspend edge over the job source ──────────────────────────
    {
        struct Leg {
            const char* name;
            pb::TakenBack why;
            bool late;                                      // the late rule's answer
            int counted, blocks, hashes, stale_at_sink, blocks_gone;
            std::uint64_t refused;
        };
        for (const Leg& g : {Leg{"held, the late rule says yes", pb::TakenBack::Passing, true, 3, 3, 3, 0, 0, 0},
                             Leg{"held, the late rule says no", pb::TakenBack::Passing, false, 2, 3, 3, 0, 0, 1},
                             Leg{"the launch order over", pb::TakenBack::Over, true, 0, 0, 1, 0, 1, 3}}) {
            pb::PathbJobSource js12(stub_make);
            js12.set_late_rule([&g](const pb::Hash32&) { return g.late; });
            const pb::PathbTemplate t12 = stub_template(42);
            (void)js12.set_template(t12, stub_network(t12, 1000));   // a known difficulty: every hash is a Monero block too
            HeldVerifier v12;
            JobSink s12(js12);
            c2pool::v37n::xmr::o2::StratumListenerOptions o12;
            o12.bind_host = "127.0.0.1"; o12.bind_port = 0;
            c2pool::v37n::xmr::o2::StratumListener L12(js12, v12, s12, o12);
            L12.set_session_binder([&js12](std::uint32_t en, const std::string&, const std::optional<std::uint32_t>&) {
                js12.bind(en, pb::PathbSession{});
            });
            if (std::string e = L12.bind(); !e.empty()) { check("SR12 bind", false, e); return 1; }
            L12.start();
            const int c = connect_to(L12.bound_port());
            send_line(c, kLogin);
            const std::string jid = job_id_of(read_line(c, 3000));
            v12.allow(0);
            send_line(c, submit_line(2, jid, 1) + "\n" + submit_line(3, jid, 2));
            const bool held = comes_true([&] { return v12.hashes.load() == 1; });
            send_line(c, submit_line(4, jid, 3));   // in the socket until the edge reads it
            js12.clear(g.why);                      // the serve loop's order: the job source, then the gate
            L12.set_lane_suspended(true);
            v12.allow(-1);
            const bool done = comes_true([&] {
                return s12.counted.load() + s12.stale.load() + static_cast<int>(L12.stats().rejected_submits) == 3;
            });
            const auto st = L12.stats();
            check((std::string("SR12 the suspend edge, ") + g.name + ": what counts, what goes out as a Monero block and what "
                   "is refused").c_str(),
                  !jid.empty() && held && done && s12.counted.load() == g.counted && s12.blocks.load() == g.blocks &&
                      v12.hashes.load() == g.hashes && s12.stale.load() == g.stale_at_sink &&
                      s12.blocks_gone.load() == g.blocks_gone && st.rejected_submits == g.refused && st.suspend_disconnects == 1,
                  "counted " + std::to_string(s12.counted.load()) + ", blocks " + std::to_string(s12.blocks.load()) +
                      ", hashed " + std::to_string(v12.hashes.load()) + ", stale at the sink " +
                      std::to_string(s12.stale.load()) + ", refused " + std::to_string(st.rejected_submits));
            ::close(c);
            L12.stop();
        }
    }
    // ── SR13: a good job and later templates without a job ──────────────────
    {
        pb::PathbJobSource js13(stub_make);
        const pb::PathbTemplate t13 = stub_template(43);
        (void)js13.set_template(t13, stub_network(t13, 0));
        HeldVerifier v13;
        JobSink s13(js13);
        c2pool::v37n::xmr::o2::StratumListenerOptions o13;
        o13.bind_host = "127.0.0.1"; o13.bind_port = 0;
        c2pool::v37n::xmr::o2::StratumListener L13(js13, v13, s13, o13);
        L13.set_session_binder([&js13](std::uint32_t en, const std::string&, const std::optional<std::uint32_t>&) {
            js13.bind(en, pb::PathbSession{});
        });
        if (std::string e = L13.bind(); !e.empty()) { check("SR13 bind", false, e); return 1; }
        L13.start();
        const int c = connect_to(L13.bound_port());
        send_line(c, kLogin);
        const std::string jid = job_id_of(read_line(c, 3000));
        for (std::size_t k = 0; k < pb::PathbJobSource::kKeptTemplates; ++k) {
            (void)js13.set_template(t13, pb::JobNetwork{});   // no seed: it gives no job
            L13.notify_new_template();
        }
        send_line(c, submit_line(2, jid, 1));
        const std::string r2 = read_line(c, 3000);
        check("SR13 after four templates that gave no job a share on the job before them is answered OK and counts",
              !jid.empty() && ok_to(r2, 2) && s13.counted.load() == 1 && s13.stale.load() == 0,
              "r2='" + r2.substr(0, 80) + "' counted " + std::to_string(s13.counted.load()));
        v13.keyed = false;
        send_line(c, submit_line(3, jid, 2));
        const std::string r3 = read_line(c, 3000);
        v13.keyed = true;
        send_line(c, submit_line(4, jid, 3));
        const std::string r4 = read_line(c, 3000);
        const auto st = L13.stats();
        check("SR13 a share on a job whose RandomX key is not held is answered \"Couldn't check PoW\"; the session lives, no "
              "ban, and its next share counts",
              r3.find("\"id\":3,") != std::string::npos && r3.find("Couldn't check PoW") != std::string::npos && ok_to(r4, 4) &&
                  s13.counted.load() == 2 && st.closed == 0 && st.bans == 0,
              "r3='" + r3.substr(0, 90) + "' r4='" + r4.substr(0, 60) + "'");
        ::close(c);
        L13.stop();
    }
    // ── SR14: a Monero block waits for no late rule ─────────────────────────
    {
        pb::PathbJobSource js14(stub_make);
        HeldVerifier v14;
        JobSink s14(js14);
        std::atomic<int> asked{0}, block_first{0};
        js14.set_late_rule([&](const pb::Hash32&) {
            ++asked;
            if (comes_true([&] { return s14.blocks.load() == 1; })) ++block_first;   // it waits for the block, not for ever
            return true;
        });
        const pb::PathbTemplate t14 = stub_template(42);
        (void)js14.set_template(t14, stub_network(t14, 1000));   // as in SR12: every hash is a Monero block too
        c2pool::v37n::xmr::o2::StratumListenerOptions o14;
        o14.bind_host = "127.0.0.1"; o14.bind_port = 0;
        c2pool::v37n::xmr::o2::StratumListener L14(js14, v14, s14, o14);
        L14.set_session_binder([&js14](std::uint32_t en, const std::string&, const std::optional<std::uint32_t>&) {
            js14.bind(en, pb::PathbSession{});
        });
        if (std::string e = L14.bind(); !e.empty()) { check("SR14 bind", false, e); return 1; }
        L14.start();
        const int c = connect_to(L14.bound_port());
        send_line(c, kLogin);
        const std::string jid = job_id_of(read_line(c, 3000));
        js14.clear();
        send_line(c, submit_line(2, jid, 1));   // read after the withdrawal
        const bool counted = comes_true([&] { return s14.counted.load() == 1; });
        const std::string r2 = read_line(c, 3000);
        check("SR14 a Monero block found on a withdrawn job is at the sink before the late rule answers for its share, and the "
              "share counts by that answer",
              !jid.empty() && counted && asked.load() == 2 && block_first.load() == 2 && ok_to(r2, 2) && s14.stale.load() == 0,
              "asked " + std::to_string(asked.load()) + ", the block first " + std::to_string(block_first.load()) + ", r2='" +
                  r2.substr(0, 60) + "'");
        ::close(c);
        L14.stop();
    }
    // ── SR15: the life of a job by time ─────────────────────────────────────
    {
        std::atomic<std::uint64_t> now15{0};
        const std::uint64_t life = pb::PathbJobSource::job_life_ms(1000);
        pb::PathbJobSource js15(stub_make);
        js15.set_job_life(life, pb::PathbJobSource::job_ids_most(1000, 10), [&now15] { return now15.load(); });
        const pb::PathbTemplate t15 = stub_template(45);
        const auto next = [&] { (void)js15.set_template(t15, stub_network(t15, 1000)); };   // as in SR12
        next();
        HeldVerifier v15;
        JobSink s15(js15);
        c2pool::v37n::xmr::o2::StratumListenerOptions o15;
        o15.bind_host = "127.0.0.1"; o15.bind_port = 0;
        c2pool::v37n::xmr::o2::StratumListener L15(js15, v15, s15, o15);
        L15.set_session_binder([&js15](std::uint32_t en, const std::string&, const std::optional<std::uint32_t>&) {
            js15.bind(en, pb::PathbSession{});
        });
        if (std::string e = L15.bind(); !e.empty()) { check("SR15 bind", false, e); return 1; }
        L15.start();
        const int c = connect_to(L15.bound_port());
        send_line(c, kLogin);
        const std::string old = job_id_of(read_line(c, 3000));
        const auto pushed = [&] {   // the next template, its job read from the connection
            next();
            L15.notify_new_template();
            return job_id_of(read_line(c, 3000));
        };
        std::string first, last;
        bool given = !old.empty();
        for (int i = 0; i < 5; ++i) {
            ++now15;                                         // the first newer job at 1
            last = pushed();
            if (i == 0) first = last;
            given = given && !last.empty();
        }
        send_line(c, submit_line(2, old, 1));
        const std::string r2 = read_line(c, 3000);
        check("SR15 five templates one after another: a share and a Monero block on the job before them are taken",
              given && ok_to(r2, 2) && s15.counted.load() == 1 && s15.blocks.load() == 1 && s15.stale.load() == 0 &&
                  s15.blocks_gone.load() == 0,
              "r2='" + r2.substr(0, 80) + "' counted " + std::to_string(s15.counted.load()) + ", blocks " +
                  std::to_string(s15.blocks.load()));
        now15 = 1 + life;
        const std::string j7 = pushed();
        send_line(c, submit_line(3, old, 2));
        const std::string r3 = read_line(c, 3000);
        send_line(c, submit_line(4, first, 3));
        const std::string r4 = read_line(c, 3000);
        check("SR15 its time over, the next job takes it: a share on it is answered \"Stale share\", one on the job after it OK",
              !j7.empty() && r3.find("\"id\":3,") != std::string::npos && r3.find("Stale share") != std::string::npos &&
                  ok_to(r4, 4) && s15.counted.load() == 2 && s15.blocks.load() == 2,
              "r3='" + r3.substr(0, 90) + "' r4='" + r4.substr(0, 60) + "'");
        now15 = 1 + 2 * life;                                // the time of the fifth is over: the job after it came at 1 + life
        for (std::uint32_t k = 0; k < pb::PathbJobSource::kKeptTemplates; ++k) {   // jobs the session is not given
            next();
            js15.bind(100 + k, pb::PathbSession{});
            strat::TemplateJob tj;
            (void)js15.get_job(100 + k, tj);
        }
        send_line(c, submit_line(5, last, 4));
        const std::string r5 = read_line(c, 3000);
        const auto st = L15.stats();
        check("SR15 a job the source dropped before the session got its next one: \"Stale share\"; the session lives, no ban",
              r5.find("\"id\":5,") != std::string::npos && r5.find("Stale share") != std::string::npos && st.closed == 0 &&
                  st.bans == 0 && s15.stale.load() == 0 && s15.counted.load() == 2,
              "r5='" + r5.substr(0, 90) + "'");
        ::close(c);
        L15.stop();
    }
    // ── SR16: a job that goes while its shares wait in the queue ────────────
    {
        std::atomic<std::uint64_t> now16{0};
        const std::uint64_t life = pb::PathbJobSource::job_life_ms(1000);   // as in SR15
        pb::PathbJobSource js16(stub_make);
        js16.set_job_life(life, pb::PathbJobSource::job_ids_most(1000, 10), [&now16] { return now16.load(); });
        const pb::PathbTemplate t16 = stub_template(46);
        const auto next = [&] { (void)js16.set_template(t16, stub_network(t16, 0)); };
        next();
        HeldVerifier v16;
        JobSink s16(js16);
        c2pool::v37n::xmr::o2::StratumListenerOptions o16;
        o16.bind_host = "127.0.0.1"; o16.bind_port = 0;
        c2pool::v37n::xmr::o2::StratumListener L16(js16, v16, s16, o16);
        const auto base = Clock::now();
        L16.set_now_fn([base] { return base; });   // the budget is not refilled
        L16.set_session_binder([&js16](std::uint32_t en, const std::string&, const std::optional<std::uint32_t>&) {
            js16.bind(en, pb::PathbSession{});
        });
        if (std::string e = L16.bind(); !e.empty()) { check("SR16 bind", false, e); return 1; }
        L16.start();
        const int b = connect_to(L16.bound_port());
        send_line(b, kLogin);
        const std::string jb = job_id_of(read_line(b, 3000));
        const int a = connect_to(L16.bound_port());
        send_line(a, kLogin);
        const std::string ja = job_id_of(read_line(a, 3000));
        // one share of each in its verification, then the next one of b, with 24 of a behind it (a turn each)
        v16.allow(0);
        send_line(b, submit_line(2, jb, 1));
        bool held = comes_true([&] { return v16.hashes.load() == 1; });
        send_line(a, submit_line(2, ja, 1));
        v16.allow(1);
        held = held && comes_true([&] { return v16.hashes.load() == 2; });
        std::string many;
        for (std::uint32_t i = 0; i < 24; ++i) many += submit_line(10 + i, ja, 100 + i) + (i < 23 ? "\n" : "");   // the burst
        send_line(b, submit_line(3, jb, 2));
        send_line(a, many);
        held = held && arrived(b) && arrived(a);   // before the second verification ends
        v16.allow(2);
        held = held && comes_true([&] { return v16.hashes.load() == 3; }) && L16.stats().submits == 27;
        // the job goes at the source: four newer ids give a job each, and its time passes
        now16 = 1;
        for (std::uint32_t k = 0; k < pb::PathbJobSource::kKeptTemplates; ++k) {
            next();
            js16.bind(200 + k, pb::PathbSession{});
            strat::TemplateJob tj;
            (void)js16.get_job(200 + k, tj);
        }
        now16 = 1 + life;
        next();
        v16.allow(-1);
        const std::string first = read_line(a, 3000);
        int ok = 0;
        for (int i = 0; i < 24; ++i) ok += read_line(a, 3000).find("\"status\":\"OK\"") != std::string::npos ? 1 : 0;
        const int hashed = v16.hashes.load(), counted = s16.counted.load();
        send_line(a, submit_line(40, ja, 200));   // the same job, now that no share holds it
        const std::string late = read_line(a, 3000);
        const int hashed_late = v16.hashes.load() - hashed;
        L16.notify_new_template();
        const std::string fresh = job_id_of(read_line(a, 3000));
        send_line(a, submit_line(50, fresh, 500));
        const std::string r50 = read_line(a, 3000);
        const auto st = L16.stats();
        check("SR16 24 good shares whose job goes while they wait in the queue hold it: each is hashed, answered OK and counted; "
              "one that comes on it after them is answered \"Stale share\" without a hash; the next, on the next job, is OK, no ban",
              !ja.empty() && !jb.empty() && held && ok_to(first, 2) && ok == 24 && hashed == 27 && counted == 27 &&
                  late.find("\"id\":40,") != std::string::npos && late.find("Stale share") != std::string::npos &&
                  hashed_late == 0 && !fresh.empty() && ok_to(r50, 50) && st.submits_over_budget == 0 && st.bans == 0 &&
                  st.closed == 0,
              "ok " + std::to_string(ok) + ", hashed " + std::to_string(hashed) + ", counted " + std::to_string(counted) +
                  ", late='" + late.substr(0, 90) + "' hashed " + std::to_string(hashed_late) + ", r50='" + r50.substr(0, 60) +
                  "' over " + std::to_string(st.submits_over_budget));
        ::close(a);
        ::close(b);
        L16.stop();
    }
    // ── SR17: the work mark moves while no new template came ────────────────
    {
        std::atomic<std::uint64_t> mark17{0};
        pb::PathbJobSource js17(stub_make);
        js17.set_work_mark([&mark17] { return mark17.load(); });
        HeldVerifier v17;
        JobSink s17(js17);
        c2pool::v37n::xmr::o2::StratumListenerOptions o17;
        o17.bind_host = "127.0.0.1"; o17.bind_port = 0;
        c2pool::v37n::xmr::o2::StratumListener L17(js17, v17, s17, o17);
        L17.set_session_binder([&js17](std::uint32_t en, const std::string&, const std::optional<std::uint32_t>&) {
            js17.bind(en, pb::PathbSession{});
        });
        if (std::string e = L17.bind(); !e.empty()) { check("SR17 bind", false, e); return 1; }
        L17.start();
        // the serve loop: a template and its signal when the pass decision asks for one, then the rest
        pb::ServeWake wake17;
        std::atomic<bool> stop17{false}, hold17{false}, at17{false};
        std::atomic<int> passes17{0}, made17{0};
        std::thread loop17([&] {
            while (!stop17.load()) {
                while (hold17.load() && !stop17.load()) {   // the leg's hand on the loop, before a pass
                    at17 = true;
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
                const std::uint64_t moves = wake17.seen();
                pb::ServeDueIn in;
                in.have_state = passes17.load() != 0;
                in.held = js17.has_template();
                in.mark_moved = js17.mark_moved();
                if (pb::serve_due(in).due == pb::ServeDue::Attempt) {
                    pb::PathbTemplate t = stub_template(47);   // the same tip and height each time
                    t.mark = mark17.load();
                    (void)js17.set_template(t, stub_network(t, 0));
                    ++made17;
                    L17.notify_new_template();
                }
                ++passes17;
                (void)wake17.rest(pb::serve_rest(5000, false), moves);
            }
        });
        const bool first17 = comes_true([&] { return passes17.load() == 1; }) && made17.load() == 1;
        const int a = connect_to(L17.bound_port());
        send_line(a, kLogin);
        const std::string ra = read_line(a, 3000);
        // the move: told to the wake at once, the loop held before its pass until the login has been read
        hold17 = true;
        const int made_before = made17.load(), passes_before = passes17.load();
        ++mark17;
        const Clock::time_point rose = Clock::now();
        wake17.moved();
        const bool woken = comes_true([&] { return at17.load(); });
        const int b = connect_to(L17.bound_port());
        send_line(b, kLogin);
        const std::string none = read_line(b, 300);   // SR6's window for no line
        const bool parked = none.empty() && js17.mark_moved() && passes17.load() == passes_before;
        const Clock::time_point freed = Clock::now();
        hold17 = false;
        const std::string rb = read_line(b, 3000);
        const long waited = ms_since(freed), whole = ms_since(rose);
        const std::string pa = read_line(a, 3000);
        const int took = passes17.load() - passes_before;
        check("SR17 the work mark moves: the loop is woken, a login meanwhile is parked with no error and has its login result "
              "of the next pass's template; the miner logged in before has one job push",
              first17 && is_login_result(ra) && woken && parked && is_login_result(rb) && count_job_pushes(pa) == 1 &&
                  made17.load() == made_before + 1 && took <= 1 && !js17.mark_moved(),
              "none='" + none + "' rb='" + rb.substr(0, 60) + "' pa='" + pa.substr(0, 60) + "' passes " + std::to_string(took));
        std::printf("  SR17: the parked login had its result %ld ms after the pass was let go, %ld ms after the mark moved\n",
                    waited, whole);
        stop17 = true;
        wake17.moved();
        loop17.join();
        ::close(a);
        ::close(b);
        L17.stop();
    }
    // ── SF1: five shares of one miner on one job ──
    {
        pb::PathbJobSource jsF([](const pb::PathbTemplate& t, const pb::PathbSession&) -> std::optional<pb::PathbJob> {
            pb::PathbJob j;   // as SR10's stub
            j.body.blob.major = 16;
            j.body.blob.minor = 16;
            j.body.blob.timestamp = 1700000000ull + t.h;
            std::copy(t.p_r.begin(), t.p_r.end(), j.body.blob.prev_id.begin());
            j.body.blob.tree_root.fill(0x5a);
            j.body.blob.tx_count = 1;
            j.h = t.h;
            j.d = t.d;
            return j;
        });
        struct MeetsAll final : strat::IPowVerifier {
            bool randomx_hash(const std::uint8_t*, std::size_t, std::uint64_t,
                              const std::array<std::uint8_t, strat::HASH_SIZE>&,
                              std::array<std::uint8_t, strat::HASH_SIZE>& out, bool) override {
                out.fill(0);
                return true;
            }
            bool meets_target(const std::array<std::uint8_t, strat::HASH_SIZE>&, std::uint64_t) const override { return true; }
        } vF;
        // what reaches the sink: each share, and whether its job is still given out for own shares then
        struct Taken final : strat::IShareSink {
            explicit Taken(const pb::PathbJobSource& s) : source(s) {}
            const pb::PathbJobSource& source;
            mutable std::mutex mu;
            std::vector<strat::AcceptedShare> got;
            std::size_t issued = 0;
            void on_accepted_share(const strat::AcceptedShare& a) override {
                std::lock_guard<std::mutex> g(mu);
                got.push_back(a);
                issued += source.issued(a.template_id, a.extra_nonce).has_value() ? 1 : 0;
            }
            void submit_network_block(std::uint32_t, std::uint32_t, std::uint32_t) override {}
            // `n` shares, all counted, all on the first one's template and extra nonce, each with a nonce of its own
            bool one_job(std::size_t n) const {
                std::lock_guard<std::mutex> g(mu);
                bool ok = got.size() == n && issued == n;
                for (std::size_t i = 0; ok && i < got.size(); ++i) {
                    ok = got[i].template_id == got[0].template_id && got[i].extra_nonce == got[0].extra_nonce;
                    for (std::size_t k = 0; ok && k < i; ++k) ok = got[k].nonce != got[i].nonce;
                }
                return ok;
            }
        } sF(jsF);
        auto next_template = [&jsF, h = std::uint64_t{4000}]() mutable {
            pb::PathbTemplate t;
            t.status = pb::TemplateStatus::Ok;
            t.h = ++h;
            t.hf = 16;
            t.d = 16;
            t.p_r.fill(0x31);
            pb::JobNetwork net;
            net.seed = t.p_r;   // a job needs a seed; no difficulty: no Monero block here
            jsF.set_template(t, net);
        };
        next_template();
        c2pool::v37n::xmr::o2::StratumListenerOptions oF;   // the budgets as shipped
        oF.bind_host = lo.bind_host; oF.bind_port = 0;
        c2pool::v37n::xmr::o2::StratumListener LF(jsF, vF, sF, oF);
        LF.set_session_binder([&jsF](std::uint32_t en, const std::string&, const std::optional<std::uint32_t>&) {
            jsF.bind(en, pb::PathbSession{});
        });
        if (std::string e = LF.bind(); !e.empty()) { check("SF1 bind", false, e); return 1; }
        LF.start();
        const int fdF = connect_to(LF.bound_port());
        send_line(fdF, kLogin);
        const std::string loginF = read_line(fdF, 3000), key = "\"job_id\":\"";
        const std::size_t at = loginF.find(key);
        const std::string jobF = at == std::string::npos
                                         ? std::string()
                                         : loginF.substr(at + key.size(), loginF.find('"', at + key.size()) - at - key.size());
        // the next line that holds `what`; job pushes come between the answers
        const auto line_with = [fdF](const std::string& what) {
            const auto until = Clock::now() + std::chrono::seconds(10);
            while (Clock::now() < until) {
                const std::string l = read_line(fdF, 3000);
                if (l == "<EOF>" || l.find(what) != std::string::npos) return l;
            }
            return std::string();
        };
        const auto submit = [&](int id, int nonce) {
            char hexed[16];
            std::snprintf(hexed, sizeof hexed, "%08x", static_cast<unsigned>(nonce));
            const std::string l = R"({"id":)" + std::to_string(id) +
                                  R"(,"jsonrpc":"2.0","method":"submit","params":{"id":"1","job_id":")" + jobF +
                                  R"(","nonce":")" + hexed + R"(","result":")" + std::string(64, '0') + R"("}})" + "\n";
            (void)!::send(fdF, l.data(), l.size(), MSG_NOSIGNAL);   // a closed connection is an answer that does not come
            return line_with("\"id\":" + std::to_string(id) + ",");
        };
        const auto replaced = [&] {   // a new template, and its job at the miner
            next_template();
            LF.notify_new_template();
            return line_with("\"method\":\"job\"") != "<EOF>";
        };
        const auto answered_ok = [](const std::string& l) { return l.find("\"status\":\"OK\"") != std::string::npos; };
        bool all_ok = !jobF.empty();
        std::string wrong;
        for (int k = 0; k < 5; ++k) {
            if (k == 2) all_ok = replaced() && all_ok;   // the first of them has moved the pool's tip
            const std::string r = submit(10 + k, 1 + k);
            if (!answered_ok(r)) { all_ok = false; wrong += " " + std::to_string(k + 1) + ":'" + first_line(r) + "'"; }
        }
        const auto stF = LF.stats();
        check("SF1 five shares on one job, five nonces, the template replaced after the second: each answered OK, none a "
              "duplicate or stale, all five at the sink on that job",
              all_ok && sF.one_job(5) && stF.submits_duplicate == 0 && stF.rejected_submits == 0,
              wrong.empty() ? std::string("no wrong answer") : "wrong:" + wrong);
        const bool more = replaced() && replaced();
        const std::string r6 = submit(20, 6);
        check("SF1 a sixth on it when three templates have come since: answered OK and counted",
              more && answered_ok(r6) && sF.one_job(6), "'" + first_line(r6) + "'");
        const bool fourth = replaced();
        const std::string r7 = submit(21, 7);
        check("SF1 one more when four have: the job is gone, the share is refused and does not reach the sink",
              fourth && has_error(r7) && sF.one_job(6), "'" + first_line(r7) + "'");
        ::close(fdF);
        LF.stop();
    }
    std::printf("  timing: cold-boot first job %ld ms, resume a2 %ld ms / b %ld ms, gap-end %ld ms\n", dA, dA2, dB, dC);
    std::printf("== %s (%d/%d passed) ==\n", fails ? "FAIL" : "OK", n - fails, n);
    return fails ? 1 : 0;
}
