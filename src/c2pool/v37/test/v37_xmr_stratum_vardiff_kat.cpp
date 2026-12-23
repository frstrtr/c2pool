// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ===========================================================================
// src/c2pool/v37/test/v37_xmr_stratum_vardiff_kat.cpp   (NET-DOS, stratum vardiff)
//
// The XMR stratum listener's per-connection submit-rate budget tracking the
// lane window from the tip, over real loopback sockets with a stub template
// source (configurable lane / Monero targets) and a counting stub verifier
// (no RandomX, no monerod). Clients dial from 127.0.0.x source addresses.
//   VD1  the budget values follow the stratum budget from d_at
//        (stratum_budget_of at --stratum-min-diff-shift 0) and the lane
//        constants: upper-bound refill 2 x S_t = 2 x 2^shift x n* /
//        (COVERAGE x 120), the floor 2 x 2^shift / T; vardiff off by default
//        (VD2-VD4 and VD6 turn it on)
//   VD2  s = 100 % (lane difficulty / Monero network difficulty at the tip):
//        the refill is the upper-bound 2 x S_t; a connection at the payout-floor
//        rate S_t (3 full-difficulty shares per lane window, 192 expected
//        submits) is never throttled; a connection whose submits prove nothing,
//        far above the budget, is closed and banned
//   VD3  s = 50 %: the refill halves with the window; the floor-rate connection
//        is still never throttled, one of submits that prove nothing far above
//        the budget is closed
//   VD4  s unknown (no Monero tip): the refill falls back to the honest-safe
//        floor; the SD7/SD8 behaviour holds (2^shift / T submits/s never
//        closed, 2 x the floor of submits that prove nothing closed within 60)
//   VD5  default options: a connection submitting at the pool's own rate at
//        the served job target is never closed: (a) job target = the lane
//        target, s = 1 %, one connection at 1 / (2 T) submits/s; (b) job
//        target = 2^shift x the lane target, s = 100 %, one connection at
//        2^shift / T submits/s
//   VD6  vardiff on, s = 400 %: the refill is clamped at 2 x S_t = 0.025/s
// Nonzero exit on any failure.
// ===========================================================================
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <random>
#include <string>
#include <thread>

#include "c2pool/v37/xmr/xmr_stratum_listener.hpp"

namespace strat = ::v37::xmr::stratum;
namespace o2 = ::c2pool::v37n::xmr::o2;
namespace xc = ::c2pool::v37n::xmr;
namespace pbs = ::c2pool::xmr::pathb::stratum;
using Clock = std::chrono::steady_clock;

namespace {

constexpr std::uint64_t kMax = 0xFFFFFFFFFFFFFFFFULL;

// Budget values from the stratum budget at the default shift and the lane
// constants (never a literal).
const double kRefillPerT = double(pbs::stratum_budget_of(1, pbs::kStratumMinDiffShiftDefault)->refill_per_t);   // 2 << 0 = 2
const double kTwoS      = kRefillPerT / double(pbs::kStratumRefillFactor);       // 2^shift = 1
const double kNStar     = double(xc::kXmrVardiffSharesPerWindow);                // n* = 3
const double kStMax     = kTwoS * kNStar / double(xc::kXmrWindowCoverage * xc::kXmrMoneroBlockIntervalS);  // 0.0125/s
const double kBudgetMax = 2.0 * kStMax;                                          // 0.025/s (s = 100 %)
const double kFloorRate = kRefillPerT / double(xc::kXmrTargetIntervalS);         // 0.2/s
const double kWindowS   = double(xc::kXmrWindowCoverage * xc::kXmrMoneroBlockIntervalS);                   // t_W at s=100 %, 240 s

// A template source whose lane / Monero targets are set to realise a chosen
// pool share s of Monero hashrate: s = 120 x mainchain_target / (T x lane_target),
// so lane_target = 120 x mainchain_target / (T x s). mainchain_target = 0 means
// no Monero tip (s unknown).
struct Templates final : strat::ITemplateSource {
    std::atomic<std::uint64_t> lane_target{kMax / 1000000};
    std::atomic<std::uint64_t> mainchain_target{0};
    void set_share(double s, double served_scale = 1.0) {
        const std::uint64_t mct = 1000000;                              // an arbitrary Monero target
        mainchain_target.store(mct);
        lane_target.store(static_cast<std::uint64_t>(
            served_scale * 120.0 * double(mct) / (double(xc::kXmrTargetIntervalS) * s) + 0.5));
    }
    void set_unknown() { mainchain_target.store(0); lane_target.store(kMax / 1000000); }
    bool get_job(std::uint32_t extra_nonce, strat::TemplateJob& out) override {
        out.blob.assign(76, 0);
        out.blob[0] = 16;
        out.blob[70] = static_cast<std::uint8_t>(extra_nonce);
        out.template_id = 1;
        out.height = 100;
        out.mainchain_target = mainchain_target.load();
        out.lane_target = lane_target.load();
        out.monero_major_version = 16;
        return true;
    }
    bool rebuild_blob(std::uint32_t, std::uint32_t en, strat::TemplateJob& out) override { return get_job(en, out); }
    std::uint32_t max_extra_nonces() const override { return 1u << 20; }
};
struct Verifier final : strat::IPowVerifier {
    bool randomx_hash(const std::uint8_t*, std::size_t, std::uint64_t, const std::array<std::uint8_t, strat::HASH_SIZE>&,
                      std::array<std::uint8_t, strat::HASH_SIZE>& out, bool) override { out.fill(0); return true; }
    bool meets_target(const std::array<std::uint8_t, strat::HASH_SIZE>&, std::uint64_t) const override { return true; }
};
struct Sink final : strat::IShareSink {
    void on_accepted_share(const strat::AcceptedShare&) override {}
    void submit_network_block(std::uint32_t, std::uint32_t, std::uint32_t) override {}
};

int dial_from(const char* src, std::uint16_t port) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    sockaddr_in s{}; s.sin_family = AF_INET; s.sin_port = 0;
    ::inet_pton(AF_INET, src, &s.sin_addr);
    if (::bind(fd, reinterpret_cast<sockaddr*>(&s), sizeof s) != 0) { ::close(fd); return -1; }
    sockaddr_in d{}; d.sin_family = AF_INET; d.sin_port = htons(port); d.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&d), sizeof d) != 0) { ::close(fd); return -1; }
    return fd;
}
void send_line(int fd, const std::string& s) { const std::string l = s + "\n"; (void)!::write(fd, l.data(), l.size()); }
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
bool closed_within(int fd, int ms) {
    const auto until = Clock::now() + std::chrono::milliseconds(ms);
    while (Clock::now() < until) {
        const int left = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(until - Clock::now()).count());
        if (read_line(fd, left > 0 ? left : 1) == "<EOF>") return true;
    }
    return false;
}
std::string login_req(const std::string& suffix) {
    return R"({"id":1,"jsonrpc":"2.0","method":"login","params":{"login":"4TESTADDRESS)" + suffix +
           R"(.w1","pass":"x","agent":"XMRig/6.22.2"}})";
}
std::string field_of(const std::string& line, const std::string& name) {
    const std::string k = "\"" + name + "\":\"";
    const std::size_t p = line.find(k);
    if (p == std::string::npos) return "";
    const std::size_t b = p + k.size(), e = line.find('"', b);
    return e == std::string::npos ? "" : line.substr(b, e - b);
}
// A job id that no session was given: a submit on it is answered with no hash and proves nothing.
const std::string kNoJob = "7fffffff";
std::string submit_req(std::uint32_t id, const std::string& jid, std::uint32_t nonce) {
    char n[16];
    std::snprintf(n, sizeof n, "%08x", nonce);
    return R"({"id":)" + std::to_string(id) + R"(,"jsonrpc":"2.0","method":"submit","params":{"id":"1","job_id":")" + jid +
           R"(","nonce":")" + n + R"(","result":")" + std::string(64, '0') + R"("}})";
}
bool reply_to(const std::string& line, std::uint32_t id) { return line.find("\"id\":" + std::to_string(id) + ",") != std::string::npos; }
bool is_error(const std::string& line) { return line.find("\"error\":{") != std::string::npos; }

struct Rig {
    Templates tpl; Verifier ver; Sink sink;
    o2::StratumListener L;
    std::atomic<long long> off_us{0};
    Clock::time_point base;
    explicit Rig(o2::StratumListenerOptions o) : L(tpl, ver, sink, o) {
        base = Clock::now();
        L.set_now_fn([this] { return base + std::chrono::microseconds(off_us.load()); });
    }
    bool up() {
        if (!L.bind().empty()) return false;
        L.notify_new_template();
        return L.start();
    }
    std::string login(int& fd, const char* src) {
        fd = dial_from(src, L.bound_port());
        if (fd < 0) return "";
        send_line(fd, login_req(""));
        return field_of(read_line(fd, 3000), "job_id");
    }
};
o2::StratumListenerOptions opts() {
    o2::StratumListenerOptions o;
    o.bind_host = "127.0.0.1"; o.bind_port = 0;
    o.poll_timeout_ms = 50;
    return o;
}
o2::StratumListenerOptions opts_vardiff() {
    o2::StratumListenerOptions o = opts();
    o.submit_vardiff = true;
    return o;
}
// One connection from `src` submitting at `rate` submits/s (exponential gaps,
// seeded) from test time `t0` for `secs` seconds. True when it stayed open
// and every submit got a non-error reply.
bool run_conn(Rig& R, const char* src, double rate, double t0, double secs, std::uint64_t seed,
              std::uint32_t& sent, std::uint32_t& ok) {
    int fd = -1;
    const std::string jid = R.login(fd, src);
    if (jid.empty()) { if (fd >= 0) ::close(fd); return false; }
    std::mt19937_64 rng(seed);
    std::exponential_distribution<double> gap(rate);
    double t = t0;
    sent = 0; ok = 0;
    bool dropped = false;
    while (t < t0 + secs) {
        t += gap(rng);
        R.off_us = static_cast<long long>(t * 1e6);
        const std::uint32_t id = 1000 + sent;
        send_line(fd, submit_req(id, jid, 50000 + sent));
        const std::string l = read_line(fd, 3000);
        ++sent;
        if (l.empty() || l == "<EOF>") { dropped = true; break; }
        if (reply_to(l, id) && !is_error(l)) ++ok;
    }
    const bool open = !dropped && !closed_within(fd, 200);
    ::close(fd);
    return open && ok == sent;
}
bool near(double a, double b) { return std::fabs(a - b) <= 1e-6 * (1.0 + std::fabs(b)); }

} // namespace

int main() {
    int fails = 0, n = 0;
    auto check = [&](const char* name, bool ok, const std::string& detail = {}) {
        ++n; if (!ok) ++fails;
        std::printf("  [%s] %s%s%s\n", ok ? "PASS" : "FAIL", name, detail.empty() ? "" : "  -- ", detail.c_str());
        std::fflush(stdout);
    };
    std::printf("== v37_xmr_stratum_vardiff_kat ==\n");

    // ── VD1 budget values follow the lane constants ─────────────────────────
    {
        check("VD1 upper bound 2 x S_t = 2 x 2^shift x n* / (COVERAGE x 120) = 0.025/s; floor 2 x 2^shift / T = 0.2/s (shift 0)",
              near(kTwoS, 1.0) && near(kStMax, 0.0125) && near(kBudgetMax, 0.025) && near(kFloorRate, 0.2) && near(kWindowS, 240.0),
              "St_max=" + std::to_string(kStMax) + " budget_max=" + std::to_string(kBudgetMax) +
                  " floor=" + std::to_string(kFloorRate) + " t_W=" + std::to_string(kWindowS));
        const o2::StratumListenerOptions d;
        check("VD1 default: vardiff off, n* = kXmrVardiffSharesPerWindow, shift 0, submit_rate = 0.2/s",
              !d.submit_vardiff && d.vardiff_shares_per_window == xc::kXmrVardiffSharesPerWindow &&
                  d.min_diff_shift == pbs::kStratumMinDiffShiftDefault && near(d.submit_rate, kFloorRate),
              "vardiff=" + std::to_string(d.submit_vardiff) + " n*=" + std::to_string(d.vardiff_shares_per_window));
    }

    // ── VD2 s = 100 %: upper-bound budget, floor miner never throttled ──────
    {
        Rig R(opts_vardiff());
        R.tpl.set_share(1.0);
        check("VD2 listener up (s = 100 %, test clock)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.70");
        const double rate = R.L.submit_rate_effective();
        check("VD2 the budget tracked the window to the upper bound 2 x S_t = 0.025/s",
              !jid.empty() && near(rate, kBudgetMax), "effective=" + std::to_string(rate));
        // the payout-floor connection: submit floor-shares at S_t, 192 expected submits
        std::mt19937_64 rng(1932);
        std::exponential_distribution<double> gap(kStMax);   // S_t = 0.0125/s
        double t = 0;
        std::uint32_t sent = 0, ok = 0;
        bool dropped = false;
        while (t < 192.0 / kStMax) {
            t += gap(rng);
            R.off_us = static_cast<long long>(t * 1e6);
            const std::uint32_t id = 1000 + sent;
            send_line(fd, submit_req(id, jid, 50000 + sent));
            const std::string l = read_line(fd, 3000);
            ++sent;
            if (l.empty() || l == "<EOF>") { dropped = true; break; }
            if (reply_to(l, id) && !is_error(l)) ++ok;
        }
        const bool open = !dropped && !closed_within(fd, 200);
        ::close(fd);
        auto s = R.L.stats();
        check("VD2 the payout-floor connection (S_t = 0.0125 floor-shares/s, 3 full-difficulty shares per window, 192 expected submits) is never throttled",
              open && ok == sent && sent >= 150 && s.submits_over_budget == 0 && s.bans == 0,
              "sent=" + std::to_string(sent) + " ok=" + std::to_string(ok) +
                  " full-shares~" + std::to_string(double(sent) / kTwoS) + " over=" + std::to_string(s.submits_over_budget));
        // a connection far above the budget is still closed + banned
        int f2 = -1;
        const std::string j2 = R.login(f2, "127.0.0.71");
        const double step = 1.0 / (2.0 * kBudgetMax);   // 2 x the refill: 0.05 submits/s
        double u = t;
        std::uint32_t sent2 = 0; bool closed2 = false;
        for (std::uint32_t i = 0; i < 200; ++i) {
            u += step;
            R.off_us = static_cast<long long>(u * 1e6);
            send_line(f2, submit_req(3000 + i, kNoJob, 80000 + i));
            const std::string l = read_line(f2, 3000);
            ++sent2;
            if (l.empty() || l == "<EOF>") { closed2 = true; break; }
        }
        ::close(f2);
        auto s2 = R.L.stats();
        check("VD2 a connection whose submits prove nothing, at 2 x the budget (0.05/s), is closed for over-budget within 60 of them",
              !j2.empty() && closed2 && sent2 <= 60 && s2.submits_over_budget == 1 && s2.bans == 1,
              "sent=" + std::to_string(sent2) + " over=" + std::to_string(s2.submits_over_budget));
        R.L.stop();
    }

    // ── VD3 s = 50 %: the budget halves with the window ─────────────────────
    {
        Rig R(opts_vardiff());
        R.tpl.set_share(0.5);
        check("VD3 listener up (s = 50 %, test clock)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.80");
        const double rate = R.L.submit_rate_effective();
        const double St_half = kStMax * 0.5;        // 0.00625/s
        const double budget_half = 2.0 * St_half;   // 0.0125/s
        check("VD3 the budget halved with s: refill = 2 x S_t = 0.0125/s",
              !jid.empty() && near(rate, budget_half), "effective=" + std::to_string(rate));
        std::mt19937_64 rng(733);
        std::exponential_distribution<double> gap(St_half);   // floor rate at s = 50 %
        double t = 0;
        std::uint32_t sent = 0, ok = 0; bool dropped = false;
        while (t < 192.0 / St_half) {         // 192 expected submits (t_W doubles at s = 50 %)
            t += gap(rng);
            R.off_us = static_cast<long long>(t * 1e6);
            const std::uint32_t id = 1000 + sent;
            send_line(fd, submit_req(id, jid, 50000 + sent));
            const std::string l = read_line(fd, 3000);
            ++sent;
            if (l.empty() || l == "<EOF>") { dropped = true; break; }
            if (reply_to(l, id) && !is_error(l)) ++ok;
        }
        const bool open = !dropped && !closed_within(fd, 200);
        ::close(fd);
        auto s = R.L.stats();
        check("VD3 the payout-floor connection at s = 50 % (S_t = 0.00625/s, 192 expected submits) is never throttled",
              open && ok == sent && sent >= 150 && s.submits_over_budget == 0 && s.bans == 0,
              "sent=" + std::to_string(sent) + " over=" + std::to_string(s.submits_over_budget));
        int f2 = -1;
        const std::string j2 = R.login(f2, "127.0.0.81");
        const double step = 1.0 / (2.0 * budget_half);   // 0.025/s = 2 x the s=50 % budget
        double u = t;
        std::uint32_t sent2 = 0; bool closed2 = false;
        for (std::uint32_t i = 0; i < 200; ++i) {
            u += step;
            R.off_us = static_cast<long long>(u * 1e6);
            send_line(f2, submit_req(3000 + i, kNoJob, 80000 + i));
            const std::string l = read_line(f2, 3000);
            ++sent2;
            if (l.empty() || l == "<EOF>") { closed2 = true; break; }
        }
        ::close(f2);
        check("VD3 a connection whose submits prove nothing, at 2 x the s = 50 % budget (0.025/s), is closed within 60 of them",
              !j2.empty() && closed2 && sent2 <= 60, "sent=" + std::to_string(sent2));
        R.L.stop();
    }

    // ── VD4 s unknown: fall back to the honest-safe floor (SD7/SD8) ─────────
    {
        Rig R(opts_vardiff());
        R.tpl.set_unknown();   // no Monero tip
        check("VD4 listener up (s unknown, test clock)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.90");
        const double rate = R.L.submit_rate_effective();
        check("VD4 s unknown: the refill falls back to the honest-safe floor 0.2/s",
              !jid.empty() && near(rate, kFloorRate), "effective=" + std::to_string(rate));
        // SD7 behaviour: 2^shift / T = 0.1/s never closed, 768 expected submits
        const double honest = kTwoS / double(xc::kXmrTargetIntervalS);   // 0.1/s
        std::mt19937_64 rng(1932);
        std::exponential_distribution<double> gap(honest);
        double t = 0;
        std::uint32_t sent = 0, ok = 0; bool dropped = false;
        while (t < 768.0 / honest) {
            t += gap(rng);
            R.off_us = static_cast<long long>(t * 1e6);
            const std::uint32_t id = 1000 + sent;
            send_line(fd, submit_req(id, jid, 50000 + sent));
            const std::string l = read_line(fd, 3000);
            ++sent;
            if (l.empty() || l == "<EOF>") { dropped = true; break; }
            if (reply_to(l, id) && !is_error(l)) ++ok;
        }
        const bool open = !dropped && !closed_within(fd, 200);
        ::close(fd);
        auto s = R.L.stats();
        check("VD4 at the floor, 2^shift / T = 0.1 submits/s for 768 expected submits is never closed (SD7)",
              open && ok == sent && sent >= 700 && s.submits_over_budget == 0 && s.bans == 0,
              "sent=" + std::to_string(sent) + " over=" + std::to_string(s.submits_over_budget));
        int f2 = -1;
        const std::string j2 = R.login(f2, "127.0.0.91");
        const double step = 1.0 / (2.0 * kFloorRate);   // 0.4/s = 2 x the floor
        double u = t;
        std::uint32_t sent2 = 0; bool closed2 = false;
        for (std::uint32_t i = 0; i < 200; ++i) {
            u += step;
            R.off_us = static_cast<long long>(u * 1e6);
            send_line(f2, submit_req(3000 + i, kNoJob, 80000 + i));
            const std::string l = read_line(f2, 3000);
            ++sent2;
            if (l.empty() || l == "<EOF>") { closed2 = true; break; }
        }
        ::close(f2);
        check("VD4 at the floor, 2 x the floor (0.4/s) of submits that prove nothing is closed within 60 of them (SD8)",
              !j2.empty() && closed2 && sent2 <= 60, "sent=" + std::to_string(sent2));
        R.L.stop();
    }

    // ── VD5 default options: a connection at the pool's own rate is never closed
    {
        // (a) job target = the lane target, s = 1 %: one connection at 1 / (2 T)
        Rig R(opts());
        R.tpl.set_share(0.01);
        check("VD5a listener up (s = 1 %, default options)", R.up());
        const double rate = 1.0 / (2.0 * double(xc::kXmrTargetIntervalS));   // 0.05/s
        std::uint32_t sent = 0, ok = 0;
        const bool open = run_conn(R, "127.0.0.100", rate, 0.0, 3000.0, 1940, sent, ok);
        auto s = R.L.stats();
        check("VD5a s = 1 %, job target = the lane target: 1 / (2 T) submits/s for 3,000 s is never closed",
              open && sent >= 100 && s.submits_over_budget == 0 && s.bans == 0,
              "sent=" + std::to_string(sent) + " ok=" + std::to_string(ok) +
                  " over=" + std::to_string(s.submits_over_budget) + " effective=" + std::to_string(R.L.submit_rate_effective()));
        R.L.stop();
    }
    {
        // (b) job target = 2^shift x the lane target, s = 100 %: one connection at 2^shift / T
        Rig R(opts());
        R.tpl.set_share(1.0, kTwoS);
        check("VD5b listener up (s = 100 %, job target 2^shift x the lane target, default options)", R.up());
        const double rate = kTwoS / double(xc::kXmrTargetIntervalS);   // 0.1/s
        std::uint32_t sent = 0, ok = 0;
        const bool open = run_conn(R, "127.0.0.101", rate, 0.0, 384.0 / rate, 1945, sent, ok);   // 384 expected submits
        auto s = R.L.stats();
        check("VD5b s = 100 %, job target 2^shift x the lane target: 2^shift / T submits/s for 384 expected submits is never closed",
              open && sent >= 300 && s.submits_over_budget == 0 && s.bans == 0,
              "sent=" + std::to_string(sent) + " ok=" + std::to_string(ok) +
                  " over=" + std::to_string(s.submits_over_budget) + " effective=" + std::to_string(R.L.submit_rate_effective()));
        R.L.stop();
    }

    // ── VD6 vardiff on, s above 100 %: the refill is clamped at 2 x S_t ──────
    {
        Rig R(opts_vardiff());
        R.tpl.set_share(4.0);
        check("VD6 listener up (s = 400 %, vardiff on)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.102");
        const double rate = R.L.submit_rate_effective();
        check("VD6 s = 400 %: the refill is clamped at 2 x S_t = 0.025/s",
              !jid.empty() && near(rate, kBudgetMax), "effective=" + std::to_string(rate));
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    std::printf("== v37_xmr_stratum_vardiff_kat: %s (%d/%d passed) ==\n", fails ? "FAIL" : "OK", n - fails, n);
    return fails ? 1 : 0;
}
