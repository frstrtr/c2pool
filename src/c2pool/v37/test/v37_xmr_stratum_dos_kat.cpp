// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ===========================================================================
// src/c2pool/v37/test/v37_xmr_stratum_dos_kat.cpp   (NET-DOS, stratum)
//
// The XMR stratum listener's DoS policy, over real loopback sockets with a
// stub template source and a counting stub verifier (no RandomX, no monerod).
// Clients dial from 127.0.0.x source addresses so bans by address apply.
//   SD1  the default policy values (and the default bind 127.0.0.1); the
//        submit refill and min-diff from d_at (stratum_budget_of at
//        --stratum-min-diff-shift 0)
//   SD2  minimum difficulty: "+1" is raised to the floor, a "+diff" above the
//        floor is kept, no "+diff" = the lane target, and a lane target easier
//        than the floor is not made harder
//   SD3  submit budget: the submit over the burst is dropped unverified, the
//        connection is closed and its address banned (redial refused at accept)
//   SD4  a repeated (job id, nonce) is refused unverified; three bad shares
//        (score -9) ban the connection; an accepted share never lifts the
//        score above 0
//   SD5  bounded queue: one connection's submits are queued (bound 8, the
//        rest answered busy) and verified one per pass, so another miner's
//        login is answered before that queue drains
//   SD6  login deadline (test clock): no login after 4.9 s = open, after 5.1 s
//        = closed + address banned (redial refused); a logged-in miner and an
//        address-less 127.0.0.1 client are not address-banned
//   SD7  at the defaults (test clock): one connection submitting valid shares
//        at the honest maximum 2^shift / T = 0.1/s (Poisson, fixed seed, 768
//        expected submits) is never closed or banned
//   SD8  at the defaults (test clock): 25 submits at one instant -> 24
//        accepted, the 25th dropped unverified, closed, address banned 120 s
//        (refused at +119 s, accepted at +121 s); a connection submitting at
//        2 x the refill (0.4/s) is closed within 60 submits
//   SD9  the intake stop (stop_intake): no submit is read and no connection
//        accepted after it; the submits queued before it stay queued and are
//        still verified and answered
//   SD10 the submit drain (drain_submits): it ends at its time bound and
//        leaves the rest queued; with the lane gate closed it refuses every
//        queued submit unhashed (it closes nothing)
//   SD11 the submit drain within its bound verifies every queued submit
//   SD12 the login deadline stands down at the intake stop (test clock): a
//        connection accepted before it with its login unread is neither
//        banned nor counted as a login timeout; the listener's stop closes it
//   SD13 the peer-gone close at the intake stop: a connection whose peer
//        goes (its connection reset) is closed by the listener, no ban
//   SD14 stop_intake's wait: it does not return while the loop is held in a
//        pass that began before it, and returns after the loop's next pass
// (The verification times, bounds and waits in SD9-SD14 are test inputs.)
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
#include <condition_variable>
#include <cstdio>
#include <mutex>
#include <random>
#include <string>
#include <thread>

#include "c2pool/v37/xmr/xmr_stratum_listener.hpp"

namespace strat = ::v37::xmr::stratum;
namespace o2 = ::c2pool::v37n::xmr::o2;
namespace pbs = ::c2pool::xmr::pathb::stratum;
using Clock = std::chrono::steady_clock;

namespace {

constexpr std::uint64_t kMax = 0xFFFFFFFFFFFFFFFFULL;

struct Templates final : strat::ITemplateSource {
    std::atomic<std::uint64_t> lane_target{kMax / 1000000};   // lane difficulty 1,000,000
    bool get_job(std::uint32_t extra_nonce, strat::TemplateJob& out) override {
        out.blob.assign(76, 0);
        out.blob[0] = 16;
        out.blob[70] = static_cast<std::uint8_t>(extra_nonce);
        out.template_id = 1;
        out.height = 100;
        out.mainchain_target = 0;               // no network tip: s unknown -> vardiff floor, no network blocks
        out.lane_target = lane_target.load();
        out.monero_major_version = 16;
        return true;
    }
    bool rebuild_blob(std::uint32_t, std::uint32_t en, strat::TemplateJob& out) override { return get_job(en, out); }
    std::uint32_t max_extra_nonces() const override { return 1u << 20; }
};
struct Verifier final : strat::IPowVerifier {
    std::atomic<int> hashes{0};
    std::atomic<int> sleep_ms{0};
    std::atomic<bool> good{true};
    bool randomx_hash(const std::uint8_t*, std::size_t, std::uint64_t, const std::array<std::uint8_t, strat::HASH_SIZE>&,
                      std::array<std::uint8_t, strat::HASH_SIZE>& out, bool) override {
        ++hashes;
        if (const int ms = sleep_ms.load()) std::this_thread::sleep_for(std::chrono::milliseconds(ms));
        out.fill(0);
        return true;
    }
    bool meets_target(const std::array<std::uint8_t, strat::HASH_SIZE>&, std::uint64_t) const override { return good.load(); }
};
struct Sink final : strat::IShareSink {
    std::atomic<int> shares{0};
    void on_accepted_share(const strat::AcceptedShare&) override { ++shares; }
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
// One line: "" on timeout, "<EOF>" on close.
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
    explicit Rig(o2::StratumListenerOptions o) : L(tpl, ver, sink, o) {}
    bool up() {
        if (!L.bind().empty()) return false;
        L.notify_new_template();
        return L.start();
    }
    // Connect from `src`, log in with `suffix`; the job id ("" on failure).
    std::string login(int& fd, const char* src, const std::string& suffix, std::string* reply = nullptr) {
        fd = dial_from(src, L.bound_port());
        if (fd < 0) return "";
        send_line(fd, login_req(suffix));
        const std::string r = read_line(fd, 3000);
        if (reply) *reply = r;
        return field_of(r, "job_id");
    }
};
o2::StratumListenerOptions opts() {
    o2::StratumListenerOptions o;
    o.bind_host = "127.0.0.1"; o.bind_port = 0;
    o.poll_timeout_ms = 50;
    return o;
}

} // namespace

int main() {
    int fails = 0, n = 0;
    auto check = [&](const char* name, bool ok, const std::string& detail = {}) {
        ++n; if (!ok) ++fails;
        std::printf("  [%s] %s%s%s\n", ok ? "PASS" : "FAIL", name, detail.empty() ? "" : "  -- ", detail.c_str());
        std::fflush(stdout);
    };
    std::printf("== v37_xmr_stratum_dos_kat ==\n");

    // ── SD1 defaults ────────────────────────────────────────────────────────
    {
        const o2::StratumListenerOptions d;
        namespace xc = ::c2pool::v37n::xmr;
        const std::uint64_t d_at = 1000000;
        const auto b = pbs::stratum_budget_of(d_at, pbs::kStratumMinDiffShiftDefault);
        const std::uint64_t per_t = b ? b->refill_per_t : 0;   // 2 << shift submits per T
        check("SD1 defaults: bind 127.0.0.1, min difficulty 16000 until the budget from d_at is set (min-diff d_at >> 0 = d_at, "
              "refill 2 << 0 per T at --stratum-min-diff-shift 0), 24 burst + 2 x 2^shift / T = 0.2/s submits, 24 queued, "
              "login 5 s, ban ceil(burst / rate) = 120 s, score -3/+1 ban at -9 (cap 0), 256 (job id, nonce) pairs remembered",
              d.bind_host == "127.0.0.1" && d.min_difficulty == 16000 && b && b->min_diff == d_at && per_t == 2 &&
              d.min_diff_shift == pbs::kStratumMinDiffShiftDefault && d.submit_burst == 24.0 &&
              d.submit_rate == double(per_t) / double(xc::kXmrTargetIntervalS) && d.submit_rate == 0.2 &&
              d.max_pending_submits == 24 && d.login_timeout_ms == 5000 && d.ban_seconds == 120 &&
              d.ban_seconds == static_cast<int>((24u * xc::kXmrTargetIntervalS + per_t - 1) / per_t) &&
              d.ban_seconds == static_cast<int>(std::ceil(d.submit_burst / d.submit_rate)) && d.bad_share_points == -3 &&
              d.good_share_points == 1 && d.ban_score == -9 && d.max_score == 0 && d.max_seen_submits == 256);
    }

    // ── SD2 minimum difficulty ──────────────────────────────────────────────
    {
        Rig R(opts());
        check("SD2 listener up", R.up());
        auto target_of = [&](const char* src, const std::string& suffix) {
            int fd = -1; std::string r;
            R.login(fd, src, suffix, &r);
            if (fd >= 0) ::close(fd);
            return field_of(r, "target");
        };
        const std::string t_floor = strat::StratumDialect::encode_target(kMax / 16000);
        const std::string t1 = target_of("127.0.0.20", "+1");
        const std::string t2 = target_of("127.0.0.21", "+100000");
        const std::string t3 = target_of("127.0.0.22", "");
        check("SD2 '+1' is raised to the floor (16000)", !t1.empty() && t1 == t_floor, t1 + " vs " + t_floor);
        check("SD2 '+100000' (above the floor) is kept", t2 == strat::StratumDialect::encode_target(kMax / 100000), t2);
        check("SD2 no '+diff': the lane target (1,000,000)", t3 == strat::StratumDialect::encode_target(kMax / 1000000), t3);
        R.tpl.lane_target = kMax / 1000;   // a lane easier than the floor
        const std::string t4 = target_of("127.0.0.23", "");
        const std::string t5 = target_of("127.0.0.24", "+1");
        check("SD2 a lane target easier than the floor (1000) is not made harder; '+1' then gets the lane target",
              t4 == strat::StratumDialect::encode_target(kMax / 1000) && t5 == t4, t4 + " / " + t5);
        R.L.stop();
    }

    // ── SD3 submit budget ───────────────────────────────────────────────────
    {
        auto o = opts(); o.submit_burst = 4; o.submit_rate = 0;
        Rig R(o);
        check("SD3 listener up (budget 4, no refill)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.30", "");
        int oks = 0;
        for (std::uint32_t i = 0; i < 4; ++i) {
            send_line(fd, submit_req(10 + i, jid, i + 1));
            const std::string l = read_line(fd, 3000);
            if (reply_to(l, 10 + i) && !is_error(l)) ++oks;
        }
        send_line(fd, submit_req(14, jid, 5));
        const bool closed = closed_within(fd, 3000);
        ::close(fd);
        const auto s = R.L.stats();
        check("SD3 4 submits verified + accepted; the 5th (over budget) dropped UNVERIFIED and the connection closed",
              !jid.empty() && oks == 4 && closed && R.ver.hashes.load() == 4 && s.submits_over_budget == 1 && s.bans == 1,
              "oks=" + std::to_string(oks) + " hashes=" + std::to_string(R.ver.hashes.load()) +
                  " over=" + std::to_string(s.submits_over_budget));
        const int again = dial_from("127.0.0.30", R.L.bound_port());
        const bool refused = again >= 0 && closed_within(again, 3000);
        if (again >= 0) ::close(again);
        check("SD3 the address is banned: a redial is refused at accept", refused && R.L.stats().refused_banned == 1);
        int fd2 = -1;
        check("SD3 another address still logs in", !R.login(fd2, "127.0.0.31", "").empty());
        if (fd2 >= 0) ::close(fd2);
        R.L.stop();
    }

    // ── SD4 duplicate + score ban ───────────────────────────────────────────
    {
        Rig R(opts());
        check("SD4 listener up", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.40", "");
        send_line(fd, submit_req(20, jid, 7));
        const std::string a = read_line(fd, 3000);
        send_line(fd, submit_req(21, jid, 7));
        const std::string b = read_line(fd, 3000);
        check("SD4 a repeated (job id, nonce) is refused 'Duplicate share' without a second verification",
              reply_to(a, 20) && !is_error(a) && reply_to(b, 21) && b.find("Duplicate share") != std::string::npos &&
              R.ver.hashes.load() == 1 && R.L.stats().submits_duplicate == 1,
              "a='" + a.substr(0, 60) + "' b='" + b.substr(0, 80) + "'");
        // accepted (+1, capped at 0), duplicate -3; two low-difficulty shares: -6, -9 -> banned on the third bad share
        R.ver.good = false;
        int lows = 0;
        send_line(fd, submit_req(30, jid, 100));
        if (read_line(fd, 3000).find("Low diff share") != std::string::npos) ++lows;
        const bool open_after_two_bad = !closed_within(fd, 200);
        send_line(fd, submit_req(31, jid, 101));
        if (read_line(fd, 3000).find("Low diff share") != std::string::npos) ++lows;
        const bool closed = closed_within(fd, 3000);
        ::close(fd);
        check("SD4 bad shares cost 3 points each, an accepted share lifts the score to 0 at most: open after two bad "
              "shares (-6), banned (closed) on the third (-9)",
              lows == 2 && open_after_two_bad && closed && R.L.stats().bans == 1, "lows=" + std::to_string(lows));
        const int again = dial_from("127.0.0.40", R.L.bound_port());
        const bool refused = again >= 0 && closed_within(again, 3000);
        if (again >= 0) ::close(again);
        check("SD4 the banned address is refused at accept", refused);
        R.L.stop();
    }

    // ── SD5 bounded queue, one verification per pass ────────────────────────
    {
        auto o = opts(); o.max_pending_submits = 8;
        Rig R(o);
        check("SD5 listener up (queue bound 8)", R.up());
        int fa = -1;
        const std::string jid = R.login(fa, "127.0.0.50", "");
        R.ver.sleep_ms = 100;   // 100 ms per verification
        std::string flood;
        for (std::uint32_t i = 0; i < 12; ++i) flood += submit_req(100 + i, jid, 1000 + i) + "\n";
        (void)!::write(fa, flood.data(), flood.size());
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        const auto t0 = Clock::now();
        int fb = dial_from("127.0.0.51", R.L.bound_port());
        send_line(fb, login_req(""));
        const std::string rb = read_line(fb, 3000);
        const long b_ms = static_cast<long>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count());
        const int verified_when_b_answered = R.ver.hashes.load();
        int answered = 0, busy = 0, ok = 0;
        for (int i = 0; i < 12; ++i) {
            const std::string l = read_line(fa, 3000);
            if (l.empty() || l == "<EOF>") break;
            ++answered;
            if (l.find("Busy") != std::string::npos) ++busy; else if (!is_error(l)) ++ok;
        }
        const auto s = R.L.stats();
        check("SD5 12 submits at once: 8 queued + verified, 4 answered busy (queue bound 8), none closed the connection",
              answered == 12 && busy == 4 && ok == 8 && s.submits_busy == 4 && s.pending_max == 8 && s.bans == 0,
              "answered=" + std::to_string(answered) + " busy=" + std::to_string(busy) + " ok=" + std::to_string(ok) +
                  " pending_max=" + std::to_string(s.pending_max));
        check("SD5 another miner's login is answered while the queue drains (one 100 ms verification per pass)",
              field_of(rb, "job_id").size() > 0 && verified_when_b_answered < 8 && b_ms < 600,
              "login after " + std::to_string(b_ms) + " ms with " + std::to_string(verified_when_b_answered) + "/8 verified");
        ::close(fa); ::close(fb);
        R.L.stop();
    }

    // ── SD6 login deadline (test clock) ─────────────────────────────────────
    {
        auto o = opts();
        Rig R(o);
        std::atomic<long long> off_ms{0};
        const auto base = Clock::now();
        R.L.set_now_fn([&] { return base + std::chrono::milliseconds(off_ms.load()); });
        check("SD6 listener up (test clock)", R.up());
        const int silent = dial_from("127.0.0.60", R.L.bound_port());
        const int local = dial_from("127.0.0.1", R.L.bound_port());
        int miner = -1;
        const std::string jid = R.login(miner, "127.0.0.61", "");
        off_ms = 4900;
        const bool open_at_4_9 = !closed_within(silent, 300);
        off_ms = 5100;
        const bool closed_at_5_1 = closed_within(silent, 3000);
        const bool local_closed = closed_within(local, 3000);
        const bool miner_open = !closed_within(miner, 300);
        ::close(silent); ::close(local);
        const auto s = R.L.stats();
        check("SD6 no login: open at +4.9 s, closed at +5.1 s; the logged-in miner stays open",
              silent >= 0 && open_at_4_9 && closed_at_5_1 && local_closed && miner_open && s.login_timeouts == 2 && !jid.empty(),
              "timeouts=" + std::to_string(s.login_timeouts));
        const int again = dial_from("127.0.0.60", R.L.bound_port());
        const bool refused = again >= 0 && closed_within(again, 3000);
        if (again >= 0) ::close(again);
        const int local2 = dial_from("127.0.0.1", R.L.bound_port());
        const bool local_ok = local2 >= 0 && !closed_within(local2, 300);
        if (local2 >= 0) ::close(local2);
        check("SD6 the silent address is banned (redial refused); 127.0.0.1 is not address-banned", refused && local_ok);
        ::close(miner);
        R.L.stop();
    }

    // ── SD7 honest maximum at the defaults (test clock) ─────────────────────
    {
        namespace xc = ::c2pool::v37n::xmr;
        Rig R(opts());
        std::atomic<long long> off_us{0};
        const auto base = Clock::now();
        R.L.set_now_fn([&] { return base + std::chrono::microseconds(off_us.load()); });
        check("SD7 listener up (defaults, test clock)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.70", "");
        const double two_shift = double(o2::kStratumRefillPerT) / double(pbs::kStratumRefillFactor);   // 2^shift = 1
        const double rate = two_shift / double(xc::kXmrTargetIntervalS);   // 0.1/s
        const double span = 768.0 / rate;                                  // 768 expected submits
        std::mt19937_64 rng(1932);
        std::exponential_distribution<double> gap(rate);
        double t = 0;
        std::uint32_t sent = 0, ok = 0;
        bool dropped = false;
        while (t < span) {
            t += gap(rng);
            off_us = static_cast<long long>(t * 1e6);
            const std::uint32_t id = 1000 + sent;
            send_line(fd, submit_req(id, jid, 50000 + sent));
            const std::string l = read_line(fd, 3000);
            ++sent;
            if (l.empty() || l == "<EOF>") { dropped = true; break; }
            if (reply_to(l, id) && !is_error(l)) ++ok;
        }
        const bool open = !dropped && !closed_within(fd, 200);
        ::close(fd);
        const auto s = R.L.stats();
        check("SD7 one connection at the honest maximum (2^shift / T = 0.1 valid submits/s at shift 0, Poisson, 768 expected submits) is never closed or banned",
              !jid.empty() && open && sent >= 700 && ok == sent && s.submits_over_budget == 0 && s.bans == 0 &&
                  s.refused_banned == 0,
              "sent=" + std::to_string(sent) + " ok=" + std::to_string(ok) + " over=" + std::to_string(s.submits_over_budget) +
                  " bans=" + std::to_string(s.bans) + " span=" + std::to_string(t) + " s");
        R.L.stop();
    }

    // ── SD8 abusive rates at the defaults (test clock) ──────────────────────
    {
        Rig R(opts());
        std::atomic<long long> off_us{0};
        const auto base = Clock::now();
        R.L.set_now_fn([&] { return base + std::chrono::microseconds(off_us.load()); });
        check("SD8 listener up (defaults, test clock)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.80", "");
        int oks = 0;
        for (std::uint32_t i = 0; i < 24; ++i) {
            send_line(fd, submit_req(2000 + i, jid, 70000 + i));
            const std::string l = read_line(fd, 3000);
            if (reply_to(l, 2000 + i) && !is_error(l)) ++oks;
        }
        send_line(fd, submit_req(2024, jid, 70024));
        const bool closed = closed_within(fd, 3000);
        ::close(fd);
        const auto s1 = R.L.stats();
        check("SD8 25 submits at one instant: 24 accepted, the 25th dropped unverified and the connection closed",
              !jid.empty() && oks == 24 && closed && R.ver.hashes.load() == 24 && s1.submits_over_budget == 1 && s1.bans == 1,
              "oks=" + std::to_string(oks) + " hashes=" + std::to_string(R.ver.hashes.load()) +
                  " over=" + std::to_string(s1.submits_over_budget));
        const long long ban_us = static_cast<long long>(o2::kStratumBanSeconds) * 1'000'000;
        off_us = ban_us - 1'000'000;
        const int r1 = dial_from("127.0.0.80", R.L.bound_port());
        const bool refused_in = r1 >= 0 && closed_within(r1, 3000);
        if (r1 >= 0) ::close(r1);
        off_us = ban_us + 1'000'000;
        int r3 = -1;
        const bool back_after = !R.login(r3, "127.0.0.80", "").empty() && !closed_within(r3, 200);
        if (r3 >= 0) ::close(r3);
        check("SD8 the address ban lasts ceil(burst / rate) = 120 s: refused at +119 s, accepted at +121 s",
              o2::kStratumBanSeconds == 120 && refused_in && back_after);
        int f2 = -1;
        const std::string j2 = R.login(f2, "127.0.0.81", "");
        double t = double(o2::kStratumBanSeconds) + 1.0;
        const double step = 1.0 / (2.0 * o2::kStratumSubmitRate);   // 2 x the refill: 0.4 submits/s
        std::uint32_t sent = 0;
        bool closed2 = false;
        for (std::uint32_t i = 0; i < 200; ++i) {
            t += step;
            off_us = static_cast<long long>(t * 1e6);
            send_line(f2, submit_req(3000 + i, j2, 80000 + i));
            const std::string l = read_line(f2, 3000);
            ++sent;
            if (l.empty() || l == "<EOF>") { closed2 = true; break; }
        }
        ::close(f2);
        const auto s2 = R.L.stats();
        check("SD8 a connection submitting at 2 x the refill (0.4/s) is closed for over-budget within 60 submits",
              !j2.empty() && closed2 && sent <= 60 && s2.submits_over_budget == 2 && s2.bans == 2,
              "sent=" + std::to_string(sent) + " over=" + std::to_string(s2.submits_over_budget));
        R.L.stop();
    }

    // ── SD9 the intake stop ─────────────────────────────────────────────────
    {
        Rig R(opts());
        check("SD9 listener up", R.up());
        int fa = -1;
        const std::string jid = R.login(fa, "127.0.0.60", "");
        R.ver.sleep_ms = 100;   // test input: 100 ms per verification, so the submits wait in the queue
        std::string burst;
        for (std::uint32_t i = 0; i < 4; ++i) burst += submit_req(200 + i, jid, 2000 + i) + "\n";
        (void)!::write(fa, burst.data(), burst.size());
        std::this_thread::sleep_for(std::chrono::milliseconds(30));   // test input: the burst read into the queue
        R.L.stop_intake();
        const int hashed_at_stop = R.ver.hashes.load();
        send_line(fa, submit_req(299, jid, 2099));            // after the intake stop
        const int fb = dial_from("127.0.0.61", R.L.bound_port());   // a new connection after the intake stop
        if (fb >= 0) send_line(fb, login_req(""));
        int ok = 0, late = 0;
        for (int i = 0; i < 5; ++i) {
            const std::string l = read_line(fa, 1500);
            if (l.empty() || l == "<EOF>") break;
            if (reply_to(l, 299)) ++late;
            else if (!is_error(l)) ++ok;
        }
        const std::string rb = fb >= 0 ? read_line(fb, 300) : std::string();
        check("SD9 the 4 submits queued before the intake stop stay queued: each is verified and answered after it",
              !jid.empty() && hashed_at_stop < 4 && ok == 4,
              "hashed at the stop=" + std::to_string(hashed_at_stop) + " answered ok=" + std::to_string(ok));
        check("SD9 no submit is read after the intake stop (no reply, not hashed)",
              late == 0 && R.ver.hashes.load() == 4, "hashed=" + std::to_string(R.ver.hashes.load()));
        check("SD9 no connection is accepted after the intake stop (its login gets no reply)",
              field_of(rb, "job_id").empty() && R.L.stats().connections == 1,
              "connections=" + std::to_string(R.L.stats().connections));
        if (fb >= 0) ::close(fb);
        ::close(fa);
        R.L.stop();
    }

    // ── SD10 the submit drain: its bound, and a closed lane gate ────────────
    {
        Rig R(opts());
        check("SD10 listener up", R.up());
        int fa = -1;
        const std::string jid = R.login(fa, "127.0.0.62", "");
        R.ver.sleep_ms = 100;   // test input
        std::string burst;
        for (std::uint32_t i = 0; i < 8; ++i) burst += submit_req(300 + i, jid, 3000 + i) + "\n";
        (void)!::write(fa, burst.data(), burst.size());
        std::this_thread::sleep_for(std::chrono::milliseconds(30));   // test input: the burst read into the queue
        R.L.stop_intake();
        const auto t0 = Clock::now();
        const o2::StratumListener::SubmitDrain d1 = R.L.drain_submits(std::chrono::milliseconds(250));   // test input
        const long d1_ms =
                static_cast<long>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count());
        const int hashed1 = R.ver.hashes.load();
        const long slack = 3;   // test input: the check allows up to 3 verifications (100 ms each) past the bound
        check("SD10 the drain ends at its bound (250 ms, 100 ms per verification) and leaves the rest queued",
              !jid.empty() && d1.left > 0 && d1.verified >= 1 && hashed1 < 8 && d1_ms < 250 + slack * 100,
              "verified=" + std::to_string(d1.verified) + " left=" + std::to_string(d1.left) + " in " +
                      std::to_string(d1_ms) + " ms");
        const int shares_at_close = R.sink.shares.load();
        R.L.set_lane_suspended(true);   // the loop has ended: the queued submits meet the closed gate in the drain
        const o2::StratumListener::SubmitDrain d2 = R.L.drain_submits(std::chrono::milliseconds(10000));   // test input
        int ok = 0, refused = 0;
        for (int i = 0; i < 8; ++i) {
            const std::string l = read_line(fa, 1500);
            if (l.empty() || l == "<EOF>") break;
            if (l.find("lane suspended") != std::string::npos) ++refused;
            else if (!is_error(l)) ++ok;
        }
        check("SD10 with the lane gate closed the drain refuses every queued submit before it is hashed (closes nothing)",
              d2.left == 0 && d2.verified == d1.left && R.ver.hashes.load() == hashed1 &&
                      R.sink.shares.load() == shares_at_close && refused == static_cast<int>(d1.left) && ok == hashed1,
              "refused=" + std::to_string(refused) + " ok=" + std::to_string(ok) + " hashed=" +
                      std::to_string(R.ver.hashes.load()));
        ::close(fa);
        R.L.stop();
    }

    // ── SD11 the submit drain within its bound ──────────────────────────────
    {
        Rig R(opts());
        check("SD11 listener up", R.up());
        int fa = -1;
        const std::string jid = R.login(fa, "127.0.0.63", "");
        R.ver.sleep_ms = 20;   // test input
        std::string burst;
        for (std::uint32_t i = 0; i < 6; ++i) burst += submit_req(400 + i, jid, 4000 + i) + "\n";
        (void)!::write(fa, burst.data(), burst.size());
        std::this_thread::sleep_for(std::chrono::milliseconds(30));   // test input: the burst read into the queue
        R.L.stop_intake();
        const o2::StratumListener::SubmitDrain d = R.L.drain_submits(std::chrono::milliseconds(10000));   // test input
        int ok = 0;
        for (int i = 0; i < 6; ++i) {
            const std::string l = read_line(fa, 1500);
            if (l.empty() || l == "<EOF>") break;
            if (!is_error(l)) ++ok;
        }
        check("SD11 within its bound the drain verifies every queued submit (none left) and each is answered",
              !jid.empty() && d.left == 0 && R.ver.hashes.load() == 6 && ok == 6,
              "left=" + std::to_string(d.left) + " hashed=" + std::to_string(R.ver.hashes.load()) + " ok=" +
                      std::to_string(ok));
        ::close(fa);
        R.L.stop();
    }

    // ── SD12 the login deadline stands down at the intake stop (test clock) ─
    {
        auto o = opts();
        Rig R(o);
        std::atomic<long long> off_ms{0};
        const auto base = Clock::now();
        R.L.set_now_fn([&] { return base + std::chrono::milliseconds(off_ms.load()); });
        check("SD12 listener up (test clock)", R.up());
        const int silent = dial_from("127.0.0.64", R.L.bound_port());   // no login is sent on it
        int miner = -1;
        const std::string jid = R.login(miner, "127.0.0.65", "");   // answered after the silent one is accepted
        R.L.stop_intake();
        off_ms = o.login_timeout_ms + 100;   // test input: 100 ms past the login deadline
        const bool open_past_deadline = silent >= 0 && !closed_within(silent, 300);   // test input: 300 ms
        const auto s = R.L.stats();
        check("SD12 a connection accepted before the intake stop, its login unread, is neither banned nor closed by "
              "the login deadline while the intake is stopped (no login timeout counted)",
              !jid.empty() && s.connections == 2 && open_past_deadline && s.login_timeouts == 0 && s.bans == 0,
              "connections=" + std::to_string(s.connections) + " timeouts=" + std::to_string(s.login_timeouts) +
                  " bans=" + std::to_string(s.bans));
        R.L.stop();
        const bool closed_by_stop = silent >= 0 && closed_within(silent, 3000);   // test input: 3000 ms
        const auto s2 = R.L.stats();
        check("SD12 the listener's own stop closes it (no ban, no login timeout)",
              closed_by_stop && s2.login_timeouts == 0 && s2.bans == 0);
        if (silent >= 0) ::close(silent);
        if (miner >= 0) ::close(miner);
    }

    // ── SD13 the peer-gone close at the intake stop ─────────────────────────
    {
        Rig R(opts());
        check("SD13 listener up", R.up());
        int fa = -1;
        const std::string jid = R.login(fa, "127.0.0.66", "");
        R.L.stop_intake();
        if (fa >= 0) {   // the peer goes: its connection is reset
            linger lg{};
            lg.l_onoff = 1;    // test input: linger on with a zero time, so the close resets the connection
            lg.l_linger = 0;
            (void)::setsockopt(fa, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
            ::close(fa);
        }
        bool closed = false;
        for (int i = 0; i < 300 && !closed; ++i) {   // test input: up to 300 waits of 10 ms
            closed = R.L.stats().closed == 1;
            if (!closed) std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        bool peer_gone = false;
        for (const std::string& l : R.L.drain_log())
            if (l.find("peer gone (intake stopped)") != std::string::npos) peer_gone = true;
        const auto s = R.L.stats();
        check("SD13 a connection whose peer goes after the intake stop is closed by the listener as peer gone (no ban)",
              !jid.empty() && closed && peer_gone && s.active == 0 && s.bans == 0,
              "closed=" + std::to_string(s.closed) + " active=" + std::to_string(s.active) + " bans=" +
                  std::to_string(s.bans));
        R.L.stop();
    }

    // ── SD14 stop_intake waits for the loop's pass that sees it ─────────────
    {
        std::mutex hm;
        std::condition_variable hcv;
        bool hold = false, held = false;   // guarded by hm
        Rig R(opts());
        R.L.set_template_hook([&](const strat::TemplateJob&) {   // while armed, holds the loop inside its pass
            std::unique_lock<std::mutex> lk(hm);
            if (!hold) return;
            held = true;
            hcv.notify_all();
            hcv.wait(lk, [&] { return !hold; });
        });
        check("SD14 listener up", R.up());
        {
            std::lock_guard<std::mutex> lk(hm);
            hold = true;
        }
        R.L.notify_new_template();   // the next pass runs the hook and is held in it
        bool was_held = false;
        {
            std::unique_lock<std::mutex> lk(hm);
            was_held = hcv.wait_for(lk, std::chrono::milliseconds(3000), [&] { return held; });   // test input: 3000 ms
        }
        std::atomic<bool> returned{false};
        std::thread t([&] {
            R.L.stop_intake();
            returned = true;
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(200));   // test input: the loop held 200 ms
        const bool waited = !returned.load();
        {
            std::lock_guard<std::mutex> lk(hm);
            hold = false;
        }
        hcv.notify_all();
        bool done = false;
        for (int i = 0; i < 300 && !done; ++i) {   // test input: up to 300 waits of 10 ms
            done = returned.load();
            if (!done) std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        if (!done) R.L.request_stop();   // the loop's end releases a stop_intake still waiting
        t.join();
        check("SD14 stop_intake does not return while the loop is held in a pass that began before it, and returns "
              "once the loop's next pass has seen it",
              was_held && waited && done && R.L.intake_stopped(),
              std::string("held=") + (was_held ? "1" : "0") + " waited=" + (waited ? "1" : "0") + " returned=" +
                  (done ? "1" : "0"));
        R.L.stop();
    }

    std::printf("== v37_xmr_stratum_dos_kat: %s (%d/%d passed) ==\n", fails ? "FAIL" : "OK", n - fails, n);
    return fails ? 1 : 0;
}
