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
//   SD3  submit budget: shares that prove their work take nothing of it; of
//        submits that prove nothing the one over the burst is dropped, the
//        connection closed and its address banned (redial refused at accept)
//   SD4  a repeated (job id, nonce) is refused unverified; three bad shares
//        (score -9) ban the connection; an accepted share never lifts the
//        score above 0
//   SD5  bounded queue: one connection's submits are queued (bound 8, the four
//        oldest over it answered busy) and verified one per pass, the newest
//        first, so another miner's login is answered before that queue drains
//   SD6  login deadline (test clock): no login after 4.9 s = open, after 5.1 s
//        = closed + address banned (redial refused); a logged-in miner and an
//        address-less 127.0.0.1 client are not address-banned
//   SD7  at the defaults (test clock): one connection submitting valid shares
//        at the honest maximum 2^shift / T = 0.1/s (Poisson, fixed seed, 768
//        expected submits) is never closed or banned
//   SD8  at the defaults (test clock): 25 submits that prove nothing at one
//        instant -> 24 answered, the 25th dropped, closed, address banned 120 s
//        (refused at +119 s, accepted at +121 s); a connection sending such
//        submits at 2 x the refill (0.4/s) is closed within 60 of them
//   SD9  the intake stop (stop_intake): the miner's connection is closed, no
//        submit is read and no connection accepted after it; the submits
//        queued before it stay queued and are still verified, with no reply
//   SD10 the submit drain (drain_submits): it ends at its time bound and
//        leaves the rest queued; with the lane gate closed it goes on
//        verifying them
//   SD11 the submit drain within its bound verifies every queued submit
//   SD12 a connection whose login is unread at the intake stop is closed by
//        it: not banned, not counted as a login timeout (test clock)
//   SD13 a peer that goes after the intake stop finds its connection closed
//        already: one close counted, named as the stop's
//   SD14 stop_intake's wait: it does not return while the loop is held in a
//        pass that began before it, and returns after the pass that closes
//        the sockets
//   SD15 the loop held in a verification: the miner sees its socket closed
//        before the first queued submit is verified, and a new connection is
//        refused; a submit sent before the stop and not read yet is taken by
//        the last read, a login, a keepalive and a repeated submit in it are
//        not served; no template is read after the stop; a Monero block of a
//        closed connection still goes to the sink
//   SD16 the last read's bounds: the submit budget, the queue bound, the
//        inbound cap; what is over them is left out: no ban, the queue stays
//   SD17 low-difficulty and malformed submits after the close: no ban, and
//        the submits behind them are still verified
//   SD18 a peer gone before the close (the reply cannot be sent): its queued
//        submits are still verified
//   SD19 the lane gate closed after the intake stop, and before its last
//        read: every submit not verified yet is verified all the same
//   SD20 stop_intake with no running loop closes the sockets itself
//   SD21 a connection that ends without a stop (its peer goes, a reply cannot
//        be sent, a line is refused, the budget's ban): the submits read with
//        the end and the queued ones are verified, with no reply and no ban
//        for them
//   SD22 an open connection's submit is verified before those of closed ones
//   SD23 a closed connection's place is free at once while its submits wait;
//        the total of the waiting ones is bounded: over it a connection's oldest
//        go
//   SD24 the lane gate's suspend edge: every session is closed before a second
//        submit is verified; the queued submits and those its socket holds are
//        verified after the close, a Monero block among them reaches the sink;
//        no job is pushed and a login parks
//   SD25 a share answered OK that does not count: one log line each. With
//        tell_not_counted off the miner gets not one byte more; on, it gets
//        one line per reason until a share counts again, after the reply, no
//        verdict or score is touched, the session lives, and nothing is sent
//        for a connection that is closed
//   SD26 the loop has ended (reopen): the connection is closed and the port is
//        open again before any queued submit is verified; the new loop verifies
//        the queued submit and the one the socket held, and serves; a port that
//        is taken is named and tried again, the queued submits verified within
//        the time that the caller gives
//   SD27 the tries to open the port again go by time (PortReopener): many
//        passes in one interval make one try; one line for the end, one per
//        new reason, one when it listens again; a listener that was never
//        started is left alone
//   SD28 the last look at a connection that ends: the submits its socket holds
//        at a ban are verified without it; a submit that does not parse is not
//        kept, one with a long job id is and counts
//   SD29 a proven share gives its token back: 300 at 10 x the refill are all
//        verified, no ban; three bad ones in a row behind them still ban; three
//        good shares and a weak one, again and again: the weak ones are hashed
//        up to the budget, and no further
//   SD30 a proven share on a job that was taken back is stale and gives its
//        token back; one on a job whose template is gone gives none
//   SD31 a share this node could not hash gives its token back, and is no
//        repeated one when it comes again
//   SD32 a finished work gives one token back: 20 of 300 proven shares, sent
//        again, are refused as repeated, whichever they are; once their job has left the
//        session's ring the pairs are forgotten and a share stale, the session
//        lives
//   SD33 at --stratum-min-diff-shift 3 a token comes back at the job's own
//        target, an eighth of the lane's difficulty; a hash that misses it
//        gives none
//   SD34 a full queue at the defaults: of 30 shares at once the six oldest are
//        answered busy, the others verified, the newest first; no ban; one that
//        went unverified may come again
//   SD35 a submit that claims a Monero block goes before the others of its
//        connection and is displaced last; the claim is believed by nobody
//   SD36 ... and its connection goes before the others, once a turn; the closed
//        connections go so once a turn all together
//   SD37 a connection displaces at most submit_burst submits without a verdict,
//        then it is read no further until the next one: no ban, no close, every
//        submit answered in the end; "Couldn't check PoW" is a verdict; what is
//        over the inbound cap waits in the socket
//   SD38 a repeated submit displaces nobody
//   SD39 the last read of a connection that ends with its queue full: the
//        newest submits stay and the one that claims a Monero block; nobody is
//        told
//   SD40 a miner that closes its connection at "Busy" loses nothing that is
//        queued, and its address is not banned
//   SD41 connections closed because every place is taken: all counted, a log
//        line at most once a status period; the status block's door line
//   SD42 a claimed Monero block among the lines that a connection leaves past
//        its bounds when it ends: it has a place of its own, one for a
//        connection, and is verified first; every queued submit is verified as
//        without it, the other lines stay unchecked
//   SD43 ... and one that comes with the budget spent and nothing queued: the
//        very line that bans the connection, and one behind that line
//   SD44 ... and one on a connection that ends while the submits of closed
//        connections fill their total: it stays over it, at most max_clients
//        such ones; the submits that claim nothing go
//   SD45 the queue handed over at the ordered stop (take_over): every submit
//        that nobody has hashed is named once, by its job, nonce and number,
//        and stays queued; then the ones that claim a Monero block are hashed
//        (drain_claims); one that the node cannot hash is named again, and so
//        is one with proven work whose job was taken back meanwhile ("Stale
//        share"); the most that can be queued
//   SD46 a queued submit holds its job: four newer jobs later, when neither
//        the session nor the template source keeps it for anybody else, it is
//        verified and accepted, and so with its connection closed; a submit
//        that is displaced lets its job go
//   SD47 ... and what the ordered stop takes over holds its job until the
//        caller lets it go, past the listener's stop
//   SD48 shares that this node cannot hash, by a "no" and by an exception: they
//        wait, nothing is replied, their tokens are back; one try each
//        hash_retry_ms (test clock), the job's seed asked for before it; sent
//        again meanwhile one is answered "Couldn't check PoW" with no points
//        and no token taken; once a hash is made they are all accepted, each
//        answered once. And sent again when its job has left the session's
//        ring, with the queue full: known all the same, it displaces nobody
//   SD49 one try each pause for all connections together, in turns, and no new
//        share that fails puts it off; a hash made ends the pause for all of
//        them. A new share read as the pause ends is that pause's try, the seed
//        asked for before it
//   SD50 the tokens of the shares that waited: one that proves nothing in the
//        end pays its token; one that is displaced gives none back again; one
//        whose job is taken back for good while it is queued has its own back
//   SD51 a share that can count no more after another try is answered
//        "Couldn't check PoW", once, and may come again
//   SD52 a share that waits for its next try holds up no other one, of an open
//        connection or of a closed one; its own connection closed, it waits on,
//        a try that fails puts it back, and it counts; the places of closed
//        connections are all free again after it
//   SD53 the ordered stop with shares that wait for a hash and one that is
//        tried after it: each is named once (take_over); one that claims a
//        Monero block has one try more
//   SD54 a login that came while the loop stood in another miner's check (test
//        clock): its socket is read before the login limit is applied to it, so
//        it is answered: no login timeout, no ban
//   SD55 ... two of them, and the first one's login stands still for longer than
//        the limit: each is read right before its own verdict, and a younger
//        connection whose login came meanwhile is answered too
//   SD56 a login that came while another one stood still in the reading of the
//        same pass is answered too
//   SD57 a connection that sent nothing, one whose login has no end of line, and
//        one that sent a whole line of another kind are closed at the limit and
//        banned; one that ended itself is closed: no login timeout, no ban
//   SD58 a login that is read at its limit while the template source has no job
//        is parked: no login timeout and no ban, now or in a later pass; it is
//        answered once there is a job
// (The verification times, bounds and waits in SD9-SD53 are test inputs.)
// Nonzero exit on any failure.
// ===========================================================================
#include <arpa/inet.h>
#include <linux/sockios.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "c2pool/v37/xmr/xmr_stratum_listener.hpp"

namespace strat = ::v37::xmr::stratum;
namespace o2 = ::c2pool::v37n::xmr::o2;
namespace pbs = ::c2pool::xmr::pathb::stratum;
using Clock = std::chrono::steady_clock;

namespace {

constexpr std::uint64_t kMax = 0xFFFFFFFFFFFFFFFFULL;

// The outer limit of a wait for an event (a reply, a close, a counter): far above what a busy machine needs; it is
// reached only when the event never comes. A window in which something must NOT happen keeps its own short time.
constexpr int kEventLimitMs = 30000;

// Polls `done` until it holds or the outer limit passes; returns whether it held.
template <class Pred>
bool wait_for_event(Pred done) {
    const auto until = Clock::now() + std::chrono::milliseconds(kEventLimitMs);
    while (!done()) {
        if (Clock::now() >= until) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return true;
}

struct Templates final : strat::ITemplateSource {
    std::atomic<std::uint64_t> lane_target{kMax / 1000000};   // lane difficulty 1,000,000
    std::atomic<std::uint64_t> net_target{0};                 // 0: no network tip
    std::atomic<int> reads{0};                                // get_job calls
    std::atomic<std::uint32_t> tid{1};
    std::atomic<bool> withdrawn{false};                       // the jobs are taken back: a share on them does not count
    std::atomic<bool> gone{false};                            // the templates of the jobs given out are not held any more
    std::atomic<std::uint32_t> gone_upto{0};                  // ... of these ids: gone, but for a submit that holds its job
    std::atomic<bool> later{false};                           // a share that could not be hashed may be tried again
    std::atomic<bool> none{false};                            // there is no job now: a login waits for one
    bool get_job(std::uint32_t extra_nonce, strat::TemplateJob& out) override {
        ++reads;
        return !none.load() && fill(extra_nonce, out);
    }
    bool fill(std::uint32_t extra_nonce, strat::TemplateJob& out) const {
        out.blob.assign(76, 0);
        out.blob[0] = 16;
        out.blob[70] = static_cast<std::uint8_t>(extra_nonce);
        out.template_id = tid.load();
        out.height = 100;
        out.mainchain_target = net_target.load();   // 0, no network tip: s unknown -> vardiff floor, no network blocks
        out.lane_target = lane_target.load();
        out.monero_major_version = 16;
        out.withdrawn = withdrawn.load();
        return true;
    }
    bool rebuild_blob(std::uint32_t id, std::uint32_t en, strat::TemplateJob& out) override {
        return !gone.load() && (id > gone_upto.load() || holds(id, en) != 0) && fill(en, out);
    }
    std::shared_ptr<const void> hold_job(std::uint32_t id, std::uint32_t en) override {
        if (gone.load() || id <= gone_upto.load()) return nullptr;
        {
            std::lock_guard<std::mutex> lk(m);
            ++held[{id, en}];
        }
        return std::shared_ptr<const void>(this, [this, id, en](const void*) {
            std::lock_guard<std::mutex> lk(m);
            --held[{id, en}];
        });
    }
    int holds(std::uint32_t id, std::uint32_t en) {
        std::lock_guard<std::mutex> lk(m);
        return held[{id, en}];
    }
    int holds() {   // the submits that hold a job
        std::lock_guard<std::mutex> lk(m);
        int n = 0;
        for (const auto& [job, k] : held) n += k;
        return n;
    }
    bool hash_may_wait(const strat::TemplateJob&) override { return later.load(); }
    std::uint32_t max_extra_nonces() const override { return 1u << 20; }
private:
    std::mutex m;
    std::map<std::pair<std::uint32_t, std::uint32_t>, int> held;   // guarded by m
};
struct Verifier final : strat::IPowVerifier {
    std::atomic<int> tries{0};   // the calls, those that compute no hash too
    std::atomic<int> en{-1};     // ... the last one's extra nonce (Templates::fill writes its low byte): one a login
    std::atomic<bool> throws{false};   // no hash is computed: by an exception instead of a "no"
    std::atomic<int> hashes{0};
    std::atomic<int> sleep_ms{0};
    std::atomic<bool> good{true};
    std::atomic<bool> keyed{true};   // false: no hash is computed (the job's seed has no key here)
    std::atomic<bool> weighs{false};   // a hash meets a target by its top word, as with RandomX; else as `good` says
    std::atomic<std::uint64_t> top{0};   // ... the top word of every hash computed
    std::atomic<int> low_from{0}, low_to{0};   // the verifications in this range (from 1) miss every target
    // The verifications up to the n-th may end; every later one waits inside the hash. -1: none waits.
    void allow(int n) {
        { std::lock_guard<std::mutex> lk(m); let = n; }
        cv.notify_all();
    }
    bool randomx_hash(const std::uint8_t* blob, std::size_t, std::uint64_t, const std::array<std::uint8_t, strat::HASH_SIZE>&,
                      std::array<std::uint8_t, strat::HASH_SIZE>& out, bool) override {
        en = blob[70];
        ++tries;
        if (!keyed.load() && throws.load()) throw std::bad_alloc();
        if (!keyed.load()) return false;
        const int at = ++hashes;
        if (const int ms = sleep_ms.load()) std::this_thread::sleep_for(std::chrono::milliseconds(ms));
        {
            std::unique_lock<std::mutex> lk(m);
            cv.wait(lk, [&] { return let < 0 || at <= let; });
        }
        out.fill(0);
        for (std::size_t i = 0; i < 8; ++i)
            out[strat::HASH_SIZE - 8 + i] = static_cast<std::uint8_t>(top.load() >> (8 * i));
        return true;
    }
    bool meets_target(const std::array<std::uint8_t, strat::HASH_SIZE>& hash, std::uint64_t target) const override {
        if (weighs.load()) {
            std::uint64_t word = 0;
            for (std::size_t i = 0; i < 8; ++i)
                word |= static_cast<std::uint64_t>(hash[strat::HASH_SIZE - 8 + i]) << (8 * i);
            return word <= target;
        }
        const int at = hashes.load();
        return good.load() && !(at >= low_from.load() && at <= low_to.load());
    }
private:
    std::mutex m;
    std::condition_variable cv;
    int let = -1;   // guarded by m: the last verification that may end
};
struct Sink final : strat::IShareSink {
    std::atomic<int> shares{0}, blocks{0};
    std::atomic<int> named{0};   // shares that carry the login's worker and address
    std::function<void(const strat::AcceptedShare&)> then;   // main's hook after it; set before the first share
    void on_accepted_share(const strat::AcceptedShare& s) override {
        ++shares;
        if (s.worker == "w1" && !s.address.empty()) ++named;
        if (then) then(s);
    }
    void submit_network_block(std::uint32_t, std::uint32_t, std::uint32_t) override { ++blocks; }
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
void send_raw(int fd, const std::string& l) { (void)!::send(fd, l.data(), l.size(), MSG_NOSIGNAL); }   // the peer may be closed
void send_line(int fd, const std::string& s) { send_raw(fd, s + "\n"); }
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
// Every line until the peer's close; `eof`: the close was seen.
std::string lines_to_eof(int fd, int timeout_ms, bool& eof) {
    std::string all;
    eof = false;
    const auto until = Clock::now() + std::chrono::milliseconds(timeout_ms);
    while (Clock::now() < until && !eof) {
        const std::string l = read_line(fd, 200);
        eof = l == "<EOF>";
        if (!eof && !l.empty()) all += l + "\n";
    }
    return all;
}
template <class Pred>
bool comes_true(Pred p) {
    for (int i = 0; i < 300; ++i) {   // test input: up to 300 waits of 10 ms
        if (p()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return p();
}
// All that `fd` sent is in the listener's socket: its side has confirmed every byte. A send alone does not say so: while
// an earlier one is not confirmed yet, the socket may keep a small one back, and no reply of the listener hurries it.
bool arrived(int fd) {
    return comes_true([&] {
        int left = -1;
        return ::ioctl(fd, SIOCOUTQ, &left) == 0 && left == 0;
    });
}
void reset_peer(int fd) {   // close with a reset
    linger lg{};
    lg.l_onoff = 1;    // test input: linger on with a zero time, so the close resets the connection
    lg.l_linger = 0;
    (void)::setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    ::close(fd);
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
// `result`: the digit its hash is written with: '0' claims a block at any Monero target, 'f' at none (Verifier::weighs).
std::string submit_req(std::uint32_t id, const std::string& jid, std::uint32_t nonce, char result = '0') {
    char n[16];
    std::snprintf(n, sizeof n, "%08x", nonce);
    return R"({"id":)" + std::to_string(id) + R"(,"jsonrpc":"2.0","method":"submit","params":{"id":"1","job_id":")" + jid +
           R"(","nonce":")" + n + R"(","result":")" + std::string(64, result) + R"("}})";
}
// The request id a reply names; -1: none.
long id_in(const std::string& line) {
    const std::size_t p = line.find("\"id\":");
    return p == std::string::npos ? -1 : std::strtol(line.c_str() + p + 5, nullptr, 10);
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
        const std::string r = read_line(fd, kEventLimitMs);
        if (reply) *reply = r;
        return field_of(r, "job_id");
    }
    // Connect from `src` and send nothing; the loop has accepted it at the clock of now. -1: it did not come.
    int dial(const char* src) {
        const std::uint64_t before = L.stats().connections;
        const int fd = dial_from(src, L.bound_port());
        if (fd < 0 || wait_for_event([&] { return L.stats().connections == before + 1; })) return fd;
        ::close(fd);
        return -1;
    }
    // The loop held in the check of one share of `fd` until ver.allow lets it end. What comes meanwhile lies unread: the
    // sockets of this pass were read before the check.
    bool hold(int fd, const std::string& jid) {
        ver.allow(0);
        send_line(fd, submit_req(500, jid, 5000));
        return wait_for_event([&] { return ver.hashes.load() == 1; });
    }
    // `bytes` sent on `fd`, and all of them lie in the socket here.
    bool lies(int fd, const std::string& bytes) {
        if (fd < 0) return false;
        send_raw(fd, bytes);
        return wait_for_event([&] { return arrived(fd); });
    }
    // The intake stop while the loop is held in the first verification of the submits of `queued` (the newest of them):
    // they are read and queued first, `meanwhile` runs (what it sends stays in the sockets), the stop is asked for, and
    // then the first verification ends (the later ones are held until ver.allow). true: in that order, and the stop was
    // through before a later one; else those are let go too, so that no broken rule can hang the rig.
    bool stop_held(int fd, const std::string& queued, const std::function<void()>& meanwhile) {
        ver.allow(0);
        send_raw(fd, queued);
        const bool held = comes_true([&] { return ver.hashes.load() == 1; });
        meanwhile();
        std::atomic<bool> returned{false};
        std::thread t([&] {
            L.stop_intake();
            returned = true;
        });
        const bool asked = comes_true([&] { return L.intake_stopped(); });
        ver.allow(1);
        const bool through = comes_true([&] { return returned.load(); });
        if (!through) ver.allow(-1);
        t.join();
        return held && asked && through;
    }
};
// The loop stopped in the template hook (at the signal of the same template no job is pushed): what is sent on `fd`,
// closed or set meanwhile it finds together, in the one pass that follows. It goes on when all of it is in its socket.
struct Gate {
    std::atomic<int> calls{0};      // the hook's: at a template signal, and before another try (the job's seed asked for)
    std::atomic<bool> shut{false};
    void hook() {
        ++calls;
        const auto until = Clock::now() + std::chrono::milliseconds(kEventLimitMs);   // no broken rule can hang the rig
        while (shut.load() && Clock::now() < until) std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    bool one_pass(o2::StratumListener& L, int fd, const std::function<void()>& meanwhile) {
        const int before = calls.load();
        shut = true;
        L.notify_new_template();
        const bool stands = comes_true([&] { return calls.load() == before + 1; });
        meanwhile();
        const bool there = arrived(fd);
        shut = false;
        return stands && there;
    }
};
std::size_t count_lines(const std::vector<std::string>& log, const std::string& what) {
    std::size_t n = 0;
    for (const std::string& l : log)
        if (l.find(what) != std::string::npos) ++n;
    return n;
}
o2::StratumListenerOptions opts() {
    o2::StratumListenerOptions o;
    o.bind_host = "127.0.0.1"; o.bind_port = 0;
    o.poll_timeout_ms = 50;
    return o;
}
// `n` submits on job `jid`, each sent once the one before it is answered; how many replies hold `want` ("": an OK). It
// ends at the first missing reply, or at the close.
int answered(int fd, std::uint32_t id, const std::string& jid, std::uint32_t nonce, int n, const std::string& want) {
    int k = 0;
    for (int i = 0; i < n; ++i) {
        const std::uint32_t at = static_cast<std::uint32_t>(i);
        send_line(fd, submit_req(id + at, jid, nonce + at));
        const std::string l = read_line(fd, kEventLimitMs);
        if (l.empty() || l == "<EOF>") break;
        if (reply_to(l, id + at) && (want.empty() ? !is_error(l) : l.find(want) != std::string::npos)) ++k;
    }
    return k;
}
// The next `n` replies in order, each as its request id less `from` with a sign: + OK, - busy, ! another error.
std::string replies(int fd, long from, int n) {
    std::string out;
    for (int i = 0; i < n; ++i) {
        const std::string l = read_line(fd, kEventLimitMs);
        if (l.empty() || l == "<EOF>") return out + "(" + (l.empty() ? "silent" : "closed") + ")";
        out += (!is_error(l) ? "+" : l.find("Busy") != std::string::npos ? "-" : "!") + std::to_string(id_in(l) - from) + " ";
    }
    return out;
}
// The reply to request `id`; what comes before it is passed over. "" or "<EOF>" as read_line says it.
std::string reply_of(int fd, std::uint32_t id) {
    for (;;) {
        const std::string l = read_line(fd, kEventLimitMs);
        if (l.empty() || l == "<EOF>" || reply_to(l, id)) return l;
    }
}
// The shares in the order of their verification, each as "<connection>:<nonce>", for nonces below 256. The connections
// are numbered from 1 as they come.
struct Order {
    std::mutex m;
    std::string seen;   // guarded by m
    void add(const strat::AcceptedShare& s) {
        std::lock_guard<std::mutex> lk(m);
        seen += std::to_string(s.client) + ":" + std::to_string(s.nonce >> 24) + " ";   // the nonce's bytes are sent as written
    }
    std::string text() {
        std::lock_guard<std::mutex> lk(m);
        return seen;
    }
};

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
              "login 5 s, ban ceil(burst / rate) = 120 s, score -3/+1 ban at -9 (cap 0)",
              d.bind_host == "127.0.0.1" && d.min_difficulty == 16000 && b && b->min_diff == d_at && per_t == 2 &&
              d.min_diff_shift == pbs::kStratumMinDiffShiftDefault && d.submit_burst == 24.0 &&
              d.submit_rate == double(per_t) / double(xc::kXmrTargetIntervalS) && d.submit_rate == 0.2 &&
              d.max_pending_submits == 24 && d.login_timeout_ms == 5000 && d.ban_seconds == 120 &&
              d.ban_seconds == static_cast<int>((24u * xc::kXmrTargetIntervalS + per_t - 1) / per_t) &&
              d.ban_seconds == static_cast<int>(std::ceil(d.submit_burst / d.submit_rate)) && d.bad_share_points == -3 &&
              d.good_share_points == 1 && d.ban_score == -9 && d.max_score == 0);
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
        const int oks = answered(fd, 10, jid, 1, 5, "");   // one more than the budget
        const int told = answered(fd, 20, kNoJob, 1, 4, "Invalid job id");
        send_line(fd, submit_req(24, kNoJob, 5));
        const bool closed = closed_within(fd, kEventLimitMs);
        ::close(fd);
        const auto s = R.L.stats();
        check("SD3 5 proven shares take nothing of the budget; of 5 submits that prove nothing 4 are answered, the 5th is over "
              "the budget: dropped, the connection closed",
              !jid.empty() && oks == 5 && told == 4 && closed && R.ver.hashes.load() == 5 && s.submits_over_budget == 1 &&
                  s.bans == 1,
              "oks=" + std::to_string(oks) + " told=" + std::to_string(told) + " hashes=" +
                  std::to_string(R.ver.hashes.load()) + " over=" + std::to_string(s.submits_over_budget));
        const int again = dial_from("127.0.0.30", R.L.bound_port());
        const bool refused = again >= 0 && closed_within(again, kEventLimitMs);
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
        const std::string a = read_line(fd, kEventLimitMs);
        send_line(fd, submit_req(21, jid, 7));
        const std::string b = read_line(fd, kEventLimitMs);
        check("SD4 a repeated (job id, nonce) is refused 'Duplicate share' without a second verification",
              reply_to(a, 20) && !is_error(a) && reply_to(b, 21) && b.find("Duplicate share") != std::string::npos &&
              R.ver.hashes.load() == 1 && R.L.stats().submits_duplicate == 1,
              "a='" + a.substr(0, 60) + "' b='" + b.substr(0, 80) + "'");
        // accepted (+1, capped at 0), duplicate -3; two low-difficulty shares: -6, -9 -> banned on the third bad share
        R.ver.good = false;
        int lows = 0;
        send_line(fd, submit_req(30, jid, 100));
        if (read_line(fd, kEventLimitMs).find("Low diff share") != std::string::npos) ++lows;
        const bool open_after_two_bad = !closed_within(fd, 200);
        send_line(fd, submit_req(31, jid, 101));
        if (read_line(fd, kEventLimitMs).find("Low diff share") != std::string::npos) ++lows;
        const bool closed = closed_within(fd, kEventLimitMs);
        ::close(fd);
        check("SD4 bad shares cost 3 points each, an accepted share lifts the score to 0 at most: open after two bad "
              "shares (-6), banned (closed) on the third (-9)",
              lows == 2 && open_after_two_bad && closed && R.L.stats().bans == 1, "lows=" + std::to_string(lows));
        const int again = dial_from("127.0.0.40", R.L.bound_port());
        const bool refused = again >= 0 && closed_within(again, kEventLimitMs);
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
        // The listener has read all 12 submits: the 4 over the bound are answered busy (8 queued).
        (void)wait_for_event([&] { return R.L.stats().submits_busy >= 4; });
        const auto t0 = Clock::now();
        int fb = dial_from("127.0.0.51", R.L.bound_port());
        send_line(fb, login_req(""));
        const std::string rb = read_line(fb, kEventLimitMs);
        const long b_ms = static_cast<long>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count());
        const int verified_when_b_answered = R.ver.hashes.load();
        int answered = 0, busy = 0, ok = 0;
        std::string order;   // the request ids less 100 as they are answered
        for (int i = 0; i < 12; ++i) {
            const std::string l = read_line(fa, kEventLimitMs);
            if (l.empty() || l == "<EOF>") break;
            ++answered;
            order += std::to_string(id_in(l) - 100) + " ";
            if (l.find("Busy") != std::string::npos) ++busy; else if (!is_error(l)) ++ok;
        }
        const auto s = R.L.stats();
        check("SD5 12 submits at once: the 4 oldest answered busy (queue bound 8), the 8 others verified, the newest first; none "
              "closed the connection",
              answered == 12 && busy == 4 && ok == 8 && s.submits_busy == 4 && s.pending_max == 8 && s.bans == 0 &&
                  order == "0 1 2 3 11 10 9 8 7 6 5 4 ",
              "answered=" + std::to_string(answered) + " busy=" + std::to_string(busy) + " ok=" + std::to_string(ok) +
                  " pending_max=" + std::to_string(s.pending_max) + " order=" + order);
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
        const bool closed_at_5_1 = closed_within(silent, kEventLimitMs);
        const bool local_closed = closed_within(local, kEventLimitMs);
        const bool miner_open = !closed_within(miner, 300);
        ::close(silent); ::close(local);
        const auto s = R.L.stats();
        check("SD6 no login: open at +4.9 s, closed at +5.1 s; the logged-in miner stays open",
              silent >= 0 && open_at_4_9 && closed_at_5_1 && local_closed && miner_open && s.login_timeouts == 2 && !jid.empty(),
              "timeouts=" + std::to_string(s.login_timeouts));
        const int again = dial_from("127.0.0.60", R.L.bound_port());
        const bool refused = again >= 0 && closed_within(again, kEventLimitMs);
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
            const std::string l = read_line(fd, kEventLimitMs);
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
        const int told = answered(fd, 2000, kNoJob, 70000, 24, "Invalid job id");
        send_line(fd, submit_req(2024, kNoJob, 70024));
        const bool closed = closed_within(fd, kEventLimitMs);
        ::close(fd);
        const auto s1 = R.L.stats();
        check("SD8 25 submits that prove nothing at one instant: 24 answered, the 25th dropped and the connection closed",
              !jid.empty() && told == 24 && closed && R.ver.hashes.load() == 0 && s1.submits_over_budget == 1 && s1.bans == 1,
              "told=" + std::to_string(told) + " hashes=" + std::to_string(R.ver.hashes.load()) +
                  " over=" + std::to_string(s1.submits_over_budget));
        const long long ban_us = static_cast<long long>(o2::kStratumBanSeconds) * 1'000'000;
        off_us = ban_us - 1'000'000;
        const int r1 = dial_from("127.0.0.80", R.L.bound_port());
        const bool refused_in = r1 >= 0 && closed_within(r1, kEventLimitMs);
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
            send_line(f2, submit_req(3000 + i, kNoJob, 80000 + i));
            const std::string l = read_line(f2, kEventLimitMs);
            ++sent;
            if (l.empty() || l == "<EOF>") { closed2 = true; break; }
        }
        ::close(f2);
        const auto s2 = R.L.stats();
        check("SD8 a connection whose submits prove nothing, at 2 x the refill (0.4/s), is closed for over-budget within 60 "
              "of them",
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
        int ok = 0, late = 0;
        bool eof = false;
        for (int i = 0; i < 5; ++i) {
            const std::string l = read_line(fa, 1500);
            if (l == "<EOF>") eof = true;
            if (l.empty() || eof) break;
            if (reply_to(l, 299)) ++late;
            else if (!is_error(l)) ++ok;
        }
        const bool all = comes_true([&] { return R.sink.shares.load() == 4; });
        check("SD9 the 4 submits queued before the intake stop stay queued: each is verified after it, none lost",
              !jid.empty() && hashed_at_stop < 4 && all,
              "hashed at the stop=" + std::to_string(hashed_at_stop) + " shares=" + std::to_string(R.sink.shares.load()));
        check("SD9 the intake stop closes the miner's connection: only the submits verified before it were answered",
              eof && ok <= hashed_at_stop && R.L.stats().active == 0,
              "answered ok=" + std::to_string(ok) + (eof ? " closed" : " open"));
        check("SD9 no submit is read after the intake stop (no reply, not hashed)",
              late == 0 && R.ver.hashes.load() == 4, "hashed=" + std::to_string(R.ver.hashes.load()));
        check("SD9 a new connection after the intake stop is refused (the listening socket is closed)",
              fb < 0 && R.L.stats().connections == 1, "connections=" + std::to_string(R.L.stats().connections));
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
        R.L.set_lane_suspended(true);   // the loop has ended: the queued submits meet the closed gate in the drain
        const o2::StratumListener::SubmitDrain d2 = R.L.drain_submits(std::chrono::milliseconds(10000));   // test input
        bool eof = false;
        const std::string seen = lines_to_eof(fa, 3000, eof);
        const auto refused = R.L.stats().rejected_submits;
        check("SD10 with the lane gate closed the drain verifies every queued submit all the same: each share reaches the "
              "sink (the miner's connection is closed since the intake stop)",
              d2.left == 0 && d2.verified == d1.left && R.ver.hashes.load() == 8 && R.sink.shares.load() == 8 && refused == 0 &&
                      eof && seen.find("lane suspended") == std::string::npos,
              "refused=" + std::to_string(refused) + " hashed=" + std::to_string(R.ver.hashes.load()) + " shares=" +
                      std::to_string(R.sink.shares.load()) + (eof ? " closed" : " open"));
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
        bool eof = false;
        (void)lines_to_eof(fa, 3000, eof);
        check("SD11 within its bound the drain verifies every queued submit (none left): each share reaches the sink, the "
              "miner's connection is closed",
              !jid.empty() && d.left == 0 && R.ver.hashes.load() == 6 && R.sink.shares.load() == 6 && eof,
              "left=" + std::to_string(d.left) + " hashed=" + std::to_string(R.ver.hashes.load()) + " shares=" +
                      std::to_string(R.sink.shares.load()));
        ::close(fa);
        R.L.stop();
    }

    // ── SD12 a login unread at the intake stop (test clock) ─────────────────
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
        const bool closed = silent >= 0 && closed_within(silent, 3000);   // test input: 3000 ms
        const auto s = R.L.stats();
        check("SD12 a connection accepted before the intake stop, its login unread, is closed by that stop, counted as "
              "closed by it: no ban",
              !jid.empty() && s.connections == 2 && closed && s.stop_closed == 2 && s.closed == 2 && s.active == 0 &&
                  s.bans == 0,
              "connections=" + std::to_string(s.connections) + " closed by the stop=" + std::to_string(s.stop_closed) +
                  " bans=" + std::to_string(s.bans));
        std::this_thread::sleep_for(std::chrono::milliseconds(300));   // test input: the loop's passes past the deadline
        R.L.stop();
        const auto s2 = R.L.stats();
        check("SD12 past the login deadline it is no login timeout and no ban, and the listener's stop closes nothing more",
              s2.login_timeouts == 0 && s2.bans == 0 && s2.closed == 2,
              "timeouts=" + std::to_string(s2.login_timeouts) + " closed=" + std::to_string(s2.closed));
        if (silent >= 0) ::close(silent);
        if (miner >= 0) ::close(miner);
    }

    // ── SD13 a peer that goes after the intake stop ─────────────────────────
    {
        Rig R(opts());
        check("SD13 listener up", R.up());
        int fa = -1;
        const std::string jid = R.login(fa, "127.0.0.66", "");
        R.L.stop_intake();
        const auto s1 = R.L.stats();
        if (fa >= 0) reset_peer(fa);   // the peer goes
        R.L.stop();
        const auto s = R.L.stats();
        const std::vector<std::string> log = R.L.drain_log();
        check("SD13 a peer that goes after the intake stop finds its connection closed already: one close, counted and "
              "named as the stop's, no ban",
              !jid.empty() && s1.closed == 1 && s1.stop_closed == 1 && s1.active == 0 && s.closed == 1 &&
                  s.stop_closed == 1 && s.bans == 0 && count_lines(log, "closed: the node stops") == 1 &&
                  count_lines(log, ") closed: ") == 1,
              "closed=" + std::to_string(s.closed) + " by the stop=" + std::to_string(s.stop_closed) + " active=" +
                  std::to_string(s.active) + " bans=" + std::to_string(s.bans));
    }

    // ── SD14 stop_intake waits for the pass that closes the sockets ─────────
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
        int fa = -1;
        const std::string jid = R.login(fa, "127.0.0.67", "");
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
        const bool waited = !returned.load() && R.L.stats().active == 1;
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
        const auto s = R.L.stats();
        check("SD14 stop_intake does not return while the loop is held in a pass that began before it, and returns "
              "once the loop's next pass has closed the sockets",
              !jid.empty() && was_held && waited && done && R.L.intake_stopped() && s.active == 0 && s.stop_closed == 1,
              std::string("held=") + (was_held ? "1" : "0") + " waited=" + (waited ? "1" : "0") + " returned=" +
                  (done ? "1" : "0") + " open=" + std::to_string(s.active));
        if (fa >= 0) ::close(fa);
        R.L.stop();
    }

    // ── SD15 the close and the last read, the loop held in a verification ───
    {
        Rig R(opts());
        check("SD15 listener up", R.up());
        int fa = -1;
        const std::string jid = R.login(fa, "127.0.0.68", "");
        const int fb = dial_from("127.0.0.69", R.L.bound_port());   // no login is read on it before the stop
        const bool two = comes_true([&] { return R.L.stats().connections == 2; });
        // read together: the newest one, 501, is verified first
        const std::string queued = submit_req(500, jid, 5000) + "\n" + submit_req(501, jid, 5001) + "\n";
        const bool order = R.stop_held(fa, queued, [&] {
            send_raw(fa, std::string(R"({"id":502,"jsonrpc":"2.0","method":"keepalived","params":{"id":"1"}})") + "\n" +
                             submit_req(503, jid, 5000) + "\n" + submit_req(504, jid, 5004) + "\n");   // 503 repeats 500
            if (fb >= 0) send_raw(fb, login_req("") + "\n" + submit_req(505, jid, 5005) + "\n");
            R.tpl.net_target = kMax;   // every submit verified after the first is a Monero block too
        });
        bool eof_a = false, eof_b = false;
        const std::string seen_a = lines_to_eof(fa, 3000, eof_a);
        const std::string seen_b = fb >= 0 ? lines_to_eof(fb, 3000, eof_b) : std::string();
        check("SD15 the miner's socket is closed while the next queued submit waits for its verification; only the "
              "submit verified before the close, the newer of the two, was answered",
              !jid.empty() && order && eof_a && R.sink.shares.load() == 1 && reply_to(seen_a, 501) &&
                  seen_a.find("\"id\":50") == seen_a.rfind("\"id\":50"),
              std::string(eof_a ? "closed" : "open") + " shares=" + std::to_string(R.sink.shares.load()) + " replies='" +
                  seen_a + "'");
        check("SD15 the last read serves no login: that connection is closed with nothing sent on it",
              two && eof_b && seen_b.empty() && R.L.stats().logins == 1, "logins=" + std::to_string(R.L.stats().logins) +
                  " replies='" + seen_b + "'");
        const int fc = dial_from("127.0.0.70", R.L.bound_port());
        check("SD15 a new connection is refused once stop_intake has returned", fc < 0);
        if (fc >= 0) ::close(fc);
        const int reads = R.tpl.reads.load();
        R.L.notify_new_template();
        R.ver.allow(-1);
        const bool all = comes_true([&] { return R.sink.shares.load() == 3; });
        R.L.stop();
        const auto s = R.L.stats();
        const std::vector<std::string> log = R.L.drain_log();
        check("SD15 the submit sent before the stop and not read yet is taken by the last read: it and the queued one are "
              "verified, with the login's worker and address; the repeated one is refused unhashed",
              all && R.ver.hashes.load() == 3 && R.sink.named.load() == 3 && s.submits_duplicate == 1 && s.bans == 0,
              "hashed=" + std::to_string(R.ver.hashes.load()) + " duplicates=" + std::to_string(s.submits_duplicate));
        check("SD15 the Monero blocks among them reach the sink", R.sink.blocks.load() == 2,
              "blocks=" + std::to_string(R.sink.blocks.load()));
        check("SD15 no template is read after the intake stop", R.tpl.reads.load() == reads);
        check("SD15 the log names both closes as the stop's and says once how many submits are kept",
              s.stop_closed == 2 && s.closed == 2 && count_lines(log, "closed: the node stops") == 2 &&
                  count_lines(log, "2 connection(s) closed, 2 queued submit(s) kept to be verified") == 1 &&
                  count_lines(log, "kept to be verified") == 1);
        if (fb >= 0) ::close(fb);
        ::close(fa);
    }

    // ── SD16 the last read's bounds ─────────────────────────────────────────
    {
        const auto bounded = [&](const char* what, const o2::StratumListenerOptions& o, const char* src, std::uint32_t sent,
                                 int taken, std::uint64_t o2::StratumListenerStats::*counter, std::uint64_t counted) {
            Rig R(o);
            check((std::string("SD16 listener up (") + what + ")").c_str(), R.up());
            int fa = -1;
            const std::string jid = R.login(fa, src, "");
            const bool order = R.stop_held(fa, submit_req(600, jid, 6000) + "\n", [&] {
                std::string unread;
                for (std::uint32_t i = 1; i <= sent; ++i) unread += submit_req(600 + i, jid, 6000 + i) + "\n";
                send_raw(fa, unread);
            });
            bool eof = false;
            const std::string seen = lines_to_eof(fa, 3000, eof);
            R.ver.allow(-1);
            const bool all = comes_true([&] { return R.sink.shares.load() == 1 + taken; });
            R.L.stop();
            const auto s = R.L.stats();
            const std::vector<std::string> log = R.L.drain_log();
            check((std::string("SD16 the last read keeps to the ") + what + ": what is over it is left out, the rest is "
                   "kept and verified, no ban, no reply").c_str(),
                  !jid.empty() && order && eof && all && R.ver.hashes.load() == 1 + taken && s.bans == 0 &&
                      count_lines(log, " closed, " + std::to_string(taken) + " queued submit(s) kept") == 1 &&
                      seen.find("\"id\":60", seen.find("\"id\":600") + 1) == std::string::npos &&
                      (counter == nullptr || s.*counter == counted),
                  "sent=" + std::to_string(sent) + " verified=" + std::to_string(R.ver.hashes.load() - 1) + " bans=" +
                      std::to_string(s.bans));
            ::close(fa);
        };
        auto budget = opts();
        budget.submit_burst = 4;   // as in SD3: the first submit gives its token back before the last read
        budget.submit_rate = 0;
        bounded("submit budget", budget, "127.0.0.71", 5, 4, &o2::StratumListenerStats::submits_over_budget, 1);
        auto queue = opts();
        queue.max_pending_submits = 8;   // as in SD5
        // the ninth and the tenth take the places of the two oldest (SD39 says which ones stay)
        bounded("queue bound", queue, "127.0.0.72", 10, 8, &o2::StratumListenerStats::submits_busy, 2);
        // the line cap = one submit without its newline (longer than the login), so the inbound cap, four times that,
        // ends inside the fourth submit: three whole ones are in it
        auto inbound = opts();
        {
            Rig P(opts());   // for the job id a listener hands out first
            if (P.up()) {
                int fp = -1;
                inbound.max_line_bytes = submit_req(600, P.login(fp, "127.0.0.73", ""), 6000).size();
                if (fp >= 0) ::close(fp);
            }
            P.L.stop();
        }
        bounded("inbound cap", inbound, "127.0.0.74", 5, 3, nullptr, 0);

        // the lines of a last read: first one of the kind named (`spoil` makes it), then a good submit
        const auto lines = [&](const char* what, const char* src, int taken, bool begun,
                               const std::function<void(std::string& line)>& spoil) {
            Rig R(inbound);
            check((std::string("SD16 listener up (") + what + ")").c_str(), R.up());
            int fa = -1;
            const std::string jid = R.login(fa, src, "");
            std::string line = submit_req(621, jid, 6021);
            spoil(line);
            const std::size_t early = begun ? line.size() / 2 : 0;   // sent before the stop and kept by the listener
            const bool order = R.stop_held(fa, submit_req(620, jid, 6020) + "\n" + line.substr(0, early), [&] {
                send_raw(fa, line.substr(early) + "\n" + submit_req(622, jid, 6022) + "\n");
            });
            bool eof = false;
            (void)lines_to_eof(fa, 3000, eof);
            R.ver.allow(-1);
            const bool all = comes_true([&] { return R.sink.shares.load() == 1 + taken; });
            R.L.stop();
            const auto s = R.L.stats();
            const std::vector<std::string> log = R.L.drain_log();
            check((std::string("SD16 ") + what + ", and the submit behind it is verified").c_str(),
                  !jid.empty() && order && eof && all && R.ver.hashes.load() == 1 + taken && s.bans == 0 &&
                      count_lines(log, " closed, " + std::to_string(taken) + " queued submit(s) kept") == 1,
                  "verified=" + std::to_string(R.ver.hashes.load() - 1) + " bans=" + std::to_string(s.bans));
            ::close(fa);
        };
        lines("a submit begun before the stop and ended in the last read is taken", "127.0.0.83", 2, true, [](std::string&) {});
        lines("a line over the line cap is left out of the last read", "127.0.0.84", 1, false,
              [](std::string& l) { l.insert(1, 1, ' '); });   // still a whole submit, one byte over the cap
        lines("a line that does not parse is left out of the last read", "127.0.0.85", 1, false,
              [](std::string& l) { l.pop_back(); });
    }

    // ── SD17 bad submits after the close ────────────────────────────────────
    {
        Rig R(opts());
        check("SD17 listener up", R.up());
        int fa = -1;
        const std::string jid = R.login(fa, "127.0.0.75", "");
        R.ver.low_from = 2;   // the three after the first miss the target: as many as SD4's ban needs
        R.ver.low_to = 4;
        std::string malformed = submit_req(704, jid, 7004);
        malformed.erase(malformed.find("\"nonce\":\"") + 9, 1);   // a nonce one digit short
        const bool order = R.stop_held(fa, submit_req(700, jid, 7000) + "\n" + submit_req(701, jid, 7001) + "\n" +
                                               submit_req(702, jid, 7002) + "\n", [&] {
            send_raw(fa, submit_req(703, jid, 7003) + "\n" + malformed + "\n" + submit_req(705, jid, 7005) + "\n");
        });
        R.ver.allow(-1);
        const bool all = comes_true([&] { return R.sink.shares.load() == 2; });
        R.L.stop();
        const auto s = R.L.stats();
        const std::vector<std::string> log = R.L.drain_log();
        check("SD17 three low-difficulty submits and a malformed one after the close leave the queue, counted as refused; "
              "the submit behind them is verified",
              !jid.empty() && order && all && R.ver.hashes.load() == 5 && s.rejected_submits == 4 &&
                  count_lines(log, "malformed fields") == 1,
              "shares=" + std::to_string(R.sink.shares.load()) + " hashed=" + std::to_string(R.ver.hashes.load()) +
                  " refused=" + std::to_string(s.rejected_submits));
        check("SD17 no ban is recorded for them (the connection is closed)",
              s.bans == 0 && count_lines(log, "BANNED") == 0 && s.closed == 1, "bans=" + std::to_string(s.bans));
        ::close(fa);
    }

    // ── SD18 a peer gone before the close ───────────────────────────────────
    {
        Rig R(opts());
        check("SD18 listener up", R.up());
        int fa = -1;
        const std::string jid = R.login(fa, "127.0.0.76", "");
        const bool order = R.stop_held(fa, submit_req(800, jid, 8000) + "\n" + submit_req(801, jid, 8001) + "\n" +
                                               submit_req(802, jid, 8002) + "\n", [&] { if (fa >= 0) reset_peer(fa); });
        R.ver.allow(-1);
        const bool all = comes_true([&] { return R.sink.shares.load() == 3; });
        R.L.stop();
        const auto s = R.L.stats();
        check("SD18 the peer goes before the intake stop closes it, so no reply can be sent: its queued submits are still "
              "verified, its connection is closed once, no ban",
              !jid.empty() && order && all && s.closed == 1 && s.active == 0 && s.bans == 0,
              "shares=" + std::to_string(R.sink.shares.load()) + " closed=" + std::to_string(s.closed));
    }

    // ── SD19 the lane gate and the closed connection's queue ────────────────
    {
        Rig R(opts());
        check("SD19 listener up", R.up());
        int fa = -1;
        const std::string jid = R.login(fa, "127.0.0.77", "");
        std::string queued;
        for (std::uint32_t i = 0; i < 4; ++i) queued += submit_req(900 + i, jid, 9000 + i) + "\n";
        const bool order = R.stop_held(fa, queued, [] {});
        const bool second = comes_true([&] { return R.ver.hashes.load() == 2; });   // held in the second verification
        R.L.set_lane_suspended(true);
        R.ver.allow(-1);
        const bool all = comes_true([&] { return R.sink.shares.load() == 4; });
        R.L.stop();
        const auto s = R.L.stats();
        check("SD19 the lane gate closed after the intake stop: the submit in verification and the two behind it reach the "
              "sink all the same; no session is left to disconnect",
              !jid.empty() && order && second && all && R.ver.hashes.load() == 4 && s.rejected_submits == 0 &&
                  s.suspend_disconnects == 0 && s.stop_closed == 1,
              "refused=" + std::to_string(s.rejected_submits) + " hashed=" + std::to_string(R.ver.hashes.load()) +
                  " shares=" + std::to_string(R.sink.shares.load()));
        ::close(fa);

        Rig Q(opts());
        check("SD19 listener up (gate closed before the last read)", Q.up());
        int fb = -1;
        const std::string jb = Q.login(fb, "127.0.0.78", "");
        const bool order2 = Q.stop_held(fb, submit_req(910, jb, 9100) + "\n" + submit_req(911, jb, 9101) + "\n", [&] {
            send_line(fb, submit_req(912, jb, 9102));
            Q.L.set_lane_suspended(true);
        });
        Q.ver.allow(-1);
        const bool all2 = comes_true([&] { return Q.sink.shares.load() == 3; });
        Q.L.stop();
        const auto t = Q.L.stats();
        check("SD19 the lane gate closed before the last read: the submit in it and the queued one are verified all the same",
              !jb.empty() && order2 && all2 && Q.ver.hashes.load() == 3 && t.rejected_submits == 0 &&
                  t.suspend_disconnects == 0 && t.stop_closed == 1,
              "refused=" + std::to_string(t.rejected_submits) + " hashed=" + std::to_string(Q.ver.hashes.load()));
        ::close(fb);
    }

    // ── SD20 stop_intake with no running loop ───────────────────────────────
    {
        Rig R(opts());
        check("SD20 listener up", R.up());
        int fa = -1;
        const std::string jid = R.login(fa, "127.0.0.79", "");
        R.L.request_stop();
        const bool ended = comes_true([&] { return !R.L.running(); });
        R.L.stop_intake();
        const bool closed = fa >= 0 && closed_within(fa, 3000);
        const int fb = dial_from("127.0.0.79", R.L.bound_port());
        const auto s = R.L.stats();
        check("SD20 with the loop ended stop_intake closes the miner's connection and the listening socket itself",
              !jid.empty() && ended && closed && fb < 0 && s.stop_closed == 1 && s.active == 0,
              "closed by the stop=" + std::to_string(s.stop_closed));
        if (fb >= 0) ::close(fb);
        ::close(fa);
        R.L.stop();
    }

    // ── SD21 a connection that ends keeps its queue ─────────────────────────
    {
        // Two submits read together: the newer one, 1001, is held in its verification with 1000 queued behind it, then
        // `end` happens; the connection is closed before 1000 is verified. `judged`: the submits verified in all. Of them
        // 1001 alone can have a reply.
        const auto ends = [&](const char* what, const o2::StratumListenerOptions& o, const char* src, int judged,
                              std::uint64_t bans, const char* why,
                              const std::function<void(int& fd, const std::string& jid)>& end) {
            Rig R(o);
            check((std::string("SD21 listener up (") + what + ")").c_str(), R.up());
            int fa = -1;
            const std::string jid = R.login(fa, src, "");
            R.ver.allow(0);
            send_raw(fa, submit_req(1000, jid, 10000) + "\n" + submit_req(1001, jid, 10001) + "\n");
            const bool held = comes_true([&] { return R.ver.hashes.load() == 1; });
            end(fa, jid);
            R.ver.allow(1);
            const bool closed = comes_true([&] { return R.L.stats().closed == 1 && R.ver.hashes.load() == 2; });
            const int before = R.sink.shares.load();   // the second one is in its verification, the connection closed
            bool eof = fa < 0;
            const std::string seen = fa >= 0 ? lines_to_eof(fa, 3000, eof) : std::string();
            R.ver.allow(-1);
            const bool all = comes_true([&] { return R.sink.shares.load() == judged; });
            R.L.stop();
            const auto s = R.L.stats();
            const std::vector<std::string> log = R.L.drain_log();
            check((std::string("SD21 ") + what + ": the queued submit and those read with the end are verified after the "
                   "close, once each").c_str(),
                  !jid.empty() && held && closed && before == 1 && all && R.ver.hashes.load() == judged &&
                      s.submits_duplicate == 0 && s.closed == 1 && s.stop_closed == 0 && s.active == 0,
                  "shares=" + std::to_string(R.sink.shares.load()) + " hashed=" + std::to_string(R.ver.hashes.load()) +
                      " closed=" + std::to_string(s.closed) + " duplicates=" + std::to_string(s.submits_duplicate));
            check((std::string("SD21 ") + what + ": no reply and no ban for them, the log names the end and the number that "
                   "stays").c_str(),
                  eof && seen.find("\"id\":1000,") == std::string::npos && seen.find("\"id\":1002,") == std::string::npos &&
                      s.bans == bans && count_lines(log, why) == 1 &&
                      count_lines(log, "; " + std::to_string(judged - 1) + " queued submit(s) stay to be verified") == 1 &&
                      count_lines(log, "malformed fields") == 0,
                  "bans=" + std::to_string(s.bans) + " replies='" + seen + "'");
            if (fa >= 0) ::close(fa);
        };
        ends("the peer goes", opts(), "127.0.0.86", 3, 0, "closed: peer closed", [](int& fd, const std::string& jid) {
            const std::string half = submit_req(1003, jid, 10003);
            send_raw(fd, submit_req(1002, jid, 10002) + "\n" + half.substr(0, half.size() / 2));
            ::shutdown(fd, SHUT_WR);
        });
        ends("a reply cannot be sent", opts(), "127.0.0.87", 2, 0, "failed: ", [](int& fd, const std::string&) {
            reset_peer(fd);
            fd = -1;
        });
        ends("a line is refused", opts(), "127.0.0.88", 4, 0, "closed: malformed JSON", [](int& fd, const std::string& jid) {
            // the first of the three is dispatched before the refused line: it is not taken a second time
            send_raw(fd, submit_req(1002, jid, 10002) + "\n{\n" + submit_req(1003, jid, 10003) + "\n");
        });
        auto budget = opts();
        budget.submit_burst = 4;   // as in SD3: the first two take two of the four, and the one verified gives its own back
        budget.submit_rate = 0;
        ends("the submit budget's ban", budget, "127.0.0.89", 5, 1, "closed: banned: ", [](int& fd, const std::string& jid) {
            std::string more;
            for (std::uint32_t i = 2; i < 6; ++i) more += submit_req(1000 + i, jid, 10000 + i) + "\n";
            send_raw(fd, more);
        });
    }

    // ── SD22 the open connections' submits first ────────────────────────────
    // The open one is the last that logged in, and two closed ones wait before it: neither the order of the logins nor a
    // round over all of them would take it first.
    {
        Rig R(opts());
        check("SD22 listener up", R.up());
        int f1 = -1, f2 = -1, f3 = -1, fy = -1;
        const std::string j1 = R.login(f1, "127.0.0.91", "");
        const std::string j2 = R.login(f2, "127.0.0.92", "");
        const std::string j3 = R.login(f3, "127.0.0.93", "");
        const std::string jy = R.login(fy, "127.0.0.90", "");
        R.ver.allow(0);
        send_raw(f1, submit_req(1100, j1, 11000) + "\n" + submit_req(1101, j1, 11001) + "\n");
        const bool held = comes_true([&] { return R.ver.hashes.load() == 1; });
        send_line(f2, submit_req(1110, j2, 11010));
        send_line(f3, submit_req(1130, j3, 11030));
        ::shutdown(f1, SHUT_WR);
        ::shutdown(f2, SHUT_WR);
        ::shutdown(f3, SHUT_WR);
        R.ver.allow(1);
        const bool closed = comes_true([&] { return R.L.stats().closed == 3 && R.ver.hashes.load() == 2; });
        send_line(fy, submit_req(1120, jy, 11020));   // unread while the first closed connection's submit is verified
        R.ver.allow(3);
        const std::string told = read_line(fy, 3000);
        const int shares = R.sink.shares.load();
        R.ver.allow(-1);
        const bool all = comes_true([&] { return R.sink.shares.load() == 5; });
        R.L.stop();
        check("SD22 an open connection's submit is verified before the next one of a closed connection that waited longer; "
              "that one follows",
              !jy.empty() && !j1.empty() && !j2.empty() && !j3.empty() && held && closed && reply_to(told, 1120) &&
                  !is_error(told) && shares == 3 && all && R.L.stats().bans == 0,
              "told='" + told.substr(0, 60) + "' shares then=" + std::to_string(shares) + " in all=" +
                  std::to_string(R.sink.shares.load()));
        for (const int fd : {f1, f2, f3, fy})
            if (fd >= 0) ::close(fd);
    }

    // ── SD23 the bound on what waits, and the freed place ───────────────────
    {
        auto o = opts();
        o.max_clients = 1;           // test input: one place, so the total that may wait is 1 x 4
        o.max_pending_submits = 4;
        Rig R(o);
        check("SD23 listener up (one place, a queue of 4)", R.up());
        std::mutex jm;
        std::set<std::uint32_t> judged;   // guarded by jm: the nonces of the shares, as they were sent
        R.sink.then = [&](const strat::AcceptedShare& s) {
            std::uint32_t sent = 0;
            for (int i = 0; i < 4; ++i) sent = (sent << 8) | ((s.nonce >> (8 * i)) & 0xffu);   // its bytes came as written
            std::lock_guard<std::mutex> lk(jm);
            judged.insert(sent);
        };
        int fa = -1, fb = -1;
        const std::string ja = R.login(fa, "127.0.0.93", "");
        R.ver.allow(0);
        send_line(fa, submit_req(1200, ja, 12000));
        const bool held = comes_true([&] { return R.ver.hashes.load() == 1; });
        std::string four;
        for (std::uint32_t i = 1; i <= 4; ++i) four += submit_req(1200 + i, ja, 12000 + i) + "\n";
        send_raw(fa, four);
        ::shutdown(fa, SHUT_WR);
        R.ver.allow(1);
        const bool closed = comes_true([&] { return R.L.stats().closed == 1 && R.ver.hashes.load() == 2; });
        fb = dial_from("127.0.0.94", R.L.bound_port());
        send_line(fb, login_req(""));
        R.ver.allow(3);   // the login is read in the pass after the one that accepts
        const std::string jb = field_of(read_line(fb, 3000), "job_id");
        const bool wait_on = comes_true([&] { return R.ver.hashes.load() == 4; }) && R.sink.shares.load() == 3;
        check("SD23 with the only place taken by a connection that ended and three of its submits waiting, another miner is "
              "let in at once",
              !ja.empty() && held && closed && !jb.empty() && wait_on,
              "job='" + jb + "' shares=" + std::to_string(R.sink.shares.load()));
        four.clear();
        for (std::uint32_t i = 1; i <= 4; ++i) four += submit_req(1210 + i, jb, 12010 + i) + "\n";
        send_raw(fb, four);
        ::shutdown(fb, SHUT_WR);
        R.ver.allow(-1);
        const bool all = comes_true([&] { return R.sink.shares.load() == 8 && R.L.stats().closed == 2; });
        R.L.stop();
        const std::vector<std::string> log = R.L.drain_log();
        std::string last;   // of the last four: those that were verified
        {
            std::lock_guard<std::mutex> lk(jm);
            for (std::uint32_t i = 1; i <= 4; ++i)
                if (judged.count(12010 + i) != 0) last += std::to_string(i) + " ";
        }
        check("SD23 the submits of closed connections wait up to max_clients x max_pending_submits (4): one waits, three of "
              "the next four stay, the oldest goes and the log says so",
              all && R.ver.hashes.load() == 8 && last == "2 3 4 " &&
                  count_lines(log, "1 queued submit(s) dropped, not verified: 1 of closed connections wait already") == 1,
              "shares=" + std::to_string(R.sink.shares.load()) + " hashed=" + std::to_string(R.ver.hashes.load()) +
                  " of the last four " + last);
        if (fa >= 0) ::close(fa);
        if (fb >= 0) ::close(fb);
    }

    // ── SD24 the suspend edge closes first and judges after ─────────────────
    {
        Rig R(opts());
        check("SD24 listener up", R.up());
        int fa = -1, fb = -1;
        const std::string ja = R.login(fa, "127.0.0.95", "");
        const std::string jb = R.login(fb, "127.0.0.96", "");   // a session with nothing sent
        R.ver.allow(0);
        // read together: the newer one, 1301, is verified first
        send_raw(fa, submit_req(1300, ja, 13000) + "\n" + submit_req(1301, ja, 13001) + "\n");
        const bool held = comes_true([&] { return R.ver.hashes.load() == 1; });
        const auto pushes = R.L.stats().job_pushes;
        R.tpl.net_target = kMax;   // every submit verified after the first is a Monero block too
        send_raw(fa, submit_req(1302, ja, 13002) + "\n" + submit_req(1303, ja, 13003) + "\n");   // in the socket at the edge
        R.L.set_lane_suspended(true);
        R.L.notify_new_template();
        const int fc = dial_from("127.0.0.97", R.L.bound_port());
        send_line(fc, login_req(""));
        R.ver.allow(1);
        const bool closed = comes_true([&] { return R.L.stats().suspend_disconnects == 2 && R.ver.hashes.load() == 2; });
        bool eof_a = false, eof_b = false;
        const std::string seen_a = lines_to_eof(fa, 3000, eof_a);
        (void)lines_to_eof(fb, 3000, eof_b);
        const int before = R.sink.shares.load();
        check("SD24 at the suspend edge every session is closed while the next queued submit is still in its verification: no "
              "session waits for a hash",
              !ja.empty() && !jb.empty() && held && closed && eof_a && eof_b && before == 1 && reply_to(seen_a, 1301) &&
                  seen_a.find("\"id\":130") == seen_a.rfind("\"id\":130"),
              std::string(eof_a && eof_b ? "closed" : "open") + " shares=" + std::to_string(before) + " replies='" + seen_a + "'");
        R.ver.allow(-1);
        const bool all = comes_true([&] { return R.sink.shares.load() == 4; });
        const bool parked = comes_true([&] { return R.L.stats().parked_logins == 1; });
        const std::string told = read_line(fc, 300);   // test input: no job may come in this time
        const auto s = R.L.stats();
        check("SD24 the queued submit and the two its socket held at the edge are verified after the close, the Monero blocks "
              "among them reach the sink",
              all && R.ver.hashes.load() == 4 && R.sink.blocks.load() == 3 && s.rejected_submits == 0 && s.bans == 0,
              "shares=" + std::to_string(R.sink.shares.load()) + " blocks=" + std::to_string(R.sink.blocks.load()) +
                  " refused=" + std::to_string(s.rejected_submits));
        check("SD24 no job is given out after the edge: none pushed, a login parks",
              s.job_pushes == pushes && parked && told.empty() && s.logins == 2,
              "pushes +" + std::to_string(s.job_pushes - pushes) + " told='" + told.substr(0, 60) + "'");
        for (const int fd : {fa, fb, fc})
            if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    // ── SD25 the words about shares that do not count ───────────────────────
    {
        // Six submits, one after the other: the reason the sink gives for each ("": it counts).
        const std::vector<std::string> why = {"", "reason A", "reason A", "reason B", "", "reason A"};
        // The lines a miner gets for them (every reply is an OK), and what the listener counted and logged.
        struct Seen {
            bool ok = false;
            std::string lines;
            std::uint64_t rejected = 0, bans = 0, closed = 0, client = 0;
            std::size_t logged = 0;
            bool open = false;
        };
        const auto run = [&](const char* src, bool tell, bool words) {
            Seen out;
            auto o = opts();
            o.tell_not_counted = tell;
            Rig R(o);
            std::atomic<std::uint64_t> client{0};
            R.sink.then = [&](const strat::AcceptedShare& s) {
                client = s.client;
                const std::string& w = why[static_cast<std::size_t>(R.sink.shares.load() - 1) % why.size()];
                if (!words) return;
                if (w.empty()) R.L.share_counted(s.client);
                else R.L.share_not_counted(s.client, "share " + std::to_string(R.sink.shares.load()), w);
            };
            if (!R.up()) return out;
            int fd = -1;
            const std::string jid = R.login(fd, src, "");
            out.ok = !jid.empty();
            for (std::uint32_t i = 0; i < why.size(); ++i) {
                send_line(fd, submit_req(1400 + i, jid, 14000 + i));
                const std::string l = read_line(fd, 3000);
                out.ok = out.ok && reply_to(l, 1400 + i) && !is_error(l);
                out.lines += l + "\n";
                if (const std::string more = read_line(fd, 300); !more.empty()) out.lines += more + "\n";   // test input: 300 ms
            }
            out.open = !closed_within(fd, 200);
            const auto s = R.L.stats();
            out.rejected = s.rejected_submits;
            out.bans = s.bans;
            out.closed = s.closed;
            out.client = client.load();
            if (fd >= 0) ::close(fd);
            (void)comes_true([&] { return R.L.stats().closed == 1; });
            if (words) R.L.share_not_counted(out.client, "", "reason C");   // from another thread, the connection closed
            R.L.stop();
            const std::vector<std::string> log = R.L.drain_log();
            out.logged = count_lines(log, "client " + std::to_string(out.client) + " share NOT COUNTED: reason ");
            return out;
        };
        const Seen none = run("127.0.0.98", false, false), off = run("127.0.0.99", false, true), on = run("127.0.0.100", true, true);
        check("SD25 with the setting off a miner gets not one byte more than without any word, and the log has one line per "
              "share that did not count",
              none.ok && off.ok && !none.lines.empty() && off.lines == none.lines && off.logged == 5 && none.logged == 0,
              "logged " + std::to_string(off.logged) + " lines='" + off.lines.substr(0, 90) + "'");
        std::string want;
        {
            // the replies of the run without a word, and after the ones that need it the line: A, B, and A again after a
            // share that counted
            std::vector<std::string> replies;
            for (std::size_t p = 0, q = 0; (q = none.lines.find('\n', p)) != std::string::npos; p = q + 1)
                replies.push_back(none.lines.substr(p, q - p + 1));
            for (std::size_t i = 0; i < replies.size(); ++i) {
                want += replies[i];
                if (i == 1 || i == 3 || i == 5) want += o2::StratumListener::not_counted_line(why[i]);
            }
        }
        check("SD25 with it on the line follows the OK, once per reason until a share counts again",
              on.ok && on.lines == want && on.logged == 5, "lines='" + on.lines.substr(0, 260) + "'");
        const std::string line = o2::StratumListener::not_counted_line("reason A");
        check("SD25 the line has a method, an error with the text and no number as id; no share is counted as refused, no "
              "ban, the session lives",
              line.find("\"id\":null") != std::string::npos && line.find("\"method\":\"") != std::string::npos &&
                  line.find("\"error\":{\"message\":\"Share not counted: reason A.\"}") != std::string::npos &&
                  on.rejected == 0 && on.bans == 0 && on.closed == 0 && on.open && on.client != 0,
              line);
    }

    // ── SD26 the ended loop, opened again ───────────────────────────────────
    {
        auto o = opts();
        {
            Rig P(opts());   // for a port that is free now
            if (P.up()) o.bind_port = P.L.bound_port();
            P.L.stop();
        }
        Rig R(o);
        check("SD26 listener up", o.bind_port != 0 && R.up());
        int fa = -1;
        const std::string ja = R.login(fa, "127.0.0.101", "");
        R.ver.allow(0);
        send_raw(fa, submit_req(1500, ja, 15000) + "\n" + submit_req(1501, ja, 15001) + "\n");
        const bool held = comes_true([&] { return R.ver.hashes.load() == 1; });
        send_line(fa, submit_req(1502, ja, 15002));   // stays in the socket
        const bool runs = R.L.running() && !R.L.ended();
        R.L.request_stop();                           // the loop ends as after a failed poll()
        R.ver.allow(1);                               // the later verifications wait
        const bool ended = comes_true([&] { return R.L.ended(); });
        std::string again = "it does not return";
        std::atomic<bool> returned{false};
        std::thread main_loop([&] {
            again = R.L.reopen(std::chrono::milliseconds(0));
            returned = true;
        });
        const bool at_once = comes_true([&] { return returned.load(); });
        const int before = R.sink.shares.load();
        const bool open = R.L.running();
        R.ver.allow(-1);
        main_loop.join();
        const bool all = comes_true([&] { return R.sink.shares.load() == 3; });
        bool eof = false;
        (void)lines_to_eof(fa, 3000, eof);
        check("SD26 with the loop ended the port is open again before a queued submit is verified; the new loop verifies the "
              "queued one and the one its socket held, the connection is closed",
              !ja.empty() && held && runs && ended && at_once && before == 1 && open && again.empty() && all &&
                  R.ver.hashes.load() == 3 && eof && R.L.stats().bans == 0,
              "shares " + std::to_string(before) + " -> " + std::to_string(R.sink.shares.load()) + " said='" + again + "'");
        int fb = -1;
        const std::string jb = R.login(fb, "127.0.0.102", "");
        send_line(fb, submit_req(1510, jb, 15010));
        const std::string told = read_line(fb, 3000);
        check("SD26 the port is open again: a miner logs in and its share is accepted",
              R.L.running() && R.L.bound_port() == o.bind_port && !jb.empty() && reply_to(told, 1510) && !is_error(told),
              "told='" + told.substr(0, 60) + "'");
        R.ver.allow(R.ver.hashes.load());
        send_raw(fb, submit_req(1511, jb, 15011) + "\n" + submit_req(1512, jb, 15012) + "\n");
        const bool waits = comes_true([&] { return R.ver.hashes.load() == 5; });   // 1511 in its verification
        send_line(fb, submit_req(1513, jb, 15013));
        R.L.request_stop();
        R.ver.allow(5);
        const bool ended2 = comes_true([&] { return R.L.ended(); });
        R.L.stop_intake();   // the port is free and two submits stay queued
        R.ver.allow(-1);
        Rig Q(o);            // another one has the port meanwhile
        const bool taken = Q.up();
        const std::string refused = R.L.reopen(std::chrono::milliseconds(0));
        const bool still_down = !R.L.running();
        const int none = R.sink.shares.load();
        if (still_down) (void)R.L.reopen(std::chrono::milliseconds(kEventLimitMs));   // it ends with the queue
        const int both = R.sink.shares.load();
        Q.L.stop();
        const std::string later =
            R.L.running() ? std::string("the loop runs already") : R.L.reopen(std::chrono::milliseconds(0));
        check("SD26 a port that is taken is named, a call verifies the queued submits within the time it is given, and the next "
              "call opens the port once it is free",
              waits && ended2 && taken && refused.find("bind") != std::string::npos && still_down && none == 5 && both == 7 &&
                  later.empty() && R.L.running(),
              "refused='" + refused + "' later='" + later + "' shares " + std::to_string(none) + ", " + std::to_string(both));
        if (fa >= 0) ::close(fa);
        if (fb >= 0) ::close(fb);
        R.L.stop();
    }

    // ── SD27 the tries to open the port again go by time ────────────────────
    {
        struct Stub {   // what PortReopener asks of a listener
            o2::StratumListenerOptions o = opts();
            bool over = false;
            int tries = 0;
            long long judge_ms = 0;             // the time the tries were given, all together
            std::vector<std::string> answers;   // of the tries, in order; after the last "": it listens
            bool ended() const { return over; }
            std::string reopen(std::chrono::milliseconds judge) {
                judge_ms += judge.count();
                const std::string a = static_cast<std::size_t>(tries) < answers.size() ? answers[static_cast<std::size_t>(tries)] : "";
                ++tries;
                over = false;   // its thread was joined
                return a;
            }
            const o2::StratumListenerOptions& options() const { return o; }
            std::uint16_t bound_port() const { return 1; }
        };
        constexpr std::uint64_t kEvery = 1000;   // test input: the interval
        Stub l;
        l.answers = {"taken", "taken", "other", ""};
        o2::PortReopener port(kEvery);
        std::vector<std::string> lines;
        std::string tries;
        std::uint64_t t = 7 * kEvery;
        // the passes of one interval, ten of them: "<tries so far>/<lines so far> "
        const auto interval = [&] {
            for (int k = 0; k < 10; ++k, t += kEvery / 10) port.pass(l, t, [&](const std::string& s) { lines.push_back(s); });
            tries += std::to_string(l.tries) + "/" + std::to_string(lines.size()) + " ";
        };
        interval();        // never started
        l.over = true;
        interval();        // it ended: a try, the line of the end and the one of the reason
        interval();        // the same reason: no line
        interval();        // another reason
        interval();        // it listens again
        interval();        // it runs
        l.over = true;
        interval();        // it ended again
        check("SD27 ten passes inside one interval make one try to open the port again; the end, a new reason and the open port "
              "are said once each; a listener that was never started is left alone",
              tries == "0/0 1/2 2/2 3/3 4/4 4/4 5/6 " && lines.size() == 6 && l.judge_ms == 5 * static_cast<long long>(kEvery) &&
                  lines[0].find("thread has ended") != std::string::npos &&
                  lines[1].find("not open: taken") != std::string::npos && lines[2].find("not open: other") != std::string::npos &&
                  lines[3].find("listening again") != std::string::npos && lines[4] == lines[0] && lines[5] == lines[3],
              "tries/lines " + tries);
    }

    // ── SD28 the last look at a connection that ends ────────────────────────
    {
        auto o = opts();
        o.ban_score = o.bad_share_points;   // the first bad share bans
        Rig R(o);
        check("SD28 listener up (a ban at the first bad share)", R.up());
        R.ver.low_from = 1;
        R.ver.low_to = 1;
        int fa = -1;
        const std::string ja = R.login(fa, "127.0.0.103", "");
        R.ver.allow(0);
        send_line(fa, submit_req(1600, ja, 16000));
        const bool held = comes_true([&] { return R.ver.hashes.load() == 1; });
        send_raw(fa, submit_req(1601, ja, 16001) + "\n" + submit_req(1602, ja, 16002) + "\n");   // unread at the ban
        R.ver.allow(-1);
        const bool all = comes_true([&] { return R.sink.shares.load() == 2; });
        bool eof = false;
        const std::string seen = fa >= 0 ? lines_to_eof(fa, 3000, eof) : std::string();
        const auto s = R.L.stats();
        check("SD28 the submits a banned connection's socket still holds are verified after the ban, with no reply",
              !ja.empty() && held && all && R.ver.hashes.load() == 3 && s.bans == 1 && s.closed == 1 && eof &&
                  seen.find("\"id\":1601,") == std::string::npos && seen.find("\"id\":1602,") == std::string::npos,
              "shares=" + std::to_string(R.sink.shares.load()) + " hashed=" + std::to_string(R.ver.hashes.load()) +
                  " bans=" + std::to_string(s.bans));
        if (fa >= 0) ::close(fa);
        R.L.stop();
    }
    {
        Rig R(opts());
        check("SD28 listener up", R.up());
        int fa = -1;
        const std::string ja = R.login(fa, "127.0.0.104", "");
        R.ver.allow(0);
        send_line(fa, submit_req(1610, ja, 16010));
        const bool held = comes_true([&] { return R.ver.hashes.load() == 1; });
        std::string bad = submit_req(1611, ja, 16011);
        bad.replace(bad.find("\"nonce\":\"") + 9, 8, "not hex!");
        send_raw(fa, bad + "\n" + submit_req(1612, std::string(1000, '0') + ja, 16012) + "\n");   // test input: 1,000 zeros
        ::shutdown(fa, SHUT_WR);
        R.ver.allow(-1);
        const bool all = comes_true([&] { return R.sink.shares.load() == 2 && R.L.stats().closed == 1; });
        R.L.stop();
        const std::vector<std::string> log = R.L.drain_log();
        check("SD28 of the submits a connection leaves one that does not parse goes at its close, one whose job id has a "
              "thousand leading zeros stays and counts",
              !ja.empty() && held && all && R.ver.hashes.load() == 2 && R.L.stats().rejected_submits == 1 &&
                  count_lines(log, "; 1 queued submit(s) stay to be verified") == 1 && count_lines(log, "malformed fields") == 0,
              "shares=" + std::to_string(R.sink.shares.load()) + " refused=" +
                  std::to_string(R.L.stats().rejected_submits));
        if (fa >= 0) ::close(fa);
    }

    // ── SD29 a proven share gives its token back ────────────────────────────
    {
        Rig R(opts());
        std::atomic<long long> off_us{0};
        const auto base = Clock::now();
        R.L.set_now_fn([&] { return base + std::chrono::microseconds(off_us.load()); });
        check("SD29 listener up (defaults, test clock)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.105", "");
        const double step = 1.0 / (10.0 * o2::kStratumSubmitRate);   // 10 x the refill
        int oks = 0;
        for (std::uint32_t i = 0; i < 300; ++i) {
            off_us = static_cast<long long>(double(i) * step * 1e6);
            const int one = answered(fd, 4000 + i, jid, 40000 + i, 1, "");
            oks += one;
            if (one == 0) break;
        }
        const auto s = R.L.stats();
        check("SD29 300 proven shares at 10 x the refill are all verified and accepted: no ban, none over the budget",
              !jid.empty() && oks == 300 && R.ver.hashes.load() == 300 && s.submits_over_budget == 0 && s.bans == 0 && s.closed == 0,
              "ok=" + std::to_string(oks) + " hashes=" + std::to_string(R.ver.hashes.load()) + " over=" +
                  std::to_string(s.submits_over_budget) + " bans=" + std::to_string(s.bans));
        R.ver.good = false;
        const int lows = answered(fd, 4400, jid, 44000, 3, "Low diff share");
        const bool closed = closed_within(fd, kEventLimitMs);
        check("SD29 the third bad share in a row behind them bans the connection", lows == 3 && closed && R.L.stats().bans == 1,
              "lows=" + std::to_string(lows) + " bans=" + std::to_string(R.L.stats().bans));
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }
    {
        Rig R(opts());
        const auto base = Clock::now();
        R.L.set_now_fn([&] { return base; });   // no refill
        check("SD29 listener up (defaults, the test clock stands)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.128", "");
        int goods = 0, weak = 0;   // answered OK; hashed and answered as too weak
        for (std::uint32_t i = 0; i < 300; ++i) {
            const bool good = i % 4 != 3;   // three good ones lift the score of a weak one to 0 again
            R.ver.good = good;
            const int one = answered(fd, 4100 + i, jid, 41000 + i, 1, good ? "" : "Low diff share");
            if (one == 0) break;
            ++(good ? goods : weak);
        }
        const bool closed = closed_within(fd, kEventLimitMs);
        const auto s = R.L.stats();
        check("SD29 three good shares and a weak one, again and again: 24 weak ones are hashed, their tokens are gone, and the "
              "next submit is over the budget; no more hashes are wasted than the budget allows",
              !jid.empty() && goods == 72 && weak == 24 && closed && R.ver.hashes.load() == 96 && s.submits_over_budget == 1 &&
                  s.bans == 1,
              "good=" + std::to_string(goods) + " weak=" + std::to_string(weak) + " hashes=" +
                  std::to_string(R.ver.hashes.load()) + " over=" + std::to_string(s.submits_over_budget));
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    // ── SD30 a proven share on a job that was taken back ────────────────────
    {
        auto o = opts();
        o.submit_burst = 4;   // as in SD3
        o.submit_rate = 0;
        Rig R(o);
        check("SD30 listener up (budget 4, no refill)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.106", "");
        R.tpl.withdrawn = true;
        const int stale = answered(fd, 4500, jid, 45000, 6, "Stale share");   // two more than the budget
        const auto s = R.L.stats();
        check("SD30 six proven shares on a job that was taken back: each is hashed and answered \"Stale share\", and gives its "
              "token back, so a budget of four holds them",
              !jid.empty() && stale == 6 && R.ver.hashes.load() == 6 && R.sink.shares.load() == 0 && s.bans == 0 && s.closed == 0,
              "stale=" + std::to_string(stale) + " hashes=" + std::to_string(R.ver.hashes.load()) + " bans=" +
                  std::to_string(s.bans));
        R.tpl.gone = true;
        const int unhashed = answered(fd, 4510, jid, 45100, 4, "Stale share");
        send_line(fd, submit_req(4514, jid, 45104));
        const bool closed = closed_within(fd, kEventLimitMs);
        check("SD30 with the template gone nothing is hashed and no token comes back: four are answered \"Stale share\", the "
              "fifth is over the budget",
              unhashed == 4 && closed && R.ver.hashes.load() == 6 && R.L.stats().bans == 1,
              "told=" + std::to_string(unhashed) + " hashes=" + std::to_string(R.ver.hashes.load()));
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    // ── SD31 a share this node could not hash ───────────────────────────────
    {
        auto o = opts();
        o.submit_burst = 4;   // as in SD3
        o.submit_rate = 0;
        Rig R(o);
        check("SD31 listener up (budget 4, no refill)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.107", "");
        R.ver.keyed = false;
        const int unchecked = answered(fd, 4600, jid, 46000, 6, "Couldn't check PoW");   // two more than the budget
        R.ver.keyed = true;
        const int ok = answered(fd, 4610, jid, 46100, 1, "");
        const auto s = R.L.stats();
        check("SD31 six shares that this node cannot hash give their tokens back; the next one, hashed, is accepted",
              !jid.empty() && unchecked == 6 && ok == 1 && s.bans == 0 && s.closed == 0,
              "unchecked=" + std::to_string(unchecked) + " ok=" + std::to_string(ok) + " bans=" + std::to_string(s.bans));
        const int again = answered(fd, 4620, jid, 46000, 6, "");   // the same six
        const auto t = R.L.stats();
        check("SD31 the six come again and are hashed and accepted, none of them called repeated",
              again == 6 && R.ver.hashes.load() == 7 && t.submits_duplicate == 0 && t.bans == 0 && t.closed == 0,
              "ok=" + std::to_string(again) + " hashes=" + std::to_string(R.ver.hashes.load()) + " repeated=" +
                  std::to_string(t.submits_duplicate));
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    // ── SD32 a finished work gives one token back ───────────────────────────
    {
        auto o = opts();
        o.bad_share_points = 0;   // the budget alone: 20 repeated shares would end the connection by their points
        Rig R(o);
        const auto base = Clock::now();
        R.L.set_now_fn([&] { return base; });   // no refill
        check("SD32 listener up (no points for a repeated share, the test clock stands)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.108", "");
        const int oks = answered(fd, 4700, jid, 47000, 300, "");
        int again = 0;   // the first of them and every 15th after it: 20 of the 24 tokens, for a repeated share gives none back
        for (std::uint32_t k = 0; k < 20; ++k) again += answered(fd, 5000 + k, jid, 47000 + 15 * k, 1, "Duplicate share");
        check("SD32 20 of 300 proven shares, sent again, are refused as repeated, whichever they are: the work gave its token "
              "back once",
              !jid.empty() && oks == 300 && again == 20 && R.ver.hashes.load() == 300 && R.L.stats().bans == 0,
              "ok=" + std::to_string(oks) + " repeated=" + std::to_string(again) + " hashes=" +
                  std::to_string(R.ver.hashes.load()));
        std::string newest;
        for (std::uint32_t k = 0; k < strat::XmrStratumSession::JOBS_RING; ++k) {   // as many new jobs as the ring holds
            R.tpl.tid = 2 + k;
            R.L.notify_new_template();
            newest = field_of(read_line(fd, kEventLimitMs), "job_id");
        }
        const int fresh = answered(fd, 5030, newest, 47000, 1, "");
        send_line(fd, submit_req(5031, jid, 47000));
        const std::string late = read_line(fd, kEventLimitMs);
        check("SD32 once its job has left the session's ring the pair is forgotten: the share is stale, not repeated, and not "
              "hashed; the connection stays",
              !newest.empty() && newest != jid && fresh == 1 && reply_to(late, 5031) &&
                  late.find("Stale share") != std::string::npos && R.ver.hashes.load() == 301 && R.L.stats().closed == 0,
              "newest=" + newest + " late='" + late.substr(0, 80) + "' hashes=" + std::to_string(R.ver.hashes.load()));
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    // ── SD33 the token at --stratum-min-diff-shift 3 ────────────────────────
    {
        const std::uint64_t d = 1000000;   // the lane difficulty of the stub's templates
        const auto b = pbs::stratum_budget_of(d, 3);
        Rig R(opts());
        const auto base = Clock::now();
        R.L.set_now_fn([&] { return base; });   // no refill
        if (b) R.L.set_stratum_budget(b->min_diff, b->refill_per_t);
        check("SD33 listener up (min-diff d >> 3, the test clock stands)", b && b->min_diff == d / 8 && R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.109", "+" + std::to_string(d / 8));
        R.ver.weighs = true;
        R.ver.top = kMax / (d / 2);   // meets the job's target, not the lane's
        const int oks = answered(fd, 5100, jid, 51000, 30, "");   // more than the burst of 24
        const auto s = R.L.stats();
        check("SD33 at shift 3 a share that meets its job's target, an eighth of the lane's difficulty, gives its token back",
              !jid.empty() && oks == 30 && R.ver.hashes.load() == 30 && s.submits_over_budget == 0 && s.bans == 0,
              "ok=" + std::to_string(oks) + " over=" + std::to_string(s.submits_over_budget));
        R.ver.top = kMax / (d / 10);   // misses the job's target
        const int lows = answered(fd, 5200, jid, 52000, 3, "Low diff share");
        const bool closed = closed_within(fd, kEventLimitMs);
        check("SD33 a hash that misses the job's target proves nothing there: the third in a row bans",
              lows == 3 && closed && R.L.stats().bans == 1, "lows=" + std::to_string(lows));
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    // ── SD34 a full queue at the defaults ───────────────────────────────────
    {
        Rig R(opts());
        const auto base = Clock::now();
        R.L.set_now_fn([&] { return base; });   // no refill
        check("SD34 listener up (defaults, the test clock stands)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.110", "");
        R.ver.allow(0);
        send_line(fd, submit_req(6000, jid, 60000));
        const bool held = comes_true([&] { return R.ver.hashes.load() == 1; });
        std::string burst, want = "+0 ";
        for (std::uint32_t i = 1; i <= 30; ++i) burst += submit_req(6000 + i, jid, 60000 + i) + "\n";   // six over the bound
        send_raw(fd, burst);
        R.ver.allow(-1);
        const std::string got = replies(fd, 6000, 31);
        for (int i = 1; i <= 6; ++i) want += "-" + std::to_string(i) + " ";
        for (int i = 30; i > 6; --i) want += "+" + std::to_string(i) + " ";
        const auto s = R.L.stats();
        check("SD34 of 30 shares at once the six oldest are answered busy, the 24 others verified, the newest first; no budget "
              "is exceeded, no ban",
              !jid.empty() && held && got == want && R.ver.hashes.load() == 25 && s.submits_busy == 6 &&
                  s.submits_over_budget == 0 && s.bans == 0 && s.closed == 0,
              "order=" + got + " bans=" + std::to_string(s.bans));
        const int later = answered(fd, 6040, jid, 60001, 1, "");   // the oldest of the six, sent again
        check("SD34 a share that went unverified is no repeated one when it comes again: it is verified",
              later == 1 && R.ver.hashes.load() == 26 && R.L.stats().submits_duplicate == 0,
              "hashes=" + std::to_string(R.ver.hashes.load()));
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    // ── SD35 a claimed Monero block in its connection's queue ───────────────
    {
        auto o = opts();
        o.max_pending_submits = 4;   // as in SD23
        Rig R(o);
        R.tpl.net_target = 1;   // test input: a result of zeros meets it, the hashes computed (top word 2) do not
        R.ver.weighs = true;
        R.ver.top = 2;
        check("SD35 listener up (a queue of 4, a Monero target)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.111", "");
        R.ver.allow(0);
        send_line(fd, submit_req(6100, jid, 61000, 'f'));
        const bool held = comes_true([&] { return R.ver.hashes.load() == 1; });
        std::string more = submit_req(6101, jid, 61001) + "\n";   // the oldest, and the only one that claims a block
        for (std::uint32_t i = 2; i <= 5; ++i) more += submit_req(6100 + i, jid, 61000 + i, 'f') + "\n";
        send_raw(fd, more);
        R.ver.allow(-1);
        const std::string got = replies(fd, 6100, 6);
        check("SD35 with the queue full the oldest submit that claims no Monero block is displaced; the one that claims one is "
              "verified first, though it is the oldest",
              !jid.empty() && held && got == "+0 -2 +1 +5 +4 +3 ", "order=" + got);
        R.ver.allow(5);
        send_line(fd, submit_req(6110, jid, 61010, 'f'));
        const bool held2 = comes_true([&] { return R.ver.hashes.load() == 6; });
        more.clear();
        for (std::uint32_t i = 11; i <= 14; ++i) more += submit_req(6100 + i, jid, 61000 + i) + "\n";
        more += submit_req(6115, jid, 61015, 'f') + "\n" + submit_req(6116, jid, 61016) + "\n";
        send_raw(fd, more);
        R.ver.allow(-1);
        const std::string got2 = replies(fd, 6100, 7);
        check("SD35 with every queued submit claiming a Monero block one that claims none goes itself, and the oldest claim goes "
              "for a new one; no claim is believed: no block reaches the sink",
              held2 && got2 == "+10 -15 -11 +16 +14 +13 +12 " && R.sink.blocks.load() == 0 && R.sink.shares.load() == 10 &&
                  R.L.stats().network_blocks == 0,
              "order=" + got2 + " blocks=" + std::to_string(R.sink.blocks.load()));
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    // ── SD36 a claimed Monero block across the connections ──────────────────
    {
        Order order;
        Rig R(opts());
        R.sink.then = [&](const strat::AcceptedShare& s) { order.add(s); };
        R.tpl.net_target = 1;   // as in SD35
        R.ver.weighs = true;
        R.ver.top = 2;
        check("SD36 listener up", R.up());
        int f1 = -1, f2 = -1, f3 = -1;
        const std::string j1 = R.login(f1, "127.0.0.112", "");
        const std::string j2 = R.login(f2, "127.0.0.113", "");
        const std::string j3 = R.login(f3, "127.0.0.114", "");
        R.ver.allow(0);
        send_line(f1, submit_req(6200, j1, 1, 'f'));
        const bool held = comes_true([&] { return R.ver.hashes.load() == 1; });
        send_raw(f2, submit_req(6210, j2, 1, 'f') + "\n" + submit_req(6211, j2, 2, 'f') + "\n");
        send_raw(f3, submit_req(6220, j3, 1, 'f') + "\n" + submit_req(6221, j3, 2) + "\n" + submit_req(6222, j3, 3) + "\n");
        R.ver.allow(-1);
        const bool all = comes_true([&] { return R.sink.shares.load() == 6; });
        check("SD36 a connection with a submit that claims a Monero block goes before the others, once a turn: its second claim "
              "waits for the next turn",
              !j1.empty() && !j2.empty() && !j3.empty() && held && all && order.text() == "1:1 3:3 2:2 3:2 2:1 3:1 ",
              "order=" + order.text());
        for (const int fd : {f1, f2, f3})
            if (fd >= 0) ::close(fd);
        R.L.stop();
    }
    {
        Order order;
        Rig R(opts());
        R.sink.then = [&](const strat::AcceptedShare& s) { order.add(s); };
        R.tpl.net_target = 1;   // as in SD35
        R.ver.weighs = true;
        R.ver.top = 2;
        check("SD36 listener up (closed connections)", R.up());
        int f1 = -1, f2 = -1, f3 = -1, f4 = -1;
        const std::string j1 = R.login(f1, "127.0.0.115", "");
        const std::string j2 = R.login(f2, "127.0.0.116", "");
        const std::string j3 = R.login(f3, "127.0.0.117", "");
        const std::string j4 = R.login(f4, "127.0.0.118", "");
        R.ver.allow(0);
        send_line(f1, submit_req(6300, j1, 1, 'f'));
        const bool held = comes_true([&] { return R.ver.hashes.load() == 1; });
        send_raw(f2, submit_req(6310, j2, 1, 'f') + "\n" + submit_req(6311, j2, 2, 'f') + "\n");
        send_line(f3, submit_req(6320, j3, 1));
        send_line(f4, submit_req(6330, j4, 1));
        ::shutdown(f3, SHUT_WR);
        ::shutdown(f4, SHUT_WR);
        R.ver.allow(-1);
        const bool all = comes_true([&] { return R.sink.shares.load() == 5; });
        check("SD36 of the closed connections one submit that claims a Monero block goes before the open ones a turn",
              !j1.empty() && !j2.empty() && !j3.empty() && !j4.empty() && held && all && R.L.stats().closed == 2 &&
                  order.text() == "1:1 3:1 2:2 4:1 2:1 ",
              "order=" + order.text());
        for (const int fd : {f1, f2, f3, f4})
            if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    // ── SD37 how far a connection is read without a verdict ─────────────────
    {
        // `n` replies: how many are busy, how many of another kind.
        const auto count = [&](int fd, int n) {
            std::pair<int, int> k{0, 0};
            for (int i = 0; i < n; ++i) {
                const std::string l = read_line(fd, kEventLimitMs);
                if (l.empty() || l == "<EOF>") break;
                ++(l.find("Busy") != std::string::npos ? k.first : k.second);
            }
            return k;
        };
        const auto many = [&](const std::string& jid) {
            std::string out;
            for (std::uint32_t i = 1; i <= 300; ++i) out += submit_req(6400 + i, jid, 64000 + i) + "\n";
            return out;
        };
        {
            Rig R(opts());
            const auto base = Clock::now();
            R.L.set_now_fn([&] { return base; });   // no refill
            check("SD37 listener up (defaults, the test clock stands)", R.up());
            int fd = -1;
            const std::string jid = R.login(fd, "127.0.0.119", "");
            R.ver.allow(0);
            send_line(fd, submit_req(6400, jid, 64000));
            const bool held = comes_true([&] { return R.ver.hashes.load() == 1; });
            send_raw(fd, many(jid));
            R.ver.allow(1);
            const bool two = comes_true([&] { return R.ver.hashes.load() == 2; });
            const auto s1 = R.L.stats();
            R.ver.allow(2);
            const bool three = comes_true([&] { return R.ver.hashes.load() == 3; });
            const auto s2 = R.L.stats();
            check("SD37 of 300 submits at once 24 are queued and 24 displaced, the rest is not read; the next verdict lets the "
                  "place it freed be filled and 24 more be displaced",
                  !jid.empty() && held && two && three && s1.submits == 1 + 48 && s1.submits_busy == 24 &&
                      s2.submits == 1 + 48 + 25 && s2.submits_busy == 48,
                  "read " + std::to_string(s1.submits) + ", " + std::to_string(s2.submits) + " displaced " +
                      std::to_string(s1.submits_busy) + ", " + std::to_string(s2.submits_busy));
            R.ver.allow(-1);
            const auto [busy, told] = count(fd, 301);
            const auto s = R.L.stats();
            check("SD37 in the end every one of them is answered, the connection neither banned nor closed",
                  busy + told == 301 && told == R.ver.hashes.load() && static_cast<std::uint64_t>(busy) == s.submits_busy &&
                      s.submits_over_budget == 0 && s.bans == 0 && s.closed == 0,
                  "busy=" + std::to_string(busy) + " verified=" + std::to_string(told) + " bans=" + std::to_string(s.bans) +
                      " closed=" + std::to_string(s.closed));
            if (fd >= 0) ::close(fd);
            R.L.stop();
        }
        // `more`: submits displaced at the least (over the burst: a verdict came and let it displace again)
        const auto answers = [&](const char* what, const o2::StratumListenerOptions& o, const char* src, bool keyed,
                                 int more) {
            Rig R(o);
            check((std::string("SD37 listener up (") + what + ")").c_str(), R.up());
            int fd = -1;
            const std::string jid = R.login(fd, src, "");
            R.ver.keyed = keyed;
            send_raw(fd, many(jid));
            const auto [busy, told] = count(fd, 300);
            const auto s = R.L.stats();
            check((std::string("SD37 ") + what + ": every submit of 300 at once is answered, the connection neither banned nor "
                   "closed").c_str(),
                  !jid.empty() && busy + told == 300 && busy >= more && s.bans == 0 && s.closed == 0,
                  "busy=" + std::to_string(busy) + " told=" + std::to_string(told) + " bans=" + std::to_string(s.bans) +
                      " closed=" + std::to_string(s.closed));
            if (fd >= 0) ::close(fd);
            R.L.stop();
        };
        // one more than the burst: "Couldn't check PoW" is a verdict
        answers("no key for the job, so that no submit can be checked", opts(), "127.0.0.120", false, 25);
        auto small = opts();
        small.max_line_bytes = submit_req(6400, kNoJob, 64000).size();   // as in SD16: the inbound cap holds four of them
        answers("far more bytes than the inbound cap", small, "127.0.0.121", true, 0);
    }

    // ── SD38 a repeated submit and a full queue ─────────────────────────────
    {
        auto o = opts();
        o.max_pending_submits = 4;   // as in SD23
        Rig R(o);
        check("SD38 listener up (a queue of 4)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.122", "");
        R.ver.allow(0);
        send_line(fd, submit_req(6700, jid, 67000));
        const bool held = comes_true([&] { return R.ver.hashes.load() == 1; });
        std::string more;
        for (std::uint32_t i = 1; i <= 4; ++i) more += submit_req(6700 + i, jid, 67000 + i) + "\n";
        send_raw(fd, more + submit_req(6705, jid, 67002) + "\n");   // repeats 6702
        R.ver.allow(-1);
        const std::string got = replies(fd, 6700, 6);
        const auto s = R.L.stats();
        check("SD38 a repeated submit that meets a full queue is refused as repeated and displaces nobody",
              !jid.empty() && held && got == "+0 !5 +4 +3 +2 +1 " && s.submits_duplicate == 1 && s.submits_busy == 0,
              "order=" + got + " busy=" + std::to_string(s.submits_busy));
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    // ── SD39 the last read with the queue full ──────────────────────────────
    {
        Order order;
        auto o = opts();
        o.max_pending_submits = 4;   // as in SD23
        Rig R(o);
        R.sink.then = [&](const strat::AcceptedShare& s) { order.add(s); };
        R.tpl.net_target = 1;   // as in SD35
        R.ver.weighs = true;
        R.ver.top = 2;
        check("SD39 listener up (a queue of 4)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.123", "");
        R.ver.allow(0);
        send_line(fd, submit_req(6800, jid, 1, 'f'));
        const bool held = comes_true([&] { return R.ver.hashes.load() == 1; });
        std::string more = submit_req(6801, jid, 2) + "\n";   // the oldest, it claims a Monero block
        for (std::uint32_t i = 3; i <= 7; ++i) more += submit_req(6799 + i, jid, i, 'f') + "\n";
        send_raw(fd, more);
        ::shutdown(fd, SHUT_WR);
        R.ver.allow(-1);
        const bool all = comes_true([&] { return R.sink.shares.load() == 5 && R.L.stats().closed == 1; });
        bool eof = false;
        const std::string seen = fd >= 0 ? lines_to_eof(fd, 3000, eof) : std::string();
        const auto s = R.L.stats();
        check("SD39 of six submits read with the end of their connection and room for four the newest three stay and the oldest, "
              "which claims a Monero block: verified, that one first; nobody is told",
              !jid.empty() && held && all && eof && order.text() == "1:1 1:2 1:7 1:6 1:5 " && R.ver.hashes.load() == 5 &&
                  s.submits_busy == 2 && s.bans == 0 && seen.find("Busy") == std::string::npos,
              "order=" + order.text() + " busy=" + std::to_string(s.submits_busy) + " replies='" + seen + "'");
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    // ── SD40 a miner that leaves at "Busy" ──────────────────────────────────
    {
        Rig R(opts());
        check("SD40 listener up", R.up());
        int fd = -1, again = -1;
        const std::string jid = R.login(fd, "127.0.0.124", "");
        R.ver.allow(0);
        send_line(fd, submit_req(6900, jid, 69000));
        const bool held = comes_true([&] { return R.ver.hashes.load() == 1; });
        std::string more;
        for (std::uint32_t i = 1; i <= 25; ++i) more += submit_req(6900 + i, jid, 69000 + i) + "\n";   // one over the bound
        send_raw(fd, more);
        R.ver.allow(1);
        const std::string got = replies(fd, 6900, 2);
        if (fd >= 0) ::close(fd);   // what XMRig does at any error on its second pool entry
        R.ver.allow(-1);
        const std::string back = R.login(again, "127.0.0.124", "");
        const bool all = comes_true([&] { return R.sink.shares.load() == 25; });
        const auto s = R.L.stats();
        check("SD40 a miner that closes its connection at \"Busy\" loses the one submit it was told of: the 24 queued ones are "
              "verified, and its next login works at once",
              !jid.empty() && held && got == "+0 -1 " && !back.empty() && all && s.bans == 0 && s.refused_banned == 0,
              "order=" + got + " shares=" + std::to_string(R.sink.shares.load()) + " bans=" + std::to_string(s.bans));
        if (again >= 0) ::close(again);
        R.L.stop();
    }

    // ── SD41 no place for one more miner ────────────────────────────────────
    {
        auto o = opts();
        o.max_clients = 1;            // as in SD23
        o.full_line_every_s = 30;     // the node's status period
        Rig R(o);
        std::atomic<long long> off_ms{0};
        const auto base = Clock::now();
        R.L.set_now_fn([&] { return base + std::chrono::milliseconds(off_ms.load()); });
        check("SD41 listener up (one place, test clock)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.125", "");
        const auto refused = [&] {
            const int f = dial_from("127.0.0.126", R.L.bound_port());
            const bool closed = f >= 0 && closed_within(f, kEventLimitMs);
            if (f >= 0) ::close(f);
            return closed;
        };
        const bool three = refused() && refused() && refused();
        off_ms = 29999;
        const bool four = refused();
        off_ms = 30000;
        const bool five = refused();
        const auto s = R.L.stats();
        const std::vector<std::string> log = R.L.drain_log();
        check("SD41 with every place taken each further connection is closed and counted; the log has one line a status period",
              !jid.empty() && three && four && five && s.refused_full == 5 && s.connections == 1 && s.bans == 0 &&
                  count_lines(log, "all 1 places for miners are taken") == 2 && count_lines(log, "(5 connection(s) refused") == 1,
              "refused=" + std::to_string(s.refused_full) + " lines=" +
                  std::to_string(count_lines(log, "places for miners are taken")));
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }
    {
        auto o = opts();
        o.submit_burst = 4;   // as in SD3
        o.submit_rate = 0;
        Rig R(o);
        check("SD41 listener up (budget 4, no refill)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.127", "");
        const int told = answered(fd, 7000, kNoJob, 70000, 4, "Invalid job id");
        send_line(fd, submit_req(7004, kNoJob, 70004));
        const bool closed = closed_within(fd, kEventLimitMs);
        const auto real = R.L.stats();
        o2::StratumListenerStats s;   // a different number in each field the line prints
        s.submits_busy = 1;
        s.submits_duplicate = 2;
        s.submits_over_budget = 3;
        s.bans = 4;
        s.over_budget_bans = 5;
        s.login_timeouts = 6;
        s.refused_banned = 7;
        s.refused_full = 8;
        s.active = 9;
        const std::string line = o2::stratum_door_line(s, 10);
        check("SD41 the door line says what was not checked, who was banned and for want of what, and who was refused",
              !jid.empty() && told == 4 && closed && real.over_budget_bans == 1 && real.bans == 1 &&
                  line == "  miners' door: not checked busy=1 repeated=2 over-budget=3 | bans=4 (over budget 5, no login 6) | "
                          "refused banned=7 no-place=8 (places 9 of 10 taken)",
              line);
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    // ── SD42 a claimed Monero block past the bounds of a last read ──────────
    {
        // The submits 2 .. `plain` + 1 claim nothing, the next one claims a Monero block, one more behind it claims nothing
        // and the last one a block again; all are read with the end of their connection. `want`: the order of the
        // verifications.
        const auto leaves = [&](const char* what, const o2::StratumListenerOptions& o, const char* src, std::uint32_t plain,
                                const std::string& want, std::uint64_t busy, std::uint64_t over) {
            Order order;
            Rig R(o);
            R.sink.then = [&](const strat::AcceptedShare& s) { order.add(s); };
            R.tpl.net_target = 1;   // as in SD35
            R.ver.weighs = true;
            R.ver.top = 2;
            check((std::string("SD42 listener up (") + what + ")").c_str(), R.up());
            int fd = -1;
            const std::string jid = R.login(fd, src, "");
            R.ver.allow(0);
            send_line(fd, submit_req(7100, jid, 1, 'f'));
            const bool held = comes_true([&] { return R.ver.hashes.load() == 1; });
            std::string more;
            for (std::uint32_t i = 2; i <= plain + 1; ++i) more += submit_req(7100 + i, jid, i, 'f') + "\n";
            more += submit_req(7150, jid, plain + 2) + "\n" + submit_req(7151, jid, plain + 3, 'f') + "\n";
            more += submit_req(7152, jid, plain + 4) + "\n";
            send_raw(fd, more);
            ::shutdown(fd, SHUT_WR);
            R.ver.allow(-1);
            const bool all = comes_true([&] { return R.sink.shares.load() == 6 && R.L.stats().closed == 1; });
            R.L.stop();
            const auto s = R.L.stats();
            check((std::string("SD42 ") + what + ": the submit that claims a Monero block has a place of its own and is "
                   "verified first, the four queued ones after it; a second such one is left, nobody is banned").c_str(),
                  !jid.empty() && held && all && order.text() == want && R.ver.hashes.load() == 6 && s.submits_busy == busy &&
                      s.submits_over_budget == over && s.bans == 0,
                  "order=" + order.text() + " busy=" + std::to_string(s.submits_busy) + " over=" +
                      std::to_string(s.submits_over_budget));
            if (fd >= 0) ::close(fd);
        };
        auto stopped = opts();
        stopped.submit_burst = 4;   // as in SD3
        stopped.submit_rate = 0;
        stopped.max_pending_submits = 4;
        // 2-5 queued, 6-9 take their places: four displaced; 10, 12 and 13 are left, 11 has its own place
        leaves("read no further", stopped, "127.0.0.129", 9, "1:1 1:11 1:9 1:8 1:7 1:6 ", 8, 0);
        auto spent = stopped;
        spent.max_pending_submits = 24;
        // 2-5 take the four tokens; 6, 8 and 9 are over the budget, 7 has its own place
        leaves("over the budget", spent, "127.0.0.130", 5, "1:1 1:7 1:5 1:4 1:3 1:2 ", 0, 4);
    }

    // ── SD43 a claimed Monero block with the budget spent and nothing queued ─
    {
        // Four submits that prove nothing spend the budget; then `lines` in one write. `want`: the one verified.
        const auto spent = [&](const char* what, const char* src, const std::function<std::string(const std::string&)>& lines,
                               const std::string& want, std::uint64_t over) {
            auto o = opts();
            o.submit_burst = 4;   // as in SD3
            o.submit_rate = 0;
            Order order;
            Rig R(o);
            R.sink.then = [&](const strat::AcceptedShare& s) { order.add(s); };
            R.tpl.net_target = 1;   // as in SD35
            R.ver.weighs = true;
            R.ver.top = 2;
            check((std::string("SD43 listener up (") + what + ")").c_str(), R.up());
            int fd = -1;
            const std::string jid = R.login(fd, src, "");
            const int told = answered(fd, 7200, kNoJob, 1, 4, "Invalid job id");
            send_raw(fd, lines(jid));
            const bool closed = closed_within(fd, kEventLimitMs);
            const bool one = comes_true([&] { return R.sink.shares.load() == 1; });
            R.L.stop();
            const auto s = R.L.stats();
            check((std::string("SD43 ") + what + ": verified without its connection; the ban stands").c_str(),
                  !jid.empty() && told == 4 && closed && one && order.text() == want && R.ver.hashes.load() == 1 &&
                      s.submits_over_budget == over && s.over_budget_bans == 1 && s.bans == 1,
                  "order=" + order.text() + " hashes=" + std::to_string(R.ver.hashes.load()) + " over=" +
                      std::to_string(s.submits_over_budget) + " bans=" + std::to_string(s.bans));
            if (fd >= 0) ::close(fd);
        };
        spent("the submit that meets the spent budget claims a Monero block", "127.0.0.131",
              [](const std::string& jid) { return submit_req(7204, jid, 5) + "\n"; }, "1:5 ", 1);
        spent("one behind the submit that meets the spent budget claims a Monero block", "127.0.0.132",
              [](const std::string& jid) { return submit_req(7204, jid, 5, 'f') + "\n" + submit_req(7205, jid, 6) + "\n"; },
              "1:6 ", 2);
    }

    // ── SD44 a claimed Monero block and the total of the closed connections ──
    {
        auto o = opts();
        o.max_clients = 2;           // test input: the total that may wait is 2 x 4
        o.max_pending_submits = 4;
        Order order;
        Rig R(o);
        R.sink.then = [&](const strat::AcceptedShare& s) { order.add(s); };
        R.tpl.net_target = 1;   // as in SD35
        R.ver.weighs = true;
        R.ver.top = 2;
        check("SD44 listener up (two places, a queue of 4)", R.up());
        int f[4] = {-1, -1, -1, -1};
        std::string jid[4];
        jid[0] = R.login(f[0], "127.0.0.133", "");
        jid[1] = R.login(f[1], "127.0.0.133", "");
        R.ver.allow(0);
        send_line(f[0], submit_req(7300, jid[0], 1, 'f'));
        bool ok = comes_true([&] { return R.ver.hashes.load() == 1; });
        int begun = 1;
        // one pass of the loop: the verification under way ends, the sockets are served, the next one begins
        const auto pass = [&] {
            R.ver.allow(begun);
            ++begun;
            return comes_true([&] { return R.ver.hashes.load() == begun; });
        };
        // four submits, 11 to 14, and the end; `claim`: the last one, 19 then, claims a Monero block
        const auto leave = [&](int i, bool claim) {
            const std::uint32_t id = 7300 + 20 * static_cast<std::uint32_t>(i);
            std::string lines;
            for (std::uint32_t k = 1; k <= 3; ++k) lines += submit_req(id + k, jid[i], 10 + k, 'f') + "\n";
            lines += (claim ? submit_req(id + 9, jid[i], 19) : submit_req(id + 4, jid[i], 14, 'f')) + "\n";
            send_raw(f[i], lines);
            ::shutdown(f[i], SHUT_WR);
        };
        leave(0, false);
        leave(1, false);
        ok = ok && pass();   // eight wait, one of them is taken
        for (const int i : {2, 3}) {
            f[i] = dial_from("127.0.0.133", R.L.bound_port());
            send_line(f[i], login_req(""));
        }
        ok = ok && pass() && pass();   // accepted, then the logins are read: five wait
        for (const int i : {2, 3}) jid[i] = field_of(read_line(f[i], 3000), "job_id");
        leave(2, false);   // three of its four fill the total
        leave(3, true);
        ok = ok && pass();
        R.ver.allow(-1);
        const bool all = comes_true([&] { return R.sink.shares.load() == 13 && R.L.stats().closed == 4; });
        R.L.stop();
        const std::vector<std::string> log = R.L.drain_log();
        check("SD44 on a connection that ends with the total of the closed ones full the submit that claims a Monero block "
              "stays and is verified next; its three others go",
              !jid[0].empty() && !jid[1].empty() && !jid[2].empty() && !jid[3].empty() && ok && all &&
                  R.ver.hashes.load() == 13 &&
                  order.text() == "1:1 2:14 1:14 2:13 4:19 3:14 1:13 2:12 3:13 1:12 2:11 3:12 1:11 " &&
                  count_lines(log, "3 queued submit(s) dropped, not verified: 8 of closed connections wait already") == 1,
              "order=" + order.text());
        for (const int fd : f)
            if (fd >= 0) ::close(fd);
    }
    {
        auto o = opts();
        o.max_clients = 8;           // test input: the total that may wait is 8 x 1, and eight claims over it
        o.max_pending_submits = 1;
        Rig R(o);
        R.tpl.net_target = 1;   // as in SD35
        R.ver.weighs = true;
        R.ver.top = 2;
        check("SD44 listener up (eight places, a queue of 1)", R.up());
        std::vector<int> f(24, -1);
        std::vector<std::string> jid(24);
        for (std::size_t i = 0; i < 8; ++i) jid[i] = R.login(f[i], "127.0.0.134", "");
        R.ver.allow(0);
        send_line(f[0], submit_req(7400, jid[0], 1, 'f'));
        bool ok = comes_true([&] { return R.ver.hashes.load() == 1; });
        int begun = 1;
        const auto pass = [&] {   // as above
            R.ver.allow(begun);
            ++begun;
            return comes_true([&] { return R.ver.hashes.load() == begun; });
        };
        // three times eight connections end together, each with one claim; three passes lie between
        for (std::size_t wave = 0; wave < 3; ++wave) {
            for (std::size_t i = 8 * wave; wave > 0 && i < 8 * wave + 8; ++i) {
                f[i] = dial_from("127.0.0.134", R.L.bound_port());
                send_line(f[i], login_req(""));
            }
            if (wave > 0) ok = ok && pass() && pass();
            for (std::size_t i = 8 * wave; i < 8 * wave + 8; ++i) {
                if (wave > 0) jid[i] = field_of(read_line(f[i], 3000), "job_id");
                ok = ok && !jid[i].empty();
                send_raw(f[i], submit_req(7401, jid[i], 2) + "\n");
                ::shutdown(f[i], SHUT_WR);
            }
            ok = ok && pass();   // 7 wait then, 12, and 15
        }
        R.ver.allow(-1);
        const bool all = comes_true([&] { return R.sink.shares.load() == 23 && R.L.stats().closed == 24; });
        R.L.stop();
        const std::vector<std::string> log = R.L.drain_log();
        check("SD44 at most max_clients such submits (8) wait over the total (8): of the third eight two go and the log says so",
              ok && all && R.ver.hashes.load() == 23 && count_lines(log, "dropped, not verified") == 2 &&
                  count_lines(log, "1 queued submit(s) dropped, not verified: 16 of closed connections wait already") == 2,
              "shares=" + std::to_string(R.sink.shares.load()) + " dropped=" +
                  std::to_string(count_lines(log, "dropped, not verified")));
        for (const int fd : f)
            if (fd >= 0) ::close(fd);
    }

    // ── SD45 the queue handed over at the ordered stop ──────────────────────
    for (const int how : {0, 1, 2}) {
        const bool keyed = how != 1, stale = how == 2, kept = keyed && !stale;
        const std::string leg = kept ? "SD45 " : stale ? "SD45 (its job is taken back) " : "SD45 (no hash can be made) ";
        Rig R(opts());
        R.tpl.net_target = 1;   // test input: a result of zeros meets it, the hashes computed (top word 2) do not
        R.ver.weighs = true;
        R.ver.top = 2;
        check((leg + "listener up").c_str(), R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.145", "");
        R.ver.allow(0);
        send_line(fd, submit_req(7500, jid, 1, 'f'));
        const bool held = comes_true([&] { return R.ver.hashes.load() == 1; });
        // the last read of the stop finds these: two claim a Monero block, three do not
        send_raw(fd, submit_req(7501, jid, 11) + "\n" + submit_req(7502, jid, 21, 'f') + "\n" + submit_req(7503, jid, 22, 'f') +
                             "\n" + submit_req(7504, jid, 12) + "\n" + submit_req(7505, jid, 23, 'f') + "\n");
        std::thread stop([&] { R.L.stop_intake(); });
        (void)comes_true([&] { return R.L.intake_stopped(); });
        R.ver.allow(1);
        stop.join();
        const bool second = comes_true([&] { return R.ver.hashes.load() == 2; });   // the newest claim, held in its hash
        R.L.request_stop();
        R.ver.allow(2);
        const auto nonces = [](const std::vector<o2::StratumListener::Unjudged>& v) {
            std::string s;
            std::set<std::uint32_t> in;
            for (const auto& u : v) in.insert(u.template_id == 1 ? u.nonce >> 24 : 0);   // the nonce's bytes are sent as written
            for (const std::uint32_t x : in) s += std::to_string(x) + " ";
            return s + "of " + std::to_string(v.size());
        };
        const std::string first = nonces(R.L.take_over());
        const std::size_t claims = R.L.claims_queued();
        check((leg + "every submit that nobody has hashed is named once and stays queued").c_str(),
              !jid.empty() && held && second && first == "11 21 22 23 of 4" && claims == 1 && R.ver.hashes.load() == 2,
              first + ", claims " + std::to_string(claims));
        R.ver.allow(-1);
        R.ver.keyed = keyed;
        R.tpl.withdrawn = stale;
        const std::size_t drained = R.L.drain_claims();
        const std::string left = nonces(R.L.take_over());
        check((leg + "then the one that claims a Monero block is verified, and what has no verdict after that is named").c_str(),
              drained == 1 && R.L.claims_queued() == 0 && R.ver.hashes.load() == (keyed ? 3 : 2) &&
                  R.sink.shares.load() == (kept ? 3 : 2) && left == (kept ? "21 22 23 of 3" : "11 21 22 23 of 4"),
              left + ", drained " + std::to_string(drained));
        R.L.stop();
        const std::vector<std::string> log = R.L.drain_log();
        check((leg + "the listener's stop says that the queue was handed over").c_str(),
              count_lines(log, "3 queued submit(s) handed over, not verified") == 1 && count_lines(log, "dropped, not verified") == 0);
        if (fd >= 0) ::close(fd);
    }
    // 256 connections with 24 each, as many of closed ones, and of each of these 512 one claim more
    check("SD45 the most submits that the default options can have queued",
          o2::StratumListener::queue_most(o2::StratumListenerOptions{}) == 2 * 256 * 24 + 2 * 256);

    // ── SD46 a queued submit holds its job ──────────────────────────────────
    {
        Rig R(opts());
        check("SD46 listener up", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.146", "");
        R.ver.allow(0);
        send_line(fd, submit_req(7600, jid, 1));
        bool ok = jid == "00000001" && comes_true([&] { return R.ver.hashes.load() == 1; });
        send_raw(fd, submit_req(7601, jid, 2) + "\n" + submit_req(7602, jid, 3) + "\n");   // the newer one goes first
        R.ver.allow(1);
        ok = ok && comes_true([&] { return R.ver.hashes.load() == 2; });
        const bool holds = R.tpl.holds() == 2;   // the one in its hash and the one that waits
        R.tpl.gone_upto = 1;
        for (int k = 1; k <= static_cast<int>(strat::XmrStratumSession::JOBS_RING); ++k) {
            // the pass gives job k + 1 and then reads a submit on it, which goes before the one that waits
            R.tpl.tid = static_cast<std::uint32_t>(k + 1);
            R.L.notify_new_template();
            send_line(fd, submit_req(7602 + static_cast<std::uint32_t>(k), std::to_string(k + 1), 10));
            R.ver.allow(k + 1);
            ok = ok && comes_true([&] { return R.ver.hashes.load() == k + 2; });
        }
        send_line(fd, submit_req(7610, jid, 4));   // the same job, now: it is over for this one
        R.ver.allow(-1);
        const std::string late = reply_of(fd, 7610);
        const std::string told = reply_of(fd, 7601);
        check("SD46 a submit that waited until its job was let go by its session and by its source is verified and accepted; "
              "one that comes on that job now is stale",
              ok && holds && reply_to(told, 7601) && !is_error(told) && late.find("Stale share") != std::string::npos &&
                  R.sink.shares.load() == 7 && comes_true([&] { return R.tpl.holds() == 0; }),
              "told='" + told.substr(0, 80) + "' shares=" + std::to_string(R.sink.shares.load()) + " held=" +
                  std::to_string(R.tpl.holds()));
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }
    {
        auto o = opts();
        o.max_pending_submits = 4;   // as in SD23
        Rig R(o);
        check("SD46 listener up (a queue of 4)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.147", "");
        R.ver.allow(0);
        send_line(fd, submit_req(7620, jid, 1));
        const bool held = comes_true([&] { return R.ver.hashes.load() == 1; });
        std::string six;
        for (std::uint32_t i = 1; i <= 6; ++i) six += submit_req(7620 + i, jid, 1 + i) + "\n";
        send_raw(fd, six);
        ::shutdown(fd, SHUT_WR);
        R.ver.allow(1);
        const bool closed = comes_true([&] { return R.L.stats().closed == 1 && R.ver.hashes.load() == 2; });
        const int holds = R.tpl.holds();
        R.tpl.gone_upto = 1;
        R.ver.allow(-1);
        const bool all = comes_true([&] { return R.sink.shares.load() == 5 && R.tpl.holds() == 0; });
        check("SD46 of six submits that a closed connection leaves the four in its queue hold their job, the two displaced ones "
              "do not; the four count when the job is over for everybody else",
              !jid.empty() && held && closed && holds == 4 && all && R.ver.hashes.load() == 5,
              "held=" + std::to_string(holds) + " shares=" + std::to_string(R.sink.shares.load()));
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    // ── SD47 the jobs of the submits handed over at the stop ────────────────
    {
        Rig R(opts());
        check("SD47 listener up", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.148", "");
        const bool stopped = R.stop_held(fd, submit_req(7630, jid, 1) + "\n", [&] {
            send_raw(fd, submit_req(7631, jid, 2) + "\n" + submit_req(7632, jid, 3) + "\n" + submit_req(7633, jid, 4) + "\n");
        });
        const bool second = comes_true([&] { return R.ver.hashes.load() == 2; });
        R.L.request_stop();
        R.ver.allow(-1);
        std::vector<o2::StratumListener::Unjudged> left = R.L.take_over();
        R.L.stop();
        R.tpl.gone_upto = 1;
        const int holds = R.tpl.holds();
        strat::TemplateJob t;
        bool there = !left.empty();
        for (const auto& u : left) there = there && R.tpl.rebuild_blob(u.template_id, u.extra_nonce, t);
        const std::size_t named = left.size();
        left.clear();
        check("SD47 the submits handed over hold their job past the listener's stop, until the caller lets them go",
              !jid.empty() && stopped && second && named == 2 && holds == 2 && there && R.tpl.holds() == 0,
              "named=" + std::to_string(named) + " held=" + std::to_string(holds) + ", then " + std::to_string(R.tpl.holds()));
        if (fd >= 0) ::close(fd);
    }

    // ── SD48 shares that this node cannot hash ──────────────────────────────
    const int kPause = static_cast<int>(o2::StratumListenerOptions{}.hash_retry_ms);
    for (const bool throws : {false, true}) {
        const std::string leg = throws ? "SD48 (an exception) " : "SD48 ";
        auto o = opts();
        o.submit_burst = 4;   // as in SD3
        o.submit_rate = 0;
        Rig R(o);
        const auto base = Clock::now();
        std::atomic<int> at{0};
        R.L.set_now_fn([&] { return base + std::chrono::milliseconds(at.load()); });
        std::atomic<int> seeds{0};
        R.L.set_template_hook([&](const strat::TemplateJob&) { ++seeds; });
        check((leg + "listener up (budget 4, no refill, test clock)").c_str(), R.up());
        int fd = -1;
        const std::string jid = R.login(fd, throws ? "127.0.0.150" : "127.0.0.149", "");
        R.tpl.later = true;
        R.ver.throws = throws;
        R.ver.keyed = false;
        for (std::uint32_t i = 0; i < 6; ++i) {   // two more than the budget
            send_line(fd, submit_req(7700 + i, jid, 100 + i));
            (void)comes_true([&] { return R.ver.tries.load() == static_cast<int>(i) + 1; });
        }
        const bool wait = comes_true([&] { return R.L.stats().unhashed == 6; });
        const int keyed_before = seeds.load();
        at = kPause - 1;
        const std::string silent = read_line(fd, 300);   // several idle ticks (50 ms): no reply, no try
        const int early = R.ver.tries.load();
        at = kPause;
        const bool one = comes_true([&] { return R.ver.tries.load() == 7; });
        const std::string silent2 = read_line(fd, 300);
        check((leg + "six shares wait, more than the budget holds; nothing is replied; one try after the pause and no other "
                     "before the next, the seed asked for before it").c_str(),
              !jid.empty() && wait && silent.empty() && early == 6 && one && silent2.empty() && R.ver.tries.load() == 7 &&
                  seeds.load() == keyed_before + 1 && R.L.stats().bans == 0 && R.L.stats().closed == 0,
              "tries=" + std::to_string(R.ver.tries.load()) + " waiting=" + std::to_string(R.L.stats().unhashed) + " bans=" +
                  std::to_string(R.L.stats().bans) + " line='" + (silent + silent2).substr(0, 80) + "'");
        const int again = answered(fd, 7720, jid, 100, 6, "Couldn't check PoW");
        check((leg + "the same shares sent again meanwhile: told that none could be checked, no repeated one among them, none "
                     "queued twice").c_str(),
              again == 6 && R.L.stats().submits_duplicate == 0 && R.L.stats().unhashed == 6 && R.L.stats().bans == 0 &&
                  R.ver.tries.load() == 7,
              "told=" + std::to_string(again) + " waiting=" + std::to_string(R.L.stats().unhashed));
        R.ver.keyed = true;
        at = 2 * kPause;
        const std::string told = replies(fd, 7700, 6);
        const auto s = R.L.stats();
        check((leg + "once a hash is made they are all verified in that pause and accepted, each answered once").c_str(),
              told == "+5 +4 +3 +2 +1 +0 " && R.ver.hashes.load() == 6 && R.sink.shares.load() == 6 && s.unhashed == 0 &&
                  s.submits_duplicate == 0 && s.bans == 0,
              "order=" + told + " shares=" + std::to_string(R.sink.shares.load()));
        const int proven = answered(fd, 7740, jid, 200, 6, "");
        const std::vector<std::string> log = R.L.drain_log();
        check((leg + "the budget is whole after them: six more are accepted; the log says once that no hash could be made and "
                     "once that hashes are made again").c_str(),
              proven == 6 && R.L.stats().bans == 0 && count_lines(log, "ALARM: this node could not compute") == 1 &&
                  count_lines(log, "computes RandomX hashes again") == 1,
              std::to_string(proven));
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    {
        auto o = opts();
        o.submit_burst = 4;   // as in SD3
        o.submit_rate = 0;
        o.max_pending_submits = 4;   // as in SD23
        Rig R(o);
        const auto base = Clock::now();
        std::atomic<int> at{0};
        R.L.set_now_fn([&] { return base + std::chrono::milliseconds(at.load()); });
        check("SD48 listener up (budget 4, no refill, a queue of 4, test clock)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.161", "");
        R.tpl.later = true;
        R.ver.keyed = false;
        for (std::uint32_t i = 0; i < 3; ++i) {
            send_line(fd, submit_req(7730 + i, jid, 1 + i));
            (void)comes_true([&] { return R.ver.tries.load() == static_cast<int>(i) + 1; });
        }
        R.tpl.gone_upto = 1;
        std::string newest;
        for (int k = 1; k <= static_cast<int>(strat::XmrStratumSession::JOBS_RING); ++k) {
            R.tpl.tid = static_cast<std::uint32_t>(k + 1);
            R.L.notify_new_template();
            newest = field_of(read_line(fd, kEventLimitMs), "job_id");
        }
        send_line(fd, submit_req(7733, newest, 4));   // the first on that job: the pairs of a job out of the ring are forgotten
        const bool full = !jid.empty() && !newest.empty() && comes_true([&] { return R.L.stats().unhashed == 4; });
        const int again = answered(fd, 7740, jid, 1, 3, "Couldn't check PoW");
        const auto s = R.L.stats();
        R.ver.keyed = true;
        at = kPause;
        const std::string told = replies(fd, 7730, 4);
        check("SD48 three waiting shares sent again when their job has left the session's ring, the queue full: told that they "
              "could not be checked; they displace nobody and take no token, and all four that wait are accepted",
              full && again == 3 && s.submits_busy == 0 && s.submits_over_budget == 0 && s.unhashed == 4 && s.bans == 0 &&
                  told == "+3 +2 +1 +0 " && R.sink.shares.load() == 4 && R.ver.hashes.load() == 4,
              "told=" + std::to_string(again) + " busy=" + std::to_string(s.submits_busy) + " order=" + told);
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    // ── SD49 one try each pause for all connections ─────────────────────────
    {
        Rig R(opts());
        const auto base = Clock::now();
        std::atomic<int> at{0};
        R.L.set_now_fn([&] { return base + std::chrono::milliseconds(at.load()); });
        check("SD49 listener up (defaults, test clock)", R.up());
        int f[4] = {-1, -1, -1, -1};
        std::string j[4];
        for (int i = 0; i < 4; ++i)
            j[i] = R.login(f[i], ("127.0.0." + std::to_string(151 + i)).c_str(), "");
        R.tpl.later = true;
        R.ver.keyed = false;
        for (int i = 0; i < 3; ++i) send_line(f[i], submit_req(7750, j[i], 1));
        const bool wait = comes_true([&] { return R.L.stats().unhashed == 3 && R.ver.tries.load() == 3; });
        std::string tries;
        std::set<int> whose;
        for (int k = 1; k <= 3; ++k) {
            at = k * kPause;
            (void)comes_true([&] { return R.ver.tries.load() >= 3 + k; });
            std::this_thread::sleep_for(std::chrono::milliseconds(200));   // several idle ticks (50 ms)
            tries += std::to_string(R.ver.tries.load()) + " ";
            whose.insert(R.ver.en.load());
        }
        check("SD49 three connections with a waiting share each: one try a pause for all of them, each of the three in its turn",
              wait && tries == "4 5 6 " && whose.size() == 3, "tries=" + tries + "of " + std::to_string(whose.size()));
        at = 4 * kPause - 1;
        send_line(f[3], submit_req(7750, j[3], 1));   // it fails just before the next try is due
        const bool fourth = comes_true([&] { return R.L.stats().unhashed == 4 && R.ver.tries.load() == 7; });
        at = 4 * kPause;
        const bool due = comes_true([&] { return R.ver.tries.load() == 8; });
        check("SD49 a new share that fails does not put the next try off", fourth && due,
              "tries=" + std::to_string(R.ver.tries.load()));
        R.ver.keyed = true;   // the clock stands: no pause ends by itself
        const int fresh = answered(f[3], 7751, j[3], 2, 1, "");
        const bool all = comes_true([&] { return R.sink.shares.load() == 5 && R.L.stats().unhashed == 0; });
        check("SD49 a hash made for a new share ends the pause for all that wait", fresh == 1 && all && R.ver.tries.load() == 13,
              "tries=" + std::to_string(R.ver.tries.load()) + " shares=" + std::to_string(R.sink.shares.load()));
        for (const int fd : f)
            if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    {
        Gate gate;
        Rig R(opts());
        const auto base = Clock::now();
        std::atomic<int> at{0};
        R.L.set_now_fn([&] { return base + std::chrono::milliseconds(at.load()); });
        R.L.set_template_hook([&](const strat::TemplateJob&) { gate.hook(); });
        check("SD49 listener up (defaults, test clock, the template hook)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.162", "");
        R.tpl.later = true;
        R.ver.keyed = false;
        send_line(fd, submit_req(7755, jid, 1));
        const bool wait = comes_true([&] { return R.L.stats().unhashed == 1; });
        const int asked = gate.calls.load();
        const bool one = gate.one_pass(R.L, fd, [&] {
            at = kPause;
            send_line(fd, submit_req(7756, jid, 2));
        });
        const bool both = comes_true([&] { return R.L.stats().unhashed == 2; });
        std::this_thread::sleep_for(std::chrono::milliseconds(200));   // several idle ticks (50 ms)
        check("SD49 a new share read as the pause ends is the one try of that pause, and the seed is asked for before it",
              !jid.empty() && wait && one && both && R.ver.tries.load() == 2 && gate.calls.load() == asked + 2,
              "tries=" + std::to_string(R.ver.tries.load()) + " asked=" + std::to_string(gate.calls.load() - asked - 1));
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    // ── SD50 the tokens of the shares that waited ───────────────────────────
    {
        auto o = opts();
        o.submit_burst = 4;   // as in SD3
        o.submit_rate = 0;
        o.max_pending_submits = 2;
        o.bad_share_points = 0;   // the budget alone
        Rig R(o);
        const auto base = Clock::now();
        std::atomic<int> at{0};
        R.L.set_now_fn([&] { return base + std::chrono::milliseconds(at.load()); });
        check("SD50 listener up (budget 4, no refill, a queue of 2, test clock)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.155", "");
        R.ver.good = false;
        const int weak = answered(fd, 7760, jid, 1, 2, "Low diff share");   // two tokens are left
        R.tpl.later = true;
        R.ver.keyed = false;
        for (std::uint32_t i = 0; i < 3; ++i) {   // the third displaces the first
            send_line(fd, submit_req(7770 + i, jid, 11 + i));
            (void)comes_true([&] { return R.ver.tries.load() == 3 + static_cast<int>(i); });
        }
        const std::string busy = replies(fd, 7770, 1);
        const bool two = comes_true([&] { return R.L.stats().unhashed == 2; });
        R.ver.keyed = true;
        at = kPause;
        const std::string told = replies(fd, 7770, 2);
        const bool open = R.L.stats().bans == 0;
        send_line(fd, submit_req(7780, jid, 21));
        const bool closed = closed_within(fd, kEventLimitMs);
        check("SD50 of four tokens two go for weak shares and two for weak ones that waited; the displaced one gives none back "
              "again, so the next submit is over the budget",
              !jid.empty() && weak == 2 && busy == "-0 " && two && told == "!2 !1 " && open && closed &&
                  R.L.stats().submits_over_budget == 1 && R.ver.hashes.load() == 4,
              "weak=" + std::to_string(weak) + " busy=" + busy + " told=" + told + " hashes=" +
                  std::to_string(R.ver.hashes.load()));
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    {
        auto o = opts();
        o.submit_burst = 4;   // as in SD3
        o.submit_rate = 0;
        Rig R(o);
        check("SD50 listener up (budget 4, no refill)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.164", "");
        R.ver.allow(0);
        send_line(fd, submit_req(7785, jid, 1));
        const bool held = comes_true([&] { return R.ver.hashes.load() == 1; });
        send_raw(fd, submit_req(7786, jid, 2) + "\n" + submit_req(7787, jid, 3) + "\n" + submit_req(7788, jid, 4) + "\n");
        R.ver.allow(1);
        const bool second = comes_true([&] { return R.ver.hashes.load() == 2; });   // the newest of them; two are queued
        R.tpl.gone = true;   // held or not, the job is taken back
        R.ver.allow(-1);
        const std::string told = replies(fd, 7785, 4);
        const int none = answered(fd, 7795, kNoJob, 1, 4, "Invalid job id");
        check("SD50 two queued shares whose job is taken back for good are not hashed and have their tokens back: the budget of "
              "four is whole",
              !jid.empty() && held && second && told == "+0 +3 !2 !1 " && R.ver.hashes.load() == 2 && none == 4 &&
                  R.L.stats().bans == 0,
              "told=" + told + " then " + std::to_string(none));
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    // ── SD51 a share that can count no more ─────────────────────────────────
    {
        Rig R(opts());
        const auto base = Clock::now();
        std::atomic<int> at{0};
        R.L.set_now_fn([&] { return base + std::chrono::milliseconds(at.load()); });
        check("SD51 listener up (defaults, test clock)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.156", "");
        R.tpl.later = true;
        R.ver.keyed = false;
        send_line(fd, submit_req(7790, jid, 1));
        const bool wait = comes_true([&] { return R.L.stats().unhashed == 1; });
        R.tpl.later = false;   // its height closes
        at = kPause;
        const std::string told = read_line(fd, kEventLimitMs);
        const std::string more = read_line(fd, 200);
        const std::vector<std::string> log = R.L.drain_log();
        R.ver.keyed = true;
        const int again = answered(fd, 7791, jid, 1, 1, "");
        check("SD51 a share that can count no more is answered \"Couldn't check PoW\" once, with its line in the log; it may "
              "come again and is no repeated one",
              !jid.empty() && wait && reply_to(told, 7790) && told.find("Couldn't check PoW") != std::string::npos &&
                  more.empty() && count_lines(log, "tried again until its share could count no more") == 1 && again == 1 &&
                  R.L.stats().unhashed == 0 && R.L.stats().submits_duplicate == 0,
              "told='" + told.substr(0, 80) + "'");
        if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    // ── SD52 a share that waits holds up no other one ───────────────────────
    {
        Order order;
        Gate gate;
        Rig R(opts());
        R.sink.then = [&](const strat::AcceptedShare& s) { order.add(s); };
        const auto base = Clock::now();
        std::atomic<int> at{0};
        R.L.set_now_fn([&] { return base + std::chrono::milliseconds(at.load()); });
        R.L.set_template_hook([&](const strat::TemplateJob&) { gate.hook(); });
        check("SD52 listener up (defaults, test clock, the template hook)", R.up());
        int fa = -1, fb = -1, fc = -1, fe = -1;
        const std::string ja = R.login(fa, "127.0.0.157", ""), jb = R.login(fb, "127.0.0.158", ""),
                          jc = R.login(fc, "127.0.0.159", ""), je = R.login(fe, "127.0.0.163", "");
        R.tpl.later = true;
        R.ver.keyed = false;
        send_line(fc, submit_req(7800, jc, 1));
        const bool alone = comes_true([&] { return R.L.stats().unhashed == 1; });
        ::shutdown(fc, SHUT_WR);   // its share waits on without it
        const bool gone = comes_true([&] { return R.L.stats().closed == 1; });
        at = kPause;   // no open connection has one waiting, so this try is its own; it fails too
        const bool twice = comes_true([&] { return R.ver.tries.load() == 2 && R.L.stats().unhashed == 1; });
        send_line(fa, submit_req(7800, ja, 1));
        const bool wait = comes_true([&] { return R.L.stats().unhashed == 2; });
        R.ver.allow(0);
        R.ver.keyed = true;   // the clock stands: the two that wait are not due
        const bool one = gate.one_pass(R.L, fb, [&] {
            send_raw(fb, submit_req(7800, jb, 1) + "\n" + submit_req(7801, jb, 2) + "\n");
            ::shutdown(fb, SHUT_WR);
        });
        const bool fresh = comes_true([&] { return R.ver.hashes.load() == 1 && R.L.stats().closed == 2; });
        R.ver.allow(-1);
        const bool all = comes_true([&] { return R.sink.shares.load() == 4 && R.L.stats().unhashed == 0; });
        const std::string told = replies(fa, 7800, 1);
        check("SD52 with a share of an open connection waiting for its next try, the two of a closed connection are verified; "
              "then the open one, and the one whose connection closed while it waited",
              alone && gone && twice && wait && one && fresh && all && order.text().rfind("2:2 ", 0) == 0 && told == "+0 ",
              "order=" + order.text() + " told=" + told);
        const bool next = gate.one_pass(R.L, fe, [&] {
            send_line(fe, submit_req(7800, je, 1));
            ::shutdown(fe, SHUT_WR);
        });
        check("SD52 the share that waited without its connection was put back once and has left its place now: another "
              "connection that closes with a share queued finds room for it, and it counts",
              next && comes_true([&] { return R.sink.shares.load() == 5; }) && R.L.stats().closed == 3 &&
                  count_lines(R.L.drain_log(), "dropped, not verified") == 0,
              "shares=" + std::to_string(R.sink.shares.load()));
        for (const int fd : {fa, fb, fc, fe})
            if (fd >= 0) ::close(fd);
        R.L.stop();
    }

    // ── SD53 the ordered stop with shares that wait for a hash ──────────────
    {
        Gate gate;
        Rig R(opts());
        R.tpl.net_target = 1;   // as in SD45
        R.ver.weighs = true;
        R.ver.top = 2;
        const auto base = Clock::now();
        R.L.set_now_fn([&] { return base; });
        R.L.set_template_hook([&](const strat::TemplateJob&) { gate.hook(); });
        check("SD53 listener up (defaults, the test clock stands, the template hook)", R.up());
        int fd = -1;
        const std::string jid = R.login(fd, "127.0.0.160", "");
        R.tpl.later = true;
        R.ver.keyed = false;
        send_raw(fd, submit_req(7810, jid, 11) + "\n" + submit_req(7811, jid, 21, 'f') + "\n" + submit_req(7812, jid, 22, 'f') +
                             "\n");   // the first claims a Monero block
        const bool wait = comes_true([&] { return R.L.stats().unhashed == 3; });
        std::thread stop;
        const bool one = gate.one_pass(R.L, fd, [&] {   // read in the pass in which the stop was asked for: tried after it
            send_line(fd, submit_req(7813, jid, 23, 'f'));
            stop = std::thread([&] { R.L.stop_intake(); });
            (void)comes_true([&] { return R.L.intake_stopped(); });
        });
        stop.join();
        const bool tried = comes_true([&] { return R.ver.tries.load() == 4; });
        const auto names = [](const std::vector<o2::StratumListener::Unjudged>& v) {
            std::multiset<std::uint32_t> in;
            for (const auto& u : v) in.insert(u.nonce >> 24);
            std::string s;
            for (const std::uint32_t x : in) s += std::to_string(x) + " ";
            return s;
        };
        const std::string first = names(R.L.take_over());
        const std::size_t claims = R.L.claims_queued();
        const std::size_t drained = R.L.drain_claims();   // still no hash
        const std::string second = names(R.L.take_over());
        check("SD53 the shares that wait are named once each, and one that could not be hashed after the stop; the one that "
              "claims a Monero block has its try and is named again",
              !jid.empty() && wait && one && tried && first == "11 21 22 23 " && claims == 1 && drained == 1 && second == first &&
                  R.ver.tries.load() == 5,
              "first " + first + "second " + second + "tries " + std::to_string(R.ver.tries.load()));
        R.L.stop();
        if (fd >= 0) ::close(fd);
    }

    // ── SD54 a login that lies unread at its limit (test clock) ─────────────
    // The loop is held in the check of another miner's share by the leg's hand (Rig::hold). The login comes meanwhile, and
    // the clock goes 100 ms past the limit of the options, as in SD12. A login judged late shows as a login timeout, a ban
    // and a closed socket; one that was read shows as a reply with a job.
    {
        const auto o = opts();
        Rig R(o);
        std::atomic<int> at{0};
        const auto base = Clock::now();
        R.L.set_now_fn([&] { return base + std::chrono::milliseconds(at.load()); });
        check("SD54 listener up (defaults, test clock)", R.up());
        int fa = -1;
        const std::string ja = R.login(fa, "127.0.0.61", "");
        const int fb = R.dial("127.0.0.62");
        const bool held = R.hold(fa, ja);
        const bool unread = R.lies(fb, login_req("") + "\n");
        at = o.login_timeout_ms + 100;
        R.ver.allow(-1);
        const std::string told = read_line(fb, kEventLimitMs);
        const int ok = answered(fb, 501, field_of(told, "job_id"), 5001, 1, "");
        R.L.stop();
        const auto s = R.L.stats();
        check("SD54 a login that came while the loop stood in a check, its limit past since: it is read before the limit is "
              "applied and answered, and its session works; no login timeout, no ban",
              !ja.empty() && held && unread && !field_of(told, "job_id").empty() && ok == 1 && s.login_timeouts == 0 &&
                  s.bans == 0,
              "told='" + told.substr(0, 40) + "' share=" + std::to_string(ok) + " timeouts=" +
                  std::to_string(s.login_timeouts) + " bans=" + std::to_string(s.bans));
        for (const int fd : {fa, fb})
            if (fd >= 0) ::close(fd);
    }

    // ── SD55 two of them, the first login standing still (test clock) ───────
    // Held as in SD54; then the first login stands in the login hook until the gate opens. The clock: two connect at 0, a
    // younger one 100 ms before their limit (as SD6: still open). 100 ms past it the two are late and the younger one is
    // not. While the first login stands, the younger one's login comes and the clock goes on by as much again: so the first
    // login has stood for longer than the limit, and the younger one is past its own.
    {
        const auto o = opts();
        const int early = o.login_timeout_ms - 100, past = o.login_timeout_ms + 100;
        Gate gate;   // its hook is the login hook here: a call a login
        Rig R(o);
        std::atomic<int> at{0};
        const auto base = Clock::now();
        R.L.set_now_fn([&] { return base + std::chrono::milliseconds(at.load()); });
        R.L.set_login_hook([&](const std::string&, const std::string&) {
            gate.hook();
            return o2::StratumListener::LoginDecision{};
        });
        check("SD55 listener up (defaults, test clock, the login hook)", R.up());
        int fa = -1;
        const std::string ja = R.login(fa, "127.0.0.61", "");
        const int f1 = R.dial("127.0.0.62"), f2 = R.dial("127.0.0.63");
        at = early;
        const int f3 = R.dial("127.0.0.64");
        const bool held = R.hold(fa, ja);
        const bool unread = R.lies(f1, login_req("") + "\n") && R.lies(f2, login_req("") + "\n");
        at = past;
        gate.shut = true;
        R.ver.allow(-1);
        const bool stands = wait_for_event([&] { return gate.calls.load() == 2; });   // the first call: the miner's login
        const bool young = R.lies(f3, login_req("") + "\n");
        at = 2 * past;
        gate.shut = false;
        const std::string r1 = read_line(f1, kEventLimitMs), r2 = read_line(f2, kEventLimitMs),
                          r3 = read_line(f3, kEventLimitMs);
        R.L.stop();
        const auto s = R.L.stats();
        check("SD55 two late logins, the first one standing still in its turn for longer than the limit: both are answered, "
              "and so is a younger connection's that came meanwhile; no login timeout, no ban",
              !ja.empty() && held && unread && stands && young && !field_of(r1, "job_id").empty() &&
                  !field_of(r2, "job_id").empty() && !field_of(r3, "job_id").empty() && s.login_timeouts == 0 && s.bans == 0,
              "first='" + r1.substr(0, 40) + "' second='" + r2.substr(0, 40) + "' younger='" + r3.substr(0, 40) +
                  "' timeouts=" + std::to_string(s.login_timeouts) + " bans=" + std::to_string(s.bans));
        for (const int fd : {fa, f1, f2, f3})
            if (fd >= 0) ::close(fd);
    }

    // ── SD56 a login behind one that stands still (test clock) ──────────────
    // Held as in SD54 while the second connection's login comes. Nobody is late then: the next pass reads that login, and it
    // stands in the login hook until the gate opens. The first connection's login comes meanwhile, when this pass has
    // looked at its socket already, and the clock goes 100 ms past the limit of both.
    {
        const auto o = opts();
        Gate gate;   // as in SD55
        Rig R(o);
        std::atomic<int> at{0};
        const auto base = Clock::now();
        R.L.set_now_fn([&] { return base + std::chrono::milliseconds(at.load()); });
        R.L.set_login_hook([&](const std::string&, const std::string&) {
            gate.hook();
            return o2::StratumListener::LoginDecision{};
        });
        check("SD56 listener up (defaults, test clock, the login hook)", R.up());
        int fa = -1;
        const std::string ja = R.login(fa, "127.0.0.61", "");
        const int f1 = R.dial("127.0.0.62"), f2 = R.dial("127.0.0.63");
        const bool held = R.hold(fa, ja);
        const bool unread = R.lies(f2, login_req("") + "\n");
        gate.shut = true;
        R.ver.allow(-1);
        const bool stands = wait_for_event([&] { return gate.calls.load() == 2; });   // the first call: the miner's login
        const bool behind = R.lies(f1, login_req("") + "\n");
        at = o.login_timeout_ms + 100;
        gate.shut = false;
        const std::string r1 = read_line(f1, kEventLimitMs), r2 = read_line(f2, kEventLimitMs);
        R.L.stop();
        const auto s = R.L.stats();
        check("SD56 a login that came while another one stood still in the same pass, its limit past since: both are "
              "answered; no login timeout, no ban",
              !ja.empty() && held && unread && stands && behind && !field_of(r1, "job_id").empty() &&
                  !field_of(r2, "job_id").empty() && s.login_timeouts == 0 && s.bans == 0,
              "behind='" + r1.substr(0, 40) + "' standing='" + r2.substr(0, 40) + "' timeouts=" +
                  std::to_string(s.login_timeouts) + " bans=" + std::to_string(s.bans));
        for (const int fd : {fa, f1, f2})
            if (fd >= 0) ::close(fd);
    }

    // ── SD57 no login at the limit (test clock) ─────────────────────────────
    // Held as in SD54, the clock 100 ms past the limit of four connections: one sends nothing, one a login without the end
    // of its line, one ends its side, one sends the keepalive of SD15, a whole line that needs no login: its reply says that
    // the line was read before the limit was applied. The log says which verdict each has: "BANNED for" by the limit,
    // "closed: peer closed" by its own end.
    {
        const auto o = opts();
        Rig R(o);
        std::atomic<int> at{0};
        const auto base = Clock::now();
        R.L.set_now_fn([&] { return base + std::chrono::milliseconds(at.load()); });
        check("SD57 listener up (defaults, test clock)", R.up());
        int fa = -1;
        const std::string ja = R.login(fa, "127.0.0.61", "");
        const int f2 = R.dial("127.0.0.62"), f3 = R.dial("127.0.0.63"), f4 = R.dial("127.0.0.64"),
                  f5 = R.dial("127.0.0.65");
        const bool held = R.hold(fa, ja);
        const bool half = R.lies(f3, login_req(""));   // no "\n"
        const bool other =
            R.lies(f5, std::string(R"({"id":502,"jsonrpc":"2.0","method":"keepalived","params":{"id":"1"}})") + "\n");
        bool ended = false;
        if (f4 >= 0) {
            ::shutdown(f4, SHUT_WR);
            ended = wait_for_event([&] { return arrived(f4); });   // the end takes its place in the count of what is sent
        }
        at = o.login_timeout_ms + 100;
        R.ver.allow(-1);
        // closed by the listener, and a new connection from the same address is refused
        const auto out = [&](int fd, const char* src) {
            if (fd < 0 || !closed_within(fd, kEventLimitMs)) return false;
            const int again = dial_from(src, R.L.bound_port());
            const bool refused = again >= 0 && closed_within(again, kEventLimitMs);
            if (again >= 0) ::close(again);
            return refused;
        };
        const bool out2 = out(f2, "127.0.0.62"), out3 = out(f3, "127.0.0.63");
        const std::string alive = read_line(f5, kEventLimitMs);
        const bool out5 = out(f5, "127.0.0.65");
        const bool closed4 = f4 >= 0 && closed_within(f4, kEventLimitMs);
        int back = -1;
        const bool served = !R.login(back, "127.0.0.64", "").empty();
        R.L.stop();
        const auto s = R.L.stats();
        const std::vector<std::string> log = R.L.drain_log();
        const auto said = [&](int client, const char* what) {   // the log lines of one connection, numbered as they came
            const std::string who = "client " + std::to_string(client) + " (";
            int k = 0;
            for (const std::string& l : log)
                if (l.rfind(who, 0) == 0 && l.find(what) != std::string::npos) ++k;
            return k;
        };
        check("SD57 a connection that sent nothing is closed at the limit, and its address is refused",
              !ja.empty() && held && out2 && said(2, " BANNED for ") == 1,
              "banned=" + std::to_string(said(2, " BANNED for ")) + (out2 ? " refused" : " not refused"));
        check("SD57 a login without the end of its line is none: closed at the limit, and its address is refused",
              held && half && out3 && said(3, " BANNED for ") == 1,
              "banned=" + std::to_string(said(3, " BANNED for ")) + (out3 ? " refused" : " not refused"));
        check("SD57 a whole line that is no login is answered and spares nobody: closed at the limit, and its address is "
              "refused",
              held && other && reply_to(alive, 502) && !is_error(alive) && out5 && said(5, " BANNED for ") == 1,
              "told='" + alive.substr(0, 60) + "' banned=" + std::to_string(said(5, " BANNED for ")) +
                  (out5 ? " refused" : " not refused"));
        check("SD57 one that ended itself is closed as such: no login timeout is counted beside the bans of the log, none of "
              "them is its own, and a login from its address is answered",
              held && ended && closed4 && said(4, " closed: peer closed") == 1 && said(4, " BANNED for ") == 0 &&
                  s.login_timeouts == count_lines(log, " BANNED for ") && served,
              "timeouts=" + std::to_string(s.login_timeouts) + " bans=" + std::to_string(count_lines(log, " BANNED for ")) +
                  " its own=" + std::to_string(said(4, " BANNED for ")) + (served ? " served" : " not served"));
        for (const int fd : {fa, f2, f3, f4, f5, back})
            if (fd >= 0) ::close(fd);
    }

    // ── SD58 a late login that finds no job (test clock) ────────────────────
    // Held as in SD54; in the hold the source loses its job. The login is read at its limit then and parked. While one is
    // parked each pass asks the source once, after the limit was applied: the second look from here on is of a later pass.
    // A verdict on the parked one shows as a closed connection, and ends both waits.
    {
        const auto o = opts();
        Rig R(o);
        std::atomic<int> at{0};
        const auto base = Clock::now();
        R.L.set_now_fn([&] { return base + std::chrono::milliseconds(at.load()); });
        check("SD58 listener up (defaults, test clock)", R.up());
        int fa = -1;
        const std::string ja = R.login(fa, "127.0.0.61", "");
        const int fb = R.dial("127.0.0.62");
        const bool held = R.hold(fa, ja);
        const bool unread = R.lies(fb, login_req("") + "\n");
        R.tpl.none = true;
        at = o.login_timeout_ms + 100;
        R.ver.allow(-1);
        const auto shut = [&] { return R.L.stats().closed != 0; };
        const bool parked = wait_for_event([&] { return R.L.stats().parked_logins == 1 || shut(); }) && !shut();
        const int looks = R.tpl.reads.load();
        const bool stays = wait_for_event([&] { return R.tpl.reads.load() >= looks + 2 || shut(); }) && !shut();
        R.tpl.none = false;
        const std::string told = read_line(fb, kEventLimitMs);   // the first line that it gets
        R.L.stop();
        const auto s = R.L.stats();
        check("SD58 a login read at its limit while there is no job is parked, and no later pass applies the limit to it: no "
              "login timeout, no ban; it is answered once there is a job",
              !ja.empty() && held && unread && parked && stays && !field_of(told, "job_id").empty() &&
                  s.parked_logins == 1 && s.login_timeouts == 0 && s.bans == 0,
              "told='" + told.substr(0, 40) + "' parked=" + std::to_string(s.parked_logins) + " timeouts=" +
                  std::to_string(s.login_timeouts) + " bans=" + std::to_string(s.bans));
        for (const int fd : {fa, fb})
            if (fd >= 0) ::close(fd);
    }

    std::printf("== v37_xmr_stratum_dos_kat: %s (%d/%d passed) ==\n", fails ? "FAIL" : "OK", n - fails, n);
    return fails ? 1 : 0;
}
