// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// v37_xmr_relay_liveness_kat -- RELAY-LIVENESS on the Path B relay node.
//
// A WAN relay link can go silent in BOTH directions while TCP keeps both
// sessions established: nothing is read, nothing refused, no down event fires.
//
//   L1  FB_PING/FB_PONG codec: 10 bytes, round-trips, a bad length / opcode /
//       version is refused; both opcodes sit in the Family-B namespace
//   L2  SILENT STALL: two Path B relay nodes over an in-process TCP forwarder
//       that can BLACKHOLE its flows (the TCP sessions stay established,
//       nothing is forwarded either way -- a dead WAN path). Both nodes must
//       detect the silence within the silence timeout (+ slack), log LINK
//       SILENT, count silent_drops, and -- once the path works again for new
//       flows -- redial and reach HELLO ok on both sides again.
//   L3  LEGACY PEER: a raw peer that completes HELLO but never answers a PING
//       is NOT dropped for silence (kept > 3 silence timeouts) and is counted
//       as legacy once.
//   L4  keepalive_ms = 0: no PING goes out
//
// The signs of life while the node lock is held (a thread of the test holds it). Their numbers: keepalive 200 ms as in L2;
// silence timeout 3000 ms = twice L2's, so that one pass more or less (250 ms) and a gap under the re-arm (2000 ms) stay
// below it; a hold of 4 silence timeouts, as long as L3 waits, which is also over the re-arm. The feed of each leg makes the
// reader wait.
//   L5  A LONG HOLD, the reader waiting: the neighbour drops nothing, for the
//       held node's PINGs go out; the held node drops nothing, for a link
//       whose reader waits is not silent; the hold is said at once while it
//       lasts and at its end (set_on_long_hold), the pause of the upkeep after
//       it, and the status line counts it. Then the path dies: the held node
//       notices it, as in L2 (a mark that stays would hide it)
//   L6  A PATH THAT DIES during a hold, no reader waiting: noticed before the
//       hold ends, its down event worked off; then healed as in L2
//   L7  STOP during a hold with a waiting reader: no PING any more, and the
//       node is down, without a link, once the hold ends
//   L8  A FRESH LINK (HELLO done, no PING answered yet) whose reader waits for
//       two silence timeouts, with a keepalive of half of one (the feed then
//       has two of them before the third PING): a PING goes out in each
//       silence timeout, which is what its neighbour waits for, and no more
//       than one each keepalive; none of them is counted, so three are still
//       asked after the hold (kLegacyProbes) before it stands as a legacy
//       link; and such a link too gets PINGs while its reader waits
//   L9  FULL BUFFERS: what these PINGs do not change. A link also ends when a
//       write makes no progress for the transport's limit. The buffers of both
//       systems are full behind a waiting reader; the neighbour's limit is set
//       to two silence timeouts in place of 10 s, so a silence would come
//       first. The link goes, it is dialled again, and the share that stood
//       behind the frames reaches the held node
//   L10 THE KINDS in the status line of the long holds: a prune step and an
//       own share that each take longer than kLongHoldMs (by one keepalive).
//       The prune step is a function that returns what a prune returns; the
//       own share, whose job names no seed, hashes in the hold, and the test's
//       hash sleeps. The page of one header that a node of the same pool gets
//       when it dials later is no long hold: its hash, as slow, is made
//       before the page is judged. A chain of held shares, a walked branch
//       and a chain taken over have no leg here: this rig cannot make their
//       work last without a count of shares of its own
//   L11 TWO LINKS during a hold, one whose reader waits, one whose path dies:
//       the second one is dropped before the hold ends, the first one stays
//   L12 A HELLO THAT WAITS for a hold of two silence timeouts, a PING behind
//       it: once it is judged the link goes on, its silence clock stood. The
//       neighbour answers from the second PING on, so a first pass that found
//       the link silent would have ended it before. The limit for a HELLO is
//       set to two holds, so not that limit ends it
//   L13 THE DROPS OF ONE PASS: three links go silent together, and each drop
//       takes as long as the transport lets it (kDisconnectFlushMs, which is
//       over the pace of the passes): the PINGs to the link that lives go on
//       between two drops, and each drop has its one line
//   L14 THE CLOCKS of the links, on a clock that the test moves, so no number
//       here is the machine's. The silence timeout is a hold of the legs above,
//       a step half their silence timeout (under the re-arm); after each step
//       the test waits for a pass, seen by its PING. No pass for longer than
//       the silence timeout: the clocks are re-armed. A hold of as many steps
//       as stay under the silence timeout, the path dead since before it: the
//       upkeep says its pause and touches no clock, so the link goes when its
//       own silence is over, not one silence timeout after the hold
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <list>
#include <memory>
#include <mutex>
#include <thread>

#include "xmr_pathb_relay_test_util.hpp"
#include <c2pool/v37/carrier_net.hpp>

using namespace pathb_relay_test;
using namespace std::chrono_literals;
using c2pool::v37n::CarrierPeerNode;
using SClock = std::chrono::steady_clock;

static long long ms_since(SClock::time_point t) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(SClock::now() - t).count();
}

static pb::PathbRelayOptions opts(bool listen, std::vector<std::uint16_t> dial, u32 keepalive_ms, u32 silence_ms) {
    pb::PathbRelayOptions o = Rig::opts(listen, dial);
    o.hello_timeout_ms = 1500;
    o.keepalive_ms = keepalive_ms;
    o.silence_timeout_ms = silence_ms;
    return o;
}

// ── a TCP forwarder whose flows can be BLACKHOLED ──────────────────────────
// blackhole(true): every flow open now, and every flow accepted until
// blackhole(false), is DEAD: both directions are read and DISCARDED (so no
// sender ever blocks and no socket ever closes -- the TCP sessions stay
// established, exactly a dead WAN path under a live NAT mapping). A dead
// flow stays dead for good; one side closing it is never propagated. Flows
// accepted after blackhole(false) forward normally.
class BlackholeProxy {
public:
    explicit BlackholeProxy(u16 upstream) : m_up(upstream) {
        m_lfd = ::socket(AF_INET, SOCK_STREAM, 0);
        int one = 1; ::setsockopt(m_lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = 0;
        ::bind(m_lfd, reinterpret_cast<sockaddr*>(&a), sizeof a);
        ::listen(m_lfd, 16);
        socklen_t al = sizeof a; ::getsockname(m_lfd, reinterpret_cast<sockaddr*>(&a), &al);
        m_port = ntohs(a.sin_port);
        m_acc = std::thread([this] { accept_loop(); });
    }
    ~BlackholeProxy() {
        m_run = false;
        ::shutdown(m_lfd, SHUT_RDWR); ::close(m_lfd);
        if (m_acc.joinable()) m_acc.join();
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            for (auto& f : m_flows) { ::shutdown(f->a, SHUT_RDWR); ::shutdown(f->b, SHUT_RDWR); }
        }
        for (auto& t : m_threads) if (t.joinable()) t.join();
        std::lock_guard<std::mutex> lk(m_mtx);
        for (auto& f : m_flows) { ::close(f->a); ::close(f->b); }
    }
    u16 port() const { return m_port; }
    void blackhole(bool on) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_black = on;
        if (on) for (auto& f : m_flows) f->dead = true;
    }
private:
    struct Flow { int a = -1, b = -1; std::atomic<bool> dead{false}; };
    void accept_loop() {
        while (m_run) {
            const int c = ::accept(m_lfd, nullptr, nullptr);
            if (c < 0) { if (!m_run) return; std::this_thread::sleep_for(10ms); continue; }
            const int u = ::socket(AF_INET, SOCK_STREAM, 0);
            sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = htons(m_up);
            if (::connect(u, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) { ::close(u); ::close(c); continue; }
            auto f = std::make_shared<Flow>(); f->a = c; f->b = u;
            std::lock_guard<std::mutex> lk(m_mtx);
            f->dead = m_black;
            m_flows.push_back(f);
            m_threads.emplace_back([this, f] { pump(f, f->a, f->b); });
            m_threads.emplace_back([this, f] { pump(f, f->b, f->a); });
        }
    }
    void pump(std::shared_ptr<Flow> f, int from, int to) {
        std::vector<char> buf(65536);
        for (;;) {
            const ssize_t n = ::recv(from, buf.data(), buf.size(), 0);
            if (n <= 0) break;
            if (f->dead) continue;                    // blackholed: swallow
            ssize_t off = 0;
            while (off < n) {
                const ssize_t k = ::send(to, buf.data() + off, static_cast<std::size_t>(n - off), MSG_NOSIGNAL);
                if (k <= 0) break;
                off += k;
            }
        }
        if (!f->dead) ::shutdown(to, SHUT_RDWR);      // a live flow propagates the close; a dead one never does
    }
    u16 m_up = 0, m_port = 0;
    int m_lfd = -1;
    std::atomic<bool> m_run{true};
    bool m_black = false;
    std::mutex m_mtx;
    std::list<std::shared_ptr<Flow>> m_flows;
    std::list<std::thread> m_threads;
    std::thread m_acc;
};

// ── the signs of life while the node lock is held (L5 to L9) ───────────────
constexpr u32 kKeepS = 200, kSilenceS = 2 * 1500, kHoldS = 4 * kSilenceS;

static std::chrono::milliseconds millis(std::uint64_t n) { return std::chrono::milliseconds(n); }

// Holds a node's lock on a thread of its own, until end().
struct NodeHold {
    std::atomic<bool> in{false}, out{false};
    std::thread t;
    explicit NodeHold(RNode& n) {
        t = std::thread([this, &n] {
            n.r().test_hold_node([this] {
                in = true;
                while (!out) std::this_thread::sleep_for(10ms);
            });
        });
        while (!in) std::this_thread::sleep_for(10ms);
    }
    ~NodeHold() { end(); }
    NodeHold(const NodeHold&) = delete;
    NodeHold& operator=(const NodeHold&) = delete;
    void end() {
        out = true;
        if (t.joinable()) t.join();
    }
};

// A request for a carrier that nobody has.
static std::vector<u8> ask(RNode& n, u8 seed) {
    const pb::PathbNodeConfig& c = n.node->config();
    pb::GetCarrier q;
    q.chain_id = c.identity.chain_id;
    q.ids.push_back(pk::seq32(seed));
    q.want_bodies = true;
    return pb::encode_fc_getcarrier(q, c.p).value_or(std::vector<u8>{});
}

// True once a reader of `held` waits.
static bool reader_waits(RNode& held, const std::function<bool(const std::vector<u8>&)>& send, u8 seed) {
    const u64 w0 = held.st().owner_waits.load();
    return send(ask(held, seed)) && send(ask(held, static_cast<u8>(seed + 1))) &&
           wait_until([&] { return held.st().owner_waits.load() > w0; }, 5000ms);
}

// One kind of the status line of the long holds: how many, and the longest in ms.
static std::pair<u64, u64> long_holds(RNode& n, const std::string& kind) {
    const std::string s = n.r().holds_line(), key = " " + kind + "=";
    const std::size_t at = s.find(key);
    unsigned long long k = 0, ms = 0;
    if (at != std::string::npos) (void)std::sscanf(s.c_str() + at + key.size(), "%llu/%llu", &k, &ms);
    return {k, ms};
}

// X listens, Y dials it through the forwarder; both have answered PINGs.
struct Pair {
    Rig rig;
    std::unique_ptr<RNode> X;
    std::unique_ptr<BlackholeProxy> px;
    std::unique_ptr<RNode> Y;
    u64 xy = 0, yx = 0;  // the link's number at X and at Y
    bool start(Checker& C, const std::string& leg) {
        X = rig.make("X", opts(true, {}, kKeepS, kSilenceS));
        // the lines about a long hold as main takes them: past the log, told apart by their first words
        X->r().set_on_long_hold([n = X.get()](const std::string& l) {
            std::lock_guard<std::mutex> lk(n->lmtx);
            n->logs.push_back("at once: " + l);
        });
        bool ok = X->start();
        px = std::make_unique<BlackholeProxy>(X->port());
        Y = rig.make("Y", opts(false, {px->port()}, kKeepS, kSilenceS));
        ok = Y->start() && ok && wait_until([&] {
            return X->r().ready_peers().size() == 1 && Y->r().ready_peers().size() == 1 && X->st().pong_rx.load() > 0 &&
                   Y->st().pong_rx.load() > 0;
        }, 5000ms);
        C(ok, leg + " feed: X<->Y HELLO ok, PINGs answered both ways");
        if (!ok) return false;
        xy = X->r().ready_peers().front();
        yx = Y->r().ready_peers().front();
        return true;
    }
    std::function<bool(const std::vector<u8>&)> to_x() {
        return [this](const std::vector<u8>& f) { return Y->links.send_to(yx, f); };
    }
};

static void l5_long_hold(Checker& C) {
    std::printf("-- L5 the node lock held for %u ms, the link's reader waiting\n", kHoldS);
    Pair p;
    if (!p.start(C, "L5")) return;
    NodeHold hold(*p.X);
    const bool waits = reader_waits(*p.X, p.to_x(), 0x51);
    C(waits, "L5 feed: X's reader waits");
    std::this_thread::sleep_for(millis(kHoldS));
    const u64 dy = p.Y->st().silent_drops.load(), dx = p.X->st().silent_drops.load();
    const std::string held = p.X->first_log("at once: relay: node lock: held ");
    hold.end();
    C(dy == 0, "L5 the neighbour drops nothing during the hold: X's PINGs go out (silent_drops Y=" + std::to_string(dy) + ")");
    C(dx == 0, "L5 X drops nothing: a link whose reader waits is not silent (silent_drops X=" + std::to_string(dx) + ")");
    C(held.find("kind=else; this node judges nothing else meanwhile") != std::string::npos,
      "L5 the hold is said while it lasts, at once: " + held);
    const bool freed = wait_until([&] { return p.X->count_logs("at once: relay: node lock: free after ") >= 1; }, 5000ms);
    C(freed, "L5 ... and its end with its length: " + p.X->first_log("at once: relay: node lock: free after "));
    const bool paused = wait_until([&] { return p.X->count_logs("relay: liveness: maintenance paused ") >= 1; }, 5000ms);
    C(paused, "L5 the upkeep says how long it stood still: " + p.X->first_log("relay: liveness: maintenance paused "));
    const auto [n, ms] = long_holds(*p.X, "else");
    C(n >= 1 && ms >= kHoldS, "L5 the status line counts the hold: " + p.X->r().holds_line());
    const bool same = wait_until([&] { return p.X->links.handled(pb::kOpFcGetCarrier) >= 2; }, 5000ms) &&
                      p.X->links.has_peer(p.xy) && p.Y->links.has_peer(p.yx);
    C(same, "L5 the same link goes on, both requests worked off");
    if (!same) return;
    const u64 d0 = p.X->st().silent_drops.load();
    p.px->blackhole(true);
    const bool seen = wait_until([&] { return p.X->st().silent_drops.load() > d0; }, millis(kSilenceS + 2500));
    C(seen, "L5 a path that dies after the hold is noticed by X (silent_drops X=" +
            std::to_string(p.X->st().silent_drops.load()) + ")");
}

static void l6_dead_path(Checker& C) {
    std::printf("-- L6 a path that dies while the node lock is held, no reader waiting\n");
    Pair p;
    if (!p.start(C, "L6")) return;
    const u64 hx0 = p.X->st().hello_ok.load(), hy0 = p.Y->st().hello_ok.load();
    p.px->blackhole(true);
    bool seen = false;
    {
        NodeHold hold(*p.X);
        const u64 w0 = p.X->st().owner_waits.load();
        seen = wait_until([&] { return p.X->st().silent_drops.load() >= 1 && p.X->links.downs() >= 1; }, millis(kHoldS));
        C(p.X->st().owner_waits.load() == w0, "L6 feed: no reader of X waits during the hold");
    }
    C(seen, "L6 X drops the dead link before the hold ends, its down event worked off (silent_drops X=" +
            std::to_string(p.X->st().silent_drops.load()) + ")");
    p.px->blackhole(false);
    const bool healed = wait_until([&] {
        return p.X->st().hello_ok.load() > hx0 && p.Y->st().hello_ok.load() > hy0 && p.X->r().ready_peers().size() == 1 &&
               p.Y->r().ready_peers().size() == 1;
    }, 20000ms);
    C(healed, "L6 a fresh HELLO on both sides once the path works again");
}

static void l7_stop(Checker& C) {
    std::printf("-- L7 stop while the node lock is held and a reader waits\n");
    Pair p;
    if (!p.start(C, "L7")) return;
    NodeHold hold(*p.X);
    C(reader_waits(*p.X, p.to_x(), 0x51), "L7 feed: X's reader waits");
    std::atomic<bool> stopped{false};
    std::thread stopper([&] {
        p.X->r().stop();
        stopped = true;
    });
    const bool quiet = wait_until([&] {
        const u64 a = p.X->st().ping_tx.load();
        std::this_thread::sleep_for(millis(kSilenceS));
        return p.X->st().ping_tx.load() == a;
    }, millis(kHoldS));
    C(quiet, "L7 no PING goes out any more, the hold still there");
    hold.end();
    C(wait_until([&] { return stopped.load(); }, 20000ms), "L7 the node is down once the hold ends");
    stopper.join();
    C(p.X->links.n_peers() == 0, "L7 ... and has no link left");
}

static void l8_fresh_link(Checker& C) {
    constexpr u32 kKeep = kSilenceS / 2;
    std::printf("-- L8 a link just past HELLO whose reader waits (keepalive %u ms)\n", kKeep);
    Rig rig;
    auto X = rig.make("X", opts(true, {}, kKeep, kSilenceS));
    C(X->start(), "L8 X starts");
    const std::vector<u8> hello = X->hello_bytes(X->r().node_nonce() ^ 0x5a5a5a5aull, 0);
    CarrierPeerNode raw;
    std::atomic<bool> dropped{false};
    raw.set_on_peer_event([&](CarrierPeerNode::PeerId, bool up) { if (!up) dropped = true; });
    const auto pid = raw.add_peer_id("127.0.0.1", X->port());
    const auto to_x = [&](const std::vector<u8>& f) { return raw.send_to(pid, f); };
    C(pid != 0 && to_x(hello) && wait_until([&] { return X->r().ready_peers().size() == 1; }, 3000ms), "L8 raw peer HELLO ok at X");
    const auto pings = [&] { return X->st().ping_tx.load(); };
    u64 counted = 0, first = 0, last = 0;
    long long took = 0;
    bool every = true;
    {
        NodeHold hold(*X);
        const bool waits = reader_waits(*X, to_x, 0x51);
        C(waits && X->st().ka_legacy.load() == 0, "L8 feed: X's reader waits, the link has answered no PING and is not noted");
        const auto t0 = SClock::now();
        first = pings();
        while (every && ms_since(t0) < 2 * static_cast<long long>(kSilenceS)) {
            const u64 p0 = pings();
            every = wait_until([&] { return pings() > p0; }, millis(kSilenceS));
            if (counted == 0) counted = pings();  // those sent before the reader waited, and the first one after
        }
        last = pings();
        took = ms_since(t0);
    }
    C(every, "L8 a PING goes out in each silence timeout while the reader waits (ping_tx=" + std::to_string(last) + ")");
    C(static_cast<long long>(last - first) <= took / kKeep + 2, "L8 ... and one each keepalive, not more (" +
                                                                std::to_string(last - first) + " in " + std::to_string(took) + " ms)");
    const bool noted = wait_until([&] { return X->st().ka_legacy.load() == 1; }, millis(kHoldS));
    const u64 rest = pings() - last;
    C(noted && rest + counted >= 3, "L8 none of them is counted: the 3 that count end after the hold (after it " +
                                    std::to_string(rest) + ", before it at most " + std::to_string(counted) + ")");
    {
        NodeHold hold(*X);
        const u64 p0 = pings();
        const bool waits = reader_waits(*X, to_x, 0x53);
        C(waits && wait_until([&] { return pings() > p0; }, millis(kSilenceS)),
          "L8 a link noted as legacy gets PINGs too while its reader waits");
    }
    C(!dropped.load() && X->r().ready_peers().size() == 1 && X->st().silent_drops.load() == 0 && X->st().ka_legacy.load() == 1,
      "L8 the link is kept, and noted once");
    raw.stop();
}

static void l9_full_buffers(Checker& C) {
    constexpr u32 kWrite = 2 * kSilenceS;  // Y's limit for a write without progress
    std::printf("-- L9 the buffers full behind a waiting reader (write limit %u ms)\n", kWrite);
    Rig rig;
    auto X = rig.make("X", opts(true, {}, kKeepS, kSilenceS), /*launch=*/true);
    C(X->start(), "L9 X starts");
    auto Y = rig.make("Y", opts(false, {X->port()}, kKeepS, kSilenceS), /*launch=*/true);
    Y->links.net().set_send_timeout(millis(kWrite));
    const bool up = Y->start() && wait_until([&] {
        return X->r().ready_peers().size() == 1 && Y->r().ready_peers().size() == 1 && X->st().pong_rx.load() > 0 &&
               Y->st().pong_rx.load() > 0;
    }, 5000ms);
    C(up, "L9 feed: X<->Y HELLO ok, PINGs answered both ways");
    if (!up) return;
    const u64 yx = Y->r().ready_peers().front(), hy0 = Y->st().hello_ok.load();
    const std::vector<u8> fill(c2pool::v37n::kMaxCarrierFrame, u8{0x42});
    const auto fill_up = [&] {  // two frames in Y's queue, never more: its queue ends no link
        while (Y->links.queued_bytes(yx) < 2 * fill.size() && Y->links.send_to(yx, fill)) {
        }
    };
    bool gone = false;
    {
        NodeHold hold(*X);
        const bool waits = reader_waits(*X, [&](const std::vector<u8>& f) { return Y->links.send_to(yx, f); }, 0x51);
        const bool full = wait_until([&] {
            fill_up();
            const std::size_t q = Y->links.queued_bytes(yx);
            std::this_thread::sleep_for(millis(kKeepS));
            return q > 0 && Y->links.queued_bytes(yx) >= q;  // nothing of it goes out any more
        }, millis(kHoldS));
        C(waits && full, "L9 feed: X's reader waits, and Y's queue does not get shorter");
        C(rig.mine(*Y, 0, 1).action == pb::NodeAction::Placed, "L9 feed: Y makes a share, which stands behind the frames");
        gone = wait_until([&] {
            fill_up();  // what still went out is filled again
            return !Y->links.has_peer(yx) && Y->links.net().peers_dropped_slow() + Y->st().silent_drops.load() >= 1;
        }, millis(2 * kWrite + 2500));
    }
    C(gone && Y->links.net().peers_dropped_slow() >= 1 && Y->st().silent_drops.load() == 0 &&
          X->st().silent_drops.load() == 0,
      "L9 Y's write limit ends the link, no silence (slow=" + std::to_string(Y->links.net().peers_dropped_slow()) +
      " silent_drops Y=" + std::to_string(Y->st().silent_drops.load()) + " X=" +
      std::to_string(X->st().silent_drops.load()) + ")");
    C(wait_until([&] {
          return Y->st().hello_ok.load() > hy0 && X->r().ready_peers().size() == 1 && Y->r().ready_peers().size() == 1;
      }, 20000ms), "L9 Y dials again: a fresh HELLO after the hold");
    C(wait_until([&] { return X->best_pos() == 1 && X->best() == Y->best(); }, 20000ms),
      "L9 nothing is lost: X takes the share over the new link");
}

static void l10_kinds(Checker& C) {
    constexpr std::uint64_t kLong = pb::kLongHoldMs + kKeepS;
    std::printf("-- L10 the kinds of the long holds, each of %llu ms\n", (unsigned long long)kLong);
    const RxFn slow = [](const pb::HashingBlob&, std::uint64_t, const pb::Hash32&) {
        std::this_thread::sleep_for(millis(kLong));
        return true;
    };
    Rig rig;
    auto X = rig.make("X", opts(true, {}, kKeepS, kSilenceS), /*launch=*/true);
    X->rx = slow;
    C(X->start(), "L10 X starts");
    (void)X->r().with_node([](pb::PathbNode&) {
        std::this_thread::sleep_for(millis(kLong));
        return pb::PathbNode::PruneReport{};
    });
    const auto [np, mp] = long_holds(*X, "prune");
    C(np >= 1 && mp >= kLong, "L10 a prune step is counted as one: " + X->r().holds_line());
    std::optional<pb::PathbJob> j = rig.job(*X, 0, 1);
    if (j) j->seed.reset();
    C(j && X->r().own_share(*j, 1, pb::Hash32{}).action == pb::NodeAction::Placed, "L10 feed: X places an own share, hashed in the hold");
    const auto [no, mo] = long_holds(*X, "own-share");
    C(no >= 1 && mo >= kLong, "L10 an own share is counted as one: " + X->r().holds_line());
    auto Z = rig.make("Z", opts(false, {X->port()}, kKeepS, kSilenceS), /*launch=*/true);
    Z->rx = slow;
    C(Z->start() && wait_until([&] { return Z->best_pos() == 1 && Z->best() == X->best(); }, 20000ms),
      "L10 feed: Z dials X and takes its share, headers first");
    const auto [nh, mh] = long_holds(*Z, "header-page");
    C(nh == 0 && mh == 0, "L10 a header page whose hash is slow is no long hold: " + Z->r().holds_line());
}

static void l11_two_links(Checker& C) {
    std::printf("-- L11 two links during a hold: the reader of one waits, the path of the other dies\n");
    Rig rig;
    auto X = rig.make("X", opts(true, {}, kKeepS, kSilenceS));
    C(X->start(), "L11 X starts");
    auto Y = rig.make("Y", opts(false, {X->port()}, kKeepS, kSilenceS));
    // a PONG at Y: X has read a PING of it, so its silence would count; the same for Z
    bool up = Y->start() && wait_until([&] {
        return X->r().ready_peers().size() == 1 && Y->r().ready_peers().size() == 1 && Y->st().pong_rx.load() > 0;
    }, 5000ms);
    const u64 xy = up ? X->r().ready_peers().front() : 0, yx = up ? Y->r().ready_peers().front() : 0;
    BlackholeProxy px(X->port());
    auto Z = rig.make("Z", opts(false, {px.port()}, kKeepS, kSilenceS));
    up = up && Z->start() && wait_until([&] {
        return X->r().ready_peers().size() == 2 && Z->r().ready_peers().size() == 1 && Z->st().pong_rx.load() > 0;
    }, 5000ms);
    u64 xz = 0;
    for (u64 q : X->r().ready_peers())
        if (q != xy) xz = q;
    C(up && xz != 0, "L11 feed: X<->Y and X<->Z HELLO ok, their PINGs answered");
    if (!up || xz == 0) return;
    bool seen = false, kept = false;
    {
        NodeHold hold(*X);
        const bool waits = reader_waits(*X, [&](const std::vector<u8>& f) { return Y->links.send_to(yx, f); }, 0x51);
        C(waits, "L11 feed: X's reader of the link to Y waits");
        px.blackhole(true);
        seen = wait_until([&] { return X->st().silent_drops.load() >= 1 && !X->links.has_peer(xz); }, millis(kHoldS));
        std::this_thread::sleep_for(millis(kSilenceS));  // both were last read within one pass: the link to Y has its own limit behind it
        kept = X->links.has_peer(xy) && X->st().silent_drops.load() <= 1;
    }
    C(seen, "L11 the link to Z is dropped before the hold ends (silent_drops X=" + std::to_string(X->st().silent_drops.load()) + ")");
    C(kept, "L11 ... and the link to Y stays");
}

static void l12_waiting_hello(Checker& C) {
    std::printf("-- L12 a HELLO that waits for a hold of %u ms, a PING behind it\n", 2 * kSilenceS);
    Rig rig;
    pb::PathbRelayOptions o = opts(true, {}, kKeepS, kSilenceS);
    o.hello_timeout_ms = 2 * kHoldS;
    auto X = rig.make("X", o);
    C(X->start(), "L12 X starts");
    const std::vector<u8> hello = X->hello_bytes(X->r().node_nonce() ^ 0x5a5a5a5aull, 0);
    std::atomic<bool> dropped{false};
    std::atomic<u64> pings{0};
    CarrierPeerNode raw;
    raw.set_on_peer_event([&](CarrierPeerNode::PeerId, bool up) { if (!up) dropped = true; });
    raw.set_inbound_from([&](CarrierPeerNode::PeerId id, const std::vector<u8>& f) {
        u8 op = 0;
        u64 n = 0;
        if (decode_ping(f, op, n) && op == FB_PING && ++pings >= 2) raw.send_to(id, encode_ping(FB_PONG, n));
    });
    {
        NodeHold hold(*X);
        const u64 w0 = X->st().owner_waits.load();
        const auto pid = raw.add_peer_id("127.0.0.1", X->port());
        const bool waits = pid != 0 && raw.send_to(pid, hello) && raw.send_to(pid, encode_ping(FB_PING, 1)) &&
                           wait_until([&] { return X->st().owner_waits.load() > w0; }, 5000ms);
        C(waits && X->r().ready_peers().empty(), "L12 feed: the HELLO waits, and X's reader with the PING behind it");
        std::this_thread::sleep_for(millis(2 * kSilenceS));
    }
    (void)wait_until([&] { return pings.load() >= 3 || dropped.load() || X->st().silent_drops.load() != 0; }, 20000ms);
    C(pings.load() >= 3 && !dropped.load() && X->st().silent_drops.load() == 0 && X->r().ready_peers().size() == 1,
      "L12 the link goes on once its HELLO is judged (PINGs from X " + std::to_string(pings.load()) + ", silent_drops X=" +
      std::to_string(X->st().silent_drops.load()) + ")");
    raw.stop();
}

static void l13_drops_of_a_pass(Checker& C) {
    constexpr int kDrop = CarrierPeerNode::kDisconnectFlushMs;
    std::printf("-- L13 three links silent together, each drop %d ms\n", kDrop);
    Rig rig;
    std::mutex m;
    std::vector<u64> sent;  // the PINGs that X had sent as each drop began
    auto X = rig.make("X", opts(true, {}, kKeepS, kSilenceS));
    X->links.set_before_drop([&m, &sent, x = X.get()](std::uint64_t) {
        {
            std::lock_guard<std::mutex> lk(m);
            sent.push_back(x->st().ping_tx.load());
        }
        std::this_thread::sleep_for(millis(kDrop));
    });
    C(X->start(), "L13 X starts");
    auto Y = rig.make("Y", opts(false, {X->port()}, kKeepS, kSilenceS));
    bool up = Y->start();
    std::atomic<u64> pongs{0};
    std::array<CarrierPeerNode, 3> raw;
    std::array<CarrierPeerNode::PeerId, 3> pid{};
    for (std::size_t i = 0; i < raw.size(); ++i) {
        raw[i].set_inbound_from([&pongs](CarrierPeerNode::PeerId, const std::vector<u8>& f) {
            u8 op = 0;
            u64 n = 0;
            if (decode_ping(f, op, n) && op == FB_PONG) ++pongs;
        });
        pid[i] = raw[i].add_peer_id("127.0.0.1", X->port());
        up = up && pid[i] != 0 && raw[i].send_to(pid[i], X->hello_bytes(X->r().node_nonce() ^ (0x5a5a5a5aull + i), 0));
    }
    up = up && wait_until([&] {
        return X->r().ready_peers().size() == 1 + raw.size() && Y->r().ready_peers().size() == 1 && Y->st().pong_rx.load() > 0;
    }, 5000ms);
    for (std::size_t i = 0; i < raw.size(); ++i) up = up && raw[i].send_to(pid[i], encode_ping(FB_PING, i));
    up = up && wait_until([&] { return pongs.load() == raw.size(); }, 5000ms);
    C(up, "L13 feed: Y and three raw peers linked, a PING of each read by X; the three send nothing more");
    const bool gone = wait_until([&] { return X->st().silent_drops.load() >= 3 && X->r().ready_peers().size() == 1; }, 20000ms);
    C(gone && X->st().silent_drops.load() == 3 && Y->r().ready_peers().size() == 1,
      "L13 the three silent links are dropped, the live one stays (silent_drops X=" + std::to_string(X->st().silent_drops.load()) + ")");
    std::vector<u64> at;
    {
        std::lock_guard<std::mutex> lk(m);
        at = sent;
    }
    bool between = at.size() == raw.size();
    std::string line;
    for (std::size_t i = 0; i < at.size(); ++i) {
        between = between && (i == 0 || at[i] > at[i - 1]);
        line += " " + std::to_string(at[i]);
    }
    C(between, "L13 PINGs go out between two drops (sent before each drop:" + line + ")");
    C(X->count_logs("LINK SILENT") == raw.size(), "L13 each drop has one line (" + std::to_string(X->count_logs("LINK SILENT")) + ")");
    for (CarrierPeerNode& r : raw) r.stop();
}

static void l14_clocks(Checker& C) {
    constexpr u32 kSilence = kHoldS, kStep = kSilenceS / 2;
    std::printf("-- L14 the clocks of the links, on a clock that the test moves (silence timeout %u ms, steps of %u ms)\n", kSilence, kStep);
    const auto now = std::make_shared<std::atomic<u64>>(1000000);
    pb::RelayClock clk = pb::RelayClock::system();
    clk.mono_ms = [now] { return now->load(); };
    Rig rig;
    auto X = rig.make("X", opts(true, {}, kKeepS, kSilence), /*launch=*/false, /*another_pool=*/false, clk);
    C(X->start(), "L14 X starts");
    BlackholeProxy px(X->port());
    auto Y = rig.make("Y", opts(false, {px.port()}, kKeepS, kSilence));
    // X's first PING is out: the next one goes only when its clock moves
    const bool up = Y->start() && wait_until([&] {
        return X->r().ready_peers().size() == 1 && Y->st().pong_rx.load() > 0 && X->st().ping_tx.load() >= 1;
    }, 5000ms);
    C(up, "L14 feed: X<->Y HELLO ok, a PING of Y read by X");
    if (!up) return;
    px.blackhole(true);
    const auto drops = [&] { return X->st().silent_drops.load(); };
    const auto step = [&](u32 by) {  // the clock moves, and a pass has seen it
        const u64 p0 = X->st().ping_tx.load();
        *now += by;
        return wait_until([&] { return X->st().ping_tx.load() > p0 || drops() != 0; }, 5000ms);
    };
    const bool seen = step(kSilence + kStep);
    C(seen && drops() == 0 && X->st().ka_rearm.load() == 1, "L14 no pass for longer than the silence timeout: every clock is re-armed: " +
                                                            X->first_log("relay: liveness: no pass for "));
    const std::string words = "relay: liveness: maintenance paused ";
    bool ok = wait_until([&] { return X->count_logs(words) >= 1; }, 5000ms);
    const std::size_t m0 = X->count_logs(words);
    {
        NodeHold hold(*X);
        for (u32 i = 1; ok && i < kSilence / kStep; ++i) ok = step(kStep);
    }
    C(ok && drops() == 0 && X->st().ka_rearm.load() == 1, "L14 feed: the passes go on during a hold, step by step, under the silence timeout");
    C(wait_until([&] { return X->count_logs(words) > m0; }, 5000ms), "L14 the upkeep says its pause after the hold");
    for (int i = 0; i < 3 && drops() == 0; ++i) (void)step(kStep);
    C(drops() >= 1, "L14 the pause of the upkeep re-arms no clock: the dead path is noticed (silent_drops X=" + std::to_string(drops()) + ")");
}

int main() {
    Checker C;
    std::printf("== v37_xmr_relay_liveness_kat ==\n");

    // ── L1 codec ────────────────────────────────────────────────────────────
    {
        std::printf("-- L1 FB_PING / FB_PONG codec\n");
        const auto f = encode_ping(FB_PING, 0x1122334455667788ull);
        C(f.size() == 10 && f[0] == 0x48 && f[1] == pb::kFrameVersion1 && f[2] == 0x88 && f[9] == 0x11,
          "L1 PING = 48 01 | u64 LE nonce (10 B): " + hex(f));
        u8 op = 0; u64 n = 0;
        C(decode_ping(f, op, n) && op == FB_PING && n == 0x1122334455667788ull, "L1 PING round-trips");
        const auto g = encode_ping(FB_PONG, 7);
        C(g.size() == 10 && g[0] == 0x49 && decode_ping(g, op, n) && op == FB_PONG && n == 7, "L1 PONG = 49 01 | nonce, round-trips");
        auto bad = f; bad.push_back(0);
        C(!decode_ping(bad, op, n), "L1 wrong length refused");
        bad = f; bad[1] = 2;
        C(!decode_ping(bad, op, n), "L1 unknown version refused");
        bad = f; bad[0] = pb::kOpFbCtx;
        C(!decode_ping(bad, op, n) && encode_ping(pb::kOpFbHello, 1).empty(), "L1 wrong opcode refused / not encoded");
        C(FB_PING == pb::kOpFbPing && FB_PONG == pb::kOpFbPong && pb::kOpFbPing >= 0x40 && pb::kOpFbPong <= 0x4f,
          "L1 0x48/0x49 inside the Family-B namespace (the Path B relay's PING / PONG)");
    }

    // ── L2 silent stall ─────────────────────────────────────────────────────
    {
        std::printf("-- L2 silent stall (blackholed flows, TCP still established)\n");
        constexpr u32 kKeep = 200, kSilence = 1500;
        Rig rig;
        auto X = rig.make("X", opts(true, {}, kKeep, kSilence));
        std::string why;
        C(X->start(why), "L2 X starts (" + why + ")");
        BlackholeProxy px(X->port());
        auto Y = rig.make("Y", opts(false, {px.port()}, kKeep, kSilence));
        C(Y->start(why), "L2 Y starts, dialing X through the forwarder");
        const bool up = wait_until([&] { return X->r().ready_peers().size() == 1 && Y->r().ready_peers().size() == 1; }, 5000ms);
        C(up, "L2 X<->Y HELLO ok through the forwarder");
        std::this_thread::sleep_for(600ms);   // a few keepalive rounds
        std::printf("    before stall: X ping_tx=%llu pong_rx=%llu | Y ping_tx=%llu pong_rx=%llu\n",
                    (unsigned long long)X->st().ping_tx.load(), (unsigned long long)X->st().pong_rx.load(),
                    (unsigned long long)Y->st().ping_tx.load(), (unsigned long long)Y->st().pong_rx.load());
        C(X->st().pong_rx.load() > 0 && Y->st().pong_rx.load() > 0, "L2 keepalive answered both ways on a healthy link");
        const u64 hx0 = X->st().hello_ok.load(), hy0 = Y->st().hello_ok.load();

        const auto t0 = SClock::now();
        px.blackhole(true);
        long long dx = -1, dy = -1;
        const bool gone = wait_until([&] {
            if (dx < 0 && X->r().ready_peers().empty()) dx = ms_since(t0);
            if (dy < 0 && Y->r().ready_peers().empty()) dy = ms_since(t0);
            return dx >= 0 && dy >= 0;
        }, std::chrono::milliseconds(kSilence + 2500));
        std::printf("    detection: X %lld ms, Y %lld ms (silence timeout %u ms; -1 = never within %u ms) | conns X=%zu Y=%zu\n",
                    dx, dy, kSilence, kSilence + 2500, X->links.n_peers(), Y->links.n_peers());
        C(gone, "L2 BOTH sides drop the silent link (TCP still up) within the silence timeout + 2.5 s");
        C(dx >= static_cast<long long>(kSilence) - 300 && dy >= static_cast<long long>(kSilence) - 300,
          "L2 ... and not before the silence timeout (no false drop of a merely quiet link)");
        C(X->st().silent_drops.load() >= 1 && Y->st().silent_drops.load() >= 1,
          "L2 silent_drops counted on both sides (X=" + std::to_string(X->st().silent_drops.load()) +
          " Y=" + std::to_string(Y->st().silent_drops.load()) + ")");
        const std::string ly = Y->first_log("LINK SILENT");
        std::printf("    Y log: %s\n", ly.c_str());
        C(!ly.empty() && X->count_logs("LINK SILENT") >= 1, "L2 the drop is logged loudly (LINK SILENT) on both sides");

        std::this_thread::sleep_for(1000ms);  // the dead path persists a little longer
        px.blackhole(false);                  // new flows work again (the dead ones stay dead)
        const auto t1 = SClock::now();
        const bool healed = wait_until([&] {
            return X->st().hello_ok.load() > hx0 && Y->st().hello_ok.load() > hy0 &&
                   X->r().ready_peers().size() == 1 && Y->r().ready_peers().size() == 1;
        }, 20000ms);
        std::printf("    re-HELLO after the path returned: %lld ms (hello_ok X %llu->%llu Y %llu->%llu)\n", ms_since(t1),
                    (unsigned long long)hx0, (unsigned long long)X->st().hello_ok.load(),
                    (unsigned long long)hy0, (unsigned long long)Y->st().hello_ok.load());
        C(healed, "L2 Y redials: a fresh HELLO on both sides once the path works again");
        const std::string dx_s = X->r().describe();
        const auto lp = dx_s.find("silent_drops");
        std::printf("    X %s\n", dx_s.substr(lp == std::string::npos ? dx_s.size() : lp).c_str());
    }

    // ── L3 legacy peer ──────────────────────────────────────────────────────
    {
        std::printf("-- L3 a peer that never answers a PING (HELLO, never a PONG) is not timed out\n");
        constexpr u32 kKeep = 200, kSilence = 1000;
        Rig rig;
        auto X = rig.make("X", opts(true, {}, kKeep, kSilence));
        std::string why;
        C(X->start(why), "L3 X starts");
        CarrierPeerNode raw;
        std::atomic<bool> dropped{false};
        raw.set_on_peer_event([&](CarrierPeerNode::PeerId, bool up) { if (!up) dropped = true; });
        const auto pid = raw.add_peer_id("127.0.0.1", X->port());
        C(pid != 0, "L3 raw peer connects");
        raw.send_to(pid, X->hello_bytes(X->r().node_nonce() ^ 0x5a5a5a5aull, 0));
        C(wait_until([&] { return X->r().ready_peers().size() == 1; }, 3000ms), "L3 raw peer HELLO ok at X");
        std::this_thread::sleep_for(std::chrono::milliseconds(4 * kSilence));
        C(!dropped.load() && X->r().ready_peers().size() == 1,
          "L3 the never-answering peer is KEPT past 4 silence timeouts (silent_drops=" + std::to_string(X->st().silent_drops.load()) + ")");
        C(X->st().ka_legacy.load() == 1, "L3 counted as legacy exactly once (" + std::to_string(X->st().ka_legacy.load()) + ")");
        C(X->st().ping_tx.load() <= 4, "L3 probing stops after 3 unanswered PINGs (ping_tx=" + std::to_string(X->st().ping_tx.load()) + ")");
        raw.stop();
    }

    // ── L4 keepalive off ────────────────────────────────────────────────────
    {
        std::printf("-- L4 keepalive_ms = 0: no PING on the wire\n");
        Rig rig;
        auto X = rig.make("X", opts(true, {}, 0, 0));
        std::string why;
        C(X->start(why), "L4 X starts");
        auto Y = rig.make("Y", opts(false, {X->port()}, 0, 0));
        C(Y->start(why), "L4 Y starts");
        C(wait_until([&] { return X->r().ready_peers().size() == 1 && Y->r().ready_peers().size() == 1; }, 5000ms), "L4 HELLO ok");
        std::this_thread::sleep_for(800ms);
        C(X->st().ping_tx.load() == 0 && Y->st().ping_tx.load() == 0 &&
          X->st().unknown_opcodes.load() == 0 && Y->st().unknown_opcodes.load() == 0,
          "L4 no PING sent, nothing unknown received");
    }

    l5_long_hold(C);
    l6_dead_path(C);
    l7_stop(C);
    l8_fresh_link(C);
    l9_full_buffers(C);
    l10_kinds(C);
    l11_two_links(C);
    l12_waiting_hello(C);
    l13_drops_of_a_pass(C);
    l14_clocks(C);

    return C.done("v37_xmr_relay_liveness_kat");
}
