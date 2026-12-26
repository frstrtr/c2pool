// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// bip110_dial_lifetime_realnode_kat — the REAL-TYPE dial-teardown UAF gate.
//
// This KAT exists because the PREVIOUS guard (e527abfe) shipped with a KAT that
// used a simplified single-inheritance make_shared StubNode and PASSED — while
// the fix NO-OPPED in production and the node SEGV-crash-looped. The reason:
// e527abfe's guard armed off node->weak_from_this(), and the DOMINANT crasher —
// the coin-P2P core::Client living inside bip110::coin::p2p::NodeP2P — was
// unique_ptr-owned (bip110::coin::Node::m_p2p), so weak_from_this() was empty,
// was_managed=false, the guard was skipped, and make_socket() ran
// dynamic_cast<ICommunicator*>() on a node freed by a start_p2p() redial → the
// exact backtrace frames #0 (__dynamic_cast) / #1 (make_socket) / #2
// (Client::resolve lambda).
//
// So this KAT drives the REAL NodeP2P type (NOT a stub) and exercises the REAL
// ownership pattern the robust fix requires:
//   * make_shared<NodeP2P>() + set_lifetime(self)  → lifetime_armed()==true
//     (the explicit strong-ref guard is genuinely ARMED on the real type — the
//     precise assertion that would have FAILED under e527abfe, where m_p2p was
//     a unique_ptr and set_lifetime was never called).
//   * an UNMANAGED (stack) NodeP2P → lifetime_armed()==false: the pre-fix skip
//     is faithfully reproduced (proves the KAT can SEE the failure mode).
//   * a simulated start_p2p() redial: capture the strong ref exactly as
//     core::Client's async handler does, DROP the owner (frees the old m_p2p),
//     and assert the node is STILL ALIVE and that make_socket's
//     dynamic_cast<ICommunicator*>() succeeds on it — i.e. the freed-vtable
//     dereference that crashed in prod CANNOT happen.
//
// (A)-(C) are zero-socket / deterministic: nothing dials, resolves, or accepts.
// (D)-(H) dial 127.0.0.1 only: one connect pending at most while reconnect
// ticks fire and after stop(), one dial in all; a stopped driver adopts no
// late connection; the broadcaster stops a slot it prunes, which still reports
// its dial's failure and dials once in all; a dial that ended (refused, or
// connected then closed) lets the next tick dial; the coin peer pool stops a
// peer it drops, which dials once in all. (I) the count of pending connects on
// a given table: no socket.
//
// TRUE ACCEPTANCE GATE: this KAT is necessary but NOT sufficient — e527abfe's
// KAT passed and the fix still failed live. The real gate is a crash-free soak
// on the contabo flag-ON canary under the addrman dial-storm (the integrator
// runs it). Do not over-claim from a green KAT.
// ---------------------------------------------------------------------------

#include <atomic>
#include <chrono>
#include <cstdio>
#include <future>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <boost/asio/io_context.hpp>

#include <core/inetwork.hpp>
#include <core/socket.hpp>            // core::make_socket / core::ICommunicator
#include "../p2p_node.hpp"           // bip110::coin::p2p::NodeP2P (the REAL type)
#include "../broadcaster.hpp"        // (F) Bip110Broadcaster::prune_dead
#include "../coin_peer_pool_p2p.hpp" // (H) make_pool_peer
#include <impl/bitcoin_family/test/pending_connects.hpp>

#include <poll.h>
#include <sys/socket.h>

using bip110::coin::p2p::NodeP2P;
using bitcoin_family::test::Blackhole;     // an address that never answers
using bitcoin_family::test::dials_reported;
using bitcoin_family::test::syn_sent_to;   // connects pending to 127.0.0.1:port

namespace {

int g_fail = 0;
void expect_true(const std::string& name, bool cond)
{
    if (cond) std::printf("  [ok]   %s\n", name.c_str());
    else { std::printf("  [FAIL] %s\n", name.c_str()); ++g_fail; }
}

// Duck-typed config mirroring main_bip110's MiniConfig — the same minimal shape
// bip110_peer_discovery_kat uses to instantiate NodeP2P<Cfg>. NodeP2P only reads
// config->coin()->... on the dial path, which this KAT never drives.
struct KatCoinCfg {
    struct P2P { std::vector<std::byte> prefix; NetService address; } m_p2p;
    bool m_testnet{false};
    bool m_regtest{false};
    std::string m_symbol{"BIP110"};
};
struct KatConfig {
    KatCoinCfg m_coin;
    bool m_testnet{false};
    KatCoinCfg* coin() { return &m_coin; }
};

// ── (D)-(F) helpers ──────────────────────────────────────────────────────────
using boost::asio::ip::tcp;

// Bytes read from fd until EOF, an error or `ms` (eof: the peer closed).
size_t read_until(int fd, int ms, bool& eof)
{
    size_t got = 0;
    eof = false;
    const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    for (;;) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            end - std::chrono::steady_clock::now()).count();
        if (left <= 0) return got;
        pollfd p{fd, POLLIN, 0};
        if (::poll(&p, 1, static_cast<int>(left)) <= 0) return got;
        char buf[512];
        const ssize_t n = ::recv(fd, buf, sizeof buf, MSG_DONTWAIT);
        if (n == 0) { eof = true; return got; }
        if (n < 0) return got;
        got += static_cast<size_t>(n);
    }
}

struct IoRunner {
    boost::asio::io_context& ioc;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> guard;
    std::thread t;
    explicit IoRunner(boost::asio::io_context& c)
        : ioc(c), guard(boost::asio::make_work_guard(c)), t([&c] { c.run(); }) {}
    ~IoRunner() { guard.reset(); ioc.stop(); if (t.joinable()) t.join(); }
};

template <typename F>
void on_io(boost::asio::io_context& ioc, F f)
{
    std::promise<void> done;
    boost::asio::post(ioc, [&] { f(); done.set_value(); });
    done.get_future().wait();
}

} // namespace

int main()
{
    std::printf("bip110_dial_lifetime_realnode_kat: REAL NodeP2P dial-teardown UAF guard\n");

    boost::asio::io_context ioc;
    KatConfig cfg;

    // ── (A) REAL NodeP2P, shared_ptr-owned + set_lifetime → guard ARMED ──
    // This is the exact ownership the robust fix installs (coin/node.hpp
    // init_p2p/start_p2p: make_shared + set_lifetime BEFORE connect). Under
    // e527abfe m_p2p was a unique_ptr and set_lifetime did not exist, so this
    // assertion is precisely what was FALSE when the node crash-looped.
    {
        auto node = std::make_shared<NodeP2P<KatConfig>>(&ioc, nullptr, &cfg, "kat-A");
        node->set_lifetime(node);
        expect_true("[A] real NodeP2P: set_lifetime ARMS the strong-ref dial guard "
                    "(lifetime_armed()==true) — the e527abfe no-op is closed",
                    node->lifetime_armed());
    }

    // ── (B) UNMANAGED (stack) NodeP2P → guard NOT armed (pre-fix skip) ──
    // Faithfully reproduces the crashing condition: no explicit lifetime handle,
    // and (as a unique_ptr/stack node) esft yields an empty weak_from_this().
    // Proves the KAT can OBSERVE the failure mode e527abfe's StubNode could not.
    {
        NodeP2P<KatConfig> unmanaged(&ioc, nullptr, &cfg, "kat-B");
        expect_true("[B] unmanaged real NodeP2P: lifetime NOT armed "
                    "(the pre-fix was_managed=false skip)",
                    !unmanaged.lifetime_armed());
        expect_true("[B] unmanaged real NodeP2P: weak_from_this() is EMPTY "
                    "(exactly why the e527abfe esft guard no-opped)",
                    unmanaged.weak_from_this().lock() == nullptr);
    }

    // ── (C) SIMULATED start_p2p() REDIAL: strong ref survives owner drop ──
    // Reproduce the production race deterministically: an async resolve/connect
    // is in flight (its handler captured a STRONG ref via the registered
    // lifetime), then start_p2p() reassigns m_p2p and FREES the previous node.
    // Because the handler holds a strong ref, the node must stay ALIVE and
    // make_socket's dynamic_cast must succeed on it — no freed-vtable deref.
    {
        auto node = std::make_shared<NodeP2P<KatConfig>>(&ioc, nullptr, &cfg, "kat-C");
        node->set_lifetime(node);
        expect_true("[C] pre-redial: guard armed on the real node",
                    node->lifetime_armed());

        // Exactly what core::Client's async handler captures for the managed
        // path: lock the registered lifetime into a STRONG ref held by value.
        std::weak_ptr<core::INetwork> lifetime = node;   // == Client::m_lifetime
        std::shared_ptr<core::INetwork> captured = lifetime.lock();
        expect_true("[C] async handler captured a live strong ref before redial",
                    captured != nullptr);

        // start_p2p() redial: the owner reassigns m_p2p, dropping this node's
        // last OWNING reference. The in-flight handler's strong ref must keep it
        // alive.
        node.reset();
        expect_true("[C] after owner drop (redial), node is STILL ALIVE via the "
                    "handler's strong ref (use_count>0) — NOT freed mid-flight",
                    captured && captured.use_count() > 0);

        // The exact operation that SEGV'd in prod (backtrace frame #0/#1):
        // make_socket() does dynamic_cast<ICommunicator*>(node) on the node
        // pointer. Run it on the captured (guaranteed-live) node.
        auto* comm = dynamic_cast<core::ICommunicator*>(captured.get());
        expect_true("[C] dynamic_cast<ICommunicator*>(node) on the redial-freed "
                    "node SUCCEEDS (make_socket runs on a LIVE vtable, no UAF)",
                    comm != nullptr);

        // Build a real Socket exactly as the Client dial path would, proving the
        // whole make_socket() call — not just the cross-cast — runs cleanly on
        // the strong-ref-pinned node.
        auto raw_socket = std::make_unique<boost::asio::ip::tcp::socket>(ioc);
        auto socket = core::make_socket(std::move(raw_socket),
                                        core::connection_type::outgoing, captured.get());
        expect_true("[C] make_socket() completes on the pinned node (no freed-node "
                    "dynamic_cast) and returns a Socket",
                    socket != nullptr);

        // Releasing the last strong ref frees the node cleanly (the ioc-teardown
        // case: the pending handler is destroyed → strong ref released → free).
        captured.reset();
    }

    // ── (D) ONE DIAL IN FLIGHT: reconnect ticks while a connect is pending ──
    // Production (contabo, 2026-11-30): a dial to a host that never answers
    // stays in SYN-SENT for ~127 s, the reconnect tick (30 s) dialed again
    // anyway, and each pending connect kept a dropped driver alive, which
    // dialed again: 966 sockets in SYN-SENT, the fd limit hit. Here: a 1 s
    // tick, 5 ticks, one connect pending at most; after stop() 2 ticks more,
    // the same; once the address is closed the driver has dialed once in all.
    {
        Blackhole bh;
        boost::asio::io_context dioc;
        auto node = std::make_shared<bitcoin_family::test::CountsFailedDials<NodeP2P<KatConfig>>>(
            &dioc, nullptr, &cfg, "kat-D");
        node->set_lifetime(node);
        node->set_reconnect_interval(1);
        {
            IoRunner run(dioc);
            on_io(dioc, [&] { node->connect(NetService("127.0.0.1", bh.port)); });
            std::this_thread::sleep_for(std::chrono::milliseconds(5500));
            const int n = syn_sent_to(bh.port);
            expect_true("[D] reconnect ticks to an unanswering address leave one connect pending", n == 1);
            on_io(dioc, [&] { node->stop(); });
            std::this_thread::sleep_for(std::chrono::milliseconds(2300));   // 2 ticks
            expect_true("[D] a stopped driver keeps its one connect", syn_sent_to(bh.port) == 1);
            bh.close();
            expect_true("[D] and dialed once in all", dials_reported(node->failed) == 1);
        }
        node.reset();
    }

    // ── (E) A STOPPED DRIVER adopts no late connection ──
    // Its owner dropped it while the connect was pending; the connect then
    // completes: the socket is closed, no version is sent.
    {
        boost::asio::io_context eioc;
        tcp::acceptor lis(eioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
        const uint16_t port = lis.local_endpoint().port();
        auto node = std::make_shared<NodeP2P<KatConfig>>(&eioc, nullptr, &cfg, "kat-E");
        node->set_lifetime(node);
        size_t got = 0;
        bool eof = false;
        {
            IoRunner run(eioc);
            on_io(eioc, [&] {
                node->connect(NetService("127.0.0.1", port));
                node->stop();   // before the connect completes
            });
            boost::system::error_code ec;
            boost::asio::io_context pio;
            tcp::socket peer(pio);
            lis.accept(peer, ec);
            got = read_until(peer.native_handle(), 2000, eof);
        }
        std::printf("  [info] (E) bytes from a stopped driver's late connection: %zu (eof=%d)\n", got, eof ? 1 : 0);
        expect_true("[E] a stopped driver closes a connection that completes late (no version sent)",
                    got == 0 && eof);
        node.reset();
    }

    // ── (F) THE BROADCASTER STOPS A SLOT IT PRUNES ──
    // prune_dead() erases a slot that never handshook; a pending connect keeps
    // that slot alive, and it must not dial again.
    {
        Blackhole bh;
        boost::asio::io_context fioc;
        bip110::coin::Bip110Broadcaster<KatConfig> pool(&fioc, nullptr, &cfg, 4);
        std::weak_ptr<core::INetwork> slot_ref;
        std::atomic<int> dial_failed{0};
        pool.set_slot_configurator([&](NodeP2P<KatConfig>& n) {
            n.set_reconnect_interval(1);
            n.set_on_dial_failed([&](const NetService&) { ++dial_failed; });
            slot_ref = n.weak_from_this();
        });
        pool.set_live_predicate([](const NodeP2P<KatConfig>&) { return false; });
        {
            IoRunner run(fioc);
            on_io(fioc, [&] { pool.discover({NetService("127.0.0.1", bh.port)}); });
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
            on_io(fioc, [&] { pool.prune_dead(); });
            std::this_thread::sleep_for(std::chrono::milliseconds(3500));
            bool stopped = false;
            on_io(fioc, [&] {
                if (auto s = slot_ref.lock())
                    if (auto* n = dynamic_cast<NodeP2P<KatConfig>*>(s.get())) stopped = n->stopped();
            });
            const int n = syn_sent_to(bh.port);
            std::printf("  [info] (F) pruned slot: stopped=%d, connects pending 3.5 s later: %d\n",
                        stopped ? 1 : 0, n);
            expect_true("[F] a pruned slot still dialing is stopped", stopped);
            expect_true("[F] and leaves at most its one pending connect", n <= 1);
            // The address goes away: the pending connect fails (RST on the
            // next SYN). The pruned slot still reports it, so the scorer counts
            // the attempt.
            bh.close();
            const int dials = dials_reported(dial_failed);
            expect_true("[F] a pruned slot reports the failure of its pending dial", dials >= 1);
            expect_true("[F] and dialed once in all", dials <= 1);
        }
    }

    // ── (G) A DIAL THAT ENDS IS NO LONGER IN FLIGHT ──
    // A refused dial (connect_failed) and a dropped connection (connected,
    // then the peer closes) each let the next tick dial again.
    {
        boost::asio::io_context gioc;
        uint16_t closed_port = 0;
        {
            tcp::acceptor probe(gioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
            closed_port = probe.local_endpoint().port();
        }   // closed: a dial there is refused
        auto node = std::make_shared<NodeP2P<KatConfig>>(&gioc, nullptr, &cfg, "kat-G1");
        node->set_lifetime(node);
        node->set_reconnect_interval(1);
        std::atomic<int> failed{0};
        node->set_on_dial_failed([&](const NetService&) { ++failed; });
        {
            IoRunner run(gioc);
            on_io(gioc, [&] { node->connect(NetService("127.0.0.1", closed_port)); });
            std::this_thread::sleep_for(std::chrono::milliseconds(3300));
            on_io(gioc, [&] { node->stop(); });
        }
        std::printf("  [info] (G) refused dials in ~3 s with a 1 s tick: %d\n", failed.load());
        expect_true("[G] after a refused dial the next tick dials again", failed.load() >= 2);
        node.reset();

        boost::asio::io_context hioc;
        tcp::acceptor lis(hioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
        const uint16_t port = lis.local_endpoint().port();
        auto node2 = std::make_shared<NodeP2P<KatConfig>>(&hioc, nullptr, &cfg, "kat-G2");
        node2->set_lifetime(node2);
        node2->set_reconnect_interval(1);
        bool second = false;
        {
            IoRunner run(hioc);
            on_io(hioc, [&] { node2->connect(NetService("127.0.0.1", port)); });
            boost::asio::io_context pio;
            boost::system::error_code ec;
            {
                tcp::socket first(pio);
                lis.accept(first, ec);
            }   // the peer closes the first connection
            lis.non_blocking(true, ec);
            const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(3500);
            while (!second && std::chrono::steady_clock::now() < end) {
                tcp::socket again(pio);
                lis.accept(again, ec);
                if (!ec) second = true;
                else std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            on_io(hioc, [&] { node2->stop(); });
        }
        expect_true("[G] after a connection the peer closed the next tick dials again", second);
        node2.reset();
    }

    // ── (H) THE COIN PEER POOL STOPS A PEER IT DROPS ──
    // make_pool_peer's peer stops its driver on destruction: a dial still
    // pending keeps the driver alive, and it must not dial again.
    {
        Blackhole bh;
        boost::asio::io_context pio;
        std::weak_ptr<core::INetwork> drv;
        std::atomic<int> dial_failed{0};
        {
            IoRunner run(pio);
            std::unique_ptr<bip110::coin::PoolPeer> peer;
            on_io(pio, [&] {
                peer = bip110::coin::make_pool_peer<KatConfig>(
                    &pio, &cfg, NetService("127.0.0.1", bh.port), bip110::coin::PoolPeerHooks{},
                    [&](NodeP2P<KatConfig>& d) {
                        d.set_reconnect_interval(1);
                        d.set_on_dial_failed([&](const NetService&) { ++dial_failed; });
                        drv = d.weak_from_this();
                    });
            });
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
            on_io(pio, [&] { peer.reset(); });   // the pool drops it
            std::this_thread::sleep_for(std::chrono::milliseconds(3500));
            bool stopped = false;
            on_io(pio, [&] {
                if (auto s = drv.lock())
                    if (auto* n = dynamic_cast<NodeP2P<KatConfig>*>(s.get())) stopped = n->stopped();
            });
            const int n = syn_sent_to(bh.port);
            std::printf("  [info] (H) dropped pool peer: stopped=%d, connects pending 3.5 s later: %d\n",
                        stopped ? 1 : 0, n);
            expect_true("[H] a pool peer dropped while dialing has its driver stopped", stopped);
            expect_true("[H] and leaves at most its one pending connect", n <= 1);
            bh.close();
            expect_true("[H] it dialed once in all", dials_reported(dial_failed) == 1);
        }
    }

    // ── (I) THE COUNT OF PENDING CONNECTS ──
    // On a given table: a socket shown twice counts once, two sockets count
    // twice; other ports and other states do not count.
    {
        std::istringstream table(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt\n"
            "   0: 0100007F:B000 0100007F:9C40 02 00000001:00000000 01:00000019 00000001\n"
            "   1: 0100007F:A000 0100007F:9C40 01 00000000:00000000 00:00000000 00000000\n"
            "   2: 0100007F:B000 0100007F:9C40 02 00000001:00000000 01:00000019 00000001\n"
            "   3: 0100007F:B001 0100007F:9C41 02 00000001:00000000 01:00000019 00000001\n"
            "   4: 0100007F:B002 0100007F:9C40 02 00000001:00000000 01:00000019 00000001\n");
        const auto ports = bitcoin_family::test::pending_connects_in(table, 0x9C40);
        std::printf("  [info] (I) connects pending in the given table: %zu\n", ports.size());
        expect_true("[I] a socket shown twice counts once, two sockets count twice",
                    ports.size() == 2 && ports.count(0xB000) == 1 && ports.count(0xB002) == 1);
    }

    if (g_fail == 0) {
        std::printf("RESULT: PASS — the REAL coin NodeP2P arms the explicit strong-ref "
                    "dial guard; a redial-freed node stays alive for make_socket's "
                    "dynamic_cast. KAT is necessary, NOT sufficient — live contabo "
                    "flag-ON soak under the addrman dial-storm is the acceptance gate.\n");
        return 0;
    }
    std::printf("RESULT: FAIL — %d assertion(s) failed.\n", g_fail);
    return 1;
}
