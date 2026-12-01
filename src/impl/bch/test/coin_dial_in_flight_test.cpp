// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// coin_dial_in_flight_test.cpp -- the BCH coin-daemon P2P driver
// (bch::coin::p2p::NodeP2P) has one dial in flight, and a driver its owner
// drops never dials again. Ported from bip110 #2417 / ltc #2432.
//
// Pinned on the REAL NodeP2P over 127.0.0.1, with a 1 s reconnect tick:
//   DialsTowardsAnUnansweringAddressStayOne: 5 ticks towards an address that
//     never answers leave one connect pending;
//   AStoppedDriverClosesALateConnectionUnused: a driver stopped while its
//     connect is pending closes the connection when it completes and sends
//     nothing on it;
//   ADialThatEndsLetsTheNextTickDial: after a refused dial, and after a
//     connection the peer closed, the next tick dials again;
//   TheCoinNodeStopsTheDriverItReplaces: bch::coin::Node::start_p2p stops the
//     driver it replaces; that driver's late connection is closed unused;
//   AStuckDialStopsHoldingTheTickAfterTheExpiry: a dial whose completion never
//     reports holds the tick for DIAL_IN_FLIGHT_MAX only (2 s here);
//   ConnectAfterStopDialsNothing: connect() on a stopped driver dials nothing.
// The SYN-SENT counts read /proc/net/tcp (Linux); those checks are skipped
// without it. Every driver call runs on its io_context thread (on_io).
//
// Rides the allowlisted bch_embedded_block_broadcast_test executable (its
// main() calls run_coin_dial_in_flight_checks()).
// ---------------------------------------------------------------------------

#include <chrono>
#include <cstdio>
#include <fstream>
#include <future>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include "../coin/node_interface.hpp"
#include "../coin/p2p_node.hpp"
#include "../coin/node.hpp"

namespace {

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " #cond " @ coin_dial_in_flight_test.cpp:" << __LINE__ << "\n"; ++failures; } } while (0)

using boost::asio::ip::tcp;
using namespace std::chrono_literals;

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

// What NodeP2P<Config> and Node<Config>::start_p2p need: coin()->m_p2p.prefix.
struct DialConfig {
    bool m_testnet = false;
    bool m_testnet4 = false;
    struct P2P { std::vector<std::byte> prefix; };
    struct Coin { P2P m_p2p; };
    Coin m_coin;
    Coin* coin() { return &m_coin; }
    const Coin* coin() const { return &m_coin; }
};
using Driver = bch::coin::p2p::NodeP2P<DialConfig>;

// A 127.0.0.1 listener that never accepts, its accept queue already full: the
// kernel drops every further SYN, so a connect to it stays in SYN-SENT.
struct Blackhole {
    boost::asio::io_context io;
    tcp::acceptor acc{io};
    tcp::socket filler{io};
    uint16_t port = 0;
    Blackhole()
    {
        acc.open(tcp::v4());
        acc.bind(tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
        acc.listen(0);                        // a queue of one
        port = acc.local_endpoint().port();
        filler.connect(acc.local_endpoint()); // fills it
    }
};

// Sockets in SYN-SENT towards 127.0.0.1:port (/proc/net/tcp, state 02).
int syn_sent_to(uint16_t port)
{
    std::ifstream in("/proc/net/tcp");
    std::string line;
    std::getline(in, line);   // header
    char want[16];
    std::snprintf(want, sizeof want, "0100007F:%04X", port);
    int n = 0;
    while (std::getline(in, line)) {
        std::istringstream ss(line);
        std::string sl, local, remote, st;
        ss >> sl >> local >> remote >> st;
        if (st == "02" && remote == want)
            ++n;
    }
    return n;
}

bool have_proc_net_tcp()
{
    std::ifstream in("/proc/net/tcp");
    return in.good();
}

// Bytes read from `s` until EOF, an error, or `limit` (eof: the peer closed).
size_t read_until(tcp::socket& s, std::chrono::milliseconds limit, bool& eof)
{
    size_t got = 0;
    eof = false;
    boost::system::error_code ec;
    s.non_blocking(true, ec);
    const auto end = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < end) {
        char buf[512];
        const size_t n = s.read_some(boost::asio::buffer(buf), ec);
        if (ec == boost::asio::error::would_block || ec == boost::asio::error::try_again) {
            std::this_thread::sleep_for(20ms);
            continue;
        }
        if (ec == boost::asio::error::eof) { eof = true; return got; }
        if (ec) return got;
        got += n;
    }
    return got;
}

// Accept one connection on `lis` within `limit` (non-blocking polls).
bool accept_within(tcp::acceptor& lis, tcp::socket& s, std::chrono::milliseconds limit)
{
    boost::system::error_code ec;
    lis.non_blocking(true, ec);
    const auto end = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < end) {
        lis.accept(s, ec);
        if (!ec) return true;
        std::this_thread::sleep_for(20ms);
    }
    return false;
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

std::shared_ptr<Driver> make_driver(boost::asio::io_context& ioc, DialConfig& cfg,
                                    bch::interfaces::Node& coin)
{
    auto d = std::make_shared<Driver>(&ioc, &coin, &cfg, "BCH");
    d->set_lifetime(d);
    d->set_reconnect_interval(1);
    return d;
}

void DialsTowardsAnUnansweringAddressStayOne()
{
    if (!have_proc_net_tcp()) return;
    Blackhole bh;
    boost::asio::io_context ioc;
    DialConfig cfg;
    bch::interfaces::Node coin;
    auto node = make_driver(ioc, cfg, coin);
    {
        IoRunner run(ioc);
        on_io(ioc, [&] { node->connect(NetService("127.0.0.1", bh.port)); });
        std::this_thread::sleep_for(5500ms);   // 5 ticks
        CHECK(syn_sent_to(bh.port) == 1);
        on_io(ioc, [&] { node->stop(); });
    }
    node.reset();
}

void AStoppedDriverClosesALateConnectionUnused()
{
    boost::asio::io_context ioc;
    tcp::acceptor lis(ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
    const uint16_t port = lis.local_endpoint().port();
    DialConfig cfg;
    bch::interfaces::Node coin;
    auto node = make_driver(ioc, cfg, coin);
    size_t got = 0;
    bool eof = false, reached = false;
    {
        IoRunner run(ioc);
        on_io(ioc, [&] {
            node->connect(NetService("127.0.0.1", port));
            node->stop();   // before the connect completes
        });
        boost::asio::io_context pio;
        tcp::socket peer(pio);
        reached = accept_within(lis, peer, 5000ms);
        if (reached)
            got = read_until(peer, 3000ms, eof);
    }
    CHECK(reached);
    CHECK(got == 0u);   // no version on a stopped driver's connection
    CHECK(eof);         // the late connection is closed
    CHECK(node->stopped());
    node.reset();
}

void ADialThatEndsLetsTheNextTickDial()
{
    {   // Refused, then the address listens.
        boost::asio::io_context ioc;
        uint16_t port = 0;
        {
            tcp::acceptor probe(ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
            port = probe.local_endpoint().port();
        }   // closed: a dial there is refused
        DialConfig cfg;
        bch::interfaces::Node coin;
        auto node = make_driver(ioc, cfg, coin);
        bool reached = false, bound = true;
        {
            IoRunner run(ioc);
            on_io(ioc, [&] { node->connect(NetService("127.0.0.1", port)); });
            std::this_thread::sleep_for(1500ms);   // the refused dial ended
            boost::asio::io_context pio;
            boost::system::error_code ec;
            tcp::acceptor lis(pio);
            lis.open(tcp::v4(), ec);
            lis.set_option(tcp::acceptor::reuse_address(true), ec);
            lis.bind(tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), port), ec);
            if (ec) {
                bound = false;   // the port was taken meanwhile: nothing to check
            } else {
                lis.listen(4, ec);
                lis.non_blocking(true, ec);
                const auto end = std::chrono::steady_clock::now() + 3500ms;
                while (!reached && std::chrono::steady_clock::now() < end) {
                    tcp::socket s(pio);
                    lis.accept(s, ec);
                    if (!ec) reached = true;
                    else std::this_thread::sleep_for(50ms);
                }
            }
            on_io(ioc, [&] { node->stop(); });
        }
        if (bound)
            CHECK(reached);   // after a refused dial the next tick dials again
        node.reset();
    }
    {   // Connected, then the peer closes.
        boost::asio::io_context ioc;
        tcp::acceptor lis(ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
        const uint16_t port = lis.local_endpoint().port();
        DialConfig cfg;
        bch::interfaces::Node coin;
        auto node = make_driver(ioc, cfg, coin);
        bool first_ok = false, second = false;
        {
            IoRunner run(ioc);
            on_io(ioc, [&] { node->connect(NetService("127.0.0.1", port)); });
            boost::asio::io_context pio;
            boost::system::error_code ec;
            {
                tcp::socket first(pio);
                first_ok = accept_within(lis, first, 5000ms);
            }   // the peer closes the first connection
            lis.non_blocking(true, ec);
            const auto end = std::chrono::steady_clock::now() + 3500ms;
            while (first_ok && !second && std::chrono::steady_clock::now() < end) {
                tcp::socket again(pio);
                lis.accept(again, ec);
                if (!ec) second = true;
                else std::this_thread::sleep_for(50ms);
            }
            on_io(ioc, [&] { node->stop(); });
        }
        CHECK(first_ok);
        CHECK(second);   // after a connection the peer closed the next tick dials again
        node.reset();
    }
}

void TheCoinNodeStopsTheDriverItReplaces()
{
    if (!have_proc_net_tcp()) return;
    Blackhole bh;
    boost::asio::io_context ioc;
    uint16_t refused = 0;
    {
        tcp::acceptor probe(ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
        refused = probe.local_endpoint().port();
    }
    DialConfig cfg;
    auto node = std::make_unique<bch::coin::Node<DialConfig>>(&ioc, &cfg);
    size_t got = 0;
    bool eof = false, reached = false, dialing = false;
    {
        IoRunner run(ioc);
        on_io(ioc, [&] { node->start_p2p(NetService("127.0.0.1", bh.port)); });
        std::this_thread::sleep_for(300ms);
        dialing = (syn_sent_to(bh.port) == 1);   // the first driver is dialing
        on_io(ioc, [&] { node->start_p2p(NetService("127.0.0.1", refused)); });   // replaces it
        boost::system::error_code ec;
        bh.acc.non_blocking(true, ec);
        tcp::socket filler_peer(bh.io);
        bh.acc.accept(filler_peer, ec);   // the filler's queued connection
        const auto end = std::chrono::steady_clock::now() + 10s;
        tcp::socket late(bh.io);
        while (!reached && std::chrono::steady_clock::now() < end) {
            bh.acc.accept(late, ec);
            if (!ec) reached = true;
            else std::this_thread::sleep_for(50ms);
        }
        if (reached)
            got = read_until(late, 2000ms, eof);
        on_io(ioc, [&] { node.reset(); });
    }
    CHECK(dialing);
    CHECK(reached);    // the replaced driver's pending connect completed
    CHECK(got == 0u);  // and sent nothing: it was stopped
    CHECK(eof);
}

void AStuckDialStopsHoldingTheTickAfterTheExpiry()
{
    if (!have_proc_net_tcp()) return;
    Blackhole bh;
    boost::asio::io_context ioc;
    DialConfig cfg;
    bch::interfaces::Node coin;
    auto node = make_driver(ioc, cfg, coin);
    node->set_dial_in_flight_max(std::chrono::seconds(2));
    {
        IoRunner run(ioc);
        on_io(ioc, [&] { node->connect(NetService("127.0.0.1", bh.port)); });
        std::this_thread::sleep_for(1500ms);
        CHECK(syn_sent_to(bh.port) == 1);   // held while the dial is younger than the expiry
        std::this_thread::sleep_for(3000ms);
        const int n = syn_sent_to(bh.port);
        CHECK(n >= 2);   // dialed again after the expiry
        CHECK(n <= 3);   // once per expiry, not once per tick
        on_io(ioc, [&] { node->stop(); });
    }
    node.reset();
}

void ConnectAfterStopDialsNothing()
{
    boost::asio::io_context ioc;
    tcp::acceptor lis(ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
    const uint16_t port = lis.local_endpoint().port();
    DialConfig cfg;
    bch::interfaces::Node coin;
    auto node = make_driver(ioc, cfg, coin);
    bool reached = false;
    {
        IoRunner run(ioc);
        on_io(ioc, [&] {
            node->stop();
            node->connect(NetService("127.0.0.1", port));
        });
        boost::asio::io_context pio;
        tcp::socket s(pio);
        reached = accept_within(lis, s, 2500ms);
    }
    CHECK(!reached);   // a stopped driver does not dial
    CHECK(node->stopped());
    node.reset();
}

} // namespace

int run_coin_dial_in_flight_checks()
{
    failures = 0;
    QuietLog quiet;
    DialsTowardsAnUnansweringAddressStayOne();
    AStoppedDriverClosesALateConnectionUnused();
    ADialThatEndsLetsTheNextTickDial();
    TheCoinNodeStopsTheDriverItReplaces();
    AStuckDialStopsHoldingTheTickAfterTheExpiry();
    ConnectAfterStopDialsNothing();
    if (failures == 0)
        std::cout << "coin_dial_in_flight_test: ALL PASS\n";
    else
        std::cerr << "coin_dial_in_flight_test: " << failures << " FAILURE(S)\n";
    return failures;
}
