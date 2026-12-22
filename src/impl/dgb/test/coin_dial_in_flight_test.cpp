// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// coin_dial_in_flight_test.cpp -- the DGB coin P2P driver
// (dgb::coin::p2p::NodeP2P: the embedded header source's digibyted or coin
// peer) has one dial in flight, and a driver its owner drops never dials
// again (rides dgb_work_source_test). Ported from LTC's coin dial port and
// bip110 (#2417).
//
// Pinned, on the REAL NodeP2P over 127.0.0.1 (a 1 s tick), every accept
// bounded by a deadline:
//   (D) 5 ticks towards an address that never answers: one connect pending;
//   (E) a driver stopped while its connect is pending closes the connection
//       when it completes, and sends nothing on it;
//   (G) a dial that ends (refused, or connected and then closed by the peer)
//       is no longer in flight: the next tick dials again;
//   (I) a dial older than DIAL_IN_FLIGHT_MAX (180 s) no longer holds the
//       tick: it dials again (a completion that never reports does not stop
//       the redials);
//   (J) connect() after stop() does nothing;
//   (K) main_dgb stops its coin driver before it drops it;
//   (L) a dial that completes after the driver was moved to another target
//       is closed unused, and the driver keeps the new target's connection.
// (D), (I) and (L) count SYN-SENT sockets in /proc/net/tcp: Linux only. Every
// stop() runs on the driver's io_context thread (on_io), as in the node.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <chrono>
#include <cstdio>
#include <fstream>
#include <future>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <impl/dgb/config_coin.hpp>
#include <impl/dgb/coin/node_interface.hpp>
#include <impl/dgb/coin/p2p_node.hpp>

namespace {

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

/// What NodeP2P<Config> needs of its config: coin()->m_p2p.
class TestConfig {
public:
    struct CoinPart {
        dgb::config::P2PData m_p2p;
        dgb::config::RPCData m_rpc;
    };
    CoinPart* coin() { return &m_coin; }
    const CoinPart* coin() const { return &m_coin; }

private:
    CoinPart m_coin;
};
using Driver = dgb::coin::p2p::NodeP2P<TestConfig>;

// A 127.0.0.1 listener that never accepts, its accept queue already full: the
// kernel drops every further SYN, so a connect to it stays in SYN-SENT (as a
// connect to a host that never answers does).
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

// One connection accepted on `lis` before `limit`, polled (never blocking).
bool accept_within(tcp::acceptor& lis, tcp::socket& s, std::chrono::milliseconds limit)
{
    boost::system::error_code ec;
    lis.non_blocking(true, ec);
    const auto end = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < end) {
        lis.accept(s, ec);
        if (!ec)
            return true;
        std::this_thread::sleep_for(20ms);
    }
    return false;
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

std::shared_ptr<Driver> make_driver(boost::asio::io_context& ioc, TestConfig& cfg, dgb::interfaces::Node& coin)
{
    auto d = std::make_shared<Driver>(&ioc, &coin, &cfg, "DGB");
    d->set_lifetime(d);
    d->set_reconnect_interval(1);
    return d;
}

} // namespace

// (D) Reconnect ticks while a connect is pending: one connect at most.
TEST(DgbCoinDialInFlight, TicksTowardsAnUnansweringAddressLeaveOneConnectPending)
{
    if (!have_proc_net_tcp()) GTEST_SKIP() << "no /proc/net/tcp";
    QuietLog quiet;
    Blackhole bh;
    boost::asio::io_context ioc;
    TestConfig cfg;
    dgb::interfaces::Node coin;
    auto node = make_driver(ioc, cfg, coin);
    {
        IoRunner run(ioc);
        on_io(ioc, [&] { node->connect(NetService("127.0.0.1", bh.port)); });
        std::this_thread::sleep_for(5500ms);   // 5 ticks
        EXPECT_EQ(syn_sent_to(bh.port), 1) << "one connect pending after 5 reconnect ticks";
        on_io(ioc, [&] { node->stop(); });
    }
    node.reset();
}

// (E) A driver stopped while its connect is pending: the connection that
// completes late is closed, and no version is sent on it.
TEST(DgbCoinDialInFlight, AStoppedDriverClosesALateConnectionUnused)
{
    QuietLog quiet;
    boost::asio::io_context ioc;
    boost::asio::io_context pio;
    tcp::acceptor lis(pio, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
    const uint16_t port = lis.local_endpoint().port();
    TestConfig cfg;
    dgb::interfaces::Node coin;
    auto node = make_driver(ioc, cfg, coin);
    size_t got = 0;
    bool eof = false, reached = false;
    {
        IoRunner run(ioc);
        on_io(ioc, [&] {
            node->connect(NetService("127.0.0.1", port));
            node->stop();   // before the connect completes
        });
        tcp::socket peer(pio);
        reached = accept_within(lis, peer, 3000ms);
        if (reached)
            got = read_until(peer, 3000ms, eof);
    }
    ASSERT_TRUE(reached) << "the pending connect did not complete";
    EXPECT_EQ(got, 0u) << "no version on a stopped driver's connection";
    EXPECT_TRUE(eof) << "the late connection is closed";
    EXPECT_TRUE(node->stopped());
    node.reset();
}

// (G) A dial that ends is no longer in flight. A refused dial: once the port
// listens, the next tick connects. A connection the peer closes: the next
// tick dials again.
TEST(DgbCoinDialInFlight, ADialThatEndsLetsTheNextTickDial)
{
    QuietLog quiet;
    // Refused, then the address listens.
    {
        boost::asio::io_context ioc;
        uint16_t port = 0;
        {
            tcp::acceptor probe(ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
            port = probe.local_endpoint().port();
        }   // closed: a dial there is refused
        TestConfig cfg;
        dgb::interfaces::Node coin;
        auto node = make_driver(ioc, cfg, coin);
        bool reached = false;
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
                on_io(ioc, [&] { node->stop(); });
                GTEST_SKIP() << "the port was taken meanwhile";
            }
            lis.listen(4, ec);
            tcp::socket s(pio);
            reached = accept_within(lis, s, 3500ms);
            on_io(ioc, [&] { node->stop(); });
        }
        EXPECT_TRUE(reached) << "after a refused dial the next tick dials again";
        node.reset();
    }
    // Connected, then the peer closes.
    {
        boost::asio::io_context ioc;
        boost::asio::io_context pio;
        tcp::acceptor lis(pio, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
        const uint16_t port = lis.local_endpoint().port();
        TestConfig cfg;
        dgb::interfaces::Node coin;
        auto node = make_driver(ioc, cfg, coin);
        bool first = false, second = false;
        {
            IoRunner run(ioc);
            on_io(ioc, [&] { node->connect(NetService("127.0.0.1", port)); });
            {
                tcp::socket s(pio);
                first = accept_within(lis, s, 3000ms);
            }   // the peer closes the first connection
            tcp::socket again(pio);
            second = first && accept_within(lis, again, 3500ms);
            on_io(ioc, [&] { node->stop(); });
        }
        ASSERT_TRUE(first) << "the first dial did not connect";
        EXPECT_TRUE(second) << "after a connection the peer closed the next tick dials again";
        node.reset();
    }
}

// (I) A dial older than DIAL_IN_FLIGHT_MAX (180 s) no longer holds the tick:
// with the driver's clock moved past it, the next tick dials again while the
// first connect is still pending.
TEST(DgbCoinDialInFlight, ADialOlderThanTheMaxNoLongerHoldsTheTick)
{
    if (!have_proc_net_tcp()) GTEST_SKIP() << "no /proc/net/tcp";
    QuietLog quiet;
    Blackhole bh;
    boost::asio::io_context ioc;
    TestConfig cfg;
    dgb::interfaces::Node coin;
    auto node = make_driver(ioc, cfg, coin);
    std::mutex mu;
    auto offset = std::chrono::seconds(0);
    node->set_clock([&] {
        std::lock_guard<std::mutex> l(mu);
        return std::chrono::steady_clock::now() + offset;
    });
    {
        IoRunner run(ioc);
        on_io(ioc, [&] { node->connect(NetService("127.0.0.1", bh.port)); });
        std::this_thread::sleep_for(2500ms);
        EXPECT_EQ(syn_sent_to(bh.port), 1) << "a dial in flight held the ticks";
        on_io(ioc, [&] { EXPECT_TRUE(node->dial_in_flight()); });
        {
            std::lock_guard<std::mutex> l(mu);
            offset = std::chrono::seconds(181);
        }
        on_io(ioc, [&] { EXPECT_FALSE(node->dial_in_flight()) << "a dial older than 180 s is still in flight"; });
        std::this_thread::sleep_for(1500ms);   // a tick
        EXPECT_GE(syn_sent_to(bh.port), 2) << "a dial past the maximum still held the tick";
        on_io(ioc, [&] { node->stop(); });
    }
    node.reset();
}

// (J) After stop(), connect() starts no dial.
TEST(DgbCoinDialInFlight, ConnectAfterStopDoesNothing)
{
    QuietLog quiet;
    boost::asio::io_context ioc;
    boost::asio::io_context pio;
    tcp::acceptor lis(pio, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
    const uint16_t port = lis.local_endpoint().port();
    TestConfig cfg;
    dgb::interfaces::Node coin;
    auto node = make_driver(ioc, cfg, coin);
    bool reached = false;
    {
        IoRunner run(ioc);
        on_io(ioc, [&] {
            node->stop();
            node->connect(NetService("127.0.0.1", port));
            EXPECT_FALSE(node->dial_in_flight());
        });
        tcp::socket s(pio);
        reached = accept_within(lis, s, 2500ms);   // two ticks' worth
    }
    EXPECT_FALSE(reached) << "a stopped driver dialed";
    EXPECT_TRUE(node->stopped());
    node.reset();
}

// (K) main_dgb, the driver's owner, stops it before it drops it (the
// teardown after the run loop).
TEST(DgbCoinDialInFlight, MainDgbStopsItsCoinDriverBeforeDroppingIt)
{
    std::ifstream f(DGB_MAIN_SRC);
    ASSERT_TRUE(f.good()) << DGB_MAIN_SRC;
    std::stringstream ss;
    ss << f.rdbuf();
    const std::string s = ss.str();
    const auto run = s.find("    ioc.run();");
    ASSERT_NE(run, std::string::npos);
    const auto stop = s.find("if (coin_p2p) coin_p2p->stop();", run);
    ASSERT_NE(stop, std::string::npos) << "the coin driver is dropped without stop()";
    EXPECT_LT(stop, s.find("stratum_server.reset();", run));
}

// (L) The owner moves the driver to another target while the first dial is
// pending (the standalone failover dials the next coin peer): when the first
// dial completes late it is closed unused, nothing is sent on it, and it does
// not replace the new target's connection (the connection generation stays).
TEST(DgbCoinDialInFlight, ALateCompletionFromAPreviousTargetIsClosedUnused)
{
    if (!have_proc_net_tcp()) GTEST_SKIP() << "no /proc/net/tcp";
    QuietLog quiet;
    Blackhole bh;   // the previous target: its connect stays pending
    boost::asio::io_context ioc;
    boost::asio::io_context pio;
    tcp::acceptor next(pio, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
    const uint16_t next_port = next.local_endpoint().port();
    TestConfig cfg;
    dgb::interfaces::Node coin;
    auto node = make_driver(ioc, cfg, coin);
    size_t got_prev = 0, got_next = 0;
    bool eof_prev = false, eof_next = false;
    bool reached_prev = false, reached_next = false;
    uint64_t gen_before = 0, gen_after = 0;
    {
        IoRunner run(ioc);
        on_io(ioc, [&] { node->connect(NetService("127.0.0.1", bh.port)); });
        std::this_thread::sleep_for(300ms);
        ASSERT_EQ(syn_sent_to(bh.port), 1) << "the previous target is dialing";
        on_io(ioc, [&] { node->connect(NetService("127.0.0.1", next_port)); });   // moved on

        tcp::socket nx(pio);
        reached_next = accept_within(next, nx, 3000ms);
        if (reached_next)
            got_next = read_until(nx, 1000ms, eof_next);
        on_io(ioc, [&] { gen_before = node->connection_generation(); });

        // Free the previous target's accept queue: its SYN is retried and completes.
        boost::system::error_code ec;
        bh.acc.non_blocking(true, ec);
        tcp::socket filler_peer(bh.io);
        bh.acc.accept(filler_peer, ec);
        const auto end = std::chrono::steady_clock::now() + 10s;
        tcp::socket late(bh.io);
        while (!reached_prev && std::chrono::steady_clock::now() < end) {
            bh.acc.accept(late, ec);
            if (!ec) reached_prev = true;
            else std::this_thread::sleep_for(50ms);
        }
        if (reached_prev)
            got_prev = read_until(late, 2000ms, eof_prev);
        on_io(ioc, [&] { gen_after = node->connection_generation(); });
        on_io(ioc, [&] { node->stop(); });
    }
    ASSERT_TRUE(reached_next) << "the new target was not dialed";
    ASSERT_TRUE(reached_prev) << "the previous target's pending connect did not complete";
    EXPECT_GT(got_next, 0u) << "the new target got no version";
    EXPECT_EQ(got_prev, 0u) << "a version on the previous target's late connection: the driver adopted it";
    EXPECT_TRUE(eof_prev) << "the previous target's late connection is closed";
    EXPECT_EQ(gen_after, gen_before) << "the late connection replaced the driver's connection";
    node.reset();
}
