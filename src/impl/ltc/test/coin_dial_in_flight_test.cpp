// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// coin_dial_in_flight_test.cpp -- the coin-daemon P2P driver
// (ltc::coin::p2p::NodeP2P: LTC, DOGE, and the merged CoinBroadcaster's slots
// on LTC, BTC and DGB) has one dial in flight, and a driver its owner drops
// never dials again (rides share_test). Ported from bip110 (#2417,
// bip110_dial_lifetime_realnode_kat D-G).
//
// Field (2026-11-30): bip110.voidbind ran out of file descriptors, 966
// sockets in SYN-SENT. The reconnect tick (30 s) dialed whenever no peer was
// up, with no check for a dial still pending; a connect to a host that never
// answers stays in SYN-SENT for ~127 s, and each pending connect pins its
// driver (core::Client's strong ref), so a driver its owner had dropped kept
// redialing. sg-ltc held 33 such sockets the same day.
//
// Pinned, on the REAL NodeP2P over 127.0.0.1 (a 1 s tick):
//   (D) 5 ticks towards an address that never answers: one connect pending;
//   (E) a driver stopped while its connect is pending closes the connection
//       when it completes, and sends nothing on it;
//   (F) the merged CoinBroadcaster stops a slot it drops while it dials: its
//       late connection is closed unused;
//   (G) a dial that ends (refused, or connected and then closed by the peer)
//       is no longer in flight: the next tick dials again;
//   (H) ltc::coin::Node::start_p2p stops the driver it replaces: its late
//       connection is closed unused;
//   (I) a dial whose completion never reports stops holding the next tick
//       after DIAL_IN_FLIGHT_MAX (shortened here);
//   (J) connect() on a stopped driver dials nothing;
//   (K) the merged CoinBroadcaster reports its slots as connected and its
//       local daemon and connect-only peers as pinned (peers_in_use()).
// (D) and (F) count SYN-SENT sockets in /proc/net/tcp: Linux only. Every
// stop() here runs on the driver's io_context thread (on_io), as in the
// nodes: the broadcaster is stopped on that thread or after its loop.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <future>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

// config_coin.hpp first: coin_broadcaster.hpp names ltc::config without
// including it (its mains include it earlier).
#include <impl/ltc/config_coin.hpp>
#include <impl/ltc/coin/node_interface.hpp>
#include <impl/ltc/coin/p2p_node.hpp>
#include <impl/ltc/coin/node.hpp>
#include <c2pool/merged/coin_broadcaster.hpp>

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
        ltc::config::P2PData m_p2p;
        ltc::config::RPCData m_rpc;
    };
    CoinPart* coin() { return &m_coin; }
    const CoinPart* coin() const { return &m_coin; }

private:
    CoinPart m_coin;
};
using Driver = ltc::coin::p2p::NodeP2P<TestConfig>;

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

// Accept one connection on `lis` within `limit` (non-blocking polls): a
// driver that never dials makes the test fail, not hang.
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

std::shared_ptr<Driver> make_driver(boost::asio::io_context& ioc, TestConfig& cfg, ltc::interfaces::Node& coin)
{
    auto d = std::make_shared<Driver>(&ioc, &coin, &cfg, "LTC");
    d->set_lifetime(d);
    d->set_reconnect_interval(1);
    return d;
}

} // namespace

// (D) Reconnect ticks while a connect is pending: one connect at most.
TEST(LtcCoinDialInFlight, TicksTowardsAnUnansweringAddressLeaveOneConnectPending)
{
    if (!have_proc_net_tcp()) GTEST_SKIP() << "no /proc/net/tcp";
    QuietLog quiet;
    Blackhole bh;
    boost::asio::io_context ioc;
    TestConfig cfg;
    ltc::interfaces::Node coin;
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
TEST(LtcCoinDialInFlight, AStoppedDriverClosesALateConnectionUnused)
{
    QuietLog quiet;
    boost::asio::io_context ioc;
    tcp::acceptor lis(ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
    const uint16_t port = lis.local_endpoint().port();
    TestConfig cfg;
    ltc::interfaces::Node coin;
    auto node = make_driver(ioc, cfg, coin);
    size_t got = 0;
    bool eof = false;
    {
        IoRunner run(ioc);
        on_io(ioc, [&] {
            node->connect(NetService("127.0.0.1", port));
            node->stop();   // before the connect completes
        });
        boost::asio::io_context pio;
        tcp::socket peer(pio);
        ASSERT_TRUE(accept_within(lis, peer, 5000ms)) << "the pending connect never completed";
        got = read_until(peer, 3000ms, eof);
    }
    EXPECT_EQ(got, 0u) << "no version on a stopped driver's connection";
    EXPECT_TRUE(eof) << "the late connection is closed";
    EXPECT_TRUE(node->stopped());
    node.reset();
}

// (F) The merged CoinBroadcaster stops a slot it drops (stop() clears every
// slot) while the slot's connect is pending. The pending connect keeps the
// slot alive; when it completes late, the stopped driver closes it and sends
// nothing (an unstopped one would adopt it and send its version).
TEST(LtcCoinDialInFlight, TheBroadcasterStopsASlotItDropsWhileItDials)
{
    if (!have_proc_net_tcp()) GTEST_SKIP() << "no /proc/net/tcp";
    QuietLog quiet;
    Blackhole bh;
    const auto dir = std::filesystem::temp_directory_path()
                   / ("c2pool-ltc-coindial-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    boost::asio::io_context ioc;
    c2pool::merged::PeerManagerConfig pm;
    pm.disable_discovery = true;   // the one local daemon, no seeds
    int configured = 0;
    size_t got = 0;
    bool eof = false, reached = false;
    // Declared before the io thread: on a failing ASSERT the IoRunner stops
    // the ioc first, then the broadcaster goes on this thread with nothing
    // running.
    std::unique_ptr<c2pool::merged::CoinBroadcaster> bc;
    {
        IoRunner run(ioc);
        bc = std::make_unique<c2pool::merged::CoinBroadcaster>(
            ioc, "LTC", std::vector<std::byte>(8, std::byte{0}), NetService("127.0.0.1", bh.port),
            dir.string(), pm);
        bc->set_slot_configurator([&](ltc::coin::p2p::NodeP2P<c2pool::merged::BroadcasterConfig>& n) {
            n.set_reconnect_interval(1);
            ++configured;
        });
        on_io(ioc, [&] { bc->start(); });
        std::this_thread::sleep_for(300ms);
        ASSERT_EQ(configured, 1);
        ASSERT_EQ(syn_sent_to(bh.port), 1) << "the slot is dialing";
        on_io(ioc, [&] { bc->stop(); });   // drops the slot mid-dial

        // Free the accept queue: the slot's SYN is retried and completes.
        boost::system::error_code ec;
        bh.acc.non_blocking(true, ec);
        tcp::socket filler_peer(bh.io);
        bh.acc.accept(filler_peer, ec);    // the filler's queued connection
        const auto end = std::chrono::steady_clock::now() + 10s;
        tcp::socket late(bh.io);
        while (!reached && std::chrono::steady_clock::now() < end) {
            bh.acc.accept(late, ec);
            if (!ec) reached = true;
            else std::this_thread::sleep_for(50ms);
        }
        if (reached)
            got = read_until(late, 2000ms, eof);
        on_io(ioc, [&] { bc.reset(); });
    }
    std::error_code fec;
    std::filesystem::remove_all(dir, fec);
    ASSERT_TRUE(reached) << "the dropped slot's pending connect completed";
    EXPECT_EQ(got, 0u) << "the dropped slot sent nothing: its driver was stopped";
    EXPECT_TRUE(eof) << "and closed the late connection";
}

// (G) A dial that ends is no longer in flight. A refused dial: once the port
// listens, the next tick connects. A connection the peer closes: the next
// tick dials again.
TEST(LtcCoinDialInFlight, ADialThatEndsLetsTheNextTickDial)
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
        ltc::interfaces::Node coin;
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
            lis.non_blocking(true, ec);
            const auto end = std::chrono::steady_clock::now() + 3500ms;
            while (!reached && std::chrono::steady_clock::now() < end) {
                tcp::socket s(pio);
                lis.accept(s, ec);
                if (!ec) reached = true;
                else std::this_thread::sleep_for(50ms);
            }
            on_io(ioc, [&] { node->stop(); });
        }
        EXPECT_TRUE(reached) << "after a refused dial the next tick dials again";
        node.reset();
    }
    // Connected, then the peer closes.
    {
        boost::asio::io_context ioc;
        tcp::acceptor lis(ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
        const uint16_t port = lis.local_endpoint().port();
        TestConfig cfg;
        ltc::interfaces::Node coin;
        auto node = make_driver(ioc, cfg, coin);
        bool second = false;
        {
            IoRunner run(ioc);
            on_io(ioc, [&] { node->connect(NetService("127.0.0.1", port)); });
            boost::asio::io_context pio;
            boost::system::error_code ec;
            {
                tcp::socket first(pio);
                ASSERT_TRUE(accept_within(lis, first, 5000ms)) << "the first dial never arrived";
            }   // the peer closes the first connection
            lis.non_blocking(true, ec);
            const auto end = std::chrono::steady_clock::now() + 3500ms;
            while (!second && std::chrono::steady_clock::now() < end) {
                tcp::socket again(pio);
                lis.accept(again, ec);
                if (!ec) second = true;
                else std::this_thread::sleep_for(50ms);
            }
            on_io(ioc, [&] { node->stop(); });
        }
        EXPECT_TRUE(second) << "after a connection the peer closed the next tick dials again";
        node.reset();
    }
}

// (H) ltc::coin::Node::start_p2p replaces its driver while the old one's
// connect is pending: the old driver is stopped, so the connection that
// completes late is closed unused.
TEST(LtcCoinDialInFlight, TheCoinNodeStopsTheDriverItReplaces)
{
    if (!have_proc_net_tcp()) GTEST_SKIP() << "no /proc/net/tcp";
    QuietLog quiet;
    Blackhole bh;
    boost::asio::io_context ioc;
    uint16_t refused = 0;
    {
        tcp::acceptor probe(ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
        refused = probe.local_endpoint().port();
    }
    TestConfig cfg;
    auto node = std::make_unique<ltc::coin::Node<TestConfig>>(&ioc, &cfg);
    size_t got = 0;
    bool eof = false, reached = false;
    {
        IoRunner run(ioc);
        on_io(ioc, [&] { node->start_p2p(NetService("127.0.0.1", bh.port)); });
        std::this_thread::sleep_for(300ms);
        ASSERT_EQ(syn_sent_to(bh.port), 1) << "the first driver is dialing";
        on_io(ioc, [&] { node->start_p2p(NetService("127.0.0.1", refused)); });   // replaces it

        boost::system::error_code ec;
        bh.acc.non_blocking(true, ec);
        tcp::socket filler_peer(bh.io);
        bh.acc.accept(filler_peer, ec);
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
    ASSERT_TRUE(reached) << "the replaced driver's pending connect completed";
    EXPECT_EQ(got, 0u) << "the replaced driver sent nothing: it was stopped";
    EXPECT_TRUE(eof);
}

// (I) A dial that never completes (a connect stuck in SYN-SENT) holds the
// tick only for DIAL_IN_FLIGHT_MAX (2 s here, 180 s in the nodes): then the
// tick dials again.
TEST(LtcCoinDialInFlight, AStuckDialStopsHoldingTheTickAfterTheExpiry)
{
    if (!have_proc_net_tcp()) GTEST_SKIP() << "no /proc/net/tcp";
    QuietLog quiet;
    Blackhole bh;
    boost::asio::io_context ioc;
    TestConfig cfg;
    ltc::interfaces::Node coin;
    auto node = make_driver(ioc, cfg, coin);
    node->set_dial_in_flight_max(std::chrono::seconds(2));
    {
        IoRunner run(ioc);
        on_io(ioc, [&] { node->connect(NetService("127.0.0.1", bh.port)); });
        std::this_thread::sleep_for(1500ms);
        EXPECT_EQ(syn_sent_to(bh.port), 1) << "held while the dial is younger than the expiry";
        std::this_thread::sleep_for(3000ms);
        const int n = syn_sent_to(bh.port);
        EXPECT_GE(n, 2) << "dialed again after the expiry";
        EXPECT_LE(n, 3) << "once per expiry, not once per tick";
        on_io(ioc, [&] { node->stop(); });
    }
    node.reset();
}

// (J) connect() on a stopped driver: no dial.
TEST(LtcCoinDialInFlight, ConnectAfterStopDialsNothing)
{
    QuietLog quiet;
    boost::asio::io_context ioc;
    tcp::acceptor lis(ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
    const uint16_t port = lis.local_endpoint().port();
    TestConfig cfg;
    ltc::interfaces::Node coin;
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
    EXPECT_FALSE(reached) << "a stopped driver does not dial";
    EXPECT_TRUE(node->stopped());
    node.reset();
}

// (K) The merged CoinBroadcaster's /api/coin_peers in-use sets
// (peers_in_use()): "connected" is every slot, "pinned" the local daemon and
// every connect-only peer, connected or not. The lanes report these; the
// feed filter (core::coin_peer_seeds_for_remote_viewer) leaves them out for
// a viewer that is not direct local. The two targets never answer, so the
// slots stay dialing and nothing is sent.
TEST(MergedCoinBroadcasterPeersInUse, SlotsAreConnectedAndTheDaemonAndConnectOnlyArePinned)
{
    QuietLog quiet;
    Blackhole daemon, named;
    const auto dir = std::filesystem::temp_directory_path()
                   / ("c2pool-ltc-inuse-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    boost::asio::io_context ioc;
    c2pool::merged::PeerManagerConfig pm;
    pm.disable_discovery = true;
    pm.connect_only = {NetService("127.0.0.1", named.port)};
    const std::string daemon_key = "127.0.0.1:" + std::to_string(daemon.port);
    const std::string named_key = "127.0.0.1:" + std::to_string(named.port);
    const nlohmann::json both = nlohmann::json::array({daemon_key, named_key});
    nlohmann::json before, running, stopped;
    std::unique_ptr<c2pool::merged::CoinBroadcaster> bc;
    {
        IoRunner run(ioc);
        bc = std::make_unique<c2pool::merged::CoinBroadcaster>(
            ioc, "LTC", std::vector<std::byte>(8, std::byte{0}), NetService("127.0.0.1", daemon.port),
            dir.string(), pm);
        on_io(ioc, [&] {
            before = bc->peers_in_use();
            bc->start();
            running = bc->peers_in_use();
        });
        on_io(ioc, [&] {
            bc->stop();
            stopped = bc->peers_in_use();
        });
        on_io(ioc, [&] { bc.reset(); });
    }
    std::error_code fec;
    std::filesystem::remove_all(dir, fec);

    EXPECT_EQ(before["connected"], nlohmann::json::array()) << before.dump();
    EXPECT_EQ(before["pinned"], both) << "pinned before any dial: " << before.dump();

    std::vector<std::string> connected;
    for (const auto& k : running["connected"])
        connected.push_back(k.get<std::string>());
    std::sort(connected.begin(), connected.end());
    std::vector<std::string> want{daemon_key, named_key};
    std::sort(want.begin(), want.end());
    EXPECT_EQ(connected, want) << running.dump();
    EXPECT_EQ(running["pinned"], both) << running.dump();

    EXPECT_EQ(stopped["connected"], nlohmann::json::array()) << "stop() clears every slot";
    EXPECT_EQ(stopped["pinned"], both) << "pinned, connected or not";
}
