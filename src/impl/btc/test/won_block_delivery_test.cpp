// SPDX-License-Identifier: AGPL-3.0-or-later
//
// A won block at the stop, over a real connection: the pooled coin driver
// (NodeP2P through NodeP2PPoolPeer) relays a block to a scripted peer on
// loopback, and the stop's drain (drain_won_block_posts) waits for the peer's
// answer to the ping after it (core/coin/won_block_drain.hpp).
//
//   1. A peer that lacks a transaction asks getblocktxn; the drain ends only
//      after the peer got the answer and answered the new ping after it. The
//      same for a getdata of the full block.
//   2. A peer that never answers that ping (a keepalive pong with another
//      nonce does not count) ends the drain at the limit, with a line that
//      names the block and the peer.
//   3. A peer that disconnects: an ERROR "not delivered" names the block.
//   4. A peer without compact blocks gets the full block and the ping.
//   5. Each relay of a block opens one answer to getblocktxn and one to
//      getdata (relayed_block_answers.hpp).

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <functional>
#include <future>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>
#include <boost/log/expressions.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/make_shared.hpp>
#include <boost/shared_ptr.hpp>

#include <btclibs/util/strencodings.h>
#include <core/socket.hpp>   // core::Packet (the wire framing)
#include <impl/btc/coin/coin_peer_pool_p2p.hpp>
#include <impl/btc/coin/p2p_node.hpp>
#include <impl/bitcoin_family/test/relayed_block_answers.hpp>
#include <core/coin/won_block_drain.hpp>

#include "btc_regtest_cmpct_fixtures.hpp"

using namespace btc::coin;
using namespace core::coin;
using namespace std::chrono_literals;

namespace {

using Clock = std::chrono::steady_clock;

/// What NodeP2P reads from its config: the network magic.
struct DeliveryP2PConfig {
    struct P2P {
        std::vector<std::byte> prefix{std::byte{0xfa}, std::byte{0xbf}, std::byte{0xb5},
                                      std::byte{0xda}};
        NetService address;
    };
    struct Coin {
        P2P m_p2p;
    };
    Coin m_coin;
    Coin* coin() { return &m_coin; }
};

class LogCapture {
public:
    LogCapture()
    {
        auto backend = boost::make_shared<boost::log::sinks::text_ostream_backend>();
        backend->add_stream(m_os);
        backend->auto_flush(true);
        m_sink = boost::make_shared<Sink>(backend);
        m_sink->set_formatter(boost::log::expressions::stream << boost::log::expressions::smessage);
        boost::log::core::get()->add_sink(m_sink);
    }
    ~LogCapture() { boost::log::core::get()->remove_sink(m_sink); }
    bool has(const std::string& needle)
    {
        auto backend = m_sink->locked_backend();
        return m_os->str().find(needle) != std::string::npos;
    }

private:
    using Sink = boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>;
    boost::shared_ptr<std::ostringstream> m_os = boost::make_shared<std::ostringstream>();
    boost::shared_ptr<Sink> m_sink;
};

/// A coin peer on loopback that follows a script on a thread of its own.
/// Plain blocking sockets with a poll timeout on every read, so a script
/// never hangs the test.
class ScriptedPeer {
public:
    struct Msg {
        bool ok{false};
        std::string command;
        std::vector<unsigned char> payload;
    };

    explicit ScriptedPeer(std::vector<std::byte> magic) : m_magic(std::move(magic))
    {
        m_listen = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;
        if (::bind(m_listen, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 || ::listen(m_listen, 1) != 0)
            throw std::runtime_error("scripted peer: listen failed");
        socklen_t len = sizeof a;
        ::getsockname(m_listen, reinterpret_cast<sockaddr*>(&a), &len);
        m_port = ntohs(a.sin_port);
    }

    ~ScriptedPeer()
    {
        if (m_thread.joinable())
            m_thread.join();
        if (m_fd >= 0)
            ::close(m_fd);
        ::close(m_listen);
    }

    uint16_t port() const { return m_port; }

    void run(std::function<void(ScriptedPeer&)> script)
    {
        m_thread = std::thread([this, script = std::move(script)]() {
            pollfd p{m_listen, POLLIN, 0};
            if (::poll(&p, 1, 10000) <= 0)
                return;
            m_fd = ::accept(m_listen, nullptr, nullptr);
            if (m_fd < 0)
                return;
            script(*this);
            done = true;
        });
    }

    void send(std::unique_ptr<RawMessage> msg)
    {
        auto ps = core::Packet::from_message(m_magic, msg);
        const auto* p = reinterpret_cast<const unsigned char*>(ps.data());
        size_t left = ps.size();
        while (left > 0) {
            const ssize_t w = ::send(m_fd, p, left, MSG_NOSIGNAL);
            if (w <= 0)
                return;
            p += w;
            left -= static_cast<size_t>(w);
        }
    }

    Msg recv(int timeout_ms = 10000)
    {
        Msg m;
        unsigned char hdr[24];
        if (!read_exact(hdr, sizeof hdr, timeout_ms))
            return m;
        m.command.assign(reinterpret_cast<const char*>(hdr + 4), 12);
        m.command.resize(std::strlen(m.command.c_str()));
        uint32_t len = 0;
        std::memcpy(&len, hdr + 16, 4);
        m.payload.resize(len);
        if (len > 0 && !read_exact(m.payload.data(), len, timeout_ms))
            return m;
        m.ok = true;
        return m;
    }

    /// Reads until a message with `command` (other messages are skipped).
    Msg recv_until(const std::string& command)
    {
        for (;;) {
            Msg m = recv();
            if (!m.ok || m.command == command)
                return m;
        }
    }

    /// Reads until the connection ends.
    void until_closed()
    {
        while (recv().ok) {
        }
    }

    void close()
    {
        ::close(m_fd);
        m_fd = -1;
    }

    static uint64_t nonce_of(const Msg& m)
    {
        uint64_t n = 0;
        if (m.payload.size() >= 8)
            std::memcpy(&n, m.payload.data(), 8);
        return n;
    }

    /// version, then (when `cmpct`) sendcmpct v2, then verack.
    void handshake(bool cmpct)
    {
        recv_until("version");
        const NetService from("127.0.0.1", 18444);
        send(p2p::message_version::make_raw(70015, 9, 0, addr_t{9, from}, addr_t{9, from}, 7, "/scripted/", 0));
        if (cmpct)
            send(p2p::message_sendcmpct::make_raw(false, 2));
        send(p2p::message_verack::make_raw());
    }

    std::atomic<bool> done{false};

private:
    bool read_exact(unsigned char* p, size_t n, int timeout_ms)
    {
        while (n > 0) {
            pollfd pf{m_fd, POLLIN, 0};
            if (::poll(&pf, 1, timeout_ms) <= 0)
                return false;
            const ssize_t r = ::recv(m_fd, p, n, 0);
            if (r <= 0)
                return false;
            p += r;
            n -= static_cast<size_t>(r);
        }
        return true;
    }

    std::vector<std::byte> m_magic;
    int m_listen{-1};
    int m_fd{-1};
    uint16_t m_port{0};
    std::thread m_thread;
};

std::vector<unsigned char> fixture_block() { return ParseHex(btc_regtest_cmpct_fixture::kBlockHex); }

uint256 fixture_hash()
{
    uint256 h;
    h.SetHex(btc_regtest_cmpct_fixture::kBlockHash);
    return h;
}

/// The driver connected to `sp` with its handshake done (the test thread
/// runs ioc, as main's run loop does).
bool connect_and_handshake(boost::asio::io_context& ioc, NodeP2PPoolPeer<DeliveryP2PConfig>& peer)
{
    const auto until = Clock::now() + 10s;
    while (!peer.handshaked() && Clock::now() < until)
        ioc.run_for(10ms);
    return peer.handshaked();
}

long long ms_since(Clock::time_point t0) { return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count(); }

/// Leg 1: the peer asks for the block's parts (getblocktxn or getdata)
/// before it answers the ping, and needs 300 ms before it reads our answer.
void a_request_is_answered_before_the_drain_ends(bool ask_getdata)
{
    boost::asio::io_context ioc;
    DeliveryP2PConfig cfg;
    ScriptedPeer sp(cfg.m_coin.m_p2p.prefix);
    std::atomic<bool> got_answer{false};
    std::atomic<long long> second_pong_at{-1};
    const auto t0 = Clock::now();
    sp.run([&](ScriptedPeer& s) {
        s.handshake(/*cmpct=*/true);
        if (!s.recv_until("cmpctblock").ok)
            return;
        const auto ping1 = s.recv_until("ping");
        if (!ping1.ok)
            return;
        if (ask_getdata) {
            s.send(p2p::message_getdata::make_raw(
                std::vector<p2p::inventory_type>{p2p::inventory_type(p2p::inventory_type::witness_block, fixture_hash())}));
        } else {
            BlockTransactionsRequest req;
            req.blockhash = fixture_hash();
            req.indexes = {1, 3};
            s.send(p2p::message_getblocktxn::make_raw(req));
        }
        s.send(p2p::message_pong::make_raw(ScriptedPeer::nonce_of(ping1)));
        std::this_thread::sleep_for(300ms);   // the peer is busy
        if (!s.recv_until(ask_getdata ? "block" : "blocktxn").ok)
            return;
        got_answer = true;
        const auto ping2 = s.recv_until("ping");
        if (!ping2.ok)
            return;
        second_pong_at = ms_since(t0);
        s.send(p2p::message_pong::make_raw(ScriptedPeer::nonce_of(ping2)));
        s.until_closed();
    });

    long long drain_end = -1;
    bool drained = false;
    {
        NodeP2PPoolPeer<DeliveryP2PConfig> peer(&ioc, &cfg, NetService("127.0.0.1", sp.port()), PoolPeerHooks{});
        ASSERT_TRUE(connect_and_handshake(ioc, peer));
        ASSERT_TRUE(peer.relay_block(fixture_block()));
        EXPECT_TRUE(peer.won_block_waiting());
        ioc.stop();   // the run loop ended

        WonBlockPosts posts;
        drained = drain_won_block_posts(ioc, posts, [&]() { return !peer.won_block_waiting(); }, 5s);
        drain_end = ms_since(t0);
        EXPECT_EQ(peer.driver().won_block_state(), WonBlockDelivery::State::Delivered);
    }
    ioc.restart();
    ioc.run_for(200ms);

    EXPECT_TRUE(drained);
    EXPECT_TRUE(got_answer);
    ASSERT_GE(second_pong_at.load(), 0) << "the peer never saw the ping after our answer";
    EXPECT_GE(drain_end, second_pong_at.load()) << "the drain ended before the peer answered the ping after our answer";
}

} // namespace

TEST(WonBlockDelivery, AGetblocktxnIsAnsweredBeforeTheDrainEnds)
{
    a_request_is_answered_before_the_drain_ends(/*ask_getdata=*/false);
}

TEST(WonBlockDelivery, AGetdataForTheBlockIsAnsweredBeforeTheDrainEnds)
{
    a_request_is_answered_before_the_drain_ends(/*ask_getdata=*/true);
}

TEST(WonBlockDelivery, APeerThatNeverAnswersEndsTheDrainAtTheLimit)
{
    boost::asio::io_context ioc;
    DeliveryP2PConfig cfg;
    ScriptedPeer sp(cfg.m_coin.m_p2p.prefix);
    sp.run([&](ScriptedPeer& s) {
        s.handshake(/*cmpct=*/true);
        const auto ping = s.recv_until("ping");
        if (!ping.ok)
            return;
        // A pong, but to another ping (a keepalive): it does not count.
        s.send(p2p::message_pong::make_raw(ScriptedPeer::nonce_of(ping) + 1));
        s.until_closed();
    });

    {
        NodeP2PPoolPeer<DeliveryP2PConfig> peer(&ioc, &cfg, NetService("127.0.0.1", sp.port()), PoolPeerHooks{});
        ASSERT_TRUE(connect_and_handshake(ioc, peer));
        ASSERT_TRUE(peer.relay_block(fixture_block()));
        ioc.stop();

        WonBlockPosts posts;
        const auto t0 = Clock::now();
        EXPECT_FALSE(drain_won_block_posts(ioc, posts, [&]() { return !peer.won_block_waiting(); }, 400ms));
        EXPECT_GE(Clock::now() - t0, 400ms);
        EXPECT_TRUE(peer.won_block_waiting());
        const std::string line = peer.won_block_wait_text();
        EXPECT_NE(line.find(btc_regtest_cmpct_fixture::kBlockHash), std::string::npos) << line;
        EXPECT_NE(line.find("127.0.0.1:" + std::to_string(sp.port())), std::string::npos) << line;
    }
    ioc.restart();
    ioc.run_for(200ms);
}

TEST(WonBlockDelivery, ADisconnectIsReportedNotDelivered)
{
    boost::asio::io_context ioc;
    DeliveryP2PConfig cfg;
    ScriptedPeer sp(cfg.m_coin.m_p2p.prefix);
    sp.run([&](ScriptedPeer& s) {
        s.handshake(/*cmpct=*/true);
        if (s.recv_until("ping").ok)
            s.close();   // gone before it answered
    });

    LogCapture log;
    {
        NodeP2PPoolPeer<DeliveryP2PConfig> peer(&ioc, &cfg, NetService("127.0.0.1", sp.port()), PoolPeerHooks{});
        ASSERT_TRUE(connect_and_handshake(ioc, peer));
        ASSERT_TRUE(peer.relay_block(fixture_block()));
        ioc.stop();

        WonBlockPosts posts;
        const auto t0 = Clock::now();
        EXPECT_TRUE(drain_won_block_posts(ioc, posts, [&]() { return !peer.won_block_waiting(); }, 5s));
        EXPECT_LT(Clock::now() - t0, 4s);
        EXPECT_EQ(peer.driver().won_block_state(), WonBlockDelivery::State::NotDelivered);
    }
    EXPECT_TRUE(log.has(std::string("won block ") + btc_regtest_cmpct_fixture::kBlockHash + " not delivered to 127.0.0.1:"));
    ioc.restart();
    ioc.run_for(200ms);
}

TEST(WonBlockDelivery, AFullBlockIsFollowedByThePingToo)
{
    boost::asio::io_context ioc;
    DeliveryP2PConfig cfg;
    ScriptedPeer sp(cfg.m_coin.m_p2p.prefix);
    std::atomic<bool> got_block{false};
    sp.run([&](ScriptedPeer& s) {
        s.handshake(/*cmpct=*/false);
        if (!s.recv_until("block").ok)
            return;
        got_block = true;
        const auto ping = s.recv_until("ping");
        if (ping.ok)
            s.send(p2p::message_pong::make_raw(ScriptedPeer::nonce_of(ping)));
        s.until_closed();
    });

    {
        NodeP2PPoolPeer<DeliveryP2PConfig> peer(&ioc, &cfg, NetService("127.0.0.1", sp.port()), PoolPeerHooks{});
        ASSERT_TRUE(connect_and_handshake(ioc, peer));
        ASSERT_TRUE(peer.relay_block(fixture_block()));
        ioc.stop();

        WonBlockPosts posts;
        EXPECT_TRUE(drain_won_block_posts(ioc, posts, [&]() { return !peer.won_block_waiting(); }, 5s));
        EXPECT_EQ(peer.driver().won_block_state(), WonBlockDelivery::State::Delivered);
    }
    EXPECT_TRUE(got_block);
    ioc.restart();
    ioc.run_for(200ms);
}

TEST(WonBlockDelivery, EachRelayOpensOneAnswerToEachRequest)
{
    boost::asio::io_context ioc;
    DeliveryP2PConfig cfg;
    ScriptedPeer sp(cfg.m_coin.m_p2p.prefix);
    BlockType blocks[2];
    std::vector<unsigned char> bytes[2];
    for (int b = 0; b < 2; ++b) {
        PackStream in(fixture_block());
        in >> blocks[b];
        blocks[b].m_nonce += static_cast<uint32_t>(b);
        auto packed = pack(blocks[b]);
        const auto* data = reinterpret_cast<const unsigned char*>(packed.data());
        bytes[b].assign(data, data + packed.size());
    }
    const auto hash = [&](int b) { return Hash(pack(static_cast<const BlockHeaderType&>(blocks[b])).get_span()); };

    using Peer = NodeP2PPoolPeer<DeliveryP2PConfig>;
    Peer::Driver* driver = nullptr;   // owned by `peer`
    Peer peer(&ioc, &cfg, NetService("127.0.0.1", sp.port()), PoolPeerHooks{}, "",
              [&driver](Peer::Driver& d) { driver = &d; });
    std::vector<bitcoin_family::test::RelayedBlockCheck> checks;
    std::atomic<bool> connected{false};
    sp.run([&](ScriptedPeer& s) {
        s.handshake(/*cmpct=*/true);
        // The driver is used on ioc's thread only, the test's.
        const auto on_io = [&](std::function<void()> f) {
            std::promise<void> ran;
            boost::asio::post(ioc, [&] { f(); ran.set_value(); });
            ran.get_future().wait();
        };
        for (const auto until = Clock::now() + 15s; !connected; std::this_thread::sleep_for(5ms))
            if (Clock::now() > until)
                return;
        bitcoin_family::test::RelayedBlockPeer p;
        p.relay = [&](int b) { on_io([&] { driver->submit_block_raw(bytes[b]); }); };
        p.relay_full = [&](int b) { on_io([&] { driver->submit_block_full(bytes[b]); }); };
        p.getblocktxn = [&](int b, std::vector<uint32_t> indexes) {
            BlockTransactionsRequest req;
            req.blockhash = hash(b);
            req.indexes = std::move(indexes);
            s.send(p2p::message_getblocktxn::make_raw(req));
        };
        p.getdata = [&](int b, int times) {
            // MSG_BLOCK and MSG_WITNESS_BLOCK ask for the same bytes.
            std::vector<p2p::inventory_type> want;
            for (int i = 0; i < times; ++i)
                want.emplace_back(i % 2 ? p2p::inventory_type::block : p2p::inventory_type::witness_block, hash(b));
            s.send(p2p::message_getdata::make_raw(want));
        };
        uint64_t ping = 0, fence = 0;
        p.pong = [&] { s.send(p2p::message_pong::make_raw(ping)); };
        p.sent = [&] {
            s.send(p2p::message_ping::make_raw(++fence));
            bitcoin_family::test::Commands out;
            for (auto m = s.recv(30000); m.ok; m = s.recv(30000)) {
                if (m.command == "pong")
                    return out;
                if (m.command == "ping")
                    ping = ScriptedPeer::nonce_of(m);
                out.push_back(m.command);
            }
            out.push_back("no answer to the ping");
            return out;
        };
        p.waiting = [&] {
            bool waits = false;
            on_io([&] { waits = peer.won_block_waiting(); });
            return waits;
        };
        checks = bitcoin_family::test::relayed_block_answers(p);
    });
    ASSERT_TRUE(connect_and_handshake(ioc, peer));
    connected = true;
    while (!sp.done)
        ioc.run_for(10ms);
    EXPECT_FALSE(checks.empty());
    for (const auto& c : checks)
        EXPECT_TRUE(c.ok) << c.what;
}
