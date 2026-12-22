// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Accept loops out of descriptors (contabo 2026-11-30: the process hit its fd
// limit; the HTTP accept loop then spun on EMFILE, ~1M log lines an hour, and
// a core::Factory listener that fails an accept stopped accepting for good).
// Each loop here: with the process held at its fd limit, a waiting connection
// makes accept() fail with EMFILE; the loop retries after a back-off (a
// handful of tries, not a spin) and accepts the connection once descriptors
// are free. The TLS stratum listener: stratum_tls_test.cpp.
// Folded into the allowlisted core_test target. Linux only.

#include <gtest/gtest.h>

#ifdef __linux__

#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <memory>
#include <thread>

#include <boost/asio.hpp>

#include <core/factory.hpp>
#include <core/socket.hpp>
#include <core/stratum_server.hpp>
#include <core/web_server.hpp>

#include "fd_squeeze.hpp"

namespace {

using boost::asio::ip::tcp;
using namespace std::chrono_literals;

bool wait_for(const std::function<bool()>& pred, std::chrono::milliseconds limit)
{
    const auto end = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < end) {
        if (pred()) return true;
        std::this_thread::sleep_for(20ms);
    }
    return pred();
}

uint16_t free_port()
{
    boost::asio::io_context io;
    tcp::acceptor a(io, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
    return a.local_endpoint().port();
}

// The scenario every loop runs: a client socket opened BEFORE the squeeze
// (connect needs no new descriptor), then connected while the process is at
// its limit; the listener's accept fails with EMFILE.
struct Scenario {
    const core::AcceptBackoff& backoff;
    uint16_t port;

    void run(const std::function<bool()>& accepted_extra = {})
    {
        boost::asio::io_context cio;
        tcp::socket client(cio);
        client.open(tcp::v4());
        {
            FdSqueeze sq;
            ASSERT_TRUE(sq.ok) << "could not hold the process at its descriptor limit";
            boost::system::error_code ec;
            client.connect(tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), port), ec);
            ASSERT_FALSE(ec) << ec.message();
            ASSERT_TRUE(wait_for([&] { return backoff.failures() >= 2; }, 3000ms))
                << "the accept never failed (failures=" << backoff.failures() << ")";
            std::this_thread::sleep_for(1500ms);
            // ~2-3 s at 100/200/400/800/1000 ms: a handful of tries. A loop
            // that retries at once makes thousands.
            EXPECT_LE(backoff.failures(), 12u) << "the accept loop spins on EMFILE";
            EXPECT_EQ(backoff.accepted(), 0u);
            sq.release(32);
            EXPECT_TRUE(wait_for([&] { return backoff.accepted() >= 1; }, 3000ms))
                << "no accept once descriptors were free";
            if (accepted_extra)
                EXPECT_TRUE(wait_for(accepted_extra, 2000ms));
        }
    }
};

struct ListenNode : public core::ICommunicator,
                    public core::INetwork,
                    public core::Factory<core::Server>
{
    explicit ListenNode(boost::asio::io_context* c) : core::Factory<core::Server>(c, this) {}
    std::atomic<int> connections{0};
    std::vector<std::shared_ptr<core::Socket>> sockets;   // io thread only
    void error(const message_error_type&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void error(const boost::system::error_code&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void handle(std::unique_ptr<::RawMessage>, const NetService&) override {}
    const std::vector<std::byte>& get_prefix() const override
    {
        static const std::vector<std::byte> p{std::byte{0xfc}, std::byte{0xc1}, std::byte{0xb7}, std::byte{0xdc}};
        return p;
    }
    void connected(std::shared_ptr<core::Socket> s) override { sockets.push_back(std::move(s)); ++connections; }
    void disconnect() override {}
};

} // namespace

TEST(AcceptEmfile, HttpListenerBacksOffAndAcceptsOnceDescriptorsFree)
{
    boost::asio::io_context ioc;
    core::WebServer ws(ioc, "127.0.0.1", 0, false);
    ws.set_stratum_port(0);
    ASSERT_TRUE(ws.start());
    Scenario{ws.accept_backoff(), ws.bound_port()}.run([&] { return ws.http_sessions() >= 1; });
    ws.stop();
}

TEST(AcceptEmfile, StratumListenerBacksOffAndAcceptsOnceDescriptorsFree)
{
    boost::asio::io_context ioc;
    auto work = std::make_shared<core::MiningInterface>(false);
    std::unique_ptr<core::StratumServer> s;
    for (int i = 0; i < 20 && !s; ++i) {
        auto c = std::make_unique<core::StratumServer>(ioc, "127.0.0.1", free_port(), work);
        if (c->start()) s = std::move(c);
    }
    ASSERT_TRUE(s);
    auto guard = boost::asio::make_work_guard(ioc);
    std::thread io([&] { ioc.run(); });
    Scenario{s->accept_backoff(), s->get_port()}.run();
    std::promise<void> done;
    boost::asio::post(ioc, [&] { s->stop(); done.set_value(); });
    done.get_future().wait();
    guard.reset();
    ioc.stop();
    io.join();
}

TEST(AcceptEmfile, P2pListenerKeepsAcceptingAfterEmfile)
{
    // Before: the core::Factory listener returned on an accept error and never
    // accepted again (a listener deaf until a restart).
    boost::asio::io_context ioc;
    ListenNode node(&ioc);
    ASSERT_TRUE(node.listen_on("127.0.0.1", 0));
    const uint16_t port = node.listen_port();
    auto guard = boost::asio::make_work_guard(ioc);
    std::thread io([&] { ioc.run(); });
    Scenario{node.accept_backoff(), port}.run([&] { return node.connections.load() >= 1; });
    guard.reset();
    ioc.stop();
    io.join();
}

#endif // __linux__
