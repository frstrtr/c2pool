// SPDX-License-Identifier: AGPL-3.0-or-later
// #1980: outbound plain-HTTP fetches (seed peer lists, the external-IP lookup)
// go through core::http_get_bounded: a response over the size cap, or one not
// complete by the deadline, is dropped; a well-formed response is returned
// whole. Driven against a local server on 127.0.0.1 that (a) streams an
// endless body, (b) accepts and never answers, (c) answers a small peer list.
// A source guard pins every fetch site to the helper: no read-to-EOF loop on
// a socket is left in them.
// Folded into the allowlisted core_test target.

#include <gtest/gtest.h>

#include <core/http_get_bounded.hpp>

#include <boost/asio.hpp>

#include <atomic>
#include <chrono>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>

#include <nlohmann/json.hpp>

#ifndef C2POOL_SRC_ROOT
#error "C2POOL_SRC_ROOT must be defined for core_test"
#endif

namespace {

using tcp = boost::asio::ip::tcp;

// A one-connection server on 127.0.0.1:<port> running `serve` on the accepted
// socket in its own thread. A client that never connects within 5 s fails the
// test (the accept gives up) instead of hanging it.
template <typename Serve>
struct OneShotServer {
    boost::asio::io_context ioc;
    tcp::acceptor acc{ioc, {boost::asio::ip::make_address("127.0.0.1"), 0}};
    std::thread th;
    std::atomic<bool> accepted{false};
    explicit OneShotServer(Serve serve)
    {
        acc.non_blocking(true);
        th = std::thread([this, serve] {
            tcp::socket s(ioc);
            const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            boost::system::error_code ec;
            for (;;) {
                acc.accept(s, ec);
                if (ec != boost::asio::error::would_block && ec != boost::asio::error::try_again)
                    break;
                if (std::chrono::steady_clock::now() > until)
                    break;
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            if (ec)
                return;
            accepted = true;
            s.non_blocking(false, ec);
            serve(s);
        });
    }
    uint16_t port() const { return acc.local_endpoint().port(); }
    ~OneShotServer()
    {
        if (th.joinable())
            th.join();
        EXPECT_TRUE(accepted.load()) << "the client never connected";
        boost::system::error_code ec;
        acc.close(ec);
        if (th.joinable())
            th.join();
    }
};

void drain_request(tcp::socket& s)
{
    char buf[1024];
    boost::system::error_code ec;
    s.read_some(boost::asio::buffer(buf), ec);
}

const std::string kReq = "GET /api/coin_peers HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";

std::string read_src(const char* rel)
{
    std::ifstream in(std::string(C2POOL_SRC_ROOT) + "/" + rel);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

} // namespace

TEST(HttpGetBounded, EndlessBodyStopsAtTheCap)
{
    OneShotServer srv([](tcp::socket& s) {
        drain_request(s);
        const std::string chunk(4096, 'x');
        boost::system::error_code ec;
        boost::asio::write(s, boost::asio::buffer(std::string("HTTP/1.0 200 OK\r\n\r\n")), ec);
        while (!ec)
            boost::asio::write(s, boost::asio::buffer(chunk), ec);
    });
    const auto t0 = std::chrono::steady_clock::now();
    const auto r = core::http_get_bounded("127.0.0.1", srv.port(), kReq, 64 * 1024, std::chrono::seconds(10));
    const auto took = std::chrono::steady_clock::now() - t0;
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, "response too large");
    EXPECT_TRUE(r.response.empty());
    EXPECT_LT(took, std::chrono::seconds(5));
}

TEST(HttpGetBounded, SilentServerStopsAtTheDeadline)
{
    std::atomic<bool> released{false};
    OneShotServer srv([&released](tcp::socket& s) {
        drain_request(s);
        char buf[64];
        boost::system::error_code ec;
        s.read_some(boost::asio::buffer(buf), ec);   // until the client goes away
        released = true;
    });
    const auto t0 = std::chrono::steady_clock::now();
    const auto r = core::http_get_bounded("127.0.0.1", srv.port(), kReq, 64 * 1024, std::chrono::milliseconds(800));
    const auto took = std::chrono::steady_clock::now() - t0;
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, "deadline");
    EXPECT_GE(took, std::chrono::milliseconds(700));
    EXPECT_LT(took, std::chrono::seconds(3));
    // The client closed its socket: the server's read returns.
    for (int i = 0; i < 100 && !released; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    EXPECT_TRUE(released.load()) << "the dropped connection was not released";
}

TEST(HttpGetBounded, SlowDripStopsAtTheTotalDeadline)
{
    // One byte every 100 ms keeps each read short; the deadline is total.
    std::atomic<bool> stop{false};
    OneShotServer srv([&stop](tcp::socket& s) {
        drain_request(s);
        boost::system::error_code ec;
        boost::asio::write(s, boost::asio::buffer(std::string("HTTP/1.0 200 OK\r\n\r\n")), ec);
        while (!ec && !stop) {
            boost::asio::write(s, boost::asio::buffer(std::string("x")), ec);
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    });
    const auto t0 = std::chrono::steady_clock::now();
    const auto r = core::http_get_bounded("127.0.0.1", srv.port(), kReq, 64 * 1024, std::chrono::milliseconds(800));
    const auto took = std::chrono::steady_clock::now() - t0;
    stop = true;
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, "deadline");
    EXPECT_GE(took, std::chrono::milliseconds(700));
    EXPECT_LT(took, std::chrono::seconds(3));
}

TEST(HttpGetBounded, OversizeHeadersAloneHitTheCap)
{
    OneShotServer srv([](tcp::socket& s) {
        drain_request(s);
        std::string headers = "HTTP/1.0 200 OK\r\n";
        while (headers.size() < 8 * 1024)
            headers += "X-Pad: " + std::string(100, 'p') + "\r\n";
        boost::system::error_code ec;
        boost::asio::write(s, boost::asio::buffer(headers), ec);   // no blank line, no body
        char buf[64];
        s.read_some(boost::asio::buffer(buf), ec);
    });
    const auto r = core::http_get_bounded("127.0.0.1", srv.port(), kReq, 4 * 1024, std::chrono::seconds(5));
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, "response too large");
}

// The cap is inclusive: a response of exactly max_bytes is returned, one byte
// more is dropped.
TEST(HttpGetBounded, ExactlyTheCapIsAcceptedOneMoreIsNot)
{
    constexpr std::size_t kCap = 2048;
    auto serve_n = [](std::size_t n) {
        return [n](tcp::socket& s) {
            drain_request(s);
            const std::string head = "HTTP/1.0 200 OK\r\n\r\n";
            const std::string resp = head + std::string(n - head.size(), 'b');
            boost::system::error_code ec;
            boost::asio::write(s, boost::asio::buffer(resp), ec);
            s.shutdown(tcp::socket::shutdown_both, ec);
            s.close(ec);
        };
    };
    {
        OneShotServer srv(serve_n(kCap));
        const auto r = core::http_get_bounded("127.0.0.1", srv.port(), kReq, kCap, std::chrono::seconds(5));
        EXPECT_TRUE(r.ok) << r.error;
        EXPECT_EQ(r.response.size(), kCap);
    }
    {
        OneShotServer srv(serve_n(kCap + 1));
        const auto r = core::http_get_bounded("127.0.0.1", srv.port(), kReq, kCap, std::chrono::seconds(5));
        EXPECT_FALSE(r.ok);
        EXPECT_EQ(r.error, "response too large");
    }
}

// The public-IP lookup reports a failed fetch (the probe logs the reason).
TEST(HttpGetBounded, PublicIpFailureIsReported)
{
    const std::string src = read_src("core/web_server.cpp");
    const auto fn = src.find("static std::string fetch_public_ip()");
    ASSERT_NE(fn, std::string::npos);
    const std::string body = src.substr(fn, src.find("\n}\n", fn) - fn);
    EXPECT_NE(body.find("if (!fetched.ok)\n        throw std::runtime_error(fetched.error);"), std::string::npos);
    EXPECT_NE(body.find("/*ipv4_only=*/true"), std::string::npos);
}

TEST(HttpGetBounded, WellFormedPeerListIsReturnedWhole)
{
    const std::string body = R"({"bip110":["1.2.3.4:8333","5.6.7.8:8333"]})";
    OneShotServer srv([&body](tcp::socket& s) {
        drain_request(s);
        boost::system::error_code ec;
        boost::asio::write(s, boost::asio::buffer("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n" + body), ec);
        s.shutdown(tcp::socket::shutdown_both, ec);
        s.close(ec);
    });
    const auto r = core::http_get_bounded("127.0.0.1", srv.port(), kReq);
    ASSERT_TRUE(r.ok) << r.error;
    const auto pos = r.response.find("\r\n\r\n");
    ASSERT_NE(pos, std::string::npos);
    const auto j = nlohmann::json::parse(r.response.substr(pos + 4));
    ASSERT_TRUE(j.contains("bip110"));
    EXPECT_EQ(j["bip110"].size(), 2u);
}

TEST(HttpGetBounded, EveryFetchSiteUsesTheBoundedHelper)
{
    const char* sites[] = {
        "c2pool/merged/coin_peer_manager.hpp",
        "impl/btc/coin/coin_peer_manager.hpp",
        "impl/dgb/coin/coin_peer_manager.hpp",
        "impl/bch/coin/coin_peer_manager.hpp",
        "impl/bip110/coin/coin_peer_manager.hpp",
        "impl/dash/coin/coin_peer_manager.hpp",
        "impl/bch/coin/seed_tier.hpp",
        "core/web_server.cpp",
    };
    for (const char* site : sites) {
        const std::string src = read_src(site);
        ASSERT_FALSE(src.empty()) << site;
        EXPECT_NE(src.find("core::http_get_bounded("), std::string::npos) << site << " does not use the bounded GET";
        EXPECT_EQ(src.find("read_some(boost::asio::buffer(buf), ec)"), std::string::npos)
            << site << " still reads a socket to EOF without a cap or deadline";
    }
}
