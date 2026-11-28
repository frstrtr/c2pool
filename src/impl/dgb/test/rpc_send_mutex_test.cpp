// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// NodeRPC serves one request at a time on its one HTTP stream. The stratum
// IO thread (getblocktemplate, submitblock) and the HTTP thread
// (getblockheader) share the connection; two threads sending at once must
// each get their own reply, with no data race on the stream (run under
// TSan: build with -fsanitize=thread; on vm905 under setarch $(uname -m) -R).
// A local JSON-RPC server answers each request on one keep-alive connection
// with the request's method and a running count.
// ---------------------------------------------------------------------------

#include <impl/dgb/coin/rpc.hpp>

#include <core/netaddress.hpp>

#include <boost/asio.hpp>
#include <boost/beast.hpp>
#include <nlohmann/json.hpp>

#include <gtest/gtest.h>

#include <atomic>
#include <string>
#include <thread>
#include <vector>

namespace {

namespace asio = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;

// Answers every request on each accepted connection until it closes.
struct FakeRpcServer {
    asio::io_context ioc;
    asio::ip::tcp::acceptor acceptor{ioc, asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0)};
    std::atomic<int> served{0};
    std::thread th;

    uint16_t port() const { return acceptor.local_endpoint().port(); }

    void start()
    {
        th = std::thread([this] {
            for (;;) {
                asio::ip::tcp::socket sock(ioc);
                beast::error_code ec;
                acceptor.accept(sock, ec);
                if (ec)
                    return;
                beast::flat_buffer buf;
                for (;;) {
                    http::request<http::string_body> req;
                    http::read(sock, buf, req, ec);
                    if (ec)
                        break;
                    nlohmann::json in = nlohmann::json::parse(req.body(), nullptr, false);
                    nlohmann::json out;
                    out["jsonrpc"] = "2.0";
                    out["id"] = in.is_object() && in.contains("id") ? in["id"] : nlohmann::json(nullptr);
                    out["result"] = {{"method", in.is_object() ? in.value("method", "") : ""},
                                     {"n", served.fetch_add(1) + 1}};
                    http::response<http::string_body> res{http::status::ok, 11};
                    res.set(http::field::content_type, "application/json");
                    res.keep_alive(true);
                    res.body() = out.dump();
                    res.prepare_payload();
                    http::write(sock, res, ec);
                    if (ec)
                        break;
                }
            }
        });
    }
    void stop()
    {
        beast::error_code ec;
        acceptor.close(ec);
        if (th.joinable())
            th.join();
    }
};

} // namespace

TEST(DgbNodeRpc, TwoThreadsGetTheirOwnRepliesOnOneConnection)
{
    FakeRpcServer server;
    server.start();
    {
        asio::io_context ioc;   // never run: the test connects synchronously
        dgb::coin::NodeRPC rpc(&ioc, /*coin=*/nullptr, /*testnet=*/false);
        rpc.connect(NetService(std::string("127.0.0.1"), server.port()), "user:pass");
        rpc.sync_reconnect();

        constexpr int kPerThread = 200;
        std::atomic<int> ok{0}, bad{0};
        auto worker = [&](bool header) {
            for (int i = 0; i < kPerThread; ++i) {
                try {
                    const nlohmann::json r = header ? rpc.getmininginfo() : rpc.getnetworkinfo();
                    const std::string want = header ? "getmininginfo" : "getnetworkinfo";
                    if (r.is_object() && r.value("method", "") == want)
                        ok.fetch_add(1);
                    else
                        bad.fetch_add(1);
                } catch (const std::exception&) {
                    bad.fetch_add(1);
                }
            }
        };
        std::thread a(worker, false), b(worker, true);
        a.join();
        b.join();
        EXPECT_EQ(bad.load(), 0) << "a thread got another thread's reply or a broken one";
        EXPECT_EQ(ok.load(), 2 * kPerThread);
        EXPECT_EQ(server.served.load(), 2 * kPerThread);
    }
    server.stop();
}
