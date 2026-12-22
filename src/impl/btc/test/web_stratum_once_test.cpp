// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// One stratum listener on a BTC node.
//
// main_btc binds its own core::StratumServer on the stratum port, fed by
// BTCWorkSource. The web server must not build a second one: it hands the
// web server stratum port 0, and the worker port /node_info shows comes from
// MiningInterface::set_worker_port.
//
//   [1] main_btc (comments blanked): its own StratumServer,
//       web_server->set_stratum_port(0), no set_stratum_port(stratum_port),
//       mi->set_worker_port(stratum_port);
//   [2] core::WebServer on a loopback port: with set_stratum_port(0), start()
//       builds no StratumServer; without the call it builds one (the ctor's
//       default port), which is why the call stays.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <core/web_server.hpp>

#include <boost/asio.hpp>

#include <cstdint>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>

#ifndef BTC_MAIN_SRC
#error "BTC_MAIN_SRC must be defined by CMake to the path of src/c2pool/main_btc.cpp"
#endif

namespace {

std::string slurp(const char* path)
{
    std::ifstream f(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

// Comments blanked out (string literals kept), so a commented-out call does
// not count.
std::string code_of(const std::string& s)
{
    std::string out;
    std::size_t i = 0;
    while (i < s.size()) {
        if (s.compare(i, 2, "//") == 0) {
            while (i < s.size() && s[i] != '\n') ++i;
        } else if (s.compare(i, 2, "/*") == 0) {
            const std::size_t e = s.find("*/", i + 2);
            i = (e == std::string::npos) ? s.size() : e + 2;
        } else if (s[i] == '"') {
            out += s[i++];
            while (i < s.size() && s[i] != '"' && s[i] != '\n') {
                if (s[i] == '\\' && i + 1 < s.size()) out += s[i++];
                out += s[i++];
            }
            if (i < s.size()) out += s[i++];
        } else {
            out += s[i++];
        }
    }
    return out;
}

uint16_t free_loopback_port(boost::asio::io_context& ioc)
{
    namespace net = boost::asio;
    net::ip::tcp::acceptor probe(ioc, net::ip::tcp::endpoint(net::ip::make_address("127.0.0.1"), 0));
    return probe.local_endpoint().port();
}

}  // namespace

// [1]
TEST(BtcWebStratumOnce, MainBindsTheStratumPortOnce)
{
    const std::string src = slurp(BTC_MAIN_SRC);
    ASSERT_FALSE(src.empty()) << "cannot read " << BTC_MAIN_SRC;
    const std::string code = code_of(src);
    EXPECT_NE(code.find("stratum_server = std::make_unique<core::StratumServer>("), std::string::npos);
    EXPECT_NE(code.find("web_server->set_stratum_port(0);"), std::string::npos);
    EXPECT_EQ(code.find("web_server->set_stratum_port(stratum_port)"), std::string::npos);
    EXPECT_NE(code.find("mi->set_worker_port(stratum_port);"), std::string::npos);
}

// [2]
TEST(BtcWebStratumOnce, WebServerWithStratumPortZeroBuildsNoStratumServer)
{
    boost::asio::io_context ioc;
    {
        const uint16_t port = free_loopback_port(ioc);
        core::WebServer web(ioc, "127.0.0.1", port, false, std::shared_ptr<core::IMiningNode>{},
                            c2pool::address::Blockchain::BITCOIN);
        web.set_stratum_port(0);
        ASSERT_TRUE(web.start());
        EXPECT_EQ(web.get_stratum_server(), nullptr);
        web.stop();
    }
    {
        // Without the call: the ctor's default stratum port, and a server.
        const uint16_t port = free_loopback_port(ioc);
        core::WebServer web(ioc, "127.0.0.1", port, false, std::shared_ptr<core::IMiningNode>{},
                            c2pool::address::Blockchain::BITCOIN);
        ASSERT_TRUE(web.start());
        EXPECT_NE(web.get_stratum_server(), nullptr);
        web.stop();
    }
}
