// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// A plain-HTTP request over TCP (seed peer lists, the external-IP lookup) with
// two limits: the response may hold at most `max_bytes` (status line, headers
// and body; exactly `max_bytes` is accepted), and connect, write and read
// together take at most `deadline` in total, however slowly the bytes arrive.
// Name resolution is bounded by the system resolver: asio runs getaddrinfo on
// its resolver thread, which the io_context joins on destruction. A response
// over the cap, or one not complete (EOF) by the deadline, is dropped: `ok` is
// false, `error` says which limit ended it, and one warning is logged.
// `ipv4_only` resolves A records only (a host whose IPv6 route is dead then
// does not spend the budget on it).

#include <core/log.hpp>

#include <boost/asio.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>

namespace core
{

inline constexpr std::size_t kHttpGetMaxBytes = 64 * 1024;
inline constexpr std::chrono::milliseconds kHttpGetDeadline{10'000};

struct HttpGetResult
{
    bool        ok{false};
    std::string response;   // the raw response (status line, headers, body) when ok
    std::string error;      // "response too large", "deadline", or the socket error
};

inline HttpGetResult http_get_bounded(const std::string& host, uint16_t port,
                                      const std::string& request,
                                      std::size_t max_bytes = kHttpGetMaxBytes,
                                      std::chrono::milliseconds deadline = kHttpGetDeadline,
                                      bool ipv4_only = false)
{
    HttpGetResult r;
    boost::asio::io_context ioc;
    boost::asio::ip::tcp::resolver resolver(ioc);
    boost::asio::ip::tcp::socket sock(ioc);
    std::string response;
    std::array<char, 4096> buf{};
    bool done = false;

    auto finish = [&](std::string error) {
        r.error = std::move(error);
        done = true;
        boost::system::error_code ig;
        sock.close(ig);
    };
    std::function<void()> read_more = [&]() {
        sock.async_read_some(boost::asio::buffer(buf),
            [&](const boost::system::error_code& ec, std::size_t n) {
                if (done)
                    return;
                if (n > 0) {
                    if (response.size() + n > max_bytes) {
                        finish("response too large");
                        return;
                    }
                    response.append(buf.data(), n);
                }
                if (ec == boost::asio::error::eof) {
                    r.ok = true;
                    done = true;
                    return;
                }
                if (ec) {
                    finish(ec.message());
                    return;
                }
                read_more();
            });
    };
    auto on_resolved =
        [&](const boost::system::error_code& ec,
            const boost::asio::ip::tcp::resolver::results_type& results) {
            if (done)
                return;
            if (ec) {
                finish(ec.message());
                return;
            }
            boost::asio::async_connect(sock, results,
                [&](const boost::system::error_code& cec, const boost::asio::ip::tcp::endpoint&) {
                    if (done)
                        return;
                    if (cec) {
                        finish(cec.message());
                        return;
                    }
                    boost::asio::async_write(sock, boost::asio::buffer(request),
                        [&](const boost::system::error_code& wec, std::size_t) {
                            if (done)
                                return;
                            if (wec) {
                                finish(wec.message());
                                return;
                            }
                            read_more();
                        });
                });
        };
    if (ipv4_only)
        resolver.async_resolve(boost::asio::ip::tcp::v4(), host, std::to_string(port), on_resolved);
    else
        resolver.async_resolve(host, std::to_string(port), on_resolved);

    ioc.run_for(deadline);
    if (!done) {
        resolver.cancel();
        finish("deadline");
    }
    // Let the cancelled operations complete (they see `done`) before the
    // locals they refer to go away.
    ioc.restart();
    ioc.run_for(std::chrono::milliseconds(200));

    if (r.ok)
        r.response = std::move(response);
    else if (r.error == "response too large" || r.error == "deadline")
        LOG_WARNING << "HTTP GET " << host << ":" << port << " dropped: " << r.error
                    << " (cap " << max_bytes << " bytes, deadline " << deadline.count() << " ms)";
    return r;
}

} // namespace core
