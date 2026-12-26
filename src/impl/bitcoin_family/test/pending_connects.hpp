// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// pending_connects.hpp -- a test's address on 127.0.0.1 that never answers, and
// its two counts of a coin driver's dials towards it:
//   syn_sent_to():    the connects pending now, the sockets in SYN-SENT in
//                     /proc/net/tcp (Linux);
//   dials_reported(): the dials that failed once the address is closed, one
//                     report of the driver each.
//
// The kernel hands that table out in pieces. While other sockets open and
// close, one read can show the same socket more than once, so a socket is
// counted by its local port, not by its rows: two connects to one address
// never share a local port.
// ---------------------------------------------------------------------------

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <istream>
#include <set>
#include <sstream>
#include <string>
#include <thread>

#include <boost/asio.hpp>

#include <core/netaddress.hpp>

namespace bitcoin_family::test {

/// A 127.0.0.1 listener that never accepts, its accept queue already full: the
/// kernel drops every further SYN, so a connect to it stays in SYN-SENT (as a
/// connect to a host that never answers does). close(): the address goes away,
/// a pending connect is refused at its next SYN.
struct Blackhole
{
    using tcp = boost::asio::ip::tcp;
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
    void close()
    {
        boost::system::error_code ignored;
        filler.close(ignored);
        acc.close(ignored);
    }
};

/// The local ports of the sockets in `table` (the text of /proc/net/tcp) that
/// are in SYN-SENT (state 02) towards 127.0.0.1:port.
inline std::set<uint16_t> pending_connects_in(std::istream& table, uint16_t port)
{
    std::string line;
    std::getline(table, line);   // header
    char want[16];
    std::snprintf(want, sizeof want, "0100007F:%04X", port);
    std::set<uint16_t> ports;
    while (std::getline(table, line)) {
        std::istringstream ss(line);
        std::string sl, local, remote, st;
        ss >> sl >> local >> remote >> st;
        const auto colon = local.find(':');
        if (st == "02" && remote == want && colon != std::string::npos)
            ports.insert(static_cast<uint16_t>(std::stoul(local.substr(colon + 1), nullptr, 16)));
    }
    return ports;
}

/// How many connects are pending towards 127.0.0.1:port. Prints the local port
/// of each.
inline int syn_sent_to(uint16_t port)
{
    std::ifstream table("/proc/net/tcp");
    const std::set<uint16_t> ports = pending_connects_in(table, port);
    std::string list;
    for (const uint16_t p : ports)
        list += " " + std::to_string(p);
    std::printf("  [info] connects pending to 127.0.0.1:%u: %zu, local ports:%s\n",
                static_cast<unsigned>(port), ports.size(), list.empty() ? " none" : list.c_str());
    return static_cast<int>(ports.size());
}

/// A coin driver that counts its dials that failed.
template <typename Driver>
struct CountsFailedDials : Driver
{
    using Driver::Driver;
    std::atomic<int> failed{0};
    void connect_failed(const NetService& addr) override
    {
        ++failed;
        Driver::connect_failed(addr);
    }
};

/// The dials of a driver its owner dropped, after its address was closed: waits
/// up to 10 s for the first report in `failed`, then two of the tests' 1 s ticks
/// for a further one.
inline int dials_reported(const std::atomic<int>& failed)
{
    for (int i = 0; i < 100 && failed.load() == 0; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    std::this_thread::sleep_for(std::chrono::milliseconds(2300));
    std::printf("  [info] failed dials reported: %d\n", failed.load());
    return failed.load();
}

} // namespace bitcoin_family::test
