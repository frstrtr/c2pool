// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// #965 call-site pins for main_bch.cpp's HOST:PORT splits (host_port_args.hpp):
//   - --stratum / --http [HOST:]PORT
//   - --peer / coin_p2p.connect HOST[:PORT]
//   - --sharechain-addnode HOST:PORT (port required)
// v4 / host-name values split as before; a v6 host needs brackets to carry a
// port ("[v6]:PORT"); an unbracketed value with two or more colons is a host
// with no port. Rides bch_sharechain_bootstrap_test (its main() calls
// run_host_port_args_checks()); plain CHECK harness like its siblings.
// ---------------------------------------------------------------------------

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>

#include "../host_port_args.hpp"

namespace {
int hp_failures = 0;
#define HP_CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " #cond " @ host_port_args_kat_test.cpp:" << __LINE__ << "\n"; ++hp_failures; } } while (0)

template <typename F>
bool throws_invalid_argument(F&& f)
{
    try { f(); } catch (const std::invalid_argument&) { return true; } catch (...) { return false; }
    return false;
}
} // namespace

int run_host_port_args_checks()
{
    // --stratum / --http [HOST:]PORT
    {
        std::string addr = "0.0.0.0";
        uint16_t port = 0;
        bch::split_bind_arg("9348", addr, port);              // bare PORT: addr kept
        HP_CHECK(addr == "0.0.0.0" && port == 9348);
        bch::split_bind_arg("127.0.0.1:8080", addr, port);
        HP_CHECK(addr == "127.0.0.1" && port == 8080);
        bch::split_bind_arg("[::]:9348", addr, port);
        HP_CHECK(addr == "::" && port == 9348);
        bch::split_bind_arg("[::1]:8080", addr, port);
        HP_CHECK(addr == "::1" && port == 8080);
        // a v6 host without a port: no port text, std::stoul throws as for "HOST:"
        HP_CHECK(throws_invalid_argument([&] { bch::split_bind_arg("::1", addr, port); }));
        HP_CHECK(throws_invalid_argument([&] { bch::split_bind_arg("127.0.0.1:", addr, port); }));
    }
    // --peer / coin_p2p.connect HOST[:PORT]
    {
        std::string host;
        uint16_t port = 8333;
        bch::split_peer_arg("192.168.1.9", host, port);       // no port: default kept
        HP_CHECK(host == "192.168.1.9" && port == 8333);
        bch::split_peer_arg("192.168.1.9:18333", host, port);
        HP_CHECK(host == "192.168.1.9" && port == 18333);
        bch::split_peer_arg("node.example", host, port);
        HP_CHECK(host == "node.example" && port == 18333);
        bch::split_peer_arg("[2001:db8::1]:8333", host, port);
        HP_CHECK(host == "2001:db8::1" && port == 8333);
        bch::split_peer_arg("2001:db8::2", host, port);       // bare v6: port kept
        HP_CHECK(host == "2001:db8::2" && port == 8333);
        bch::split_peer_arg("[::1]", host, port);
        HP_CHECK(host == "::1" && port == 8333);
        HP_CHECK(throws_invalid_argument([&] { bch::split_peer_arg("192.168.1.9:abc", host, port); }));
    }
    // --sharechain-addnode HOST:PORT
    {
        std::string h;
        uint16_t p = 0;
        HP_CHECK(bch::split_required_host_port("92.53.224.27:9349", h, p) && h == "92.53.224.27" && p == 9349);
        HP_CHECK(!bch::split_required_host_port("92.53.224.27", h, p));
        HP_CHECK(bch::split_required_host_port("[2001:db8::1]:9349", h, p) && h == "2001:db8::1" && p == 9349);
        HP_CHECK(!bch::split_required_host_port("2001:db8::1", h, p));
        HP_CHECK(!bch::split_required_host_port("2001:db8::1:9349", h, p));
        HP_CHECK(!bch::split_required_host_port("[::1]", h, p));
    }
    if (hp_failures == 0)
        std::cout << "bch host_port_args KAT: all checks passed\n";
    return hp_failures;
}
