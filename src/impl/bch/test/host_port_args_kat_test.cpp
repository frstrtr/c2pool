// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// #965 call-site pins for main_bch.cpp's HOST:PORT splits (host_port_args.hpp):
//   - --stratum / --http [HOST:]PORT
//   - --peer / coin_p2p.connect HOST[:PORT]
//   - --sharechain-addnode HOST:PORT (port required)
// v4 / host-name values split as before; a v6 host needs brackets ("[v6]",
// "[v6]:PORT"): an unbracketed value with two or more colons is refused, as
// are a malformed bracket and a port std::stoi refuses, without an exception.
// Rides bch_sharechain_bootstrap_test (its main() calls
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

// split_peer_arg / split_required_host_port on a value they refuse: false, no
// exception, host and port unchanged.
bool peer_refused(const char* v)
{
    std::string host = "keep";
    uint16_t port = 7;
    try {
        if (bch::split_peer_arg(v, host, port))
            return false;
    } catch (...) {
        return false;
    }
    return host == "keep" && port == 7;
}

bool required_refused(const char* v)
{
    std::string host = "keep";
    uint16_t port = 7;
    try {
        if (bch::split_required_host_port(v, host, port))
            return false;
    } catch (...) {
        return false;
    }
    return host == "keep" && port == 7;
}

// split_bind_arg on a value it refuses: false, no exception, address and port
// unchanged (main prints "<flag> malformed (want [HOST:]PORT): <value>" and
// exits with code 2).
bool bind_refused(const char* v)
{
    std::string addr = "keep";
    uint16_t port = 7;
    try {
        if (bch::split_bind_arg(v, addr, port))
            return false;
    } catch (...) {
        return false;
    }
    return addr == "keep" && port == 7;
}
} // namespace

int run_host_port_args_checks()
{
    // --stratum / --http [HOST:]PORT
    {
        std::string addr = "0.0.0.0";
        uint16_t port = 1;
        HP_CHECK(bch::split_bind_arg("9348", addr, port));    // bare PORT: addr kept
        HP_CHECK(addr == "0.0.0.0" && port == 9348);
        HP_CHECK(bch::split_bind_arg("127.0.0.1:8080", addr, port));
        HP_CHECK(addr == "127.0.0.1" && port == 8080);
        HP_CHECK(bch::split_bind_arg("[::]:9348", addr, port));
        HP_CHECK(addr == "::" && port == 9348);
        HP_CHECK(bch::split_bind_arg("[::1]:8080", addr, port));
        HP_CHECK(addr == "::1" && port == 8080);
        HP_CHECK(bch::split_bind_arg("0", addr, port) && port == 0);   // port 0: listener off
        HP_CHECK(bch::split_bind_arg(":9349", addr, port) && addr == "" && port == 9349);   // ":PORT", as before
        // refused, no exception: a v6 host without a port, HOST:, junk, > 65535
        HP_CHECK(bind_refused("::1"));
        HP_CHECK(bind_refused("[::1]"));
        HP_CHECK(bind_refused("2001:db8::1:9348"));
        HP_CHECK(bind_refused("127.0.0.1:"));
        HP_CHECK(bind_refused(""));
        HP_CHECK(bind_refused("abc"));
        HP_CHECK(bind_refused("127.0.0.1:65536"));
        HP_CHECK(bind_refused("-1"));
        HP_CHECK(bind_refused("[1.2.3.4]"));
        HP_CHECK(bind_refused("[1.2.3.4]junk"));
        HP_CHECK(bind_refused("[::1]:9348:9349"));
    }
    // --peer / coin_p2p.connect HOST[:PORT]
    {
        std::string host;
        uint16_t port = 8333;
        HP_CHECK(bch::split_peer_arg("192.168.1.9", host, port));     // no port: default kept
        HP_CHECK(host == "192.168.1.9" && port == 8333);
        HP_CHECK(bch::split_peer_arg("192.168.1.9:18333", host, port));
        HP_CHECK(host == "192.168.1.9" && port == 18333);
        HP_CHECK(bch::split_peer_arg("node.example", host, port));
        HP_CHECK(host == "node.example" && port == 18333);
        HP_CHECK(bch::split_peer_arg("192.168.1.9:8334x", host, port));   // std::stoi's port, as before
        HP_CHECK(host == "192.168.1.9" && port == 8334);
        HP_CHECK(bch::split_peer_arg("[2001:db8::1]:8333", host, port));
        HP_CHECK(host == "2001:db8::1" && port == 8333);
        HP_CHECK(bch::split_peer_arg("[2001:db8::2]", host, port));   // bracketed v6: port kept
        HP_CHECK(host == "2001:db8::2" && port == 8333);
        HP_CHECK(bch::split_peer_arg("[::1]", host, port));
        HP_CHECK(host == "::1" && port == 8333);
        // refused, no exception: an unbracketed value with two or more colons
        // (write [v6] or [v6]:port), HOST:, a junk port, a malformed bracket
        HP_CHECK(peer_refused("2001:db8::2"));
        HP_CHECK(peer_refused("2001:db8::1:8333"));
        HP_CHECK(peer_refused("192.168.1.9:8333:"));
        HP_CHECK(peer_refused("node.example::"));
        HP_CHECK(peer_refused("http://1.2.3.4:8333"));
        HP_CHECK(peer_refused("192.168.1.9:"));
        HP_CHECK(peer_refused("192.168.1.9:abc"));
        HP_CHECK(peer_refused("[1.2.3.4]junk"));
        HP_CHECK(peer_refused("[::1]:8333:9"));
        HP_CHECK(peer_refused("["));
    }
    // --sharechain-addnode HOST:PORT
    {
        std::string h;
        uint16_t p = 0;
        HP_CHECK(bch::split_required_host_port("92.53.224.27:9349", h, p) && h == "92.53.224.27" && p == 9349);
        HP_CHECK(!bch::split_required_host_port("92.53.224.27", h, p));
        HP_CHECK(bch::split_required_host_port("[2001:db8::1]:9349", h, p) && h == "2001:db8::1" && p == 9349);
        HP_CHECK(required_refused("2001:db8::1"));
        HP_CHECK(required_refused("2001:db8::1:9349"));
        HP_CHECK(required_refused("[::1]"));
        HP_CHECK(required_refused("92.53.224.27:"));
        HP_CHECK(required_refused("92.53.224.27:abc"));
        HP_CHECK(required_refused("92.53.224.27:9349:"));
        HP_CHECK(required_refused("[1.2.3.4]junk:9349"));
        HP_CHECK(required_refused("[::1]:9349:9350"));
        HP_CHECK(required_refused("[::1]:9349abc"));
    }
    if (hp_failures == 0)
        std::cout << "bch host_port_args KAT: all checks passed\n";
    return hp_failures;
}
