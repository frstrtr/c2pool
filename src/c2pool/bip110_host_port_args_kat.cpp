// SPDX-License-Identifier: AGPL-3.0-or-later
//
// #965 call-site pins for main_bip110.cpp's HOST:PORT splits
// (src/impl/bip110/host_port_args.hpp):
//   - --peer / --http / --stratum [HOST:]PORT
//   - --sharechain-addnode HOST:PORT (port required)
// v4 / host-name values split as before; a v6 host needs brackets to carry a
// port ("[v6]:PORT"); an unbracketed value with two or more colons is a host
// with no port. Rides the allowlisted bip110_broadcaster_kat (its main() calls
// run_host_port_args_checks()).

#include <cstdint>
#include <cstdio>
#include <stdexcept>
#include <string>

#include <impl/bip110/host_port_args.hpp>

namespace {
int hp_fail = 0;
void hp_expect(const char* what, bool ok)
{
    std::printf("  [%s] %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) ++hp_fail;
}

// split_required_host_port on a value it refuses: false, no exception, host
// and port unchanged (main prints "--sharechain-addnode requires HOST:PORT").
bool required_refused(const char* v)
{
    std::string h = "keep";
    uint16_t p = 7;
    try {
        if (bip110::split_required_host_port(v, h, p))
            return false;
    } catch (...) {
        return false;
    }
    return h == "keep" && p == 7;
}

// split_bind_arg on a value it refuses: false, no exception, host and port
// unchanged (main prints "<flag> malformed (want [HOST:]PORT): <value>" and
// exits with code 2).
bool bind_refused(const char* v)
{
    std::string h = "keep";
    uint16_t p = 7;
    try {
        if (bip110::split_bind_arg(v, h, p))
            return false;
    } catch (...) {
        return false;
    }
    return h == "keep" && p == 7;
}
} // namespace

int run_host_port_args_checks()
{
    {
        std::string h = "127.0.0.1";
        uint16_t p = 8333;
        hp_expect("--peer bare PORT keeps the host",
                  bip110::split_bind_arg("18333", h, p) && h == "127.0.0.1" && p == 18333);
        hp_expect("--peer v4 HOST:PORT",
                  bip110::split_bind_arg("192.168.1.9:8333", h, p) && h == "192.168.1.9" && p == 8333);
        hp_expect("--peer host-name HOST:PORT",
                  bip110::split_bind_arg("node.example:8333", h, p) && h == "node.example" && p == 8333);
        hp_expect("--peer [v6]:PORT strips the brackets",
                  bip110::split_bind_arg("[2001:db8::1]:8333", h, p) && h == "2001:db8::1" && p == 8333);
        hp_expect("--http [::]:PORT",
                  bip110::split_bind_arg("[::]:9080", h, p) && h == "::" && p == 9080);
        hp_expect("--stratum v4 HOST:PORT",
                  bip110::split_bind_arg("0.0.0.0:9336", h, p) && h == "0.0.0.0" && p == 9336);
        hp_expect("--stratum [::1]:PORT",
                  bip110::split_bind_arg("[::1]:9336", h, p) && h == "::1" && p == 9336);
        hp_expect("--stratum 0 (listener off)", bip110::split_bind_arg("0", h, p) && p == 0);
        hp_expect("--http :PORT gives an empty host, as before",
                  bip110::split_bind_arg(":9080", h, p) && h == "" && p == 9080);
        hp_expect("--stratum HOST:PORT:junk refused, no exception", bind_refused("0.0.0.0:9336:x"));
        hp_expect("--peer [1.2.3.4] (no port) refused, no exception", bind_refused("[1.2.3.4]"));
        hp_expect("--peer malformed bracket refused, no exception", bind_refused("[1.2.3.4]junk"));
        hp_expect("--peer [v6]:PORT:junk refused, no exception", bind_refused("[::1]:8333:9"));
        hp_expect("--peer bare v6 (no port) refused, no exception", bind_refused("::1"));
        hp_expect("--peer [v6] (no port) refused, no exception", bind_refused("[::1]"));
        hp_expect("--peer unbracketed v6:PORT refused, no exception", bind_refused("2001:db8::1:8333"));
        hp_expect("--peer v4 HOST: (empty port) refused, no exception", bind_refused("192.168.1.9:"));
        hp_expect("--http junk port refused, no exception", bind_refused("192.168.1.9:abc"));
        hp_expect("--stratum port above 65535 refused, no exception", bind_refused("70000"));
    }
    {
        std::string h;
        uint16_t p = 0;
        hp_expect("--sharechain-addnode v4 HOST:PORT",
                  bip110::split_required_host_port("192.0.2.7:9337", h, p) && h == "192.0.2.7" && p == 9337);
        hp_expect("--sharechain-addnode HOST without PORT refused",
                  !bip110::split_required_host_port("192.0.2.7", h, p));
        hp_expect("--sharechain-addnode [v6]:PORT",
                  bip110::split_required_host_port("[2001:db8::1]:9337", h, p) && h == "2001:db8::1" && p == 9337);
        hp_expect("--sharechain-addnode bare v6 refused",
                  !bip110::split_required_host_port("2001:db8::1", h, p));
        hp_expect("--sharechain-addnode unbracketed v6:PORT refused",
                  !bip110::split_required_host_port("2001:db8::1:9337", h, p));
        hp_expect("--sharechain-addnode [v6] without PORT refused",
                  !bip110::split_required_host_port("[::1]", h, p));
        hp_expect("--sharechain-addnode HOST: refused, no exception", required_refused("192.0.2.7:"));
        hp_expect("--sharechain-addnode junk port refused, no exception", required_refused("192.0.2.7:abc"));
        hp_expect("--sharechain-addnode HOST:PORT:junk refused, no exception", required_refused("192.0.2.7:9337:"));
        hp_expect("--sharechain-addnode malformed bracket refused, no exception",
                  required_refused("[1.2.3.4]junk:9337"));
        hp_expect("--sharechain-addnode [v6]:PORT:junk refused, no exception",
                  required_refused("[::1]:9337:9338"));
        hp_expect("--sharechain-addnode [v6]:PORTjunk refused, no exception",
                  required_refused("[::1]:9337abc"));
    }
    return hp_fail;
}
