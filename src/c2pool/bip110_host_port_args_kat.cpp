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

template <typename F>
bool throws_invalid_argument(F&& f)
{
    try { f(); } catch (const std::invalid_argument&) { return true; } catch (...) { return false; }
    return false;
}
} // namespace

int run_host_port_args_checks()
{
    {
        std::string h = "127.0.0.1";
        uint16_t p = 8333;
        bip110::split_bind_arg("18333", h, p);
        hp_expect("--peer bare PORT keeps the host", h == "127.0.0.1" && p == 18333);
        bip110::split_bind_arg("192.168.1.9:8333", h, p);
        hp_expect("--peer v4 HOST:PORT", h == "192.168.1.9" && p == 8333);
        bip110::split_bind_arg("node.example:8333", h, p);
        hp_expect("--peer host-name HOST:PORT", h == "node.example" && p == 8333);
        bip110::split_bind_arg("[2001:db8::1]:8333", h, p);
        hp_expect("--peer [v6]:PORT strips the brackets", h == "2001:db8::1" && p == 8333);
        bip110::split_bind_arg("[::]:9080", h, p);
        hp_expect("--http [::]:PORT", h == "::" && p == 9080);
        bip110::split_bind_arg("0.0.0.0:9336", h, p);
        hp_expect("--stratum v4 HOST:PORT", h == "0.0.0.0" && p == 9336);
        bip110::split_bind_arg("[::1]:9336", h, p);
        hp_expect("--stratum [::1]:PORT", h == "::1" && p == 9336);
        hp_expect("--peer bare v6 has no port (std::stoi throws)",
                  throws_invalid_argument([&] { bip110::split_bind_arg("::1", h, p); }));
        hp_expect("--peer v4 HOST: (empty port) throws as before",
                  throws_invalid_argument([&] { bip110::split_bind_arg("192.168.1.9:", h, p); }));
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
    }
    return hp_fail;
}
