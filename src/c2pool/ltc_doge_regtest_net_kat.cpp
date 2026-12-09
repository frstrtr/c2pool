// SPDX-License-Identifier: AGPL-3.0-or-later
// KAT: LTC/DOGE daemon network identity (P2P magic + default port), incl. regtest.
// FAILS on master: ltc_doge_chain_net.hpp does not exist there (compile red),
// and the main_ltc.cpp table had no regtest row at all.
#include <c2pool/ltc_doge_chain_net.hpp>
#include <impl/ltc/address_encoding.hpp>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

using namespace c2pool::ltc_doge;

static int g_fail = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); ++g_fail; } } while (0)

// main_ltc.cpp's argument loop: the --regtest branch ends with `continue`.
// Without it the argument fell through to "Unknown argument: --regtest" and
// the node exited 1 at start (every --regtest run, e.g. the G3b harness).
// A source pin, because this KAT links nothing; the run itself is the ctest
// ltc_regtest_flag_parses (c2pool-ltc --regtest --help, rc 0).
static void regtest_flag_is_consumed()
{
    std::ifstream f(MAIN_LTC_CPP);
    CHECK(f.good());
    std::stringstream ss;
    ss << f.rdbuf();
    const std::string src = ss.str();
    const auto at = src.find("arg == \"--regtest\"");
    CHECK(at != std::string::npos);
    if (at == std::string::npos) return;
    const auto open = src.find('{', at);
    int depth = 0;
    size_t close = std::string::npos;
    for (size_t i = open; i != std::string::npos && i < src.size(); ++i) {
        if (src[i] == '{') ++depth;
        else if (src[i] == '}' && --depth == 0) { close = i; break; }
    }
    CHECK(close != std::string::npos);
    if (close == std::string::npos) return;
    const std::string body = src.substr(open, close - open);
    CHECK(body.find("coin_regtest = true;") != std::string::npos);
    const auto cont = body.rfind("continue;");
    CHECK(cont != std::string::npos);
    // `continue` is the branch's last statement.
    if (cont != std::string::npos)
        CHECK(body.find_first_not_of(" \t\r\n", cont + 9) == std::string::npos);
}

int main()
{
    regtest_flag_is_consumed();
    // The local daemon (protected peer) only from an explicit configuration:
    // nothing configured (port -1 unset, 0 disabled) -> none, never a default
    // 127.0.0.1 dial.
    CHECK(!local_daemon_target("", -1, "127.0.0.1", 9333).has_value());
    CHECK(!local_daemon_target("", 0, "127.0.0.1", 9333).has_value());
    CHECK((local_daemon_target("192.168.86.197", -1, "127.0.0.1", 9333)
           == std::make_pair(std::string("192.168.86.197"), uint16_t{9333})));
    CHECK((local_daemon_target("192.168.86.197", 9444, "127.0.0.1", 9333)
           == std::make_pair(std::string("192.168.86.197"), uint16_t{9444})));
    CHECK((local_daemon_target("", 9444, "10.0.0.1", 9333)
           == std::make_pair(std::string("10.0.0.1"), uint16_t{9444})));

    // DOGE (a merged chain) the same: no --doge-p2p-*, --merged-coind-p2p-*
    // or spec P2P port -> none, never the RPC host at 22556.
    using P = std::pair<std::string, uint16_t>;
    CHECK(!merged_daemon_target("DOGE", "", 0, "", -1, "127.0.0.1", 22556).has_value());
    CHECK(!merged_daemon_target("DOGE", "", 0, "", -1, "", 22556).has_value());
    CHECK((merged_daemon_target("DOGE", "192.168.86.24", 0, "", -1, "127.0.0.1", 22556)
           == P("192.168.86.24", 22556)));
    CHECK((merged_daemon_target("DOGE", "", 22557, "", -1, "10.0.0.2", 22556)
           == P("10.0.0.2", 22557)));
    CHECK((merged_daemon_target("DOGE", "", 0, "192.168.86.25", -1, "127.0.0.1", 22556)
           == P("192.168.86.25", 22556)));
    CHECK((merged_daemon_target("DOGE", "", 0, "", 22558, "10.0.0.3", 22556)
           == P("10.0.0.3", 22558)));
    CHECK((merged_daemon_target("DOGE", "192.168.86.24", 22559, "192.168.86.25", 22558, "127.0.0.1", 22556)
           == P("192.168.86.24", 22559)));   // the DOGE flags first
    CHECK(!merged_daemon_target("NMC", "192.168.86.24", 22559, "", -1, "127.0.0.1", 8334).has_value());

    // Pre-existing rows: byte-identical to the old main_ltc.cpp lambdas.
    CHECK(p2p_magic_hex("LTC",  false, false, false) == "fbc0b6db");
    CHECK(p2p_magic_hex("ltc",  true,  false, false) == "fdd2c8f1");
    CHECK(p2p_magic_hex("DOGE", false, false, false) == "c0c0c0c0");
    CHECK(p2p_magic_hex("doge", true,  false, false) == "fcc1b7dc");
    CHECK(p2p_magic_hex("DOGE", true,  true,  false) == "d4a1f4a1");
    CHECK(p2p_magic_hex("DOGE", false, true,  false) == "c0c0c0c0"); // t4a needs --testnet
    CHECK(p2p_port("LTC",  false, false, false) == 9333);
    CHECK(p2p_port("LTC",  true,  false, false) == 19335);
    CHECK(p2p_port("DOGE", false, false, false) == 22556);
    CHECK(p2p_port("DOGE", true,  false, false) == 44556);
    CHECK(p2p_port("DOGE", true,  true,  false) == 22556);

    // New regtest rows: fabfb5da for both coins; regtest beats testnet and t4a.
    for (bool tn : {false, true})
        for (bool t4a : {false, true}) {
            CHECK(p2p_magic_hex("LTC",  tn, t4a, true) == "fabfb5da");
            CHECK(p2p_magic_hex("DOGE", tn, t4a, true) == "fabfb5da");
            CHECK(p2p_port("LTC",  tn, t4a, true) == 19444);
            CHECK(p2p_port("DOGE", tn, t4a, true) == 18444);
        }

    // Non-LTC/DOGE symbols are not ours: caller falls through to its own table.
    CHECK(p2p_magic_hex("BTC", false, false, true).empty());
    CHECK(p2p_port("DGB", true, false, true) == 0);

    // LTC stratum payout acceptance (#961 door). Mainnet/testnet unchanged;
    // --regtest publishes litecoind regtest bech32 "rltc" (was "tltc" -> every
    // rltc1 payout door-rejected), same version bytes as testnet.
    {
        using V8 = std::vector<uint8_t>;
        using VS = std::vector<std::string>;
        auto m = ltc::address_acceptance(false);
        CHECK(m.p2pkh_versions == V8{48} && m.p2sh_versions == (V8{50, 5}) && m.bech32_hrps == VS{"ltc"});
        auto t = ltc::address_acceptance(true);
        CHECK(t.p2pkh_versions == V8{111} && t.p2sh_versions == (V8{196, 58}) && t.bech32_hrps == VS{"tltc"});
        CHECK(ltc::address_acceptance(true, false).bech32_hrps == VS{"tltc"});
        for (bool tn : {false, true}) {
            auto r = ltc::address_acceptance(tn, true);
            CHECK(r.p2pkh_versions == V8{111});
            CHECK(r.p2sh_versions == (V8{196, 58}));
            CHECK(r.bech32_hrps == VS{"rltc"});
        }
        CHECK(std::string(ltc::address_encoding(true, true).hrp_bare) == "rltc");
        CHECK(std::string(ltc::address_encoding(true).hrp_bare) == "tltc");
    }

    if (g_fail) { std::printf("ltc_doge_regtest_net_kat: %d FAIL\n", g_fail); return 1; }
    std::printf("ltc_doge_regtest_net_kat: ALL PASS\n");
    return 0;
}
