// src/c2pool/test_settings_cli_scan.cpp
//
// Mechanical coverage for the catalog-driven CLI scanner (M0b). The highest-
// consequence risk in the wiring is scan_cli UNDER-MARKING a flag: a missed CLI
// key would let a settings-file value override the command line (precedence
// inversion on a live config). This test iterates EVERY catalog alias of every
// binary, synthesizes an argv per its alias style, and asserts scan_cli marks
// exactly that canonical key -- so full alias coverage == full flag coverage
// (the bidirectional tripwire guarantees alias-set == accepted-flag-set).
//
// It also pins the value-capture and tri-state mapping used by the resolved dump.
// Qt-free, boost-free; links only core/settings_cli + settings_file + param_catalog.
#include <cassert>
#include <cstring>
#include <iostream>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "core/param_catalog.hpp"
#include "core/settings_cli.hpp"
#include "core/settings_file.hpp"

using namespace c2pool::catalog;
using namespace c2pool::settings;

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (cond) { std::cout << "ok:   " << msg << "\n"; } \
    else { std::cout << "FAIL: " << msg << "\n"; ++g_fail; } } while (0)

// Synthesize a representative argv for one alias and assert its canon is marked.
static void cover_alias(Bin bin, const Alias& a, const std::string& canon,
                        const ParamRow& row) {
    std::string tok = a.spelling;
    std::vector<std::string> toks;
    switch (a.style) {
        case AliasStyle::VALUE:
        case AliasStyle::VALUE_HOSTPORT_COMBINED:
            toks = {tok, "X"}; break;
        case AliasStyle::TWO_ARGS:
            toks = {tok, "A", "B"}; break;
        case AliasStyle::SHORT:
            if (row.type == PType::BOOL || row.type == PType::TRISTATE_BOOL) toks = {tok};
            else toks = {tok, "X"};
            break;
        case AliasStyle::FLAG:
        case AliasStyle::FLAG_NO_PREFIX:
            toks = {tok}; break;
        case AliasStyle::FLAG_OPT_EQFALSE:
            toks = {tok}; break;  // bare form => True
    }
    std::vector<std::string> store; store.push_back("prog");
    for (auto& t : toks) store.push_back(t);
    std::vector<char*> ptrs; for (auto& s : store) ptrs.push_back(const_cast<char*>(s.c_str()));

    CliTracker tr; ResolvedConfig rc; rc.seed_compiled_defaults(coin_of_bin(bin));
    scan_cli(static_cast<int>(ptrs.size()), ptrs.data(), bin, tr, rc);
    CHECK(tr.has(canon), std::string(bin_name(bin)) + " " + tok + " -> marks " + canon);
}

int main() {
    // (1) EXHAUSTIVE alias coverage: every catalog alias of every binary is
    //     recognised by scan_cli and marks its canonical key.
    const Bin bins[] = {Bin::BIN_DASH, Bin::BIN_LTC, Bin::BIN_BTC, Bin::BIN_DGB, Bin::BIN_BCH};
    int alias_count = 0;
    for (Bin b : bins) {
        for (const auto& row : all_params()) {
            for (const auto& a : row.aliases) {
                if (a.binary != b) continue;
                ++alias_count;
                cover_alias(b, a, row.canon, row);
            }
        }
    }
    std::cout << "-- covered " << alias_count << " aliases across 5 binaries\n";

    // (2) VALUE capture: a VALUE flag mirrors its token with Source::Cli.
    {
        std::vector<std::string> s = {"prog", "--web-port", "9099"};
        std::vector<char*> p; for (auto& x : s) p.push_back(const_cast<char*>(x.c_str()));
        CliTracker tr; ResolvedConfig rc; rc.seed_compiled_defaults(C_DASH);
        scan_cli((int)p.size(), p.data(), Bin::BIN_DASH, tr, rc);
        CHECK(rc.get_string("web.port").value_or("") == "9099", "dash --web-port 9099 -> web.port=9099");
        CHECK(rc.source_of("web.port") == Source::Cli, "dash --web-port source=cli");
    }

    // (3) TRI-STATE mapping: FLAG_OPT_EQFALSE bare => True, =false => False.
    {
        std::vector<std::string> s = {"prog", "--embedded-serve-mempool-txs=false"};
        std::vector<char*> p; for (auto& x : s) p.push_back(const_cast<char*>(x.c_str()));
        CliTracker tr; ResolvedConfig rc; rc.seed_compiled_defaults(C_DASH);
        scan_cli((int)p.size(), p.data(), Bin::BIN_DASH, tr, rc);
        CHECK(rc.get_tri("embedded.serve_mempool_txs") == TriBool::False,
              "dash --embedded-serve-mempool-txs=false -> TriBool::False");
    }
    {
        std::vector<std::string> s = {"prog", "--embedded-serve-mempool-txs"};
        std::vector<char*> p; for (auto& x : s) p.push_back(const_cast<char*>(x.c_str()));
        CliTracker tr; ResolvedConfig rc; rc.seed_compiled_defaults(C_DASH);
        scan_cli((int)p.size(), p.data(), Bin::BIN_DASH, tr, rc);
        CHECK(rc.get_tri("embedded.serve_mempool_txs") == TriBool::True,
              "dash --embedded-serve-mempool-txs (bare) -> TriBool::True");
    }
    // (3b) DGB: the S2 lever has its own key. --embedded-serve-mempool-body
    //      sets embedded.serve_mempool_body (bare/=true True, =false False);
    //      --embedded-serve-mempool-txs leaves it Unset (S1 only).
    {
        const std::pair<const char*, TriBool> cases[] = {
            {"--embedded-serve-mempool-body", TriBool::True},
            {"--embedded-serve-mempool-body=true", TriBool::True},
            {"--embedded-serve-mempool-body=false", TriBool::False},
        };
        for (const auto& [flag, want] : cases) {
            std::vector<std::string> s = {"prog", flag};
            std::vector<char*> p; for (auto& x : s) p.push_back(const_cast<char*>(x.c_str()));
            CliTracker tr; ResolvedConfig rc; rc.seed_compiled_defaults(C_DGB);
            scan_cli((int)p.size(), p.data(), Bin::BIN_DGB, tr, rc);
            CHECK(rc.get_tri("embedded.serve_mempool_body") == want,
                  std::string("dgb ") + flag + " -> embedded.serve_mempool_body");
            CHECK(rc.get_tri("embedded.serve_mempool_txs") == TriBool::Unset,
                  std::string("dgb ") + flag + " leaves embedded.serve_mempool_txs Unset");
        }
        std::vector<std::string> s = {"prog", "--embedded-serve-mempool-txs"};
        std::vector<char*> p; for (auto& x : s) p.push_back(const_cast<char*>(x.c_str()));
        CliTracker tr; ResolvedConfig rc; rc.seed_compiled_defaults(C_DGB);
        scan_cli((int)p.size(), p.data(), Bin::BIN_DGB, tr, rc);
        CHECK(rc.get_tri("embedded.serve_mempool_txs") == TriBool::True,
              "dgb --embedded-serve-mempool-txs -> embedded.serve_mempool_txs True");
        CHECK(rc.get_tri("embedded.serve_mempool_body") == TriBool::Unset,
              "dgb --embedded-serve-mempool-txs leaves embedded.serve_mempool_body Unset");
        CHECK(!tr.has("embedded.serve_mempool_body"),
              "dgb --embedded-serve-mempool-txs does not mark embedded.serve_mempool_body");
    }

    // (4) FLAG_NO_PREFIX maps to False on its row (the --no-* forms).
    {
        std::vector<std::string> s = {"prog", "--no-embedded-doge"};
        std::vector<char*> p; for (auto& x : s) p.push_back(const_cast<char*>(x.c_str()));
        CliTracker tr; ResolvedConfig rc; rc.seed_compiled_defaults(C_LTC);
        scan_cli((int)p.size(), p.data(), Bin::BIN_LTC, tr, rc);
        CHECK(rc.get_tri("embedded.doge_enabled") == TriBool::False,
              "ltc --no-embedded-doge -> embedded.doge_enabled=False");
    }

    // (5) COMPILE_TIME_READONLY (meta.settings_path) is marked but never mirrored
    //     into rc (so the dump cannot vary by path).
    {
        std::vector<std::string> s = {"prog", "--settings", "/tmp/x.toml", "--web-port", "7"};
        std::vector<char*> p; for (auto& x : s) p.push_back(const_cast<char*>(x.c_str()));
        CliTracker tr; ResolvedConfig rc; rc.seed_compiled_defaults(C_DASH);
        scan_cli((int)p.size(), p.data(), Bin::BIN_DASH, tr, rc);
        CHECK(!rc.has("meta.settings_path"), "dash --settings PATH not mirrored into rc");
        CHECK(rc.get_string("web.port").value_or("") == "7",
              "dash --settings PATH consumes its value token (web-port still parsed)");
    }

    // (6) TWO_ARGS consumes two tokens (--dump-mn-checkpoint H FILE) without
    //     leaking the FILE token as a stray positional/flag.
    {
        std::vector<std::string> s = {"prog", "--dump-mn-checkpoint", "1000", "out.bin", "--run"};
        std::vector<char*> p; for (auto& x : s) p.push_back(const_cast<char*>(x.c_str()));
        CliTracker tr; ResolvedConfig rc; rc.seed_compiled_defaults(C_DASH);
        scan_cli((int)p.size(), p.data(), Bin::BIN_DASH, tr, rc);
        CHECK(tr.has("utility.dump_mn_checkpoint"), "dash --dump-mn-checkpoint marks canon");
        CHECK(tr.has("meta.run"), "dash --run after TWO_ARGS still recognised (H FILE consumed)");
    }

    // (7) An enum row with the --flag / --flag=VALUE spelling (--stratum-http):
    //     the bare flag mirrors "true", an inline value is kept as written.
    for (const auto& [arg, want] : std::vector<std::pair<std::string, std::string>>{
             {"--stratum-http", "true"}, {"--stratum-http=false", "false"},
             {"--stratum-http=auto", "auto"}, {"--stratum-http=on", "on"}}) {
        std::vector<std::string> s = {"prog", arg, "--web-port", "7"};
        std::vector<char*> p; for (auto& x : s) p.push_back(const_cast<char*>(x.c_str()));
        CliTracker tr; ResolvedConfig rc; rc.seed_compiled_defaults(C_LTC);
        scan_cli((int)p.size(), p.data(), Bin::BIN_LTC, tr, rc);
        CHECK(tr.has("stratum.http"), "ltc " + arg + " marks stratum.http");
        CHECK(rc.get_string("stratum.http").value_or("") == want, "ltc " + arg + " -> stratum.http=" + want);
        CHECK(rc.source_of("stratum.http") == Source::Cli, "ltc " + arg + " source=cli");
        CHECK(rc.get_string("web.port").value_or("") == "7", "ltc " + arg + " consumes no value token");
    }

    // (8) The TLS stratum listener's three VALUE rows (--stratum-tls,
    //     --stratum-tls-cert, --stratum-tls-key) on every binary that has a
    //     settings file: each consumes its value and lands in its key.
    for (const auto& [bin, coin, name] : std::vector<std::tuple<Bin, CoinBit, std::string>>{
             {Bin::BIN_LTC, C_LTC, "ltc"}, {Bin::BIN_DASH, C_DASH, "dash"}, {Bin::BIN_BTC, C_BTC, "btc"},
             {Bin::BIN_DGB, C_DGB, "dgb"}, {Bin::BIN_BCH, C_BCH, "bch"}}) {
        std::vector<std::string> s = {"prog", "--stratum-tls", "0.0.0.0:3334", "--stratum-tls-cert",
                                      "/etc/c2pool/fullchain.pem", "--stratum-tls-key",
                                      "/etc/c2pool/privkey.pem", "--stratum-http-budget", "7"};
        std::vector<char*> p; for (auto& x : s) p.push_back(const_cast<char*>(x.c_str()));
        CliTracker tr; ResolvedConfig rc; rc.seed_compiled_defaults(coin);
        scan_cli((int)p.size(), p.data(), bin, tr, rc);
        CHECK(rc.get_string("stratum.tls_bind").value_or("") == "0.0.0.0:3334", name + " --stratum-tls -> stratum.tls_bind");
        CHECK(rc.get_string("stratum.tls_cert").value_or("") == "/etc/c2pool/fullchain.pem", name + " --stratum-tls-cert -> stratum.tls_cert");
        CHECK(rc.get_string("stratum.tls_key").value_or("") == "/etc/c2pool/privkey.pem", name + " --stratum-tls-key -> stratum.tls_key");
        CHECK(rc.source_of("stratum.tls_bind") == Source::Cli && rc.source_of("stratum.tls_key") == Source::Cli,
              name + " TLS keys source=cli");
        CHECK(rc.get_string("stratum.http_budget").value_or("") == "7", name + " TLS flags consume one value each");
    }

    // (9) The four TLS limit rows: each consumes its value on every binary
    //     with a settings file.
    for (const auto& [bin, coin, name] : std::vector<std::tuple<Bin, CoinBit, std::string>>{
             {Bin::BIN_LTC, C_LTC, "ltc"}, {Bin::BIN_DASH, C_DASH, "dash"}, {Bin::BIN_BTC, C_BTC, "btc"},
             {Bin::BIN_DGB, C_DGB, "dgb"}, {Bin::BIN_BCH, C_BCH, "bch"}}) {
        std::vector<std::string> s = {"prog", "--stratum-tls-rate-per-ip", "2.5", "--stratum-tls-burst-per-ip", "40",
                                      "--stratum-tls-handshakes", "64", "--stratum-tls-handshakes-per-ip", "16",
                                      "--stratum-http-budget", "7"};
        std::vector<char*> p; for (auto& x : s) p.push_back(const_cast<char*>(x.c_str()));
        CliTracker tr; ResolvedConfig rc; rc.seed_compiled_defaults(coin);
        scan_cli((int)p.size(), p.data(), bin, tr, rc);
        CHECK(rc.get_string("stratum.tls_rate_per_ip").value_or("") == "2.5", name + " --stratum-tls-rate-per-ip");
        CHECK(rc.get_string("stratum.tls_burst_per_ip").value_or("") == "40", name + " --stratum-tls-burst-per-ip");
        CHECK(rc.get_string("stratum.tls_handshakes").value_or("") == "64", name + " --stratum-tls-handshakes");
        CHECK(rc.get_string("stratum.tls_handshakes_per_ip").value_or("") == "16", name + " --stratum-tls-handshakes-per-ip");
        CHECK(rc.source_of("stratum.tls_handshakes") == Source::Cli, name + " TLS limits source=cli");
        CHECK(rc.get_string("stratum.http_budget").value_or("") == "7", name + " TLS limits consume one value each");
    }

    // (10) --analytics-id ID on every binary with a settings file: the value is
    //     captured into web.analytics_id with Source::Cli (so a settings-file
    //     web.analytics_id never overrides it), and it is off (empty) when absent.
    for (Bin b : bins) {
        const std::string name = bin_name(b);
        {
            std::vector<std::string> s = {"prog", "--analytics-id", "G-TEST1234"};
            std::vector<char*> p; for (auto& x : s) p.push_back(const_cast<char*>(x.c_str()));
            CliTracker tr; ResolvedConfig rc; rc.seed_compiled_defaults(coin_of_bin(b));
            scan_cli((int)p.size(), p.data(), b, tr, rc);
            CHECK(tr.has("web.analytics_id"), name + " --analytics-id marks web.analytics_id");
            CHECK(rc.get_string("web.analytics_id").value_or("") == "G-TEST1234",
                  name + " --analytics-id G-TEST1234 -> web.analytics_id=G-TEST1234");
            CHECK(rc.source_of("web.analytics_id") == Source::Cli, name + " --analytics-id source=cli");
        }
        {
            std::vector<std::string> s = {"prog"};
            std::vector<char*> p; for (auto& x : s) p.push_back(const_cast<char*>(x.c_str()));
            CliTracker tr; ResolvedConfig rc; rc.seed_compiled_defaults(coin_of_bin(b));
            scan_cli((int)p.size(), p.data(), b, tr, rc);
            const ParamRow* row = find_by_canon("web.analytics_id");
            CHECK(!tr.has("web.analytics_id") && !rc.has("web.analytics_id")
                      && row && row->default_literal.empty(),
                  name + " no --analytics-id -> web.analytics_id unset, compiled default off (empty)");
        }
    }

    // (11) --external-ip ADDR on every binary with a settings file: captured
    //      into web.external_ip with Source::Cli; the row applies to all five
    //      coins and is empty (looked up at start) by default.
    {
        const ParamRow* row = find_by_canon("web.external_ip");
        CHECK(row != nullptr && row->default_literal.empty(), "web.external_ip default is empty");
        for (Bin b : bins) {
            const std::string name = bin_name(b);
            CHECK(row != nullptr && row->applies_to(coin_of_bin(b)), name + " web.external_ip applies");
            std::vector<std::string> s = {"prog", "--external-ip", "pool.example.com"};
            std::vector<char*> p; for (auto& x : s) p.push_back(const_cast<char*>(x.c_str()));
            CliTracker tr; ResolvedConfig rc; rc.seed_compiled_defaults(coin_of_bin(b));
            scan_cli((int)p.size(), p.data(), b, tr, rc);
            CHECK(tr.has("web.external_ip"), name + " --external-ip marks web.external_ip");
            CHECK(rc.get_string("web.external_ip").value_or("") == "pool.example.com",
                  name + " --external-ip pool.example.com -> web.external_ip=pool.example.com");
            CHECK(rc.source_of("web.external_ip") == Source::Cli, name + " --external-ip source=cli");
        }
    }

    // (12) --web-local-auth token|loopback on every binary with a settings file:
    //      captured into web.local_auth with Source::Cli, token by default.
    //      --web-local-host NAME consumes its value and is not mirrored (it is
    //      command line only).
    {
        const ParamRow* row = find_by_canon("web.local_auth");
        CHECK(row != nullptr && row->default_literal == "token", "web.local_auth default is token");
        const ParamRow* host = find_by_canon("web.local_host");
        CHECK(host != nullptr && host->is_compile_readonly(), "web.local_host is no settings-file key");
        for (Bin b : bins) {
            const std::string name = bin_name(b);
            CHECK(row != nullptr && row->applies_to(coin_of_bin(b)), name + " web.local_auth applies");
            std::vector<std::string> s = {"prog", "--web-local-host", "--x", "--web-local-auth", "loopback"};
            std::vector<char*> p; for (auto& x : s) p.push_back(const_cast<char*>(x.c_str()));
            CliTracker tr; ResolvedConfig rc; rc.seed_compiled_defaults(coin_of_bin(b));
            scan_cli((int)p.size(), p.data(), b, tr, rc);
            CHECK(tr.has("web.local_auth"), name + " --web-local-auth marks web.local_auth");
            CHECK(rc.get_string("web.local_auth").value_or("") == "loopback",
                  name + " --web-local-auth loopback -> web.local_auth=loopback");
            CHECK(rc.source_of("web.local_auth") == Source::Cli, name + " --web-local-auth source=cli");
            CHECK(!rc.has("web.local_host"), name + " --web-local-host is not mirrored");
        }
    }

    // (9) --redistribute's default is split (unattributable work pays the node
    //     owner and the donation half and half) on DASH and LTC;
    //     --redistribute pplns still selects the old mode.
    {
        const ParamRow* row = find_by_canon("money.redistribute");
        CHECK(row != nullptr && row->default_literal == "split", "money.redistribute default is split");
        CHECK(row != nullptr && row->applies_to(C_DASH) && row->applies_to(C_LTC),
              "money.redistribute applies to DASH and LTC");
        std::vector<std::string> s = {"prog", "--redistribute", "pplns"};
        std::vector<char*> p; for (auto& x : s) p.push_back(const_cast<char*>(x.c_str()));
        CliTracker tr; ResolvedConfig rc; rc.seed_compiled_defaults(C_LTC);
        scan_cli((int)p.size(), p.data(), Bin::BIN_LTC, tr, rc);
        CHECK(rc.get_string("money.redistribute").value_or("") == "pplns", "ltc --redistribute pplns -> pplns");
    }

    if (g_fail == 0) std::cout << "\ntest_settings_cli_scan: ALL PASS\n";
    else std::cout << "\ntest_settings_cli_scan: " << g_fail << " FAILURE(S)\n";
    return g_fail == 0 ? 0 : 1;
}
