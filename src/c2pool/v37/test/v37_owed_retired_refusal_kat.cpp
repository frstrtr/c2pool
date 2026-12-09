// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/c2pool/v37/test/v37_owed_retired_refusal_kat.cpp
// The owed-payout retirement refusal (c2pool/v37/v37_owed_retired.hpp):
//   refused   one case per start the two retired binaries accepted before:
//             the default start, --selftest, --mock-smoke, and every input of
//             the c2pool-v37-btc-dash parser (with a value where it took one);
//             each is refused with the exact text, alone, with --help added
//             before or after it (a non-empty start only: the empty start
//             plus --help is the help request), and with every other input
//             added
//   unknown   unknown flags, a --version (neither binary had one), -h, a typo
//             of --help, an empty argument and a positional are refused
//   help      exactly one argument --help is the only start not refused; the
//             help text names the binary and carries the same one line
//   text      one line, the plain statement, and no mechanism named in it
//   line      a refused start prints "REFUSED: <text>" and one newline
//   exit      kRefusedExit is free: no status either binary returned before
// ---------------------------------------------------------------------------
#include <cctype>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

#include "c2pool/v37/v37_owed_retired.hpp"

namespace {

namespace ret = ::c2pool::v37n::owed_retired;

int g_pass = 0, g_fail = 0;

void check(bool ok, const std::string& what) {
    if (ok) { ++g_pass; return; }
    ++g_fail;
    std::printf("  FAIL: %s\n", what.c_str());
}

std::string join(const std::vector<std::string>& v) {
    std::string s;
    for (const auto& x : v) s += (s.empty() ? "" : " ") + (x.empty() ? std::string("''") : x);
    return s.empty() ? std::string("(no argument)") : s;
}

const std::string kText(ret::kRetiredText);

// Every start each binary accepted before the retirement, as argv tails.
// c2pool-v37-btc: main_v37_btc.cpp (before) read only --selftest / --mock-smoke
// and printed usage for anything else.
const std::vector<std::vector<std::string>> kBtcStarts = {
    {},
    {"--selftest"},
    {"--mock-smoke"},
    {"--selftest", "--mock-smoke"},
};

// c2pool-v37-btc-dash: every input its parser accepted (main_v37_btc_dash.cpp
// before: --network .. --i-understand-mainnet), with a value where it took one.
const std::vector<std::vector<std::string>> kBtcDashInputs = {
    {"--network", "regtest"},
    {"--network", "devnet"},
    {"--network", "testnet"},
    {"--network", "mainnet"},
    {"--daemon-rpc", "127.0.0.1:1"},
    {"--coin-rpc-auth", "dash.conf"},
    {"--stratum-bind", "127.0.0.1:1"},
    {"--p2p-bind", "127.0.0.1:1"},
    {"--peer", "127.0.0.1:1"},
    {"--drops-enrol", std::string(64, 'a')},
    {"--carrier-synthetic-index", "1"},
    {"--carrier-index-horizon", "1"},
    {"--carrier-index-patience-ms", "1"},
    {"--settle-db", "settle_db"},
    {"--d-conf", "1"},
    {"--poll-ms", "1"},
    {"--oracle-patience-ms", "1"},
    {"--i-understand-mainnet"},
};

const std::vector<std::vector<std::string>> kOtherStarts = {
    {"--version"},
    {"-h"},
    {"--hlep"},
    {"--help="},
    {"--HELP"},
    {"help"},
    {""},
    {"--bogus-flag"},
    {"--help", "--help"},
    {std::string(4096, 'x')},
};

void refused(const std::vector<std::string>& args, const std::string& what) {
    const std::string r = ret::start_refusal(args);
    check(r == kText, what + ": " + join(args) + " is refused with the exact text");
    check(!ret::help_request(args), what + ": " + join(args) + " is not a help request");
}

void case_refused_btc() {
    for (const auto& s : kBtcStarts) {
        refused(s, "c2pool-v37-btc");
        // The empty start plus --help IS the help request ({"--help"}); case_help
        // checks that one. Add --help only to a non-empty start.
        if (s.empty()) continue;
        auto a = s; a.insert(a.begin(), "--help"); refused(a, "c2pool-v37-btc +--help before");
        auto b = s; b.push_back("--help");          refused(b, "c2pool-v37-btc +--help after");
    }
}

void case_refused_btc_dash() {
    refused({}, "c2pool-v37-btc-dash default live start");
    std::vector<std::string> all;
    for (const auto& in : kBtcDashInputs) {
        refused(in, "c2pool-v37-btc-dash input");
        auto a = in; a.insert(a.begin(), "--help"); refused(a, "c2pool-v37-btc-dash input +--help before");
        auto b = in; b.push_back("--help");          refused(b, "c2pool-v37-btc-dash input +--help after");
        all.insert(all.end(), in.begin(), in.end());
    }
    refused(all, "c2pool-v37-btc-dash every input at once");
    auto with_help = all; with_help.push_back("--help");
    refused(with_help, "c2pool-v37-btc-dash every input at once +--help");
    check(kBtcDashInputs.size() == 18, "the btc-dash table holds all 15 flags (network x4)");
}

void case_unknown() {
    for (const auto& s : kOtherStarts) refused(s, "other start");
}

void case_help() {
    const std::vector<std::string> h = {"--help"};
    check(ret::help_request(h), "--help alone is the help request");
    check(ret::start_refusal(h).empty(), "--help alone is not refused");
    for (const char* bin : {"c2pool-v37-btc", "c2pool-v37-btc-dash"}) {
        const std::string t = ret::help_text(bin);
        check(t.rfind(std::string(bin) + ": " + kText + "\n", 0) == 0,
              std::string(bin) + " help text starts with the binary name and the retirement line");
        check(!t.empty() && t.back() == '\n', std::string(bin) + " help text ends with a newline");
        check(t.find("--help") != std::string::npos, std::string(bin) + " help text names --help");
    }
}

std::string lower(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

void case_text() {
    check(!kText.empty(), "the text is not empty");
    check(kText.find('\n') == std::string::npos && kText.find('\r') == std::string::npos, "the text is one line");
    check(kText.find("no longer starts mining or payout") != std::string::npos, "the text says no mining or payout starts");
    check(kText.find("the owed payout is retired") != std::string::npos, "the text says the owed payout is retired");
    check(kText.find("Path B is the only v37 mode") != std::string::npos, "the text says Path B is the only v37 mode");
    const std::string l = lower(kText);
    for (const char* m : {"ledger", "settle", "finaliz", "digest", "store", "fence", "floor", "coinbase",
                          "w4", "w5", "w6", "h_min", "k_floor", "c2pool_", ".hpp", "::", "#", "selftest",
                          "receipt", "carrier", "stratum", "exit"}) {
        check(l.find(m) == std::string::npos, std::string("the text names no mechanism: no \"") + m + "\"");
    }
}

void case_line() {
    const std::string line = ret::refusal_line(kText);
    check(line == "REFUSED: " + kText + "\n", "the refused line is REFUSED: <text> and one newline");
    std::size_t nl = 0;
    for (char c : line) nl += (c == '\n');
    check(nl == 1, "the refused line is one line");
}

void case_exit() {
    check(ret::kRefusedExit != 0, "a refused start exits non-zero");
    for (int used : {0, 1, 2}) check(ret::kRefusedExit != used, "exit status free in c2pool-v37-btc (before: 0, 1, 2)");
    for (int used : {0, 2, 3, 4, 5, 6, 7, 8, 9, 10})
        check(ret::kRefusedExit != used, "exit status free in c2pool-v37-btc-dash (before: 0, 2..10)");
}

void case_args_of() {
    const char* argv[] = {"c2pool-v37-btc", "--help", nullptr};
    const auto a = ret::args_of(2, argv);
    check(a.size() == 1 && a[0] == "--help", "args_of skips the program name");
    check(ret::args_of(1, argv).empty(), "args_of of the bare program name is empty (refused start)");
    check(ret::args_of(0, argv).empty(), "args_of with argc 0 is empty (refused start)");
    check(!ret::start_refusal(ret::args_of(1, argv)).empty(), "the bare program name is refused");
}

}  // namespace

int main() {
    case_refused_btc();
    case_refused_btc_dash();
    case_unknown();
    case_help();
    case_text();
    case_line();
    case_exit();
    case_args_of();
    std::printf("v37_owed_retired_refusal_kat: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
