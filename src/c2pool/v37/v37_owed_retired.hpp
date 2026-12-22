// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/c2pool/v37/v37_owed_retired.hpp
// The owed-payout retirement refusal (pure; no flag lifts it).
//
// The owed payout is retired and Path B is the only v37 mode. The two binaries
// that carried the owed payout, c2pool-v37-btc and c2pool-v37-btc-dash, no
// longer start mining, stratum, settlement or payout. Their main() calls
// start_refusal() FIRST, before anything is constructed:
//   start_refusal  every start is refused with kRetiredText, except the one
//                  help request (exactly one argument, --help). Refused, in
//                  particular, are the starts each binary accepted before:
//                    c2pool-v37-btc       the default start (no argument),
//                                         --selftest, --mock-smoke, and any
//                                         other argument
//                    c2pool-v37-btc-dash  the default live start (no
//                                         argument) and every input its parser
//                                         accepted: --network, --daemon-rpc,
//                                         --coin-rpc-auth, --stratum-bind,
//                                         --p2p-bind, --peer, --drops-enrol,
//                                         --carrier-synthetic-index,
//                                         --carrier-index-horizon,
//                                         --carrier-index-patience-ms,
//                                         --settle-db, --d-conf, --poll-ms,
//                                         --oracle-patience-ms,
//                                         --i-understand-mainnet, and any
//                                         other argument
//                  --help together with any other argument is refused too.
//                  Neither binary had a --version; a --version start is
//                  refused like any other.
//   refusal_line   what a refused start prints on stderr (one line)
//   help_text      what --help prints on stdout (then exit 0)
//   kRefusedExit   the exit status of a refused start. 11 is free in both
//                  binaries: before this change c2pool-v37-btc returned 0, 1
//                  and 2, and c2pool-v37-btc-dash 0 and 2 to 10; 11 is the
//                  lowest status above both sets.
//
// Header-only, stdlib-only.
// ---------------------------------------------------------------------------
#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace c2pool::v37n::owed_retired {

inline constexpr std::string_view kRetiredText =
    "this v37 binary no longer starts mining or payout: the owed payout is retired and Path B is the only v37 mode";
inline constexpr std::string_view kRefusedPrefix = "REFUSED: ";
inline constexpr std::string_view kHelpFlag = "--help";
inline constexpr int kRefusedExit = 11;

// argv[1..argc) as strings (argv[0], the program name, is not an input).
inline std::vector<std::string> args_of(int argc, const char* const* argv) {
    std::vector<std::string> v;
    for (int i = 1; i < argc; ++i) v.emplace_back(argv[i] != nullptr ? argv[i] : "");
    return v;
}

// The one start that is not refused: exactly one argument, --help.
inline bool help_request(const std::vector<std::string>& args) {
    return args.size() == 1 && args[0] == kHelpFlag;
}

// Empty = not refused (the help request); otherwise the refusal text.
inline std::string start_refusal(const std::vector<std::string>& args) {
    if (help_request(args)) return {};
    return std::string(kRetiredText);
}

inline std::string refusal_line(const std::string& refusal) {
    return std::string(kRefusedPrefix) + refusal + "\n";
}

inline std::string help_text(std::string_view binary) {
    std::string s(binary);
    s += ": ";
    s += kRetiredText;
    s += "\n  --help   print this text and exit; every other start is refused\n";
    return s;
}

}  // namespace c2pool::v37n::owed_retired
