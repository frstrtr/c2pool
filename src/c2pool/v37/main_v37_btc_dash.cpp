// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ===========================================================================
// src/c2pool/v37/main_v37_btc_dash.cpp   (the c2pool-v37-btc-dash entrypoint)
//
// RETIRED. The owed payout is retired and Path B is the only v37 mode, so this
// binary starts nothing. main() calls the pure refusal
// (c2pool/v37/v37_owed_retired.hpp) first: every start is refused on stderr
// with exit 11 -- the default live start (dashd over RPC, the v36 stratum
// front-end, the carrier relay, the settle store and the finalize driver) and
// every input the live parser accepted (--network, --daemon-rpc,
// --coin-rpc-auth, --stratum-bind, --p2p-bind, --peer, --drops-enrol,
// --carrier-synthetic-index, --carrier-index-horizon,
// --carrier-index-patience-ms, --settle-db, --d-conf, --poll-ms,
// --oracle-patience-ms, --i-understand-mainnet) included. --help given alone
// prints and exits 0. The binary includes and constructs no owed-ledger,
// settle-store, finalize-driver or payout object, and links no coin library.
// ===========================================================================
#include <cstdio>
#include <string>

#include <c2pool/v37/v37_owed_retired.hpp>

int main(int argc, char** argv) {
    namespace retired = ::c2pool::v37n::owed_retired;
    if (const std::string r = retired::start_refusal(retired::args_of(argc, argv)); !r.empty()) {
        std::fputs(retired::refusal_line(r).c_str(), stderr);
        return retired::kRefusedExit;
    }
    std::fputs(retired::help_text("c2pool-v37-btc-dash").c_str(), stdout);
    return 0;
}
