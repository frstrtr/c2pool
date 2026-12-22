// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// What c2pool (LTC) reaches out to on its own: the embedded LTC broadcaster's
// peer discovery (DNS, fixed and HTTP seeds, the peer table), the merged
// chains' broadcasters (DOGE, and LTC / NMC as aux: their seeds and peer
// tables), the sharechain's default seeds (PoolConfig bootstrap list) and its
// dials to addresses learned from peers or kept in addrs.json, and the
// sharechain listener (--p2pool-port, default 9326; testnet 19326).
//
// --offline (alias --no-discovery) turns all of it off, as bip110's
// (bip110::coin::plan_network) and dgb's (dgb::plan_network): no coin or
// merged-chain discovery, no default sharechain seed, and the sharechain dials
// only the -n / seed_nodes peers, never an address learned or stored. The
// coin daemons named by address (--coind-p2p-address, --doge-p2p-address,
// --merged-coind-p2p-address, ...) and --ltc-connect / --doge-connect peers
// are still dialed. The sharechain listener is off unless its port is given
// (--p2pool-port / --p2p-port / --port, or port in the --config file): as
// Dash Core's -connect, which sets -listen=0 unless -listen is given (v24.0.5
// src/init.cpp:1021-1027). c2pool (LTC) has no coin P2P inbound listener.
//
// Without --offline nothing changes.

#include <cstddef>
#include <vector>

#include <core/addr_store.hpp>
#include <core/netaddress.hpp>

namespace ltc
{

struct NetworkPlanInputs
{
    bool offline = false;                  // --offline / --no-discovery
    bool sharechain_port_set = false;      // --p2pool-port / --p2p-port / --port / config port
};

struct NetworkPlan
{
    bool coin_discover = false;            // the embedded LTC broadcaster's seeds and peer table
    bool merged_discover = false;          // the merged broadcasters' seeds and peer tables
    bool sharechain_default_seeds = false; // the PoolConfig bootstrap list
    bool sharechain_named_only = false;    // the sharechain dials only the -n peers
    bool sharechain_listener = false;      // bind the sharechain listener
};

inline NetworkPlan plan_network(const NetworkPlanInputs& in)
{
    NetworkPlan p;
    if (in.offline) {
        p.sharechain_named_only = true;
        p.sharechain_listener = in.sharechain_port_set;
        return p;
    }
    p.coin_discover = true;
    p.merged_discover = true;
    p.sharechain_default_seeds = true;
    p.sharechain_listener = true;
    return p;
}

/// A coin broadcaster's peer manager runs with discovery off when the plan
/// says so and no connect-only peer is named (connect-only already turns
/// discovery off and keeps redialing its peers).
inline bool broadcaster_discovery_off(bool plan_discover, bool has_connect_only)
{
    return !plan_discover && !has_connect_only;
}

/// The dial candidates of a named-only outbound pass: the named peers, never
/// an address from the store.
inline std::vector<core::AddrStorePair> named_outbound_candidates(const std::vector<NetService>& named)
{
    std::vector<core::AddrStorePair> out;
    out.reserve(named.size());
    for (const auto& addr : named) {
        core::AddrStorePair ap;
        ap.addr = addr;
        ap.value = core::AddrValue(0, 0, 0);
        out.push_back(ap);
    }
    return out;
}

} // namespace ltc
