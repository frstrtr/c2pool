// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// What c2pool-btc reaches out to on its own: the BTC coin P2P discovery
// (--coin-p2p-discover: DNS, fixed and HTTP seeds, then the peer table's
// dials), the embedded NMC broadcaster's peer discovery (--merged NMC with a
// P2P port: DNS and fixed seeds, the peer table), the sharechain's default
// seeds and its coin-seed escalation tier, and the sharechain listener (:9333,
// or --sharechain-port).
//
// --offline (alias --no-discovery) turns all of it off, as bip110's
// (bip110::coin::plan_network) and dgb's (dgb::plan_network): no coin or NMC
// discovery, no default sharechain seed, no seed escalation, and the
// sharechain dials only the peers named with --sharechain-addnode / --p2pool,
// never an address learned from a peer or kept in addrs.json. --bitcoind and
// the named NMC daemon are still dialed. --offline wins over
// --coin-p2p-discover, which is reported as ignored. The sharechain listener
// is off unless its port is given (--sharechain-port, or sharechain.listen in
// the settings file): as Dash Core's -connect, which sets -listen=0 unless
// -listen is given (v24.0.5 src/init.cpp:1021-1027). c2pool-btc has no coin
// P2P inbound listener.
//
// Without --offline nothing changes.

#include <cstddef>
#include <vector>

#include <core/addr_store.hpp>
#include <core/netaddress.hpp>

namespace btc
{

struct NetworkPlanInputs
{
    bool coin_p2p_discover = false;        // --coin-p2p-discover
    bool offline = false;                  // --offline / --no-discovery
    std::size_t sharechain_addnodes = 0;   // --sharechain-addnode / --p2pool count
    bool sharechain_port_set = false;      // --sharechain-port / sharechain.listen given
};

struct NetworkPlan
{
    bool coin_discover = false;            // BTC coin P2P discovery
    bool merged_discover = false;          // the NMC broadcaster's seeds and peer table
    bool sharechain_seeds = false;         // default seeds + coin-seed escalation (else named peers only)
    bool sharechain_named_only = false;    // sharechain dials only the named peers
    bool sharechain_listener = false;      // bind the sharechain listener
    bool discover_ignored = false;         // --coin-p2p-discover given with --offline
};

inline NetworkPlan plan_network(const NetworkPlanInputs& in)
{
    NetworkPlan p;
    if (in.offline) {
        p.sharechain_named_only = true;
        p.sharechain_listener = in.sharechain_port_set;
        p.discover_ignored = in.coin_p2p_discover;
        return p;
    }
    p.coin_discover = in.coin_p2p_discover;
    p.merged_discover = true;
    p.sharechain_seeds = true;
    p.sharechain_listener = true;
    return p;
}

/// The sharechain outbound target: none when the plan dials only named peers
/// and none is named; else the historical 4 (no named peer) or one per named
/// peer.
inline std::size_t sharechain_outbound_target(const NetworkPlan& p, std::size_t named)
{
    if (named == 0)
        return p.sharechain_named_only ? 0 : 4;
    return named;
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

} // namespace btc
