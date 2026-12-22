// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// What c2pool-bip110 --run reaches out to: coin P2P discovery, the coin P2P
// inbound listener (:8333), the sharechain's default beacon seeds, the
// sharechain listener (:9337, with --bip110-sharechain) and, with --http, the
// public-IP probe for /node_info (core
// MiningInterface::auto_detect_external_info).
//
// --run with neither --peer nor --coin-p2p-discover turns discovery on (a
// node with no peer source would never sync). --offline (alias
// --no-discovery) turns all of it off: no discovery, no inbound listener, no
// default beacon dial, no public-IP probe; only the peers named with --peer
// and --sharechain-addnode are dialed (LAN / regtest test setups). The
// sharechain listener binds under --offline only when its port is given;
// c2pool-bip110 has no flag for that port, so with --offline it never binds
// (Dash Core's -connect sets -listen=0 unless -listen is given, v24.0.5
// src/init.cpp:1021-1027). The sharechain dials only the
// --sharechain-addnode peers, never an address learned from a peer or kept
// in addrs.json (outbound target: their count).

#include <cstddef>
#include <vector>

#include <core/addr_store.hpp>
#include <core/netaddress.hpp>

namespace bip110::coin
{

struct NetworkPlanInputs
{
    bool coin_p2p_discover = false;   // --coin-p2p-discover
    bool offline = false;             // --offline / --no-discovery
    std::size_t explicit_peers = 0;   // --peer count
    std::size_t sharechain_addnodes = 0;   // --sharechain-addnode count
};

struct NetworkPlan
{
    bool discover = false;           // coin P2P discovery (DNS / fixed / HTTP seeds, addrman dials)
    bool inbound_listener = false;   // coin P2P listener on 0.0.0.0:8333
    bool sharechain_beacon = false;  // dial the default beacon seeds (no --sharechain-addnode)
    bool sharechain_listener = false; // bind the sharechain listener (:9337)
    bool sharechain_named_only = false; // the sharechain dials only the --sharechain-addnode peers
    bool discover_ignored = false;   // --coin-p2p-discover given with --offline (ignored)
    bool public_ip_probe = false;    // /node_info external_ip lookup (auto_detect_external_info)
};

inline NetworkPlan plan_network(const NetworkPlanInputs& in)
{
    NetworkPlan p;
    if (in.offline) {
        p.sharechain_named_only = true;
        p.discover_ignored = in.coin_p2p_discover;
        return p;
    }
    p.discover = in.coin_p2p_discover || in.explicit_peers == 0;
    p.inbound_listener = p.discover;
    p.sharechain_beacon = in.sharechain_addnodes == 0;
    p.sharechain_listener = true;
    p.public_ip_probe = true;
    return p;
}

/// The sharechain outbound target: the named count when the plan dials only
/// named peers (0 with none); else the historical 4, or one per named peer.
inline std::size_t sharechain_outbound_target(bool named_only, std::size_t named)
{
    if (named_only)
        return named;
    return named == 0 ? 4 : named;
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

} // namespace bip110::coin
