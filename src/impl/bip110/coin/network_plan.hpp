// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// What c2pool-bip110 --run reaches out to: coin P2P discovery, the coin P2P
// inbound listener (:8333), the sharechain's default beacon seeds and, with
// --http, the public-IP probe for /node_info (core
// MiningInterface::auto_detect_external_info).
//
// --run with neither --peer nor --coin-p2p-discover turns discovery on (a
// node with no peer source would never sync). --offline (alias
// --no-discovery) turns all of it off: no discovery, no inbound listener, no
// default beacon dial, no public-IP probe; only the peers named with --peer
// and --sharechain-addnode are dialed (LAN / regtest test setups).

#include <cstddef>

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
    bool discover_ignored = false;   // --coin-p2p-discover given with --offline (ignored)
    bool public_ip_probe = false;    // /node_info external_ip lookup (auto_detect_external_info)
};

inline NetworkPlan plan_network(const NetworkPlanInputs& in)
{
    NetworkPlan p;
    if (in.offline) {
        p.discover_ignored = in.coin_p2p_discover;
        return p;
    }
    p.discover = in.coin_p2p_discover || in.explicit_peers == 0;
    p.inbound_listener = p.discover;
    p.sharechain_beacon = in.sharechain_addnodes == 0;
    p.public_ip_probe = true;
    return p;
}

} // namespace bip110::coin
