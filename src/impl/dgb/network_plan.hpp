// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// What c2pool-dgb --run reaches out to on its own: the DGB coin P2P
// discovery (--coin-p2p-discover: DNS, fixed and HTTP seeds, then the peer
// table's dials), the embedded DOGE node's peer discovery (--merged DOGE with
// a DOGE P2P port: DNS, fixed and HTTP seeds) and the sharechain's public
// default seeds (no --sharechain-addnode), and with --http the public-IP
// probe for /node_info (core MiningInterface::auto_detect_external_info;
// not under --regtest).
//
// --offline (alias --no-discovery) turns all of it off, as bip110's
// (bip110::coin::plan_network): no coin or DOGE discovery, no default
// sharechain seed, no public-IP probe, and the sharechain dials only the
// peers named with --sharechain-addnode (LAN / loopback test setups). A named
// DOGE daemon (--doge-p2p-address) and --coin-daemon are still dialed. --offline wins over
// --coin-p2p-discover, which is reported as ignored. DGB has no coin P2P
// inbound listener. The sharechain listener is off too, unless its port is
// given (--sharechain-port, or sharechain.listen in the settings file): as
// Dash Core's -connect, which sets -listen=0 unless -listen is given
// (init.cpp InitParameterInteraction, v24.0.5 src/init.cpp:1021-1027).
//
// Without --offline nothing changes.

#include <algorithm>
#include <cstddef>
#include <vector>

#include <core/netaddress.hpp>

namespace dgb
{

struct NetworkPlanInputs
{
    bool coin_p2p_discover = false;        // --coin-p2p-discover
    bool offline = false;                  // --offline / --no-discovery
    std::size_t sharechain_addnodes = 0;   // --sharechain-addnode count
    bool regtest = false;                  // --regtest (no public sharechain seed either way)
    bool sharechain_port_set = false;      // --sharechain-port / sharechain.listen given
};

struct NetworkPlan
{
    bool coin_discover = false;            // DGB coin P2P discovery
    bool doge_discover = false;            // the embedded DOGE node's peer discovery (where it runs)
    bool sharechain_default_seeds = false; // the public DEFAULT_BOOTSTRAP_HOSTS
    bool sharechain_named_only = false;    // sharechain dials only the --sharechain-addnode peers
    bool sharechain_listener = false;      // bind the sharechain listener
    bool discover_ignored = false;         // --coin-p2p-discover given with --offline
    bool public_ip_probe = false;          // /node_info external_ip lookup (auto_detect_external_info); not under --regtest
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
    p.sharechain_listener = true;
    p.doge_discover = true;
    p.sharechain_default_seeds = in.sharechain_addnodes == 0 && !in.regtest;
    p.public_ip_probe = !in.regtest;
    return p;
}

/// The sharechain addresses an outbound round may dial: the named peers when
/// the plan dials only those, else the address table's best (`good`).
inline std::vector<NetService> outbound_candidates(bool named_only,
                                                   const std::vector<NetService>& named,
                                                   const std::vector<NetService>& good)
{
    return named_only ? named : good;
}

} // namespace dgb
