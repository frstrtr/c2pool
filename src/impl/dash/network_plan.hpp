// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// What c2pool-dash --run reaches out to on its own: the DASH coin P2P
// discovery (--coin-p2p-discover, or the one --embedded-mainnet implies with
// no --coin-p2p-connect: DNS, fixed and HTTP seeds, the peer table), the
// sharechain's seeds (the DASH v36 network's built-in list; DASH ships no
// public one), its dials to addresses learned from peers, and the sharechain
// listener (8999 / 18999, 8998 under --net dash-v36, or --listen).
//
// --offline (alias --no-discovery) turns all of it off, as bip110's
// (bip110::coin::plan_network) and dgb's (dgb::plan_network): no coin
// discovery (explicit or implied), no sharechain seed, and the sharechain
// dials only the --addnode / --connect peers, never an address learned from a
// peer. The --coin-p2p-connect peers are still dialed; the embedded arm
// needs one under --offline (offline_embedded_lacks_coin_peer). --offline
// wins over --coin-p2p-discover, which is reported as ignored. The sharechain listener
// is off unless --listen is given: as Dash Core's -connect, which sets
// -listen=0 unless -listen is given (v24.0.5 src/init.cpp:1021-1027), and as
// --connect here. c2pool-dash has no coin P2P inbound listener.
//
// Without --offline nothing changes.

namespace dash
{

struct NetworkPlanInputs
{
    bool coin_p2p_discover = false;   // --coin-p2p-discover
    bool offline = false;             // --offline / --no-discovery
    bool listen_set = false;          // --listen given
};

struct NetworkPlan
{
    bool coin_discover = false;            // explicit coin P2P discovery
    bool coin_discover_implied_ok = false; // --embedded-mainnet may imply discovery
    bool sharechain_seeds = false;         // built-in sharechain seeds (no named peer)
    bool sharechain_named_only = false;    // the sharechain dials only --addnode / --connect
    bool sharechain_listener = false;      // bind the sharechain listener (--connect also suppresses it)
    bool discover_ignored = false;         // --coin-p2p-discover given with --offline
};

inline NetworkPlan plan_network(const NetworkPlanInputs& in)
{
    NetworkPlan p;
    if (in.offline) {
        p.sharechain_named_only = true;
        p.sharechain_listener = in.listen_set;
        p.discover_ignored = in.coin_p2p_discover;
        return p;
    }
    p.coin_discover = in.coin_p2p_discover;
    p.coin_discover_implied_ok = true;
    p.sharechain_seeds = true;
    p.sharechain_listener = true;
    return p;
}

/// --offline also turns off the coin discovery --embedded-mainnet implies
/// (dash::coin::ArmInputs::offline). With no --coin-p2p-connect peer the
/// embedded arm would then have no coin feed and serve from dashd instead;
/// main_dash refuses that combination.
inline bool offline_embedded_lacks_coin_peer(bool offline, bool embedded_mainnet, bool has_coin_targets)
{
    return offline && embedded_mainnet && !has_coin_targets;
}

} // namespace dash
