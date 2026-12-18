// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// What c2pool-bch --pool reaches out to on its own: the BCH coin P2P
// discovery (--coin-p2p-discover: the CoinAddrMan arm and its DNS, fixed and
// HTTP seeds), the sharechain's default seeds (DEFAULT_BOOTSTRAP_HOSTS, no
// --sharechain-addnode), the sharechain outbound loop over the address store
// (saved and gossiped peers, beside the --sharechain-addnode pins) and the
// sharechain listener (:9349).
//
// --offline (alias --no-discovery) turns all of it off, as bip110's
// (bip110::coin::plan_network) and dgb's (dgb::plan_network): no coin
// discovery, no default sharechain seed, no dial from the address store and
// no sharechain listener; the --sharechain-addnode pins are still dialed (and
// redialed), and so is the --peer coin node, which --pool then needs.
// --offline wins over --coin-p2p-discover, which is reported as ignored.
// c2pool-bch has no flag for the sharechain port, so --offline never binds
// the listener (Dash Core's -connect sets -listen=0 the same way, v24.0.5
// src/init.cpp:1021-1027). It has no coin P2P inbound listener.
//
// Without --offline nothing changes.

namespace bch
{

struct NetworkPlanInputs
{
    bool coin_p2p_discover = false;        // --coin-p2p-discover
    bool offline = false;                  // --offline / --no-discovery
};

struct NetworkPlan
{
    bool coin_discover = false;            // BCH coin P2P discovery
    bool sharechain_default_seeds = false; // DEFAULT_BOOTSTRAP_HOSTS when no pin is named
    bool sharechain_store_dials = false;   // the outbound loop over the address store
    bool sharechain_listener = false;      // bind the sharechain listener
    bool discover_ignored = false;         // --coin-p2p-discover given with --offline
};

inline NetworkPlan plan_network(const NetworkPlanInputs& in)
{
    NetworkPlan p;
    if (in.offline) {
        p.discover_ignored = in.coin_p2p_discover;
        return p;
    }
    p.coin_discover = in.coin_p2p_discover;
    p.sharechain_default_seeds = true;
    p.sharechain_store_dials = true;
    p.sharechain_listener = true;
    return p;
}

} // namespace bch
