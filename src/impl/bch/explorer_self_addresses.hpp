// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// The sharechain window's "this node" addresses (BCH).
//
// The dashboard marks a share as this node's when its miner address ("m") is
// my_address or one of my_addresses. my_address is the node's payout address.
// Rigs on a node usually log in with their own addresses, so the payout address
// alone marks none of their shares; my_addresses adds the address of every
// stratum worker connected to this node.
//
// Each address is written the way the window writes a share's miner: through
// address_to_script, then sharechain_views::script_address (CashAddr without
// the prefix once the BCH display encoder is registered). A login spelled in
// another form of the same script (legacy base58, CashAddr with or without the
// prefix, upper case) then matches its shares.
// Display only: nothing here reaches a share, a coinbase or a payout.

#include <core/address_utils.hpp>
#include <core/sharechain_dashboard_views.hpp>

#include <nlohmann/json.hpp>

#include <set>
#include <string>
#include <vector>

namespace bch::explorer
{

/// The address string the window shows for the script `address` pays;
/// "" when `address` is not a script the window can show.
inline std::string window_address(const std::string& address, bool testnet)
{
    if (address.empty())
        return {};
    const auto script = core::address_to_script(address);
    if (script.empty())
        return {};
    return core::sharechain_views::script_address(script, testnet);
}

/// Writes into `window`:
///   my_address   — the payout address as the window shows it ("" if none);
///   my_addresses — the payout address, then each worker address, as the
///                  window shows them; none empty, none twice.
inline void write_self_addresses(nlohmann::json& window,
                                 const std::string& payout_address,
                                 const std::vector<std::string>& worker_addresses,
                                 bool testnet)
{
    const std::string own = window_address(payout_address, testnet);
    nlohmann::json all = nlohmann::json::array();
    std::set<std::string> seen;
    auto add = [&](const std::string& a) {
        if (!a.empty() && seen.insert(a).second)
            all.push_back(a);
    };
    add(own);
    for (const auto& w : worker_addresses)
        add(window_address(w, testnet));
    window["my_address"] = own;
    window["my_addresses"] = std::move(all);
}

} // namespace bch::explorer
