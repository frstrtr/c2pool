// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// The sharechain window's "this node" addresses (DGB).
//
// The dashboard marks a share as this node's when its miner address ("m") is
// my_address or one of my_addresses. my_address is the node's payout address.
// Rigs on a node usually log in with their own addresses, so the payout address
// alone marks none of their shares; my_addresses adds the address of every
// stratum worker connected to this node.
//
// Each address is read as the stratum reads a login for its share's payout
// (core::accepted_payout_script with DGB's acceptance on the running network),
// then written as the window writes a share's miner (miner_label). A login
// spelled another way for the same script (an upper-case bech32 address, a
// regtest "dgbrt1" or testnet-version address) then matches its shares, and two
// spellings of one script are listed once. A DGB P2SH ("S...") or "dgb1"
// payout address is read as the script it pays, not as a P2PKH or as nothing.
// Display only: nothing here reaches a share, a coinbase or a payout.

#include <impl/dgb/pool_monitor.hpp>   // dgb_script_to_address: the window's encoder

#include <btclibs/util/strencodings.h>
#include <core/address_utils.hpp>

#include <nlohmann/json.hpp>

#include <set>
#include <string>
#include <vector>

namespace dgb::explorer
{

/// A share's miner as the window writes it ("m"): the address of its payout
/// script, else the script in hex.
inline std::string miner_label(const std::vector<unsigned char>& script)
{
    std::string addr = dgb::dgb_script_to_address(script);
    return addr.empty() ? HexStr(script) : addr;
}

/// The miner string the window writes for the shares `address` pays as a
/// stratum login; "" when it is not an address the stratum reads.
inline std::string window_address(const std::string& address, const core::CoinAddressAcceptance& own)
{
    if (address.empty())
        return {};
    const auto script = core::accepted_payout_script(address, own);
    if (script.empty())
        return {};
    return miner_label(script);
}

/// Writes into `window`:
///   my_address   — the payout address as the window writes it ("" if none);
///   my_addresses — the payout address, then each worker address, as the
///                  window writes them; none empty, none twice.
inline void write_self_addresses(nlohmann::json& window,
                                 const std::string& payout_address,
                                 const std::vector<std::string>& worker_addresses,
                                 const core::CoinAddressAcceptance& own)
{
    const std::string payout = window_address(payout_address, own);
    nlohmann::json all = nlohmann::json::array();
    std::set<std::string> seen;
    auto add = [&](const std::string& a) {
        if (!a.empty() && seen.insert(a).second)
            all.push_back(a);
    };
    add(payout);
    for (const auto& w : worker_addresses)
        add(window_address(w, own));
    window["my_address"] = payout;
    window["my_addresses"] = std::move(all);
}

} // namespace dgb::explorer
