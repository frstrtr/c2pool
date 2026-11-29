// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// The aux coinbase's P2SH rule and the node owner's aux script, for every
// parent lane that splits an aux coinbase by its own PPLNS (BTC/NMC,
// DGB/DOGE). Node-local: only the aux coinbase a node builds changes; the
// parent share chain's consensus, the shares and merged_payout_hash do not.
//
// Operator rule, 2026-11-27 ("honest split + warning"), on the aux payout
// path only. A parent payout key that is a P2SH and names no aux address of
// its own (no Tier-1 merged address) is never paid as the same P2SH on the
// aux chain: a wrapped-segwit P2SH(0014<keyhash>) becomes spendable by
// anyone on a chain without segwit once a parent spend reveals the redeem
// script, and on any chain the redeem script may not be spendable at all.
// That key's aux amount `a` is paid as:
//   - owner    = floor(a / 2) to the node owner's aux script;
//   - donation = a - owner (the odd satoshi) to the donation script;
//   - all of it to the donation when no owner script is set, or when the
//     owner part rounds to 0 (a == 1): never a 0-value output.
// Both parts merge into existing outputs for the same scripts; the sum is
// unchanged. The node owner's own parent P2SH (the split jobs' payout) is
// paid wholly to an explicit owner aux address, else wholly to the donation:
// never halved again. An explicit aux address always wins; P2PKH, P2WPKH
// and every other key are paid as the lane's resolver pays them.
//
// The lane's tracker computes the payouts with get_merged_expected_payouts,
// called with p2sh_split_resolver() (a raw P2SH key gets a placeholder of its
// own, so its amount is never merged with an explicit aux address's before
// the split) and p2sh_split_donation_sink() (the >= 1 sat donation rule is
// left to the split: exactly 50/50, the odd sat to the donation, the
// donation still >= 1); apply_p2sh_split then pays the placeholders.
//
// Moved from dgb/coin/aux_doge_payout_provider.hpp (DogeP2shSplit,
// apply_doge_p2sh_split, doge_owner_script) and made chain-agnostic.
// ---------------------------------------------------------------------------

#include <c2pool/merged/aux_chain_params.hpp>   // find_aux_chain_params, aux_accepted_versions

#include <core/address_utils.hpp>               // classify_address_for_coin, CoinAddressAcceptance

#include <algorithm>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace c2pool {
namespace merged {

struct AuxP2shSplit {
    std::vector<unsigned char> owner_script;   // empty: the whole amount to the donation
    /// The node owner's own parent P2SH script, which the split jobs pay. Its
    /// aux amount (the owner's half of unattributable work) goes WHOLLY to an
    /// explicit owner aux address (owner_script), else wholly to the
    /// donation: never halved again as a miner's P2SH login is.
    std::vector<unsigned char> owner_parent_script;
};

namespace p2sh_split_detail {
// A P2SH weight key's internal placeholder while the split is computed (never
// a script: the leading 0xff opcode is invalid, and the key follows).
inline const std::vector<unsigned char>& tag()
{
    static const std::vector<unsigned char> t{0xff, 'p', '2', 's', 'h', '-', 's', 'p', 'l', 'i', 't'};
    return t;
}
inline bool is_tagged(const std::vector<unsigned char>& s)
{
    const auto& t = tag();
    return s.size() > t.size() && std::equal(t.begin(), t.end(), s.begin());
}
} // namespace p2sh_split_detail

inline bool is_p2sh_script(const std::vector<unsigned char>& s)
{
    return s.size() == 23 && s[0] == 0xa9 && s[1] == 0x14 && s[22] == 0x87;
}

using MergedKeyResolver = std::function<std::vector<unsigned char>(const std::vector<unsigned char>&)>;
using DonationSink = std::function<bool(const std::vector<unsigned char>&)>;

/// The resolver get_merged_expected_payouts is called with: a raw P2SH parent
/// key (not a Tier-1 merged address, `is_merged_key`) becomes a placeholder;
/// every other key is the lane's `resolve` (resolve_merged_payout_script).
inline MergedKeyResolver p2sh_split_resolver(
    std::function<bool(const std::vector<unsigned char>&)> is_merged_key, MergedKeyResolver resolve)
{
    return [is_merged_key = std::move(is_merged_key), resolve = std::move(resolve)](
               const std::vector<unsigned char>& key) -> std::vector<unsigned char> {
        if (!is_merged_key(key) && is_p2sh_script(key)) {
            std::vector<unsigned char> t = p2sh_split_detail::tag();
            t.insert(t.end(), key.begin(), key.end());
            return t;
        }
        return resolve(key);
    };
}

/// The donation sink get_merged_expected_payouts is called with: the
/// placeholders, whose split routes a - floor(a/2) >= 1 of every amount
/// a >= 1 to the donation.
inline DonationSink p2sh_split_donation_sink()
{
    return [](const std::vector<unsigned char>& s) { return p2sh_split_detail::is_tagged(s); };
}

/// Pays the placeholders of the payouts computed with p2sh_split_resolver().
inline void apply_p2sh_split(std::map<std::vector<unsigned char>, uint64_t>& payouts,
                             const AuxP2shSplit& rule,
                             const std::vector<unsigned char>& donation_script)
{
    const auto& tag = p2sh_split_detail::tag();
    uint64_t to_donation = 0;
    std::map<std::vector<unsigned char>, uint64_t> to_owner;
    for (auto it = payouts.begin(); it != payouts.end();) {
        if (p2sh_split_detail::is_tagged(it->first)) {
            const uint64_t a = it->second;
            const bool own_key = !rule.owner_parent_script.empty()
                && std::equal(it->first.begin() + tag.size(), it->first.end(),
                              rule.owner_parent_script.begin(), rule.owner_parent_script.end());
            const uint64_t owner = rule.owner_script.empty() ? 0 : own_key ? a : a / 2;
            if (owner > 0)
                to_owner[rule.owner_script] += owner;
            to_donation += a - owner;
            it = payouts.erase(it);
        } else {
            ++it;
        }
    }
    for (const auto& [script, amount] : to_owner)
        payouts[script] += amount;
    if (to_donation > 0)
        payouts[donation_script] += to_donation;
}

/// The node owner's aux script, for the P2SH split's owner half (and the
/// owner's own node-fee shares):
///   - `owner_aux_address` (--node-owner-merged-address) when it is an
///     address of aux chain `aux_symbol` on this network;
///   - else the owner's parent key as an aux P2PKH, when
///     `owner_parent_address` (--node-owner-address) is a parent P2PKH or
///     P2WPKH (the same hash160);
///   - else (P2SH owner, no owner, unusable address) empty: the donation.
/// `parent` is the parent coin's own acceptance on this network. `source`
/// names the choice for the log.
inline std::vector<unsigned char> aux_owner_script(const std::string& aux_symbol,
                                                   const std::string& owner_parent_address,
                                                   const std::string& owner_aux_address,
                                                   const core::CoinAddressAcceptance& parent,
                                                   bool testnet, bool regtest, std::string& source)
{
    if (!owner_aux_address.empty()) {
        if (const auto* p = find_aux_chain_params(aux_symbol)) {
            const auto v = aux_accepted_versions(*p, testnet || regtest ? AuxNetwork::testnet : AuxNetwork::mainnet);
            std::vector<unsigned char> script;
            if (core::classify_address_for_coin(owner_aux_address, v.p2pkh, v.p2sh, v.hrps, script)
                    == core::AddressCoinMatch::Own
                && !script.empty()) {
                source = "--node-owner-merged-address";
                return script;
            }
        }
        source = "donation (--node-owner-merged-address " + owner_aux_address + " is not a " + aux_symbol
                 + " address of this network)";
        return {};
    }
    std::vector<unsigned char> parent_script;
    if (!owner_parent_address.empty()
        && core::classify_address_for_coin(owner_parent_address, parent, parent_script)
               == core::AddressCoinMatch::Own) {
        const bool p2pkh = parent_script.size() == 25 && parent_script[0] == 0x76 && parent_script[1] == 0xa9;
        const bool p2wpkh = parent_script.size() == 22 && parent_script[0] == 0x00 && parent_script[1] == 0x14;
        if (p2pkh) {
            source = "--node-owner-address key (P2PKH)";
            return parent_script;
        }
        if (p2wpkh) {
            std::vector<unsigned char> s{0x76, 0xa9, 0x14};
            s.insert(s.end(), parent_script.begin() + 2, parent_script.end());
            s.push_back(0x88);
            s.push_back(0xac);
            source = "--node-owner-address key (P2WPKH as P2PKH)";
            return s;
        }
        source = "donation (the --node-owner-address is not P2PKH/P2WPKH; set --node-owner-merged-address)";
        return {};
    }
    source = owner_parent_address.empty() ? "donation (no --node-owner-address)"
                                          : "donation (--node-owner-address is not an address of this coin)";
    return {};
}

} // namespace merged
} // namespace c2pool
