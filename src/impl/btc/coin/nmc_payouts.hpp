// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// btc::nmc_merged_payouts: the NMC coinbase split at the best share, the
// payout provider main_btc registers with the merged-mining manager.
// Node-local: BTC share consensus is unchanged.
//
// While the node mints V35 shares (`mint_version`, the version policy:
// AutoRatchet::mint_version_peek; btc::pre_v36_parent_key_rule), the split is
// the operator's (2026-11-29). A share voting < 36 earns NMC weight at its
// own BTC key (ShareTracker::set_pre_v36_parent_key_payouts):
//   - P2PKH is paid as is, P2WPKH as the P2PKH of the same hash160;
//   - a key with no NMC form goes to the donation;
//   - no P2SH is passed through: a vote-35 P2SH key arrives as the split's
//     placeholder, a vote-36 raw P2SH key gets its own (p2sh_split_resolver),
//     and apply_p2sh_split pays them half to the owner, half to the donation;
//   - the donation's own scripts (the single P2PKH and the combined P2SH a
//     "donate"-mode share pays) are the donation, never a split P2SH.
// Once the node mints V36 the split is the canonical one V36 peers re-derive
// (no resolver, vote-36 weights only).
//
// Templated on the tracker (btc::ShareTracker) so the KATs drive this very
// function on a populated tracker.
// ---------------------------------------------------------------------------
#include <impl/btc/coin/merged_backend.hpp>   // pre_v36_parent_key_rule
#include <impl/btc/share_check.hpp>           // is_merged_key, resolve_merged_payout_script

#include <c2pool/merged/aux_p2sh_split.hpp>
#include <c2pool/merged/merged_donation.hpp>

#include <core/target_utils.hpp>
#include <core/uint256.hpp>

#include <cstdint>
#include <map>
#include <vector>

namespace btc {

template <typename TrackerT>
std::map<std::vector<unsigned char>, uint64_t>
nmc_merged_payouts(TrackerT& tracker, const uint256& best, uint32_t chain_id, uint64_t coinbase_value,
                   int64_t mint_version, const c2pool::merged::AuxP2shSplit& split)
{
    if (best.IsNull() || !tracker.chain.contains(best))
        return {};
    // The aux block_target is the parent block target (the best share's
    // min_header bits), not the share target.
    uint256 block_target;
    tracker.chain.get(best).share.invoke([&](auto* s) {
        block_target = chain::bits_to_target(s->m_min_header.m_bits);
    });
    const auto& donation_script = c2pool::merged::merged_donation_script();
    if (!pre_v36_parent_key_rule(mint_version))
        return tracker.get_merged_expected_payouts(best, block_target, coinbase_value, chain_id,
                                                   donation_script, {}, {});

    const auto split_resolve = c2pool::merged::p2sh_split_resolver(
        [](const std::vector<unsigned char>& k) { return is_merged_key(k); },
        [](const std::vector<unsigned char>& k) { return resolve_merged_payout_script(k); });
    auto payouts = tracker.get_merged_expected_payouts(
        best, block_target, coinbase_value, chain_id, donation_script, {}, {},
        [split_resolve, &donation_script](const std::vector<unsigned char>& k) -> std::vector<unsigned char> {
            if (c2pool::merged::p2sh_split_detail::is_tagged(k))
                return k;                   // a vote-35 P2SH key: the split pays it
            if (c2pool::merged::is_merged_donation_output(k))
                return donation_script;     // the donation's own scripts
            return split_resolve(k);
        },
        c2pool::merged::p2sh_split_donation_sink(),
        /*pre_v36_parent_key=*/true);
    c2pool::merged::apply_p2sh_split(payouts, split, donation_script);
    return payouts;
}

} // namespace btc
