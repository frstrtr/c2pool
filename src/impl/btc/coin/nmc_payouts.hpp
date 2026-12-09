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
#include <c2pool/merged/merged_mining.hpp>     // MergedMiningManager::PayoutProvider

#include <core/log.hpp>

#include <core/target_utils.hpp>
#include <core/uint256.hpp>

#include <algorithm>
#include <cstdint>
#include <exception>
#include <functional>
#include <map>
#include <memory>
#include <utility>
#include <vector>

namespace btc {

using NmcPayouts = std::vector<std::pair<std::vector<unsigned char>, uint64_t>>;

// The split as a map (script -> amount), before the provider's final form.
template <typename TrackerT>
std::map<std::vector<unsigned char>, uint64_t>
nmc_merged_payout_map(TrackerT& tracker, const uint256& best, uint32_t chain_id, uint64_t coinbase_value,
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

namespace btc {

// The provider's answer: the split's outputs of at least 1 satoshi, sorted
// by script (the order the manager's coinbase builder takes).
template <typename TrackerT>
NmcPayouts nmc_merged_payouts(TrackerT& tracker, const uint256& best, uint32_t chain_id, uint64_t coinbase_value,
                              int64_t mint_version, const c2pool::merged::AuxP2shSplit& split)
{
    const auto map = nmc_merged_payout_map(tracker, best, chain_id, coinbase_value, mint_version, split);
    NmcPayouts result;
    result.reserve(map.size());
    for (const auto& [script, amount] : map)
        if (amount >= 1)
            result.emplace_back(script, amount);
    std::sort(result.begin(), result.end());
    return result;
}

// The payout provider main_btc registers: the split at the node's best share
// under a non-blocking tracker read guard; `mint_version` is the version
// policy's (AutoRatchet::mint_version_peek). NodeT: best_share_hash() and
// read_tracker() (a guard that tests false when the tracker is busy). The
// guard is taken first and the best share read under it, as on the DGB lane:
// btc::NodeImpl::best_share_hash reads the tracker's verified chain and takes
// no lock of its own, and this runs on the merged-mining thread.
// A busy tracker is a "tracker_busy" miss: the manager keeps the last block
// built on the same parent, and `on_busy` (main_btc: mark the payouts dirty
// again) makes the next poll retry instead of keeping that split until the
// next best-share change or NMC tip.
template <typename NodeT>
c2pool::merged::MergedMiningManager::PayoutProvider
make_nmc_payout_provider(NodeT* node, std::function<int64_t()> mint_version,
                         std::shared_ptr<const c2pool::merged::AuxP2shSplit> split,
                         std::function<void()> on_busy = {})
{
    using c2pool::merged::MergedMiningManager;
    return [node, mint_version = std::move(mint_version), split = std::move(split),
            on_busy = std::move(on_busy)](uint32_t chain_id, uint64_t coinbase_value) -> NmcPayouts {
        if (!node || !split) {
            MergedMiningManager::note_payout_miss("no_node");
            return {};
        }
        auto guard = node->read_tracker();
        if (!guard) {
            MergedMiningManager::note_payout_miss("tracker_busy");
            if (on_busy)
                on_busy();
            return {};
        }
        const auto best = node->best_share_hash();
        if (best.IsNull()) {
            MergedMiningManager::note_payout_miss("no_best_share");
            return {};
        }
        try {
            return nmc_merged_payouts(*guard, best, chain_id, coinbase_value, mint_version(), *split);
        } catch (const std::exception& e) {
            LOG_WARNING << "[BTC-MM] get_merged_expected_payouts threw: " << e.what();
            MergedMiningManager::note_payout_miss("threw");
            return {};
        }
    };
}

// main_btc's best-share hook with the NMC re-split: the NMC payouts marked
// dirty first (as the DGB lane's also_on_best), so the manager's next poll
// (1 s) rebuilds the NMC block at the new best share, then `on_best` (the
// node's tip-driven dashboard caches; empty without --http). Without it the
// NMC coinbase kept the split of the last NMC tip (about ten minutes) or of
// the wiring's one mark. A null manager (no --merged) adds nothing.
inline std::function<void()> with_nmc_resplit(std::function<void()> on_best,
                                              c2pool::merged::MergedMiningManager* mm)
{
    if (!mm)
        return on_best;
    return [on_best = std::move(on_best), mm]() {
        mm->mark_pplns_dirty();
        if (on_best)
            on_best();
    };
}

// main_btc's --merged NMC wiring: the work-change hook first (a fresh aux tip
// or commitment re-pushes stratum jobs, so miners never mine a stale
// commitment), then the provider (a busy tracker marks the payouts dirty
// again), then one mark so the first job build populates the commitment. A
// null manager (no --merged) binds nothing. The re-split on every best-share
// change is with_nmc_resplit on the node's hook; on a change of the minted
// version, AutoRatchet's mint-version hook marks the payouts dirty.
template <typename NodeT, typename WorkSourceT>
bool wire_nmc_merged_payouts(c2pool::merged::MergedMiningManager* mm, NodeT* node,
                             std::function<int64_t()> mint_version,
                             std::shared_ptr<const c2pool::merged::AuxP2shSplit> split, WorkSourceT* ws)
{
    if (!mm)
        return false;
    mm->set_on_work_changed([ws]() {
        if (ws)
            ws->bump_work_generation();
    });
    mm->set_payout_provider(make_nmc_payout_provider(node, std::move(mint_version), std::move(split),
                                                     [mm]() { mm->mark_pplns_dirty(); }));
    mm->mark_pplns_dirty();
    return true;
}

} // namespace btc
