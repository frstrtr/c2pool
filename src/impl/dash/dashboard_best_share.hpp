// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// dashboard_best_share.hpp: the DASH stratum submit feed into the dashboard.
//
// DASHWorkSource::record_best_pseudoshare fires once per ACCEPTED stratum
// submission with the ACHIEVED difficulty of its pow-hash
// (target_to_difficulty(pow_hash)), the miner, the pow-hash and the job's
// block nbits. That value feeds the Best Share legs only
// (MiningInterface::update_best_difficulty), as on LTC
// (MiningInterface::record_best_pseudoshare). It never reaches the per-miner
// hashrate ring behind /pplns/current hashrate_hps and /pplns/miner
// hashrate_series: the ring counts difficulty x 2^32 work per sample, which
// holds for a share TARGET difficulty (the verified-share feed,
// ShareTracker::m_on_share_difficulty), not for an achieved one.
//
// p2pool oracle: work.py records the achieved difficulty for the best-share
// card (p2pool-merged-v36 work.py:4133 update_best_difficulty(user,
// share_difficulty)) and the TARGET's average attempts for the rate monitors
// (forrestv/p2pool@53c438bb work.py:480
// local_rate_monitor.add_datum(work=target_to_average_attempts(target))).
//
// Display only: no share, target, template or payout state is reachable here.

#include <core/uint256.hpp>
#include <core/web_server.hpp>

#include <string>

namespace dash::dashboard {

/// The handler main_dash.cpp binds to
/// DASHWorkSource::set_on_share_difficulty_fn. DASH has no merged legs;
/// net_diff_at_share is the difficulty of the job's block bits
/// (MiningInterface::bits_hex_to_difficulty), <= 0: the node's network
/// difficulty at record time.
inline void record_stratum_best_share(core::MiningInterface& mi,
                                      double achieved_difficulty,
                                      const std::string& miner,
                                      const uint256& pow_hash,
                                      double net_diff_at_share)
{
    mi.update_best_difficulty(achieved_difficulty, miner, pow_hash.GetHex(),
                              /*update_merged=*/false, net_diff_at_share);
}

} // namespace dash::dashboard
