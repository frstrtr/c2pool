// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ---------------------------------------------------------------------------
// core::MempoolFeeStats -- the embedded mempool's fee coverage and the last
// built block template, as /local_stats shows them under "mempool". A coin
// publishes it through MiningInterface::set_coin_metrics_fn as
// {"mempool": stats.to_json()} (chaining any metrics fn it already set).
//
// Schema (all integers):
//   tx_count                   mempool transactions
//   priced                     ... whose fee is known (template-eligible)
//   unpriced                   ... whose fee is not (an input no coin source
//                              could price); never in a template
//   unpriced_vbytes            their virtual size
//   marginal_fee_estimate_sat  an ESTIMATE of the fees the unpriced txs would
//                              add to a block: the fee of a greedy by-feerate
//                              fill of one block from all txs, the unpriced at
//                              the median priced feerate, minus the same fill
//                              from the priced txs only (no dependency
//                              topology; an estimate, not a template)
//   template_tx_count          transactions in the last built template
//   template_fees_sat          the sum of their fees
//   template_height            its height (0: none built)
// ---------------------------------------------------------------------------

#include <nlohmann/json.hpp>

#include <cstdint>

namespace core {

struct MempoolFeeStats {
    uint64_t tx_count{0};
    uint64_t priced{0};
    uint64_t unpriced{0};
    uint64_t unpriced_vbytes{0};
    uint64_t marginal_fee_estimate_sat{0};
    uint64_t template_tx_count{0};
    uint64_t template_fees_sat{0};
    uint32_t template_height{0};

    nlohmann::json to_json() const
    {
        return nlohmann::json{
            {"tx_count", tx_count},
            {"priced", priced},
            {"unpriced", unpriced},
            {"unpriced_vbytes", unpriced_vbytes},
            {"marginal_fee_estimate_sat", marginal_fee_estimate_sat},
            {"template_tx_count", template_tx_count},
            {"template_fees_sat", template_fees_sat},
            {"template_height", template_height},
        };
    }
};

}  // namespace core
