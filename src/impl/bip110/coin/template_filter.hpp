// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// The mempool entries a template may take: those the caller's rule finds
// eligible, asked about the stored copy (its wtxid, which covers the
// witness); with no rule, none. A dropped entry leaves both `priced` and `pool_txids`, so the
// assembler excludes its in-pool children (their parent is neither confirmed
// nor in the template) before it builds any ancestor closure.

#include <cstddef>
#include <functional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "mempool.hpp"

namespace bip110::coin
{

struct TemplateFilterResult
{
    size_t ineligible{0};   // refused by the caller's eligibility rule
    // Every dropped entry, named with its reason ("ineligible").
    std::vector<std::pair<uint256, std::string>> excluded;
};

/// `eligible(wtxid)`: the caller's rule; unset, no entry is a candidate.
inline TemplateFilterResult filter_template_candidates(
    std::vector<MempoolEntry>& priced, std::set<uint256>& pool_txids,
    const std::function<bool(const uint256&)>& eligible)
{
    TemplateFilterResult r;
    std::vector<MempoolEntry> keep;
    keep.reserve(priced.size());
    for (auto& e : priced) {
        if (!eligible || !eligible(e.wtxid)) {
            ++r.ineligible;
            r.excluded.emplace_back(e.txid, "ineligible");
            continue;
        }
        keep.push_back(std::move(e));
    }
    priced.swap(keep);
    for (const auto& x : r.excluded)
        pool_txids.erase(x.first);
    return r;
}

} // namespace bip110::coin
