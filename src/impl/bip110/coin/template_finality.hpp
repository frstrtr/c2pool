// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// The block a template builds, for transaction finality (core/coin/
// tx_finality.hpp): the tip's height + 1, the tip's median time past
// (BIP113) and the median time past of the blocks below (BIP68 time locks);
// and the filter that leaves out of the template's candidates each one not
// final in that block (IsFinalTx at the height and the median time past,
// BIP68 relative lock-times), with its in-pool children.
//
// A median time past is the median block time (block.hpp) of a block and up to 10 of its
// ancestors (11 blocks, fewer only down to genesis), on the branch walked
// back from the template's tip by previous-block links (BranchTimes). A
// header the window needs that the branch does not hold, or a null header
// (block time 0, or a null previous-block link above height 0: a checkpoint root
// seeded without its header), leaves the median unknown: with the tip's
// unknown there is no cutoff, and the filter leaves every candidate out.

#include "mempool.hpp"
#include "template_filter.hpp"

#include <core/coin/tx_finality.hpp>
#include <core/uint256.hpp>

#include <algorithm>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace bip110::coin {

/// The block times (block.hpp block_time) of the branch that ends at `tip`
/// (height `tip_height`), walked back by previous-block links
/// (`header_of(hash)`: an entry with `header` and `height`, or nullopt): the
/// block time at a height of the branch; nullopt
/// above the tip, or at and below a header the walk cannot take (not held,
/// at another height, or a null header: block time 0, or a null previous-block
/// link above height 0). Each header is looked up once.
template <typename Entry>
class BranchTimes
{
public:
    using HeaderOf = std::function<std::optional<Entry>(const uint256&)>;

    BranchTimes(const uint256& tip, uint32_t tip_height, HeaderOf header_of)
        : m_next(tip), m_tip_height(tip_height), m_header_of(std::move(header_of)) {}

    std::optional<int64_t> operator()(uint32_t height)
    {
        if (height > m_tip_height)
            return std::nullopt;
        const size_t depth = m_tip_height - height;
        while (m_times.size() <= depth && !m_stopped)
            step();
        if (depth >= m_times.size())
            return std::nullopt;
        return m_times[depth];
    }

private:
    void step()
    {
        const auto e = m_header_of(m_next);
        const uint32_t expected = m_tip_height - static_cast<uint32_t>(m_times.size());
        if (!e || e->height != expected || block_time(e->header) == 0
            || (e->height > 0 && e->header.m_previous_block.IsNull())) {
            m_stopped = true;
            return;
        }
        m_times.push_back(static_cast<int64_t>(block_time(e->header)));
        if (e->height == 0)
            m_stopped = true;
        else
            m_next = e->header.m_previous_block;
    }

    uint256              m_next;
    uint32_t             m_tip_height;
    HeaderOf             m_header_of;
    std::vector<int64_t> m_times;   // by depth below the tip
    bool                 m_stopped{false};
};

/// The median time past of the block at `height` on the chain `time_at`
/// reads (the nTime of the block at a height; nullopt: not held): the median
/// of its 11-block window (fewer only down to genesis); nullopt when a
/// header of the window is not held.
template <typename TimeAt>
inline std::optional<int64_t> median_time_past_at(uint32_t height, const TimeAt& time_at)
{
    std::vector<int64_t> times;
    const uint32_t lowest = height >= 10 ? height - 10 : 0;
    for (uint32_t h = height + 1; h-- > lowest;) {
        const std::optional<int64_t> t = time_at(h);
        if (!t)
            return std::nullopt;
        times.push_back(*t);
    }
    std::sort(times.begin(), times.end());
    return times[times.size() / 2];
}

/// The block a template on a tip at `tip_height` builds: height tip + 1, the
/// tip's median time past, and mtp_at for the heights below. nullopt when
/// the tip's median time past is unknown.
template <typename TimeAt>
inline std::optional<core::coin::LockTimeCutoff> template_lock_cutoff(uint32_t tip_height, TimeAt time_at)
{
    const std::optional<int64_t> mtp = median_time_past_at(tip_height, time_at);
    if (!mtp)
        return std::nullopt;
    return core::coin::LockTimeCutoff{
        tip_height + 1, *mtp,
        [time_at = std::move(time_at)](uint32_t h) { return median_time_past_at(h, time_at); }};
}

/// Leaves out of `priced` (and `pool_txids`) each entry not final in `block`
/// (core::coin::final_in_block): an input's coin height is its coin's in the
/// view (`coin_height`), or `block`'s height for a parent in the pool; a
/// locking input whose coin height or time is unknown does not meet its
/// lock. An entry left out leaves pool_txids too, so the assembler excludes
/// its in-pool children. With no `block`, every entry is left out. Each is
/// named "not-final" (or "no-lock-time-cutoff").
template <typename CoinHeight>
inline TemplateFilterResult filter_final_candidates(std::vector<MempoolEntry>& priced,
                                                    std::set<uint256>& pool_txids,
                                                    const std::optional<core::coin::LockTimeCutoff>& block,
                                                    const CoinHeight& coin_height)
{
    TemplateFilterResult r;
    std::vector<MempoolEntry> keep;
    keep.reserve(priced.size());
    // The pool as it was: a parent left out still counts as in the pool for
    // its child's coin height (the child goes with it).
    const std::set<uint256> in_pool = pool_txids;
    for (auto& e : priced) {
        bool ok = false;
        if (block) {
            ok = core::coin::final_in_block(
                e.tx,
                [&](size_t i) -> std::optional<uint32_t> {
                    const auto& prevout = e.tx.vin[i].prevout;
                    if (in_pool.count(prevout.hash))
                        return block->height;   // a parent in the pool: this block
                    return coin_height(prevout.hash, prevout.index);
                },
                *block);
        }
        if (!ok) {
            r.excluded.emplace_back(e.txid, block ? "not-final" : "no-lock-time-cutoff");
            continue;
        }
        keep.push_back(std::move(e));
    }
    priced = std::move(keep);
    for (const auto& x : r.excluded)
        pool_txids.erase(x.first);
    return r;
}

} // namespace bip110::coin
