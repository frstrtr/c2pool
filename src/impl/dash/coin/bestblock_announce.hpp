#pragma once
// #1046: the header a coin-p2p (daemonless) node announces to its pool peers
// as `bestblock` when its coin tip changes.
//
// Canonical p2pool announces every new best block header to each pool peer
// (node.py:137-140: best_block_header.changed -> peer.send_bestblock). The
// dashd arm of c2pool-dash does this from its tip-notify path (main_dash.cpp,
// announce_bestblock). On the coin-p2p arm the tip edge is header ingest
// (HeaderChain::set_on_tip_changed), and this helper picks what that edge
// announces.
//
// Rule: announce the new tip's header only while the header chain is synced
// (HeaderChain::is_synced: the tip descends from the fast-start anchor and is
// under 24 h old; a tip stamped ahead of the clock counts as synced). A header
// catch-up after a start or an outage moves the tip many times; none of those
// intermediate tips is announced.
//
// The coin-p2p arm announces a tip that has passed header checks (PoW, DGW),
// not a fully connected block. The announcement is advisory.

#include <optional>

#include <core/uint256.hpp>
#include <impl/dash/coin/block.hpp>

namespace dash::coin {

template <typename HeaderChainT>
std::optional<BlockHeaderType> bestblock_to_announce(const HeaderChainT& chain,
                                                     const uint256& new_tip)
{
    // IsNull: a guard only; get_header(ZERO) returns nullopt as well.
    if (new_tip.IsNull() || !chain.is_synced())
        return std::nullopt;
    auto entry = chain.get_header(new_tip);
    if (!entry)
        return std::nullopt;
    return entry->header;
}

} // namespace dash::coin
