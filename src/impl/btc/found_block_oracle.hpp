// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// The share tracker's side of found-block relay on BTC:
//  - bind_found_block_oracle: the tracker's found-block bits oracle
//    (ShareTracker::m_expected_block_bits) answers from the embedded Bitcoin
//    header chain: the bits the network requires after a parent block
//    (expected_bits_after, parent at most FOUND_BLOCK_MAX_PARENT_DEPTH below
//    the tip);
//  - make_won_block_relay_check: the last check on a rebuilt block before
//    either sink (coin::won_block_relay_check), with the expected bits asked
//    of that oracle for the share's own parent and header time.

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <core/uint256.hpp>

#include "share_tracker.hpp"               // btc::ShareTracker, FOUND_BLOCK_MAX_PARENT_DEPTH
#include "coin/header_chain.hpp"           // btc::coin::HeaderChain
#include "coin/won_block_relay_check.hpp"  // coin::won_block_relay_check

namespace btc
{

// Captures the header chain by reference: it must outlive the tracker's
// callbacks (main_btc declares it before the sharechain node, as it does the
// coin node the found-block sinks capture).
inline void bind_found_block_oracle(ShareTracker& tracker, const coin::HeaderChain& chain)
{
    tracker.m_expected_block_bits =
        [&chain](const uint256& prev_block, int64_t block_time) -> std::optional<uint32_t> {
            return chain.expected_bits_after(prev_block, block_time, FOUND_BLOCK_MAX_PARENT_DEPTH);
        };
}

// The relay check main_btc wraps its won-block reconstructor with
// (coin::with_relay_check). It runs on the compute thread inside the
// found-block hook, under the tracker lock held there, and reads
// tracker.chain directly. Returns "" when the rebuilt block may be relayed.
inline std::function<std::string(const uint256&, const std::vector<unsigned char>&)>
make_won_block_relay_check(ShareTracker& tracker)
{
    return [&tracker](const uint256& share_hash,
                      const std::vector<unsigned char>& block) -> std::string {
        uint256 prev_block;
        uint32_t header_time = 0;
        bool found = false;
        if (tracker.chain.contains(share_hash)) {
            tracker.chain.get_share(share_hash).invoke([&](auto* obj) {
                prev_block = obj->m_min_header.m_previous_block;
                header_time = obj->m_min_header.m_timestamp;
                found = true;
            });
        }
        std::optional<uint32_t> expected;
        if (found && tracker.m_expected_block_bits)
            expected = tracker.m_expected_block_bits(prev_block, static_cast<int64_t>(header_time));
        return coin::won_block_relay_check(
            std::span<const unsigned char>(block.data(), block.size()), share_hash, expected);
    };
}

} // namespace btc
