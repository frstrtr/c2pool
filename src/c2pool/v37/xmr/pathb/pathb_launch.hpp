// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/c2pool/v37/xmr/pathb/pathb_launch.hpp
// The launch order (--pathb-launch): who may begin a pool's chain, and when.
//   A pool's chain begins once. Only a node with its owner's launch order may
//   begin it, and only on the launch day: while the pool's starting block (the
//   Monero block at H) is kLaunchDepthFirst to kLaunchDepthLast blocks deep on
//   the node's own Monero chain. Every other node at the first position waits
//   for the pool's chain and gives out no work.
//   launch_order is that decision, the one place it is made: it reads no flag,
//   file, clock or chain itself. A pool with a raw identity (test networks)
//   names its starting height only: there the order has no first and no last
//   depth, and every other condition holds.
//
// Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "impl/xmr/pathb/pathb_pool_identity.hpp"

namespace c2pool::xmr::pathb {

// The launch day, in Monero blocks above the starting block: the order counts while the starting block is this deep,
// both ends included. No digest, frame or verdict reads either.
inline constexpr std::uint64_t kLaunchDepthFirst = 60;
inline constexpr std::uint64_t kLaunchDepthLast = 62;
static_assert(kLaunchDepthFirst == kGenesisMinDepth, "the launch day begins at the depth the pool identity needs");
static_assert(kLaunchDepthFirst <= kLaunchDepthLast);

// How deep the block at `height` is under the chain's best height `tip`.
constexpr std::uint64_t starting_block_depth(std::uint64_t tip, std::uint64_t height) noexcept {
    return tip >= height ? tip - height : 0;
}

// What the node's own directory says about a chain of this pool it held before.
enum class LaunchSign : std::uint8_t {
    None,  // nothing
    Held,  // it held a chain of this pool
};

struct LaunchInputs {
    bool given = false;           // the owner's order
    bool first_position = false;  // the node's best tip is the first position
    LaunchSign sign = LaunchSign::None;
    bool synced = false;   // the node's Monero view is synced
    bool derived = false;  // the pool's identity is derived from the starting block (else: raw)
    // derived: the starting block's depth; none: no Monero tip, or the starting block is not on the node's Monero chain
    std::optional<std::uint64_t> depth;
    bool peer_tip = false;  // a connected peer names a best tip this node does not hold
};

// Counts, or the first reason why the order does not count.
enum class LaunchReason : std::uint8_t {
    Counts,
    NotGiven,
    NotFirstPosition,
    SignHeld,
    NotSynced,
    BlockNotHeld,
    TooEarly,
    TooLate,
    PeerTip,
};

inline LaunchReason launch_order(const LaunchInputs& in) noexcept {
    if (!in.given) return LaunchReason::NotGiven;
    if (!in.first_position) return LaunchReason::NotFirstPosition;
    if (in.sign == LaunchSign::Held) return LaunchReason::SignHeld;
    if (!in.synced) return LaunchReason::NotSynced;
    if (in.derived) {
        if (!in.depth) return LaunchReason::BlockNotHeld;
        if (*in.depth < kLaunchDepthFirst) return LaunchReason::TooEarly;
        if (*in.depth > kLaunchDepthLast) return LaunchReason::TooLate;
    }
    if (in.peer_tip) return LaunchReason::PeerTip;
    return LaunchReason::Counts;
}

// The reason in words, for the log and the status.
inline std::string launch_reason_text(LaunchReason r) {
    switch (r) {
        case LaunchReason::Counts: return "the launch order counts";
        case LaunchReason::NotGiven: return "no launch order on this node";
        case LaunchReason::NotFirstPosition: return "this node holds a chain of this pool";
        case LaunchReason::SignHeld: return "this node held a chain of this pool before";
        case LaunchReason::NotSynced: return "the launch order waits: the Monero view is not synced";
        case LaunchReason::BlockNotHeld:
            return "the launch order does not count: the starting block is not on this node's Monero chain";
        case LaunchReason::TooEarly:
            return "the launch order waits: the starting block is less than " + std::to_string(kLaunchDepthFirst) +
                   " blocks deep";
        case LaunchReason::TooLate:
            return "the launch order does not count: the starting block is more than " + std::to_string(kLaunchDepthLast) +
                   " blocks deep";
        case LaunchReason::PeerTip: return "the launch order waits: a peer names a chain of this pool";
    }
    return "?";
}

}  // namespace c2pool::xmr::pathb
