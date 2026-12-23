// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/impl/xmr/pathb/test/pathb_epoch0_frozen.hpp
// The digest of the first rules (epoch 0), one line a network, as the pool of
// that network was launched with. A pool's store and the state in each of its
// carriers name it: a release that moves it cannot read the pool's chain, and
// its nodes and the others refuse each other. After the launch rules change by
// a vote.
//
// At the launch tag, for that network: put the digest that
// v37_xmr_lane_rules_kat prints for it in the place of the words. After that no
// release changes the line, and the test fails when the program's digest moves.
// ---------------------------------------------------------------------------
#pragma once

#include <array>
#include <string_view>

#include "impl/xmr/pathb/pathb_lane_rules.hpp"

namespace pathb_lane_rules_cases {

inline constexpr std::string_view kNotFrozenYet = "not frozen yet";

struct FrozenEpoch0 {
    ::c2pool::xmr::pathb::LaneNet net;
    std::string_view digest;
};
inline constexpr std::array<FrozenEpoch0, 4> kFrozenEpoch0{{
    {::c2pool::xmr::pathb::LaneNet::Mainnet, kNotFrozenYet},
    {::c2pool::xmr::pathb::LaneNet::Testnet, kNotFrozenYet},
    {::c2pool::xmr::pathb::LaneNet::Stagenet, kNotFrozenYet},
    {::c2pool::xmr::pathb::LaneNet::Regtest, kNotFrozenYet},
}};

enum class FrozenVerdict { NotYet, Same, Moved };
// The program's digest against the frozen one; anything that is neither the words nor that digest is Moved.
inline FrozenVerdict frozen_verdict(std::string_view frozen, std::string_view live) {
    if (frozen == kNotFrozenYet) return FrozenVerdict::NotYet;
    return frozen == live ? FrozenVerdict::Same : FrozenVerdict::Moved;
}

}  // namespace pathb_lane_rules_cases
