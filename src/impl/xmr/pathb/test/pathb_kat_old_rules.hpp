// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/impl/xmr/pathb/test/pathb_kat_old_rules.hpp
// A program from before the pool's first share had a range of its own: the
// list of rules it sends and what it answers to another program's. Its entry
// 0x07 holds fresh_max alone (8 bytes), its entries 0x0a and 0x0b the version 1
// of the pay window's two rules, its entry 0x10 the author's default share of
// that time, 0.1 %; all else in its list is this program's.
// Test-only.
// ---------------------------------------------------------------------------
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "impl/xmr/pathb/pathb_lane_rules.hpp"

namespace pathb_kat {

inline constexpr std::uint8_t kFreshId = 0x07;
inline constexpr std::size_t kOldFreshBytes = 8;
inline constexpr std::uint8_t kNRuleId = 0x0a;
inline constexpr std::uint8_t kWMaxId = 0x0b;
inline constexpr std::uint8_t kOldWindowVersion = 1;  // of both
inline constexpr std::uint8_t kDonationId = 0x10;
inline constexpr std::uint16_t kOldDonationBp = 10;  // the first two bytes of 0x10, little-endian
inline constexpr std::size_t kRulesHead = 3;  // u8 codec | LE16 rules_len

// `block`, a rules block of this program, as the old one sends it.
inline std::vector<std::uint8_t> old_rules_block(const std::vector<std::uint8_t>& block) {
    std::vector<std::uint8_t> out(block.begin(), block.begin() + kRulesHead);
    for (std::size_t o = kRulesHead; o + 2 <= block.size(); o += 2 + std::size_t{block[o + 1]}) {
        const std::size_t len = block[o] == kFreshId ? std::min<std::size_t>(kOldFreshBytes, block[o + 1]) : block[o + 1];
        out.push_back(block[o]);
        out.push_back(static_cast<std::uint8_t>(len));
        const bool window = block[o] == kNRuleId || block[o] == kWMaxId;
        for (std::size_t i = 0; i < len; ++i) {
            std::uint8_t v = window ? kOldWindowVersion : block[o + 2 + i];
            if (block[o] == kDonationId && i < sizeof(kOldDonationBp)) v = static_cast<std::uint8_t>(kOldDonationBp >> (8 * i));
            out.push_back(v);
        }
    }
    const std::size_t n = out.size() - kRulesHead;
    out[1] = static_cast<std::uint8_t>(n);
    out[2] = static_cast<std::uint8_t>(n >> 8);
    return out;
}

// What the old program answers to `block` at an equal epoch_cur: empty when every entry has the width it knows, else the
// text of its refusal. It reads the widths before any value.
inline std::string old_rules_answer(const std::vector<std::uint8_t>& block) {
    for (std::size_t o = kRulesHead; o + 2 <= block.size(); o += 2 + std::size_t{block[o + 1]}) {
        const ::c2pool::xmr::pathb::LaneRuleField* f = ::c2pool::xmr::pathb::lane_rule_field(block[o]);
        const std::size_t len = block[o] == kFreshId ? kOldFreshBytes : f != nullptr ? f->len : 0;
        if (f == nullptr || block[o + 1] != len)
            return "LANE_RULES_MISMATCH refused field=" + ::c2pool::xmr::pathb::lane_rule_field_name(block[o]);
    }
    return {};
}

}  // namespace pathb_kat
