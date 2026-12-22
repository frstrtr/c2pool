// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// DigiByte consensus sizes shared by the mempool and the job body
// (DigiByte Core v9.26.7 consensus/consensus.h).

#include <cstdint>

namespace dgb {
namespace coin {

inline constexpr uint64_t kDgbMaxBlockWeight = 4'000'000;   // DigiByte MAX_BLOCK_WEIGHT
inline constexpr uint64_t kDgbWitnessScaleFactor = 4;       // DigiByte WITNESS_SCALE_FACTOR

} // namespace coin
} // namespace dgb
