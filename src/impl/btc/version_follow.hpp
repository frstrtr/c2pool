// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// Which share version may follow which on the BTC sharechain, on top of
// core::version_gate::verify_version_transition (the same version; an upgrade
// by one with 60% of the window behind the parent; a downgrade by one).
//
// V34/V35 (jtoomim/p2pool@ece15b03f data.py:497-510): with CHAIN_LENGTH shares
// of history behind the parent, a share follows only a share of its own type
// or of the type it succeeds; any other share "can't follow" it.
// V36 (p2pool-merged-v36@3c96a7935 data.py:1494-1498) also lets a share follow
// a share of its own successor's type: V35 after V36 (the ratchet stepping
// back).
// So, with that history, a lower version follows only a V36 or later parent.
// Without it, both admit every shape but an upgrade (unchanged here).
// ---------------------------------------------------------------------------

#include <core/version_gate.hpp>

#include <cstdint>
#include <stdexcept>
#include <string>

namespace btc {

inline void verify_version_follow(int64_t parent_version, int64_t share_version, bool have_history)
{
    if (have_history && share_version < parent_version
        && parent_version < static_cast<int64_t>(core::version_gate::V36_ACTIVATION_VERSION))
        throw std::invalid_argument("a V" + std::to_string(share_version) + " share can't follow a V"
                                    + std::to_string(parent_version) + " share");
}

} // namespace btc
