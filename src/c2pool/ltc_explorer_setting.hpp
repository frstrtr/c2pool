// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// c2pool-ltc's explorer setting: the /api/explorer surface (direct local
// requests only) and the recent LTC and DOGE blocks kept for it
// (explorer_depth_ltc, explorer_depth_doge). Pure policy, standard library
// only.
//
// On by default. The command line (--explorer / --no-explorer; the last one
// given wins) takes precedence over the config's "explorer" key, which
// takes precedence over the default.
// ---------------------------------------------------------------------------

#include <cstdint>
#include <optional>

namespace c2pool::ltc_doge {

inline constexpr bool LTC_EXPLORER_DEFAULT = true;

/// The explorer setting from the command line's choice (`cli`: --explorer is
/// true, --no-explorer false, neither nullopt) and the config's "explorer"
/// key (`config`, nullopt when absent).
inline bool ltc_explorer_enabled(std::optional<bool> cli, std::optional<bool> config)
{
    if (cli)
        return *cli;
    if (config)
        return *config;
    return LTC_EXPLORER_DEFAULT;
}

/// A body at `height` is in the served window of a chain whose tip is at
/// `tip`: no more than `depth` below it (the explorer serves those heights).
inline bool explorer_in_window(uint32_t height, uint32_t depth, uint32_t tip)
{
    return uint64_t(height) + depth >= tip;
}

} // namespace c2pool::ltc_doge
