// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// c2pool-ltc's explorer setting: the loopback-only /api/explorer surface and
// the recent LTC and DOGE blocks kept for it (explorer_depth_ltc,
// explorer_depth_doge). Pure policy, standard library only.
//
// On by default. The command line (--explorer / --no-explorer; the last one
// given wins) takes precedence over the config's "explorer" key, which
// takes precedence over the default.
// ---------------------------------------------------------------------------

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

} // namespace c2pool::ltc_doge
