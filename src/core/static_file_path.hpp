// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// The on-disk file a static request names under the dashboard directory.
//
// A target is served only when all of these hold:
// - it starts with '/', and contains no "..", no "//", no '\' and no NUL;
// - the dashboard directory and the target both resolve (symlinks followed);
// - the resolved target lies below the resolved dashboard directory,
//   compared path component by path component;
// - the resolved target is a regular file, and its name is not
//   web-admin.token (core/web_local_auth.hpp), in any case.
// Anything else is not served (the caller answers 404).
//
// One helper for every static request, on the web port and on the stratum
// port with --stratum-http alike (both go through HttpSession).

#include "web_local_auth.hpp"   // kWebAdminTokenFile

#include <algorithm>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>

namespace core {

inline std::optional<std::filesystem::path>
resolve_static_file(const std::filesystem::path& dashboard_dir, std::string_view target)
{
    namespace fs = std::filesystem;

    if (target.empty() || target.front() != '/')
        return std::nullopt;
    if (target.find("..") != std::string_view::npos
        || target.find("//") != std::string_view::npos
        || target.find('\\') != std::string_view::npos
        || target.find('\0') != std::string_view::npos)
        return std::nullopt;

    std::error_code ec;
    const fs::path base = fs::canonical(dashboard_dir, ec);
    if (ec)
        return std::nullopt;

    const fs::path relative(std::string(target.substr(1)));
    if (relative.empty() || relative.is_absolute() || relative.has_root_name())
        return std::nullopt;

    const fs::path resolved = fs::canonical(base / relative, ec);
    if (ec)
        return std::nullopt;

    // Below the base by path components: every base component matches. The
    // base itself is a directory, so the regular-file rule below refuses it.
    auto r = resolved.begin();
    for (auto b = base.begin(); b != base.end(); ++b, ++r) {
        if (r == resolved.end() || *r != *b)
            return std::nullopt;
    }

    if (!fs::is_regular_file(resolved, ec) || ec)
        return std::nullopt;
    const auto name = resolved.filename();
    if (std::equal(name.native().begin(), name.native().end(),
                   kWebAdminTokenFile.begin(), kWebAdminTokenFile.end(),
                   [](auto c, char want) { return (c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c) == want; }))
        return std::nullopt;
    return resolved;
}

}  // namespace core
