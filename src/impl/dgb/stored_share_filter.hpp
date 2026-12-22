// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// Stored shares are loaded in ascending height. A stored share of a version
// this node does not accept (share_version_accepted: 35, and 36 with
// --v36-ratchet) is not loaded, as share_init_verify refuses it from peers;
// a share whose parent was not loaded is not loaded either.
// ---------------------------------------------------------------------------

#include <impl/dgb/share_check.hpp>   // share_version_accepted

#include <core/uint256.hpp>

#include <cstdint>
#include <set>

namespace dgb {

struct StoredShareFilter
{
    std::set<uint256> not_loaded;
    int skipped = 0;

    // Before the share is parsed: true when its version is not accepted.
    bool version_refused(int64_t version, const uint256& hash)
    {
        if (share_version_accepted(version))
            return false;
        not_loaded.insert(hash);
        ++skipped;
        return true;
    }

    // After it is parsed: true when its parent was not loaded.
    bool parent_refused(const uint256& prev_hash, const uint256& hash)
    {
        if (!not_loaded.count(prev_hash))
            return false;
        not_loaded.insert(hash);
        ++skipped;
        return true;
    }
};

} // namespace dgb
