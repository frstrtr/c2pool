// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// The name of a won LTC or DOGE block in the stop's log lines
// (core/coin/won_block_drain.hpp): the hash of its 80-byte header, SHA256d.
// A DOGE block's AuxPoW part follows the header and is not hashed.

#include <span>
#include <string>
#include <vector>

#include <core/hash.hpp>
#include <core/uint256.hpp>

namespace ltc::coin {

/// The hash of a serialized block (its first 80 bytes, the header), as hex;
/// "?" when the bytes are shorter than a header.
inline std::string won_block_hash_hex(const std::vector<unsigned char>& block_bytes)
{
    if (block_bytes.size() < 80)
        return "?";
    return Hash(std::span<const unsigned char>(block_bytes.data(), 80)).GetHex();
}

} // namespace ltc::coin
