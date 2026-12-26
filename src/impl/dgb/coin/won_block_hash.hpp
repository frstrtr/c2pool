// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// The name of a won block in the stop's log lines
// (core/coin/won_block_drain.hpp): the DGB block id, SHA256d of the 80-byte
// header (params.hpp block_hash_func, core::pow::sha256d), the hash
// p2p_node.hpp gives the block it sends.

#include <span>
#include <string>
#include <vector>

#include <core/hash.hpp>
#include <core/uint256.hpp>

namespace dgb::coin {

/// The hash of a serialized block (its first 80 bytes, the header), as hex;
/// "?" when the bytes are shorter than a header.
inline std::string won_block_hash_hex(const std::vector<unsigned char>& block_bytes)
{
    if (block_bytes.size() < 80)
        return "?";
    return Hash(std::span<const unsigned char>(block_bytes.data(), 80)).GetHex();
}

} // namespace dgb::coin
