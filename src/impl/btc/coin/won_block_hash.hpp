// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// The name of a won block in the stop's log lines
// (core/coin/won_block_drain.hpp): the hash of its 80-byte header, SHA256d.

#include <span>
#include <string>
#include <vector>

#include <core/hash.hpp>
#include <core/uint256.hpp>

namespace btc::coin {

/// The hash of a serialized block (its first 80 bytes, the header), as hex;
/// "?" when the bytes are shorter than a header.
inline std::string won_block_hash_hex(const std::vector<unsigned char>& block_bytes)
{
    if (block_bytes.size() < 80)
        return "?";
    return Hash(std::span<const unsigned char>(block_bytes.data(), 80)).GetHex();
}

/// The same for a hex-encoded block.
inline std::string won_block_hash_hex(const std::string& block_hex)
{
    if (block_hex.size() < 160)
        return "?";
    std::vector<unsigned char> header(80);
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < 80; ++i) {
        const int hi = nibble(block_hex[2 * i]);
        const int lo = nibble(block_hex[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return "?";
        header[i] = static_cast<unsigned char>((hi << 4) | lo);
    }
    return won_block_hash_hex(header);
}

} // namespace btc::coin
