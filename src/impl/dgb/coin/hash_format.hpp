// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// dgb::coin::u256_be_display_hex -- SSOT for rendering a u256 as the
// GBT-conventional big-endian block-hash display hex (most-significant limb
// first, 64 lowercase hex digits, no 0x prefix; mirrors uint256::GetHex()
// ordering for a hash stored with limb[0] least-significant).
//
// Header-only u256 (coin/dgb_arith256.hpp) has no GetHex(), and the consuming
// TUs must not depend on btclibs' uint256, so the limbs are formatted directly.
//
// SSOT rationale: the stratum work source (stratum/work_source.cpp,
// previousblockhash + get_current_gbt_prevhash) and the embedded work path
// (coin/embedded_coin_node.hpp) both render the tip hash for the GBT template.
// Drawing both from ONE formatter means the two callers of build_work_template
// can never emit a previousblockhash in a divergent byte-encoding -- the same
// "cannot diverge" intent build_work_template itself enforces for the template
// body.
// ---------------------------------------------------------------------------

#include <cstdint>
#include <optional>
#include <string>

#include "dgb_arith256.hpp"  // dgb::coin::u256

namespace dgb::coin
{

inline std::string u256_be_display_hex(const u256& v)
{
    static constexpr char H[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (int li = 3; li >= 0; --li) {
        const uint64_t w = v.limb[li];
        for (int sh = 60; sh >= 0; sh -= 4)
            out.push_back(H[(w >> sh) & 0xF]);
    }
    return out;
}

// The inverse: a 64-hex big-endian display hash (either case) as the u256;
// none for any other text.
inline std::optional<u256> u256_from_be_display_hex(const std::string& hex)
{
    if (hex.size() != 64)
        return std::nullopt;
    u256 v;
    for (int li = 3; li >= 0; --li) {
        uint64_t w = 0;
        for (int k = 0; k < 16; ++k) {
            const char c = hex[static_cast<std::size_t>((3 - li) * 16 + k)];
            int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
            else return std::nullopt;
            w = (w << 4) | static_cast<uint64_t>(d);
        }
        v.limb[li] = w;
    }
    return v;
}

} // namespace dgb::coin
