// Copyright (c) 2017 Pieter Wuille
// Distributed under the MIT software license, see
// https://opensource.org/licenses/MIT
//
// Minimal bech32 / bech32m codec for segwit addresses (BIP 173, BIP 350).
// A witness version 0 address takes the bech32 checksum constant (1), versions
// 1 to 16 take bech32m (0x2bc830a3).

#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace bech32 {

namespace detail {

static const char CHARSET[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

// BIP-173 generator polynomial coefficients
static const uint32_t GEN[5] = {
    0x3b6a57b2u, 0x26508e6du, 0x1ea119fau, 0x3d4233ddu, 0x2a1462b3u
};

inline uint32_t polymod(const std::vector<uint8_t>& v)
{
    uint32_t chk = 1;
    for (uint8_t p : v) {
        uint8_t top = static_cast<uint8_t>(chk >> 25);
        chk = ((chk & 0x1ffffffu) << 5) ^ p;
        for (int i = 0; i < 5; ++i)
            if ((top >> i) & 1) chk ^= GEN[i];
    }
    return chk;
}

inline std::vector<uint8_t> hrp_expand(const std::string& hrp)
{
    std::vector<uint8_t> ret;
    ret.reserve(hrp.size() * 2 + 1);
    for (char c : hrp) ret.push_back(static_cast<uint8_t>(c) >> 5);
    ret.push_back(0);
    for (char c : hrp) ret.push_back(static_cast<uint8_t>(c) & 0x1f);
    return ret;
}

// The checksum constants: bech32 (BIP173) and bech32m (BIP350).
inline constexpr uint32_t BECH32_CONST  = 1;
inline constexpr uint32_t BECH32M_CONST = 0x2bc830a3;

// BIP350: the checksum constant of a segwit address of witness version
// `witver`: bech32 for version 0, bech32m for versions 1 to 16.
inline constexpr uint32_t segwit_checksum_const(int witver)
{
    return witver == 0 ? BECH32_CONST : BECH32M_CONST;
}

inline std::vector<uint8_t> create_checksum(const std::string&                hrp,
                                             const std::vector<uint8_t>& data,
                                             uint32_t                    constant)
{
    auto values = hrp_expand(hrp);
    values.insert(values.end(), data.begin(), data.end());
    values.resize(values.size() + 6);          // 6 zero bytes for checksum
    uint32_t mod = polymod(values) ^ constant;
    std::vector<uint8_t> ret(6);
    for (int i = 0; i < 6; ++i)
        ret[i] = static_cast<uint8_t>((mod >> (5 * (5 - i))) & 31);
    return ret;
}

// Convert a byte array from `frombits`-wide values to `tobits`-wide values.
// Used to pack 8-bit bytes into 5-bit groups for bech32 encoding.
inline bool convertbits(const std::vector<uint8_t>& in,
                        int frombits, int tobits, bool pad,
                        std::vector<uint8_t>& out)
{
    int acc = 0, bits = 0;
    const int maxv = (1 << tobits) - 1;
    for (uint8_t v : in) {
        if (v >> frombits) return false;
        acc = (acc << frombits) | v;
        bits += frombits;
        while (bits >= tobits) {
            bits -= tobits;
            out.push_back(static_cast<uint8_t>((acc >> bits) & maxv));
        }
    }
    if (pad) {
        if (bits) out.push_back(static_cast<uint8_t>((acc << (tobits - bits)) & maxv));
    } else if (bits >= frombits || ((acc << (tobits - bits)) & maxv)) {
        return false;
    }
    return true;
}

} // namespace detail

/// Encode a segwit native address, with its witness version's checksum
/// constant (BIP350: bech32 for version 0, bech32m for versions 1 to 16).
/// @param hrp    Human-readable part (e.g. "ltc", "bc", "tb", "tltc")
/// @param witver Witness version (0 for P2WPKH / P2WSH, 1 for P2TR)
/// @param prog   Witness program bytes (20 bytes for P2WPKH, 32 for P2WSH / P2TR)
/// @returns      The encoded address, or empty string on error.
inline std::string encode_segwit(const std::string&          hrp,
                                  int                         witver,
                                  const std::vector<uint8_t>& prog)
{
    // Prepend witness version as a 5-bit value
    std::vector<uint8_t> data;
    data.reserve(1 + (prog.size() * 8 + 4) / 5);
    data.push_back(static_cast<uint8_t>(witver));
    if (!detail::convertbits(prog, 8, 5, /*pad=*/true, data))
        return {};

    auto checksum = detail::create_checksum(hrp, data, detail::segwit_checksum_const(witver));
    data.insert(data.end(), checksum.begin(), checksum.end());

    std::string result = hrp + '1';
    result.reserve(result.size() + data.size());
    for (uint8_t d : data) result += detail::CHARSET[d];
    return result;
}

/// The lower-case form of an all-upper-case string (at least one upper-case
/// letter and no lower-case letter); any other string unchanged. BIP173: an
/// all-upper-case bech32 string reads as its lower-case form.
inline std::string fold_all_upper(const std::string& s)
{
    bool upper = false;
    for (char c : s) {
        if (c >= 'a' && c <= 'z') return s;
        if (c >= 'A' && c <= 'Z') upper = true;
    }
    if (!upper) return s;
    std::string out = s;
    for (auto& c : out)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return out;
}

/// Decode a segwit native address whose checksum is either constant (bech32
/// or bech32m), whatever its witness version; `constant` is the one it has.
/// @param hrp      Expected human-readable part (e.g. "ltc", "tltc", "bc", "tb");
///                 for an all-upper-case address it is compared lower-cased
/// @param addr     Bech32-encoded address
/// @param witver   [out] Witness version (0 for P2WPKH / P2WSH)
/// @param prog     [out] Witness program bytes
/// @param constant [out] The checksum constant (BECH32_CONST or BECH32M_CONST)
/// @returns        true on success
inline bool decode_segwit_with_constant(const std::string& hrp,
                                        const std::string& addr,
                                        int& witver,
                                        std::vector<uint8_t>& prog,
                                        uint32_t& constant)
{
    // Lowercase the address for decoding
    std::string lower;
    lower.reserve(addr.size());
    for (char c : addr) {
        if (c >= 'A' && c <= 'Z')
            lower += static_cast<char>(c - 'A' + 'a');
        else
            lower += c;
    }

    // Find the separator '1' (last occurrence)
    auto sep = lower.rfind('1');
    if (sep == std::string::npos || sep < 1 || sep + 7 > lower.size())
        return false;

    std::string got_hrp = lower.substr(0, sep);
    // An all-upper-case address reads as its lower-case form (BIP173), its
    // expected hrp included. Any other address keeps the exact compare.
    const bool all_upper = fold_all_upper(addr) != addr;
    if (got_hrp != (all_upper ? fold_all_upper(hrp) : hrp)) return false;

    // Decode data characters to 5-bit values
    std::vector<uint8_t> data;
    data.reserve(lower.size() - sep - 1);
    for (size_t i = sep + 1; i < lower.size(); ++i) {
        const char* p = std::strchr(detail::CHARSET, lower[i]);
        if (!p) return false;
        data.push_back(static_cast<uint8_t>(p - detail::CHARSET));
    }

    // Verify the checksum: either constant, bech32 or bech32m.
    auto values = detail::hrp_expand(got_hrp);
    values.insert(values.end(), data.begin(), data.end());
    uint32_t pm = detail::polymod(values);
    if (pm != detail::BECH32_CONST && pm != detail::BECH32M_CONST) return false;

    // Strip 6-byte checksum
    if (data.size() < 7) return false;  // witness version + at least 1 data char + 6 checksum
    data.resize(data.size() - 6);

    // First 5-bit value is witness version
    witver = data[0];
    if (witver > 16) return false;

    // Convert remaining 5-bit values to 8-bit witness program
    std::vector<uint8_t> dp(data.begin() + 1, data.end());
    prog.clear();
    if (!detail::convertbits(dp, 5, 8, /*pad=*/false, prog))
        return false;

    // BIP-141: witness program must be 2-40 bytes
    if (prog.size() < 2 || prog.size() > 40) return false;
    // For v0: must be exactly 20 (P2WPKH) or 32 (P2WSH)
    if (witver == 0 && prog.size() != 20 && prog.size() != 32) return false;

    constant = pm;
    return true;
}

/// Decode a segwit native address whose checksum is either constant, whatever
/// its witness version (the reading this decoder has always had; the readers
/// of stored, configured and share addresses keep it).
inline bool decode_segwit(const std::string& hrp,
                          const std::string& addr,
                          int& witver,
                          std::vector<uint8_t>& prog)
{
    uint32_t constant = 0;
    return decode_segwit_with_constant(hrp, addr, witver, prog, constant);
}

/// Decode a segwit native address whose checksum is its witness version's
/// (BIP350: bech32 for version 0, bech32m for versions 1 to 16).
inline bool decode_segwit_bip350(const std::string& hrp,
                                 const std::string& addr,
                                 int& witver,
                                 std::vector<uint8_t>& prog)
{
    uint32_t constant = 0;
    return decode_segwit_with_constant(hrp, addr, witver, prog, constant)
        && constant == detail::segwit_checksum_const(witver);
}

} // namespace bech32
