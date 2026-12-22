// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// Payouts whose private key is public: a stratum login policy, every lane.
//
// Rule: mining.authorize refuses a login whose payout address (or one of its
// merged-chain addresses) pays a 20-byte hash in kKnownKeyPayoutHashes, and
// mining.set_merged_addresses refuses such an address. The miner gets an error
// that says why. Anything paid to these hashes is lost: the private key of a
// published test vector is known to everyone, so the first sweeper takes the
// coins; the all-zero hash has no known key at all.
//
// The 20-byte hash is chain-independent, so one entry covers every coin's
// P2PKH, P2SH, P2WPKH and CashAddr form of it (bc1/tb1/bcrt1/ltc1/dgb1...,
// 1.../L.../D.../X..., bitcoincash:q...).
//
// LOCAL LOGIN POLICY ONLY. Share and block verification never read this list:
// a peer's share that pays one of these hashes stays valid (consensus is
// unchanged), and so does a share this node already holds.

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <btclibs/bech32.h>
#include <core/address_utils.hpp>

namespace core {

// secp256k1 private key 1 (public key = the generator G), and the burn hash:
//   751e76e8...3bd6  HASH160(compressed G). The BIP-173 / BIP-84 P2WPKH example
//                    (bc1qw508d6..., tb1qw508d6..., ltc1qw508d6...) and the
//                    P2PKH 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH.
//   91b24bf9...28a5  HASH160(uncompressed G): P2PKH 1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm.
//   bcfeb728...68f4  HASH160(0x00 0x14 || 751e76e8...3bd6): the P2SH-P2WPKH of key 1,
//                    3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN.
//   0000...0000      the all-zero hash: no key, a burn.
inline constexpr std::array<std::array<uint8_t, 20>, 4> kKnownKeyPayoutHashes = {{
    {0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94,
     0x1c, 0x45, 0xd1, 0xb3, 0xa3, 0x23, 0xf1, 0x43, 0x3b, 0xd6},
    {0x91, 0xb2, 0x4b, 0xf9, 0xf5, 0x28, 0x85, 0x32, 0x96, 0x0a,
     0xc6, 0x87, 0xab, 0xb0, 0x35, 0x12, 0x7b, 0x1d, 0x28, 0xa5},
    {0xbc, 0xfe, 0xb7, 0x28, 0xb5, 0x84, 0x25, 0x3d, 0x5f, 0x3f,
     0x70, 0xbc, 0xb7, 0x80, 0xe9, 0xef, 0x21, 0x8a, 0x68, 0xf4},
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
}};

/// True when the n-byte hash h is one of kKnownKeyPayoutHashes (n must be 20).
inline bool is_known_key_payout_hash(const uint8_t* h, size_t n)
{
    if (h == nullptr || n != 20) return false;
    for (const auto& k : kKnownKeyPayoutHashes) {
        bool eq = true;
        for (size_t i = 0; i < 20; ++i)
            if (k[i] != h[i]) { eq = false; break; }
        if (eq) return true;
    }
    return false;
}

/// The 20-byte hash a P2PKH, P2SH or P2WPKH scriptPubKey pays; nullopt for any
/// other script (P2WSH, P2TR, OP_RETURN, bare multisig, empty).
inline std::optional<std::array<uint8_t, 20>> payout_script_hash20(const std::vector<unsigned char>& s)
{
    size_t off = 0;
    if (s.size() == 25 && s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14 && s[23] == 0x88 && s[24] == 0xac)
        off = 3;   // P2PKH: OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
    else if (s.size() == 23 && s[0] == 0xa9 && s[1] == 0x14 && s[22] == 0x87)
        off = 2;   // P2SH: OP_HASH160 <20> OP_EQUAL
    else if (s.size() == 22 && s[0] == 0x00 && s[1] == 0x14)
        off = 2;   // P2WPKH: OP_0 <20>
    else
        return std::nullopt;
    std::array<uint8_t, 20> h{};
    for (size_t i = 0; i < 20; ++i) h[i] = s[off + i];
    return h;
}

/// True when the scriptPubKey pays a known-key hash.
inline bool is_known_key_payout_script(const std::vector<unsigned char>& script)
{
    const auto h = payout_script_hash20(script);
    return h && is_known_key_payout_hash(h->data(), h->size());
}

/// True when the address pays a known-key hash, in any coin's format: bech32
/// witness v0 under any HRP, Base58Check under any version byte, or a form a
/// coin-registered decoder resolves through address_to_script (BCH CashAddr).
inline bool is_known_key_payout_address(const std::string& address)
{
    if (address.empty()) return false;

    // bech32: the HRP is everything before the last '1' (the separator).
    const size_t sep = address.rfind('1');
    if (sep != std::string::npos && sep > 0) {
        std::string hrp = address.substr(0, sep);
        for (char& c : hrp)
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        int witver = -1;
        std::vector<uint8_t> prog;
        if (bech32::decode_segwit(hrp, address, witver, prog))
            return witver == 0 && is_known_key_payout_hash(prog.data(), prog.size());
    }

    // Base58Check: 1 version byte (any coin's) || 20-byte hash.
    const std::string hex = base58check_to_hash160(address);
    if (hex.size() == 40) {
        auto nib = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        std::array<uint8_t, 20> h{};
        for (size_t i = 0; i < 20; ++i) {
            const int hi = nib(hex[2 * i]), lo = nib(hex[2 * i + 1]);
            if (hi < 0 || lo < 0) return false;
            h[i] = static_cast<uint8_t>((hi << 4) | lo);
        }
        return is_known_key_payout_hash(h.data(), h.size());
    }

    // Anything else this node can turn into a script (a coin-registered decoder).
    return is_known_key_payout_script(address_to_script(address));
}

/// The text a refused miner sees (after "Unauthorized: ") and the node logs.
inline std::string known_key_payout_refusal(const std::string& address)
{
    return "payout address " + address +
           " has a publicly known private key (a test-vector or burn address): anything paid to it "
           "is lost; mine to an address whose key you hold";
}

} // namespace core
