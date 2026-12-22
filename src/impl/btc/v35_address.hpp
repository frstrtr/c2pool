// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// The V34/V35 share address of the BTC network, as the reference
// implementation reads it (jtoomim/p2pool@ece15b03f).
//
// A V34/V35 share carries its payout as an address string (share_data.address).
// The reference turns it into the output script with bitcoin/data.py
// address_to_script2 (data.py:429-431 in Share.__init__); a share whose address
// it cannot turn into a script is invalid. The rule:
//   - base58check of exactly 25 bytes (version, hash160, checksum), the string
//     exactly its canonical encoding: the version must be ADDRESS_VERSION (0)
//     or ADDRESS_P2SH_VERSION (5), any other version is an error
//     (bitcoin/data.py:441-450) -> P2PKH 76a914<h>88ac / P2SH a914<h>87
//     (bitcoin/data.py:520-522);
//   - else BIP173 bech32 (util/segwit_addr.py:63-92: bech32 checksum only,
//     never bech32m; one case, upper or lower; hrp "bc"; witness version
//     <= 16; program 2..40 bytes; version 0 only 20 or 32 bytes): the program
//     is read as one integer and printed with '{:040x}' (V35 sets
//     padding_bugfix, data.py:54 and :853; bitcoin/data.py:496-503), so a
//     20-byte program is exact, a longer one loses its leading zero bytes, and
//     an odd digit count is an error; the script is 0x00, the byte count, the
//     bytes, for every witness version (bitcoin/data.py:518-519);
//   - anything else is an error.
// Testnet: versions 111 / 196, hrp "tb" only (bitcoin/networks/
// bitcoin_testnet.py:12-14); --testnet and --testnet4 read V35 addresses with
// these values. --regtest reads them with the mainnet values
// (PoolConfig::is_testnet is false there).
//
// A V34/V35 share in a V36 window: the V36 rules (frstrtr/p2pool-merged-v36@
// 3c96a7935) key its weight by the script THEY derive for its address
// (data.py:1381 share.new_script = address_to_script2; WeightsSkipList V36 and
// get_v36_decayed weights key by new_script, data.py:2504, :2648). Base58 is
// read as above; a bech32 program is read as a little-endian integer
// (bitcoin/data.py:533-546) and printed with '{:040x}' (load_share sets
// padding_bugfix for type >= 35, data.py:165), the bytes reversed back
// (bitcoin/data.py:593-614): a program shorter than 20 bytes is padded with
// zero bytes at its END, a longer one loses its trailing zero bytes, and an odd
// digit count is an error. v36_script_for_v35_address. Where the V36 rules
// have no script for it, the share is keyed by the script the V35 rules pay
// its address (get_share_script); the V36 rules hold no such share.
//
// A V35 share minted here carries only an address both rule sets read as the
// same script (v35_share_address_for_script): base58, P2WPKH, and P2WSH whose
// program starts and ends with a byte of 0x10 or above.
//
// V34/V35 PPLNS keys: the reference keys a share's weight by its address
// string (data.py:673, WeightsSkipList.get_delta: share.address), the finder
// fee by the share's own string (data.py:264-269), sums amounts per string,
// merges donation_script_to_address into the donation, sorts the dests by
// (is_donation, amount, string) and keeps [-4000:] (data.py:285-286), and
// derives each output's script from its own string (data.py:334-336). A V35
// weight key here is kV35AddressKeyTag followed by the address bytes, so
// distinct strings stay distinct outputs.
// ---------------------------------------------------------------------------

#include <btclibs/base58.h>
#include <core/hash.hpp>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace btc {

struct V35AddressNet {
    uint8_t p2pkh = 0;
    uint8_t p2sh = 5;
    std::vector<std::string> hrps{"bc"};
};

inline V35AddressNet v35_address_net(bool testnet)
{
    if (!testnet)
        return {};
    V35AddressNet n;
    n.p2pkh = 111;
    n.p2sh = 196;
    n.hrps = {"tb"};
    return n;
}

namespace v35_detail {

inline constexpr const char* kCharset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

inline uint32_t polymod(const std::vector<uint8_t>& v)
{
    static const uint32_t gen[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
    uint32_t chk = 1;
    for (uint8_t x : v) {
        const uint32_t b = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ x;
        for (int i = 0; i < 5; ++i)
            if ((b >> i) & 1)
                chk ^= gen[i];
    }
    return chk;
}

inline std::vector<uint8_t> hrp_expand(const std::string& hrp)
{
    std::vector<uint8_t> r;
    for (char c : hrp)
        r.push_back(static_cast<uint8_t>(static_cast<unsigned char>(c) >> 5));
    r.push_back(0);
    for (char c : hrp)
        r.push_back(static_cast<uint8_t>(static_cast<unsigned char>(c) & 31));
    return r;
}

/// segwit_addr.bech32_decode: (hrp, data without checksum) or nullopt.
inline std::optional<std::pair<std::string, std::vector<uint8_t>>> bech32_decode(std::string bech)
{
    bool lower = false, upper = false;
    for (char c : bech) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (u < 33 || u > 126)
            return std::nullopt;
        lower = lower || (c >= 'a' && c <= 'z');
        upper = upper || (c >= 'A' && c <= 'Z');
    }
    if (lower && upper)
        return std::nullopt;
    for (auto& c : bech)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    const auto pos = bech.rfind('1');
    if (pos == std::string::npos || pos < 1 || pos + 7 > bech.size() || bech.size() > 90)
        return std::nullopt;
    std::vector<uint8_t> data;
    for (size_t i = pos + 1; i < bech.size(); ++i) {
        const char* p = std::char_traits<char>::find(kCharset, 32, bech[i]);
        if (!p)
            return std::nullopt;
        data.push_back(static_cast<uint8_t>(p - kCharset));
    }
    const std::string hrp = bech.substr(0, pos);
    auto v = hrp_expand(hrp);
    v.insert(v.end(), data.begin(), data.end());
    if (polymod(v) != 1)   // BIP173 only: a bech32m checksum fails here
        return std::nullopt;
    data.resize(data.size() - 6);
    return std::make_pair(hrp, data);
}

/// segwit_addr.convertbits(data, 5, 8, False).
inline std::optional<std::vector<uint8_t>> from5(const std::vector<uint8_t>& d)
{
    uint32_t acc = 0;
    int bits = 0;
    std::vector<uint8_t> out;
    for (uint8_t x : d) {
        if (x >> 5)
            return std::nullopt;
        acc = ((acc << 5) | x) & 0xfff;
        bits += 5;
        while (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((acc >> bits) & 0xff));
        }
    }
    if (bits >= 5 || ((acc << (8 - bits)) & 0xff))
        return std::nullopt;
    return out;
}

inline std::vector<uint8_t> to5(const std::vector<uint8_t>& d)
{
    uint32_t acc = 0;
    int bits = 0;
    std::vector<uint8_t> out;
    for (uint8_t x : d) {
        acc = ((acc << 8) | x) & 0xfff;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out.push_back(static_cast<uint8_t>((acc >> bits) & 31));
        }
    }
    if (bits)
        out.push_back(static_cast<uint8_t>((acc << (5 - bits)) & 31));
    return out;
}

enum class Legacy { NotBase58, WrongNet, Ok };

/// The base58 part of address_to_pubkey_hash (bitcoin/data.py:441-450; the
/// V36 rules read it the same way, bitcoin/data.py:515-525): exactly the
/// canonical base58check of version + 20-byte hash; a version other than the
/// network's two is an error, not a fall-through to bech32.
inline Legacy legacy_script(const std::string& addr, const V35AddressNet& net, std::vector<unsigned char>& out)
{
    // DecodeBase58Check skips leading/trailing whitespace; the reference's
    // base58_decode does not (and bech32_decode then rejects it), so the
    // string must be exactly the canonical encoding of its payload.
    std::vector<unsigned char> payload;
    if (!DecodeBase58Check(addr, payload, 21) || payload.size() != 21
        || EncodeBase58Check(Span<const unsigned char>(payload.data(), payload.size())) != addr)
        return Legacy::NotBase58;
    if (payload[0] == net.p2pkh) {
        out = {0x76, 0xa9, 0x14};
        out.insert(out.end(), payload.begin() + 1, payload.end());
        out.push_back(0x88);
        out.push_back(0xac);
        return Legacy::Ok;
    }
    if (payload[0] == net.p2sh) {
        out = {0xa9, 0x14};
        out.insert(out.end(), payload.begin() + 1, payload.end());
        out.push_back(0x87);
        return Legacy::Ok;
    }
    return Legacy::WrongNet;   // "address not for this net!"
}

/// segwit_addr.decode(hrp, addr) for the network's hrp: (witver, program).
inline std::optional<std::pair<uint8_t, std::vector<uint8_t>>> segwit_decode(const std::string& addr,
                                                                             const V35AddressNet& net)
{
    const auto dec = bech32_decode(addr);
    if (!dec || dec->second.empty())
        return std::nullopt;
    bool hrp_ok = false;
    for (const auto& h : net.hrps)
        hrp_ok = hrp_ok || h == dec->first;
    if (!hrp_ok)
        return std::nullopt;
    const uint8_t witver = dec->second[0];
    auto prog = from5(std::vector<uint8_t>(dec->second.begin() + 1, dec->second.end()));
    if (!prog || prog->size() < 2 || prog->size() > 40 || witver > 16)
        return std::nullopt;
    if (witver == 0 && prog->size() != 20 && prog->size() != 32)
        return std::nullopt;
    return std::make_pair(witver, std::move(*prog));
}

/// 0x00, the byte count, the bytes of '{:040x}'.format(n) ('{:x}' without
/// padding_bugfix), n the integer whose big-endian bytes are `be`; the bytes
/// reversed when `reverse_out`. nullopt for an odd digit count.
inline std::optional<std::vector<unsigned char>> int_script(const std::vector<uint8_t>& be, bool padding_bugfix,
                                                            bool reverse_out)
{
    static const char* H = "0123456789abcdef";
    std::string hex;
    for (uint8_t b : be) {
        hex += H[b >> 4];
        hex += H[b & 15];
    }
    const auto nz = hex.find_first_not_of('0');
    hex = nz == std::string::npos ? std::string("0") : hex.substr(nz);
    if (padding_bugfix && hex.size() < 40)
        hex.insert(0, 40 - hex.size(), '0');
    if (hex.size() % 2)
        return std::nullopt;
    std::vector<unsigned char> bytes;
    for (size_t i = 0; i < hex.size(); i += 2)
        bytes.push_back(static_cast<unsigned char>(std::stoul(hex.substr(i, 2), nullptr, 16)));
    if (reverse_out)
        std::reverse(bytes.begin(), bytes.end());
    std::vector<unsigned char> s{0x00, static_cast<unsigned char>(bytes.size())};
    s.insert(s.end(), bytes.begin(), bytes.end());
    return s;
}

} // namespace v35_detail

/// The output script the reference pays a V34/V35 share address, or nullopt
/// where it raises (the share is invalid). padding_bugfix: '{:040x}' (V35 and
/// the V35 chain's generation transactions) or '{:x}' (a V34 share's own
/// address, data.py:50-53).
inline std::optional<std::vector<unsigned char>> v35_address_to_script(const std::string& addr,
                                                                       const V35AddressNet& net,
                                                                       bool padding_bugfix = true)
{
    std::vector<unsigned char> legacy;
    switch (v35_detail::legacy_script(addr, net, legacy)) {
    case v35_detail::Legacy::Ok:       return legacy;
    case v35_detail::Legacy::WrongNet: return std::nullopt;
    case v35_detail::Legacy::NotBase58: break;
    }
    const auto w = v35_detail::segwit_decode(addr, net);
    if (!w)
        return std::nullopt;
    // '{:040x}'.format(int(program)): the significant hex digits, left-padded
    // with '0' to 40 ('{:x}': not padded); an odd count cannot be unhexlified.
    return v35_detail::int_script(w->second, padding_bugfix, /*reverse_out=*/false);
}

/// The script the V36 rules (p2pool-merged-v36@3c96a7935) derive for a V34/V35
/// share's address string (share.new_script, data.py:1381), which keys that
/// share's weight in a V36 window; nullopt where they raise. Base58 as
/// v35_address_to_script; bech32: int(reversed(program)) printed with '{:040x}'
/// ('{:x}' without padding_bugfix), the bytes reversed (bitcoin/data.py:533-546,
/// :593-614).
inline std::optional<std::vector<unsigned char>> v36_script_for_v35_address(const std::string& addr,
                                                                            const V35AddressNet& net,
                                                                            bool padding_bugfix = true)
{
    std::vector<unsigned char> legacy;
    switch (v35_detail::legacy_script(addr, net, legacy)) {
    case v35_detail::Legacy::Ok:       return legacy;
    case v35_detail::Legacy::WrongNet: return std::nullopt;
    case v35_detail::Legacy::NotBase58: break;
    }
    const auto w = v35_detail::segwit_decode(addr, net);
    if (!w)
        return std::nullopt;
    std::vector<uint8_t> le(w->second.rbegin(), w->second.rend());
    return v35_detail::int_script(le, padding_bugfix, /*reverse_out=*/true);
}

/// The canonical V35 address string of a payout script (base58 P2PKH/P2SH,
/// lowercase bech32 for 0x00-prefixed programs), "" when it has none.
inline std::string v35_script_to_address(const std::vector<unsigned char>& s, const V35AddressNet& net)
{
    auto b58 = [](uint8_t ver, const unsigned char* h) {
        std::vector<unsigned char> p{ver};
        p.insert(p.end(), h, h + 20);
        return EncodeBase58Check(Span<const unsigned char>(p.data(), p.size()));
    };
    if (s.size() == 25 && s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14 && s[23] == 0x88 && s[24] == 0xac)
        return b58(net.p2pkh, s.data() + 3);
    if (s.size() == 23 && s[0] == 0xa9 && s[1] == 0x14 && s[22] == 0x87)
        return b58(net.p2sh, s.data() + 2);
    if (s.size() >= 4 && s[0] == 0x00 && s[1] == s.size() - 2) {
        std::vector<uint8_t> d{0};
        const auto p5 = v35_detail::to5(std::vector<uint8_t>(s.begin() + 2, s.end()));
        d.insert(d.end(), p5.begin(), p5.end());
        const std::string& hrp = net.hrps.front();
        auto v = v35_detail::hrp_expand(hrp);
        v.insert(v.end(), d.begin(), d.end());
        v.insert(v.end(), 6, 0);
        const uint32_t pm = v35_detail::polymod(v) ^ 1;
        std::string out = hrp + "1";
        for (uint8_t x : d)
            out += v35_detail::kCharset[x];
        for (int i = 0; i < 6; ++i)
            out += v35_detail::kCharset[(pm >> (5 * (5 - i))) & 31];
        return out;
    }
    return {};
}

/// The address a V35 share minted here carries for `payout_script`: its
/// canonical string, and only when the reference pays that string exactly
/// `payout_script` and the V36 rules key it by that same script; "" otherwise
/// (such a payout cannot be carried by a V35 share).
inline std::string v35_share_address_for_script(const std::vector<unsigned char>& payout_script,
                                                const V35AddressNet& net)
{
    std::string a = v35_script_to_address(payout_script, net);
    if (a.empty())
        return {};
    const auto back = v35_address_to_script(a, net);
    if (!back || *back != payout_script)
        return {};
    const auto v36 = v36_script_for_v35_address(a, net);
    if (!v36 || *v36 != payout_script)
        return {};
    return a;
}

inline constexpr unsigned char kV35AddressKeyTag = 0xfe;   // no payout script starts with it

inline std::vector<unsigned char> v35_weight_key(const std::string& addr)
{
    std::vector<unsigned char> k;
    k.reserve(1 + addr.size());
    k.push_back(kV35AddressKeyTag);
    k.insert(k.end(), addr.begin(), addr.end());
    return k;
}

inline bool is_v35_weight_key(const std::vector<unsigned char>& k)
{
    return !k.empty() && k[0] == kV35AddressKeyTag;
}

inline std::string v35_key_address(const std::vector<unsigned char>& k)
{
    return is_v35_weight_key(k) ? std::string(k.begin() + 1, k.end()) : std::string();
}

/// donation_script_to_address(net) (data.py:69-73): the P2PK donation script
/// read as script2_to_pubkey_address, the base58 P2PKH address of
/// hash160(pubkey).
inline std::string v35_donation_address(const std::vector<unsigned char>& p2pk_script, const V35AddressNet& net)
{
    if (p2pk_script.size() < 3 || p2pk_script.back() != 0xac || p2pk_script[0] != p2pk_script.size() - 2)
        return {};
    unsigned char h[20];
    CHash160().Write(std::span<const unsigned char>(p2pk_script.data() + 1, p2pk_script.size() - 2))
        .Finalize(std::span<unsigned char>(h, 20));
    std::vector<unsigned char> s{0x76, 0xa9, 0x14};
    s.insert(s.end(), h, h + 20);
    s.push_back(0x88);
    s.push_back(0xac);
    return v35_script_to_address(s, net);
}

} // namespace btc
