// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ---------------------------------------------------------------------------
// core::netgroup -- the outbound-diversity group of a peer address, after
// Bitcoin Core's NetGroupManager::GetGroup (without an asmap):
//   * routable IPv4: its /16                                    "4:a.b"
//   * an IPv6 address that embeds an IPv4 one (Core GetLinkedIPv4: IPv4-mapped,
//     6to4 2002::/16, Teredo 2001:0::/32 with the IPv4 inverted, NAT64
//     64:ff9b::/96, RFC6145 ::ffff:0:0:0/96): that IPv4's /16  "4:a.b"
//   * Hurricane Electric 2001:470::/32: its /36                 "6:2001:0470:x"
//   * other routable IPv6: its /32                              "6:xxxx:xxxx"
//   * a non-routable address (loopback, private, link-local, carrier NAT,
//     documentation, benchmark, multicast, reserved): a group of its own,
//     per address, or per address and port for an endpoint     "local:..."
//   * a host that is not an IP literal: a group of its own      "host:<host>"
// An outbound peer pool keeps at most one connection per group, except an
// explicitly configured peer (it holds its group) and, where the host allows
// it, a second peer in a held group when no new group is left and slots are
// short. LAN and loopback peers are never grouped together.
// ---------------------------------------------------------------------------

#include <core/netaddress.hpp>

#include <boost/asio/ip/address.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <cstdint>
#include <cstdio>
#include <initializer_list>
#include <optional>
#include <string>

namespace core {

namespace netgroup_detail {

/// Core CNetAddr::GetLinkedIPv4 for an IPv6 address (its 16 bytes): the IPv4
/// address it embeds, if any.
inline std::optional<std::array<uint8_t, 4>> linked_ipv4(const std::array<unsigned char, 16>& b)
{
    auto prefix = [&](std::initializer_list<uint8_t> p) {
        size_t i = 0;
        for (uint8_t v : p)
            if (b[i++] != v)
                return false;
        return true;
    };
    // NAT64 (RFC6052) and RFC6145: the last 4 bytes.
    if (prefix({0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0})
        || prefix({0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0}))
        return std::array<uint8_t, 4>{b[12], b[13], b[14], b[15]};
    // 6to4 (RFC3964): bytes 2..5.
    if (prefix({0x20, 0x02}))
        return std::array<uint8_t, 4>{b[2], b[3], b[4], b[5]};
    // Teredo (RFC4380): the last 4 bytes, inverted.
    if (prefix({0x20, 0x01, 0x00, 0x00}))
        return std::array<uint8_t, 4>{static_cast<uint8_t>(b[12] ^ 0xff), static_cast<uint8_t>(b[13] ^ 0xff),
                                      static_cast<uint8_t>(b[14] ^ 0xff), static_cast<uint8_t>(b[15] ^ 0xff)};
    return std::nullopt;
}

inline std::string ipv4_group(uint8_t a, uint8_t b)
{
    char buf[16];
    std::snprintf(buf, sizeof buf, "4:%u.%u", unsigned(a), unsigned(b));
    return buf;
}

/// The group of `host`; a non-routable address is keyed by `local_key`.
inline std::string group(const std::string& host, const std::string& local_key)
{
    boost::system::error_code ec;
    auto a = boost::asio::ip::make_address(host, ec);
    if (ec)
        return "host:" + host;
    if (a.is_v6() && a.to_v6().is_v4_mapped())
        a = boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, a.to_v6());
    if (classify_address(a.to_string()) != AddrClass::routable)
        return "local:" + local_key;
    if (a.is_v4()) {
        const auto b = a.to_v4().to_bytes();
        return ipv4_group(b[0], b[1]);
    }
    const auto b = a.to_v6().to_bytes();
    if (const auto v4 = linked_ipv4(b))
        return ipv4_group((*v4)[0], (*v4)[1]);
    char buf[24];
    if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x04 && b[3] == 0x70) {   // Hurricane Electric: /36
        std::snprintf(buf, sizeof buf, "6:2001:0470:%x", unsigned(b[4] >> 4));
        return buf;
    }
    std::snprintf(buf, sizeof buf, "6:%02x%02x:%02x%02x", unsigned(b[0]), unsigned(b[1]), unsigned(b[2]),
                  unsigned(b[3]));
    return buf;
}

}  // namespace netgroup_detail

/// The group of an address (a non-routable one is keyed by the address).
inline std::string netgroup(const std::string& host)
{
    boost::system::error_code ec;
    const auto a = boost::asio::ip::make_address(host, ec);
    return netgroup_detail::group(host, ec ? host : a.to_string());
}

/// The group of an endpoint (a non-routable one is keyed by address and
/// port: two nodes on one LAN host are two groups).
inline std::string netgroup(const PeerEndpoint& ep)
{
    return netgroup_detail::group(ep.host(), ep.to_string());
}

}  // namespace core
