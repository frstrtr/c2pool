// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ---------------------------------------------------------------------------
// core::netgroup -- the outbound-diversity group of a peer address, after
// Bitcoin Core's CNetAddr::GetGroup (without an asmap):
//   * routable IPv4: its /16              "4:a.b"
//   * routable IPv6: its /32              "6:xxxx:xxxx"
//   * IPv4-mapped IPv6: as the IPv4 address it maps
//   * a non-routable address (loopback, RFC1918 private, link-local, ...):
//     a group of its own, per address    "local:<address>"
//   * a host that is not an IP literal: a group of its own   "host:<host>"
// An outbound peer pool keeps at most one connection per group, so its peers
// do not all sit in one provider's network; LAN and loopback peers are never
// grouped together.
// ---------------------------------------------------------------------------

#include <core/netaddress.hpp>

#include <boost/asio/ip/address.hpp>
#include <boost/system/error_code.hpp>

#include <cstdio>
#include <string>

namespace core {

inline std::string netgroup(const std::string& host)
{
    boost::system::error_code ec;
    auto a = boost::asio::ip::make_address(host, ec);
    if (ec)
        return "host:" + host;
    if (a.is_v6() && a.to_v6().is_v4_mapped())
        a = boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, a.to_v6());
    const std::string text = a.to_string();
    if (classify_address(text) != AddrClass::routable)
        return "local:" + text;
    char buf[24];
    if (a.is_v4()) {
        const auto b = a.to_v4().to_bytes();
        std::snprintf(buf, sizeof buf, "4:%u.%u", unsigned(b[0]), unsigned(b[1]));
    } else {
        const auto b = a.to_v6().to_bytes();
        std::snprintf(buf, sizeof buf, "6:%02x%02x:%02x%02x", unsigned(b[0]), unsigned(b[1]),
                      unsigned(b[2]), unsigned(b[3]));
    }
    return buf;
}

inline std::string netgroup(const PeerEndpoint& ep)
{
    return netgroup(ep.host());
}

}  // namespace core
