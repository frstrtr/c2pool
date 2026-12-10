// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// HOST:PORT argument splits used by main_dash.cpp (#965), split by
// core::split_host_port / core::split_listen_spec. The port must be all
// digits in 1..65535.

#include <core/host_port.hpp>
#include <core/netaddress.hpp>

#include <cstdint>
#include <cstdlib>
#include <string>

namespace dash
{

// "HOST:PORT" or "[V6]:PORT" (PORT mandatory, HOST non-empty, bracket well
// formed). false leaves `out` unchanged.
inline bool parse_hostport(const std::string& str, NetService& out)
{
    const auto hp = core::split_host_port(str);
    if (!hp.port || hp.malformed || hp.host.empty() || hp.port->empty())
        return false;
    const std::string& pstr = *hp.port;
    if (pstr.find_first_not_of("0123456789") != std::string::npos) return false;
    const long p = std::strtol(pstr.c_str(), nullptr, 10);
    if (p <= 0 || p > 65535) return false;
    out = NetService(hp.host, static_cast<uint16_t>(p));
    return true;
}

// "[HOST:]PORT". A bare PORT keeps the caller-supplied default host; a given
// HOST must be non-empty and the bracket well formed. host and port are
// written only when the whole value checks out; false leaves both unchanged.
inline bool parse_listen(const std::string& str, std::string& host, uint16_t& port)
{
    const auto s = core::split_listen_spec(str);
    if (s.malformed) return false;
    if (s.host && s.host->empty()) return false;
    const std::string& pstr = s.port;
    if (pstr.empty() || pstr.find_first_not_of("0123456789") != std::string::npos) return false;
    const long p = std::strtol(pstr.c_str(), nullptr, 10);
    if (p <= 0 || p > 65535) return false;
    if (s.host) host = *s.host;
    port = static_cast<uint16_t>(p);
    return true;
}

} // namespace dash
