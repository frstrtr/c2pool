// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// HOST:PORT argument and settings splits used by main_btc.cpp (#965), split by
// core::split_host_port / core::split_listen_spec. None of them throws.

#include <core/host_port.hpp>

#include <cstdint>
#include <string>

namespace btc
{

// --bitcoind / --p2pool / --sharechain-addnode HOST:PORT or [V6]:PORT (port
// required). Returns false, with host and port unchanged, when the value has
// no port ("HOST", a bare v6, "[v6]", "HOST:PORT:x"), a malformed bracket, or
// a port std::stoi refuses; main prints "<flag> requires HOST:PORT". The port
// is std::stoi's, as before (core::stoi_port).
inline bool split_required_host_port(const std::string& ep, std::string& host, uint16_t& port)
{
    const auto hp = core::split_host_port(ep);
    if (!hp.port || hp.malformed)
        return false;
    const auto p = core::stoi_port(*hp.port);
    if (!p)
        return false;
    host = hp.host;
    port = *p;
    return true;
}

// --stratum / --http and settings stratum.bind / sharechain.listen /
// daemon_rpc.endpoint, "[HOST:]PORT": a bare PORT leaves `h` unchanged.
// Returns false, with `h` and `p` unchanged, when the port is missing,
// empty, not all digits or above 65535 (core::parse_port_digits), or the
// bracket is malformed. The caller prints "<flag> malformed (want
// [HOST:]PORT): <value>" and exits with code 2.
inline bool split_bind_arg(const std::string& v, std::string& h, uint16_t& p)
{
    const auto s = core::split_listen_spec(v);
    if (s.malformed)
        return false;
    const auto port = core::parse_port_digits(s.port);
    if (!port)
        return false;
    if (s.host)
        h = *s.host;
    p = *port;
    return true;
}

} // namespace btc
