// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// HOST:PORT argument splits used by main_dgb.cpp (#965), split by
// core::split_host_port / core::split_listen_spec. None of them throws.

#include <core/host_port.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <utility>

namespace dgb
{

// --sharechain-addnode HOST:PORT or [V6]:PORT (port required). Returns false,
// with host and port unchanged, when the value has no port ("HOST", a bare
// v6, "[v6]", "HOST:PORT:x"), a malformed bracket, or a port std::stoi
// refuses; main prints "--sharechain-addnode requires HOST:PORT". The port is
// std::stoi's, as before (core::stoi_port).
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

// --stratum / --http [HOST:]PORT. A bare PORT leaves `addr` unchanged.
// Returns false, with `addr` and `port` unchanged, when the port is missing,
// empty, not all digits or above 65535 (core::parse_port_digits), or the
// bracket is malformed. The caller prints "<flag> malformed (want
// [HOST:]PORT): <value>" and exits with code 2.
inline bool split_bind_arg(const std::string& v, std::string& addr, uint16_t& port)
{
    const auto s = core::split_listen_spec(v);
    if (s.malformed)
        return false;
    const auto p = core::parse_port_digits(s.port);
    if (!p)
        return false;
    if (s.host)
        addr = *s.host;
    port = *p;
    return true;
}

// --coin-daemon / setting coin_p2p.producer_target HOST[:PORT], "[V6]" or
// "[V6]:PORT" -> embedded P2P dial target. nullopt for an unbracketed value
// with two or more colons ("2001:db8::5:14022", "host:14022:", "host::") and
// a malformed bracket, with or without --coind-p2p-port. coind_p2p_port > 0
// is the dial port (the value's own port text is not read, as before).
// Otherwise the value must carry a port std::stoi takes (core::stoi_port, the
// same value as before); nullopt without one ("1.2.3.4", "[::1]", "host:").
// main_dgb prints "<flag> malformed (want HOST:PORT, or HOST with
// --coind-p2p-port; write an IPv6 address as [v6] or [v6]:port): <value>"
// and exits with code 2 on nullopt.
inline std::optional<std::pair<std::string, uint16_t>> coin_daemon_target(const std::string& coin_daemon,
                                                                          int coind_p2p_port)
{
    const auto hp = core::split_host_port(coin_daemon);
    if (hp.malformed || core::is_unbracketed_multi_colon(hp))
        return std::nullopt;
    if (coind_p2p_port > 0)
        return std::make_pair(hp.host, static_cast<uint16_t>(coind_p2p_port));
    if (!hp.port)
        return std::nullopt;
    const auto port = core::stoi_port(*hp.port);
    if (!port)
        return std::nullopt;
    return std::make_pair(hp.host, *port);
}

} // namespace dgb
