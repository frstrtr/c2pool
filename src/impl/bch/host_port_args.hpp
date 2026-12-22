// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// HOST:PORT argument and settings splits used by main_bch.cpp (#965), split by
// core::split_host_port / core::split_listen_spec. None of them throws.

#include <core/host_port.hpp>

#include <cstdint>
#include <optional>
#include <string>

namespace bch
{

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

// --peer / setting coin_p2p.connect HOST[:PORT], "[V6]" or "[V6]:PORT".
// Without a port, `port` is unchanged (the network default). Returns false,
// with host and port unchanged, for an unbracketed value with two or more
// colons ("2001:db8::1:8333", "host:8333:", "host::"), a malformed bracket,
// or a port std::stoi refuses ("host:", "host:abc"); the caller prints
// "<flag> malformed (want HOST[:PORT]; write an IPv6 address as [v6] or
// [v6]:port): <value>" and exits with code 2. The port is std::stoi's, as
// before (core::stoi_port).
inline bool split_peer_arg(const std::string& v, std::string& host, uint16_t& port)
{
    const auto hp = core::split_host_port(v);
    if (hp.malformed || core::is_unbracketed_multi_colon(hp))
        return false;
    std::optional<uint16_t> p;
    if (hp.port)
    {
        p = core::stoi_port(*hp.port);
        if (!p)
            return false;
    }
    host = hp.host;
    if (p)
        port = *p;
    return true;
}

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

} // namespace bch
