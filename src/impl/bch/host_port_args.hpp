// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// HOST:PORT argument and settings splits used by main_bch.cpp (#965), split by
// core::split_host_port / core::split_listen_spec. The port text is converted
// as before (std::stoi / std::stoul, which throw on a non-number).

#include <core/host_port.hpp>

#include <cstdint>
#include <string>

namespace bch
{

// --stratum / --http [HOST:]PORT. A bare PORT leaves `addr` unchanged.
inline void split_bind_arg(const std::string& v, std::string& addr, uint16_t& port)
{
    const auto s = core::split_listen_spec(v);
    if (s.host)
        addr = *s.host;
    port = static_cast<uint16_t>(std::stoul(s.port));
}

// --peer / setting coin_p2p.connect HOST[:PORT]. Without a port, `port` is
// unchanged (the network default).
inline void split_peer_arg(const std::string& v, std::string& host, uint16_t& port)
{
    const auto hp = core::split_host_port(v);
    host = hp.host;
    if (hp.port)
        port = static_cast<uint16_t>(std::stoi(*hp.port));
}

// --sharechain-addnode HOST:PORT (port required). Returns false when the
// value has no port ("HOST", a bare v6, "[v6]").
inline bool split_required_host_port(const std::string& ep, std::string& host, uint16_t& port)
{
    const auto hp = core::split_host_port(ep);
    if (!hp.port)
        return false;
    host = hp.host;
    port = static_cast<uint16_t>(std::stoi(*hp.port));
    return true;
}

} // namespace bch
