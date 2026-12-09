// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// HOST:PORT argument and settings splits used by main_btc.cpp (#965), split by
// core::split_host_port / core::split_listen_spec. The port text is converted
// as before (std::stoi, which throws on a non-number).

#include <core/host_port.hpp>

#include <cstdint>
#include <string>

namespace btc
{

// --bitcoind / --p2pool / --sharechain-addnode HOST:PORT (port required).
// Returns false when the value has no port ("HOST", a bare v6, "[v6]").
inline bool split_required_host_port(const std::string& ep, std::string& host, uint16_t& port)
{
    const auto hp = core::split_host_port(ep);
    if (!hp.port)
        return false;
    host = hp.host;
    port = static_cast<uint16_t>(std::stoi(*hp.port));
    return true;
}

// --stratum / --http and settings stratum.bind / sharechain.listen /
// daemon_rpc.endpoint, "[HOST:]PORT": a bare PORT leaves `h` unchanged.
inline void split_bind_arg(const std::string& v, std::string& h, uint16_t& p)
{
    const auto s = core::split_listen_spec(v);
    if (s.host)
        h = *s.host;
    p = static_cast<uint16_t>(std::stoi(s.port));
}

} // namespace btc
