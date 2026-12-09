// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// HOST:PORT argument and settings splits used by main_dgb.cpp (#965), split by
// core::split_host_port / core::split_listen_spec. The port text is converted
// as before (std::stoi, which throws on a non-number).

#include <core/host_port.hpp>

#include <cstdint>
#include <string>
#include <utility>

namespace dgb
{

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

// --stratum / --http [HOST:]PORT. A bare PORT leaves `addr` unchanged.
inline void split_bind_arg(const std::string& v, std::string& addr, uint16_t& port)
{
    const auto s = core::split_listen_spec(v);
    if (s.host)
        addr = *s.host;
    port = static_cast<uint16_t>(std::stoi(s.port));
}

// Setting sharechain.listen, "[HOST:]PORT": only the port is used; an empty
// port text leaves `port` unchanged.
inline void listen_port_setting(const std::string& v, uint16_t& port)
{
    const auto s = core::split_listen_spec(v);
    if (!s.port.empty())
        port = static_cast<uint16_t>(std::stoi(s.port));
}

// --coin-daemon HOST[:PORT] -> embedded P2P dial target. coind_p2p_port > 0
// is the dial port; otherwise the port text is converted. With no port in
// the value, a host without ':' is converted whole (as before: "1.2.3.4"
// gives port 1, a host name throws); a v6 host without a port has no port
// text (std::stoi throws).
inline std::pair<std::string, uint16_t> coin_daemon_target(const std::string& coin_daemon,
                                                           int coind_p2p_port)
{
    const auto hp = core::split_host_port(coin_daemon);
    const std::string port_text = hp.port ? *hp.port
        : (hp.host.find(':') == std::string::npos ? coin_daemon : std::string());
    const uint16_t port = coind_p2p_port > 0
        ? static_cast<uint16_t>(coind_p2p_port)
        : static_cast<uint16_t>(std::stoi(port_text));
    return {hp.host, port};
}

} // namespace dgb
