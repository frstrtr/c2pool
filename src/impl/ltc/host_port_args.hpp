// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// HOST:PORT split for main_ltc.cpp's sharechain seed nodes (#965), split by
// core::split_host_port. Never throws.

#include <core/host_port.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <utility>

namespace ltc
{

// -n / YAML seed_nodes HOST:PORT or [V6]:PORT (port required). nullopt for a
// value without a port ("HOST", a bare v6, "[v6]", an unbracketed
// "v6:port", "HOST:PORT:x"), a malformed bracket, or a port std::stoi
// refuses; main_ltc prints "<flag> malformed (want HOST:PORT; write an IPv6
// address as [v6]:port): <value>" and exits with code 2. The port is
// std::stoi's, as NetService(std::string) took it before (core::stoi_port).
inline std::optional<std::pair<std::string, uint16_t>> parse_seed_node(const std::string& v)
{
    const auto hp = core::split_host_port(v);
    if (!hp.port || hp.malformed)
        return std::nullopt;
    const auto port = core::stoi_port(*hp.port);
    if (!port)
        return std::nullopt;
    return std::make_pair(hp.host, *port);
}

} // namespace ltc
