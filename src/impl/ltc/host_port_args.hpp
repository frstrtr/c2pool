// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// HOST:PORT settings split used by main_ltc.cpp (#965), split by
// core::split_listen_spec. The port text is converted as before (std::stoi,
// which throws on a non-number).

#include <core/host_port.hpp>

#include <string>

namespace ltc
{

// Setting stratum.bind, "[HOST:]PORT": only the port is used; an empty port
// text leaves `port` unchanged.
inline void stratum_bind_port_setting(const std::string& v, int& port)
{
    const auto s = core::split_listen_spec(v);
    if (!s.port.empty())
        port = std::stoi(s.port);
}

} // namespace ltc
