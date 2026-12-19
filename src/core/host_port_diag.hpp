// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// #965: operator-facing text for HOST[:PORT] values read by core::parse_host_port.
//   host_port_warning(s)       -> what parse_host_port dropped from s, or nullopt
//   format_host_port(host, p)  -> "host:p", or "[host]:p" when host contains ':'

#include <core/host_port.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace core {

// nullopt when parse_host_port keeps every part of `s`. Otherwise one of:
//   "unclosed '['"                       "[::1"
//   "text after ']' ignored"             "[::1]x80"
//   "port \"P\" ignored (not 1..65535)"  "host:+80", "host: 80", "[::1]:0"
// An empty port ("host:", "[::1]:") and a bare v6 ("::1") give nullopt.
inline std::optional<std::string> host_port_warning(std::string_view s)
{
    std::string_view port_text;
    if (!s.empty() && s.front() == '[')
    {
        const auto rb = s.find(']');
        if (rb == std::string_view::npos)
            return std::string("unclosed '['");
        const auto rest = s.substr(rb + 1);
        if (rest.empty())
            return std::nullopt;
        if (rest.front() != ':')
            return std::string("text after ']' ignored");
        port_text = rest.substr(1);
    }
    else
    {
        const auto first = s.find(':');
        if (first == std::string_view::npos || first != s.rfind(':'))
            return std::nullopt;   // no port, or a bare v6 host
        port_text = s.substr(first + 1);
    }
    if (port_text.empty() || parse_port_str(port_text))
        return std::nullopt;
    return "port \"" + std::string(port_text) + "\" ignored (not 1..65535)";
}

inline std::string format_host_port(std::string_view host, uint16_t port)
{
    const std::string p = std::to_string(port);
    if (host.find(':') != std::string_view::npos)
        return "[" + std::string(host) + "]:" + p;
    return std::string(host) + ":" + p;
}

}  // namespace core
