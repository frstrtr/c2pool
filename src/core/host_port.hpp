// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include <charconv>
#include <cstdint>
#include <exception>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace core {

// #965 Phase-2: IPv6-aware "host[:port]" parser.
//
// Replaces the naive rfind(':') / find(':') splits scattered across the HTTP,
// stratum, web and RPC config paths. Those splits leave the brackets in the
// host for "[2a00::1]:9999" and mangle a bare IPv6 literal (which contains many
// colons) into a bogus host+port. Forms handled:
//
//   "host"          -> { "host",     nullopt }
//   "host:port"     -> { "host",     port    }   (exactly one colon)
//   "1.2.3.4:port"  -> { "1.2.3.4",  port    }
//   "[::1]"         -> { "::1",      nullopt }   (brackets stripped)
//   "[::1]:port"    -> { "::1",      port    }
//   "2a00::1"       -> { "2a00::1",  nullopt }   (>=2 colons, unbracketed = v6)
//
// A port is accepted only if it is all digits in 1..65535; otherwise the port
// is nullopt and the host keeps the pre-colon portion (single-colon case) or
// the whole literal (bare-v6 case). Never throws; callers apply their own
// default/override when port is nullopt.
//
// Oracle: Bitcoin Core v32.1 SplitHostPort (src/util/strencodings.cpp:71-95),
// vectors netbase_splithost (src/test/netbase_tests.cpp:93-127). The port is
// split off only after "]" or when the input has exactly one colon; an
// unbracketed input with two or more colons is a host with no port. Same host
// and port on every vector Core accepts. On a vector Core rejects (port 0,
// empty, non-digit or > 65535) the port is nullopt here too; Core returns the
// input unsplit as the host, this helper returns the text before the
// separating colon (brackets stripped).
struct HostPort
{
    std::string           host;   // brackets stripped for [v6] forms
    std::optional<uint16_t> port; // nullopt when absent or unparsable
};

inline std::optional<uint16_t> parse_port_str(std::string_view v)
{
    if (v.empty()) return std::nullopt;
    unsigned long val = 0;
    const char* b = v.data();
    const char* e = b + v.size();
    auto [p, ec] = std::from_chars(b, e, val);
    if (ec != std::errc{} || p != e || val < 1 || val > 65535)
        return std::nullopt;
    return static_cast<uint16_t>(val);
}

// split_host_port: the same split as parse_host_port, with the port text
// returned as written (not validated, possibly empty) so a caller keeps its
// own port conversion and error handling. port is nullopt when the input has
// no port separator. bracketed: the value starts with '['. malformed: a '['
// without ']', or anything after ']' other than nothing or ':' + digits;
// callers refuse a malformed value (parse_host_port ignores the flag):
//
//   "host" / "1.2.3.4"      -> { host,      nullopt }
//   "host:p" (one colon)    -> { "host",    "p"     }
//   "[v6]"                  -> { "v6",      nullopt }               bracketed
//   "[v6]:p"                -> { "v6",      "p"     }               bracketed
//   "[v6]x80", "[v6]:80:90",
//   "[v6]:80abc", "[v6"     -> malformed
//   "a:b::c" (2+ colons)    -> { "a:b::c",  nullopt }
struct HostPortText
{
    std::string                host;
    std::optional<std::string> port;
    bool                       bracketed = false;
    bool                       malformed = false;
};

inline HostPortText split_host_port(std::string_view s)
{
    HostPortText r;

    if (!s.empty() && s.front() == '[')
    {
        r.bracketed = true;
        const auto rb = s.find(']');
        if (rb == std::string_view::npos)
        {
            r.host = std::string(s.substr(1));  // malformed, best-effort
            r.malformed = true;
            return r;
        }
        r.host = std::string(s.substr(1, rb - 1));
        const auto rest = s.substr(rb + 1);
        if (rest.empty())
            return r;
        if (rest.front() != ':')
        {
            r.malformed = true;  // "[v6]x80"
            return r;
        }
        r.port = std::string(rest.substr(1));
        if (r.port->find_first_not_of("0123456789") != std::string::npos)
            r.malformed = true;  // "[v6]:80:90", "[v6]:80abc"
        return r;
    }

    const auto first = s.find(':');
    if (first == std::string_view::npos)
    {
        r.host = std::string(s);  // bare host, no port
        return r;
    }
    if (first == s.rfind(':'))
    {
        // exactly one colon -> host:port
        r.host = std::string(s.substr(0, first));
        r.port = std::string(s.substr(first + 1));
        return r;
    }
    // >=2 colons, unbracketed -> bare IPv6 literal, no port
    r.host = std::string(s);
    return r;
}

// An unbracketed value with two or more colons: one IPv6 host with no port.
// A HOST[:PORT] site that read such a value as "host:port" before refuses it
// ("write [v6] or [v6]:port").
inline bool is_unbracketed_multi_colon(const HostPortText& t)
{
    return !t.bracketed && t.host.find(':') != std::string::npos;
}

inline HostPort parse_host_port(std::string_view s)
{
    auto t = split_host_port(s);
    HostPort r;
    r.host = std::move(t.host);
    if (t.port)
        r.port = parse_port_str(*t.port);
    return r;
}

// split_listen_spec: a "[HOST:]PORT" value (bind / listen / settings form).
// A value with no ':' and no leading '[' is all port (host nullopt). Any
// other value is split by split_host_port; a host without a port gives an
// empty port text, so the caller's own rule for a missing port applies.
//
//   "9327"           -> { nullopt,    "9327" }
//   "0.0.0.0:9327"   -> { "0.0.0.0",  "9327" }
//   "[::]:9327"      -> { "::",       "9327" }
//   "::" / "[::]"    -> { "::",       ""     }
struct ListenSpecText
{
    std::optional<std::string> host;
    std::string                port;
    bool                       malformed = false;  // split_host_port's flag
};

inline ListenSpecText split_listen_spec(std::string_view s)
{
    ListenSpecText r;
    if (s.find(':') == std::string_view::npos && (s.empty() || s.front() != '['))
    {
        r.port = std::string(s);
        return r;
    }
    auto t = split_host_port(s);
    r.host = std::move(t.host);
    r.port = t.port ? std::move(*t.port) : std::string();
    r.malformed = t.malformed;
    return r;
}

// parse_port_digits: a port text that is all digits with a value of at most
// 65535 (0 included: "port 0" disables a listener). nullopt for an empty text,
// any other character (sign, space, letter) or a larger value. Never throws.
inline std::optional<uint16_t> parse_port_digits(std::string_view v)
{
    if (v.empty() || v.size() > 5)
        return std::nullopt;
    unsigned long n = 0;
    for (const char c : v)
    {
        if (c < '0' || c > '9')
            return std::nullopt;
        n = n * 10 + static_cast<unsigned long>(c - '0');
    }
    if (n > 65535)
        return std::nullopt;
    return static_cast<uint16_t>(n);
}

// stoi_port: the port the lane call sites took with
// static_cast<uint16_t>(std::stoi(text)) (leading space and sign accepted,
// trailing text ignored, a value above 65535 wraps); nullopt where std::stoi
// throws (no leading number, or out of int range). Never throws.
inline std::optional<uint16_t> stoi_port(const std::string& text)
{
    try
    {
        return static_cast<uint16_t>(std::stoi(text));
    }
    catch (const std::exception&)
    {
        return std::nullopt;
    }
}

}  // namespace core
