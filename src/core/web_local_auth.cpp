// SPDX-License-Identifier: AGPL-3.0-or-later

#include "web_local_auth.hpp"

#include <algorithm>
#include <optional>

#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/address_v6.hpp>

namespace core {

namespace {

char lower(char c)
{
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}

bool equal_ignoring_case(std::string_view a, std::string_view b)
{
    return std::equal(a.begin(), a.end(), b.begin(), b.end(),
                      [](char x, char y) { return lower(x) == lower(y); });
}

std::optional<boost::asio::ip::address_v6> parse_v6(std::string_view s)
{
    if (s.find('%') != std::string_view::npos)   // no zone index
        return std::nullopt;
    boost::system::error_code ec;
    const auto a = boost::asio::ip::make_address_v6(std::string(s), ec);
    if (ec)
        return std::nullopt;
    return a;
}

struct HostPort {
    std::string host;   // lower case; an IPv6 address canonical, in brackets
    bool has_port = false;
};

// "name", "name:port", "[v6]" or "[v6]:port"; nullopt for anything else.
std::optional<HostPort> split_host_port(std::string_view s)
{
    HostPort out;
    std::string_view rest;
    if (!s.empty() && s.front() == '[') {
        const auto close = s.find(']');
        if (close == std::string_view::npos)
            return std::nullopt;
        const auto v6 = parse_v6(s.substr(1, close - 1));
        if (!v6)
            return std::nullopt;
        out.host = "[" + v6->to_string() + "]";
        rest = s.substr(close + 1);
    } else {
        const auto name = s.substr(0, s.find(':'));
        if (name.empty() || name.size() > 253)
            return std::nullopt;
        for (char c : name) {
            c = lower(c);
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'))
                return std::nullopt;
            out.host.push_back(c);
        }
        rest = s.substr(name.size());
    }
    if (rest.empty())
        return out;
    if (rest.front() != ':' || rest.size() > 6)
        return std::nullopt;
    for (char c : rest.substr(1))
        if (c < '0' || c > '9')
            return std::nullopt;
    out.has_port = true;
    return out;
}

} // namespace

WebLocalAuthSettings& web_local_auth_setting()
{
    static WebLocalAuthSettings settings;
    return settings;
}

bool add_web_local_host(std::string_view name, std::vector<std::string>& hosts)
{
    // An IPv6 address may be given without its brackets.
    const auto v6 = parse_v6(name);
    const auto hp = split_host_port(v6 ? "[" + v6->to_string() + "]" : std::string(name));
    if (!hp || hp->has_port)
        return false;
    if (std::find(hosts.begin(), hosts.end(), hp->host) == hosts.end())
        hosts.push_back(hp->host);
    return true;
}

bool is_local_host_header(std::string_view host, const std::vector<std::string>& extra)
{
    const auto hp = split_host_port(host);
    if (!hp)
        return false;
    if (hp->host == "localhost" || hp->host == "[::1]")
        return true;
    // Dotted decimal in its one canonical spelling.
    boost::system::error_code ec;
    const auto v4 = boost::asio::ip::make_address_v4(hp->host, ec);
    if (!ec && v4.is_loopback() && v4.to_string() == hp->host)
        return true;
    return std::find(extra.begin(), extra.end(), hp->host) != extra.end();
}

bool is_same_http_origin(std::string_view origin, std::string_view host)
{
    static constexpr std::string_view kScheme = "http://";
    return origin.size() > kScheme.size()
        && equal_ignoring_case(origin.substr(0, kScheme.size()), kScheme)
        && equal_ignoring_case(origin.substr(kScheme.size()), host);
}

std::string_view local_refusal_reason(LocalRefusal why)
{
    switch (why) {
    case LocalRefusal::Host:
        return "Host must be localhost, a 127.0.0.0/8 address, [::1] or a --web-local-host name";
    case LocalRefusal::Origin:
        return "Origin and Sec-Fetch-Site must be this origin's own";
    case LocalRefusal::None:
    case LocalRefusal::NotDirect:
        break;
    }
    return {};
}

} // namespace core
