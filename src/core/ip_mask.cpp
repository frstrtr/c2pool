// SPDX-License-Identifier: AGPL-3.0-or-later
#include "ip_mask.hpp"

#include <array>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <optional>
#include <string>

#include <errno.h>
#if defined(__linux__)
#include <sys/random.h>   // getrandom(2)
#endif
#ifdef _WIN32
// asio must see winsock2.h before windows.h drags in winsock.h (MSVC C1189).
#include <boost/asio/ip/address.hpp>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>       // BCryptGenRandom (system CSPRNG)
#pragma comment(lib, "bcrypt")
#endif

#include <boost/asio/ip/address.hpp>
#include <btclibs/crypto/hmac_sha256.h>

#include "host_port.hpp"

namespace core {
namespace {

using IpMaskKey = std::array<unsigned char, 32>;

// OS CSPRNG only. A std::random_device / mt19937 key could be recovered and
// would let anyone reverse a token by hashing every IPv4 address.
bool os_random_bytes(unsigned char* buf, std::size_t len)
{
#if defined(_WIN32)
    return ::BCryptGenRandom(nullptr, buf, static_cast<ULONG>(len),
                             BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#else
#if defined(__linux__)
    std::size_t off = 0;
    while (off < len) {
        ssize_t n = ::getrandom(buf + off, len - off, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        off += static_cast<std::size_t>(n);
    }
    if (off == len) return true;
#endif
    std::ifstream ur("/dev/urandom", std::ios::binary);
    if (!ur) return false;
    ur.read(reinterpret_cast<char*>(buf), static_cast<std::streamsize>(len));
    return static_cast<std::size_t>(ur.gcount()) == len;
#endif
}

// Drawn once per process; nullopt if the CSPRNG failed.
const std::optional<IpMaskKey>& process_key()
{
    static const std::optional<IpMaskKey> key = []() -> std::optional<IpMaskKey> {
        IpMaskKey k{};
        if (!os_random_bytes(k.data(), k.size()))
            return std::nullopt;
        return k;
    }();
    return key;
}

}  // namespace

std::string mask_host_with_key(const unsigned char* key, std::size_t key_len,
                               std::string_view host)
{
    unsigned char mac[CHMAC_SHA256::OUTPUT_SIZE];
    CHMAC_SHA256(key, key_len)
        .Write(reinterpret_cast<const unsigned char*>(host.data()), host.size())
        .Finalize(mac);
    char hex[9];
    for (int i = 0; i < 4; ++i)
        std::snprintf(hex + i * 2, 3, "%02x", static_cast<unsigned>(mac[i]));
    return std::string("h:") + std::string(hex, 8);
}

namespace {

// An unbracketed IPv6 address followed by ":port", as NetService::to_string()
// writes an IPv6 peer ("2001:db8::22:22556"): the address, when the trailing
// field is a port (decimal, 1..65535) and the rest is an IPv6 literal.
// nullopt otherwise.
std::optional<std::string> unbracketed_ipv6_before_port(std::string_view s)
{
    if (s.empty() || s.front() == '[')
        return std::nullopt;
    const auto last = s.rfind(':');
    if (last == std::string_view::npos || s.find(':') == last)
        return std::nullopt;  // fewer than two colons
    const std::string_view port = s.substr(last + 1);
    if (port.empty() || port.size() > 5)
        return std::nullopt;
    unsigned long n = 0;
    for (const char c : port) {
        if (c < '0' || c > '9')
            return std::nullopt;
        n = n * 10 + static_cast<unsigned long>(c - '0');
    }
    if (n == 0 || n > 65535)
        return std::nullopt;
    // `rest` keeps at least one colon, so only an IPv6 literal parses.
    std::string rest(s.substr(0, last));
    boost::system::error_code ec;
    boost::asio::ip::make_address(rest, ec);
    if (ec)
        return std::nullopt;
    return rest;
}

// The IP host of `s`, or nullopt when `s` is not an IP endpoint. The host
// part from parse_host_port() is tried first. An unbracketed IPv6 address
// followed by ":port" is not itself an IPv6 literal when, for example, the
// port has five digits ("2001:db8::22:22556") or the address has eight groups
// ("2001:db8:1:2:3:4:5:6:9999"); there the trailing ":port" is dropped.
std::optional<std::string> ip_host(std::string_view s)
{
    boost::system::error_code ec;
    std::string host = parse_host_port(s).host;
    boost::asio::ip::make_address(host, ec);
    if (!ec)
        return host;
    return unbracketed_ipv6_before_port(s);
}

// The canonical text of the IP literal `host`: the form
// boost::asio::ip::address::to_string() writes (lower case, zero groups
// compressed), an IPv4-mapped IPv6 address as its IPv4 address. nullopt when
// `host` is not an IP literal.
std::optional<std::string> canonical_ip(const std::string& host)
{
    boost::system::error_code ec;
    const auto a = boost::asio::ip::make_address(host, ec);
    if (ec)
        return std::nullopt;
    if (a.is_v6() && a.to_v6().is_v4_mapped())
        return boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, a.to_v6()).to_string();
    return a.to_string();
}

// The IP host of a coin peer endpoint, canonical, or nullopt when `s` is not
// an IP endpoint. A coin peer row carries "address:port", so the unbracketed
// "v6:port" reading comes first here: "2001:db8::5:9999" is 2001:db8::5.
std::optional<std::string> coin_peer_ip_host(std::string_view s)
{
    const auto before_port = unbracketed_ipv6_before_port(s);
    return canonical_ip(before_port ? *before_port : parse_host_port(s).host);
}

}  // namespace

std::string mask_ip_endpoint(std::string_view endpoint)
{
    const auto& key = process_key();
    if (!key)
        return "h:unavailable";
    const auto ip = ip_host(endpoint);
    return mask_host_with_key(key->data(), key->size(),
                              ip ? *ip : parse_host_port(endpoint).host);
}

bool is_ip_endpoint(std::string_view s)
{
    return ip_host(s).has_value();
}

std::string mask_coin_peer_endpoint(std::string_view endpoint)
{
    const auto& key = process_key();
    if (!key)
        return "h:unavailable";
    const auto ip = coin_peer_ip_host(endpoint);
    std::string host = ip ? *ip : parse_host_port(endpoint).host;
    // A host name is case-insensitive (RFC 4343): "Seed.Example.org" and
    // "seed.example.org" give one token. Canonical IP text is lower case.
    for (char& c : host)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return mask_host_with_key(key->data(), key->size(), host);
}

std::optional<CoinPeerIp> coin_peer_endpoint_ip(std::string_view endpoint)
{
    if (const auto before_port = unbracketed_ipv6_before_port(endpoint)) {
        const auto ip = canonical_ip(*before_port);
        if (!ip)
            return std::nullopt;
        return CoinPeerIp{*ip, parse_port_str(endpoint.substr(before_port->size() + 1))};
    }
    const HostPort hp = parse_host_port(endpoint);
    const auto ip = canonical_ip(hp.host);
    if (!ip)
        return std::nullopt;
    return CoinPeerIp{*ip, hp.port};
}

}  // namespace core
