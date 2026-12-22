// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace core {

// #1985: miner and peer IP masking for web viewers that are not local.
//
// /stratum_stats, /peer_list, /pings, /peer_versions and /peer_txpool_sizes
// are public routes. Before #1985 they showed each miner's
// "ip:port" and each incoming peer's address to any internet viewer. Now a
// viewer whose request does not pass core::HttpSession::admin_ok()
// (core/web_local_auth.hpp) gets a token in place of the address:
//
//   "h:" + first 8 hex digits of HMAC-SHA256(key, bare host)
//
// The key is 32 bytes drawn once per process from the OS CSPRNG, so a token
// cannot be reversed by hashing the 2^32 IPv4 space. The port is dropped, so
// all connections from one host share one token (the per-IP grouping in
// stratum.html still works). If the CSPRNG draw fails the token is
// "h:unavailable", never a weak or reversible value.

/// "h:" + 8 lowercase hex of HMAC-SHA256(key, host).
std::string mask_host_with_key(const unsigned char* key, std::size_t key_len,
                               std::string_view host);

/// Mask an "ip", "ip:port", "[v6]:port" or bare v6 value with the process key.
/// The port is dropped; "[2001:db8::1]:3333" and "2001:db8::1" give one token.
/// An unbracketed "v6:port" that is not itself an IPv6 literal (a five-digit
/// port, or eight groups before the port) has its port dropped too:
/// "2001:db8::22:22556" gives the token of "[2001:db8::22]:22556". An
/// unbracketed "v6:port" that is also an IPv6 literal ("2001:db8::5:9999")
/// is read as that literal, port included.
std::string mask_ip_endpoint(std::string_view endpoint);

/// True when the host part of `s` is an IPv4 or IPv6 literal, or `s` is an
/// unbracketed IPv6 literal followed by ":port" (see mask_ip_endpoint).
bool is_ip_endpoint(std::string_view s);

/// The token of a coin peer endpoint (core::mask_coin_peer_rows()): the token
/// of the host alone, the same for every written form of one host.
///   - Any ":port" is dropped. A coin peer row carries "address:port", and
///     NetService::to_string() writes an IPv6 peer with no brackets, so an
///     unbracketed string whose trailing field is a port (decimal, 1..65535)
///     after an IPv6 literal is read as "v6:port" first: "2001:db8::5:9999"
///     is the host 2001:db8::5, as "[2001:db8::5]:9999" is.
///   - An IP host is hashed in its canonical text, the form
///     boost::asio::ip::address::to_string() writes: "2001:DB8:0:0:0:0:0:5"
///     and "2001:db8::5" give one token.
///   - An IPv4-mapped IPv6 address is hashed as its IPv4 address:
///     "::ffff:203.0.113.7" gives the token of "203.0.113.7".
///   - A host name is hashed in lower case, without its port:
///     "Seed.Example.org:9999" gives the token of "seed.example.org".
/// For "ip", "ip:port" and "[v6]:port" in canonical text this is the
/// mask_ip_endpoint() token of the same host. Known limit: a bare IPv6
/// address with no port whose last group is decimal after a "::" earlier in
/// the address ("2001:db8::5:9999" meant as an address) is read as "v6:port".
std::string mask_coin_peer_endpoint(std::string_view endpoint);

/// The IP host of a coin peer endpoint, read as mask_coin_peer_endpoint()
/// reads it ("ip", "ip:port", "[v6]:port", unbracketed "v6:port" first), in
/// canonical text (an IPv4-mapped address as its IPv4 address), and its port
/// (nullopt when there is none or it is not in 1..65535).
struct CoinPeerIp
{
    std::string             ip;
    std::optional<uint16_t> port;
};
/// nullopt when the host is not an IP literal: a host name, an onion or I2P
/// endpoint, "", a token. Address classes: ::classify_address()
/// (core/netaddress.hpp).
std::optional<CoinPeerIp> coin_peer_endpoint_ip(std::string_view endpoint);

}  // namespace core
