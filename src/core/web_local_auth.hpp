// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Which requests the web server's local-only routes answer.
//
// A local-only request is a direct local one (core::is_direct_local_request:
// a loopback peer, no forwarding header, never on the stratum port) and
// - its one Host header names this machine: localhost, a 127.0.0.0/8 address,
//   [::1], or a --web-local-host name; the port is ignored, so `ssh -L` may
//   use any local port. No Host header, or two: refused.
// - Origin, when present, is "http://" + that Host.
// - Sec-Fetch-Site, when present, is same-origin or none.
// The checks need no socket and no server; HttpSession applies them
// (HttpSession::local_refusal).

#include <string>
#include <string_view>
#include <vector>

namespace core {

/// The --web-local-host names, for coin mains whose web server is set up far
/// from the command-line parse: the parse writes it, the web wiring reads it.
struct WebLocalAuthSettings {
    std::vector<std::string> hosts;   // as add_web_local_host() keeps them
};
WebLocalAuthSettings& web_local_auth_setting();

/// What the web server checks a local-only request against.
struct WebLocalAuth {
    std::vector<std::string> hosts;   // more Host names than the loopback ones
};

/// --web-local-host NAME: a host name or an IP address, with no port. It is
/// kept in lower case, an IPv6 address in brackets. false (nothing added) for
/// anything else.
bool add_web_local_host(std::string_view name, std::vector<std::string>& hosts);

/// A Host header value ("name[:port]") that names this machine: localhost, a
/// dotted 127.0.0.0/8 address, [::1], or a name in `extra`.
bool is_local_host_header(std::string_view host, const std::vector<std::string>& extra);

/// An Origin header value that is "http://" + `host` (the request's Host
/// header, with its port).
bool is_same_http_origin(std::string_view origin, std::string_view host);

/// Why a local-only request is refused.
enum class LocalRefusal {
    None,        // served
    NotDirect,   // not a direct local request
    Host,        // no Host header, two, or one that does not name this machine
    Origin,      // Origin or Sec-Fetch-Site names another site
};

/// The "reason" a refusal tells a direct local client; "" for a client that
/// is not direct local.
std::string_view local_refusal_reason(LocalRefusal why);

} // namespace core
