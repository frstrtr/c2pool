// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Which requests the web server's local-only routes answer, and the node token
// they need.
//
// A local-only request is a direct local one (core::is_direct_local_request:
// a loopback peer, no forwarding header, never on the stratum port) and
// - its one Host header names this machine: localhost, a 127.0.0.0/8 address,
//   [::1], or a --web-local-host name; the port is ignored, so `ssh -L` may
//   use any local port. No Host header, or two: refused.
// - Origin, when present, is "http://" + that Host.
// - Sec-Fetch-Site, when present, is same-origin or none.
// - It carries the node token: Authorization: Basic, any user name, the token
//   as the password. Not the JSON-RPC methods that hand out or take proof of
//   work, and no route with --web-local-auth loopback.
// The checks need no socket and no server; HttpSession applies them
// (HttpSession::pow_refusal, admin_refusal).
//
// The token is <data-dir>/web-admin.token: 32 random bytes as 64 hex
// characters, written on the first start (owner only), kept across restarts.
// To replace it, delete the file and restart the node. A file that fails a
// check of c2pool::config_endpoint::load_owner_token_file is never
// overwritten: the node then has no token, and no request has it. The token
// is in no log line, no answer and no error text, and the static files of
// --dashboard-dir never include it (core/static_file_path.hpp).

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace core {

/// --web-local-auth.
enum class WebLocalAuthMode {
    Token,      // a local request with the node token
    Loopback,   // a local request without it
};

/// --web-local-auth token|loopback. false for anything else (out is left
/// unchanged).
bool parse_web_local_auth(std::string_view value, WebLocalAuthMode& out);

/// The settings-file key web.local_auth: the same values; anything else is
/// refused with a warning and `out` is left as it was.
bool apply_web_local_auth_setting(const std::string& value, WebLocalAuthMode& out);

/// The process's --web-local-auth and --web-local-host, for coin mains whose
/// web server is set up far from the command-line parse: the parse writes it,
/// the web wiring reads it.
struct WebLocalAuthSettings {
    WebLocalAuthMode mode = WebLocalAuthMode::Token;
    std::vector<std::string> hosts;   // as add_web_local_host() keeps them
};
WebLocalAuthSettings& web_local_auth_setting();

/// What the web server checks a local-only request against.
struct WebLocalAuth {
    WebLocalAuthMode mode = WebLocalAuthMode::Token;
    std::string token;                // "": none loaded, no request has it
    std::vector<std::string> hosts;   // more Host names than the loopback ones
};

/// The token file's name in the data directory.
inline constexpr std::string_view kWebAdminTokenFile = "web-admin.token";

struct WebAdminToken {
    std::string path;
    std::string token;    // "" when the file was refused
    std::string reason;   // why, when it was refused; never the token
};

/// Read <data_dir>/web-admin.token, creating it (and the directory) when it
/// does not exist. Two processes that start at once on one data directory get
/// the same token: the file is created exclusively, and the other one reads
/// it, waiting up to two seconds for its content.
WebAdminToken load_or_create_web_admin_token(const std::filesystem::path& data_dir);

/// An Authorization header value that is Basic with `token` as the password,
/// whatever the user name. false when `token` is "".
bool has_basic_token(std::string_view authorization, const std::string& token);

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
    Token,       // the node token is missing or wrong
    NoToken,     // the node has no token loaded
};

/// The "reason" a refusal tells a direct local client; "" for a client that
/// is not direct local.
std::string_view local_refusal_reason(LocalRefusal why);

} // namespace core
