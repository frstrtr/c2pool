// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Inject scheduler — the node token of the node's local-only routes.
//
// Every route the companion uses but /uptime is local-only on the node
// (src/core/web_local_auth.hpp): it answers a request from the node's own host
// that carries the token in the node's <data-dir>/web-admin.token as the
// password of HTTP Basic, and any other one with 403. It is not the control
// token (TokenFile.hpp), which submit, validate and config apply need too, in
// the body.
//
//   * The file is read at every request to such a route, under the rules of
//     TokenFile::read (0600, owned by this user): a node that starts later or a
//     replaced token needs nothing here. The request goes without the token
//     when the file gives none, and HttpReply says why.
//   * The token goes in the Authorization header of a request to a local-only
//     route of the loopback node URL and nowhere else: not in argv, a URL, the
//     queue file or a log line.

#include "NodeApi.hpp"

#include "../../secure/SecureString.hpp"

#include <string>

namespace c2w::companion::sched {

inline constexpr const char* kAdminTokenFileName = "web-admin.token";

// The node's own list (is_local_only_path, src/core/http_session.cpp). `path`
// may have a query.
bool is_local_only_route(const std::string& path);

// The Authorization header value for a request to a local-only route: Basic,
// no user name, the token in `token_file` as the password. false + why (never
// the content) when the file gives no token; `value` is then empty.
bool admin_authorization(const std::string& token_file, c2w::secure::SecureString& value, std::string& why);

enum class LocalRefusal {
    None,     // another answer
    NotLocal, // not taken as a local request: a proxy, the Host, no token loaded on the node
    Token,    // the node token is missing or wrong
};

// Whether `r` is the 403 of a local-only route that refused the request before
// its handler ran (a refused control token is not); `text` then says what to
// do.
LocalRefusal local_refusal(const HttpReply& r, std::string& text);

} // namespace c2w::companion::sched
