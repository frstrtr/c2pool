// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Test helper: a web server that has a node token without reading a file, and
// the header a request carries it in (core/web_local_auth.hpp).

#include <core/web_local_auth.hpp>
#include <core/web_server.hpp>

#include <btclibs/util/strencodings.h>   // EncodeBase64

#include <string>
#include <utility>
#include <vector>

namespace core::test {

inline const std::string kNodeToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Authorization: Basic with `token` as the password.
inline std::string basic_auth(const std::string& token, const std::string& user = {})
{
    return "Basic " + EncodeBase64(user + ":" + token);
}

/// The Authorization header of a request that carries kNodeToken.
inline std::string node_token_header() { return basic_auth(kNodeToken); }

/// `ws` needs kNodeToken on its local-only routes. Call before start().
inline void give_node_token(core::WebServer& ws, std::vector<std::string> hosts = {})
{
    core::WebLocalAuth auth;
    auth.token = kNodeToken;
    auth.hosts = std::move(hosts);
    ws.get_mining_interface()->set_web_local_auth(std::move(auth));
}

}  // namespace core::test
