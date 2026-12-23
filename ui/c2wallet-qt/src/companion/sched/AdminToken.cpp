// SPDX-License-Identifier: AGPL-3.0-or-later
#include "AdminToken.hpp"

#include "Json.hpp"
#include "TokenFile.hpp"

#include "../scan/RpcAuth.hpp" // basic_auth_value

#include <cstring>

namespace c2w::companion::sched {

bool is_local_only_route(const std::string& target)
{
    const std::string path = target.substr(0, target.find('?'));
    for (const char* prefix : {"/control/", "/api/admin/", "/api/explorer/", "/api/tx-inject/"})
        if (path.rfind(prefix, 0) == 0) return true;
    for (const char* p : {"/web/log", "/logs/export", "/mempool_entry", "/api/tx-inject-status", "/api/utxo/scan",
                          "/api/config", "/api/config/schema", "/api/config/apply"})
        if (path == p) return true;
    return false;
}

bool admin_authorization(const std::string& token_file, c2w::secure::SecureString& value, std::string& why)
{
    value.clear();
    c2w::secure::SecureString token;
    if (!TokenFile::read(token_file, token, why)) return false;
    c2w::secure::SecureBytes pair(token.size() + 1); // ":" + token: no user name
    pair[0] = ':';
    std::memcpy(pair.data() + 1, token.bytes(), token.size());
    const c2w::secure::SecureString b64 =
        scan::basic_auth_value(c2w::secure::SecureString(reinterpret_cast<const char*>(pair.data()), pair.size()));
    static constexpr char kScheme[] = "Basic ";
    constexpr size_t n = sizeof(kScheme) - 1;
    c2w::secure::SecureBytes header(n + b64.size());
    std::memcpy(header.data(), kScheme, n);
    std::memcpy(header.data() + n, b64.bytes(), b64.size());
    value.assign(reinterpret_cast<const char*>(header.data()), header.size());
    return true;
}

LocalRefusal local_refusal(const HttpReply& r, std::string& text)
{
    text.clear();
    json::J j;
    std::string perr;
    if (!r.transport_ok || r.status != 403 || !json::parse_bounded(r.body, j, perr) || !j.is_object())
        return LocalRefusal::None;
    json::Reader rd;
    const std::string error = rd.str(j, "error", "reply");
    const std::string reason = rd.str(j, "reason", "reply");
    static const std::string kLocalOnly = "local-only";
    if (error.size() < kLocalOnly.size() ||
        error.compare(error.size() - kLocalOnly.size(), kLocalOnly.size(), kLocalOnly) != 0)
        return LocalRefusal::None;
    if (reason.find(kAdminTokenFileName) == std::string::npos) {
        text = reason.empty() ? "node refused the request as not local (" + error + "); is a proxy in the path?"
                              : "node refused the request (" + error + ": " + reason + ")";
        return LocalRefusal::NotLocal;
    }
    text = "node needs its token: ";
    if (r.admin_token_file.empty()) text += "none was sent";
    else if (r.admin_token_error.empty()) text += "it does not take the one in " + r.admin_token_file;
    else text += r.admin_token_file + ": " + r.admin_token_error;
    text += " (--admin-token-file PATH: the node's <data-dir>/" + std::string(kAdminTokenFileName) + ")";
    return LocalRefusal::Token;
}

} // namespace c2w::companion::sched
