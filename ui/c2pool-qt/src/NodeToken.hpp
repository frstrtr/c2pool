// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// NodeToken: the node token, and the requests that carry it.
//
// The node's local-only routes (src/core/web_local_auth.hpp) answer a request
// from the node's own host that carries the token in
// <data-dir>/web-admin.token as the password of HTTP Basic.
//   * Which requests carry it: a local-only route, with a base URL that names
//     this host over plain http: http://localhost, http://127.x.x.x or
//     http://[::1], with or without a port. A remote node is reached through a
//     forwarded port (ssh -L), so its base URL names this host too. Every
//     other request goes without the token.
//   * Which token: the file of a node this app launched, while that node
//     answers on its web port (launchedTokenFileFor), read at every request
//     under the node's own rule (a regular file, mode 0600, the user's own); for any other node the one the user saved for that base URL, in
//     the secret store of the active profile (SettingsStore).
//   * A local-only route that refuses a request answers 403;
//     nodeRefusalText() says what the user can do.
// The token is in no URL, no log line and no message.
// Qt-free; unit-tested headless (test/test_node_token.cpp).

#include <core/filesystem.hpp>       // the node's default data directory
#include <core/web_local_auth.hpp>   // the token file's name

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>

#if !defined(_WIN32)
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace c2pool_qt {

/// The routes the node answers local requests on only: is_local_only_path in
/// src/core/http_session.cpp. `target` may have a query.
inline bool isLocalOnlyRoute(std::string_view target)
{
    const std::string_view path = target.substr(0, target.find('?'));
    for (std::string_view prefix : {"/control/", "/api/admin/", "/api/explorer/", "/api/tx-inject/"})
        if (path.substr(0, prefix.size()) == prefix)
            return true;
    for (std::string_view p : {"/web/log", "/logs/export", "/mempool_entry", "/api/tx-inject-status",
                               "/api/utxo/scan", "/api/config", "/api/config/schema", "/api/config/apply"})
        if (path == p)
            return true;
    return false;
}

namespace detail {

inline char lower(char c)
{
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}

/// 0..`max` in decimal with no leading zero; nullopt for anything else.
inline std::optional<int> decimal(std::string_view s, int max)
{
    if (s.empty() || s.size() > 5 || (s.size() > 1 && s[0] == '0'))
        return std::nullopt;
    int v = 0;
    for (char c : s) {
        if (c < '0' || c > '9')
            return std::nullopt;
        v = v * 10 + (c - '0');
    }
    return v <= max ? std::optional<int>(v) : std::nullopt;
}

/// localhost, a dotted 127.0.0.0/8 address, or [::1].
inline bool isThisHost(std::string_view host)
{
    if (host == "localhost" || host == "[::1]")
        return true;
    if (host.substr(0, 4) != "127.")
        return false;
    int parts = 0;
    for (std::size_t pos = 0;; ++parts) {
        const std::size_t dot = host.find('.', pos);
        if (!decimal(host.substr(pos, dot == std::string_view::npos ? dot : dot - pos), 255))
            return false;
        if (dot == std::string_view::npos)
            return parts == 3;
        pos = dot + 1;
    }
}

} // namespace detail

/// The port of a base URL the token may go to: "http://" + a name of this
/// host + an optional ":port" (80 without one), and nothing more: no user
/// info, no path. nullopt for any other URL.
inline std::optional<int> localNodePort(std::string_view baseUrl)
{
    std::string url;
    for (char c : baseUrl)
        url.push_back(detail::lower(c));
    const std::string_view kScheme = "http://";
    if (url.compare(0, kScheme.size(), kScheme) != 0)
        return std::nullopt;
    const std::string_view authority = std::string_view(url).substr(kScheme.size());
    const std::size_t hostEnd = authority.empty() || authority[0] != '['
                                    ? authority.find(':')
                                    : authority.find(':', authority.find(']'));
    if (!detail::isThisHost(authority.substr(0, hostEnd)))
        return std::nullopt;
    if (hostEnd == std::string_view::npos)
        return 80;
    const auto port = detail::decimal(authority.substr(hostEnd + 1), 65535);
    return port && *port > 0 ? port : std::nullopt;
}

/// The secret-store key of the token saved for the node at `baseUrl`; "" when
/// the token may not go there. The names of this host share one key.
inline std::string nodeTokenSecretKey(std::string_view baseUrl)
{
    const auto port = localNodePort(baseUrl);
    return port ? "web_admin_token_" + std::to_string(*port) : std::string();
}

/// The token in `text` (a paste, or a token file's content) without the white
/// space around it; "" when it is no token. The node's own rule
/// (load_owner_token_file, src/core/config_endpoint.hpp): 32 to 128 printable
/// ASCII characters, no space.
inline std::string nodeTokenIn(std::string_view text)
{
    const std::string_view kSpace = " \t\n\r\v\f";
    const std::size_t first = text.find_first_not_of(kSpace);
    if (first == std::string_view::npos)
        return {};
    text = text.substr(first, text.find_last_not_of(kSpace) - first + 1);
    if (text.size() < 32 || text.size() > 128)
        return {};
    for (char c : text)
        if (c < 0x21 || c > 0x7e)
            return {};
    return std::string(text);
}

namespace detail {

/// Up to `max` bytes of the file at `path` into `buf`. nullptr, or why not: it
/// must be a regular file, no symlink, and (not on Windows) of mode 0600 and
/// owned by this user, the node's own rule.
inline const char* readOwnerFile(const std::string& path, char* buf, std::size_t max, std::size_t& size)
{
    size = 0;
#if defined(_WIN32)
    std::error_code ec;
    const auto type = std::filesystem::symlink_status(path, ec).type();
    if (type == std::filesystem::file_type::not_found)
        return "no such file";
    if (type == std::filesystem::file_type::symlink)
        return "it is a symlink";
    if (type != std::filesystem::file_type::regular)
        return "it is not a regular file";
    std::ifstream in(path, std::ios::binary);
    if (!in)
        return "cannot read it";
    in.read(buf, static_cast<std::streamsize>(max));
    size = static_cast<std::size_t>(in.gcount());
    return nullptr;
#else
    // Opened once; the checks are on the descriptor. O_NONBLOCK: the open of a
    // fifo returns at once.
    const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
    if (fd < 0)
        return errno == ENOENT ? "no such file" : errno == ELOOP ? "it is a symlink" : "cannot read it";
    const char* why = nullptr;
    struct stat st {};
    if (::fstat(fd, &st) != 0)
        why = "cannot read it";
    else if (!S_ISREG(st.st_mode))
        why = "it is not a regular file";
    else if ((st.st_mode & 07777) != 0600)
        why = "its mode is not 0600";
    else if (st.st_uid != ::geteuid())
        why = "it belongs to another user";
    while (!why && size < max) {
        const ssize_t n = ::read(fd, buf + size, max - size);
        if (n < 0)
            why = "cannot read it";
        if (n <= 0)
            break;
        size += static_cast<std::size_t>(n);
    }
    ::close(fd);
    return why;
#endif
}

} // namespace detail

/// The token in the file at `path`; "" and the reason in `why` when there is
/// none.
inline std::string readNodeTokenFile(const std::string& path, std::string& why)
{
    char buf[4096];
    std::size_t size = 0;
    if (const char* refused = detail::readOwnerFile(path, buf, sizeof(buf), size)) {
        why = refused;
        return {};
    }
    std::string token = nodeTokenIn(std::string_view(buf, size));
    if (token.empty())
        why = "it holds no token";
    return token;
}

/// The token file of a node launched with `--data-dir dataDir` ("" without
/// one) from `workingDir`. The Launch page hands the command line to bash
/// unquoted, so a leading "~" is the home directory. "" when `dataDir` has
/// other characters that bash expands or splits at.
inline std::string launchedNodeTokenFile(const std::string& dataDir, const std::string& workingDir)
{
    std::filesystem::path dir;
    if (dataDir.empty()) {
        dir = core::filesystem::config_path();
    } else if (dataDir.find_first_of(" \t\n\"'\\$`*?[]{}()<>|&;#!") != std::string::npos) {
        return {};
    } else if (dataDir == "~" || dataDir.compare(0, 2, "~/") == 0) {
        // config_path() is <home>/.c2pool.
        dir = core::filesystem::config_path().parent_path();
        if (dataDir.size() > 2)
            dir /= dataDir.substr(2);
    } else if (dataDir[0] == '~') {   // another user's home
        return {};
    } else {
        dir = dataDir;
    }
    return (std::filesystem::path(workingDir) / dir / core::kWebAdminTokenFile).string();
}

/// Whether the process `pid` holds every socket that listens on TCP `port` of
/// this host, and at least one. nullopt where the system does not tell (Linux
/// does, in /proc).
inline std::optional<bool> listensAlone(long long pid, int port)
{
#if defined(__linux__)
    char hex[8];
    std::snprintf(hex, sizeof(hex), ":%04X", static_cast<unsigned>(port & 0xffff));
    std::set<std::string> others;   // "socket:[inode]" of each listener
    for (const char* table : {"/proc/net/tcp", "/proc/net/tcp6"}) {
        std::ifstream in(table);
        std::string line;
        std::getline(in, line);   // the heading
        while (std::getline(in, line)) {
            // sl local remote state queues timer retransmits uid timeout inode
            std::istringstream fields(line);
            std::string f[10];
            for (std::string& x : f)
                fields >> x;
            const std::string& local = f[1];
            if (f[3] == "0A" && local.size() > 5 && local.compare(local.size() - 5, 5, hex) == 0)
                others.insert("socket:[" + f[9] + "]");
        }
    }
    if (others.empty())
        return false;
    std::error_code ec;
    std::filesystem::directory_iterator fd("/proc/" + std::to_string(pid) + "/fd", ec), end;
    for (; !ec && fd != end; fd.increment(ec)) {
        std::error_code gone;
        others.erase(std::filesystem::read_symlink(fd->path(), gone).string());
    }
    return others.empty();
#else
    (void)pid;
    (void)port;
    return std::nullopt;
#endif
}

/// The node this app launched, at one request.
struct LaunchedNode {
    bool running = false;            // its process runs
    bool portWasFree = false;        // nothing listened on its web port when it was started
    std::optional<bool> holdsPort;   // listensAlone() for its process, now
    std::string url;                 // its web address
    std::string file;                // its token file
};

/// Who gets the launched node's token: a request to its web port, while its
/// process runs and nothing else has that port. The token file then, else "".
inline std::string launchedTokenFileFor(const LaunchedNode& n, std::string_view baseUrl)
{
    const auto port = localNodePort(baseUrl);
    if (!n.running || !n.portWasFree || !n.holdsPort.value_or(true) || !port || port != localNodePort(n.url))
        return {};
    return n.file;
}

/// An Authorization header value: Basic, no user name, `token` as the
/// password.
inline std::string basicAuthorization(std::string_view token)
{
    static constexpr char k[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const std::string in = ":" + std::string(token);
    std::string out = "Basic ";
    for (std::size_t i = 0; i < in.size(); i += 3) {
        std::uint32_t v = 0;
        for (std::size_t j = i; j < i + 3; ++j)
            v = v << 8 | (j < in.size() ? static_cast<unsigned char>(in[j]) : 0u);
        out += k[v >> 18 & 63];
        out += k[v >> 12 & 63];
        out += i + 1 < in.size() ? k[v >> 6 & 63] : '=';
        out += i + 2 < in.size() ? k[v & 63] : '=';
    }
    return out;
}

enum class NodeTokenFrom {
    NotNeeded,   // not a local-only route
    OtherHost,   // needed, but the base URL does not name this host: not sent
    Nowhere,     // needed, and none is known
    File,        // the launched node's file
    Saved,       // the secret store
};

/// The token part of one request.
struct NodeAuth {
    NodeTokenFrom from = NodeTokenFrom::NotNeeded;
    std::string authorization;   // the header value; "" when no token is sent
    std::string file;            // the launched node's token file; "" for another node
    std::string fileError;       // why `file` gave no token
};

/// What a request for `target` at `baseUrl` carries. `launchedFile`: the token
/// file of the node this app launched there, "" for another node. `saved`: the
/// token saved for `baseUrl`, "" when there is none.
inline NodeAuth nodeAuthFor(std::string_view target, std::string_view baseUrl,
                            const std::string& launchedFile, const std::string& saved)
{
    NodeAuth a;
    if (!isLocalOnlyRoute(target))
        return a;
    if (!localNodePort(baseUrl)) {
        a.from = NodeTokenFrom::OtherHost;
        return a;
    }
    a.file = launchedFile;
    std::string token = launchedFile.empty() ? std::string() : readNodeTokenFile(launchedFile, a.fileError);
    a.from = NodeTokenFrom::File;
    if (token.empty()) {
        token = nodeTokenIn(saved);
        a.from = token.empty() ? NodeTokenFrom::Nowhere : NodeTokenFrom::Saved;
    }
    if (!token.empty())
        a.authorization = basicAuthorization(token);
    return a;
}

/// How to reach the local-only routes of the node at `baseUrl` when that URL
/// does not name this host.
inline std::string nodeTunnelText(std::string_view baseUrl)
{
    const std::size_t colon = baseUrl.rfind(':');
    const auto given = colon == std::string_view::npos ? std::nullopt
                                                       : detail::decimal(baseUrl.substr(colon + 1), 65535);
    const std::string port = std::to_string(given ? *given : 8080);
    return "the node answers this on its own host only. Forward its port, ssh -L " + port + ":127.0.0.1:" + port
           + " user@host, set Base URL to http://127.0.0.1:" + port + " and give the node token there";
}

/// The message for a local-only route that refused a request: what to do.
/// `error` and `reason` are the strings of the answer's JSON body. "" for any
/// other answer, a wrong control token (403 too) included.
inline std::string nodeRefusalText(const NodeAuth& a, std::string_view baseUrl, int httpStatus,
                                   std::string_view error, std::string_view reason)
{
    const std::string_view kLocalOnly = "local-only";
    if (httpStatus != 403 || a.from == NodeTokenFrom::NotNeeded || error.size() < kLocalOnly.size()
        || error.substr(error.size() - kLocalOnly.size()) != kLocalOnly)
        return {};
    const std::string file(core::kWebAdminTokenFile);
    const std::string fileNote = a.fileError.empty() ? std::string() : " " + a.file + ": " + a.fileError + ".";
    if (a.from == NodeTokenFrom::OtherHost)
        return "Refused (403): " + nodeTunnelText(baseUrl) + ".";
    if (reason.find(file) == std::string_view::npos)
        return "Refused (403): "
               + (reason.empty() ? std::string("the node answers this to a direct request from its own host only, "
                                               "not through a proxy")
                                 : std::string(reason))
               + "." + fileNote;
    const std::string paste = "Node token > Paste: the line in <data-dir>/" + file
                              + " on the node's host (without --data-dir: ~/.c2pool/" + file + ")";
    switch (a.from) {
    case NodeTokenFrom::File:
        return "Refused (403): the node does not take the token in " + a.file
               + ". The node reads that file when it starts: restart it.";
    case NodeTokenFrom::Saved:
        return "Refused (403): the node does not take the saved node token." + fileNote + " Give it again with "
               + paste + ".";
    default:
        return "Refused (403): the node needs its token." + fileNote + " Give it with " + paste + ".";
    }
}

} // namespace c2pool_qt
