// SPDX-License-Identifier: AGPL-3.0-or-later
// The node token (src/NodeToken.hpp), part of c2pool-qt_test_api_reachability.
//   * the local-only routes are the node's own list (src/core/http_session.cpp);
//   * the token goes to http://<this host>[:port] and to no other base URL;
//   * the token of a launched node is its file's, read at every request; the
//     saved one is for any other node; a file the node would not use (a
//     symlink, not mode 0600) gives none;
//   * who gets a launched node's token: a request to its web port, while it
//     runs and holds that port alone (launchedTokenFileFor, listensAlone);
//   * the header is HTTP Basic with the token as the password;
//   * a refusal names what the user can do, never the token;
//   * call sites (source pins): every ApiClient request asks nodeAuth(path) and
//     goes through send(), the only place that sets the header; no other file
//     of the app sets one or puts a token in a URL; MainWindow gives ApiClient
//     the file and the saved token (PageLaunch: test_pages.cpp).
// Qt-free, runs headless.

#include "../src/NodeToken.hpp"
#include "SourcePin.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <string>

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#endif

using namespace c2pool_qt;
namespace fs = std::filesystem;

int nodeTokenFailures();   // called by test_api_reachability.cpp

namespace {

int failures = 0;

void check(bool cond, const std::string& what)
{
    std::printf("  [%s] %s\n", cond ? "PASS" : "FAIL", what.c_str());
    if (!cond) ++failures;
}

const std::string kToken = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const std::string kOther = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
// printf ':%s' $kToken | base64 -w0
const std::string kTokenHeader =
    "Basic OjAwMTEyMjMzNDQ1NTY2Nzc4ODk5YWFiYmNjZGRlZWZmMDAxMTIyMzM0NDU1NjY3Nzg4OTlhYWJiY2NkZGVlZmY=";
const char* const kUrl = "http://127.0.0.1:8080";
const char* const kTokenReason =
    "send the token in <data-dir>/web-admin.token (HTTP Basic, any user name)";
const char* const kNoTokenReason = "this node has loaded no token; its log says why";

struct TempDir {
    fs::path path;
    TempDir()
    {
        const std::string base = (fs::temp_directory_path() / "c2pool-qt-token-").string();
        for (int i = 0; path.empty(); ++i)
            if (fs::create_directory(base + std::to_string(i)))
                path = base + std::to_string(i);
    }
    ~TempDir() { fs::remove_all(path); }
    std::string file(const std::string& name, const std::string& content) const
    {
        std::ofstream(path / name, std::ios::binary | std::ios::trunc) << content;
        fs::permissions(path / name, fs::perms::owner_read | fs::perms::owner_write);
        return (path / name).string();
    }
};

void checkRoutes()
{
    using namespace c2pool_qt::test;
    // Every route literal of the node's is_local_only_path.
    const std::string node =
        stripComments(slurp(std::string(C2POOL_QT_SRC_DIR) + "/../../../src/core/http_session.cpp"));
    const std::string list = functionBody(node, "static bool is_local_only_path(");
    std::size_t routes = 0;
    std::string missing;
    for (std::size_t q = list.find("\"/"); q != std::string::npos; q = list.find("\"/", q + 1)) {
        std::string route = list.substr(q + 1, list.find('"', q + 1) - q - 1);
        ++routes;
        if (route.back() == '/')
            route += "x";
        if (!isLocalOnlyRoute(route))
            missing += " " + route;
    }
    check(routes >= 12 && missing.empty(), "every local-only route of the node" + missing);
    const std::string own = functionBody(
        stripComments(slurp(std::string(C2POOL_QT_SRC_DIR) + "/NodeToken.hpp")), "inline bool isLocalOnlyRoute(");
    check(count(own, "\"/") == routes, "and no route the node does not list");

    for (const char* p : {"/web/log", "/logs/export?scope=node&from=1&to=2&format=txt", "/api/tx-inject-status",
                          "/api/config/apply", "/api/tx-inject/submit"})
        check(isLocalOnlyRoute(p), std::string("local-only: ") + p);
    for (const char* p : {"/uptime", "/global_stats", "/local_stats", "/connected_miners", "/stratum_stats",
                          "/sharechain/stats", "/sharechain/window", "/pplns/current", "/", "", "/web/logs",
                          "/api/configs", "/api/coin_peers", "/uptime?x=/api/config"})
        check(!isLocalOnlyRoute(p), std::string("public: ") + p);
}

void checkBaseUrls()
{
    for (const char* u : {"http://127.0.0.1:8080", "http://localhost:8080", "HTTP://LocalHost:8080",
                          "http://127.0.1.1:8080", "http://[::1]:8080"})
        check(localNodePort(u) == 8080 && nodeTokenSecretKey(u) == "web_admin_token_8080",
              std::string("this host: ") + u);
    check(localNodePort("http://127.0.0.1") == 80, "no port is 80");
    check(nodeTokenSecretKey("http://127.0.0.1:18080") != nodeTokenSecretKey(kUrl), "one saved token per port");

    for (const char* u : {"http://10.0.0.5:8080", "http://node.example:8080", "https://127.0.0.1:8080",
                          "http://127.0.0.1:8080@node.example", "http://127.0.0.1@node.example:8080",
                          "http://user:pass@127.0.0.1:8080", "http://127.0.0.1:8080/pool", "http://127.0.0.1:8080?x",
                          "http://127.0.0.1.node.example:8080", "http://localhost.node.example:8080",
                          "http://127.0.0.1\\@node.example:8080", "http://127.1:8080", "http://127.0.0.256:8080",
                          "http://127.0.0.01:8080", "http://127.0.0.1.:8080", "http://127.0.0.1:0",
                          "http://127.0.0.1:65536", "http://127.0.0.1:", "http://[::1", "http://[::2]:8080",
                          "http://0.0.0.0:8080", "http://", "127.0.0.1:8080", ""}) {
        const NodeAuth a = nodeAuthFor("/web/log", u, "", kToken);
        check(!localNodePort(u) && nodeTokenSecretKey(u).empty() && a.from == NodeTokenFrom::OtherHost
                  && a.authorization.empty(),
              std::string("no token to ") + u);
    }
}

void checkTokenText()
{
    check(basicAuthorization(kToken) == kTokenHeader, "HTTP Basic, no user name, the token as the password");
    check(basicAuthorization("a") == "Basic OmE=" && basicAuthorization("ab") == "Basic OmFi"
              && basicAuthorization("abc") == "Basic OmFiYw==", "base64 padding");

    check(nodeTokenIn(kToken) == kToken && nodeTokenIn(" \t" + kToken + "\r\n") == kToken, "white space around it");
    check(nodeTokenIn(std::string(32, 'a')).size() == 32 && nodeTokenIn(std::string(128, 'a')).size() == 128,
          "32 to 128 characters");
    for (const std::string& t : {std::string(), std::string(" \n"), std::string(31, 'a'), std::string(129, 'a'),
                                 kToken.substr(0, 40) + " " + kToken.substr(40), kToken.substr(0, 32) + "\n" + kToken.substr(32),
                                 kToken.substr(0, 40) + "\xc3\xa9", kToken.substr(0, 40) + std::string(1, '\0')})
        check(nodeTokenIn(t).empty(), "no token in " + std::to_string(t.size()) + " bytes");
}

#if !defined(_WIN32)
/// What `f` returns, run in a child process; -1 when it takes over 30 s.
int inChild(const std::function<int()>& f)
{
    const pid_t pid = ::fork();
    if (pid == 0) {
        ::alarm(30);
        ::_exit(f());
    }
    int status = 0;
    return ::waitpid(pid, &status, 0) == pid && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
#endif

void checkFiles()
{
    TempDir d;
    std::string why;
    check(readNodeTokenFile(d.file("web-admin.token", kToken + "\n"), why) == kToken, "token file");
    check(readNodeTokenFile((d.path / "none").string(), why).empty() && why == "no such file", "no file");
    check(readNodeTokenFile(d.path.string(), why).empty() && why == "it is not a regular file", "a directory");
#if !defined(_WIN32)
    const std::string token = d.file("web-admin.token", kToken + "\n");
    for (const fs::perms more : {fs::perms::group_read, fs::perms::others_read, fs::perms::group_write, fs::perms::owner_exec}) {
        fs::permissions(token, fs::perms::owner_read | fs::perms::owner_write | more);
        check(readNodeTokenFile(token, why).empty() && why == "its mode is not 0600",
              "mode 0600 and " + std::to_string(static_cast<unsigned>(more)));
    }
    d.file("web-admin.token", kToken + "\n");
    fs::create_symlink(token, d.path / "link");
    check(readNodeTokenFile((d.path / "link").string(), why).empty() && why == "it is a symlink", "a symlink to it");
#endif
#if !defined(_WIN32)
    const std::string fifo = (d.path / "fifo").string();
    check(::mkfifo(fifo.c_str(), 0600) == 0 && inChild([&] {
              std::string w;
              return readNodeTokenFile(fifo, w).empty() && w == "it is not a regular file" ? 0 : 1;
          }) == 0, "a fifo: refused at once");
#endif
    // Only root can open another user's file of mode 0600.
    using namespace c2pool_qt::test;
    check(contains(functionBody(stripComments(slurp(std::string(C2POOL_QT_SRC_DIR) + "/NodeToken.hpp")),
                                "inline const char* readOwnerFile("), "st.st_uid != ::geteuid()"), "this user's own");
    check(readNodeTokenFile(d.file("short", kToken.substr(0, 20)), why).empty() && why == "it holds no token",
          "a file with no token");
    check(readNodeTokenFile(d.file("long", std::string(5000, 'a')), why).empty(), "a file that is too long");

    const fs::path home = core::filesystem::config_path().parent_path();
    const auto file = [](const std::string& dir) { return fs::path(launchedNodeTokenFile(dir, "/work")); };
    check(file("") == "/work" / core::filesystem::config_path() / "web-admin.token", "a node without --data-dir");
    check(file("/srv/pool") == "/srv/pool/web-admin.token", "--data-dir");
    check(file("pool/a") == "/work/pool/a/web-admin.token", "a relative --data-dir");
    check(file("~/pool") == "/work" / home / "pool" / "web-admin.token"
              && file("~") == "/work" / home / "web-admin.token", "--data-dir ~");
    for (const char* dir : {"$HOME/pool", "/srv/a b", "'/srv/a'", "~root/pool", "/srv/*"})
        check(file(dir).empty(), std::string("not taken as a path: ") + dir);
}

void checkLaunched()
{
    LaunchedNode n;
    n.running = n.portWasFree = true;
    n.holdsPort = true;
    n.url = "http://127.0.0.1:8080";
    n.file = "/srv/pool/web-admin.token";
    check(launchedTokenFileFor(n, kUrl) == n.file && launchedTokenFileFor(n, "http://localhost:8080") == n.file,
          "the launched node's web port: its file");
    check(launchedTokenFileFor(n, "http://127.0.0.1:8081").empty() && launchedTokenFileFor(n, "http://127.0.0.1").empty()
              && launchedTokenFileFor(n, "http://10.0.0.5:8080").empty() && launchedTokenFileFor(n, "").empty(),
          "  no other URL");
    const auto with = [&n](void (*change)(LaunchedNode&)) {
        LaunchedNode m = n;
        change(m);
        return launchedTokenFileFor(m, kUrl);
    };
    check(with([](LaunchedNode& m) { m.running = false; }).empty(), "  not when it has stopped");
    check(with([](LaunchedNode& m) { m.portWasFree = false; }).empty(), "  not when its port was taken before the start");
    check(with([](LaunchedNode& m) { m.holdsPort = false; }).empty(), "  not when it does not hold the port now");
    check(with([](LaunchedNode& m) { m.holdsPort.reset(); }) == n.file, "  the system does not tell: the other rules");

#if defined(__linux__)
    // A listener on 127.0.0.1 or ::1 at `port` (0: any); {-1, 0} when there is none.
    struct Listener { int fd = -1, port = 0; };
    const auto listener = [](int port, bool v6 = false) {
        Listener l;
        sockaddr_storage at{};
        socklen_t size = v6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
        if (v6) {
            auto& a = reinterpret_cast<sockaddr_in6&>(at);
            a.sin6_family = AF_INET6;
            a.sin6_addr = in6addr_loopback;
            a.sin6_port = htons(static_cast<std::uint16_t>(port));
        } else {
            auto& a = reinterpret_cast<sockaddr_in&>(at);
            a.sin_family = AF_INET;
            a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            a.sin_port = htons(static_cast<std::uint16_t>(port));
        }
        const int fd = ::socket(at.ss_family, SOCK_STREAM, 0), on = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
        if (::bind(fd, reinterpret_cast<sockaddr*>(&at), size) != 0 || ::listen(fd, 1) != 0
            || ::getsockname(fd, reinterpret_cast<sockaddr*>(&at), &size) != 0) {
            ::close(fd);
            return l;
        }
        l.fd = fd;
        l.port = ntohs(v6 ? reinterpret_cast<sockaddr_in6&>(at).sin6_port : reinterpret_cast<sockaddr_in&>(at).sin_port);
        return l;
    };
    const long long self = ::getpid();
    const Listener mine = listener(0);
    check(mine.fd >= 0 && listensAlone(self, mine.port) == true, "a process that listens on the port");
    // A connection it closed first is in TIME_WAIT, with the port and no owner.
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    to.sin_port = htons(static_cast<std::uint16_t>(mine.port));
    const int client = ::socket(AF_INET, SOCK_STREAM, 0);
    const bool connected = ::connect(client, reinterpret_cast<sockaddr*>(&to), sizeof(to)) == 0;
    ::close(::accept(mine.fd, nullptr, nullptr));
    ::close(client);
    check(connected && listensAlone(self, mine.port) == true, "  an ended connection is no listener");
    // The child sees the test process' listener, which it gave up.
    check(inChild([&] { ::close(mine.fd); return listensAlone(::getpid(), mine.port) == false ? 0 : 1; }) == 0,
          "  another process does not");
    // While the child listens there too, the test process is not alone.
    const auto sharedWith = [&](bool v6) {
        int up[2], down[2];
        if (::pipe(up) != 0 || ::pipe(down) != 0) return std::string("no pipe");
        const pid_t pid = ::fork();
        if (pid == 0) {
            ::close(mine.fd);
            ::close(down[1]);
            char c = listener(mine.port, v6).fd >= 0 ? 'y' : 'n';
            if (::write(up[1], &c, 1) == 1 && ::read(down[0], &c, 1) == 0) ::_exit(0);
            ::_exit(1);
        }
        ::close(down[0]);
        char c = 0;
        const bool told = ::read(up[0], &c, 1) == 1;
        const auto alone = listensAlone(self, mine.port);
        ::close(down[1]);
        ::waitpid(pid, nullptr, 0);
        ::close(up[0]);
        ::close(up[1]);
        return std::string(!told ? "no answer" : c == 'n' ? "no listener" : alone == false ? "shared" : "alone");
    };
    check(sharedWith(false) == "shared", "  nor one of two");
    const std::string v6 = sharedWith(true);
    if (v6 == "no listener") std::printf("  no IPv6 here: ::1 not checked\n");
    else check(v6 == "shared", "  nor with another program on ::1");
    check(listensAlone(self, mine.port) == true, "  alone again");
    ::close(mine.fd);
    check(listensAlone(self, mine.port) == false, "a port with no listener");
#endif
}

void checkAuth()
{
    TempDir d;
    const std::string f = d.file("web-admin.token", kToken + "\n");
    NodeAuth a = nodeAuthFor("/web/log", kUrl, f, kOther);
    check(a.from == NodeTokenFrom::File && a.authorization == kTokenHeader && a.file == f,
          "a launched node: the file's token, before a saved one");
    d.file("web-admin.token", kOther + "\n");
    check(nodeAuthFor("/web/log", kUrl, f, "").authorization == basicAuthorization(kOther),
          "the file is read at every request");
#if !defined(_WIN32)
    fs::permissions(f, fs::perms::group_read, fs::perm_options::add);
    a = nodeAuthFor("/web/log", kUrl, f, "");
    check(a.from == NodeTokenFrom::Nowhere && a.authorization.empty() && a.fileError == "its mode is not 0600",
          "a file others can read: no token");
#endif
    fs::remove(f);
    a = nodeAuthFor("/web/log", kUrl, f, kToken);
    check(a.from == NodeTokenFrom::Saved && a.authorization == kTokenHeader, "no file yet: the saved token");
    a = nodeAuthFor("/web/log", kUrl, f, "");
    check(a.from == NodeTokenFrom::Nowhere && a.authorization.empty() && a.fileError == "no such file",
          "no file and nothing saved");
    a = nodeAuthFor("/web/log", kUrl, "", kToken);
    check(a.from == NodeTokenFrom::Saved && a.authorization == kTokenHeader, "any other node: the saved token");
    for (const char* p : {"/uptime", "/stratum_stats", "/sharechain/stream"}) {
        a = nodeAuthFor(p, kUrl, "", kToken);
        check(a.from == NodeTokenFrom::NotNeeded && a.authorization.empty(), std::string("no token on ") + p);
    }
}

void checkRefusals()
{
    using namespace c2pool_qt::test;
    // The texts are the node's (local_refusal_reason).
    const std::string node = slurp(std::string(C2POOL_QT_SRC_DIR) + "/../../../src/core/web_local_auth.cpp");
    check(contains(node, std::string("return \"") + kTokenReason + "\";")
              && contains(node, std::string("return \"") + kNoTokenReason + "\";")
              && count(node, "web-admin.token") == 1, "the node's reasons; one of them names the token file");
    const std::string error = "Logs and control are local-only";
    NodeAuth a;
    a.authorization = kTokenHeader;
    const auto text = [&](NodeTokenFrom from, const std::string& reason, const std::string& url = kUrl) {
        a.from = from;
        const std::string t = nodeRefusalText(a, url, 403, error, reason);
        check(!contains(t, kToken) && !contains(t, kTokenHeader.substr(6)), "no token in: " + t);
        return t;
    };
    std::string t = text(NodeTokenFrom::Nowhere, kTokenReason);
    check(contains(t, "needs its token") && contains(t, "Node token > Paste") && contains(t, "<data-dir>/web-admin.token"),
          "no token known: what to paste, and where it is");
    a.file = "/srv/pool/web-admin.token";
    a.fileError = "no such file";
    t = text(NodeTokenFrom::Nowhere, kTokenReason);
    check(contains(t, "/srv/pool/web-admin.token: no such file"), "a launched node's file is named with the reason");
    t = text(NodeTokenFrom::Saved, kTokenReason);
    check(contains(t, "saved node token") && contains(t, "/srv/pool/web-admin.token: no such file"),
          "  the saved token was sent instead and refused");
    a.fileError = "its mode is not 0600";
    t = text(NodeTokenFrom::Nowhere, kNoTokenReason);
    check(contains(t, kNoTokenReason) && contains(t, "/srv/pool/web-admin.token: its mode is not 0600"),
          "  the node did not take the file either");
    a.fileError.clear();
    t = text(NodeTokenFrom::File, kTokenReason);
    check(contains(t, "/srv/pool/web-admin.token") && contains(t, "restart it"), "the file's token refused");
    t = text(NodeTokenFrom::Saved, kTokenReason);
    check(contains(t, "saved node token") && contains(t, "Node token > Paste"), "the saved token refused");
    t = text(NodeTokenFrom::Saved, kNoTokenReason);
    check(contains(t, kNoTokenReason) && !contains(t, "Paste"), "any other reason is the node's own");
    t = text(NodeTokenFrom::Saved, "");
    check(contains(t, "not through a proxy"), "no reason: not a direct request");
    t = text(NodeTokenFrom::OtherHost, "", "http://10.0.0.5:9000");
    check(contains(t, "ssh -L 9000:127.0.0.1:9000") && contains(t, "http://127.0.0.1:9000"), "another host: the tunnel");
    check(contains(nodeTunnelText("https://node.example"), "ssh -L 8080:127.0.0.1:8080"), "a URL without a port");

    a.from = NodeTokenFrom::Saved;
    check(nodeRefusalText(a, kUrl, 403, "missing or invalid control token", "").empty(),
          "a wrong control token is no node-token refusal");
    check(nodeRefusalText(a, kUrl, 403, "", "").empty() && nodeRefusalText(a, kUrl, 503, error, kTokenReason).empty()
              && nodeRefusalText(a, kUrl, 200, error, kTokenReason).empty(), "another answer is none");
    a.from = NodeTokenFrom::NotNeeded;
    check(nodeRefusalText(a, kUrl, 403, error, kTokenReason).empty(), "a public route is none");
}

void checkCallSites()
{
    using namespace c2pool_qt::test;
    const std::string dir = C2POOL_QT_SRC_DIR;
    const std::string api = stripComments(slurp(dir + "/ApiClient.cpp"));
    for (const char* sig : {"void ApiClient::getJson(", "void ApiClient::getText(", "void ApiClient::postJson(",
                            "void ApiClient::download("}) {
        const std::string body = functionBody(api, sig);
        check(contains(body, "auto auth = nodeAuth(path);") && contains(body, "send(req, auth")
                  && contains(body, "refusalText(auth, httpStatus, payload)"),
              std::string(sig) + "...): nodeAuth, send, refusalText");
    }
    const std::string send = functionBody(api, "QNetworkReply* ApiClient::send(");
    check(contains(send, "setRawHeader(\"Authorization\"") && contains(send, "QNetworkRequest::ManualRedirectPolicy")
              && contains(send, "tokenManager_.post(") && contains(send, "tokenManager_.get("),
          "send: the header, no redirect, the manager without a proxy");
    check(count(api, "anager_.get(") == 2 && count(api, "anager_.post(") == 2
              && count(send, "anager_.get(") == 2 && count(send, "anager_.post(") == 2, "only send() sends");
    check(contains(api, "tokenManager_.setProxy(QNetworkProxy(QNetworkProxy::NoProxy))"), "no proxy");
    check(contains(functionBody(api, "void ApiClient::setBaseUrl("), "nodeToken_.clear()"),
          "another base URL drops the saved token");

    std::size_t files = 0;
    for (const auto& e : fs::recursive_directory_iterator(dir)) {
        const std::string ext = e.path().extension().string();
        if (ext != ".cpp" && ext != ".hpp")
            continue;
        ++files;
        const std::string name = e.path().filename().string();
        const std::string code = stripComments(slurp(e.path().string()));
        check(name == "ApiClient.cpp" || !contains(code, "Authorization\""), name + ": no Authorization header");
        check(!contains(code, "?token=") && !contains(code, "&token="), name + ": no token in a URL");
    }
    check(files > 20, "every source file is read");

    const std::string win = stripComments(slurp(dir + "/MainWindow.cpp"));
    const std::size_t fn = win.find("api_.setTokenFileFn(");
    check(fn != std::string::npos && win.find("launchPage_->launchedTokenFile(baseUrl)", fn) < fn + 200,
          "MainWindow: ApiClient asks the Launch page for the token file");
    check(contains(functionBody(win, "void MainWindow::loadNodeToken("), "nodeTokenSecretKey(api_.baseUrl()")
              && contains(functionBody(win, "void MainWindow::loadNodeToken("), "settings_->readSecret(key"),
          "MainWindow: the saved token is the one of the base URL, from the secret store");
    check(contains(functionBody(win, "void MainWindow::saveNodeToken("), "settings_->writeSecret(key, token"),
          "MainWindow: a paste goes to the secret store");
    const std::size_t read = win.find("addAction(\"Read from a file");
    check(read != std::string::npos && win.find("c2pool_qt::readNodeTokenFile(", read) < win.find("saveNodeToken(", read)
              && !contains(win, "QFile f("), "MainWindow: a file is read under the same rule as a launched node's");
    const std::size_t paste = win.find("addAction(\"Paste");
    check(paste != std::string::npos && win.find("QLineEdit::Password", paste) < win.find("saveNodeToken(text)", paste),
          "MainWindow: the paste is not shown");
}

} // namespace

int nodeTokenFailures()
{
    std::printf("node token: routes\n");
    checkRoutes();
    std::printf("node token: base URLs\n");
    checkBaseUrls();
    std::printf("node token: text\n");
    checkTokenText();
    std::printf("node token: files\n");
    checkFiles();
    std::printf("node token: a launched node\n");
    checkLaunched();
    std::printf("node token: requests\n");
    checkAuth();
    std::printf("node token: refusals\n");
    checkRefusals();
    std::printf("node token: call sites\n");
    checkCallSites();
    return failures;
}
