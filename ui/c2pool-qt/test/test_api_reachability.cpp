// SPDX-License-Identifier: AGPL-3.0-or-later
// test_api_reachability: the status bar's "API:" / "Daemon:" labels follow the
// node the pages read.
//   * a GET reply with any HTTP status but 502 / 503 / 504 is online; those
//     gateway statuses and no response are offline;
//   * the embedded Sharechain / PPLNS pages, Launch, Settings and Tx Inject
//     get a /uptime probe on refresh; Overview, Mining and Logs query the API
//     themselves;
//   * a node this app did not launch reads "Daemon: running (external)" while
//     its API is online.
//   * call sites (source pins): ApiClient::getJson / getText emit the state
//     from apiOnlineForStatus(httpStatus); MainWindow::refreshCurrentPage
//     probes /uptime when pageRefreshQueriesApi(idx) is false;
//     MainWindow::updateDaemonState reads externalDaemonStateText.
//   * the node token: test_node_token.cpp.
// Qt-free, runs headless.

#include "../src/ApiReachability.hpp"
#include "SourcePin.hpp"

#include <cstdio>
#include <cstring>
#include <string>

using namespace c2pool_qt;

int nodeTokenFailures();   // test_node_token.cpp

namespace {

int failures = 0;

void check(bool cond, const char* what)
{
    std::printf("  [%s] %s\n", cond ? "PASS" : "FAIL", what);
    if (!cond) ++failures;
}

bool probed(Page p)
{
    return !pageRefreshQueriesApi(static_cast<int>(p));
}

void checkCallSites()
{
    using namespace c2pool_qt::test;
    const std::string dir = C2POOL_QT_SRC_DIR;
    const std::string api = stripComments(slurp(dir + "/ApiClient.cpp"));
    const std::string win = stripComments(slurp(dir + "/MainWindow.cpp"));
    check(!api.empty() && !win.empty(), "sources readable");

    for (const char* sig : {"void ApiClient::getJson(", "void ApiClient::getText("}) {
        const std::string body = functionBody(api, sig);
        std::printf("  %s\n", sig);
        check(contains(body, "apiOnlineForStatus(httpStatus)"),
              "error branch emits the state from apiOnlineForStatus(httpStatus)");
        check(contains(body, "HttpStatusCodeAttribute"), "reads the reply's HTTP status");
        check(!contains(body, "connectionStateChanged(\"offline\")"),
              "no literal offline emit");
    }

    const std::string refresh = functionBody(win, "void MainWindow::refreshCurrentPage(");
    const std::size_t gate = refresh.find("if (!c2pool_qt::pageRefreshQueriesApi(idx))");
    const std::size_t probe = refresh.find("api_.getText(\"/uptime\"");
    const std::size_t sw = refresh.find("switch (idx)");
    check(gate != std::string::npos, "refreshCurrentPage gates on pageRefreshQueriesApi(idx)");
    check(probe != std::string::npos && gate < probe && probe < sw,
          "the gated /uptime probe runs before the page switch");
    check(count(refresh, "api_.getText(\"/uptime\"") == 1, "one /uptime probe");

    const std::string daemon = functionBody(win, "void MainWindow::updateDaemonState(");
    check(contains(daemon, "externalDaemonStateText(api_online)"),
          "updateDaemonState reads externalDaemonStateText");
}

} // namespace

int main()
{
    std::printf("reply -> API state\n");
    check(apiOnlineForStatus(200), "200 is online");
    check(apiOnlineForStatus(403), "403 (loopback-only route of a remote node) is online");
    check(apiOnlineForStatus(404), "404 is online");
    check(apiOnlineForStatus(500), "500 is online");
    check(!apiOnlineForStatus(502), "502 (proxy, dead upstream) is offline");
    check(!apiOnlineForStatus(503), "503 (proxy) is offline");
    check(!apiOnlineForStatus(504), "504 (proxy timeout) is offline");
    check(!apiOnlineForStatus(0), "no HTTP response is offline");
    check(std::strcmp(apiStateName(true), "online") == 0, "online name");
    check(std::strcmp(apiStateName(false), "offline") == 0, "offline name");

    std::printf("pages probed on refresh\n");
    check(probed(Page::Pplns), "PPLNS (embedded) is probed");
    check(probed(Page::Sharechain), "Sharechain (embedded) is probed");
    check(probed(Page::Launch), "Launch is probed");
    check(probed(Page::Settings), "Settings is probed");
    check(probed(Page::TxInject), "Tx Inject is probed (no request off DASH)");
    check(!probed(Page::Overview), "Overview queries the API itself");
    check(!probed(Page::Mining), "Mining queries the API itself");
    check(!probed(Page::Logs), "Logs queries the API itself");

    std::printf("daemon label\n");
    check(std::strcmp(externalDaemonStateText(true), "Daemon: running (external)") == 0,
          "external node with the API online");
    check(std::strcmp(externalDaemonStateText(false), "Daemon: stopped") == 0,
          "no API answer");

    std::printf("call sites\n");
    checkCallSites();

    failures += nodeTokenFailures();

    std::printf("%s (%d failure(s))\n", failures == 0 ? "OK" : "FAILED", failures);
    return failures == 0 ? 0 : 1;
}
