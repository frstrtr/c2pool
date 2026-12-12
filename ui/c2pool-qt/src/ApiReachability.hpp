// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ApiReachability: what the status bar's "API:" / "Daemon:" labels follow.
//   * A GET (ApiClient::getJson / getText) reads the API online when the
//     node answered: any HTTP status but the gateway statuses 502 / 503 /
//     504, which a reverse proxy (Caddy) returns for a dead upstream. A 403
//     from a loopback-only route of a remote node (/api/tx-inject-status),
//     a 404 or a 500 is still an answer. Offline: those gateway statuses and
//     a request that got no HTTP response (connection refused, timeout,
//     DNS). ApiClient::postJson keeps its own rule (any status reaches the
//     caller; the control-plane apply endpoint answers 503 itself).
//   * Every refresh probes the API: a page whose own refresh does not always
//     issue an ApiClient request (Launch, the embedded Sharechain / PPLNS
//     views whose bridges fetch on their own network managers, Settings, Tx
//     Inject off DASH) gets a /uptime probe.
//   * A node this app did not launch reads "Daemon: running (external)"
//     while its API is online.
// Qt-free; unit-tested headless (test/test_api_reachability.cpp).

namespace c2pool_qt {

/// Page indices of MainWindow's stack, in navigation order.
enum class Page : int {
    Launch = 0,
    Overview = 1,
    Mining = 2,
    Sharechain = 3,
    Pplns = 4,
    Logs = 5,
    Settings = 6,
    TxInject = 7,
};

/// `httpStatus` is the reply's HTTP status, 0 when no response arrived.
inline bool apiOnlineForStatus(int httpStatus)
{
    if (httpStatus <= 0)
        return false;
    return httpStatus != 502 && httpStatus != 503 && httpStatus != 504;
}

inline const char* apiStateName(bool online)
{
    return online ? "online" : "offline";
}

/// True when the page's own refresh always sends an ApiClient request.
inline bool pageRefreshQueriesApi(int pageIndex)
{
    switch (static_cast<Page>(pageIndex)) {
    case Page::Overview:
    case Page::Mining:
    case Page::Logs:
        return true;
    default:
        return false;
    }
}

/// Daemon label for a node this app did not launch.
inline const char* externalDaemonStateText(bool apiOnline)
{
    return apiOnline ? "Daemon: running (external)" : "Daemon: stopped";
}

} // namespace c2pool_qt
