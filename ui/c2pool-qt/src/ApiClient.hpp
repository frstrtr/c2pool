// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "NodeToken.hpp"

#include <QByteArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkRequest>
#include <QObject>
#include <QString>

#include <functional>

class ApiClient : public QObject
{
    Q_OBJECT
public:
    using JsonSuccess = std::function<void(const QJsonDocument&)>;
    using TextSuccess = std::function<void(const QString&)>;
    using Failure = std::function<void(const QString&)>;
    /** Delivered once an HTTP response is received (ANY status), carrying
     *  the numeric status and the parsed JSON body (an empty document if
     *  the body was not JSON). The control-plane apply endpoint conveys its
     *  meaning through non-2xx statuses with a JSON body (400 "no changes",
     *  403 wrong token, 409 nonce mismatch, 503 not armed, 200 need_confirm/
     *  applied), so a money POST MUST inspect the status here — not treat a
     *  non-2xx as an opaque failure. */
    using JsonStatusSuccess = std::function<void(int httpStatus, const QJsonDocument&)>;

    explicit ApiClient(QObject* parent = nullptr);

    /** What onFailure of getJson, getText and download gets for a 404. */
    static QString noRouteText();

    void setBaseUrl(const QString& baseUrl);
    QString baseUrl() const;

    /** The node token (NodeToken.hpp): a request to a local-only route
     *  carries it, when the base URL names this host. No other request does.
     *  A route that refuses reaches onFailure with what the user can do. */
    using TokenFileFn = std::function<QString(const QString& baseUrl)>;
    /** `fn`: the token file of the node this app launched at a base URL, ""
     *  for any other node. Asked at every request to a local-only route. */
    void setTokenFileFn(TokenFileFn fn);
    /** The token the user saved for the current base URL, "" for none.
     *  setBaseUrl() to another URL drops it. */
    void setNodeToken(const QString& token);

    void getJson(const QString& path, JsonSuccess onSuccess, Failure onFailure);
    void getText(const QString& path, TextSuccess onSuccess, Failure onFailure);
    void download(const QString& path, const QString& outputPath, TextSuccess onSuccess, Failure onFailure);

    /** POST a JSON body (application/json), ~4s timeout, and — unlike
     *  getJson — with NO automatic retry: a retried money POST is a replay,
     *  so the arm/submit control path must never silently resend. onSuccess
     *  fires for any received HTTP response (with its status + parsed body)
     *  but two: a local-only route that refused the request before its handler
     *  ran, and a redirect. onFailure fires for those and for a
     *  transport/timeout error (no response). */
    void postJson(const QString& path, const QJsonObject& body,
                  JsonStatusSuccess onSuccess, Failure onFailure);

signals:
    void connectionStateChanged(const QString& state);
    void requestFailed(const QString& message);
    /** Emitted when setBaseUrl() actually changes the target daemon
     *  (e.g. an active-coin/profile switch). Consumers that hold a
     *  long-lived connection keyed on the base URL — notably the
     *  SharechainBridge SSE tip stream — reconnect against the new
     *  daemon so a coin switch does not keep streaming the old coin's
     *  tips. Request/response ops re-read baseUrl() per call and need
     *  no signal. */
    void baseUrlChanged(const QString& baseUrl);

private:
    QString makeUrl(const QString& path) const;
    c2pool_qt::NodeAuth nodeAuth(const QString& path) const;
    /** GET, or POST `body` when there is one, with the token of `auth`. */
    QNetworkReply* send(QNetworkRequest& req, c2pool_qt::NodeAuth& auth,
                        const QByteArray* body = nullptr);
    /** nodeRefusalText() for an answer, "" when it is no such refusal. */
    QString refusalText(const c2pool_qt::NodeAuth& auth, int httpStatus,
                        const QByteArray& payload) const;

    QNetworkAccessManager manager_{this};
    QNetworkAccessManager tokenManager_{this};   // the requests with the token
    QString baseUrl_;
    TokenFileFn tokenFileFn_;
    QString nodeToken_;
};
