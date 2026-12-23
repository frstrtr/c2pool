// SPDX-License-Identifier: AGPL-3.0-or-later
#include "ApiClient.hpp"

#include "ApiReachability.hpp"

#include <QFile>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QTimer>
#include <QUrl>

#include <memory>
#include <utility>

namespace {

/** "" for an answer; else what went wrong. A redirect is none: a request with
 *  the token does not follow it. */
QString httpError(const QNetworkReply& reply, int httpStatus)
{
    if (httpStatus == 404)
        return ApiClient::noRouteText();
    if (reply.error() != QNetworkReply::NoError)
        return QString("HTTP error: %1").arg(reply.errorString());
    if (httpStatus / 100 == 3)
        return QString("HTTP error: the answer is a redirect (%1)").arg(httpStatus);
    return {};
}

} // namespace

ApiClient::ApiClient(QObject* parent)
    : QObject(parent), baseUrl_("http://127.0.0.1:8080")
{
    tokenManager_.setProxy(QNetworkProxy(QNetworkProxy::NoProxy));
}

QString ApiClient::noRouteText()
{
    return QStringLiteral("HTTP error: this node has no such route (404)");
}

void ApiClient::setBaseUrl(const QString& baseUrl)
{
    QString normalized = baseUrl.trimmed();
    if (normalized.endsWith('/')) {
        normalized.chop(1);
    }
    if (normalized == baseUrl_) {
        return;
    }
    baseUrl_ = normalized;
    nodeToken_.clear();
    emit baseUrlChanged(baseUrl_);
}

QString ApiClient::baseUrl() const
{
    return baseUrl_;
}

void ApiClient::setTokenFileFn(TokenFileFn fn)
{
    tokenFileFn_ = std::move(fn);
}

void ApiClient::setNodeToken(const QString& token)
{
    nodeToken_ = token;
}

QString ApiClient::makeUrl(const QString& path) const
{
    QString p = path;
    if (!p.startsWith('/')) {
        p.prepend('/');
    }
    return baseUrl_ + p;
}

c2pool_qt::NodeAuth ApiClient::nodeAuth(const QString& path) const
{
    const std::string target = path.toStdString();
    const QString file = tokenFileFn_ && c2pool_qt::isLocalOnlyRoute(target)
        ? tokenFileFn_(baseUrl_) : QString();
    return c2pool_qt::nodeAuthFor(target, baseUrl_.toStdString(),
                                  file.toStdString(), nodeToken_.toStdString());
}

QNetworkReply* ApiClient::send(QNetworkRequest& req, c2pool_qt::NodeAuth& auth,
                               const QByteArray* body)
{
    if (auth.authorization.empty()) {
        return body ? manager_.post(req, *body) : manager_.get(req);
    }
    // The token goes to the base URL only: through no proxy (the manager's),
    // and not after a redirect.
    req.setRawHeader("Authorization", QByteArray::fromStdString(auth.authorization));
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
                     QNetworkRequest::ManualRedirectPolicy);
    auth.authorization.clear();
    return body ? tokenManager_.post(req, *body) : tokenManager_.get(req);
}

QString ApiClient::refusalText(const c2pool_qt::NodeAuth& auth, int httpStatus,
                               const QByteArray& payload) const
{
    const QJsonObject o = QJsonDocument::fromJson(payload).object();
    return QString::fromStdString(c2pool_qt::nodeRefusalText(
        auth, baseUrl_.toStdString(), httpStatus,
        o.value("error").toString().toStdString(),
        o.value("reason").toString().toStdString()));
}

void ApiClient::getJson(const QString& path, JsonSuccess onSuccess, Failure onFailure)
{
    auto attempts = std::make_shared<int>(0);
    auto doRequest = std::make_shared<std::function<void()>>();

    *doRequest = [this, path, onSuccess, onFailure, attempts, doRequest]() {
        QNetworkRequest req(QUrl(makeUrl(path)));
        req.setTransferTimeout(4000);
        auto auth = nodeAuth(path);
        auto* reply = send(req, auth);

        connect(reply, &QNetworkReply::finished, this, [this, reply, auth, onSuccess, onFailure, attempts, doRequest]() {
            const int httpStatus =
                reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
            const QString error = httpError(*reply, httpStatus);
            const QByteArray payload = reply->readAll();
            reply->deleteLater();

            if (!error.isEmpty()) {
                const QString refused = refusalText(auth, httpStatus, payload);
                if (refused.isEmpty() && *attempts == 0) {
                    *attempts = 1;
                    QTimer::singleShot(300, this, [doRequest]() { (*doRequest)(); });
                    return;
                }
                const QString message = refused.isEmpty() ? error : refused;
                // An error status (403 from a local-only route, 404, 500)
                // is still an answer from the node; a proxy's 502/503/504 or
                // no response is not.
                emit connectionStateChanged(QString::fromLatin1(
                    c2pool_qt::apiStateName(c2pool_qt::apiOnlineForStatus(httpStatus))));
                emit requestFailed(message);
                onFailure(message);
                return;
            }

            QJsonParseError parseErr;
            const auto doc = QJsonDocument::fromJson(payload, &parseErr);
            if (parseErr.error != QJsonParseError::NoError) {
                const QString message = QString("JSON parse error: %1").arg(parseErr.errorString());
                emit requestFailed(message);
                onFailure(message);
                return;
            }

            emit connectionStateChanged("online");
            onSuccess(doc);
        });
    };

    (*doRequest)();
}

void ApiClient::getText(const QString& path, TextSuccess onSuccess, Failure onFailure)
{
    auto attempts = std::make_shared<int>(0);
    auto doRequest = std::make_shared<std::function<void()>>();

    *doRequest = [this, path, onSuccess, onFailure, attempts, doRequest]() {
        QNetworkRequest req(QUrl(makeUrl(path)));
        req.setTransferTimeout(4000);
        auto auth = nodeAuth(path);
        auto* reply = send(req, auth);

        connect(reply, &QNetworkReply::finished, this, [this, reply, auth, onSuccess, onFailure, attempts, doRequest]() {
            const int httpStatus =
                reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
            const QString error = httpError(*reply, httpStatus);
            const QByteArray payload = reply->readAll();
            reply->deleteLater();

            if (!error.isEmpty()) {
                const QString refused = refusalText(auth, httpStatus, payload);
                if (refused.isEmpty() && *attempts == 0) {
                    *attempts = 1;
                    QTimer::singleShot(300, this, [doRequest]() { (*doRequest)(); });
                    return;
                }
                const QString message = refused.isEmpty() ? error : refused;
                // An error status (403 from a local-only route, 404, 500)
                // is still an answer from the node; a proxy's 502/503/504 or
                // no response is not.
                emit connectionStateChanged(QString::fromLatin1(
                    c2pool_qt::apiStateName(c2pool_qt::apiOnlineForStatus(httpStatus))));
                emit requestFailed(message);
                onFailure(message);
                return;
            }

            emit connectionStateChanged("online");
            onSuccess(QString::fromUtf8(payload));
        });
    };

    (*doRequest)();
}

void ApiClient::postJson(const QString& path, const QJsonObject& body,
                         JsonStatusSuccess onSuccess, Failure onFailure)
{
    QNetworkRequest req(QUrl(makeUrl(path)));
    req.setHeader(QNetworkRequest::ContentTypeHeader,
                  QStringLiteral("application/json"));
    req.setTransferTimeout(4000);
    const QByteArray bytes = QJsonDocument(body).toJson(QJsonDocument::Compact);

    // NO retry: unlike getJson there is no *attempts re-dispatch. A money
    // POST (arm confirm / submit) that is transparently resent is a replay,
    // which the server's single-use nonce would reject anyway — but the UI
    // must not initiate it in the first place.
    auto auth = nodeAuth(path);
    auto* reply = send(req, auth, &bytes);
    connect(reply, &QNetworkReply::finished, this,
            [this, reply, auth, onSuccess, onFailure]() {
        const auto err = reply->error();
        const QVariant codeVar =
            reply->attribute(QNetworkRequest::HttpStatusCodeAttribute);
        const int httpStatus = codeVar.isValid() ? codeVar.toInt() : 0;
        const QByteArray payload = reply->readAll();
        reply->deleteLater();

        // A transport-level failure (no HTTP response reached us: timeout,
        // connection refused, DNS) has no status code.
        if (httpStatus == 0) {
            const QString message =
                QString("HTTP error: %1").arg(reply->errorString());
            emit connectionStateChanged("offline");
            emit requestFailed(message);
            onFailure(message);
            return;
        }
        (void)err;  // a non-2xx sets err too, but it IS a real response we surface

        // The route refused it before its handler ran: there is no answer to
        // hand on, only what the user can do.
        if (const QString refused = refusalText(auth, httpStatus, payload);
            !refused.isEmpty()) {
            emit connectionStateChanged("online");
            emit requestFailed(refused);
            onFailure(refused);
            return;
        }
        if (httpStatus / 100 == 3) {
            const QString message = httpError(*reply, httpStatus);
            emit connectionStateChanged("online");
            emit requestFailed(message);
            onFailure(message);
            return;
        }

        // Parse the body if it is JSON; otherwise hand back an empty doc so
        // the caller still sees the status code.
        QJsonParseError parseErr;
        QJsonDocument doc = QJsonDocument::fromJson(payload, &parseErr);
        if (parseErr.error != QJsonParseError::NoError)
            doc = QJsonDocument();

        emit connectionStateChanged("online");
        onSuccess(httpStatus, doc);
    });
}

void ApiClient::download(const QString& path, const QString& outputPath, TextSuccess onSuccess, Failure onFailure)
{
    QNetworkRequest req(QUrl(makeUrl(path)));
    auto auth = nodeAuth(path);
    auto* reply = send(req, auth);

    connect(reply, &QNetworkReply::finished, this, [this, reply, auth, outputPath, onSuccess, onFailure]() {
        const int httpStatus =
            reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QString error = httpError(*reply, httpStatus);
        const QByteArray payload = reply->readAll();
        reply->deleteLater();

        if (!error.isEmpty()) {
            const QString refused = refusalText(auth, httpStatus, payload);
            onFailure(refused.isEmpty() ? error : refused);
            return;
        }

        QFile out(outputPath);
        if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            onFailure(QString("Cannot write file: %1").arg(outputPath));
            return;
        }
        out.write(payload);
        out.close();

        onSuccess(QString("Saved %1 bytes to %2").arg(payload.size()).arg(outputPath));
    });
}
