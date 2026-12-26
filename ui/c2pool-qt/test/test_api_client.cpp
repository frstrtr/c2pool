// SPDX-License-Identifier: AGPL-3.0-or-later
// ApiClient's requests on the wire (part of c2pool-qt_test_node_stats): each
// one goes to a small HTTP server on 127.0.0.1 that keeps what it was sent.
//   * the four local-only calls of the pages (/web/log, /logs/export, GET
//     /api/tx-inject-status, POST /api/config/apply) carry Authorization:
//     Basic with the node token as the password, once, and never in the URL or
//     the body; the public ones carry no Authorization header;
//   * the launched node's token file is read at every request;
//   * the token follows no redirect, and a redirect is an error; it goes
//     straight to the node, whatever proxy the application or the environment
//     names;
//   * another base URL drops the saved token;
//   * a refused local-only request reaches onFailure with what to do, is sent
//     once, and reads the API online; a wrong control token is an answer;
//   * a saved token (SettingsStore without a keychain) is in a settings file of
//     mode 0600 and not in a settings export.
// Qt6::Network, runs headless.

#include "../src/ApiClient.hpp"
#include "../src/SettingsStore.hpp"
#include "FakeNode.hpp"

#include <QByteArray>
#include <QCoreApplication>
#include <QDeadlineTimer>
#include <QEventLoop>
#include <QFile>
#include <QHash>
#include <QList>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkProxyFactory>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QSettings>
#include <QStringList>
#include <QTemporaryDir>

#include <cstdio>
#include <iterator>
#include <string>

int apiClientFailures(int argc, char** argv);   // called by test_node_stats.cpp

namespace {

using c2pool_qt::test::FakeNode;
using c2pool_qt::test::Request;

int failures = 0;

void check(bool cond, const char* what)
{
    std::printf("  [%s] %s\n", cond ? "PASS" : "FAIL", what);
    if (!cond) ++failures;
}
void check(bool cond, const std::string& what) { check(cond, what.c_str()); }

const QString kToken = QStringLiteral("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
const QString kOther = QStringLiteral("ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100");

QByteArray basic(const QString& token)
{
    return "Basic " + (":" + token.toLatin1()).toBase64();
}

// One call of ApiClient, run to its callback.
struct Outcome {
    bool done = false, failed = false;
    int status = 0;
    QString text;
};

template <class Call>
Outcome run(Call call)
{
    Outcome o;
    call(o);
    const QDeadlineTimer deadline(30000);
    while (!o.done && !deadline.hasExpired())
        QCoreApplication::processEvents(QEventLoop::WaitForMoreEvents, 100);
    if (!o.done) check(false, "the call ends");
    return o;
}

ApiClient::Failure failure(Outcome& o)
{
    return [&o](const QString& m) { o.done = o.failed = true; o.text = m; };
}

Outcome getText(ApiClient& api, const QString& path)
{
    return run([&](Outcome& o) {
        api.getText(path, [&o](const QString& t) { o.done = true; o.text = t; }, failure(o));
    });
}

Outcome getJson(ApiClient& api, const QString& path)
{
    return run([&](Outcome& o) {
        api.getJson(path, [&o](const QJsonDocument&) { o.done = true; }, failure(o));
    });
}

Outcome postJson(ApiClient& api, const QString& path)
{
    return run([&](Outcome& o) {
        api.postJson(path, QJsonObject{{QStringLiteral("control_token"), QStringLiteral("control")}},
                     [&o](int status, const QJsonDocument&) { o.done = true; o.status = status; }, failure(o));
    });
}

Outcome download(ApiClient& api, const QString& path, const QString& file)
{
    return run([&](Outcome& o) {
        api.download(path, file, [&o](const QString&) { o.done = true; }, failure(o));
    });
}

void write(const QString& path, const QString& text)
{
    QFile f(path);
    if (f.open(QIODevice::WriteOnly | QIODevice::Truncate))
        f.write(text.toLatin1());
    f.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
}

void testHeader()
{
    FakeNode node;
    ApiClient api;
    api.setBaseUrl(node.url());
    api.setNodeToken(kToken);
    QTemporaryDir dir;

    getText(api, QStringLiteral("/web/log"));
    getJson(api, QStringLiteral("/api/tx-inject-status"));
    postJson(api, QStringLiteral("/api/config/apply"));
    download(api, QStringLiteral("/logs/export?scope=node&format=txt"), dir.filePath(QStringLiteral("log")));
    check(node.log.size() == 4, "four local-only requests");
    for (const Request& r : node.log) {
        check(r.authorization == QList<QByteArray>{basic(kToken)}, r.method + " " + r.target + ": the node token");
        QByteArray rest = r.all;
        rest.replace(basic(kToken), QByteArray());
        check(!rest.contains(kToken.toLatin1()) && !rest.contains(basic(kToken).mid(6)), "  and nowhere else");
    }
    node.log.clear();

    getText(api, QStringLiteral("/uptime"));
    for (const char* p : {"/global_stats", "/local_stats", "/sharechain/stats", "/connected_miners", "/stratum_stats"})
        getJson(api, QString::fromLatin1(p));
    check(node.log.size() == 6, "six public requests");
    for (const Request& r : node.log)
        check(r.authorization.isEmpty(), r.target + ": no Authorization header");
    node.log.clear();

    api.setNodeToken({});
    getText(api, QStringLiteral("/web/log"));
    check(node.log.size() == 1 && node.log[0].authorization.isEmpty(), "no token known: no header");
}

void testTokenFile()
{
    FakeNode node;
    ApiClient api;
    api.setBaseUrl(node.url());
    api.setNodeToken(kOther);
    QTemporaryDir dir;
    const QString file = dir.filePath(QStringLiteral("web-admin.token"));
    QStringList asked;
    api.setTokenFileFn([&](const QString& url) { asked << url; return file; });
    write(file, kToken + QLatin1Char('\n'));
    getText(api, QStringLiteral("/web/log"));
    write(file, kOther + QLatin1Char('\n'));
    getText(api, QStringLiteral("/web/log"));
    getText(api, QStringLiteral("/uptime"));
    check(asked == QStringList({node.url(), node.url()}), "the file is asked for with the base URL, on a local-only route");
    check(node.log.size() == 3 && node.log[0].authorization == QList<QByteArray>{basic(kToken)}
              && node.log[1].authorization == QList<QByteArray>{basic(kOther)},
          "the token file is read at every request");
}

void testOnlyTheNode()
{
    FakeNode node, other;
    ApiClient api;
    api.setBaseUrl(node.url());
    api.setNodeToken(kToken);

    node.status = 302;
    node.extra = "Location: " + other.url().toLatin1() + "/web/log\r\n";
    QTemporaryDir dir;
    const QString file = dir.filePath(QStringLiteral("log"));
    for (const Outcome& o : {getText(api, QStringLiteral("/web/log")), getJson(api, QStringLiteral("/api/tx-inject-status")),
                             postJson(api, QStringLiteral("/api/config/apply")),
                             download(api, QStringLiteral("/logs/export?scope=all"), file)})
        check(o.failed && o.text.contains(QLatin1String("redirect (302)")), "a redirect is an error");
    check(!QFile::exists(file), "  no file for a redirected export");
    // getText and getJson ask twice.
    check(node.log.size() == 6 && other.log.isEmpty(), "a redirect is not followed");

    api.setBaseUrl(other.url());
    getText(api, QStringLiteral("/web/log"));
    check(other.log.size() == 1 && other.log[0].authorization.isEmpty(), "another base URL: the saved token is dropped");
}

// Names one proxy for every request, as a system configuration does.
class EveryRequest : public QNetworkProxyFactory {
public:
    explicit EveryRequest(quint16 port) : port_(port) {}
    QList<QNetworkProxy> queryProxy(const QNetworkProxyQuery&) override
    {
        return {QNetworkProxy(QNetworkProxy::HttpProxy, QStringLiteral("127.0.0.1"), port_)};
    }

private:
    quint16 port_;
};

void testNoProxy()
{
    FakeNode node, proxy;
    const auto direct = [&](const std::string& what, bool control) {
        if (control) {
            // Another manager's request to another host does go to the proxy.
            QNetworkAccessManager manager;
            QNetworkReply* reply = manager.get(QNetworkRequest(QUrl(QStringLiteral("http://node.example/x"))));
            run([&](Outcome& o) { QObject::connect(reply, &QNetworkReply::finished, reply, [&o] { o.done = true; }); });
            check(proxy.log.size() == 1 && proxy.log[0].target == "http://node.example/x", what + ": the proxy is in use");
            proxy.log.clear();
        }
        for (const char* host : {"127.0.0.1", "localhost"}) {
            // A new client: its managers are made under this configuration.
            ApiClient api;
            api.setBaseUrl(QStringLiteral("http://%1:%2").arg(QLatin1String(host)).arg(node.port()));
            api.setNodeToken(kToken);
            // Qt asks for no proxy for a URL of this host, so the wire alone does
            // not show what the manager that sends the token is set to.
            int sent = 0, bare = 0;
            for (QNetworkAccessManager* m : api.findChildren<QNetworkAccessManager*>())
                QObject::connect(m, &QNetworkAccessManager::finished, &api, [&, m](QNetworkReply* r) {
                    if (!r->request().hasRawHeader("Authorization")) return;
                    ++sent;
                    bare += m->proxy().type() == QNetworkProxy::NoProxy && !m->proxyFactory();
                });
            getText(api, QStringLiteral("/web/log"));
            postJson(api, QStringLiteral("/api/config/apply"));
            bool token = node.log.size() == 2;
            for (const Request& r : node.log)
                token = token && r.target.startsWith('/') && r.authorization == QList<QByteArray>{basic(kToken)};
            check(token && proxy.log.isEmpty(), what + ", " + host + ": straight to the node, the proxy sees nothing");
            check(sent == 2 && bare == 2, "  from a manager set to no proxy");
            node.log.clear();
            proxy.log.clear();
        }
    };

    QNetworkProxy::setApplicationProxy(QNetworkProxy(QNetworkProxy::HttpProxy, QStringLiteral("127.0.0.1"), proxy.port()));
    direct("an application proxy", true);
    QNetworkProxyFactory::setApplicationProxyFactory(new EveryRequest(proxy.port()));
    direct("a proxy factory", true);

    const QByteArray url = "http://127.0.0.1:" + QByteArray::number(proxy.port());
    const char* const names[] = {"http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY"};
    QList<QByteArray> before;
    for (const char* n : names) {
        before << qgetenv(n);
        if (QByteArray(n).toLower() == "no_proxy") qunsetenv(n);
        else qputenv(n, url);
    }
    QNetworkProxyFactory::setUseSystemConfiguration(true);
    direct("a proxy in the environment", false);
    QNetworkProxyFactory::setUseSystemConfiguration(false);
    for (std::size_t i = 0; i < std::size(names); ++i) {
        if (before[qsizetype(i)].isEmpty()) qunsetenv(names[i]);
        else qputenv(names[i], before[qsizetype(i)]);
    }
    QNetworkProxy::setApplicationProxy(QNetworkProxy(QNetworkProxy::NoProxy));
}

void testSavedToken()
{
    QTemporaryDir dir;
    QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, dir.path());
    SettingsStore store;
    const QString key = QStringLiteral("web_admin_token_8080");
    const auto save = [&] {
        return run([&](Outcome& o) { store.writeSecret(key, kToken, [&o](bool ok) { o.done = true; o.failed = !ok; }); });
    };
    const auto ownerOnly = [] {
#if defined(Q_OS_UNIX) && !defined(Q_OS_DARWIN)
        const QFile::Permissions others = QFile::ReadGroup | QFile::WriteGroup | QFile::ExeGroup
                                          | QFile::ReadOther | QFile::WriteOther | QFile::ExeOther;
        const QFile::Permissions p = QFile::permissions(QSettings().fileName());
        return p.testFlag(QFile::ReadOwner) && !(p & others);
#else
        return true;
#endif
    };
    check(!save().failed && ownerOnly(), "a saved token: a new settings file has mode 0600");

    const QString file = QSettings().fileName();
    QFile::setPermissions(file, QFile::ReadOwner | QFile::WriteOwner | QFile::ReadGroup | QFile::ReadOther);
    check(!save().failed && ownerOnly(), "  one that others could read has it from then on");
    store.setUiBaseUrl(QStringLiteral("http://127.0.0.1:8081"));
    QSettings().sync();
    check(ownerOnly(), "  and keeps it when another setting is written");

    const Outcome o = run([&](Outcome& r) {
        store.readSecret(key, [&r](QString t, bool ok) { r.done = true; r.failed = !ok; r.text = t; });
    });
    check(!o.failed && o.text == kToken, "  the token is read back");
    const QByteArray exported = store.exportAsJson();
    check(exported.contains("8081") && !exported.contains(kToken.toLatin1()) && !exported.contains(key.toLatin1()),
          "a settings export leaves it out");
    QFile::setPermissions(file, QFile::ReadOwner | QFile::WriteOwner | QFile::ReadGroup | QFile::ReadOther);
    store.runMigrationsIfNeeded();
    check(ownerOnly(), "a settings file with secrets: mode 0600 at the app's start");
    run([&](Outcome& r) { store.deleteSecret(key, [&r](bool) { r.done = true; }); });
    QSettings().sync();
    QFile f(file);
    check(f.open(QIODevice::ReadOnly) && !f.readAll().contains(kToken.toLatin1()), "Forget takes it out of the file");
    f.close();
#if defined(Q_OS_UNIX) && !defined(Q_OS_DARWIN)
    QFile::setPermissions(file, QFile::ReadOwner | QFile::WriteOwner | QFile::ReadGroup);
    store.runMigrationsIfNeeded();
    check(QFile::permissions(file).testFlag(QFile::ReadGroup), "a file without secrets keeps its mode");
#endif
}

void testRefusal()
{
    FakeNode node;
    ApiClient api;
    api.setBaseUrl(node.url());
    api.setNodeToken(kToken);
    QStringList states;
    QObject::connect(&api, &ApiClient::connectionStateChanged, &api, [&](const QString& s) { states << s; });
    QTemporaryDir dir;

    node.status = 403;
    node.body = R"j({"error":"Config API is local-only","reason":"send the token in <data-dir>/web-admin.token (HTTP Basic, any user name)"})j";
    const QString file = dir.filePath(QStringLiteral("log"));
    for (const Outcome& o : {getText(api, QStringLiteral("/web/log")), getJson(api, QStringLiteral("/api/tx-inject-status")),
                             postJson(api, QStringLiteral("/api/config/apply")),
                             download(api, QStringLiteral("/logs/export?scope=all"), file)}) {
        check(o.failed && o.text.contains(QLatin1String("Node token > Paste"))
                  && o.text.contains(QLatin1String("web-admin.token")), "a refusal says what to do");
        check(!o.text.contains(kToken), "  without the token");
    }
    check(node.log.size() == 4, "a refused request is sent once");
    check(!QFile::exists(file), "no file for a refused export");
    check(states == QStringList({"online", "online", "online"}), "a refusal is an answer: online");

    node.body = R"({"status":"no_token","error":"missing or invalid control token"})";
    const Outcome o = postJson(api, QStringLiteral("/api/config/apply"));
    check(!o.failed && o.status == 403, "a wrong control token reaches the page as an answer");

    node.status = 404;
    check(getJson(api, QStringLiteral("/api/tx-inject-status")).text == ApiClient::noRouteText(), "a node without the route");
}

} // namespace

int apiClientFailures(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    QCoreApplication::setOrganizationName(QStringLiteral("c2pool-qt-test"));
    QCoreApplication::setApplicationName(QStringLiteral("node_stats"));
    std::printf("ApiClient: the node token on the wire\n");
    testHeader();
    testTokenFile();
    testOnlyTheNode();
    testNoProxy();
    testSavedToken();
    testRefusal();
    return failures;
}
