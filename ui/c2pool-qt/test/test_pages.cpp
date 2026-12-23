// SPDX-License-Identifier: AGPL-3.0-or-later
// c2pool-qt_test_pages: the widgets, run offscreen.
//   * PageLaunch: who gets the token of the node it launched. The launched
//     program is this test itself (--fake-node), started as the page starts a
//     node: ./build/bin/c2pool-dash in the working directory. Its token file is
//     named while it runs and holds its web port; not for another port, not
//     when the port was taken before the start, not after it lost the port or
//     stopped.
//   * PageTxInject: a failed status read leaves nothing of an earlier one on
//     the page, and Submit is off.

#include "../src/PageLaunch.hpp"
#include "../src/PageTxInject.hpp"
#include "FakeNode.hpp"

#include <QApplication>
#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSettings>
#include <QStringList>
#include <QTcpServer>
#include <QTemporaryDir>
#include <QTimer>

#include <cstdio>
#include <string>

namespace {

using c2pool_qt::test::FakeNode;

int failures = 0;

void check(bool cond, const std::string& what)
{
    std::printf("  [%s] %s\n", cond ? "PASS" : "FAIL", what.c_str());
    std::fflush(stdout);
    if (!cond) ++failures;
}

template <class F>
bool until(F f, int ms = 30000)
{
    QElapsedTimer t;
    t.start();
    while (!f() && t.elapsed() < ms)
        QCoreApplication::processEvents(QEventLoop::WaitForMoreEvents, 20);
    return f();
}

// The launched program: listens on --web-port until the file "close" is in its
// data directory; the file "closed" answers.
int fakeNode(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    const QStringList args = QCoreApplication::arguments();
    const QString dir = args.value(args.indexOf(QStringLiteral("--data-dir")) + 1);
    QTcpServer server;
    server.listen(QHostAddress::Any, args.value(args.indexOf(QStringLiteral("--web-port")) + 1).toUShort());
    QTimer timer;
    QObject::connect(&timer, &QTimer::timeout, &timer, [&] {
        if (server.isListening() && QFile::exists(dir + QStringLiteral("/close"))) {
            server.close();
            QFile(dir + QStringLiteral("/closed")).open(QIODevice::WriteOnly);
        }
    });
    timer.start(20);
    return QCoreApplication::exec();
}

quint16 freePort()
{
    QTcpServer s;
    s.listen(QHostAddress::Any);
    return s.serverPort();
}

void touch(const QString& path)
{
    QFile f(path);
    check(f.open(QIODevice::WriteOnly), "touch");
}

void testLaunchedNode(const QTemporaryDir& tmp)
{
    const quint16 port = freePort();
    const QString url = QStringLiteral("http://127.0.0.1:%1").arg(port);
    const auto dataDir = [&](const char* name) { return tmp.filePath(QLatin1String(name)); };
    const auto use = [&](PageLaunch& page, const QString& dir, quint16 p) {
        QDir().mkpath(dir);
        QSettings s;
        s.setValue(QStringLiteral("profiles/default/launch/chain"), QStringLiteral("dash"));
        s.setValue(QStringLiteral("profiles/default/launch/binary"), QStringLiteral("./build/bin/c2pool-dash"));
        s.setValue(QStringLiteral("profiles/default/launch/httpPort"), p);
        s.setValue(QStringLiteral("profiles/default/launch/dataDir"), dir);
        s.sync();
        page.loadSettings();
    };
    SettingsStore store;
    PageLaunch page(&store);
    QString state;
    QObject::connect(&page, &PageLaunch::daemonStateChanged, &page, [&](const QString& text, const QString&) { state = text; });
    const auto file = [&](const QString& u) { return page.launchedTokenFile(u); };

    use(page, dataDir("a"), port);
    check(file(url).isEmpty(), "nothing launched: no token file");
    page.launch();
    check(until([&] { return !file(url).isEmpty(); }) && file(url) == dataDir("a/web-admin.token"),
          "the node holds its web port: the token file of its data directory");
    check(state == QStringLiteral("Daemon: running"), "  Daemon: running");
    check(file(QStringLiteral("http://localhost:%1").arg(port)) == dataDir("a/web-admin.token"), "  by any name of this host");
    check(file(QStringLiteral("http://127.0.0.1:%1").arg(port == 65535 ? 1024 : port + 1)).isEmpty(), "  not for another port");
    check(file(QStringLiteral("http://10.0.0.5:%1").arg(port)).isEmpty(), "  not for another host");

    use(page, dataDir("b"), port);
    check(file(url) == dataDir("a/web-admin.token"), "another data directory in the form: still the running node's");

#if defined(Q_OS_LINUX)   // the system that tells who holds a port
    touch(dataDir("a/close"));
    check(until([&] { return QFile::exists(dataDir("a/closed")); }) && page.isDaemonRunning() && file(url).isEmpty(),
          "the node runs without its web port: none");
    {
        QTcpServer other;
        check(other.listen(QHostAddress::LocalHost, port) && file(url).isEmpty(), "  nor for the program that takes the port");
    }
#endif
    page.stop();
    check(until([&] { return !page.isDaemonRunning(); }) && file(url).isEmpty(), "stopped: none");

    page.launch();
    check(until([&] { return !file(url).isEmpty(); }) && file(url) == dataDir("b/web-admin.token"),
          "launched again with another data directory: that one's file");
    page.stop();
    until([&] { return !page.isDaemonRunning(); });

    {
        FakeNode other;
        use(page, dataDir("c"), other.port());
        page.launch();
        check(until([&] { return state.contains(QStringLiteral("(%1)").arg(other.port())); })
                  && state.contains(QStringLiteral("another program uses its web port")),
              "the port is taken before the start: the page says so");
        check(page.isDaemonRunning() && file(other.url()).isEmpty(), "  none");
        page.stop();
        until([&] { return !page.isDaemonRunning(); });
    }
}

void testTxInject()
{
    FakeNode node;
    ApiClient api;
    api.setBaseUrl(node.url());
    SettingsStore store;
    PageTxInject page(&api, &store);
    page.setActiveCoin(QStringLiteral("dash"));
    const auto shows = [&](const QString& text) {
        for (const QLabel* l : page.findChildren<QLabel*>())
            if (l->text().contains(text)) return true;
        return false;
    };
    QPushButton *submit = nullptr, *probe = nullptr;
    for (QPushButton* b : page.findChildren<QPushButton*>()) {
        if (b->text().startsWith(QLatin1String("Submit"))) submit = b;
        if (b->text().contains(QLatin1String("probe"))) probe = b;
    }
    if (!submit || !probe) return check(false, "the page's buttons");

    // The control token is accepted, the node armed.
    page.findChild<QLineEdit*>()->setText(QStringLiteral("control"));
    node.status = 400;
    node.body = R"({"error":"no changes"})";
    probe->click();
    check(until([&] { return shows(QStringLiteral("Token accepted")); }), "the control token is accepted");
    const auto armed = [&] {
        node.status = 200;
        node.body = R"({"wired":true,"enabled":true,"pool":{"entries":77,"bytes":1,"max_entries":2,"max_total_bytes":3},)"
                    R"("rate_limit":{"r":88},"sandbox":{"s":99}})";
        page.refresh(&api);
        return until([&] { return shows(QStringLiteral("77 entries")); }) && shows(QStringLiteral("ARMED")) && submit->isEnabled();
    };
    const auto cleared = [&] {
        return shows(QStringLiteral("UNKNOWN")) && !shows(QStringLiteral("ARMED")) && !shows(QStringLiteral("77 entries"))
               && !shows(QStringLiteral("88")) && !shows(QStringLiteral("99")) && !submit->isEnabled();
    };
    check(armed(), "an armed node: its numbers, Submit is on");

    node.status = 403;
    node.body = R"j({"error":"tx-inject status is local-only","reason":"send the token in <data-dir>/web-admin.token (HTTP Basic, any user name)"})j";
    page.refresh(&api);
    check(until([&] { return shows(QStringLiteral("Refused (403)")); }) && cleared(), "a refusal: nothing of the earlier answer, Submit is off");

    check(armed(), "the node answers again");
    node.status = 404;
    node.body = "{}";
    page.refresh(&api);
    check(until([&] { return shows(QStringLiteral("not wired on this build")); }) && cleared(), "a node without the route: not wired on this build");
}

} // namespace

int main(int argc, char** argv)
{
    if (argc > 1 && std::string(argv[1]) == "--fake-node")
        return fakeNode(argc, argv);

    if (qEnvironmentVariableIsEmpty("QT_QPA_PLATFORM"))
        qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    QCoreApplication::setOrganizationName(QStringLiteral("c2pool-qt-test"));
    QCoreApplication::setApplicationName(QStringLiteral("pages"));
    QTemporaryDir tmp;
    QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, tmp.path());
    QDir(tmp.path()).mkpath(QStringLiteral("build/bin"));
    QDir::setCurrent(tmp.path());
    QFile script(tmp.filePath(QStringLiteral("build/bin/c2pool-dash")));
    if (script.open(QIODevice::WriteOnly))
        script.write("#!/bin/bash\nexec '" + QFile::encodeName(QCoreApplication::applicationFilePath()) + "' --fake-node \"$@\"\n");
    script.close();
    script.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);

#if !defined(Q_OS_WIN)   // the page starts the node with /bin/bash
    std::printf("PageLaunch: the launched node's token file\n");
    testLaunchedNode(tmp);
#endif
    std::printf("PageTxInject: a failed status read\n");
    testTxInject();
    std::printf("%s (%d failure(s))\n", failures ? "FAILED" : "OK", failures);
    return failures ? 1 : 0;
}
