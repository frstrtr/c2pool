// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// A small HTTP server on 127.0.0.1 that keeps what it was sent; for the tests
// that watch ApiClient's requests (test_api_client.cpp, test_pages.cpp).

#include <QByteArray>
#include <QHostAddress>
#include <QList>
#include <QString>
#include <QTcpServer>
#include <QTcpSocket>
#include <QVariant>

#include <cstdio>

namespace c2pool_qt::test {

struct Request {
    QByteArray method, target, all;
    QList<QByteArray> authorization;
};

// Answers every request with `status`, `extra` header lines and `body`.
class FakeNode {
public:
    int status = 200;
    QByteArray extra, body = "{}";
    QList<Request> log;

    FakeNode()
    {
        QObject::connect(&server_, &QTcpServer::newConnection, &server_, [this] {
            while (QTcpSocket* s = server_.nextPendingConnection()) {
                QObject::connect(s, &QTcpSocket::readyRead, s, [this, s] { read(s); });
                QObject::connect(s, &QTcpSocket::disconnected, s, &QObject::deleteLater);
            }
        });
        if (!server_.listen(QHostAddress::LocalHost)) std::printf("  the fake node does not listen\n");
    }
    quint16 port() const { return server_.serverPort(); }
    QString url() const { return QStringLiteral("http://127.0.0.1:%1").arg(port()); }

private:
    void read(QTcpSocket* s)
    {
        QByteArray buf = s->property("buf").toByteArray() + s->readAll();
        const qsizetype end = buf.indexOf("\r\n\r\n");
        qsizetype length = 0;
        Request r;
        if (end >= 0) {
            const QList<QByteArray> lines = buf.left(end).split('\n');
            const QList<QByteArray> first = lines[0].trimmed().split(' ');
            r.method = first.value(0);
            r.target = first.value(1);
            for (const QByteArray& line : lines) {
                const QByteArray name = line.left(line.indexOf(':')).toLower();
                const QByteArray value = line.mid(line.indexOf(':') + 1).trimmed();
                if (name == "authorization" || name == "proxy-authorization")
                    r.authorization << value;
                if (name == "content-length")
                    length = value.toLongLong();
            }
        }
        if (end < 0 || buf.size() < end + 4 + length) {
            s->setProperty("buf", buf);
            return;
        }
        r.all = buf;
        log << r;
        s->write("HTTP/1.1 " + QByteArray::number(status) + " X\r\nContent-Type: application/json\r\n"
                 "Connection: close\r\nContent-Length: " + QByteArray::number(body.size()) + "\r\n"
                 + extra + "\r\n" + body);
        s->disconnectFromHost();
    }
    QTcpServer server_;
};

} // namespace c2pool_qt::test
