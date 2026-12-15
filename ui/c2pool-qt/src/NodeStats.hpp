// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// NodeStats: the Overview and Mining pages' values, read from the node's REST
// payloads. Every coin lane serves these endpoints through
// core::MiningInterface (src/core/web_server.cpp), so one key set covers DASH
// and LTC:
//   /global_stats     rest_global_stats: pool_hash_rate, pool_stale_prop,
//                     network_block_difficulty (p2pool web.py
//                     get_global_stats names)
//   /local_stats      rest_local_stats: peers {incoming, outgoing}
//   /stratum_stats    rest_stratum_stats: pool {total_accepted,
//                     total_rejected, total_stale, hashrate, submission_rate,
//                     connections, connections_active}, workers {"addr.worker":
//                     {difficulty, connection_difficulties}}
//   /connected_miners rest_connected_miners: array of payout addresses
// Hashrates are H/s. Qt-Core only; unit-tested headless
// (test/test_node_stats.cpp).

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QString>

#include <cmath>

namespace c2pool_qt {

/// H/s with the unit that puts the mantissa in [1, 1000): "46.0 TH/s".
inline QString formatHashrate(double hps)
{
    if (!(hps > 0.0) || !std::isfinite(hps))
        return QStringLiteral("0 H/s");
    static const char* const kUnits[] = {"H/s", "KH/s", "MH/s", "GH/s", "TH/s", "PH/s", "EH/s"};
    int idx = 0;
    double v = hps;
    while (v >= 1000.0 && idx < 6) {
        v /= 1000.0;
        ++idx;
    }
    const int digits = v >= 100.0 ? 0 : v >= 10.0 ? 1 : 2;
    return QStringLiteral("%1 %2").arg(v, 0, 'f', digits).arg(QLatin1String(kUnits[idx]));
}

struct GlobalStats {
    double poolHashrate = 0.0;       // H/s, stale-inclusive pool rate
    double staleProp = 0.0;          // 0..1
    double networkDifficulty = 0.0;  // block difficulty
};

inline GlobalStats parseGlobalStats(const QJsonObject& gs)
{
    GlobalStats out;
    out.poolHashrate      = gs.value(QStringLiteral("pool_hash_rate")).toDouble();
    out.staleProp         = gs.value(QStringLiteral("pool_stale_prop")).toDouble();
    out.networkDifficulty = gs.value(QStringLiteral("network_block_difficulty")).toDouble();
    return out;
}

/// P2P sharechain connections: incoming + outgoing.
inline int localPeerCount(const QJsonObject& ls)
{
    const QJsonObject peers = ls.value(QStringLiteral("peers")).toObject();
    return peers.value(QStringLiteral("incoming")).toInt()
         + peers.value(QStringLiteral("outgoing")).toInt();
}

struct StratumTotals {
    qint64 accepted = 0;
    qint64 rejected = 0;
    qint64 stale = 0;
    double hashrate = 0.0;          // H/s, sessions currently submitting
    double sharesPerMinute = 0.0;   // submissions since the stratum started
    int connections = 0;
    int activeConnections = 0;
    double minDifficulty = 0.0;     // over every connection's stratum difficulty
    double maxDifficulty = 0.0;
};

inline StratumTotals parseStratumStats(const QJsonObject& root)
{
    StratumTotals out;
    const QJsonObject pool = root.value(QStringLiteral("pool")).toObject();
    out.accepted          = pool.value(QStringLiteral("total_accepted")).toInteger();
    out.rejected          = pool.value(QStringLiteral("total_rejected")).toInteger();
    out.stale             = pool.value(QStringLiteral("total_stale")).toInteger();
    out.hashrate          = pool.value(QStringLiteral("hashrate")).toDouble();
    out.sharesPerMinute   = pool.value(QStringLiteral("submission_rate")).toDouble() * 60.0;
    out.connections       = pool.value(QStringLiteral("connections")).toInt();
    out.activeConnections = pool.value(QStringLiteral("connections_active")).toInt();

    bool any = false;
    auto take = [&](double d) {
        if (!(d > 0.0) || !std::isfinite(d)) return;
        if (!any || d < out.minDifficulty) out.minDifficulty = d;
        if (!any || d > out.maxDifficulty) out.maxDifficulty = d;
        any = true;
    };
    const QJsonObject workers = root.value(QStringLiteral("workers")).toObject();
    for (auto it = workers.begin(); it != workers.end(); ++it) {
        const QJsonObject w = it.value().toObject();
        const QJsonArray per = w.value(QStringLiteral("connection_difficulties")).toArray();
        if (per.isEmpty())
            take(w.value(QStringLiteral("difficulty")).toDouble());
        for (const QJsonValue& d : per)
            take(d.toDouble());
    }
    return out;
}

/// Distinct payout addresses on this node's stratum (/connected_miners array).
inline int connectedMinerCount(const QJsonDocument& doc)
{
    return doc.isArray() ? static_cast<int>(doc.array().size()) : 0;
}

/// "1024" for one value, "512 – 4096" for a range, "-" when none.
inline QString formatDifficultyRange(double lo, double hi)
{
    if (!(hi > 0.0))
        return QStringLiteral("-");
    auto fmt = [](double d) { return QString::number(d, 'g', 6); };
    if (lo == hi)
        return fmt(lo);
    return fmt(lo) + QStringLiteral(" – ") + fmt(hi);
}

} // namespace c2pool_qt
