// SPDX-License-Identifier: AGPL-3.0-or-later
// test_node_stats: the Overview / Mining pages read the keys the node serves.
//
// Fixtures are /global_stats, /local_stats, /stratum_stats and
// /connected_miners payloads in the shape core::MiningInterface emits
// (src/core/web_server.cpp rest_global_stats / rest_local_stats /
// rest_stratum_stats / rest_connected_miners), with DASH (v36 network) and
// LTC values. Rules:
//   * pool hashrate = /global_stats pool_hash_rate, stale = pool_stale_prop,
//     network difficulty = network_block_difficulty;
//   * P2P connections = /local_stats peers.incoming + peers.outgoing;
//   * Mining accepted / rejected / hashrate / connections from
//     /stratum_stats pool.*, shares/min = pool.submission_rate x 60,
//     share difficulty = range of the workers' connection difficulties;
//   * connected miners = length of the /connected_miners array;
//   * hashrates print with the unit that puts the mantissa in [1, 1000).
//   * call sites (source pins): PageOverview::refresh and PageMining::refresh
//     read the payloads through these parsers, not the old keys.
//   * the requests ApiClient sends: test_api_client.cpp.
//
// Links Qt6::Core and Qt6::Network, runs headless.

#include "../src/NodeStats.hpp"
#include "SourcePin.hpp"

#include <QByteArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QString>

#include <cmath>
#include <cstdio>
#include <string>

using namespace c2pool_qt;

int apiClientFailures(int argc, char** argv);   // test_api_client.cpp

namespace {

int failures = 0;

void check(bool cond, const char* what)
{
    std::printf("  [%s] %s\n", cond ? "PASS" : "FAIL", what);
    if (!cond) ++failures;
}

bool near(double a, double b)
{
    return std::fabs(a - b) <= 1e-9 * std::fmax(1.0, std::fabs(b));
}

QJsonDocument doc(const char* json)
{
    QJsonParseError err{};
    const QJsonDocument d = QJsonDocument::fromJson(QByteArray(json), &err);
    if (err.error != QJsonParseError::NoError)
        std::printf("  fixture parse error: %s\n", qPrintable(err.errorString()));
    return d;
}

// ── DASH (v36 network) ──────────────────────────────────────────────────

const char* const kDashGlobalStats = R"({
  "pool_nonstale_hash_rate": 45540000000000.0,
  "pool_hash_rate": 46000000000000.0,
  "pool_stale_prop": 0.01,
  "min_difficulty": 1.5,
  "network_block_difficulty": 119180000.25,
  "network_hashrate": 3250000000000000.0,
  "shares_in_chain": 4320,
  "unique_miners": 3,
  "unique_miners_scope": "sharechain-payout-addresses-pool-wide",
  "local_workers": 25,
  "current_height": 2590000,
  "uptime_seconds": 86400.0,
  "status": "operational",
  "last_block": 2589000,
  "last_block_ts": 1765290000,
  "v36_active": true,
  "v36_percentage": 100.0,
  "v36signaling": 0,
  "v36native": 4320
})";

const char* const kDashLocalStats = R"({
  "peers": {"incoming": 4, "outgoing": 6},
  "miner_hash_rates": {"XpESxaUmonkq8RaLLp46Brx2K39ggQe226": 46000000000000.0},
  "local_hashps": 46000000000000.0,
  "template_source": "embedded",
  "node_role": "mining",
  "stratum_sessions": {"total": 25, "active": 24, "silent": 1},
  "shares": {"total": 4320, "orphan": 20, "dead": 23},
  "block_value": 1.77,
  "block_value_burn": 0.0,
  "node_fee_dash": 0.0004,
  "attempts_to_block": 511876000000000000,
  "version": "c2pool-dash"
})";

const char* const kDashStratumStats = R"({
  "pool": {
    "connections": 25, "connections_active": 24, "connections_silent": 1,
    "connections_hashing": 24, "connections_standby": 1, "connections_stalled": 0,
    "workers": 3, "unique_addresses": 3,
    "total_accepted": 104231, "total_rejected": 17, "total_stale": 212,
    "submission_rate": 1.25, "uptime": 86400.0,
    "hashrate": 45900000000000.0,
    "ip_connections": {"203.0.113.x": 25}, "ip_workers": {"203.0.113.x": 25}
  },
  "workers": {
    "XpESxaUmonkq8RaLLp46Brx2K39ggQe226.rig1": {
      "hash_rate": 23000000000000.0, "connections": 2,
      "connection_difficulties": [65536.0, 131072.0], "difficulty": 65536.0,
      "accepted": 52000, "rejected": 9, "stale": 100
    },
    "XpESxaUmonkq8RaLLp46Brx2K39ggQe226.rig2": {
      "hash_rate": 22900000000000.0, "connections": 1,
      "connection_difficulties": [98304.0], "difficulty": 98304.0,
      "accepted": 52231, "rejected": 8, "stale": 112
    }
  }
})";

const char* const kDashConnectedMiners =
    R"(["XpESxaUmonkq8RaLLp46Brx2K39ggQe226", "Xs2ScUkNQJpMcbfzFybp6LUGzzqyXyHy3s", "XuQ7bWrCXrRmoBSmfeoTmFh6s6zKNXHfMq"])";

// ── LTC ─────────────────────────────────────────────────────────────────

const char* const kLtcGlobalStats = R"({
  "pool_nonstale_hash_rate": 210000000000.0,
  "pool_hash_rate": 213000000000.0,
  "pool_stale_prop": 0.0141,
  "min_difficulty": 0.25,
  "network_block_difficulty": 34120000.5,
  "network_hashrate": 976000000000000.0,
  "shares_in_chain": 8640,
  "unique_miners": 12,
  "local_workers": 5,
  "status": "operational"
})";

const char* const kLtcLocalStats = R"({
  "peers": {"incoming": 2, "outgoing": 8},
  "local_hashps": 5100000000.0,
  "node_role": "mining",
  "shares": {"total": 8640, "orphan": 50, "dead": 72},
  "node_fee_ltc": 0.0012,
  "version": "c2pool"
})";

const char* const kLtcStratumStats = R"({
  "pool": {
    "connections": 5, "connections_active": 5, "connections_silent": 0,
    "workers": 2, "unique_addresses": 2,
    "total_accepted": 3150, "total_rejected": 4, "total_stale": 9,
    "submission_rate": 0.5, "uptime": 6326.0,
    "hashrate": 5100000000.0
  },
  "workers": {
    "ltc1qexampleaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
      "hash_rate": 5100000000.0, "connections": 5,
      "connection_difficulties": [1024.0, 1024.0, 1024.0, 1024.0, 1024.0],
      "difficulty": 1024.0
    }
  }
})";

const char* const kLtcConnectedMiners =
    R"(["ltc1qexampleaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "LexampleBBBBBBBBBBBBBBBBBBBBBBBBBB"])";

void testDash()
{
    std::printf("DASH fixtures\n");
    const GlobalStats gs = parseGlobalStats(doc(kDashGlobalStats).object());
    check(near(gs.poolHashrate, 46000000000000.0), "pool hashrate = pool_hash_rate");
    check(formatHashrate(gs.poolHashrate) == QStringLiteral("46.0 TH/s"),
          "pool hashrate prints 46.0 TH/s");
    check(near(gs.staleProp, 0.01), "stale = pool_stale_prop");
    check(near(gs.networkDifficulty, 119180000.25),
          "network difficulty = network_block_difficulty");
    check(localPeerCount(doc(kDashLocalStats).object()) == 10,
          "P2P connections = peers.incoming + peers.outgoing (4 + 6)");

    const StratumTotals st = parseStratumStats(doc(kDashStratumStats).object());
    check(st.accepted == 104231, "accepted = pool.total_accepted");
    check(st.rejected == 17, "rejected = pool.total_rejected");
    check(st.stale == 212, "stale = pool.total_stale");
    check(near(st.hashrate, 45900000000000.0), "stratum hashrate = pool.hashrate");
    check(formatHashrate(st.hashrate) == QStringLiteral("45.9 TH/s"),
          "stratum hashrate prints 45.9 TH/s");
    check(near(st.sharesPerMinute, 75.0), "shares/min = submission_rate x 60");
    check(st.connections == 25 && st.activeConnections == 24,
          "connections 25, active 24");
    check(near(st.minDifficulty, 65536.0) && near(st.maxDifficulty, 131072.0),
          "share difficulty range over connection_difficulties");
    check(formatDifficultyRange(st.minDifficulty, st.maxDifficulty)
              == QStringLiteral("65536 – 131072"),
          "share difficulty prints 65536 – 131072");
    check(connectedMinerCount(doc(kDashConnectedMiners)) == 3,
          "connected miners = /connected_miners array length");
}

void testLtc()
{
    std::printf("LTC fixtures\n");
    const GlobalStats gs = parseGlobalStats(doc(kLtcGlobalStats).object());
    check(near(gs.poolHashrate, 213000000000.0), "pool hashrate = pool_hash_rate");
    check(formatHashrate(gs.poolHashrate) == QStringLiteral("213 GH/s"),
          "pool hashrate prints 213 GH/s");
    check(near(gs.staleProp, 0.0141), "stale = pool_stale_prop");
    check(near(gs.networkDifficulty, 34120000.5),
          "network difficulty = network_block_difficulty");
    check(localPeerCount(doc(kLtcLocalStats).object()) == 10,
          "P2P connections = 2 + 8");

    const StratumTotals st = parseStratumStats(doc(kLtcStratumStats).object());
    check(st.accepted == 3150 && st.rejected == 4 && st.stale == 9,
          "accepted / rejected / stale from pool.*");
    check(formatHashrate(st.hashrate) == QStringLiteral("5.10 GH/s"),
          "stratum hashrate prints 5.10 GH/s");
    check(near(st.sharesPerMinute, 30.0), "shares/min = 0.5 x 60");
    check(formatDifficultyRange(st.minDifficulty, st.maxDifficulty) == QStringLiteral("1024"),
          "one share difficulty prints alone");
    check(connectedMinerCount(doc(kLtcConnectedMiners)) == 2, "connected miners = 2");
}

void testEdges()
{
    std::printf("edges\n");
    check(formatHashrate(0.0) == QStringLiteral("0 H/s"), "0 H/s");
    check(formatHashrate(999.0) == QStringLiteral("999 H/s"), "999 H/s");
    check(formatHashrate(1.5e18) == QStringLiteral("1.50 EH/s"), "1.50 EH/s");
    const StratumTotals empty = parseStratumStats(QJsonObject{});
    check(empty.accepted == 0 && empty.connections == 0 && empty.maxDifficulty == 0.0,
          "empty /stratum_stats reads zeros");
    check(formatDifficultyRange(0.0, 0.0) == QStringLiteral("-"), "no workers prints -");
    check(connectedMinerCount(doc(R"({"total_connected": 3})")) == 0,
          "an object is not a miner list");
}

void testCallSites()
{
    using namespace c2pool_qt::test;
    std::printf("call sites\n");
    const std::string dir = C2POOL_QT_SRC_DIR;
    const std::string ov = functionBody(stripComments(slurp(dir + "/PageOverview.cpp")),
                                        "void PageOverview::refresh(");
    const std::string mi = functionBody(stripComments(slurp(dir + "/PageMining.cpp")),
                                        "void PageMining::refresh(");
    check(!ov.empty() && !mi.empty(), "refresh bodies found");

    check(contains(ov, "parseGlobalStats(doc.object())"), "Overview: /global_stats via parseGlobalStats");
    check(contains(ov, "formatHashrate(gs.poolHashrate)"), "Overview: pool hashrate label");
    check(contains(ov, "gs.networkDifficulty"), "Overview: network difficulty label");
    check(contains(ov, "gs.staleProp"), "Overview: stale label");
    check(contains(ov, "localPeerCount(doc.object())"), "Overview: P2P connections via localPeerCount");
    for (const char* old : {"\"pool_hashrate\"", "\"pool_stale_ratio\"", "value(\"difficulty\")",
                            "value(\"connections\")"})
        check(!contains(ov, old), (std::string("Overview: no old key ") + old).c_str());

    check(contains(mi, "connectedMinerCount(doc)"), "Mining: /connected_miners via connectedMinerCount");
    check(contains(mi, "parseStratumStats(doc.object())"), "Mining: /stratum_stats via parseStratumStats");
    for (const char* field : {"st.accepted", "st.rejected", "st.hashrate", "st.sharesPerMinute",
                              "st.minDifficulty", "st.activeConnections"})
        check(contains(mi, field), (std::string("Mining: label from ") + field).c_str());
    for (const char* old : {"\"total_connected\"", "\"accepted_shares\"", "\"rejected_shares\"",
                            "\"shares_per_minute\"", "\"active_workers\""})
        check(!contains(mi, old), (std::string("Mining: no old key ") + old).c_str());
}

} // namespace

int main(int argc, char** argv)
{
    testDash();
    testLtc();
    testEdges();
    testCallSites();
    failures += apiClientFailures(argc, argv);
    std::printf("%s (%d failure(s))\n", failures == 0 ? "OK" : "FAILED", failures);
    return failures == 0 ? 0 : 1;
}
