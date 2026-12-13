// SPDX-License-Identifier: AGPL-3.0-or-later
#include "PageMining.hpp"

#include "NodeStats.hpp"
#include "PageEmbedded.hpp"

#include <QFormLayout>
#include <QGroupBox>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSplitter>
#include <QVBoxLayout>

PageMining::PageMining(QList<QObject*> embedBridges, QWidget* parent)
    : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);

    // Two panes, one above the other — native stats on top, embedded PPLNS
    // miner-list view on bottom. User can drag the handle to resize
    // either half; default 40/60 favours the miner list.
    auto* splitter = new QSplitter(Qt::Vertical, this);
    layout->addWidget(splitter, 1);

    // ── Top: native aggregate stats ─────────────────────────────────
    auto* topWidget = new QWidget(splitter);
    auto* topLayout = new QVBoxLayout(topWidget);
    topLayout->setContentsMargins(8, 8, 8, 4);

    auto* statsGroup = new QGroupBox("Stratum Statistics", topWidget);
    auto* statsForm = new QFormLayout(statsGroup);
    connectedMinersValue_ = new QLabel("-");
    statsForm->addRow("Connected miners:", connectedMinersValue_);
    acceptedValue_ = new QLabel("-");
    statsForm->addRow("Accepted shares:", acceptedValue_);
    rejectedValue_ = new QLabel("-");
    statsForm->addRow("Rejected shares:", rejectedValue_);
    hashrateValue_ = new QLabel("-");
    statsForm->addRow("Pool hashrate:", hashrateValue_);
    sharesPerMinValue_ = new QLabel("-");
    statsForm->addRow("Shares/min:", sharesPerMinValue_);
    difficultyValue_ = new QLabel("-");
    statsForm->addRow("Share difficulty:", difficultyValue_);
    topLayout->addWidget(statsGroup);

    statusValue_ = new QLabel("Idle", topWidget);
    topLayout->addWidget(statusValue_);

    splitter->addWidget(topWidget);

    // ── Bottom: embedded PPLNS View — miner list, sort/filter,
    // drill-down, plugin slots. Same bundle as the standalone PPLNS
    // tab; the bridges are shared by MainWindow so both surfaces
    // see the same bridge state.
    if (!embedBridges.isEmpty()) {
        PageEmbedded::Config cfg;
        cfg.qrcUrl = QStringLiteral(
            "qrc:///sharechain-explorer/pplns-embed.html");
        cfg.bridges = embedBridges;
        cfg.bridgeObjectName = QStringLiteral("qtBridge");
#ifdef C2POOL_QT_DEV_BUNDLE
        cfg.devReloadEnabled = true;
#endif
        pplnsEmbed_ = new PageEmbedded(cfg, splitter);
        splitter->addWidget(pplnsEmbed_);
        splitter->setStretchFactor(0, 2);   // controls: 40 %
        splitter->setStretchFactor(1, 3);   // miner list: 60 %
    } else {
        splitter->setStretchFactor(0, 1);
    }
}

void PageMining::reloadEmbed()
{
    if (pplnsEmbed_ != nullptr) {
        pplnsEmbed_->reload();
    }
}

void PageMining::refresh(ApiClient* api)
{
    statusValue_->setText("Refreshing...");

    api->getJson("/connected_miners",
        [this](const QJsonDocument& doc) {
            if (!doc.isArray()) return;
            connectedMinersValue_->setText(
                QString::number(c2pool_qt::connectedMinerCount(doc)));
        },
        [](const QString&) { }
    );

    api->getJson("/stratum_stats",
        [this](const QJsonDocument& doc) {
            if (!doc.isObject()) {
                statusValue_->setText("Unexpected /stratum_stats payload");
                return;
            }

            const auto st = c2pool_qt::parseStratumStats(doc.object());
            acceptedValue_->setText(QString::number(st.accepted));
            rejectedValue_->setText(QString::number(st.rejected));
            hashrateValue_->setText(c2pool_qt::formatHashrate(st.hashrate));
            sharesPerMinValue_->setText(QString::number(st.sharesPerMinute, 'f', 2));
            difficultyValue_->setText(
                c2pool_qt::formatDifficultyRange(st.minDifficulty, st.maxDifficulty));
            statusValue_->setText(QString("%1 of %2 connection(s) active")
                .arg(st.activeConnections).arg(st.connections));
        },
        [this](const QString& error) {
            statusValue_->setText(error);
        }
    );
}
