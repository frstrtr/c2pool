// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "ApiClient.hpp"

#include <QLabel>
#include <QList>
#include <QObject>
#include <QWidget>

class PageEmbedded;

/// PageMining — hybrid split per §7 step 11 of
/// c2pool-qt-hybrid-architecture.md. Native top panel shows the
/// aggregate stats; the miner-list view is the embedded PPLNS View
/// bundle — delegated to PageEmbedded so the JS treemap / drill-down /
/// plugin surface work identically to the standalone PPLNS tab.
class PageMining : public QWidget
{
    Q_OBJECT
public:
    /** `embedBridges` must outlive PageMining — typically
     *  MainWindow owns them. The list is forwarded verbatim to
     *  PageEmbedded::Config::bridges for pplns-embed.html. When
     *  the list is empty the embedded panel is suppressed. */
    explicit PageMining(QList<QObject*> embedBridges,
                        QWidget* parent = nullptr);

    /** Pulls /stratum_stats + /connected_miners into the native
     *  stats panel. The embedded PPLNS view self-refreshes via
     *  PplnsBridge — no action needed here. */
    void refresh(ApiClient* api);

    /** Re-boot the embedded PPLNS View surface so it re-reads the
     *  active coin descriptor from CoinBridge on a profile/coin
     *  switch. No-op when no embed was wired. GUI-only. */
    void reloadEmbed();

private:
    QLabel* statusValue_;
    QLabel* connectedMinersValue_;
    QLabel* acceptedValue_;
    QLabel* rejectedValue_;
    QLabel* hashrateValue_;
    QLabel* sharesPerMinValue_;
    QLabel* difficultyValue_;

    /** Embedded pplns-embed.html host — null when no bridges were
     *  supplied (e.g. tests that don't wire the JS surface). */
    PageEmbedded* pplnsEmbed_{nullptr};
};