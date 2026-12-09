// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ============================================================================
// c2pool-ltc's best-share fan-out (main_ltc's on_best_share_changed).
//
// In the call: the miners' work (template + notify_all, debounced by the web
// server, which queues its own tip caches when it refreshes: PPLNS snapshot,
// window drop, SSE). Then, as their own handler on the main loop: the
// tip-driven dashboard feeds and one more window drop. The IO phase that
// calls this does not wait for the dashboard.
//
// Order against the web server's tip caches:
//   - a refresh on the debounce's leading edge queues its caches inside the
//     call, so the feeds run behind them: the window feed is built with the
//     tip's PPLNS snapshot in, and the drop removes a window body an HTTP
//     read built before it;
//   - a change coalesced into the 300 ms debounce window refreshes nothing in
//     the call: its feeds may run ahead of the trailing refresh's caches,
//     and the window feed then carries the PPLNS snapshots cached so far (the
//     dashboard reads pplns_current for a share without one).
//
// The pass (core/latest_event_pass.hpp): only the latest change's handler
// runs it. On a busy tip feed (a think() cycle holds the tracker lock, every
// feed would cache its empty busy answer) it runs nothing and runs again
// LatestEventPass::kRetryInterval later; busy after the feeds, it runs again
// and replaces them. Header-only, fenced to src/impl/ltc/.
// ============================================================================

#include <core/latest_event_pass.hpp>

namespace ltc {

template <typename WebServerT>
inline void best_share_refresh(WebServerT& web_server, core::LatestEventPass& feeds_pass)
{
    web_server.trigger_work_refresh_debounced();
    feeds_pass.schedule([&web_server]() {
        auto* mi = web_server.get_mining_interface();
        if (!mi)
            return true;
        if (mi->tip_feed_busy())
            return false;
        mi->refresh_tip_sensitive_caches();
        mi->invalidate_window_cache();
        return !mi->tip_feed_busy();
    });
}

} // namespace ltc
