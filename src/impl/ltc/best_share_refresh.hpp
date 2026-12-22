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
// Order against the web server's tip caches: none is guaranteed.
//   - A refresh on the debounce's leading edge queues its caches inside the
//     call, ahead of the feeds handler. When both passes complete at their
//     first run, the window feed is built with the tip's PPLNS snapshot in,
//     and the drop removes a window body an HTTP read built before it.
//   - The two passes retry independently. When the web server's pass meets a
//     busy probe and this one does not, the feeds run first.
//   - A change coalesced into the 300 ms debounce window refreshes nothing in
//     the call: its feeds may run ahead of the trailing refresh's caches.
// In the last two cases the window feed carries the PPLNS snapshots cached
// so far (the dashboard reads pplns_current for a share without one).
//
// The pass (core/latest_event_pass.hpp): only the latest change's handler
// runs it. A busy tip feed means a think() cycle holds the tracker lock and
// every feed would cache its empty busy answer. Busy at the probe before the
// feeds: nothing runs. Busy at the probe after them: some feeds may hold a
// busy answer. In both cases the pass runs again
// LatestEventPass::kRetryInterval later. A cycle that takes and releases the
// lock between the two probes is not seen. Header-only, fenced to
// src/impl/ltc/.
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
