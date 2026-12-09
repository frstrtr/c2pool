// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ============================================================================
// c2pool-ltc's best-share fan-out (main_ltc's on_best_share_changed).
//
// In the call: the miners' work (template + notify_all, debounced by the web
// server, which queues its own tip caches for the event: PPLNS snapshot,
// window drop, SSE). Then, as their own handler on the main loop and queued
// behind those caches: the tip-driven dashboard feeds, and one more window
// drop, so a window body an HTTP read built from feeds older than the tip's
// PPLNS snapshot is not kept for the tip. The IO phase that calls this does
// not wait for the dashboard. Header-only, fenced to src/impl/ltc/.
// ============================================================================

#include <boost/asio/post.hpp>

namespace ltc {

template <typename WebServerT, typename ExecutionContext>
inline void best_share_refresh(WebServerT& web_server, ExecutionContext& main_loop)
{
    web_server.trigger_work_refresh_debounced();
    boost::asio::post(main_loop, [&web_server]() {
        if (auto* mi = web_server.get_mining_interface()) {
            mi->refresh_tip_sensitive_caches();
            mi->invalidate_window_cache();
        }
    });
}

} // namespace ltc
