// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ============================================================================
// A deferred pass for the latest event of a main loop (the tip caches of a
// work refresh, c2pool-ltc's tip-driven feeds).
//
//   - schedule(pass) queues `pass` as its own handler on the loop.
//   - A handler whose event is not the latest scheduled one runs nothing:
//     the pass reads the live tip, so the latest event's pass covers it.
//   - pass() returns false when its feeds were busy: it runs again
//     kRetryInterval later, for as long as its event is the latest.
//   - Once this object is destroyed, a queued handler or a waiting retry
//     runs nothing.
//
// One thread only: schedule() and the handlers run on the loop's thread.
// ============================================================================

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <utility>

#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>

namespace core {

class LatestEventPass
{
public:
    using pass_fn = std::function<bool()>;   // false = busy, run again
    static constexpr std::chrono::milliseconds kRetryInterval{100};

    explicit LatestEventPass(boost::asio::io_context& loop)
        : m_state(std::make_shared<State>(loop)) {}

    void schedule(pass_fn pass)
    {
        const std::uint64_t event = ++m_state->latest;
        boost::asio::post(m_state->loop,
            [weak = std::weak_ptr<State>(m_state), event, pass = std::move(pass)]() mutable {
                attempt(weak, event, std::move(pass));
            });
    }

private:
    struct State {
        explicit State(boost::asio::io_context& l) : loop(l), retry(l) {}
        boost::asio::io_context& loop;
        std::uint64_t latest = 0;            // the last scheduled event
        boost::asio::steady_timer retry;     // the one waiting retry
    };

    static void attempt(const std::weak_ptr<State>& weak, std::uint64_t event, pass_fn pass)
    {
        auto state = weak.lock();
        if (!state || event != state->latest)
            return;   // the owner is gone, or a later event's pass covers this one
        if (pass())
            return;
        // Re-arming cancels the wait of an earlier event; its handler then
        // finds itself superseded above, so the error code carries nothing.
        state->retry.expires_after(kRetryInterval);
        state->retry.async_wait(
            [weak, event, pass = std::move(pass)](const boost::system::error_code&) mutable {
                attempt(weak, event, std::move(pass));
            });
    }

    std::shared_ptr<State> m_state;
};

} // namespace core
