// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Ends a node's shutdown that does not end by itself, and never cuts a store's
// close.
//
//   stopping   the workers are being stopped and joined. Past the stopping
//              limit the process exits with status 1; its stores are as their
//              last write left them.
//   closing    the stores are being flushed and closed. No limit here: an exit
//              in the middle of a close is what this class prevents. The
//              service manager's stop timeout is the bound, so it has to be
//              longer than the stopping limit and the close. One log line each
//              time another stopping limit has passed says that it goes on.
//   closed     only the exit-time teardown is left (destructors, statics).
//              Past the teardown limit the process exits with status 0.
//
// The caller derives the stopping limit from the bounds of its own steps.

#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>

#include <core/log.hpp>

namespace core {

class ShutdownWatch {
public:
    using Clock = std::chrono::steady_clock;
    using ExitFn = std::function<void(int)>;

    struct Limits {
        std::chrono::milliseconds stopping;
        std::chrono::milliseconds teardown;
    };

    /// `exit_fn` ends the process (std::_Exit); a test passes its own.
    explicit ShutdownWatch(ExitFn exit_fn = [](int status) { std::_Exit(status); })
        : m_state(std::make_shared<State>())
    {
        m_state->exit_fn = std::move(exit_fn);
    }

    /// The shutdown begins: the watch thread runs from here on. Only the first
    /// call counts. The thread is detached and holds the state itself: it may
    /// outlive this object.
    void start(Limits limits)
    {
        auto st = m_state;
        {
            std::lock_guard<std::mutex> lk(st->mu);
            if (st->phase != Phase::Idle)
                return;
            st->phase = Phase::Stopping;
            st->limits = limits;
            st->until = Clock::now() + limits.stopping;
        }
        std::thread([st]() { run(*st); }).detach();
    }

    /// Every worker that uses a store is joined; the flushes and closes begin.
    /// If the stopping limit has just passed, this call does not return: the
    /// exit is decided under the same lock, so no close begins after it.
    void stores_closing() { enter(Phase::Closing); }

    /// Every store is closed.
    void stores_closed() { enter(Phase::Closed); }

private:
    enum class Phase { Idle, Stopping, Closing, Closed };

    struct State {
        std::mutex mu;
        std::condition_variable cv;
        Phase phase = Phase::Idle;
        Limits limits{};
        Clock::time_point since{};   // the phase's start (Closing, Closed)
        Clock::time_point until{};   // the phase's limit (Stopping, Closed)
        ExitFn exit_fn;
    };

    void enter(Phase next)
    {
        {
            std::lock_guard<std::mutex> lk(m_state->mu);
            // Forward only, and nothing before start().
            if (m_state->phase == Phase::Idle || next <= m_state->phase)
                return;
            m_state->phase = next;
            m_state->since = Clock::now();
            if (next == Phase::Closed)
                m_state->until = Clock::now() + m_state->limits.teardown;
        }
        m_state->cv.notify_all();
    }

    static void run(State& st)
    {
        std::unique_lock<std::mutex> lk(st.mu);
        for (;;) {
            if (st.phase == Phase::Closing) {
                if (!st.cv.wait_for(lk, st.limits.stopping, [&st] { return st.phase != Phase::Closing; }))
                    LOG_WARNING << "Shutdown: the stores are still closing ("
                                << std::chrono::duration_cast<std::chrono::seconds>(Clock::now() - st.since).count()
                                << " s)";
                continue;
            }
            const auto phase = st.phase;
            if (st.cv.wait_until(lk, st.until, [&st, phase] { return st.phase != phase; }))
                continue;
            const bool closed = phase == Phase::Closed;
            const auto limit = closed ? st.limits.teardown : st.limits.stopping;
            LOG_ERROR << "Shutdown still running after "
                      << std::chrono::duration_cast<std::chrono::seconds>(limit).count() << " s ("
                      << (closed ? "stores closed; exit-time teardown blocked" : "stores not closed")
                      << "): exiting now";
            st.exit_fn(closed ? 0 : 1);   // under the lock: see stores_closing()
            return;
        }
    }

    std::shared_ptr<State> m_state;
};

} // namespace core
