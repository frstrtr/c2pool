// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// The threads that relay a block taken on an embedded node
// (MiningInterface::submitblock). Each runs two parts:
//   1. the P2P part: the block to the coin peers, first, as fast as it can go;
//   2. the rest (the RPC submit, if configured), for its accept/reject line.
// The submitting thread (stratum, HTTP) never waits for either.
//
// At shutdown, drain():
//   - starts no further relay (start() and run_here() return false);
//   - skips the rest of a relay whose P2P part ends after this point;
//   - waits up to `limit` for every P2P part, then, in what is left of `limit`,
//     for the rest parts already running;
//   - from its return, no relay thread runs a step given to Live::run (their
//     log lines), and every thread that ended is joined.
// A rest part still running at the limit is left to end on its own: it holds
// only its own copies and the shared state below. drain() returns false when
// a P2P part is still running at the limit (it calls the owner's callback).
// ---------------------------------------------------------------------------

#include <chrono>
#include <condition_variable>
#include <exception>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

namespace core {

class BlockRelays {
    enum class Phase { p2p, rest, done };
    struct Slot {
        std::thread thread;
        Phase phase = Phase::p2p;
        bool left = false;  // detached by a drain: ends on its own
    };
    struct State {
        std::mutex m;
        std::condition_variable cv;
        bool closing = false;  // drain began: no new relay, no rest part starts
        bool closed = false;   // drain returned: Live::run runs nothing
        int in_p2p = 0;        // P2P parts running, on a relay thread or the caller's
        std::list<Slot> slots;
    };

public:
    static constexpr std::chrono::milliseconds kDrainLimit{5000};

    /// Handed to a relay's rest part.
    class Live {
    public:
        explicit Live(std::shared_ptr<State> s) : m_s(std::move(s)) {}
        /// Runs `f` (a log line) unless the drain has returned; true if it ran.
        template <typename F>
        bool run(F&& f) const
        {
            std::lock_guard<std::mutex> lk(m_s->m);
            if (m_s->closed)
                return false;
            f();
            return true;
        }

    private:
        std::shared_ptr<State> m_s;
    };

    BlockRelays() = default;
    BlockRelays(const BlockRelays&) = delete;
    BlockRelays& operator=(const BlockRelays&) = delete;
    ~BlockRelays() { drain(kDrainLimit); }

    /// Runs `p2p`, then `rest`, on a thread of their own. False once a drain
    /// has begun (nothing runs). Throws what std::thread throws when no thread
    /// can be started; nothing runs then either.
    bool start(std::function<void()> p2p, std::function<void(const Live&)> rest)
    {
        std::vector<std::thread> ended;
        bool started = false;
        std::exception_ptr no_thread;
        {
            std::lock_guard<std::mutex> lk(m_s->m);
            take_ended(ended);
            if (!m_s->closing) {
                auto slot = m_s->slots.emplace(m_s->slots.end());
                ++m_s->in_p2p;
                try {
                    slot->thread = std::thread(body, m_s, &*slot, std::move(p2p), std::move(rest));
                    started = true;
                } catch (...) {
                    no_thread = std::current_exception();
                    --m_s->in_p2p;
                    m_s->slots.erase(slot);
                }
            }
        }
        if (no_thread)
            m_s->cv.notify_all();
        join_all(ended);
        if (no_thread)
            std::rethrow_exception(no_thread);
        return started;
    }

    /// Runs `p2p` on this thread, counted like a relay thread's P2P part.
    /// False once a drain has begun (it does not run).
    bool run_here(const std::function<void()>& p2p)
    {
        {
            std::lock_guard<std::mutex> lk(m_s->m);
            if (m_s->closing)
                return false;
            ++m_s->in_p2p;
        }
        try {
            p2p();
        } catch (...) {
        }
        {
            std::lock_guard<std::mutex> lk(m_s->m);
            --m_s->in_p2p;
        }
        m_s->cv.notify_all();
        return true;
    }

    /// See the header comment. Idempotent: a later call waits no more and
    /// joins the threads that ended since.
    bool drain(std::chrono::milliseconds limit)
    {
        const auto until = std::chrono::steady_clock::now() + limit;
        std::vector<std::thread> ended;
        bool p2p_done = false;
        {
            std::unique_lock<std::mutex> lk(m_s->m);
            if (!m_s->closed) {
                m_s->closing = true;
                m_s->cv.wait_until(lk, until, [this] { return m_s->in_p2p == 0; });
                m_s->cv.wait_until(lk, until, [this] {
                    for (const auto& s : m_s->slots)
                        if (s.phase != Phase::done && !s.left)
                            return false;
                    return true;
                });
                m_s->closed = true;
            }
            p2p_done = m_s->in_p2p == 0;
            take_ended(ended);
            for (auto& s : m_s->slots)
                if (s.thread.joinable()) {
                    s.thread.detach();
                    s.left = true;
                }
        }
        join_all(ended);
        return p2p_done;
    }

private:
    static void body(std::shared_ptr<State> s, Slot* slot, std::function<void()> p2p,
                     std::function<void(const Live&)> rest)
    {
        try {
            p2p();
        } catch (...) {
        }
        bool go_on = false;
        {
            std::lock_guard<std::mutex> lk(s->m);
            --s->in_p2p;
            go_on = rest && !s->closing;
            slot->phase = go_on ? Phase::rest : Phase::done;
        }
        s->cv.notify_all();
        if (!go_on)
            return;
        try {
            rest(Live{s});
        } catch (...) {
        }
        {
            std::lock_guard<std::mutex> lk(s->m);
            slot->phase = Phase::done;
        }
        s->cv.notify_all();
    }

    // Under the lock: the threads that ended, out of the list. A thread left
    // to end alone is dropped once it has.
    void take_ended(std::vector<std::thread>& out)
    {
        for (auto it = m_s->slots.begin(); it != m_s->slots.end();) {
            if (it->phase != Phase::done) {
                ++it;
                continue;
            }
            if (it->thread.joinable())
                out.push_back(std::move(it->thread));
            it = m_s->slots.erase(it);
        }
    }

    static void join_all(std::vector<std::thread>& ts)
    {
        for (auto& t : ts)
            if (t.joinable())
                t.join();
        ts.clear();
    }

    std::shared_ptr<State> m_s = std::make_shared<State>();
};

} // namespace core
