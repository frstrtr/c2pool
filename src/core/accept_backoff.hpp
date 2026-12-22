// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Pacing for a listener's accept loop after a failed accept.
//
// An accept that fails for want of a resource (EMFILE when the process is out
// of file descriptors, ENFILE, ENOBUFS, ENOMEM) fails again at once when it is
// retried at once: the loop spins and floods the log (contabo 2026-11-30: ~1M
// "HTTP accept error: Too many open files" lines an hour). After a failure the
// next accept waits 100 ms, doubling up to 1 s; an accepted connection resets
// the wait. A failure is reported at most once a minute, with the number of
// failures not reported since the last report.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>

namespace core
{

class AcceptBackoff
{
public:
    using clock = std::chrono::steady_clock;
    static constexpr std::chrono::milliseconds kFirstDelay{100};
    static constexpr std::chrono::milliseconds kMaxDelay{1000};
    static constexpr std::chrono::seconds kReportEvery{60};

    struct Failure
    {
        std::chrono::milliseconds delay;   // wait this long before the next accept
        bool report;                       // log this failure now
        uint64_t unreported;               // failures not logged since the last report
    };

    // Returns the failures since the previous accepted connection (0 when
    // the last accept succeeded): the caller reports the recovery once. The
    // next failure after a recovery is reported at once.
    uint64_t on_accepted()
    {
        m_delay = std::chrono::milliseconds{0};
        m_accepted.fetch_add(1, std::memory_order_relaxed);
        const uint64_t streak = m_streak;
        if (streak) {
            m_streak = 0;
            m_unreported = 0;
            m_reported = false;
        }
        return streak;
    }

    Failure on_failed(clock::time_point now)
    {
        m_failures.fetch_add(1, std::memory_order_relaxed);
        ++m_streak;
        m_delay = m_delay.count() == 0 ? kFirstDelay : std::min(m_delay * 2, kMaxDelay);
        Failure f{m_delay, false, 0};
        if (!m_reported || now - m_last_report >= kReportEvery) {
            f.report = true;
            f.unreported = m_unreported;
            m_unreported = 0;
            m_last_report = now;
            m_reported = true;
        } else {
            ++m_unreported;
        }
        return f;
    }

    // The loop's thread only.
    std::chrono::milliseconds delay() const { return m_delay; }
    // Any thread (diagnostics, tests): accepts that failed / succeeded so far.
    uint64_t failures() const { return m_failures.load(std::memory_order_relaxed); }
    uint64_t accepted() const { return m_accepted.load(std::memory_order_relaxed); }

private:
    std::chrono::milliseconds m_delay{0};
    bool m_reported{false};
    clock::time_point m_last_report{};
    uint64_t m_unreported{0};
    uint64_t m_streak{0};
    std::atomic<uint64_t> m_failures{0};
    std::atomic<uint64_t> m_accepted{0};
};

} // namespace core
