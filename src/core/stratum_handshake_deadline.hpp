// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The authorize deadline of one stratum session
// (StratumConfig::handshake_timeout_sec): the time point it falls at, whether
// one is pending, and the generation of the timer wait that carries it. A
// wait armed before a disarm or a re-arm carries an older generation and
// does nothing when it expires.
#ifndef C2POOL_CORE_STRATUM_HANDSHAKE_DEADLINE_HPP
#define C2POOL_CORE_STRATUM_HANDSHAKE_DEADLINE_HPP

#include <chrono>
#include <cstdint>

namespace core::stratum {

// Not thread-safe: the session uses it on its io thread.
class HandshakeDeadline {
public:
    using clock = std::chrono::steady_clock;

    // A deadline at `at` is pending; returns the generation its timer wait
    // carries.
    uint64_t arm(clock::time_point at)
    {
        at_ = at;
        armed_ = true;
        return ++generation_;
    }

    // No deadline is pending; a wait armed before does nothing.
    void disarm()
    {
        armed_ = false;
        ++generation_;
    }

    bool armed() const { return armed_; }
    clock::time_point at() const { return at_; }

    // The timer wait of `generation` expired. true: it carries the pending
    // deadline, which is now over. false: a wait armed before a disarm or a
    // re-arm (nothing changes).
    bool expire(uint64_t generation)
    {
        if (!armed_ || generation != generation_)
            return false;
        armed_ = false;
        return true;
    }

    // A deadline is pending and falls at or before `now`.
    bool passed(clock::time_point now) const { return armed_ && now >= at_; }

private:
    clock::time_point at_{};
    uint64_t generation_ = 0;
    bool armed_ = false;
};

} // namespace core::stratum

#endif // C2POOL_CORE_STRATUM_HANDSHAKE_DEADLINE_HPP
