// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// The work source's side of the share gate (core/share_gate.hpp); the node's
// side and what ties the two together: pool/share_gate_wiring.hpp.
// ---------------------------------------------------------------------------

#include <core/share_gate.hpp>
#include <core/uint256.hpp>

#include <functional>
#include <mutex>
#include <string>
#include <utility>

namespace pool {

/// A member of the work source. Any thread.
///   authorize_refusal(login)     -> reason() first, when not empty
///   get_current_work_template()  -> an empty object while held()
///   building a job on `prev`     -> no job (CoinbaseResult::held) while refuses_job_on(prev)
class JobGate
{
public:
    explicit JobGate(std::string log_tag) : hold_(std::move(log_tag)) {}

    /// The reason miners are refused; empty: serve.
    void set_hold(const std::string& reason) { hold_.set(reason); }
    /// Says whether a job on no share may be built now
    /// (core::share_gate::solve_makes_share(true, ...)). Unset: it may.
    void set_chain_start_fn(std::function<bool()> fn)
    {
        std::lock_guard<std::mutex> lk(mu_);
        chain_start_ = std::move(fn);
    }

    bool held() const noexcept { return hold_.held(); }
    std::string reason() const { return hold_.reason(); }

    bool refuses_job_on(const uint256& prev) const
    {
        if (!prev.IsNull())
            return false;
        std::function<bool()> may;
        {
            std::lock_guard<std::mutex> lk(mu_);
            may = chain_start_;
        }
        return may && !may();
    }
    /// The session's log line for such a job.
    static constexpr const char* kNoShareToBuildOn = "no best share to build on yet";

private:
    core::share_gate::WorkHold hold_;
    mutable std::mutex mu_;
    std::function<bool()> chain_start_;   // under mu_
};

} // namespace pool
