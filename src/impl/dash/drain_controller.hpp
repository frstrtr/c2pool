// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ============================================================================
// drain_controller.hpp: DASH staged ramp-down on exit (#866 action 2, coin side).
//
// Why: issue #866. p2pool-dash clips every share timestamp to prev+1..prev+39
// (data.py:239-242), and the retarget divides by those embedded stamps. When a
// large miner leaves abruptly, the floor stays far above what the remaining
// pool can sustain, and real cadence goes past 39 s/share. That is the
// saturation that built the 6.8 h share-clock lag seen on 2026-07-26. An exit
// spread over one TARGET_LOOKBEHIND window lets the retarget follow it down.
//
// What: an opt-in controller that sheds this node's stratum miners in N equal
// steps instead of all at once:
//   begin()   refuse new connections (core set_accepting(false)), so dropped
//             rigs cannot reconnect here, and snapshot the live session count
//             (connected sessions only; closed ones waiting for core's lazy
//             prune are not counted).
//   step k    drop down to floor(initial * (N - k) / N) live sessions.
//   step N    0 live sessions. Accept stays off, and the node keeps running as
//             a share/block relay. The controller never exits the process and
//             never calls StratumServer::stop().
// The defaults are 4 steps of 25 share periods. 4 x 25 = 100 shares = one
// TARGET_LOOKBEHIND window.
//
// Steps are equal in SESSIONS, not in hashrate. Core closes unauthorized
// sessions first, then the lowest hashrate first, so one large rig among small
// ones goes in the step where the session count reaches it, as a whole. With
// fewer sessions than steps some steps close nothing; a node with one rig
// drops it at step 1 (floor(1 * (N-1) / N) = 0). Hashrate-weighted targets
// are a separate follow-up.
//
// There is no abort. Once begin() runs, new miner connections (and HTTP on the
// stratum port) stay refused until the node restarts. A step that throws is
// logged and counted as done, so the drain still ends after N steps. begin()
// is all-or-nothing: if a server call throws there, accept is switched back
// on, nothing is scheduled, and a later SIGUSR1 tries again.
//
// TRIGGER: DrainSignalTrigger (below). Armed, SIGUSR1 is ignored (SIG_IGN)
// from startup and becomes the trigger on the first run-loop turn after the
// scheduler is attached. A SIGUSR1 sent before that is dropped, not queued,
// so it can never start a drain at run-loop start with no miners connected.
//
// Policy lives HERE. The core hooks (src/core/stratum_server.hpp,
// set_accepting / drop_sessions / get_refused_draining, merged in #1870) have
// no policy. Core picks WHICH sessions to close (unauthorized first, then the
// lowest hashrate). This file decides only WHEN and HOW MANY.
//
// THREADING: begin() and step() must run on the stratum io thread. That is
// the one ioc.run() thread in main_dash; drop_sessions() requires it. Both
// check the injected on_io_thread() predicate. Off-thread calls are refused,
// logged and counted (off_thread_rejects). This check is a hard runtime check,
// not an assert(), so it stays on in Release builds. status() is safe from
// any thread: every field it reads is atomic.
//
// METRICS: core counts the connections refused while draining
// (get_refused_draining, cumulative since process start) but never logs them.
// Each step logs the refusals since the previous step and since begin(), and
// status() exposes the totals for the dashboard.
//
// Consensus-neutral: no share bytes, no timestamp stamping, no retarget code,
// and no won-block submit path. Only stratum admission and session count.
// ============================================================================

#include <core/log.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/signal_set.hpp>
#include <boost/asio/steady_timer.hpp>

#include <atomic>
#include <cctype>
#include <csignal>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>

namespace dash::drain {

struct DrainConfig {
    uint32_t steps              = 4;    // equal ramp-down steps
    uint32_t step_share_periods = 25;   // step length, in share periods
};

// Flag bounds. A zero step count or step length would turn the drain back into
// the abrupt exit it exists to avoid, so main rejects both. The upper bounds
// only catch typos (1000 x 1000 x 20 s is about 230 days).
inline constexpr uint32_t kMaxSteps             = 1000;
inline constexpr uint32_t kMaxStepSharePeriods  = 1000;

/// Empty when cfg is usable, otherwise a one-line reason.
inline std::string validate(const DrainConfig& cfg)
{
    if (cfg.steps == 0 || cfg.steps > kMaxSteps)
        return "drain steps must be in 1.." + std::to_string(kMaxSteps);
    if (cfg.step_share_periods == 0 || cfg.step_share_periods > kMaxStepSharePeriods)
        return "drain step length must be in 1.." +
               std::to_string(kMaxStepSharePeriods) + " share periods";
    return {};
}

// -- Arming: the --drain-* flags and the settings-file keys ------------------
// Unarmed is the default. Pure functions so the KAT pins them; main_dash only
// prints the message and exits.

/// What the flags and the settings file fill. armed=false installs nothing.
struct DrainSettings {
    DrainConfig cfg;
    bool armed = false;
};

/// A drain count: decimal digits only (no sign, no space), fits uint32_t.
/// validate() applies the 1..1000 bounds afterwards.
inline bool parse_drain_count(const std::string& s, uint32_t& out)
{
    if (s.empty() || s.size() > 10) return false;
    uint64_t v = 0;
    for (const char c : s) {
        if (c < '0' || c > '9') return false;
        v = v * 10 + static_cast<uint64_t>(c - '0');
    }
    if (v > 0xFFFFFFFFull) return false;
    out = static_cast<uint32_t>(v);
    return true;
}

enum class DrainArg : int { NotDrain = 0, Consumed = 1, Bad = 2 };

/// One argv entry. --drain-on-sigusr1 arms the drain. --drain-steps N and
/// --drain-step-share-periods N set that value and arm it. Consumed moves i
/// past a value. Bad leaves `d` unchanged and a one-line reason in err.
inline DrainArg parse_drain_arg(DrainSettings& d, int argc, const char* const* argv,
                                int& i, std::string& err)
{
    const std::string flag = argv[i];
    if (flag == "--drain-on-sigusr1") {
        d.armed = true;
        return DrainArg::Consumed;
    }
    const bool steps   = flag == "--drain-steps";
    const bool periods = flag == "--drain-step-share-periods";
    if (!steps && !periods) return DrainArg::NotDrain;
    if (i + 1 >= argc) {
        err = flag + " requires a value";
        return DrainArg::Bad;
    }
    const std::string s = argv[++i];
    uint32_t v = 0;
    if (!parse_drain_count(s, v)) {
        err = flag + " expects a positive integer, got '" + s + "'";
        return DrainArg::Bad;
    }
    DrainConfig next = d.cfg;
    (steps ? next.steps : next.step_share_periods) = v;
    if (const std::string why = validate(next); !why.empty()) {
        err = flag + " " + s + ": " + why;
        return DrainArg::Bad;
    }
    d.cfg = next;
    d.armed = true;
    return DrainArg::Consumed;
}

/// The settings-file keys stratum.drain_on_sigusr1 / drain_steps /
/// drain_step_share_periods, each nullopt unless the FILE set it (a key given
/// on the command line never reaches here: the CLI wins). Same rules as the
/// flags: true arms, a value key sets its value and arms, validate() bounds.
/// drain_on_sigusr1 = false next to a value key is refused, not guessed, and
/// false never disarms a drain the command line armed. Empty on success;
/// otherwise a reason naming the key, and `d` is unchanged.
inline std::string apply_drain_file(DrainSettings& d,
                                    const std::optional<std::string>& on,
                                    const std::optional<std::string>& steps,
                                    const std::optional<std::string>& periods)
{
    DrainSettings next = d;
    bool on_false = false;
    if (on) {
        std::string t = *on;
        for (char& c : t) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (t == "true")       next.armed = true;
        else if (t == "false") on_false = true;
        else return "stratum.drain_on_sigusr1 must be true or false, got '" + *on + "'";
    }
    if (on_false && (steps || periods))
        return "stratum.drain_on_sigusr1 = false contradicts stratum.drain_steps /"
               " stratum.drain_step_share_periods (either value arms the drain)";
    struct Key { const char* name; const std::optional<std::string>* val; uint32_t* dst; };
    const Key keys[] = {
        {"stratum.drain_steps",              &steps,   &next.cfg.steps},
        {"stratum.drain_step_share_periods", &periods, &next.cfg.step_share_periods},
    };
    for (const Key& k : keys) {
        if (!*k.val) continue;
        if (!parse_drain_count(**k.val, *k.dst))
            return std::string(k.name) + " expects a positive integer, got '" + **k.val + "'";
        next.armed = true;
    }
    if (const std::string why = validate(next.cfg); !why.empty())
        return "stratum drain settings: " + why;
    d = next;
    return {};
}

/// Live-session target after step k of `steps`, from `initial` sessions at
/// begin(). floor(initial * (steps - k) / steps). k == 0 gives initial, and
/// k >= steps gives 0. steps == 0 is treated as 1.
inline size_t target_after_step(size_t initial, uint32_t steps, uint32_t k)
{
    if (steps == 0) steps = 1;
    if (k >= steps) return 0;
    return static_cast<size_t>(
        (static_cast<uint64_t>(initial) * (steps - k)) / steps);
}

/// Wall-clock length of one step.
inline std::chrono::seconds step_period(const DrainConfig& cfg,
                                        uint32_t share_period_s)
{
    return std::chrono::seconds(
        static_cast<int64_t>(cfg.step_share_periods) * share_period_s);
}

enum class DrainState : uint8_t { Idle = 0, Draining = 1, Done = 2 };

inline const char* to_string(DrainState s)
{
    switch (s) {
    case DrainState::Idle:     return "idle";
    case DrainState::Draining: return "draining";
    case DrainState::Done:     return "done";
    }
    return "unknown";
}

struct DrainStatus {
    DrainState state{DrainState::Idle};
    uint32_t   step{0};                  // steps completed
    uint32_t   steps{0};
    uint64_t   initial_sessions{0};
    uint64_t   target_sessions{0};       // target after the last step
    uint64_t   dropped_total{0};
    uint64_t   refused_while_draining{0};  // new connections refused since begin()
    uint64_t   off_thread_rejects{0};
    uint64_t   step_errors{0};           // steps whose server calls threw
    uint64_t   begin_errors{0};          // begin() calls whose server calls threw
};

/// Server must provide the core::StratumServer drain surface:
///   void     set_accepting(bool)
///   size_t   get_live_session_count() const   (connected sessions only)
///   size_t   drop_sessions(size_t)
///   uint64_t get_refused_draining() const
/// The KAT plugs in a fake. main_dash plugs in core::StratumServer.
template <class Server>
class RampDownController {
public:
    using IoThreadCheck = std::function<bool()>;

    RampDownController(Server& server, DrainConfig cfg, IoThreadCheck on_io_thread)
        : server_(server), cfg_(cfg), on_io_thread_(std::move(on_io_thread))
    {
        if (cfg_.steps == 0) cfg_.steps = 1;
    }

    /// Start the drain: refuse new connections and snapshot the live count.
    /// Returns false if a drain already started, the call is off-thread, or a
    /// server call threw. On a throw accept is switched back on and the state
    /// stays Idle, so nothing is left half-started and begin() can run again.
    bool begin()
    {
        if (!guard("begin")) return false;
        if (state_.load() != DrainState::Idle) {
            LOG_WARNING << "[DRAIN] begin ignored: already "
                        << to_string(state_.load());
            return false;
        }
        uint64_t initial = 0;
        uint64_t refused_base = 0;
        try {
            server_.set_accepting(false);
            refused_base = server_.get_refused_draining();
            initial = server_.get_live_session_count();
        } catch (const std::exception& e) {
            return begin_failed(e.what());
        } catch (...) {
            return begin_failed("unknown exception");
        }
        refused_base_ = refused_base;
        refused_last_ = refused_base_;
        initial_.store(initial);
        target_.store(initial);
        step_.store(0);
        state_.store(DrainState::Draining);
        LOG_INFO << "[DRAIN] begin: refusing new stratum connections; "
                 << initial << " live session(s) shed over " << cfg_.steps
                 << " step(s) of " << cfg_.step_share_periods
                 << " share period(s)";
        return true;
    }

    /// Run the next step. Returns the number of sessions closed. Does nothing
    /// (returns 0) when not draining or when called off the io thread.
    size_t step()
    {
        if (!guard("step")) return 0;
        if (state_.load() != DrainState::Draining) return 0;

        const uint32_t k = step_.load() + 1;
        const uint64_t target = target_after_step(initial_.load(), cfg_.steps, k);
        // Accept is off from begin(), so the live count can only fall:
        // initial minus what this drain closed is a hard ceiling. The count is
        // of connected sessions, so it is exact; the ceiling is a second guard
        // that keeps a middle step from closing more than its share.
        const uint64_t initial = initial_.load();
        const uint64_t dropped = dropped_total_.load();
        const uint64_t ceiling = initial > dropped ? initial - dropped : 0;
        uint64_t live = 0;
        size_t closed = 0;
        uint64_t refused_step = 0;
        // A throwing server call must not stall the drain: the step is logged
        // and still counts, so the drain ends after N steps and the next step
        // closes what this one did not.
        try {
            const uint64_t reported = server_.get_live_session_count();
            live = reported < ceiling ? reported : ceiling;
            if (live > target)
                closed = server_.drop_sessions(static_cast<size_t>(live - target));
            const uint64_t refused_now = server_.get_refused_draining();
            refused_step = refused_now - refused_last_;
            refused_last_ = refused_now;
            refused_total_.store(refused_now - refused_base_);
        } catch (const std::exception& e) {
            step_errors_.fetch_add(1);
            LOG_ERROR << "[DRAIN] step " << k << "/" << cfg_.steps
                      << " failed: " << e.what() << "; counted as done";
        } catch (...) {
            step_errors_.fetch_add(1);
            LOG_ERROR << "[DRAIN] step " << k << "/" << cfg_.steps
                      << " failed (unknown exception); counted as done";
        }

        dropped_total_.fetch_add(closed);
        target_.store(target);
        step_.store(k);
        if (k >= cfg_.steps) state_.store(DrainState::Done);

        LOG_INFO << "[DRAIN] step " << k << "/" << cfg_.steps << ": target "
                 << target << ", closed " << closed << " of " << live
                 << " live; refused while draining +" << refused_step
                 << " (total " << refused_total_.load() << ")";
        if (k >= cfg_.steps)
            LOG_INFO << "[DRAIN] done: new connections stay refused; node keeps"
                     << " relaying shares and blocks";
        return closed;
    }

    bool done() const { return state_.load() == DrainState::Done; }
    DrainState state() const { return state_.load(); }
    const DrainConfig& config() const { return cfg_; }

    DrainStatus status() const
    {
        DrainStatus s;
        s.state                  = state_.load();
        s.step                   = step_.load();
        s.steps                  = cfg_.steps;
        s.initial_sessions       = initial_.load();
        s.target_sessions        = target_.load();
        s.dropped_total          = dropped_total_.load();
        s.refused_while_draining = refused_total_.load();
        s.off_thread_rejects     = off_thread_rejects_.load();
        s.step_errors            = step_errors_.load();
        s.begin_errors           = begin_errors_.load();
        return s;
    }

private:
    bool begin_failed(const char* why)
    {
        begin_errors_.fetch_add(1);
        LOG_ERROR << "[DRAIN] begin failed: " << why
                  << "; drain not started, accept restored";
        try {
            server_.set_accepting(true);
        } catch (...) {
            LOG_ERROR << "[DRAIN] begin: restoring accept failed too";
        }
        return false;
    }

    bool guard(const char* what)
    {
        if (on_io_thread_ && on_io_thread_()) return true;
        off_thread_rejects_.fetch_add(1);
        LOG_ERROR << "[DRAIN] " << what
                  << " refused: not on the stratum io thread (drop_sessions"
                  << " requires it)";
        return false;
    }

    Server&       server_;
    DrainConfig   cfg_;
    IoThreadCheck on_io_thread_;

    std::atomic<DrainState> state_{DrainState::Idle};
    std::atomic<uint32_t>   step_{0};
    std::atomic<uint64_t>   initial_{0};
    std::atomic<uint64_t>   target_{0};
    std::atomic<uint64_t>   dropped_total_{0};
    std::atomic<uint64_t>   refused_total_{0};
    std::atomic<uint64_t>   off_thread_rejects_{0};
    std::atomic<uint64_t>   step_errors_{0};
    std::atomic<uint64_t>   begin_errors_{0};
    // io-thread only (written in begin()/step(), both guarded).
    uint64_t refused_base_{0};
    uint64_t refused_last_{0};
};

/// Runs a RampDownController on an io_context timer: begin() at start(), then
/// one step() per period until done. The timer handler runs on the io thread,
/// so the controller's guard passes. ioc.stop() (plain SIGTERM) drops the
/// pending wait without running it, so a drain never delays shutdown. There
/// is no cancel: a started drain runs to the end (see the file header).
template <class Server>
class RampDownScheduler {
public:
    RampDownScheduler(boost::asio::io_context& ioc,
                      RampDownController<Server>& ctl,
                      std::chrono::milliseconds period)
        : timer_(ioc), ctl_(ctl), period_(period) {}

    /// Begin the drain and arm the first step. False if begin() refused.
    bool start()
    {
        if (!ctl_.begin()) return false;
        arm();
        return true;
    }

    /// True once start() has begun the drain.
    bool started() const { return ctl_.state() != DrainState::Idle; }

private:
    void arm()
    {
        timer_.expires_after(period_);
        timer_.async_wait([this](const boost::system::error_code& ec) {
            if (ec) return;
            // step() handles server errors itself; this catch is the last
            // guard, so an escaping exception never skips the re-arm.
            try {
                ctl_.step();
            } catch (...) {
                LOG_ERROR << "[DRAIN] step raised; the next step stays scheduled";
            }
            if (!ctl_.done()) arm();
        });
    }

    boost::asio::steady_timer   timer_;
    RampDownController<Server>& ctl_;
    std::chrono::milliseconds   period_;
};

#if defined(SIGUSR1)
/// The SIGUSR1 trigger for an armed drain. Unarmed, it does nothing and
/// SIGUSR1 keeps its default action.
///
/// Armed:
///   constructor  SIGUSR1 -> SIG_IGN. A signal sent while the node starts is
///                dropped by the kernel: it neither terminates the node nor
///                waits in a queue for the run loop.
///   attach()     posts the signal_set creation to ioc, so the trigger goes
///                live on the first run-loop turn. A SIGUSR1 sent before that
///                is still dropped. Without attach() (no stratum acceptor)
///                SIGUSR1 stays ignored.
///   live         the first SIGUSR1 starts the drain; later ones are logged
///                and ignored. If start() refuses (begin() failed), a later
///                SIGUSR1 tries again.
///   destructor   leaves SIGUSR1 ignored (boost restores SIG_DFL when its set
///                goes away), so a late SIGUSR1 during shutdown is harmless.
/// The handler runs on ioc, the thread the controller requires.
/// Sched provides bool started() const and bool start().
template <class Sched>
class DrainSignalTrigger {
public:
    DrainSignalTrigger(boost::asio::io_context& ioc, bool armed)
        : ioc_(ioc), armed_(armed)
    {
        if (armed_) std::signal(SIGUSR1, SIG_IGN);
    }

    ~DrainSignalTrigger()
    {
        if (!armed_) return;
        set_.reset();
        std::signal(SIGUSR1, SIG_IGN);
    }

    DrainSignalTrigger(const DrainSignalTrigger&) = delete;
    DrainSignalTrigger& operator=(const DrainSignalTrigger&) = delete;

    /// Hand over the scheduler. The trigger goes live on the next run-loop
    /// turn. Only the first call counts; a no-op when unarmed.
    void attach(Sched* sched)
    {
        if (!armed_ || !sched || sched_) return;
        sched_ = sched;
        boost::asio::post(ioc_, [this]() { go_live(); });
    }

    bool     live() const    { return set_ != nullptr; }
    uint64_t ignored() const { return ignored_; }   // signals after the start

private:
    void go_live()
    {
        set_ = std::make_unique<boost::asio::signal_set>(ioc_, SIGUSR1);
        LOG_INFO << "[DRAIN] SIGUSR1 trigger live: kill -USR1 <pid> starts the drain";
        wait();
    }

    void wait()
    {
        set_->async_wait([this](const boost::system::error_code& ec, int) {
            if (ec) return;   // cancelled at shutdown
            on_signal();
            wait();
        });
    }

    void on_signal()
    {
        if (sched_->started()) {
            ++ignored_;
            LOG_INFO << "[DRAIN] SIGUSR1 ignored: the drain already started";
            return;
        }
        LOG_INFO << "[DRAIN] SIGUSR1: starting the staged stratum drain";
        bool ok = false;
        try {
            ok = sched_->start();
        } catch (...) {
            ok = false;
        }
        if (!ok)
            LOG_WARNING << "[DRAIN] SIGUSR1: the drain did not start; a later"
                        << " SIGUSR1 tries again";
    }

    boost::asio::io_context&                 ioc_;
    const bool                               armed_;
    Sched*                                   sched_{nullptr};
    std::unique_ptr<boost::asio::signal_set> set_;
    uint64_t                                 ignored_{0};
};
#endif // SIGUSR1

} // namespace dash::drain
