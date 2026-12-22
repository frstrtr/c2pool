// SPDX-License-Identifier: AGPL-3.0-or-later
// The node's side of the process that holds the MWEB state
// (../mweb_check/mweb_state_server.hpp): it starts the process, keeps one
// alive, and sends it one request at a time.
//
// Threads: submit() may be called from any thread; it only queues. One
// thread of the client's own starts, talks to, kills and reaps the process,
// and runs the callbacks. Nothing in the node waits for the process.
//
// What ends the process ends one request. After a limit of failed starts or
// deaths the state is switched off until the node restarts; nothing else in
// the node changes with it.
#pragma once

#include "../mweb_check/mweb_state_protocol.hpp"
#include "mweb_p2.hpp"
#include "mweb_process.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace ltc {
namespace coin {

// When to start the process again, and when to stop doing so. No clock of
// its own: every call gets the time.
class MwebStateLimits
{
public:
    using Clock = std::chrono::steady_clock;
    using Ms = std::chrono::milliseconds;

    struct Values {
        std::array<Ms, 3> backoff{{Ms(1000), Ms(2000), Ms(4000)}};
        uint32_t failed_starts_in_a_row = 3;
        uint32_t deaths_per_hour = 5;
        uint32_t deaths_per_day = 20;
        Ms locked_retry{2000};
        Ms locked_for{60000};
    };

    MwebStateLimits() = default;
    explicit MwebStateLimits(const Values& v) : m_v(v) {}

    // How a start ended before `ready`.
    enum class Failure : uint8_t {
        DiedOpening,   // by itself, while it opened the state
        Other,
    };

    void ready();
    void failed_start(Failure f, Clock::time_point t);
    // Another process holds the directory: no failed start until that has
    // lasted `locked_for`.
    void locked(Clock::time_point t);
    // Out of descriptors, processes or memory: waits, counts nothing.
    void no_resources(Clock::time_point t);
    // After `ready`: it died, timed out or sent something else.
    void died(Clock::time_point t);

    Clock::time_point next_start() const { return m_next_start; }
    // The next start leaves what is stored unopened (--fresh): once, after a
    // full row of starts that died while they opened it.
    bool fresh() const { return m_fresh_next; }
    // Empty, or why the state is switched off.
    const std::string& off() const { return m_off; }

private:
    void wait(uint32_t n, Clock::time_point t);

    Values m_v;
    Clock::time_point m_next_start{};
    uint32_t m_failed = 0;         // in a row
    uint32_t m_died_opening = 0;   // in a row
    uint32_t m_no_resources = 0;   // in a row
    bool m_fresh_next = false;
    bool m_fresh_used = false;
    std::optional<Clock::time_point> m_locked_since;
    std::deque<Clock::time_point> m_deaths;
    std::string m_off;
};

struct MwebStateClientStats {
    bool running = false;        // a process is up and ready
    std::string off;             // why the state is switched off
    int pid = -1;
    uint64_t starts = 0;         // that reached ready
    uint64_t failed_starts = 0;
    uint64_t locked = 0;
    uint64_t no_resources = 0;
    uint64_t deaths = 0;         // timeouts and wrong answers included
    uint64_t timeouts = 0;
    uint64_t bad_answers = 0;
    uint64_t moved_aside = 0;    // a stored state was wrong
    uint64_t requests = 0;       // that were sent
    uint64_t queue_full = 0;     // refused by submit()
    size_t queued = 0;
    std::string last_exit;
    std::string last_moved_aside;   // the reason
    mweb_check::state::Tip tip;
    mweb_check::state::Counters counters;
    mweb_check::Ready process;      // of the last start
    uint64_t request_us_max = 0;    // as the node saw it
};

// As deep as the node's own UTXO undo data.
constexpr uint32_t kMwebStateUndoDepth = 288;
// After a crash at most this many blocks are connected again.
constexpr uint32_t kMwebStateFlushBlocks = 60;

// The process's first message for a network. A network without a pinned
// height (regtest) has no state: the process refuses pin 0.
inline mweb_check::state::Open mweb_state_open(const p2::NetParams& net)
{
    mweb_check::state::Open m;
    m.pin = net.pin;
    m.pegout_feature_height = net.pegout_feature_height;
    m.extradata_feature_height = net.extradata_feature_height;
    m.undo_depth = kMwebStateUndoDepth;
    m.flush_blocks = kMwebStateFlushBlocks;
    m.has_grandfathered = net.has_grandfathered;
    m.grandfathered_block = net.grandfathered_block;
    if (net.has_frozen) m.frozen_ids.push_back(net.frozen_id);
    return m;
}

class MwebStateClient
{
public:
    using Hash = mweb_check::Hash32;
    using Ms = std::chrono::milliseconds;

    enum class End : uint8_t {
        Answered,   // `answer` is set
        Fault,      // the process died, timed out or sent something else: nothing about the block
        NoBytes,    // load() had no block; nothing was sent
        Off,        // the state is switched off
        Stopped,    // the node is stopping
    };
    struct Result {
        End end = End::Stopped;
        mweb_check::state::Answer answer;
    };
    struct Request {
        mweb_check::state::Request kind = mweb_check::state::Request::Tip;
        int32_t height = -1;
        Hash hash{};
        Hash prev_hash{};
        // Connect and SelfCheck: reads the block when its turn comes, on the
        // client's thread, so the queue holds no bodies.
        std::function<bool(std::vector<uint8_t>&)> load;
        // Called once for each accepted request, on the client's thread. It
        // may call submit(), not stop().
        std::function<void(const Result&)> done;
    };

    struct Config {
        std::string helper_path;
        std::string dir;                        // <datadir>/ltc-mweb-state
        mweb_check::state::Open open;
        uint64_t as_cap = uint64_t{1} << 30;    // the process's RLIMIT_AS
        Ms ready_deadline{60000};
        Ms tip_deadline{2000};
        Ms block_deadline{60000};               // Start, Connect, Disconnect, SelfCheck
        Ms flush_deadline{60000};
        Ms stop_deadline{3000};                 // for the last flush
        size_t max_queue = 64;
        size_t stderr_keep = 4096;
        MwebStateLimits::Values limits;
        // After each start, on the client's thread, before the next request:
        // the tip can be below the one the node saw last.
        std::function<void(const mweb_check::state::ReadyMessage&)> on_ready;
    };

    explicit MwebStateClient(Config cfg);
    ~MwebStateClient();
    MwebStateClient(const MwebStateClient&) = delete;
    MwebStateClient& operator=(const MwebStateClient&) = delete;

    // False: not queued, and `done` is never called (the queue is full, the
    // state is off, or the node is stopping).
    bool submit(Request r) noexcept;

    // Asks for the last flush and returns at once.
    void begin_stop() noexcept;
    // Waits for it, at most stop_deadline. Safe to call twice.
    void stop() noexcept;

    MwebStateClientStats snapshot() const;

private:
    enum class Io : uint8_t { Done, Eof, Timeout, Stopped };
    using Clock = MwebStateLimits::Clock;

    void io_main() noexcept;
    void step();
    void start_process();
    void run(Request& r);
    void idle();
    void last_flush() noexcept;

    Io wait_socket(short events, Clock::time_point deadline);
    Io send_all(const uint8_t* p, size_t n, Clock::time_point deadline);
    Io read_exact(uint8_t* p, size_t n, Clock::time_point deadline);
    Io read_text(std::string& s, size_t n, Clock::time_point deadline);
    void read_stderr() noexcept;
    void wait_event(Clock::time_point until);
    void drain_event() noexcept;
    void signal_event() noexcept;

    // Kills, unless it has ended by itself within `grace`; reaps and closes.
    void end_process(Ms grace) noexcept;
    void process_died(const std::string& why);
    void failed_start(const std::string& why);
    void after_limits(const std::string& line);
    void finish_queue(End end) noexcept;
    static void finish(Request& r, End end, mweb_check::state::Answer answer = {}) noexcept;
    Ms deadline_of(mweb_check::state::Request kind) const;

    Config m_cfg;
    std::atomic<bool> m_stopping{false};
    int m_event = -1;
    std::thread m_thread;
    std::mutex m_stop_mu;

    mutable std::mutex m_mu;   // the queue and the stats; never held across I/O
    std::deque<Request> m_queue;
    bool m_accepting = false;
    MwebStateClientStats m_stats;

    // The client's thread only.
    MwebStateLimits m_limits;
    MwebProcess m_proc;
    bool m_have_status = false;
    int m_status = 0;
    std::string m_stderr;
    uint64_t m_next_id = 1;
};

} // namespace coin
} // namespace ltc
