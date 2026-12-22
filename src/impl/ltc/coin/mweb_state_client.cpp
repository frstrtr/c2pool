// SPDX-License-Identifier: AGPL-3.0-or-later
#include "mweb_state_client.hpp"

#include <core/log.hpp>

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstring>
#include <system_error>
#include <utility>

#if defined(__linux__) && defined(LTC_MWEB_HAVE_ADDCLOSEFROM)
#define LTC_MWEB_STATE_SPAWN 1
#include <csignal>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace ltc {
namespace coin {

namespace mc = ltc::mweb_check;
namespace ms = ltc::mweb_check::state;

// ─── When to start again ────────────────────────────────────────────────────

void MwebStateLimits::wait(uint32_t n, Clock::time_point t)
{
    const size_t i = std::min<size_t>(std::max<uint32_t>(n, 1), m_v.backoff.size()) - 1;
    m_next_start = t + m_v.backoff[i];
}

void MwebStateLimits::ready()
{
    m_failed = 0;
    m_died_opening = 0;
    m_no_resources = 0;
    m_fresh_next = false;
    m_locked_since.reset();
}

void MwebStateLimits::failed_start(Failure f, Clock::time_point t)
{
    m_locked_since.reset();
    ++m_failed;
    m_died_opening = f == Failure::DiedOpening ? m_died_opening + 1 : 0;
    wait(m_failed, t);
    if (m_failed < m_v.failed_starts_in_a_row) return;
    if (!m_fresh_used && m_died_opening >= m_failed) {
        m_fresh_used = true;
        m_fresh_next = true;
        m_failed = 0;
        m_died_opening = 0;
        return;
    }
    m_off = std::to_string(m_failed) + " failed starts in a row";
}

void MwebStateLimits::locked(Clock::time_point t)
{
    if (!m_locked_since) m_locked_since = t;
    if (t - *m_locked_since >= m_v.locked_for) {
        failed_start(Failure::Other, t);
        return;
    }
    m_next_start = t + m_v.locked_retry;
}

void MwebStateLimits::no_resources(Clock::time_point t) { wait(++m_no_resources, t); }

void MwebStateLimits::died(Clock::time_point t)
{
    using std::chrono::hours;
    m_deaths.push_back(t);
    while (t - m_deaths.front() >= hours(24)) m_deaths.pop_front();
    const auto last_hour = std::count_if(m_deaths.begin(), m_deaths.end(),
                                         [&](Clock::time_point d) { return t - d < hours(1); });
    if (static_cast<uint32_t>(last_hour) >= m_v.deaths_per_hour) {
        m_off = std::to_string(last_hour) + " deaths or timeouts within an hour";
    } else if (m_deaths.size() >= m_v.deaths_per_day) {
        m_off = std::to_string(m_deaths.size()) + " deaths or timeouts within a day";
    }
    wait(1, t);
}

// ─── The queue ──────────────────────────────────────────────────────────────

MwebStateClient::~MwebStateClient()
{
    stop();
#if defined(LTC_MWEB_STATE_SPAWN)
    if (m_event >= 0) ::close(m_event);
#endif
}

bool MwebStateClient::submit(Request r) noexcept
{
    try {
        {
            std::lock_guard<std::mutex> lk(m_mu);
            if (!m_accepting || m_stopping.load()) return false;
            if (m_queue.size() >= m_cfg.max_queue) {
                ++m_stats.queue_full;
                return false;
            }
            m_queue.push_back(std::move(r));
            m_stats.queued = m_queue.size();
        }
        signal_event();
        return true;
    } catch (...) {
        return false;
    }
}

void MwebStateClient::begin_stop() noexcept
{
    m_stopping.store(true);
    signal_event();
}

void MwebStateClient::stop() noexcept
{
    begin_stop();
    std::lock_guard<std::mutex> lk(m_stop_mu);
    if (m_thread.joinable()) m_thread.join();
}

MwebStateClientStats MwebStateClient::snapshot() const
{
    std::lock_guard<std::mutex> lk(m_mu);
    return m_stats;
}

void MwebStateClient::finish(Request& r, End end, ms::Answer answer) noexcept
{
    if (!r.done) return;
    try {
        Result result;
        result.end = end;
        result.answer = std::move(answer);
        r.done(result);
    } catch (...) {
    }
}

void MwebStateClient::finish_queue(End end) noexcept
{
    std::deque<Request> left;
    {
        std::lock_guard<std::mutex> lk(m_mu);
        m_accepting = false;
        left.swap(m_queue);
        m_stats.queued = 0;
    }
    for (Request& r : left) finish(r, end);
}

MwebStateClient::Ms MwebStateClient::deadline_of(ms::Request kind) const
{
    switch (kind) {
    case ms::Request::Tip: return m_cfg.tip_deadline;
    case ms::Request::Flush: return m_cfg.flush_deadline;
    case ms::Request::Start:
    case ms::Request::Connect:
    case ms::Request::Disconnect:
    case ms::Request::SelfCheck: break;
    }
    return m_cfg.block_deadline;
}

#if defined(LTC_MWEB_STATE_SPAWN)

// ─── The process ────────────────────────────────────────────────────────────

MwebStateClient::MwebStateClient(Config cfg) : m_cfg(std::move(cfg)), m_limits(m_cfg.limits)
{
    if (m_cfg.helper_path.empty() || ::access(m_cfg.helper_path.c_str(), X_OK) != 0) {
        m_stats.off = "helper missing or not executable: " + m_cfg.helper_path;
        return;
    }
    m_event = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (m_event < 0) {
        m_stats.off = std::string("eventfd: ") + std::strerror(errno);
        return;
    }
    m_accepting = true;
    m_thread = std::thread([this] { io_main(); });
}

void MwebStateClient::signal_event() noexcept
{
    if (m_event < 0) return;
    const uint64_t one = 1;
    (void)!::write(m_event, &one, sizeof one);
}

void MwebStateClient::drain_event() noexcept
{
    uint64_t v = 0;
    while (::read(m_event, &v, sizeof v) > 0) {
    }
}

namespace {

int poll_ms(MwebStateLimits::Clock::time_point until)
{
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(until - MwebStateLimits::Clock::now());
    return static_cast<int>(std::clamp<long long>(left.count() + 1, 0, INT_MAX));
}

} // namespace

void MwebStateClient::wait_event(Clock::time_point until)
{
    struct pollfd p = {m_event, POLLIN, 0};
    if (::poll(&p, 1, until == Clock::time_point::max() ? -1 : poll_ms(until)) > 0) drain_event();
}

// The last `stderr_keep` bytes: an assert is the last thing a process says.
void MwebStateClient::read_stderr() noexcept
{
    char buf[4096];
    while (m_proc.err >= 0) {
        const ssize_t n = ::read(m_proc.err, buf, sizeof buf);
        if (n > 0) {
            try {
                m_stderr.append(buf, static_cast<size_t>(n));
                if (m_stderr.size() > m_cfg.stderr_keep) m_stderr.erase(0, m_stderr.size() - m_cfg.stderr_keep);
            } catch (...) {
            }
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        ::close(m_proc.err);
        m_proc.err = -1;
    }
}

MwebStateClient::Io MwebStateClient::wait_socket(short events, Clock::time_point deadline)
{
    for (;;) {
        if (m_stopping.load()) return Io::Stopped;
        if (Clock::now() >= deadline) return Io::Timeout;
        struct pollfd fds[3] = {{m_proc.sock, events, 0}, {m_event, POLLIN, 0}, {m_proc.err, POLLIN, 0}};
        const int rc = ::poll(fds, m_proc.err >= 0 ? 3 : 2, poll_ms(deadline));
        if (rc < 0) {
            if (errno == EINTR) continue;
            throw std::system_error(errno, std::generic_category(), "poll");
        }
        if (fds[1].revents != 0) drain_event();
        if (m_proc.err >= 0 && fds[2].revents != 0) read_stderr();
        if (fds[0].revents != 0) return Io::Done;
    }
}

// MSG_NOSIGNAL: a process that has ended gives EPIPE, never SIGPIPE.
MwebStateClient::Io MwebStateClient::send_all(const uint8_t* p, size_t n, Clock::time_point deadline)
{
    while (n > 0) {
        const ssize_t sent = ::send(m_proc.sock, p, n, MSG_NOSIGNAL);
        if (sent >= 0) {
            p += sent;
            n -= static_cast<size_t>(sent);
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            const Io w = wait_socket(POLLOUT, deadline);
            if (w != Io::Done) return w;
        } else if (errno == EPIPE || errno == ECONNRESET) {
            return Io::Eof;
        } else if (errno != EINTR) {
            throw std::system_error(errno, std::generic_category(), "send");
        }
    }
    return Io::Done;
}

MwebStateClient::Io MwebStateClient::read_exact(uint8_t* p, size_t n, Clock::time_point deadline)
{
    while (n > 0) {
        const ssize_t got = ::recv(m_proc.sock, p, n, 0);
        if (got > 0) {
            p += got;
            n -= static_cast<size_t>(got);
        } else if (got == 0 || errno == ECONNRESET) {
            return Io::Eof;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            const Io w = wait_socket(POLLIN, deadline);
            if (w != Io::Done) return w;
        } else if (errno != EINTR) {
            throw std::system_error(errno, std::generic_category(), "recv");
        }
    }
    return Io::Done;
}

MwebStateClient::Io MwebStateClient::read_text(std::string& s, size_t n, Clock::time_point deadline)
{
    s.assign(n, '\0');
    return n == 0 ? Io::Done : read_exact(reinterpret_cast<uint8_t*>(&s[0]), n, deadline);
}

void MwebStateClient::end_process(Ms grace) noexcept
{
    const auto until = Clock::now() + grace;
    while (m_proc.pid > 0) {
        int st = 0;
        const int rc = ::waitpid(m_proc.pid, &st, WNOHANG);
        if (rc == m_proc.pid) {
            m_status = st;
            m_have_status = true;
            m_proc.pid = -1;
        } else if (rc < 0 && errno != EINTR) {
            m_proc.pid = -1;
        } else if (rc == 0 && Clock::now() >= until) {
            ::kill(m_proc.pid, SIGKILL);
            while (::waitpid(m_proc.pid, &st, 0) < 0 && errno == EINTR) {
            }
            m_status = st;
            m_have_status = true;
            m_proc.pid = -1;
        } else if (rc == 0) {
            read_stderr();
            ::poll(nullptr, 0, 1);
        }
    }
    read_stderr();
    for (int* fd : {&m_proc.sock, &m_proc.err}) {
        if (*fd >= 0) ::close(*fd);
        *fd = -1;
    }
    std::lock_guard<std::mutex> lk(m_mu);
    m_stats.running = false;
    m_stats.pid = -1;
}

// ─── The client's thread ────────────────────────────────────────────────────

void MwebStateClient::io_main() noexcept
{
    while (!m_stopping.load()) {
        try {
            step();
        } catch (...) {
            // Out of memory, or a system call that does not fail otherwise.
            end_process(Ms(0));
            m_limits.died(Clock::now());
        }
    }
    last_flush();
    finish_queue(End::Stopped);
}

void MwebStateClient::step()
{
    if (!m_limits.off().empty()) {
        {
            std::lock_guard<std::mutex> lk(m_mu);
            m_stats.off = m_limits.off();
        }
        finish_queue(End::Off);
        wait_event(Clock::time_point::max());
        return;
    }
    if (m_proc.pid < 0) {
        if (Clock::now() < m_limits.next_start()) {
            wait_event(m_limits.next_start());
        } else {
            start_process();
        }
        return;
    }
    std::optional<Request> next;
    {
        std::lock_guard<std::mutex> lk(m_mu);
        if (!m_queue.empty()) {
            next = std::move(m_queue.front());
            m_queue.pop_front();
            m_stats.queued = m_queue.size();
        }
    }
    if (!next) return idle();
    try {
        run(*next);   // its last step is finish()
    } catch (...) {
        finish(*next, End::Fault);
        throw;
    }
}

// Without a request the process says nothing: anything on the socket is its
// end.
void MwebStateClient::idle()
{
    struct pollfd fds[3] = {{m_proc.sock, POLLIN, 0}, {m_event, POLLIN, 0}, {m_proc.err, POLLIN, 0}};
    if (::poll(fds, m_proc.err >= 0 ? 3 : 2, -1) <= 0) return;
    if (fds[1].revents != 0) drain_event();
    if (m_proc.err >= 0 && fds[2].revents != 0) read_stderr();
    if (fds[0].revents != 0 && !m_stopping.load()) {
        end_process(Ms(1000));
        process_died("ended between two requests");
    }
}

void MwebStateClient::start_process()
{
    m_have_status = false;
    m_stderr.clear();
    std::vector<std::string> args = {m_cfg.helper_path,
                                     std::to_string(::getpid()),
                                     std::to_string(m_cfg.as_cap),
                                     std::to_string(static_cast<unsigned>(ms::kStateProtocolVersion)),
                                     "--state",
                                     m_cfg.dir};
    if (m_limits.fresh()) args.push_back("--fresh");
    if (const int e = spawn_mweb_process(args, m_proc)) {
        const std::string why = std::string("spawn: ") + std::strerror(e);
        if (!mweb_resource_errno(e)) return failed_start(why);
        m_limits.no_resources(Clock::now());
        {
            std::lock_guard<std::mutex> lk(m_mu);
            ++m_stats.no_resources;
        }
        return after_limits("no process: " + why);
    }

    const auto deadline = Clock::now() + m_cfg.ready_deadline;
    const std::vector<uint8_t> open = ms::encode_open(m_cfg.open);
    uint8_t fixed[ms::kReadyFixedSize];
    ms::ReadyMessage ready;
    size_t reason_len = 0;
    // A process that has ended may have done so before it read `open`.
    Io io = send_all(open.data(), open.size(), deadline);
    if (io == Io::Done) io = read_exact(fixed, sizeof fixed, deadline);
    bool good = true;
    if (io == Io::Done) {
        good = ms::decode_ready_fixed(fixed, ready, reason_len)
            && ready.process.version == ms::kStateProtocolVersion;
        if (good) io = read_text(ready.reason, reason_len, deadline);
    }
    if (io == Io::Stopped) return;   // last_flush() ends it
    if (io == Io::Timeout) {
        end_process(Ms(0));
        return failed_start("not ready within " + std::to_string(m_cfg.ready_deadline.count()) + " ms");
    }
    if (!good) {
        end_process(Ms(0));
        return failed_start("the ready message does not parse or has another version");
    }
    if (io == Io::Eof) {
        end_process(Ms(1000));
        if (m_have_status && WIFEXITED(m_status) && WEXITSTATUS(m_status) == ms::kExitLocked) {
            const auto now = Clock::now();
            m_limits.locked(now);
            {
                std::lock_guard<std::mutex> lk(m_mu);
                ++m_stats.locked;
            }
            return after_limits("another process holds " + m_cfg.dir);
        }
        return failed_start("ended before it was ready");
    }

    m_limits.ready();
    {
        std::lock_guard<std::mutex> lk(m_mu);
        ++m_stats.starts;
        m_stats.running = true;
        m_stats.pid = m_proc.pid;
        m_stats.process = ready.process;
        m_stats.tip = ready.tip;
        if (ready.bad) {
            ++m_stats.moved_aside;
            m_stats.last_moved_aside = ready.reason;
        }
    }
    if (ready.bad)
        LOG_WARNING << "[MWEB-STATE] the stored state was not usable (" << ready.reason
                    << "); it was moved to " << m_cfg.dir << ".bad and the state is empty";
    LOG_INFO << "[MWEB-STATE] ready, "
             << (ready.tip.present ? "height " + std::to_string(ready.tip.height) : std::string("no state"));
    if (m_cfg.on_ready) m_cfg.on_ready(ready);
}

void MwebStateClient::run(Request& r)
{
    ms::RequestHeader h;
    h.kind = r.kind;
    h.height = r.height;
    h.hash = r.hash;
    h.prev_hash = r.prev_hash;
    std::vector<uint8_t> bytes;
    if (r.kind == ms::Request::Connect || r.kind == ms::Request::SelfCheck) {
        bool loaded = false;
        try {
            loaded = r.load && r.load(bytes);
        } catch (...) {
        }
        if (!loaded || bytes.empty() || bytes.size() > ms::kMaxFullBlockBytes) return finish(r, End::NoBytes);
    }
    h.id = m_next_id++;
    h.length = static_cast<uint32_t>(bytes.size());
    const std::vector<uint8_t> header = ms::encode_request(h);
    {
        std::lock_guard<std::mutex> lk(m_mu);
        ++m_stats.requests;
    }

    ms::Answer answer;
    std::string why;
    const auto start = Clock::now();
    try {
        const auto deadline = start + deadline_of(r.kind);
        uint8_t fixed[ms::kAnswerFixedSize];
        size_t reason_len = 0, detail_len = 0;
        Io io = send_all(header.data(), header.size(), deadline);
        if (io == Io::Done) io = send_all(bytes.data(), bytes.size(), deadline);
        if (io == Io::Done) io = read_exact(fixed, sizeof fixed, deadline);
        bool good = true;
        if (io == Io::Done) {
            good = ms::decode_answer_fixed(fixed, answer, reason_len, detail_len) && answer.id == h.id;
            if (good) io = read_text(answer.reason, reason_len, deadline);
            if (good && io == Io::Done) io = read_text(answer.detail, detail_len, deadline);
        }
        if (io == Io::Stopped) return finish(r, End::Stopped);   // last_flush() ends the process
        if (io == Io::Timeout) {
            why = "no answer within " + std::to_string(deadline_of(r.kind).count()) + " ms";
            end_process(Ms(0));
            std::lock_guard<std::mutex> lk(m_mu);
            ++m_stats.timeouts;
        } else if (!good) {
            why = "the answer does not parse or names another request";
            end_process(Ms(0));
            std::lock_guard<std::mutex> lk(m_mu);
            ++m_stats.bad_answers;
        } else if (io == Io::Eof) {
            why = "ended during a request";
            end_process(Ms(1000));
        }
    } catch (...) {
        why = "input or output failed";
        end_process(Ms(0));
    }
    if (!why.empty()) {
        process_died(why);
        return finish(r, End::Fault);
    }
    {
        std::lock_guard<std::mutex> lk(m_mu);
        m_stats.tip = answer.tip;
        m_stats.counters = answer.counters;
        m_stats.request_us_max = std::max(
            m_stats.request_us_max,
            static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - start).count()));
        if (answer.bad) {
            ++m_stats.moved_aside;
            m_stats.last_moved_aside = answer.reason;
        }
    }
    if (answer.bad)
        LOG_WARNING << "[MWEB-STATE] the state was not usable (" << answer.reason << "); it was moved to "
                    << m_cfg.dir << ".bad and the state is empty";
    finish(r, End::Answered, std::move(answer));
}

// Closing the node's half of the socket asks for the last flush: the process
// finishes what it is doing, flushes and ends.
void MwebStateClient::last_flush() noexcept
{
    if (m_proc.pid < 0) return;
    ::shutdown(m_proc.sock, SHUT_WR);
    end_process(m_cfg.stop_deadline);
    const bool clean = m_have_status && WIFEXITED(m_status) && WEXITSTATUS(m_status) == 0;
    try {
        const std::string text = m_have_status ? mweb_status_text(m_status) : std::string("unknown");
        {
            std::lock_guard<std::mutex> lk(m_mu);
            m_stats.last_exit = text;
        }
        if (!clean)
            LOG_WARNING << "[MWEB-STATE] the last flush did not finish (" << text
                        << "); the next start goes on from the flush before";
    } catch (...) {
    }
}

void MwebStateClient::process_died(const std::string& why)
{
    m_limits.died(Clock::now());
    const std::string text = m_have_status ? mweb_status_text(m_status) : std::string("unknown");
    {
        std::lock_guard<std::mutex> lk(m_mu);
        ++m_stats.deaths;
        m_stats.last_exit = text;
    }
    after_limits("the process is gone: " + why + " (" + text + ")");
}

void MwebStateClient::failed_start(const std::string& why)
{
    // By itself: a signal of its own, or no memory under its cap. SIGKILL is
    // the node's or a host out of memory's: no sign of a wrong state.
    const bool died = m_have_status
        && ((WIFSIGNALED(m_status) && WTERMSIG(m_status) != SIGKILL)
            || (WIFEXITED(m_status) && WEXITSTATUS(m_status) == ms::kExitMemory));
    m_limits.failed_start(died ? MwebStateLimits::Failure::DiedOpening : MwebStateLimits::Failure::Other,
                          Clock::now());
    const std::string text = m_have_status ? " (" + mweb_status_text(m_status) + ")" : std::string();
    {
        std::lock_guard<std::mutex> lk(m_mu);
        ++m_stats.failed_starts;
        if (m_have_status) m_stats.last_exit = mweb_status_text(m_status);
    }
    after_limits("failed start: " + why + text);
}

void MwebStateClient::after_limits(const std::string& line)
{
    std::string out = "[MWEB-STATE] " + line;
    if (!m_stderr.empty()) out += "; stderr: " + mc::cut_message(m_stderr);
    if (!m_limits.off().empty()) {
        {
            std::lock_guard<std::mutex> lk(m_mu);
            m_stats.off = m_limits.off();
        }
        out += "; the MWEB state is off until the node restarts: " + m_limits.off();
    }
    LOG_WARNING << out;
}

#else // no posix_spawn with a closefrom action

MwebStateClient::MwebStateClient(Config cfg) : m_cfg(std::move(cfg))
{
    m_stats.off = "not built on this platform";
}
void MwebStateClient::signal_event() noexcept {}

#endif

} // namespace coin
} // namespace ltc
