// SPDX-License-Identifier: AGPL-3.0-or-later
#include "mweb_state_server.hpp"

#include "mweb_state_protocol.hpp"
#include "state_store_leveldb.hpp"

#include "../mweb_native/mweb_state.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <filesystem>
#include <memory>
#include <new>
#include <string>
#include <system_error>
#include <vector>

#include <fcntl.h>
#include <unistd.h>

namespace ltc {
namespace mweb_check {
namespace {

namespace fs = std::filesystem;
namespace native = ltc::mweb::native;

// A failed allocation inside Core's ConnectBlock is caught there and looks
// like a bad copy of the block; here it ends the process.
[[noreturn]] void out_of_memory() { _exit(state::kExitMemory); }

uint64_t us_since(std::chrono::steady_clock::time_point start)
{
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - start).count());
}

// An exclusive lock on <dir>.lock. fcntl's locks belong to the process and
// go when it closes ANY descriptor of the file, so the file is opened here
// and nowhere else. The descriptor stays open until the process ends.
int lock_directory(const std::string& dir)
{
    const int fd = ::open((dir + ".lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return state::kExitState;
    struct flock lock = {};
    lock.l_type = F_WRLCK;
    lock.l_whence = SEEK_SET;
    if (::fcntl(fd, F_SETLK, &lock) != 0) {
        const bool held = errno == EACCES || errno == EAGAIN;
        ::close(fd);
        return held ? state::kExitLocked : state::kExitState;
    }
    return 0;
}

// The renames below are on the disk when this returns.
bool sync_parent(const fs::path& dir)
{
    const fs::path parent = dir.has_parent_path() ? dir.parent_path() : fs::path(".");
    const int fd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return false;
    const bool synced = ::fsync(fd) == 0;
    ::close(fd);
    return synced;
}

class Server
{
public:
    Server(int fd, std::string dir, const state::Open& open, const Ready& process)
        : m_fd(fd), m_dir(std::move(dir)), m_open(open), m_process(process)
    {
        m_params.pin = open.pin;
        m_params.pegout_feature_height = open.pegout_feature_height;
        m_params.extradata_feature_height = open.extradata_feature_height;
        m_params.undo_depth = open.undo_depth;
        m_params.has_grandfathered = open.has_grandfathered;
        m_params.grandfathered_block = open.grandfathered_block;
        m_params.frozen_ids = open.frozen_ids;
    }

    int run(bool fresh)
    {
        std::error_code ec;
        fs::remove_all(m_dir + ".new", ec);
        if (ec) return state::kExitState;

        state::ReadyMessage ready;
        ready.process = m_process;
        if (fresh) {
            if (!move_aside()) return state::kExitState;
            ready.bad = true;
            ready.reason = "fresh";
        }
        native::StateResult r = open_directory();
        if (r.status == native::StateStatus::BadState) {
            ready.bad = true;
            ready.reason = r.reason;
            if (!move_aside()) return state::kExitState;
            r = open_directory();
        }
        if (r.status != native::StateStatus::Ok) return state::kExitState;
        ready.tip = tip();
        if (!send(state::encode_ready_message(ready))) return kExitUsage;

        for (;;) {
            uint8_t header[state::kRequestSize];
            if (!read_all(m_fd, header, sizeof header)) return stop();
            state::RequestHeader req;
            if (!state::decode_request(header, req)) return kExitUsage;
            // Refused before the buffer is allocated.
            if (req.length > state::kMaxFullBlockBytes) return kExitOversize;
            std::vector<uint8_t> bytes(req.length);
            if (req.length > 0 && !read_all(m_fd, bytes.data(), bytes.size())) return stop();

            const auto start = std::chrono::steady_clock::now();
            state::Answer answer;
            answer.id = req.id;
            const native::StateResult result = damage(handle(req, bytes));
            answer.status = static_cast<state::Status>(result.status);
            answer.reason = result.reason;
            answer.detail = result.detail;
            if (result.status == native::StateStatus::BadState) {
                answer.bad = true;
                if (!move_aside() || open_directory().status != native::StateStatus::Ok) return state::kExitState;
            }
            answer.tip = tip();
            answer.counters = counters();
            answer.elapsed_us = us_since(start);
            if (!send(state::encode_answer(answer))) return stop();
            if (result.status == native::StateStatus::Fatal) return state::kExitFatal;
        }
    }

private:
    // Any reason to end while the state is good: nothing connected is lost.
    int stop() { return flush().status == native::StateStatus::Ok ? 0 : state::kExitFatal; }

    bool send(const std::vector<uint8_t>& bytes) { return write_all(m_fd, bytes.data(), bytes.size()); }

    native::StateResult open_directory()
    {
        native::StateResult r;
        std::error_code ec;
        fs::create_directories(m_dir, ec);
        if (ec) {
            r.reason = "create-directory";
            return r;
        }
        std::string error;
        bool damaged = false;
        m_store = LevelDbStateStore::open(m_dir + "/db", error, nullptr, &damaged);
        if (!m_store) {
            // A full disk is not the state's fault.
            r.status = damaged ? native::StateStatus::BadState : native::StateStatus::Fatal;
            r.reason = "database";
            r.detail = error;
            return r;
        }
        m_state = native::open_state(m_dir + "/mmr", *m_store, m_params, &r);
        m_since_flush = 0;
        return damage(r);
    }

    // A read of damaged rows fails at every start again: that is a bad state,
    // not a store that failed once.
    native::StateResult damage(native::StateResult r) const
    {
        if (r.status == native::StateStatus::Fatal && m_store->damaged()) {
            r.status = native::StateStatus::BadState;
            r.detail = m_store->last_error();
        }
        return r;
    }

    // What is in the directory goes to <dir>.bad in one rename; an older one
    // is removed first.
    bool move_aside()
    {
        m_state.reset();
        m_store.reset();
        std::error_code ec;
        if (!fs::exists(m_dir, ec)) return !ec;
        fs::remove_all(m_dir + ".bad", ec);
        if (ec) return false;
        fs::rename(m_dir, m_dir + ".bad", ec);
        return !ec && sync_parent(m_dir);
    }

    native::StateResult flush()
    {
        const auto start = std::chrono::steady_clock::now();
        const uint64_t before = m_state->counts().flushes;
        const native::StateResult r = m_state->flush();
        if (m_state->counts().flushes != before) {
            m_flush_us_last = us_since(start);
            m_flush_us_max = std::max(m_flush_us_max, m_flush_us_last);
        }
        m_since_flush = 0;
        return r;
    }

    native::StateResult handle(const state::RequestHeader& req, const std::vector<uint8_t>& bytes)
    {
        native::StateResult r;
        switch (req.kind) {
        case state::Request::Tip:
            r.status = native::StateStatus::Ok;
            return r;
        case state::Request::Start:
            return m_state->start(req.hash, req.height);
        case state::Request::Connect:
            r = m_state->connect(req.hash, req.prev_hash, req.height, bytes.data(), bytes.size());
            break;
        case state::Request::Disconnect:
            r = m_state->disconnect(req.hash);
            break;
        case state::Request::Flush:
            return flush();
        case state::Request::SelfCheck:
            return m_state->self_check(bytes.data(), bytes.size());
        }
        if (r.status == native::StateStatus::Ok && ++m_since_flush >= m_open.flush_blocks) return flush();
        return r;
    }

    state::Tip tip() const
    {
        const native::StateTip t = m_state->tip();
        state::Tip out;
        out.present = t.present;
        out.hash = t.hash;
        out.height = t.height;
        out.hogex_txid = t.hogex_txid;
        out.amount = t.amount;
        out.has_header = t.has_header;
        out.mweb_header_hash = t.mweb_header_hash;
        out.num_outputs = t.num_outputs;
        out.flushed_height = t.flushed_height;
        return out;
    }

    state::Counters counters() const
    {
        const native::StateCounts c = m_state->counts();
        state::Counters out;
        out.connects = c.connects;
        out.disconnects = c.disconnects;
        out.failures = c.failures;
        out.flushes = c.flushes;
        out.unspent = c.unspent;
        out.undo_records = c.undo_records;
        out.flush_us_last = m_flush_us_last;
        out.flush_us_max = m_flush_us_max;
        out.vm_peak_kb = proc_status_kb("VmPeak");
        out.vm_hwm_kb = proc_status_kb("VmHWM");
        return out;
    }

    const int m_fd;
    const std::string m_dir;
    const state::Open m_open;
    const Ready m_process;
    native::StateParams m_params;
    std::unique_ptr<LevelDbStateStore> m_store;
    std::unique_ptr<native::MwebState> m_state;   // refers to m_store
    uint32_t m_since_flush = 0;
    uint64_t m_flush_us_last = 0;
    uint64_t m_flush_us_max = 0;
};

} // namespace

int serve_state(int fd, const std::string& dir, bool fresh, const Ready& process) noexcept
{
    std::set_new_handler(out_of_memory);
    // A service manager signals every process of the node's unit at once.
    // This one ends when the node closes its socket, after a last flush, or
    // with the node (the parent-death signal).
    for (const int sig : {SIGTERM, SIGINT, SIGHUP}) std::signal(sig, SIG_IGN);
    try {
        uint8_t bytes[state::kOpenSize];
        state::Open open;
        if (!read_all(fd, bytes, sizeof bytes) || !state::decode_open(bytes, open)) return kExitUsage;
        if (const int refused = lock_directory(dir)) return refused;
        return Server(fd, dir, open, process).run(fresh);
    } catch (...) {
        return state::kExitState;
    }
}

} // namespace mweb_check
} // namespace ltc
