// SPDX-License-Identifier: AGPL-3.0-or-later
#include "mweb_advisor.hpp"

#include <core/log.hpp>

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <system_error>
#include <utility>

#if defined(__linux__) && defined(LTC_MWEB_HAVE_ADDCLOSEFROM)
#define LTC_MWEB_ADVISOR_SPAWN 1
#include <csignal>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#endif

namespace ltc {
namespace coin {

namespace mc = ltc::mweb_check;
using Clock = std::chrono::steady_clock;
using std::chrono::milliseconds;

const char* mweb_source_name(MwebSource s) noexcept
{
    switch (s) {
    case MwebSource::Tip: return "tip";
    case MwebSource::Dup: return "dup";
    case MwebSource::Gap: return "gap";
    case MwebSource::Normal: return "normal";
    case MwebSource::Recheck: return "recheck";
    }
    return "unknown";
}

namespace {

constexpr char kHexDigits[] = "0123456789abcdef";

// uint256::GetHex order (last byte first), as the node's logs print hashes.
std::string hash_display(const MwebHash& h, size_t chars)
{
    std::string s;
    s.reserve(64);
    for (size_t i = h.size(); i-- > 0;) {
        s.push_back(kHexDigits[h[i] >> 4]);
        s.push_back(kHexDigits[h[i] & 15]);
    }
    return s.substr(0, chars);
}

// Byte order, as the HogEx commits the MWEB header hash.
std::string bytes_hex(const MwebHash& h)
{
    std::string s;
    s.reserve(64);
    for (uint8_t b : h) {
        s.push_back(kHexDigits[b >> 4]);
        s.push_back(kHexDigits[b & 15]);
    }
    return s;
}

void atomic_max(std::atomic<uint64_t>& a, uint64_t v)
{
    uint64_t cur = a.load();
    while (v > cur && !a.compare_exchange_weak(cur, v)) {
    }
}

uint64_t ms_between(Clock::time_point a, Clock::time_point b)
{
    if (b <= a) return 0;
    return static_cast<uint64_t>(std::chrono::duration_cast<milliseconds>(b - a).count());
}

const char* cap_off_name(mc::CapOff c)
{
    switch (c) {
    case mc::CapOff::None: return "";
    case mc::CapOff::Sanitizer: return "sanitizer";
    case mc::CapOff::VmSize: return "vm_size";
    }
    return "";
}

} // namespace

// ─── Platform-independent part: queue, table, stats ─────────────────────────

MwebAdvisor::~MwebAdvisor()
{
    stop();
#if defined(LTC_MWEB_ADVISOR_SPAWN)
    if (m_event >= 0) ::close(m_event);
#endif
}

std::string MwebAdvisor::default_helper_path()
{
#if defined(LTC_MWEB_ADVISOR_SPAWN)
    std::error_code ec;
    const auto exe = std::filesystem::read_symlink("/proc/self/exe", ec);
    if (ec) return {};
    return (exe.parent_path() / "c2pool-ltc-mweb-check").string();
#else
    return {};
#endif
}

void MwebAdvisor::post(const MwebPost& p, const MwebAdviceTag& tag,
                       const std::vector<unsigned char>& mweb_raw) noexcept
{
    try {
        const size_t si = static_cast<size_t>(tag.source);
        if (!m_available.load() || m_stopping.load() || m_disabled.load()) {
            m_c.not_checked[si].fetch_add(1);
            return;
        }
        // Refused before the table: an oversize copy never enters it, so a
        // later copy of the same block within the limit still posts.
        if (mweb_raw.size() > mc::kMaxBlockBytes) {
            m_c.oversize.fetch_add(1);
            if (p.p2 != nullptr && p.p2->ran)
                record_p2(p2::node_only_verdict(*p.p2, p2::Cause::Oversize), "", false);
            return;
        }
        {
            std::lock_guard<std::mutex> lk(m_mu);
            if (m_table.count(p.block_hash) != 0) {
                m_c.dup_skipped[si].fetch_add(1);
                return;
            }
        }
        // The copy is made here, outside every lock.
        Job job;
        job.source = tag.source;
        job.hash = p.block_hash;
        job.height = p.height;
        job.kind = p.has_prev_offset ? mc::Kind::BlockSums : mc::Kind::Block;
        job.expected = p.expected_header_hash;
        if (p.has_prev_offset) job.prev_offset = p.prev_kernel_offset;
        job.peer.assign(tag.peer.data(), tag.peer.size());
        job.bytes.assign(mweb_raw.begin(), mweb_raw.end());
        if (!fill_p2(job, p.p2, p.net)) {
            // The trailer is over its bound: not sent, as an oversize copy.
            m_c.oversize.fetch_add(1);
            record_p2(p2::node_only_verdict(job.node, p2::Cause::Oversize), "", false);
            return;
        }
        throw_point(kInPost);
        {
            std::lock_guard<std::mutex> lk(m_mu);
            if (m_stopping.load() || m_disabled.load()) {
                m_c.not_checked[si].fetch_add(1);
                return;
            }
            if (m_table.count(p.block_hash) != 0) {
                m_c.dup_skipped[si].fetch_add(1);
                return;
            }
            job.id = m_next_id++;
            insert_entry_locked(job);
            push_locked(std::move(job), false);
            m_c.posted[si].fetch_add(1);
            enforce_limits_locked();
        }
        signal_event();
    } catch (...) {
        m_c.post_failed.fetch_add(1);
    }
}

void MwebAdvisor::maybe_recheck(const MwebHash& block_hash, std::string_view peer,
                                const std::vector<unsigned char>& mweb_raw,
                                const p2::NodeData* p2, const p2::NetParams& net) noexcept
{
    try {
        if (!m_available.load() || m_stopping.load() || m_disabled.load()) return;
        // True when this copy qualifies for the one recheck of its hash.
        const auto qualifies = [&](bool count_early) -> bool {
            auto it = m_table.find(block_hash);
            if (it == m_table.end()) return false;
            const Entry& e = it->second;
            if (e.recheck_posted) return false;
            if (e.first_peer == peer) return false;
            if (!e.first_done) {
                // The first job is still queued or running: no result yet.
                if (count_early) m_c.recheck_early.fetch_add(1);
                return false;
            }
            return e.first_not_ok;
        };
        uint32_t height = 0;
        {
            std::lock_guard<std::mutex> lk(m_mu);
            if (!qualifies(true)) return;
            height = m_table.find(block_hash)->second.height;
        }
        if (mweb_raw.size() > mc::kMaxBlockBytes) {
            m_c.oversize.fetch_add(1);
            return;
        }
        Job job;
        job.source = MwebSource::Recheck;
        job.hash = block_hash;
        job.height = height;   // fill_p2 sends it: the helper's #11 and #12 read it
        job.peer.assign(peer.data(), peer.size());
        job.bytes.assign(mweb_raw.begin(), mweb_raw.end());
        if (!fill_p2(job, p2, net)) {
            m_c.oversize.fetch_add(1);
            return;
        }
        {
            std::lock_guard<std::mutex> lk(m_mu);
            if (m_stopping.load() || m_disabled.load() || !qualifies(false)) return;
            Entry& e = m_table.find(block_hash)->second;
            if (e.height != height) return;   // not the entry read above
            // The recheck keeps the first job's kind and offset.
            job.kind = e.kind;
            job.expected = e.expected;
            job.prev_offset = e.prev_offset;
            e.recheck_posted = true;
            job.id = m_next_id++;
            push_locked(std::move(job), false);
            m_c.posted[static_cast<size_t>(MwebSource::Recheck)].fetch_add(1);
            m_c.rechecks.fetch_add(1);
            enforce_limits_locked();
        }
        signal_event();
    } catch (...) {
        m_c.post_failed.fetch_add(1);
    }
}

void MwebAdvisor::request_stop() noexcept
{
    try {
        {
            std::lock_guard<std::mutex> lk(m_mu);
            m_stopping.store(true);
        }
        signal_event();
    } catch (...) {
    }
}

bool MwebAdvisor::stop_until(std::chrono::steady_clock::time_point until) noexcept
{
    request_stop();
    try {
        {
            std::lock_guard<std::mutex> sl(m_stop_mu);
            if (!m_thread.joinable())
                return true;
        }
        while (!m_io_done.load()) {
            if (std::chrono::steady_clock::now() >= until)
                return false;
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    } catch (...) {
        return false;
    }
    stop();   // joins a thread that has ended
    return true;
}

void MwebAdvisor::stop() noexcept
{
    request_stop();
    try {
        std::lock_guard<std::mutex> sl(m_stop_mu);
        if (m_thread.joinable() && m_thread.get_id() != std::this_thread::get_id())
            m_thread.join();
    } catch (...) {
    }
}

void MwebAdvisor::push_locked(Job&& job, bool front)
{
    m_queued_bytes += job_bytes(job);
    if (front)
        m_queue.push_front(std::move(job));
    else
        m_queue.push_back(std::move(job));
}

// Drops the oldest job until both limits hold: one push can need more
// than one drop.
void MwebAdvisor::enforce_limits_locked()
{
    while (!m_queue.empty()
           && (m_queue.size() > m_cfg.max_jobs || m_queued_bytes > m_cfg.max_queued_bytes))
        drop_front_locked();
}

void MwebAdvisor::drop_front_locked()
{
    Job& j = m_queue.front();
    m_queued_bytes -= job_bytes(j);
    m_c.dropped[static_cast<size_t>(j.source)].fetch_add(1);
    release_entry_locked(j.hash, j.source);
    m_queue.pop_front();
}

void MwebAdvisor::insert_entry_locked(const Job& job)
{
    Entry e;
    e.first_peer = job.peer;
    e.height = job.height;
    e.kind = job.kind;
    e.expected = job.expected;
    e.prev_offset = job.prev_offset;
    if (job.p2 && job.node.has_hogex && !job.node.pre_p2_bad && !job.node.parse_bad) {
        e.has_hogex = true;
        e.hogex_txid = job.node.hogex_txid;
        e.mweb_amount = job.node.hogex_vout0;
    }
    m_table.emplace(job.hash, std::move(e));
    m_table_order.push_back(job.hash);
    // The oldest entry goes when a 257th is inserted; a later copy of an
    // evicted hash posts as new.
    while (m_table.size() > m_cfg.max_entries && !m_table_order.empty()) {
        m_table.erase(m_table_order.front());
        m_table_order.pop_front();
    }
}

void MwebAdvisor::erase_entry_locked(const MwebHash& hash)
{
    if (m_table.erase(hash) == 0) return;
    auto it = std::find(m_table_order.begin(), m_table_order.end(), hash);
    if (it != m_table_order.end()) m_table_order.erase(it);
}

// A job that never gave a result: a first job's entry is erased, so a
// later copy can post; a recheck's entry stays and may be rechecked again.
void MwebAdvisor::release_entry_locked(const MwebHash& hash, MwebSource source)
{
    if (source != MwebSource::Recheck) {
        erase_entry_locked(hash);
        return;
    }
    auto it = m_table.find(hash);
    if (it != m_table.end()) it->second.recheck_posted = false;
}

bool MwebAdvisor::fill_p2(Job& job, const p2::NodeData* node, const p2::NetParams& net)
{
    if (node == nullptr || !node->ran) return true;
    job.p2 = true;
    job.node = *node;
    job.net = net;
    mc::Trailer t;
    t.height = job.height;
    t.pegins.reserve(node->pegins.size());
    for (const p2::PegIn& p : node->pegins) t.pegins.push_back({p.amount, p.kernel_id});
    t.pegouts.reserve(node->pegouts.size());
    for (const p2::PegOut& p : node->pegouts) t.pegouts.push_back({p.amount, p.script});
    // The bound is checked on the exact size before the bytes are built.
    if (mc::trailer_size(t) > mc::kMaxTrailerBytes) return false;
    job.trailer = mc::encode_trailer(t);
    return true;
}

void MwebAdvisor::note_refused(const p2::NodeData& node, const MwebAdviceTag& tag) noexcept
{
    try {
        (void)tag;
        if (!node.ran) return;
        const p2::Verdict v = p2::node_only_verdict(node, p2::Cause::NotPosted);
        if (v.kind != p2::Kind::NoRuleFailed) record_p2(v, "", false);
    } catch (...) {
        m_c.post_failed.fetch_add(1);
    }
}

void MwebAdvisor::record_p2(const p2::Verdict& v, const std::string& where, bool log)
{
    std::string key;
    {
        std::lock_guard<std::mutex> lk(m_stats_mu);
        for (const auto& [n, c] : v.not_run) ++m_p2.rule_not_run[std::to_string(n) + ":" + p2::cause_name(c)];
        switch (v.kind) {
        case p2::Kind::NoRuleFailed: ++m_p2.no_p2_rule_failed; break;
        case p2::Kind::RuleBad:
            key = p2::rule_key(v.rule, v.reason);
            ++m_p2.rule_bad[key];
            break;
        case p2::Kind::RuleBadPartial:
            key = p2::rule_key(v.rule, v.reason);
            ++m_p2.rule_bad_partial[key];
            break;
        case p2::Kind::PreP2:
            key = v.detail.substr(0, v.detail.find(' '));
            ++m_p2.pre_p2[key];
            break;
        case p2::Kind::ParseBad: ++m_p2.parse_bad; break;
        case p2::Kind::ProtoBad: ++m_p2.proto_bad; break;
        }
    }
    if (!log) return;
    const std::string line = "P2 verdict on " + where + ": " + p2::verdict_text(v);
    if (v.kind == p2::Kind::NoRuleFailed) {
        LOG_DEBUG_COIND << "[MWEB-P2] " << line;
        return;
    }
    warn("p2:" + (key.empty() ? std::to_string(static_cast<int>(v.kind)) : key), line, "[MWEB-P2] ");
}

std::optional<MwebAdvisor::Job> MwebAdvisor::pop()
{
    std::lock_guard<std::mutex> lk(m_mu);
    if (m_queue.empty()) return std::nullopt;
    Job j = std::move(m_queue.front());
    m_queue.pop_front();
    m_queued_bytes -= job_bytes(j);
    return j;
}

MwebAdvisorStats MwebAdvisor::snapshot() const
{
    MwebAdvisorStats s;
    s.available = m_available.load();
    s.copies_ok = m_c.copies_ok.load();
    s.copies_bad_rule = m_c.copies_bad_rule.load();
    s.copies_bad_parse = m_c.copies_bad_parse.load();
    s.copies_bad_crypto = m_c.copies_bad_crypto.load();
    s.copies_fault = m_c.copies_fault.load();
    s.copies_sums_ok = m_c.copies_sums_ok.load();
    s.copies_sums_bad = m_c.copies_sums_bad.load();
    s.copies_sums_fault = m_c.copies_sums_fault.load();
    s.copies_sums_skipped = m_c.copies_sums_skipped.load();
    s.binding_mismatch = m_c.binding_mismatch.load();
    s.oversize = m_c.oversize.load();
    s.timeout = m_c.timeout.load();
    s.helper_died = m_c.helper_died.load();
    s.reply_bad = m_c.reply_bad.load();
    s.exit_late = m_c.exit_late.load();
    s.start_failed = m_c.start_failed.load();
    s.spawn_resource = m_c.spawn_resource.load();
    s.post_failed = m_c.post_failed.load();
    s.io_error = m_c.io_error.load();
    s.cap_off_sanitizer = m_c.cap_off_sanitizer.load();
    s.cap_off_vm_size = m_c.cap_off_vm_size.load();
    s.recheck_early = m_c.recheck_early.load();
    s.stderr_dropped_bytes = m_c.stderr_dropped_bytes.load();
    s.start_failures_in_a_row = m_c.start_in_a_row.load();
    s.rechecks = m_c.rechecks.load();
    s.spawn_ms_max = m_c.spawn_ms_max.load();
    s.last_ms = m_c.last_ms.load();
    s.max_ms = m_c.max_ms.load();
    s.vm_peak_kb_max = m_c.vm_peak_kb_max.load();
    s.rss_hwm_kb_max = m_c.rss_hwm_kb_max.load();
    s.jobs_run = m_c.jobs_run.load();
    for (size_t i = 0; i < kMwebSourceCount; ++i) {
        s.per_source[i].posted = m_c.posted[i].load();
        s.per_source[i].dup_skipped = m_c.dup_skipped[i].load();
        s.per_source[i].dropped = m_c.dropped[i].load();
        s.per_source[i].not_checked = m_c.not_checked[i].load();
    }
    {
        std::lock_guard<std::mutex> lk(m_stats_mu);
        s.disabled_reason = m_disabled_reason;
        s.last_exit = m_last_exit;
        s.have_ready = m_have_ready;
        s.ready_oom_score_adj = m_ready_oom;
        s.ready_as_cap = m_ready_as_cap;
        s.ready_cap_off = m_ready_cap_off;
        s.last_not_ok_copy = m_last_not_ok;
        s.p2 = m_p2;
    }
    {
        std::lock_guard<std::mutex> lk(m_mu);
        s.queued_jobs = m_queue.size();
        s.queued_bytes = m_queued_bytes;
        for (const Job& j : m_queue) s.queued_ids.push_back(j.id);
        s.entries = m_table.size();
    }
    return s;
}

void MwebAdvisor::throw_point(int point)
{
    if (m_cfg.hooks.throw_point != nullptr) m_cfg.hooks.throw_point(point);
}

void MwebAdvisor::warn(const std::string& kind, const std::string& line, const char* tag)
{
    const auto now = m_cfg.hooks.now != nullptr ? m_cfg.hooks.now() : Clock::now();
    WarnState& w = m_warn[kind];
    if (w.emitted && now - w.last < m_cfg.warn_interval) {
        ++w.suppressed;
        return;
    }
    std::string out = line;
    if (w.suppressed > 0)
        out += " (+" + std::to_string(w.suppressed) + " more of this kind since the last line)";
    w.emitted = true;
    w.last = now;
    w.suppressed = 0;
    LOG_WARNING << tag << out;
    if (m_cfg.hooks.on_warning != nullptr) m_cfg.hooks.on_warning(out);
}

// ─── Saved copies ───────────────────────────────────────────────────────────

void MwebAdvisor::seed_saved()
{
    namespace fs = std::filesystem;
    if (m_cfg.saved_dir.empty()) return;
    std::error_code ec;
    if (!fs::is_directory(m_cfg.saved_dir, ec)) return;
    struct Found {
        fs::file_time_type when;
        Saved saved;
    };
    std::vector<Found> found;
    for (const auto& de : fs::directory_iterator(m_cfg.saved_dir, ec)) {
        if (de.path().extension() != ".bin") continue;
        Found f;
        f.when = de.last_write_time(ec);
        for (const char* ext : {".bin", ".peer", ".err"}) {
            fs::path p = de.path();
            p.replace_extension(ext);
            const auto size = fs::file_size(p, ec);
            if (ec) {
                ec.clear();
                continue;
            }
            f.saved.paths.push_back(p.string());
            f.saved.bytes += size;
        }
        found.push_back(std::move(f));
    }
    std::sort(found.begin(), found.end(),
              [](const Found& a, const Found& b) { return a.when < b.when; });
    for (auto& f : found) {
        m_saved_bytes += f.saved.bytes;
        m_saved.push_back(std::move(f.saved));
    }
}

void MwebAdvisor::save_copy(const Job& job, const std::string& verdict, const std::string& err_text)
{
    namespace fs = std::filesystem;
    if (m_cfg.saved_dir.empty()) return;
    std::error_code ec;
    fs::create_directories(m_cfg.saved_dir, ec);
    const std::string stem_base =
        std::to_string(job.height) + "-" + hash_display(job.hash, 16) + "-";
    fs::path stem;
    for (uint64_t n = job.id;; ++n) {
        stem = fs::path(m_cfg.saved_dir) / (stem_base + std::to_string(n));
        fs::path bin = stem;
        bin += ".bin";
        if (!fs::exists(bin, ec)) break;
    }
    Saved saved;
    const auto write_file = [&](const char* ext, const char* data, size_t size) {
        fs::path p = stem;
        p += ext;
        std::ofstream f(p, std::ios::binary | std::ios::trunc);
        if (!f) return;
        f.write(data, static_cast<std::streamsize>(size));
        if (!f) return;
        saved.paths.push_back(p.string());
        saved.bytes += size;
    };
    write_file(".bin", reinterpret_cast<const char*>(job.bytes.data()), job.bytes.size());
    const std::string peer = "peer=" + job.peer + "\nsource=" + mweb_source_name(job.source)
                           + "\nheight=" + std::to_string(job.height) + "\nhash="
                           + hash_display(job.hash, 64) + "\nverdict=" + verdict + "\n";
    write_file(".peer", peer.data(), peer.size());
    if (!err_text.empty()) write_file(".err", err_text.data(), err_text.size());
    if (saved.paths.empty()) return;
    m_saved_bytes += saved.bytes;
    m_saved.push_back(std::move(saved));
    // Cap: files AND bytes; the oldest go first.
    while (!m_saved.empty()
           && (m_saved.size() > m_cfg.saved_max_files || m_saved_bytes > m_cfg.saved_max_bytes)) {
        for (const auto& p : m_saved.front().paths) fs::remove(p, ec);
        m_saved_bytes -= std::min(m_saved_bytes, m_saved.front().bytes);
        m_saved.pop_front();
    }
}

void MwebAdvisor::disable(const std::string& why)
{
    std::deque<Job> left;
    {
        std::lock_guard<std::mutex> lk(m_mu);
        m_disabled.store(true);
        left.swap(m_queue);
        m_queued_bytes = 0;
        for (const Job& j : left) release_entry_locked(j.hash, j.source);
    }
    for (const Job& j : left) m_c.not_checked[static_cast<size_t>(j.source)].fetch_add(1);
    {
        std::lock_guard<std::mutex> lk(m_stats_mu);
        m_disabled_reason = why;
    }
}

#if defined(LTC_MWEB_ADVISOR_SPAWN)

// ─── Linux: the I/O thread and the helper processes ─────────────────────────

namespace {

int sys_kill(int pid, int sig)
{
    return ::kill(static_cast<pid_t>(pid), sig);
}

int sys_wait(int pid, int* status, int options)
{
    return static_cast<int>(::waitpid(static_cast<pid_t>(pid), status, options));
}

bool resource_errno(int e)
{
    return e == EMFILE || e == ENFILE || e == EAGAIN || e == ENOMEM;
}

// The four fds of a spawn must not be 0-3, the child's targets.
int lift_fd(int fd)
{
    if (fd >= 4) return fd;
    const int n = ::fcntl(fd, F_DUPFD_CLOEXEC, 4);
    const int saved = errno;
    ::close(fd);
    errno = saved;
    return n;
}

std::string status_text(int status)
{
    if (WIFEXITED(status)) return "exit " + std::to_string(WEXITSTATUS(status));
    if (WIFSIGNALED(status)) return "signal " + std::to_string(WTERMSIG(status));
    return "status " + std::to_string(status);
}

} // namespace

MwebAdvisor::MwebAdvisor(Config cfg)
    : m_cfg(std::move(cfg))
{
    if (m_cfg.hooks.kill_fn == nullptr) m_cfg.hooks.kill_fn = &sys_kill;
    if (m_cfg.hooks.wait_fn == nullptr) m_cfg.hooks.wait_fn = &sys_wait;
    if (m_cfg.helper_path.empty() || ::access(m_cfg.helper_path.c_str(), X_OK) != 0) {
        m_disabled_reason = "helper missing or not executable: " + m_cfg.helper_path;
        return;
    }
    m_event = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (m_event < 0) {
        m_disabled_reason = std::string("eventfd: ") + std::strerror(errno);
        return;
    }
    try {
        seed_saved();
    } catch (...) {
    }
    m_thread = std::thread([this] {
        io_main();
        m_io_done.store(true);
    });
    m_available.store(true);
}

void MwebAdvisor::signal_event() noexcept
{
    if (m_event < 0) return;
    const uint64_t one = 1;
    (void)!::write(m_event, &one, sizeof one);
}

void MwebAdvisor::wait_event(long timeout_ms)
{
    struct pollfd p = {m_event, POLLIN, 0};
    const int timeout = timeout_ms < 0 ? -1 : static_cast<int>(std::min<long>(timeout_ms, INT_MAX));
    if (::poll(&p, 1, timeout) > 0) {
        uint64_t v = 0;
        while (::read(m_event, &v, sizeof v) > 0) {
        }
    }
}

// The catch path's 1 s wait: syscalls and atomics only. A stop ends it.
void MwebAdvisor::catch_wait() noexcept
{
    struct timespec start = {0, 0};
    ::clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        if (m_stopping.load()) return;
        struct timespec now = {0, 0};
        ::clock_gettime(CLOCK_MONOTONIC, &now);
        const long elapsed =
            (now.tv_sec - start.tv_sec) * 1000L + (now.tv_nsec - start.tv_nsec) / 1000000L;
        if (elapsed >= 1000) return;
        struct pollfd p = {m_event, POLLIN, 0};
        if (::poll(&p, 1, static_cast<int>(1000 - elapsed)) > 0) {
            uint64_t v = 0;
            while (::read(m_event, &v, sizeof v) > 0) {
            }
        }
    }
}

// Kills (only a live, not yet reaped pid > 0), reaps and closes. No lock,
// no allocation, no log: it runs in the catch path.
void MwebAdvisor::abandon(Running& r) noexcept
{
    if (r.pid > 0 && !r.reaped) {
        m_cfg.hooks.kill_fn(r.pid, SIGKILL);
        int status = 0;
        while (m_cfg.hooks.wait_fn(r.pid, &status, 0) < 0 && errno == EINTR) {
        }
        r.reaped = true;
    }
    if (r.sock >= 0) {
        ::close(r.sock);
        r.sock = -1;
    }
    if (r.err >= 0) {
        ::close(r.err);
        r.err = -1;
    }
    if (r.active) r.abandoned = true;
}

// The rest of an abandoned job, on the next pass inside the try.
void MwebAdvisor::finish_abandoned()
{
    if (!m_running.abandoned) return;
    throw_point(kFinishAbandoned);
    {
        std::lock_guard<std::mutex> lk(m_mu);
        release_entry_locked(m_running.hash, m_running.source);
    }
    m_c.not_checked[static_cast<size_t>(m_running.source)].fetch_add(1);
    warn("io_error", std::string("libmw check of a copy of block ")
                         + hash_display(m_running.hash, 16) + " (" + mweb_source_name(m_running.source)
                         + "): not checked, node-side I/O exception (io_error)");
    m_running = Running{};
}

void MwebAdvisor::io_main() noexcept
{
    while (!m_stopping.load()) {
        try {
            finish_abandoned();
            step();
        } catch (...) {
            abandon(m_running);
            m_c.io_error.fetch_add(1);
            catch_wait();
        }
    }
    abandon(m_running);
    try {
        finish_abandoned();
        std::deque<Job> left;
        {
            std::lock_guard<std::mutex> lk(m_mu);
            left.swap(m_queue);
            m_queued_bytes = 0;
        }
        for (const Job& j : left) m_c.not_checked[static_cast<size_t>(j.source)].fetch_add(1);
    } catch (...) {
    }
}

void MwebAdvisor::step()
{
    if (m_disabled.load()) {
        wait_event(-1);
        return;
    }
    const auto now = Clock::now();
    if (now < m_next_spawn_at) {
        wait_event(static_cast<long>(ms_between(now, m_next_spawn_at)) + 1);
        return;
    }
    if (m_cfg.hooks.before_pop != nullptr) m_cfg.hooks.before_pop();
    std::optional<Job> job = pop();
    if (!job) {
        wait_event(-1);
        return;
    }
    run_job(*job);
}

namespace {

enum class Io { Done, Eof, Timeout, Stopped };

struct StderrText {
    std::string kept;
    uint64_t dropped = 0;
};

} // namespace

// One job, from the spawn to the reap. Everything here runs on the I/O
// thread; the queue mutex is taken only for the table update at the end.
void MwebAdvisor::run_job(Job& job)
{
    Running& r = m_running;
    r = Running{};
    r.active = true;
    r.hash = job.hash;
    r.source = job.source;
    m_c.jobs_run.fetch_add(1);
    StderrText err;
    int exit_status = 0;
    bool have_status = false;

    const auto read_stderr = [&]() {
        char buf[65536];
        while (r.err >= 0) {
            const ssize_t n = ::read(r.err, buf, sizeof buf);
            if (n > 0) {
                const size_t room = m_cfg.stderr_keep > err.kept.size()
                                  ? m_cfg.stderr_keep - err.kept.size() : 0;
                const size_t keep = std::min(room, static_cast<size_t>(n));
                err.kept.append(buf, keep);
                if (static_cast<size_t>(n) > keep) {
                    err.dropped += static_cast<size_t>(n) - keep;
                    m_c.stderr_dropped_bytes.fetch_add(static_cast<size_t>(n) - keep);
                }
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
            ::close(r.err);
            r.err = -1;
        }
    };

    // Waits for `events` on the socket until the deadline or a stop,
    // reading the helper's stderr meanwhile.
    const auto wait_sock = [&](short events, Clock::time_point deadline) -> Io {
        for (;;) {
            if (m_stopping.load()) return Io::Stopped;
            const auto now = Clock::now();
            if (now >= deadline) return Io::Timeout;
            struct pollfd fds[3];
            fds[0] = {r.sock, events, 0};
            fds[1] = {m_event, POLLIN, 0};
            nfds_t n = 2;
            if (r.err >= 0) fds[n++] = {r.err, POLLIN, 0};
            const long left = static_cast<long>(ms_between(now, deadline)) + 1;
            const int rc = ::poll(fds, n, static_cast<int>(std::min<long>(left, INT_MAX)));
            if (rc < 0) {
                if (errno == EINTR) continue;
                throw std::system_error(errno, std::generic_category(), "poll");
            }
            if (fds[1].revents != 0) {
                uint64_t v = 0;
                while (::read(m_event, &v, sizeof v) > 0) {
                }
            }
            if (n == 3 && fds[2].revents != 0) read_stderr();
            if (fds[0].revents != 0) return Io::Done;
        }
    };

    const auto read_exact = [&](uint8_t* p, size_t size, Clock::time_point deadline) -> Io {
        size_t got = 0;
        while (got < size) {
            const ssize_t n = ::recv(r.sock, p + got, size - got, 0);
            if (n > 0) {
                got += static_cast<size_t>(n);
                continue;
            }
            if (n == 0) return Io::Eof;
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                const Io w = wait_sock(POLLIN, deadline);
                if (w != Io::Done) return w;
                continue;
            }
            if (errno == ECONNRESET) return Io::Eof;
            throw std::system_error(errno, std::generic_category(), "recv");
        }
        return Io::Done;
    };

    // send() with MSG_NOSIGNAL only: a dead helper gives EPIPE, never SIGPIPE.
    const auto send_all = [&](const uint8_t* p, size_t size, Clock::time_point deadline) -> Io {
        size_t sent = 0;
        while (sent < size) {
            const ssize_t n = ::send(r.sock, p + sent, size - sent, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (n >= 0) {
                sent += static_cast<size_t>(n);
                continue;
            }
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                const Io w = wait_sock(POLLOUT, deadline);
                if (w != Io::Done) return w;
                continue;
            }
            if (errno == EPIPE || errno == ECONNRESET) return Io::Eof;
            throw std::system_error(errno, std::generic_category(), "send");
        }
        return Io::Done;
    };

    // Kill before reap, one reaper: only a pid > 0 that was not waited for.
    const auto kill_reap = [&]() {
        if (r.pid > 0 && !r.reaped) {
            m_cfg.hooks.kill_fn(r.pid, SIGKILL);
            for (;;) {
                int st = 0;
                const int rc = m_cfg.hooks.wait_fn(r.pid, &st, 0);
                if (rc == r.pid) {
                    exit_status = st;
                    have_status = true;
                    break;
                }
                if (rc < 0 && errno == EINTR) continue;
                break;
            }
            r.reaped = true;
        }
    };

    const auto close_fds = [&]() {
        read_stderr();
        if (r.sock >= 0) {
            ::close(r.sock);
            r.sock = -1;
        }
        if (r.err >= 0) {
            ::close(r.err);
            r.err = -1;
        }
    };

    const auto exit_text = [&]() -> std::string {
        return have_status ? status_text(exit_status) : std::string("unknown");
    };

    const auto set_last_exit = [&]() {
        std::lock_guard<std::mutex> lk(m_stats_mu);
        m_last_exit = exit_text();
    };

    const auto backoff = [&](uint32_t n) {
        const size_t i = std::min<size_t>(std::max<uint32_t>(n, 1u), m_cfg.backoff.size()) - 1;
        m_next_spawn_at = Clock::now() + m_cfg.backoff[i];
        if (m_cfg.hooks.on_backoff != nullptr) m_cfg.hooks.on_backoff(m_cfg.backoff[i]);
    };

    // Back to the queue front, under the same limits.
    const auto requeue = [&]() {
        std::lock_guard<std::mutex> lk(m_mu);
        if (m_stopping.load() || m_disabled.load()) {
            release_entry_locked(job.hash, job.source);
            m_c.not_checked[static_cast<size_t>(job.source)].fetch_add(1);
            return;
        }
        push_locked(std::move(job), true);
        enforce_limits_locked();
    };

    const auto stopped = [&]() {
        kill_reap();
        close_fds();
        m_c.not_checked[static_cast<size_t>(job.source)].fetch_add(1);
        r = Running{};
    };

    const auto start_failure = [&](const std::string& why) {
        kill_reap();
        close_fds();
        if (have_status) set_last_exit();
        r = Running{};
        m_c.start_failed.fetch_add(1);
        const uint32_t n = m_c.start_in_a_row.fetch_add(1) + 1;
        std::string line = "libmw helper start failure " + std::to_string(n) + " in a row: " + why;
        if (!err.kept.empty()) line += "; stderr: " + mc::cut_message(err.kept);
        if (n >= m_cfg.start_failures_to_disable) {
            {
                std::lock_guard<std::mutex> lk(m_mu);
                release_entry_locked(job.hash, job.source);
            }
            m_c.not_checked[static_cast<size_t>(job.source)].fetch_add(1);
            disable(std::to_string(n) + " start failures in a row: " + why);
            warn("start_failed", line + "; the advisor is off until the node restarts");
            return;
        }
        requeue();
        backoff(n);
        warn("start_failed", line);
    };

    // ── Spawn ──
    const auto t_spawn = Clock::now();
    int spawn_errno = 0;
    {
        const std::string pid_arg = std::to_string(::getpid());
        const std::string cap_arg = std::to_string(m_cfg.as_cap);
        const std::string ver_arg = std::to_string(static_cast<unsigned>(mc::kProtocolVersion));
        char* argv[] = {const_cast<char*>(m_cfg.helper_path.c_str()), const_cast<char*>(pid_arg.c_str()),
                        const_cast<char*>(cap_arg.c_str()), const_cast<char*>(ver_arg.c_str()), nullptr};
        // The helper gets an empty environment: nothing it reads comes
        // from the node's.
        char* envp[] = {nullptr};
        int sv[2] = {-1, -1};
        int ep[2] = {-1, -1};
        const auto close_all = [&]() {
            for (int fd : {sv[0], sv[1], ep[0], ep[1]})
                if (fd >= 0) ::close(fd);
        };
        int rc = 0;
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            rc = errno;
        } else if (::pipe2(ep, O_CLOEXEC) != 0) {
            rc = errno;
        } else {
            for (int* fd : {&sv[0], &sv[1], &ep[0], &ep[1]}) {
                *fd = lift_fd(*fd);
                if (*fd < 0 && rc == 0) rc = errno;
            }
        }
        if (rc == 0) {
            posix_spawn_file_actions_t fa;
            posix_spawnattr_t at;
            rc = ::posix_spawn_file_actions_init(&fa);
            if (rc == 0) {
                rc = ::posix_spawnattr_init(&at);
                if (rc == 0) {
                    sigset_t all, none;
                    sigfillset(&all);
                    sigdelset(&all, SIGKILL);
                    sigdelset(&all, SIGSTOP);
                    sigemptyset(&none);
                    if (rc == 0) rc = ::posix_spawn_file_actions_adddup2(&fa, sv[1], mc::kJobFd);
                    if (rc == 0) rc = ::posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
                    if (rc == 0) rc = ::posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
                    if (rc == 0) rc = ::posix_spawn_file_actions_adddup2(&fa, ep[1], 2);
                    if (rc == 0) rc = ::posix_spawn_file_actions_addclosefrom_np(&fa, mc::kJobFd + 1);
                    if (rc == 0)
                        rc = ::posix_spawnattr_setflags(
                            &at, POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK);
                    if (rc == 0) rc = ::posix_spawnattr_setpgroup(&at, 0);
                    if (rc == 0) rc = ::posix_spawnattr_setsigdefault(&at, &all);
                    if (rc == 0) rc = ::posix_spawnattr_setsigmask(&at, &none);
                    pid_t pid = -1;
                    if (rc == 0) rc = ::posix_spawn(&pid, m_cfg.helper_path.c_str(), &fa, &at, argv, envp);
                    if (rc == 0) {
                        r.pid = static_cast<int>(pid);
                        r.reaped = false;
                    }
                    ::posix_spawnattr_destroy(&at);
                }
                ::posix_spawn_file_actions_destroy(&fa);
            }
        }
        if (rc == 0) {
            // The child's ends close at once, so a dead helper gives EOF.
            ::close(sv[1]);
            ::close(ep[1]);
            r.sock = sv[0];
            r.err = ep[0];
            ::fcntl(r.sock, F_SETFL, ::fcntl(r.sock, F_GETFL) | O_NONBLOCK);
            ::fcntl(r.err, F_SETFL, ::fcntl(r.err, F_GETFL) | O_NONBLOCK);
        } else {
            close_all();
            spawn_errno = rc;
        }
    }
    if (spawn_errno != 0) {
        if (resource_errno(spawn_errno)) {
            // Peers can push the node toward its fd limit: counted apart,
            // never a start failure.
            kill_reap();
            r = Running{};
            m_c.spawn_resource.fetch_add(1);
            requeue();
            backoff(++m_resource_in_a_row);
            warn("spawn_resource", std::string("libmw helper spawn: ") + std::strerror(spawn_errno)
                                       + " (spawn_resource; the job is queued again)");
            return;
        }
        start_failure(std::string("spawn: ") + std::strerror(spawn_errno));
        return;
    }
    throw_point(kAfterSpawn);

    // ── ready ──
    uint8_t ready_bytes[mc::kReadySize];
    Io w = read_exact(ready_bytes, sizeof ready_bytes, t_spawn + m_cfg.ready_deadline);
    if (w == Io::Stopped) return stopped();
    if (w != Io::Done) {
        if (w == Io::Eof) {
            kill_reap();
            start_failure("exited before ready (" + exit_text() + ")");
        } else {
            start_failure("no ready within " + std::to_string(m_cfg.ready_deadline.count()) + " ms");
        }
        return;
    }
    mc::Ready ready;
    if (!mc::decode_ready(ready_bytes, ready)) return start_failure("ready message does not parse");
    if (ready.version != mc::kProtocolVersion)
        return start_failure("protocol version " + std::to_string(ready.version) + ", expected "
                             + std::to_string(mc::kProtocolVersion));
    // A good ready resets both in-a-row counts.
    m_c.start_in_a_row.store(0);
    m_resource_in_a_row = 0;
    if (ready.cap_off == mc::CapOff::Sanitizer) m_c.cap_off_sanitizer.fetch_add(1);
    if (ready.cap_off == mc::CapOff::VmSize) m_c.cap_off_vm_size.fetch_add(1);
    {
        std::lock_guard<std::mutex> lk(m_stats_mu);
        m_have_ready = true;
        m_ready_oom = ready.oom_score_adj;
        m_ready_as_cap = ready.as_cap;
        m_ready_cap_off = cap_off_name(ready.cap_off);
    }
    const auto t_ready = Clock::now();
    atomic_max(m_c.spawn_ms_max, ms_between(t_spawn, t_ready));
    throw_point(kAfterReady);

    // ── Request, reply ── 60 s from ready, the wait for the exit included.
    const auto deadline = t_ready + m_cfg.job_deadline;
    enum class End { Replied, Timeout, Died, ReplyBad };
    End end = End::Replied;
    mc::Reply reply;
    {
        mc::RequestHeader h;
        h.job_id = job.id;
        h.kind = job.kind;
        h.expected_header_hash = job.expected;
        if (job.kind == mc::Kind::BlockSums) h.prev_kernel_offset = job.prev_offset;
        h.length = static_cast<uint32_t>(job.bytes.size());
        if (job.p2) {
            h.p2 = true;
            h.trailer_length = static_cast<uint32_t>(job.trailer.size());
            h.pegout_feature_height = job.net.pegout_feature_height;
            h.extradata_feature_height = job.net.extradata_feature_height;
            h.has_frozen = job.net.has_frozen;
            h.frozen_id = job.net.frozen_id;
        }
        const auto hb = mc::encode_request_header(h);
        w = send_all(hb.data(), hb.size(), deadline);
        if (w == Io::Done) {
            throw_point(kMidSend);
            w = send_all(job.bytes.data(), job.bytes.size(), deadline);
        }
        if (w == Io::Done && !job.trailer.empty())
            w = send_all(job.trailer.data(), job.trailer.size(), deadline);
        uint8_t fixed[mc::kReplyFixedSize];
        size_t message_len = 0;
        if (w == Io::Done) w = read_exact(fixed, sizeof fixed, deadline);
        if (w == Io::Done) {
            if (!mc::decode_reply_fixed(fixed, reply, message_len) || reply.job_id != job.id) {
                end = End::ReplyBad;
            } else if (message_len > 0) {
                std::string msg(message_len, '\0');
                w = read_exact(reinterpret_cast<uint8_t*>(msg.data()), message_len, deadline);
                reply.message = std::move(msg);
            }
        }
        if (w == Io::Stopped) return stopped();
        if (end == End::Replied) {
            if (w == Io::Eof) end = End::Died;
            if (w == Io::Timeout) end = End::Timeout;
        }
    }

    // ── Exit and reap ──
    bool late = false;
    if (end == End::Replied) {
        throw_point(kAfterReply);
        // EOF on fd 3, then the exit itself, within what is left.
        Io e = Io::Done;
        for (;;) {
            uint8_t scratch[4096];
            const ssize_t n = ::recv(r.sock, scratch, sizeof scratch, 0);
            if (n > 0) continue;
            if (n == 0) break;
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                e = wait_sock(POLLIN, deadline);
                if (e != Io::Done) break;
                continue;
            }
            break;   // ECONNRESET and the like: the helper is gone
        }
        throw_point(kBeforeWait);
        bool exited = false;
        if (e == Io::Done) {
            for (;;) {
                int st = 0;
                const int rc = m_cfg.hooks.wait_fn(r.pid, &st, WNOHANG);
                if (rc == r.pid) {
                    exit_status = st;
                    have_status = true;
                    r.reaped = true;
                    exited = true;
                    break;
                }
                if (rc < 0 && errno == EINTR) continue;
                if (rc < 0) {
                    r.reaped = true;
                    exited = true;
                    break;
                }
                if (Clock::now() >= deadline || m_stopping.load()) break;
                ::poll(nullptr, 0, 1);
            }
        }
        if (!exited) {
            // The verdict stands; a helper that does not exit after its
            // reply is a helper defect.
            late = true;
            kill_reap();
        }
    } else {
        kill_reap();
        set_last_exit();
    }
    close_fds();
    const auto t_end = Clock::now();
    r = Running{};

    // ── Record ──
    const uint64_t total_ms = ms_between(t_spawn, t_end);
    m_c.last_ms.store(total_ms);
    atomic_max(m_c.max_ms, total_ms);
    if (late) {
        m_c.exit_late.fetch_add(1);
        set_last_exit();
    }

    // The verdict counters are bumped last, on every way out of this
    // block: a reader that sees one sees the entry state, the saved copy
    // and last_not_ok_copy of that job.
    std::atomic<uint64_t>* counter = nullptr;
    std::atomic<uint64_t>* sums_counter = nullptr;
    struct PublishLast {
        std::atomic<uint64_t>* const* c;
        std::atomic<uint64_t>* const* sc;
        ~PublishLast()
        {
            if (*c != nullptr) (*c)->fetch_add(1);
            if (*sc != nullptr) (*sc)->fetch_add(1);
        }
    } publish_last{&counter, &sums_counter};
    std::string verdict = "ok";
    bool not_ok = false;
    int code = 0;
    std::string message;
    switch (end) {
    case End::Replied:
        atomic_max(m_c.vm_peak_kb_max, reply.vm_peak_kb);
        atomic_max(m_c.rss_hwm_kb_max, reply.vm_hwm_kb);
        message = reply.message;
        code = reply.code;
        if (reply.binding == mc::Binding::Mismatch) {
            counter = &m_c.binding_mismatch;
            verdict = "binding_mismatch";
            not_ok = true;
            message = "c2pool header hash " + bytes_hex(job.expected) + " != libmw header hash "
                    + bytes_hex(reply.header_hash)
                    + ": c2pool and libmw parsed the header differently (stop and look)";
        } else if (reply.verdict == mc::kVerdictOk) {
            counter = &m_c.copies_ok;
            switch (reply.sums) {
            case mc::Sums::Ok: sums_counter = &m_c.copies_sums_ok; break;
            case mc::Sums::Skipped: sums_counter = &m_c.copies_sums_skipped; break;
            case mc::Sums::Bad:
                sums_counter = &m_c.copies_sums_bad;
                verdict = "sums_bad";
                code = reply.sums_code;
                not_ok = true;
                break;
            case mc::Sums::Fault:
                sums_counter = &m_c.copies_sums_fault;
                verdict = "sums_fault";
                not_ok = true;
                break;
            case mc::Sums::NotRun: break;
            }
        } else if (reply.verdict == mc::kVerdictBad) {
            not_ok = true;
            if (reply.code == 1) {
                counter = &m_c.copies_bad_rule;
                verdict = "bad_rule";
            } else if (reply.code == 2) {
                counter = &m_c.copies_bad_parse;
                verdict = "bad_parse";
            } else {
                counter = &m_c.copies_bad_crypto;
                verdict = "bad_crypto";
            }
        } else {
            counter = &m_c.copies_fault;
            verdict = "fault";
            not_ok = true;
        }
        break;
    case End::Timeout:
        counter = &m_c.timeout;
        verdict = "timeout";
        not_ok = true;
        message = "no reply within " + std::to_string(m_cfg.job_deadline.count()) + " ms of ready";
        break;
    case End::Died:
        counter = &m_c.helper_died;
        verdict = "helper_died";
        not_ok = true;
        message = "helper ended before its reply (" + exit_text() + ")";
        break;
    case End::ReplyBad:
        counter = &m_c.reply_bad;
        verdict = "reply_bad";
        not_ok = true;
        message = "reply does not parse or names another job";
        break;
    }

    // P2: one verdict from the node pass, this reply and the parent.
    p2::Verdict p2v;
    if (job.p2) {
        const p2::Cause no_reply = end == End::Timeout ? p2::Cause::Timeout
                                 : end == End::Died    ? p2::Cause::HelperDied
                                                       : p2::Cause::ReplyBad;
        p2v = combine(job, end == End::Replied, no_reply, reply);
    }

    {
        std::lock_guard<std::mutex> lk(m_mu);
        auto it = m_table.find(job.hash);
        if (it != m_table.end() && job.source != MwebSource::Recheck) {
            it->second.first_done = true;
            it->second.first_not_ok = not_ok;
            if (job.p2) {
                it->second.p2_final = true;
                it->second.p2_bad = p2::block_bad(p2v);
            }
        }
    }

    const std::string where = "a copy of block " + hash_display(job.hash, 16) + " h="
                            + std::to_string(job.height) + " from " + job.peer + " ("
                            + mweb_source_name(job.source) + ")";
    if (job.p2) record_p2(p2v, where, true);
    if (!not_ok) {
        LOG_DEBUG_COIND << "[MWEB-V1] libmw verdict on " << where << ": Ok, sums "
                        << (reply.sums == mc::Sums::Ok ? "ok" : "skipped") << ", " << total_ms
                        << " ms, VmPeak " << reply.vm_peak_kb << " kB";
        return;
    }
    save_copy(job, verdict, err.kept);
    {
        std::lock_guard<std::mutex> lk(m_stats_mu);
        m_last_not_ok.set = true;
        m_last_not_ok.height = job.height;
        m_last_not_ok.hash = hash_display(job.hash, 64);
        m_last_not_ok.peer = job.peer;
        m_last_not_ok.source = mweb_source_name(job.source);
        m_last_not_ok.verdict = verdict;
        m_last_not_ok.code = code;
        m_last_not_ok.message = mc::cut_message(!err.kept.empty() && message.empty()
                                                    ? err.kept : message);
        m_last_not_ok.recheck = job.source == MwebSource::Recheck;
    }
    std::string line = verdict == "binding_mismatch" ? "libmw binding mismatch on " + where + ": "
                     : "libmw verdict on " + where + ": ";
    if (verdict == "binding_mismatch") {
        line += message;
    } else if (end == End::Replied) {
        line += (reply.verdict == mc::kVerdictFault ? "Fault" : "Bad");
        line += " code=" + std::to_string(code) + " " + verdict + " " + mc::cut_message(message);
    } else {
        line += verdict + ": " + message;
    }
    if (late) line += " (exit_late)";
    warn(verdict, line);
}

// ─── P2: one verdict per copy (§7 of the P2 note) ──────────────────────────

p2::Verdict MwebAdvisor::combine(const Job& job, bool replied, p2::Cause no_reply_cause,
                                 const mc::Reply& reply)
{
    const p2::NodeData& d = job.node;
    if (d.pre_p2_bad || d.parse_bad) return p2::node_only_verdict(d, p2::Cause::None);
    p2::States s = d.states;
    if (d.pre_activation || d.no_pin_no_mweb) return p2::walk(s);
    // A node failure at #1-#7 is decided before any helper rule.
    const int node_first = p2::first_failed(s);
    const bool node_final = node_first >= 1 && node_first <= 7;

    p2::Amounts am;
    p2::Cause helper_cause = no_reply_cause;
    // The helper's state of rule `n` at helper step `step`: Unset when the
    // helper stopped at an earlier failing rule (the walk stops there).
    const auto helper_state = [&](int n, int step) -> p2::RuleState {
        p2::RuleState h;
        if (!replied) {
            h.st = p2::St::NotRun;
            h.cause = no_reply_cause;
        } else if (reply.rule != 0 && reply.rule < n) {
            h.st = p2::St::Unset;
        } else if ((reply.steps_done & mc::step_bit(step)) != 0) {
            if (reply.rule == n) {
                h.st = p2::St::Fail;
                h.reason = p2::rule_info(n).reason;
            } else {
                h.st = p2::St::Pass;
            }
        } else {
            h.st = p2::St::NotRun;
            h.cause = p2::Cause::HelperFault;
        }
        return h;
    };
    // #8 and #10 have a node half and a helper half: either failing fails
    // the rule; a helper half that did not run leaves it not run.
    const auto merge = [&](int n, const p2::RuleState& h) {
        p2::RuleState& r = s[n];
        if (r.st == p2::St::Fail) return;
        if (h.st == p2::St::Fail || h.st == p2::St::NotRun || r.st == p2::St::Unset) r = h;
    };

    if (replied) {
        const bool parsed = (reply.steps_done & mc::step_bit(1)) != 0;
        if (!parsed && reply.fault_step == 0) {
            // c2pool parsed the bytes and libmw did not: litecoind would
            // not deserialize the block.
            p2::Verdict v;
            v.kind = p2::Kind::ParseBad;
            v.detail = "libmw parse: " + mc::cut_message(reply.message);
            return v;
        }
        // Values libmw never returns (TxBody.cpp:52-89; Kernel.h:141-162):
        // the reply is not trusted.
        const bool amounts_done = (reply.steps_done & mc::step_bit(7)) != 0;
        const bool fee_bad = amounts_done && reply.fee_present && !p2::money_range(reply.fee);
        const bool supply_bad = amounts_done && reply.supply_present
            && (reply.supply_change < -p2::kMaxMoney || reply.supply_change > p2::kMaxMoney);
        const bool frozen_bad = reply.frozen_hit != (reply.rule == 22)
            || (reply.frozen_hit && !job.net.has_frozen);
        if (fee_bad || supply_bad || frozen_bad) {
            if (node_final) return p2::walk(s);
            p2::Verdict v;
            v.kind = p2::Kind::ProtoBad;
            v.detail = fee_bad ? "fee out of range" : supply_bad ? "supply change out of range"
                                                                 : "frozen flag without rule #22";
            return v;
        }
        helper_cause = p2::Cause::HelperFault;
        am.ran = amounts_done;
        am.fee_present = reply.fee_present;
        am.fee = reply.fee;
        am.supply_present = reply.supply_present;
        am.supply_change = reply.supply_change;
    }
    merge(8, helper_state(8, 2));
    merge(10, helper_state(10, 3));
    s[11] = helper_state(11, 4);
    s[12] = helper_state(12, 4);
    s[15] = helper_state(15, 5);
    s[22] = helper_state(22, 8);

    // The parent rules (§3): the parent's entry, when it is final and its
    // own verdict does not fail every copy of it (block_bad).
    p2::ParentData parent;
    const p2::ParentData* pp = nullptr;
    p2::Cause pc = p2::Cause::ParentMissing;
    {
        std::lock_guard<std::mutex> lk(m_mu);
        auto it = m_table.find(d.prev_block);
        if (it == m_table.end() || !it->second.has_hogex) {
            pc = p2::Cause::ParentMissing;
        } else if (!it->second.p2_final) {
            pc = p2::Cause::ParentPending;
        } else if (it->second.p2_bad) {
            pc = p2::Cause::ParentBad;
        } else {
            parent.hogex_txid = it->second.hogex_txid;
            parent.mweb_amount = it->second.mweb_amount;
            pp = &parent;
        }
    }
    p2::parent_rules(d, pp, pc, am, replied ? p2::Cause::HelperFault : helper_cause, s);
    return p2::walk(s);
}

#else  // !LTC_MWEB_ADVISOR_SPAWN

// ─── Other platforms: no helper, the advisor reports available=false ───────

MwebAdvisor::MwebAdvisor(Config cfg)
    : m_cfg(std::move(cfg))
{
    m_disabled_reason = "the MWEB check helper is not built for this platform";
}

void MwebAdvisor::signal_event() noexcept
{
}

#endif

} // namespace coin
} // namespace ltc
