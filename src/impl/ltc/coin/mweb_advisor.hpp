// SPDX-License-Identifier: AGPL-3.0-or-later
// Advisory libmw verdict on copies of MWEB blocks (#2137).
//
// P2 (mweb_p2.hpp): a post may carry the node pass of its block. The helper
// then also runs P2's libmw rules, and combine() gives one P2 verdict per
// copy: the node rules, the helper rules and the parent rules (#16-#21,
// against the parent's HogEx data in this advisor's per-hash table), walked
// in litecoind's order. It is logged and counted like the V1 verdict.
//
// When MWEBTracker::update() takes a block as the new MWEB state at a
// tagged site, it posts a copy of the block's MWEB bytes here. A helper
// process (c2pool-ltc-mweb-check, one per job) runs libmw on that copy and
// replies. The verdict is logged and counted as a verdict on that copy,
// never on the block, and it changes nothing else: not update()'s result
// or state, not templates, relay, the mempool or peer handling.
//
// Threads: post() and maybe_recheck() run on the caller's thread and only
// copy and queue; one I/O thread spawns, talks to, kills and reaps the
// helpers. Every failure of a helper ends one job, never the node.
//
// Standard library only, so mweb_builder.hpp can include it.
#pragma once

#include "../mweb_check/mweb_check_protocol.hpp"
#include "mweb_p2.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

namespace ltc {
namespace coin {

// Where update() took the block (the four tagged sites), or a recheck.
enum class MwebSource : uint8_t { Tip = 0, Dup = 1, Gap = 2, Normal = 3, Recheck = 4 };
constexpr size_t kMwebSourceCount = 5;
const char* mweb_source_name(MwebSource s) noexcept;

struct MwebAdviceTag {
    MwebSource source = MwebSource::Normal;
    std::string_view peer;
};

using MwebHash = std::array<uint8_t, 32>;

// What update() hands over with a copy.
struct MwebPost {
    MwebHash block_hash{};            // uint256 bytes as stored
    uint32_t height = 0;
    MwebHash expected_header_hash{};  // the MWEB header hash the HogEx commits to
    // The parent rule: set only when the state held before this block is
    // its parent.
    // The job is then block+sums; otherwise block only.
    bool has_prev_offset = false;
    MwebHash prev_kernel_offset{};
    // P2: the node pass of the block (copied by post(); nullptr: a V1-only
    // job, no P2 verdict) and the network's P2 values.
    const p2::NodeData* p2 = nullptr;
    p2::NetParams net;
};

struct MwebSourceStats {
    uint64_t posted = 0;
    uint64_t dup_skipped = 0;
    uint64_t dropped = 0;
    uint64_t not_checked = 0;
};

struct MwebNotOkCopy {
    bool set = false;
    uint32_t height = 0;
    std::string hash;      // display hex
    std::string peer;
    std::string source;
    std::string verdict;   // bad_rule, bad_parse, ..., timeout, helper_died, reply_bad
    int code = 0;
    std::string message;
    bool recheck = false;
};

// P2 verdicts per copy (§10 of the P2 note).
struct MwebP2Stats {
    uint64_t no_p2_rule_failed = 0;
    std::map<std::string, uint64_t> rule_bad;           // "#:reason"
    std::map<std::string, uint64_t> rule_bad_partial;   // "#:reason"
    std::map<std::string, uint64_t> rule_not_run;       // "#:cause", every not_run rule
    std::map<std::string, uint64_t> pre_p2;             // the rule 4-6 reason
    uint64_t parse_bad = 0;
    uint64_t proto_bad = 0;
};

struct MwebAdvisorStats {
    bool available = false;
    std::string disabled_reason;
    // Per copy.
    uint64_t copies_ok = 0, copies_bad_rule = 0, copies_bad_parse = 0, copies_bad_crypto = 0,
             copies_fault = 0, copies_sums_ok = 0, copies_sums_bad = 0, copies_sums_fault = 0,
             copies_sums_skipped = 0;
    uint64_t binding_mismatch = 0, oversize = 0, timeout = 0, helper_died = 0, reply_bad = 0,
             exit_late = 0, start_failed = 0, spawn_resource = 0, post_failed = 0, io_error = 0;
    std::string last_exit;
    uint64_t cap_off_sanitizer = 0, cap_off_vm_size = 0;
    uint64_t recheck_early = 0, stderr_dropped_bytes = 0;
    uint32_t start_failures_in_a_row = 0;
    bool have_ready = false;
    int32_t ready_oom_score_adj = 0;
    uint64_t ready_as_cap = 0;
    std::string ready_cap_off;   // "", "sanitizer" or "vm_size"
    std::array<MwebSourceStats, kMwebSourceCount> per_source{};
    uint64_t rechecks = 0;
    uint64_t spawn_ms_max = 0, last_ms = 0, max_ms = 0, vm_peak_kb_max = 0, rss_hwm_kb_max = 0;
    MwebNotOkCopy last_not_ok_copy;
    MwebP2Stats p2;
    // For tests; not in /local_stats.
    uint64_t jobs_run = 0;
    size_t queued_jobs = 0;
    uint64_t queued_bytes = 0;
    std::vector<uint64_t> queued_ids;   // queue order, front first
    size_t entries = 0;
};

class MwebAdvisor {
public:
    // Test hooks: plain function pointers, so the production calls stay
    // plain syscalls. nullptr means the real call.
    struct Hooks {
        int (*kill_fn)(int pid, int sig) = nullptr;
        int (*wait_fn)(int pid, int* status, int options) = nullptr;
        // Called at each ThrowPoint; a test hook may throw there.
        void (*throw_point)(int point) = nullptr;
        // Clock for the WARNING rate limit.
        std::chrono::steady_clock::time_point (*now)() = nullptr;
        // Sees each start-failure or spawn-resource backoff.
        void (*on_backoff)(std::chrono::milliseconds) = nullptr;
        // Sees each WARNING line the advisor writes.
        void (*on_warning)(const std::string&) = nullptr;
        // Runs on the I/O thread before it takes the next job.
        void (*before_pop)() = nullptr;
    };

    enum ThrowPoint : int {
        kAfterSpawn = 1,
        kAfterReady = 2,
        kMidSend = 3,
        kAfterReply = 4,
        kBeforeWait = 5,
        kFinishAbandoned = 6,
        kInPost = 7,
    };

    struct Config {
        std::string helper_path;
        std::string saved_dir;            // <datadir>/mweb_not_ok; empty: none saved
        uint64_t as_cap = 640ull << 20;   // the helper's RLIMIT_AS
        std::chrono::milliseconds ready_deadline{10'000};
        std::chrono::milliseconds job_deadline{60'000};   // from `ready`
        std::array<std::chrono::milliseconds, 3> backoff{
            {std::chrono::milliseconds(1000), std::chrono::milliseconds(2000),
             std::chrono::milliseconds(4000)}};
        uint32_t start_failures_to_disable = 3;
        size_t max_jobs = 4;
        uint64_t max_queued_bytes = 2ull * mweb_check::kMaxBlockBytes;
        size_t max_entries = 256;
        size_t saved_max_files = 16;
        uint64_t saved_max_bytes = 64ull << 20;
        size_t stderr_keep = 4096;
        std::chrono::seconds warn_interval{60};
        Hooks hooks;
    };

    explicit MwebAdvisor(Config cfg);
    ~MwebAdvisor();
    MwebAdvisor(const MwebAdvisor&) = delete;
    MwebAdvisor& operator=(const MwebAdvisor&) = delete;

    // Queues a check of `mweb_raw` (copied here). Never throws, never
    // blocks on a job: a failure counts post_failed.
    void post(const MwebPost& p, const MwebAdviceTag& tag,
              const std::vector<unsigned char>& mweb_raw) noexcept;

    // A later copy of a block whose first checked copy was not Ok, from a
    // different peer: one recheck per hash.
    // With `p2`, the recheck also carries the block's P2 data (the same
    // node pass and values update() posts).
    void maybe_recheck(const MwebHash& block_hash, std::string_view peer,
                       const std::vector<unsigned char>& mweb_raw,
                       const p2::NodeData* p2 = nullptr, const p2::NetParams& net = {}) noexcept;

    // A copy update() refused: no job runs; a P2 verdict from the node pass
    // alone is counted when it names a failure (§2). Never throws.
    void note_refused(const p2::NodeData& node, const MwebAdviceTag& tag) noexcept;

    // Stops the I/O thread: a running helper is killed and reaped there,
    // queued jobs end not checked. Safe to call twice.
    void stop() noexcept;
    /// The first half of stop(): returns at once.
    void request_stop() noexcept;
    /// stop() with a limit: false when the I/O thread has not ended by `until`.
    bool stop_until(std::chrono::steady_clock::time_point until) noexcept;

    bool available() const noexcept { return m_available.load(); }
    MwebAdvisorStats snapshot() const;

    // <directory of /proc/self/exe>/c2pool-ltc-mweb-check; empty where the
    // advisor is not built.
    static std::string default_helper_path();

private:
    struct Job {
        uint64_t id = 0;
        MwebSource source = MwebSource::Normal;
        MwebHash hash{};
        uint32_t height = 0;
        mweb_check::Kind kind = mweb_check::Kind::Block;
        MwebHash expected{};
        MwebHash prev_offset{};
        std::string peer;
        std::vector<unsigned char> bytes;
        // P2: set when the post carried the node pass.
        bool p2 = false;
        p2::NodeData node;
        p2::NetParams net;
        std::vector<unsigned char> trailer;   // encoded at post()
    };

    // The in-flight job's process and fds. An advisor member owned by the
    // I/O thread, so the catch path can always kill, reap and close.
    struct Running {
        bool active = false;
        bool abandoned = false;
        int pid = -1;
        bool reaped = false;   // whether `pid` was waited for; the pid > 0
                               // guard alone covers a failed spawn
        int sock = -1;
        int err = -1;
        MwebHash hash{};
        MwebSource source = MwebSource::Normal;
    };

    // One entry per remembered block hash: de-dup memory and recheck record.
    struct Entry {
        std::string first_peer;
        uint32_t height = 0;
        mweb_check::Kind kind = mweb_check::Kind::Block;
        MwebHash expected{};
        MwebHash prev_offset{};
        bool first_done = false;
        bool first_not_ok = false;
        bool recheck_posted = false;
        // P2 parent data (§3), from the node pass at post().
        bool has_hogex = false;
        p2::Hash32 hogex_txid{};
        int64_t mweb_amount = 0;   // HogEx vout[0]
        // The first job's P2 verdict: final, and whether it failed.
        bool p2_final = false;
        bool p2_bad = false;
    };

    struct HashKey {
        size_t operator()(const MwebHash& h) const noexcept
        {
            size_t v = 0;
            for (size_t i = 0; i < sizeof(size_t); ++i) v = (v << 8) | h[i];
            return v;
        }
    };

    struct Counters {
        std::atomic<uint64_t> copies_ok{0}, copies_bad_rule{0}, copies_bad_parse{0},
            copies_bad_crypto{0}, copies_fault{0}, copies_sums_ok{0}, copies_sums_bad{0},
            copies_sums_fault{0}, copies_sums_skipped{0};
        std::atomic<uint64_t> binding_mismatch{0}, oversize{0}, timeout{0}, helper_died{0},
            reply_bad{0}, exit_late{0}, start_failed{0}, spawn_resource{0}, post_failed{0},
            io_error{0};
        std::atomic<uint64_t> cap_off_sanitizer{0}, cap_off_vm_size{0};
        std::atomic<uint64_t> recheck_early{0}, stderr_dropped_bytes{0}, rechecks{0};
        std::atomic<uint64_t> spawn_ms_max{0}, last_ms{0}, max_ms{0}, vm_peak_kb_max{0},
            rss_hwm_kb_max{0}, jobs_run{0};
        std::atomic<uint32_t> start_in_a_row{0};
        std::array<std::atomic<uint64_t>, kMwebSourceCount> posted{}, dup_skipped{}, dropped{},
            not_checked{};
    };

    // Queue and table (m_mu held).
    void push_locked(Job&& job, bool front);
    void enforce_limits_locked();
    void drop_front_locked();
    void insert_entry_locked(const Job& job);
    void erase_entry_locked(const MwebHash& hash);
    void release_entry_locked(const MwebHash& hash, MwebSource source);
    // P2: fills a job's P2 fields from a post; false when the trailer is
    // over kMaxTrailerBytes.
    static bool fill_p2(Job& job, const p2::NodeData* node, const p2::NetParams& net);
    std::optional<Job> pop();
    void disable(const std::string& why);

    // I/O thread.
    void io_main() noexcept;
    void step();
    void run_job(Job& job);
    void finish_abandoned();
    void abandon(Running& r) noexcept;
    void catch_wait() noexcept;
    void wait_event(long timeout_ms);
    void signal_event() noexcept;
    void throw_point(int point);
    void warn(const std::string& kind, const std::string& line, const char* tag = "[MWEB-V1] ");
    void save_copy(const Job& job, const std::string& verdict, const std::string& err_text);
    // P2: the verdict of a finished job (§7), and the count and log of one.
    p2::Verdict combine(const Job& job, bool replied, p2::Cause no_reply_cause,
                        const mweb_check::Reply& reply);
    // `log`: only on the I/O thread (warn() is that thread's).
    void record_p2(const p2::Verdict& v, const std::string& where, bool log);
    static uint64_t job_bytes(const Job& j) { return j.bytes.size() + j.trailer.size(); }
    void seed_saved();

    Config m_cfg;
    std::atomic<bool> m_available{false};
    std::atomic<bool> m_stopping{false};
    std::atomic<bool> m_disabled{false};
    int m_event = -1;
    std::thread m_thread;
    std::atomic<bool> m_io_done{false};   // io_main() has returned
    std::mutex m_stop_mu;

    // Queue mutex: the queue and the per-hash table. Held only to pop, to
    // push and to read or change an entry; never across I/O, never taken
    // in the catch path.
    mutable std::mutex m_mu;
    std::deque<Job> m_queue;
    uint64_t m_queued_bytes = 0;
    uint64_t m_next_id = 1;
    std::unordered_map<MwebHash, Entry, HashKey> m_table;
    std::deque<MwebHash> m_table_order;   // oldest first

    // I/O thread only.
    Running m_running;
    std::chrono::steady_clock::time_point m_next_spawn_at{};
    uint32_t m_resource_in_a_row = 0;
    struct WarnState {
        bool emitted = false;
        std::chrono::steady_clock::time_point last{};
        uint64_t suppressed = 0;
    };
    std::map<std::string, WarnState> m_warn;
    struct Saved {
        std::vector<std::string> paths;
        uint64_t bytes = 0;
    };
    std::deque<Saved> m_saved;
    uint64_t m_saved_bytes = 0;

    Counters m_c;
    mutable std::mutex m_stats_mu;   // the strings below
    std::string m_disabled_reason;
    std::string m_last_exit;
    bool m_have_ready = false;
    int32_t m_ready_oom = 0;
    uint64_t m_ready_as_cap = 0;
    std::string m_ready_cap_off;
    MwebNotOkCopy m_last_not_ok;
    MwebP2Stats m_p2;
};

} // namespace coin
} // namespace ltc
