// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The round segment of each DASH found block (#1830): the lane parts of
// impl/dash/round_segment_wiring.hpp and the lane's ordered round-record queue
// (c2pool/storage/round_record_queue.hpp, made by make_round_queue), driven
// on a REAL dash::NodeImpl with a real share chain and a real LevelDB, and the
// record sites, the queue and the shutdown drain of main_dash.cpp pinned over
// its comment-stripped source (they live inside its run function, which no
// unit test can drive).
//
// Display only: nothing here reaches a share target, a PPLNS weight, a payout
// or a block. What is pinned:
//
//   (a) a report only joins the queue's pending list, on the caller's
//       thread: it touches none of tracker(), tracker_mutex(), read_tracker()
//       and best_share_hash(), and nothing is walked or stored until a drain;
//       drain_now() records it even when the IO context never runs;
//   (b) nothing thrown leaves report() or the drain, on its first run or on a
//       retry's, and each record site of main_dash.cpp wraps its report in
//       try/catch(...);
//   (c) the drain reads through read_tracker() (a try-lock), a busy tracker
//       is tried again by a timer and never blocks the IO context; the best
//       share is read through the guard held, never through the accessor that
//       locks itself;
//   (d) the store write runs after the read guard is released;
//   * hook reports posted newest first in one burst each get their own
//     round;
//   * a stratum win's share is waited for, and later reports queue behind
//     it; a win that is not minted walks from the best share and has no
//     finder;
//   * the stratum and hook reports of one block store the finder's round;
//   * every reported block gets a segment, an empty one included;
//   * drain_now() records the pending reports;
//   * the removal watcher feeds the accumulator, the armed flush saves it
//     again and again;
//   * the held window is clean_tracker's prune depth, the label is "DASH",
//     the lane's queue runs on the default timing;
//   * main_dash.cpp: both record sites, their values, try/catch(...), after
//     the row; the queue made next to the recorder; drain_now() after
//     join_compute_pools() and before the accumulator flush.
//
// Folded into the EXISTING allowlisted `test_dash_node` target (a new test
// executable is not built by CI).
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <btclibs/util/strencodings.h>
#include <c2pool/storage/found_block_store.hpp>
#include <c2pool/storage/round_record_queue.hpp>
#include <c2pool/storage/round_split_recorder.hpp>
#include <core/leveldb_store.hpp>
#include <core/round_split.hpp>
#include <core/uint256.hpp>
#include <impl/dash/config_pool.hpp>
#include <impl/dash/node.hpp>
#include <impl/dash/round_segment_wiring.hpp>
#include <impl/dash/share.hpp>
#include <impl/dash/share_check.hpp>
#include <impl/dash/tracker_acquire.hpp>

#ifndef C2POOL_IMPL_DIR
#error "C2POOL_IMPL_DIR must be defined by CMake to the path of src/impl"
#endif

namespace {

namespace rs = dash::round_segments;
using c2pool::storage::RoundQueueTiming;
using c2pool::storage::RoundReport;
using c2pool::storage::RoundSplitRecorder;
using c2pool::storage::RoundSplitStore;
using namespace std::chrono_literals;

constexpr uint32_t kBits = 0x1e0fffff;
constexpr const char* kKeyA = "00000000000000000000000000000000000000a1";
constexpr const char* kKeyB = "00000000000000000000000000000000000000b2";

uint256 H(uint64_t n) { return uint256(n); }

/// The script, in hex, a share with this pubkey hash pays.
std::string script_hex(const char* key)
{
    uint160 k;
    k.SetHex(key);
    return HexStr(dash::pubkey_hash_to_script2(k));
}

/// The work of one share of the trunk.
double share_work() { return c2pool::storage::round_split_share_work(kBits); }

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

/// A real node (the rig-free constructor: no IO context, no peers).
/// read_tracker(), both best_share_hash() overloads, tracker() and
/// tracker_mutex() are counted on their way to the node's own.
struct SegNode : public dash::NodeImpl
{
    SegNode() : dash::NodeImpl() {}

    using dash::NodeImpl::m_tracker;
    using dash::NodeImpl::m_best_share_hash;

    std::atomic<int> guards{0};              ///< read_tracker() calls
    std::atomic<int> self_locking_best{0};   ///< best_share_hash() calls (it locks itself)
    std::atomic<int> held_best{0};           ///< best_share_hash(guard) calls
    std::atomic<bool> throw_on_read{false};  ///< read_tracker() throws (not a std::exception)
    std::atomic<int> tracker_refs{0};        ///< tracker() and tracker_mutex() calls

    dash::ShareTracker& tracker()
    {
        tracker_refs.fetch_add(1);
        return dash::NodeImpl::tracker();
    }
    std::shared_mutex& tracker_mutex()
    {
        tracker_refs.fetch_add(1);
        return dash::NodeImpl::tracker_mutex();
    }

    dash::NodeImpl::TrackerReadGuard read_tracker(
        dash::tracker_acquire::Urgency urgency = dash::tracker_acquire::Urgency::Opportunistic)
    {
        guards.fetch_add(1);
        if (throw_on_read.load())
            throw 1830;
        return dash::NodeImpl::read_tracker(urgency);
    }
    uint256 best_share_hash()
    {
        self_locking_best.fetch_add(1);
        return dash::NodeImpl::best_share_hash();
    }
    uint256 best_share_hash(const dash::NodeImpl::TrackerReadGuard& held)
    {
        held_best.fetch_add(1);
        return dash::NodeImpl::best_share_hash(held);
    }

    /// Share `n` on share `prev`, paying `key`.
    void add(uint64_t n, const uint256& prev, const char* key, bool verified = true)
    {
        auto* s = new dash::DashShare();
        s->m_hash = H(n);
        s->m_prev_hash = prev;
        s->m_desired_version = 16;
        s->m_bits = kBits;
        s->m_max_bits = kBits;
        s->m_absheight = static_cast<uint32_t>(n);
        s->m_pubkey_hash.SetHex(key);
        m_tracker.chain.add(s);
        if (verified)
            m_tracker.verified.add(m_tracker.chain.get_share(H(n)));
    }
};

/// Shares 1..n in one line on a parent that is not held; odd shares pay A,
/// even shares pay B. The best share is the last one when verified.
void trunk(SegNode& node, uint64_t n, bool verified = true)
{
    uint256 prev = H(1000);
    for (uint64_t i = 1; i <= n; ++i) {
        node.add(i, prev, (i % 2) ? kKeyA : kKeyB, verified);
        prev = H(i);
    }
    if (verified)
        node.m_best_share_hash = prev;
}

struct TmpDb {
    std::filesystem::path dir;
    std::shared_ptr<core::LevelDBStore> db;
    bool opened{false};
    TmpDb()
    {
        std::random_device rd;
        dir = std::filesystem::temp_directory_path()
            / ("dash_round_segments_" + std::to_string(rd()) + "_" + std::to_string(rd()));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        db = std::make_shared<core::LevelDBStore>(dir.string(), core::LevelDBOptions{});
        opened = db->open();
    }
    ~TmpDb()
    {
        db.reset();
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

/// Short delays for a test's queue: the drain 20 ms after the latest report
/// and 200 ms at most after the first, a retry every 10 ms.
RoundQueueTiming fast_timing(int busy_tries = RoundQueueTiming::kBusyTries)
{
    RoundQueueTiming t;
    t.settle = 20ms;
    t.settle_max = 200ms;
    t.retry = 10ms;
    t.busy_tries = busy_tries;
    return t;
}

/// The drain `settle` after the latest report (and after the first).
RoundQueueTiming settle_timing(std::chrono::milliseconds settle)
{
    RoundQueueTiming t = fast_timing();
    t.settle = settle;
    t.settle_max = settle;
    return t;
}

/// The tracker hook's report of main_dash.cpp for the share `share` (the
/// values are pinned on its source by MainDashTrackerHookReportsTheShare).
RoundReport hook_report(const uint256& share)
{
    RoundReport r;
    r.block_hash = share.GetHex();
    r.start = share;
    r.start_is_finder = true;
    r.share_tries = 0;
    r.absent_walks_from_best = false;
    return r;
}

/// The stratum callback's report of main_dash.cpp for the block `block` (the
/// values are pinned on its source by MainDashStratumCallbackReportsTheBlock).
RoundReport stratum_report(const uint256& block)
{
    RoundReport r;
    r.block_hash = block.GetHex();
    r.start = block;
    r.start_is_finder = true;
    r.share_tries = 10;
    r.absent_walks_from_best = true;
    return r;
}

/// A node, a recorder on a fresh LevelDB, an IO context nothing runs yet and
/// the lane's queue on it, made as main_dash.cpp makes it.
struct Rig {
    QuietLog quiet;
    TmpDb tmp;
    SegNode node;
    std::shared_ptr<RoundSplitRecorder> rec;
    RoundSplitStore store;
    boost::asio::io_context ioc;
    rs::RoundQueuePtr<SegNode> queue;

    explicit Rig(RoundQueueTiming timing = fast_timing())
        : rec(std::make_shared<RoundSplitRecorder>(tmp.db, rs::kChainLabel, rs::held_window_now())),
          store(*tmp.db),
          queue(rs::make_round_queue(ioc, &node, rec, timing))
    {
    }

    std::optional<core::luck::RoundSegment> segment(const uint256& block)
    {
        return store.load_segment("DASH", block.GetHex());
    }
    /// Run what is ready now.
    void drain()
    {
        ioc.restart();
        ioc.poll();
    }
    /// Run the context, timers included, until `done` or for `limit`.
    bool run_until(const std::function<bool()>& done, std::chrono::milliseconds limit = 5000ms)
    {
        const auto end = std::chrono::steady_clock::now() + limit;
        while (!done() && std::chrono::steady_clock::now() < end) {
            ioc.restart();
            ioc.run_for(10ms);
        }
        return done();
    }
    /// Run the context, timers included, for `span`.
    void run_for(std::chrono::milliseconds span)
    {
        ioc.restart();
        ioc.run_for(span);
    }
    /// `reports` reach the pending list in this order inside ONE task of the
    /// IO context: no drain can run between two of them.
    void burst(std::vector<RoundReport> reports)
    {
        boost::asio::post(ioc, [q = queue, reports = std::move(reports)] {
            for (const RoundReport& rep : reports)
                q->report_on_io(rep);
        });
    }
    /// Add shares under the tracker's exclusive lock.
    void add_locked(std::initializer_list<std::pair<uint64_t, const char*>> shares)
    {
        std::unique_lock<std::shared_mutex> hold(node.dash::NodeImpl::tracker_mutex());
        for (const auto& [n, key] : shares)
            node.add(n, H(n - 1), key);
    }
};

/// The IO context on a thread of its own, for a test's scope.
struct IoThread {
    boost::asio::io_context& ioc;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> work;
    std::thread thread;
    explicit IoThread(boost::asio::io_context& c)
        : ioc(c), work(boost::asio::make_work_guard(c)), thread([&c] { c.run(); })
    {
    }
    ~IoThread()
    {
        work.reset();
        ioc.stop();
        if (thread.joinable())
            thread.join();
    }
};

bool wait_until(const std::function<bool()>& done, std::chrono::milliseconds limit)
{
    const auto end = std::chrono::steady_clock::now() + limit;
    while (!done() && std::chrono::steady_clock::now() < end)
        std::this_thread::sleep_for(5ms);
    return done();
}

/// Whether the tracker mutex is free right now, asked from another thread
/// (a thread must not try a std::shared_mutex it may own).
bool tracker_free(std::shared_mutex& m)
{
    bool is_free = false;
    std::thread t([&] {
        if (m.try_lock()) {
            is_free = true;
            m.unlock();
        }
    });
    t.join();
    return is_free;
}

/// The lane's ShareScript, with the state of the tracker lock noted at each
/// call: the walk asks every share it weighs for its script.
struct ProbeScript {
    std::shared_mutex* tracker_mutex{nullptr};
    std::shared_ptr<std::atomic<int>> calls{std::make_shared<std::atomic<int>>(0)};
    std::shared_ptr<std::atomic<int>> unlocked{std::make_shared<std::atomic<int>>(0)};

    std::vector<unsigned char> operator()(const auto* share) const
    {
        calls->fetch_add(1);
        if (tracker_free(*tracker_mutex))
            unlocked->fetch_add(1);
        return rs::ShareScript{}(share);
    }
};

/// The tracker's exclusive lock, held by a thread of its own until unlock()
/// (a thread must not try a std::shared_mutex it owns).
struct LockedElsewhere {
    std::atomic<bool> locked{false};
    std::atomic<bool> release{false};
    std::thread owner;
    explicit LockedElsewhere(std::shared_mutex& m)
        : owner([this, &m] {
              std::unique_lock<std::shared_mutex> hold(m);
              locked.store(true);
              while (!release.load())
                  std::this_thread::sleep_for(1ms);
          })
    {
        while (!locked.load())
            std::this_thread::sleep_for(1ms);
    }
    void unlock()
    {
        release.store(true);
        if (owner.joinable())
            owner.join();
    }
    ~LockedElsewhere() { unlock(); }
};

// ── the sources, comment-stripped ──────────────────────────────────────────

std::string read_text(const std::string& path)
{
    std::ifstream in(path);
    EXPECT_TRUE(in.good()) << "cannot open " << path;
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// Comments -> spaces (offsets kept); string and char literals left intact.
// No raw string literals: these sources have none.
std::string strip_comments(const std::string& s)
{
    std::string out = s;
    enum { kCode, kLine, kBlock, kStr, kChr } st = kCode;
    for (size_t i = 0; i < out.size(); ++i) {
        const char c = out[i];
        const char n = (i + 1 < out.size()) ? out[i + 1] : '\0';
        switch (st) {
        case kCode:
            if (c == '/' && n == '/') { st = kLine; out[i] = ' '; }
            else if (c == '/' && n == '*') { st = kBlock; out[i] = ' '; }
            else if (c == '"') st = kStr;
            // A quote after a digit or letter is a digit separator (905'100u).
            else if (c == '\'' && !(i > 0 && std::isalnum(static_cast<unsigned char>(out[i - 1])))) st = kChr;
            break;
        case kLine:
            if (c == '\n') st = kCode; else out[i] = ' ';
            break;
        case kBlock:
            if (c == '*' && n == '/') { out[i] = ' '; out[i + 1] = ' '; ++i; st = kCode; }
            else if (c != '\n') out[i] = ' ';
            break;
        case kStr:
            if (c == '\\') ++i;
            else if (c == '"') st = kCode;
            break;
        case kChr:
            if (c == '\\') ++i;
            else if (c == '\'') st = kCode;
            break;
        }
    }
    return out;
}

/// `s` without any white space.
std::string squash(const std::string& s)
{
    std::string out;
    out.reserve(s.size());
    for (const char c : s)
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r')
            out.push_back(c);
    return out;
}

// The text from `from` up to the first `to` after it ("" when absent).
std::string section(const std::string& src, const std::string& from, const std::string& to)
{
    const auto a = src.find(from);
    if (a == std::string::npos) return {};
    const auto b = src.find(to, a + from.size());
    return src.substr(a, (b == std::string::npos ? src.size() : b) - a);
}

size_t count_of(const std::string& s, const std::string& what)
{
    size_t n = 0;
    for (size_t pos = s.find(what); pos != std::string::npos; pos = s.find(what, pos + what.size()))
        ++n;
    return n;
}

/// `path` under src/impl, without comments and white space.
std::string impl_src(const std::string& path)
{
    return squash(strip_comments(read_text(std::string(C2POOL_IMPL_DIR) + path)));
}

/// main_dash.cpp without comments and white space.
std::string main_dash() { return impl_src("/../c2pool/main_dash.cpp"); }


const char* const kQueueReport = "queue->report(seg_report);";
const char* const kWeakQueue =
    "round_weak=std::weak_ptr<dash::round_segments::RoundQueue<dash::Node>>(round_queue)";

/// The tracker hook's dashboard leg: its row sink is the record site.
std::string hook_section(const std::string& src)
{
    return section(src, "dash::dashboard::make_on_block_found(", "p2p_node.tracker().m_on_block_found=");
}

/// The stratum found-block callback.
std::string submit_section(const std::string& src)
{
    return section(src, "work_source->set_on_found_block_fn(", "work_source->set_producer_job_fn(");
}

/// The try block around the one report of `sec` (squashed source): from its
/// "try{" to the "catch(...){}" that closes it. "" when the report is not the
/// last statement of the queue's `if` in a try block closed by catch(...).
std::string report_try_block(const std::string& sec)
{
    const std::string report = kQueueReport;
    const auto rep = sec.find(report);
    if (rep == std::string::npos) return {};
    const auto open = sec.rfind("try{", rep);
    if (open == std::string::npos) return {};
    const std::string close = report + "}}catch(...){}";
    if (sec.compare(rep, close.size(), close) != 0) return {};
    const std::string body = sec.substr(open, rep - open);
    if (body.find("catch") != std::string::npos) return {};
    return sec.substr(open, rep + close.size() - open);
}

/// Nothing in `block` reaches the tracker, its lock or the store. Its one
/// lock() is the weak queue pointer's.
void expect_no_tracker_access(const std::string& block)
{
    for (const char* word : {"read_tracker", "best_share_hash", "tracker_mutex", "tracker_shared_lock",
                             "tracker", "guard", "->commit(", "->flush(", "->prepare(", "drain", "report_on_io",
                             "mutex", "_lock", "lock<", "wait", "sleep", "join", "won_node", "node_ptr",
                             "p2p_node", "round_split"})
        EXPECT_EQ(block.find(word), std::string::npos) << "the report's try block names " << word;
    EXPECT_EQ(count_of(block, "lock("), 1u) << "the try block locks more than the weak queue pointer";
    EXPECT_EQ(count_of(block, "round_weak.lock()"), 1u);
}

} // namespace

// (a): a report puts itself on the queue's pending list, on the caller's
// thread, and reads nothing from the tracker, also while the tracker is
// locked exclusively. Nothing is walked or stored until a drain; the walk
// and the store write run in the drain, through read_tracker().
TEST(DashRoundSegments, ReportAppendsAndReadsNothingFromTheTracker)
{
    Rig r(settle_timing(60000ms));
    ASSERT_TRUE(r.tmp.opened);
    ASSERT_NE(r.queue, nullptr);
    trunk(r.node, 5);

    const int refs = r.node.tracker_refs.load();
    {
        LockedElsewhere hold(r.node.dash::NodeImpl::tracker_mutex());
        const auto t0 = std::chrono::steady_clock::now();
        r.queue->report(hook_report(H(5)));
        r.queue->report(stratum_report(H(5)));
        EXPECT_LT(std::chrono::steady_clock::now() - t0, 5000ms)
            << "the report waited while the tracker was locked";
    }
    EXPECT_EQ(r.node.tracker_refs.load(), refs) << "the report reached tracker() or tracker_mutex()";
    EXPECT_EQ(r.node.guards.load(), 0) << "the report took the tracker's read guard";
    EXPECT_EQ(r.node.self_locking_best.load(), 0) << "the report asked for the best share";
    EXPECT_EQ(r.node.held_best.load(), 0) << "the report asked for the best share";
    EXPECT_EQ(r.queue->pending(), 2u) << "a report is pending as soon as report() returns";
    EXPECT_EQ(r.queue->stats().drains, 0u) << "the report drained the queue itself";
    EXPECT_FALSE(r.segment(H(5)).has_value()) << "the report stored the segment itself";
    EXPECT_FALSE(r.rec->walker().mark().set) << "the report walked the chain itself";

    // The tasks the reports posted only arm the drain timer (60 s here).
    r.drain();
    EXPECT_EQ(r.queue->pending(), 2u);
    EXPECT_EQ(r.queue->stats().drains, 0u) << "the report's task drained the queue";
    EXPECT_EQ(r.node.guards.load(), 0) << "the report's task took the tracker's read guard";
    EXPECT_FALSE(r.segment(H(5)).has_value());
    EXPECT_FALSE(r.rec->walker().mark().set);

    r.queue->drain_now();
    const auto seg = r.segment(H(5));
    ASSERT_TRUE(seg.has_value()) << "the drain stores the segment";
    EXPECT_EQ(r.queue->pending(), 0u);
    EXPECT_EQ(r.node.guards.load(), 1) << "one drain, one read guard";
    EXPECT_EQ(r.node.tracker_refs.load(), refs) << "the drain reads through read_tracker() only";
    EXPECT_EQ(r.node.self_locking_best.load(), 0);
    EXPECT_EQ(seg->finder_script, script_hex(kKeyA)) << "share 5 pays A: it is the finder";
    ASSERT_EQ(seg->work.size(), 2u);
    EXPECT_DOUBLE_EQ(seg->work.at(script_hex(kKeyA)), 3 * share_work());
    EXPECT_DOUBLE_EQ(seg->work.at(script_hex(kKeyB)), 2 * share_work());
    EXPECT_DOUBLE_EQ(seg->total, 5 * share_work());
    EXPECT_TRUE(r.rec->walker().mark().set);
    EXPECT_EQ(r.rec->walker().mark().share, H(5).GetHex());
}

// A report made as each record site makes it, then drain_now() with the IO
// context never run (a row recorded just before the run loop returns): the
// block has its segment.
TEST(DashRoundSegments, ReportThenDrainNowWithoutTheIoContextStoresTheSegment)
{
    {
        // The tracker hook's report.
        Rig r;
        ASSERT_TRUE(r.tmp.opened);
        ASSERT_NE(r.queue, nullptr);
        trunk(r.node, 5);
        r.queue->report(hook_report(H(5)));
        EXPECT_EQ(r.queue->pending(), 1u);
        r.queue->drain_now();
        const auto seg = r.segment(H(5));
        ASSERT_TRUE(seg.has_value()) << "the hook's report was not recorded without the IO context";
        EXPECT_EQ(seg->finder_script, script_hex(kKeyA));
        EXPECT_DOUBLE_EQ(seg->total, 5 * share_work());
        EXPECT_EQ(r.rec->walker().mark().share, H(5).GetHex());
        EXPECT_EQ(r.queue->pending(), 0u);
    }
    {
        // The stratum callback's report, its win minted.
        Rig r;
        ASSERT_TRUE(r.tmp.opened);
        ASSERT_NE(r.queue, nullptr);
        trunk(r.node, 5);
        r.queue->report(stratum_report(H(4)));
        r.queue->drain_now();
        const auto seg = r.segment(H(4));
        ASSERT_TRUE(seg.has_value()) << "the stratum report was not recorded without the IO context";
        EXPECT_EQ(seg->finder_script, script_hex(kKeyB)) << "share 4 pays B: it is the finder";
        EXPECT_DOUBLE_EQ(seg->total, 4 * share_work());
        EXPECT_EQ(r.rec->walker().mark().share, H(4).GetHex());
    }
    {
        // The stratum callback's report, its win not minted.
        Rig r;
        ASSERT_TRUE(r.tmp.opened);
        ASSERT_NE(r.queue, nullptr);
        trunk(r.node, 5);
        const uint256 block = H(0xd45);
        r.queue->report(stratum_report(block));
        r.queue->drain_now();
        const auto seg = r.segment(block);
        ASSERT_TRUE(seg.has_value()) << "a win that is not minted was not recorded without the IO context";
        EXPECT_TRUE(seg->finder_script.empty());
        EXPECT_DOUBLE_EQ(seg->total, 5 * share_work()) << "the walk starts at the best share";
        EXPECT_EQ(r.queue->stats().share_waits, 0u);
    }
}

// (d): the walk runs under the read guard, the store write after it is
// released.
TEST(DashRoundSegments, StoreWriteRunsAfterTheReadGuardIsReleased)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    ASSERT_NE(r.queue, nullptr);
    trunk(r.node, 5);
    std::shared_mutex* tracker_mutex = &r.node.dash::NodeImpl::tracker_mutex();

    auto writes = std::make_shared<std::atomic<int>>(0);
    auto writes_locked = std::make_shared<std::atomic<int>>(0);
    r.rec->before_write_for_test = [writes, writes_locked, tracker_mutex] {
        writes->fetch_add(1);
        if (!tracker_free(*tracker_mutex))
            writes_locked->fetch_add(1);
    };

    r.queue->report(hook_report(H(5)));
    EXPECT_EQ(writes->load(), 0) << "the report wrote to the store";
    ASSERT_TRUE(r.run_until([&] { return r.segment(H(5)).has_value(); }));
    EXPECT_GE(writes->load(), 1);
    EXPECT_EQ(writes_locked->load(), 0) << "the store write ran under the tracker's lock";

    // The same queue type with a script read that notes the lock: the walk
    // weighs shares 6 and 7 with the tracker's lock held.
    r.add_locked({{6, kKeyB}, {7, kKeyB}});
    ProbeScript probe;
    probe.tracker_mutex = tracker_mutex;
    const auto probed = c2pool::storage::RoundRecordQueue<SegNode, rs::BestShare, ProbeScript>::create(
        r.ioc, &r.node, r.rec, rs::BestShare{}, probe, "DASH-ROUND", fast_timing());
    probed->report(hook_report(H(7)));
    ASSERT_TRUE(r.run_until([&] { return r.segment(H(7)).has_value(); }));
    EXPECT_GE(probe.calls->load(), 1) << "the walk read no share script";
    EXPECT_EQ(probe.unlocked->load(), 0) << "the walk ran without the tracker's lock";
    EXPECT_EQ(writes_locked->load(), 0) << "the store write ran under the tracker's lock";
    const auto seg = r.segment(H(7));
    ASSERT_TRUE(seg.has_value());
    EXPECT_DOUBLE_EQ(seg->total, 2 * share_work());
    r.rec->before_write_for_test = nullptr;
}

// (c): while the tracker is locked exclusively the report returns at once,
// the IO thread keeps running its other tasks, and a timer tries the drain
// again until the lock is free.
TEST(DashRoundSegments, BusyTrackerIsRetriedByATimerAndNeverBlocksTheIoContext)
{
    Rig r(fast_timing(/*busy_tries=*/1000000));
    ASSERT_TRUE(r.tmp.opened);
    ASSERT_NE(r.queue, nullptr);
    trunk(r.node, 5);
    std::atomic<bool> marker{false};
    IoThread io(r.ioc);

    {
        std::unique_lock<std::shared_mutex> hold(r.node.dash::NodeImpl::tracker_mutex());
        const auto t0 = std::chrono::steady_clock::now();
        r.queue->report(hook_report(H(5)));
        EXPECT_LT(std::chrono::steady_clock::now() - t0, 5000ms)
            << "the report waited while the tracker was locked";
        EXPECT_TRUE(wait_until([&] { return r.queue->stats().busy_retries >= 3; }, 5000ms))
            << "a busy tracker is tried again by a timer";
        boost::asio::post(r.ioc, [&marker] { marker.store(true); });
        EXPECT_TRUE(wait_until([&] { return marker.load(); }, 2000ms))
            << "the IO thread waits for the tracker instead of trying it";
        EXPECT_GE(r.node.guards.load(), 3);
        EXPECT_EQ(r.queue->stats().busy_exhausted, 0u);
        EXPECT_FALSE(r.segment(H(5)).has_value());
        EXPECT_FALSE(r.rec->walker().mark().set);
    }
    EXPECT_TRUE(wait_until([&] { return r.segment(H(5)).has_value(); }, 5000ms))
        << "once the lock is free the retry stores the segment";
    const auto seg = r.segment(H(5));
    ASSERT_TRUE(seg.has_value());
    EXPECT_EQ(seg->finder_script, script_hex(kKeyA));
    EXPECT_DOUBLE_EQ(seg->total, 5 * share_work());
}

// When the busy tries run out the block still gets a segment: an empty one,
// written without the tracker's lock.
TEST(DashRoundSegments, BusyTriesRunOutGivesAnEmptySegment)
{
    Rig r(fast_timing(/*busy_tries=*/2));
    ASSERT_TRUE(r.tmp.opened);
    ASSERT_NE(r.queue, nullptr);
    trunk(r.node, 5);
    IoThread io(r.ioc);

    std::optional<core::luck::RoundSegment> seg;
    {
        std::unique_lock<std::shared_mutex> hold(r.node.dash::NodeImpl::tracker_mutex());
        r.queue->report(hook_report(H(5)));
        EXPECT_TRUE(wait_until([&] { return r.segment(H(5)).has_value(); }, 5000ms))
            << "a block whose record never got the tracker has no segment";
        seg = r.segment(H(5));
        EXPECT_EQ(r.node.guards.load(), 3) << "the first try and two more";
        EXPECT_EQ(r.queue->stats().busy_retries, 2u);
        EXPECT_EQ(r.queue->stats().busy_exhausted, 1u);
    }
    ASSERT_TRUE(seg.has_value());
    EXPECT_EQ(seg->total, 0.0);
    EXPECT_TRUE(seg->work.empty());
    EXPECT_TRUE(seg->finder_script.empty());
    EXPECT_FALSE(r.rec->walker().mark().set) << "an empty segment moves no mark";
}

// The lane's queue, made without a timing as main_dash.cpp makes it, runs on
// the default one: the drain 2 s after the latest report and 10 s at most
// after the first, a busy tracker tried again every 1 s, 30 times. Without a
// recorder there is no queue.
TEST(DashRoundSegments, LaneQueueRunsOnTheDefaultTiming)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    const auto queue = rs::make_round_queue(r.ioc, &r.node, r.rec);
    ASSERT_NE(queue, nullptr);
    EXPECT_EQ(queue->timing().settle, 2000ms);
    EXPECT_EQ(queue->timing().settle_max, 10000ms);
    EXPECT_EQ(queue->timing().retry, 1000ms);
    EXPECT_EQ(queue->timing().busy_tries, 30);
    ASSERT_NE(r.queue, nullptr);
    EXPECT_EQ(r.queue->timing().settle, 20ms) << "the queue does not run on the timing it is made with";
    EXPECT_EQ(r.queue->timing().retry, 10ms);
    EXPECT_EQ(rs::make_round_queue(r.ioc, &r.node, rs::RecorderPtr()), nullptr);
}

// (b): nothing thrown leaves report() or the drain (the tracker read throws,
// not a std::exception either), on its first run or on a retry's. A block
// whose drain threw still gets a segment, an empty one.
TEST(DashRoundSegments, NothingThrownLeavesTheReportOrTheDrain)
{
    Rig r(fast_timing(/*busy_tries=*/1000000));
    ASSERT_TRUE(r.tmp.opened);
    ASSERT_NE(r.queue, nullptr);
    trunk(r.node, 5);

    const RoundReport five = hook_report(H(5));
    EXPECT_TRUE(noexcept(r.queue->report(five)));
    EXPECT_TRUE(noexcept(r.queue->drain_now()));

    // A report without a block: nothing is queued.
    RoundReport nameless = hook_report(H(5));
    nameless.block_hash.clear();
    EXPECT_NO_THROW(r.queue->report(nameless));
    r.drain();
    EXPECT_EQ(r.queue->pending(), 0u);

    // The first run of a drain.
    r.node.throw_on_read.store(true);
    bool escaped = false;
    try {
        r.queue->report(five);
        r.run_until([&] { return r.segment(H(5)).has_value(); });
    } catch (...) {
        escaped = true;
    }
    EXPECT_FALSE(escaped) << "the drain let an exception out of the IO context";
    EXPECT_EQ(r.node.guards.load(), 1) << "the drain ran and its tracker read threw";
    auto seg = r.segment(H(5));
    ASSERT_TRUE(seg.has_value()) << "a block whose drain threw has no segment";
    EXPECT_EQ(seg->total, 0.0);
    EXPECT_FALSE(r.rec->walker().mark().set);

    // The same block goes through once the read works.
    r.node.throw_on_read.store(false);
    r.queue->report(five);
    EXPECT_TRUE(r.run_until([&] {
        const auto s = r.segment(H(5));
        return s && s->total > 0.0;
    }));
    seg = r.segment(H(5));
    ASSERT_TRUE(seg.has_value());
    EXPECT_DOUBLE_EQ(seg->total, 5 * share_work());

    // A retried drain: the first run meets the busy tracker, the timer's run
    // throws.
    r.add_locked({{6, kKeyB}});
    int tried = 0;
    escaped = false;
    try {
        {
            LockedElsewhere hold(r.node.dash::NodeImpl::tracker_mutex());
            r.queue->report(hook_report(H(6)));
            ASSERT_TRUE(r.run_until([&] { return r.queue->stats().busy_retries >= 1; }))
                << "the first run met the busy tracker";
            tried = r.node.guards.load();
            r.node.throw_on_read.store(true);
        }
        r.run_until([&] { return r.segment(H(6)).has_value(); });
    } catch (...) {
        escaped = true;
    }
    EXPECT_FALSE(escaped) << "the retried drain let an exception out of the IO context";
    EXPECT_GT(r.node.guards.load(), tried) << "the timer ran the drain again";
    seg = r.segment(H(6));
    ASSERT_TRUE(seg.has_value()) << "a block whose retried drain threw has no segment";
    EXPECT_EQ(seg->total, 0.0);
    r.node.throw_on_read.store(false);
}

// The tracker hook fires newest first when a think verifies a gap top-down.
// Its reports of one burst are walked oldest first: every block gets its own
// round, none an empty one.
TEST(DashRoundSegments, NewestFirstBurstOfHookReportsGivesEachBlockItsOwnRound)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    ASSERT_NE(r.queue, nullptr);
    trunk(r.node, 9);

    r.burst({hook_report(H(9)), hook_report(H(6)), hook_report(H(3))});
    ASSERT_TRUE(r.run_until(
        [&] { return r.segment(H(9)).has_value() && r.segment(H(6)).has_value() && r.segment(H(3)).has_value(); }));

    const auto s3 = r.segment(H(3));
    const auto s6 = r.segment(H(6));
    const auto s9 = r.segment(H(9));
    ASSERT_TRUE(s3 && s6 && s9);
    EXPECT_DOUBLE_EQ(s3->total, 3 * share_work()) << "shares 1..3";
    EXPECT_DOUBLE_EQ(s6->total, 3 * share_work()) << "shares 4..6: the newer block took the older block's round";
    EXPECT_DOUBLE_EQ(s9->total, 3 * share_work()) << "shares 7..9: the newest block took the older rounds";
    EXPECT_EQ(s3->finder_script, script_hex(kKeyA));
    EXPECT_EQ(s6->finder_script, script_hex(kKeyB));
    EXPECT_EQ(s9->finder_script, script_hex(kKeyA));
    EXPECT_DOUBLE_EQ(s3->work.at(script_hex(kKeyA)), 2 * share_work());
    EXPECT_DOUBLE_EQ(s3->work.at(script_hex(kKeyB)), 1 * share_work());
    EXPECT_DOUBLE_EQ(s6->work.at(script_hex(kKeyA)), 1 * share_work());
    EXPECT_DOUBLE_EQ(s6->work.at(script_hex(kKeyB)), 2 * share_work());
    EXPECT_DOUBLE_EQ(s9->work.at(script_hex(kKeyA)), 2 * share_work());
    EXPECT_DOUBLE_EQ(s9->work.at(script_hex(kKeyB)), 1 * share_work());
    EXPECT_EQ(r.rec->walker().mark().share, H(9).GetHex());
    EXPECT_EQ(r.queue->stats().drains, 1u) << "one burst, one drain";
    EXPECT_EQ(r.queue->stats().walked, 3u);
    EXPECT_EQ(r.queue->stats().empty, 0u) << "a block of the burst got an empty segment";
    EXPECT_EQ(r.node.guards.load(), 1) << "the burst is walked under one read guard";
}

// The stratum record site runs before its win is minted as a share. A share
// the tracker does not hold yet is waited for, and a report that came after it
// is not walked meanwhile. Once the share is held, both are walked, oldest
// first; the win's segment starts at its share, and it is the finder.
TEST(DashRoundSegments, StratumWinWaitsForItsShareAndLaterReportsQueueBehindIt)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    ASSERT_NE(r.queue, nullptr);
    trunk(r.node, 5);

    auto win = stratum_report(H(6));
    win.share_tries = 1000000;   // the wait outlasts this test's first part
    r.queue->report(win);
    r.queue->report(hook_report(H(5)));
    ASSERT_TRUE(r.run_until([&] { return r.queue->stats().share_waits >= 2; }))
        << "the wait is a timer that tries again";
    EXPECT_FALSE(r.segment(H(6)).has_value()) << "no segment while the win's share is waited for";
    EXPECT_FALSE(r.segment(H(5)).has_value()) << "a report behind a waiting one was walked";
    EXPECT_FALSE(r.rec->walker().mark().set);
    EXPECT_EQ(r.queue->stats().walked, 0u);
    EXPECT_EQ(r.queue->stats().empty, 0u);
    EXPECT_EQ(r.queue->pending(), 2u) << "both reports stay pending";

    r.add_locked({{6, kKeyB}});
    ASSERT_TRUE(r.run_until([&] { return r.segment(H(6)).has_value() && r.segment(H(5)).has_value(); }));
    const auto s5 = r.segment(H(5));
    const auto s6 = r.segment(H(6));
    ASSERT_TRUE(s5 && s6);
    EXPECT_EQ(s5->finder_script, script_hex(kKeyA));
    EXPECT_DOUBLE_EQ(s5->total, 5 * share_work()) << "the older block's round is its own";
    EXPECT_EQ(s6->finder_script, script_hex(kKeyB)) << "share 6 pays B: it is the finder";
    EXPECT_DOUBLE_EQ(s6->total, 1 * share_work()) << "one share since the previous finder";
    EXPECT_EQ(r.rec->walker().mark().share, H(6).GetHex());
    EXPECT_EQ(r.queue->stats().walked, 2u);
    EXPECT_EQ(r.node.self_locking_best.load(), 0);
    EXPECT_EQ(r.node.held_best.load(), 0) << "a held start share needs no best share";
}

// A stratum win that is never minted has no share of its own: after its 10
// waits the walk starts at the best share, read through the guard held, and
// the segment names no finder. The next finder's segment ends at that share.
TEST(DashRoundSegments, StratumWinThatIsNotMintedWalksFromTheBestShareAndHasNoFinder)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    ASSERT_NE(r.queue, nullptr);
    trunk(r.node, 5);
    const uint256 block = H(0xd45);
    ASSERT_FALSE(r.node.m_tracker.chain.contains(block));

    r.queue->report(stratum_report(block));
    ASSERT_TRUE(r.run_until([&] { return r.segment(block).has_value(); }));
    EXPECT_EQ(r.queue->stats().share_waits, 10u) << "the win's share is waited for 10 times";
    EXPECT_EQ(r.node.guards.load(), 11) << "ten waits, then the walk";

    const auto seg = r.segment(block);
    ASSERT_TRUE(seg.has_value());
    EXPECT_TRUE(seg->finder_script.empty()) << "a block without a share has no finder";
    EXPECT_DOUBLE_EQ(seg->total, 5 * share_work()) << "the walk starts at the best share";
    EXPECT_DOUBLE_EQ(seg->work.at(script_hex(kKeyA)), 3 * share_work());
    EXPECT_DOUBLE_EQ(seg->work.at(script_hex(kKeyB)), 2 * share_work());
    EXPECT_EQ(r.rec->walker().mark().share, H(5).GetHex()) << "the mark is the share the block was built on";
    EXPECT_EQ(r.node.self_locking_best.load(), 0)
        << "best_share_hash() locks the tracker itself: under a held guard the held overload is used";
    EXPECT_EQ(r.node.held_best.load(), 1) << "the best share is read through the guard held, once";

    // The next finder's segment ends at that share.
    r.add_locked({{6, kKeyB}, {7, kKeyB}});
    r.queue->report(hook_report(H(7)));
    ASSERT_TRUE(r.run_until([&] { return r.segment(H(7)).has_value(); }));
    const auto next = r.segment(H(7));
    ASSERT_TRUE(next.has_value());
    EXPECT_EQ(next->finder_script, script_hex(kKeyB));
    EXPECT_DOUBLE_EQ(next->total, 2 * share_work());
    EXPECT_DOUBLE_EQ(next->needed, 2 * share_work()) << "two shares since the mark, both seen";
}

// Every reported block gets a segment, an empty one included: a hook report
// whose share is not held (it is not waited for), and any report on a node
// without a sharechain.
TEST(DashRoundSegments, EveryReportedBlockGetsASegment)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    ASSERT_NE(r.queue, nullptr);
    trunk(r.node, 5);

    r.queue->report(hook_report(H(72)));
    ASSERT_TRUE(r.run_until([&] { return r.segment(H(72)).has_value(); }))
        << "a block whose share is not held has no segment";
    EXPECT_EQ(r.queue->stats().share_waits, 0u) << "the hook's share is not waited for";
    EXPECT_EQ(r.node.guards.load(), 1);
    EXPECT_EQ(r.node.held_best.load(), 0) << "the hook's report never walks from the best share";

    // No sharechain node.
    const auto bare = rs::make_round_queue(r.ioc, static_cast<SegNode*>(nullptr), r.rec, fast_timing());
    ASSERT_NE(bare, nullptr) << "a node without a sharechain still has a queue";
    bare->report(hook_report(H(73)));
    bare->report(stratum_report(H(74)));
    ASSERT_TRUE(r.run_until([&] { return r.segment(H(73)).has_value() && r.segment(H(74)).has_value(); }))
        << "a block of a node without a sharechain has no segment";
    EXPECT_EQ(bare->stats().share_waits, 0u);

    for (const uint64_t n : {72, 73, 74}) {
        const auto seg = r.segment(H(n));
        ASSERT_TRUE(seg.has_value()) << "block " << n << " has no segment";
        EXPECT_EQ(seg->total, 0.0) << n;
        EXPECT_TRUE(seg->work.empty()) << n;
        EXPECT_TRUE(seg->finder_script.empty()) << n;
    }
    EXPECT_FALSE(r.rec->walker().mark().set) << "an empty segment moves no mark";
}

// The node's best share for a caller that holds the read guard: the election
// read through that guard, no lock taken; a guard that is not held gives the
// last published election.
TEST(DashRoundSegments, BestShareThroughAHeldGuardTakesNoLock)
{
    QuietLog quiet;
    SegNode node;
    trunk(node, 5);
    {
        auto guard = node.dash::NodeImpl::read_tracker();
        ASSERT_TRUE(static_cast<bool>(guard));
        EXPECT_EQ(node.dash::NodeImpl::best_share_hash(guard), H(5));
        EXPECT_EQ(rs::BestShare{}(node, guard), H(5)) << "the lane's best-share read is the held-guard one";
        EXPECT_EQ(node.held_best.load(), 1);
        EXPECT_EQ(node.self_locking_best.load(), 0)
            << "the lane's best-share read went through the accessor that locks itself";
        EXPECT_EQ(node.guards.load(), 0) << "the lane's best-share read took a read guard of its own";
    }
    {
        // Held exclusively by another thread: the guard here is not held.
        LockedElsewhere hold(node.dash::NodeImpl::tracker_mutex());
        auto guard = node.dash::NodeImpl::read_tracker();
        EXPECT_FALSE(static_cast<bool>(guard));
        EXPECT_EQ(node.dash::NodeImpl::best_share_hash(guard), node.snapshot_best_share());
        EXPECT_TRUE(node.dash::NodeImpl::best_share_hash(guard).IsNull()) << "nothing was published";
    }

    const auto src = impl_src("/dash/node.cpp");
    const auto body = section(src, "uint256NodeImpl::best_share_hash(constTrackerReadGuard&held){",
                              "voidNodeImpl::broadcast_share(");
    ASSERT_FALSE(body.empty()) << "the held-guard best_share_hash is not defined in node.cpp";
    // The whole body: the assert, the published election for a guard that is
    // not held, and the election read straight off the tracker. Any other call
    // in it (a helper that locks the tracker itself included) changes this text.
    EXPECT_EQ(body,
              "uint256NodeImpl::best_share_hash(constTrackerReadGuard&held){"
              "assert(!is_compute_thread()&&"
              "\"best_share_hash(guard)isforIO-sideguards;thecomputethread\"\"readsthetrackerdirectly\");"
              "constboolhas_peers=m_peer_count.load(std::memory_order_relaxed)>0;"
              "if(!held)returnpublished_work_share(has_peers);"
              "returndash::mint::elect_best_share(m_tracker,m_best_share_hash,has_peers);}")
        << "the held-guard overload is not the assert, the published fallback and the election";
    // The published fallback reads the snapshot under its own mutex, nothing else.
    EXPECT_NE(impl_src("/dash/node.hpp")
                  .find("uint256published_work_share(boolhas_peers)const{"
                        "std::lock_guard<std::mutex>lock(m_snapshot_mutex);"
                        "returnhas_peers?m_snapshot.verified_best:m_snapshot.best_share;}"),
              std::string::npos)
        << "the published fallback is not one read of the snapshot";
    for (const char* word : {"m_tracker_mutex", "tracker_mutex", "read_tracker", "lock", "best_share_hash()"})
        EXPECT_EQ(body.find(word, 1), std::string::npos) << "the held-guard overload names " << word;

    const auto wiring = impl_src("/dash/round_segment_wiring.hpp");
    EXPECT_EQ(count_of(wiring, "best_share_hash("), 1u);
    EXPECT_NE(wiring.find("returnnode.best_share_hash(guard);"), std::string::npos)
        << "the lane's best-share read does not go through the guard held";
    for (const char* word : {"read_tracker", "tracker_mutex", "tracker_shared_lock"})
        EXPECT_EQ(wiring.find(word), std::string::npos) << "the lane's wiring names " << word;
}

// Both record sites may report one block (the tracker hook fires for a minted
// win too). Its segment is the finder's round, whichever report comes first,
// in one drain or in two.
TEST(DashRoundSegments, StratumAndHookReportsOfOneBlockStoreTheFindersRound)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    ASSERT_NE(r.queue, nullptr);
    trunk(r.node, 5);

    // One drain, the stratum report first: one report of the block is walked.
    r.burst({stratum_report(H(5)), hook_report(H(5))});
    ASSERT_TRUE(r.run_until([&] { return r.segment(H(5)).has_value(); }));
    const auto five = r.segment(H(5));
    ASSERT_TRUE(five.has_value());
    EXPECT_EQ(five->finder_script, script_hex(kKeyA));
    EXPECT_DOUBLE_EQ(five->total, 5 * share_work());
    EXPECT_EQ(r.queue->stats().merged, 1u) << "one block, one walk";
    EXPECT_EQ(r.queue->stats().walked, 1u);
    EXPECT_EQ(r.queue->stats().empty, 0u);
    EXPECT_EQ(r.queue->stats().share_waits, 0u) << "a held share is not waited for";

    // Two drains, the hook's report first: the second changes nothing.
    r.add_locked({{6, kKeyB}});
    r.queue->report(hook_report(H(6)));
    ASSERT_TRUE(r.run_until([&] { return r.segment(H(6)).has_value(); }));
    const auto first = r.segment(H(6));
    ASSERT_TRUE(first.has_value());
    EXPECT_EQ(first->finder_script, script_hex(kKeyB));
    EXPECT_DOUBLE_EQ(first->total, 1 * share_work());
    r.queue->report(stratum_report(H(6)));
    ASSERT_TRUE(r.run_until([&] { return r.queue->stats().empty == 1; }))
        << "the block's second report gets an empty segment";
    const auto second = r.segment(H(6));
    ASSERT_TRUE(second.has_value());
    EXPECT_EQ(second->finder_script, first->finder_script);
    EXPECT_EQ(second->work, first->work);
    EXPECT_EQ(second->total, first->total);
    EXPECT_EQ(second->needed, first->needed);
    EXPECT_EQ(r.rec->walker().mark().share, H(6).GetHex());

    // The stratum report first, before the mint; the hook's report after it.
    auto win = stratum_report(H(7));
    win.share_tries = 1000000;
    r.queue->report(win);
    r.run_for(60ms);
    EXPECT_FALSE(r.segment(H(7)).has_value());
    r.add_locked({{7, kKeyA}});
    r.queue->report(hook_report(H(7)));
    ASSERT_TRUE(r.run_until([&] { return r.segment(H(7)).has_value() && r.queue->pending() == 0; }));
    r.run_for(60ms);
    const auto seven = r.segment(H(7));
    ASSERT_TRUE(seven.has_value());
    EXPECT_EQ(seven->finder_script, script_hex(kKeyA)) << "share 7 pays A: it is the finder";
    EXPECT_DOUBLE_EQ(seven->total, 1 * share_work());
    EXPECT_EQ(r.rec->walker().mark().share, H(7).GetHex());
    EXPECT_EQ(r.node.self_locking_best.load(), 0);
}

// The shutdown path: drain_now() records every pending report at once,
// oldest first, without the settle delay and without a share wait.
TEST(DashRoundSegments, DrainNowRecordsThePendingReports)
{
    Rig r(settle_timing(60000ms));
    ASSERT_TRUE(r.tmp.opened);
    ASSERT_NE(r.queue, nullptr);
    trunk(r.node, 9);
    const uint256 block = H(0xd45);

    r.queue->report(stratum_report(block));   // not minted: its share is never held
    r.queue->report(hook_report(H(5)));
    r.drain();
    ASSERT_EQ(r.queue->pending(), 2u);
    EXPECT_FALSE(r.segment(block).has_value());
    EXPECT_FALSE(r.segment(H(5)).has_value());

    r.queue->drain_now();
    EXPECT_EQ(r.queue->pending(), 0u);
    const auto s5 = r.segment(H(5));
    const auto sb = r.segment(block);
    ASSERT_TRUE(s5.has_value()) << "drain_now() left a pending report without a segment";
    ASSERT_TRUE(sb.has_value()) << "drain_now() left a waiting report without a segment";
    EXPECT_EQ(s5->finder_script, script_hex(kKeyA));
    EXPECT_DOUBLE_EQ(s5->total, 5 * share_work());
    EXPECT_TRUE(sb->finder_script.empty());
    EXPECT_DOUBLE_EQ(sb->total, 4 * share_work()) << "shares 6..9, from the best share";
    EXPECT_EQ(r.rec->walker().mark().share, H(9).GetHex());
    EXPECT_EQ(r.queue->stats().share_waits, 0u) << "drain_now() waited for a share";
    EXPECT_EQ(r.queue->stats().drains, 1u);
    EXPECT_EQ(r.queue->stats().walked, 2u);
}

// The removal watcher feeds the accumulator from the chain's removed signal
// (under the tracker's exclusive lock, taking no tracker lock itself), the
// armed flush saves it, re-arms and saves again, and the next finder's
// segment takes it.
TEST(DashRoundSegments, RemovalWatcherFeedsTheAccumulatorAndTheFlushSavesIt)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    ASSERT_NE(r.queue, nullptr);
    rs::watch_round_removals(&r.node, r.rec);
    trunk(r.node, 6, /*verified=*/false);

    {
        std::unique_lock<std::shared_mutex> hold(r.node.dash::NodeImpl::tracker_mutex());
        const int guards = r.node.guards.load();
        const int refs = r.node.tracker_refs.load();
        ASSERT_TRUE(r.node.m_tracker.chain.remove(H(1)));
        EXPECT_EQ(r.node.guards.load(), guards) << "the watcher took the tracker's read guard";
        EXPECT_EQ(r.node.self_locking_best.load(), 0);
        // tracker() only: tracker_mutex() would count one more per call.
        EXPECT_EQ(r.node.tracker_refs.load(), refs + 1) << "the watcher reads the chain through tracker(), once";
    }
    EXPECT_EQ(r.rec->walker().accumulated_shares(), 1u) << "the pruned tail share is counted";
    const auto acc = r.rec->walker().accumulator();
    ASSERT_EQ(acc.work().count(script_hex(kKeyA)), 1u) << "share 1 pays A";
    EXPECT_DOUBLE_EQ(acc.work().at(script_hex(kKeyA)), share_work());
    EXPECT_TRUE(r.store.load_accumulator("DASH").empty()) << "the watcher writes nothing";

    auto timer = std::make_shared<boost::asio::steady_timer>(r.ioc);
    rs::arm_round_flush(timer, r.rec, 10ms);
    EXPECT_TRUE(r.run_until([&] { return !r.store.load_accumulator("DASH").empty(); }))
        << "the armed flush saves the accumulator";
    EXPECT_FALSE(r.rec->walker().dirty());

    // The timer is armed again after a save: the next removal is saved too.
    {
        std::unique_lock<std::shared_mutex> hold(r.node.dash::NodeImpl::tracker_mutex());
        ASSERT_TRUE(r.node.m_tracker.chain.remove(H(2)));
    }
    EXPECT_TRUE(r.rec->walker().dirty());
    EXPECT_TRUE(r.run_until([&] { return r.store.load_accumulator("DASH").work().count(script_hex(kKeyB)) == 1; }))
        << "the save timer was not armed again";
    EXPECT_FALSE(r.rec->walker().dirty());
    timer->cancel();
    r.drain();

    r.queue->report(hook_report(H(6)));
    ASSERT_TRUE(r.run_until([&] { return r.segment(H(6)).has_value(); }));
    const auto seg = r.segment(H(6));
    ASSERT_TRUE(seg.has_value());
    EXPECT_DOUBLE_EQ(seg->total, 6 * share_work()) << "four shares walked and the two pruned";
    EXPECT_DOUBLE_EQ(seg->work.at(script_hex(kKeyA)), 3 * share_work());
    EXPECT_DOUBLE_EQ(seg->work.at(script_hex(kKeyB)), 3 * share_work());
}

// arm_round_flush() arms its next save inside a try block: nothing the re-arm
// throws leaves the timer's handler.
TEST(DashRoundSegments, FlushTimerReArmsInsideTry)
{
    const auto wiring = impl_src("/dash/round_segment_wiring.hpp");
    EXPECT_NE(wiring.find("try{arm_round_flush(std::move(timer),std::move(recorder),every);}catch(...){"),
              std::string::npos)
        << "the save timer's re-arm is not inside try/catch(...)";
    EXPECT_NE(wiring.find("try{if(!recorder->flush())"), std::string::npos)
        << "the timer's save is not inside try";
    EXPECT_EQ(count_of(wiring, "arm_round_flush("), 2u) << "its definition and its one re-arm";
}

// The held window is the depth clean_tracker's drop-tails prunes at, and the
// segments are kept under the chain label "DASH".
TEST(DashRoundSegments, HeldWindowIsThePruneDepthAndTheLabelIsDash)
{
    QuietLog quiet;
    EXPECT_EQ(std::string(rs::kChainLabel), "DASH");
    EXPECT_EQ(rs::held_window(4320), 8650u);
    EXPECT_EQ(rs::held_window(400), 810u);
    EXPECT_EQ(rs::held_window_now(),
              2 * static_cast<uint64_t>(dash::SharechainConfig::chain_length()) + 10);

    const auto node_cpp = impl_src("/dash/node.cpp");
    EXPECT_NE(node_cpp.find("constautoCL=static_cast<int32_t>(SharechainConfig::chain_length());"),
              std::string::npos);
    EXPECT_NE(node_cpp.find("dash::drop_tails(m_tracker,2*CL+10,cap,exempt_tail)"), std::string::npos)
        << "clean_tracker's drop-tails no longer prunes at 2 * chain length + 10";
    const auto rule = impl_src("/dash/clean_drop_tails.hpp");
    EXPECT_NE(rule.find("if(min_height<min_head_height)continue;"), std::string::npos)
        << "drop-tails no longer keeps a tail until every head above it is that deep";
}

// main_dash.cpp: the stratum found-block callback reports its row's block to
// the queue after the row is recorded, inside try/catch(...):
//   {block, start = the block's hash, finder, 10 share tries, walk from the
//    best share when the share never comes}.
// Its try block touches neither the tracker nor the store, and never the
// row's miner. The callback holds the queue weakly.
TEST(DashRoundSegments, MainDashStratumCallbackReportsTheBlock)
{
    const auto src = main_dash();
    const auto cb = submit_section(src);
    ASSERT_FALSE(cb.empty()) << "the stratum found-block callback is not bound in main_dash.cpp";
    ASSERT_EQ(count_of(cb, kQueueReport), 1u) << "the stratum callback reports its block once";
    EXPECT_NE(cb.find(std::string("work_source->set_on_found_block_fn([ws,") + kWeakQueue
                      + "](uint32_theight,constuint256&block_hash,"),
              std::string::npos)
        << "the callback does not hold the queue weakly, or holds more than it and the web server";
    ASSERT_EQ(count_of(cb, "mi->record_found_block("), 1u);
    EXPECT_LT(cb.find("mi->record_found_block("), cb.find(kQueueReport))
        << "the round is reported after its row is recorded";

    const auto block = report_try_block(cb);
    ASSERT_FALSE(block.empty()) << "the report is not the last statement of a try block closed by catch(...)";
    expect_no_tracker_access(block);
    EXPECT_EQ(block,
              "try{if(constautoqueue=round_weak.lock()){"
              "c2pool::storage::RoundReportseg_report;"
              "seg_report.block_hash=block_hash.GetHex();"
              "seg_report.start=block_hash;"
              "seg_report.start_is_finder=true;"
              "seg_report.share_tries=10;"
              "seg_report.absent_walks_from_best=true;"
              "queue->report(seg_report);}}catch(...){}")
        << "the stratum report is not {block, the block's hash, finder, 10 share tries, walk from the best share}";
    for (const char* word : {"miner", "get_payout_address", "address", "script"})
        EXPECT_EQ(block.find(word), std::string::npos) << "the report's try block names " << word;
}

// main_dash.cpp: the tracker hook's row sink reports the share that met the
// block target to the queue, inside try/catch(...), after the row is recorded:
//   {block, start = that share, finder, 0 share tries, no walk from the best
//    share}.
// Nothing in it reads the tracker (the hook's caller may hold the tracker's
// exclusive lock). These two are the only reports, one per recorded row.
TEST(DashRoundSegments, MainDashTrackerHookReportsTheShare)
{
    const auto src = main_dash();
    const auto hook = hook_section(src);
    ASSERT_FALSE(hook.empty()) << "the tracker found-block hook is not bound in main_dash.cpp";
    ASSERT_EQ(count_of(hook, kQueueReport), 1u) << "the tracker hook reports its block once";
    EXPECT_NE(hook.find(std::string("[won_ws,") + kWeakQueue + "](constdash::dashboard::FoundBlockRow&row){"),
              std::string::npos)
        << "the row sink does not hold the queue weakly, or holds more than it and the web server";
    ASSERT_EQ(count_of(hook, "mi->record_found_block("), 1u);
    EXPECT_LT(hook.find("mi->record_found_block("), hook.find(kQueueReport))
        << "the round is reported after its row is recorded";

    const auto block = report_try_block(hook);
    ASSERT_FALSE(block.empty()) << "the report is not the last statement of a try block closed by catch(...)";
    expect_no_tracker_access(block);
    EXPECT_EQ(block,
              "try{if(constautoqueue=round_weak.lock()){"
              "c2pool::storage::RoundReportseg_report;"
              "seg_report.block_hash=row.block_hash.GetHex();"
              "seg_report.start=row.block_hash;"
              "seg_report.start_is_finder=true;"
              "seg_report.share_tries=0;"
              "seg_report.absent_walks_from_best=false;"
              "queue->report(seg_report);}}catch(...){}")
        << "the hook's report is not {block, the share, finder, 0 share tries, no walk from the best share}";
    for (const char* word : {"miner", "address", "script"})
        EXPECT_EQ(block.find(word), std::string::npos) << "the report's try block names " << word;

    EXPECT_EQ(count_of(src, "mi->record_found_block("), 2u) << "main_dash.cpp has two found-block record sites";
    EXPECT_EQ(count_of(src, kQueueReport), 2u)
        << "each DASH record site reports a round to the queue, and nothing else does";
    EXPECT_EQ(count_of(src, "c2pool::storage::RoundReport"), 2u);
    EXPECT_EQ(count_of(src, kWeakQueue), 2u) << "each record site holds the queue weakly";
    for (const char* word : {",round_queue]", "[round_queue", "=round_queue]", "=round_queue,"})
        EXPECT_EQ(count_of(src, word), 0u) << "main_dash.cpp captures the queue itself: " << word;
    for (const char* word : {"report_on_io(", "round_split->prepare(", "round_split->commit(",
                             "round_split->on_removed(", "RoundRecordQueue<"})
        EXPECT_EQ(count_of(src, word), 0u) << "main_dash.cpp names " << word;
}

// main_dash.cpp: the recorder lives in the found-block LevelDB under "DASH"
// with the held window; its one queue is made next to it, and its removal
// watcher is registered there, after the node is made and before anything
// starts a think or binds a record site. The accumulator is saved on a timer.
// After the run loop: drain_now() after the compute thread is joined, then
// the accumulator flush. The IO context is declared before the node and the
// queue and runs in one place.
TEST(DashRoundSegments, MainDashStoreQueueWatcherAndShutdown)
{
    const auto src = main_dash();
    const auto run_node = src.substr(src.find("intrun_node("));
    ASSERT_FALSE(run_node.empty());

    const auto ioc = run_node.find("io::io_contextioc;");
    const auto made = run_node.find("autop2p_node_holder=std::make_shared<dash::Node>(&ioc,&config);");
    const auto decl = run_node.find("std::shared_ptr<c2pool::storage::RoundSplitRecorder>round_split;"
                                    "dash::round_segments::RoundQueuePtr<dash::Node>round_queue;");
    const auto store = run_node.find(
        "try{round_split=std::make_shared<c2pool::storage::RoundSplitRecorder>("
        "fblk_leveldb,dash::round_segments::kChainLabel,dash::round_segments::held_window_now());"
        "dash::round_segments::watch_round_removals(&p2p_node,round_split);"
        "round_queue=dash::round_segments::make_round_queue(ioc,&p2p_node,round_split);"
        "}catch(...){round_queue.reset();round_split.reset();");
    const auto think = run_node.find("p2p_node.run_think()");
    const auto clean = run_node.find("p2p_node.clean_tracker()");
    const auto hook = run_node.find("dash::dashboard::make_on_block_found(");
    const auto submit = run_node.find("work_source->set_on_found_block_fn(");
    const auto run = run_node.find("ioc.run();");
    ASSERT_NE(ioc, std::string::npos);
    ASSERT_NE(made, std::string::npos);
    ASSERT_NE(decl, std::string::npos) << "the queue is not declared next to the recorder in the run function";
    ASSERT_NE(store, std::string::npos)
        << "the segments do not live in the found-block LevelDB under the DASH label with the held window, "
           "or the removal watcher and the queue are not made with the recorder";
    ASSERT_NE(think, std::string::npos);
    ASSERT_NE(clean, std::string::npos);
    ASSERT_NE(hook, std::string::npos);
    ASSERT_NE(submit, std::string::npos);
    ASSERT_NE(run, std::string::npos);
    EXPECT_LT(ioc, made) << "the IO context must outlive the node";
    EXPECT_LT(made, decl) << "the queue must go before the node and the IO context do";
    EXPECT_LT(decl, store);
    EXPECT_LT(store, think) << "the watcher must be registered before the first think";
    EXPECT_LT(store, clean);
    EXPECT_LT(store, hook) << "the queue must be made before the tracker hook's row sink takes it";
    EXPECT_LT(store, submit) << "the queue must be made before the stratum callback takes it";
    EXPECT_LT(store, run);
    EXPECT_EQ(count_of(run_node, "watch_round_removals("), 1u);
    EXPECT_EQ(count_of(run_node, "make_round_queue("), 1u) << "one queue per recorder";
    EXPECT_EQ(count_of(run_node, "std::make_shared<c2pool::storage::RoundSplitRecorder>("), 1u);

    const std::string armed =
        "autoround_flush_timer=std::make_shared<io::steady_timer>(ioc);"
        "if(round_split)dash::round_segments::arm_round_flush(round_flush_timer,round_split);";
    const auto timer = run_node.find(armed);
    ASSERT_NE(timer, std::string::npos) << "the accumulator is not saved on a timer";
    EXPECT_LT(timer, run);

    // One run loop; what follows it runs no handler again.
    const auto after = run_node.substr(run);
    const auto rest = after.substr(0, after.find("return0;}"));
    for (const char* word : {"ioc.poll", "ioc.run_one", "ioc.run_for", "ioc.restart"})
        EXPECT_EQ(count_of(run_node.substr(0, run) + rest, word), 0u) << "the run function calls " << word;
    EXPECT_EQ(count_of(rest, "ioc.run("), 1u) << "handlers run after the run loop returned";

    const auto joined = rest.find("p2p_node.join_compute_pools();");
    const auto drain = rest.find("if(round_queue)round_queue->drain_now();");
    const auto flush = rest.find("if(round_split){try{round_split->flush();}catch(...){}}");
    ASSERT_NE(joined, std::string::npos);
    ASSERT_NE(drain, std::string::npos) << "the pending round records are not drained at shutdown";
    ASSERT_NE(flush, std::string::npos) << "the accumulator is not saved at shutdown";
    EXPECT_LT(joined, drain) << "the shutdown drain runs after the compute thread is joined";
    EXPECT_LT(drain, flush) << "the shutdown drain runs before the accumulator flush";
    EXPECT_EQ(count_of(run_node, "drain_now("), 1u);
    EXPECT_EQ(count_of(run_node, "round_split->flush()"), 1u);
}
