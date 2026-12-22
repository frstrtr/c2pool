// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The round segment of each LTC found block (#1830): the lane parts of
// impl/ltc/round_segment_wiring.hpp around the ordered round-record queue
// (c2pool/storage/round_record_queue.hpp), driven on a REAL ltc::NodeImpl with
// a real share chain and a real LevelDB, and the record sites, the queue and
// the shutdown drain of main_ltc.cpp pinned over its comment-stripped source
// (they live inside its run function, which no unit test can drive).
//
// Display only: nothing here reaches a share target, a PPLNS weight, a payout
// or a block. What is pinned:
//
//   (a) a record site only queues its report: it is pending at once, and
//       nothing is read, walked or stored until a drain;
//   (b) nothing thrown leaves the report or the drain, and each record site
//       of main_ltc.cpp wraps its report in try/catch(...);
//   (c) the report reaches neither tracker(), tracker_mutex(), read_tracker()
//       nor best_share_hash(); the drain reads through read_tracker() (a
//       try-lock), a busy tracker is tried again by a timer and the IO thread
//       never waits for it;
//   (d) the store write runs in the drain, after the read guard is released;
//   * a block's finder is the share that is the block; a block without a
//     share walks from the best share (read through the guard held) and has
//     no finder;
//   * a minted share not held yet is waited for, ten drains; one that never
//     comes leaves an empty segment;
//   * every reported block gets a segment, an empty one included;
//   * a block reported twice keeps its stored segment; a null-start submit
//     and the hook's finder report of one block store the finder's round;
//   * a burst of hook reports newest first gives each block its own round;
//   * drain_now() records the pending reports, also with the IO context
//     never run after the report;
//   * the removal watcher feeds the accumulator, the armed flush saves it;
//   * the held window is clean_tracker's prune depth, the label is "LTC";
//   * main_ltc.cpp: one queue, made over the sharechain node; both sites
//     report to it after their row; the startup scan gathers nothing; the
//     ordered shutdown drains after the compute join, before the save.
//
// Folded into the EXISTING allowlisted `share_test` target (the #769 trap).
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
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
#include <impl/ltc/node.hpp>
#include <impl/ltc/round_segment_wiring.hpp>
#include <impl/ltc/share.hpp>
#include <impl/ltc/share_check.hpp>

#ifndef C2POOL_IMPL_DIR
#error "C2POOL_IMPL_DIR must be defined by CMake to the path of src/impl"
#endif

namespace {

namespace rs = ltc::round_segments;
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
    return HexStr(ltc::pubkey_hash_to_script(k, 0));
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

/// A real node. read_tracker(), best_share_hash(), tracker() and
/// tracker_mutex() are counted on their way to the node's own.
struct SegNode : public ltc::NodeImpl
{
    SegNode() : ltc::NodeImpl() { m_chain = &m_tracker.chain; }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using ltc::NodeImpl::m_tracker;
    using ltc::NodeImpl::m_best_share_hash;

    std::atomic<int> guards{0};              ///< read_tracker() calls
    std::atomic<int> self_locking_best{0};   ///< best_share_hash() calls (it locks itself)
    std::atomic<bool> throw_on_read{false};  ///< read_tracker() throws (not a std::exception)
    std::atomic<int> tracker_refs{0};        ///< tracker() and tracker_mutex() calls
    std::atomic<int> held_best{0};           ///< best_share_hash(guard) calls

    auto& tracker()
    {
        tracker_refs.fetch_add(1);
        return ltc::NodeImpl::tracker();
    }
    std::shared_mutex& tracker_mutex()
    {
        tracker_refs.fetch_add(1);
        return ltc::NodeImpl::tracker_mutex();
    }

    auto read_tracker()
    {
        guards.fetch_add(1);
        if (throw_on_read.load())
            throw 1830;
        return ltc::NodeImpl::read_tracker();
    }
    uint256 best_share_hash()
    {
        self_locking_best.fetch_add(1);
        return ltc::NodeImpl::best_share_hash();
    }
    uint256 best_share_hash(const ltc::NodeImpl::TrackerReadGuard& held)
    {
        held_best.fetch_add(1);
        return ltc::NodeImpl::best_share_hash(held);
    }

    /// Share `n` on share `prev`, paying `key`.
    void add(uint64_t n, const uint256& prev, const char* key, bool verified = true)
    {
        auto* s = new ltc::MergedMiningShare(H(n), prev);
        s->m_bits = kBits;
        s->m_max_bits = kBits;
        s->m_absheight = static_cast<uint32_t>(n);
        s->m_pubkey_hash.SetHex(key);
        s->m_pubkey_type = 0;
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
            / ("ltc_round_segments_" + std::to_string(rd()) + "_" + std::to_string(rd()));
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

/// A node, a recorder on a fresh LevelDB and an IO context nothing runs yet.
struct Rig {
    QuietLog quiet;
    TmpDb tmp;
    SegNode node;
    std::shared_ptr<RoundSplitRecorder> rec;
    RoundSplitStore store;
    boost::asio::io_context ioc;

    Rig()
        : rec(std::make_shared<RoundSplitRecorder>(tmp.db, rs::kChainLabel, rs::held_window_of(node))),
          store(*tmp.db)
    {
    }

    std::optional<core::luck::RoundSegment> segment(const uint256& block)
    {
        return store.load_segment("LTC", block.GetHex());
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

/// The payout script read, with the state of the tracker lock noted at each
/// call (the walk reads scripts).
struct ProbeScript {
    std::shared_mutex* tracker_mutex{nullptr};
    std::atomic<int>* reads{nullptr};
    std::atomic<int>* reads_unlocked{nullptr};

    std::vector<unsigned char> operator()(const auto* share) const
    {
        reads->fetch_add(1);
        if (tracker_free(*tracker_mutex))
            reads_unlocked->fetch_add(1);
        return ltc::get_share_script(share);
    }
};

/// A payout script read that throws (not a std::exception).
struct ThrowingScript {
    std::vector<unsigned char> operator()(const auto*) const
    {
        throw 1830;
    }
};

/// Short delays for the functional tests.
RoundQueueTiming fast(std::chrono::milliseconds retry = 20ms)
{
    RoundQueueTiming t;
    t.settle = 20ms;
    t.settle_max = 200ms;
    t.retry = retry;
    return t;
}

/// The report main_ltc's submit callback makes for `block`: the share is the
/// block when the submit kept one.
RoundReport submit_report(const uint256& block, bool share_kept)
{
    RoundReport r;
    r.block_hash = block.GetHex();
    r.start = share_kept ? block : uint256();
    r.start_is_finder = share_kept;
    r.share_tries = rs::kShareTries;
    r.absent_walks_from_best = false;
    return r;
}

/// The report main_ltc's tracker hook makes for `block`, found by `share`.
RoundReport hook_report(const uint256& block, const uint256& share)
{
    RoundReport r;
    r.block_hash = block.GetHex();
    r.start = share;
    r.start_is_finder = true;
    r.share_tries = 0;
    r.absent_walks_from_best = false;
    return r;
}

// ── main_ltc.cpp, comment-stripped ──────────────────────────────────────────

std::string read_text(const std::string& path)
{
    std::ifstream in(path);
    EXPECT_TRUE(in.good()) << "cannot open " << path;
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// Comments -> spaces (offsets kept); string and char literals left intact.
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
            else if (c == '\'') st = kChr;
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

/// main_ltc.cpp without comments and white space.
std::string main_ltc()
{
    return squash(strip_comments(read_text(std::string(C2POOL_IMPL_DIR) + "/../c2pool/main_ltc.cpp")));
}

/// A record site's report: the queue is held weakly and reported to.
const char* const kReport = "if(constautoqueue=weak_round_queue.lock())queue->report(seg_round);";
/// A record site's capture of the queue.
const char* const kCapture =
    "weak_round_queue=std::weak_ptr<ltc::round_segments::RoundQueue<ltc::Node>>(round_queue)](";

/// The try block around the one report of `sec` (squashed source): from its
/// "try{" to the "catch(...)" that closes it. "" when the report is not the
/// last statement of a try block closed by catch(...).
std::string report_try_block(const std::string& sec)
{
    const auto rep = sec.find(kReport);
    if (rep == std::string::npos) return {};
    const auto open = sec.rfind("try{", rep);
    if (open == std::string::npos) return {};
    const std::string close = std::string(kReport) + "}catch(...){}";
    if (sec.compare(rep, close.size(), close) != 0) return {};
    const std::string body = sec.substr(open, rep - open);
    if (body.find("catch") != std::string::npos) return {};
    return sec.substr(open, rep + close.size() - open);
}

/// Nothing in `block` reaches the tracker, its lock or the store.
void expect_no_tracker_access(const std::string& block)
{
    for (const char* word : {"read_tracker", "best_share_hash", "tracker_mutex", "tracker_shared_lock",
                             "tracker()", "guard", "->commit(", "->flush(", "->prepare(", "drain_now",
                             "report_on_io"})
        EXPECT_EQ(block.find(word), std::string::npos) << "the report's try block names " << word;
}

} // namespace

// (a), (c): report() appends the report to the pending list and posts one
// task, the arming of the drain timer. It reaches neither tracker(),
// tracker_mutex(), read_tracker() nor best_share_hash(), stores nothing and
// walks nothing; neither does its task. The drain reads, walks and stores.
TEST(LtcRoundSegments, ReportOnlyPostsAndTakesNoTrackerLock)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);
    const auto queue = rs::make_round_queue(r.ioc, &r.node, r.rec, fast());
    ASSERT_NE(queue, nullptr);

    const int refs = r.node.tracker_refs.load();
    queue->report(hook_report(H(5), H(5)));
    EXPECT_EQ(r.node.tracker_refs.load(), refs) << "the report reached the tracker or its lock";
    EXPECT_EQ(r.node.guards.load(), 0) << "the report took the tracker's read guard";
    EXPECT_EQ(r.node.self_locking_best.load(), 0) << "the report asked for the best share";
    EXPECT_EQ(r.node.held_best.load(), 0) << "the report asked for the best share";
    EXPECT_EQ(queue->pending(), 1u) << "the report is pending as soon as report() returns";
    EXPECT_EQ(queue->stats().drains, 0u) << "the report drained";
    EXPECT_FALSE(r.segment(H(5)).has_value()) << "the report stored the segment itself";
    EXPECT_FALSE(r.rec->walker().mark().set) << "the report walked the chain itself";

    // Its one task arms the timer: nothing is read, walked or stored.
    r.ioc.restart();
    EXPECT_EQ(r.ioc.poll_one(), 1u) << "the report posts one task";
    EXPECT_EQ(queue->pending(), 1u);
    EXPECT_EQ(queue->stats().drains, 0u);
    EXPECT_EQ(r.node.guards.load(), 0);
    EXPECT_EQ(r.node.tracker_refs.load(), refs);
    EXPECT_FALSE(r.segment(H(5)).has_value());

    EXPECT_TRUE(r.run_until([&] { return r.segment(H(5)).has_value(); }));
    const auto seg = r.segment(H(5));
    ASSERT_TRUE(seg.has_value()) << "the queue's drain stores the segment";
    EXPECT_EQ(r.node.guards.load(), 1) << "one drain, one read guard";
    EXPECT_EQ(r.node.self_locking_best.load(), 0);
    EXPECT_EQ(r.node.tracker_refs.load(), refs) << "the drain reads through its guard only";
    EXPECT_EQ(seg->finder_script, script_hex(kKeyA)) << "share 5 pays A: it is the finder";
    ASSERT_EQ(seg->work.size(), 2u);
    EXPECT_DOUBLE_EQ(seg->work.at(script_hex(kKeyA)), 3 * share_work());
    EXPECT_DOUBLE_EQ(seg->work.at(script_hex(kKeyB)), 2 * share_work());
    EXPECT_DOUBLE_EQ(seg->total, 5 * share_work());
    EXPECT_TRUE(r.rec->walker().mark().set);
    EXPECT_EQ(r.rec->walker().mark().share, H(5).GetHex());
    EXPECT_EQ(queue->pending(), 0u);
    EXPECT_EQ(queue->stats().walked, 1u);
}

// The lane's queue runs on the default timing
// (2 s settle, 10 s at most, 1 s retry, 30 busy tries); a minted share is
// waited for 10 drains; a queue needs a recorder, not a node.
TEST(LtcRoundSegments, QueueRunsOnTheDefaultTiming)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    const auto queue = rs::make_round_queue(r.ioc, &r.node, r.rec);
    ASSERT_NE(queue, nullptr);
    EXPECT_EQ(queue->timing().settle, 2000ms);
    EXPECT_EQ(queue->timing().settle_max, 10000ms);
    EXPECT_EQ(queue->timing().retry, 1000ms);
    EXPECT_EQ(queue->timing().busy_tries, 30);
    EXPECT_EQ(rs::kShareTries, 10);
    EXPECT_EQ(submit_report(H(5), true).share_tries, 10);
    EXPECT_EQ(std::string(rs::kLogTag), "LTC-ROUND");

    EXPECT_EQ(rs::make_round_queue(r.ioc, &r.node, rs::RecorderPtr{}), nullptr) << "a queue without a recorder";
    EXPECT_NE(rs::make_round_queue(r.ioc, static_cast<SegNode*>(nullptr), r.rec), nullptr)
        << "a node without a sharechain still has a queue: its blocks get empty segments";
}

// (d): the walk runs under the read guard, the store write after it is
// released.
TEST(LtcRoundSegments, StoreWriteRunsAfterTheReadGuardIsReleased)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);
    std::shared_mutex& mtx = r.node.tracker_mutex();
    std::atomic<int> reads{0}, reads_unlocked{0}, writes{0}, writes_locked{0};
    using ProbeQueue = c2pool::storage::RoundRecordQueue<SegNode, rs::BestShare, ProbeScript>;
    const auto queue = ProbeQueue::create(r.ioc, &r.node, r.rec, rs::BestShare{},
                                          ProbeScript{&mtx, &reads, &reads_unlocked}, rs::kLogTag, fast());
    r.rec->before_write_for_test = [&] {
        writes.fetch_add(1);
        if (!tracker_free(mtx))
            writes_locked.fetch_add(1);
    };

    queue->report(hook_report(H(5), H(5)));
    EXPECT_EQ(reads.load(), 0);
    EXPECT_EQ(writes.load(), 0) << "the report wrote to the store";
    EXPECT_TRUE(r.run_until([&] { return r.segment(H(5)).has_value(); }));
    EXPECT_GE(reads.load(), 1) << "the walk reads the shares' scripts";
    EXPECT_EQ(reads_unlocked.load(), 0) << "the walk ran without the tracker's lock";
    EXPECT_EQ(writes.load(), 1) << "one store write for one block";
    EXPECT_EQ(writes_locked.load(), 0) << "the store write ran under the tracker's lock";
    r.rec->before_write_for_test = nullptr;
}

// (c): while the tracker is locked exclusively the report returns at once,
// the IO thread keeps running its other tasks, and the drain is tried again
// by a timer until the lock is free.
TEST(LtcRoundSegments, BusyTrackerNeverBlocksTheIoContext)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);
    // The busy tries never run out here, however long this thread is kept
    // off the CPU with the lock held: the test is about not blocking.
    auto timing = fast();
    timing.busy_tries = 1000000;
    const auto queue = rs::make_round_queue(r.ioc, &r.node, r.rec, timing);
    ASSERT_NE(queue, nullptr);
    IoThread io(r.ioc);
    std::atomic<bool> marker{false};

    {
        std::unique_lock<std::shared_mutex> hold(r.node.tracker_mutex());
        queue->report(hook_report(H(5), H(5)));   // returns with the tracker locked
        EXPECT_TRUE(wait_until([&] { return queue->stats().busy_retries >= 2; }, 5000ms))
            << "a busy tracker is tried again by a timer";
        boost::asio::post(r.ioc, [&marker] { marker.store(true); });
        EXPECT_TRUE(wait_until([&] { return marker.load(); }, 5000ms))
            << "the IO thread waits for the tracker instead of trying it";
        EXPECT_GE(r.node.guards.load(), 2);
        // One retry per 20 ms timer: 100000 of them would take half an hour.
        EXPECT_LT(queue->stats().busy_retries, 100000u)
            << "the busy tracker is retried in a loop, not by a timer";
        EXPECT_EQ(queue->stats().busy_exhausted, 0u);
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
TEST(LtcRoundSegments, BusyTriesRunOutGivesAnEmptySegment)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);
    auto timing = fast(10ms);
    timing.busy_tries = 2;
    const auto queue = rs::make_round_queue(r.ioc, &r.node, r.rec, timing);
    ASSERT_NE(queue, nullptr);
    IoThread io(r.ioc);

    std::optional<core::luck::RoundSegment> seg;
    {
        std::unique_lock<std::shared_mutex> hold(r.node.tracker_mutex());
        queue->report(hook_report(H(5), H(5)));
        EXPECT_TRUE(wait_until([&] { return r.segment(H(5)).has_value(); }, 5000ms))
            << "a block whose record never got the tracker has no segment";
        seg = r.segment(H(5));
        EXPECT_EQ(r.node.guards.load(), 3) << "the first try and two more";
        EXPECT_EQ(queue->stats().busy_retries, 2u);
        EXPECT_EQ(queue->stats().busy_exhausted, 1u);
    }
    ASSERT_TRUE(seg.has_value());
    EXPECT_EQ(seg->total, 0.0);
    EXPECT_TRUE(seg->work.empty());
    EXPECT_TRUE(seg->finder_script.empty());
    EXPECT_FALSE(r.rec->walker().mark().set) << "an empty segment moves no mark";
}

// (b): nothing thrown leaves report() or the drain, not a std::exception
// either: the tracker read throws, the script read throws, drain_now() meets
// both. The block still gets its segment row.
TEST(LtcRoundSegments, NothingThrownLeavesTheReportOrTheDrain)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);
    const auto queue = rs::make_round_queue(r.ioc, &r.node, r.rec, fast());
    ASSERT_NE(queue, nullptr);
    const RoundReport five = hook_report(H(5), H(5));
    EXPECT_TRUE(noexcept(queue->report(five)));
    EXPECT_TRUE(noexcept(queue->drain_now()));

    // The tracker read throws in the drain.
    r.node.throw_on_read.store(true);
    EXPECT_NO_THROW(queue->report(five));
    bool stored = false;
    EXPECT_NO_THROW(stored = r.run_until([&] { return r.segment(H(5)).has_value(); }))
        << "the drain let an exception out of the IO context";
    EXPECT_EQ(r.node.guards.load(), 1) << "the drain ran and its tracker read threw";
    ASSERT_TRUE(stored) << "a block whose drain threw has no segment";
    EXPECT_EQ(r.segment(H(5))->total, 0.0);
    EXPECT_FALSE(r.rec->walker().mark().set);

    // The same in drain_now().
    queue->report(hook_report(H(4), H(4)));
    r.ioc.restart();
    EXPECT_EQ(r.ioc.poll_one(), 1u);
    EXPECT_NO_THROW(queue->drain_now());
    EXPECT_EQ(queue->pending(), 0u);
    ASSERT_TRUE(r.segment(H(4)).has_value());
    EXPECT_EQ(r.segment(H(4))->total, 0.0);

    // The same block goes through once the read works: a walked segment
    // replaces the empty one.
    r.node.throw_on_read.store(false);
    queue->report(five);
    EXPECT_TRUE(r.run_until([&] {
        const auto seg = r.segment(H(5));
        return seg && seg->total > 0.0;
    }));
    EXPECT_DOUBLE_EQ(r.segment(H(5))->total, 5 * share_work());

    // The script read throws in the walk.
    Rig t;
    ASSERT_TRUE(t.tmp.opened);
    trunk(t.node, 5);
    using ThrowQueue = c2pool::storage::RoundRecordQueue<SegNode, rs::BestShare, ThrowingScript>;
    const auto tqueue = ThrowQueue::create(t.ioc, &t.node, t.rec, rs::BestShare{}, ThrowingScript{},
                                           rs::kLogTag, fast());
    tqueue->report(hook_report(H(5), H(5)));
    stored = false;
    EXPECT_NO_THROW(stored = t.run_until([&] { return t.segment(H(5)).has_value(); }))
        << "the walk let an exception out of the IO context";
    EXPECT_TRUE(stored) << "a block whose walk threw has no segment";
    // The IO context still runs tasks.
    bool ran = false;
    boost::asio::post(t.ioc, [&ran] { ran = true; });
    t.drain();
    EXPECT_TRUE(ran);
}

// A local submit names the share it minted. A share the tracker does not hold
// yet is waited for; the segment is then walked from it, and it is the finder.
TEST(LtcRoundSegments, MintedShareNotHeldYetIsWaitedFor)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);
    const auto queue = rs::make_round_queue(r.ioc, &r.node, r.rec, fast(50ms));
    ASSERT_NE(queue, nullptr);

    // Each pass of run_until is 10 ms and a waiting drain runs every 50 ms:
    // two waits are seen with eight of the ten tries left.
    queue->report(submit_report(H(6), /*share_kept=*/true));
    ASSERT_TRUE(r.run_until([&] { return queue->stats().share_waits >= 2; }))
        << "a minted share not held yet is not waited for";
    EXPECT_FALSE(r.segment(H(6)).has_value()) << "no segment while the minted share is waited for";
    EXPECT_FALSE(r.rec->walker().mark().set);
    EXPECT_EQ(queue->pending(), 1u);
    EXPECT_EQ(queue->stats().walked + queue->stats().empty, 0u);

    {
        std::unique_lock<std::shared_mutex> hold(r.node.tracker_mutex());
        r.node.add(6, H(5), kKeyB);
    }
    EXPECT_TRUE(r.run_until([&] { return r.segment(H(6)).has_value(); }));
    const auto seg = r.segment(H(6));
    ASSERT_TRUE(seg.has_value());
    EXPECT_EQ(seg->finder_script, script_hex(kKeyB)) << "share 6 pays B: it is the finder";
    EXPECT_DOUBLE_EQ(seg->total, 6 * share_work());
    EXPECT_EQ(r.rec->walker().mark().share, H(6).GetHex());
    EXPECT_LT(queue->stats().share_waits, 10u);
}

// A minted share that never reaches the tracker: ten waits, then the block
// gets an empty segment. Nothing is walked from the best share for it.
TEST(LtcRoundSegments, MintedShareThatNeverComesGetsAnEmptySegment)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);
    const auto queue = rs::make_round_queue(r.ioc, &r.node, r.rec, fast(5ms));
    ASSERT_NE(queue, nullptr);

    queue->report(submit_report(H(71), /*share_kept=*/true));
    EXPECT_TRUE(r.run_until([&] { return r.segment(H(71)).has_value(); }))
        << "a block whose minted share never arrived has no segment";
    EXPECT_EQ(queue->stats().share_waits, 10u) << "ten waits for the minted share";
    EXPECT_EQ(r.node.guards.load(), 11) << "ten waits, then the record";
    EXPECT_EQ(r.node.held_best.load(), 0) << "no walk from the best share";
    const auto seg = r.segment(H(71));
    ASSERT_TRUE(seg.has_value());
    EXPECT_EQ(seg->total, 0.0);
    EXPECT_TRUE(seg->work.empty());
    EXPECT_TRUE(seg->finder_script.empty());
    EXPECT_FALSE(r.rec->walker().mark().set) << "an empty segment moves no mark";
    EXPECT_EQ(queue->stats().empty, 1u);
    EXPECT_EQ(queue->stats().walked, 0u);
}

// Every reported block gets a segment, an empty one included: a hook share
// that is not held (not waited for), and a node without a sharechain.
TEST(LtcRoundSegments, EveryReportedBlockGetsASegment)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);
    const auto queue = rs::make_round_queue(r.ioc, &r.node, r.rec, fast());
    ASSERT_NE(queue, nullptr);

    // The tracker hook's report: no wait for its share.
    queue->report(hook_report(H(72), H(72)));
    EXPECT_TRUE(r.run_until([&] { return r.segment(H(72)).has_value(); }));
    EXPECT_EQ(r.node.guards.load(), 1);
    EXPECT_EQ(queue->stats().share_waits, 0u) << "the hook's share is not waited for";

    // No sharechain node.
    const auto bare = rs::make_round_queue(r.ioc, static_cast<SegNode*>(nullptr), r.rec, fast());
    ASSERT_NE(bare, nullptr);
    bare->report(submit_report(H(73), /*share_kept=*/true));
    bare->report(submit_report(H(74), /*share_kept=*/false));
    EXPECT_TRUE(r.run_until([&] { return r.segment(H(73)).has_value() && r.segment(H(74)).has_value(); }));
    EXPECT_EQ(r.node.guards.load(), 1);

    for (const uint64_t n : {72, 73, 74}) {
        const auto seg = r.segment(H(n));
        ASSERT_TRUE(seg.has_value()) << "block " << n << " has no segment";
        EXPECT_EQ(seg->total, 0.0) << n;
        EXPECT_TRUE(seg->work.empty()) << n;
        EXPECT_TRUE(seg->finder_script.empty()) << n;
    }
    EXPECT_FALSE(r.rec->walker().mark().set) << "an empty segment moves no mark";
}

// A block without a share of its own (a JSON-RPC submitblock): the walk starts
// at the best share, read through the guard the drain holds, and the segment
// names no finder.
TEST(LtcRoundSegments, BlockWithoutAShareWalksFromTheBestShareAndHasNoFinder)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);
    const auto queue = rs::make_round_queue(r.ioc, &r.node, r.rec, fast());
    ASSERT_NE(queue, nullptr);
    const uint256 block = H(0xb10c);
    ASSERT_FALSE(r.node.m_tracker.chain.contains(block));

    queue->report(submit_report(block, /*share_kept=*/false));
    EXPECT_TRUE(r.run_until([&] { return r.segment(block).has_value(); }));
    const auto seg = r.segment(block);
    ASSERT_TRUE(seg.has_value());
    EXPECT_TRUE(seg->finder_script.empty()) << "a block without a share has no finder";
    EXPECT_DOUBLE_EQ(seg->total, 5 * share_work()) << "the walk starts at the best share";
    EXPECT_DOUBLE_EQ(seg->work.at(script_hex(kKeyA)), 3 * share_work());
    EXPECT_DOUBLE_EQ(seg->work.at(script_hex(kKeyB)), 2 * share_work());
    EXPECT_EQ(r.rec->walker().mark().share, H(5).GetHex()) << "the mark is the share the block was built on";
    EXPECT_EQ(r.node.guards.load(), 1);
    EXPECT_EQ(queue->stats().share_waits, 0u) << "a null start is not waited for";
    EXPECT_EQ(r.node.held_best.load(), 1) << "the best share is read through the guard held";
    EXPECT_EQ(r.node.self_locking_best.load(), 0)
        << "best_share_hash() locks the tracker itself: under a held guard the held overload is used";

    // The next finder's segment ends at that share.
    {
        std::unique_lock<std::shared_mutex> hold(r.node.tracker_mutex());
        r.node.add(6, H(5), kKeyB);
        r.node.add(7, H(6), kKeyB);
    }
    queue->report(hook_report(H(7), H(7)));
    EXPECT_TRUE(r.run_until([&] { return r.segment(H(7)).has_value(); }));
    const auto next = r.segment(H(7));
    ASSERT_TRUE(next.has_value());
    EXPECT_EQ(next->finder_script, script_hex(kKeyB));
    EXPECT_DOUBLE_EQ(next->total, 2 * share_work());
    EXPECT_DOUBLE_EQ(next->needed, 2 * share_work()) << "two shares since the mark, both seen";
}

// Both record sites may report one block (the tracker hook fires for the
// finder's own share too). A later report changes nothing; two reports in one
// drain give one walk.
TEST(LtcRoundSegments, BlockReportedTwiceKeepsItsStoredSegment)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);
    const auto queue = rs::make_round_queue(r.ioc, &r.node, r.rec, fast());
    ASSERT_NE(queue, nullptr);

    // The tracker hook's report, then the submit's in a later drain.
    queue->report(hook_report(H(5), H(5)));
    EXPECT_TRUE(r.run_until([&] { return r.segment(H(5)).has_value(); }));
    const auto first = r.segment(H(5));
    ASSERT_TRUE(first.has_value());
    ASSERT_GT(first->total, 0.0);

    queue->report(submit_report(H(5), /*share_kept=*/true));
    EXPECT_TRUE(r.run_until([&] { return queue->stats().drains == 2 && queue->pending() == 0; }));
    const auto second = r.segment(H(5));
    ASSERT_TRUE(second.has_value());
    EXPECT_EQ(second->finder_script, first->finder_script);
    EXPECT_EQ(second->work, first->work);
    EXPECT_EQ(second->total, first->total);
    EXPECT_EQ(second->needed, first->needed);
    EXPECT_EQ(r.rec->walker().mark().share, H(5).GetHex());

    // Both in one drain, the submit's first.
    {
        std::unique_lock<std::shared_mutex> hold(r.node.tracker_mutex());
        r.node.add(6, H(5), kKeyB);
    }
    queue->report(submit_report(H(6), /*share_kept=*/true));
    queue->report(hook_report(H(6), H(6)));
    EXPECT_TRUE(r.run_until([&] { return r.segment(H(6)).has_value(); }));
    const auto six = r.segment(H(6));
    ASSERT_TRUE(six.has_value());
    EXPECT_EQ(six->finder_script, script_hex(kKeyB));
    EXPECT_DOUBLE_EQ(six->total, share_work()) << "one share since the previous finder";
    EXPECT_EQ(r.rec->walker().mark().share, H(6).GetHex());
    EXPECT_EQ(queue->stats().drains, 3u);
    EXPECT_EQ(queue->stats().merged, 1u) << "one report per block in a drain";
}

// A submit whose row kept no share (a null start) and the hook's finder
// report of the same block, in one drain: the block's segment is the finder's
// round, not the walk from the best share.
TEST(LtcRoundSegments, NullStartSubmitAndTheHooksFinderReportStoreTheFindersRound)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 7);   // the best share is 7; the block is share 5
    const auto queue = rs::make_round_queue(r.ioc, &r.node, r.rec, fast());
    ASSERT_NE(queue, nullptr);

    queue->report(submit_report(H(5), /*share_kept=*/false));   // arrives first
    queue->report(hook_report(H(5), H(5)));
    EXPECT_TRUE(r.run_until([&] { return r.segment(H(5)).has_value(); }));
    const auto seg = r.segment(H(5));
    ASSERT_TRUE(seg.has_value());
    EXPECT_EQ(seg->finder_script, script_hex(kKeyA)) << "share 5 pays A: the finder's round is stored";
    EXPECT_DOUBLE_EQ(seg->total, 5 * share_work()) << "shares 1..5, not the walk from the best share";
    EXPECT_EQ(r.rec->walker().mark().share, H(5).GetHex()) << "the mark is the finder's share";
    EXPECT_EQ(queue->stats().drains, 1u);
    EXPECT_EQ(queue->stats().walked, 1u);
    EXPECT_EQ(queue->stats().merged, 1u);
}

// The startup scan fires the tracker hook newest first. A burst of hook
// reports in that order, all queued before the IO context runs: each block
// gets its own round, from its share down to the block below it.
TEST(LtcRoundSegments, HookBurstNewestFirstGivesEachBlockItsOwnRound)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 9);
    const auto queue = rs::make_round_queue(r.ioc, &r.node, r.rec, fast());
    ASSERT_NE(queue, nullptr);

    queue->report(hook_report(H(9), H(9)));
    queue->report(hook_report(H(7), H(7)));
    queue->report(hook_report(H(4), H(4)));
    queue->report(hook_report(H(9), H(9)));   // the same block from a second head
    EXPECT_TRUE(r.run_until([&] {
        return r.segment(H(4)).has_value() && r.segment(H(7)).has_value() && r.segment(H(9)).has_value();
    }));
    EXPECT_EQ(queue->stats().drains, 1u) << "the burst is one drain";

    const auto oldest = r.segment(H(4));
    const auto middle = r.segment(H(7));
    const auto newest = r.segment(H(9));
    ASSERT_TRUE(oldest.has_value());
    ASSERT_TRUE(middle.has_value());
    ASSERT_TRUE(newest.has_value());
    EXPECT_EQ(oldest->finder_script, script_hex(kKeyB)) << "share 4 pays B";
    EXPECT_DOUBLE_EQ(oldest->total, 4 * share_work()) << "shares 1..4";
    EXPECT_EQ(middle->finder_script, script_hex(kKeyA)) << "share 7 pays A";
    EXPECT_DOUBLE_EQ(middle->total, 3 * share_work()) << "shares 5..7";
    EXPECT_EQ(newest->finder_script, script_hex(kKeyA)) << "share 9 pays A";
    EXPECT_DOUBLE_EQ(newest->total, 2 * share_work()) << "shares 8..9";
    EXPECT_EQ(r.rec->walker().mark().share, H(9).GetHex());
    EXPECT_EQ(queue->stats().walked, 3u);
    EXPECT_EQ(queue->stats().merged, 1u);
}

// drain_now(), the shutdown path: the pending reports get their segments at
// once, oldest first, and a report waiting for its share counts as out of
// tries.
TEST(LtcRoundSegments, DrainNowRecordsThePendingReports)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 9);
    // Delays no test waits out: only drain_now() can record here.
    RoundQueueTiming slow;
    slow.settle = 60000ms;
    slow.settle_max = 60000ms;
    const auto queue = rs::make_round_queue(r.ioc, &r.node, r.rec, slow);
    ASSERT_NE(queue, nullptr);

    queue->report(hook_report(H(9), H(9)));
    queue->report(hook_report(H(4), H(4)));
    queue->report(submit_report(H(71), /*share_kept=*/true));   // its share never comes
    r.ioc.restart();
    r.ioc.poll();   // the arming tasks run; no drain is due for a minute
    ASSERT_EQ(queue->pending(), 3u);
    EXPECT_EQ(queue->stats().drains, 0u);
    EXPECT_FALSE(r.segment(H(9)).has_value());

    queue->drain_now();
    EXPECT_EQ(queue->pending(), 0u) << "drain_now() left a report pending";
    EXPECT_EQ(queue->stats().share_waits, 0u) << "drain_now() waits for no share";
    const auto older = r.segment(H(4));
    const auto newer = r.segment(H(9));
    const auto absent = r.segment(H(71));
    ASSERT_TRUE(older.has_value());
    ASSERT_TRUE(newer.has_value());
    ASSERT_TRUE(absent.has_value()) << "a report still waiting at shutdown has no segment";
    EXPECT_DOUBLE_EQ(older->total, 4 * share_work());
    EXPECT_DOUBLE_EQ(newer->total, 5 * share_work());
    EXPECT_EQ(absent->total, 0.0);
    EXPECT_EQ(r.rec->walker().mark().share, H(9).GetHex());
}

// The shutdown case: a report made as the tracker hook makes it, with the IO
// context never run after it (the compute thread reports while the IO loop
// has stopped), is on the list, and drain_now() stores its block's segment.
TEST(LtcRoundSegments, HookReportThenDrainNowWithoutTheIoContextStoresTheSegment)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);
    const auto queue = rs::make_round_queue(r.ioc, &r.node, r.rec);   // the node's own timing
    ASSERT_NE(queue, nullptr);

    {
        // The hook runs with the tracker locked exclusively.
        std::unique_lock<std::shared_mutex> hold(r.node.tracker_mutex());
        queue->report(hook_report(H(5), H(5)));
    }
    EXPECT_EQ(queue->pending(), 1u) << "the report is not on the list when report() returns";
    EXPECT_EQ(r.node.guards.load(), 0);
    EXPECT_FALSE(r.segment(H(5)).has_value());

    queue->drain_now();   // r.ioc has run nothing
    EXPECT_EQ(queue->pending(), 0u);
    EXPECT_EQ(queue->stats().drains, 1u);
    const auto seg = r.segment(H(5));
    ASSERT_TRUE(seg.has_value()) << "a block reported before the shutdown drain has no segment";
    EXPECT_EQ(seg->finder_script, script_hex(kKeyA)) << "share 5 pays A: it is the finder";
    EXPECT_DOUBLE_EQ(seg->total, 5 * share_work());
    EXPECT_TRUE(r.rec->walker().mark().set);
    EXPECT_EQ(r.rec->walker().mark().share, H(5).GetHex());
}

// The removal watcher feeds the accumulator from the chain's removed signal,
// the armed flush saves it, and the next finder's segment takes it.
TEST(LtcRoundSegments, RemovalWatcherFeedsTheAccumulatorAndTheFlushSavesIt)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    rs::watch_round_removals(&r.node, r.rec);
    trunk(r.node, 6, /*verified=*/false);

    {
        std::unique_lock<std::shared_mutex> hold(r.node.tracker_mutex());
        ASSERT_TRUE(r.node.m_tracker.chain.remove(H(1)));
    }
    EXPECT_EQ(r.rec->walker().accumulated_shares(), 1u) << "the pruned tail share is counted";
    const auto acc = r.rec->walker().accumulator();
    ASSERT_EQ(acc.work().count(script_hex(kKeyA)), 1u) << "share 1 pays A";
    EXPECT_DOUBLE_EQ(acc.work().at(script_hex(kKeyA)), share_work());
    EXPECT_TRUE(r.store.load_accumulator("LTC").empty()) << "the watcher writes nothing";

    auto timer = std::make_shared<boost::asio::steady_timer>(r.ioc);
    rs::arm_round_flush(timer, r.rec, 10ms);
    EXPECT_TRUE(r.run_until([&] { return !r.store.load_accumulator("LTC").empty(); }))
        << "the armed flush saves the accumulator";
    EXPECT_FALSE(r.rec->walker().dirty());
    timer->cancel();
    r.drain();

    const auto queue = rs::make_round_queue(r.ioc, &r.node, r.rec, fast());
    ASSERT_NE(queue, nullptr);
    queue->report(hook_report(H(6), H(6)));
    EXPECT_TRUE(r.run_until([&] { return r.segment(H(6)).has_value(); }));
    const auto seg = r.segment(H(6));
    ASSERT_TRUE(seg.has_value());
    EXPECT_DOUBLE_EQ(seg->total, 6 * share_work()) << "five shares walked and the pruned one";
    EXPECT_DOUBLE_EQ(seg->work.at(script_hex(kKeyA)), 3 * share_work());
    EXPECT_DOUBLE_EQ(seg->work.at(script_hex(kKeyB)), 3 * share_work());
}

// The held window is the depth clean_tracker's drop-tails prunes at, the
// segments are kept under the chain label "LTC", and the accumulator save
// timer re-arms inside a try block.
TEST(LtcRoundSegments, HeldWindowIsThePruneDepthAndTheLabelIsLtc)
{
    QuietLog quiet;
    EXPECT_EQ(std::string(rs::kChainLabel), "LTC");
    EXPECT_EQ(rs::held_window(8640), 17290u);
    EXPECT_EQ(rs::held_window(400), 810u);
    SegNode node;
    ASSERT_NE(node.tracker().m_params, nullptr);
    EXPECT_EQ(rs::held_window_of(node),
              2 * static_cast<uint64_t>(node.tracker().m_params->chain_length) + 10);

    const auto rule = squash(strip_comments(
        read_text(std::string(C2POOL_IMPL_DIR) + "/ltc/clean_drop_tails.hpp")));
    EXPECT_NE(rule.find("if(min_height<2*CL+10)continue;"), std::string::npos)
        << "drop-tails no longer prunes at 2 * chain length + 10";

    const auto wiring = squash(strip_comments(
        read_text(std::string(C2POOL_IMPL_DIR) + "/ltc/round_segment_wiring.hpp")));
    EXPECT_NE(wiring.find("try{arm_round_flush(std::move(timer),std::move(recorder),every);}catch(...){"),
              std::string::npos)
        << "the accumulator save timer does not re-arm inside a try block";
    EXPECT_NE(wiring.find("returnnode.best_share_hash(guard);"), std::string::npos)
        << "the best share is not read through the guard held";
    EXPECT_EQ(wiring.find("best_share_hash()"), std::string::npos)
        << "the wiring calls the self-locking best_share_hash()";
}

// main_ltc.cpp: the submit callback reports its row's block to the queue
// after the row is recorded, inside try/catch(...):
// {block, share kept ? block : null, share kept, kShareTries, false}. Its try
// block touches neither the tracker nor the store.
TEST(LtcRoundSegments, MainLtcSubmitCallbackReportsTheBlock)
{
    const auto src = main_ltc();
    const auto cb = section(src, "set_on_block_submitted(", "set_on_block_relay(");
    ASSERT_FALSE(cb.empty()) << "the block-submitted callback is not bound in main_ltc.cpp";
    EXPECT_NE(cb.find(kCapture), std::string::npos) << "the submit callback does not hold the queue weakly";
    ASSERT_EQ(count_of(cb, kReport), 1u) << "the submit callback reports its block once";
    EXPECT_EQ(count_of(cb, "->report("), 1u);
    const auto record = cb.find("mi->record_found_block(");
    ASSERT_NE(record, std::string::npos);
    EXPECT_LT(record, cb.find(kReport)) << "the segment is reported after its row is recorded";
    EXPECT_LT(record, cb.find("RoundReportseg_round;")) << "the report is filled after its row is recorded";

    const auto block = report_try_block(cb);
    ASSERT_FALSE(block.empty()) << "the report is not the last statement of a try block closed by catch(...)";
    expect_no_tracker_access(block);
    EXPECT_EQ(block.find("try{c2pool::storage::RoundReportseg_round;"), 0u);
    EXPECT_NE(block.find("seg_round.block_hash=block_hash.GetHex();"), std::string::npos);
    EXPECT_NE(block.find("constboolshare_kept=!row.share_hash.empty();"), std::string::npos)
        << "the start share is the share the submit kept, and only that";
    EXPECT_NE(block.find("seg_round.start=share_kept?block_hash:uint256();"), std::string::npos)
        << "a kept share starts at the block; a block without one has a null start";
    EXPECT_NE(block.find("seg_round.start_is_finder=share_kept;"), std::string::npos)
        << "only a kept share is a finder";
    EXPECT_NE(block.find("seg_round.share_tries=ltc::round_segments::kShareTries;"), std::string::npos)
        << "a minted share not held yet is waited for";
    EXPECT_NE(block.find("seg_round.absent_walks_from_best=false;"), std::string::npos)
        << "a minted share that never comes leaves an empty segment";
    for (const char* field : {"seg_round.block_hash=", "seg_round.start=", "seg_round.start_is_finder=",
                              "seg_round.share_tries=", "seg_round.absent_walks_from_best="})
        EXPECT_EQ(count_of(block, field), 1u) << field;
    for (const char* word : {"miner", "get_payout_address", "address"})
        EXPECT_EQ(block.find(word), std::string::npos) << "the report's try block names " << word;
}

// main_ltc.cpp: the tracker hook reports the share that met the block target
// to the queue, inside try/catch(...), after the row: {block, share, true, 0,
// false}. It runs under the tracker's lock and only reports. Merged rows are
// not reported: these two are the only reports.
TEST(LtcRoundSegments, MainLtcTrackerHookReportsTheShare)
{
    const auto src = main_ltc();
    const auto hook = section(src, "tracker().m_on_block_found=", "m_on_share_difficulty");
    ASSERT_FALSE(hook.empty()) << "the tracker found-block hook is not bound in main_ltc.cpp";
    EXPECT_NE(hook.find(kCapture), std::string::npos) << "the tracker hook does not hold the queue weakly";
    ASSERT_EQ(count_of(hook, kReport), 1u) << "the tracker hook reports its block once";
    EXPECT_EQ(count_of(hook, "->report("), 1u);
    const auto record = hook.find("mi->record_found_block(");
    ASSERT_NE(record, std::string::npos);
    EXPECT_LT(record, hook.find(kReport)) << "the segment is reported after its row is recorded";
    EXPECT_LT(record, hook.find("RoundReportseg_round;")) << "the report is filled after its row is recorded";

    const auto block = report_try_block(hook);
    ASSERT_FALSE(block.empty()) << "the report is not the last statement of a try block closed by catch(...)";
    expect_no_tracker_access(block);
    EXPECT_EQ(block.find("try{c2pool::storage::RoundReportseg_round;"), 0u);
    EXPECT_NE(block.find("seg_round.block_hash=block_hash.GetHex();"), std::string::npos);
    EXPECT_NE(block.find("seg_round.start=share_hash;"), std::string::npos)
        << "the share that met the block target is the start";
    EXPECT_NE(block.find("seg_round.start_is_finder=true;"), std::string::npos)
        << "the share that met the block target is the finder";
    EXPECT_NE(block.find("seg_round.share_tries=0;"), std::string::npos)
        << "the hook's share is held: no wait";
    EXPECT_NE(block.find("seg_round.absent_walks_from_best=false;"), std::string::npos);
    for (const char* field : {"seg_round.block_hash=", "seg_round.start=", "seg_round.start_is_finder=",
                              "seg_round.share_tries=", "seg_round.absent_walks_from_best="})
        EXPECT_EQ(count_of(block, field), 1u) << field;

    EXPECT_EQ(count_of(src, "queue->report(seg_round);"), 2u)
        << "only the two LTC record sites report a round segment (merged rows do not)";
    EXPECT_EQ(count_of(src, "->report("), 2u) << "a report that is not one of the two record sites'";
    for (const char* word : {"report_on_io(", "round_split->prepare(", "round_split->commit(",
                             "report_found_block(", "record_round_segment("})
        EXPECT_EQ(count_of(src, word), 0u) << "main_ltc.cpp records a segment outside the queue: " << word;
}

// main_ltc.cpp: the startup block scan gathers nothing for the round records
// (the queue orders the hook's reports), and the recorder's one queue is
// declared with the recorder and made once, over the sharechain node, before
// either record site is bound and before the first think.
TEST(LtcRoundSegments, MainLtcOneQueueAndAPlainStartupScan)
{
    const auto src = main_ltc();
    for (const char* word : {"round_scan", "ScanReports", "report_scanned"})
        EXPECT_EQ(src.find(word), std::string::npos) << "main_ltc.cpp names " << word;
    EXPECT_NE(src.find("for(constauto&[head_hash,_]:heads)"
                       "p2p_node->scan_chain_for_blocks(guard,head_hash,scan_depth);}}"),
              std::string::npos)
        << "the startup scan is not the plain loop over the heads";

    EXPECT_NE(src.find("std::shared_ptr<c2pool::storage::RoundSplitRecorder>round_split;"
                       "ltc::round_segments::RoundQueuePtr<ltc::Node>round_queue;"),
              std::string::npos)
        << "the queue is not declared next to its recorder";
    const std::string make =
        "if(round_split)round_queue=ltc::round_segments::make_round_queue(ioc,p2p_node.get(),round_split);";
    ASSERT_EQ(count_of(src, "make_round_queue("), 1u) << "one queue per recorder";
    const auto made = src.find(make);
    ASSERT_NE(made, std::string::npos) << "the queue is not made over the sharechain node";
    const auto node = src.find("p2p_node=std::make_shared<ltc::Node>(");
    const auto watch = src.find("ltc::round_segments::watch_round_removals(p2p_node.get(),round_split);");
    const auto submit = src.find("set_on_block_submitted(");
    const auto hook = src.find("tracker().m_on_block_found=");
    const auto think = src.find("p2p_node->run_think();");
    ASSERT_NE(node, std::string::npos);
    ASSERT_NE(watch, std::string::npos);
    ASSERT_NE(submit, std::string::npos);
    ASSERT_NE(hook, std::string::npos);
    ASSERT_NE(think, std::string::npos);
    EXPECT_LT(node, made) << "the queue is made before the node it reads";
    EXPECT_LT(watch, made);
    EXPECT_NE(src.find("ltc::round_segments::watch_round_removals(p2p_node.get(),round_split);}}" + make),
              std::string::npos)
        << "the queue is not made next to the recorder's node-bound parts";
    EXPECT_LT(made, submit) << "the submit callback is bound before the queue is made";
    EXPECT_LT(made, hook) << "the tracker hook is bound before the queue is made";
    EXPECT_LT(made, think) << "the queue is made after the first think";
}

// main_ltc.cpp: the recorder lives in the found-block LevelDB under "LTC";
// its removal watcher and held window are set between the node's construction
// and the first think; the accumulator is saved on a timer and in the ordered
// shutdown. The ordered shutdown calls drain_now() after the compute thread
// is joined and before the stat log is saved, the sharechain is flushed and
// the accumulator is saved.
TEST(LtcRoundSegments, MainLtcStoreWatcherFlushAndShutdownDrain)
{
    const auto src = main_ltc();
    EXPECT_NE(src.find("round_split=std::make_shared<c2pool::storage::RoundSplitRecorder>("
                       "fblk_leveldb,ltc::round_segments::kChainLabel);"),
              std::string::npos)
        << "the segments live in the found-block LevelDB under the LTC label";

    const auto made = src.find("p2p_node=std::make_shared<ltc::Node>(");
    const auto watch = src.find("ltc::round_segments::watch_round_removals(p2p_node.get(),round_split);");
    const auto window = src.find(
        "round_split->walker().set_held_window(ltc::round_segments::held_window_of(*p2p_node));");
    const auto think = src.find("p2p_node->run_think();");
    ASSERT_NE(made, std::string::npos);
    ASSERT_NE(think, std::string::npos);
    ASSERT_NE(watch, std::string::npos) << "the removal watcher is not registered";
    ASSERT_NE(window, std::string::npos) << "the held window is not set";
    EXPECT_LT(made, watch);
    EXPECT_LT(watch, think) << "the watcher must be registered before the first think";
    EXPECT_LT(made, window);
    EXPECT_LT(window, think);

    EXPECT_NE(src.find("ltc::round_segments::arm_round_flush(round_flush_timer,round_split);"),
              std::string::npos)
        << "the accumulator is not saved on a timer";

    const auto shutdown = section(src, "autoordered_shutdown=[&](){", "structShutdownOnUnwind");
    ASSERT_FALSE(shutdown.empty());
    const auto joined = shutdown.find("shutdown_join_compute(COMPUTE_DEADLINE)");
    const auto gave_up = shutdown.find("std::_Exit(1);}");
    const auto drain = shutdown.find("if(round_queue)round_queue->drain_now();");
    const auto flush = shutdown.find("try{round_split->flush();}catch(...){}");
    ASSERT_NE(joined, std::string::npos);
    ASSERT_NE(gave_up, std::string::npos);
    ASSERT_NE(flush, std::string::npos) << "the accumulator is not saved at shutdown";
    ASSERT_NE(drain, std::string::npos) << "the pending round records are not drained at shutdown";
    EXPECT_LT(joined, flush) << "the shutdown save runs after the compute thread is joined";
    EXPECT_LT(joined, drain) << "the shutdown drain runs before the compute thread is joined";
    EXPECT_LT(gave_up, drain) << "the shutdown drain runs with a worker still running";
    // The stores' writes and closes begin after the last worker is joined and
    // before the first flush: the watchdog ends the process only before that.
    const auto closing = shutdown.find("g_shutdown_watch.stores_closing();");
    ASSERT_NE(closing, std::string::npos) << "the watchdog can cut a store's close";
    EXPECT_LT(gave_up, closing);
    EXPECT_LT(closing, drain);
    EXPECT_LT(drain, flush) << "the shutdown drain runs after the accumulator is saved";
    const auto stat_log = shutdown.find("web_server.get_mining_interface()->save_stat_log();");
    const auto store_flush = shutdown.find("if(shutdown_flush)shutdown_flush();");
    ASSERT_NE(stat_log, std::string::npos);
    ASSERT_NE(store_flush, std::string::npos);
    EXPECT_LT(drain, stat_log) << "the shutdown drain runs after the stat log is saved";
    EXPECT_LT(drain, store_flush) << "the shutdown drain runs after the sharechain is flushed";
    EXPECT_EQ(count_of(src, "drain_now("), 1u) << "drain_now() runs in the ordered shutdown only";
}
