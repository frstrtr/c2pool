// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The round segment of each DASH found block (#1830): the seams of
// impl/dash/round_segment_wiring.hpp, driven on a REAL dash::NodeImpl with a
// real share chain and a real LevelDB, and the two record sites of
// main_dash.cpp pinned over its comment-stripped source (they live inside its
// run function, which no unit test can drive).
//
// Display only: nothing here reaches a share target, a PPLNS weight, a payout
// or a block. What is pinned:
//
//   (a) a record site only posts: nothing is walked or stored until the IO
//       context runs the task;
//   (b) nothing thrown leaves the report or the posted task, on its first run
//       or on a timer's, and each record site of main_dash.cpp wraps its
//       report in try/catch(...);
//   (c) the report takes no tracker lock; the task reads through
//       read_tracker() (a try-lock), a busy tracker is tried again by a timer
//       and the IO thread never waits for it; the best share is read through
//       the guard held, never through the accessor that locks itself;
//   (d) the store write runs in the task, after the read guard is released;
//   * a block's finder is the share that is the block; a block without a
//     share walks from the best share (read through the guard held) and has
//     no finder;
//   * a stratum win's share is waited for; a win that is not minted is a
//     block without a share;
//   * every reported block gets a segment, an empty one included;
//   * a block reported twice keeps its stored segment;
//   * the removal watcher feeds the accumulator, the armed flush saves it
//     again and again;
//   * the held window is clean_tracker's prune depth, the label is "DASH".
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
/// read_tracker(), best_share_hash(), tracker() and tracker_mutex() are
/// counted on their way to the node's own.
struct SegNode : public dash::NodeImpl
{
    SegNode() : dash::NodeImpl() {}

    using dash::NodeImpl::m_tracker;
    using dash::NodeImpl::m_best_share_hash;

    std::atomic<int> guards{0};              ///< read_tracker() calls
    std::atomic<int> self_locking_best{0};   ///< best_share_hash() calls (it locks itself)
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

/// A node, a recorder on a fresh LevelDB and an IO context nothing runs yet.
struct Rig {
    QuietLog quiet;
    TmpDb tmp;
    SegNode node;
    std::shared_ptr<RoundSplitRecorder> rec;
    RoundSplitStore store;
    boost::asio::io_context ioc;

    Rig()
        : rec(std::make_shared<RoundSplitRecorder>(tmp.db, rs::kChainLabel, rs::held_window_now())),
          store(*tmp.db)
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

/// The real recorder, with the state of the tracker lock noted at each call.
struct ProbeRecorder {
    using Pending = RoundSplitRecorder::Pending;

    std::shared_ptr<RoundSplitRecorder> real;
    std::shared_mutex* tracker_mutex;
    std::atomic<int> prepares{0}, prepares_unlocked{0};
    std::atomic<int> commits{0}, commits_locked{0};

    ProbeRecorder(std::shared_ptr<RoundSplitRecorder> r, std::shared_mutex* m)
        : real(std::move(r)), tracker_mutex(m)
    {
    }

    template <class Chain, class ScriptOf>
    Pending prepare(Chain& chain, const uint256& start, bool start_is_finder,
                    const std::string& block_hash, ScriptOf&& script_of)
    {
        prepares.fetch_add(1);
        if (tracker_free(*tracker_mutex))
            prepares_unlocked.fetch_add(1);
        return real->prepare(chain, start, start_is_finder, block_hash, script_of);
    }
    bool commit(const Pending& p)
    {
        commits.fetch_add(1);
        if (!tracker_free(*tracker_mutex))
            commits_locked.fetch_add(1);
        return real->commit(p);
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

rs::FoundBlockRound round_of(const uint256& block, const uint256& finder)
{
    rs::FoundBlockRound blk;
    blk.block_hash = block;
    blk.finder_share = finder;
    return blk;
}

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

const char* const kHookReport =
    "dash::round_segments::report_found_block(ioc,won_node,round_split,seg_round);";
const char* const kSubmitReport =
    "dash::round_segments::report_found_block(ioc,node_ptr,round_split,seg_round);";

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

/// The try block around the one `report` of `sec` (squashed source): from its
/// "try{" to the "catch(...)" that closes it. "" when the report is not the
/// last statement of a try block closed by catch(...).
std::string report_try_block(const std::string& sec, const std::string& report)
{
    const auto rep = sec.find(report);
    if (rep == std::string::npos) return {};
    const auto open = sec.rfind("try{", rep);
    if (open == std::string::npos) return {};
    const std::string close = report + "}catch(...){}";
    if (sec.compare(rep, close.size(), close) != 0) return {};
    const std::string body = sec.substr(open, rep - open);
    if (body.find("catch") != std::string::npos) return {};
    return sec.substr(open, rep + close.size() - open);
}

/// Nothing in `block` reaches the tracker, its lock or the store.
void expect_no_tracker_access(const std::string& block)
{
    for (const char* word : {"read_tracker", "best_share_hash", "tracker_mutex", "tracker_shared_lock",
                             "tracker()", "guard", "->commit(", "->flush(", "->prepare(",
                             "record_round_segment", "mutex", ".lock(", "_lock", "lock<", "wait", "sleep", "join"})
        EXPECT_EQ(block.find(word), std::string::npos) << "the report's try block names " << word;
}

} // namespace

// (a), (c): the report is one posted task. Until the IO context runs it,
// nothing is read from the tracker, walked or stored.
TEST(DashRoundSegments, ReportOnlyPostsAndTakesNoTrackerLock)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);

    const int refs = r.node.tracker_refs.load();
    rs::report_found_block(r.ioc, &r.node, r.rec, round_of(H(5), H(5)));
    EXPECT_EQ(r.node.tracker_refs.load(), refs) << "the report reached the tracker or its lock";
    EXPECT_EQ(r.node.guards.load(), 0) << "the report took the tracker's read guard";
    EXPECT_EQ(r.node.self_locking_best.load(), 0) << "the report asked for the best share";
    EXPECT_FALSE(r.segment(H(5)).has_value()) << "the report stored the segment itself";
    EXPECT_FALSE(r.rec->walker().mark().set) << "the report walked the chain itself";

    r.drain();
    const auto seg = r.segment(H(5));
    ASSERT_TRUE(seg.has_value()) << "the posted task stores the segment";
    EXPECT_EQ(r.node.guards.load(), 1);
    EXPECT_EQ(seg->finder_script, script_hex(kKeyA)) << "share 5 pays A: it is the finder";
    ASSERT_EQ(seg->work.size(), 2u);
    EXPECT_DOUBLE_EQ(seg->work.at(script_hex(kKeyA)), 3 * share_work());
    EXPECT_DOUBLE_EQ(seg->work.at(script_hex(kKeyB)), 2 * share_work());
    EXPECT_DOUBLE_EQ(seg->total, 5 * share_work());
    EXPECT_TRUE(r.rec->walker().mark().set);
    EXPECT_EQ(r.rec->walker().mark().share, H(5).GetHex());
}

// (d): the walk runs under the read guard, the store write after it is
// released.
TEST(DashRoundSegments, StoreWriteRunsAfterTheReadGuardIsReleased)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);
    auto probe = std::make_shared<ProbeRecorder>(r.rec, &r.node.tracker_mutex());

    rs::report_found_block(r.ioc, &r.node, probe, round_of(H(5), H(5)));
    EXPECT_EQ(probe->prepares.load(), 0);
    EXPECT_EQ(probe->commits.load(), 0) << "the report wrote to the store";
    r.drain();
    EXPECT_EQ(probe->prepares.load(), 1);
    EXPECT_EQ(probe->prepares_unlocked.load(), 0) << "the walk ran without the tracker's lock";
    EXPECT_EQ(probe->commits.load(), 1) << "one store write for one block";
    EXPECT_EQ(probe->commits_locked.load(), 0) << "the store write ran under the tracker's lock";
    EXPECT_TRUE(r.segment(H(5)).has_value());
}

// (c): while the tracker is locked exclusively the report returns at once,
// the IO thread keeps running its other tasks, and a timer tries the record
// again until the lock is free.
TEST(DashRoundSegments, BusyTrackerIsRetriedByATimerAndNeverWaitedFor)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);
    IoThread io(r.ioc);
    std::atomic<bool> marker{false};

    auto blk = round_of(H(5), H(5));
    blk.retry = 20ms;
    {
        std::unique_lock<std::shared_mutex> hold(r.node.tracker_mutex());
        const auto t0 = std::chrono::steady_clock::now();
        rs::report_found_block(r.ioc, &r.node, r.rec, blk);
        EXPECT_LT(std::chrono::steady_clock::now() - t0, 200ms)
            << "the report waited while the tracker was locked";
        boost::asio::post(r.ioc, [&marker] { marker.store(true); });
        EXPECT_TRUE(wait_until([&] { return marker.load(); }, 2000ms))
            << "the IO thread waits for the tracker instead of trying it";
        EXPECT_TRUE(wait_until([&] { return r.node.guards.load() >= 3; }, 2000ms))
            << "a busy tracker is tried again by a timer";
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
// written without the tracker's lock. The tries are 30, one second apart.
TEST(DashRoundSegments, BusyTriesRunOutGivesAnEmptySegment)
{
    EXPECT_EQ(rs::kBusyTries, 30);
    EXPECT_EQ(rs::kRecordRetry, 1000ms);
    EXPECT_EQ(rs::FoundBlockRound().busy_tries, 30);
    EXPECT_EQ(rs::FoundBlockRound().retry, 1000ms);

    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);
    IoThread io(r.ioc);

    auto blk = round_of(H(5), H(5));
    blk.retry = 10ms;
    blk.busy_tries = 2;
    std::optional<core::luck::RoundSegment> seg;
    {
        std::unique_lock<std::shared_mutex> hold(r.node.tracker_mutex());
        rs::report_found_block(r.ioc, &r.node, r.rec, blk);
        EXPECT_TRUE(wait_until([&] { return r.segment(H(5)).has_value(); }, 5000ms))
            << "a block whose record never got the tracker has no segment";
        seg = r.segment(H(5));
        EXPECT_EQ(r.node.guards.load(), 3) << "the first try and two more";
    }
    ASSERT_TRUE(seg.has_value());
    EXPECT_EQ(seg->total, 0.0);
    EXPECT_TRUE(seg->work.empty());
    EXPECT_TRUE(seg->finder_script.empty());
    EXPECT_FALSE(r.rec->walker().mark().set) << "an empty segment moves no mark";
}

// (b): nothing thrown leaves the report (the posting step throws) or the
// posted task (the tracker read throws), not a std::exception either.
TEST(DashRoundSegments, NothingThrownLeavesTheReportOrTheTask)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);

    int posts = 0;
    EXPECT_NO_THROW(rs::report_found_block_via(
        [&posts](auto&&) {
            ++posts;
            throw 1830;
        },
        r.ioc, &r.node, r.rec, round_of(H(5), H(5))));
    EXPECT_EQ(posts, 1);

    r.node.throw_on_read.store(true);
    rs::report_found_block(r.ioc, &r.node, r.rec, round_of(H(5), H(5)));
    EXPECT_NO_THROW(r.drain()) << "the posted task let an exception out of the IO context";
    EXPECT_EQ(r.node.guards.load(), 1) << "the task ran and its tracker read threw";
    EXPECT_FALSE(r.segment(H(5)).has_value());

    // The same record goes through once the read works.
    r.node.throw_on_read.store(false);
    rs::report_found_block(r.ioc, &r.node, r.rec, round_of(H(5), H(5)));
    r.drain();
    EXPECT_TRUE(r.segment(H(5)).has_value());
}

// (b) on the retry path: a record its timer runs again lets nothing out of the
// IO context either.
TEST(DashRoundSegments, NothingThrownLeavesARetriedTask)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);

    auto blk = round_of(H(5), H(5));
    blk.retry = 20ms;
    int tried = 0;
    {
        LockedElsewhere hold(r.node.tracker_mutex());
        rs::report_found_block(r.ioc, &r.node, r.rec, blk);
        r.drain();
        ASSERT_EQ(r.node.guards.load(), 1) << "the first run met the busy tracker";
        r.node.throw_on_read.store(true);
        tried = r.node.guards.load();
    }
    bool escaped = false;
    try {
        r.run_until([&] { return r.node.guards.load() > tried; }, 2000ms);
        r.ioc.restart();
        r.ioc.run_for(50ms);
    } catch (...) {
        escaped = true;
    }
    EXPECT_FALSE(escaped) << "the retried record let an exception out of the IO context";
    EXPECT_GT(r.node.guards.load(), tried) << "the timer ran the record again";
    EXPECT_FALSE(r.segment(H(5)).has_value());
}

// The stratum record site runs before its win is minted as a share. A share
// the tracker does not hold yet is waited for; the segment is then walked
// from it, and it is the finder.
TEST(DashRoundSegments, FinderShareNotHeldYetIsWaitedFor)
{
    EXPECT_EQ(rs::kShareTries, 10);

    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);

    auto blk = round_of(H(6), H(6));
    blk.retry = 5ms;
    blk.share_tries = 400;
    blk.share_optional = true;
    rs::report_found_block(r.ioc, &r.node, r.rec, blk);
    r.ioc.restart();
    r.ioc.run_for(60ms);
    EXPECT_FALSE(r.segment(H(6)).has_value()) << "no segment while the finder share is waited for";
    EXPECT_FALSE(r.rec->walker().mark().set);
    EXPECT_GE(r.node.guards.load(), 2) << "the wait is a timer that tries again";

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
}

// A stratum win that is never minted has no share of its own: once the waits
// run out the walk starts at the best share, read through the guard held, and
// the segment names no finder.
TEST(DashRoundSegments, WinThatIsNotMintedWalksFromTheBestShareAndHasNoFinder)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);
    const uint256 block = H(0xd45);
    ASSERT_FALSE(r.node.m_tracker.chain.contains(block));

    auto blk = round_of(block, block);
    blk.retry = 5ms;
    blk.share_tries = 2;
    blk.share_optional = true;
    rs::report_found_block(r.ioc, &r.node, r.rec, blk);
    r.drain();
    EXPECT_FALSE(r.segment(block).has_value()) << "the win's share is waited for first";
    EXPECT_TRUE(r.run_until([&] { return r.segment(block).has_value(); }));
    EXPECT_EQ(r.node.guards.load(), 3) << "two waits, then the record";

    const auto seg = r.segment(block);
    ASSERT_TRUE(seg.has_value());
    EXPECT_TRUE(seg->finder_script.empty()) << "a block without a share has no finder";
    EXPECT_DOUBLE_EQ(seg->total, 5 * share_work()) << "the walk starts at the best share";
    EXPECT_EQ(r.rec->walker().mark().share, H(5).GetHex());
    EXPECT_EQ(r.node.self_locking_best.load(), 0)
        << "best_share_hash() locks the tracker itself: under a held guard the held overload is used";
}

// Every reported block gets a segment, an empty one included: a finder share
// that never arrives, one that is not waited for, and a node without a
// sharechain.
TEST(DashRoundSegments, EveryReportedBlockGetsASegment)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);

    // Waited for twice, never held.
    auto waited = round_of(H(71), H(71));
    waited.retry = 5ms;
    waited.share_tries = 2;
    rs::report_found_block(r.ioc, &r.node, r.rec, waited);
    EXPECT_TRUE(r.run_until([&] { return r.segment(H(71)).has_value(); }))
        << "a block whose finder share never arrived has no segment";
    EXPECT_EQ(r.node.guards.load(), 3) << "two waits, then the record";

    // Not waited for (the tracker hook's report: the share was held when it fired).
    rs::report_found_block(r.ioc, &r.node, r.rec, round_of(H(72), H(72)));
    r.drain();
    EXPECT_EQ(r.node.guards.load(), 4);

    // No sharechain node.
    rs::report_found_block(r.ioc, static_cast<SegNode*>(nullptr), r.rec, round_of(H(73), H(73)));
    rs::report_found_block(r.ioc, static_cast<SegNode*>(nullptr), r.rec, round_of(H(74), uint256()));
    r.drain();

    for (const uint64_t n : {71, 72, 73, 74}) {
        const auto seg = r.segment(H(n));
        ASSERT_TRUE(seg.has_value()) << "block " << n << " has no segment";
        EXPECT_EQ(seg->total, 0.0) << n;
        EXPECT_TRUE(seg->work.empty()) << n;
        EXPECT_TRUE(seg->finder_script.empty()) << n;
    }
    EXPECT_FALSE(r.rec->walker().mark().set) << "an empty segment moves no mark";
}

// A block without a share of its own: the walk starts at the best share, read
// through the guard the task holds, and the segment names no finder.
TEST(DashRoundSegments, BlockWithoutAShareWalksFromTheBestShareAndHasNoFinder)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);
    const uint256 block = H(0xb10c);
    ASSERT_FALSE(r.node.m_tracker.chain.contains(block));

    rs::report_found_block(r.ioc, &r.node, r.rec, round_of(block, uint256()));
    r.drain();
    const auto seg = r.segment(block);
    ASSERT_TRUE(seg.has_value());
    EXPECT_TRUE(seg->finder_script.empty()) << "a block without a share has no finder";
    EXPECT_DOUBLE_EQ(seg->total, 5 * share_work()) << "the walk starts at the best share";
    EXPECT_DOUBLE_EQ(seg->work.at(script_hex(kKeyA)), 3 * share_work());
    EXPECT_DOUBLE_EQ(seg->work.at(script_hex(kKeyB)), 2 * share_work());
    EXPECT_EQ(r.rec->walker().mark().share, H(5).GetHex()) << "the mark is the share the block was built on";
    EXPECT_EQ(r.node.guards.load(), 1);
    EXPECT_EQ(r.node.self_locking_best.load(), 0)
        << "best_share_hash() locks the tracker itself: under a held guard the held overload is used";

    // The next finder's segment ends at that share.
    {
        std::unique_lock<std::shared_mutex> hold(r.node.tracker_mutex());
        r.node.add(6, H(5), kKeyB);
        r.node.add(7, H(6), kKeyB);
    }
    rs::report_found_block(r.ioc, &r.node, r.rec, round_of(H(7), H(7)));
    r.drain();
    const auto next = r.segment(H(7));
    ASSERT_TRUE(next.has_value());
    EXPECT_EQ(next->finder_script, script_hex(kKeyB));
    EXPECT_DOUBLE_EQ(next->total, 2 * share_work());
    EXPECT_DOUBLE_EQ(next->needed, 2 * share_work()) << "two shares since the mark, both seen";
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
    for (const char* word : {"m_tracker_mutex", "tracker_mutex", "read_tracker", "lock", "best_share_hash()"})
        EXPECT_EQ(body.find(word, 1), std::string::npos) << "the held-guard overload names " << word;
    EXPECT_NE(body.find("assert(!is_compute_thread()&&"), std::string::npos)
        << "the held-guard overload no longer asserts its caller is off the compute thread";
}

// Both record sites may report one block (the tracker hook fires for a minted
// win too). The second report changes nothing.
TEST(DashRoundSegments, BlockReportedTwiceKeepsItsStoredSegment)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);

    // The tracker hook's report, then the submit's.
    rs::report_found_block(r.ioc, &r.node, r.rec, round_of(H(5), H(5)));
    r.drain();
    const auto first = r.segment(H(5));
    ASSERT_TRUE(first.has_value());
    ASSERT_GT(first->total, 0.0);

    auto local = round_of(H(5), H(5));
    local.share_tries = rs::kShareTries;
    local.share_optional = true;
    rs::report_found_block(r.ioc, &r.node, r.rec, local);
    r.drain();
    const auto second = r.segment(H(5));
    ASSERT_TRUE(second.has_value());
    EXPECT_EQ(second->finder_script, first->finder_script);
    EXPECT_EQ(second->work, first->work);
    EXPECT_EQ(second->total, first->total);
    EXPECT_EQ(second->needed, first->needed);
    EXPECT_EQ(r.rec->walker().mark().share, H(5).GetHex());

    // Both in one pass of the IO context, the submit's first.
    {
        std::unique_lock<std::shared_mutex> hold(r.node.tracker_mutex());
        r.node.add(6, H(5), kKeyB);
    }
    auto local6 = round_of(H(6), H(6));
    local6.share_tries = rs::kShareTries;
    local6.share_optional = true;
    rs::report_found_block(r.ioc, &r.node, r.rec, local6);
    rs::report_found_block(r.ioc, &r.node, r.rec, round_of(H(6), H(6)));
    r.drain();
    const auto six = r.segment(H(6));
    ASSERT_TRUE(six.has_value());
    EXPECT_EQ(six->finder_script, script_hex(kKeyB));
    EXPECT_DOUBLE_EQ(six->total, share_work()) << "one share since the previous finder";
    EXPECT_EQ(r.rec->walker().mark().share, H(6).GetHex());
}

// The removal watcher feeds the accumulator from the chain's removed signal
// (under the tracker's exclusive lock, taking no tracker lock itself), the
// armed flush saves it, re-arms and saves again, and the next finder's
// segment takes it.
TEST(DashRoundSegments, RemovalWatcherFeedsTheAccumulatorAndTheFlushSavesIt)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    rs::watch_round_removals(&r.node, r.rec);
    trunk(r.node, 6, /*verified=*/false);

    {
        std::unique_lock<std::shared_mutex> hold(r.node.tracker_mutex());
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
        std::unique_lock<std::shared_mutex> hold(r.node.tracker_mutex());
        ASSERT_TRUE(r.node.m_tracker.chain.remove(H(2)));
    }
    EXPECT_TRUE(r.rec->walker().dirty());
    EXPECT_TRUE(r.run_until([&] { return r.store.load_accumulator("DASH").work().count(script_hex(kKeyB)) == 1; }))
        << "the save timer was not armed again";
    EXPECT_FALSE(r.rec->walker().dirty());
    timer->cancel();
    r.drain();

    rs::report_found_block(r.ioc, &r.node, r.rec, round_of(H(6), H(6)));
    r.drain();
    const auto seg = r.segment(H(6));
    ASSERT_TRUE(seg.has_value());
    EXPECT_DOUBLE_EQ(seg->total, 6 * share_work()) << "four shares walked and the two pruned";
    EXPECT_DOUBLE_EQ(seg->work.at(script_hex(kKeyA)), 3 * share_work());
    EXPECT_DOUBLE_EQ(seg->work.at(script_hex(kKeyB)), 3 * share_work());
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

// main_dash.cpp: the stratum found-block callback reports its row's block
// after the row is recorded, inside try/catch(...). The share to wait for is
// the block's own hash; a win that is not minted is a block without a share.
// Its try block touches neither the tracker nor the store, and never the
// row's miner.
TEST(DashRoundSegments, MainDashStratumCallbackReportsTheBlock)
{
    const auto src = main_dash();
    const auto cb = submit_section(src);
    ASSERT_FALSE(cb.empty()) << "the stratum found-block callback is not bound in main_dash.cpp";
    ASSERT_EQ(count_of(cb, kSubmitReport), 1u) << "the stratum callback reports its block once";
    EXPECT_EQ(count_of(cb, "round_segments::"), 3u)
        << "the callback names the round segments for its round, its wait count and its one report";
    ASSERT_EQ(count_of(cb, "mi->record_found_block("), 1u);
    EXPECT_LT(cb.find("mi->record_found_block("), cb.find(kSubmitReport))
        << "the segment is reported after its row is recorded";

    const auto block = report_try_block(cb, kSubmitReport);
    ASSERT_FALSE(block.empty()) << "the report is not the last statement of a try block closed by catch(...)";
    expect_no_tracker_access(block);
    EXPECT_NE(block.find("dash::round_segments::FoundBlockRoundseg_round;"), std::string::npos);
    EXPECT_NE(block.find("seg_round.block_hash=block_hash;"), std::string::npos);
    EXPECT_NE(block.find("seg_round.finder_share=block_hash;"), std::string::npos)
        << "the finder is the share with the block's own hash, and only that";
    EXPECT_EQ(count_of(block, "seg_round.finder_share="), 1u);
    EXPECT_NE(block.find("seg_round.share_tries=dash::round_segments::kShareTries;"), std::string::npos)
        << "the win's share, minted after the callback, is waited for";
    EXPECT_NE(block.find("seg_round.share_optional=true;"), std::string::npos)
        << "a win that is not minted is a block without a share";
    for (const char* word : {"miner", "get_payout_address", "address", "script"})
        EXPECT_EQ(block.find(word), std::string::npos) << "the report's try block names " << word;
}

// main_dash.cpp: the tracker hook's row sink reports the share that met the
// block target as the finder, inside try/catch(...), after the row is
// recorded, by a post only. These two are the only reports, one per recorded
// row.
TEST(DashRoundSegments, MainDashTrackerHookReportsTheShare)
{
    const auto src = main_dash();
    const auto hook = hook_section(src);
    ASSERT_FALSE(hook.empty()) << "the tracker found-block hook is not bound in main_dash.cpp";
    ASSERT_EQ(count_of(hook, kHookReport), 1u) << "the tracker hook reports its block once";
    EXPECT_EQ(count_of(hook, "round_segments::"), 2u)
        << "the hook names the round segments for its round and its one report";
    ASSERT_EQ(count_of(hook, "mi->record_found_block("), 1u);
    EXPECT_LT(hook.find("mi->record_found_block("), hook.find(kHookReport))
        << "the segment is reported after its row is recorded";

    const auto block = report_try_block(hook, kHookReport);
    ASSERT_FALSE(block.empty()) << "the report is not the last statement of a try block closed by catch(...)";
    expect_no_tracker_access(block);
    EXPECT_NE(block.find("dash::round_segments::FoundBlockRoundseg_round;"), std::string::npos);
    EXPECT_NE(block.find("seg_round.block_hash=row.block_hash;"), std::string::npos);
    EXPECT_NE(block.find("seg_round.finder_share=row.block_hash;"), std::string::npos)
        << "the share that met the block target is the finder";
    EXPECT_EQ(count_of(block, "seg_round.finder_share="), 1u);
    for (const char* word : {"miner", "address", "script", "share_optional", "share_tries"})
        EXPECT_EQ(block.find(word), std::string::npos) << "the report's try block names " << word;

    EXPECT_EQ(count_of(src, "mi->record_found_block("), 2u) << "main_dash.cpp has two found-block record sites";
    EXPECT_EQ(count_of(src, "round_segments::report_found_block("), 2u)
        << "each DASH record site reports a round segment, and nothing else does";
    EXPECT_EQ(count_of(src, "record_round_segment"), 0u)
        << "main_dash.cpp records a segment only through the posted report";
    for (const char* word : {"round_split->prepare(", "round_split->commit(", "round_split->on_removed("})
        EXPECT_EQ(count_of(src, word), 0u) << "main_dash.cpp calls " << word;
}

// main_dash.cpp: the recorder lives in the found-block LevelDB under "DASH"
// with the held window; its removal watcher is registered after the node is
// made and before anything starts a think; the accumulator is saved on a
// timer and once after the run loop, after the compute thread is joined. The
// IO context is declared before the node and runs in one place.
TEST(DashRoundSegments, MainDashStoreWatcherAndFlush)
{
    const auto src = main_dash();
    const auto run_node = src.substr(src.find("intrun_node("));
    ASSERT_FALSE(run_node.empty());

    const auto ioc = run_node.find("io::io_contextioc;");
    const auto made = run_node.find("autop2p_node_holder=std::make_shared<dash::Node>(&ioc,&config);");
    const auto decl = run_node.find("std::shared_ptr<c2pool::storage::RoundSplitRecorder>round_split;");
    const auto store = run_node.find(
        "try{round_split=std::make_shared<c2pool::storage::RoundSplitRecorder>("
        "fblk_leveldb,dash::round_segments::kChainLabel,dash::round_segments::held_window_now());"
        "dash::round_segments::watch_round_removals(&p2p_node,round_split);}catch(...){round_split.reset();");
    const auto think = run_node.find("p2p_node.run_think()");
    const auto clean = run_node.find("p2p_node.clean_tracker()");
    const auto run = run_node.find("ioc.run();");
    ASSERT_NE(ioc, std::string::npos);
    ASSERT_NE(made, std::string::npos);
    ASSERT_NE(decl, std::string::npos) << "the recorder is not declared in the run function";
    ASSERT_NE(store, std::string::npos)
        << "the segments do not live in the found-block LevelDB under the DASH label with the held window, "
           "or the removal watcher is not registered with them";
    ASSERT_NE(think, std::string::npos);
    ASSERT_NE(clean, std::string::npos);
    ASSERT_NE(run, std::string::npos);
    EXPECT_LT(ioc, made) << "the IO context must outlive the node";
    EXPECT_LT(made, decl);
    EXPECT_LT(decl, store);
    EXPECT_LT(store, think) << "the watcher must be registered before the first think";
    EXPECT_LT(store, clean);
    EXPECT_LT(store, run);
    EXPECT_EQ(count_of(run_node, "watch_round_removals("), 1u);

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
    const auto flush = rest.find("if(round_split){try{round_split->flush();}catch(...){}}");
    ASSERT_NE(joined, std::string::npos);
    ASSERT_NE(flush, std::string::npos) << "the accumulator is not saved at shutdown";
    EXPECT_LT(joined, flush) << "the shutdown save runs after the compute thread is joined";
    EXPECT_EQ(count_of(run_node, "round_split->flush()"), 1u);
}
