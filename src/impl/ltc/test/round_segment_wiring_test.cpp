// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The round segment of each LTC found block (#1830): the seams of
// impl/ltc/round_segment_wiring.hpp, driven on a REAL ltc::NodeImpl with a
// real share chain and a real LevelDB, and the two record sites of
// main_ltc.cpp pinned over its comment-stripped source (they live inside its
// run function, which no unit test can drive).
//
// Display only: nothing here reaches a share target, a PPLNS weight, a payout
// or a block. What is pinned:
//
//   (a) a record site only posts: nothing is walked or stored until the IO
//       context runs the task;
//   (b) nothing thrown leaves the report or the posted task, and each record
//       site of main_ltc.cpp wraps its report in try/catch(...);
//   (c) the report takes no tracker lock; the task reads through
//       read_tracker() (a try-lock), a busy tracker is tried again by a timer
//       and the IO thread never waits for it;
//   (d) the store write runs in the task, after the read guard is released;
//   * a block's finder is the share that is the block; a block without a
//     share walks from the best share (read through the guard held) and has
//     no finder;
//   * a finder share not held yet is waited for;
//   * every reported block gets a segment, an empty one included;
//   * a block reported twice keeps its stored segment;
//   * the removal watcher feeds the accumulator, the armed flush saves it;
//   * the held window is clean_tracker's prune depth, the label is "LTC".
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

rs::FoundBlockRound round_of(const uint256& block, const uint256& finder)
{
    rs::FoundBlockRound blk;
    blk.block_hash = block;
    blk.finder_share = finder;
    return blk;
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

const char* const kReport = "ltc::round_segments::report_found_block(ioc,p2p_node.get(),round_split,seg_round);";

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

/// Nothing in `block` reaches the tracker or its lock.
void expect_no_tracker_access(const std::string& block)
{
    for (const char* word : {"read_tracker", "best_share_hash", "tracker_mutex", "tracker_shared_lock",
                             "tracker()", "guard", "->commit(", "->flush(", "->prepare("})
        EXPECT_EQ(block.find(word), std::string::npos) << "the report's try block names " << word;
}

} // namespace

// (a), (c): the report is one posted task. Until the IO context runs it,
// nothing is read from the tracker, walked or stored.
TEST(LtcRoundSegments, ReportOnlyPostsAndTakesNoTrackerLock)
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
TEST(LtcRoundSegments, StoreWriteRunsAfterTheReadGuardIsReleased)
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
TEST(LtcRoundSegments, BusyTrackerIsRetriedByATimerAndNeverWaitedFor)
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
// written without the tracker's lock.
TEST(LtcRoundSegments, BusyTriesRunOutGivesAnEmptySegment)
{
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
TEST(LtcRoundSegments, NothingThrownLeavesTheReportOrTheTask)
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
TEST(LtcRoundSegments, NothingThrownLeavesARetriedTask)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);
    IoThread io(r.ioc);

    auto blk = round_of(H(5), H(5));
    blk.retry = 20ms;
    int tried = 0;
    {
        std::unique_lock<std::shared_mutex> hold(r.node.tracker_mutex());
        rs::report_found_block(r.ioc, &r.node, r.rec, blk);
        ASSERT_TRUE(wait_until([&] { return r.node.guards.load() >= 1; }, 2000ms));
        r.node.throw_on_read.store(true);
        tried = r.node.guards.load();
    }
    EXPECT_TRUE(wait_until([&] { return r.node.guards.load() > tried; }, 2000ms))
        << "the timer ran the record again";
    std::atomic<bool> marker{false};
    boost::asio::post(r.ioc, [&marker] { marker.store(true); });
    EXPECT_TRUE(wait_until([&] { return marker.load(); }, 2000ms))
        << "the IO context stopped after the retried record threw";
    EXPECT_FALSE(r.segment(H(5)).has_value());
}

// A local submit names the share it minted. A share the tracker does not hold
// yet is waited for; the segment is then walked from it, and it is the finder.
TEST(LtcRoundSegments, FinderShareNotHeldYetIsWaitedFor)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 5);

    auto blk = round_of(H(6), H(6));
    blk.retry = 5ms;
    blk.share_tries = 400;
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

// Every reported block gets a segment, an empty one included: a finder share
// that never arrives, one that is not waited for, and a node without a
// sharechain.
TEST(LtcRoundSegments, EveryReportedBlockGetsASegment)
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

// A block without a share of its own (a JSON-RPC submitblock): the walk starts
// at the best share, read through the guard the task holds, and the segment
// names no finder.
TEST(LtcRoundSegments, BlockWithoutAShareWalksFromTheBestShareAndHasNoFinder)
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

// Both record sites may report one block (the tracker hook fires for the
// finder's own share too). The second report changes nothing.
TEST(LtcRoundSegments, BlockReportedTwiceKeepsItsStoredSegment)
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
    rs::report_found_block(r.ioc, &r.node, r.rec, local6);
    rs::report_found_block(r.ioc, &r.node, r.rec, round_of(H(6), H(6)));
    r.drain();
    const auto six = r.segment(H(6));
    ASSERT_TRUE(six.has_value());
    EXPECT_EQ(six->finder_script, script_hex(kKeyB));
    EXPECT_DOUBLE_EQ(six->total, share_work()) << "one share since the previous finder";
    EXPECT_EQ(r.rec->walker().mark().share, H(6).GetHex());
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

    rs::report_found_block(r.ioc, &r.node, r.rec, round_of(H(6), H(6)));
    r.drain();
    const auto seg = r.segment(H(6));
    ASSERT_TRUE(seg.has_value());
    EXPECT_DOUBLE_EQ(seg->total, 6 * share_work()) << "five shares walked and the pruned one";
    EXPECT_DOUBLE_EQ(seg->work.at(script_hex(kKeyA)), 3 * share_work());
    EXPECT_DOUBLE_EQ(seg->work.at(script_hex(kKeyB)), 3 * share_work());
}

// The held window is the depth clean_tracker's drop-tails prunes at, and the
// segments are kept under the chain label "LTC".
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
}

// main_ltc.cpp: the submit callback reports its row's block after the row is
// recorded, inside try/catch(...), with the finder only when the submit minted
// the share, and its try block touches neither the tracker nor the store.
TEST(LtcRoundSegments, MainLtcSubmitCallbackReportsTheBlock)
{
    const auto src = main_ltc();
    const auto cb = section(src, "set_on_block_submitted(", "set_on_block_relay(");
    ASSERT_FALSE(cb.empty()) << "the block-submitted callback is not bound in main_ltc.cpp";
    ASSERT_EQ(count_of(cb, kReport), 1u) << "the submit callback reports its block once";
    const auto record = cb.find("mi->record_found_block(");
    ASSERT_NE(record, std::string::npos);
    EXPECT_LT(record, cb.find(kReport)) << "the segment is reported after its row is recorded";

    const auto block = report_try_block(cb);
    ASSERT_FALSE(block.empty()) << "the report is not the last statement of a try block closed by catch(...)";
    expect_no_tracker_access(block);
    EXPECT_NE(block.find("seg_round.block_hash=block_hash;"), std::string::npos);
    EXPECT_NE(block.find("if(!row.share_hash.empty())seg_round.finder_share=block_hash;"), std::string::npos)
        << "the finder is the share the submit minted, and only that";
    EXPECT_EQ(count_of(block, "seg_round.finder_share="), 1u);
    EXPECT_NE(block.find("seg_round.share_tries=ltc::round_segments::kShareTries;"), std::string::npos)
        << "a minted share not held yet is waited for";
    for (const char* word : {"miner", "get_payout_address", "address"})
        EXPECT_EQ(block.find(word), std::string::npos) << "the report's try block names " << word;
}

// main_ltc.cpp: the tracker hook reports the share that met the block target
// as the finder, inside try/catch(...), by a post only (it runs under the
// tracker's lock). Merged rows are not reported: these two are the only
// reports.
TEST(LtcRoundSegments, MainLtcTrackerHookReportsTheShare)
{
    const auto src = main_ltc();
    const auto hook = section(src, "tracker().m_on_block_found=", "m_on_share_difficulty");
    ASSERT_FALSE(hook.empty()) << "the tracker found-block hook is not bound in main_ltc.cpp";
    ASSERT_EQ(count_of(hook, kReport), 1u) << "the tracker hook reports its block once";
    const auto record = hook.find("mi->record_found_block(");
    ASSERT_NE(record, std::string::npos);
    EXPECT_LT(record, hook.find(kReport)) << "the segment is reported after its row is recorded";

    const auto block = report_try_block(hook);
    ASSERT_FALSE(block.empty()) << "the report is not the last statement of a try block closed by catch(...)";
    expect_no_tracker_access(block);
    EXPECT_NE(block.find("seg_round.block_hash=block_hash;"), std::string::npos);
    EXPECT_NE(block.find("seg_round.finder_share=share_hash;"), std::string::npos)
        << "the share that met the block target is the finder";

    EXPECT_EQ(count_of(src, "round_segments::report_found_block("), 2u)
        << "only the two LTC record sites report a round segment (merged rows do not)";
    EXPECT_EQ(count_of(src, "record_round_segment("), 0u)
        << "main_ltc.cpp records a segment only through the posted report";
}

// The startup scan meets the newest block first. Its reports are gathered and
// go out lowest share height first, each block once; outside a scan nothing
// is gathered.
TEST(LtcRoundSegments, ScanReportsGoOutOldestFirst)
{
    rs::ScanReports scan;
    EXPECT_FALSE(scan.gather(9, round_of(H(9), H(9)))) << "gathered with no scan running";
    scan.begin();
    EXPECT_TRUE(scan.gather(9, round_of(H(9), H(9))));
    EXPECT_TRUE(scan.gather(4, round_of(H(4), H(4))));
    EXPECT_TRUE(scan.gather(9, round_of(H(9), H(9))));   // the same block from a second head
    EXPECT_TRUE(scan.gather(7, round_of(H(7), H(7))));
    const auto out = scan.end();
    ASSERT_EQ(out.size(), 3u);
    EXPECT_EQ(out[0].block_hash, H(4));
    EXPECT_EQ(out[1].block_hash, H(7));
    EXPECT_EQ(out[2].block_hash, H(9));
    EXPECT_FALSE(scan.gather(5, round_of(H(5), H(5)))) << "gathered after the scan ended";
    EXPECT_TRUE(scan.end().empty());
}

// Two blocks the scan meets newest first: each gets its own round, from its
// share down to the block below it.
TEST(LtcRoundSegments, ScannedBlocksEachGetTheirOwnRound)
{
    Rig r;
    ASSERT_TRUE(r.tmp.opened);
    trunk(r.node, 9);

    rs::ScanReports scan;
    scan.begin();
    EXPECT_TRUE(scan.gather(9, round_of(H(9), H(9))));
    EXPECT_TRUE(scan.gather(4, round_of(H(4), H(4))));
    rs::report_scanned(r.ioc, &r.node, r.rec, scan);
    r.drain();

    const auto older = r.segment(H(4));
    const auto newer = r.segment(H(9));
    ASSERT_TRUE(older.has_value());
    ASSERT_TRUE(newer.has_value());
    EXPECT_EQ(older->finder_script, script_hex(kKeyB)) << "share 4 pays B";
    EXPECT_DOUBLE_EQ(older->total, 4 * share_work()) << "shares 1..4";
    EXPECT_EQ(newer->finder_script, script_hex(kKeyA)) << "share 9 pays A";
    EXPECT_DOUBLE_EQ(newer->total, 5 * share_work()) << "shares 5..9";
    EXPECT_EQ(r.rec->walker().mark().share, H(9).GetHex());
}

// main_ltc.cpp: the tracker hook gathers its report while the startup scan
// runs, and the scan site posts the gathered reports once it is done (also
// when the scan throws).
TEST(LtcRoundSegments, MainLtcStartupScanReportsOldestFirst)
{
    const auto src = main_ltc();
    const auto hook = section(src, "tracker().m_on_block_found=", "m_on_share_difficulty");
    ASSERT_FALSE(hook.empty());
    EXPECT_NE(hook.find(std::string("if(!round_scan->gather(s->m_absheight,seg_round))") + kReport),
              std::string::npos)
        << "the hook reports at once during the startup scan";

    const std::string reported =
        "ltc::round_segments::report_scanned(ioc,p2p_node.get(),round_split,*round_scan);";
    const auto begin = src.find("round_scan->begin();try{for(constauto&[head_hash,_]:heads)"
                                "p2p_node->scan_chain_for_blocks(guard,head_hash,scan_depth);}");
    ASSERT_NE(begin, std::string::npos) << "the startup scan does not gather the hook's reports";
    const auto rest = src.substr(begin);
    EXPECT_EQ(rest.find(std::string("}catch(...){") + reported + "throw;}" + reported), rest.find("}catch(...){"))
        << "the gathered reports are not posted after the scan";
}

// main_ltc.cpp: the recorder lives in the found-block LevelDB under "LTC";
// its removal watcher and held window are set between the node's construction
// and the first think; the accumulator is saved on a timer and in the ordered
// shutdown, after the compute thread is joined.
TEST(LtcRoundSegments, MainLtcStoreWatcherAndFlush)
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
    const auto flush = shutdown.find("try{round_split->flush();}catch(...){}");
    ASSERT_NE(joined, std::string::npos);
    ASSERT_NE(flush, std::string::npos) << "the accumulator is not saved at shutdown";
    EXPECT_LT(joined, flush) << "the shutdown save runs after the compute thread is joined";
}
