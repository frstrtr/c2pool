// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The c2pool-ltc watchdog rule for a silent io thread (utxo_write_watch.hpp):
// abort past 30 s of silence outside marked UTXO writes, or past 300 s in
// all; one stall line per check while it waits. Then main_ltc.cpp's wiring:
// the mark at each write to the LTC UTXO store, the pulse, and the watchdog.

#include <impl/ltc/utxo_write_watch.hpp>

#include <gtest/gtest.h>

#include <atomic>
#include <cctype>
#include <fstream>
#include <future>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#ifndef C2POOL_IMPL_DIR
#error "C2POOL_IMPL_DIR must be defined by CMake to the path of src/impl"
#endif

namespace {

constexpr int64_t kPulse = 5'000'000;  // the io pulse, ms on the watchdog clock
constexpr int64_t kSec = 1000;

std::atomic<int64_t> g_clock_ms{0};
int64_t fake_clock() { return g_clock_ms.load(); }

// A write that runs on its own thread from `at_ms` until finish(end_ms):
// the io thread inside UtxoWriteScope, blocked in the store.
class SlowFakeWrite
{
public:
    SlowFakeWrite(ltc::UtxoWriteMark& mark, int64_t at_ms, ltc::UtxoWriteSite site, uint32_t height)
    {
        g_clock_ms.store(at_ms);
        auto entered = std::make_shared<std::promise<void>>();
        auto entered_f = entered->get_future();
        auto release = m_release.get_future().share();
        m_thread = std::thread([&mark, site, height, entered, release]() {
            ltc::UtxoWriteScope scope(mark, fake_clock, site, height);
            entered->set_value();
            release.wait();
        });
        entered_f.wait();
    }
    void finish(int64_t end_ms)
    {
        if (m_thread.joinable()) {
            g_clock_ms.store(end_ms);
            m_release.set_value();
            m_thread.join();
        }
    }
    ~SlowFakeWrite()
    {
        if (m_thread.joinable()) {
            m_release.set_value();
            m_thread.join();
        }
    }

private:
    std::promise<void> m_release;
    std::thread m_thread;
};

// One finished write [from_ms, to_ms] on the calling thread.
void write_between(ltc::UtxoWriteMark& mark, int64_t from_ms, int64_t to_ms,
                   ltc::UtxoWriteSite site = ltc::UtxoWriteSite::Drain, uint32_t height = 1)
{
    g_clock_ms.store(from_ms);
    ltc::UtxoWriteScope scope(mark, fake_clock, site, height);
    g_clock_ms.store(to_ms);
}

ltc::FreezeAction at(const ltc::UtxoWriteMark& mark, int64_t ms)
{
    return ltc::judge_io_freeze(kPulse + ms, kPulse, mark).action;
}

} // namespace

TEST(UtxoWriteWatch, NamedLimitsAreThirtyAndThreeHundredSeconds)
{
    EXPECT_EQ(ltc::kFreezeSec, 30);
    EXPECT_EQ(ltc::kUtxoWriteCapSec, 300);
}

TEST(UtxoWriteWatch, SilenceUpToThirtySecondsDoesNothing)
{
    ltc::UtxoWriteMark mark;
    EXPECT_EQ(at(mark, 30 * kSec), ltc::FreezeAction::None);
    EXPECT_EQ(at(mark, 30 * kSec + 999), ltc::FreezeAction::None);
    SlowFakeWrite w(mark, kPulse + kSec, ltc::UtxoWriteSite::Block, 100);
    EXPECT_EQ(at(mark, 30 * kSec + 999), ltc::FreezeAction::None);
}

TEST(UtxoWriteWatch, SlowWriteOfFortySecondsWaitsAndLogsTheStall)
{
    ltc::UtxoWriteMark mark;
    SlowFakeWrite w(mark, kPulse + kSec, ltc::UtxoWriteSite::Block, 2876543);

    const auto v = ltc::judge_io_freeze(kPulse + 40 * kSec, kPulse, mark);
    EXPECT_EQ(v.action, ltc::FreezeAction::Wait);
    EXPECT_EQ(v.silence_sec, 40);
    EXPECT_EQ(v.written_sec, 39);
    EXPECT_EQ(v.outside_sec, 1);
    EXPECT_TRUE(v.writing);
    EXPECT_EQ(v.write_age_sec, 39);
    EXPECT_EQ(ltc::utxo_write_stall_line(v),
              "[WATCHDOG] io_context silent 40 s (UTXO writes 39 s, outside 1 s; block h=2876543, running 39 s);"
              " abort past 300 s, or past 30 s outside UTXO writes");

    // Every later check up to the cap waits again (one line each).
    for (int64_t s = 50; s <= 300; s += 10)
        EXPECT_EQ(at(mark, s * kSec), ltc::FreezeAction::Wait) << "at " << s << " s";
    EXPECT_EQ(at(mark, 300 * kSec + 999), ltc::FreezeAction::Wait);
}

TEST(UtxoWriteWatch, WriteStallPastTheCapAborts)
{
    ltc::UtxoWriteMark mark;
    SlowFakeWrite w(mark, kPulse + kSec, ltc::UtxoWriteSite::Drain, 7);
    EXPECT_EQ(at(mark, 300 * kSec), ltc::FreezeAction::Wait);
    const auto v = ltc::judge_io_freeze(kPulse + 301 * kSec, kPulse, mark);
    EXPECT_EQ(v.action, ltc::FreezeAction::Abort);
    EXPECT_EQ(ltc::utxo_write_note(v), " (UTXO writes 300 s, outside 1 s; drain h=7, running 300 s)");
}

TEST(UtxoWriteWatch, FreezeOutsideAWriteAbortsAtThirtyOneSeconds)
{
    ltc::UtxoWriteMark mark;
    const auto v = ltc::judge_io_freeze(kPulse + 31 * kSec, kPulse, mark);
    EXPECT_EQ(v.action, ltc::FreezeAction::Abort);
    EXPECT_FALSE(v.writing);
    EXPECT_EQ(v.written_sec, 0);
    EXPECT_EQ(ltc::utxo_write_note(v), "");
}

TEST(UtxoWriteWatch, SilenceAfterAWriteCountsOnlyTheTimeOutsideIt)
{
    ltc::UtxoWriteMark mark;
    write_between(mark, kPulse + kSec, kPulse + 35 * kSec, ltc::UtxoWriteSite::Block, 12);
    // 34 s written, the rest outside: wait while outside <= 30 s.
    const auto v = ltc::judge_io_freeze(kPulse + 40 * kSec, kPulse, mark);
    EXPECT_EQ(v.action, ltc::FreezeAction::Wait);
    EXPECT_FALSE(v.writing);
    EXPECT_EQ(ltc::utxo_write_note(v), " (UTXO writes 34 s, outside 6 s; block h=12, ended)");
    EXPECT_EQ(at(mark, 64 * kSec), ltc::FreezeAction::Wait);
    EXPECT_EQ(at(mark, 65 * kSec), ltc::FreezeAction::Abort);
}

TEST(UtxoWriteWatch, SilenceBeforeAWriteCountsAgainstThirtySeconds)
{
    ltc::UtxoWriteMark mark;
    {
        SlowFakeWrite w(mark, kPulse + 25 * kSec, ltc::UtxoWriteSite::Drain, 3);
        EXPECT_EQ(at(mark, 40 * kSec), ltc::FreezeAction::Wait);  // 15 s written, 25 s outside
        w.finish(kPulse + 45 * kSec);
    }
    EXPECT_EQ(at(mark, 50 * kSec), ltc::FreezeAction::Wait);   // 20 s written, 30 s outside
    EXPECT_EQ(at(mark, 51 * kSec), ltc::FreezeAction::Abort);  // 31 s outside
}

TEST(UtxoWriteWatch, ManyShortWritesInOneSilenceWait)
{
    ltc::UtxoWriteMark mark;
    // A drain of ten blocks, 5 s each, 1 s between them, all in one silence.
    for (int k = 0; k < 10; ++k) {
        write_between(mark, kPulse + (1 + 6 * k) * kSec, kPulse + (6 + 6 * k) * kSec);
        if (k == 5) {
            // Between the sixth write (ended at 36 s) and the seventh (37 s).
            const auto between = ltc::judge_io_freeze(kPulse + 36'500, kPulse, mark);
            EXPECT_EQ(between.action, ltc::FreezeAction::Wait);
            EXPECT_FALSE(between.writing);
            EXPECT_EQ(between.written_sec, 30);
            EXPECT_EQ(between.outside_sec, 6);
        }
    }
    const auto v = ltc::judge_io_freeze(kPulse + 62 * kSec, kPulse, mark);
    EXPECT_EQ(v.action, ltc::FreezeAction::Wait);  // after the last write
    EXPECT_EQ(v.written_sec, 50);
    EXPECT_EQ(v.outside_sec, 12);
}

TEST(UtxoWriteWatch, EachPulseStartsANewCount)
{
    ltc::UtxoWriteMark mark;
    write_between(mark, kPulse + kSec, kPulse + 20 * kSec);
    const int64_t pulse2 = kPulse + 25 * kSec;
    mark.note_pulse();
    const auto v = ltc::judge_io_freeze(pulse2 + 31 * kSec, pulse2, mark);
    EXPECT_EQ(v.written_sec, 0);
    EXPECT_EQ(v.action, ltc::FreezeAction::Abort);
}

TEST(UtxoWriteWatch, WritesBeforeTheFirstPulseTimeDoNotCount)
{
    ltc::UtxoWriteMark mark;
    // The sync gate's drain, before the pulse time is first set.
    write_between(mark, kPulse - 200 * kSec, kPulse - 10 * kSec);
    mark.note_pulse();
    const auto v = ltc::judge_io_freeze(kPulse + 31 * kSec, kPulse, mark);
    EXPECT_EQ(v.written_sec, 0);
    EXPECT_EQ(v.action, ltc::FreezeAction::Abort);
}

TEST(UtxoWriteWatch, TheSnapshotCarriesTheRunningWrite)
{
    ltc::UtxoWriteMark mark;
    write_between(mark, kPulse + kSec, kPulse + 3 * kSec);
    SlowFakeWrite w(mark, kPulse + 5 * kSec, ltc::UtxoWriteSite::Wipe, 44);
    const ltc::UtxoWriteSnapshot snap = mark.snapshot();
    EXPECT_EQ(snap.since_ms, kPulse + 5 * kSec);
    EXPECT_EQ(snap.written_ms, 2 * kSec);
    EXPECT_EQ(snap.written_at_pulse_ms, 0);
    EXPECT_EQ(snap.site, ltc::UtxoWriteSite::Wipe);
    EXPECT_EQ(snap.height, 44u);
    const auto v = ltc::judge_io_freeze(kPulse + 40 * kSec, kPulse, snap);
    EXPECT_EQ(v.action, ltc::FreezeAction::Wait);
    EXPECT_EQ(v.written_sec, 37);
}

TEST(UtxoWriteWatch, AFinishedWriteClearsTheMark)
{
    ltc::UtxoWriteMark mark;
    {
        SlowFakeWrite w(mark, kPulse + kSec, ltc::UtxoWriteSite::Rewind, 9);
        EXPECT_NE(mark.since_ms(), 0);
        w.finish(kPulse + 4 * kSec);
    }
    EXPECT_EQ(mark.since_ms(), 0);
    EXPECT_EQ(mark.written_ms(), 3 * kSec);
    // The io thread runs again, the pulse fires, then a freeze elsewhere: 30 s rule.
    const int64_t pulse2 = kPulse + 10 * kSec;
    mark.note_pulse();
    EXPECT_EQ(ltc::judge_io_freeze(pulse2 + 31 * kSec, pulse2, mark).action, ltc::FreezeAction::Abort);
}

TEST(UtxoWriteWatch, NestedScopeLeavesTheMarkToTheOuterScope)
{
    ltc::UtxoWriteMark mark;
    g_clock_ms.store(kPulse + kSec);
    {
        ltc::UtxoWriteScope outer(mark, fake_clock, ltc::UtxoWriteSite::Rewind, 10);
        g_clock_ms.store(kPulse + 2 * kSec);
        {
            ltc::UtxoWriteScope inner(mark, fake_clock, ltc::UtxoWriteSite::Wipe, 11);
            EXPECT_EQ(mark.since_ms(), kPulse + kSec);
            EXPECT_EQ(mark.site(), ltc::UtxoWriteSite::Rewind);
            g_clock_ms.store(kPulse + 3 * kSec);
        }
        EXPECT_EQ(mark.since_ms(), kPulse + kSec);
        EXPECT_EQ(mark.written_ms(), 0);
        g_clock_ms.store(kPulse + 5 * kSec);
    }
    EXPECT_EQ(mark.since_ms(), 0);
    EXPECT_EQ(mark.written_ms(), 4 * kSec);  // counted once, by the outer scope
}

TEST(UtxoWriteWatch, AWriteStartingAtClockZeroIsStillMarked)
{
    ltc::UtxoWriteMark mark;
    mark.enter(0, ltc::UtxoWriteSite::Block, 1);
    EXPECT_EQ(mark.since_ms(), 1);
    mark.leave(0);
    EXPECT_EQ(mark.since_ms(), 0);
    EXPECT_EQ(mark.written_ms(), 0);
}

TEST(UtxoWriteWatch, SiteNames)
{
    EXPECT_STREQ(ltc::utxo_write_site_name(ltc::UtxoWriteSite::Block), "block");
    EXPECT_STREQ(ltc::utxo_write_site_name(ltc::UtxoWriteSite::Drain), "drain");
    EXPECT_STREQ(ltc::utxo_write_site_name(ltc::UtxoWriteSite::Rewind), "rewind");
    EXPECT_STREQ(ltc::utxo_write_site_name(ltc::UtxoWriteSite::Wipe), "wipe");
    EXPECT_STREQ(ltc::utxo_write_site_name(ltc::UtxoWriteSite::RawBlock), "raw block");
    EXPECT_STREQ(ltc::utxo_write_site_name(ltc::UtxoWriteSite::DogeBlock), "doge block");
    EXPECT_STREQ(ltc::utxo_write_site_name(ltc::UtxoWriteSite::DogeTip), "doge tip");
    EXPECT_STREQ(ltc::utxo_write_site_name(ltc::UtxoWriteSite::DogeStartup), "doge startup");
    EXPECT_STREQ(ltc::utxo_write_site_name(ltc::UtxoWriteSite::DogeRawBlock), "doge raw block");
    EXPECT_STREQ(ltc::utxo_write_site_name(ltc::UtxoWriteSite::None), "none");
}

// ── The small DOGE set's writes ─────────────────────────────────────────────

TEST(UtxoWriteWatch, ADogeWriteWaitsWhileItRunsAndLaterSilenceStillAbortsAtThirtySeconds)
{
    struct Case { ltc::UtxoWriteSite site; const char* name; };
    for (const Case c : {Case{ltc::UtxoWriteSite::DogeBlock, "doge block"},
                         Case{ltc::UtxoWriteSite::DogeTip, "doge tip"},
                         Case{ltc::UtxoWriteSite::DogeStartup, "doge startup"},
                         Case{ltc::UtxoWriteSite::DogeRawBlock, "doge raw block"}}) {
        SCOPED_TRACE(c.name);
        ltc::UtxoWriteMark mark;
        {
            // A 40 s write on a slow disk: the watchdog waits and says why.
            SlowFakeWrite w(mark, kPulse + kSec, c.site, 5512345);
            const auto v = ltc::judge_io_freeze(kPulse + 40 * kSec, kPulse, mark);
            EXPECT_EQ(v.action, ltc::FreezeAction::Wait);
            EXPECT_TRUE(v.writing);
            EXPECT_EQ(ltc::utxo_write_stall_line(v),
                      std::string("[WATCHDOG] io_context silent 40 s (UTXO writes 39 s, outside 1 s; ") + c.name
                          + " h=5512345, running 39 s); abort past 300 s, or past 30 s outside UTXO writes");
            w.finish(kPulse + 41 * kSec);
        }
        // The write has ended: the silence after it counts against 30 s.
        EXPECT_EQ(mark.since_ms(), 0);
        EXPECT_EQ(at(mark, 70 * kSec), ltc::FreezeAction::Wait);   // 40 s written, 30 s outside
        EXPECT_EQ(at(mark, 71 * kSec), ltc::FreezeAction::Abort);  // 31 s outside
    }
}

TEST(UtxoWriteWatch, AThrowingDogeWriteEndsTheMark)
{
    ltc::UtxoWriteMark mark;
    g_clock_ms.store(kPulse + kSec);
    try {
        ltc::UtxoWriteScope scope(mark, fake_clock, ltc::UtxoWriteSite::DogeTip, 77);
        g_clock_ms.store(kPulse + 6 * kSec);
        throw std::runtime_error("the store refused the write");
    } catch (const std::runtime_error&) {
    }
    EXPECT_EQ(mark.since_ms(), 0);
    EXPECT_EQ(mark.written_ms(), 5 * kSec);
    EXPECT_EQ(at(mark, 35 * kSec), ltc::FreezeAction::Wait);   // 5 s written, 30 s outside
    EXPECT_EQ(at(mark, 36 * kSec), ltc::FreezeAction::Abort);  // 31 s outside
}

TEST(UtxoWriteWatch, ADogeScopeInsideAnotherLeavesTheMarkToTheOuterOne)
{
    ltc::UtxoWriteMark mark;
    g_clock_ms.store(kPulse + kSec);
    {
        ltc::UtxoWriteScope outer(mark, fake_clock, ltc::UtxoWriteSite::DogeBlock, 100);
        g_clock_ms.store(kPulse + 2 * kSec);
        {
            ltc::UtxoWriteScope inner(mark, fake_clock, ltc::UtxoWriteSite::DogeRawBlock, 100);
            EXPECT_EQ(mark.site(), ltc::UtxoWriteSite::DogeBlock);
            g_clock_ms.store(kPulse + 3 * kSec);
        }
        // The inner end left the outer write marked: still a write at 40 s.
        EXPECT_EQ(mark.since_ms(), kPulse + kSec);
        EXPECT_EQ(ltc::judge_io_freeze(kPulse + 40 * kSec, kPulse, mark).action, ltc::FreezeAction::Wait);
        g_clock_ms.store(kPulse + 40 * kSec);
    }
    EXPECT_EQ(mark.since_ms(), 0);
    EXPECT_EQ(mark.written_ms(), 39 * kSec);  // counted once, by the outer scope
}

// ── main_ltc.cpp wiring (source-structural) ─────────────────────────────────

namespace {

std::string read_text(const std::string& path)
{
    std::ifstream in(path);
    EXPECT_TRUE(in.good()) << "cannot open " << path;
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// Comments -> spaces (offsets kept); string and char literals left intact.
// A ' after a letter or digit is a digit separator (60'000), not a literal.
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
    for (size_t p = s.find(what); p != std::string::npos; p = s.find(what, p + what.size()))
        ++n;
    return n;
}

// Every scope that starts at `site`, each up to the first `}` after it.
std::vector<std::string> scopes_of(const std::string& src, const std::string& site)
{
    std::vector<std::string> out;
    for (size_t p = src.find(site); p != std::string::npos; p = src.find(site, p + site.size()))
        out.push_back(src.substr(p, src.find('}', p) - p));
    return out;
}

// `s` without its spaces, tabs and line breaks.
std::string squeezed(const std::string& s)
{
    std::string out;
    for (const char c : s)
        if (!std::isspace(static_cast<unsigned char>(c)))
            out += c;
    return out;
}

std::string main_ltc()
{
    return strip_comments(read_text(std::string(C2POOL_IMPL_DIR) + "/../c2pool/main_ltc.cpp"));
}

} // namespace

TEST(UtxoWriteWatchWiring, TheStripperKeepsDigitSeparatorsInCode)
{
    // One separator: read as a char literal, it would hide the comment.
    const auto out = strip_comments("int64_t a = 1'000; // x\nint b; /* y */ char c = 'q';");
    EXPECT_NE(out.find("int b;"), std::string::npos);
    EXPECT_EQ(out.find("x"), std::string::npos);
    EXPECT_EQ(out.find("y"), std::string::npos);
    EXPECT_NE(out.find("'q'"), std::string::npos);
}

TEST(UtxoWriteWatchWiring, EveryWriteToTheLtcUtxoStoreIsMarked)
{
    const auto src = main_ltc();
    // The LTC UTXO store's write calls in main_ltc.cpp. DOGE's raw blocks go
    // through the same utxo_db calls with explorer_depth_doge (marked as the
    // small DOGE set's writes, below).
    EXPECT_EQ(count_of(src, "utxo->connect_block("), 2u);
    EXPECT_EQ(count_of(src, "utxo->flush("), 3u);
    EXPECT_EQ(count_of(src, "utxo->reanchor()"), 2u);
    EXPECT_EQ(count_of(src, "utxo->prune_undo("), 2u);
    EXPECT_EQ(count_of(src, "disconnect_with_undo(*utxo_db"), 1u);
    EXPECT_EQ(count_of(src, "put_block_undo("), 2u);
    EXPECT_EQ(count_of(src, "remove_block_undo("), 1u);
    EXPECT_EQ(count_of(src, "explorer_depth_ltc);"), 2u);
    // Two LTC raw-block writes (in RawBlock scopes, below) and two DOGE ones.
    EXPECT_EQ(count_of(src, "utxo_db->put_raw_block("), 4u);
    // Every scope is a named object, alive for its block: a temporary
    // ltc::UtxoWriteScope(...) would end at its own semicolon.
    EXPECT_EQ(count_of(src, "ltc::UtxoWriteScope("), 0u);
    EXPECT_EQ(count_of(src, "ltc::UtxoWriteScope drain_write("), 1u);
    EXPECT_EQ(count_of(src, "ltc::UtxoWriteScope block_write("), 1u);
    EXPECT_EQ(count_of(src, "ltc::UtxoWriteScope wipe_write("), 2u);
    EXPECT_EQ(count_of(src, "ltc::UtxoWriteScope raw_write("), 2u);
    EXPECT_EQ(count_of(src, "rewind_write.emplace("), 1u);

    const auto drain = scopes_of(src, "UtxoWriteSite::Drain");
    ASSERT_EQ(drain.size(), 1u);
    for (const char* call : {"utxo->connect_block(", "put_block_undo(", "utxo->flush(", "utxo->prune_undo("})
        EXPECT_NE(drain[0].find(call), std::string::npos) << "drain scope lacks " << call;

    const auto block = scopes_of(src, "UtxoWriteSite::Block");
    ASSERT_EQ(block.size(), 1u);
    for (const char* call : {"utxo->connect_block(", "put_block_undo(", "utxo->flush(", "utxo->prune_undo("})
        EXPECT_NE(block[0].find(call), std::string::npos) << "block scope lacks " << call;

    const auto rewind = section(src, "UtxoWriteSite::Rewind", "rewind_write.reset();");
    for (const char* call : {"rewind_to_best_chain(", "disconnect_with_undo(", "utxo->flush(", "remove_block_undo("})
        EXPECT_NE(rewind.find(call), std::string::npos) << "rewind scope lacks " << call;

    const auto wipes = scopes_of(src, "UtxoWriteSite::Wipe");
    ASSERT_EQ(wipes.size(), 2u);
    for (const auto& w : wipes)
        EXPECT_NE(w.find("utxo->reanchor()"), std::string::npos);

    const auto raws = scopes_of(src, "UtxoWriteSite::RawBlock");
    ASSERT_EQ(raws.size(), 2u);
    for (const auto& r : raws) {
        EXPECT_NE(r.find("utxo_db->put_raw_block("), std::string::npos);
        EXPECT_NE(r.find("utxo_db->prune_raw_blocks("), std::string::npos);
        EXPECT_NE(r.find("explorer_depth_ltc);"), std::string::npos);
    }
}

TEST(UtxoWriteWatchWiring, EveryWriteOfTheSmallDogeSetOnTheIoThreadIsMarked)
{
    const auto src = main_ltc();
    // The small set's lane is called on the io thread at these three places
    // only; the full set's lane runs on its own pool and is not marked.
    EXPECT_EQ(count_of(src, "doge_lane->on_block("), 1u);
    EXPECT_EQ(count_of(src, "doge_lane->on_tip_changed("), 1u);
    EXPECT_EQ(count_of(src, "doge_lane->startup()"), 1u);
    // DOGE raw blocks: two of the small set (the lane's connected() hook,
    // inside on_block, and the handler's own copy), two of the full set.
    EXPECT_EQ(count_of(src, "explorer_depth_doge);"), 4u);
    EXPECT_EQ(count_of(src, "utxo_db->prune_raw_blocks(h, explorer_depth_doge);"), 1u);
    // Named objects, alive for their block.
    EXPECT_EQ(count_of(src, "ltc::UtxoWriteScope doge_block_write("), 1u);
    EXPECT_EQ(count_of(src, "ltc::UtxoWriteScope doge_tip_write("), 1u);
    EXPECT_EQ(count_of(src, "ltc::UtxoWriteScope doge_startup_write("), 1u);
    EXPECT_EQ(count_of(src, "ltc::UtxoWriteScope doge_raw_write("), 1u);

    // Each scope holds its writes and nothing else: from the scope to the
    // first `}` after it (no `{` in between, so that `}` ends the scope's
    // block), the text without spaces is the scope and its calls.
    const auto block = scopes_of(src, "ltc::UtxoWriteScope doge_block_write(");
    ASSERT_EQ(block.size(), 1u);
    EXPECT_EQ(squeezed(block[0]),
              "ltc::UtxoWriteScopedoge_block_write(*utxo_write_mark,now_ms,"
              "ltc::UtxoWriteSite::DogeBlock,height);"
              "returndoge_lane->on_block(block,block_hash,height);");

    const auto tip = scopes_of(src, "ltc::UtxoWriteScope doge_tip_write(");
    ASSERT_EQ(tip.size(), 1u);
    EXPECT_EQ(squeezed(tip[0]),
              "ltc::UtxoWriteScopedoge_tip_write(*utxo_write_mark,now_ms,"
              "ltc::UtxoWriteSite::DogeTip,new_height);"
              "doge_lane->on_tip_changed(old_tip,old_height,new_tip,new_height);");

    const auto startup = scopes_of(src, "ltc::UtxoWriteScope doge_startup_write(");
    ASSERT_EQ(startup.size(), 1u);
    EXPECT_EQ(squeezed(startup[0]),
              "ltc::UtxoWriteScopedoge_startup_write(*utxo_write_mark,now_ms,"
              "ltc::UtxoWriteSite::DogeStartup,chain->height());"
              "doge_lane->startup();");

    const auto raw = scopes_of(src, "ltc::UtxoWriteScope doge_raw_write(");
    ASSERT_EQ(raw.size(), 1u);
    EXPECT_EQ(squeezed(raw[0]),
              "ltc::UtxoWriteScopedoge_raw_write(*utxo_write_mark,now_ms,"
              "ltc::UtxoWriteSite::DogeRawBlock,height);"
              "utxo_db->put_raw_block(height,raw);"
              "utxo_db->prune_raw_blocks(height,explorer_depth_doge);");

    // Each DOGE site is set at its own scope only.
    for (const char* site : {"UtxoWriteSite::DogeBlock", "UtxoWriteSite::DogeTip",
                             "UtxoWriteSite::DogeStartup", "UtxoWriteSite::DogeRawBlock"})
        EXPECT_EQ(count_of(src, site), 1u) << site;

    for (const auto* s : {&block, &tip, &startup, &raw})
        EXPECT_EQ((*s)[0].find("doge_full_lane"), std::string::npos) << "the full set's lane is not marked";
}

TEST(UtxoWriteWatchWiring, ThePulseNotesTheWriteTotalAfterItsTime)
{
    const auto src = main_ltc();
    // Once where the pulse time is first set, before the watchdog starts.
    const auto setup = section(src, "auto hb_ioc = std::make_shared<", "std::thread ext_watchdog(");
    ASSERT_FALSE(setup.empty());
    const auto first = setup.find("utxo_write_mark->note_pulse();");
    ASSERT_NE(first, std::string::npos);
    ASSERT_NE(setup.find("pulse_timer"), std::string::npos);
    EXPECT_LT(first, setup.find("pulse_timer"));
    // Then in each pulse, after the pulse time is stored.
    const auto pulse = section(src, "*pulse_fn = [", "};");
    ASSERT_FALSE(pulse.empty());
    const auto note = pulse.find("utxo_write_mark->note_pulse();");
    const auto store = pulse.find("hb_ioc->store(");
    ASSERT_NE(note, std::string::npos);
    ASSERT_NE(store, std::string::npos);
    EXPECT_LT(store, note);
}

TEST(UtxoWriteWatchWiring, ExternalWatchdogUsesTheRule)
{
    const auto src = main_ltc();
    // The watchdog thread's code, up to the timer set up right after it.
    const auto wd = section(src, "std::thread ext_watchdog(", "auto cache_timer =");
    ASSERT_FALSE(wd.empty()) << "the external watchdog thread is not in main_ltc.cpp";
    // The clock, then the mark, then the pulse time.
    const auto clock = wd.find("int64_t now = now_ms();");
    const auto snap = wd.find("= utxo_write_mark->snapshot();");
    const auto pulse = wd.find("int64_t last_ioc = hb_ioc->load();");
    ASSERT_NE(clock, std::string::npos);
    ASSERT_NE(snap, std::string::npos);
    ASSERT_NE(pulse, std::string::npos);
    EXPECT_LT(clock, snap);
    EXPECT_LT(snap, pulse);
    EXPECT_NE(wd.find("ltc::judge_io_freeze(now, last_ioc, utxo_writes)"), std::string::npos);
    // While it waits: stderr on this thread, debug.log only from the io thread.
    const auto wait = section(wd, "FreezeAction::Wait", "continue;");
    EXPECT_NE(wait.find("utxo_write_stall_line("), std::string::npos);
    EXPECT_NE(wait.find("fprintf(stderr"), std::string::npos);
    const auto post = wait.find("boost::asio::post(ioc, [line]()");
    ASSERT_NE(post, std::string::npos);
    EXPECT_EQ(wait.substr(0, post).find("LOG_"), std::string::npos);
    const auto abort_branch = section(wd, "FreezeAction::Abort", "abort();");
    EXPECT_NE(abort_branch.find("utxo_note"), std::string::npos);
}
