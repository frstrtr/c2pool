// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// core::ShareMints (core/share_mints.hpp) over scripted tries: what waits, in
// which order it is made, what ends the wait, and where each solve is counted.
// The BTC lane's tries over a real node: impl/btc/test/deferred_mint_btc_test.cpp.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/make_shared.hpp>
#include <boost/shared_ptr.hpp>

#include <core/share_mints.hpp>

namespace {

using namespace std::chrono_literals;
using core::MintAttempt;
using core::MintDropReason;
using core::MintOutcome;
using core::MintResult;
using core::ShareMintCounts;

struct TestSolve {
    int id;
    uint256 share_hash() const { return uint256(static_cast<uint64_t>(1000 + id)); }
    std::string name() const { return "solve " + std::to_string(id); }
};
using Mints = core::ShareMints<TestSolve>;

class LogLines
{
public:
    LogLines() : m_was(boost::log::core::get()->get_logging_enabled()),
                 m_stream(boost::make_shared<std::ostringstream>())
    {
        auto backend = boost::make_shared<boost::log::sinks::text_ostream_backend>();
        backend->add_stream(m_stream);
        backend->auto_flush(true);
        m_sink = boost::make_shared<sink_t>(backend);
        boost::log::core::get()->add_sink(m_sink);
        boost::log::core::get()->set_logging_enabled(true);
    }
    ~LogLines()
    {
        boost::log::core::get()->set_logging_enabled(m_was);
        boost::log::core::get()->remove_sink(m_sink);
    }
    size_t count(const std::string& what) const
    {
        const std::string all = m_stream->str();
        size_t n = 0;
        for (size_t p = all.find(what); p != std::string::npos; p = all.find(what, p + what.size()))
            ++n;
        return n;
    }

private:
    using sink_t = boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>;
    bool m_was;
    boost::shared_ptr<std::ostringstream> m_stream;
    boost::shared_ptr<sink_t> m_sink;
};

class ShareMintsTest : public ::testing::Test
{
protected:
    LogLines log;
    boost::asio::io_context ioc;
    bool busy = false;               // the lock is taken
    std::function<MintOutcome()> next;   // the answer of a try with a free lock; none: a share
    bool think_throws = false;
    int tries = 0, thinks = 0;
    std::vector<int> made;           // in the order they were made
    std::vector<bool> think_after;   // of each share made
    std::shared_ptr<Mints> mints;

    void start(std::chrono::milliseconds limit = core::kMintWaitLimit, std::size_t size = core::kMintQueueSize)
    {
        mints = std::make_shared<Mints>(
            ioc, "TAG",
            [this](const TestSolve& s, const MintAttempt& a) {
                ++tries;
                if (busy)
                    return MintOutcome{MintResult::Busy, MintDropReason::none, uint256()};
                if (next)
                    return next();
                made.push_back(s.id);
                think_after.push_back(a.think_after);
                return MintOutcome{MintResult::Minted, MintDropReason::none, s.share_hash()};
            },
            [this] {
                ++thinks;
                if (think_throws)
                    throw std::runtime_error("think");
            },
            limit, size);
    }

    // `f` as one handler of the io thread.
    template <typename F>
    void on_io(F f)
    {
        bool done = false;
        boost::asio::post(ioc, [&] {
            f();
            done = true;
        });
        ioc.restart();
        while (!done && ioc.poll_one() != 0) {}   // what was posted before runs first
        EXPECT_TRUE(done);
        expect_all_counted();
    }
    uint256 solve(int id)
    {
        uint256 out;
        on_io([&] { out = mints->on_solve(TestSolve{id}); });
        return out;
    }
    void drain() { on_io([&] { mints->drain(); }); }

    void run_for(std::chrono::milliseconds t)
    {
        const auto until = std::chrono::steady_clock::now() + t;
        while (std::chrono::steady_clock::now() < until) {
            ioc.restart();
            if (ioc.poll() == 0)
                std::this_thread::sleep_for(1ms);
        }
    }
    bool none_waits(std::chrono::milliseconds limit = 30s)
    {
        const auto until = std::chrono::steady_clock::now() + limit;
        while (mints->counts().waiting != 0 && std::chrono::steady_clock::now() < until)
            run_for(1ms);
        return mints->counts().waiting == 0;
    }
    void expect_all_counted()
    {
        const auto c = mints->counts();
        EXPECT_EQ(c.solves, c.settled() + c.waiting) << to_string(c);
    }

    void TearDown() override
    {
        if (!mints)
            return;
        expect_all_counted();
        mints->stop();
        mints.reset();
        ioc.restart();
        ioc.poll();
    }
};

} // namespace

TEST_F(ShareMintsTest, AFreeLockMakesTheShareAtOnce)
{
    start();
    EXPECT_EQ(solve(1), TestSolve{1}.share_hash());
    const auto c = mints->counts();
    EXPECT_EQ(c.made_at_once, 1u);
    EXPECT_EQ(c.queued, 0u);
    EXPECT_EQ(thinks, 1);
    EXPECT_FALSE(think_after.at(0)) << "the pass asks for its think itself";
}

// No drain() here: the timer has to try, also when one try was not enough.
TEST_F(ShareMintsTest, ATakenLockDelaysTheShareUntilTheTimerFindsItFree)
{
    start();
    busy = true;
    EXPECT_TRUE(solve(1).IsNull());
    EXPECT_EQ(mints->counts().waiting, 1u);
    EXPECT_EQ(log.count("[TAG] tracker busy: the solve waits (1 waiting), solve 1"), 1u);
    const int first = tries;
    run_for(3 * core::kMintRetryGap);
    EXPECT_GT(tries, first + 1);
    EXPECT_TRUE(made.empty());
    busy = false;
    ASSERT_TRUE(none_waits());
    EXPECT_EQ(made, std::vector<int>{1});
    const auto c = mints->counts();
    EXPECT_EQ(c.made_late, 1u);
    EXPECT_EQ(c.lost(), 0u);
    EXPECT_GE(c.max_wait_ms, 100);
    EXPECT_GE(c.max_tries, 3u);
    EXPECT_EQ(thinks, 1);
    EXPECT_EQ(log.count(" made after "), 1u);
    const int last = tries;
    run_for(3 * core::kMintRetryGap);
    EXPECT_EQ(tries, last) << "nothing waits: the timer rests";
}

TEST_F(ShareMintsTest, WaitingSolvesAreMadeInTheirOrderWithOneThink)
{
    start();
    busy = true;
    for (int id = 1; id <= 4; ++id)
        (void)solve(id);
    busy = false;
    drain();
    EXPECT_EQ(made, (std::vector<int>{1, 2, 3, 4}));
    EXPECT_EQ(thinks, 1);
    for (const bool own : think_after)
        EXPECT_FALSE(own) << "a think after the first share would take the lock from the next ones";
}

// The caller may have a block of the new solve to submit after the call.
TEST_F(ShareMintsTest, ANewSolveGoesBehindTheOthersAndMakesNoneOfThem)
{
    start();
    on_io([&] {   // one handler: the timer cannot try in between
        busy = true;
        (void)mints->on_solve(TestSolve{1});
        busy = false;
        EXPECT_TRUE(mints->on_solve(TestSolve{2}).IsNull());
        EXPECT_TRUE(made.empty()) << "a waiting solve was made inside the new one's call";
        EXPECT_EQ(mints->counts().waiting, 2u);
    });
    EXPECT_EQ(log.count("[TAG] others wait: the solve waits (2 waiting), solve 2"), 1u);
    drain();
    EXPECT_EQ(made, (std::vector<int>{1, 2}));
}

TEST_F(ShareMintsTest, OnePassMakesALimitedNumber)
{
    start();
    busy = true;
    const int n = static_cast<int>(core::kMintsPerPass) + 3;
    for (int id = 0; id < n; ++id)
        (void)solve(id);
    busy = false;
    drain();
    EXPECT_LE(made.size(), core::kMintsPerPass);
    EXPECT_GE(mints->counts().waiting, 3u);
    ASSERT_TRUE(none_waits()) << "the timer goes on with the rest";
    ASSERT_EQ(made.size(), static_cast<std::size_t>(n));
    for (int id = 0; id < n; ++id)
        EXPECT_EQ(made[id], id);
}

// One solve sent more often than the queue has places, then another miner's.
TEST_F(ShareMintsTest, ASolveSentAgainAndAgainTakesOnePlace)
{
    start(core::kMintWaitLimit, /*size=*/4);
    busy = true;
    for (int i = 0; i < 6; ++i)
        (void)solve(1);
    (void)solve(2);
    auto c = mints->counts();
    EXPECT_EQ(c.waiting, 2u);
    EXPECT_EQ(c.queued, 2u);
    EXPECT_EQ(c.duplicate, 5u);
    EXPECT_EQ(log.count("[TAG] no share: this solve waits already, solve 1"), 5u);
    busy = false;
    drain();
    EXPECT_EQ(made, (std::vector<int>{1, 2}));

    // It waits no more, made or given up: the same solve may wait again.
    busy = true;
    (void)solve(1);
    EXPECT_EQ(mints->counts().waiting, 1u);
    busy = false;
    next = [] { return MintOutcome{MintResult::Dropped, MintDropReason::duplicate, uint256()}; };
    drain();
    busy = true;
    (void)solve(1);
    c = mints->counts();
    EXPECT_EQ(c.waiting, 1u);
    EXPECT_EQ(c.duplicate, 6u);
}

TEST_F(ShareMintsTest, PastTheLimitTheShareIsLostAndTheLogSaysSo)
{
    start(/*limit=*/200ms);
    busy = true;
    (void)solve(1);
    run_for(100ms);
    EXPECT_EQ(mints->counts().waiting, 1u);
    ASSERT_TRUE(none_waits());
    busy = false;
    run_for(3 * core::kMintRetryGap);
    EXPECT_TRUE(made.empty()) << "nothing is made after the loss is logged";
    const auto c = mints->counts();
    EXPECT_EQ(c.lost_limit, 1u);
    EXPECT_EQ(c.lost(), 1u);
    EXPECT_EQ(log.count("[TAG] share LOST: the tracker was busy for "), 1u);
    EXPECT_EQ(log.count("(limit 200 ms), solve 1; lost so far 1"), 1u);
    EXPECT_EQ(solve(1), TestSolve{1}.share_hash()) << "sent again, it is a solve like any other";
}

// The io thread was away past the limit, and the lock is free when it is back.
TEST_F(ShareMintsTest, AFreeLockMakesTheShareAlsoAfterTheLimit)
{
    start(/*limit=*/20ms);
    busy = true;
    (void)solve(1);
    std::this_thread::sleep_for(60ms);   // the io_context does not run
    busy = false;
    ASSERT_TRUE(none_waits());
    EXPECT_EQ(made, std::vector<int>{1});
    EXPECT_EQ(mints->counts().lost(), 0u);
}

TEST_F(ShareMintsTest, AFullQueueLosesTheNewSolveNotTheWaitingOnes)
{
    start(core::kMintWaitLimit, /*size=*/2);
    busy = true;
    for (int id = 1; id <= 3; ++id)
        (void)solve(id);
    busy = false;
    drain();
    EXPECT_EQ(made, (std::vector<int>{1, 2}));
    const auto c = mints->counts();
    EXPECT_EQ(c.lost_full, 1u);
    EXPECT_EQ(c.made_late, 2u);
    EXPECT_EQ(c.busy(), 3u);
    EXPECT_EQ(log.count("[TAG] share LOST: 2 solves already wait for the tracker, solve 3; lost so far 1"), 1u);
}

// The io_context may run again after the stop.
TEST_F(ShareMintsTest, WhatWaitsAtTheStopIsCountedAndNeverMade)
{
    start();
    (void)solve(1);
    busy = true;
    (void)solve(2);
    (void)solve(3);
    std::thread http([&] { (void)mints->on_solve(TestSolve{4}); });
    http.join();                       // handed over, not taken up yet
    EXPECT_EQ(mints->counts().waiting, 3u);
    EXPECT_EQ(mints->stop(), 3u);
    busy = false;
    run_for(3 * core::kMintRetryGap);
    mints->drain();
    EXPECT_EQ(made, std::vector<int>{1}) << "no share is made after the stop";
    auto c = mints->counts();
    EXPECT_EQ(c.lost_stop, 3u);
    EXPECT_EQ(c.waiting, 0u);
    EXPECT_EQ(log.count("[TAG] stop: 3 solve(s) still waited"), 1u);
    EXPECT_EQ(log.count("[TAG] solves=4 made_at_once=1 "), 1u);
    EXPECT_EQ(mints->stop(), 0u);
    EXPECT_TRUE(solve(5).IsNull()) << "a solve after the stop";
    c = mints->counts();
    EXPECT_EQ(c.lost_stop, 4u);
    EXPECT_EQ(made.size(), 1u);

    // What was posted keeps nothing alive.
    const std::weak_ptr<Mints> gone = mints;
    mints.reset();
    EXPECT_TRUE(gone.expired());
    run_for(2 * core::kMintRetryGap);
}

TEST_F(ShareMintsTest, ASolveFromAnotherThreadIsHandedToTheIoThread)
{
    start();
    std::thread http([&] {
        EXPECT_TRUE(mints->on_solve(TestSolve{1}).IsNull());
        EXPECT_TRUE(made.empty()) << "made on the caller's thread";
    });
    http.join();
    EXPECT_EQ(mints->counts().waiting, 1u);
    ioc.restart();
    ioc.poll();
    EXPECT_EQ(made, std::vector<int>{1});
    EXPECT_EQ(mints->counts().made_at_once, 1u);

    busy = true;
    std::thread again([&] { (void)mints->on_solve(TestSolve{2}); });
    again.join();
    ioc.restart();
    ioc.poll();
    EXPECT_EQ(mints->counts().waiting, 1u);
    busy = false;
    ASSERT_TRUE(none_waits());
    EXPECT_EQ(made, (std::vector<int>{1, 2}));
}

TEST_F(ShareMintsTest, EveryReasonHasItsOwnCounterAndEverySolveOnePlace)
{
    start();
    struct Case { MintDropReason why; uint64_t ShareMintCounts::*counter; const char* name; };
    const Case cases[] = {
        {MintDropReason::gate, &ShareMintCounts::gate, "gate"},
        {MintDropReason::stale_parent, &ShareMintCounts::parent_gone, "parent_gone"},
        {MintDropReason::duplicate, &ShareMintCounts::duplicate, "duplicate"},
        {MintDropReason::other, &ShareMintCounts::refused, "refused"},
        {MintDropReason::threw, &ShareMintCounts::lost_error, "lost_error"},
    };
    // At once, and out of the queue: the same counter, by one.
    int id = 0;
    for (const bool waits : {false, true}) {
        for (const auto& c : cases) {
            SCOPED_TRACE(std::string(c.name) + (waits ? " after waiting" : " at once"));
            const ShareMintCounts was = mints->counts();
            next = [&c] { return MintOutcome{MintResult::Dropped, c.why, uint256()}; };
            busy = waits;
            EXPECT_TRUE(solve(++id).IsNull());
            busy = false;
            drain();
            ShareMintCounts want = was;
            ++want.solves;
            ++(want.*(c.counter));
            want.queued += waits;
            EXPECT_EQ(mints->counts(), want) << to_string(mints->counts()) << "\nwant " << to_string(want);
        }
    }
    EXPECT_EQ(thinks, 0) << "a think follows a share, nothing else";
    EXPECT_EQ(mints->counts().lost(), 2u) << "only the errors are losses";

    // An exception out of a try, and out of the think, stays inside: the
    // caller still has the solve's block to submit.
    next = []() -> MintOutcome { throw std::runtime_error("mint"); };
    EXPECT_NO_THROW((void)solve(++id));
    EXPECT_EQ(mints->counts().lost_error, 3u);
    think_throws = true;
    next = nullptr;
    EXPECT_FALSE(solve(++id).IsNull());
    EXPECT_EQ(mints->counts().made_at_once, 1u);
    EXPECT_EQ(thinks, 1);
    EXPECT_EQ(log.count("[TAG] think after a share failed: think"), 1u);

    // The periodic line: only when something changed.
    mints->log_counts();
    const size_t lines = log.count("[TAG] solves=");
    EXPECT_EQ(lines, 1u);
    mints->log_counts();
    EXPECT_EQ(log.count("[TAG] solves="), lines);
    busy = true;
    (void)solve(++id);
    mints->log_counts();
    EXPECT_EQ(log.count("[TAG] solves="), lines + 1);
    EXPECT_EQ(log.count("made_at_once=1 made_late=0 waiting=1 lost=3 (limit=0 full=0 stop=0 error=3)"
                        " gate=2 parent_gone=2 duplicate=2 refused=2 | busy=6"), 1u);
}
