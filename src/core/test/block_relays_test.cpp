// SPDX-License-Identifier: AGPL-3.0-or-later
// core::BlockRelays (core/block_relays.hpp): the threads that relay a block
// taken on an embedded node, and their drain at shutdown. Also the public-IP
// probe's thread (MiningInterface::auto_detect_external_info), which holds
// the probe's state and not the MiningInterface.
#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>

#include <boost/log/core.hpp>
#include <boost/log/expressions.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/make_shared.hpp>
#include <boost/shared_ptr.hpp>

#include <core/block_relays.hpp>
#include <core/web_server.hpp>

namespace {

using namespace std::chrono_literals;

// Opened once; waited on with a bound.
struct Latch {
    std::mutex m;
    std::condition_variable cv;
    bool open = false;
    void release()
    {
        std::lock_guard<std::mutex> lk(m);
        open = true;
        cv.notify_all();
    }
    bool wait(std::chrono::milliseconds limit = 5000ms)
    {
        std::unique_lock<std::mutex> lk(m);
        return cv.wait_for(lk, limit, [this] { return open; });
    }
};

template <typename Pred>
bool within_5s(Pred done)
{
    for (int i = 0; i < 500 && !done(); ++i)
        std::this_thread::sleep_for(10ms);
    return done();
}

TEST(BlockRelays, TheP2pPartRunsThenTheRest)
{
    core::BlockRelays relays;
    auto order = std::make_shared<std::string>();
    auto done = std::make_shared<Latch>();
    ASSERT_TRUE(relays.start([order] { *order += "p"; },
                             [order, done](const core::BlockRelays::Live& live) {
                                 *order += "r";
                                 EXPECT_TRUE(live.run([] {}));
                                 done->release();
                             }));
    ASSERT_TRUE(done->wait());
    EXPECT_TRUE(relays.drain(1000ms));
    EXPECT_EQ(*order, "pr");
}

TEST(BlockRelays, NoRelayStartsOnceTheDrainHasBegun)
{
    core::BlockRelays relays;
    EXPECT_TRUE(relays.drain(100ms));
    std::atomic<int> ran{0};
    EXPECT_FALSE(relays.start([&ran] { ++ran; }, nullptr));
    EXPECT_FALSE(relays.run_here([&ran] { ++ran; }));
    std::this_thread::sleep_for(100ms);
    EXPECT_EQ(ran, 0);
}

TEST(BlockRelays, AP2pPartOnThisThreadIsWaitedFor)
{
    core::BlockRelays relays;
    auto entered = std::make_shared<Latch>();
    auto ended = std::make_shared<std::atomic<bool>>(false);
    std::thread caller([&relays, entered, ended] {
        relays.run_here([entered, ended] {
            entered->release();
            std::this_thread::sleep_for(200ms);
            *ended = true;
        });
    });
    ASSERT_TRUE(entered->wait());
    EXPECT_TRUE(relays.drain(5000ms));
    EXPECT_TRUE(*ended) << "the drain returned while the P2P part ran";
    caller.join();
}

// The P2P part of a relay running when the drain begins ends before it returns.
TEST(BlockRelays, TheDrainWaitsForAP2pPartRunning)
{
    core::BlockRelays relays;
    auto entered = std::make_shared<Latch>();
    auto ended = std::make_shared<std::atomic<bool>>(false);
    ASSERT_TRUE(relays.start(
        [entered, ended] {
            entered->release();
            std::this_thread::sleep_for(200ms);
            *ended = true;
        },
        nullptr));
    ASSERT_TRUE(entered->wait());
    EXPECT_TRUE(relays.drain(5000ms));
    EXPECT_TRUE(*ended);
}

// A P2P part that ends after the drain began: its rest does not start.
TEST(BlockRelays, TheRestIsSkippedOnceTheDrainHasBegun)
{
    core::BlockRelays relays;
    auto entered = std::make_shared<Latch>();
    auto go = std::make_shared<Latch>();
    auto rest_ran = std::make_shared<std::atomic<bool>>(false);
    ASSERT_TRUE(relays.start(
        [entered, go] {
            entered->release();
            go->wait();
        },
        [rest_ran](const core::BlockRelays::Live&) { *rest_ran = true; }));
    ASSERT_TRUE(entered->wait());
    std::thread later([go] {
        std::this_thread::sleep_for(100ms);
        go->release();
    });
    EXPECT_TRUE(relays.drain(5000ms));
    later.join();
    EXPECT_FALSE(*rest_ran);
}

// A rest part still running at the limit is left to end alone: it runs no
// step given to Live::run after the drain returned.
TEST(BlockRelays, ARestPartPastTheLimitLogsNothingAfterTheDrain)
{
    core::BlockRelays relays;
    auto in_rest = std::make_shared<Latch>();
    auto answer = std::make_shared<Latch>();
    auto logged = std::make_shared<std::atomic<bool>>(false);
    auto refused = std::make_shared<std::atomic<bool>>(false);
    ASSERT_TRUE(relays.start([] {},
                             [in_rest, answer, logged, refused](const core::BlockRelays::Live& live) {
                                 in_rest->release();
                                 answer->wait();
                                 *refused = !live.run([logged] { *logged = true; });
                             }));
    ASSERT_TRUE(in_rest->wait());
    const auto t0 = std::chrono::steady_clock::now();
    EXPECT_TRUE(relays.drain(100ms)) << "every P2P part ended";
    EXPECT_GE(std::chrono::steady_clock::now() - t0, 100ms) << "the rest part was given the limit";
    answer->release();
    EXPECT_TRUE(within_5s([&] { return refused->load(); }));
    EXPECT_FALSE(*logged);
}

// A P2P part still running at the limit is reported; a later drain reports
// it ended, without a second wait.
TEST(BlockRelays, AP2pPartPastTheLimitIsReported)
{
    core::BlockRelays relays;
    auto entered = std::make_shared<Latch>();
    auto go = std::make_shared<Latch>();
    auto ended = std::make_shared<std::atomic<bool>>(false);
    ASSERT_TRUE(relays.start(
        [entered, go, ended] {
            entered->release();
            go->wait();
            *ended = true;
        },
        nullptr));
    ASSERT_TRUE(entered->wait());
    EXPECT_FALSE(relays.drain(100ms));
    go->release();
    ASSERT_TRUE(within_5s([&] { return ended->load(); }));
    const auto t0 = std::chrono::steady_clock::now();
    EXPECT_TRUE(within_5s([&] { return relays.drain(5000ms); }));
    EXPECT_LT(std::chrono::steady_clock::now() - t0, 2000ms) << "a second drain waited again";
}

// The threads that ended are joined by the drain: their thread-exit work is
// done when it returns.
TEST(BlockRelays, TheDrainJoinsTheThreadsThatEnded)
{
    static std::atomic<bool> exited{false};
    struct AtThreadExit {
        ~AtThreadExit()
        {
            std::this_thread::sleep_for(200ms);
            exited = true;
        }
    };
    exited = false;
    core::BlockRelays relays;
    auto ran = std::make_shared<Latch>();
    ASSERT_TRUE(relays.start(
        [ran] {
            thread_local AtThreadExit at_exit;
            (void)&at_exit;
            ran->release();
        },
        nullptr));
    ASSERT_TRUE(ran->wait());
    EXPECT_TRUE(relays.drain(5000ms));
    EXPECT_TRUE(exited) << "the drain returned before the relay thread had exited";
}

// ------------------------------ the public-IP probe -----------------------

class ProbeLogCapture {
public:
    ProbeLogCapture()
    {
        auto backend = boost::make_shared<boost::log::sinks::text_ostream_backend>();
        backend->add_stream(os_);
        backend->auto_flush(true);
        sink_ = boost::make_shared<Sink>(backend);
        sink_->set_formatter(boost::log::expressions::stream << boost::log::expressions::smessage);
        boost::log::core::get()->add_sink(sink_);
    }
    ~ProbeLogCapture() { boost::log::core::get()->remove_sink(sink_); }
    bool has(const std::string& needle)
    {
        auto backend = sink_->locked_backend();
        return os_->str().find(needle) != std::string::npos;
    }

private:
    using Sink = boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>;
    boost::shared_ptr<std::ostringstream> os_ = boost::make_shared<std::ostringstream>();
    boost::shared_ptr<Sink> sink_;
};

TEST(ExternalIpProbe, AnAnswerBeforeTheStopIsShown)
{
    core::MiningInterface mi(/*testnet=*/true);
    mi.set_external_ip_probe([] { return std::string("203.0.113.7"); });
    EXPECT_EQ(mi.external_ip(), "0.0.0.0");
    mi.auto_detect_external_info();
    EXPECT_TRUE(within_5s([&] { return mi.external_ip() == "203.0.113.7"; }));
    EXPECT_EQ(mi.rest_node_info()["external_ip"], "203.0.113.7");
}

TEST(ExternalIpProbe, AConfiguredAddressIsNotProbed)
{
    core::MiningInterface mi(/*testnet=*/true);
    auto calls = std::make_shared<std::atomic<int>>(0);
    mi.set_external_ip_probe([calls] { ++*calls; return std::string("203.0.113.7"); });
    mi.set_external_ip("198.51.100.1");
    mi.auto_detect_external_info();
    std::this_thread::sleep_for(100ms);
    EXPECT_EQ(*calls, 0);
    EXPECT_EQ(mi.external_ip(), "198.51.100.1");
}

// The probe answers after its MiningInterface is gone: nothing is written or
// logged (ASan: no use of the freed object).
TEST(ExternalIpProbe, AnAnswerAfterTheStopIsNotWrittenOrLogged)
{
    ProbeLogCapture logs;
    auto asked = std::make_shared<Latch>();
    auto answer = std::make_shared<Latch>();
    auto answered = std::make_shared<std::atomic<bool>>(false);
    {
        core::MiningInterface mi(/*testnet=*/true);
        mi.set_external_ip_probe([asked, answer, answered] {
            asked->release();
            answer->wait();
            *answered = true;
            return std::string("203.0.113.7");
        });
        mi.auto_detect_external_info();
        ASSERT_TRUE(asked->wait());
        mi.stop_background();
        EXPECT_EQ(mi.external_ip(), "0.0.0.0");
    }
    answer->release();
    ASSERT_TRUE(within_5s([&] { return answered->load(); }));
    std::this_thread::sleep_for(200ms);
    EXPECT_FALSE(logs.has("Public IP detected"));
}

} // namespace
