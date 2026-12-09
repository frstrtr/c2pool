// SPDX-License-Identifier: AGPL-3.0-or-later
// core::BlockRelays (core/block_relays.hpp): the threads that relay a block
// taken on an embedded node, and their drain at shutdown. Also the public-IP
// probe's thread (MiningInterface::auto_detect_external_info), which holds
// the probe's state and not the MiningInterface, the lookup of a configured
// host name, and the order of the /node_info external_ip value.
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

// --external-ip given as a host name: /node_info external_ip is the address
// the name resolves to, external_host the name. "localhost" is resolved from
// the hosts file: no network.
TEST(ExternalIpProbe, AConfiguredHostNameShowsItsAddress)
{
    core::MiningInterface mi(/*testnet=*/true);
    auto probes = std::make_shared<std::atomic<int>>(0);
    mi.set_external_ip_probe([probes] { ++*probes; return std::string("203.0.113.7"); });
    mi.set_external_ip("localhost");
    EXPECT_EQ(mi.external_host(), "localhost");
    EXPECT_EQ(mi.external_ip(), "0.0.0.0");
    mi.auto_detect_external_info();
    EXPECT_TRUE(within_5s([&] { return mi.external_ip() == "127.0.0.1"; })) << mi.external_ip();
    const auto ni = mi.rest_node_info();
    EXPECT_EQ(ni["external_ip"], "127.0.0.1");
    EXPECT_EQ(ni["external_host"], "localhost");
    std::this_thread::sleep_for(100ms);
    EXPECT_EQ(*probes, 0);
    EXPECT_EQ(mi.external_ip(), "127.0.0.1");
}

TEST(ExternalIpProbe, ResolveHostAddressTakesIpv4First)
{
    EXPECT_EQ(core::MiningInterface::resolve_host_address("localhost"), "127.0.0.1");
    EXPECT_EQ(core::MiningInterface::resolve_host_address("127.0.0.1"), "127.0.0.1");
    EXPECT_EQ(core::MiningInterface::resolve_host_address("::1"), "::1");
    EXPECT_EQ(core::MiningInterface::resolve_host_address(""), "");
}

// external_host is in /node_info only for a configured host name.
TEST(ExternalIpProbe, ExternalHostOnlyForAName)
{
    for (const char* v : {"", "0.0.0.0", "198.51.100.1", "2001:db8::1"}) {
        core::MiningInterface mi(/*testnet=*/true);
        mi.set_external_ip(v);
        EXPECT_EQ(mi.external_host(), "") << v;
        EXPECT_FALSE(mi.rest_node_info().contains("external_host")) << v;
    }
}

// /node_info external_ip: the configured address, else the address of the
// configured host name, else (nothing configured) the probe's, else 0.0.0.0.
// A configured name that does not resolve shows 0.0.0.0, not the probe's.
TEST(ExternalIpProbe, TheValueOrder)
{
    struct Case {
        const char* configured;
        const char* resolved;   // the configured name's lookup answer
        const char* probed;     // the public-IP probe's answer
        const char* shown;
        int lookups;            // name lookups run
        int probes;             // probes run
    };
    const Case cases[] = {
        {"",             "",          "",            "0.0.0.0",      0, 1},
        {"",             "",          "203.0.113.7", "203.0.113.7",  0, 1},
        {"0.0.0.0",      "",          "203.0.113.7", "203.0.113.7",  0, 1},
        {"198.51.100.1", "192.0.2.5", "203.0.113.7", "198.51.100.1", 0, 0},
        {"2001:db8::1",  "192.0.2.5", "203.0.113.7", "2001:db8::1",  0, 0},
        {"pool.example", "192.0.2.5", "203.0.113.7", "192.0.2.5",    1, 0},
        {"pool.example", "",          "203.0.113.7", "0.0.0.0",      1, 0},
    };
    for (const auto& c : cases) {
        SCOPED_TRACE(std::string("configured=\"") + c.configured + "\" resolved=\"" + c.resolved
                     + "\" probed=\"" + c.probed + "\"");
        core::MiningInterface mi(/*testnet=*/true);
        auto probes = std::make_shared<std::atomic<int>>(0);
        auto lookups = std::make_shared<std::atomic<int>>(0);
        auto asked = std::make_shared<std::string>();
        const std::string probed = c.probed, resolved = c.resolved;
        mi.set_external_ip_probe([probes, probed] { ++*probes; return probed; });
        mi.set_external_host_resolver([lookups, asked, resolved](const std::string& host) {
            *asked = host;
            ++*lookups;
            return resolved;
        });
        mi.set_external_ip(c.configured);
        mi.auto_detect_external_info();
        if (c.lookups + c.probes > 0)
            ASSERT_TRUE(within_5s([&] { return *lookups + *probes > 0; }));
        std::this_thread::sleep_for(200ms);
        EXPECT_EQ(mi.external_ip(), c.shown);
        EXPECT_EQ(mi.rest_node_info()["external_ip"], c.shown);
        EXPECT_EQ(*lookups, c.lookups);
        EXPECT_EQ(*probes, c.probes);
        if (c.lookups > 0)
            EXPECT_EQ(*asked, c.configured);
    }
}

// The probe's answer is kept only when it is an IPv4 address; anything else
// (empty, a page, an IPv6 address) leaves 0.0.0.0 and logs the warning.
TEST(ExternalIpProbe, AnAnswerThatIsNotIpv4IsDroppedAndLogged)
{
    for (const char* answer : {"", "<html>portal.example</html>", "2001:db8::1", "203.0.113.7.example"}) {
        SCOPED_TRACE(answer);
        ProbeLogCapture logs;
        core::MiningInterface mi(/*testnet=*/true);
        const std::string a = answer;
        mi.set_external_ip_probe([a] { return a; });
        mi.auto_detect_external_info();
        EXPECT_TRUE(within_5s([&] { return logs.has("Public IP detection failed: no IPv4 address in the answer"); }));
        EXPECT_EQ(mi.external_ip(), "0.0.0.0");
        EXPECT_EQ(mi.external_ip_state(), "failed");
        EXPECT_FALSE(logs.has("Public IP detected"));
    }
}

TEST(ExternalIpProbe, ANameThatDoesNotResolveIsLogged)
{
    ProbeLogCapture logs;
    core::MiningInterface mi(/*testnet=*/true);
    mi.set_external_host_resolver([](const std::string&) { return std::string(); });
    mi.set_external_ip("pool.example");
    mi.auto_detect_external_info();
    EXPECT_TRUE(within_5s([&] { return logs.has("External host pool.example does not resolve"); }));
    EXPECT_EQ(mi.external_ip(), "0.0.0.0");
    EXPECT_EQ(mi.external_ip_state(), "failed");
    const auto ni = mi.rest_node_info();
    EXPECT_EQ(ni["external_ip_state"], "failed");
    EXPECT_EQ(ni["external_host"], "pool.example");
}

// /node_info external_ip_state: offline (no lookup started, nothing
// configured), pending (the lookup runs), ok (an address), failed (the
// lookup ended with none).
TEST(ExternalIpProbe, TheStateField)
{
    {
        core::MiningInterface mi(/*testnet=*/true);
        EXPECT_EQ(mi.external_ip_state(), "offline");
        EXPECT_EQ(mi.rest_node_info()["external_ip_state"], "offline");
        mi.set_external_ip("pool.example");
        EXPECT_EQ(mi.external_ip_state(), "offline") << "a name no lookup resolved";
    }
    {
        core::MiningInterface mi(/*testnet=*/true);
        mi.set_external_ip("198.51.100.1");
        EXPECT_EQ(mi.external_ip_state(), "ok");
        mi.auto_detect_external_info();
        EXPECT_EQ(mi.external_ip_state(), "ok");
    }
    {
        auto asked = std::make_shared<Latch>();
        auto answer = std::make_shared<Latch>();
        core::MiningInterface mi(/*testnet=*/true);
        mi.set_external_ip_probe([asked, answer] {
            asked->release();
            answer->wait();
            return std::string("203.0.113.7");
        });
        mi.auto_detect_external_info();
        ASSERT_TRUE(asked->wait());
        EXPECT_EQ(mi.external_ip_state(), "pending");
        EXPECT_EQ(mi.rest_node_info()["external_ip_state"], "pending");
        answer->release();
        EXPECT_TRUE(within_5s([&] { return mi.external_ip_state() == "ok"; }));
        EXPECT_EQ(mi.external_ip(), "203.0.113.7");
    }
    {
        core::MiningInterface mi(/*testnet=*/true);
        mi.set_external_ip_probe([] { return std::string(); });
        mi.auto_detect_external_info();
        EXPECT_TRUE(within_5s([&] { return mi.external_ip_state() == "failed"; }));
    }
}

// The address picked from a lookup's answer: the first IPv4 one in the
// answer's order, else the first IPv6 one.
TEST(ExternalIpProbe, PickHostAddressTakesTheFirstIpv4)
{
    using boost::asio::ip::make_address;
    using core::MiningInterface;
    EXPECT_EQ(MiningInterface::pick_host_address({make_address("2001:db8::1"), make_address("192.0.2.1"),
                                                  make_address("192.0.2.2")}), "192.0.2.1");
    EXPECT_EQ(MiningInterface::pick_host_address({make_address("192.0.2.9"), make_address("2001:db8::1")}),
              "192.0.2.9");
    EXPECT_EQ(MiningInterface::pick_host_address({make_address("2001:db8::2"), make_address("2001:db8::1")}),
              "2001:db8::2");
    EXPECT_EQ(MiningInterface::pick_host_address({}), "");
}

} // namespace
