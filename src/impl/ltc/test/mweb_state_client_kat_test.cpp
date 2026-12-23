// SPDX-License-Identifier: AGPL-3.0-or-later
// The node's side of the MWEB state process (../coin/mweb_state_client.hpp):
// its limits, with given times, and the client with the real helper, which
// is stopped, killed and locked out here. What the state itself does with
// blocks is in ltc_mweb_state_kat.
//
// Waits are on conditions with a 60 s test limit. The upper bounds of
// times sit far above the expected ones.
#include <gtest/gtest.h>

#include <core/coin/utxo.hpp>
#include <impl/ltc/coin/mweb_state_client.hpp>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#include <sys/types.h>
#include <unistd.h>

namespace {

namespace fs = std::filesystem;
namespace ms = ltc::mweb_check::state;
using ltc::coin::MwebStateClient;
using ltc::coin::MwebStateClientStats;
using ltc::coin::MwebStateLimits;
using End = MwebStateClient::End;
using Failure = MwebStateLimits::Failure;
using Ms = std::chrono::milliseconds;
using std::chrono::hours;
using std::chrono::minutes;
using std::chrono::seconds;

const uint32_t kPin = 100;

bool eventually(const std::function<bool()>& f)
{
    const auto until = std::chrono::steady_clock::now() + seconds(60);
    while (!f()) {
        if (std::chrono::steady_clock::now() > until) return false;
        std::this_thread::sleep_for(Ms(2));
    }
    return true;
}

class TempDir
{
public:
    TempDir()
    {
        std::string t = (fs::temp_directory_path() / "mweb_client.XXXXXX").string();
        if (::mkdtemp(&t[0]) == nullptr) throw std::runtime_error("mkdtemp");
        m_path = t;
    }
    ~TempDir()
    {
        std::error_code ec;
        fs::remove_all(m_path, ec);
    }
    std::string sub(const std::string& name) const { return m_path + "/" + name; }

private:
    std::string m_path;
};

// The results of requests, in the order they came.
class Results
{
public:
    std::function<void(const MwebStateClient::Result&)> add()
    {
        return [this](const MwebStateClient::Result& r) {
            std::lock_guard<std::mutex> lk(m_mu);
            m_all.push_back(r);
            m_cv.notify_all();
        };
    }
    bool wait(size_t n)
    {
        std::unique_lock<std::mutex> lk(m_mu);
        return m_cv.wait_for(lk, seconds(60), [&] { return m_all.size() >= n; });
    }
    MwebStateClient::Result at(size_t i)
    {
        EXPECT_TRUE(wait(i + 1));
        std::lock_guard<std::mutex> lk(m_mu);
        return i < m_all.size() ? m_all[i] : MwebStateClient::Result{};
    }
    size_t size()
    {
        std::lock_guard<std::mutex> lk(m_mu);
        return m_all.size();
    }

private:
    std::mutex m_mu;
    std::condition_variable m_cv;
    std::vector<MwebStateClient::Result> m_all;
};

class MwebStateClientTest : public ::testing::Test
{
protected:
    TempDir tmp;
    Results results;

    MwebStateClient::Config config()
    {
        MwebStateClient::Config c;
        c.helper_path = LTC_MWEB_CHECK_BIN;
        c.dir = tmp.sub("state");
        c.open.pin = kPin;
        c.open.undo_depth = 288;
        c.open.flush_blocks = 60;
        c.limits.backoff = {{Ms(1), Ms(1), Ms(1)}};
        c.limits.locked_retry = Ms(5);
        return c;
    }
    MwebStateClient::Request request(ms::Request kind)
    {
        MwebStateClient::Request r;
        r.kind = kind;
        r.done = results.add();
        return r;
    }
    // The empty state before the first MWEB block.
    MwebStateClient::Request start()
    {
        MwebStateClient::Request r = request(ms::Request::Start);
        r.height = static_cast<int32_t>(kPin) - 1;
        r.hash.fill(7);
        return r;
    }
    MwebStateClient::Request connect(std::function<bool(std::vector<uint8_t>&)> load)
    {
        MwebStateClient::Request r = request(ms::Request::Connect);
        r.height = static_cast<int32_t>(kPin);
        r.hash.fill(8);
        r.prev_hash.fill(7);
        r.load = std::move(load);
        return r;
    }
    static bool running(const MwebStateClient& c)
    {
        return eventually([&] { return c.snapshot().running; });
    }
    static bool gone(int pid) { return ::kill(pid, 0) != 0 && errno == ESRCH; }
    // Only to a process that runs: kill(-1) is every process of the user.
    static bool signal_to(int pid, int sig) { return pid > 0 && ::kill(pid, sig) == 0; }
    // A program in the helper's place.
    std::string script(const std::string& body)
    {
        const std::string path = tmp.sub("helper.sh");
        std::ofstream(path) << "#!/bin/sh\n" << body << "\n";
        fs::permissions(path, fs::perms::owner_all);
        return path;
    }
};

MwebStateLimits::Clock::time_point at(std::chrono::milliseconds t)
{
    return MwebStateLimits::Clock::time_point(hours(1000)) + t;
}

} // namespace

// ─── the limits ─────────────────────────────────────────────────────────────

TEST(MwebStateLimits, ThreeFailedStartsInARowSwitchItOff)
{
    MwebStateLimits l;
    l.failed_start(Failure::Other, at(Ms(0)));
    EXPECT_EQ(l.next_start(), at(seconds(1)));
    l.failed_start(Failure::Other, at(Ms(0)));
    EXPECT_EQ(l.next_start(), at(seconds(2)));
    EXPECT_TRUE(l.off().empty());
    l.ready();
    l.failed_start(Failure::Other, at(Ms(0)));
    EXPECT_EQ(l.next_start(), at(seconds(1)));
    l.failed_start(Failure::DiedOpening, at(Ms(0)));
    EXPECT_TRUE(l.off().empty());
    l.failed_start(Failure::DiedOpening, at(Ms(0)));
    EXPECT_EQ(l.next_start(), at(seconds(4)));
    EXPECT_EQ(l.off(), "3 failed starts in a row");
    EXPECT_FALSE(l.fresh());
}

TEST(MwebStateLimits, AStateThatCannotBeOpenedIsLeftUnopenedOnce)
{
    MwebStateLimits l;
    for (int i = 0; i < 3; ++i) {
        EXPECT_FALSE(l.fresh());
        l.failed_start(Failure::DiedOpening, at(Ms(0)));
    }
    EXPECT_TRUE(l.fresh());
    EXPECT_TRUE(l.off().empty());
    l.ready();
    EXPECT_FALSE(l.fresh());
    for (int i = 0; i < 2; ++i) l.failed_start(Failure::DiedOpening, at(Ms(0)));
    EXPECT_TRUE(l.off().empty());
    l.failed_start(Failure::DiedOpening, at(Ms(0)));
    EXPECT_FALSE(l.fresh());
    EXPECT_FALSE(l.off().empty());
}

TEST(MwebStateLimits, AHeldDirectoryIsAFailedStartAfterAMinute)
{
    MwebStateLimits l;
    for (int s = 0; s < 60; s += 2) {
        l.locked(at(seconds(s)));
        EXPECT_EQ(l.next_start(), at(seconds(s + 2)));
    }
    // None of these 30 counted: two failed starts leave it on.
    l.locked(at(seconds(60)));
    EXPECT_EQ(l.next_start(), at(seconds(61)));
    // The minute begins again.
    l.locked(at(seconds(61)));
    l.locked(at(seconds(119)));
    l.locked(at(seconds(121)));
    EXPECT_TRUE(l.off().empty());
    l.locked(at(seconds(125)));
    l.locked(at(seconds(185)));
    EXPECT_EQ(l.off(), "3 failed starts in a row");
    EXPECT_FALSE(l.fresh());
}

TEST(MwebStateLimits, FiveDeathsInAnHourOrTwentyInADay)
{
    MwebStateLimits hour;
    for (int i = 0; i < 4; ++i) {
        hour.died(at(minutes(14 * i)));
        EXPECT_EQ(hour.next_start(), at(minutes(14 * i) + seconds(1)));
        hour.ready();   // does not forget them
    }
    MwebStateLimits later = hour;
    hour.died(at(minutes(59)));
    EXPECT_EQ(hour.off(), "5 deaths or timeouts within an hour");
    later.died(at(minutes(60)));
    EXPECT_TRUE(later.off().empty());

    MwebStateLimits day;
    for (int i = 0; i < 19; ++i) day.died(at(minutes(75 * i)));
    EXPECT_TRUE(day.off().empty());
    MwebStateLimits next_day = day;
    day.died(at(hours(24) - Ms(1)));
    EXPECT_EQ(day.off(), "20 deaths or timeouts within a day");
    next_day.died(at(hours(24)));
    EXPECT_TRUE(next_day.off().empty());
}

TEST(MwebStateLimits, AHostWithoutResourcesNeverSwitchesItOff)
{
    MwebStateLimits l;
    for (int i = 0; i < 100; ++i) l.no_resources(at(Ms(0)));
    EXPECT_EQ(l.next_start(), at(seconds(4)));
    EXPECT_TRUE(l.off().empty());
}

TEST(MwebStateLimits, TheNodesValues)
{
    const MwebStateClient::Config c;
    EXPECT_EQ(c.as_cap, uint64_t{1} << 30);
    EXPECT_EQ(c.ready_deadline, seconds(60));
    EXPECT_EQ(c.tip_deadline, seconds(2));
    EXPECT_EQ(c.block_deadline, seconds(60));
    EXPECT_EQ(c.flush_deadline, seconds(60));
    EXPECT_EQ(c.stop_deadline, seconds(3));
    EXPECT_EQ(c.max_queue, 64u);
    EXPECT_EQ(c.limits.locked_retry, seconds(2));
    EXPECT_EQ(c.limits.locked_for, seconds(60));
}

TEST(MwebStateNetwork, TheFirstMessageHasTheNetworksValues)
{
    namespace p2 = ltc::coin::p2;
    const auto text = [](const ltc::mweb_check::Hash32& h) {
        std::string s;
        char b[3];
        for (size_t i = h.size(); i-- > 0;) s.append(b, static_cast<size_t>(std::snprintf(b, sizeof b, "%02x", h[i])));
        return s;
    };
    // Litecoin v0.21.5.8 @ec1b6489, chainparams.cpp:109-113.
    const ms::Open main = ltc::coin::mweb_state_open(p2::net_mainnet(2265984));
    EXPECT_EQ(main.pin, 2265984u);
    EXPECT_EQ(main.pegout_feature_height, 3154440u);
    EXPECT_EQ(main.extradata_feature_height, 3172640u);
    EXPECT_EQ(main.undo_depth, core::coin::LTC_MIN_BLOCKS_TO_KEEP);
    EXPECT_EQ(main.flush_blocks, 60u);
    EXPECT_TRUE(main.has_grandfathered);
    EXPECT_EQ(text(main.grandfathered_block), "d1695b5d115f86927a9763768218118ba88b315844e1a0681fa08f6f008be622");
    ASSERT_EQ(main.frozen_ids.size(), 1u);
    EXPECT_EQ(main.frozen_ids[0], p2::litecoin_frozen_id());
    const ms::Open test = ltc::coin::mweb_state_open(p2::net_testnet4(2215584));
    EXPECT_EQ(test.pegout_feature_height, 0u);
    EXPECT_FALSE(test.has_grandfathered);
    EXPECT_TRUE(test.frozen_ids.empty());
    ms::Open back;
    EXPECT_TRUE(ms::decode_open(ms::encode_open(main).data(), back));
    EXPECT_FALSE(ms::decode_open(ms::encode_open(ltc::coin::mweb_state_open(p2::net_regtest())).data(), back));
}

// ─── the client and the real helper ─────────────────────────────────────────

TEST_F(MwebStateClientTest, AnswersAndAFlushAtTheStop)
{
    std::vector<ms::ReadyMessage> ready;
    MwebStateClient::Config cfg = config();
    cfg.on_ready = [&](const ms::ReadyMessage& m) { ready.push_back(m); };
    {
        MwebStateClient c(cfg);
        ASSERT_TRUE(c.submit(start()));
        ASSERT_TRUE(c.submit(connect([](std::vector<uint8_t>& b) { b.assign(200, 1); return true; })));
        ASSERT_TRUE(c.submit(request(ms::Request::Tip)));
        EXPECT_EQ(results.at(0).end, End::Answered);
        EXPECT_EQ(results.at(0).answer.status, ms::Status::Ok);
        EXPECT_EQ(results.at(1).answer.status, ms::Status::BadCopy);
        EXPECT_FALSE(results.at(1).answer.reason.empty());
        EXPECT_EQ(results.at(2).answer.tip.height, static_cast<int32_t>(kPin) - 1);
        const MwebStateClientStats s = c.snapshot();
        EXPECT_TRUE(s.running);
        EXPECT_EQ(s.tip.height, static_cast<int32_t>(kPin) - 1);
        EXPECT_EQ(s.counters.failures, 1u);
        EXPECT_EQ(s.requests, 3u);
        EXPECT_EQ(s.process.nice, 10);
        EXPECT_GT(s.request_us_max, 0u);
        c.stop();
        EXPECT_FALSE(c.submit(request(ms::Request::Tip)));
        EXPECT_EQ(c.snapshot().last_exit, "exit 0");
        EXPECT_FALSE(c.snapshot().running);
        EXPECT_TRUE(gone(s.pid));
        EXPECT_EQ(c.snapshot().deaths, 0u);
    }
    MwebStateClient again(cfg);
    ASSERT_TRUE(running(again));
    again.stop();
    ASSERT_EQ(ready.size(), 2u);
    EXPECT_FALSE(ready[0].tip.present);
    EXPECT_TRUE(ready[1].tip.present);
    EXPECT_EQ(ready[1].tip.height, static_cast<int32_t>(kPin) - 1);
}

TEST_F(MwebStateClientTest, WithoutABlockNothingIsSent)
{
    MwebStateClient c(config());
    c.submit(connect(nullptr));
    c.submit(connect([](std::vector<uint8_t>&) { return false; }));
    c.submit(connect([](std::vector<uint8_t>&) { return true; }));
    c.submit(connect([](std::vector<uint8_t>&) -> bool { throw std::runtime_error("read"); }));
    c.submit(connect([](std::vector<uint8_t>& b) { b.resize(size_t{ms::kMaxFullBlockBytes} + 1); return true; }));
    c.submit(request(ms::Request::Tip));
    for (size_t i = 0; i < 5; ++i) EXPECT_EQ(results.at(i).end, End::NoBytes) << i;
    EXPECT_EQ(results.at(5).end, End::Answered);
    EXPECT_EQ(c.snapshot().requests, 1u);
    EXPECT_EQ(c.snapshot().starts, 1u);
}

TEST_F(MwebStateClientTest, ADeathDuringARequestEndsThatRequest)
{
    MwebStateClient c(config());
    ASSERT_TRUE(running(c));
    const int pid = c.snapshot().pid;
    ASSERT_TRUE(signal_to(pid, SIGSTOP));
    c.submit(connect([&](std::vector<uint8_t>& b) { b.assign(5 << 20, 1); return true; }));
    c.submit(request(ms::Request::Tip));
    ASSERT_TRUE(eventually([&] { return c.snapshot().requests == 1; }));
    ASSERT_TRUE(signal_to(pid, SIGKILL));
    EXPECT_EQ(results.at(0).end, End::Fault);
    // The next request goes to the next process.
    EXPECT_EQ(results.at(1).end, End::Answered);
    const MwebStateClientStats s = c.snapshot();
    EXPECT_EQ(s.deaths, 1u);
    EXPECT_EQ(s.timeouts, 0u);
    EXPECT_EQ(s.starts, 2u);
    EXPECT_EQ(s.last_exit, "signal 9");
    EXPECT_NE(s.pid, pid);
}

TEST_F(MwebStateClientTest, ADeathBetweenRequestsIsSeen)
{
    MwebStateClient c(config());
    ASSERT_TRUE(running(c));
    ASSERT_TRUE(signal_to(c.snapshot().pid, SIGKILL));
    EXPECT_TRUE(eventually([&] { return c.snapshot().starts == 2; }));
    EXPECT_EQ(c.snapshot().deaths, 1u);
}

TEST_F(MwebStateClientTest, ARequestPastItsTimeEndsTheProcess)
{
    MwebStateClient::Config cfg = config();
    cfg.tip_deadline = Ms(200);
    MwebStateClient c(cfg);
    ASSERT_TRUE(running(c));
    const int pid = c.snapshot().pid;
    ASSERT_TRUE(signal_to(pid, SIGSTOP));
    c.submit(request(ms::Request::Tip));
    EXPECT_EQ(results.at(0).end, End::Fault);
    EXPECT_TRUE(gone(pid));
    EXPECT_EQ(c.snapshot().timeouts, 1u);
    EXPECT_EQ(c.snapshot().deaths, 1u);
    EXPECT_TRUE(eventually([&] { return c.snapshot().starts == 2; }));
}

TEST_F(MwebStateClientTest, NothingWaitsForAProcessThatDoesNotAnswer)
{
    MwebStateClient::Config cfg = config();
    cfg.max_queue = 3;
    MwebStateClient c(cfg);
    ASSERT_TRUE(running(c));
    const int pid = c.snapshot().pid;
    ASSERT_TRUE(signal_to(pid, SIGSTOP));
    std::atomic<int> loads{0};
    const auto load = [&](std::vector<uint8_t>& b) { ++loads; b.assign(5 << 20, 1); return true; };
    c.submit(connect(load));
    ASSERT_TRUE(eventually([&] { return c.snapshot().requests == 1; }));
    const auto t = std::chrono::steady_clock::now();
    int accepted = 0;
    for (int i = 0; i < 100; ++i) accepted += c.submit(connect(load));
    for (int i = 0; i < 100; ++i) EXPECT_TRUE(c.snapshot().running);
    EXPECT_LT(std::chrono::steady_clock::now() - t, seconds(10));
    EXPECT_EQ(accepted, 3);
    EXPECT_EQ(c.snapshot().queue_full, 97u);
    EXPECT_EQ(c.snapshot().queued, 3u);
    EXPECT_EQ(loads.load(), 1);   // a body is read when its turn comes
    ASSERT_TRUE(signal_to(pid, SIGCONT));
    ASSERT_TRUE(results.wait(4));
    for (size_t i = 0; i < 4; ++i) EXPECT_EQ(results.at(i).end, End::Answered);
    EXPECT_EQ(loads.load(), 4);
    EXPECT_TRUE(c.submit(request(ms::Request::Tip)));
    EXPECT_EQ(results.at(4).end, End::Answered);
}

TEST_F(MwebStateClientTest, TooManyDeathsSwitchItOff)
{
    MwebStateClient::Config cfg = config();
    cfg.limits.deaths_per_hour = 2;
    MwebStateClient c(cfg);
    ASSERT_TRUE(running(c));
    ASSERT_TRUE(signal_to(c.snapshot().pid, SIGKILL));
    ASSERT_TRUE(eventually([&] { return c.snapshot().starts == 2; }));
    const int pid = c.snapshot().pid;
    ASSERT_TRUE(signal_to(pid, SIGSTOP));
    c.submit(request(ms::Request::Tip));
    c.submit(request(ms::Request::Flush));
    ASSERT_TRUE(eventually([&] { return c.snapshot().requests == 1; }));
    ASSERT_TRUE(signal_to(pid, SIGKILL));
    EXPECT_EQ(results.at(0).end, End::Fault);
    EXPECT_EQ(results.at(1).end, End::Off);
    EXPECT_TRUE(eventually([&] { return !c.submit(request(ms::Request::Tip)); }));
    EXPECT_EQ(c.snapshot().off, "2 deaths or timeouts within an hour");
    EXPECT_EQ(c.snapshot().starts, 2u);
}

TEST_F(MwebStateClientTest, ADirectoryHeldByAnotherProcessIsWaitedFor)
{
    auto first = std::make_unique<MwebStateClient>(config());
    ASSERT_TRUE(first->submit(start()));
    ASSERT_EQ(results.at(0).answer.status, ms::Status::Ok);
    MwebStateClient second(config());
    ASSERT_TRUE(eventually([&] { return second.snapshot().locked >= 3; }));
    EXPECT_FALSE(second.snapshot().running);
    first->stop();
    ASSERT_TRUE(running(second));
    // It has what the first one flushed at its end.
    EXPECT_EQ(second.snapshot().tip.height, static_cast<int32_t>(kPin) - 1);
    EXPECT_EQ(second.snapshot().failed_starts, 0u);
    EXPECT_EQ(second.snapshot().moved_aside, 0u);
}

TEST_F(MwebStateClientTest, AProcessThatDiesOpeningTheStateGetsOneFreshStart)
{
    MwebStateClient::Config cfg = config();
    {
        MwebStateClient c(cfg);
        c.submit(start());
        ASSERT_EQ(results.at(0).answer.status, ms::Status::Ok);
    }
    cfg.helper_path = script("case \"$*\" in *--fresh*) exec " LTC_MWEB_CHECK_BIN " \"$@\";; esac\nkill -ABRT $$");
    MwebStateClient c(cfg);
    ASSERT_TRUE(running(c));
    const MwebStateClientStats s = c.snapshot();
    EXPECT_EQ(s.failed_starts, 3u);
    EXPECT_EQ(s.starts, 1u);
    EXPECT_EQ(s.last_exit, "signal 6");
    EXPECT_EQ(s.moved_aside, 1u);
    EXPECT_EQ(s.last_moved_aside, "fresh");
    EXPECT_FALSE(s.tip.present);
    EXPECT_TRUE(fs::exists(cfg.dir + ".bad/db"));
    // Once.
    ASSERT_TRUE(signal_to(s.pid, SIGKILL));
    EXPECT_TRUE(eventually([&] { return !c.snapshot().off.empty(); }));
    EXPECT_EQ(c.snapshot().failed_starts, 6u);
    EXPECT_EQ(c.snapshot().starts, 1u);
}

TEST_F(MwebStateClientTest, StartsThatFailOtherwiseLeaveTheStateInPlace)
{
    MwebStateClient::Config cfg = config();
    fs::create_directories(cfg.dir);
    size_t n = 0;
    for (const char* body : {"exit 11", "kill -KILL $$", "head -c 4000 /dev/zero >&3; exec sleep 30"}) {
        cfg.helper_path = script(body);
        MwebStateClient c(cfg);
        c.submit(request(ms::Request::Tip));
        EXPECT_TRUE(eventually([&] { return !c.snapshot().off.empty(); })) << body;
        EXPECT_EQ(c.snapshot().failed_starts, 3u) << body;
        EXPECT_EQ(c.snapshot().starts, 0u) << body;
        EXPECT_FALSE(fs::exists(cfg.dir + ".bad")) << body;
        // While the client lives: one that stops ends an open request as Stopped.
        EXPECT_EQ(results.at(n++).end, End::Off) << body;
    }
    cfg.helper_path = script("exec sleep 30");
    cfg.ready_deadline = Ms(50);
    MwebStateClient slow(cfg);
    EXPECT_TRUE(eventually([&] { return !slow.snapshot().off.empty(); }));
    EXPECT_FALSE(fs::exists(cfg.dir + ".bad"));
    cfg.helper_path = tmp.sub("nothing");
    MwebStateClient missing(cfg);
    EXPECT_FALSE(missing.submit(request(ms::Request::Tip)));
    EXPECT_FALSE(missing.snapshot().off.empty());
}

// Bytes made here in the helper's place: a ready message of another
// version, and an answer to a request the node did not send.
TEST_F(MwebStateClientTest, AnotherVersionOrAnAnswerToAnotherRequestIsRefused)
{
    const auto file = [&](const std::string& name, const std::vector<uint8_t>& b) {
        const std::string path = tmp.sub(name);
        std::ofstream(path, std::ios::binary).write(reinterpret_cast<const char*>(b.data()),
                                                    static_cast<std::streamsize>(b.size()));
        return path;
    };
    ms::ReadyMessage ready;
    ready.process.version = ms::kStateProtocolVersion;
    ms::ReadyMessage other = ready;
    other.process.version = static_cast<uint8_t>(ms::kStateProtocolVersion + 1);
    ms::Answer answer;
    answer.id = 0xdead;   // the node's first request has id 1
    answer.status = ms::Status::Ok;
    const std::string ready_file = file("ready", ms::encode_ready_message(ready));
    const std::string other_file = file("other", ms::encode_ready_message(other));
    const std::string answer_file = file("answer", ms::encode_answer(answer));

    MwebStateClient::Config cfg = config();
    cfg.helper_path = script("cat " + other_file + " >&3; exec sleep 30");
    {
        MwebStateClient c(cfg);
        c.submit(request(ms::Request::Tip));
        EXPECT_TRUE(eventually([&] { return !c.snapshot().off.empty(); }));
        EXPECT_EQ(c.snapshot().failed_starts, 3u);
        EXPECT_EQ(c.snapshot().starts, 0u);
        EXPECT_EQ(results.at(0).end, End::Off);
    }
    // This version is a start; the answer is not.
    cfg.helper_path = script("cat " + ready_file + " >&3; cat " + answer_file + " >&3; exec sleep 30");
    MwebStateClient c(cfg);
    c.submit(request(ms::Request::Tip));
    EXPECT_EQ(results.at(1).end, End::Fault);
    EXPECT_EQ(c.snapshot().starts, 1u);
    EXPECT_EQ(c.snapshot().bad_answers, 1u);
}

TEST_F(MwebStateClientTest, TheMemoryCapIsNoVerdictOnTheBlock)
{
    uint64_t peak = 0;
    {
        MwebStateClient c(config());
        c.submit(request(ms::Request::Tip));
        peak = results.at(0).answer.counters.vm_peak_kb * 1024;
        if (c.snapshot().process.cap_off != ltc::mweb_check::CapOff::None)
            GTEST_SKIP() << "no address-space cap in this build";
    }
    MwebStateClient::Config cfg = config();
    cfg.as_cap = peak + (4 << 20);
    MwebStateClient c(cfg);
    c.submit(connect([](std::vector<uint8_t>& b) { b.assign(ms::kMaxFullBlockBytes, 1); return true; }));
    EXPECT_EQ(results.at(1).end, End::Fault);
    EXPECT_TRUE(eventually([&] { return c.snapshot().last_exit == "exit 9"; }));
}

TEST_F(MwebStateClientTest, AStopDoesNotWaitLongerThanItsLimit)
{
    MwebStateClient::Config cfg = config();
    cfg.stop_deadline = Ms(300);
    MwebStateClient c(cfg);
    ASSERT_TRUE(running(c));
    const int pid = c.snapshot().pid;
    ASSERT_TRUE(signal_to(pid, SIGSTOP));
    c.submit(request(ms::Request::Flush));
    c.submit(request(ms::Request::Tip));
    ASSERT_TRUE(eventually([&] { return c.snapshot().requests == 1; }));
    const auto t = std::chrono::steady_clock::now();
    c.begin_stop();
    c.stop();
    const auto took = std::chrono::steady_clock::now() - t;
    EXPECT_GE(took, Ms(250));
    EXPECT_LT(took, seconds(20));
    EXPECT_TRUE(gone(pid));
    EXPECT_EQ(results.at(0).end, End::Stopped);
    EXPECT_EQ(results.at(1).end, End::Stopped);
    EXPECT_EQ(c.snapshot().last_exit, "signal 9");
    c.stop();
    EXPECT_EQ(results.size(), 2u);
}
