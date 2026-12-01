// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// stratum_won_block_test.cpp -- a won block goes to the coin P2P peer and to
// submitblock at once, neither waiting on the other
// (impl/dgb/coin/stratum_won_block.hpp, block_broadcast.hpp,
// won_block_dispatch.hpp; rides dgb_work_source_test).
//
//   (1) the stratum arm, from the io thread, with submitblock blocked for
//       5 s: the P2P relay and the caller within 1 s, submitblock completes
//       and its result (with the relay's) is reported;
//   (2) the relay leaves inline, before the caller continues: the caller
//       blocks its io thread for 1 s right after the arm returns (as the
//       share mint does), and the relay has already run;
//   (3) the sharechain arm (make_on_block_found with an RPC executor), from
//       the io thread, with submitblock blocked for 5 s: the handler returns
//       within 1 s with the relay done, submitblock completes on its own
//       thread;
//   (4) make_io_relay relays only with the relay on and a driver;
//   (5) no P2P sink: submitblock alone; no RPC either: nothing started;
//   (6) a throw in the relay, submitblock or the result callback stays in
//       its job (the submitblock thread lives on);
//   (7) main_dgb wires both arms that way (code lines, not comments).
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <fstream>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <boost/asio.hpp>
#include <boost/asio/thread_pool.hpp>
#include <boost/log/core.hpp>

#include <core/coin/node_iface.hpp>
#include <core/uint256.hpp>
#include <impl/dgb/coin/stratum_won_block.hpp>
#include <impl/dgb/coin/won_block_dispatch.hpp>

namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

// The io thread (the stratum session and the coin P2P driver) and the
// submitblock thread. Stopped and joined when it goes, an ASSERT that leaves
// the test early included; declare what their jobs touch before it.
struct IoRig {
    boost::asio::io_context ioc;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> guard;
    std::thread io;
    boost::asio::thread_pool rpc_pool{1};
    bool stopped = false;

    IoRig() : guard(boost::asio::make_work_guard(ioc)), io([this] { ioc.run(); }) {}
    ~IoRig() { stop(); }
    void stop()
    {
        if (stopped)
            return;
        stopped = true;
        rpc_pool.join();
        guard.reset();
        if (io.joinable())
            io.join();
    }
    std::function<bool(std::function<void()>)> post_rpc()
    {
        return [this](std::function<void()> job) {
            boost::asio::post(rpc_pool, std::move(job));
            return true;
        };
    }
};

// The coin P2P driver: NodeP2P::submit_block_p2p_raw's shape.
struct FakeDriver {
    std::atomic<int> calls{0};
    std::function<void(const std::vector<unsigned char>&)> on_submit;
    void submit_block_p2p_raw(const std::vector<unsigned char>& bytes)
    {
        ++calls;
        if (on_submit)
            on_submit(bytes);
    }
};

// digibyted's RPC: submit_block_hex holds the connection's mutex (NodeRPC's
// m_io_mutex) for `hold`.
class SlowSeam : public core::coin::ICoinNode {
public:
    std::mutex io_mutex;
    std::chrono::milliseconds hold{5000};
    std::atomic<int> calls{0};
    std::atomic<bool> last_ignore_failure{false};
    std::promise<std::pair<Clock::time_point, std::thread::id>> done;

    core::coin::WorkView get_work_view() override { return {}; }
    bool submit_block_hex(const std::string&, bool ignore_failure) override
    {
        std::lock_guard<std::mutex> lk(io_mutex);
        last_ignore_failure = ignore_failure;
        std::this_thread::sleep_for(hold);
        if (++calls == 1)
            done.set_value(std::make_pair(Clock::now(), std::this_thread::get_id()));
        return true;
    }
    bool is_embedded() const override { return false; }
    bool has_rpc() const override { return true; }
};

double secs_since(Clock::time_point t0, Clock::time_point t)
{
    return std::chrono::duration<double>(t - t0).count();
}

std::string read_file(const char* path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// The source without its comments (string and character literals kept
// whole), so a pin matches code only.
std::string code_only(const std::string& s)
{
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (c == '"' || c == '\'') {
            const size_t start = i;
            for (++i; i < s.size() && s[i] != c; ++i)
                if (s[i] == '\\')
                    ++i;
            out.append(s, start, i - start + 1);
            continue;
        }
        if (c == '/' && i + 1 < s.size() && s[i + 1] == '/') {
            while (i < s.size() && s[i] != '\n')
                ++i;
            out += '\n';
            continue;
        }
        if (c == '/' && i + 1 < s.size() && s[i + 1] == '*') {
            const size_t end = s.find("*/", i + 2);
            i = end == std::string::npos ? s.size() : end + 1;
            out += ' ';
            continue;
        }
        out += c;
    }
    return out;
}

std::string between(const std::string& s, const std::string& from, const std::string& to)
{
    const auto a = s.find(from);
    if (a == std::string::npos)
        return {};
    const auto b = s.find(to, a);
    if (b == std::string::npos)
        return {};
    return s.substr(a, b + to.size() - a);
}

} // namespace

// (1) submitblock blocked for 5 s holds neither the relay nor the caller.
TEST(DgbStratumWonBlock, ABlockedSubmitblockHoldsNeitherTheRelayNorTheCaller)
{
    QuietLog quiet;
    const std::vector<unsigned char> block{0x01, 0x02, 0x03};
    std::promise<Clock::time_point> relayed, caller_back;
    std::promise<std::pair<bool, bool>> rpc_result;
    std::promise<Clock::time_point> rpc_done;
    std::string rpc_hex;
    auto driver = std::make_shared<FakeDriver>();
    driver->on_submit = [&](const std::vector<unsigned char>& bytes) {
        EXPECT_EQ(bytes, block);
        relayed.set_value(Clock::now());
    };
    IoRig rig;

    const auto t0 = Clock::now();
    boost::asio::post(rig.ioc, [&] {   // the stratum session, on the io thread
        dgb::coin::StratumWonBlock d;
        d.post_p2p = dgb::coin::make_io_relay(rig.ioc, driver, /*no_p2p_relay=*/false);
        d.post_rpc = rig.post_rpc();
        d.rpc_submit = [&](const std::string& hex) {
            rpc_hex = hex;
            std::this_thread::sleep_for(5s);   // the daemon takes 5 s
            return true;
        };
        d.on_rpc_done = [&](bool ok, bool p2p_sent) {
            rpc_result.set_value(std::make_pair(ok, p2p_sent));
            rpc_done.set_value(Clock::now());
        };
        const auto sent = dgb::coin::send_stratum_won_block(d, block);
        EXPECT_TRUE(sent.p2p);
        EXPECT_TRUE(sent.rpc);
        caller_back.set_value(Clock::now());
    });

    auto relayed_f = relayed.get_future();
    auto caller_f = caller_back.get_future();
    auto rpc_f = rpc_done.get_future();
    auto result_f = rpc_result.get_future();
    ASSERT_EQ(caller_f.wait_for(2s), std::future_status::ready) << "the caller was held";
    ASSERT_EQ(relayed_f.wait_for(2s), std::future_status::ready) << "the P2P relay was held";
    const double t_caller = secs_since(t0, caller_f.get());
    const double t_relay = secs_since(t0, relayed_f.get());
    ASSERT_EQ(rpc_f.wait_for(10s), std::future_status::ready) << "submitblock never completed";
    const double t_rpc = secs_since(t0, rpc_f.get());
    const auto result = result_f.get();

    EXPECT_LT(t_relay, 1.0) << "the block reached the P2P relay " << t_relay << " s in, behind submitblock";
    EXPECT_LT(t_caller, 1.0) << "the caller was back " << t_caller << " s in (the merged check waits on it)";
    EXPECT_GE(t_rpc, 4.9) << "submitblock did not run its 5 s";
    EXPECT_TRUE(result.first) << "submitblock's result";
    EXPECT_TRUE(result.second) << "the relay's outcome";
    EXPECT_EQ(rpc_hex, "010203");
    EXPECT_EQ(driver->calls.load(), 1);
}

// (2) On the io thread the relay runs inline: it is done before the caller
// continues, so a caller that then blocks its io thread (the share mint under
// the tracker lock) does not hold it.
TEST(DgbStratumWonBlock, TheRelayLeavesBeforeTheCallerContinues)
{
    QuietLog quiet;
    const std::vector<unsigned char> block{0x0a, 0x0b};
    std::promise<Clock::time_point> relayed, returned, step_done;
    auto driver = std::make_shared<FakeDriver>();
    driver->on_submit = [&](const std::vector<unsigned char>&) { relayed.set_value(Clock::now()); };
    IoRig rig;

    const auto t0 = Clock::now();
    boost::asio::post(rig.ioc, [&] {
        dgb::coin::StratumWonBlock d;
        d.post_p2p = dgb::coin::make_io_relay(rig.ioc, driver, /*no_p2p_relay=*/false);
        d.post_rpc = rig.post_rpc();
        d.rpc_submit = [](const std::string&) { return true; };
        const auto sent = dgb::coin::send_stratum_won_block(d, block);
        EXPECT_TRUE(sent.p2p);
        returned.set_value(Clock::now());
        std::this_thread::sleep_for(1s);   // what follows on the io thread
        step_done.set_value(Clock::now());
    });

    auto relayed_f = relayed.get_future();
    auto returned_f = returned.get_future();
    auto step_f = step_done.get_future();
    ASSERT_EQ(step_f.wait_for(5s), std::future_status::ready);
    ASSERT_EQ(relayed_f.wait_for(5s), std::future_status::ready) << "the block was never relayed";
    const auto t_relay = relayed_f.get();
    const auto t_returned = returned_f.get();
    const auto t_step = step_f.get();

    EXPECT_LE(t_relay, t_returned) << "the relay ran after the arm returned";
    EXPECT_LT(t_relay, t_step) << "the relay waited for the caller's 1 s step";
    EXPECT_LT(secs_since(t0, t_relay), 0.5);
}

// (3) The sharechain arm on the io thread: the handler does not wait on a
// submitblock that takes 5 s; the relay is done before it returns.
TEST(DgbStratumWonBlock, AWonShareOnTheIoThreadDoesNotWaitOnSubmitblock)
{
    QuietLog quiet;
    const std::vector<unsigned char> block(100, 0x42);
    SlowSeam seam;
    std::promise<Clock::time_point> relayed, handler_back;
    std::promise<std::pair<Clock::time_point, std::thread::id>> reported;
    std::promise<std::thread::id> io_thread;
    auto driver = std::make_shared<FakeDriver>();
    driver->on_submit = [&](const std::vector<unsigned char>& bytes) {
        EXPECT_EQ(bytes, block);
        relayed.set_value(Clock::now());
    };
    std::function<void(const uint256&)> handler;
    IoRig rig;

    handler = dgb::coin::make_on_block_found(
        /*reconstruct=*/[&](const uint256&)
            -> std::optional<std::pair<std::vector<unsigned char>, std::string>> {
            return std::make_pair(block, std::string("42"));
        },
        /*p2p_relay=*/[relay = dgb::coin::make_io_relay(rig.ioc, driver, /*no_p2p_relay=*/false)](
                          const std::vector<unsigned char>& bytes) { relay(bytes); },
        /*seam=*/&seam,
        /*on_found=*/[&](const uint256&, const std::vector<unsigned char>&, const std::string&) {
            reported.set_value(std::make_pair(Clock::now(), std::this_thread::get_id()));
        },
        /*post_rpc=*/rig.post_rpc());

    const auto t0 = Clock::now();
    boost::asio::post(rig.ioc, [&] {   // a share minted on the io thread is a block
        io_thread.set_value(std::this_thread::get_id());
        handler(uint256());
        handler_back.set_value(Clock::now());
    });

    auto back_f = handler_back.get_future();
    auto relayed_f = relayed.get_future();
    auto reported_f = reported.get_future();
    auto io_f = io_thread.get_future();
    auto rpc_f = seam.done.get_future();
    ASSERT_EQ(back_f.wait_for(2s), std::future_status::ready) << "the handler waited on submitblock";
    ASSERT_EQ(relayed_f.wait_for(1s), std::future_status::ready) << "the block was never relayed";
    const auto t_back = back_f.get();
    const auto t_relay = relayed_f.get();
    ASSERT_EQ(rpc_f.wait_for(10s), std::future_status::ready) << "submitblock never ran";
    const auto rpc = rpc_f.get();
    // The report (its lookup asks digibyted) runs on the submitblock thread,
    // after the submit.
    ASSERT_EQ(reported_f.wait_for(5s), std::future_status::ready) << "the found block was not reported";
    const auto reported_at = reported_f.get();

    EXPECT_LT(secs_since(t0, t_back), 1.0) << "the handler held the io thread behind submitblock";
    EXPECT_LE(t_relay, t_back) << "the relay ran after the handler returned";
    EXPECT_GE(reported_at.first, rpc.first) << "the report ran before the submit";
    EXPECT_EQ(reported_at.second, rpc.second) << "the report did not run on the submitblock thread";
    EXPECT_GE(secs_since(t0, rpc.first), 4.9) << "submitblock did not run its 5 s";
    EXPECT_NE(rpc.second, io_f.get()) << "submitblock ran on the io thread";
    EXPECT_EQ(seam.calls.load(), 1);
    EXPECT_TRUE(seam.last_ignore_failure.load()) << "a duplicate after a P2P accept is not a failure";
    EXPECT_EQ(driver->calls.load(), 1);
}

// (4) make_io_relay: no relay with --no-p2p-relay or without a driver; a
// driver set after it was made is used; off the io thread the relay is
// queued to it.
TEST(DgbStratumWonBlock, MakeIoRelayHandsOverOnlyWithTheRelayOnAndADriver)
{
    QuietLog quiet;
    const std::vector<unsigned char> block{0x01};
    auto driver = std::make_shared<FakeDriver>();
    std::shared_ptr<FakeDriver> none;
    std::shared_ptr<FakeDriver> later;
    std::promise<std::thread::id> ran_on;
    std::promise<void> flushed;
    IoRig rig;

    auto off = dgb::coin::make_io_relay(rig.ioc, driver, /*no_p2p_relay=*/true);
    EXPECT_FALSE(off(block)) << "--no-p2p-relay handed the block over";
    auto no_driver = dgb::coin::make_io_relay(rig.ioc, none, /*no_p2p_relay=*/false);
    EXPECT_FALSE(no_driver(block)) << "no driver, yet the block was handed over";

    auto late = dgb::coin::make_io_relay(rig.ioc, later, /*no_p2p_relay=*/false);
    EXPECT_FALSE(late(block));
    later = std::make_shared<FakeDriver>();   // the driver comes up after the relay was made
    later->on_submit = [&](const std::vector<unsigned char>&) { ran_on.set_value(std::this_thread::get_id()); };
    EXPECT_TRUE(late(block));   // from this thread, not the io thread: queued to it
    auto ran_f = ran_on.get_future();
    ASSERT_EQ(ran_f.wait_for(2s), std::future_status::ready) << "the queued relay never ran";
    EXPECT_EQ(ran_f.get(), rig.io.get_id()) << "the relay ran off the io thread";

    boost::asio::post(rig.ioc, [&] { flushed.set_value(); });
    auto flushed_f = flushed.get_future();
    ASSERT_EQ(flushed_f.wait_for(2s), std::future_status::ready);
    EXPECT_EQ(driver->calls.load(), 0) << "--no-p2p-relay relayed";
    EXPECT_EQ(later->calls.load(), 1);
}

// (5) No P2P sink: submitblock alone, and its result says no relay. No RPC
// either (main's post_rpc runs nothing without it): nothing started, and the
// caller sees it (any() false: the work source's lost-subsidy alarm).
TEST(DgbStratumWonBlock, NoP2pSinkStillSubmits)
{
    QuietLog quiet;
    std::promise<std::pair<bool, bool>> done;
    auto driver = std::make_shared<FakeDriver>();
    IoRig rig;

    dgb::coin::StratumWonBlock d;
    d.post_p2p = dgb::coin::make_io_relay(rig.ioc, driver, /*no_p2p_relay=*/true);   // --no-p2p-relay
    d.post_rpc = rig.post_rpc();
    d.rpc_submit = [](const std::string&) { return false; };   // refused
    d.on_rpc_done = [&](bool ok, bool p2p_sent) { done.set_value(std::make_pair(ok, p2p_sent)); };
    const auto sent = dgb::coin::send_stratum_won_block(d, {0xaa});
    EXPECT_FALSE(sent.p2p);
    EXPECT_TRUE(sent.rpc);
    EXPECT_TRUE(sent.any());
    auto f = done.get_future();
    ASSERT_EQ(f.wait_for(5s), std::future_status::ready);
    const auto r = f.get();
    EXPECT_FALSE(r.first);
    EXPECT_FALSE(r.second) << "the result reports a relay that never happened";

    bool ran = false;
    dgb::coin::StratumWonBlock neither = d;
    neither.post_rpc = [](std::function<void()>) { return false; };   // no digibyted RPC
    neither.rpc_submit = [&](const std::string&) { ran = true; return true; };
    neither.on_rpc_done = nullptr;
    const auto sent2 = dgb::coin::send_stratum_won_block(neither, {0xaa});
    EXPECT_FALSE(sent2.p2p);
    EXPECT_FALSE(sent2.rpc) << "submitblock reported started without an RPC";
    EXPECT_FALSE(sent2.any()) << "a block that reached neither sink reads as sent";
    EXPECT_FALSE(ran);

    dgb::coin::StratumWonBlock none;
    EXPECT_FALSE(dgb::coin::send_stratum_won_block(none, {0xaa}).any());
    rig.stop();
    EXPECT_EQ(driver->calls.load(), 0);
}

// (6) A throw (std or not) in the relay, in submitblock or in the result
// callback stays in its job: the caller gets its answer and the submitblock
// thread runs the next job.
TEST(DgbStratumWonBlock, ThrowsStayInTheirJob)
{
    QuietLog quiet;
    std::promise<void> next_job;
    IoRig rig;

    dgb::coin::StratumWonBlock d;
    d.post_rpc = rig.post_rpc();
    d.post_p2p = [](const std::vector<unsigned char>&) -> bool { throw 1; };
    d.rpc_submit = [](const std::string&) -> bool { throw 2; };
    d.on_rpc_done = [](bool, bool) { throw 3; };
    auto sent = dgb::coin::send_stratum_won_block(d, {0x01});
    EXPECT_FALSE(sent.p2p);
    EXPECT_TRUE(sent.rpc);

    d.post_p2p = [](const std::vector<unsigned char>&) -> bool { throw std::runtime_error("relay"); };
    d.rpc_submit = [](const std::string&) -> bool { throw std::runtime_error("submitblock"); };
    d.on_rpc_done = [](bool, bool) { throw std::runtime_error("result"); };
    sent = dgb::coin::send_stratum_won_block(d, {0x02});
    EXPECT_FALSE(sent.p2p);
    EXPECT_TRUE(sent.rpc);

    boost::asio::post(rig.rpc_pool, [&] { next_job.set_value(); });
    auto f = next_job.get_future();
    ASSERT_EQ(f.wait_for(5s), std::future_status::ready) << "the submitblock thread is gone";
}

// (7) main_dgb's wiring of both arms (what the tests above cannot drive).
TEST(DgbStratumWonBlock, MainDgbWiresBothArmsThatWay)
{
    const std::string raw = read_file(DGB_MAIN_SRC);
    ASSERT_FALSE(raw.empty()) << DGB_MAIN_SRC;
    const std::string m = code_only(raw);

    // submitblock's thread, after coin_node and coin_p2p (so it goes first),
    // before the sharechain arm takes it; runs a job only with an RPC.
    const auto node = m.find("dgb::coin::CoinNode coin_node(");
    const auto p2p = m.find("std::shared_ptr<dgb::coin::p2p::NodeP2P<dgb::Config>> coin_p2p;");
    const auto pool = m.find("auto won_block_rpc = std::make_shared<dgb::coin::WonBlockRpcThread>();");
    const auto share_arm = m.find("auto dgb_on_block_found = dgb::coin::make_on_block_found(");
    ASSERT_NE(node, std::string::npos);
    ASSERT_NE(p2p, std::string::npos);
    ASSERT_NE(pool, std::string::npos);
    ASSERT_NE(share_arm, std::string::npos);
    EXPECT_LT(node, pool);
    EXPECT_LT(p2p, pool);
    EXPECT_LT(pool, share_arm);
    const std::string post_rpc = between(m, "auto post_won_block_rpc = [&coin_node, won_block_rpc]", "};");
    ASSERT_FALSE(post_rpc.empty());
    const auto has_rpc = post_rpc.find("if (!coin_node.has_rpc())");
    const auto post = post_rpc.find("return won_block_rpc->post(std::move(job));");
    ASSERT_NE(has_rpc, std::string::npos) << "a job is posted without an RPC";
    ASSERT_NE(post, std::string::npos);
    EXPECT_LT(has_rpc, post);
    EXPECT_LT(post_rpc.find("return false;"), post);

    // The sharechain arm: relay through make_io_relay, submitblock on the pool.
    const std::string share = between(m, "auto dgb_on_block_found = dgb::coin::make_on_block_found(",
                                      "post_won_block_rpc);");
    ASSERT_FALSE(share.empty()) << "the sharechain arm does not take the submitblock thread";
    EXPECT_NE(share.find("relay = dgb::coin::make_io_relay(ioc, coin_p2p, no_p2p_relay)"), std::string::npos);
    EXPECT_NE(share.find("relay(block_bytes);"), std::string::npos);
    EXPECT_EQ(share.find("io::post("), std::string::npos) << "the relay is queued behind the caller";

    // The stratum arm.
    const std::string stratum = between(m, "auto stratum_submit_fn =", "return sent.any();");
    ASSERT_FALSE(stratum.empty());
    EXPECT_NE(stratum.find("relay = dgb::coin::make_io_relay(ioc, coin_p2p, no_p2p_relay)"), std::string::npos);
    EXPECT_NE(stratum.find("d.post_p2p = relay;"), std::string::npos);
    EXPECT_NE(stratum.find("d.post_rpc = post_won_block_rpc;"), std::string::npos);
    EXPECT_NE(stratum.find("dgb::coin::send_stratum_won_block(d, block_bytes)"), std::string::npos);
    EXPECT_EQ(stratum.find("io::post("), std::string::npos) << "the relay is queued behind the caller";
    const auto rpc_submit = stratum.find("d.rpc_submit = [&coin_node](const std::string& hex) {");
    const auto submit = stratum.find("coin_node.submit_block_hex(");
    ASSERT_NE(rpc_submit, std::string::npos);
    EXPECT_LT(rpc_submit, submit);
    EXPECT_EQ(stratum.find("coin_node.submit_block_hex(", submit + 1), std::string::npos)
        << "submitblock is called on the caller's thread";

    // Closed at teardown, before the found-block report is unbound.
    const auto run = m.find("    ioc.run();");
    ASSERT_NE(run, std::string::npos);
    const auto close = m.find("won_block_rpc->close();", run);
    ASSERT_NE(close, std::string::npos) << "the submitblock thread is not closed at teardown";
    EXPECT_LT(close, m.find("*found_block_report = nullptr;", run))
        << "the report hook is unbound while a report may still run";
}

// (8) The submitblock thread: jobs run in order until close(); after it,
// post() takes nothing.
TEST(DgbStratumWonBlock, TheSubmitblockThreadRunsInOrderAndClosesForGood)
{
    QuietLog quiet;
    auto rpc = std::make_shared<dgb::coin::WonBlockRpcThread>();
    std::vector<int> ran;
    std::mutex m;
    for (int i = 0; i < 3; ++i)
        EXPECT_TRUE(rpc->post([&, i] { std::lock_guard<std::mutex> l(m); ran.push_back(i); }));
    rpc->close();
    EXPECT_EQ(ran, (std::vector<int>{0, 1, 2})) << "close() did not wait for the queued jobs, in order";
    bool late = false;
    EXPECT_FALSE(rpc->post([&] { late = true; })) << "a job was taken after close()";
    EXPECT_FALSE(late);
}

// (9) A won share's dashboard report (its lookup asks digibyted) runs on the
// submitblock thread after the submit, not on the thread that found it.
TEST(DgbStratumWonBlock, TheFoundBlockReportRunsAfterTheSubmitOnTheSubmitblockThread)
{
    QuietLog quiet;
    auto rpc = std::make_shared<dgb::coin::WonBlockRpcThread>();
    std::mutex m;
    std::vector<std::string> order;
    std::thread::id report_thread;
    struct Seam : core::coin::ICoinNode {
        std::mutex* m; std::vector<std::string>* order;
        core::coin::WorkView get_work_view() override { return {}; }
        bool submit_block_hex(const std::string&, bool) override
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            std::lock_guard<std::mutex> l(*m);
            order->push_back("submit");
            return true;
        }
        bool is_embedded() const override { return false; }
        bool has_rpc() const override { return true; }
    } seam;
    seam.m = &m;
    seam.order = &order;
    auto handler = dgb::coin::make_on_block_found(
        [](const uint256&) {
            return std::optional<std::pair<std::vector<unsigned char>, std::string>>(
                std::make_pair(std::vector<unsigned char>(80, 0x01), std::string(160, '1')));
        },
        [](const std::vector<unsigned char>&) {},
        &seam,
        [&](const uint256&, const std::vector<unsigned char>&, const std::string&) {
            std::lock_guard<std::mutex> l(m);
            order.push_back("report");
            report_thread = std::this_thread::get_id();
        },
        [rpc](std::function<void()> job) { return rpc->post(std::move(job)); });
    const auto t0 = std::chrono::steady_clock::now();
    handler(uint256());
    EXPECT_LT(std::chrono::steady_clock::now() - t0, std::chrono::milliseconds(150))
        << "the finder waited on the submit or the report";
    rpc->close();
    EXPECT_EQ(order, (std::vector<std::string>{"submit", "report"}));
    EXPECT_NE(report_thread, std::this_thread::get_id()) << "the report ran on the finder's thread";
}
