// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// stratum_won_block_test.cpp -- the stratum won-block arm sends the block to
// the coin P2P peer and to submitblock at once, neither waiting on the other
// (impl/dgb/coin/stratum_won_block.hpp; rides dgb_work_source_test).
//
//   (1) dispatched from the io thread (where the stratum session runs), with
//       submitblock blocked for 5 s: the P2P relay runs within 1 s, the
//       caller is back within 1 s (the merged check that follows it is not
//       held), and submitblock still completes, with its result reported;
//   (2) no P2P sink (--no-p2p-relay / no coin peer): submitblock alone, and
//       the arm reports what it started;
//   (3) main_dgb wires the arm that way (relay posted to the io thread,
//       submitblock on its own pool, joined at teardown), and the work source
//       runs the merged check for a won block whose job carries no frozen ref.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <fstream>
#include <future>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <boost/asio/thread_pool.hpp>
#include <boost/log/core.hpp>

#include <impl/dgb/coin/stratum_won_block.hpp>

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

std::string read_file(const char* path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

double secs_since(Clock::time_point t0, Clock::time_point t)
{
    return std::chrono::duration<double>(t - t0).count();
}

} // namespace

// (1) submitblock blocked for 5 s holds neither the relay nor the caller.
TEST(DgbStratumWonBlock, ABlockedSubmitblockHoldsNeitherTheRelayNorTheCaller)
{
    QuietLog quiet;
    boost::asio::io_context ioc;   // the io thread: the stratum session and the coin P2P driver
    auto guard = boost::asio::make_work_guard(ioc);
    std::thread io([&] { ioc.run(); });
    boost::asio::thread_pool rpc_pool(1);

    const std::vector<unsigned char> block{0x01, 0x02, 0x03};
    std::promise<Clock::time_point> relayed, rpc_done, caller_back;
    std::atomic<bool> rpc_ok{false};
    std::string rpc_hex;

    const auto t0 = Clock::now();
    boost::asio::post(ioc, [&] {   // the stratum session, on the io thread
        dgb::coin::StratumWonBlock d;
        d.post_p2p = [&](const std::vector<unsigned char>& bytes) {
            boost::asio::post(ioc, [&, bytes] {
                EXPECT_EQ(bytes, block);
                relayed.set_value(Clock::now());
            });
            return true;
        };
        d.post_rpc = [&](std::function<void()> job) {
            boost::asio::post(rpc_pool, std::move(job));
            return true;
        };
        d.rpc_submit = [&](const std::string& hex) {
            rpc_hex = hex;
            std::this_thread::sleep_for(5s);   // the daemon takes 5 s
            return true;
        };
        d.on_rpc_done = [&](bool ok) {
            rpc_ok = ok;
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
    ASSERT_EQ(caller_f.wait_for(2s), std::future_status::ready) << "the caller was held";
    ASSERT_EQ(relayed_f.wait_for(2s), std::future_status::ready) << "the P2P relay was held";
    const double t_caller = secs_since(t0, caller_f.get());
    const double t_relay = secs_since(t0, relayed_f.get());
    ASSERT_EQ(rpc_f.wait_for(10s), std::future_status::ready) << "submitblock never completed";
    const double t_rpc = secs_since(t0, rpc_f.get());

    EXPECT_LT(t_relay, 1.0) << "the block reached the P2P relay " << t_relay << " s in, behind submitblock";
    EXPECT_LT(t_caller, 1.0) << "the caller was back " << t_caller << " s in (the merged check waits on it)";
    EXPECT_GE(t_rpc, 4.9) << "submitblock did not run its 5 s";
    EXPECT_TRUE(rpc_ok.load());
    EXPECT_EQ(rpc_hex, "010203");

    rpc_pool.join();
    guard.reset();
    io.join();
}

// (2) No P2P sink: submitblock alone.
TEST(DgbStratumWonBlock, NoP2pSinkStillSubmits)
{
    QuietLog quiet;
    boost::asio::thread_pool rpc_pool(1);
    std::promise<bool> done;
    dgb::coin::StratumWonBlock d;
    d.post_p2p = [](const std::vector<unsigned char>&) { return false; };   // --no-p2p-relay
    d.post_rpc = [&](std::function<void()> job) {
        boost::asio::post(rpc_pool, std::move(job));
        return true;
    };
    d.rpc_submit = [](const std::string&) { return false; };   // refused
    d.on_rpc_done = [&](bool ok) { done.set_value(ok); };
    const auto sent = dgb::coin::send_stratum_won_block(d, {0xaa});
    EXPECT_FALSE(sent.p2p);
    EXPECT_TRUE(sent.rpc);
    EXPECT_TRUE(sent.any());
    auto f = done.get_future();
    ASSERT_EQ(f.wait_for(5s), std::future_status::ready);
    EXPECT_FALSE(f.get());
    rpc_pool.join();

    dgb::coin::StratumWonBlock none;
    EXPECT_FALSE(dgb::coin::send_stratum_won_block(none, {0xaa}).any());
}

// (3) The wiring: main_dgb's arm, its pool and teardown; the work source's
// merged check for a won block without a frozen ref.
TEST(DgbStratumWonBlock, MainDgbAndTheWorkSourceRunTheArmThatWay)
{
    const std::string m = read_file(DGB_MAIN_SRC);
    ASSERT_FALSE(m.empty()) << DGB_MAIN_SRC;
    const auto fn = m.find("auto stratum_submit_fn =");
    ASSERT_NE(fn, std::string::npos);
    const std::string body = m.substr(fn, m.find("        };\n", m.find("return sent.any();", fn)) - fn);
    EXPECT_NE(body.find("dgb::coin::send_stratum_won_block(d, block_bytes)"), std::string::npos);
    EXPECT_NE(body.find("coin_p2p->submit_block_p2p_raw(bytes)"), std::string::npos) << "no P2P relay";
    EXPECT_NE(body.find("io::post(ioc,"), std::string::npos) << "the relay is not posted to the io thread";
    EXPECT_NE(body.find("boost::asio::post(won_block_rpc_pool, std::move(job));"), std::string::npos)
        << "submitblock does not run on its own thread";
    EXPECT_EQ(body.find("coin_node.submit_block_hex(block_hex"), std::string::npos)
        << "submitblock is called inline";
    const auto pool = m.find("boost::asio::thread_pool won_block_rpc_pool(1);");
    ASSERT_NE(pool, std::string::npos);
    EXPECT_LT(pool, fn);
    EXPECT_NE(m.find("won_block_rpc_pool.join();", fn), std::string::npos) << "the pool is not joined at teardown";

    const std::string w = read_file(DGB_WORK_SOURCE_SRC);
    ASSERT_FALSE(w.empty()) << DGB_WORK_SOURCE_SRC;
    const auto lam = w.find("auto submit_merged_blocks = [&]() {");
    ASSERT_NE(lam, std::string::npos);
    EXPECT_LT(lam, w.find("auto mint_solved_share = [&](bool won_block) {"));
    const auto won = w.find("case dgb::coin::SubmitClass::WonBlock: {");
    ASSERT_NE(won, std::string::npos);
    const auto submit = w.find("reached_network = submit_block_fn_(block_bytes, height);", won);
    const auto no_ref = w.find("so no share", won);
    ASSERT_NE(submit, std::string::npos);
    ASSERT_NE(no_ref, std::string::npos);
    const auto merged_no_ref = w.find("submit_merged_blocks();", no_ref);
    EXPECT_NE(merged_no_ref, std::string::npos);
    EXPECT_LT(submit, merged_no_ref) << "the block is dispatched before the merged check";
    EXPECT_LT(merged_no_ref, w.find("case dgb::coin::SubmitClass::ShareAccept:", won))
        << "a won block without a frozen ref skips the merged check";
}
