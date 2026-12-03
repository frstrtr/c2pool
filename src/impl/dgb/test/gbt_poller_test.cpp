// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// digibyted's getblocktemplate on a thread of its own (coin::GbtPoller; rides
// dgb_work_source_test):
//   - a fetch publishes digibyted's template, body included;
//   - a host that accepts and never answers is cut off at the request bound,
//     stop() returns promptly while a request hangs, and the poller recovers
//     when the host answers again;
//   - the work source reads only the published value once a poller is
//     bound: no request on the IO thread, a stale value is not served, and
//     an embedded header takes digibyted's body only when its prevhash and
//     height match.
// ---------------------------------------------------------------------------

#include <impl/dgb/coin/gbt_poller.hpp>
#include <impl/dgb/coin/header_chain.hpp>
#include <impl/dgb/coin/mempool.hpp>
#include <impl/dgb/config_coin.hpp>
#include <impl/dgb/stratum/work_source.hpp>

#include <boost/asio.hpp>
#include <boost/beast.hpp>
#include <nlohmann/json.hpp>

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

namespace {

namespace asio = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;

// A getblocktemplate server: answers each request with `reply` while
// `answer` is set; otherwise reads the request and never answers.
struct FakeGbt {
    asio::io_context ioc;
    asio::ip::tcp::acceptor acceptor{ioc, asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0)};
    std::atomic<bool> answer{true};
    std::atomic<bool> done{false};
    std::atomic<int> requests{0};
    std::atomic<int> positional_scrypt{0};   // requests with params[1] == "scrypt"
    nlohmann::json result;
    std::thread th;

    uint16_t port() const { return acceptor.local_endpoint().port(); }
    void start()
    {
        acceptor.non_blocking(true);
        th = std::thread([this] {
            while (!done) {
                asio::ip::tcp::socket sock(ioc);
                beast::error_code ec;
                acceptor.accept(sock, ec);
                if (ec) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(10));
                    continue;
                }
                sock.non_blocking(false);
                beast::flat_buffer buf;
                while (!done) {
                    http::request<http::string_body> req;
                    http::read(sock, buf, req, ec);
                    if (ec)
                        break;
                    ++requests;
                    if (!answer) {
                        // Hang: keep the connection, answer nothing.
                        while (!answer && !done)
                            std::this_thread::sleep_for(std::chrono::milliseconds(10));
                        break;   // the client has given up on this connection
                    }
                    nlohmann::json in = nlohmann::json::parse(req.body(), nullptr, false);
                    if (in.is_object() && in.contains("params") && in["params"].is_array() && in["params"].size() == 2
                        && in["params"][1] == "scrypt" && in["params"][0].is_object()
                        && !in["params"][0].contains("algo"))
                        ++positional_scrypt;
                    nlohmann::json out = {{"result", result}, {"error", nullptr},
                                          {"id", in.is_object() ? in["id"] : nlohmann::json(nullptr)}};
                    http::response<http::string_body> res{http::status::ok, 11};
                    res.keep_alive(true);
                    res.body() = out.dump();
                    res.prepare_payload();
                    http::write(sock, res, ec);
                    if (ec)
                        break;
                }
            }
        });
    }
    ~FakeGbt()
    {
        done = true;
        if (th.joinable())
            th.join();
    }
};

nlohmann::json sample_result(const std::string& prev, uint32_t height)
{
    return {{"previousblockhash", prev},
            {"bits", "1a00ffff"},
            {"height", height},
            {"coinbasevalue", 27000000000ULL},
            {"transactions", nlohmann::json::array({{{"data", "00"}, {"fee", 1000}}})}};
}

dgb::coin::GbtPollerConfig fast_config(uint16_t port)
{
    dgb::coin::GbtPollerConfig c;
    c.port = port;
    c.userpass = "u:p";
    c.poll_interval = std::chrono::milliseconds(50);
    c.connect_timeout = std::chrono::milliseconds(300);
    c.io_timeout = std::chrono::milliseconds(300);
    c.max_backoff = std::chrono::milliseconds(100);
    return c;
}

} // namespace

TEST(DgbGbtPoller, PublishesTheTemplateWithItsBody)
{
    FakeGbt srv;
    srv.result = sample_result(std::string(56, '0') + "0badf00d", 24200000);
    srv.start();
    std::mutex mu;
    std::shared_ptr<const dgb::coin::GbtBody> got;
    dgb::coin::GbtPoller poller(fast_config(srv.port()), [&](std::shared_ptr<const dgb::coin::GbtBody> b) {
        std::lock_guard<std::mutex> lk(mu);
        got = std::move(b);
    });
    const auto one = poller.fetch_once();
    ASSERT_TRUE(one.has_value());
    EXPECT_EQ(one->previousblockhash, std::string(56, '0') + "0badf00d");
    EXPECT_EQ(one->bits, "1a00ffff");
    EXPECT_EQ(one->height, 24200000u);
    EXPECT_EQ(one->coinbasevalue, std::optional<uint64_t>(27000000000ULL));
    EXPECT_EQ(one->transactions.size(), 1u);
    poller.start();
    for (int i = 0; i < 100; ++i) {
        {
            std::lock_guard<std::mutex> lk(mu);
            if (got)
                break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    poller.stop();
    std::lock_guard<std::mutex> lk(mu);
    ASSERT_TRUE(got);
    EXPECT_EQ(got->height, 24200000u);
    EXPECT_GE(srv.positional_scrypt.load(), 1) << "the algo is not params[1] (DigiByte Core reads it there)";
    EXPECT_EQ(srv.positional_scrypt.load(), srv.requests.load());
    // A reply without a 64-hex previousblockhash is no template.
    EXPECT_FALSE(dgb::coin::parse_gbt_result({{"previousblockhash", "00"}, {"bits", "1a00ffff"}}).has_value());
}

TEST(DgbGbtPoller, AHungHostIsCutOffStopsPromptlyAndRecovers)
{
    FakeGbt srv;
    srv.result = sample_result(std::string(56, '0') + "0badf00d", 24200000);
    srv.answer = false;
    srv.start();
    {
        dgb::coin::GbtPoller once(fast_config(srv.port()), {});
        const auto t0 = std::chrono::steady_clock::now();
        EXPECT_FALSE(once.fetch_once().has_value()) << "a hung host answered";
        EXPECT_LT(std::chrono::steady_clock::now() - t0, std::chrono::milliseconds(2000))
            << "the request bound did not cut the hung host off";
        EXPECT_EQ(once.failures(), 1u);
    }
    // The loop backs off while the host hangs, and recovers once it answers.
    std::mutex mu;
    int published = 0;
    dgb::coin::GbtPoller poller(fast_config(srv.port()), [&](std::shared_ptr<const dgb::coin::GbtBody>) {
        std::lock_guard<std::mutex> lk(mu);
        ++published;
    });
    poller.start();
    std::this_thread::sleep_for(std::chrono::milliseconds(800));
    {
        std::lock_guard<std::mutex> lk(mu);
        EXPECT_EQ(published, 0) << "a hung host's template was published";
    }
    EXPECT_GE(poller.failures(), 1u);
    srv.answer = true;
    bool recovered = false;
    for (int i = 0; i < 300 && !recovered; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        std::lock_guard<std::mutex> lk(mu);
        recovered = published > 0;
    }
    EXPECT_TRUE(recovered) << "no recovery once the host answers";
    // stop() while the loop's request hangs: returns promptly.
    srv.answer = false;
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    const auto s0 = std::chrono::steady_clock::now();
    poller.stop();
    EXPECT_LT(std::chrono::steady_clock::now() - s0, std::chrono::milliseconds(1000)) << "stop() waited on the host";
    EXPECT_FALSE(poller.fetch_once().has_value()) << "a stopped poller requested";
}

// start() after stop(), repeatedly, while requests hang and while they are
// answered: each cycle stops promptly and publishes again; the cancel a stop
// posts never touches a stream closed since (run under TSan:
// ~/dgb-tsan-build.sh dgb_work_source_test 'DgbGbtPoller.*').
TEST(DgbGbtPoller, StartAfterStopCyclesCleanly)
{
    FakeGbt srv;
    srv.result = sample_result(std::string(56, '0') + "0badf00d", 24200000);
    srv.start();
    std::mutex mu;
    int published = 0;
    dgb::coin::GbtPoller poller(fast_config(srv.port()), [&](std::shared_ptr<const dgb::coin::GbtBody>) {
        std::lock_guard<std::mutex> lk(mu);
        ++published;
    });
    for (int cycle = 0; cycle < 6; ++cycle) {
        const bool hang = cycle % 2 == 1;
        srv.answer = !hang;
        int before;
        {
            std::lock_guard<std::mutex> lk(mu);
            before = published;
        }
        poller.start();
        bool got = false;
        for (int i = 0; i < 200 && !got && !hang; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            std::lock_guard<std::mutex> lk(mu);
            got = published > before;
        }
        if (hang)
            std::this_thread::sleep_for(std::chrono::milliseconds(150));   // a request hangs
        else
            EXPECT_TRUE(got) << "cycle " << cycle << " published nothing";
        const auto s0 = std::chrono::steady_clock::now();
        poller.stop();
        EXPECT_LT(std::chrono::steady_clock::now() - s0, std::chrono::milliseconds(1000)) << "cycle " << cycle;
    }
    srv.answer = true;
}

// A stop() during a request (its read pending) leaves the operation to
// complete, aborted, on the next run -- the next start()'s: its handler
// owns what it touches (the stream, the request, the buffer), so the next
// start serves again (under ASan: no read of a returned call's stack).
TEST(DgbGbtPoller, AStopDuringARequestLeavesNothingForTheNextStart)
{
    FakeGbt srv;
    srv.result = sample_result(std::string(56, '0') + "0badf00d", 24200000);
    srv.answer = false;   // the first request hangs
    srv.start();
    std::mutex mu;
    int published = 0;
    dgb::coin::GbtPoller poller(fast_config(srv.port()), [&](std::shared_ptr<const dgb::coin::GbtBody>) {
        std::lock_guard<std::mutex> lk(mu);
        ++published;
    });
    for (int round = 0; round < 3; ++round) {
        const int before = srv.requests.load();
        srv.answer = false;
        poller.start();
        for (int i = 0; i < 2000 && srv.requests.load() == before; ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        ASSERT_GT(srv.requests.load(), before) << "no request in flight";
        poller.stop();   // its read is pending
        srv.answer = true;
        int had;
        {
            std::lock_guard<std::mutex> lk(mu);
            had = published;
        }
        poller.start();
        bool got = false;
        for (int i = 0; i < 300 && !got; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            std::lock_guard<std::mutex> lk(mu);
            got = published > had;
        }
        EXPECT_TRUE(got) << "round " << round << ": nothing served after the stopped request";
        poller.stop();
    }
}

TEST(DgbGbtPoller, TheWorkSourceReadsOnlyThePublishedTemplate)
{
    c2pool::dgb::HeaderChain chain;
    dgb::coin::Mempool mempool;
    auto submit = [](const std::vector<unsigned char>&, uint32_t) -> bool { return false; };
    dgb::stratum::DGBWorkSource ws(chain, mempool, false, submit,
                                   [](uint32_t h) -> uint64_t { return dgb::CoinParams::subsidy(h); });
    std::atomic<int> calls{0};
    ws.set_gbt_tip_fn([&calls]() -> std::optional<dgb::stratum::DGBWorkSource::GbtTip> {
        ++calls;   // a request on the IO thread: must not happen once a poller is bound
        return std::nullopt;
    });
    int64_t now = 1'800'000'000;
    ws.set_gbt_clock([&now]() { return now; });
    ws.set_gbt_poller_bound(true);
    EXPECT_FALSE(ws.get_current_work_template().contains("previousblockhash")) << "work without a published template";
    dgb::stratum::DGBWorkSource::GbtTip t{std::string(56, '0') + "0badf00d", "1a00ffff", 24200000};
    t.transactions = nlohmann::json::array();
    t.coinbasevalue = dgb::CoinParams::subsidy(24200000);
    ws.publish_gbt(t);
    const auto served = ws.get_current_work_template();
    ASSERT_TRUE(served.contains("previousblockhash"));
    EXPECT_EQ(served["previousblockhash"].get<std::string>(), std::string(56, '0') + "0badf00d");
    EXPECT_EQ(served["height"].get<uint32_t>(), 24200000u);
    // Stale (older than kGbtBodyFreshSec): not served.
    now += dgb::stratum::DGBWorkSource::kGbtBodyFreshSec + 1;
    EXPECT_FALSE(ws.get_current_work_template().contains("previousblockhash")) << "a stale published template was served";
    EXPECT_EQ(calls.load(), 0) << "the IO thread asked digibyted itself";
}

// A published template that is another block (prevhash, height or bits)
// moves the work at once (the work generation the stratum sessions follow);
// another body (transaction set or coinbasevalue) at most once per
// kGbtTxRefreshSec; the same template not at all.
TEST(DgbGbtPoller, APublishedTemplateMovesTheWork)
{
    using WS = dgb::stratum::DGBWorkSource;
    c2pool::dgb::HeaderChain chain;
    dgb::coin::Mempool mempool;
    auto submit = [](const std::vector<unsigned char>&, uint32_t) -> bool { return false; };
    WS ws(chain, mempool, false, submit, [](uint32_t h) -> uint64_t { return dgb::CoinParams::subsidy(h); });
    int64_t now = 1'800'000'000;
    ws.set_gbt_clock([&now]() { return now; });
    ws.set_gbt_poller_bound(true);
    const std::string tx0 = "01000000012020202020202020202020202020202020202020202020202020202020202020000000000151ffffffff01e8030000000000001976a914404040404040404040404040404040404040404088ac00000000";
    const std::string tx2 = "010000000122222222222222222222222222222222222222222222222222222222222222220200000003515151ffffffff01b80b0000000000001976a914424242424242424242424242424242424242424288ac02000000";
    WS::GbtTip t{std::string(56, '0') + "0badf00d", "1a00ffff", 24200000};
    t.transactions = nlohmann::json::array({{{"data", tx0}, {"fee", 100}}});
    t.coinbasevalue = 1000;
    const auto gen = [&ws]() { return ws.get_work_generation(); };
    uint64_t g = gen();
    ws.publish_gbt(t);
    EXPECT_EQ(gen(), g + 1) << "the first template did not move the work";
    g = gen();
    now += 2;
    ws.publish_gbt(t);
    EXPECT_EQ(gen(), g) << "the same template moved the work";
    // Another transaction set on the same block: not within kGbtTxRefreshSec
    // of that block's body, then once.
    WS::GbtTip more = t;
    more.transactions.push_back({{"data", tx2}, {"fee", 300}});
    ws.publish_gbt(more);
    EXPECT_EQ(gen(), g) << "the transaction set moved the work within the refresh period";
    now += WS::kGbtTxRefreshSec;
    ws.publish_gbt(t);
    EXPECT_EQ(gen(), g + 1) << "a new transaction set did not move the work after the refresh period";
    g = gen();
    // coinbasevalue (the fees) alone on the same block: throttled the same way.
    WS::GbtTip fees = t;
    fees.coinbasevalue = *t.coinbasevalue + 1;
    now += 2;
    ws.publish_gbt(fees);
    EXPECT_EQ(gen(), g) << "a coinbasevalue change moved the work at once";
    WS::GbtTip fees2 = t;
    fees2.coinbasevalue = *t.coinbasevalue + 2;
    now += 1;
    ws.publish_gbt(fees2);
    EXPECT_EQ(gen(), g) << "two moves within the refresh period";
    now += WS::kGbtTxRefreshSec;
    ws.publish_gbt(fees);
    EXPECT_EQ(gen(), g + 1) << "a coinbasevalue change did not move the work after the refresh period";
    g = gen();
    // Another prevhash at the same height (a competing block): at once.
    now += 1;
    WS::GbtTip rival = fees;
    rival.previousblockhash = std::string(56, '0') + "0badbeef";
    ws.publish_gbt(rival);
    EXPECT_EQ(gen(), g + 1) << "a competing block at the same height did not move the work at once";
    g = gen();
    // Another height, and other bits: at once.
    now += 1;
    WS::GbtTip next = rival;
    next.height = 24200001;
    ws.publish_gbt(next);
    EXPECT_EQ(gen(), g + 1) << "a new block did not move the work at once";
    g = gen();
    now += 1;
    WS::GbtTip rebits = next;
    rebits.bits = "1a00fffe";
    ws.publish_gbt(rebits);
    EXPECT_EQ(gen(), g + 1) << "new bits did not move the work at once";
}
