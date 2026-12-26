// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// core/job_push.hpp (rides core_test): new work for every miner when the best
// share or the coin's tip changes. When a push runs and when it does not, a
// server that throws or is gone, the node's other best-share work behind the
// jobs, the coin node's events, and through a real core::StratumServer on
// 127.0.0.1 the job each session gets, with clean_jobs = true.
// ---------------------------------------------------------------------------

#include <core/events.hpp>
#include <core/job_push.hpp>
#include <core/stratum_server.hpp>
#include <core/stratum_work_source.hpp>
#include <core/uint256.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/write.hpp>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <chrono>
#include <cstdint>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using core::JobPush;

uint256 H(uint32_t n)
{
    uint256 h;
    h.begin()[0] = n;                  // 32-bit words
    h.begin()[7] = 0x5a000000;
    return h;
}

struct Counted {
    uint256 tip;                       // null: no tip, or the headers sync
    std::shared_ptr<JobPush> jobs = std::make_shared<JobPush>([this] { return tip; });
    int pushed = 0;
    Counted() { jobs->bind([this] { ++pushed; }); }
};

} // namespace

// ── When a push runs ────────────────────────────────────────────────────────

TEST(JobPush, EveryBestShareChangePushes)
{
    Counted c;
    c.jobs->best_share_changed();
    EXPECT_EQ(c.pushed, 1);
    c.jobs->best_share_changed();
    EXPECT_EQ(c.pushed, 2);
}

TEST(JobPush, ANewTipPushesOnce)
{
    Counted c;
    c.tip = H(1);
    c.jobs->on_headers();
    EXPECT_EQ(c.pushed, 1);
    c.jobs->on_headers();           // headers that move nothing
    c.jobs->on_headers();
    EXPECT_EQ(c.pushed, 1);
    c.tip = H(2);
    c.jobs->on_headers();
    EXPECT_EQ(c.pushed, 2);
    c.tip = H(1);                   // back to the other branch
    c.jobs->on_headers();
    EXPECT_EQ(c.pushed, 3);
}

TEST(JobPush, NoBlockPushesWhileTheHeadersSync)
{
    Counted c;
    c.jobs->on_headers();
    c.jobs->on_body(H(1));
    c.jobs->on_late_connect(H(1));
    EXPECT_EQ(c.pushed, 0);
    c.tip = H(1);                   // the sync ends on this tip
    c.jobs->on_headers();
    EXPECT_EQ(c.pushed, 1);
    c.jobs->on_body(H(1));
    EXPECT_EQ(c.pushed, 2);
    c.tip = uint256();              // they sync again
    c.jobs->on_headers();
    c.tip = H(1);
    c.jobs->on_headers();
    EXPECT_EQ(c.pushed, 2);
}

TEST(JobPush, TheTipsBodyPushesOnceMore)
{
    Counted c;
    c.tip = H(1);
    c.jobs->on_headers();
    ASSERT_EQ(c.pushed, 1);
    c.jobs->on_body(H(1));
    EXPECT_EQ(c.pushed, 2);
    c.jobs->on_body(H(1));          // the same body from another peer
    c.jobs->on_headers();
    EXPECT_EQ(c.pushed, 2);
}

TEST(JobPush, AnotherBlocksBodyPushesNothing)
{
    Counted c;
    c.tip = H(2);
    c.jobs->on_headers();
    ASSERT_EQ(c.pushed, 1);
    c.jobs->on_body(H(1));          // below the tip, or on another branch
    c.jobs->on_late_connect(H(1));
    EXPECT_EQ(c.pushed, 1);
    c.jobs->on_body(H(2));          // the tip's own still does
    EXPECT_EQ(c.pushed, 2);
}

TEST(JobPush, ABodyBeforeItsHeaderPushesWithTheHeader)
{
    Counted c;
    c.tip = H(1);
    c.jobs->on_headers();
    ASSERT_EQ(c.pushed, 1);
    c.jobs->on_body(H(2));
    EXPECT_EQ(c.pushed, 1) << "the tip has not moved";
    c.tip = H(2);
    c.jobs->on_headers();
    EXPECT_EQ(c.pushed, 2);
}

TEST(JobPush, ABodyThatMovedTheTipPushesOnce)
{
    Counted c;
    c.tip = H(1);
    c.jobs->on_body(H(1));
    EXPECT_EQ(c.pushed, 1);
    c.jobs->on_headers();
    EXPECT_EQ(c.pushed, 1) << "the header came with the body";
}

// Two blocks at once: the upper body waits for the lower one and connects
// after it.
TEST(JobPush, TheLateConnectOfTheTipPushesAgain)
{
    Counted c;
    c.tip = H(2);
    c.jobs->on_headers();
    c.jobs->on_body(H(2));          // held for H(1)
    ASSERT_EQ(c.pushed, 2);
    c.jobs->on_body(H(1));
    EXPECT_EQ(c.pushed, 2);
    c.jobs->on_late_connect(H(2));
    EXPECT_EQ(c.pushed, 3);
    c.tip = H(3);
    c.jobs->on_headers();
    ASSERT_EQ(c.pushed, 4);
    c.jobs->on_late_connect(H(2));  // no longer the tip
    EXPECT_EQ(c.pushed, 4);
}

// ── The server's side ───────────────────────────────────────────────────────

TEST(JobPush, WithoutAServerNothingRuns)
{
    uint256 tip = H(1);
    JobPush jobs([&] { return tip; });
    jobs.best_share_changed();
    jobs.on_headers();
    jobs.on_body(H(1));
    jobs.on_late_connect(H(1));
    int pushed = 0;
    jobs.bind([&] { ++pushed; });
    jobs.best_share_changed();
    EXPECT_EQ(pushed, 1);
    jobs.unbind();
    jobs.best_share_changed();
    tip = H(2);
    jobs.on_headers();
    EXPECT_EQ(pushed, 1);
}

TEST(JobPush, AThrowingServerDoesNotEscapeAndTheNextPushRuns)
{
    JobPush jobs([] { return H(1); });
    int calls = 0;
    jobs.bind([&] {
        if (++calls == 1)
            throw std::runtime_error("first");
        if (calls == 2)
            throw 7;
    });
    EXPECT_NO_THROW(jobs.best_share_changed());
    EXPECT_NO_THROW(jobs.on_headers());
    EXPECT_NO_THROW(jobs.on_body(H(1)));
    EXPECT_EQ(calls, 3);
}

TEST(JobPush, TheGuardUnbindsAtTheEndOfItsScope)
{
    Counted c;
    {
        core::JobPushGuard guard{c.jobs};
        c.jobs->best_share_changed();
        EXPECT_EQ(c.pushed, 1);
    }
    c.jobs->best_share_changed();
    EXPECT_EQ(c.pushed, 1);
}

// ── The node's other best-share work ────────────────────────────────────────

// It runs after the lines a session still sends one by one from the IO thread
// (a difficulty, then the job), whatever else the hook's caller does first.
TEST(JobPushHook, TheRestRunsAfterTheSessionsLines)
{
    boost::asio::io_context ioc;
    Counted c;
    std::vector<std::string> order;
    // A session's lines: the first goes out at once, each next one from the
    // handler of the one before.
    std::function<void(int)> line = [&](int n) {
        order.push_back("line " + std::to_string(n));
        if (n < 4)
            boost::asio::post(ioc, [&line, n] { line(n + 1); });
    };
    c.jobs->bind([&] { line(1); });
    const auto hook = core::push_jobs_then(ioc, c.jobs, [&] { order.push_back("rest"); });
    hook();
    EXPECT_EQ(order, (std::vector<std::string>{"line 1"})) << "the miners at once, the rest not inside the hook";
    ioc.run_for(std::chrono::seconds(5));
    EXPECT_EQ(order, (std::vector<std::string>{"line 1", "line 2", "line 3", "line 4", "rest"}));
}

TEST(JobPushHook, SeveralChangesInARowRunTheRestOnceAndTheNextRunsItAgain)
{
    boost::asio::io_context ioc;
    Counted c;
    int rest = 0;
    const auto hook = core::push_jobs_then(ioc, c.jobs, [&] { ++rest; });
    hook();
    hook();
    hook();
    EXPECT_EQ(c.pushed, 3) << "every change reaches the miners";
    ioc.run_for(std::chrono::seconds(5));
    EXPECT_EQ(rest, 1);
    hook();
    ioc.restart();
    ioc.run_for(std::chrono::seconds(5));
    EXPECT_EQ(c.pushed, 4);
    EXPECT_EQ(rest, 2);
}

TEST(JobPushHook, TheRestRunsWithoutAServerAndAfterAThrowingOne)
{
    boost::asio::io_context ioc;
    auto jobs = std::make_shared<JobPush>([] { return uint256(); });
    int rest = 0;
    const auto hook = core::push_jobs_then(ioc, jobs, [&] { ++rest; });
    hook();
    ioc.run_for(std::chrono::seconds(5));
    EXPECT_EQ(rest, 1);
    jobs->bind([] { throw std::runtime_error("no jobs"); });
    EXPECT_NO_THROW(hook());
    ioc.restart();
    ioc.run_for(std::chrono::seconds(5));
    EXPECT_EQ(rest, 2);
}

// The node clears its hook when it stops; what waited then does not run (the
// io_context runs again during the stop).
TEST(JobPushHook, NothingRunsOnceTheNodeDroppedTheHook)
{
    boost::asio::io_context ioc;
    Counted c;
    int rest = 0;
    std::function<void()> hook = core::push_jobs_then(ioc, c.jobs, [&] { ++rest; });
    hook();
    hook = nullptr;
    ioc.run_for(std::chrono::seconds(1));
    EXPECT_EQ(c.pushed, 1);
    EXPECT_EQ(rest, 0);
}

TEST(JobPushHook, WithoutOtherWorkOnlyTheMinersAreServed)
{
    boost::asio::io_context ioc;
    Counted c;
    const auto hook = core::push_jobs_then(ioc, c.jobs, {});
    hook();
    EXPECT_EQ(c.pushed, 1);
    EXPECT_NO_THROW(ioc.run_for(std::chrono::seconds(1)));
}

// ── The coin node's events ──────────────────────────────────────────────────

namespace {

struct Header { uint256 hash; };
struct Block { uint256 hash; };
struct CoinNode {
    Event<std::vector<Header>> new_headers;
    Event<Block> full_block;
    Event<uint256> new_tx;
};
struct Generation {
    int bumps = 0;
    void bump_work_generation() { ++bumps; }
};

} // namespace

// The generation has moved when the push runs, so the job it sends is built
// anew. Every message bumps it; what the node has seen before decides whether
// it pushes.
TEST(JobPushEvents, TheWorkIsBumpedAndANewBlockPushes)
{
    CoinNode node;
    auto work = std::make_shared<Generation>();
    uint256 tip;
    auto jobs = std::make_shared<JobPush>([&] { return tip; });
    std::vector<int> seen;               // the generation at each push
    jobs->bind([&] { seen.push_back(work->bumps); });
    // The header chain's own subscriber comes first: a batch moves the tip.
    node.new_headers.subscribe([&](const std::vector<Header>& h) { if (!h.empty()) tip = h.back().hash; });
    core::push_jobs_on_new_block(node, work, jobs, [](const Block& b) { return b.hash; });

    node.new_headers.happened(std::vector<Header>{});   // no tip yet
    EXPECT_EQ(work->bumps, 1);
    EXPECT_TRUE(seen.empty());

    node.new_headers.happened(std::vector<Header>{{H(1)}, {H(2)}});
    EXPECT_EQ(seen, (std::vector<int>{2})) << "the tip after the batch";
    node.new_headers.happened(std::vector<Header>{{H(2)}});    // the same headers again
    EXPECT_EQ(work->bumps, 3);
    node.full_block.happened(Block{H(1)});                     // an older block's body
    EXPECT_EQ(work->bumps, 4);
    node.new_tx.happened(H(77));
    EXPECT_EQ(seen, (std::vector<int>{2}));

    node.full_block.happened(Block{H(2)});
    EXPECT_EQ(seen, (std::vector<int>{2, 5}));
    node.full_block.happened(Block{H(2)});
    EXPECT_EQ(work->bumps, 6);
    EXPECT_EQ(seen, (std::vector<int>{2, 5}));
}

// ── Through a real server ───────────────────────────────────────────────────

namespace {

// The work source of a lane; its generation never moves, so the sessions' own
// timer sends nothing while a test runs. A job's coinb1 names the share it
// builds on; while `busy`, no coinbase can be built.
struct PushSource : core::stratum::IWorkSource {
    core::stratum::StratumConfig cfg;
    uint256 best;          // both set on the IO thread
    bool    busy = false;

    nlohmann::json get_current_work_template() const override
    {
        return {{"bits", "207fffff"}, {"previousblockhash", std::string(64, '1')}, {"version", 0x20000000},
                {"curtime", 1793210000}, {"height", 100}};
    }
    const core::stratum::StratumConfig& get_stratum_config() const override { return cfg; }
    std::function<uint256()> get_best_share_hash_fn() const override { return [this] { return best; }; }
    std::string get_current_gbt_prevhash() const override { return std::string(64, '1'); }
    uint64_t get_work_generation() const override { return 0; }
    bool has_merged_chain(uint32_t) const override { return false; }
    void register_stratum_worker(const std::string&, const core::stratum::WorkerInfo&) override {}
    void unregister_stratum_worker(const std::string&) override {}
    void update_stratum_worker(const std::string&, double, double, double, uint64_t, uint64_t, uint64_t) override {}
    std::vector<std::string> get_stratum_merkle_branches() const override { return {}; }
    std::pair<std::string, std::string> get_coinbase_parts() const override { return {"01000000", "00000000"}; }
    core::stratum::CoinbaseResult build_connection_coinbase(
        const uint256& prev_share, const std::string&, const std::vector<unsigned char>&,
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>&) const override
    {
        core::stratum::CoinbaseResult r;
        r.held = busy;
        if (busy)
            return r;
        r.coinb1 = "01000000" + prev_share.GetHex();
        r.coinb2 = "00000000";
        return r;
    }
    nlohmann::json mining_submit(const std::string&, const std::string&, const std::string&, const std::string&,
                                 const std::string&, const std::string&, const std::string&,
                                 const std::map<uint32_t, std::vector<unsigned char>>&,
                                 const core::stratum::JobSnapshot*) override
    {
        return nlohmann::json(true);
    }
    uint32_t get_share_bits() const override { return 0x207fffff; }
    uint32_t get_share_max_bits() const override { return 0x207fffff; }
    double compute_share_difficulty(const std::string&, const std::string&, const std::string&, const std::string&,
                                    const std::string&, const std::string&, uint32_t, const std::string&,
                                    const std::string&, const std::vector<std::string>&) const override
    {
        return 0.0;
    }
};

struct Miner {
    boost::asio::io_context io;
    boost::asio::ip::tcp::socket sock{io};
    std::string buf;
    std::vector<bool> jobs;          // the clean_jobs flag of every mining.notify
    std::vector<std::string> work;   // and its coinb1

    explicit Miner(uint16_t port)
    {
        sock.connect({boost::asio::ip::make_address("127.0.0.1"), port});
        sock.non_blocking(true);
    }
    void send(const nlohmann::json& j)
    {
        boost::system::error_code ec;
        const std::string line = j.dump() + "\n";
        boost::asio::write(sock, boost::asio::buffer(line), ec);
    }
    // Reads until `done` holds or `ms` have passed; true if it holds.
    bool read_until(const std::function<bool()>& done, int ms, int* answered = nullptr)
    {
        const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        while (!done()) {
            if (std::chrono::steady_clock::now() > until)
                return false;
            char tmp[8192];
            boost::system::error_code ec;
            const std::size_t n = sock.read_some(boost::asio::buffer(tmp), ec);
            if (ec) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
                continue;
            }
            buf.append(tmp, n);
            for (std::size_t nl; (nl = buf.find('\n')) != std::string::npos;) {
                const auto j = nlohmann::json::parse(buf.substr(0, nl), nullptr, false);
                buf.erase(0, nl + 1);
                if (j.is_discarded())
                    continue;
                if (j.value("method", std::string()) == "mining.notify") {
                    jobs.push_back(j.at("params").at(8).get<bool>());
                    work.push_back(j.at("params").at(2).get<std::string>());
                } else if (answered && j.contains("id") && j["id"].is_number_integer())
                    *answered = j["id"].get<int>();
            }
        }
        return true;
    }
    bool login()
    {
        int id = 0;
        send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
        if (!read_until([&] { return id == 1; }, 10000, &id))
            return false;
        send({{"id", 2}, {"method", "mining.authorize"}, {"params", {"1BoatSLRHtKNngkdXEeobR76b53LETtpyT", "x"}}});
        return read_until([&] { return id == 2 && !jobs.empty(); }, 10000, &id);
    }
};

// A server on a free port with its IO thread, and the push bound to it.
struct Served {
    std::shared_ptr<PushSource> source = std::make_shared<PushSource>();
    boost::asio::io_context ioc;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> guard = boost::asio::make_work_guard(ioc);
    uint16_t port = free_port(ioc);
    core::StratumServer srv{ioc, "127.0.0.1", port, source};
    uint256 tip;   // read and set on the IO thread
    std::shared_ptr<JobPush> jobs = std::make_shared<JobPush>([this] { return tip; });
    bool started = srv.start();
    std::thread io;

    Served()
    {
        jobs->bind([this] { srv.notify_all(/*force_clean=*/true); });
        io = std::thread([this] { ioc.run(); });
    }
    ~Served()
    {
        on_io([this] { jobs->unbind(); srv.stop(); });
        guard.reset();
        ioc.stop();
        io.join();
    }
    void on_io(const std::function<void()>& fn)
    {
        std::promise<void> done;
        boost::asio::post(ioc, [&] { fn(); done.set_value(); });
        done.get_future().wait();
    }
    static uint16_t free_port(boost::asio::io_context& ioc)
    {
        boost::asio::ip::tcp::acceptor a(ioc, {boost::asio::ip::make_address("127.0.0.1"), 0});
        return a.local_endpoint().port();
    }
};

} // namespace

TEST(JobPushServer, EverySessionGetsACleanJobAtOnce)
{
    Served s;
    ASSERT_TRUE(s.started);

    {
        Miner a(s.port), b(s.port);
        EXPECT_TRUE(a.login());
        EXPECT_TRUE(b.login());
        for (Miner* m : {&a, &b})
            m->read_until([] { return false; }, 200);   // what the login itself sends
        const std::size_t before_a = a.jobs.size(), before_b = b.jobs.size();

        // Each of the four moments: one job for every session, clean.
        std::size_t n = 0;
        const std::vector<std::function<void()>> moments = {
            [&] { s.jobs->best_share_changed(); },
            [&] { s.tip = H(1); s.jobs->on_headers(); },
            [&] { s.jobs->on_body(H(1)); },
            [&] { s.jobs->on_late_connect(H(1)); },
        };
        for (const auto& moment : moments) {
            s.on_io(moment);
            ++n;
            EXPECT_TRUE(a.read_until([&] { return a.jobs.size() >= before_a + n; }, 3000)) << "moment " << n;
            EXPECT_TRUE(b.read_until([&] { return b.jobs.size() >= before_b + n; }, 3000)) << "moment " << n;
        }
        for (Miner* m : {&a, &b})
            m->read_until([] { return false; }, 200);
        EXPECT_EQ(a.jobs.size(), before_a + n) << "one job a push";
        EXPECT_EQ(b.jobs.size(), before_b + n);
        for (std::size_t i = before_a; i < a.jobs.size(); ++i)
            EXPECT_TRUE(a.jobs[i]) << "clean_jobs of job " << i;
        for (std::size_t i = before_b; i < b.jobs.size(); ++i)
            EXPECT_TRUE(b.jobs[i]) << "clean_jobs of job " << i;
    }
}

// A push that meets a busy share chain is late, not lost: the session asks
// again and sends the job, clean, on the best share of that moment.
TEST(JobPushServer, APushOnABusyShareChainGoesOutWhenItIsFree)
{
    Served s;
    ASSERT_TRUE(s.started);
    const auto on = [](const uint256& share) { return "01000000" + share.GetHex(); };
    s.on_io([&] { s.source->best = H(6); });
    {
        Miner m(s.port);
        ASSERT_TRUE(m.login());
        m.read_until([] { return false; }, 200);   // what the login itself sends
        const std::size_t before = m.jobs.size();
        EXPECT_EQ(m.work.back(), on(H(6)));

        s.on_io([&] { s.source->busy = true; s.source->best = H(7); s.jobs->best_share_changed(); });
        m.read_until([] { return false; }, 800);   // the push and at least one more try
        EXPECT_EQ(m.jobs.size(), before) << "no job while the share chain is busy";

        s.on_io([&] { s.source->busy = false; });   // no push here
        EXPECT_TRUE(m.read_until([&] { return m.jobs.size() > before; }, 3000));
        m.read_until([] { return false; }, 700);
        ASSERT_EQ(m.jobs.size(), before + 1) << "one job for the push";
        EXPECT_TRUE(m.jobs.back()) << "the miner drops its old work";
        EXPECT_EQ(m.work.back(), on(H(7))) << "it builds on the new best share";
    }
}
