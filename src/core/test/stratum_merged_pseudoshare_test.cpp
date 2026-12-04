// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// A stratum submission at or above an aux (merged) target reaches the merged
// check even when it is not a pool share (rides core_test).
//
// The session handed a submission to mining_submit, which runs the merged
// check, only when it was a pool share or met the parent block target. With
// the share bits not known yet (pool_share_bits() == 0, the node's start) no
// submission is a pool share, so a hash meeting the DOGE target was dropped.
// Now an accepted submission at or above the work source's
// merged_check_difficulty() that does not go to mining_submit goes to
// check_merged_submission (the merged check only, no share).
// Through a real core::StratumServer on 127.0.0.1: subscribe, authorize, the
// job, mining.submit, against a work source that reports the calls.
// ---------------------------------------------------------------------------

#include <core/stratum_server.hpp>
#include <core/stratum_work_source.hpp>
#include <core/uint256.hpp>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <chrono>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace {

// Parent block bits of the job: difficulty about 2.68e8, above every
// submission below unless a case sets regtest bits.
constexpr const char* kHardBlockBits = "190fffff";
constexpr const char* kLogin = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";

struct MergedCall {
    std::string username, extranonce1, extranonce2, ntime, nonce, coinb1;
    uint32_t share_bits{0};
    bool has_job{false};
};

struct MergedGateSource : core::stratum::IWorkSource {
    // The case's knobs.
    uint32_t live_share_bits{0};     // get_share_bits()
    uint32_t frozen_share_bits{0};   // the job's frozen share bits
    double hash_difficulty{0.0};     // every submission's difficulty
    double merged_gate{0.0};         // merged_check_difficulty()
    std::string block_bits{kHardBlockBits};

    core::stratum::StratumConfig cfg;
    mutable std::mutex mu;
    int mining_submits{0};
    std::vector<MergedCall> merged_calls;

    const core::stratum::StratumConfig& get_stratum_config() const override { return cfg; }
    std::function<uint256()> get_best_share_hash_fn() const override
    {
        return [] { return uint256(std::vector<unsigned char>(32, 0x5b)); };
    }
    std::string get_current_gbt_prevhash() const override { return std::string(64, '1'); }
    uint64_t get_work_generation() const override { return 1; }
    bool has_merged_chain(uint32_t) const override { return false; }
    void register_stratum_worker(const std::string&, const core::stratum::WorkerInfo&) override {}
    void unregister_stratum_worker(const std::string&) override {}
    void update_stratum_worker(const std::string&, double, double, double, uint64_t, uint64_t, uint64_t) override {}
    nlohmann::json get_current_work_template() const override
    {
        return {{"bits", block_bits}, {"previousblockhash", std::string(64, '1')}, {"version", 0x20000000},
                {"curtime", 1793210000}, {"height", 100}};
    }
    std::vector<std::string> get_stratum_merkle_branches() const override { return {}; }
    std::pair<std::string, std::string> get_coinbase_parts() const override { return {"01000000", "00000000"}; }
    core::stratum::CoinbaseResult build_connection_coinbase(
        const uint256&, const std::string&, const std::vector<unsigned char>&,
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>&) const override
    {
        core::stratum::CoinbaseResult r;
        r.coinb1 = "01000000";
        r.coinb2 = "00000000";
        r.snapshot.frozen_ref.bits = frozen_share_bits;
        r.snapshot.frozen_ref.max_bits = frozen_share_bits;
        return r;
    }
    nlohmann::json mining_submit(const std::string&, const std::string&, const std::string&, const std::string&,
                                 const std::string&, const std::string&, const std::string&,
                                 const std::map<uint32_t, std::vector<unsigned char>>&,
                                 const core::stratum::JobSnapshot*) override
    {
        std::lock_guard<std::mutex> l(mu);
        ++mining_submits;
        return nlohmann::json(true);
    }
    uint32_t get_share_bits() const override { return live_share_bits; }
    uint32_t get_share_max_bits() const override { return live_share_bits; }
    double compute_share_difficulty(const std::string&, const std::string&, const std::string&, const std::string&,
                                    const std::string&, const std::string&, uint32_t, const std::string&,
                                    const std::string&, const std::vector<std::string>&) const override
    {
        return hash_difficulty;
    }
    double merged_check_difficulty() const override { return merged_gate; }
    void check_merged_submission(const std::string& username, const std::string& extranonce1,
                                 const std::string& extranonce2, const std::string& ntime,
                                 const std::string& nonce, const core::stratum::JobSnapshot* job) override
    {
        std::lock_guard<std::mutex> l(mu);
        MergedCall c{username, extranonce1, extranonce2, ntime, nonce, "", 0, job != nullptr};
        if (job) {
            c.coinb1 = job->coinb1;
            c.share_bits = job->share_bits;
        }
        merged_calls.push_back(std::move(c));
    }
};

uint16_t free_port()
{
    boost::asio::io_context io;
    boost::asio::ip::tcp::acceptor a(io, {boost::asio::ip::make_address("127.0.0.1"), 0});
    return a.local_endpoint().port();
}

struct Client {
    int fd = -1;
    std::string buf;
    std::string last_job;
    std::string extranonce1;
    explicit Client(uint16_t port)
    {
        fd = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(port);
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) {
            ::close(fd);
            fd = -1;
        }
        struct timeval tv{0, 50000};
        if (fd >= 0)
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    }
    ~Client()
    {
        if (fd >= 0)
            ::close(fd);
    }
    void send(const nlohmann::json& j)
    {
        const std::string line = j.dump() + "\n";
        (void)::send(fd, line.data(), line.size(), MSG_NOSIGNAL);
    }
    std::optional<nlohmann::json> wait(int id, int ms = 3000)
    {
        const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        while (std::chrono::steady_clock::now() < until) {
            size_t nl;
            while ((nl = buf.find('\n')) != std::string::npos) {
                const std::string line = buf.substr(0, nl);
                buf.erase(0, nl + 1);
                nlohmann::json j;
                try { j = nlohmann::json::parse(line); } catch (...) { continue; }
                if (j.contains("method") && j["method"] == "mining.notify" && j["params"].is_array())
                    last_job = j["params"][0].get<std::string>();
                if (id >= 0 && j.contains("id") && j["id"].is_number() && j["id"].get<int>() == id)
                    return j;
            }
            char tmp[16384];
            const ssize_t n = ::recv(fd, tmp, sizeof tmp, 0);
            if (n > 0)
                buf.append(tmp, static_cast<size_t>(n));
            if (n == 0)
                break;
        }
        return std::nullopt;
    }
};

// One accepted mining.submit through a real server. The session calls the
// work source before it answers, so the counts are final once the answer is in.
struct Outcome {
    bool accepted{false};
    int mining_submits{0};
    std::vector<MergedCall> merged_calls;
    std::string extranonce1;
};

Outcome submit_once(const std::shared_ptr<MergedGateSource>& ws)
{
    Outcome out;
    boost::asio::io_context ioc;
    auto guard = boost::asio::make_work_guard(ioc);
    const uint16_t port = free_port();
    auto srv = std::make_unique<core::StratumServer>(ioc, "127.0.0.1", port, ws);
    EXPECT_TRUE(srv->start());
    std::thread io([&] { ioc.run(); });
    {
        Client c(port);
        EXPECT_GE(c.fd, 0);
        c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
        if (auto sub = c.wait(1); sub && (*sub)["result"].is_array() && (*sub)["result"].size() >= 2
                                  && (*sub)["result"][1].is_string())
            out.extranonce1 = (*sub)["result"][1].get<std::string>();
        c.send({{"id", 2}, {"method", "mining.authorize"}, {"params", {kLogin, "x"}}});
        EXPECT_TRUE(c.wait(2).has_value());
        for (int i = 0; i < 40 && c.last_job.empty(); ++i)
            c.wait(-1, 100);
        EXPECT_FALSE(c.last_job.empty()) << "no job";
        c.send({{"id", 3}, {"method", "mining.submit"},
                {"params", {kLogin, c.last_job, "00000000", "6ae2a090", "0000abcd"}}});
        const auto r = c.wait(3);
        out.accepted = r && (*r)["result"] == true;
    }
    {
        std::lock_guard<std::mutex> l(ws->mu);
        out.mining_submits = ws->mining_submits;
        out.merged_calls = ws->merged_calls;
    }
    std::promise<void> done;
    boost::asio::post(ioc, [&] { srv->stop(); done.set_value(); });
    done.get_future().wait();
    guard.reset();
    ioc.stop();
    io.join();
    return out;
}

std::shared_ptr<MergedGateSource> source(uint32_t share_bits, double hash_difficulty, double merged_gate)
{
    auto ws = std::make_shared<MergedGateSource>();
    ws->live_share_bits = share_bits;
    ws->frozen_share_bits = share_bits;
    ws->hash_difficulty = hash_difficulty;
    ws->merged_gate = merged_gate;
    return ws;
}

} // namespace

// The fix: share bits not known (0), so no submission is a pool share; a hash
// at or above the aux target goes to the merged check, with the submission's
// fields and its job, and makes no share.
TEST(StratumMergedPseudoshare, ShareBitsUnknownAHashAtAnAuxTargetReachesTheMergedCheck)
{
    const auto out = submit_once(source(/*share_bits=*/0, /*hash=*/5e7, /*gate=*/4e7));
    EXPECT_TRUE(out.accepted);
    EXPECT_EQ(out.mining_submits, 0) << "not a pool share, not a block";
    ASSERT_EQ(out.merged_calls.size(), 1u) << "the aux-target hash never reached the merged check";
    const auto& c = out.merged_calls[0];
    EXPECT_EQ(c.username, kLogin);
    EXPECT_EQ(c.extranonce1, out.extranonce1);
    EXPECT_EQ(c.extranonce2, "00000000");
    EXPECT_EQ(c.ntime, "6ae2a090");
    EXPECT_EQ(c.nonce, "0000abcd");
    EXPECT_TRUE(c.has_job);
    EXPECT_EQ(c.coinb1, "01000000") << "the job's coinbase";
    EXPECT_EQ(c.share_bits, 0u);
}

// Exactly at the gate counts (>=).
TEST(StratumMergedPseudoshare, AHashExactlyAtTheGateIsChecked)
{
    const auto out = submit_once(source(0, 4e7, 4e7));
    EXPECT_EQ(out.mining_submits, 0);
    EXPECT_EQ(out.merged_calls.size(), 1u);
}

// Below the gate, or no merged chain (gate 0): no merged check.
TEST(StratumMergedPseudoshare, BelowTheGateOrNoMergedChainNoCheck)
{
    {
        const auto out = submit_once(source(0, 3e7, 4e7));
        EXPECT_TRUE(out.accepted);
        EXPECT_EQ(out.mining_submits, 0);
        EXPECT_TRUE(out.merged_calls.empty()) << "below the aux target";
    }
    {
        const auto out = submit_once(source(0, 5e7, 0.0));
        EXPECT_TRUE(out.accepted);
        EXPECT_EQ(out.mining_submits, 0);
        EXPECT_TRUE(out.merged_calls.empty()) << "no merged chain";
    }
}

// The pool target harder than the aux target (a test network): a hash between
// the two is not a pool share and still reaches the merged check.
TEST(StratumMergedPseudoshare, PoolTargetHarderThanTheAuxTargetStillChecked)
{
    // 0x191fffff: pool difficulty about 1.34e8.
    const auto out = submit_once(source(0x191fffffu, 5e7, 4e7));
    EXPECT_EQ(out.mining_submits, 0);
    EXPECT_EQ(out.merged_calls.size(), 1u);
}

// A pool share, or a block with the share bits unknown, goes to mining_submit,
// which runs the merged check itself: no second check.
TEST(StratumMergedPseudoshare, PoolShareAndBlockGoToMiningSubmitOnly)
{
    {
        const auto out = submit_once(source(0x207fffffu, 5e7, 4e7));
        EXPECT_EQ(out.mining_submits, 1) << "a pool share";
        EXPECT_TRUE(out.merged_calls.empty());
    }
    {
        auto ws = source(0, 5e7, 4e7);
        ws->block_bits = "207fffff";
        const auto out = submit_once(ws);
        EXPECT_EQ(out.mining_submits, 1) << "a block";
        EXPECT_TRUE(out.merged_calls.empty());
    }
}
