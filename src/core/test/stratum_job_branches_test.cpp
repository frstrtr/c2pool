// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// A job's merkle branches are its snapshot's (rides core_test).
//
// The stratum session reads the work source's branches
// (get_stratum_merkle_branches) before it builds the job's coinbase
// (build_connection_coinbase), whose snapshot carries the branches, the
// transactions and, for some work sources, the header of the template the
// coinbase was built over. Rule: when the snapshot gives the job its header
// (has_header) or its transactions (tx_data non-null), the job's branches are
// the snapshot's list as it is, an empty list included. A snapshot that gives
// neither: its branches when it has some, else the list read first.
// Through a real core::StratumServer on 127.0.0.1: subscribe, authorize, the
// job (mining.notify's branches), mining.submit (the job's stored branches
// and tx_data, as mining_submit gets them).
// The work source's branches (get_stratum_merkle_branches) are read only for
// a job whose snapshot gives neither: once per such job, never otherwise.
// The real MiningInterface gives a non-null tx_data with empty branches for a
// template with no transactions but the coinbase.
// ---------------------------------------------------------------------------

#include <core/coin/node_iface.hpp>
#include <core/coin/work_view.hpp>
#include <core/stratum_server.hpp>
#include <core/stratum_work_source.hpp>
#include <core/uint256.hpp>
#include <core/web_server.hpp>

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

#include <atomic>
#include <chrono>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace {

const std::string kA(64, 'a');
const std::string kA2(64, 'c');
const std::string kB(64, 'b');
constexpr uint32_t kCurtime = 1793210000;

using TxData = std::shared_ptr<const std::vector<std::string>>;

TxData txs(std::vector<std::string> v)
{
    return std::make_shared<const std::vector<std::string>>(std::move(v));
}

// get_stratum_merkle_branches() gives `read`; the job's coinbase snapshot
// gives `snap_branches`, `snap_txs` and, with `snap_header`, the header.
struct BranchSource : core::stratum::IWorkSource {
    core::stratum::StratumConfig cfg;
    std::vector<std::string> read;
    std::vector<std::string> snap_branches;
    TxData snap_txs;
    bool snap_header{false};
    mutable std::atomic<int> reads{0};   // get_stratum_merkle_branches() calls
    mutable std::mutex mu;
    std::vector<core::stratum::JobSnapshot> submits;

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
        return {{"bits", "207fffff"}, {"previousblockhash", std::string(64, '1')}, {"version", 0x20000000},
                {"curtime", kCurtime}, {"height", 100}};
    }
    std::vector<std::string> get_stratum_merkle_branches() const override
    {
        ++reads;
        return read;
    }
    std::pair<std::string, std::string> get_coinbase_parts() const override { return {"01000000", "00000000"}; }
    core::stratum::CoinbaseResult build_connection_coinbase(
        const uint256&, const std::string&, const std::vector<unsigned char>&,
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>&) const override
    {
        core::stratum::CoinbaseResult r;
        r.coinb1 = "01000000";
        r.coinb2 = "00000000";
        r.snapshot.merkle_branches = snap_branches;
        r.snapshot.tx_data = snap_txs;
        r.snapshot.frozen_ref.bits = 0x207fffff;
        r.snapshot.frozen_ref.max_bits = 0x207fffff;
        if (snap_header) {
            r.snapshot.has_header = true;
            r.snapshot.gbt_prevhash = std::string(64, '2');
            r.snapshot.header_version = 0x20000000;
            r.snapshot.block_nbits_hex = "207fffff";
            r.snapshot.curtime = kCurtime;
            r.snapshot.height = 101;
        }
        return r;
    }
    nlohmann::json mining_submit(const std::string&, const std::string&, const std::string&, const std::string&,
                                 const std::string&, const std::string&, const std::string&,
                                 const std::map<uint32_t, std::vector<unsigned char>>&,
                                 const core::stratum::JobSnapshot* job) override
    {
        std::lock_guard<std::mutex> l(mu);
        if (job)
            submits.push_back(*job);
        return nlohmann::json(true);
    }
    uint32_t get_share_bits() const override { return 0x207fffff; }
    uint32_t get_share_max_bits() const override { return 0x207fffff; }
    double compute_share_difficulty(const std::string&, const std::string&, const std::string&, const std::string&,
                                    const std::string&, const std::string&, uint32_t, const std::string&,
                                    const std::string&, const std::vector<std::string>&) const override
    {
        return 1e15;   // every submission is a share
    }
    void record_best_pseudoshare(double, const std::string&, const std::string&, const std::string&,
                                 const std::string&, const std::string&, const std::string&, const std::string&,
                                 uint32_t, const std::string&, const std::string&,
                                 const std::vector<std::string>&) override {}
};

uint16_t free_port_branches()
{
    boost::asio::io_context io;
    boost::asio::ip::tcp::acceptor a(io, {boost::asio::ip::make_address("127.0.0.1"), 0});
    return a.local_endpoint().port();
}

struct Client {
    int fd = -1;
    std::string buf;
    std::string last_job;
    nlohmann::json last_branches;
    int notifies = 0;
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
                if (j.contains("method") && j["method"] == "mining.notify" && j["params"].is_array()) {
                    last_job = j["params"][0].get<std::string>();
                    last_branches = j["params"][4];
                    ++notifies;
                }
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

// What a job carried: mining.notify's branches, and the branches and
// tx_data of the job mining_submit got; how many jobs were sent and how many
// times the work source's branches were read for them.
struct Job {
    bool sent{false};
    int notifies{0};
    int reads{0};
    nlohmann::json wire;
    bool submitted{false};
    std::vector<std::string> stored;
    TxData stored_txs;
};

Job run_job(const std::shared_ptr<BranchSource>& ws)
{
    Job out;
    boost::asio::io_context ioc;
    auto guard = boost::asio::make_work_guard(ioc);
    const uint16_t port = free_port_branches();
    auto srv = std::make_unique<core::StratumServer>(ioc, "127.0.0.1", port, ws);
    if (!srv->start())
        return out;
    std::thread io([&] { ioc.run(); });

    {
        Client c(port);
        if (c.fd >= 0) {
            c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
            c.wait(1);
            c.send({{"id", 2}, {"method", "mining.authorize"},
                    {"params", {"1BoatSLRHtKNngkdXEeobR76b53LETtpyT", "x"}}});
            c.wait(2);
            for (int i = 0; i < 40 && c.last_job.empty(); ++i)
                c.wait(-1, 100);
            if (!c.last_job.empty()) {
                out.sent = true;
                out.wire = c.last_branches;
                out.notifies = c.notifies;
                out.reads = ws->reads.load();
                c.send({{"id", 3}, {"method", "mining.submit"},
                        {"params", {"w", c.last_job, "00000000", "6ae23690", "00000000"}}});
                c.wait(3);
                for (int i = 0; i < 40; ++i) {
                    {
                        std::lock_guard<std::mutex> l(ws->mu);
                        if (!ws->submits.empty())
                            break;
                    }
                    c.wait(-1, 50);
                }
            }
        }
    }

    {
        std::lock_guard<std::mutex> l(ws->mu);
        if (!ws->submits.empty()) {
            out.submitted = true;
            out.stored = ws->submits.back().merkle_branches;
            out.stored_txs = ws->submits.back().tx_data;
        }
    }

    std::promise<void> done;
    boost::asio::post(ioc, [&] { srv->stop(); done.set_value(); });
    done.get_future().wait();
    guard.reset();
    ioc.stop();
    io.join();
    return out;
}

nlohmann::json wire(const std::vector<std::string>& v)
{
    nlohmann::json a = nlohmann::json::array();
    for (const auto& h : v)
        a.push_back(h);
    return a;
}

} // namespace

TEST(StratumJobBranches, EmptySnapshotListWithItsTxSetIsTheJobs)
{
    auto ws = std::make_shared<BranchSource>();
    ws->read = {kA, kA2};
    ws->snap_branches = {};
    ws->snap_txs = txs({});
    const Job j = run_job(ws);
    ASSERT_TRUE(j.sent) << "no job";
    ASSERT_TRUE(j.submitted) << "the submission never reached mining_submit";
    EXPECT_EQ(j.wire, wire({})) << "mining.notify branches";
    EXPECT_TRUE(j.stored.empty()) << "the job's branches";
    ASSERT_NE(j.stored_txs, nullptr);
    EXPECT_TRUE(j.stored_txs->empty());
    EXPECT_EQ(j.reads, 0) << "the work source's branches are not read";
}

TEST(StratumJobBranches, EmptySnapshotListWithItsHeaderIsTheJobs)
{
    auto ws = std::make_shared<BranchSource>();
    ws->read = {kA};
    ws->snap_branches = {};
    ws->snap_txs = nullptr;
    ws->snap_header = true;
    const Job j = run_job(ws);
    ASSERT_TRUE(j.sent) << "no job";
    ASSERT_TRUE(j.submitted) << "the submission never reached mining_submit";
    EXPECT_EQ(j.wire, wire({})) << "mining.notify branches";
    EXPECT_TRUE(j.stored.empty()) << "the job's branches";
    EXPECT_EQ(j.stored_txs, nullptr);
    EXPECT_EQ(j.reads, 0) << "the work source's branches are not read";
}

TEST(StratumJobBranches, SnapshotListOverAnEmptyRead)
{
    auto ws = std::make_shared<BranchSource>();
    ws->read = {};
    ws->snap_branches = {kB};
    ws->snap_txs = txs({"00"});
    const Job j = run_job(ws);
    ASSERT_TRUE(j.sent) << "no job";
    ASSERT_TRUE(j.submitted) << "the submission never reached mining_submit";
    EXPECT_EQ(j.wire, wire({kB}));
    EXPECT_EQ(j.stored, std::vector<std::string>({kB}));    EXPECT_EQ(j.reads, 0) << "the work source's branches are not read";
}

TEST(StratumJobBranches, SnapshotListOverAnotherRead)
{
    auto ws = std::make_shared<BranchSource>();
    ws->read = {kA, kA2};
    ws->snap_branches = {kB};
    ws->snap_txs = txs({"00"});
    const Job j = run_job(ws);
    ASSERT_TRUE(j.sent) << "no job";
    ASSERT_TRUE(j.submitted) << "the submission never reached mining_submit";
    EXPECT_EQ(j.wire, wire({kB})) << "one list, the snapshot's, not appended to the read one";
    EXPECT_EQ(j.stored, std::vector<std::string>({kB}));
    EXPECT_EQ(j.reads, 0) << "the work source's branches are not read";
}

TEST(StratumJobBranches, SameListBothWays)
{
    auto ws = std::make_shared<BranchSource>();
    ws->read = {kA};
    ws->snap_branches = {kA};
    ws->snap_txs = txs({"00"});
    const Job j = run_job(ws);
    ASSERT_TRUE(j.sent) << "no job";
    ASSERT_TRUE(j.submitted) << "the submission never reached mining_submit";
    EXPECT_EQ(j.wire, wire({kA}));
    EXPECT_EQ(j.stored, std::vector<std::string>({kA}));
    EXPECT_EQ(j.reads, 0) << "the work source's branches are not read";
}

TEST(StratumJobBranches, SnapshotWithoutTxSetOrHeaderKeepsTheReadList)
{
    auto ws = std::make_shared<BranchSource>();
    ws->read = {kA};
    ws->snap_branches = {};
    ws->snap_txs = nullptr;
    const Job j = run_job(ws);
    ASSERT_TRUE(j.sent) << "no job";
    ASSERT_TRUE(j.submitted) << "the submission never reached mining_submit";
    EXPECT_EQ(j.wire, wire({kA}));
    EXPECT_EQ(j.stored, std::vector<std::string>({kA}));
    EXPECT_GE(j.notifies, 1);
    EXPECT_EQ(j.reads, j.notifies) << "read once per job";
}

TEST(StratumJobBranches, SnapshotWithoutTxSetOrHeaderGivesItsNonEmptyList)
{
    auto ws = std::make_shared<BranchSource>();
    ws->read = {kA};
    ws->snap_branches = {kB};
    ws->snap_txs = nullptr;
    const Job j = run_job(ws);
    ASSERT_TRUE(j.sent) << "no job";
    ASSERT_TRUE(j.submitted) << "the submission never reached mining_submit";
    EXPECT_EQ(j.wire, wire({kB}));
    EXPECT_EQ(j.stored, std::vector<std::string>({kB}));
    EXPECT_EQ(j.reads, 0) << "the work source's branches are not read";
}

// ── The real MiningInterface: a coinbase-only template ──────────────────────

namespace {

struct CoinbaseOnlyNode : public core::coin::ICoinNode {
    nlohmann::json work_data = {
        {"previousblockhash", std::string(62, '0') + "ab"}, {"version", 0x20000000},
        {"height", 100}, {"bits", "207fffff"}, {"curtime", 1600000000},
        {"coinbasevalue", 5000000000LL}, {"transactions", nlohmann::json::array()},
        {"rules", nlohmann::json::array({"csv", "!segwit", "taproot"})},
    };
    core::coin::WorkView get_work_view() override
    {
        core::coin::WorkView v;
        v.m_data = work_data;
        return v;
    }
    bool submit_block_hex(const std::string&, bool) override { return true; }
    bool is_embedded() const override { return false; }
    bool has_rpc() const override { return true; }
};

} // namespace

TEST(StratumJobBranches, MiningInterfaceCoinbaseOnlyTemplateGivesItsTxSet)
{
    CoinbaseOnlyNode node;
    core::MiningInterface mi{/*testnet=*/true};
    mi.set_coin_node(&node);
    mi.set_pplns_fn([](const uint256&, const uint256&, uint64_t subsidy, const std::vector<unsigned char>& don)
                        -> std::map<std::vector<unsigned char>, double> {
        return {{don, static_cast<double>(subsidy)}};
    });
    mi.set_ref_hash_fn([](const uint256&, const std::vector<unsigned char>&,
                          const std::vector<unsigned char>&, const core::stratum::PayoutKey&,
                          uint64_t, uint32_t, uint32_t,
                          bool, const std::string&, const uint256&,
                          const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>&,
                          const std::vector<uint256>&,
                          const std::optional<uint16_t>&,
                          const std::optional<double>&) {
        core::MiningInterface::RefHashResult r;
        r.ref_hash.SetHex(std::string(64, '5'));
        r.bits = 0x207fffff;
        return r;
    });
    mi.refresh_work();
    const std::vector<unsigned char> payout{0x76, 0xa9, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
                                            11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 0x88, 0xac};
    uint256 prev;
    prev.SetHex("01");
    const auto cbr = mi.build_connection_coinbase(prev, "aabbccdd", payout, {});
    ASSERT_FALSE(cbr.held);
    ASSERT_FALSE(cbr.coinb1.empty()) << "a coinbase";
    ASSERT_NE(cbr.snapshot.tx_data, nullptr) << "the job's transactions: none, given";
    EXPECT_TRUE(cbr.snapshot.tx_data->empty());
    EXPECT_TRUE(cbr.snapshot.merkle_branches.empty());
    EXPECT_TRUE(mi.get_stratum_merkle_branches().empty());
}
