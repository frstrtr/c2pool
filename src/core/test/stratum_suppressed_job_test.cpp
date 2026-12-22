// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Sessions whose jobs are suppressed (rides core_test).
//
// A work source with StratumConfig::require_job_snapshot whose coinbase
// snapshot has no header gets no job: the session skips it and retries in
// 1 s.
//  - The WARN line saying so is written at most once per
//    SUPPRESSED_LOG_INTERVAL (60 s) per session; the next line tells how many
//    skips there were since the last one. When a job is sent or the session
//    ends with skips counted, a summary line tells them, at most one per
//    SUPPRESSED_LOG_INTERVAL.
//  - The authorize deadline (StratumConfig::handshake_timeout_sec) is
//    disarmed by a successful authorize only. A session whose authorize is
//    refused is closed at the deadline counted from the accept, however many
//    refused authorizes it sends; a session that re-authorizes with a refused
//    login is under a deadline again, counted from that refusal; at a
//    connection cap it is not reclaimed before that deadline either. Closed,
//    its suppressed-job retries end.
// Through a real core::StratumServer on 127.0.0.1.
// ---------------------------------------------------------------------------

#include <core/stratum_server.hpp>
#include <core/stratum_work_source.hpp>
#include <core/uint256.hpp>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/log/core.hpp>
#include <boost/log/expressions.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/make_shared.hpp>
#include <boost/shared_ptr.hpp>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <future>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

const std::string kAcceptedLogin = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";
const std::string kRefusedLogin = "refusedlogin";

// A snapshot without a header for a work source that requires one (with
// one while give_header is set); the login kRefusedLogin is refused.
struct HeaderlessSource : core::stratum::IWorkSource {
    core::stratum::StratumConfig cfg;
    mutable std::atomic<int> builds{0};
    std::atomic<bool> give_header{false};

    HeaderlessSource() { cfg.require_job_snapshot = true; }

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
    std::string authorize_refusal(const std::string& username) const override
    {
        return username == kRefusedLogin ? "not a login this node serves" : std::string{};
    }
    nlohmann::json get_current_work_template() const override
    {
        return {{"bits", "207fffff"}, {"previousblockhash", std::string(64, '1')}, {"version", 0x20000000},
                {"curtime", 1793210000}, {"height", 100}};
    }
    std::vector<std::string> get_stratum_merkle_branches() const override { return {}; }
    std::pair<std::string, std::string> get_coinbase_parts() const override { return {"01000000", "00000000"}; }
    core::stratum::CoinbaseResult build_connection_coinbase(
        const uint256&, const std::string&, const std::vector<unsigned char>&,
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>&) const override
    {
        ++builds;
        core::stratum::CoinbaseResult r;
        r.coinb1 = "01000000";
        r.coinb2 = "00000000";
        r.snapshot.frozen_ref.bits = 0x207fffff;
        if (give_header) {
            r.snapshot.has_header = true;
            r.snapshot.gbt_prevhash = std::string(64, '2');
            r.snapshot.header_version = 0x20000000;
            r.snapshot.block_nbits_hex = "207fffff";
            r.snapshot.curtime = 1793210000;
            r.snapshot.height = 101;
        }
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
        return 1.0;
    }
    void record_best_pseudoshare(double, const std::string&, const std::string&, const std::string&,
                                 const std::string&, const std::string&, const std::string&, const std::string&,
                                 uint32_t, const std::string&, const std::string&,
                                 const std::vector<std::string>&) override {}
};

uint16_t free_port_suppressed()
{
    boost::asio::io_context io;
    boost::asio::ip::tcp::acceptor a(io, {boost::asio::ip::make_address("127.0.0.1"), 0});
    return a.local_endpoint().port();
}

// Every log record written while it lives, as text.
class SuppressedLogCapture {
public:
    SuppressedLogCapture()
    {
        auto backend = boost::make_shared<boost::log::sinks::text_ostream_backend>();
        backend->add_stream(os_);
        backend->auto_flush(true);
        sink_ = boost::make_shared<Sink>(backend);
        sink_->set_formatter(boost::log::expressions::stream << boost::log::expressions::smessage);
        boost::log::core::get()->add_sink(sink_);
    }
    ~SuppressedLogCapture() { boost::log::core::get()->remove_sink(sink_); }
    size_t count(const std::string& needle)
    {
        sink_->flush();
        std::string t;
        {
            auto backend = sink_->locked_backend();
            t = os_->str();
        }
        size_t n = 0;
        for (auto p = t.find(needle); p != std::string::npos; p = t.find(needle, p + 1)) ++n;
        return n;
    }

private:
    using Sink = boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>;
    boost::shared_ptr<std::ostringstream> os_ = boost::make_shared<std::ostringstream>();
    boost::shared_ptr<Sink> sink_;
};

struct LineClient {
    int fd = -1;
    std::string buf;
    int notifies = 0;
    bool closed = false;
    explicit LineClient(uint16_t port)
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
    ~LineClient()
    {
        if (fd >= 0)
            ::close(fd);
    }
    void send(const nlohmann::json& j)
    {
        const std::string line = j.dump() + "\n";
        (void)::send(fd, line.data(), line.size(), MSG_NOSIGNAL);
    }
    // The response to request `id` (id < 0: none, read for `ms`). Notes the
    // notifies read, and the close of the connection by the server.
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
                if (j.contains("method") && j["method"] == "mining.notify")
                    ++notifies;
                if (id >= 0 && j.contains("id") && j["id"].is_number() && j["id"].get<int>() == id)
                    return j;
            }
            if (closed)
                break;
            char tmp[16384];
            const ssize_t n = ::recv(fd, tmp, sizeof tmp, 0);
            if (n > 0)
                buf.append(tmp, static_cast<size_t>(n));
            else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
                closed = true;
        }
        return std::nullopt;
    }
    // Whether the server closed the connection within `ms`.
    bool wait_closed(int ms)
    {
        const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        while (!closed && std::chrono::steady_clock::now() < until)
            wait(-1, 50);
        return closed;
    }
};

struct Rig {
    std::shared_ptr<HeaderlessSource> ws = std::make_shared<HeaderlessSource>();
    boost::asio::io_context ioc;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> guard{ioc.get_executor()};
    uint16_t port = free_port_suppressed();
    std::unique_ptr<core::StratumServer> srv;
    std::thread io;

    bool start()
    {
        srv = std::make_unique<core::StratumServer>(ioc, "127.0.0.1", port, ws);
        if (!srv->start())
            return false;
        io = std::thread([this] { ioc.run(); });
        return true;
    }
    ~Rig()
    {
        if (io.joinable()) {
            std::promise<void> done;
            boost::asio::post(ioc, [&] { srv->stop(); done.set_value(); });
            done.get_future().wait();
            guard.reset();
            ioc.stop();
            io.join();
        }
    }
};

const std::string kSuppressedLine = "] job suppressed (";
const std::string kSummary = " more job(s) suppressed since the last line; ";
const std::string kSummaryJobSent = " more job(s) suppressed since the last line; a job is sent";
const std::string kSummaryEnded = " more job(s) suppressed since the last line; the session ended";

nlohmann::json authorize(int id, const std::string& login)
{
    return {{"id", id}, {"method", "mining.authorize"}, {"params", {login, "x"}}};
}

double seconds_since(std::chrono::steady_clock::time_point t)
{
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - t).count();
}

} // namespace

TEST(StratumJobSuppressedLog, OneLineForManySuppressionsWithinAMinute)
{
    SuppressedLogCapture logs;
    Rig rig;
    ASSERT_TRUE(rig.start());

    int notifies = 0;
    {
        LineClient c(rig.port);
        ASSERT_GE(c.fd, 0);
        c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
        ASSERT_TRUE(c.wait(1).has_value());
        for (int id = 2; id <= 5; ++id) {
            c.send(authorize(id, kAcceptedLogin));
            ASSERT_TRUE(c.wait(id).has_value());
        }
        c.wait(-1, 200);
        notifies = c.notifies;
    }

    EXPECT_EQ(notifies, 0) << "a job without the header it requires is not sent";
    EXPECT_GE(rig.ws->builds.load(), 5) << "subscribe and each authorize built a job";
    EXPECT_EQ(logs.count(kSuppressedLine), 1u) << "one line a minute per session";
}

TEST(StratumJobSuppressedLog, SummaryWhenAJobIsSent)
{
    SuppressedLogCapture logs;
    Rig rig;
    ASSERT_TRUE(rig.start());

    LineClient c(rig.port);
    ASSERT_GE(c.fd, 0);
    c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
    ASSERT_TRUE(c.wait(1).has_value());
    for (int id = 2; id <= 4; ++id) {
        c.send(authorize(id, kAcceptedLogin));
        ASSERT_TRUE(c.wait(id).has_value());
    }
    EXPECT_EQ(c.notifies, 0);
    EXPECT_EQ(logs.count(kSummary), 0u) << "no summary while jobs are suppressed";
    rig.ws->give_header = true;
    c.send(authorize(5, kAcceptedLogin));
    ASSERT_TRUE(c.wait(5).has_value());
    c.wait(-1, 200);
    EXPECT_GE(c.notifies, 1) << "a job with its header is sent";
    EXPECT_EQ(logs.count(kSuppressedLine), 1u);
    EXPECT_EQ(logs.count(kSummaryJobSent), 1u) << "the suppressions counted are told when a job is sent";
}

TEST(StratumJobSuppressedLog, SummaryWhenTheSessionEnds)
{
    SuppressedLogCapture logs;
    Rig rig;
    ASSERT_TRUE(rig.start());

    {
        LineClient c(rig.port);
        ASSERT_GE(c.fd, 0);
        c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
        ASSERT_TRUE(c.wait(1).has_value());
        for (int id = 2; id <= 4; ++id) {
            c.send(authorize(id, kAcceptedLogin));
            ASSERT_TRUE(c.wait(id).has_value());
        }
        EXPECT_EQ(logs.count(kSummary), 0u);
    }   // the client closes
    for (int i = 0; i < 40 && logs.count(kSummaryEnded) == 0; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    EXPECT_EQ(logs.count(kSuppressedLine), 1u);
    EXPECT_EQ(logs.count(kSummaryEnded), 1u) << "the suppressions counted are told when the session ends";
}

TEST(StratumJobSuppressedLog, AtMostOneSummaryAMinute)
{
    SuppressedLogCapture logs;
    Rig rig;
    ASSERT_TRUE(rig.start());

    {
        LineClient c(rig.port);
        ASSERT_GE(c.fd, 0);
        c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
        ASSERT_TRUE(c.wait(1).has_value());
        int id = 2;
        // Two episodes: suppressed jobs, then a job sent; twice.
        for (int episode = 0; episode < 2; ++episode) {
            rig.ws->give_header = false;
            for (int k = 0; k < 2; ++k, ++id) {
                c.send(authorize(id, kAcceptedLogin));
                ASSERT_TRUE(c.wait(id).has_value());
            }
            rig.ws->give_header = true;
            c.send(authorize(id, kAcceptedLogin));
            ASSERT_TRUE(c.wait(id).has_value());
            ++id;
        }
        c.wait(-1, 200);
        EXPECT_GE(c.notifies, 2);
    }   // the client closes
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    EXPECT_EQ(logs.count(kSuppressedLine), 1u);
    EXPECT_EQ(logs.count(kSummary), 1u) << "one summary a minute per session";
}

TEST(StratumRefusedAuthorizeDeadline, RefusedAuthorizeIsClosedAtTheDeadline)
{
    Rig rig;
    rig.ws->cfg.handshake_timeout_sec = 1;
    ASSERT_TRUE(rig.start());

    LineClient c(rig.port);
    ASSERT_GE(c.fd, 0);
    const auto t0 = std::chrono::steady_clock::now();
    c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
    ASSERT_TRUE(c.wait(1).has_value());
    c.send(authorize(2, kRefusedLogin));
    const auto r = c.wait(2);
    ASSERT_TRUE(r.has_value());
    EXPECT_EQ((*r)["result"], false) << "the login is refused";

    EXPECT_TRUE(c.wait_closed(4000)) << "a refused session is closed at the authorize deadline";
    EXPECT_GE(seconds_since(t0), 0.9) << "at the deadline, not at the refusal";
    // Its suppressed-job retries (1 s apart) ended with it.
    const int builds_at_close = rig.ws->builds.load();
    std::this_thread::sleep_for(std::chrono::milliseconds(1500));
    EXPECT_EQ(rig.ws->builds.load(), builds_at_close) << "no job built for a closed session";
}

TEST(StratumRefusedAuthorizeDeadline, RepeatedRefusalsKeepTheDeadlineFromTheAccept)
{
    Rig rig;
    rig.ws->cfg.handshake_timeout_sec = 2;
    ASSERT_TRUE(rig.start());

    LineClient c(rig.port);
    ASSERT_GE(c.fd, 0);
    c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
    ASSERT_TRUE(c.wait(1).has_value());
    // A refused authorize every 0.5 s for 3.5 s: the deadline (2 s after the
    // accept) comes first.
    int id = 2;
    const auto t0 = std::chrono::steady_clock::now();
    while (!c.closed && seconds_since(t0) < 3.5) {
        const auto sent = std::chrono::steady_clock::now();
        c.send(authorize(id, kRefusedLogin));
        c.wait(id, 500);
        const int left = 500 - static_cast<int>(seconds_since(sent) * 1000.0);
        if (left > 0)
            c.wait(-1, left);
        ++id;
    }
    EXPECT_LE(id, 12) << "one refused authorize every 0.5 s";
    EXPECT_TRUE(c.closed) << "refused authorizes do not move the deadline";
}

TEST(StratumRefusedAuthorizeDeadline, RefusedReauthorizeIsClosedAtTheDeadline)
{
    Rig rig;
    rig.ws->cfg.handshake_timeout_sec = 1;
    ASSERT_TRUE(rig.start());

    LineClient c(rig.port);
    ASSERT_GE(c.fd, 0);
    c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
    ASSERT_TRUE(c.wait(1).has_value());
    c.send(authorize(2, kAcceptedLogin));
    const auto ok = c.wait(2);
    ASSERT_TRUE(ok.has_value());
    EXPECT_EQ((*ok)["result"], true);
    // Authorized: kept past the deadline.
    EXPECT_FALSE(c.wait_closed(1600)) << "a successful authorize disarms the deadline";

    c.send(authorize(3, kRefusedLogin));
    const auto t1 = std::chrono::steady_clock::now();
    const auto refused = c.wait(3);
    ASSERT_TRUE(refused.has_value());
    EXPECT_EQ((*refused)["result"], false);
    EXPECT_TRUE(c.wait_closed(4000)) << "a refused re-authorize is under the deadline again";
    EXPECT_GE(seconds_since(t1), 0.9) << "counted from the refusal";
}

TEST(StratumRefusedAuthorizeDeadline, AtTheCapARefusedReauthorizeKeepsItsDeadline)
{
    Rig rig;
    rig.ws->cfg.handshake_timeout_sec = 2;
    rig.ws->cfg.max_stratum_connections = 1;
    ASSERT_TRUE(rig.start());

    LineClient a(rig.port);
    ASSERT_GE(a.fd, 0);
    a.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
    ASSERT_TRUE(a.wait(1).has_value());
    a.send(authorize(2, kAcceptedLogin));
    const auto ok = a.wait(2);
    ASSERT_TRUE(ok.has_value());
    EXPECT_EQ((*ok)["result"], true);
    // Past the deadline counted from the accept.
    EXPECT_FALSE(a.wait_closed(2300));
    a.send(authorize(3, kRefusedLogin));
    const auto refused = a.wait(3);
    ASSERT_TRUE(refused.has_value());
    EXPECT_EQ((*refused)["result"], false);

    // Another connection at the cap: the refused session's deadline (2 s
    // after its refusal) is not reached, so it is kept and the newcomer is
    // refused.
    LineClient b(rig.port);
    ASSERT_GE(b.fd, 0);
    EXPECT_FALSE(a.wait_closed(500)) << "not reclaimed before its deadline";
    EXPECT_TRUE(b.wait_closed(500)) << "the node is at its cap";
    EXPECT_TRUE(a.wait_closed(3000)) << "closed at its deadline";
}

TEST(StratumRefusedAuthorizeDeadline, AcceptedAuthorizeAfterARefusalDisarmsTheDeadline)
{
    Rig rig;
    rig.ws->cfg.handshake_timeout_sec = 1;
    ASSERT_TRUE(rig.start());

    LineClient c(rig.port);
    ASSERT_GE(c.fd, 0);
    c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
    ASSERT_TRUE(c.wait(1).has_value());
    c.send(authorize(2, kRefusedLogin));
    ASSERT_TRUE(c.wait(2).has_value());
    c.send(authorize(3, kAcceptedLogin));
    const auto ok = c.wait(3);
    ASSERT_TRUE(ok.has_value());
    EXPECT_EQ((*ok)["result"], true);
    EXPECT_FALSE(c.wait_closed(2000)) << "kept past the deadline once a login is accepted";
}
