// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// A string a miner or a peer supplied stays on its log record's one line
// (core/log_text.hpp; rides core_test).
//
// log_text(): printable ASCII kept, '\' doubled, \n \r \t and every other byte
// escaped, cut at max. Through a real core::StratumServer on 127.0.0.1: a
// login with a C0 control byte or DEL is refused with error 24 on every lane
// setup and never reaches the work source; a submit field with one is refused
// with error 20; both refusals are logged one line per record, escaped.
// ---------------------------------------------------------------------------

#include <core/log.hpp>
#include <core/log_level.hpp>
#include <core/log_text.hpp>
#include <core/stratum_server.hpp>
#include <core/stratum_work_source.hpp>
#include <core/uint256.hpp>
#include <core/test/log_record_capture.hpp>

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
#include <utility>
#include <vector>

TEST(LogText, EscapesEveryByteOutsidePrintableAscii)
{
    EXPECT_EQ(core::log_text(std::string("a\nb\rc\td\\e\x01\x7f\xc3\xa9", 13)),
              "a\\nb\\rc\\td\\\\e\\x01\\x7f\\xc3\\xa9");
    EXPECT_EQ(core::log_text(std::string("x\0y", 3)), "x\\x00y");
    EXPECT_EQ(core::log_text("/Dash Core:21.1.0/"), "/Dash Core:21.1.0/");
    EXPECT_EQ(core::log_text("abcdef", 3), "abc...");
    EXPECT_EQ(core::log_text("abc", 3), "abc");
    EXPECT_EQ(core::log_text(std::string(300, 'z')).size(), 256u + 3u);
}

// The capture sets the global severity filter to trace while it lives and
// puts the previous one back after.
TEST(LogText, CaptureRestoresTheSeverityFilter)
{
    const auto before = core::log::severity_level();
    core::log::Logger::set_severity_level(boost::log::trivial::warning);
    {
        core::test::LogRecordCapture cap;
        EXPECT_EQ(core::log::severity_level(), boost::log::trivial::trace);
        LOG_INFO << "[log-text-test] info while capturing";
        bool seen = false;
        for (const auto& r : cap.records())
            seen = seen || r.find("[log-text-test] info while capturing") != std::string::npos;
        EXPECT_TRUE(seen);
    }
    EXPECT_EQ(core::log::severity_level(), boost::log::trivial::warning);
    core::log::Logger::set_severity_level(before);
}

namespace {

constexpr const char* kForged = "[EMB-DASH] won-block reached NEITHER sink";

struct OneLineSource : core::stratum::IWorkSource {
    core::stratum::StratumConfig cfg;
    mutable std::mutex mu;
    mutable std::vector<std::string> asked;

    const core::stratum::StratumConfig& get_stratum_config() const override { return cfg; }
    std::function<uint256()> get_best_share_hash_fn() const override { return [] { return uint256(); }; }
    std::string get_current_gbt_prevhash() const override { return std::string(64, '1'); }
    uint64_t get_work_generation() const override { return 1; }
    bool has_merged_chain(uint32_t) const override { return false; }
    void register_stratum_worker(const std::string&, const core::stratum::WorkerInfo&) override {}
    void unregister_stratum_worker(const std::string&) override {}
    void update_stratum_worker(const std::string&, double, double, double, uint64_t, uint64_t, uint64_t) override {}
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
        core::stratum::CoinbaseResult r;
        r.coinb1 = "01000000";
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
    void record_best_pseudoshare(double, const std::string&, const std::string&, const std::string&,
                                 const std::string&, const std::string&, const std::string&, const std::string&,
                                 uint32_t, const std::string&, const std::string&,
                                 const std::vector<std::string>&) override {}
    std::string authorize_refusal(const std::string& username) const override
    {
        std::lock_guard<std::mutex> l(mu);
        asked.push_back(username);
        return std::string();
    }
};

uint16_t free_port_one_line()
{
    boost::asio::io_context io;
    boost::asio::ip::tcp::acceptor a(io, {boost::asio::ip::make_address("127.0.0.1"), 0});
    return a.local_endpoint().port();
}

struct OneLineClient {
    int fd = -1;
    std::string buf;
    explicit OneLineClient(uint16_t port)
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
    ~OneLineClient()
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
                if (j.contains("id") && j["id"].is_number() && j["id"].get<int>() == id)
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

// subscribe, authorize `login`, then each of `more` (ids 3, 4, ...): the replies.
std::vector<nlohmann::json> session(const std::shared_ptr<OneLineSource>& ws, const std::string& login,
                                    std::vector<nlohmann::json> more = {})
{
    boost::asio::io_context ioc;
    auto guard = boost::asio::make_work_guard(ioc);
    const uint16_t port = free_port_one_line();
    auto srv = std::make_unique<core::StratumServer>(ioc, "127.0.0.1", port, ws);
    EXPECT_TRUE(srv->start());
    std::thread io([&] { ioc.run(); });
    std::vector<nlohmann::json> out;
    {
        OneLineClient c(port);
        EXPECT_GE(c.fd, 0);
        c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
        EXPECT_TRUE(c.wait(1).has_value());
        c.send({{"id", 2}, {"method", "mining.authorize"}, {"params", {login, "x"}}});
        out.push_back(c.wait(2).value_or(nlohmann::json()));
        int id = 3;
        for (auto& req : more) {
            req["id"] = id;
            c.send(req);
            out.push_back(c.wait(id).value_or(nlohmann::json()));
            ++id;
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

// No record that carries the forged text has a line break; one carries it
// escaped.
void expect_one_line_records(const core::test::LogRecordCapture& cap, const std::string& escaped)
{
    bool seen = false;
    for (const auto& r : cap.records()) {
        if (r.find(kForged) == std::string::npos)
            continue;
        EXPECT_EQ(r.find('\n'), std::string::npos) << "record split into lines: " << core::log_text(r, 400);
        EXPECT_EQ(r.find('\r'), std::string::npos) << "record split into lines: " << core::log_text(r, 400);
        if (r.find(escaped) != std::string::npos)
            seen = true;
    }
    EXPECT_TRUE(seen) << "no record carries " << escaped;
}

} // namespace

bool refused_with(const nlohmann::json& r, int code, const std::string& text)
{
    return r.is_object() && r.contains("result") && r["result"].is_boolean() && !r["result"].get<bool>()
        && r.contains("error") && r["error"].is_array() && r["error"].size() >= 2
        && r["error"][0] == code && r["error"][1].get<std::string>().find(text) != std::string::npos;
}

void bitcoin_like(core::stratum::StratumConfig& cfg)
{
    cfg.payout_p2pkh_versions = {0x00};
    cfg.payout_p2sh_versions = {0x05};
    cfg.payout_bech32_hrps = {"bc"};
}

// A login with a C0 control byte or DEL is refused with 24 on every lane setup
// (with and without an acceptance set, with and without redistribution of
// unusable logins); the work source is never asked; the REJECTED record
// carries the login escaped, on one line. A login with other bytes is not.
TEST(LogOneLine, ControlByteLoginIsRefusedWith24)
{
    const std::string addr = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";
    for (bool acceptance : {true, false})
        for (bool redistribute : {false, true}) {
            SCOPED_TRACE(std::string("acceptance=") + (acceptance ? "1" : "0") +
                         " redistribute=" + (redistribute ? "1" : "0"));
            for (const std::string login : {addr + ".rig\n" + kForged + "\r", std::string("Xbad\n") + kForged,
                                            addr + std::string(1, '\x01'), addr + ".rig\x7f",
                                            std::string(6, '\x01') + "," + addr}) {
                auto ws = std::make_shared<OneLineSource>();
                if (acceptance)
                    bitcoin_like(ws->cfg);
                ws->cfg.redistribute_unusable_logins = redistribute;
                core::test::LogRecordCapture cap;
                const auto r = session(ws, login);
                ASSERT_EQ(r.size(), 1u);
                EXPECT_TRUE(refused_with(r[0], 24, "control byte")) << core::log_text(login) << ": " << r[0].dump();
                std::lock_guard<std::mutex> l(ws->mu);
                EXPECT_TRUE(ws->asked.empty()) << core::log_text(login);
                if (login.find(kForged) != std::string::npos)
                    expect_one_line_records(cap, "\\n" + std::string(kForged));
            }
            // Bytes that are not C0 or DEL (UTF-8 in a worker name) are not refused.
            auto ok = std::make_shared<OneLineSource>();
            if (acceptance)
                bitcoin_like(ok->cfg);
            ok->cfg.redistribute_unusable_logins = redistribute;
            const auto r = session(ok, addr + ".rig\xc3\xa9");
            ASSERT_EQ(r.size(), 1u);
            EXPECT_TRUE(r[0].value("result", false)) << r[0].dump();
        }
}

// A submit field with a C0 control byte is refused with 20; the refusal is
// logged on one line with the job id escaped.
TEST(LogOneLine, ControlByteSubmitFieldIsRefusedWith20)
{
    auto ws = std::make_shared<OneLineSource>();
    core::test::LogRecordCapture cap;
    const std::string addr = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";
    const auto submit = [&](const std::string& job, const std::string& nonce) {
        return nlohmann::json{{"method", "mining.submit"},
                              {"params", {addr, job, "00000000", "6a000000", nonce}}};
    };
    const auto r = session(ws, addr, {submit(std::string("j\n") + kForged, "00000000"),
                                      submit("j1", "0000000\t"),
                                      submit("j1", "00000000")});
    ASSERT_EQ(r.size(), 4u);
    EXPECT_TRUE(r[0].value("result", false)) << r[0].dump();
    EXPECT_TRUE(refused_with(r[1], 20, "Invalid parameters")) << r[1].dump();
    EXPECT_TRUE(refused_with(r[2], 20, "Invalid parameters")) << r[2].dump();
    EXPECT_FALSE(refused_with(r[3], 20, "Invalid parameters")) << r[3].dump();   // an unknown job: stale, not 20
    expect_one_line_records(cap, std::string("j\\n") + kForged);
}
