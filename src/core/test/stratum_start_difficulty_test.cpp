// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Seeded start difficulty (rides core_test).
//
// IWorkSource::start_difficulty: a session whose login names no difficulty
// (no "+N", no password "d=N", no mining.suggest_difficulty) starts, at its
// first authorize, at the work source's difficulty (INTERNAL units, applied as
// the difficulty hint). The default (0) keeps today's start at the vardiff
// floor. Through a real core::StratumServer on 127.0.0.1.
//
// StratumConfig::start_difficulty: the first difficulty of a session whose
// miner names none, sent with the subscribe reply (DASH: 1, every other coin
// 0, the floor). The KATs below, on a DASH-shaped config (multiplier 1,
// hashrate vardiff) and on the default one:
//   * a session without a hint is sent the start at subscribe and keeps it
//     through authorize;
//   * every hint wins over it: "+N", password "d=N", mining.suggest_difficulty
//     (before subscribe: the start is never sent), the work-source seed; a
//     hint below the start takes the session below it;
//   * start 0 (every coin but DASH) sends the floor, as before.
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
#include <cmath>
#include <cstddef>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace {

struct SeedSource : core::stratum::IWorkSource {
    core::stratum::StratumConfig cfg;
    double seed = 0.0;   // start_difficulty (0: the default)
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
    uint32_t share_bits = 0x1d00ffff;   // pool-share ceiling: difficulty 1
    uint32_t get_share_bits() const override { return share_bits; }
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
    double start_difficulty(const core::stratum::PayoutKey&) const override { return seed; }
};

uint16_t free_port_seed()
{
    boost::asio::io_context io;
    boost::asio::ip::tcp::acceptor a(io, {boost::asio::ip::make_address("127.0.0.1"), 0});
    return a.local_endpoint().port();
}

struct SeedClient {
    int fd = -1;
    std::string buf;
    std::vector<double> difficulties;   // every mining.set_difficulty (wire)
    explicit SeedClient(uint16_t port)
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
    ~SeedClient()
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
                if (j.contains("method") && j["method"] == "mining.set_difficulty" && j["params"].is_array())
                    difficulties.push_back(j["params"][0].get<double>());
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


// subscribe + authorize(login, password); every set_difficulty (wire) seen.
std::vector<double> session(double seed, const std::string& login, const std::string& password)
{
    auto ws = std::make_shared<SeedSource>();
    ws->seed = seed;
    boost::asio::io_context ioc;
    auto guard = boost::asio::make_work_guard(ioc);
    const uint16_t port = free_port_seed();
    auto srv = std::make_unique<core::StratumServer>(ioc, "127.0.0.1", port, ws);
    EXPECT_TRUE(srv->start());
    std::thread io([&] { ioc.run(); });
    std::vector<double> out;
    {
        SeedClient c(port);
        EXPECT_GE(c.fd, 0);
        c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
        EXPECT_TRUE(c.wait(1).has_value());
        c.send({{"id", 2}, {"method", "mining.authorize"}, {"params", {login, password}}});
        EXPECT_TRUE(c.wait(2).has_value());
        c.wait(-1, 300);
        out = c.difficulties;
    }
    std::promise<void> done;
    boost::asio::post(ioc, [&] { srv->stop(); done.set_value(); });
    done.get_future().wait();
    guard.reset();
    ioc.stop();
    io.join();
    return out;
}

// What a miner was sent: every mining.set_difficulty (wire) up to the job
// that follows the subscribe reply, and every one after it through the job
// that follows authorize.
struct Sent {
    std::vector<double> at_subscribe;
    std::vector<double> after_authorize;
    bool authorized = false;
    std::vector<double> all() const
    {
        auto v = at_subscribe;
        v.insert(v.end(), after_authorize.begin(), after_authorize.end());
        return v;
    }
};

struct Login {
    std::string user;
    std::string password = "x";
    double suggest_before_subscribe = 0.0;   // mining.suggest_difficulty (wire); 0: none
    double seed = 0.0;                       // IWorkSource::start_difficulty
};

Sent run(const core::stratum::StratumConfig& cfg, uint32_t share_bits, const Login& login)
{
    auto ws = std::make_shared<SeedSource>();
    ws->cfg = cfg;
    ws->seed = login.seed;
    ws->share_bits = share_bits;
    boost::asio::io_context ioc;
    auto guard = boost::asio::make_work_guard(ioc);
    const uint16_t port = free_port_seed();
    auto srv = std::make_unique<core::StratumServer>(ioc, "127.0.0.1", port, ws);
    EXPECT_TRUE(srv->start());
    std::thread io([&] { ioc.run(); });
    Sent out;
    {
        SeedClient c(port);
        EXPECT_GE(c.fd, 0);
        if (login.suggest_before_subscribe > 0.0) {
            c.send({{"id", 7}, {"method", "mining.suggest_difficulty"}, {"params", {login.suggest_before_subscribe}}});
            EXPECT_TRUE(c.wait(7).has_value());
        }
        c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
        EXPECT_TRUE(c.wait(1).has_value());
        c.wait(-1, 300);
        out.at_subscribe = c.difficulties;
        c.send({{"id", 2}, {"method", "mining.authorize"}, {"params", {login.user, login.password}}});
        const auto r = c.wait(2);
        out.authorized = r && (*r)["result"].is_boolean() && (*r)["result"].get<bool>();
        c.wait(-1, 300);
        out.after_authorize.assign(c.difficulties.begin() + static_cast<std::ptrdiff_t>(out.at_subscribe.size()),
                                   c.difficulties.end());
    }
    std::promise<void> done;
    boost::asio::post(ioc, [&] { srv->stop(); done.set_value(); });
    done.get_future().wait();
    guard.reset();
    ioc.stop();
    io.join();
    return out;
}

// The shape of the DASH work source's config (impl/dash/stratum/work_source.cpp,
// pinned by test_dash_stratum_work_source): multiplier 1, the hashrate
// vardiff, start 1.
core::stratum::StratumConfig dash_shaped()
{
    core::stratum::StratumConfig c;
    c.set_difficulty_multiplier = 1.0;
    c.target_time = 10.0;
    c.use_hashrate_vardiff = true;
    c.start_difficulty = 1.0;
    return c;
}

constexpr uint32_t kShareBits65536 = 0x1b00ffff;   // pool-share difficulty 65536

constexpr double kMult = 65536.0;   // StratumConfig::set_difficulty_multiplier default
const char* kLogin = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";

bool near(double a, double b) { return std::fabs(a - b) <= 1e-9 * std::max(1.0, std::fabs(b)); }

} // namespace

TEST(StratumStartDifficulty, DefaultKeepsTheVardiffFloor)
{
    const auto d = session(0.0, kLogin, "x");
    ASSERT_FALSE(d.empty());
    EXPECT_TRUE(near(d.back(), 0.0005 * kMult)) << d.back();
}

TEST(StratumStartDifficulty, SeedIsTheStartWhenTheLoginNamesNone)
{
    const auto d = session(0.25, kLogin, "x");
    ASSERT_FALSE(d.empty());
    EXPECT_TRUE(near(d.back(), 0.25 * kMult)) << d.back();
}

TEST(StratumStartDifficulty, LoginDifficultyKeepsPriority)
{
    // Password d=N (WIRE units).
    const auto pd = session(0.25, kLogin, "d=1024");
    ASSERT_FALSE(pd.empty());
    EXPECT_TRUE(near(pd.back(), 1024.0)) << pd.back();
    // "+N" (INTERNAL units), fixed.
    const auto fd = session(0.25, std::string(kLogin) + "+0.5", "x");
    ASSERT_FALSE(fd.empty());
    EXPECT_TRUE(near(fd.back(), 0.5 * kMult)) << fd.back();
}

// ── StratumConfig::start_difficulty ─────────────────────────────────────────

// Every coin but DASH: the config default is 0, and a session without a hint
// is sent the vardiff floor at subscribe and after authorize, as before
// (scrypt multiplier and multiplier 1).
TEST(StratumConfigStartDifficulty, StartZeroSendsTheFloorAsBefore)
{
    EXPECT_EQ(core::stratum::StratumConfig{}.start_difficulty, 0.0);

    const auto scrypt = run(core::stratum::StratumConfig{}, 0x1d00ffff, Login{kLogin});
    ASSERT_TRUE(scrypt.authorized);
    ASSERT_FALSE(scrypt.at_subscribe.empty());
    EXPECT_EQ(scrypt.at_subscribe.front(), 0.0005 * kMult);
    for (double d : scrypt.all())
        EXPECT_EQ(d, 0.0005 * kMult);

    core::stratum::StratumConfig sha;
    sha.set_difficulty_multiplier = 1.0;
    const auto one = run(sha, kShareBits65536, Login{kLogin});
    ASSERT_TRUE(one.authorized);
    ASSERT_FALSE(one.at_subscribe.empty());
    EXPECT_EQ(one.at_subscribe.front(), 0.0005);
    for (double d : one.all())
        EXPECT_EQ(d, 0.0005);
}

// DASH-shaped config, no hint: the first set_difficulty (with the subscribe
// reply) is the start, 1, and authorize keeps it: no value below 1 is sent.
TEST(StratumConfigStartDifficulty, NoHintGetsTheStartAtSubscribeAndAfterAuthorize)
{
    const auto s = run(dash_shaped(), kShareBits65536, Login{kLogin});
    ASSERT_TRUE(s.authorized);
    ASSERT_FALSE(s.at_subscribe.empty());
    EXPECT_EQ(s.at_subscribe.front(), 1.0);
    for (double d : s.all())
        EXPECT_GE(d, 1.0) << "a session without a hint was sent " << d;
}

// Every hint wins over the start, as before: "+N", password "d=N",
// mining.suggest_difficulty (sent before subscribe, so the start is never
// sent), and the work-source seed. A hint below the start takes the session
// below it (the way out for a very slow miner).
TEST(StratumConfigStartDifficulty, HintsWinOverTheStart)
{
    const auto cfg = dash_shaped();

    const auto fixed = run(cfg, kShareBits65536, Login{std::string(kLogin) + "+4096"});
    ASSERT_TRUE(fixed.authorized);
    ASSERT_FALSE(fixed.after_authorize.empty());
    EXPECT_EQ(fixed.after_authorize.back(), 4096.0);

    const auto password = run(cfg, kShareBits65536, Login{kLogin, "d=4096"});
    ASSERT_TRUE(password.authorized);
    ASSERT_FALSE(password.after_authorize.empty());
    EXPECT_EQ(password.after_authorize.back(), 4096.0);

    Login suggest{kLogin};
    suggest.suggest_before_subscribe = 4096.0;
    const auto suggested = run(cfg, kShareBits65536, suggest);
    ASSERT_TRUE(suggested.authorized);
    ASSERT_FALSE(suggested.at_subscribe.empty());
    EXPECT_EQ(suggested.at_subscribe.front(), 4096.0) << "the start was sent before the suggestion";
    for (double d : suggested.all())
        EXPECT_EQ(d, 4096.0);

    Login seeded{kLogin};
    seeded.seed = 4096.0;   // internal; multiplier 1
    const auto seed = run(cfg, kShareBits65536, seeded);
    ASSERT_TRUE(seed.authorized);
    ASSERT_FALSE(seed.after_authorize.empty());
    EXPECT_EQ(seed.after_authorize.back(), 4096.0);

    // Below the start: d=0.25 and +0.25 (both on the power-of-two grid).
    const auto low_password = run(cfg, kShareBits65536, Login{kLogin, "d=0.25"});
    ASSERT_TRUE(low_password.authorized);
    ASSERT_FALSE(low_password.after_authorize.empty());
    EXPECT_EQ(low_password.after_authorize.back(), 0.25);
    const auto low_fixed = run(cfg, kShareBits65536, Login{std::string(kLogin) + "+0.25"});
    ASSERT_TRUE(low_fixed.authorized);
    ASSERT_FALSE(low_fixed.after_authorize.empty());
    EXPECT_EQ(low_fixed.after_authorize.back(), 0.25);
}

// The start is bounded like every other value: by [min, max] and by the
// job's pool-share difficulty (the money guard wins over the start).
TEST(StratumConfigStartDifficulty, TheStartStaysWithinTheBounds)
{
    auto cfg = dash_shaped();
    cfg.start_difficulty = 1e9;
    const auto high = run(cfg, kShareBits65536, Login{kLogin});
    ASSERT_FALSE(high.at_subscribe.empty());
    EXPECT_EQ(high.at_subscribe.front(), cfg.max_difficulty);

    cfg.start_difficulty = 1.0;
    const auto bounded = run(cfg, 0x1d01fffe, Login{kLogin});   // pool-share difficulty 0.5
    ASSERT_TRUE(bounded.authorized);
    ASSERT_FALSE(bounded.all().empty());
    EXPECT_EQ(bounded.all().back(), 0.5) << "the pool-share bound must win over the start";
}

TEST(StratumConfigStartDifficulty, ParsesTheFlagValue)
{
    double v = -1.0;
    EXPECT_TRUE(core::stratum::parse_start_difficulty("1", v));
    EXPECT_EQ(v, 1.0);
    EXPECT_TRUE(core::stratum::parse_start_difficulty("0", v));
    EXPECT_EQ(v, 0.0);
    EXPECT_TRUE(core::stratum::parse_start_difficulty("0.5", v));
    EXPECT_EQ(v, 0.5);
    EXPECT_TRUE(core::stratum::parse_start_difficulty("4096", v));
    EXPECT_EQ(v, 4096.0);
    for (const char* bad : {"", "-1", "nan", "inf", "1x", " 1", "1 ", "x"}) {
        v = 7.0;
        EXPECT_FALSE(core::stratum::parse_start_difficulty(bad, v)) << '"' << bad << '"';
        EXPECT_EQ(v, 7.0);
    }
}
