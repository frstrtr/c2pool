// SPDX-License-Identifier: AGPL-3.0-or-later
// DASH stratum start difficulty (StratumConfig::start_difficulty = 1).
//
// A session whose miner names no difficulty (no "+N", no password "d=N", no
// mining.suggest_difficulty, no work-source seed) used to start at the
// vardiff floor 0.0005, sent right after subscribe. Firmware that reads
// mining.set_difficulty as an integer reads that as 0 and never submits a
// share, and vardiff moves only on shares. The DASH work source now starts
// such a session at 1; vardiff keeps [min_difficulty, max_difficulty].
//
//   * DashStartDifficulty.WorkSource*: the DASH config (start 1, hashrate
//     vardiff, multiplier 1) and the setter --stratum-start-difficulty uses.
//   * DashStartDifficulty.FreshSession*: through a real core::StratumServer
//     over a DASHWorkSource, a session without a hint is sent 1 or more at
//     subscribe and after authorize.
//   * DashStartDifficulty.Vardiff*: shares still take a slow rig below the
//     start on DASH, and below 1 on a coin whose start is 0.
//   * DashStartDifficulty.Wire*: the whole vardiff range from 1 to
//     max_difficulty on DASH is whole numbers on the wire (the hashrate
//     vardiff's power-of-two grid); a start of 1 or more is put on that grid.
//     The same sweep on the ratio vardiff (every other coin) does find
//     fractions, so the sweep can see one.
//
// Simulated rigs drive the tracker on explicit clocks, configured exactly as
// a session is (core::configure_session_vardiff over the work source's config).

#include <impl/dash/stratum/work_source.hpp>
#include <impl/dash/coin/rpc_data.hpp>          // DashWorkData, PackedPayment
#include <impl/dash/coin/vendor/bls_mode_guard.hpp>

#include <c2pool/hashrate/tracker.hpp>
#include <core/stratum_server.hpp>
#include <core/stratum_work_source.hpp>
#include <core/uint256.hpp>

#include <btclibs/base58.h>                 // EncodeBase58Check
#include <btclibs/util/strencodings.h>      // HexStr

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
#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <span>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using c2pool::hashrate::HashrateTracker;
using dash::coin::DashWorkData;
using dash::stratum::DASHWorkSource;

constexpr double kTwo32 = 4294967296.0;
constexpr double kEpoch0 = 1.8e9;   // any epoch second; only differences matter

// ── A DASHWorkSource whose dashd fallback serves one template ───────────────

std::vector<unsigned char> p2pkh(unsigned char fill)
{
    std::vector<unsigned char> s = {0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, fill);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

// DASH mainnet P2PKH address (version 76) for a pubkey hash filled with `fill`.
std::string dash_address(unsigned char fill)
{
    std::vector<unsigned char> v = {76};
    v.insert(v.end(), 20, fill);
    return EncodeBase58Check(v);
}

DashWorkData one_template()
{
    DashWorkData w;
    w.m_version = 0x20000000;
    w.m_previous_block.SetHex("00000000000000127a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677a");
    w.m_height = 2583001u;
    w.m_coinbase_value = 165000000ULL;
    w.m_bits = 0x1913ab4fu;
    w.m_curtime = 1764000000u + w.m_height;
    dash::coin::PackedPayment mn;
    const auto s = p2pkh(0x22);
    mn.payee = "!" + HexStr(std::span<const unsigned char>(s.data(), s.size()));
    mn.amount = 100000000ULL;
    w.m_packed_payments.push_back(mn);
    w.m_payment_amount = mn.amount;
    return w;
}

struct Source {
    dash::coin::NodeCoinState coin_state;   // unpopulated: the dashd fallback serves
    std::shared_ptr<DASHWorkSource> make()
    {
        return std::make_shared<DASHWorkSource>(
            coin_state, [] { return one_template(); },
            [](const std::vector<unsigned char>&, uint32_t, bool) { return true; });
    }
};

// ── A miner on loopback ──────────────────────────────────────────────────────

uint16_t free_port()
{
    boost::asio::io_context io;
    boost::asio::ip::tcp::acceptor a(io, {boost::asio::ip::make_address("127.0.0.1"), 0});
    return a.local_endpoint().port();
}

struct Miner {
    int fd = -1;
    std::string buf;
    std::vector<double> difficulties;   // every mining.set_difficulty (wire)
    explicit Miner(uint16_t port)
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
    ~Miner()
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

struct Sent {
    std::vector<double> at_subscribe;      // up to the job after the subscribe reply
    std::vector<double> after_authorize;   // after it, through the job after authorize
    bool authorized = false;
};

// subscribe, then authorize(login, password), over the DASH work source after
// `setup` ran on it (as main_dash.cpp sets it up before the server starts).
Sent dash_session(const std::function<void(DASHWorkSource&)>& setup, const std::string& login,
                  const std::string& password)
{
    Source src;
    auto ws = src.make();
    if (setup)
        setup(*ws);
    boost::asio::io_context ioc;
    auto guard = boost::asio::make_work_guard(ioc);
    const uint16_t port = free_port();
    auto srv = std::make_unique<core::StratumServer>(ioc, "127.0.0.1", port, ws);
    EXPECT_TRUE(srv->start());
    std::thread io([&] { ioc.run(); });
    Sent out;
    {
        Miner m(port);
        EXPECT_GE(m.fd, 0);
        m.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
        EXPECT_TRUE(m.wait(1).has_value());
        m.wait(-1, 400);
        out.at_subscribe = m.difficulties;
        m.send({{"id", 2}, {"method", "mining.authorize"}, {"params", {login, password}}});
        const auto r = m.wait(2);
        out.authorized = r && (*r)["result"].is_boolean() && (*r)["result"].get<bool>();
        m.wait(-1, 400);
        out.after_authorize.assign(m.difficulties.begin() + static_cast<std::ptrdiff_t>(out.at_subscribe.size()),
                                   m.difficulties.end());
    }
    std::promise<void> done;
    boost::asio::post(ioc, [&] { srv->stop(); done.set_value(); });
    done.get_future().wait();
    guard.reset();
    ioc.stop();
    io.join();
    return out;
}

// ── A simulated rig (explicit clocks) ───────────────────────────────────────

HashrateTracker::time_point at(HashrateTracker::time_point t0, double s)
{
    return t0 + std::chrono::duration_cast<HashrateTracker::clock::duration>(
                    std::chrono::duration<double>(s));
}

// A rig of hashrate H mining against the tracker. Each difficulty the tracker
// sets reaches the rig `latency` seconds later; until then its shares are of
// its current job, credited at that job's difficulty (the issued-difficulty
// grace). Poisson arrivals from a seeded PRNG: every run is deterministic.
// `seen` gets every difficulty the tracker takes.
struct Rig {
    HashrateTracker& t;
    double hashrate;
    double latency;
    std::mt19937_64 rng;
    std::function<void(double)> seen;
    HashrateTracker::time_point t0 = HashrateTracker::clock::now();
    double now = 0.0;
    double applied;
    std::deque<std::pair<double, double>> pending;   // (apply time, difficulty)

    Rig(HashrateTracker& tracker, double h, double lat, uint64_t seed, std::function<void(double)> on_seen = {})
        : t(tracker), hashrate(h), latency(lat), rng(seed), seen(std::move(on_seen)),
          applied(tracker.get_current_difficulty()) {}

    double draw_exp(double mean)
    {
        const double u = static_cast<double>(rng() >> 11) * 0x1.0p-53;   // [0, 1)
        return -std::log1p(-u) * mean;
    }

    void changed(double before)
    {
        const double after = t.get_current_difficulty();
        if (after != before)
            pending.emplace_back(now + latency, after);
        if (seen)
            seen(after);
    }

    void run_for(double seconds, size_t max_shares)
    {
        const double end = now + seconds;
        size_t shares = 0;
        while (now < end && shares < max_shares) {
            const double dt = draw_exp(applied * kTwo32 / hashrate);
            if (!pending.empty() && now + dt >= pending.front().first) {
                now = pending.front().first;   // memoryless: the rig switches job
                applied = pending.front().second;
                pending.pop_front();
                continue;
            }
            now += dt;
            if (now >= end)
                break;
            const double before = t.get_current_difficulty();
            t.record_mining_share_submission_at(applied, true, at(t0, now), kEpoch0 + now);
            ++shares;
            changed(before);
        }
    }

    // A new job with another pool-share difficulty (send_notify_work).
    void job_bound(double pool_share_difficulty)
    {
        const double before = t.get_current_difficulty();
        t.set_difficulty_ceiling(pool_share_difficulty);
        changed(before);
    }
};

// Hashrate whose ideal difficulty at target_time is `d`.
double hashrate_for(double d, double target_time) { return d * kTwo32 / target_time; }

bool power_of_two(double d)
{
    if (!(d > 0.0))
        return false;
    const double l = std::log2(d);
    return l == std::floor(l);
}

// Every value of 1 or more on the wire: a whole number, a power of two (the
// grid), at most max_difficulty. The rest is counted as a fraction.
struct WireCheck {
    double mult;
    double max_wire;
    size_t checked = 0;
    std::vector<double> fractions;   // wire values >= 1 that are not whole numbers
    std::vector<double> off_grid;    // whole numbers >= 1 that are not powers of two
    std::vector<double> above_max;
    std::set<int> steps;             // log2 of every power of two >= 1 seen
    void operator()(double internal)
    {
        const double w = internal * mult;
        if (!(w >= 1.0))
            return;
        ++checked;
        if (w != std::floor(w))
            fractions.push_back(w);
        else if (!power_of_two(w))
            off_grid.push_back(w);
        else
            steps.insert(static_cast<int>(std::log2(w)));
        if (w > max_wire)
            above_max.push_back(w);
    }
};

std::string first(const std::vector<double>& v)
{
    std::ostringstream o;
    for (size_t i = 0; i < v.size() && i < 8; ++i)
        o << v[i] << ' ';
    return o.str();
}

// Random rigs: per run, phases of a rig at an ideal difficulty drawn
// log-uniform over [2^-3, 2^17.5] (below 1 to above max), each after a job
// with no bound or a bound anywhere from 1 to 2^18, off the grid.
void random_sweep(const core::stratum::StratumConfig& cfg, int runs, WireCheck& check)
{
    for (int run = 0; run < runs; ++run) {
        std::mt19937_64 rng(0x5eed0000u + static_cast<uint64_t>(run));
        std::uniform_real_distribution<double> octave(-3.0, 17.5);
        std::uniform_real_distribution<double> bound_octave(0.0, 17.0);
        std::uniform_real_distribution<double> frac(0.0, 1.0);
        HashrateTracker t;
        core::configure_session_vardiff(t, cfg);
        check(t.get_current_difficulty());
        Rig rig(t, 1.0, 0.05, rng(), std::ref(check));
        for (int phase = 0; phase < 4; ++phase) {
            if (rng() & 1)
                rig.job_bound(std::exp2(bound_octave(rng)) * (1.0 + frac(rng)));
            else
                rig.job_bound(0.0);
            rig.hashrate = hashrate_for(std::exp2(octave(rng)), cfg.target_time);
            rig.run_for(1800.0, 2500);
        }
    }
}

core::stratum::StratumConfig dash_config()
{
    Source src;
    return src.make()->get_stratum_config();
}

}  // namespace

// ── KAT 1: the DASH config and a fresh session ──────────────────────────────

TEST(DashStartDifficulty, WorkSourceStartsSessionsAtOne)
{
    Source src;
    auto ws = src.make();
    const auto& cfg = ws->get_stratum_config();
    EXPECT_EQ(cfg.start_difficulty, 1.0);
    EXPECT_TRUE(cfg.use_hashrate_vardiff) << "DASH always runs the hashrate vardiff";
    EXPECT_EQ(cfg.set_difficulty_multiplier, 1.0);
    EXPECT_EQ(cfg.min_difficulty, 0.0005) << "the vardiff floor is unchanged";
    EXPECT_EQ(cfg.max_difficulty, 65536.0);
    ws->set_start_difficulty(8.0);   // --stratum-start-difficulty 8
    EXPECT_EQ(ws->get_stratum_config().start_difficulty, 8.0);
}

TEST(DashStartDifficulty, FreshSessionWithoutHintIsSentOneOrMore)
{
    const auto s = dash_session({}, dash_address(0x11), "x");
    ASSERT_TRUE(s.authorized);
    ASSERT_FALSE(s.at_subscribe.empty()) << "no set_difficulty after subscribe";
    EXPECT_EQ(s.at_subscribe.front(), 1.0);
    for (double d : s.at_subscribe)
        EXPECT_GE(d, 1.0) << "at subscribe";
    for (double d : s.after_authorize)
        EXPECT_GE(d, 1.0) << "after authorize";

    // With a pool-share difficulty above the start (as on a live sharechain).
    const auto bounded = dash_session([](DASHWorkSource& ws) { ws.set_share_target(0x1c00ffffu, 0x1c00ffffu); },
                                      dash_address(0x12), "x");
    ASSERT_TRUE(bounded.authorized);
    ASSERT_FALSE(bounded.at_subscribe.empty());
    EXPECT_EQ(bounded.at_subscribe.front(), 1.0);
    for (double d : bounded.at_subscribe)
        EXPECT_GE(d, 1.0) << "at subscribe";
    for (double d : bounded.after_authorize)
        EXPECT_GE(d, 1.0) << "after authorize";
}

// --stratum-start-difficulty: 0 is the old start (the floor); a fraction of
// 1 or more is sent rounded down to the power-of-two grid.
TEST(DashStartDifficulty, FreshSessionFollowsTheFlag)
{
    const auto zero = dash_session([](DASHWorkSource& ws) { ws.set_start_difficulty(0.0); }, dash_address(0x13), "x");
    ASSERT_TRUE(zero.authorized);
    ASSERT_FALSE(zero.at_subscribe.empty());
    EXPECT_EQ(zero.at_subscribe.front(), 0.0005);

    const auto frac = dash_session([](DASHWorkSource& ws) { ws.set_start_difficulty(1.5); }, dash_address(0x14), "x");
    ASSERT_TRUE(frac.authorized);
    ASSERT_FALSE(frac.at_subscribe.empty());
    EXPECT_EQ(frac.at_subscribe.front(), 1.0);

    const auto big = dash_session([](DASHWorkSource& ws) { ws.set_start_difficulty(3000.0); }, dash_address(0x15), "x");
    ASSERT_TRUE(big.authorized);
    ASSERT_FALSE(big.at_subscribe.empty());
    EXPECT_EQ(big.at_subscribe.front(), 2048.0);
}

// ── KAT 2: vardiff still goes below the start, and below 1 ──────────────────

// DASH: a slow rig (ideal difficulty 0.05 at 10 s per share) starts at 1 and
// its shares take it below 1, to the grid step at or below its rate.
TEST(DashStartDifficulty, VardiffTakesASlowRigBelowTheStart)
{
    const auto cfg = dash_config();
    HashrateTracker t;
    core::configure_session_vardiff(t, cfg);
    ASSERT_EQ(t.get_current_difficulty(), 1.0);
    double lowest = t.get_current_difficulty();
    Rig rig(t, hashrate_for(0.05, cfg.target_time), 0.25, 7, [&](double d) { lowest = std::min(lowest, d); });
    rig.run_for(6.0 * 3600.0, 100000);
    EXPECT_LT(lowest, 1.0);
    EXPECT_LT(t.get_current_difficulty(), 0.1) << "settled at " << t.get_current_difficulty();
    EXPECT_GE(t.get_current_difficulty(), 0.0125);
}

// Every other coin (start 0, the ratio vardiff): a rig that was at 4 (a
// password d=4) and is slow comes down below 1; one that starts at the floor
// settles below 1.
TEST(DashStartDifficulty, VardiffGoesBelowOneOnACoinWithStartZero)
{
    const core::stratum::StratumConfig cfg{};   // every coin but DASH
    ASSERT_EQ(cfg.start_difficulty, 0.0);
    const double h = hashrate_for(0.05, cfg.target_time);
    {
        HashrateTracker t;
        core::configure_session_vardiff(t, cfg);
        t.set_difficulty_hint(4.0);
        Rig rig(t, h, 0.25, 11);
        rig.run_for(6.0 * 3600.0, 100000);
        EXPECT_LT(t.get_current_difficulty(), 1.0) << "settled at " << t.get_current_difficulty();
    }
    {
        HashrateTracker t;
        core::configure_session_vardiff(t, cfg);
        EXPECT_EQ(t.get_current_difficulty(), cfg.min_difficulty);
        Rig rig(t, h, 0.25, 13);
        rig.run_for(6.0 * 3600.0, 100000);
        EXPECT_LT(t.get_current_difficulty(), 1.0) << "settled at " << t.get_current_difficulty();
    }
}

// ── KAT 5: the vardiff range from 1 to max_difficulty on the wire ───────────

// Every difficulty the DASH tracker takes, from 1 to max_difficulty, is a
// whole number on the wire: steady rigs at every step (2^0 .. 2^16, on and
// between the grid points), random rigs that change rate and pool-share
// bound, fixed "+N" and the start, fractions included.
TEST(DashStartDifficulty, WireDifficultyFromOneToMaxIsAWholeNumber)
{
    const auto cfg = dash_config();
    ASSERT_TRUE(cfg.use_hashrate_vardiff);
    WireCheck check{cfg.set_difficulty_multiplier, cfg.max_difficulty * cfg.set_difficulty_multiplier};

    // Steady rigs at every step, at and between the grid points.
    for (int k = -1; k <= 17; ++k) {
        for (double f : {1.0, 1.1, 1.3, 1.5, 1.7, 1.9}) {
            HashrateTracker t;
            core::configure_session_vardiff(t, cfg);
            check(t.get_current_difficulty());
            Rig rig(t, hashrate_for(std::exp2(k) * f, cfg.target_time), 0.05,
                    static_cast<uint64_t>(1000 + k * 10) + static_cast<uint64_t>(f * 10.0), std::ref(check));
            rig.run_for(3600.0, 3000);
        }
    }
    // Rigs that change rate, under changing pool-share bounds.
    random_sweep(cfg, 150, check);

    // Fixed "+N" and the start, whole and fractional, 1 to past max.
    for (double v : {1.0, 1.5, 1.999, 2.0, 2.5, 3.0, 7.5, 100.0, 1000.7, 4095.9, 4096.0, 4097.0, 65535.0, 65536.0,
                     70000.0, 1e9}) {
        HashrateTracker fixed;
        core::configure_session_vardiff(fixed, cfg);
        fixed.set_fixed_difficulty(v);
        check(fixed.get_current_difficulty());

        auto with_start = cfg;
        with_start.start_difficulty = v;
        HashrateTracker t;
        core::configure_session_vardiff(t, with_start);
        const double d = t.get_current_difficulty();
        check(d);
        const double want = std::min(v, cfg.max_difficulty);
        EXPECT_LE(d, want) << "start " << v << " rounded up";
        EXPECT_GT(2.0 * d, want) << "start " << v << " rounded down more than one step";
    }

    EXPECT_GT(check.checked, 10000u);
    EXPECT_TRUE(check.fractions.empty()) << check.fractions.size() << " fractional wire values >= 1: "
                                         << first(check.fractions);
    EXPECT_TRUE(check.off_grid.empty()) << check.off_grid.size() << " off the grid: " << first(check.off_grid);
    EXPECT_TRUE(check.above_max.empty()) << first(check.above_max);
    for (int k = 0; k <= 16; ++k)
        EXPECT_TRUE(check.steps.count(k)) << "the sweep never reached 2^" << k;
}

// Below 1 the start is used as given (never below min_difficulty): only a
// start of 1 or more is put on the grid.
TEST(DashStartDifficulty, WireStartBelowOneIsKeptAndFloored)
{
    const auto cfg = dash_config();
    for (double v : {0.0001, 0.0005, 0.3, 0.75, 0.999}) {
        auto c = cfg;
        c.start_difficulty = v;
        HashrateTracker t;
        core::configure_session_vardiff(t, c);
        EXPECT_EQ(t.get_current_difficulty(), std::max(cfg.min_difficulty, v)) << "start " << v;
    }
}

// The sweep can see a fraction: the ratio vardiff (every other coin; DASH
// never runs it) does send them, e.g. 1.5.
TEST(DashStartDifficulty, WireSweepFindsTheRatioVardiffsFractions)
{
    auto cfg = dash_config();
    cfg.use_hashrate_vardiff = false;
    WireCheck check{cfg.set_difficulty_multiplier, cfg.max_difficulty * cfg.set_difficulty_multiplier};
    random_sweep(cfg, 30, check);
    EXPECT_FALSE(check.fractions.empty()) << "the sweep found no fraction on the ratio vardiff";
}
