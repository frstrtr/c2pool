// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// An LTC stratum job is one template unit (rides share_test).
//
// MiningInterface: a job carries the header of the template its coinbase was
// built from, WorkSnapshot::has_header with that template's
// previousblockhash, version, bits, curtime and height. That template is the
// one build_job_coinbase froze for the coinbase (ws.tmpl, the source of the
// coinbase's BIP34 height and of the ref_hash's bits and timestamp), not a
// second read. Only a template naming a non-zero parent, non-zero bits and
// a height; else no header. A version or curtime of another type reads as
// absent (0x20000000, 0) and never throws. Pinned on the real
// MiningInterface over a mock coin node.
//
// Session: under the LTC default config (require_job_snapshot) a job whose
// coinbase comes without a header is not served, and a served job carries
// the header of its coinbase's template, not the one fetched separately.
// Through a real core::StratumServer on 127.0.0.1.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <chrono>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <nlohmann/json.hpp>

#include <core/coin/node_iface.hpp>
#include <core/coin/work_view.hpp>
#include <core/stratum_server.hpp>
#include <core/stratum_work_source.hpp>
#include <core/uint256.hpp>
#include <core/web_server.hpp>
#include <impl/ltc/stratum_defaults.hpp>

namespace {

using core::MiningInterface;

nlohmann::json tmpl_at(uint32_t height, const std::string& prev, uint32_t curtime, const std::string& bits)
{
    return {
        {"previousblockhash", prev}, {"version", 0x20000002},
        {"height", height}, {"bits", bits}, {"curtime", curtime},
        {"coinbasevalue", 5000000000LL}, {"transactions", nlohmann::json::array()},
        {"rules", nlohmann::json::array({"csv", "!segwit", "taproot"})},
    };
}

struct Node : public core::coin::ICoinNode {
    nlohmann::json work_data;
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

struct Rig {
    Node node;
    MiningInterface mi{/*testnet=*/true};
    explicit Rig(const nlohmann::json& t)
    {
        node.work_data = t;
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
            MiningInterface::RefHashResult r;
            r.ref_hash.SetHex(std::string(64, '5'));
            r.bits = 0x207fffff;
            return r;
        });
        mi.refresh_work();
    }
    MiningInterface::CoinbaseResult job()
    {
        const std::vector<unsigned char> payout{0x76, 0xa9, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
                                                11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 0x88, 0xac};
        return mi.build_connection_coinbase(uint256(), "aabbccdd", payout, {});
    }
};

// The coinbase's BIP34 height push (after the null prevout's ffffffff and
// the scriptSig length byte).
std::string height_push(const std::string& coinb1)
{
    const auto at = coinb1.find("ffffffff");
    return at == std::string::npos ? std::string() : coinb1.substr(at + 8 + 2, 4);
}

const std::string PREV_A = std::string(62, '0') + "aa";
const std::string PREV_B = std::string(62, '0') + "bb";

} // namespace

TEST(LtcStratumJobHeader, AJobCarriesTheHeaderOfItsCoinbasesTemplate)
{
    Rig r(tmpl_at(100, PREV_A, 1600000000, "207fffff"));
    const auto a = r.job();
    ASSERT_FALSE(a.coinb1.empty());
    EXPECT_EQ(height_push(a.coinb1), "0164") << "the coinbase pushes height 100";
    ASSERT_TRUE(a.snapshot.has_header) << "no header with the coinbase";
    EXPECT_EQ(a.snapshot.gbt_prevhash, PREV_A);
    EXPECT_EQ(a.snapshot.header_version, 0x20000002u);
    EXPECT_EQ(a.snapshot.block_nbits_hex, "207fffff");
    EXPECT_EQ(a.snapshot.curtime, 1600000000u);
    EXPECT_EQ(a.snapshot.height, 100u);

    // The next template: the job built now carries its header, and the one
    // built before keeps template A's.
    r.node.work_data = tmpl_at(101, PREV_B, 1600000150, "207ffffe");
    r.mi.refresh_work();
    const auto b = r.job();
    ASSERT_TRUE(b.snapshot.has_header);
    EXPECT_EQ(height_push(b.coinb1), "0165");
    EXPECT_EQ(b.snapshot.gbt_prevhash, PREV_B);
    EXPECT_EQ(b.snapshot.block_nbits_hex, "207ffffe");
    EXPECT_EQ(b.snapshot.curtime, 1600000150u);
    EXPECT_EQ(b.snapshot.height, 101u);
    EXPECT_EQ(a.snapshot.gbt_prevhash, PREV_A);
}

// A template header the session could not mine gives a coinbase without a
// header: the job is held under require_job_snapshot.
TEST(LtcStratumJobHeader, NoHeaderFromATemplateWithoutAValidOne)
{
    auto no_height = tmpl_at(100, PREV_A, 1600000000, "207fffff");
    no_height.erase("height");
    const std::vector<std::pair<const char*, nlohmann::json>> cases{
        {"a zero parent", tmpl_at(100, std::string(64, '0'), 1600000000, "207fffff")},
        {"zero bits", tmpl_at(100, PREV_A, 1600000000, "00000000")},
        {"no height", no_height},
    };
    for (const auto& [what, t] : cases) {
        Rig r(t);
        const auto j = r.job();
        EXPECT_FALSE(j.coinb1.empty()) << what << ": a coinbase is built";
        EXPECT_FALSE(j.snapshot.has_header) << what;
    }
}

// A version or curtime of another type: the coinbase is built, nothing
// throws, and the header reads it as absent.
TEST(LtcStratumJobHeader, AVersionOrCurtimeOfAnotherTypeReadsAsAbsent)
{
    {
        auto t = tmpl_at(100, PREV_A, 1600000000, "207fffff");
        t["version"] = "20000002";
        Rig r(t);
        MiningInterface::CoinbaseResult j;
        ASSERT_NO_THROW(j = r.job());
        EXPECT_FALSE(j.coinb1.empty()) << "a coinbase is built";
        ASSERT_TRUE(j.snapshot.has_header);
        EXPECT_EQ(j.snapshot.header_version, 0x20000000u);
        EXPECT_EQ(j.snapshot.curtime, 1600000000u);
    }
    {
        auto t = tmpl_at(100, PREV_A, 1600000000, "207fffff");
        t["curtime"] = "1600000000";
        Rig r(t);
        MiningInterface::CoinbaseResult j;
        ASSERT_NO_THROW(j = r.job());
        EXPECT_FALSE(j.coinb1.empty()) << "a coinbase is built";
        ASSERT_TRUE(j.snapshot.has_header);
        EXPECT_EQ(j.snapshot.header_version, 0x20000002u);
        EXPECT_EQ(j.snapshot.curtime, 0u);
    }
}

TEST(LtcStratumJobHeader, ANegativeCurtimeReadsAsAbsent)
{
    auto t = tmpl_at(100, PREV_A, 1600000000, "207fffff");
    t["curtime"] = -5;
    Rig r(t);
    MiningInterface::CoinbaseResult j;
    ASSERT_NO_THROW(j = r.job());
    ASSERT_TRUE(j.snapshot.has_header);
    EXPECT_EQ(j.snapshot.curtime, 0u);
}

// ── Session ─────────────────────────────────────────────────────────────────

namespace {

// The header a builder returns with its coinbase (none: has_header false).
struct Header {
    std::string prev;
    uint32_t version;
    std::string bits;
    uint32_t curtime;
    uint32_t height;
};

const Header HDR_A{PREV_A, 0x20000002, "207fffff", 1600000000, 100};
const Header HDR_B{PREV_B, 0x20000000, "207ffffe", 1600000150, 101};

struct JobSource : core::stratum::IWorkSource {
    core::stratum::StratumConfig cfg = ltc::default_stratum_config();
    Header tmpl_hdr = HDR_B;                 // get_current_work_template
    bool coinbase = true;                    // the builder returns a coinbase
    std::optional<Header> snapshot_hdr;      // ... with this header

    const core::stratum::StratumConfig& get_stratum_config() const override { return cfg; }
    std::function<uint256()> get_best_share_hash_fn() const override { return [] { return uint256(); }; }
    std::string get_current_gbt_prevhash() const override { return tmpl_hdr.prev; }
    uint64_t get_work_generation() const override { return 1; }
    bool has_merged_chain(uint32_t) const override { return false; }
    void register_stratum_worker(const std::string&, const core::stratum::WorkerInfo&) override {}
    void unregister_stratum_worker(const std::string&) override {}
    void update_stratum_worker(const std::string&, double, double, double, uint64_t, uint64_t, uint64_t) override {}
    nlohmann::json get_current_work_template() const override
    {
        return {{"bits", tmpl_hdr.bits}, {"previousblockhash", tmpl_hdr.prev}, {"version", tmpl_hdr.version},
                {"curtime", tmpl_hdr.curtime}, {"height", tmpl_hdr.height}};
    }
    std::vector<std::string> get_stratum_merkle_branches() const override { return {}; }
    std::pair<std::string, std::string> get_coinbase_parts() const override { return {"01000000", "00000000"}; }
    core::stratum::CoinbaseResult build_connection_coinbase(
        const uint256&, const std::string&, const std::vector<unsigned char>&,
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>&) const override
    {
        core::stratum::CoinbaseResult r;
        if (!coinbase)
            return r;
        r.coinb1 = "01000000";
        r.coinb2 = "00000000";
        if (snapshot_hdr) {
            r.snapshot.has_header = true;
            r.snapshot.gbt_prevhash = snapshot_hdr->prev;
            r.snapshot.header_version = snapshot_hdr->version;
            r.snapshot.block_nbits_hex = snapshot_hdr->bits;
            r.snapshot.curtime = snapshot_hdr->curtime;
            r.snapshot.height = snapshot_hdr->height;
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
    uint32_t get_share_bits() const override { return 0x1d00ffff; }
    uint32_t get_share_max_bits() const override { return 0x207fffff; }
    double compute_share_difficulty(const std::string&, const std::string&, const std::string&, const std::string&,
                                    const std::string&, const std::string&, uint32_t, const std::string&,
                                    const std::string&, const std::vector<std::string>&) const override
    {
        return 0.0;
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
    std::vector<nlohmann::json> notifies;   // every mining.notify's params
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
    // Reads until the response with `id` (id < 0: for `ms`), keeping every
    // mining.notify seen.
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
                    notifies.push_back(j["params"]);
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

// subscribe + authorize; every mining.notify's params seen within 700 ms
// after (the held job's retry is 1 s away).
std::vector<nlohmann::json> session(const std::shared_ptr<JobSource>& ws)
{
    boost::asio::io_context ioc;
    auto guard = boost::asio::make_work_guard(ioc);
    const uint16_t port = free_port();
    auto srv = std::make_unique<core::StratumServer>(ioc, "127.0.0.1", port, ws);
    EXPECT_TRUE(srv->start());
    std::thread io([&] { ioc.run(); });
    std::vector<nlohmann::json> out;
    {
        Client c(port);
        EXPECT_GE(c.fd, 0);
        c.send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
        EXPECT_TRUE(c.wait(1).has_value());
        c.send({{"id", 2}, {"method", "mining.authorize"},
                {"params", {"1BoatSLRHtKNngkdXEeobR76b53LETtpyT", "x"}}});
        EXPECT_TRUE(c.wait(2).has_value());
        c.wait(-1, 700);
        out = c.notifies;
    }
    std::promise<void> done;
    boost::asio::post(ioc, [&] { srv->stop(); done.set_value(); });
    done.get_future().wait();
    guard.reset();
    ioc.stop();
    io.join();
    return out;
}

// One session over a template with this header and a builder returning a
// coinbase with this snapshot header: the last notify's params.
std::optional<nlohmann::json> last_notify(const Header& tmpl, const std::optional<Header>& snap)
{
    auto ws = std::make_shared<JobSource>();
    ws->tmpl_hdr = tmpl;
    ws->snapshot_hdr = snap;
    const auto n = session(ws);
    if (n.empty())
        return std::nullopt;
    return n.back();
}

} // namespace

TEST(LtcStratumJobHeader, TheLtcDefaultRequiresAJobSnapshot)
{
    EXPECT_TRUE(ltc::default_stratum_config().require_job_snapshot);
}

TEST(LtcStratumJobHeader, AJobWithoutItsHeaderIsNotServed)
{
    {
        auto ws = std::make_shared<JobSource>();
        ws->coinbase = false;   // no coinbase: the global coinbase parts are at hand
        EXPECT_TRUE(session(ws).empty()) << "a job from the global coinbase and a separate template";
    }
    {
        auto ws = std::make_shared<JobSource>();
        ws->snapshot_hdr.reset();   // a coinbase without its header
        EXPECT_TRUE(session(ws).empty()) << "a job from a coinbase and a separate template";
    }
}

// The template fetched by the session moved to B; the coinbase was built
// over A: the job is A's header with A's coinbase.
TEST(LtcStratumJobHeader, AServedJobCarriesItsCoinbasesHeader)
{
    const auto a = last_notify(HDR_A, HDR_A);
    const auto b = last_notify(HDR_B, HDR_B);
    const auto mixed = last_notify(HDR_B, HDR_A);
    ASSERT_TRUE(a && b && mixed);
    ASSERT_NE((*a)[1], (*b)[1]) << "the two parents give two prevhashes";
    EXPECT_EQ((*mixed)[1], (*a)[1]) << "prevhash";
    EXPECT_EQ((*mixed)[5], "20000002") << "version";
    EXPECT_EQ((*mixed)[6], "207fffff") << "nbits";
    EXPECT_EQ((*mixed)[7], "5f5e1000") << "ntime";
}
