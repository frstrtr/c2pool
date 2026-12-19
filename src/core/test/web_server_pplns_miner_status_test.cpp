// SPDX-License-Identifier: AGPL-3.0-or-later
//
// #2065 web API (rides core_test):
//
//   GET /pplns/miner/<addr>
//     a miner in the PPLNS window   -> 200, body = rest_pplns_miner(addr)
//     no miner, well-formed address -> 404, body {"error":"miner_not_found","address":addr}
//     no miner, malformed address   -> 400, body {"error":"invalid_address","address":addr}
//                                      (invalid UTF-8 in addr replaced by U+FFFD)
//   "malformed" = the /miner_stats/ rule: not 1..128 chars of [0-9A-Za-z]. A
//   key found in the window is 200 whatever its form.
//
//   /miner_thresholds
//     min_payout, block_subsidy (the node's own coin) are present on every
//     coin; min_payout_ltc / block_subsidy_ltc stay as aliases with equal
//     values; block_subsidy = template coinbasevalue / 1e8 and
//     min_payout = block_subsidy / chain_length.
//
// The status cases run real HTTP requests through WebServer + HttpSession on
// 127.0.0.1.
#include <gtest/gtest.h>

#include <memory>
#include <string>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include <nlohmann/json.hpp>

#include <core/coin/node_iface.hpp>
#include <core/coin/work_view.hpp>
#include <core/web_server.hpp>

namespace {

namespace net   = boost::asio;
namespace beast = boost::beast;
namespace http  = boost::beast::http;
using tcp = boost::asio::ip::tcp;
using Blockchain = c2pool::address::Blockchain;

const std::string kKnown   = "LMinerAddressAAAAAAAAAAAAAAAAAAAAA";
const std::string kUnknown = "LMinerAddressZZZZZZZZZZZZZZZZZZZZZ";
// A window key outside the /miner_stats/ charset (cashaddr-style prefix).
const std::string kOddKey  = "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a";

struct Reply {
    int status = 0;
    std::string body;
};

Reply get(uint16_t port, const std::string& target)
{
    net::io_context ioc;
    tcp::socket sock(ioc);
    sock.connect(tcp::endpoint(net::ip::make_address("127.0.0.1"), port));
    http::request<http::string_body> req{http::verb::get, target, 11};
    req.set(http::field::host, "127.0.0.1");
    http::write(sock, req);
    beast::flat_buffer buffer;
    http::response<http::string_body> res;
    http::read(sock, buffer, res);
    beast::error_code ec;
    sock.shutdown(tcp::socket::shutdown_both, ec);
    return {static_cast<int>(res.result_int()), res.body()};
}

// One share per key in the window; kKnown also has a primary payout.
std::unique_ptr<core::WebServer> make_server(net::io_context& ioc)
{
    auto ws = std::make_unique<core::WebServer>(ioc, "127.0.0.1", 0, false);
    ws->set_stratum_port(0);
    auto* mi = ws->get_mining_interface();
    mi->set_current_payouts_fn([] { return nlohmann::json{{kKnown, 1.25}}; });
    mi->set_sharechain_window_fn([] {
        nlohmann::json shares = nlohmann::json::array();
        shares.push_back({{"h", std::string(64, 'a')}, {"t", 1700000000}, {"s", "share"},
                          {"V", 36}, {"m", kKnown}});
        shares.push_back({{"h", std::string(64, 'b')}, {"t", 1700000030}, {"s", "share"},
                          {"V", 36}, {"m", kOddKey}});
        return nlohmann::json{{"shares", shares}};
    });
    ws->start();
    return ws;
}

struct CoinNode : public core::coin::ICoinNode {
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

void expect_neutral_keys(const nlohmann::json& j, const std::string& ctx)
{
    ASSERT_TRUE(j.contains("min_payout")) << ctx << ": " << j.dump();
    ASSERT_TRUE(j.contains("block_subsidy")) << ctx << ": " << j.dump();
    ASSERT_TRUE(j["min_payout"].is_number()) << ctx;
    ASSERT_TRUE(j["block_subsidy"].is_number()) << ctx;
    ASSERT_TRUE(j.contains("min_payout_ltc")) << ctx << ": the alias stays";
    ASSERT_TRUE(j.contains("block_subsidy_ltc")) << ctx << ": the alias stays";
    EXPECT_EQ(j["min_payout_ltc"], j["min_payout"]) << ctx;
    EXPECT_EQ(j["block_subsidy_ltc"], j["block_subsidy"]) << ctx;
    const double chain_length = j.value("chain_length", 0.0);
    ASSERT_GT(chain_length, 0.0) << ctx;
    EXPECT_EQ(j["min_payout"].get<double>(), j["block_subsidy"].get<double>() / chain_length) << ctx;
}

// The hashrate series is bucketed on the wall clock, so two reads a second
// apart carry different "t" values. Its points and rates must still match.
nlohmann::json without_series_times(nlohmann::json j)
{
    if (j.contains("hashrate_series"))
        for (auto& point : j["hashrate_series"])
            point.erase("t");
    return j;
}

}  // namespace

// ── /pplns/miner/<addr> ─────────────────────────────────────────────────────

TEST(PplnsMinerStatus, KnownMinerIs200WithTheHandlerBody)
{
    net::io_context ioc;
    auto ws = make_server(ioc);
    const auto r = get(ws->bound_port(), "/pplns/miner/" + kKnown);
    EXPECT_EQ(r.status, 200) << r.body;
    const auto j = nlohmann::json::parse(r.body);
    EXPECT_EQ(without_series_times(j),
              without_series_times(ws->get_mining_interface()->rest_pplns_miner(kKnown)));
    EXPECT_FALSE(j.contains("error"));
    EXPECT_EQ(j.value("address", std::string()), kKnown);
    EXPECT_TRUE(j.value("in_window", false));
    EXPECT_EQ(j.value("amount", 0.0), 1.25);
    EXPECT_EQ(j.value("shares_total", 0), 1);
}

TEST(PplnsMinerStatus, KnownKeyOutsideTheAddressCharsetIs200)
{
    net::io_context ioc;
    auto ws = make_server(ioc);
    // ':' URL-encoded; the decoded key is found in the window.
    const auto r = get(ws->bound_port(),
                       "/pplns/miner/bitcoincash%3Aqpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a");
    EXPECT_EQ(r.status, 200) << r.body;
    const auto j = nlohmann::json::parse(r.body);
    EXPECT_FALSE(j.contains("error")) << r.body;
    EXPECT_EQ(j.value("address", std::string()), kOddKey);
    EXPECT_EQ(j.value("shares_total", 0), 1);
}

TEST(PplnsMinerStatus, UnknownMinerIs404WithTheErrorBody)
{
    net::io_context ioc;
    auto ws = make_server(ioc);
    const auto r = get(ws->bound_port(), "/pplns/miner/" + kUnknown);
    EXPECT_EQ(r.status, 404) << r.body;
    EXPECT_EQ(nlohmann::json::parse(r.body),
              (nlohmann::json{{"error", "miner_not_found"}, {"address", kUnknown}}));
}

TEST(PplnsMinerStatus, MalformedAddressIs400InvalidAddress)
{
    net::io_context ioc;
    auto ws = make_server(ioc);
    const uint16_t port = ws->bound_port();

    struct Case { std::string path; nlohmann::json body; };
    const std::string too_long(129, 'a');
    const Case cases[] = {
        {"/pplns/miner/bad%21address",
         {{"error", "invalid_address"}, {"address", "bad!address"}}},
        {"/pplns/miner/L%20space",
         {{"error", "invalid_address"}, {"address", "L space"}}},
        {"/pplns/miner/" + too_long,
         {{"error", "invalid_address"}, {"address", too_long}}},
        {"/pplns/miner/", {{"error", "invalid_address"}, {"address", ""}}},
        // A byte that is not UTF-8: U+FFFD in the body, still 400.
        {"/pplns/miner/L%FFx",
         {{"error", "invalid_address"}, {"address", "L" "\xEF\xBF\xBD" "x"}}},
    };
    for (const auto& c : cases) {
        const auto r = get(port, c.path);
        EXPECT_EQ(r.status, 400) << c.path << " -> " << r.body;
        EXPECT_EQ(nlohmann::json::parse(r.body), c.body) << c.path;
    }
    // 128 chars is the longest well-formed address: unknown -> 404.
    const auto r = get(port, "/pplns/miner/" + std::string(128, 'a'));
    EXPECT_EQ(r.status, 404) << r.body;
}

// ── /miner_thresholds ───────────────────────────────────────────────────────

TEST(MinerThresholdsKeys, NeutralKeysOnEveryCoinAndAliasesEqual)
{
    for (const auto chain : {Blockchain::LITECOIN, Blockchain::DASH, Blockchain::BITCOIN,
                             Blockchain::DIGIBYTE, Blockchain::DOGECOIN}) {
        core::MiningInterface mi{/*testnet=*/true, nullptr, chain};
        expect_neutral_keys(mi.rest_miner_thresholds(),
                            "blockchain " + std::to_string(static_cast<int>(chain)));
    }
}

TEST(MinerThresholdsKeys, NeutralKeysFollowTheTemplate)
{
    CoinNode node;
    core::MiningInterface mi{/*testnet=*/true};
    mi.set_coin_node(&node);
    mi.refresh_work();
    const auto j = mi.rest_miner_thresholds();
    expect_neutral_keys(j, "template 5000000000");
    EXPECT_EQ(j.value("block_subsidy", 0.0), 50.0) << j.dump();
    EXPECT_EQ(j.value("min_payout", 0.0), 50.0 / j.value("chain_length", 0.0)) << j.dump();
}

TEST(MinerThresholdsKeys, ServedOverHttp)
{
    net::io_context ioc;
    auto ws = make_server(ioc);
    const auto r = get(ws->bound_port(), "/miner_thresholds");
    EXPECT_EQ(r.status, 200) << r.body;
    expect_neutral_keys(nlohmann::json::parse(r.body), "GET /miner_thresholds");
}
