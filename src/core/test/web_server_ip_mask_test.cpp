// SPDX-License-Identifier: AGPL-3.0-or-later
//
// #1985: miner and peer IPs are masked for web viewers that are not direct
// local.
//
// /stratum_stats showed every miner's "ip:port" (workers[*].remote_endpoint)
// and grouped them by bare IP (pool.ip_connections / pool.ip_workers keys) to
// any internet viewer. /peer_list, /pings, /peer_versions and
// /peer_txpool_sizes did the same for incoming sharechain peers. The JSON-RPC
// getpeerinfo method (POST on the same port) returned the raw peer list too. Now a viewer that is not
// core::is_direct_local_request() gets "h:" + 8 hex of HMAC-SHA256 with a
// per-process random key instead. The port is dropped, the JSON shape is
// unchanged, and a direct local viewer still sees the raw address.
// getpeerinfo has no viewer context, so it always masks incoming peers.
// /peer_addresses drops incoming peers for a viewer that is not direct local
// instead of masking them (its entries are dial targets). This departs from
// p2pool on purpose, for non-local viewers only.
//
// /broadcaster_status ("peers", "connected_peers") and
// /merged_broadcaster_status ("peers") carry coin peer rows. For a viewer
// that is not direct local every row goes through core::mask_coin_peer_rows():
// the value of an address key (addr, address, addrlocal, addrbind, host, ip,
// endpoint) becomes a token, a host name too, and so does any other string
// value that is an IP literal. "" and "private" are kept. A direct local
// viewer sees the raw rows.
//
// The no-IP checks are scoped: the address-carrying fields must each be a
// token, and the whole-body IPv4 / IPv6 patterns are written so that the
// numeric fields of a real /stratum_stats body (hashrates, difficulties,
// timestamps, rates) never match them.
#include <gtest/gtest.h>

#include <chrono>
#include <memory>
#include <regex>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <nlohmann/json.hpp>

#include <core/ip_mask.hpp>
#include <core/web_server.hpp>
#include <core/uint256.hpp>
#include <c2pool/merged/merged_mining.hpp>

namespace {

namespace net   = boost::asio;
namespace beast = boost::beast;
namespace http  = boost::beast::http;
using tcp = boost::asio::ip::tcp;
using core::MiningInterface;
using Headers = std::vector<std::pair<std::string, std::string>>;

const Headers kProxied{{"X-Forwarded-For", "198.18.0.1"}};

const std::regex kToken("^h:[0-9a-f]{8}$");
// A dotted quad not part of a longer number ("1.5e9" and "0.25" never match).
const std::regex kIpv4("(^|[^0-9.])([0-9]{1,3}\\.){3}[0-9]{1,3}($|[^0-9.])");
// Two colons with only hex digits between them ("2001:db8::5"). In a JSON
// dump every key/value colon is next to a quote, so JSON syntax never matches.
const std::regex kIpv6("[0-9A-Fa-f]*:[0-9A-Fa-f]*:");

bool is_token(const std::string& s) { return std::regex_match(s, kToken); }

std::string fetch(uint16_t port, const std::string& target, const Headers& headers = {})
{
    net::io_context ioc;
    tcp::socket sock(ioc);
    sock.connect(tcp::endpoint(net::ip::make_address("127.0.0.1"), port));
    http::request<http::string_body> req{http::verb::get, target, 11};
    req.set(http::field::host, "127.0.0.1");
    for (const auto& [name, value] : headers)
        req.set(name, value);
    http::write(sock, req);
    beast::flat_buffer buffer;
    http::response<http::string_body> res;
    http::read(sock, buffer, res);
    beast::error_code ec;
    sock.shutdown(tcp::socket::shutdown_both, ec);
    return res.body();
}

std::string post(uint16_t port, const std::string& body, const Headers& headers = {})
{
    net::io_context ioc;
    tcp::socket sock(ioc);
    sock.connect(tcp::endpoint(net::ip::make_address("127.0.0.1"), port));
    http::request<http::string_body> req{http::verb::post, "/", 11};
    req.set(http::field::host, "127.0.0.1");
    req.set(http::field::content_type, "application/json");
    for (const auto& [name, value] : headers)
        req.set(name, value);
    req.body() = body;
    req.prepare_payload();
    http::write(sock, req);
    beast::flat_buffer buffer;
    http::response<http::string_body> res;
    http::read(sock, buffer, res);
    beast::error_code ec;
    sock.shutdown(tcp::socket::shutdown_both, ec);
    return res.body();
}

MiningInterface::WorkerInfo worker(const std::string& name, const std::string& endpoint)
{
    MiningInterface::WorkerInfo w;
    w.username = "LTCpayoutAddr";
    w.worker_name = name;
    w.remote_endpoint = endpoint;
    w.connected_at = std::chrono::steady_clock::now() - std::chrono::seconds(60);
    w.hashrate = 1.5e9;
    w.difficulty = 0.25;
    return w;
}

void register_miners(MiningInterface* mi)
{
    mi->register_stratum_worker("s1", worker("rig1", "203.0.113.7:4321"));
    mi->register_stratum_worker("s2", worker("rig2", "203.0.113.7:4999"));
    mi->register_stratum_worker("s3", worker("rig3", "[2001:db8::5]:3333"));
}

nlohmann::json peers()
{
    return nlohmann::json::array({
        {{"address", "198.51.100.9:40312"}, {"incoming", true}, {"version", "c2pool"},
         {"ping_ms", 12.0}, {"txpool_size", 3}},
        {{"address", "192.0.2.4:9326"}, {"incoming", false}, {"version", "p2pool"},
         {"ping_ms", 40.0}, {"txpool_size", 5}},
        {{"address", "198.51.100.77:50000"}, {"version", "unknown-direction"}},
    });
}

std::set<std::string> keys(const nlohmann::json& j)
{
    std::set<std::string> out;
    for (auto it = j.begin(); it != j.end(); ++it)
        out.insert(it.key());
    return out;
}

}  // namespace

// ── the token ───────────────────────────────────────────────────────────────

// RFC 4231 test case 2 pins the HMAC-SHA256 underneath the token.
TEST(IpMask, TokenIsTruncatedHmacSha256)
{
    const std::string key = "Jefe";
    EXPECT_EQ(core::mask_host_with_key(
                  reinterpret_cast<const unsigned char*>(key.data()), key.size(),
                  "what do ya want for nothing?"),
              "h:5bdcc146");
}

TEST(IpMask, PortDroppedAndFamiliesNormalised)
{
    const auto a = core::mask_ip_endpoint("203.0.113.7:4321");
    EXPECT_TRUE(is_token(a)) << a;
    EXPECT_EQ(a, core::mask_ip_endpoint("203.0.113.7:4999"));
    EXPECT_EQ(a, core::mask_ip_endpoint("203.0.113.7"));
    EXPECT_NE(a, core::mask_ip_endpoint("203.0.113.8:4321"));

    const auto b = core::mask_ip_endpoint("[2001:db8::5]:3333");
    EXPECT_TRUE(is_token(b)) << b;
    EXPECT_EQ(b, core::mask_ip_endpoint("2001:db8::5"));
    EXPECT_NE(a, b);
}

TEST(IpMask, IpLiteralDetection)
{
    EXPECT_TRUE(core::is_ip_endpoint("203.0.113.7"));
    EXPECT_TRUE(core::is_ip_endpoint("203.0.113.7:3333"));
    EXPECT_TRUE(core::is_ip_endpoint("[2001:db8::5]:3333"));
    EXPECT_TRUE(core::is_ip_endpoint("2001:db8::5"));
    EXPECT_FALSE(core::is_ip_endpoint("LTCpayoutAddr"));
    EXPECT_FALSE(core::is_ip_endpoint("LTCpayoutAddr.rig1"));
    EXPECT_FALSE(core::is_ip_endpoint(""));
}

// The whole-body patterns: they find real IP literals and do not fire on the
// numeric fields of a /stratum_stats body.
TEST(IpMask, BodyPatternsOnlyMatchAddresses)
{
    EXPECT_TRUE(std::regex_search(std::string(R"({"remote_endpoint":"203.0.113.7:4321"})"), kIpv4));
    EXPECT_TRUE(std::regex_search(std::string(R"({"203.0.113.7":2})"), kIpv4));
    EXPECT_TRUE(std::regex_search(std::string(R"({"remote_endpoint":"[2001:db8::5]:3333"})"), kIpv6));
    const std::string numeric =
        R"({"hash_rate":1500000000.0,"difficulty":0.25,"rtt_ms":12.5,)"
        R"("first_seen":1791600000,"submission_rate":0.0123,"uptime":3600.0,)"
        R"("connection_difficulties":[0.25,1.0],"remote_endpoint":"h:5bdcc146"})";
    EXPECT_FALSE(std::regex_search(numeric, kIpv4));
    EXPECT_FALSE(std::regex_search(numeric, kIpv6));
}

// ── /stratum_stats over real HTTP ───────────────────────────────────────────

TEST(IpMask, StratumStatsMaskedForProxiedViewer)
{
    net::io_context ioc;
    core::WebServer ws(ioc, "127.0.0.1", 0, false);
    ws.set_stratum_port(0);
    register_miners(ws.get_mining_interface());
    ws.start();
    const uint16_t port = ws.bound_port();

    const std::string body = fetch(port, "/stratum_stats", kProxied);
    EXPECT_EQ(body.find("203.0.113.7"), std::string::npos) << body;
    EXPECT_EQ(body.find("2001:db8"), std::string::npos) << body;
    EXPECT_FALSE(std::regex_search(body, kIpv4)) << body;
    EXPECT_FALSE(std::regex_search(body, kIpv6)) << body;

    const auto j = nlohmann::json::parse(body);
    ASSERT_EQ(j["workers"].size(), 3u);
    for (const auto& [name, w] : j["workers"].items())
        EXPECT_TRUE(is_token(w["remote_endpoint"].get<std::string>())) << name;

    // Per-IP grouping survives: two connections from one host, one from another.
    const auto& conns = j["pool"]["ip_connections"];
    ASSERT_EQ(conns.size(), 2u);
    for (const auto& [ip, n] : conns.items())
        EXPECT_TRUE(is_token(ip)) << ip;
    EXPECT_EQ(conns.at(core::mask_ip_endpoint("203.0.113.7")), 2);
    EXPECT_EQ(conns.at(core::mask_ip_endpoint("2001:db8::5")), 1);
    for (const auto& [ip, n] : j["pool"]["ip_workers"].items())
        EXPECT_TRUE(is_token(ip)) << ip;
}

TEST(IpMask, StratumStatsRawForDirectLocalViewerAndSameShape)
{
    net::io_context ioc;
    core::WebServer ws(ioc, "127.0.0.1", 0, false);
    ws.set_stratum_port(0);
    register_miners(ws.get_mining_interface());
    ws.start();
    const uint16_t port = ws.bound_port();

    const auto local = nlohmann::json::parse(fetch(port, "/stratum_stats"));
    const auto proxied = nlohmann::json::parse(fetch(port, "/stratum_stats", kProxied));

    EXPECT_EQ(local["workers"]["LTCpayoutAddr.rig1"]["remote_endpoint"], "203.0.113.7:4321");
    EXPECT_EQ(local["workers"]["LTCpayoutAddr.rig3"]["remote_endpoint"], "[2001:db8::5]:3333");
    EXPECT_EQ(local["pool"]["ip_connections"]["203.0.113.7"], 2);

    // The whole-body patterns, checked on this real serializer output: they
    // find the raw addresses, and nothing once the address fields are removed.
    EXPECT_TRUE(std::regex_search(local.dump(), kIpv4));
    EXPECT_TRUE(std::regex_search(local.dump(), kIpv6));
    auto stripped = local;
    stripped["pool"].erase("ip_connections");
    stripped["pool"].erase("ip_workers");
    for (auto& [name, w] : stripped["workers"].items())
        w.erase("remote_endpoint");
    EXPECT_FALSE(std::regex_search(stripped.dump(), kIpv4)) << stripped.dump();
    EXPECT_FALSE(std::regex_search(stripped.dump(), kIpv6)) << stripped.dump();

    EXPECT_EQ(keys(local), keys(proxied));
    EXPECT_EQ(keys(local["pool"]), keys(proxied["pool"]));
    EXPECT_EQ(keys(local["workers"]), keys(proxied["workers"]));
    for (const auto& [name, w] : local["workers"].items())
        EXPECT_EQ(keys(w), keys(proxied["workers"][name])) << name;
}

// stratum.html rates each IP by connections per worker ("~1 conn per worker" =
// normal multi-rig farm). A farm behind one NAT that pays every rig to one
// address, told apart by the worker suffix, has as many workers as rigs.
TEST(IpMask, StratumStatsCountsWorkersPerIpByWorkerName)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::LITECOIN);
    for (int i = 1; i <= 25; ++i)
        mi.register_stratum_worker("f" + std::to_string(i),
                                   worker("D" + std::to_string(i),
                                          "198.51.100.20:" + std::to_string(1200 + i)));
    // D1 keeps a second connection open, like a rig reconnecting.
    mi.register_stratum_worker("f1b", worker("D1", "198.51.100.20:1999"));
    // A worker with no suffix counts by its address.
    auto bare = worker("", "192.0.2.50:4000");
    bare.username = "OtherAddr";
    mi.register_stratum_worker("b1", bare);

    const auto j = mi.rest_stratum_stats(/*reveal_ips=*/true);
    EXPECT_EQ(j["pool"]["ip_connections"]["198.51.100.20"], 26);
    EXPECT_EQ(j["pool"]["ip_workers"]["198.51.100.20"], 25)
        << "one address, 25 worker suffixes = 25 workers, not 1";
    EXPECT_EQ(j["pool"]["ip_workers"]["192.0.2.50"], 1);
    EXPECT_EQ(j["pool"]["unique_addresses"], 2) << "unique_addresses still counts payout addresses";

    // Masked view: same counts under the token keys.
    const auto m = mi.rest_stratum_stats(/*reveal_ips=*/false);
    EXPECT_EQ(m["pool"]["ip_workers"][core::mask_ip_endpoint("198.51.100.20")], 25);
}

// Fail closed: a caller that does not say who is viewing gets tokens.
TEST(IpMask, StratumStatsDefaultIsMasked)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::LITECOIN);
    register_miners(&mi);
    const auto j = mi.rest_stratum_stats();
    EXPECT_TRUE(is_token(j["workers"]["LTCpayoutAddr.rig1"]["remote_endpoint"].get<std::string>()));
}

// ── peer views: incoming masked, outgoing kept ──────────────────────────────

TEST(IpMask, PeerViewsMaskIncomingOnly)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::LITECOIN);
    mi.set_peer_info_fn([] { return peers(); });

    const auto list = mi.rest_peer_list(/*reveal_ips=*/false);
    ASSERT_EQ(list.size(), 3u);
    EXPECT_EQ(list[0]["address"], core::mask_ip_endpoint("198.51.100.9"));
    EXPECT_EQ(list[1]["address"], "192.0.2.4:9326");  // outgoing: a public node we dialed
    EXPECT_TRUE(is_token(list[2]["address"].get<std::string>()));  // no flag: fail closed
    EXPECT_EQ(list[0]["version"], "c2pool");

    for (const auto& view : {mi.rest_pings(false), mi.rest_peer_versions(false),
                             mi.rest_peer_txpool_sizes(false)}) {
        EXPECT_EQ(view.dump().find("198.51.100."), std::string::npos) << view.dump();
        EXPECT_TRUE(view.contains("192.0.2.4:9326")) << view.dump();
    }
    EXPECT_EQ(mi.rest_pings(false)[core::mask_ip_endpoint("198.51.100.9")], 12.0);

    const auto raw = mi.rest_peer_list(/*reveal_ips=*/true);
    EXPECT_EQ(raw[0]["address"], "198.51.100.9:40312");
    EXPECT_TRUE(mi.rest_pings(true).contains("198.51.100.9:40312"));

    // /peer_addresses departs from p2pool on purpose, for non-local viewers
    // only: incoming and unflagged peers are dropped, outgoing peers are kept.
    const auto pub = mi.rest_peer_addresses(/*reveal_ips=*/false);
    EXPECT_EQ(pub, "192.0.2.4:9326");
    EXPECT_EQ(pub.find("198.51.100.9:40312"), std::string::npos);
    EXPECT_EQ(mi.rest_peer_addresses(), pub);  // default is the non-local view
    const auto local = mi.rest_peer_addresses(/*reveal_ips=*/true);
    EXPECT_NE(local.find("198.51.100.9:40312"), std::string::npos);
    EXPECT_NE(local.find("192.0.2.4:9326"), std::string::npos);
    EXPECT_NE(local.find("198.51.100.77:50000"), std::string::npos);
}

// ── JSON-RPC getpeerinfo: no viewer context, always masked ──────────────────

TEST(IpMask, RpcGetPeerInfoAlwaysMasksIncoming)
{
    net::io_context ioc;
    core::WebServer ws(ioc, "127.0.0.1", 0, false);
    ws.set_stratum_port(0);
    ws.get_mining_interface()->set_peer_info_fn([] { return peers(); });
    ws.start();
    const uint16_t port = ws.bound_port();
    const std::string rpc = R"({"jsonrpc":"2.0","id":1,"method":"getpeerinfo","params":[]})";

    // Proxied and direct-local callers get the same masked list: the RPC path
    // never reveals.
    for (const auto& headers : {kProxied, Headers{}}) {
        const std::string body = post(port, rpc, headers);
        EXPECT_EQ(body.find("198.51.100."), std::string::npos) << body;
        const auto result = nlohmann::json::parse(body).at("result");
        ASSERT_EQ(result.size(), 3u) << body;
        EXPECT_EQ(result[0]["address"], core::mask_ip_endpoint("198.51.100.9"));
        EXPECT_EQ(result[1]["address"], "192.0.2.4:9326");  // outgoing, as /peer_list
        EXPECT_TRUE(is_token(result[2]["address"].get<std::string>()));
    }

    // With only incoming and unflagged peers, no IP literal is left anywhere.
    ws.get_mining_interface()->set_peer_info_fn([] {
        auto p = peers();
        p.erase(1);
        p.push_back({{"address", "[2001:db8::9]:40000"}, {"incoming", true}});
        return p;
    });
    const std::string body = post(port, rpc, kProxied);
    EXPECT_FALSE(std::regex_search(body, kIpv4)) << body;
    EXPECT_FALSE(std::regex_search(body, kIpv6)) << body;
    EXPECT_EQ(nlohmann::json::parse(body).at("result").size(), 3u) << body;
}

// ── coin peer rows: /broadcaster_status, /merged_broadcaster_status ─────────

namespace {

// Each raw address of the coin peer fixtures below, as a body would show it.
const std::vector<std::string> kCoinRaw{
    "203.0.113.", "2001:db8", "seed.example.org", "192.0.2.44"};

// No raw address in `body`: none of `raws`, no IPv4 / IPv6 literal.
void expect_no_raw(const std::string& body, const std::vector<std::string>& raws)
{
    for (const auto& r : raws)
        EXPECT_EQ(body.find(r), std::string::npos) << r << " in " << body;
    EXPECT_FALSE(std::regex_search(body, kIpv4)) << body;
    EXPECT_FALSE(std::regex_search(body, kIpv6)) << body;
}

// The coin peer list (set_coin_peer_info_fn): the "peers" of the non-merged
// /broadcaster_status path.
nlohmann::json coin_peer_info()
{
    return nlohmann::json::array({
        {{"addr", "203.0.113.7:9999"}, {"subver", "/Dash Core:24.0.3/"},
         {"startingheight", 2588000}, {"conntime", 1791600000}, {"connected", true}},
        {{"addr", "[2001:db8::5]:9999"}, {"subver", "/Dash Core:24.0.3/"},
         {"startingheight", 2588001}, {"conntime", 1791600100}, {"connected", true}},
    });
}

// The lane's header-sync snapshot (set_coin_sync_status_fn). Its peers become
// "connected_peers", and "peers" too when no other source filled that key.
nlohmann::json coin_sync_status()
{
    return nlohmann::json{
        {"header_height", 2588000},
        {"target_height", 2588002},
        {"peers", nlohmann::json::array({
            // Pinned with --coin-p2p-connect, by address and by host name.
            {{"addr", "203.0.113.9:9999"}, {"subver", "/Dash Core:24.0.3/"},
             {"startingheight", 2588002}, {"connected", true}},
            {{"addr", "seed.example.org:9999"}, {"startingheight", 2588002}, {"connected", true}},
            {{"addr", "192.0.2.44:9999"}, {"startingheight", 2587990}, {"connected", false}},
        })},
    };
}

// A merged chain backend with no daemon behind it: one DOGE chain, so the
// merged manager has_chains().
struct AuxStub : c2pool::merged::IAuxChainBackend {
    c2pool::merged::AuxChainConfig cfg;
    AuxStub()
    {
        cfg.symbol = "DOGE";
        cfg.chain_id = 98;
        cfg.multiaddress = true;
    }
    c2pool::merged::AuxWork get_work_template() override
    {
        c2pool::merged::AuxWork w;
        w.chain_id = 98;
        w.height = 5'000'001;
        return w;
    }
    c2pool::merged::AuxWork create_aux_block(const std::string&) override { return get_work_template(); }
    bool connect() override { return true; }
    bool submit_block(const std::string&) override { return true; }
    bool submit_aux_block(const uint256&, const std::string&) override { return true; }
    std::string get_block_hex(const std::string&) override { return {}; }
    std::string get_best_block_hash() override { return {}; }
    std::vector<NetService> getpeerinfo() override { return {}; }
    const c2pool::merged::AuxChainConfig& config() const override { return cfg; }
};

// set_doge_peer_info_fn: the "peers" of /merged_broadcaster_status.
nlohmann::json doge_peer_info()
{
    return nlohmann::json::array({
        {{"addr", "203.0.113.21:22556"}, {"subver", "/Shibetoshi:1.14.9/"},
         {"startingheight", 5000001}, {"connected", true}},
        {{"addr", "[2001:db8::22]:22556"}, {"subver", "/Shibetoshi:1.14.9/"}, {"connected", true}},
    });
}

// set_ltc_peer_info_fn: the "peers" of the merged-mining /broadcaster_status path.
nlohmann::json ltc_peer_info()
{
    return nlohmann::json::array({
        {{"addr", "203.0.113.31:9333"}, {"subver", "/LitecoinCore:0.21.4/"}, {"connected", true}},
    });
}

}  // namespace

// The helper: an address key masks its value (a host name too), another key
// masks a value that is an IP literal; "", "private", non-string values,
// non-object rows and a value that is not an array are left as they are.
TEST(IpMask, CoinPeerRowsMaskAddressKeysAndIpValues)
{
    nlohmann::json rows = nlohmann::json::array({
        {{"addr", "203.0.113.7:9999"}, {"subver", "/Dash Core:24.0.3/"},
         {"startingheight", 2588000}, {"conntime", 1791600000}, {"connected", true}},
        {{"addr", "[2001:db8::5]:9999"}, {"connected", true}},
        {{"addr", "seed.example.org:9999"}, {"connected", true}},
        {{"address", "192.0.2.10:9999"}, {"addrlocal", "192.0.2.11:50000"},
         {"addrbind", "192.0.2.12:50001"}, {"host", "192.0.2.13"}, {"ip", "192.0.2.14"},
         {"endpoint", "[2001:db8::14]:9999"}},
        {{"peer", "198.51.100.15:9999"}, {"network", "ipv4"}},
        {{"addr", "private"}, {"address", ""}, {"host", 7}, {"ip", nullptr},
         {"endpoint", false}, {"addrlocal", nlohmann::json::array({1, 2})}},
        "a text row",
        42,
    });
    const nlohmann::json before = rows;
    core::mask_coin_peer_rows(rows);

    ASSERT_EQ(rows.size(), before.size());
    EXPECT_EQ(rows[0]["addr"], core::mask_ip_endpoint("203.0.113.7"));
    EXPECT_EQ(rows[1]["addr"], core::mask_ip_endpoint("2001:db8::5"));
    // A host name under an address key: masked by its key.
    EXPECT_EQ(rows[2]["addr"], core::mask_ip_endpoint("seed.example.org"));
    EXPECT_EQ(rows[3]["address"], core::mask_ip_endpoint("192.0.2.10"));
    EXPECT_EQ(rows[3]["addrlocal"], core::mask_ip_endpoint("192.0.2.11"));
    EXPECT_EQ(rows[3]["addrbind"], core::mask_ip_endpoint("192.0.2.12"));
    EXPECT_EQ(rows[3]["host"], core::mask_ip_endpoint("192.0.2.13"));
    EXPECT_EQ(rows[3]["ip"], core::mask_ip_endpoint("192.0.2.14"));
    EXPECT_EQ(rows[3]["endpoint"], core::mask_ip_endpoint("2001:db8::14"));
    // Not an address key: masked because the value is an IP literal.
    EXPECT_EQ(rows[4]["peer"], core::mask_ip_endpoint("198.51.100.15"));
    const std::vector<std::pair<std::size_t, std::string>> masked_fields{
        {0, "addr"}, {1, "addr"}, {2, "addr"}, {3, "address"}, {3, "addrlocal"},
        {3, "addrbind"}, {3, "host"}, {3, "ip"}, {3, "endpoint"}, {4, "peer"}};
    for (const auto& [i, key] : masked_fields)
        EXPECT_TRUE(is_token(rows[i][key].get<std::string>())) << i << " " << key;

    // Values that are not addresses are unchanged.
    EXPECT_EQ(rows[0]["subver"], "/Dash Core:24.0.3/");
    EXPECT_EQ(rows[0]["startingheight"], 2588000);
    EXPECT_EQ(rows[0]["conntime"], 1791600000);
    EXPECT_EQ(rows[0]["connected"], true);
    EXPECT_EQ(rows[4]["network"], "ipv4");
    // "private", "", non-string values: kept.
    EXPECT_EQ(rows[5], before[5]);
    // Rows that are not objects: kept.
    EXPECT_EQ(rows[6], "a text row");
    EXPECT_EQ(rows[7], 42);
    for (std::size_t i = 0; i < 6; ++i)
        EXPECT_EQ(keys(rows[i]), keys(before[i])) << i;

    expect_no_raw(rows.dump(), {"203.0.113.7", "2001:db8", "seed.example.org", "192.0.2.1",
                                "198.51.100.15"});

    // A row that is not an object is left as it is, whatever it holds.
    nlohmann::json bare = nlohmann::json::array({"203.0.113.7:9999"});
    core::mask_coin_peer_rows(bare);
    EXPECT_EQ(bare[0], "203.0.113.7:9999");

    // A value that is not an array: no-op.
    const std::vector<nlohmann::json> not_arrays{
        nlohmann::json{{"addr", "203.0.113.7:9999"}}, nlohmann::json("203.0.113.7:9999"),
        nlohmann::json(nullptr), nlohmann::json(5)};
    for (const auto& was : not_arrays) {
        nlohmann::json v = was;
        core::mask_coin_peer_rows(v);
        EXPECT_EQ(v, was);
    }
}

// /broadcaster_status over real HTTP, non-merged path: "peers" from the coin
// peer list, "connected_peers" from the header-sync rows. A proxied viewer
// gets a token in every address field, pinned peers and a host name included.
TEST(IpMask, BroadcasterStatusMaskedForProxiedViewer)
{
    net::io_context ioc;
    core::WebServer ws(ioc, "127.0.0.1", 0, false);
    ws.set_stratum_port(0);
    auto* mi = ws.get_mining_interface();
    mi->set_coin_peer_info_fn([] { return coin_peer_info(); });
    mi->set_coin_sync_status_fn([] { return coin_sync_status(); });
    ws.start();
    const uint16_t port = ws.bound_port();

    const std::string body = fetch(port, "/broadcaster_status", kProxied);
    expect_no_raw(body, kCoinRaw);

    const auto j = nlohmann::json::parse(body);
    ASSERT_EQ(j["peers"].size(), 2u) << body;
    EXPECT_EQ(j["peers"][0]["addr"], core::mask_ip_endpoint("203.0.113.7"));
    EXPECT_EQ(j["peers"][1]["addr"], core::mask_ip_endpoint("2001:db8::5"));
    EXPECT_EQ(j["peers"][0]["subver"], "/Dash Core:24.0.3/");
    EXPECT_EQ(j["peers"][0]["startingheight"], 2588000);
    EXPECT_EQ(j["peers"][0]["connected"], true);

    ASSERT_EQ(j["connected_peers"].size(), 3u) << body;
    EXPECT_EQ(j["connected_peers"][0]["addr"], core::mask_ip_endpoint("203.0.113.9"));
    EXPECT_EQ(j["connected_peers"][1]["addr"], core::mask_ip_endpoint("seed.example.org"));
    EXPECT_EQ(j["connected_peers"][2]["addr"], core::mask_ip_endpoint("192.0.2.44"));
    EXPECT_EQ(j["connected_peers"][2]["connected"], false);

    for (const char* arr : {"peers", "connected_peers"})
        for (const auto& row : j[arr])
            EXPECT_TRUE(is_token(row["addr"].get<std::string>())) << arr << " " << row.dump();
    EXPECT_EQ(j["running"], true);
    EXPECT_EQ(j["target_height"], 2588002);
}

TEST(IpMask, BroadcasterStatusRawForDirectLocalViewerAndSameShape)
{
    net::io_context ioc;
    core::WebServer ws(ioc, "127.0.0.1", 0, false);
    ws.set_stratum_port(0);
    auto* mi = ws.get_mining_interface();
    mi->set_coin_peer_info_fn([] { return coin_peer_info(); });
    mi->set_coin_sync_status_fn([] { return coin_sync_status(); });
    ws.start();
    const uint16_t port = ws.bound_port();

    const std::string body = fetch(port, "/broadcaster_status");
    for (const char* raw : {"203.0.113.7:9999", "[2001:db8::5]:9999", "203.0.113.9:9999",
                            "seed.example.org:9999", "192.0.2.44:9999"})
        EXPECT_NE(body.find(raw), std::string::npos) << raw << " " << body;

    const auto local = nlohmann::json::parse(body);
    const auto proxied = nlohmann::json::parse(fetch(port, "/broadcaster_status", kProxied));
    EXPECT_EQ(local["peers"][0]["addr"], "203.0.113.7:9999");
    EXPECT_EQ(local["peers"][1]["addr"], "[2001:db8::5]:9999");
    EXPECT_EQ(local["connected_peers"][0]["addr"], "203.0.113.9:9999");
    EXPECT_EQ(local["connected_peers"][1]["addr"], "seed.example.org:9999");

    // Same shape; only the address values differ.
    EXPECT_EQ(keys(local), keys(proxied));
    auto unmasked = proxied;
    for (const char* arr : {"peers", "connected_peers"}) {
        ASSERT_EQ(local[arr].size(), proxied[arr].size()) << arr;
        for (std::size_t i = 0; i < local[arr].size(); ++i) {
            EXPECT_EQ(keys(local[arr][i]), keys(proxied[arr][i])) << arr << " " << i;
            unmasked[arr][i]["addr"] = local[arr][i]["addr"];
        }
    }
    EXPECT_EQ(unmasked, local);
}

// A coin peer row on a stratum port (7903) is masked the same way for a
// viewer that is not direct local: the port is dropped, the token is the
// host's token on any port.
TEST(IpMask, BroadcasterStatusMasksCoinPeerOnStratumPort)
{
    net::io_context ioc;
    core::WebServer ws(ioc, "127.0.0.1", 0, false);
    ws.set_stratum_port(0);
    ws.get_mining_interface()->set_coin_peer_info_fn([] {
        return nlohmann::json::array({
            {{"addr", "198.51.100.4:7903"}, {"subver", "/c2pool/"}, {"connected", true}},
            {{"addr", "198.51.100.4:9999"}, {"connected", true}},
        });
    });
    ws.start();
    const uint16_t port = ws.bound_port();

    const std::string body = fetch(port, "/broadcaster_status", kProxied);
    expect_no_raw(body, {"198.51.100.4"});
    const auto j = nlohmann::json::parse(body);
    ASSERT_EQ(j["peers"].size(), 2u) << body;
    EXPECT_EQ(j["peers"][0]["addr"], core::mask_ip_endpoint("198.51.100.4"));
    EXPECT_EQ(j["peers"][0]["addr"], j["peers"][1]["addr"]);
    EXPECT_TRUE(is_token(j["peers"][0]["addr"].get<std::string>()));
    EXPECT_EQ(j["peers"][0]["subver"], "/c2pool/");

    const auto local = nlohmann::json::parse(fetch(port, "/broadcaster_status"));
    EXPECT_EQ(local["peers"][0]["addr"], "198.51.100.4:7903");
}

// Fail closed: a caller that does not say who is viewing gets tokens. With
// only the header-sync provider wired, "peers" and "connected_peers" are both
// the rows augment_with_coin_sync_status() adds; both are masked.
TEST(IpMask, BroadcasterStatusDefaultIsMasked)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::LITECOIN);
    mi.set_coin_sync_status_fn([] { return coin_sync_status(); });

    const auto def = mi.rest_broadcaster_status();
    EXPECT_EQ(def, mi.rest_broadcaster_status(/*reveal_ips=*/false));
    expect_no_raw(def.dump(), kCoinRaw);
    for (const char* arr : {"peers", "connected_peers"}) {
        ASSERT_EQ(def[arr].size(), 3u) << arr << " " << def.dump();
        EXPECT_EQ(def[arr][0]["addr"], core::mask_ip_endpoint("203.0.113.9")) << arr;
        EXPECT_EQ(def[arr][1]["addr"], core::mask_ip_endpoint("seed.example.org")) << arr;
        EXPECT_EQ(def[arr][2]["addr"], core::mask_ip_endpoint("192.0.2.44")) << arr;
    }
    EXPECT_EQ(def["running"], true);

    const auto raw = mi.rest_broadcaster_status(/*reveal_ips=*/true);
    for (const char* arr : {"peers", "connected_peers"}) {
        ASSERT_EQ(raw[arr].size(), 3u) << arr;
        EXPECT_EQ(raw[arr][0]["addr"], "203.0.113.9:9999") << arr;
        EXPECT_EQ(raw[arr][1]["addr"], "seed.example.org:9999") << arr;
        EXPECT_EQ(raw[arr][2]["addr"], "192.0.2.44:9999") << arr;
    }
}

// /merged_broadcaster_status over real HTTP with a merged manager: the DOGE
// peer rows are masked for a proxied viewer and raw for a direct local one.
// The merged-mining path of /broadcaster_status masks the parent coin rows.
TEST(IpMask, MergedBroadcasterStatusMaskedForProxiedViewer)
{
    net::io_context ioc;
    c2pool::merged::MergedMiningManager mm(ioc);
    {
        auto b = std::make_unique<AuxStub>();
        const auto cfg = b->cfg;
        mm.add_chain(cfg, std::move(b));
    }
    ASSERT_TRUE(mm.has_chains());

    core::WebServer ws(ioc, "127.0.0.1", 0, false);
    ws.set_stratum_port(0);
    auto* mi = ws.get_mining_interface();
    mi->set_merged_mining_manager(&mm);
    mi->set_doge_peer_info_fn([] { return doge_peer_info(); });
    mi->set_ltc_peer_info_fn([] { return ltc_peer_info(); });
    ws.start();
    const uint16_t port = ws.bound_port();

    const std::string body = fetch(port, "/merged_broadcaster_status", kProxied);
    expect_no_raw(body, {"203.0.113.21", "2001:db8::22"});
    const auto j = nlohmann::json::parse(body);
    ASSERT_EQ(j["peers"].size(), 2u) << body;
    EXPECT_EQ(j["peers"][0]["addr"], core::mask_ip_endpoint("203.0.113.21"));
    EXPECT_EQ(j["peers"][1]["addr"], core::mask_ip_endpoint("2001:db8::22"));
    EXPECT_EQ(j["peers"][0]["subver"], "/Shibetoshi:1.14.9/");
    EXPECT_EQ(j["peers"][0]["startingheight"], 5000001);
    EXPECT_TRUE(j["chains"].contains("DOGE")) << body;

    const std::string local_body = fetch(port, "/merged_broadcaster_status");
    const auto local = nlohmann::json::parse(local_body);
    EXPECT_EQ(local["peers"][0]["addr"], "203.0.113.21:22556") << local_body;
    EXPECT_EQ(local["peers"][1]["addr"], "[2001:db8::22]:22556") << local_body;
    EXPECT_EQ(keys(local), keys(j));

    // The default argument is the masked view.
    const auto def = mi->rest_merged_broadcaster_status();
    EXPECT_EQ(def, mi->rest_merged_broadcaster_status(/*reveal_ips=*/false));
    EXPECT_EQ(def["peers"][0]["addr"], core::mask_ip_endpoint("203.0.113.21"));
    EXPECT_EQ(mi->rest_merged_broadcaster_status(/*reveal_ips=*/true)["peers"][0]["addr"],
              "203.0.113.21:22556");

    const std::string parent = fetch(port, "/broadcaster_status", kProxied);
    expect_no_raw(parent, {"203.0.113.31"});
    EXPECT_EQ(nlohmann::json::parse(parent)["peers"][0]["addr"],
              core::mask_ip_endpoint("203.0.113.31"));
    EXPECT_NE(fetch(port, "/broadcaster_status").find("203.0.113.31:9333"), std::string::npos);
}
