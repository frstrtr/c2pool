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
// that is not direct local every row goes through core::mask_coin_peer_rows(),
// at every depth: the string value of an address key (addr, address,
// addrlocal, addrbind, host, ip, endpoint, peer, remote) becomes a token, a
// host name too, and so does any other string that names a peer (an IP
// endpoint, "name:port", an onion endpoint, "<b32>.b32.i2p:0"); a value under
// an address key that is not a string is null; an object key that names a
// peer becomes a token. "" and "private" are kept. A direct local viewer sees
// the raw rows; a viewer on a non-loopback address with no proxy header gets
// the masked rows.
//
// The no-IP checks are scoped: the address-carrying fields must each be a
// token, and the whole-body IPv4 / IPv6 patterns are written so that the
// numeric fields of a real /stratum_stats body (hashrates, difficulties,
// timestamps, rates) never match them.
#include <gtest/gtest.h>

#include <cctype>
#include <chrono>
#include <memory>
#include <regex>
#include <set>
#include <string>
#include <utility>
#include <vector>

#ifndef _WIN32
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#endif

#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <nlohmann/json.hpp>

#include "web_local_auth_test_util.hpp"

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
// A request of this host with a wrong node token: the proxied viewer's answer.
const Headers kWrongToken{{"Authorization", "none"}};

const std::regex kToken("^h:[0-9a-f]{8}$");
// A dotted quad not part of a longer number ("1.5e9" and "0.25" never match).
const std::regex kIpv4("(^|[^0-9.])([0-9]{1,3}\\.){3}[0-9]{1,3}($|[^0-9.])");
// Two colons with only hex digits between them ("2001:db8::5"). In a JSON
// dump every key/value colon is next to a quote, so JSON syntax never matches.
const std::regex kIpv6("[0-9A-Fa-f]*:[0-9A-Fa-f]*:");

bool is_token(const std::string& s) { return std::regex_match(s, kToken); }

// GET `target` from a server on `ip`. The client connects to `ip`, so the
// server sees `ip` as the peer address.
std::string fetch_at(const std::string& ip, uint16_t port, const std::string& target,
                     const Headers& headers = {})
{
    net::io_context ioc;
    tcp::socket sock(ioc);
    sock.connect(tcp::endpoint(net::ip::make_address(ip), port));
    http::request<http::string_body> req{http::verb::get, target, 11};
    req.set(http::field::host, ip);
    req.set(http::field::authorization, core::test::node_token_header());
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

std::string fetch(uint16_t port, const std::string& target, const Headers& headers = {})
{
    return fetch_at("127.0.0.1", port, target, headers);
}

// A non-loopback IPv4 address of this host, or "" when there is none (a
// network-less container): the tests that need one then skip.
std::string this_host_non_loopback_ipv4()
{
#ifndef _WIN32
    ifaddrs* ifs = nullptr;
    if (getifaddrs(&ifs) != 0)
        return "";
    std::string out;
    for (ifaddrs* i = ifs; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET)
            continue;
        if ((i->ifa_flags & IFF_LOOPBACK) || !(i->ifa_flags & IFF_UP))
            continue;
        char buf[INET_ADDRSTRLEN] = {};
        const auto* sin = reinterpret_cast<const sockaddr_in*>(i->ifa_addr);
        if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
            out = buf;
            break;
        }
    }
    freeifaddrs(ifs);
    return out;
#else
    return "";
#endif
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

    // An unbracketed "v6:port" that is not itself an IPv6 literal: the port
    // is dropped as for the bracketed form.
    EXPECT_EQ(core::mask_ip_endpoint("2001:db8::22:22556"),
              core::mask_ip_endpoint("[2001:db8::22]:22556"));
    EXPECT_EQ(core::mask_ip_endpoint("2001:db8:1:2:3:4:5:6:9999"),
              core::mask_ip_endpoint("2001:db8:1:2:3:4:5:6"));
}

TEST(IpMask, IpLiteralDetection)
{
    EXPECT_TRUE(core::is_ip_endpoint("203.0.113.7"));
    EXPECT_TRUE(core::is_ip_endpoint("203.0.113.7:3333"));
    EXPECT_TRUE(core::is_ip_endpoint("[2001:db8::5]:3333"));
    EXPECT_TRUE(core::is_ip_endpoint("2001:db8::5"));
    // NetService::to_string() of an IPv6 peer: no brackets. A five-digit
    // port, or eight groups before the port.
    EXPECT_TRUE(core::is_ip_endpoint("2001:db8::22:22556"));
    EXPECT_TRUE(core::is_ip_endpoint("2001:db8:1:2:3:4:5:6:9999"));
    // The trailing field is not a port (0, above 65535, six digits, hex).
    EXPECT_FALSE(core::is_ip_endpoint("2001:db8:1:2:3:4:5:6:0"));
    EXPECT_FALSE(core::is_ip_endpoint("2001:db8::22:65536"));
    EXPECT_FALSE(core::is_ip_endpoint("2001:db8:1:2:3:4:5:6:100000"));
    EXPECT_FALSE(core::is_ip_endpoint("2001:db8:1:2:3:4:5:6:abcd"));
    // Labels and times with colons are not IP endpoints.
    EXPECT_FALSE(core::is_ip_endpoint("12:34:56"));
    EXPECT_FALSE(core::is_ip_endpoint("bip9:13"));
    EXPECT_FALSE(core::is_ip_endpoint("[2001:db8::22:22556"));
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
    core::test::give_node_token(ws);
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
    core::test::give_node_token(ws);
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

// #2601: /peer_txpool_sizes has an entry only for a peer whose producer
// reports a numeric txpool_size (its remembered_txs_size in bytes). A peer
// without it has no key, so the dashboard shows "–", never a made-up 0. A
// reported 0 stays 0.
TEST(IpMask, PeerTxpoolSizesOnlyForPeersThatReportIt)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::LITECOIN);
    mi.set_peer_info_fn([] {
        auto list = peers();
        list.push_back({{"address", "192.0.2.8:9326"}, {"incoming", false},
                        {"version", "p2pool"}, {"txpool_size", 0}});
        list.push_back({{"address", "192.0.2.9:9326"}, {"incoming", false},
                        {"version", "p2pool"}, {"txpool_size", "12"}});
        return list;
    });

    const auto raw = mi.rest_peer_txpool_sizes(/*reveal_ips=*/true);
    EXPECT_EQ(keys(raw), (std::set<std::string>{"198.51.100.9:40312", "192.0.2.4:9326",
                                                "192.0.2.8:9326"}))
        << raw.dump();
    EXPECT_EQ(raw.value("198.51.100.9:40312", -1), 3);
    EXPECT_EQ(raw.value("192.0.2.4:9326", -1), 5);
    EXPECT_EQ(raw.value("192.0.2.8:9326", -1), 0) << "a reported 0 stays 0";
    EXPECT_FALSE(raw.contains("198.51.100.77:50000")) << "no txpool_size -> no entry";
    EXPECT_FALSE(raw.contains("192.0.2.9:9326")) << "a non-number -> no entry";

    const auto masked = mi.rest_peer_txpool_sizes(/*reveal_ips=*/false);
    EXPECT_EQ(masked.size(), 3u) << masked.dump();
    EXPECT_EQ(masked.value(core::mask_ip_endpoint("198.51.100.9"), -1), 3);
    EXPECT_EQ(masked.value("192.0.2.4:9326", -1), 5);
}

// ── JSON-RPC getpeerinfo: no viewer context, always masked ──────────────────

TEST(IpMask, RpcGetPeerInfoAlwaysMasksIncoming)
{
    net::io_context ioc;
    core::WebServer ws(ioc, "127.0.0.1", 0, false);
    core::test::give_node_token(ws);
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
// masks a value that is an IP literal; "" and "private" are kept, a value
// under an address key that is not a string is null; a row that is not an
// object and a value that is not an array go through the same rule.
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
        {{"source", "198.51.100.15:9999"}, {"network", "ipv4"}},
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
    EXPECT_EQ(rows[4]["source"], core::mask_ip_endpoint("198.51.100.15"));
    const std::vector<std::pair<std::size_t, std::string>> masked_fields{
        {0, "addr"}, {1, "addr"}, {2, "addr"}, {3, "address"}, {3, "addrlocal"},
        {3, "addrbind"}, {3, "host"}, {3, "ip"}, {3, "endpoint"}, {4, "source"}};
    for (const auto& [i, key] : masked_fields)
        EXPECT_TRUE(is_token(rows[i][key].get<std::string>())) << i << " " << key;

    // Values that are not addresses are unchanged.
    EXPECT_EQ(rows[0]["subver"], "/Dash Core:24.0.3/");
    EXPECT_EQ(rows[0]["startingheight"], 2588000);
    EXPECT_EQ(rows[0]["conntime"], 1791600000);
    EXPECT_EQ(rows[0]["connected"], true);
    EXPECT_EQ(rows[4]["network"], "ipv4");
    // "private" and "": kept. A value under an address key that is not a
    // string: null.
    EXPECT_EQ(rows[5]["addr"], "private");
    EXPECT_EQ(rows[5]["address"], "");
    for (const char* key : {"host", "ip", "endpoint", "addrlocal"})
        EXPECT_TRUE(rows[5][key].is_null()) << key << " " << rows[5].dump();
    // Rows that are not objects and hold no address: kept.
    EXPECT_EQ(rows[6], "a text row");
    EXPECT_EQ(rows[7], 42);
    for (std::size_t i = 0; i < 6; ++i)
        EXPECT_EQ(keys(rows[i]), keys(before[i])) << i;

    expect_no_raw(rows.dump(), {"203.0.113.7", "2001:db8", "seed.example.org", "192.0.2.1",
                                "198.51.100.15"});

    // A row that is not an object: an IP literal in it is masked too.
    nlohmann::json bare = nlohmann::json::array({"203.0.113.7:9999", "a text row"});
    core::mask_coin_peer_rows(bare);
    EXPECT_EQ(bare[0], core::mask_ip_endpoint("203.0.113.7"));
    EXPECT_EQ(bare[1], "a text row");

    // A value that is not an array goes through the same rule.
    nlohmann::json obj{{"addr", "203.0.113.7:9999"}, {"connected", true}};
    core::mask_coin_peer_rows(obj);
    EXPECT_EQ(obj, (nlohmann::json{{"addr", core::mask_ip_endpoint("203.0.113.7")},
                                   {"connected", true}}));
    nlohmann::json str("203.0.113.7:9999");
    core::mask_coin_peer_rows(str);
    EXPECT_EQ(str, core::mask_ip_endpoint("203.0.113.7"));
    for (const auto& was : {nlohmann::json(nullptr), nlohmann::json(5), nlohmann::json("text")}) {
        nlohmann::json v = was;
        core::mask_coin_peer_rows(v);
        EXPECT_EQ(v, was);
    }
}

// ── defence in depth: shapes no producer emits today ────────────────────────

namespace {

// (a) Addresses nested in a row: an object under a key that is not an
// address key, an array of endpoint strings, an array of objects, and a row
// that is itself an array.
nlohmann::json nested_rows()
{
    return nlohmann::json::array({
        {{"sync", {{"host", "203.0.113.7"}, {"port", 9999}, {"subver", "/Dash Core:24.0.3/"}}},
         {"connected", true}},
        {{"seen", nlohmann::json::array({"203.0.113.8:9999", "[2001:db8::8]:9999", "text"})}},
        {{"links", nlohmann::json::array({
            {{"addr", "seed.example.org:9999"}, {"connected", true}}})}},
        nlohmann::json::array({{{"addr", "192.0.2.31:9999"}}}),
    });
}

// (b) Values under an address key that are not strings: 3405803783 is
// 203.0.113.7 as a number; {"host","port"} is PeerEndpoint's to_json form.
nlohmann::json non_string_address_rows()
{
    return nlohmann::json::array({
        {{"ip", 3405803783u}, {"connected", true}},
        {{"addr", {{"host", "203.0.113.7"}, {"port", 9999}}}},
        {{"host", nlohmann::json::array({"203.0.113.9", 9999})}, {"startingheight", 2588000}},
        {{"endpoint", true}, {"address", 7}, {"peer", 1.5},
         {"remote", {{"name", "seed.example.org"}}}, {"addrbind", nullptr}},
    });
}

// (c) A "peers" value that is an object keyed by peer.
nlohmann::json keyed_peers()
{
    return nlohmann::json{
        {"203.0.113.7:9999", {{"subver", "/Dash Core:24.0.3/"}, {"connected", true}}},
        {"seed.example.org:9999", {{"connected", false}}},
        {"[2001:db8::5]:9999", {{"startingheight", 2588000}}},
        {"192.0.2.40", {{"connected", true}}},
    };
}

// (d) Host names under peer, remote, host and endpoint.
nlohmann::json host_name_rows()
{
    return nlohmann::json::array({
        {{"peer", "seed.example.org:9999"}, {"subver", "/Dash Core:24.0.3/"}},
        {{"remote", "seed2.example.org:9999"}, {"connected", true}},
        {{"host", "seed3.example.org"}},
        {{"endpoint", "seed4.example.org:9999"}},
    });
}

// NetService::to_string() of an IPv6 peer: no brackets.
nlohmann::json unbracketed_ipv6_rows()
{
    return nlohmann::json::array({
        {{"addr", "2001:db8::5:9999"}, {"connected", true}},
        {{"addr", "2001:db8::22:22556"}, {"connected", true}},
        {{"source", "2001:db8::5:9999"}},
        {{"by_peer", {{"2001:db8::5:9999", 1}}}},
        {{"source", "2001:db8::22:22556"}},
        {{"seen", nlohmann::json::array({"2001:db8::22:22556", "2001:db8:1:2:3:4:5:6:9999"})}},
        {{"by_peer", {{"2001:db8::22:22556", 2}, {"2001:db8:1:2:3:4:5:7:8333", 3}}}},
        {{"source", "2001:db8:1:2:3:4:5:6:9999"}},
    });
}

}  // namespace

// (a) Objects and arrays inside the rows are walked with the same rule.
TEST(IpMask, CoinPeerRowsMaskNestedValues)
{
    nlohmann::json rows = nested_rows();
    core::mask_coin_peer_rows(rows);

    ASSERT_EQ(rows.size(), 4u) << rows.dump();
    EXPECT_EQ(rows[0]["sync"]["host"], core::mask_ip_endpoint("203.0.113.7"));
    EXPECT_EQ(rows[0]["sync"]["port"], 9999);
    EXPECT_EQ(rows[0]["sync"]["subver"], "/Dash Core:24.0.3/");
    EXPECT_EQ(rows[0]["connected"], true);
    EXPECT_EQ(rows[1]["seen"], (nlohmann::json::array({core::mask_ip_endpoint("203.0.113.8"),
                                                       core::mask_ip_endpoint("2001:db8::8"),
                                                       "text"})));
    EXPECT_EQ(rows[2]["links"][0]["addr"], core::mask_ip_endpoint("seed.example.org"));
    EXPECT_EQ(rows[2]["links"][0]["connected"], true);
    EXPECT_EQ(rows[3][0]["addr"], core::mask_ip_endpoint("192.0.2.31"));
    expect_no_raw(rows.dump(), {"203.0.113.", "2001:db8", "seed.example.org", "192.0.2.31"});
}

// (b) Under an address key a value that is not a string is null; the other
// keys of the row are kept.
TEST(IpMask, CoinPeerRowsNullNonStringAddressValues)
{
    nlohmann::json rows = non_string_address_rows();
    core::mask_coin_peer_rows(rows);

    ASSERT_EQ(rows.size(), 4u) << rows.dump();
    EXPECT_TRUE(rows[0]["ip"].is_null()) << rows.dump();
    EXPECT_EQ(rows[0]["connected"], true);
    EXPECT_TRUE(rows[1]["addr"].is_null()) << rows.dump();
    EXPECT_TRUE(rows[2]["host"].is_null()) << rows.dump();
    EXPECT_EQ(rows[2]["startingheight"], 2588000);
    for (const char* key : {"endpoint", "address", "peer", "remote", "addrbind"})
        EXPECT_TRUE(rows[3][key].is_null()) << key << " " << rows.dump();
    const auto before = non_string_address_rows();
    for (std::size_t i = 0; i < rows.size(); ++i)
        EXPECT_EQ(keys(rows[i]), keys(before[i])) << i;
    const std::string dump = rows.dump();
    EXPECT_EQ(dump.find("3405803783"), std::string::npos) << dump;
    expect_no_raw(dump, {"203.0.113.", "seed.example.org"});
}

// (c) A "peers" value that is not an array: its keys that name a peer become
// tokens and its values go through the same rule; other keys are kept.
TEST(IpMask, CoinPeerRowsMaskEndpointKeysAndNonArrayValue)
{
    nlohmann::json keyed = keyed_peers();
    core::mask_coin_peer_rows(keyed);

    ASSERT_TRUE(keyed.is_object()) << keyed.dump();
    EXPECT_EQ(keys(keyed), (std::set<std::string>{core::mask_ip_endpoint("203.0.113.7"),
                                                  core::mask_ip_endpoint("seed.example.org"),
                                                  core::mask_ip_endpoint("2001:db8::5"),
                                                  core::mask_ip_endpoint("192.0.2.40")}));
    EXPECT_EQ(keyed[core::mask_ip_endpoint("203.0.113.7")],
              (nlohmann::json{{"subver", "/Dash Core:24.0.3/"}, {"connected", true}}));
    EXPECT_EQ(keyed[core::mask_ip_endpoint("seed.example.org")]["connected"], false);
    EXPECT_EQ(keyed[core::mask_ip_endpoint("2001:db8::5")]["startingheight"], 2588000);
    expect_no_raw(keyed.dump(), {"203.0.113.7", "seed.example.org", "2001:db8", "192.0.2.40"});

    // The same keys inside a row; keys that do not name a peer are kept.
    nlohmann::json rows = nlohmann::json::array({
        {{"by_peer", {{"203.0.113.7:9999", 3}, {"seed.example.org:9999", 4}}},
         {"subver", "/Dash Core:24.0.3/"}, {"startingheight", 2588000}}});
    core::mask_coin_peer_rows(rows);
    EXPECT_EQ(rows[0]["by_peer"], (nlohmann::json{{core::mask_ip_endpoint("203.0.113.7"), 3},
                                                  {core::mask_ip_endpoint("seed.example.org"), 4}}));
    EXPECT_EQ(keys(rows[0]), (std::set<std::string>{"by_peer", "subver", "startingheight"}));

    // Over HTTP: a coin peer list that is an object reaches /broadcaster_status
    // "peers" masked.
    net::io_context ioc;
    core::WebServer ws(ioc, "127.0.0.1", 0, false);
    core::test::give_node_token(ws);
    ws.set_stratum_port(0);
    ws.get_mining_interface()->set_coin_peer_info_fn([] { return keyed_peers(); });
    ws.start();
    const std::string body = fetch(ws.bound_port(), "/broadcaster_status", kProxied);
    expect_no_raw(body, {"203.0.113.7", "seed.example.org", "2001:db8", "192.0.2.40"});
    EXPECT_EQ(nlohmann::json::parse(body)["peers"], keyed) << body;
}

// (d) peer, remote, host and endpoint are address keys: a host name under
// them is masked.
TEST(IpMask, CoinPeerRowsMaskPeerAndRemoteKeys)
{
    nlohmann::json rows = host_name_rows();
    core::mask_coin_peer_rows(rows);

    ASSERT_EQ(rows.size(), 4u) << rows.dump();
    EXPECT_EQ(rows[0]["peer"], core::mask_ip_endpoint("seed.example.org"));
    EXPECT_EQ(rows[0]["subver"], "/Dash Core:24.0.3/");
    EXPECT_EQ(rows[1]["remote"], core::mask_ip_endpoint("seed2.example.org"));
    EXPECT_EQ(rows[1]["connected"], true);
    EXPECT_EQ(rows[2]["host"], core::mask_ip_endpoint("seed3.example.org"));
    EXPECT_EQ(rows[3]["endpoint"], core::mask_ip_endpoint("seed4.example.org"));
    expect_no_raw(rows.dump(), {"example.org"});
}

// NetService::to_string() writes an IPv6 peer with no brackets. In the coin
// peer rows such a string is read as "v6:port" under any key, in an array and
// as an object key, with a four-digit port too ("2001:db8::5:9999", which is
// also an IPv6 literal): its token is the token of the bracketed form, and
// the raw string never appears.
TEST(IpMask, CoinPeerRowsMaskUnbracketedIpv6WithPort)
{
    nlohmann::json rows = unbracketed_ipv6_rows();
    core::mask_coin_peer_rows(rows);

    ASSERT_EQ(rows.size(), 8u) << rows.dump();
    EXPECT_EQ(rows[0]["addr"], core::mask_ip_endpoint("[2001:db8::5]:9999"));
    EXPECT_EQ(rows[1]["addr"], core::mask_ip_endpoint("[2001:db8::22]:22556"));
    EXPECT_EQ(rows[2]["source"], core::mask_ip_endpoint("[2001:db8::5]:9999"));
    EXPECT_EQ(keys(rows[3]["by_peer"]),
              (std::set<std::string>{core::mask_ip_endpoint("[2001:db8::5]:9999")}));
    EXPECT_EQ(rows[4]["source"], core::mask_ip_endpoint("[2001:db8::22]:22556"));
    EXPECT_EQ(rows[5]["seen"], (nlohmann::json::array({core::mask_ip_endpoint("2001:db8::22"),
                                                       core::mask_ip_endpoint("2001:db8:1:2:3:4:5:6")})));
    EXPECT_EQ(rows[6]["by_peer"], (nlohmann::json{{core::mask_ip_endpoint("2001:db8::22"), 2},
                                                  {core::mask_ip_endpoint("2001:db8:1:2:3:4:5:7"), 3}}));
    EXPECT_EQ(rows[7]["source"], core::mask_ip_endpoint("[2001:db8:1:2:3:4:5:6]:9999"));
    for (const auto& v : {rows[0]["addr"], rows[1]["addr"], rows[2]["source"], rows[4]["source"],
                          rows[7]["source"]})
        EXPECT_TRUE(is_token(v.get<std::string>())) << v.dump();
    expect_no_raw(rows.dump(), {"2001:db8"});
}

// One host has one token in every written form: the port is dropped, an IP
// host is hashed in its canonical text, an IPv4-mapped IPv6 address as its
// IPv4 address. That token is the mask_ip_endpoint() token of the host, the
// one the other routes give.
TEST(IpMask, CoinPeerEndpointTokenIsTheHostsInEveryForm)
{
    // 203.0.113.7: IPv4, IPv4-mapped IPv6 (dotted and hex, cb00:7107),
    // bracketed with a port, unbracketed with a four-digit and a five-digit
    // port, and different ports.
    const std::string v4 = core::mask_ip_endpoint("203.0.113.7");
    ASSERT_TRUE(is_token(v4)) << v4;
    for (const char* form : {"203.0.113.7", "203.0.113.7:9999", "203.0.113.7:8333",
                             "::ffff:203.0.113.7", "::FFFF:203.0.113.7",
                             "[::ffff:203.0.113.7]", "[::ffff:203.0.113.7]:9999",
                             "[::ffff:203.0.113.7]:19999", "::ffff:203.0.113.7:9999",
                             "::ffff:203.0.113.7:19999",
                             "[::ffff:cb00:7107]:8333", "::ffff:cb00:7107:9999",
                             "::ffff:cb00:7107:19999", "0:0:0:0:0:ffff:cb00:7107:9999"})
        EXPECT_EQ(core::mask_coin_peer_endpoint(form), v4) << form;

    // 2001:db8::5: bare, bracketed, unbracketed with a four-digit and a
    // five-digit port, different ports, upper case and uncompressed.
    const std::string v6 = core::mask_ip_endpoint("2001:db8::5");
    ASSERT_TRUE(is_token(v6)) << v6;
    EXPECT_NE(v6, v4);
    for (const char* form : {"2001:db8::5", "[2001:db8::5]", "[2001:db8::5]:9999",
                             "[2001:db8::5]:8333", "2001:db8::5:9999", "2001:db8::5:8333",
                             "2001:db8::5:19999", "2001:db8::5:22556", "2001:DB8::5:9999",
                             "2001:DB8:0:0:0:0:0:5",
                             "[2001:0db8:0000:0000:0000:0000:0000:0005]:9999",
                             "2001:db8:0:0:0:0:0:5:9999"})
        EXPECT_EQ(core::mask_coin_peer_endpoint(form), v6) << form;

    // Another host: another token.
    for (const char* other : {"203.0.113.8:9999", "::ffff:203.0.113.8:9999", "2001:db8::6:9999",
                              "[2001:db8::6]:9999"}) {
        EXPECT_NE(core::mask_coin_peer_endpoint(other), v4) << other;
        EXPECT_NE(core::mask_coin_peer_endpoint(other), v6) << other;
        EXPECT_TRUE(is_token(core::mask_coin_peer_endpoint(other))) << other;
    }
    EXPECT_EQ(core::mask_coin_peer_endpoint("::ffff:203.0.113.8:9999"),
              core::mask_ip_endpoint("203.0.113.8"));
    EXPECT_EQ(core::mask_coin_peer_endpoint("2001:db8::6:9999"),
              core::mask_ip_endpoint("2001:db8::6"));

    // A trailing field that is not a port (0, above 65535, hex) is part of
    // the address; an address with no port is read whole.
    EXPECT_EQ(core::mask_coin_peer_endpoint("2001:db8::5:0"),
              core::mask_ip_endpoint("2001:db8::5:0"));
    EXPECT_NE(core::mask_coin_peer_endpoint("2001:db8::5:0"), v6);
    EXPECT_EQ(core::mask_coin_peer_endpoint("2001:db8::5:abcd"),
              core::mask_ip_endpoint("2001:db8::5:abcd"));
    EXPECT_NE(core::mask_coin_peer_endpoint("2001:db8::5:abcd"), v6);
    EXPECT_EQ(core::mask_coin_peer_endpoint("::1"), core::mask_ip_endpoint("::1"));
    EXPECT_EQ(core::mask_coin_peer_endpoint("2001:db8:1:2:3:4:5:6"),
              core::mask_ip_endpoint("2001:db8:1:2:3:4:5:6"));

    // A host name: hashed as written, without its port.
    EXPECT_EQ(core::mask_coin_peer_endpoint("seed.example.org:9999"),
              core::mask_ip_endpoint("seed.example.org"));
    EXPECT_EQ(core::mask_coin_peer_endpoint("seed.example.org:8333"),
              core::mask_coin_peer_endpoint("seed.example.org"));
    EXPECT_NE(core::mask_coin_peer_endpoint("seed2.example.org:9999"),
              core::mask_coin_peer_endpoint("seed.example.org:9999"));

    // mask_ip_endpoint() itself is unchanged: it reads an unbracketed string
    // that is an IPv6 literal as that literal.
    EXPECT_NE(core::mask_ip_endpoint("2001:db8::5:9999"), v6);
}

// The same forms in the rows: every row of one host carries one token, as a
// value under an address key, under another key, as an array element and as
// an object key (the keys of one host keep one entry).
TEST(IpMask, CoinPeerRowsGiveOneTokenPerHost)
{
    nlohmann::json rows = nlohmann::json::array({
        {{"addr", "203.0.113.7:9999"}},
        {{"addr", "::ffff:203.0.113.7:9999"}},
        {{"addr", "[::ffff:203.0.113.7]:8333"}},
        {{"source", "::ffff:cb00:7107:9999"}},
        {{"seen", nlohmann::json::array({"::ffff:203.0.113.7:19999", "203.0.113.7"})}},
        {{"by_peer", {{"203.0.113.7:9999", 1}, {"::ffff:203.0.113.7:9999", 2},
                      {"[::ffff:cb00:7107]:8333", 3}}}},
        {{"addr", "2001:db8::5:9999"}},
        {{"addr", "2001:db8::5:19999"}},
        {{"addr", "[2001:db8::5]:8333"}},
        {{"source", "2001:DB8:0:0:0:0:0:5"}},
        {{"by_peer", {{"2001:db8::5:9999", 1}, {"[2001:db8::5]:9999", 2},
                      {"2001:db8::5:19999", 3}}}},
        {{"addr", "2001:db8::6:9999"}},
    });
    core::mask_coin_peer_rows(rows);

    const std::string v4 = core::mask_ip_endpoint("203.0.113.7");
    const std::string v6 = core::mask_ip_endpoint("2001:db8::5");
    ASSERT_EQ(rows.size(), 12u) << rows.dump();
    EXPECT_EQ(rows[0]["addr"], v4);
    EXPECT_EQ(rows[1]["addr"], v4);
    EXPECT_EQ(rows[2]["addr"], v4);
    EXPECT_EQ(rows[3]["source"], v4);
    EXPECT_EQ(rows[4]["seen"], (nlohmann::json::array({v4, v4})));
    EXPECT_EQ(keys(rows[5]["by_peer"]), (std::set<std::string>{v4})) << rows[5].dump();
    EXPECT_EQ(rows[6]["addr"], v6);
    EXPECT_EQ(rows[7]["addr"], v6);
    EXPECT_EQ(rows[8]["addr"], v6);
    EXPECT_EQ(rows[9]["source"], v6);
    EXPECT_EQ(keys(rows[10]["by_peer"]), (std::set<std::string>{v6})) << rows[10].dump();
    EXPECT_EQ(rows[11]["addr"], core::mask_ip_endpoint("2001:db8::6"));
    EXPECT_NE(rows[11]["addr"], v6);
    expect_no_raw(rows.dump(), {"203.0.113.", "2001:db8", "2001:DB8", "cb00:7107"});
}

// A key with a port whose host is not a host name (a space, a '/') is kept;
// two keys that give one token keep one entry, the last in key order.
TEST(IpMask, CoinPeerRowsKeepLabelKeysAndMergeOneHostKeys)
{
    nlohmann::json rows = nlohmann::json::array({
        {{"by_agent", {{"Dash Core:9999", 1}, {"a/b:9999", 2}}}},
        {{"by_peer", {{"203.0.113.7:8333", 1}, {"203.0.113.7:9999", 2}}}},
    });
    core::mask_coin_peer_rows(rows);

    EXPECT_EQ(rows[0]["by_agent"], (nlohmann::json{{"Dash Core:9999", 1}, {"a/b:9999", 2}}));
    EXPECT_EQ(rows[1]["by_peer"], (nlohmann::json{{core::mask_ip_endpoint("203.0.113.7"), 2}}));
    expect_no_raw(rows.dump(), {"203.0.113."});
}

namespace {

// An onion v3 host (56 base32) and an I2P host (52 base32 + ".b32.i2p").
const std::string kOnionHost = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";
const std::string kI2pHost = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst.b32.i2p";

}  // namespace

// A host name, an onion and an I2P endpoint name a peer wherever they appear:
// as a row, as an array element and under a key that is not an address key.
// Each becomes the token of its host.
TEST(IpMask, CoinPeerRowsMaskNamedEndpointsAnywhere)
{
    const std::vector<std::pair<std::string, std::string>> named{
        {"seed.example.org:9999", "seed.example.org"},
        {kOnionHost + ":9999", kOnionHost},
        {kI2pHost + ":0", kI2pHost},
    };
    for (const auto& [endpoint, host] : named) {
        const std::string token = core::mask_ip_endpoint(host);
        ASSERT_TRUE(is_token(token));
        EXPECT_EQ(core::mask_coin_peer_endpoint(endpoint), token) << endpoint;
        nlohmann::json rows = nlohmann::json::array({
            endpoint,
            {{"seen", nlohmann::json::array({endpoint, "text"})}},
            {{"source", endpoint}, {"subver", "/Dash Core:24.0.3/"}},
        });
        core::mask_coin_peer_rows(rows);
        ASSERT_EQ(rows.size(), 3u) << rows.dump();
        EXPECT_EQ(rows[0], token) << endpoint;
        EXPECT_EQ(rows[1]["seen"], (nlohmann::json::array({token, "text"}))) << endpoint;
        EXPECT_EQ(rows[2]["source"], token) << endpoint;
        EXPECT_EQ(rows[2]["subver"], "/Dash Core:24.0.3/");
        EXPECT_EQ(rows.dump().find(host), std::string::npos) << rows.dump();
    }
}

// Bitcoin Core writes an I2P peer with port 0: "<b32>.b32.i2p:0" is a peer
// as an object key too. Port 0 on a host that is not .i2p names no peer.
TEST(IpMask, CoinPeerRowsMaskI2pKeyWithPortZero)
{
    nlohmann::json keyed{{kI2pHost + ":0", {{"connected", true}}},
                         {"seed.example.org:0", {{"connected", false}}}};
    core::mask_coin_peer_rows(keyed);
    EXPECT_EQ(keyed, (nlohmann::json{{core::mask_ip_endpoint(kI2pHost), {{"connected", true}}},
                                     {"seed.example.org:0", {{"connected", false}}}}))
        << keyed.dump();

    nlohmann::json rows = nlohmann::json::array({{{"by_peer", {{kI2pHost + ":0", 1}}}}});
    core::mask_coin_peer_rows(rows);
    EXPECT_EQ(rows[0]["by_peer"], (nlohmann::json{{core::mask_ip_endpoint(kI2pHost), 1}}));
    EXPECT_EQ(rows.dump().find(kI2pHost), std::string::npos) << rows.dump();
}

// The "name:port" rule: a host of letters, digits, '.', '-' and '_', never
// empty (":9999" names no peer). addrbind is an address key: a host name with
// no port under it is masked, under another key it is kept.
TEST(IpMask, CoinPeerRowsNameRuleCharsetEmptyHostAndAddrbind)
{
    nlohmann::json rows = nlohmann::json::array({
        {{"by_peer", {{"seed-a.example.org:9999", 1}, {"seed_b.example.org:9999", 2},
                      {":9999", 3}}},
         {"source", ":9999"}},
        {{"addrbind", "node.example.org"}, {"source", "node.example.org"}},
        ":9999",
        nlohmann::json::array({":9999", "seed-a.example.org:9999"}),
    });
    core::mask_coin_peer_rows(rows);

    ASSERT_EQ(rows.size(), 4u) << rows.dump();
    EXPECT_EQ(rows[0]["by_peer"], (nlohmann::json{{core::mask_ip_endpoint("seed-a.example.org"), 1},
                                                  {core::mask_ip_endpoint("seed_b.example.org"), 2},
                                                  {":9999", 3}}))
        << rows.dump();
    EXPECT_EQ(rows[0]["source"], ":9999");
    EXPECT_EQ(rows[1]["addrbind"], core::mask_ip_endpoint("node.example.org"));
    EXPECT_EQ(rows[1]["source"], "node.example.org");
    EXPECT_EQ(rows[2], ":9999");
    EXPECT_EQ(rows[3], (nlohmann::json::array({":9999", core::mask_ip_endpoint("seed-a.example.org")})));
}

// A host name token ignores case: every case of one host, on any port, as a
// value and as a key, gives the token of the lower-case host.
TEST(IpMask, CoinPeerHostNameTokenIgnoresCase)
{
    const std::string token = core::mask_ip_endpoint("seed.example.org");
    ASSERT_TRUE(is_token(token));
    for (const char* form : {"seed.example.org", "Seed.Example.org", "SEED.EXAMPLE.ORG:8333",
                             "Seed.Example.org:9999"})
        EXPECT_EQ(core::mask_coin_peer_endpoint(form), token) << form;
    EXPECT_NE(core::mask_coin_peer_endpoint("seed2.example.org"), token);

    std::string upper_onion = kOnionHost;
    for (char& c : upper_onion)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    EXPECT_EQ(core::mask_coin_peer_endpoint(upper_onion + ":9999"),
              core::mask_ip_endpoint(kOnionHost));

    nlohmann::json rows = nlohmann::json::array({
        {{"addr", "SEED.EXAMPLE.ORG:8333"}},
        {{"by_peer", {{"Seed.Example.org:9999", 1}, {"seed.example.org:8333", 2}}}},
    });
    core::mask_coin_peer_rows(rows);
    EXPECT_EQ(rows[0]["addr"], token);
    EXPECT_EQ(keys(rows[1]["by_peer"]), (std::set<std::string>{token})) << rows.dump();
    const std::string dump = rows.dump();
    for (const char* raw : {"seed.example.org", "Seed.Example", "SEED.EXAMPLE"})
        EXPECT_EQ(dump.find(raw), std::string::npos) << raw << " in " << dump;
}

// An onion or I2P host with no port names a peer too (fail closed): as a
// row, an array element and under a key that is not an address key, in any
// case. A host name with no port under such a key is kept.
TEST(IpMask, CoinPeerRowsMaskBareOnionAndI2pHosts)
{
    std::string upper_i2p = kI2pHost;
    for (char& c : upper_i2p)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    for (const std::string& host : {kOnionHost, kI2pHost, upper_i2p}) {
        std::string lower = host;
        for (char& c : lower)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        const std::string token = core::mask_ip_endpoint(lower);
        nlohmann::json rows = nlohmann::json::array({
            host,
            {{"seen", nlohmann::json::array({host, "text"})}},
            {{"source", host}, {"label", "node.example.org"}},
        });
        core::mask_coin_peer_rows(rows);
        ASSERT_EQ(rows.size(), 3u) << rows.dump();
        EXPECT_EQ(rows[0], token) << host;
        EXPECT_EQ(rows[1]["seen"], (nlohmann::json::array({token, "text"}))) << host;
        EXPECT_EQ(rows[2]["source"], token) << host;
        EXPECT_EQ(rows[2]["label"], "node.example.org");
        EXPECT_EQ(rows.dump().find(host), std::string::npos) << rows.dump();
    }
}

// The direct local view of the shapes above: the raw rows, byte for byte,
// from rest_broadcaster_status(true) and over HTTP with no proxy header.
TEST(IpMask, BroadcasterStatusRawForDirectLocalViewerOnEveryShape)
{
    const std::vector<nlohmann::json> shapes{nested_rows(), non_string_address_rows(),
                                             keyed_peers(), host_name_rows(),
                                             unbracketed_ipv6_rows()};
    for (std::size_t i = 0; i < shapes.size(); ++i) {
        const nlohmann::json shape = shapes[i];
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                           c2pool::address::Blockchain::LITECOIN);
        mi.set_coin_peer_info_fn([shape] { return shape; });
        EXPECT_EQ(mi.rest_broadcaster_status(/*reveal_ips=*/true)["peers"].dump(), shape.dump())
            << i;
        EXPECT_NE(mi.rest_broadcaster_status(/*reveal_ips=*/false)["peers"], shape) << i;

        net::io_context ioc;
        core::WebServer ws(ioc, "127.0.0.1", 0, false);
        core::test::give_node_token(ws);
        ws.set_stratum_port(0);
        ws.get_mining_interface()->set_coin_peer_info_fn([shape] { return shape; });
        ws.start();
        const std::string body = fetch(ws.bound_port(), "/broadcaster_status");
        EXPECT_NE(body.find(shape.dump()), std::string::npos) << i << " " << body;
        EXPECT_EQ(nlohmann::json::parse(body)["peers"], shape) << i;
    }
}

// /broadcaster_status over real HTTP, non-merged path: "peers" from the coin
// peer list, "connected_peers" from the header-sync rows. A proxied viewer
// gets a token in every address field, pinned peers and a host name included.
TEST(IpMask, BroadcasterStatusMaskedForProxiedViewer)
{
    net::io_context ioc;
    core::WebServer ws(ioc, "127.0.0.1", 0, false);
    core::test::give_node_token(ws);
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

// A viewer on a non-loopback address with no proxy header is not direct
// local. The server listens on a non-loopback IPv4 address of this host and
// the client connects to it, so the peer address the server sees is that
// address: /broadcaster_status carries tokens only.
TEST(IpMask, BroadcasterStatusMaskedForNonLoopbackViewer)
{
    const std::string lan = this_host_non_loopback_ipv4();
    if (lan.empty())
        GTEST_SKIP() << "no non-loopback IPv4 on this runner";
    net::io_context ioc;
    core::WebServer ws(ioc, lan, 0, false);
    core::test::give_node_token(ws);
    ws.set_stratum_port(0);
    auto* mi = ws.get_mining_interface();
    mi->set_coin_peer_info_fn([] { return coin_peer_info(); });
    mi->set_coin_sync_status_fn([] { return coin_sync_status(); });
    ws.start();
    const uint16_t port = ws.bound_port();
    {
        net::io_context probe_ioc;
        tcp::socket probe(probe_ioc);
        boost::system::error_code ec;
        probe.connect(tcp::endpoint(net::ip::make_address(lan), port), ec);
        if (ec)
            GTEST_SKIP() << "the web port is not reachable on " << lan << ": " << ec.message();
    }

    const std::string body = fetch_at(lan, port, "/broadcaster_status");
    expect_no_raw(body, kCoinRaw);
    const auto j = nlohmann::json::parse(body);
    ASSERT_EQ(j["peers"].size(), 2u) << body;
    EXPECT_EQ(j["peers"][0]["addr"], core::mask_ip_endpoint("203.0.113.7"));
    EXPECT_EQ(j["peers"][1]["addr"], core::mask_ip_endpoint("2001:db8::5"));
    ASSERT_EQ(j["connected_peers"].size(), 3u) << body;
    EXPECT_EQ(j["connected_peers"][1]["addr"], core::mask_ip_endpoint("seed.example.org"));
}

TEST(IpMask, BroadcasterStatusRawForDirectLocalViewerAndSameShape)
{
    net::io_context ioc;
    core::WebServer ws(ioc, "127.0.0.1", 0, false);
    core::test::give_node_token(ws);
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

// A coin peer at remote port 7903 is masked the same way for a viewer that
// is not direct local: the port is dropped, the token is the host's token on
// any port.
TEST(IpMask, BroadcasterStatusMasksCoinPeerAtPort7903)
{
    net::io_context ioc;
    core::WebServer ws(ioc, "127.0.0.1", 0, false);
    core::test::give_node_token(ws);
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
    core::test::give_node_token(ws);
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

    expect_no_raw(fetch(port, "/merged_broadcaster_status", kWrongToken), {"203.0.113.21", "2001:db8::22"});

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

// #2602 broadcaster reputation. The LTC / DOGE rows carry protected, score,
// source, sent and success_pct (CoinBroadcaster::get_peer_info()). A proxied
// viewer gets them unchanged beside the masked address, and no raw address
// reaches the body through them.
TEST(IpMask, BroadcasterReputationFieldsCarryNoAddressForProxiedViewer)
{
    net::io_context ioc;
    c2pool::merged::MergedMiningManager mm(ioc);
    {
        auto b = std::make_unique<AuxStub>();
        const auto cfg = b->cfg;
        mm.add_chain(cfg, std::move(b));
    }
    const auto with_reputation = [](nlohmann::json rows) {
        rows[0].update({{"protected", false}, {"score", 160}, {"source", "addr_crawl"},
                        {"sent", 3}, {"success_pct", 66.7}});
        if (rows.size() > 1)
            rows[1].update({{"protected", true}, {"source", "manual"}, {"sent", 0}});
        return rows;
    };
    core::WebServer ws(ioc, "127.0.0.1", 0, false);
    ws.set_stratum_port(0);
    auto* mi = ws.get_mining_interface();
    mi->set_merged_mining_manager(&mm);
    mi->set_ltc_peer_info_fn([&] { return with_reputation(ltc_peer_info()); });
    mi->set_doge_peer_info_fn([&] { return with_reputation(doge_peer_info()); });
    ws.start();
    const uint16_t port = ws.bound_port();

    const std::string parent = fetch(port, "/broadcaster_status", kProxied);
    expect_no_raw(parent, {"203.0.113.31"});
    const auto p = nlohmann::json::parse(parent)["peers"][0];
    EXPECT_EQ(p["addr"], core::mask_ip_endpoint("203.0.113.31"));
    EXPECT_EQ(p["score"], 160);
    EXPECT_EQ(p["source"], "addr_crawl");
    EXPECT_EQ(p["sent"], 3);
    EXPECT_DOUBLE_EQ(p["success_pct"].get<double>(), 66.7);
    EXPECT_EQ(p["protected"], false);

    const std::string merged = fetch(port, "/merged_broadcaster_status", kProxied);
    expect_no_raw(merged, {"203.0.113.21", "2001:db8::22"});
    const auto m = nlohmann::json::parse(merged)["peers"];
    ASSERT_EQ(m.size(), 2u) << merged;
    EXPECT_EQ(m[0]["sent"], 3);
    EXPECT_EQ(m[1]["protected"], true);
    EXPECT_FALSE(m[1].contains("score")) << merged;
    EXPECT_EQ(m[1]["source"], "manual");
    for (const auto& row : m)
        for (const char* k : {"protected", "score", "source", "sent", "success_pct"})
            if (row.contains(k))
                EXPECT_FALSE(row[k].is_string() && is_token(row[k].get<std::string>()))
                    << k << " was taken for an address: " << row.dump();
}

// #2602: a lane whose send path records no outcome (BTC, BCH, DGB, DASH,
// BIP110 today) gives rows without the reputation fields. The web layer adds
// none: no sent, no success_pct, no score, so the table shows "–" rather
// than a 0 % that was never measured.
TEST(IpMask, BroadcasterStatusAddsNoReputationForNonRecordingLane)
{
    net::io_context ioc;
    core::WebServer ws(ioc, "127.0.0.1", 0, false);
    ws.set_stratum_port(0);
    auto* mi = ws.get_mining_interface();
    mi->set_coin_peer_info_fn([] { return coin_peer_info(); });
    mi->set_coin_sync_status_fn([] { return coin_sync_status(); });
    ws.start();
    const uint16_t port = ws.bound_port();

    for (const Headers& hdr : {Headers{}, kProxied}) {
        const std::string body = fetch(port, "/broadcaster_status", hdr);
        const auto j = nlohmann::json::parse(body);
        for (const char* arr : {"peers", "connected_peers"}) {
            ASSERT_TRUE(j.contains(arr)) << body;
            for (const auto& row : j[arr])
                for (const char* k : {"sent", "success_pct", "score", "protected", "source"})
                    EXPECT_FALSE(row.contains(k)) << arr << " " << k << " " << row.dump();
        }
    }
}

// ── /api/coin_peers and /merged_stats ───────────────────────────────────────
//
// /api/coin_peers is {"<coin>": ["ip:port", ...]}: the lane's tried coin
// peers, and on BCH the one connected peer when there is no peer manager. It
// is also the HTTP peer-seed feed remote c2pool nodes fetch. A direct local
// viewer gets the feed as it is. Any other viewer gets, per coin, the raw
// "ip:port" entries with a publicly routable IP that are neither connected
// (inbound or outbound) nor pinned for that coin
// (core::coin_peer_seeds_for_remote_viewer()).
// /merged_stats networks.<SYM>.rpc_host (the merged daemon's configured host
// name or IP) is present only for a direct local viewer.
//
// The public test addresses are 11.22.33.x, 44.55.66.77, 45.56.67.78 and
// 2a01:4f8::10: routable for ::classify_address(), which counts the
// documentation ranges (203.0.113/24, 2001:db8::/32) as not routable.

namespace {

// One entry of each kind, under "ltc".
nlohmann::json mixed_coin_peers()
{
    return nlohmann::json{{"ltc", nlohmann::json::array({
        "44.55.66.77:9333",        // public, connected (inbound, from port 50123)
        "11.22.33.44:9333",        // public, not in use
        "45.56.67.78:9333",        // public, pinned (a connect target)
        "192.168.1.20:9333",       // private LAN
        "100.64.1.2:9333",         // CGNAT
        kOnionHost + ":9333",      // onion
        "127.0.0.1:9333",          // loopback
        "seed.example.org:9333",   // host name
    })}};
}

// The lane's in-use sets for mixed_coin_peers().
nlohmann::json mixed_in_use()
{
    return nlohmann::json{
        {"ltc", {{"connected", nlohmann::json::array({"44.55.66.77:50123"})},
                 {"pinned", nlohmann::json::array({"45.56.67.78:9333"})}}}};
}

// One GET of /api/coin_peers on a server of its own: the route answers one
// request per viewer address in 10 seconds, and every test viewer is
// 127.0.0.1. `in_use` null: no in-use hook wired.
std::string fetch_coin_peers(const nlohmann::json& feed, const nlohmann::json& in_use,
                             const Headers& headers)
{
    net::io_context ioc;
    core::WebServer ws(ioc, "127.0.0.1", 0, false);
    core::test::give_node_token(ws);
    ws.set_stratum_port(0);
    auto* mi = ws.get_mining_interface();
    mi->set_coin_peers_fn([feed] { return feed; });
    if (!in_use.is_null())
        mi->set_coin_peers_in_use_fn([in_use] { return in_use; });
    ws.start();
    return fetch(ws.bound_port(), "/api/coin_peers", headers);
}

// /merged_stats over real HTTP for a DOGE daemon at `host`:22555. A proxied
// viewer gets no "rpc_host" key and no `host` text; a direct local viewer
// gets the configured value.
void expect_merged_stats_rule(const std::string& host)
{
    net::io_context ioc;
    c2pool::merged::MergedMiningManager mm(ioc);
    {
        auto b = std::make_unique<AuxStub>();
        b->cfg.rpc_host = host;
        b->cfg.rpc_port = 22555;
        const auto cfg = b->cfg;
        mm.add_chain(cfg, std::move(b));
    }
    ASSERT_TRUE(mm.has_chains());

    core::WebServer ws(ioc, "127.0.0.1", 0, false);
    core::test::give_node_token(ws);
    ws.set_stratum_port(0);
    auto* mi = ws.get_mining_interface();
    mi->set_merged_mining_manager(&mm);
    ws.start();
    const uint16_t port = ws.bound_port();

    const std::string body = fetch(port, "/merged_stats", kProxied);
    EXPECT_EQ(body.find(host), std::string::npos) << body;
    EXPECT_EQ(body.find("rpc_host"), std::string::npos) << body;
    const auto j = nlohmann::json::parse(body);
    ASSERT_TRUE(j["networks"].contains("DOGE")) << body;
    const nlohmann::json net_view = j["networks"]["DOGE"];
    EXPECT_FALSE(net_view.contains("rpc_host")) << body;
    EXPECT_EQ(net_view["chain_id"], 98);
    EXPECT_EQ(net_view["rpc_port"], 22555);
    EXPECT_EQ(net_view["multiaddress"], true);

    EXPECT_EQ(fetch(port, "/merged_stats", kWrongToken).find("rpc_host"), std::string::npos);

    const std::string local_body = fetch(port, "/merged_stats");
    const auto local = nlohmann::json::parse(local_body);
    ASSERT_TRUE(local["networks"].contains("DOGE")) << local_body;
    EXPECT_EQ(local["networks"]["DOGE"]["rpc_host"], host) << local_body;
    // The two views differ by that one key.
    auto expected_keys = keys(net_view);
    expected_keys.insert("rpc_host");
    EXPECT_EQ(keys(local["networks"]["DOGE"]), expected_keys);
    EXPECT_EQ(keys(local), keys(j));

    // The default argument is the view without the host.
    EXPECT_FALSE(mi->rest_merged_stats()["networks"]["DOGE"].contains("rpc_host"));
    EXPECT_FALSE(mi->rest_merged_stats(/*reveal_ips=*/false)["networks"]["DOGE"].contains("rpc_host"));
    EXPECT_EQ(mi->rest_merged_stats(/*reveal_ips=*/true)["networks"]["DOGE"]["rpc_host"], host);
}

}  // namespace

// Over HTTP: a proxied viewer (a remote c2pool node fetching seeds) gets
// exactly the public peer this node does not use; the connected, pinned,
// LAN, CGNAT, onion, loopback and host name entries are left out. A direct
// local viewer gets every entry.
TEST(IpMask, CoinPeerSeedsServeOnlyUnusedPublicPeers)
{
    const std::string body = fetch_coin_peers(mixed_coin_peers(), mixed_in_use(), kProxied);
    EXPECT_EQ(nlohmann::json::parse(body),
              (nlohmann::json{{"ltc", nlohmann::json::array({"11.22.33.44:9333"})}}))
        << body;
    for (const char* left_out : {"44.55.66.77", "45.56.67.78", "192.168.", "100.64.", ".onion",
                                 "127.0.0.1", "seed.example.org"})
        EXPECT_EQ(body.find(left_out), std::string::npos) << left_out << " in " << body;

    EXPECT_EQ(fetch_coin_peers(mixed_coin_peers(), mixed_in_use(), kWrongToken), body);

    const std::string local = fetch_coin_peers(mixed_coin_peers(), mixed_in_use(), {});
    EXPECT_EQ(nlohmann::json::parse(local), mixed_coin_peers()) << local;
}

// Nothing passes: every coin key stays, with an empty array, the shape the
// seed client reads. With no in-use hook wired the peers in use are not
// known and every list is empty.
TEST(IpMask, CoinPeerSeedsAllFilteredKeepTheShape)
{
    const nlohmann::json feed{
        {"ltc", nlohmann::json::array({"192.168.1.20:9333", "127.0.0.1:9333",
                                       "seed.example.org:9333"})},
        {"doge", nlohmann::json::array({"44.55.66.77:22556"})},
    };
    const nlohmann::json in_use{
        {"doge", {{"connected", nlohmann::json::array({"44.55.66.77:22556"})}}}};
    const nlohmann::json empty{{"ltc", nlohmann::json::array()},
                               {"doge", nlohmann::json::array()}};
    const std::string body = fetch_coin_peers(feed, in_use, kProxied);
    EXPECT_EQ(nlohmann::json::parse(body), empty) << body;
    EXPECT_EQ(core::coin_peer_seeds_for_remote_viewer(feed, in_use), empty);

    EXPECT_EQ(nlohmann::json::parse(fetch_coin_peers(mixed_coin_peers(), nullptr, kProxied)),
              (nlohmann::json{{"ltc", nlohmann::json::array()}}));

    // A coin value that is not an array: an empty array. A feed that is not
    // an object: {}.
    EXPECT_EQ(core::coin_peer_seeds_for_remote_viewer(
                  nlohmann::json{{"ltc", "11.22.33.44:9333"}}, nlohmann::json::object()),
              (nlohmann::json{{"ltc", nlohmann::json::array()}}));
    EXPECT_EQ(core::coin_peer_seeds_for_remote_viewer(
                  nlohmann::json::array({"11.22.33.44:9333"}), nlohmann::json::object()),
              nlohmann::json::object());
}

// BCH with no peer manager lists daemon.connected_peer() in its feed, and
// the lane reports it as connected (impl/bch/pool_entrypoint.hpp): a proxied
// viewer never gets it, alone or among other peers. A direct local viewer
// does.
TEST(IpMask, CoinPeerSeedsNeverServeTheBchConnectedPeer)
{
    const nlohmann::json in_use{
        {"bch", {{"connected", nlohmann::json::array({"11.22.33.61:8333"})},
                 {"pinned", nlohmann::json::array()}}}};
    const nlohmann::json alone{{"bch", nlohmann::json::array({"11.22.33.61:8333"})}};
    EXPECT_EQ(nlohmann::json::parse(fetch_coin_peers(alone, in_use, kProxied)),
              (nlohmann::json{{"bch", nlohmann::json::array()}}));
    EXPECT_EQ(nlohmann::json::parse(fetch_coin_peers(alone, in_use, {})), alone);

    const nlohmann::json among{
        {"bch", nlohmann::json::array({"11.22.33.62:8333", "11.22.33.61:8333"})}};
    const std::string body = fetch_coin_peers(among, in_use, kProxied);
    EXPECT_EQ(body.find("11.22.33.61"), std::string::npos) << body;
    EXPECT_EQ(nlohmann::json::parse(body),
              (nlohmann::json{{"bch", nlohmann::json::array({"11.22.33.62:8333"})}}));
}

// The seed rule entry by entry: an entry is kept only as "ip:port" with a
// publicly routable IP (::classify_address()); an IPv6 form that carries an
// IPv4 (6to4, NAT64, IPv4-compatible) is judged by that IPv4 too, and
// fec0::/10 is never kept. The in-use sets match by IP, on any port and in
// any written form, for their own coin only; a coin with no in-use entry
// gets an empty list.
TEST(IpMask, CoinPeerSeedRuleTable)
{
    struct Row
    {
        std::string entry;
        bool kept;
    };
    const std::vector<Row> table{
        {"11.22.33.44:9333", true},
        {"[2a01:4f8::10]:9333", true},
        {"2a01:4f8::10:9333", true},         // NetService::to_string() of IPv6
        {"::ffff:11.22.33.45:9333", true},   // IPv4-mapped
        {"11.22.33.44", false},              // no port
        {"11.22.33.44:0", false},
        {"10.1.2.3:9333", false},
        {"172.16.5.4:9333", false},
        {"172.31.255.1:9333", false},
        {"192.168.1.20:9333", false},
        {"[fc00::1]:9333", false},
        {"[fd12::1]:9333", false},
        {"169.254.1.1:9333", false},
        {"[fe80::1]:9333", false},
        {"100.64.1.2:9333", false},
        {"100.127.255.254:9333", false},
        {"127.0.0.1:9333", false},
        {"[::1]:9333", false},
        {"::ffff:127.0.0.1:9333", false},
        {"0.0.0.0:9333", false},
        {"[::]:9333", false},
        {"224.0.0.1:9333", false},
        {"[ff02::1]:9333", false},
        {"240.0.0.1:9333", false},
        {"255.255.255.255:9333", false},
        {"203.0.113.7:9333", false},         // documentation
        {"[2001:db8::5]:9333", false},       // documentation
        {"198.18.0.1:9333", false},          // benchmark
        {kOnionHost + ":9333", false},
        {kI2pHost + ":0", false},
        {"seed.example.org:9333", false},
        {"", false},
        {"h:abcd1234", false},
        // An IPv6 form that carries an IPv4 (11.22.33.44 = 0b16:212c).
        {"[2002:b16:212c::1]:9333", true},     // 6to4, public IPv4
        {"[2002:c0a8:114::1]:9333", false},    // 6to4 of 192.168.1.20
        {"[2002:7f00:1::1]:9333", false},      // 6to4 of 127.0.0.1
        {"[64:ff9b::b16:212c]:9333", true},    // NAT64, public IPv4
        {"[64:ff9b::a01:203]:9333", false},    // NAT64 of 10.1.2.3
        {"[64:ff9b::6440:102]:9333", false},   // NAT64 of 100.64.1.2
        {"[::b16:212c]:9333", true},           // IPv4-compatible, public IPv4
        {"[::7f00:1]:9333", false},            // IPv4-compatible 127.0.0.1
        {"[::c0a8:114]:9333", false},          // IPv4-compatible 192.168.1.20
        {"[2003::1]:9333", true},              // not 2002::/16
        {"[fec0::1]:9333", false},             // site-local fec0::/10
        {"[feff::1]:9333", false},
    };
    for (const auto& r : table) {
        const nlohmann::json out = core::coin_peer_seeds_for_remote_viewer(
            nlohmann::json{{"ltc", nlohmann::json::array({r.entry})}},
            nlohmann::json{{"ltc", nlohmann::json::object()}});
        const nlohmann::json want =
            r.kept ? nlohmann::json::array({r.entry}) : nlohmann::json::array();
        EXPECT_EQ(out, (nlohmann::json{{"ltc", want}})) << r.entry;
    }

    const nlohmann::json feed{
        {"ltc", nlohmann::json::array({"11.22.33.44:9333", "2a01:4f8::10:9333",
                                       "11.22.33.46:9333", "11.22.33.47:9333",
                                       "[2002:b16:212c::1]:9333", "[64:ff9b::b16:212e]:9333"})},
        {"doge", nlohmann::json::array({"11.22.33.44:22556"})},
    };
    nlohmann::json in_use{
        {"ltc", {{"connected", nlohmann::json::array({"11.22.33.44:61000",
                                                      "[2a01:4f8:0:0::10]:9333"})},
                 {"pinned", nlohmann::json::array({"seed.example.org:9333", 7,
                                                   "11.22.33.46:9333"})}}},
        {"doge", {{"connected", nlohmann::json::array()}}}};
    // 6to4 of the connected 11.22.33.44 and NAT64 of the pinned 11.22.33.46
    // match by the IPv4 they carry.
    EXPECT_EQ(core::coin_peer_seeds_for_remote_viewer(feed, in_use),
              (nlohmann::json{{"ltc", nlohmann::json::array({"11.22.33.47:9333"})},
                              {"doge", nlohmann::json::array({"11.22.33.44:22556"})}}));
    // A coin with no in-use entry, or one that is not an object: empty.
    for (const nlohmann::json& doge : {nlohmann::json(nullptr), nlohmann::json::array()}) {
        if (doge.is_null())
            in_use.erase("doge");
        else
            in_use["doge"] = doge;
        EXPECT_EQ(core::coin_peer_seeds_for_remote_viewer(feed, in_use),
                  (nlohmann::json{{"ltc", nlohmann::json::array({"11.22.33.47:9333"})},
                                  {"doge", nlohmann::json::array()}}))
            << in_use.dump();
    }
}

// The peers in use are not known: the in-use hook is not wired, throws, or
// returns no object. A viewer that is not direct local gets every coin with
// an empty list; a feed that is not an object gives {}. A direct local
// viewer still gets the feed.
TEST(IpMask, CoinPeerSeedsFailClosedWhenTheInUseSetsAreNotKnown)
{
    const nlohmann::json feed{{"ltc", nlohmann::json::array({"11.22.33.44:9333"})},
                              {"doge", nlohmann::json::array({"11.22.33.45:22556"})}};
    const nlohmann::json none{{"ltc", nlohmann::json::array()}, {"doge", nlohmann::json::array()}};
    int n = 0;
    auto viewer = [&n] { return "198.51.100." + std::to_string(++n); };   // one request each
    auto lane = [](const nlohmann::json& f) {
        auto mi = std::make_unique<MiningInterface>(/*testnet=*/false, /*node=*/nullptr,
                                                    c2pool::address::Blockchain::LITECOIN);
        mi->set_coin_peers_fn([f] { return f; });
        return mi;
    };

    // The hook throws.
    {
        auto mi = lane(feed);
        mi->set_coin_peers_in_use_fn([]() -> nlohmann::json { throw std::runtime_error("lane stopped"); });
        EXPECT_EQ(mi->rest_coin_peers(viewer()), none);
        EXPECT_EQ(mi->rest_coin_peers(viewer(), /*reveal_ips=*/true), feed);
    }
    // The hook returns no object.
    for (const nlohmann::json& bad : {nlohmann::json(nullptr), nlohmann::json::array({"ltc"}),
                                      nlohmann::json("ltc"), nlohmann::json(7)}) {
        auto mi = lane(feed);
        mi->set_coin_peers_in_use_fn([bad] { return bad; });
        EXPECT_EQ(mi->rest_coin_peers(viewer()), none) << bad.dump();
    }
    // The feed is not an object: {} with no hook, and with a hook that throws.
    for (const nlohmann::json& f : {nlohmann::json::array({"11.22.33.44:9333"}),
                                    nlohmann::json("11.22.33.44:9333"), nlohmann::json(nullptr)}) {
        auto bare = lane(f);
        EXPECT_EQ(bare->rest_coin_peers(viewer()), nlohmann::json::object()) << f.dump();
        auto throwing = lane(f);
        throwing->set_coin_peers_in_use_fn([]() -> nlohmann::json { throw std::runtime_error("x"); });
        EXPECT_EQ(throwing->rest_coin_peers(viewer()), nlohmann::json::object()) << f.dump();
    }
    // Over HTTP, no hook: every coin empty.
    const std::string body = fetch_coin_peers(feed, nullptr, kProxied);
    EXPECT_EQ(nlohmann::json::parse(body), none) << body;
}

// rest_coin_peers(): the default argument is the filtered view; the "one
// request in 10 seconds" answer and the empty object of a node with no feed
// are the same for every viewer.
TEST(IpMask, CoinPeerSeedsDefaultIsFilteredAndRateLimitIsKept)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::LITECOIN);
    mi.set_coin_peers_fn([] { return mixed_coin_peers(); });
    mi.set_coin_peers_in_use_fn([] { return mixed_in_use(); });
    const auto def = mi.rest_coin_peers("198.51.100.1");
    EXPECT_EQ(def, (nlohmann::json{{"ltc", nlohmann::json::array({"11.22.33.44:9333"})}}));
    EXPECT_EQ(mi.rest_coin_peers("198.51.100.2", /*reveal_ips=*/false), def);
    EXPECT_EQ(mi.rest_coin_peers("198.51.100.3", /*reveal_ips=*/true), mixed_coin_peers());

    // A second request of one viewer address within 10 seconds.
    const auto again = mi.rest_coin_peers("198.51.100.3", /*reveal_ips=*/true);
    EXPECT_EQ(again["error"], "rate_limited");
    EXPECT_TRUE(again.contains("retry_after"));

    // No feed wired: an empty object for every viewer.
    MiningInterface bare(/*testnet=*/false, /*node=*/nullptr,
                         c2pool::address::Blockchain::LITECOIN);
    EXPECT_EQ(bare.rest_coin_peers("198.51.100.4"), nlohmann::json::object());
    EXPECT_EQ(bare.rest_coin_peers("198.51.100.5", /*reveal_ips=*/true), nlohmann::json::object());
}

// /merged_stats: "rpc_host" as an IP and as a host name.
TEST(IpMask, MergedStatsRpcHostOnlyForDirectLocalViewer)
{
    expect_merged_stats_rule("203.0.113.50");
}

TEST(IpMask, MergedStatsRpcHostNameOnlyForDirectLocalViewer)
{
    expect_merged_stats_rule("dogecoind.internal.example");
}
