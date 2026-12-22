// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Local-only gate for the sensitive web routes.
//
// /web/log and /logs/export show peer and miner IP addresses; /control/*
// stays behind the same gate (no route serves it since #1981 removed
// /control/mining/*); /api/config, /api/admin/* and /api/tx-inject/* are
// documented local-only.
//
// These routes answer only a direct local request: loopback peer AND no
// X-Forwarded-For / Forwarded / X-Real-IP header. A query parameter never
// opens them.
//
// The JSON-RPC methods the explorer callbacks back (getblockchaininfo,
// getblockhash, getblock, getmempoolinfo, getrawmempool) answer from them
// only when the explorer is on and the request is direct local, and
// GET /api/explorer/* answers a direct local request only.
//
// The end-to-end cases run real HTTP requests through WebServer +
// HttpSession on 127.0.0.1; a proxied request is modelled by adding the
// header a reverse proxy adds. Non-loopback peers are covered through
// is_direct_local_request() directly.
#include <gtest/gtest.h>

#include <atomic>
#include <filesystem>
#include <random>
#include <string>
#include <utility>
#include <vector>

#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include <nlohmann/json.hpp>

#include <core/web_server.hpp>
#include <core/config_endpoint.hpp>
#include <core/settings_file.hpp>
#include <core/param_catalog.hpp>

namespace {

namespace net   = boost::asio;
namespace beast = boost::beast;
namespace http  = boost::beast::http;
using tcp = boost::asio::ip::tcp;

namespace ce = c2pool::config_endpoint;
using namespace c2pool::settings;

using Headers = std::vector<std::pair<std::string, std::string>>;

// One loopback request through the real server.
http::response<http::string_body> send(uint16_t port, http::verb method, const std::string& target,
                                       const Headers& headers, const std::string& body = {})
{
    net::io_context ioc;
    tcp::socket sock(ioc);
    sock.connect(tcp::endpoint(net::ip::make_address("127.0.0.1"), port));

    http::request<http::string_body> req{method, target, 11};
    req.set(http::field::host, "127.0.0.1");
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
    return res;
}

http::response<http::string_body> fetch(uint16_t port, const std::string& target,
                                        const Headers& headers)
{
    return send(port, http::verb::get, target, headers);
}

int get_status(uint16_t port, const std::string& target, const Headers& headers = {})
{
    return fetch(port, target, headers).result_int();
}

std::string get_body(uint16_t port, const std::string& target, const Headers& headers = {})
{
    return fetch(port, target, headers).body();
}

// One loopback HEAD: the status line and headers (the response has no body).
http::response<http::empty_body> send_head(uint16_t port, const std::string& target,
                                           const Headers& headers = {})
{
    net::io_context ioc;
    tcp::socket sock(ioc);
    sock.connect(tcp::endpoint(net::ip::make_address("127.0.0.1"), port));
    http::request<http::empty_body> req{http::verb::head, target, 11};
    req.set(http::field::host, "127.0.0.1");
    for (const auto& [name, value] : headers)
        req.set(name, value);
    http::write(sock, req);
    beast::flat_buffer buffer;
    http::response_parser<http::empty_body> parser;
    parser.skip(true);
    http::read(sock, buffer, parser);
    return parser.release();
}

int post_status(uint16_t port, const std::string& target, const Headers& headers = {})
{
    return send(port, http::verb::post, target, headers).result_int();
}

// One loopback JSON-RPC POST through the real server.
std::string post_body(uint16_t port, const std::string& body, const Headers& headers)
{
    return send(port, http::verb::post, "/", headers, body).body();
}

std::unique_ptr<core::WebServer> make_server(net::io_context& ioc,
                                             const std::string& dashboard_dir = {})
{
    auto ws = std::make_unique<core::WebServer>(ioc, "127.0.0.1", 0, false);
    ws->set_stratum_port(0);
    if (!dashboard_dir.empty())
        ws->set_dashboard_dir(dashboard_dir);
    auto* mi = ws->get_mining_interface();
    mi->set_config_fns(
        []() { return ce::resolved_config_json(); },
        []() { return ce::catalog_schema_json(); });
    ws->start();
    return ws;
}

// Pool admin callbacks (/api/admin/pool/*) that count each call that changes
// node state.
void wire_admin(core::MiningInterface* mi, std::atomic<int>& changes)
{
    mi->set_admin_list_bans_fn([]() { return nlohmann::json::array(); });
    mi->set_admin_ban_ip_fn([&changes](const std::string&, int) {
        ++changes;
        return nlohmann::json{{"ok", true}};
    });
    mi->set_admin_unban_ip_fn([&changes](const std::string&) {
        ++changes;
        return nlohmann::json{{"ok", true}};
    });
    mi->set_admin_drop_peer_fn([&changes](const std::string&) {
        ++changes;
        return nlohmann::json{{"ok", true}};
    });
}

// Every callback of the routes that change node state (/api/admin/pool/* and
// /api/admin/coin/peer/add), each counted.
void wire_all_admin(core::MiningInterface* mi, std::atomic<int>& changes)
{
    wire_admin(mi, changes);
    const auto change = [&changes](const std::string&, uint16_t) {
        ++changes;
        return nlohmann::json{{"ok", true}};
    };
    mi->set_admin_dial_peer_fn(change);
    mi->set_admin_whitelist_add_fn(change);
    mi->set_admin_whitelist_remove_fn(change);
    mi->set_admin_list_whitelist_fn([]() { return nlohmann::json::array(); });
    mi->set_admin_list_peers_fn([]() { return nlohmann::json::array(); });
    mi->set_admin_coin_list_peers_fn([](const std::string&) { return nlohmann::json::array(); });
    mi->set_admin_coin_add_peer_fn([&changes](const std::string&, const std::string&, uint16_t) {
        ++changes;
        return nlohmann::json{{"ok", true}};
    });
}

// The admin routes that change node state, and the read-only ones.
const std::vector<std::string> kStateChangingAdminRoutes = {
    "/api/admin/pool/bans/add?ip=203.0.113.7",
    "/api/admin/pool/bans/remove?ip=203.0.113.7",
    "/api/admin/pool/whitelist/add?host=203.0.113.7:9326",
    "/api/admin/pool/whitelist/remove?host=203.0.113.7:9326",
    "/api/admin/pool/peers/drop?ip=203.0.113.7",
    "/api/admin/pool/peers/dial?host=203.0.113.7:9326",
    "/api/admin/coin/peer/add?host=203.0.113.7:9333",
};
const std::vector<std::string> kAdminListRoutes = {
    "/api/admin/pool/bans/list", "/api/admin/pool/whitelist/list",
    "/api/admin/pool/peers/list", "/api/admin/coin/peers/list",
};

void publish_config()
{
    auto rc = std::make_shared<ResolvedConfig>();
    rc->seed_compiled_defaults(c2pool::catalog::C_DASH);
    ce::publish_resolved(rc, c2pool::catalog::C_DASH, "/tmp/x.toml");
}

http::fields with_header(const std::string& name, const std::string& value)
{
    http::fields f;
    f.set(name, value);
    return f;
}

}  // namespace

// ── is_direct_local_request(): peer address × proxy headers ────────────────

TEST(WebLocalOnly, LoopbackPeersWithoutProxyHeaderAreLocal)
{
    const http::fields none;
    EXPECT_TRUE(core::is_direct_local_request(net::ip::make_address("127.0.0.1"), none));
    EXPECT_TRUE(core::is_direct_local_request(net::ip::make_address("127.8.9.10"), none));
    EXPECT_TRUE(core::is_direct_local_request(net::ip::make_address("::1"), none));
    EXPECT_TRUE(core::is_direct_local_request(net::ip::make_address("::ffff:127.0.0.1"), none));
}

TEST(WebLocalOnly, NonLoopbackPeersAreNotLocal)
{
    const http::fields none;
    for (const char* a : {"10.0.0.5", "192.168.1.2", "203.0.113.7", "0.0.0.0",
                          "2001:db8::1", "::ffff:203.0.113.7", "::"})
        EXPECT_FALSE(core::is_direct_local_request(net::ip::make_address(a), none)) << a;
}

TEST(WebLocalOnly, LoopbackPeerBehindProxyIsNotLocal)
{
    const auto lo = net::ip::make_address("127.0.0.1");
    EXPECT_FALSE(core::is_direct_local_request(lo, with_header("X-Forwarded-For", "203.0.113.7")));
    EXPECT_FALSE(core::is_direct_local_request(lo, with_header("x-forwarded-for", "203.0.113.7")));
    EXPECT_FALSE(core::is_direct_local_request(lo, with_header("Forwarded", "for=203.0.113.7")));
    EXPECT_FALSE(core::is_direct_local_request(lo, with_header("X-Real-IP", "203.0.113.7")));
    EXPECT_FALSE(core::is_direct_local_request(lo, with_header("X-Forwarded-Host", "pool.example")));
    EXPECT_FALSE(core::is_direct_local_request(lo, with_header("X-Forwarded-Proto", "https")));
    EXPECT_FALSE(core::is_direct_local_request(lo, with_header("Via", "1.1 caddy")));
    // Even a proxy that forwards a loopback client is still a proxy.
    EXPECT_FALSE(core::is_direct_local_request(lo, with_header("X-Forwarded-For", "127.0.0.1")));
    EXPECT_FALSE(core::is_direct_local_request(lo, with_header("X-Forwarded-For", "")));
}

// ── End to end ─────────────────────────────────────────────────────────────

TEST(WebLocalOnly, LogsAndControlServeDirectLocal)
{
    net::io_context ioc;
    auto ws = make_server(ioc);
    std::atomic<int> changes{0};
    wire_admin(ws->get_mining_interface(), changes);
    const uint16_t port = ws->bound_port();

    EXPECT_EQ(get_status(port, "/web/log"), 200);
    EXPECT_EQ(get_status(port, "/logs/export?scope=all&format=csv"), 200);
    EXPECT_EQ(post_status(port, "/api/admin/pool/bans/remove?ip=203.0.113.7"), 200);
    EXPECT_EQ(changes.load(), 1);
}

TEST(WebLocalOnly, LogsAndControlRefuseProxiedRequest)
{
    net::io_context ioc;
    auto ws = make_server(ioc);
    std::atomic<int> changes{0};
    wire_admin(ws->get_mining_interface(), changes);
    const uint16_t port = ws->bound_port();
    const Headers xff{{"X-Forwarded-For", "203.0.113.7"}};

    EXPECT_EQ(get_status(port, "/web/log", xff), 403);
    EXPECT_EQ(get_status(port, "/logs/export?scope=all&format=csv", xff), 403);
    EXPECT_EQ(get_status(port, "/web/log", {{"Forwarded", "for=203.0.113.7"}}), 403);
    EXPECT_EQ(get_status(port, "/web/log", {{"X-Real-IP", "203.0.113.7"}}), 403);
    EXPECT_EQ(post_status(port, "/api/admin/pool/bans/add?ip=203.0.113.8", xff), 403);
    EXPECT_EQ(post_status(port, "/api/admin/pool/peers/drop?ip=203.0.113.8", xff), 403);
    EXPECT_EQ(changes.load(), 0) << "a refused request never reaches the node";
    // The 403 comes from the new gate, not from another handler.
    EXPECT_NE(get_body(port, "/web/log", xff).find("Logs and control are local-only"),
              std::string::npos);
    // A public route is not gated by the header.
    EXPECT_NE(get_status(port, "/local_rate", xff), 403);
}

// #1981: /control/mining/* (start, stop, restart, ban, unban) is removed. A
// direct local GET passes the /control/ gate and gets the not-found answer of
// any unknown path; nothing reaches the node.
TEST(WebLocalOnly, ControlMiningIsNotFound)
{
    const auto dir = std::filesystem::temp_directory_path()
                   / ("c2pool-control-mining-" + std::to_string(std::random_device{}()));
    std::filesystem::create_directories(dir);
    {
        net::io_context ioc;
        auto ws = make_server(ioc, dir.string());
        std::atomic<int> changes{0};
        wire_admin(ws->get_mining_interface(), changes);
        const uint16_t port = ws->bound_port();

        for (const char* target : {"/control/mining/stop", "/control/mining/start",
                                   "/control/mining/restart", "/control/mining/ban?target=203.0.113.7",
                                   "/control/mining/unban?target=203.0.113.7"}) {
            const auto res = fetch(port, target, {});
            EXPECT_EQ(res.result_int(), 404) << target;
            EXPECT_EQ(res.body(), "404 Not Found") << target;
        }
        // /ban_stats listed the /control/mining/ban set; it is removed with it.
        EXPECT_EQ(get_status(port, "/ban_stats"), 404);
        EXPECT_EQ(changes.load(), 0);
    }
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(WebLocalOnly, ConfigApiRefusesProxiedRequest)
{
    publish_config();
    net::io_context ioc;
    auto ws = make_server(ioc);
    const uint16_t port = ws->bound_port();

    EXPECT_EQ(get_status(port, "/api/config"), 200);
    EXPECT_EQ(get_status(port, "/api/config", {{"X-Forwarded-For", "203.0.113.7"}}), 403);
    EXPECT_EQ(get_status(port, "/api/config/schema", {{"X-Forwarded-For", "203.0.113.7"}}), 403);
    EXPECT_EQ(get_status(port, "/api/admin/pool/bans/list", {{"X-Forwarded-For", "203.0.113.7"}}), 403);
}

// A client behind an SSH port forward reaches the node from 127.0.0.1 with its
// own headers: a direct local client. The same call through a proxy is not.
TEST(WebLocalOnly, ASshForwardedTemplateCallIsLocal)
{
    net::io_context ioc;
    auto ws = make_server(ioc);
    const uint16_t port = ws->bound_port();
    const std::string call = R"({"jsonrpc":"2.0","id":1,"method":"getblocktemplate","params":[]})";
    Headers h{{"Host", "127.0.0.1:40123"}, {"Content-Type", "application/json"},
              {"User-Agent", "Python-urllib/3.12"}};
    EXPECT_NE(post_body(port, call, h).find("previousblockhash"), std::string::npos);
    h.push_back({"X-Forwarded-For", "203.0.113.7"});
    const std::string refused = post_body(port, call, h);
    EXPECT_NE(refused.find("getblocktemplate answers direct local clients only; remote miners use stratum"),
              std::string::npos) << refused;
}

// GET /mempool_entry (fee-parity shadow probe): a direct local request only,
// and nothing at all on a node that did not wire it (--mempool-entry-probe).
TEST(WebLocalOnly, MempoolEntryProbeIsDirectLocalOnly)
{
    const std::string txid(64, 'a');
    const std::string target = "/mempool_entry?txid=" + txid;
    {
        net::io_context ioc;
        auto ws = make_server(ioc);
        const uint16_t port = ws->bound_port();
        EXPECT_EQ(get_status(port, target), 404) << "unwired: the route serves nothing";
    }
    net::io_context ioc;
    auto ws = make_server(ioc);
    std::string seen;
    ws->get_mining_interface()->set_mempool_entry_fn([&seen](std::string hex) -> nlohmann::json {
        seen = hex;
        return {{"in_pool", false}, {"reason", "not-in-pool"}};
    });
    const uint16_t port = ws->bound_port();

    EXPECT_EQ(get_status(port, target), 200);
    EXPECT_EQ(seen, txid);
    EXPECT_NE(get_body(port, target).find("not-in-pool"), std::string::npos);
    EXPECT_EQ(get_status(port, "/mempool_entry?txid=xyz"), 400);
    EXPECT_EQ(get_status(port, "/mempool_entry"), 400);

    // Behind a same-host reverse proxy the peer is 127.0.0.1 too: refused.
    seen.clear();
    for (const auto& h : Headers{{"X-Forwarded-For", "203.0.113.7"},
                                 {"X-Real-IP", "203.0.113.7"},
                                 {"Forwarded", "for=203.0.113.7"},
                                 {"Via", "1.1 caddy"}}) {
        EXPECT_EQ(get_status(port, target, {h}), 403) << h.first;
        EXPECT_NE(get_body(port, target, {h}).find("mempool-entry-local-only"), std::string::npos)
            << h.first;
    }
    EXPECT_TRUE(seen.empty()) << "a refused request never reaches the node";
}

// ── Admin routes that change state: POST only ──────────────────────────────

TEST(WebLocalOnly, StateChangingAdminRoutesArePostOnly)
{
    net::io_context ioc;
    auto ws = make_server(ioc);
    std::atomic<int> changes{0};
    wire_all_admin(ws->get_mining_interface(), changes);
    const uint16_t port = ws->bound_port();

    for (const auto& target : kStateChangingAdminRoutes) {
        SCOPED_TRACE(target);
        changes = 0;
        const auto get = fetch(port, target, {});
        EXPECT_EQ(get.result_int(), 405);
        EXPECT_EQ(std::string(get[http::field::allow]), "POST");
        const auto head = send_head(port, target);
        EXPECT_EQ(head.result_int(), 405);
        EXPECT_EQ(std::string(head[http::field::allow]), "POST");
        EXPECT_EQ(changes.load(), 0) << "a refused request never reaches the node";
        EXPECT_EQ(post_status(port, target), 200);
        EXPECT_EQ(changes.load(), 1);
    }
    changes = 0;
    for (const auto& target : kAdminListRoutes) {
        EXPECT_EQ(get_status(port, target), 200) << target;
        EXPECT_EQ(post_status(port, target), 200) << target;
        EXPECT_EQ(std::string(send_head(port, target)[http::field::allow]), "GET, POST") << target;
    }
    EXPECT_EQ(changes.load(), 0);
}

// ── The query: exact keys, and no key opens a local-only route ─────────────

TEST(WebLocalOnly, QueryTokenHasNoEffect)
{
    net::io_context ioc;
    auto ws = make_server(ioc);
    const uint16_t port = ws->bound_port();
    const Headers xff{{"X-Forwarded-For", "203.0.113.7"}};

    EXPECT_EQ(get_status(port, "/web/log?token=t0k-local-only-test", xff), 403);
    EXPECT_EQ(get_status(port, "/logs/export?format=csv&token=t0k-local-only-test", xff), 403);
    EXPECT_EQ(get_status(port, "/control/x?token=t0k-local-only-test", xff), 403);
}

// ?hip=, ?xip= and a value that holds "ip=" are not ?ip=; the first exact key counts.
TEST(WebLocalOnly, QueryKeysMatchExactly)
{
    net::io_context ioc;
    auto ws = make_server(ioc);
    std::vector<std::pair<std::string, int>> bans;
    auto* mi = ws->get_mining_interface();
    mi->set_admin_list_bans_fn([]() { return nlohmann::json::array(); });
    mi->set_admin_ban_ip_fn([&bans](const std::string& ip, int duration) {
        bans.emplace_back(ip, duration);
        return nlohmann::json{{"ok", true}};
    });
    const uint16_t port = ws->bound_port();
    const std::string add = "/api/admin/pool/bans/add?";
    const std::vector<std::pair<std::string, std::pair<std::string, int>>> cases = {
        {"hip=203.0.113.7", {"", 0}},
        {"xip=203.0.113.7&xduration=5", {"", 0}},
        {"note=ip=203.0.113.7", {"", 0}},
        {"IP=203.0.113.7", {"", 0}},
        {"ip", {"", 0}},
        {"", {"", 0}},
        {"hip=203.0.113.7&ip=203.0.113.8&xduration=5&duration=60", {"203.0.113.8", 60}},
        {"ip=203.0.113.9&ip=203.0.113.10", {"203.0.113.9", 0}},
        {"ip=203%2E0.113.11", {"203.0.113.11", 0}},
    };
    for (const auto& [query, want] : cases) {
        bans.clear();
        EXPECT_EQ(post_status(port, add + query), 200) << query;
        ASSERT_EQ(bans.size(), 1u) << query;
        EXPECT_EQ(bans[0], want) << query;
    }
}

// ── JSON-RPC explorer methods: explorer on AND direct local, else refused ───

namespace {

nlohmann::json rpc_result(uint16_t port, const std::string& method, const std::string& params,
                          const Headers& extra = {})
{
    Headers h{{"Host", "127.0.0.1"}, {"Content-Type", "application/json"}};
    h.insert(h.end(), extra.begin(), extra.end());
    const std::string body = post_body(
        port, R"({"jsonrpc":"2.0","id":1,"method":")" + method + R"(","params":)" + params + "}", h);
    auto j = nlohmann::json::parse(body, nullptr, false);
    return (j.is_object() && j.contains("result")) ? j["result"] : nlohmann::json("no result: " + body);
}

}  // namespace

TEST(WebLocalOnly, ExplorerRpcMethodsAnswerDirectLocalWhenEnabledOnly)
{
    net::io_context ioc;
    auto ws = make_server(ioc);
    auto* mi = ws->get_mining_interface();
    int calls = 0;
    mi->set_explorer_chaininfo_fn([&calls](const std::string&) -> nlohmann::json {
        ++calls; return {{"chain", "main"}, {"blocks", 7}};
    });
    mi->set_explorer_blockhash_fn([&calls](uint32_t, const std::string&) -> std::string {
        ++calls; return std::string(64, 'b');
    });
    mi->set_explorer_getblock_fn([&calls](const std::string& h, const std::string&) -> nlohmann::json {
        ++calls; return {{"hash", h}, {"tx", nlohmann::json::array()}};
    });
    mi->set_explorer_mempoolinfo_fn([&calls](const std::string&) -> nlohmann::json {
        ++calls; return {{"size", 3}};
    });
    mi->set_explorer_rawmempool_fn([&calls](const std::string&, bool, uint32_t) -> nlohmann::json {
        ++calls; return nlohmann::json::array({std::string(64, 'c')});
    });
    const uint16_t port = ws->bound_port();
    const std::string hash(64, 'a');
    const std::string hp = "[\"" + hash + "\"]";

    // The not-enabled answers.
    auto expect_refused = [&](const Headers& extra, const std::string& why) {
        EXPECT_EQ(rpc_result(port, "getblockchaininfo", "[]", extra),
                  (nlohmann::json{{"error", "explorer not enabled"}})) << why;
        EXPECT_TRUE(rpc_result(port, "getblockhash", "[1]", extra).is_null()) << why;
        EXPECT_TRUE(rpc_result(port, "getblock", hp, extra).is_null()) << why;
        EXPECT_EQ(rpc_result(port, "getmempoolinfo", "[]", extra), nlohmann::json::object()) << why;
        EXPECT_EQ(rpc_result(port, "getrawmempool", "[false]", extra), nlohmann::json::array()) << why;
    };

    // Explorer off: refused even to a direct local client.
    ASSERT_FALSE(mi->is_explorer_enabled());
    expect_refused({}, "explorer off, direct local");
    EXPECT_EQ(calls, 0);

    mi->set_explorer_enabled(true);

    // Behind a proxy (the peer is loopback too): refused, callbacks not run.
    for (const auto& h : Headers{{"X-Forwarded-For", "203.0.113.7"},
                                 {"X-Real-IP", "203.0.113.7"},
                                 {"Forwarded", "for=203.0.113.7"},
                                 {"Via", "1.1 caddy"}})
        expect_refused({h}, "proxied: " + h.first);
    EXPECT_EQ(calls, 0) << "a refused request never reaches the node";

    // Direct local with the explorer on: served.
    EXPECT_EQ(rpc_result(port, "getblockchaininfo", "[]").value("blocks", 0), 7);
    EXPECT_EQ(rpc_result(port, "getblockhash", "[1]"), std::string(64, 'b'));
    EXPECT_EQ(rpc_result(port, "getblock", hp).value("hash", ""), hash);
    EXPECT_EQ(rpc_result(port, "getmempoolinfo", "[]").value("size", 0), 3);
    EXPECT_EQ(rpc_result(port, "getrawmempool", "[false]").size(), 1u);
    EXPECT_EQ(calls, 5);
}

// GET /api/explorer/*: a direct local request only; a same-host proxied one
// (127.0.0.1 with a forwarding header) is refused before the callbacks.
TEST(WebLocalOnly, ExplorerRouteRefusesProxiedRequest)
{
    net::io_context ioc;
    auto ws = make_server(ioc);
    auto* mi = ws->get_mining_interface();
    int calls = 0;
    mi->set_explorer_chaininfo_fn([&calls](const std::string&) -> nlohmann::json {
        ++calls; return {{"chain", "main"}, {"blocks", 7}};
    });
    mi->set_explorer_enabled(true);
    const uint16_t port = ws->bound_port();
    const std::string target = "/api/explorer/getblockchaininfo";

    for (const auto& h : Headers{{"X-Forwarded-For", "203.0.113.7"},
                                 {"X-Real-IP", "203.0.113.7"},
                                 {"Forwarded", "for=203.0.113.7"},
                                 {"Via", "1.1 caddy"}}) {
        EXPECT_EQ(get_status(port, target, {h}), 403) << h.first;
        EXPECT_NE(get_body(port, target, {h}).find("Explorer API is local-only"), std::string::npos)
            << h.first;
    }
    EXPECT_EQ(calls, 0) << "a refused request never reaches the node";

    EXPECT_EQ(get_status(port, target), 200);
    EXPECT_NE(get_body(port, target).find("\"blocks\":7"), std::string::npos);
    EXPECT_GT(calls, 0);
}
