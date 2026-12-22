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
// X-Forwarded-For / Forwarded / X-Real-IP header, whose Host names this
// machine, whose Origin and Sec-Fetch-Site, when present, are this origin's
// own, and that carries the node token (core/web_local_auth.hpp). A query
// parameter never opens them. Every request here carries the token unless the
// test is about the token, so that each refusal comes from the rule under
// test.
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
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#ifndef _WIN32
#include <sys/wait.h>   // WEXITSTATUS
#include <unistd.h>     // geteuid
#endif

#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include <nlohmann/json.hpp>

#include "log_record_capture.hpp"
#include "stratum_port_http_test_util.hpp"
#include "web_local_auth_test_util.hpp"

#include <core/web_local_auth.hpp>
#include <core/web_server.hpp>
#include <core/config_endpoint.hpp>
#include <core/settings_file.hpp>
#include <core/param_catalog.hpp>

#ifndef C2POOL_SRC_ROOT
#error "C2POOL_SRC_ROOT must be defined for the in-tree client KAT"
#endif

namespace {

namespace net   = boost::asio;
namespace beast = boost::beast;
namespace http  = boost::beast::http;
using tcp = boost::asio::ip::tcp;

namespace ce = c2pool::config_endpoint;
using namespace c2pool::settings;

using Headers = std::vector<std::pair<std::string, std::string>>;

// A header with this value is left out of the request.
const std::string kNone = "(none)";
const Headers kNoToken{{"Authorization", kNone}};

// Host and the node token, unless `headers` says otherwise.
void set_headers(http::fields& req, const Headers& headers)
{
    req.set(http::field::host, "127.0.0.1");
    req.set(http::field::authorization, core::test::node_token_header());
    for (const auto& [name, value] : headers) {
        if (value == kNone)
            req.erase(name);
        else
            req.set(name, value);
    }
}

// One loopback request through the real server.
http::response<http::string_body> send(uint16_t port, http::verb method, const std::string& target,
                                       const Headers& headers, const std::string& body = {})
{
    net::io_context ioc;
    tcp::socket sock(ioc);
    sock.connect(tcp::endpoint(net::ip::make_address("127.0.0.1"), port));

    http::request<http::string_body> req{method, target, 11};
    set_headers(req, headers);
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
    set_headers(req, headers);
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
    core::test::give_node_token(*ws);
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

// A server with every local-only route wired. calls counts the callbacks run.
struct LocalServer {
    net::io_context ioc;
    std::unique_ptr<core::WebServer> ws;
    std::atomic<int> calls{0};
    uint16_t port = 0;

    template <typename Configure>
    explicit LocalServer(Configure&& configure, const std::string& address = "127.0.0.1")
    {
        publish_config();
        ce::set_control_token(kControlToken);
        ws = std::make_unique<core::WebServer>(ioc, address, 0, false);
        core::test::give_node_token(*ws);
        ws->set_stratum_port(0);
        auto* mi = ws->get_mining_interface();
        wire_all_admin(mi, calls);
        const auto ok = [this]() {
            ++calls;
            return nlohmann::json{{"ok", true}};
        };
        mi->set_config_fns([ok]() { return ok(); }, [ok]() { return ok(); });
        mi->set_config_apply_fn([ok](const std::string&) { return ok(); });
        mi->set_tx_inject_submit_fn([ok](const std::string&) { return ok(); });
        mi->set_tx_inject_validate_fn([ok](const std::string&) { return ok(); });
        mi->set_mempool_entry_fn([ok](std::string) { return ok(); });
        mi->set_utxo_scan_fn([ok](const std::string&, const std::atomic<bool>&) { return ok(); });
        mi->set_explorer_chaininfo_fn([ok](const std::string&) { return ok(); });
        mi->set_explorer_rawmempool_fn([ok](const std::string&, bool, uint32_t) { return ok(); });
        mi->set_explorer_enabled(true);
        configure(*ws);
        ws->start();
        port = ws->bound_port();
    }
    LocalServer() : LocalServer([](core::WebServer&) {}) {}
    ~LocalServer()
    {
        ws->stop();
        ce::clear_control_token();
    }

    static constexpr const char* kControlToken = "local-only-test-control-token";
};

// Every local-only REST route.
struct Route {
    http::verb method;
    std::string target;
    std::string body;
};
const std::vector<Route>& local_only_routes()
{
    static const std::vector<Route> routes = [] {
        const std::string inject =
            nlohmann::json{{"control_token", LocalServer::kControlToken}, {"raw_tx", "00"}}.dump();
        std::vector<Route> out = {
            {http::verb::get, "/web/log", {}},
            {http::verb::get, "/logs/export?scope=all&format=csv", {}},
            {http::verb::get, "/control/x", {}},
            {http::verb::get, "/mempool_entry?txid=" + std::string(64, 'a'), {}},
            {http::verb::get, "/api/tx-inject-status", {}},
            {http::verb::get, "/api/tx-inject/ledger", {}},
            {http::verb::get, "/api/utxo/scan?script=51", {}},
            {http::verb::get, "/api/config", {}},
            {http::verb::get, "/api/config/schema", {}},
            {http::verb::get, "/api/explorer/getblockchaininfo", {}},
            {http::verb::post, "/api/config/apply", "{}"},
            {http::verb::post, "/api/tx-inject/submit", inject},
            {http::verb::post, "/api/tx-inject/validate", inject},
        };
        for (const auto& t : kAdminListRoutes)
            out.push_back({http::verb::get, t, {}});
        for (const auto& t : kStateChangingAdminRoutes)
            out.push_back({http::verb::post, t, {}});
        return out;
    }();
    return routes;
}

int status_of(uint16_t port, const Route& r, const Headers& headers = {})
{
    return send(port, r.method, r.target, headers, r.body).result_int();
}

// Every route refuses a request with `headers` (403) and runs no callback.
void expect_all_refused(LocalServer& s, const Headers& headers)
{
    const int before = s.calls.load();
    for (const auto& r : local_only_routes())
        EXPECT_EQ(status_of(s.port, r, headers), 403) << r.target;
    EXPECT_EQ(s.calls.load(), before) << "a refused request never reaches the node";
}

// Every route answers a request with `headers`. /api/utxo/scan answers 429
// when it was asked a moment ago.
void expect_all_served(LocalServer& s, const Headers& headers)
{
    for (const auto& r : local_only_routes()) {
        const int st = status_of(s.port, r, headers);
        EXPECT_TRUE(st == 200 || (st == 429 && r.target.rfind("/api/utxo/scan", 0) == 0))
            << r.target << ": " << st;
    }
}

// The JSON-RPC methods that hand out or take proof of work; rpc_refused():
// a call with `headers` was refused as not direct local.
const std::vector<std::pair<std::string, std::string>> kPowMethods = {
    {"getwork", "[]"},
    {"submitwork", R"(["00","00","00"])"},
    {"getblocktemplate", "[]"},
    {"submitblock", R"(["00"])"},
    {"mining.submit", R"(["user","job","00000000","00000000","00000000"])"},
};
std::string rpc_error(uint16_t port, const std::string& method, const std::string& params,
                      const Headers& headers)
{
    const auto res = nlohmann::json::parse(post_body(
        port, R"({"jsonrpc":"2.0","id":1,"method":")" + method + R"(","params":)" + params + "}", headers));
    return res.contains("error") ? res["error"].value("message", "") : "";
}
bool rpc_refused(uint16_t port, const std::string& method, const std::string& params,
                 const Headers& headers)
{
    return rpc_error(port, method, params, headers).find("answers direct local clients") != std::string::npos;
}

// A request sent as written.
int raw_status(uint16_t port, const std::string& raw, const std::string& address = "127.0.0.1")
{
    net::io_context ioc;
    tcp::socket sock(ioc);
    sock.connect(tcp::endpoint(net::ip::make_address(address), port));
    net::write(sock, net::buffer(raw));
    beast::flat_buffer buffer;
    http::response<http::string_body> res;
    http::read(sock, buffer, res);
    return res.result_int();
}

std::size_t count_in(const std::vector<std::string>& records, const std::string& needle)
{
    std::size_t n = 0;
    for (const auto& r : records)
        n += r.find(needle) != std::string::npos;
    return n;
}
std::size_t count_records(const core::test::LogRecordCapture& log, const std::string& needle)
{
    return count_in(log.records(), needle);
}
std::size_t count_warnings(const core::test::LogRecordCapture& log, const std::string& needle)
{
    return count_in(log.warnings(), needle);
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
    for (const char* name : {"X-Forwarded-Server", "X-Original-Forwarded-For", "X-Client-IP",
                             "True-Client-IP", "CF-Connecting-IP", "Fastly-Client-IP"})
        EXPECT_FALSE(core::is_direct_local_request(lo, with_header(name, "203.0.113.7"))) << name;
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

// ── Host, Origin and Sec-Fetch-Site ────────────────────────────────────────

TEST(WebLocalOnly, LocalHostHeaderForms)
{
    const std::vector<std::string> none;
    for (const char* h : {"localhost", "LocalHost", "localhost:8080", "localhost:", "127.0.0.1",
                          "127.0.0.1:40123", "127.0.1.1", "127.255.255.254:1", "[::1]", "[::1]:8080",
                          "[0:0:0:0:0:0:0:1]:8080"})
        EXPECT_TRUE(core::is_local_host_header(h, none)) << h;
    for (const char* h : {"", ":8080", "pool.example", "localhost.pool.example", "localhost.", "xlocalhost",
                          "127.0.0.1.pool.example", "127.0.0.1:80:80", "127.0.0.1:x", "127.0.0.1:123456",
                          "127.1", "127.0.0.01", "0177.0.0.1", "2130706433", "0x7f.0.0.1", "128.0.0.1",
                          "10.0.0.5", "0.0.0.0", "::1", "[::1", "[::1]x", "[::]", "[::1%lo]", "[2001:db8::1]",
                          "[::ffff:127.0.0.1]", "user@localhost", "localhost/x", "localhost ", "[localhost]"})
        EXPECT_FALSE(core::is_local_host_header(h, none)) << h;
}

TEST(WebLocalOnly, WebLocalHostNames)
{
    std::vector<std::string> hosts;
    for (const char* n : {"Node.Lan", "10.8.0.1", "fd00::5", "[fd00:0::6]", "my_node", "node.lan"})
        EXPECT_TRUE(core::add_web_local_host(n, hosts)) << n;
    EXPECT_EQ(hosts, (std::vector<std::string>{"node.lan", "10.8.0.1", "[fd00::5]", "[fd00::6]", "my_node"}));
    for (const char* n : {"", "node.lan:8080", "[fd00::5]:80", "http://node.lan", "*", "a b", "node/x",
                          "[node]", "fd00::5%eth0"})
        EXPECT_FALSE(core::add_web_local_host(n, hosts)) << n;
    EXPECT_EQ(hosts.size(), 5u);
    for (const char* h : {"node.lan", "NODE.lan:8080", "10.8.0.1:1", "[fd00::5]:80", "[fd00:0:0::6]"})
        EXPECT_TRUE(core::is_local_host_header(h, hosts)) << h;
    for (const char* h : {"x.node.lan", "node", "10.8.0.2", "[fd00::7]"})
        EXPECT_FALSE(core::is_local_host_header(h, hosts)) << h;
}

TEST(WebLocalOnly, SameHttpOrigin)
{
    EXPECT_TRUE(core::is_same_http_origin("http://127.0.0.1:8080", "127.0.0.1:8080"));
    EXPECT_TRUE(core::is_same_http_origin("HTTP://LocalHost", "localhost"));
    for (const char* o : {"", "null", "http://", "127.0.0.1:8080", "https://127.0.0.1:8080",
                          "http://127.0.0.1:9090", "http://127.0.0.1", "http://127.0.0.1:8080/",
                          "http://pool.example", "http://127.0.0.1:8080.pool.example"})
        EXPECT_FALSE(core::is_same_http_origin(o, "127.0.0.1:8080")) << o;
}

TEST(WebLocalOnly, LocalOnlyRoutesCheckHostName)
{
    LocalServer s([](core::WebServer& w) { core::test::give_node_token(w, {"node.example"}); });
    for (const char* host : {"other.example", "x.example", "x.example:8080", "203.0.113.7"}) {
        SCOPED_TRACE(host);
        expect_all_refused(s, {{"Host", host}});
    }
    {
        SCOPED_TRACE("no Host");
        expect_all_refused(s, {{"Host", kNone}});
    }
    for (const char* host : {"localhost:18080", "127.0.0.1:40123", "127.0.1.1", "[::1]:8080",
                             "node.example", "Node.Example:8080"}) {
        SCOPED_TRACE(host);
        expect_all_served(s, {{"Host", host}});
    }
    // Two Host headers: refused.
    const auto with_hosts = [&s](const std::string& hosts) {
        return raw_status(s.port, "GET /api/config HTTP/1.1\r\n" + hosts + "Authorization: "
                                      + core::test::node_token_header() + "\r\n\r\n");
    };
    EXPECT_EQ(with_hosts("Host: localhost\r\n"), 200);
    EXPECT_EQ(with_hosts("Host: localhost\r\nHost: localhost\r\n"), 403);
    EXPECT_EQ(with_hosts("Host: localhost\r\nHost: other.example\r\n"), 403);
    // A public route answers any Host.
    EXPECT_EQ(get_status(s.port, "/local_stats", {{"Host", "other.example"}}), 200);
    // The refusal says why.
    EXPECT_NE(get_body(s.port, "/api/config", {{"Host", "other.example"}}).find("--web-local-host"),
              std::string::npos);
}

// The same rules for a client on ::1.
TEST(WebLocalOnly, Ipv6LoopbackClientIsLocal)
{
    {
        net::io_context ioc;
        tcp::acceptor probe(ioc);
        beast::error_code ec;
        probe.open(tcp::v6(), ec);
        if (!ec)
            probe.bind({net::ip::address_v6::loopback(), 0}, ec);
        if (ec)
            GTEST_SKIP() << "no ::1 on this host: " << ec.message();
    }
    LocalServer s([](core::WebServer&) {}, "::1");
    const std::string token = "Authorization: " + core::test::node_token_header() + "\r\n";
    const auto status = [&s](const std::string& headers) {
        return raw_status(s.port, "GET /web/log HTTP/1.1\r\n" + headers + "\r\n", "::1");
    };
    const std::string host = "Host: [::1]:" + std::to_string(s.port) + "\r\n";
    EXPECT_EQ(status(host + token), 200);
    EXPECT_EQ(status(host), 403);
    EXPECT_EQ(status("Host: other.example\r\n" + token), 403);
    EXPECT_EQ(status(host + token + "X-Forwarded-For: 2001:db8::7\r\n"), 403);
}

TEST(WebLocalOnly, LocalOnlyRoutesNeedSameOrigin)
{
    LocalServer s;
    const std::string host = "127.0.0.1:8080";
    const std::vector<Headers> refused = {
        {{"Host", host}, {"Origin", "http://other.example"}},
        {{"Host", host}, {"Origin", "https://127.0.0.1:8080"}},
        {{"Host", host}, {"Origin", "http://127.0.0.1:9090"}},
        {{"Host", host}, {"Origin", "null"}},
        {{"Host", host}, {"Origin", ""}},
        {{"Host", host}, {"Sec-Fetch-Site", "cross-site"}},
        {{"Host", host}, {"Sec-Fetch-Site", "same-site"}},
        {{"Host", host}, {"Origin", "http://" + host}, {"Sec-Fetch-Site", "same-site"}},
        {{"Host", host}, {"Origin", "http://other.example"}, {"Sec-Fetch-Site", "same-origin"}},
    };
    for (const auto& h : refused) {
        SCOPED_TRACE(h.back().first + ": " + h.back().second);
        expect_all_refused(s, h);
    }
    const std::vector<Headers> served = {
        {{"Host", host}},
        {{"Host", host}, {"Origin", "http://" + host}},
        {{"Host", host}, {"Origin", "http://" + host}, {"Sec-Fetch-Site", "same-origin"}},
        {{"Host", host}, {"Sec-Fetch-Site", "same-origin"}},
        {{"Host", host}, {"Sec-Fetch-Site", "none"}},
    };
    for (const auto& h : served) {
        SCOPED_TRACE(h.back().first + ": " + h.back().second);
        expect_all_served(s, h);
    }
}

TEST(WebLocalOnly, LocalOnlyRoutesSendNoCorsHeaders)
{
    LocalServer s([](core::WebServer& w) { w.get_mining_interface()->set_cors_origin("*"); });
    const auto cors_headers = [](const auto& res) {
        int n = 0;
        for (const auto& f : res)
            n += beast::iequals(f.name_string().substr(0, 15), "Access-Control-");
        return n;
    };
    const Headers xff{{"X-Forwarded-For", "203.0.113.7"}};
    const Headers from_page{{"Origin", "http://127.0.0.1"}};
    for (const auto& r : local_only_routes()) {
        SCOPED_TRACE(r.target);
        const auto served = send(s.port, r.method, r.target, from_page, r.body);
        EXPECT_NE(served.result_int(), 403);
        EXPECT_EQ(cors_headers(served), 0) << "served";
        const auto refused = send(s.port, r.method, r.target, xff, r.body);
        EXPECT_EQ(refused.result_int(), 403);
        EXPECT_EQ(cors_headers(refused), 0) << "refused";
        const auto options = send(s.port, http::verb::options, r.target, from_page);
        EXPECT_EQ(options.result_int(), 403) << "OPTIONS";
        EXPECT_EQ(cors_headers(options), 0) << "OPTIONS";
        EXPECT_EQ(cors_headers(send_head(s.port, r.target)), 0) << "HEAD";
    }
    // A public route carries them as before.
    EXPECT_EQ(cors_headers(fetch(s.port, "/local_stats", {})), 3);
    const auto preflight = send(s.port, http::verb::options, "/local_stats", {});
    EXPECT_EQ(preflight.result_int(), 200);
    EXPECT_EQ(cors_headers(preflight), 3);
    EXPECT_EQ(std::string(preflight[http::field::access_control_allow_headers]), "Content-Type");

    // JSON-RPC: an answer a local-only method had a part in, served or
    // refused, alone or in a batch, carries none; a public method's does.
    const auto rpc = [&](const std::string& body, const Headers& h) {
        return cors_headers(send(s.port, http::verb::post, "/", h, body));
    };
    const std::string info = R"({"jsonrpc":"2.0","id":1,"method":"getinfo","params":[]})";
    const std::string blob = R"({"jsonrpc":"2.0","id":2,"method":"setmessageblob","params":[""]})";
    const std::string mempool = R"({"jsonrpc":"2.0","id":3,"method":"getrawmempool","params":[false]})";
    const std::string work = R"({"jsonrpc":"2.0","id":4,"method":"getwork","params":[]})";
    for (const Headers& h : {Headers{}, xff}) {
        EXPECT_EQ(rpc(info, h), 3);
        EXPECT_EQ(rpc("[" + info + "," + info + "]", h), 3);
        for (const auto& local : {blob, mempool, work}) {
            EXPECT_EQ(rpc(local, h), 0) << local;
            EXPECT_EQ(rpc("[" + info + "," + local + "]", h), 0) << local;
        }
    }
    EXPECT_EQ(rpc(info, {}), 3) << "a later request is not marked";
}

TEST(WebLocalOnly, PowMethodsCheckHostOrigin)
{
    LocalServer s;
    for (const auto& [method, params] : kPowMethods) {
        SCOPED_TRACE(method);
        EXPECT_FALSE(rpc_refused(s.port, method, params, {}));
        EXPECT_FALSE(rpc_refused(s.port, method, params, {{"Host", "localhost:9332"}}));
        for (const auto& h : Headers{{"Host", "other.example"}, {"Host", "x.example"}, {"Host", kNone},
                                     {"Origin", "http://other.example"}, {"Origin", "null"},
                                     {"Sec-Fetch-Site", "cross-site"}, {"Sec-Fetch-Site", "same-site"},
                                     {"X-Forwarded-For", "203.0.113.7"}})
            EXPECT_TRUE(rpc_refused(s.port, method, params, {h})) << h.first << ": " << h.second;
    }
}

// The error names the rule the request fails; a client that is not direct
// local is sent to stratum.
TEST(WebLocalOnly, PowMethodErrorNamesTheRule)
{
    LocalServer s;
    const std::string only = " answers direct local clients only";
    const std::string host_rule =
        ": Host must be localhost, a 127.0.0.0/8 address, [::1] or a --web-local-host name";
    for (const auto& [method, params] : kPowMethods) {
        SCOPED_TRACE(method);
        for (const std::string& host : {std::string("0.0.0.0:8080"), std::string("rig.example:9332"), kNone})
            EXPECT_EQ(rpc_error(s.port, method, params, {{"Host", host}}), method + only + host_rule) << host;
        EXPECT_EQ(rpc_error(s.port, method, params, {{"Origin", "null"}}),
                  method + only + ": Origin and Sec-Fetch-Site must be this origin's own");
        EXPECT_EQ(rpc_error(s.port, method, params, {{"Host", "rig.example"}, {"X-Forwarded-For", "203.0.113.7"}}),
                  method + only + "; remote miners use stratum");
    }
    EXPECT_EQ(rpc_error(s.port, "getblockcandidate", "[]", {{"Host", kNone}}),
              "getblockcandidate" + only + host_rule);
}

TEST(WebLocalOnly, RefusedLoopbackHostLoggedOnce)
{
    LocalServer s;
    core::test::LogRecordCapture log;
    const std::string line = "web: refused a loopback request with ";
    const std::string rule =
        ": Host must be localhost, a 127.0.0.0/8 address, [::1] or a --web-local-host name (logged once)";
    // None of these is a direct local request refused for its Host.
    get_status(s.port, "/api/config");
    get_status(s.port, "/local_stats", {{"Host", "other.example"}});
    get_status(s.port, "/api/config", {{"Host", "other.example"}, {"X-Forwarded-For", "203.0.113.7"}});
    get_status(s.port, "/api/config", {{"Origin", "null"}});
    EXPECT_EQ(count_records(log, line), 0u);

    get_status(s.port, "/api/config", {{"Host", "x.example"}});
    EXPECT_EQ(count_warnings(log, line + "Host x.example" + rule), 1u);
    get_status(s.port, "/web/log", {{"Host", "y.example"}});
    rpc_refused(s.port, "getwork", "[]", {{"Host", "z.example"}});
    EXPECT_EQ(count_records(log, line), 1u);
    // A request with no Host, and one with two, have a line of their own.
    for (int i = 0; i < 2; ++i) {
        rpc_refused(s.port, "getwork", "[]", {{"Host", kNone}});
        EXPECT_EQ(count_warnings(log, line + "no Host header" + rule), 1u);
        EXPECT_EQ(count_records(log, line), 2u + i);
        raw_status(s.port, "GET /api/config HTTP/1.1\r\nHost: localhost\r\nHost: x.example\r\n\r\n");
        EXPECT_EQ(count_records(log, line + "2 Host headers" + rule), 1u);
        EXPECT_EQ(count_records(log, line), 3u);
    }

    // A JSON-RPC method counts too.
    LocalServer t;
    rpc_refused(t.port, "getinfo", "[]", {{"Host", "y.example"}});
    EXPECT_EQ(count_records(log, line), 3u) << "a public method";
    rpc_refused(t.port, "getwork", "[]", {{"Host", "z.\xc3\xa9.example"}});
    EXPECT_EQ(count_records(log, line), 4u);
    EXPECT_EQ(count_records(log, line + "Host z.\\xc3\\xa9.example" + rule), 1u) << "escaped";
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
    LocalServer s;
    const std::string& t = core::test::kNodeToken;
    for (auto r : local_only_routes()) {
        if (!r.body.empty())
            continue;   // matched without a query only
        r.target += (r.target.find('?') == std::string::npos ? "?token=" : "&token=") + t;
        EXPECT_EQ(status_of(s.port, r, kNoToken), 403) << r.target;
        EXPECT_EQ(status_of(s.port, r, {{"X-Forwarded-For", "203.0.113.7"}}), 403) << r.target;
    }
    EXPECT_EQ(s.calls.load(), 0);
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

// ── The node token ─────────────────────────────────────────────────────────

namespace {

// A directory of its own, removed at the end.
struct TempDir {
    std::filesystem::path path;
    TempDir()
        : path(std::filesystem::temp_directory_path()
               / ("c2pool-web-token-" + std::to_string(std::random_device{}())))
    {
        std::filesystem::create_directories(path);
    }
    ~TempDir()
    {
        std::error_code ec;
        std::filesystem::permissions(path, std::filesystem::perms::owner_all, ec);
        std::filesystem::remove_all(path, ec);
    }
    std::filesystem::path token_file() const { return path / "web-admin.token"; }
};

std::string read_file(const std::filesystem::path& p)
{
    std::ifstream f(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

void write_file(const std::filesystem::path& p, const std::string& text,
                std::filesystem::perms mode = std::filesystem::perms::owner_read
                                            | std::filesystem::perms::owner_write)
{
    {
        std::ofstream f(p, std::ios::binary);
        f << text;
    }
    std::filesystem::permissions(p, mode);
}

bool is_hex64(const std::string& s)
{
    return s.size() == 64 && s.find_first_not_of("0123456789abcdef") == std::string::npos;
}

}  // namespace

TEST(WebLocalOnly, AdminTokenFileCreatedOwnerOnly)
{
    TempDir d;
    const auto dir = d.path / "new" / "data";   // created too
    const auto first = core::load_or_create_web_admin_token(dir);
    EXPECT_TRUE(is_hex64(first.token)) << first.reason;
    EXPECT_EQ(first.reason, "");
    EXPECT_EQ(first.path, (dir / "web-admin.token").string());
    EXPECT_EQ(read_file(first.path), first.token + "\n");
#ifndef _WIN32
    EXPECT_EQ(std::filesystem::status(first.path).permissions(),
              std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
#endif
    // A restart keeps it.
    EXPECT_EQ(core::load_or_create_web_admin_token(dir).token, first.token);
    // Deleted: a new one.
    std::filesystem::remove(first.path);
    const auto second = core::load_or_create_web_admin_token(dir);
    EXPECT_TRUE(is_hex64(second.token));
    EXPECT_NE(second.token, first.token);
}

TEST(WebLocalOnly, AdminTokenFileIsOneForProcessesThatStartTogether)
{
    for (int round = 0; round < 20; ++round) {
        TempDir d;
        std::vector<core::WebAdminToken> got(4);
        std::vector<std::thread> threads;
        for (auto& g : got)
            threads.emplace_back([&g, &d] { g = core::load_or_create_web_admin_token(d.path); });
        for (auto& t : threads)
            t.join();
        for (const auto& g : got) {
            EXPECT_TRUE(is_hex64(g.token)) << g.reason;
            EXPECT_EQ(g.token, got[0].token);
        }
    }
    // Created by another process that writes it a moment later.
    TempDir d;
    write_file(d.token_file(), "");
    std::thread other([&d] {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        std::ofstream(d.token_file(), std::ios::binary) << core::test::kNodeToken << "\n";
    });
    EXPECT_EQ(core::load_or_create_web_admin_token(d.path).token, core::test::kNodeToken);
    other.join();
}

TEST(WebLocalOnly, AdminTokenFileThatFailsACheckIsKeptAndRefused)
{
    using perms = std::filesystem::perms;
    const auto refused = [](const TempDir& d, const std::string& reason) {
        const auto t = core::load_or_create_web_admin_token(d.path);
        EXPECT_EQ(t.token, "");
        EXPECT_NE(t.reason.find(reason), std::string::npos) << t.reason;
        EXPECT_EQ(t.reason.find("0123456789abcdef"), std::string::npos) << "the reason holds the content";
    };
    for (const std::string& text : {std::string("short\n"), core::test::kNodeToken + " x",
                                    std::string(129, 'a'), std::string()}) {
        TempDir d;
        write_file(d.token_file(), text);
        refused(d, text.empty() ? "file is empty; delete it and restart the node" : "token");
        EXPECT_EQ(read_file(d.token_file()), text);
    }
    {
        TempDir d;
        std::filesystem::create_directory(d.token_file());
        refused(d, "");
        EXPECT_TRUE(std::filesystem::is_directory(d.token_file()));
    }
#ifndef _WIN32
    for (const auto mode : {perms::group_read, perms::others_read, perms::group_write, perms::owner_exec}) {
        TempDir d;
        write_file(d.token_file(), core::test::kNodeToken + "\n", perms::owner_read | perms::owner_write | mode);
        refused(d, "mode must be exactly 0600");
        EXPECT_EQ(read_file(d.token_file()), core::test::kNodeToken + "\n");
    }
    {
        TempDir d;
        write_file(d.path / "real", core::test::kNodeToken + "\n");
        std::filesystem::create_symlink(d.path / "real", d.token_file());
        refused(d, "symlink");
        EXPECT_TRUE(std::filesystem::is_symlink(d.token_file()));
    }
    {   // A dangling symlink is not written through.
        TempDir d;
        std::filesystem::create_symlink(d.path / "nowhere", d.token_file());
        refused(d, "symlink");
        EXPECT_FALSE(std::filesystem::exists(d.path / "nowhere"));
    }
    if (::geteuid() != 0) {   // a data directory that takes no file
        TempDir d;
        std::filesystem::permissions(d.path, perms::owner_read | perms::owner_exec);
        refused(d, "cannot create file");
        EXPECT_FALSE(std::filesystem::exists(d.token_file()));
    }
#endif
}

#ifndef _WIN32
TEST(WebLocalOnly, AdminTokenFileWithOtherAccessKeepsRoutesClosed)
{
    using perms = std::filesystem::perms;
    TempDir d;
    write_file(d.token_file(), core::test::kNodeToken + "\n",
               perms::owner_read | perms::owner_write | perms::group_read | perms::others_read);
    core::test::LogRecordCapture log;
    LocalServer s([&d](core::WebServer& w) { w.set_local_auth({}, d.path); });
    expect_all_refused(s, {});
    expect_all_refused(s, kNoToken);
    EXPECT_NE(get_body(s.port, "/web/log").find("loaded no token"), std::string::npos);
    EXPECT_EQ(read_file(d.token_file()), core::test::kNodeToken + "\n");
    EXPECT_EQ(std::filesystem::status(d.token_file()).permissions(),
              perms::owner_read | perms::owner_write | perms::group_read | perms::others_read);
    EXPECT_EQ(count_warnings(log, "web: token file " + d.token_file().string() + " refused ("), 1u);
    EXPECT_EQ(count_records(log, "local-only routes answer 403"), 1u);
    EXPECT_EQ(count_records(log, core::test::kNodeToken), 0u);
    // The methods that take proof of work need no token.
    EXPECT_FALSE(rpc_refused(s.port, "getwork", "[]", kNoToken));
}
#endif

// A server that set_local_auth() was not called for has no token.
TEST(WebLocalOnly, NoTokenLoadedKeepsRoutesClosed)
{
    LocalServer s([](core::WebServer& w) { w.get_mining_interface()->set_web_local_auth({}); });
    expect_all_refused(s, {});
    expect_all_refused(s, {{"Authorization", core::test::basic_auth("")}});
}

TEST(WebLocalOnly, LocalOnlyRoutesNeedToken)
{
    TempDir d;
    core::test::LogRecordCapture log;
    LocalServer s([&d](core::WebServer& w) { w.set_local_auth({}, d.path); });
    const std::string token = core::load_or_create_web_admin_token(d.path).token;
    ASSERT_TRUE(is_hex64(token));
    expect_all_refused(s, kNoToken);
    expect_all_served(s, {{"Authorization", core::test::basic_auth(token)}});
    EXPECT_NE(get_body(s.port, "/web/log", kNoToken).find("<data-dir>/web-admin.token"), std::string::npos);
    // The path is logged once; the token never is, and no answer holds it.
    EXPECT_EQ(count_records(log, "web: local-only routes need the token in " + d.token_file().string()), 1u);
    EXPECT_EQ(count_records(log, token), 0u);
    for (const char* target : {"/api/config", "/api/config/schema", "/web/log", "/logs/export", "/node_info"})
        EXPECT_EQ(get_body(s.port, target, {{"Authorization", core::test::basic_auth(token)}}).find(token),
                  std::string::npos) << target;
}

TEST(WebLocalOnly, WrongTokenRefused)
{
    LocalServer s;
    const std::string& t = core::test::kNodeToken;
    std::string one_byte = t;
    one_byte.back() = 'e';
    std::string upper = t;
    upper[10] = 'A';
    const std::string b64 = core::test::basic_auth(t).substr(6);
    const std::vector<std::string> wrong = {
        core::test::basic_auth(one_byte), core::test::basic_auth(upper), core::test::basic_auth(t.substr(0, 63)),
        core::test::basic_auth(t + "0"), core::test::basic_auth(""), core::test::basic_auth(t + ":"),
        core::test::basic_auth(":" + t),
        "Basic " + EncodeBase64(t), "Basic " + t, "Basic", "Basic ", "", t,
        "Bearer " + t, "Bearer " + b64, "Digest " + b64, "Basic" + b64,
        "Basic " + b64.substr(0, b64.size() - 1), "Basic " + b64 + "=", "Basic " + b64 + " x",
        "Basic !" + b64.substr(1), "Basic " + b64 + "," + b64,
    };
    const int before = s.calls.load();
    for (const auto& value : wrong) {
        const auto res = fetch(s.port, "/api/config", {{"Authorization", value}});
        EXPECT_EQ(res.result_int(), 403) << value;
        EXPECT_EQ(res.count(http::field::www_authenticate), 0u) << value;
    }
    EXPECT_EQ(fetch(s.port, "/api/config", kNoToken).count(http::field::www_authenticate), 0u);
    EXPECT_EQ(raw_status(s.port, "GET /api/config HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic " + b64
                                     + "\r\nAuthorization: Basic " + b64 + "\r\n\r\n"), 403) << "twice";
    EXPECT_EQ(s.calls.load(), before);

    // Any user name, and the scheme in any case.
    for (const std::string& value : {core::test::basic_auth(t), core::test::basic_auth(t, "admin"),
                                     core::test::basic_auth(t, "__cookie__"), "basic " + b64, "BASIC  " + b64})
        EXPECT_EQ(get_status(s.port, "/api/config", {{"Authorization", value}}), 200) << value;
}

// The token opens nothing for a request that is not direct local.
TEST(WebLocalOnly, TokenAloneIsNotLocal)
{
    LocalServer s;
    for (const char* name : {"X-Forwarded-For", "Forwarded", "X-Real-IP", "Via", "CF-Connecting-IP"}) {
        SCOPED_TRACE(name);
        expect_all_refused(s, {{name, "203.0.113.7"}});
    }
    stratum_http_test::WebNode node;
    ASSERT_TRUE(node.start("0.0.0.0", [&s](core::WebServer& w) { wire_all_admin(w.get_mining_interface(), s.calls); }));
    const int before = s.calls.load();
    for (const auto& r : local_only_routes()) {
        const auto st = stratum_http_test::exchange("127.0.0.1", node.stratum_port,
                                                    stratum_http_test::request("GET", r.target));
        ASSERT_TRUE(st.ok) << r.target;
        // /api/config/apply and the two POST routes: no GET route there.
        if (r.method == http::verb::get || r.target.rfind("/api/admin/", 0) == 0)
            EXPECT_EQ(st.status, 403u) << r.target;
    }
    EXPECT_EQ(s.calls.load(), before);
}

TEST(WebLocalOnly, RpcLocalMethodsNeedToken)
{
    LocalServer s;
    const auto call = [&s](const std::string& body, const Headers& h) { return post_body(s.port, body, h); };
    const std::string blob = R"({"jsonrpc":"2.0","id":1,"method":"setmessageblob","params":[""]})";
    const std::string candidate = R"({"jsonrpc":"2.0","id":2,"method":"getblockcandidate","params":[{}]})";
    const std::string info = R"({"jsonrpc":"2.0","id":3,"method":"getinfo","params":[]})";
    const Headers plain{{"Content-Type", "text/plain"}};
    const Headers plain_no_token{{"Content-Type", "text/plain"}, {"Authorization", kNone}};

    for (const auto& [body, method] : {std::pair{blob, "setmessageblob"}, std::pair{candidate, "getblockcandidate"}}) {
        SCOPED_TRACE(method);
        const std::string want = std::string(method) + " needs the token in <data-dir>/web-admin.token";
        for (const auto& b : {body, "[" + info + "," + body + "]"}) {
            EXPECT_NE(call(b, kNoToken).find(want), std::string::npos) << call(b, kNoToken);
            EXPECT_NE(call(b, plain_no_token).find(want), std::string::npos);
            EXPECT_EQ(call(b, plain).find(want), std::string::npos) << call(b, plain);
            EXPECT_NE(call(b, {{"X-Forwarded-For", "203.0.113.7"}}).find("answers direct local clients only"),
                      std::string::npos);
        }
    }
    // The message blob changed only with the token.
    auto* mi = s.ws->get_mining_interface();
    mi->set_operator_message_blob({1, 2, 3});
    call(blob, kNoToken);
    EXPECT_NE(call(R"({"jsonrpc":"2.0","id":1,"method":"getmessageblob","params":[]})", {}).find("010203"),
              std::string::npos);
    call(blob, {});
    EXPECT_EQ(call(R"({"jsonrpc":"2.0","id":1,"method":"getmessageblob","params":[]})", {}).find("010203"),
              std::string::npos);
    // The explorer methods: their not-enabled answers without the token.
    const int before = s.calls.load();
    EXPECT_NE(call(R"({"jsonrpc":"2.0","id":1,"method":"getblockchaininfo","params":[]})", kNoToken)
                  .find("explorer not enabled"), std::string::npos);
    EXPECT_EQ(s.calls.load(), before);
    call(R"({"jsonrpc":"2.0","id":1,"method":"getblockchaininfo","params":[]})", {});
    EXPECT_EQ(s.calls.load(), before + 1);
}

TEST(WebLocalOnly, PowMethodsNeedNoToken)
{
    LocalServer s;
    for (const auto& [method, params] : kPowMethods) {
        SCOPED_TRACE(method);
        EXPECT_FALSE(rpc_refused(s.port, method, params, kNoToken));
        EXPECT_FALSE(rpc_refused(s.port, method, params, {{"Authorization", core::test::basic_auth("x", "rig1")}}));
        EXPECT_TRUE(rpc_refused(s.port, method, params,
                                {{"Authorization", kNone}, {"X-Forwarded-For", "203.0.113.7"}}));
    }
}

TEST(WebLocalOnly, PeerRowsUnmaskOnlyWithToken)
{
    LocalServer s([](core::WebServer& w) {
        auto* mi = w.get_mining_interface();
        mi->set_peer_info_fn([] {
            return nlohmann::json::array({{{"address", "198.51.100.9:40312"}, {"incoming", true},
                                           {"version", "c2pool"}, {"ping_ms", 1.0}, {"txpool_size", 3}}});
        });
        mi->set_coin_peer_info_fn([] { return nlohmann::json::array({{{"addr", "198.51.100.9:9333"}}}); });
        core::MiningInterface::WorkerInfo worker;
        worker.username = "LTCpayoutAddr";
        worker.worker_name = "rig1";
        worker.connected_at = std::chrono::steady_clock::now();
        worker.remote_endpoint = "198.51.100.9:4321";
        mi->register_stratum_worker("s1", worker);
    });
    for (const char* target : {"/peer_list", "/pings", "/peer_versions", "/peer_txpool_sizes",
                               "/broadcaster_status", "/stratum_stats"}) {
        SCOPED_TRACE(target);
        EXPECT_NE(get_body(s.port, target).find("198.51.100.9"), std::string::npos) << get_body(s.port, target);
        const std::vector<Headers> masked = {kNoToken, {{"Authorization", core::test::basic_auth("x")}},
                                             {{"Host", "x.example"}}, {{"Origin", "http://other.example"}},
                                             {{"X-Forwarded-For", "203.0.113.7"}}};
        for (const auto& h : masked) {
            EXPECT_EQ(get_status(s.port, target, h), 200);
            EXPECT_EQ(get_body(s.port, target, h).find("198.51.100.9"), std::string::npos) << h[0].first;
        }
    }
    // An incoming peer is in the raw list only.
    EXPECT_NE(get_body(s.port, "/peer_addresses").find("198.51.100.9"), std::string::npos);
    EXPECT_EQ(get_body(s.port, "/peer_addresses", kNoToken).find("198.51.100.9"), std::string::npos);
}

TEST(WebLocalOnly, LoopbackModeServesWithoutToken)
{
    TempDir d;
    core::test::LogRecordCapture log;
    LocalServer s([&d](core::WebServer& w) {
        core::WebLocalAuthSettings settings;
        settings.mode = core::WebLocalAuthMode::Loopback;
        w.get_mining_interface()->set_cors_origin("*");
        w.set_local_auth(settings, d.path);
    });
    EXPECT_EQ(count_warnings(log, "web: --web-local-auth loopback: local-only routes answer loopback requests "
                                  "without the token; removed in the next release"), 1u);
    EXPECT_FALSE(std::filesystem::exists(d.token_file())) << "no token is needed";
    expect_all_served(s, kNoToken);
    // The other rules hold.
    expect_all_refused(s, {{"X-Forwarded-For", "203.0.113.7"}});
    expect_all_refused(s, {{"Host", "other.example"}});
    expect_all_refused(s, {{"Origin", "http://other.example"}});
    expect_all_refused(s, {{"Sec-Fetch-Site", "cross-site"}});
    for (const auto& t : kStateChangingAdminRoutes)
        EXPECT_EQ(get_status(s.port, t, kNoToken), 405) << t;
    EXPECT_EQ(fetch(s.port, "/api/config", kNoToken).count(http::field::access_control_allow_origin), 0u);
}

TEST(WebLocalOnly, TxInjectSubmitNeedsBothTokens)
{
    LocalServer s;
    const std::string with_control =
        nlohmann::json{{"control_token", LocalServer::kControlToken}, {"raw_tx", "00"}}.dump();
    const std::string without_control = nlohmann::json{{"raw_tx", "00"}}.dump();
    const std::string node_as_control =
        nlohmann::json{{"control_token", core::test::kNodeToken}, {"raw_tx", "00"}}.dump();
    const Headers control_as_node{{"Authorization", core::test::basic_auth(LocalServer::kControlToken)}};
    for (const char* target : {"/api/tx-inject/submit", "/api/tx-inject/validate"}) {
        SCOPED_TRACE(target);
        const int before = s.calls.load();
        EXPECT_EQ(send(s.port, http::verb::post, target, kNoToken, with_control).result_int(), 403);
        EXPECT_EQ(send(s.port, http::verb::post, target, control_as_node, with_control).result_int(), 403);
        EXPECT_EQ(send(s.port, http::verb::post, target, {}, without_control).result_int(), 403);
        EXPECT_EQ(send(s.port, http::verb::post, target, {}, node_as_control).result_int(), 403);
        EXPECT_EQ(s.calls.load(), before);
        EXPECT_EQ(send(s.port, http::verb::post, target, {}, with_control).result_int(), 200);
        EXPECT_EQ(s.calls.load(), before + 1);
    }
}

// The token file is no static file, with the dashboard directory beside or
// above the data directory, on the web port and on the stratum port.
TEST(WebLocalOnly, TokenFileNotServed)
{
    TempDir d;
    const auto data = d.path / "c2pool";
    const auto beside = d.path / "c2pool-web";
    std::filesystem::create_directories(beside);
    write_file(beside / "dashboard.html", "<html>dash</html>");
    write_file(d.path / "dashboard.html", "<html>dash</html>");
    const auto file = core::load_or_create_web_admin_token(data);
    ASSERT_TRUE(is_hex64(file.token));
    std::error_code ec;
    std::filesystem::create_symlink(file.path, d.path / "link.txt", ec);
    std::filesystem::copy_file(file.path, d.path / "WEB-Admin.Token", ec);

    const std::vector<std::pair<std::filesystem::path, std::vector<std::string>>> layouts = {
        {beside, {"/../c2pool/web-admin.token", "/..%2fc2pool%2fweb-admin.token", "/%2e%2e/c2pool/web-admin.token",
                  "//c2pool/web-admin.token", "/..\\c2pool\\web-admin.token", "/web-admin.token",
                  file.path, "/" + file.path}},
        {d.path, {"/c2pool/web-admin.token", "/c2pool//web-admin.token", "/c2pool/./web-admin.token",
                  "/c2pool%2fweb-admin.token", "/c2pool/web%2dadmin.token", "/link.txt", "/WEB-Admin.Token",
                  "/c2pool/web-admin.token?x=1"}},
    };
    for (const auto& layout : layouts) {
        const std::filesystem::path& dir = layout.first;
        SCOPED_TRACE(dir.string());
        stratum_http_test::WebNode node;
        ASSERT_TRUE(node.start("0.0.0.0", [&](core::WebServer& w) {
            w.get_mining_interface()->set_dashboard_always_ready(true);
            w.set_dashboard_dir(dir.string());
            w.set_local_auth({}, data);
        }));
        for (const uint16_t port : {node.web_port, node.stratum_port}) {
            const auto page = stratum_http_test::exchange("127.0.0.1", port,
                                                          stratum_http_test::request("GET", "/dashboard.html"));
            EXPECT_EQ(page.status, 200u) << "the layout serves static files";
            for (const auto& target : layout.second) {
                const auto res = stratum_http_test::exchange("127.0.0.1", port,
                                                             stratum_http_test::request("GET", target));
                EXPECT_EQ(res.raw.find(file.token), std::string::npos) << target;
                EXPECT_TRUE(res.status == 404u || !res.ok) << target << ": " << res.raw.substr(0, 60);
            }
        }
    }
}

#ifndef _WIN32
// scripts/c2pool-admin and explorer/explorer.py read the token file and send
// the token.
TEST(WebLocalOnly, InTreeClientsSendTheNodeToken)
{
    const std::filesystem::path repo = std::filesystem::path(C2POOL_SRC_ROOT).parent_path();
    const auto run = [](const std::string& cmd, std::string& out) {
        out.clear();
        FILE* p = ::popen((cmd + " 2>&1").c_str(), "r");
        if (!p)
            return -1;
        char buf[512];
        for (std::size_t n; (n = std::fread(buf, 1, sizeof(buf), p)) > 0;)
            out.append(buf, n);
        const int st = ::pclose(p);
        return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    };
    std::string out;
    if (run("command -v bash && command -v curl && command -v python3", out) != 0)
        GTEST_SKIP() << "needs bash, curl and python3";

    TempDir d;
    write_file(d.token_file(), core::test::kNodeToken + "\n");
    write_file(d.path / "other.token", std::string(64, 'f') + "\n");
    // 127.1 is this host too, but no name the clients take for it.
    LocalServer s([](core::WebServer& w) { core::test::give_node_token(w, {"127.1"}); });
    const std::string port = ":" + std::to_string(s.port);
    const std::string url = "http://127.0.0.1" + port;

    const auto admin = [&](const std::string& token_file, const std::string& args) {
        return run("http_proxy=http://127.0.0.1:1 C2POOL_HTTP_URL=" + url + " C2POOL_TOKEN_FILE='"
                       + (d.path / token_file).string() + "' bash '" + (repo / "scripts/c2pool-admin").string()
                       + "' " + args, out);
    };
    for (const char* args : {"bans list", "ban 203.0.113.7 60", "unban 203.0.113.7", "whitelist list",
                             "whitelist add 203.0.113.7:9326", "whitelist remove 203.0.113.7:9326",
                             "peers list", "peers drop 203.0.113.7", "peers dial 203.0.113.7:9326",
                             "coin peers list ltc", "coin peer add ltc 203.0.113.7:9333"}) {
        EXPECT_EQ(admin("web-admin.token", args), 0) << args << ": " << out;
        EXPECT_EQ(admin("other.token", args), 22) << args;
        EXPECT_NE(out.find("send the token in <data-dir>/web-admin.token"), std::string::npos) << out;
        EXPECT_EQ(admin("missing.token", args), 22) << args;
        EXPECT_EQ(out.find(core::test::kNodeToken), std::string::npos) << out;
    }
    EXPECT_EQ(s.calls.load(), 7) << "each change reached the node once";

    // The default file, ~/.c2pool/web-admin.token, is for a URL that names
    // this host; for any other one the file must be given.
    std::filesystem::create_directories(d.path / "home" / ".c2pool");
    std::filesystem::copy_file(d.token_file(), d.path / "home" / ".c2pool" / "web-admin.token");
    const auto admin_default = [&](const std::string& to, const std::string& token_file) {
        return run("env -u C2POOL_TOKEN_FILE HOME='" + (d.path / "home").string() + "' C2POOL_HTTP_URL='" + to
                       + "' " + token_file + " bash '" + (repo / "scripts/c2pool-admin").string()
                       + "' ban 203.0.113.7", out);
    };
    for (const std::string& to : {url, "http://LocalHost" + port, "127.0.0.1" + port})
        EXPECT_EQ(admin_default(to, ""), 0) << to << ": " << out;
    EXPECT_EQ(s.calls.load(), 10);
    for (const std::string& to : {"http://127.1" + port, "http://127.0.0.1@127.1" + port,
                                  "http://localhost.example" + port, "http://192.0.2.1" + port,
                                  "http://127.0.0.1" + port + "@127.1" + port}) {
        EXPECT_EQ(admin_default(to, ""), 2) << to;
        EXPECT_NE(out.find("set C2POOL_TOKEN_FILE"), std::string::npos) << out;
    }
    EXPECT_EQ(s.calls.load(), 10) << "nothing was sent";
    EXPECT_EQ(admin_default("http://127.1" + port, "C2POOL_TOKEN_FILE='" + d.token_file().string() + "'"), 0) << out;
    EXPECT_EQ(s.calls.load(), 11);

    const auto explorer = [&](const std::string& home, const std::string& args,
                              const std::string& to = "http://127.0.0.1") {
        return run("HOME='" + (d.path / home).string() + "' http_proxy=http://127.0.0.1:1 python3 -B -c \""
                   "import sys; sys.path.insert(0, sys.argv[1]); import explorer; "
                   "print(explorer.C2PoolClient(sys.argv[2] + '/api/explorer', 'ltc', *sys.argv[3:])"
                   ".call('getblockchaininfo'))\" '" + (repo / "explorer").string() + "' " + to + port + args, out);
    };
    const int before = s.calls.load();
    EXPECT_EQ(explorer("nohome", " '" + d.token_file().string() + "'"), 0) << out;
    EXPECT_EQ(explorer("home", ""), 0) << out;   // the default file
    EXPECT_EQ(s.calls.load(), before + 2);
    // As above: the default file is for a URL that names this host.
    EXPECT_NE(explorer("home", "", "http://127.1"), 0);
    EXPECT_EQ(s.calls.load(), before + 2);
    EXPECT_EQ(explorer("home", " '" + d.token_file().string() + "'", "http://127.1"), 0) << out;
    EXPECT_EQ(s.calls.load(), before + 3);
    EXPECT_NE(explorer("nohome", ""), 0);
    EXPECT_NE(explorer("home", " '" + (d.path / "other.token").string() + "'"), 0);
    EXPECT_EQ(s.calls.load(), before + 3);

    // It says why the node refused it, once.
    const auto alive = [&](const std::string& to, const std::string& token_file) {
        run("python3 -B -c \"import sys; sys.path.insert(0, sys.argv[1]); import explorer; "
            "c = explorer.C2PoolClient(sys.argv[2] + '/api/explorer', 'ltc', sys.argv[3]); "
            "print(c.is_alive(), c.is_alive())\" '" + (repo / "explorer").string() + "' " + to + " '"
                + (d.path / token_file).string() + "'", out);
        return out;
    };
    EXPECT_EQ(alive(url, "web-admin.token"), "True True\n");
    const std::string answered = "c2pool-ltc: the node answered 403: ";
    alive(url, "other.token");
    EXPECT_NE(out.find(answered + "send the token in <data-dir>/web-admin.token (HTTP Basic, any user name); "
                       "give its token with --c2pool-token-file <data-dir>/web-admin.token\n"),
              std::string::npos) << out;
    EXPECT_EQ(out.find(answered), out.rfind(answered)) << "once: " << out;
    alive("http://127.0.1" + port, "web-admin.token");
    EXPECT_NE(out.find(answered + "Host must be localhost, a 127.0.0.0/8 address, [::1] or a "
                       "--web-local-host name\n"), std::string::npos) << out;
}
#endif

// --web-local-auth and web.local_auth.
TEST(WebLocalOnly, WebLocalAuthValues)
{
    core::WebLocalAuthMode mode = core::WebLocalAuthMode::Loopback;
    EXPECT_TRUE(core::parse_web_local_auth("token", mode));
    EXPECT_EQ(mode, core::WebLocalAuthMode::Token);
    EXPECT_TRUE(core::parse_web_local_auth("loopback", mode));
    EXPECT_EQ(mode, core::WebLocalAuthMode::Loopback);
    EXPECT_EQ(core::WebLocalAuthSettings{}.mode, core::WebLocalAuthMode::Token) << "the default";
    core::test::LogRecordCapture log;
    for (const char* v : {"", "Token", "off", "none", "true", "loopback "}) {
        mode = core::WebLocalAuthMode::Token;
        EXPECT_FALSE(core::parse_web_local_auth(v, mode)) << v;
        EXPECT_FALSE(core::apply_web_local_auth_setting(v, mode)) << v;
        EXPECT_EQ(mode, core::WebLocalAuthMode::Token) << v;
    }
    EXPECT_EQ(count_records(log, "ignored, it stays token"), 6u);
}

// The settings-file key web.local_auth; web.local_host is command line only.
TEST(WebLocalOnly, WebLocalAuthSettingsFileKey)
{
    TempDir d;
    const auto load = [&d](const std::string& text, ResolvedConfig& rc) {
        write_file(d.path / "c2pool.toml", text);
        rc.seed_compiled_defaults(c2pool::catalog::C_LTC);
        return SettingsFile::load((d.path / "c2pool.toml").string(), c2pool::catalog::C_LTC, CliTracker{}, rc);
    };
    {
        ResolvedConfig rc;
        const auto r = load("[web]\nlocal_auth = \"loopback\"\n", rc);
        ASSERT_EQ(r.status, LoadStatus::Ok) << (r.messages.empty() ? "" : r.messages.front());
        EXPECT_TRUE(rc.file_set("web.local_auth"));
        core::WebLocalAuthMode mode = core::WebLocalAuthMode::Token;
        EXPECT_TRUE(core::apply_web_local_auth_setting(rc.get_string("web.local_auth").value_or(""), mode));
        EXPECT_EQ(mode, core::WebLocalAuthMode::Loopback);
    }
    {
        ResolvedConfig rc;
        EXPECT_NE(load("[web]\nlocal_host = \"node.example\"\n", rc).status, LoadStatus::Ok);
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
