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
// machine and whose Origin and Sec-Fetch-Site, when present, are this
// origin's own (core/web_local_auth.hpp). A query parameter never opens them.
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

#include "log_record_capture.hpp"

#include <core/web_local_auth.hpp>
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

// A header with this value is left out of the request.
const std::string kNone = "(none)";

void set_headers(http::fields& req, const Headers& headers)
{
    req.set(http::field::host, "127.0.0.1");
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
    explicit LocalServer(Configure&& configure)
    {
        publish_config();
        ce::set_control_token(kControlToken);
        ws = std::make_unique<core::WebServer>(ioc, "127.0.0.1", 0, false);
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
int raw_status(uint16_t port, const std::string& raw)
{
    net::io_context ioc;
    tcp::socket sock(ioc);
    sock.connect(tcp::endpoint(net::ip::make_address("127.0.0.1"), port));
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
    LocalServer s([](core::WebServer& w) {
        core::WebLocalAuthSettings settings;
        ASSERT_TRUE(core::add_web_local_host("node.example", settings.hosts));
        w.set_local_auth(settings);
    });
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
    EXPECT_EQ(raw_status(s.port, "GET /api/config HTTP/1.1\r\nHost: localhost\r\nHost: localhost\r\n\r\n"), 403);
    EXPECT_EQ(raw_status(s.port, "GET /api/config HTTP/1.1\r\nHost: localhost\r\nHost: other.example\r\n\r\n"), 403);
    // A public route answers any Host.
    EXPECT_EQ(get_status(s.port, "/local_stats", {{"Host", "other.example"}}), 200);
    // The refusal says why.
    EXPECT_NE(get_body(s.port, "/api/config", {{"Host", "other.example"}}).find("--web-local-host"),
              std::string::npos);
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
