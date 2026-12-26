// SPDX-License-Identifier: AGPL-3.0-or-later
// Every coin binary wires the MiningInterface hooks the web-static pages read.
//
// A hook the binary never sets leaves its endpoint on the core default: an
// empty document or {"error": ...}. That is how /web/share/<hash> answered
// "share not found" for every share on BTC and BCH while share.html linked to
// it from every explorer cell. This scans each binary's wiring source (comments
// stripped) for a setter call on its MiningInterface or WebServer: mi->set_x(,
// <name>mi->set_x(, get_mining_interface()->set_x(, web_server.set_x( /
// web_server->set_x(. A work source's setter of the same name does not count.
//
// Known gaps are listed per binary; they are reported, not failed, until that
// binary's lane wires them (then drop the entry).
//
// The same scan pins the public-IP probe call (auto_detect_external_info): once
// in every binary, gated where the binary has --offline or --regtest, after
// the configured --external-ip is set. StratumHostRule pins the one stratum
// URL host rule of the three pages that read /node_info.

#include <gtest/gtest.h>

#include <cctype>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <vector>

#ifndef _WIN32
#include <unistd.h>
#endif

#ifndef C2POOL_SRC_ROOT
#error "C2POOL_SRC_ROOT must be defined for the source-wiring KAT"
#endif

namespace {

namespace fs = std::filesystem;

std::string slurp(const fs::path& p)
{
    std::ifstream f(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

// C++ source with // and /* */ comments blanked out; string, character and
// raw string literals are kept as they are.
std::string strip_comments(const std::string& s)
{
    std::string out;
    out.reserve(s.size());
    std::size_t i = 0;
    const std::size_t n = s.size();
    while (i < n) {
        const char c = s[i];
        if (c == '/' && i + 1 < n && s[i + 1] == '/') {
            while (i < n && s[i] != '\n') ++i;
        } else if (c == '/' && i + 1 < n && s[i + 1] == '*') {
            i += 2;
            while (i + 1 < n && !(s[i] == '*' && s[i + 1] == '/')) {
                if (s[i] == '\n') out += '\n';
                ++i;
            }
            i += 2;
        } else if (c == 'R' && i + 1 < n && s[i + 1] == '"'
                   && (i == 0 || !(std::isalnum(static_cast<unsigned char>(s[i - 1])) || s[i - 1] == '_'))) {
            const std::size_t open = s.find('(', i + 2);
            if (open == std::string::npos) { out += s.substr(i); break; }
            const std::string close = ")" + s.substr(i + 2, open - (i + 2)) + "\"";
            const std::size_t end = s.find(close, open + 1);
            const std::size_t stop = (end == std::string::npos) ? n : end + close.size();
            out += s.substr(i, stop - i);
            i = stop;
        } else if (c == '"' || c == '\'') {
            out += c;
            ++i;
            while (i < n && s[i] != c) {
                if (s[i] == '\\' && i + 1 < n) { out += s[i]; ++i; }
                if (s[i] == '\n') break;   // not a literal after all
                out += s[i];
                ++i;
            }
            if (i < n) { out += s[i]; ++i; }
        } else {
            out += c;
            ++i;
        }
    }
    return out;
}

bool is_ident(char c)
{
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
}

// A call of `hook` on a MiningInterface or WebServer receiver: `<x>mi->`,
// `<x>mi.`, `get_mining_interface()->`, `web_server.` or `web_server->`.
bool sets_hook(const std::string& code, const std::string& hook)
{
    for (std::size_t pos = code.find(hook); pos != std::string::npos;
         pos = code.find(hook, pos + hook.size())) {
        const std::size_t after = pos + hook.size();
        if (pos == 0 || is_ident(code[pos - 1])) continue;
        if (after < code.size() && is_ident(code[after])) continue;
        std::size_t j = after;
        while (j < code.size() && std::isspace(static_cast<unsigned char>(code[j]))) ++j;
        if (j >= code.size() || code[j] != '(') continue;

        std::size_t k = pos;
        while (k > 0 && std::isspace(static_cast<unsigned char>(code[k - 1]))) --k;
        if (k >= 2 && code[k - 2] == '-' && code[k - 1] == '>') k -= 2;
        else if (k >= 1 && code[k - 1] == '.') k -= 1;
        else continue;
        while (k > 0 && std::isspace(static_cast<unsigned char>(code[k - 1]))) --k;

        static const std::string gmi = "get_mining_interface()";
        if (k >= gmi.size() && code.compare(k - gmi.size(), gmi.size(), gmi) == 0)
            return true;
        const std::size_t end = k;
        while (k > 0 && is_ident(code[k - 1])) --k;
        const std::string id = code.substr(k, end - k);
        if (id == "web_server" || (id.size() >= 2 && id.compare(id.size() - 2, 2, "mi") == 0))
            return true;
    }
    return false;
}

struct Binary {
    std::string name;
    std::vector<std::string> sources;        // under src/
    bool has_mining_node;                    // web MI backed by a live IMiningNode (LTC)
    std::set<std::string> known_gaps;
};

// Read by every dashboard page (dashboard.html, share.html, miner.html,
// miners.html, stratum.html, loading.html).
const std::vector<std::string> kRequiredHooks = {
    "set_best_share_hash_fn",    // /web/best_share_hash, /web/sync_status
    "set_sharechain_stats_fn",   // /global_stats, /version_signaling, /v36_status, /miner_stats
    "set_sharechain_window_fn",  // /sharechain/window (explorer grid, share.html treemap)
    "set_sharechain_tip_fn",     // /sharechain/tip, /sharechain/stream
    "set_sharechain_delta_fn",   // /sharechain/delta
    "set_share_lookup_fn",       // /web/share/<hash> (share.html)
    "set_pool_hashrate_fn",      // /global_stats, graphs
    "set_peer_info_fn",          // /peer_list, /local_stats peers
    "set_node_topology_fn",      // /api/node_topology
    "set_coin_sync_status_fn",   // /broadcaster_status, /local_stats
    "set_block_verify_fn",       // /recent_blocks, /luck_stats confirmations
};

// Read on a binary whose web MI has no IMiningNode: there refresh_work() never
// fills the template the core payout, block-value and stratum paths use.
const std::vector<std::string> kNoMiningNodeHooks = {
    "set_current_payouts_fn",    // /current_payouts, /current_merged_payouts
    "set_coin_work_fn",          // /local_stats block value, network difficulty
    "set_stratum_workers_fn",    // /stratum_stats, /local_stats miners, worker graphs
    "set_local_rates_fn",        // the local-hashrate graph (stat log)
};

const std::vector<Binary> kBinaries = {
    {"ltc",    {"c2pool/main_ltc.cpp"}, true, {}},
    {"dash",   {"c2pool/main_dash.cpp"}, false, {}},
    {"btc",    {"c2pool/main_btc.cpp"}, false, {}},
    {"bch",    {"c2pool/main_bch.cpp", "impl/bch/pool_entrypoint.hpp"}, false, {}},
    {"bip110", {"c2pool/main_bip110.cpp"}, false, {}},
    {"dgb",    {"c2pool/main_dgb.cpp"}, false, {}},
};

std::string wiring_code(const Binary& b)
{
    std::string code;
    for (const auto& rel : b.sources) {
        const std::string text = slurp(fs::path(C2POOL_SRC_ROOT) / rel);
        EXPECT_FALSE(text.empty()) << "cannot read src/" << rel;
        code += strip_comments(text);
        code += '\n';
    }
    return code;
}

} // namespace

TEST(DashboardHookWiring, CommentStripKeepsCodeOnly)
{
    const std::string src =
        "// mi->set_share_lookup_fn(x);\n"
        "/* mi->set_sharechain_tip_fn( */\n"
        "auto s = \"// not a comment\"; mi->set_sharechain_window_fn([]{});\n"
        "auto r = R\"(/* raw */)\"; work_source->set_best_share_hash_fn(f);\n";
    const std::string code = strip_comments(src);
    EXPECT_FALSE(sets_hook(code, "set_share_lookup_fn"));
    EXPECT_FALSE(sets_hook(code, "set_sharechain_tip_fn"));
    EXPECT_TRUE(sets_hook(code, "set_sharechain_window_fn"));
    EXPECT_FALSE(sets_hook(code, "set_best_share_hash_fn"));   // a work source's, not the MI's
    EXPECT_NE(code.find("\"// not a comment\""), std::string::npos);
    EXPECT_NE(code.find("R\"(/* raw */)\""), std::string::npos);
    EXPECT_TRUE(sets_hook("web_server.get_mining_interface()->set_share_lookup_fn(", "set_share_lookup_fn"));
    EXPECT_TRUE(sets_hook("cache_mi->set_block_verify_fn(", "set_block_verify_fn"));
    EXPECT_TRUE(sets_hook("web_server.set_best_share_hash_fn(", "set_best_share_hash_fn"));
}

TEST(DashboardHookWiring, EveryBinaryWiresTheDashboardHooks)
{
    for (const auto& b : kBinaries) {
        const std::string code = wiring_code(b);
        std::vector<std::string> hooks = kRequiredHooks;
        if (!b.has_mining_node)
            hooks.insert(hooks.end(), kNoMiningNodeHooks.begin(), kNoMiningNodeHooks.end());
        for (const auto& h : hooks) {
            const bool wired = sets_hook(code, h);
            if (b.known_gaps.count(h)) {
                if (wired)
                    std::cout << "[dashboard-hooks] " << b.name << " now wires " << h
                              << ": drop it from the known gaps\n";
                else
                    std::cout << "[dashboard-hooks] known gap: " << b.name << " " << h << "\n";
                continue;
            }
            EXPECT_TRUE(wired) << b.name << " does not wire " << h
                               << " (its endpoint serves the core default)";
        }
    }
}

// The known gaps name only hooks the scan checks, so an entry cannot outlive
// a renamed hook unnoticed.
TEST(DashboardHookWiring, KnownGapsAreCheckedHooks)
{
    std::set<std::string> all(kRequiredHooks.begin(), kRequiredHooks.end());
    all.insert(kNoMiningNodeHooks.begin(), kNoMiningNodeHooks.end());
    for (const auto& b : kBinaries)
        for (const auto& h : b.known_gaps)
            EXPECT_TRUE(all.count(h)) << b.name << " known gap " << h << " is not a checked hook";
}

// Every binary runs the public-IP probe on its web MiningInterface
// (core auto_detect_external_info): with no --external-ip, /node_info
// external_ip is the probe's answer, and a configured host name is resolved.
TEST(DashboardHookWiring, EveryBinaryRunsThePublicIpProbe)
{
    for (const auto& b : kBinaries)
        EXPECT_TRUE(sets_hook(wiring_code(b), "auto_detect_external_info"))
            << b.name << " never calls auto_detect_external_info (/node_info external_ip stays 0.0.0.0)";
}

// Each binary calls the probe exactly once, under its --offline gate (dgb and
// bip110: the network plan's public_ip_probe; dgb's is also false under
// --regtest) and, where #2638 gated it, its --regtest gate; and it sets a
// configured --external-ip before the call.
TEST(DashboardHookWiring, EveryBinaryProbesOnceUnderItsGate)
{
    const std::map<std::string, std::string> gates = {
        {"ltc",    "if (!offline)"},
        {"dash",   "if (!peer.offline)"},
        {"btc",    "if (!regtest && !offline)"},
        {"bch",    "if (!is_regtest && !offline)"},
        {"dgb",    "if (net_plan.public_ip_probe)"},
        {"bip110", "if (bip110::coin::plan_network({false, offline, 0, 0}).public_ip_probe)"},
    };
    ASSERT_EQ(gates.size(), kBinaries.size());
    for (const auto& b : kBinaries) {
        const auto gate = gates.find(b.name);
        ASSERT_NE(gate, gates.end()) << b.name;
        const std::string code = wiring_code(b);
        std::size_t calls = 0;
        for (auto p = code.find("auto_detect_external_info("); p != std::string::npos;
             p = code.find("auto_detect_external_info(", p + 1))
            ++calls;
        EXPECT_EQ(calls, 1u) << b.name;
        const auto call_at = code.find("auto_detect_external_info(");
        const auto set_at = code.find("set_external_ip(");
        EXPECT_NE(set_at, std::string::npos) << b.name << " never passes --external-ip to set_external_ip";
        EXPECT_LT(set_at, call_at) << b.name << ": set_external_ip comes after the probe call";
        if (gate->second.empty()) {
            // Not under a condition: before the call's receiver
            // (mi->, web_server.get_mining_interface()->) no `if (...)` ends.
            std::size_t k = call_at;
            while (k > 0 && (is_ident(code[k - 1]) || std::strchr(".->()", code[k - 1]) != nullptr))
                --k;
            while (k > 0 && std::isspace(static_cast<unsigned char>(code[k - 1])))
                --k;
            EXPECT_TRUE(k == 0 || code[k - 1] != ')') << b.name << ": the probe call is under a condition";
            continue;
        }
        // The one call is the statement under the gate: the gate's next
        // statement (up to its ';') holds the call.
        bool gated = false;
        for (auto at = code.find(gate->second); at != std::string::npos && !gated;
             at = code.find(gate->second, at + 1)) {
            std::size_t j = at + gate->second.size();
            while (j < code.size() && std::isspace(static_cast<unsigned char>(code[j])))
                ++j;
            const auto end = code.find(';', j);
            gated = j <= call_at && end != std::string::npos && call_at < end
                && code.compare(end - 27, 27, "auto_detect_external_info()") == 0;
        }
        EXPECT_TRUE(gated) << b.name << ": the probe call is not under " << gate->second;
    }
}

// --external-ip / web.external_ip reaches the web MiningInterface of the
// binaries that keep it in core::external_ip_setting().
TEST(DashboardHookWiring, BtcBchDgbPassTheExternalIpSetting)
{
    for (const auto& b : kBinaries) {
        if (b.name != "btc" && b.name != "bch" && b.name != "dgb")
            continue;
        const std::string code = wiring_code(b);
        EXPECT_NE(code.find("mi->set_external_ip(core::external_ip_setting());"), std::string::npos) << b.name;
        EXPECT_NE(code.find("\"--external-ip\""), std::string::npos) << b.name;
        EXPECT_NE(code.find("core::external_ip_setting() = argv[++i];"), std::string::npos) << b.name;
        EXPECT_NE(code.find("if (rc.file_set(\"web.external_ip\"))"), std::string::npos) << b.name;
    }
}

// Every binary passes --web-local-auth / --web-local-host and the node token's
// directory to its web server before it starts; the five with a settings file
// read web.local_auth.
TEST(DashboardHookWiring, EveryBinaryWiresTheLocalOnlyRoutes)
{
    for (const auto& b : kBinaries) {
        const std::string code = wiring_code(b);
        const std::string call =
            "set_local_auth(core::web_local_auth_setting(), core::filesystem::config_path());";
        const auto at = code.find(call);
        ASSERT_NE(at, std::string::npos) << b.name;
        EXPECT_EQ(code.find("set_local_auth(", at + 1), std::string::npos) << b.name;
        const std::string start = b.name == "ltc" ? "web_server.start();"
                                : b.name == "bch" ? "if (start_dashboard(web_server"
                                                  : "if (web_server->start()";
        const auto started = code.find(start);
        ASSERT_NE(started, std::string::npos) << b.name;
        EXPECT_LT(at, started) << b.name << ": the token is loaded after the web server started";
        for (const char* text : {"\"--web-local-auth\"", "\"--web-local-host\"",
                                 "core::parse_web_local_auth(argv[++i], core::web_local_auth_setting().mode)",
                                 "core::add_web_local_host(argv[++i], core::web_local_auth_setting().hosts)"})
            EXPECT_NE(code.find(text), std::string::npos) << b.name << ": " << text;
        EXPECT_EQ(code.find("if (rc.file_set(\"web.local_auth\"))") != std::string::npos, b.name != "bip110")
            << b.name;
    }
}

namespace {

// The text of `function name(...) { ... }` in `src`, braces matched.
std::string js_function(const std::string& src, const std::string& head)
{
    const auto at = src.find(head);
    if (at == std::string::npos)
        return {};
    int depth = 0;
    for (std::size_t i = src.find('{', at); i < src.size(); ++i) {
        if (src[i] == '{')
            ++depth;
        else if (src[i] == '}' && --depth == 0)
            return src.substr(at, i + 1 - at);
    }
    return {};
}

// Each line with its leading whitespace removed.
std::string dedent(const std::string& s)
{
    std::string out;
    bool line_start = true;
    for (char c : s) {
        if (line_start && (c == ' ' || c == '\t'))
            continue;
        line_start = c == '\n';
        out += c;
    }
    return out;
}

const char* const kStratumPages[] = {"dashboard.html", "dual.html", "multipool.js"};
const std::string kStratumHostHead = "function stratumHostOf(ni) {";

} // namespace

// The three pages that build a stratum URL from /node_info share one rule:
// external_host, else external_ip when it is not 0.0.0.0, else the page host.
TEST(StratumHostRule, ThePagesShareOneRule)
{
    const fs::path dir = fs::path(C2POOL_SRC_ROOT) / ".." / "web-static";
    std::string first;
    for (const char* page : kStratumPages) {
        const std::string text = slurp(dir / page);
        ASSERT_FALSE(text.empty()) << page;
        const std::string fn = js_function(text, kStratumHostHead);
        ASSERT_FALSE(fn.empty()) << page << " has no " << kStratumHostHead;
        std::size_t uses = 0;
        for (auto p = text.find("stratumHostOf("); p != std::string::npos; p = text.find("stratumHostOf(", p + 1))
            ++uses;
        EXPECT_GE(uses, 2u) << page << " defines stratumHostOf but does not use it";
        if (first.empty())
            first = dedent(fn);
        else
            EXPECT_EQ(dedent(fn), first) << page << "'s stratumHostOf differs from dashboard.html's";
        EXPECT_NE(fn.find("ni.external_ip !== '0.0.0.0'"), std::string::npos) << page;
    }
}

// The rule itself, run under node (when installed) for each page's copy.
TEST(StratumHostRule, RuleUnderNode)
{
#ifdef _WIN32
    GTEST_SKIP() << "no node harness on Windows";
#else
    if (std::system("node -e 'process.exit(0)' >/dev/null 2>&1") != 0)
        GTEST_SKIP() << "node not installed";
    const fs::path dir = fs::path(C2POOL_SRC_ROOT) / ".." / "web-static";
    std::string js = "var window = { location: { hostname: 'page.example' } };\nvar fns = [\n";
    for (const char* page : kStratumPages) {
        const std::string fn = js_function(slurp(dir / page), kStratumHostHead);
        ASSERT_FALSE(fn.empty()) << page;
        js += "(" + fn + "),\n";
    }
    js += R"JS(];
var cases = [
    [{external_host: 'pool.example', external_ip: '192.0.2.5'}, 'pool.example'],
    [{external_host: 'pool.example', external_ip: '0.0.0.0'}, 'pool.example'],
    [{external_ip: '192.0.2.5'}, '192.0.2.5'],
    [{external_ip: '0.0.0.0'}, 'page.example'],
    [{external_ip: '0.0.0.0', external_ip_state: 'failed'}, 'page.example'],
    [{external_host: '', external_ip: '0.0.0.0'}, 'page.example'],
    [{}, 'page.example'],
];
var bad = 0;
fns.forEach(function (f, i) {
    cases.forEach(function (c) {
        var got = f(c[0]);
        if (got !== c[1]) { console.log('page ' + i + ': ' + JSON.stringify(c[0]) + ' -> ' + got); ++bad; }
    });
});
process.exit(bad ? 1 : 0);
)JS";
    const fs::path tmp = fs::temp_directory_path() / ("stratum_host_rule_" + std::to_string(::getpid()) + ".js");
    {
        std::ofstream f(tmp, std::ios::binary);
        f << js;
    }
    const int rc = std::system(("node '" + tmp.string() + "'").c_str());
    fs::remove(tmp);
    EXPECT_EQ(rc, 0) << "a page's stratumHostOf answers a case wrongly (see stdout)";
#endif
}
