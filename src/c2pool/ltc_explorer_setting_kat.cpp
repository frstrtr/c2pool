// SPDX-License-Identifier: AGPL-3.0-or-later
// KAT: c2pool-ltc's explorer setting (ltc_explorer_setting.hpp).
//   - default on;
//   - off by config ("explorer: false" in the YAML config, or web.explorer
//     false in the settings file);
//   - off by flag (--no-explorer), and the command line wins over the config;
//   - a body is stored only within the served window of the tip, and the
//     body stored at a height is served only for its own hash;
//   - the dashboard links an explorer bound to this host only (explorer_host,
//     default 127.0.0.1) for a visitor on this host only.
// The resolution is pure; main_ltc.cpp is pinned to resolve every source
// through it. The binary's own argument loop is run by the ctest
// ltc_explorer_flag_parses, start.sh's ltc arm by ltc_start_sh_explorer.
#include <c2pool/ltc_explorer_setting.hpp>
#include <cstdio>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>

using c2pool::ltc_doge::explorer_host_is_local;
using c2pool::ltc_doge::explorer_in_window;
using c2pool::ltc_doge::ltc_explorer_enabled;

static int g_fail = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); ++g_fail; } } while (0)

static void resolution()
{
    const std::optional<bool> none;
    // Default on: neither the command line nor the config says anything.
    CHECK(ltc_explorer_enabled(none, none) == true);
    // Off by config; on by config.
    CHECK(ltc_explorer_enabled(none, false) == false);
    CHECK(ltc_explorer_enabled(none, true) == true);
    // Off by flag, whatever the config says.
    CHECK(ltc_explorer_enabled(false, none) == false);
    CHECK(ltc_explorer_enabled(false, true) == false);
    // --explorer turns it back on over "explorer: false".
    CHECK(ltc_explorer_enabled(true, false) == true);
    CHECK(ltc_explorer_enabled(true, none) == true);
}

static void window()
{
    // Depth 1440 (DOGE): the tip and the 1440 heights below it.
    CHECK(explorer_in_window(10000, 1440, 10000) == true);
    CHECK(explorer_in_window(8560, 1440, 10000) == true);
    CHECK(explorer_in_window(8559, 1440, 10000) == false);
    CHECK(explorer_in_window(0, 1440, 1440) == true);
    CHECK(explorer_in_window(0, 1440, 1441) == false);
    // No wrap near the top of the range.
    CHECK(explorer_in_window(0xFFFFFFF0u, 1440, 0xFFFFFFFFu) == true);
    CHECK(explorer_in_window(0xFFFFFFFFu, 288, 0xFFFFFFFFu) == true);
}

static size_t count(const std::string& src, const std::string& what)
{
    size_t n = 0;
    for (auto at = src.find(what); at != std::string::npos; at = src.find(what, at + 1))
        ++n;
    return n;
}

static std::string main_source()
{
    std::ifstream f(MAIN_LTC_CPP);
    CHECK(f.good());
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// The text from `anchor` to the first "continue;" or closing brace of its
// block, at most `span` characters.
static std::string after(const std::string& src, const std::string& anchor, size_t span)
{
    const auto at = src.find(anchor);
    CHECK(at != std::string::npos);
    if (at == std::string::npos)
        return {};
    return src.substr(at, span);
}

static void host()
{
    CHECK(explorer_host_is_local(c2pool::ltc_doge::LTC_EXPLORER_HOST_DEFAULT));
    CHECK(explorer_host_is_local("127.0.0.1"));
    CHECK(explorer_host_is_local("127.0.1.1"));
    CHECK(explorer_host_is_local("localhost"));
    CHECK(explorer_host_is_local("::1"));
    CHECK(explorer_host_is_local("[::1]"));
    CHECK(!explorer_host_is_local("0.0.0.0"));
    CHECK(!explorer_host_is_local("::"));
    CHECK(!explorer_host_is_local("10.8.0.1"));
    CHECK(!explorer_host_is_local("192.168.1.127"));
    CHECK(!explorer_host_is_local(""));
}

static void main_wiring()
{
    const std::string src = main_source();
    if (src.empty())
        return;
    const std::string call = "c2pool::ltc_doge::ltc_explorer_enabled(explorer_cli, explorer_config)";

    // The starting value is the resolution of no source (default on).
    CHECK(src.find("bool explorer_enabled = " + call) != std::string::npos);
    CHECK(src.find("bool explorer_enabled = false") == std::string::npos);

    // --explorer / --no-explorer: the command line's choice, consumed.
    const std::string flag = after(src, "if (arg == \"--explorer\" || arg == \"--no-explorer\")", 400);
    CHECK(flag.find("explorer_cli = (arg == \"--explorer\")") != std::string::npos);
    CHECK(flag.find("explorer_enabled = " + call) != std::string::npos);
    CHECK(flag.find("cli_explicit.insert(\"explorer\")") != std::string::npos);
    CHECK(flag.find("continue;") != std::string::npos);

    // The YAML config's "explorer" key.
    const std::string yaml = after(src, "if (cfg[\"explorer\"])", 300);
    CHECK(yaml.find("explorer_config = cfg[\"explorer\"].as<bool>()") != std::string::npos);
    CHECK(yaml.find("explorer_enabled = " + call) != std::string::npos);

    // The settings file's web.explorer.
    const std::string file = after(src, "if (rc.file_set(\"web.explorer\"))", 400);
    CHECK(file.find("explorer_config = (t == cs::TriBool::True)") != std::string::npos);
    CHECK(file.find("explorer_enabled = " + call) != std::string::npos);

    // getblock serves the stored body only for its own hash, on both chains.
    CHECK(count(src, "if (ltc::coin::block_hash(block) != blk_hash)") == 2);
    // Both DOGE catch-up stores keep to the served window.
    CHECK(count(src, "c2pool::ltc_doge::explorer_in_window(h, explorer_depth_doge, dc->height())") == 2);
    CHECK(count(src, "h + explorer_depth_doge >= dc->height()") == 0);

    // explorer_host: the start scripts' default, the YAML key, and the
    // dashboard flag set from it whenever the explorer is on.
    CHECK(src.find("std::string explorer_host = c2pool::ltc_doge::LTC_EXPLORER_HOST_DEFAULT;") != std::string::npos);
    const std::string eh = after(src, "if (cfg[\"explorer_host\"])", 120);
    CHECK(eh.find("explorer_host = cfg[\"explorer_host\"].as<std::string>()") != std::string::npos);
    const std::string on = after(src, "web_server.set_explorer_enabled(true);", 300);
    CHECK(on.find("web_server.set_explorer_local_only(c2pool::ltc_doge::explorer_host_is_local(explorer_host));") != std::string::npos);
}

int main()
{
    resolution();
    window();
    host();
    main_wiring();
    if (g_fail) {
        std::printf("ltc_explorer_setting_kat: %d FAILED\n", g_fail);
        return 1;
    }
    std::printf("ltc_explorer_setting_kat: all passed\n");
    return 0;
}
