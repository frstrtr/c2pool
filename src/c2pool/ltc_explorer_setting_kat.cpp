// SPDX-License-Identifier: AGPL-3.0-or-later
// KAT: c2pool-ltc's explorer setting (ltc_explorer_setting.hpp).
//   - default on;
//   - off by config ("explorer: false" in the YAML config, or web.explorer
//     false in the settings file);
//   - off by flag (--no-explorer), and the command line wins over the config.
// The resolution is pure; main_ltc.cpp is pinned to resolve every source
// through it. The binary's own argument loop is run by the ctest
// ltc_explorer_flag_parses, start.sh's ltc arm by ltc_start_sh_explorer.
#include <c2pool/ltc_explorer_setting.hpp>
#include <cstdio>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>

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
}

int main()
{
    resolution();
    main_wiring();
    if (g_fail) {
        std::printf("ltc_explorer_setting_kat: %d FAILED\n", g_fail);
        return 1;
    }
    std::printf("ltc_explorer_setting_kat: all passed\n");
    return 0;
}
