// SPDX-License-Identifier: AGPL-3.0-or-later
// core::MiningInterface and core::SharechainTip are declared in
// core/mining_interface.hpp, which core/web_server.hpp includes. The stratum
// server (core/stratum_server.hpp, core/stratum_server.cpp), the sharechain
// dashboard views and mining_interface.hpp itself do not reach
// core/web_server.hpp through any chain of project includes.
//
// The scan follows every #include of a project file (comments stripped, every
// preprocessor branch counted): "name" from the including file's directory,
// then src/ and include/; <name> from src/ and include/. Headers outside the
// tree (std, boost, conan packages) are not followed.

#include <gtest/gtest.h>

#include <cctype>
#include <filesystem>
#include <fstream>
#include <set>
#include <string>
#include <vector>

#ifndef C2POOL_SRC_ROOT
#error "C2POOL_SRC_ROOT must be defined for the include-layering KAT"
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

struct IncludeDirective {
    bool quoted = false;   // "name" (true) or <name> (false)
    std::string name;
};

// The #include directives of `code` (comments already stripped), in order.
std::vector<IncludeDirective> include_directives(const std::string& code)
{
    std::vector<IncludeDirective> out;
    std::size_t line_start = 0;
    while (line_start <= code.size()) {
        std::size_t line_end = code.find('\n', line_start);
        if (line_end == std::string::npos) line_end = code.size();
        std::size_t i = line_start;
        auto skip_space = [&] {
            while (i < line_end && (code[i] == ' ' || code[i] == '\t')) ++i;
        };
        skip_space();
        if (i < line_end && code[i] == '#') {
            ++i;
            skip_space();
            static const std::string kw = "include";
            if (code.compare(i, kw.size(), kw) == 0) {
                i += kw.size();
                skip_space();
                if (i < line_end && (code[i] == '"' || code[i] == '<')) {
                    const char close = code[i] == '"' ? '"' : '>';
                    const std::size_t end = code.find(close, i + 1);
                    if (end != std::string::npos && end < line_end)
                        out.push_back({close == '"', code.substr(i + 1, end - i - 1)});
                }
            }
        }
        if (line_end == code.size()) break;
        line_start = line_end + 1;
    }
    return out;
}

fs::path src_root() { return fs::weakly_canonical(fs::path(C2POOL_SRC_ROOT)); }

// The project file an include directive in `from` names, or empty when it
// names none (a std, boost or package header).
fs::path resolve(const fs::path& from, const IncludeDirective& inc)
{
    std::vector<fs::path> dirs;
    if (inc.quoted) dirs.push_back(from.parent_path());
    dirs.push_back(src_root());
    dirs.push_back(src_root().parent_path() / "include");
    for (const auto& d : dirs) {
        const fs::path p = d / inc.name;
        std::error_code ec;
        if (fs::is_regular_file(p, ec)) return fs::weakly_canonical(p);
    }
    return {};
}

// Every project file reached from src/<rel> through #include, `rel` included.
std::set<fs::path> include_closure(const std::string& rel)
{
    std::set<fs::path> seen;
    std::vector<fs::path> todo{fs::weakly_canonical(src_root() / rel)};
    while (!todo.empty()) {
        const fs::path f = todo.back();
        todo.pop_back();
        if (!seen.insert(f).second) continue;
        for (const auto& inc : include_directives(strip_comments(slurp(f)))) {
            const fs::path p = resolve(f, inc);
            if (!p.empty() && !seen.count(p)) todo.push_back(p);
        }
    }
    return seen;
}

fs::path in_src(const std::string& rel) { return fs::weakly_canonical(src_root() / rel); }

bool reaches(const std::string& from_rel, const std::string& target_rel)
{
    return include_closure(from_rel).count(in_src(target_rel)) != 0;
}

bool readable(const std::string& rel) { return !slurp(in_src(rel)).empty(); }

} // namespace

TEST(MiningInterfaceHeader, ScannerReadsOnlyIncludeDirectives)
{
    const std::string src =
        "// #include <core/web_server.hpp>\n"
        "/* #include \"web_server.hpp\"\n"
        "   #include <core/web_server.hpp> */\n"
        "auto s = \"#include <core/web_server.hpp>\";\n"
        "#  include <core/log.hpp>\n"
        "\t#include \"stratum_server.hpp\" // MiningInterface\n"
        "#ifdef X\n"
        "#include <boost/asio.hpp>\n"
        "#endif\n";
    const auto incs = include_directives(strip_comments(src));
    ASSERT_EQ(incs.size(), 3u);
    EXPECT_FALSE(incs[0].quoted);
    EXPECT_EQ(incs[0].name, "core/log.hpp");
    EXPECT_TRUE(incs[1].quoted);
    EXPECT_EQ(incs[1].name, "stratum_server.hpp");
    EXPECT_FALSE(incs[2].quoted);
    EXPECT_EQ(incs[2].name, "boost/asio.hpp");
}

// The scan sees web_server.hpp where it is included (directly or through a
// chain of includes).
TEST(MiningInterfaceHeader, ScannerFindsWebServerWhereItIsIncluded)
{
    ASSERT_TRUE(readable("core/http_session.cpp"));
    EXPECT_TRUE(reaches("core/http_session.cpp", "core/web_server.hpp"));
    EXPECT_TRUE(reaches("core/web_server.cpp", "core/web_server.hpp"));
    // Through a chain: web_server.cpp -> web_server.hpp -> mining_interface.hpp.
    EXPECT_TRUE(reaches("core/web_server.cpp", "core/mining_interface.hpp"));
}

TEST(MiningInterfaceHeader, WebServerHeaderIncludesMiningInterfaceHeader)
{
    ASSERT_TRUE(readable("core/web_server.hpp"));
    ASSERT_TRUE(readable("core/mining_interface.hpp"));
    bool direct = false;
    for (const auto& inc : include_directives(strip_comments(slurp(in_src("core/web_server.hpp")))))
        if (resolve(in_src("core/web_server.hpp"), inc) == in_src("core/mining_interface.hpp")) direct = true;
    EXPECT_TRUE(direct) << "core/web_server.hpp must #include <core/mining_interface.hpp>";
}

// MiningInterface and SharechainTip are defined in mining_interface.hpp and
// not in web_server.hpp.
TEST(MiningInterfaceHeader, DefinitionsLiveInMiningInterfaceHeader)
{
    const std::string mi = strip_comments(slurp(in_src("core/mining_interface.hpp")));
    const std::string ws = strip_comments(slurp(in_src("core/web_server.hpp")));
    ASSERT_FALSE(mi.empty());
    ASSERT_FALSE(ws.empty());
    for (const std::string def : {"class MiningInterface :", "struct SharechainTip {",
                                  "inline nlohmann::json to_json(const std::optional<SharechainTip>& tip)",
                                  "using StratumConfig = core::stratum::StratumConfig;"}) {
        EXPECT_NE(mi.find(def), std::string::npos) << "core/mining_interface.hpp lacks: " << def;
        EXPECT_EQ(ws.find(def), std::string::npos) << "core/web_server.hpp still has: " << def;
    }
    EXPECT_NE(ws.find("class WebServer\n"), std::string::npos);
    EXPECT_EQ(mi.find("class WebServer"), std::string::npos);
    EXPECT_EQ(mi.find("class HttpSession"), std::string::npos);
}

TEST(MiningInterfaceHeader, StratumServerDoesNotReachWebServer)
{
    for (const std::string rel : {"core/stratum_server.cpp", "core/stratum_server.hpp"}) {
        ASSERT_TRUE(readable(rel)) << rel;
        EXPECT_FALSE(reaches(rel, "core/web_server.hpp"))
            << "src/" << rel << " reaches core/web_server.hpp through its includes";
    }
    EXPECT_TRUE(reaches("core/stratum_server.cpp", "core/mining_interface.hpp"));
}

TEST(MiningInterfaceHeader, MiningInterfaceHeaderDoesNotReachWebServer)
{
    for (const std::string rel : {"core/mining_interface.hpp", "core/sharechain_dashboard_views.hpp"}) {
        ASSERT_TRUE(readable(rel)) << rel;
        EXPECT_FALSE(reaches(rel, "core/web_server.hpp"))
            << "src/" << rel << " reaches core/web_server.hpp through its includes";
    }
    EXPECT_TRUE(reaches("core/sharechain_dashboard_views.hpp", "core/mining_interface.hpp"));
}
