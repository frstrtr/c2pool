// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// SourcePin: reads a c2pool-qt source file so a test can check what a widget
// method calls where driving the widget headless is impractical. Comments
// are stripped (string and char literals kept), and a function body is the
// text between the first '{' after its signature and the matching '}'.
// std-only.

#include <cstddef>
#include <fstream>
#include <sstream>
#include <string>

namespace c2pool_qt::test {

inline std::string slurp(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

inline std::string stripComments(const std::string& code)
{
    std::string out;
    out.reserve(code.size());
    for (std::size_t i = 0; i < code.size(); ++i) {
        const char c = code[i];
        if (c == '"' || c == '\'') {
            const char q = c;
            out += c;
            for (++i; i < code.size(); ++i) {
                out += code[i];
                if (code[i] == '\\' && i + 1 < code.size()) { out += code[++i]; continue; }
                if (code[i] == q) break;
            }
            continue;
        }
        if (c == '/' && i + 1 < code.size() && code[i + 1] == '/') {
            while (i < code.size() && code[i] != '\n') ++i;
            out += '\n';
            continue;
        }
        if (c == '/' && i + 1 < code.size() && code[i + 1] == '*') {
            i += 2;
            while (i + 1 < code.size() && !(code[i] == '*' && code[i + 1] == '/')) ++i;
            ++i;
            out += ' ';
            continue;
        }
        out += c;
    }
    return out;
}

/// Body of the function whose definition starts with `signature`; empty
/// when not found. Braces inside string or char literals are skipped.
inline std::string functionBody(const std::string& code, const std::string& signature)
{
    const std::size_t at = code.find(signature);
    if (at == std::string::npos) return {};
    const std::size_t open = code.find('{', at + signature.size());
    if (open == std::string::npos) return {};
    int depth = 0;
    for (std::size_t i = open; i < code.size(); ++i) {
        const char c = code[i];
        if (c == '"' || c == '\'') {
            for (++i; i < code.size() && code[i] != c; ++i)
                if (code[i] == '\\') ++i;
            continue;
        }
        if (c == '{') ++depth;
        if (c == '}' && --depth == 0) return code.substr(open, i - open + 1);
    }
    return {};
}

inline bool contains(const std::string& hay, const std::string& needle)
{
    return hay.find(needle) != std::string::npos;
}

inline std::size_t count(const std::string& hay, const std::string& needle)
{
    std::size_t n = 0;
    for (std::size_t p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + 1)) ++n;
    return n;
}

} // namespace c2pool_qt::test
