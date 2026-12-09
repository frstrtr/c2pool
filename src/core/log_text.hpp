// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// A string a peer or a miner supplied, written into a log record, stays on
// that record's one line.
//
//   log_text(s, max)   printable ASCII (0x20..0x7e) is kept, '\' becomes
//                      "\\", '\n' "\n", '\r' "\r", '\t' "\t", every other byte
//                      "\xHH"; at most max input bytes, then "...". Only for
//                      logging: a value that is kept and used is never escaped.

#include <cstddef>
#include <string>
#include <string_view>

namespace core {

namespace log_text_detail {
inline void escape_byte(std::string& out, unsigned char c)
{
    static const char hex[] = "0123456789abcdef";
    switch (c) {
    case '\n': out += "\\n"; return;
    case '\r': out += "\\r"; return;
    case '\t': out += "\\t"; return;
    default:
        out += "\\x";
        out.push_back(hex[c >> 4]);
        out.push_back(hex[c & 0x0f]);
    }
}
}  // namespace log_text_detail

inline std::string log_text(std::string_view s, std::size_t max = 256)
{
    std::string out;
    out.reserve((s.size() < max ? s.size() : max) + 3);
    std::size_t i = 0;
    for (; i < s.size() && i < max; ++i) {
        const auto c = static_cast<unsigned char>(s[i]);
        if (c == '\\')
            out += "\\\\";
        else if (c >= 0x20 && c < 0x7f)
            out.push_back(static_cast<char>(c));
        else
            log_text_detail::escape_byte(out, c);
    }
    if (i < s.size())
        out += "...";
    return out;
}

}  // namespace core
