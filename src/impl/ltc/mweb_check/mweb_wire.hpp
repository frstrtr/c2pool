// SPDX-License-Identifier: AGPL-3.0-or-later
// Writes and reads the messages of the helper's long-lived modes: integers
// are little-endian, hashes in internal byte order. Standard library only.
#pragma once

#include "mweb_check_protocol.hpp"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace ltc {
namespace mweb_check {
namespace wire {

class Out
{
public:
    Out& u8(uint8_t v) { b.push_back(v); return *this; }
    Out& u16(uint16_t v) { return uint(v, 2); }
    Out& u32(uint32_t v) { return uint(v, 4); }
    Out& i32(int32_t v) { return uint(static_cast<uint32_t>(v), 4); }
    Out& u64(uint64_t v) { return uint(v, 8); }
    Out& i64(int64_t v) { return uint(static_cast<uint64_t>(v), 8); }
    Out& h(const Hash32& v) { b.insert(b.end(), v.begin(), v.end()); return *this; }
    Out& magic(const char (&m)[5]) { b.insert(b.end(), m, m + 4); return *this; }
    Out& text(const std::string& s) { b.insert(b.end(), s.begin(), s.end()); return *this; }
    std::vector<uint8_t> b;

private:
    Out& uint(uint64_t v, int n)
    {
        for (int i = 0; i < n; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
        return *this;
    }
};

// Reads a message whose size is known; `good` is false after a wrong magic
// or a value that is not allowed.
class In
{
public:
    explicit In(const uint8_t* p) : m_p(p) {}
    uint8_t u8() { return *m_p++; }
    uint16_t u16() { return static_cast<uint16_t>(uint(2)); }
    uint32_t u32() { return static_cast<uint32_t>(uint(4)); }
    int32_t i32() { return static_cast<int32_t>(u32()); }
    uint64_t u64() { return uint(8); }
    int64_t i64() { return static_cast<int64_t>(u64()); }
    Hash32 h()
    {
        Hash32 v;
        std::memcpy(v.data(), m_p, v.size());
        m_p += v.size();
        return v;
    }
    bool flag() { return u8_up_to(1) == 1; }
    uint8_t u8_up_to(uint8_t most)
    {
        const uint8_t v = u8();
        good = good && v <= most;
        return v;
    }
    void magic(const char (&m)[5])
    {
        good = good && std::memcmp(m_p, m, 4) == 0;
        m_p += 4;
    }
    bool good = true;

private:
    uint64_t uint(int n)
    {
        uint64_t v = 0;
        for (int i = n; i-- > 0;) v = (v << 8) | m_p[i];
        m_p += n;
        return v;
    }
    const uint8_t* m_p;
};

} // namespace wire
} // namespace mweb_check
} // namespace ltc
