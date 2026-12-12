// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// dgb::coin::cmp_mul_u64 (coin/mempool_body.hpp): a * b against c * d, exact
// for any uint64_t operands. The mempool body's blockMinFeeRate check and its
// feerate order use it. GCC and Clang build it on the native unsigned __int128;
// MSVC has no __int128 and builds it on boost::multiprecision::uint128_t.
//
//   (1) both 128-bit types give the result of an exact 32-bit-limb product,
//       over every 4-tuple of edge values (0, 1, 2^32 +-1, 2^63, 2^64-1, ...);
//   (2) named cases on both types: UINT64_MAX x UINT64_MAX, ties, one apart,
//       and products a 64-bit multiply would wrap;
//   (3) source, code lines only: mempool_body.hpp names __int128 only inside
//       its `#if defined(__SIZEOF_INT128__)` branch.
//
// Rides dgb_mempool_ingest_test (no new executable); reads mempool_body.hpp
// beside DGB_MAIN_SRC.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <boost/multiprecision/cpp_int.hpp>

#include <cstdint>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include <impl/dgb/coin/mempool_body.hpp>

namespace {

constexpr uint64_t MAX64 = std::numeric_limits<uint64_t>::max();

// The exact 128-bit product as (high, low) words, from 32-bit limbs: no
// 128-bit type involved.
std::pair<uint64_t, uint64_t> product(uint64_t a, uint64_t b)
{
    const uint64_t a0 = a & 0xffffffffu, a1 = a >> 32;
    const uint64_t b0 = b & 0xffffffffu, b1 = b >> 32;
    const uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    const uint64_t mid = (p00 >> 32) + (p01 & 0xffffffffu) + (p10 & 0xffffffffu);
    const uint64_t lo = (mid << 32) | (p00 & 0xffffffffu);
    const uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    return {hi, lo};
}

int oracle(uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
    const auto l = product(a, b);
    const auto r = product(c, d);
    return l < r ? -1 : (r < l ? 1 : 0);
}

const std::vector<uint64_t>& edges()
{
    static const std::vector<uint64_t> v = {
        0, 1, 2, 3, 1000, 100000,
        (1ull << 32) - 1, 1ull << 32, (1ull << 32) + 1,
        (1ull << 63) - 1, 1ull << 63, MAX64 - 1, MAX64};
    return v;
}

using boost_u128 = boost::multiprecision::uint128_t;

template <typename U128>
std::size_t mismatches_against_oracle(int seen[3])
{
    std::size_t bad = 0;
    for (uint64_t a : edges())
        for (uint64_t b : edges())
            for (uint64_t c : edges())
                for (uint64_t d : edges()) {
                    const int want = oracle(a, b, c, d);
                    ++seen[want + 1];
                    if (dgb::coin::cmp_mul_u64_as<U128>(a, b, c, d) != want)
                        ++bad;
                }
    return bad;
}

TEST(DgbMulU64Compare, BothWideTypesMatchAnExactProductOnEdgeValues)
{
    int seen[3] = {0, 0, 0};
    EXPECT_EQ(mismatches_against_oracle<boost_u128>(seen), 0u)
        << "boost::multiprecision::uint128_t (the MSVC type) differs from the exact product";
    EXPECT_GT(seen[0], 0);
    EXPECT_GT(seen[1], 0);
    EXPECT_GT(seen[2], 0);
#if defined(__SIZEOF_INT128__)
    int seen_native[3] = {0, 0, 0};
    EXPECT_EQ(mismatches_against_oracle<unsigned __int128>(seen_native), 0u)
        << "unsigned __int128 differs from the exact product";
#endif
    // The type the build picked, through the public helpers.
    std::size_t bad = 0;
    for (uint64_t a : edges())
        for (uint64_t b : edges())
            for (uint64_t c : edges())
                for (uint64_t d : edges()) {
                    const int want = oracle(a, b, c, d);
                    if (dgb::coin::cmp_mul_u64(a, b, c, d) != want ||
                        dgb::coin::mul_u64_less(a, b, c, d) != (want < 0))
                        ++bad;
                }
    EXPECT_EQ(bad, 0u);
}

template <typename U128>
void named_cases(const char* type)
{
    SCOPED_TRACE(type);
    using dgb::coin::cmp_mul_u64_as;
    EXPECT_EQ(cmp_mul_u64_as<U128>(MAX64, MAX64, MAX64, MAX64), 0);
    EXPECT_EQ(cmp_mul_u64_as<U128>(MAX64, MAX64, MAX64, MAX64 - 1), 1);
    EXPECT_EQ(cmp_mul_u64_as<U128>(MAX64, MAX64 - 1, MAX64, MAX64), -1);
    EXPECT_EQ(cmp_mul_u64_as<U128>(MAX64, 1, 1, MAX64), 0);
    EXPECT_EQ(cmp_mul_u64_as<U128>(6, 4, 8, 3), 0);           // a feerate tie
    EXPECT_EQ(cmp_mul_u64_as<U128>(7, 4, 9, 3), 1);           // 28 against 27
    EXPECT_EQ(cmp_mul_u64_as<U128>(0, MAX64, 0, 1), 0);
    // 2^32 * 2^32 = 2^64: one more than 2^64 - 1 (a 64-bit product wraps to 0).
    EXPECT_EQ(cmp_mul_u64_as<U128>(1ull << 32, 1ull << 32, MAX64, 1), 1);
    // The blockMinFeeRate form: fee 2^61 at 1000 per kB is well above 100000 x 1
    // (a 64-bit fee * 1000 wraps to 0 and would refuse it).
    EXPECT_EQ(cmp_mul_u64_as<U128>(1ull << 61, 1000, 100000, 1), 1);
    // The feerate order: fee 2^62 over vsize 3 against fee 2^62 - 1 over vsize 3.
    EXPECT_EQ(cmp_mul_u64_as<U128>(1ull << 62, 3, (1ull << 62) - 1, 3), 1);
}

TEST(DgbMulU64Compare, NamedCasesOnBothWideTypes)
{
    named_cases<boost_u128>("boost::multiprecision::uint128_t");
#if defined(__SIZEOF_INT128__)
    named_cases<unsigned __int128>("unsigned __int128");
#endif
    EXPECT_FALSE(dgb::coin::mul_u64_less(1ull << 61, 1000, 100000, 1));
    EXPECT_TRUE(dgb::coin::mul_u64_less(99, 1000, 100000, 1));
    EXPECT_FALSE(dgb::coin::mul_u64_less(100, 1000, 100000, 1));   // exactly the minimum passes
}

std::string read_file(const std::string& path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// Code lines only: block and line comments taken out.
std::string code_only(const std::string& src)
{
    std::string out;
    out.reserve(src.size());
    for (size_t i = 0; i < src.size();) {
        if (src.compare(i, 2, "/*") == 0) {
            const size_t end = src.find("*/", i + 2);
            i = (end == std::string::npos) ? src.size() : end + 2;
        } else if (src.compare(i, 2, "//") == 0) {
            const size_t end = src.find('\n', i);
            i = (end == std::string::npos) ? src.size() : end;
        } else {
            out += src[i++];
        }
    }
    return out;
}

// mempool_body.hpp from DGB_MAIN_SRC (src/c2pool/main_dgb.cpp).
std::string mempool_body_path()
{
    std::string f = DGB_MAIN_SRC;
    return f.substr(0, f.size() - std::string("c2pool/main_dgb.cpp").size()) +
           "impl/dgb/coin/mempool_body.hpp";
}

TEST(DgbMulU64Compare, MempoolBodyNamesInt128OnlyInsideItsGuard)
{
    const std::string src = code_only(read_file(mempool_body_path()));
    ASSERT_FALSE(src.empty());
    std::istringstream lines(src);
    std::string line;
    bool in_guard = false;
    int inside = 0, outside = 0;
    while (std::getline(lines, line)) {
        const auto first = line.find_first_not_of(" \t");
        const std::string t = first == std::string::npos ? std::string() : line.substr(first);
        if (t.rfind("#if defined(__SIZEOF_INT128__)", 0) == 0) { in_guard = true; continue; }
        if (in_guard && (t.rfind("#else", 0) == 0 || t.rfind("#endif", 0) == 0)) { in_guard = false; continue; }
        for (size_t p = line.find("__int128"); p != std::string::npos; p = line.find("__int128", p + 8))
            ++(in_guard ? inside : outside);
    }
    EXPECT_EQ(outside, 0) << "__int128 outside `#if defined(__SIZEOF_INT128__)`: MSVC refuses it (C4235)";
    EXPECT_EQ(inside, 1);
}

} // namespace
