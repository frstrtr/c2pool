// SPDX-License-Identifier: AGPL-3.0-or-later
//
// ShareVariants::load (sharechain/share.hpp) heap-allocates the share object
// and then reads it from the stream. When the read throws (a stream that ends
// early, a field that fails to read), no caller ever sees the object: load must
// free it before the throw leaves. Every lane's shares / sharereply handler
// catches that throw and moves on to the next share.
//
// Oracle: a share type that counts its live instances. The sanitizer CI job
// runs with detect_leaks=0, so the count, not LeakSanitizer, sees the leak.

#include <gtest/gtest.h>

#include <cstdint>
#include <ios>
#include <stdexcept>

#include <core/pack.hpp>
#include <sharechain/share.hpp>

namespace {

constexpr int64_t kVersion = 7;

struct CountedShare : chain::BaseShare<uint64_t, kVersion>
{
    static inline int live = 0;
    CountedShare() { ++live; }
    CountedShare(const CountedShare& o) : chain::BaseShare<uint64_t, kVersion>(o) { ++live; }
    ~CountedShare() { --live; }
};

struct ThrowingFormatter
{
    template <typename StreamType, typename ShareT>
    static void Write(StreamType&, const ShareT*) {}
    template <typename StreamType, typename ShareT>
    static void Read(StreamType&, ShareT*) { throw std::ios_base::failure("stream ended early"); }
};

struct ReadingFormatter
{
    template <typename StreamType, typename ShareT>
    static void Write(StreamType&, const ShareT*) {}
    template <typename StreamType, typename ShareT>
    static void Read(StreamType&, ShareT* obj) { obj->m_hash = 0x5eedu; }
};

using ThrowingVariant = chain::ShareVariants<ThrowingFormatter, CountedShare>;
using ReadingVariant = chain::ShareVariants<ReadingFormatter, CountedShare>;

} // namespace

TEST(ShareVariantsLoad, ThrowingReadFreesTheNewShare)
{
    const int before = CountedShare::live;
    PackStream is;
    EXPECT_THROW(ThrowingVariant::load(kVersion, is), std::ios_base::failure);
    EXPECT_EQ(CountedShare::live, before)
        << "the share load allocated must be freed when its read throws";
}

TEST(ShareVariantsLoad, ManyThrowingReadsLeaveNothingBehind)
{
    const int before = CountedShare::live;
    PackStream is;
    for (int i = 0; i < 1000; ++i)
        EXPECT_THROW(ThrowingVariant::load(kVersion, is), std::ios_base::failure);
    EXPECT_EQ(CountedShare::live, before);
}

TEST(ShareVariantsLoad, UnknownVersionAllocatesNothing)
{
    const int before = CountedShare::live;
    PackStream is;
    EXPECT_THROW(ThrowingVariant::load(kVersion + 1, is), std::invalid_argument);
    EXPECT_EQ(CountedShare::live, before);
}

TEST(ShareVariantsLoad, SuccessfulReadHandsTheShareToTheCaller)
{
    const int before = CountedShare::live;
    PackStream is;
    auto share = ReadingVariant::load(kVersion, is);
    EXPECT_EQ(CountedShare::live, before + 1) << "the caller owns the loaded share";
    EXPECT_EQ(share.hash(), 0x5eedu);
    share.destroy();
    EXPECT_EQ(CountedShare::live, before);
}
