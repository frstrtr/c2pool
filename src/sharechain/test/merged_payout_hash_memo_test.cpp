// SPDX-License-Identifier: AGPL-3.0-or-later
// chain::MergedPayoutHashMemo (rides sharechain_test): every key field
// separates entries, the least recently used entry is the one replaced, and
// readers on several threads see only values stored for their key.

#include <gtest/gtest.h>

#include <atomic>
#include <cstdint>
#include <thread>
#include <vector>

#include <core/uint256.hpp>
#include <sharechain/merged_payout_hash_memo.hpp>

namespace {

uint256 h(uint64_t n, uint64_t hi = 0)
{
    uint256 x;
    x.begin()[0] = static_cast<uint32_t>(n);
    x.begin()[1] = static_cast<uint32_t>(n >> 32);
    x.begin()[6] = static_cast<uint32_t>(hi);
    x.begin()[7] = 0x80000000u | static_cast<uint32_t>(hi >> 32);
    return x;
}

using Memo = chain::MergedPayoutHashMemo;

}  // namespace

TEST(MergedPayoutHashMemo, EveryKeyFieldSeparatesEntries)
{
    Memo m;
    const Memo::Key base{h(1), 400, false};
    m.insert(base, h(100));
    ASSERT_TRUE(m.find(base).has_value());
    EXPECT_EQ(*m.find(base), h(100));
    EXPECT_FALSE(m.find({h(1), 399, false}).has_value()) << "chain_len";
    EXPECT_FALSE(m.find({h(1), 400, true}).has_value()) << "network flag";
    EXPECT_FALSE(m.find({h(2), 400, false}).has_value()) << "prev";
    EXPECT_FALSE(m.find({h(1, 7), 400, false}).has_value()) << "prev, same low 64 bits";
    m.insert({h(1, 7), 400, false}, h(101));
    EXPECT_EQ(*m.find(base), h(100));
    EXPECT_EQ(*m.find({h(1, 7), 400, false}), h(101));
}

TEST(MergedPayoutHashMemo, TheLeastRecentlyUsedEntryIsReplaced)
{
    Memo m;
    for (uint64_t i = 0; i < Memo::kCapacity; ++i)
        m.insert({h(i), 10, false}, h(1000 + i));
    EXPECT_EQ(m.stats().size, Memo::kCapacity);
    ASSERT_TRUE(m.find({h(0), 10, false}).has_value());   // 0 becomes the most recent; 1 is now the oldest
    m.insert({h(99), 10, false}, h(1099));
    EXPECT_EQ(m.stats().size, Memo::kCapacity);
    EXPECT_FALSE(m.find({h(1), 10, false}).has_value());
    EXPECT_EQ(*m.find({h(0), 10, false}), h(1000));
    EXPECT_EQ(*m.find({h(99), 10, false}), h(1099));
    for (uint64_t i = 2; i < Memo::kCapacity; ++i)
        EXPECT_EQ(*m.find({h(i), 10, false}), h(1000 + i));
    // Re-inserting a key updates it in place.
    m.insert({h(99), 10, false}, h(2099));
    EXPECT_EQ(*m.find({h(99), 10, false}), h(2099));
    EXPECT_EQ(m.stats().size, Memo::kCapacity);
}

TEST(MergedPayoutHashMemo, CapacityZeroStoresNothingAndClearEmpties)
{
    Memo m;
    m.insert({h(1), 1, false}, h(2));
    m.clear();
    EXPECT_FALSE(m.find({h(1), 1, false}).has_value());
    m.set_capacity_for_test(0);
    m.insert({h(1), 1, false}, h(2));
    EXPECT_FALSE(m.find({h(1), 1, false}).has_value());
    EXPECT_EQ(m.stats().size, 0u);
    const auto st = m.stats();
    EXPECT_EQ(st.hits, 0u);
    EXPECT_EQ(st.misses, 2u);
}

TEST(MergedPayoutHashMemo, EveryFindCountsAsAHitOrAMiss)
{
    Memo m;
    for (uint64_t i = 0; i < 3; ++i)
        m.insert({h(i), 5, false}, h(100 + i));
    for (int round = 0; round < 4; ++round)
        for (uint64_t i = 0; i < 5; ++i)
            EXPECT_EQ(m.find({h(i), 5, false}).has_value(), i < 3);
    const auto st = m.stats();
    EXPECT_EQ(st.hits, 12u);
    EXPECT_EQ(st.misses, 8u);
}

TEST(MergedPayoutHashMemo, ThreadsSeeOnlyTheirKeysValue)
{
    Memo m;
    std::atomic<int> bad{0};
    std::vector<std::thread> th;
    for (int t = 0; t < 4; ++t) {
        th.emplace_back([&, t] {
            for (int i = 0; i < 4000; ++i) {
                const uint64_t k = static_cast<uint64_t>((i * 7 + t) % 23);
                const Memo::Key key{h(k), static_cast<int32_t>(k % 3), false};
                if (auto v = m.find(key)) {
                    if (*v != h(5000 + k))
                        ++bad;
                } else {
                    m.insert(key, h(5000 + k));
                }
            }
        });
    }
    for (auto& x : th)
        x.join();
    EXPECT_EQ(bad.load(), 0);
    // Every find counts once, as a hit or as a miss, however the threads ran.
    const auto st = m.stats();
    EXPECT_EQ(st.hits + st.misses, 4u * 4000u);
}
