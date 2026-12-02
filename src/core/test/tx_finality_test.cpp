// SPDX-License-Identifier: AGPL-3.0-or-later
//
// core::coin tx finality (core/coin/tx_finality.hpp): IsFinalTx and BIP68
// CalculateSequenceLocks / EvaluateSequenceLocks, against Bitcoin Core
// v27/v28 consensus/tx_verify.cpp semantics. The cases follow Core's
// miner_tests (absolute height/time lock-times, BIP68 height and 512 s time
// locks, the disable flag, version 1) and transaction boundaries at
// LOCKTIME_THRESHOLD. Folded into the allowlisted core_test target.

#include <gtest/gtest.h>

#include <cstdint>
#include <map>
#include <optional>
#include <vector>

#include <core/coin/tx_finality.hpp>

namespace {

using namespace core::coin;

struct In { uint32_t sequence = SEQUENCE_FINAL; };
struct Tx {
    int32_t version = 2;
    uint32_t locktime = 0;
    std::vector<In> vin{In{}};
};

Tx tx_with(uint32_t locktime, uint32_t sequence, int32_t version = 2)
{
    Tx t;
    t.version = version;
    t.locktime = locktime;
    t.vin = {In{sequence}};
    return t;
}

} // namespace

TEST(TxFinality, LockTimeZeroIsFinal)
{
    EXPECT_TRUE(is_final_tx(tx_with(0, 0), 1, 1));
}

TEST(TxFinality, HeightLockTimeIsFinalBelowTheBlockHeight)
{
    // nLockTime 100: final in block 101, not in block 100 (an input not final).
    EXPECT_TRUE(is_final_tx(tx_with(100, 0), 101, 0));
    EXPECT_FALSE(is_final_tx(tx_with(100, 0), 100, 0));
    // Every input SEQUENCE_FINAL: final whatever the lock-time.
    EXPECT_TRUE(is_final_tx(tx_with(100, SEQUENCE_FINAL), 100, 0));
}

TEST(TxFinality, LockTimeThresholdSplitsHeightsFromTimes)
{
    // 499999999 is a height, 500000000 a time.
    EXPECT_FALSE(is_final_tx(tx_with(LOCKTIME_THRESHOLD - 1, 0), LOCKTIME_THRESHOLD - 1, 2'000'000'000));
    EXPECT_TRUE(is_final_tx(tx_with(LOCKTIME_THRESHOLD - 1, 0), LOCKTIME_THRESHOLD, 0));
    EXPECT_FALSE(is_final_tx(tx_with(LOCKTIME_THRESHOLD, 0), 900'000, LOCKTIME_THRESHOLD));
    EXPECT_TRUE(is_final_tx(tx_with(LOCKTIME_THRESHOLD, 0), 900'000, LOCKTIME_THRESHOLD + 1));
}

TEST(TxFinality, Bip68HeightLock)
{
    // A coin in block 1000; nSequence 1 lets it be spent in block 1001, 2 in 1002.
    const auto h = [](size_t) -> std::optional<uint32_t> { return 1000; };
    LockTimeCutoff b1001{1001, 0, {}}, b1002{1002, 0, {}};
    EXPECT_TRUE(final_in_block(tx_with(0, 1), h, b1001));
    EXPECT_FALSE(final_in_block(tx_with(0, 2), h, b1001));
    EXPECT_TRUE(final_in_block(tx_with(0, 2), h, b1002));
    const auto l = calculate_sequence_locks(tx_with(0, 2), h, b1001);
    ASSERT_TRUE(l.has_value());
    EXPECT_EQ(l->height, 1001);   // coin height + value - 1
    EXPECT_EQ(l->time, -1);
}

TEST(TxFinality, Bip68TimeLockIn512SecondUnits)
{
    // A coin in block 1000; the median time past of block 999 is T. One unit
    // (512 s) is satisfied in a block whose parent's MTP is >= T + 512.
    static constexpr int64_t T = 1'700'000'000;   // static: the capture-less lambda below reads it
    const auto h = [](size_t) -> std::optional<uint32_t> { return 1000; };
    auto mtp_at = [](uint32_t height) -> std::optional<int64_t> {
        if (height == 999) return T;
        return std::nullopt;
    };
    const uint32_t seq = SEQUENCE_LOCKTIME_TYPE_FLAG | 1;
    EXPECT_FALSE(final_in_block(tx_with(0, seq), h, LockTimeCutoff{1010, T + 511, mtp_at}));
    EXPECT_TRUE(final_in_block(tx_with(0, seq), h, LockTimeCutoff{1010, T + 512, mtp_at}));
    const auto l = calculate_sequence_locks(tx_with(0, seq), h, LockTimeCutoff{1010, T + 512, mtp_at});
    ASSERT_TRUE(l.has_value());
    EXPECT_EQ(l->time, T + 512 - 1);
}

TEST(TxFinality, Bip68DisabledByFlagOrVersionOne)
{
    const auto h = [](size_t) -> std::optional<uint32_t> { return 1000; };
    LockTimeCutoff b1001{1001, 0, {}};
    // Disable flag set: no lock (value ignored).
    EXPECT_TRUE(final_in_block(tx_with(0, SEQUENCE_LOCKTIME_DISABLE_FLAG | 50), h, b1001));
    // Version 1: BIP68 does not apply.
    EXPECT_FALSE(has_sequence_locks(tx_with(0, 50, 1)));
    EXPECT_TRUE(final_in_block(tx_with(0, 50, 1), h, b1001));
    // Version 2 with the same input: locked.
    EXPECT_FALSE(final_in_block(tx_with(0, 50, 2), h, b1001));
}

TEST(TxFinality, Bip68TakesTheLatestLockOfAllInputs)
{
    Tx t;
    t.vin = {In{1}, In{5}};
    std::map<size_t, uint32_t> heights{{0, 1000}, {1, 998}};
    const auto h = [&](size_t i) -> std::optional<uint32_t> { return heights.at(i); };
    // Input 0 allows block 1001, input 1 (998 + 5 - 1 = 1002) allows 1003.
    EXPECT_FALSE(final_in_block(t, h, LockTimeCutoff{1002, 0, {}}));
    EXPECT_TRUE(final_in_block(t, h, LockTimeCutoff{1003, 0, {}}));
}

TEST(TxFinality, UnknownCoinHeightOrTimeIsNotSatisfied)
{
    const auto unknown = [](size_t) -> std::optional<uint32_t> { return std::nullopt; };
    EXPECT_FALSE(final_in_block(tx_with(0, 1), unknown, LockTimeCutoff{1001, 0, {}}));
    // A time lock on a coin far back with no mtp_at: unknown time.
    const auto h = [](size_t) -> std::optional<uint32_t> { return 500; };
    EXPECT_FALSE(final_in_block(tx_with(0, SEQUENCE_LOCKTIME_TYPE_FLAG | 1), h, LockTimeCutoff{1001, 2'000'000'000, {}}));
}

TEST(TxFinality, AnUnconfirmedParentsCoinTimeIsTheBlocksParentMtp)
{
    // A parent in the pool counts at the next block's height; its coin time is
    // the MTP of that block's parent (block.mtp).
    LockTimeCutoff b{1001, 1'700'000'000, {}};
    EXPECT_EQ(b.coin_time(1001), std::optional<int64_t>(1'700'000'000));
    const auto h = [](size_t) -> std::optional<uint32_t> { return 1001; };
    // Height lock 1 on an unconfirmed parent: not in block 1001.
    EXPECT_FALSE(final_in_block(tx_with(0, 1), h, b));
    // A zero relative lock is satisfied.
    EXPECT_TRUE(final_in_block(tx_with(0, 0), h, b));
}
