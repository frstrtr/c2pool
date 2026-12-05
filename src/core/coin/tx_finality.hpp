// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Transaction finality in a block: absolute lock-time (IsFinalTx) and BIP68
// relative lock-times (CalculateSequenceLocks / EvaluateSequenceLocks), as in
// Bitcoin Core v27/v28 consensus/tx_verify.cpp, primitives/transaction.h
// (CTxIn sequence flags) and script/script.h (LOCKTIME_THRESHOLD). Litecoin
// and Dogecoin Core share these rules. Header-only; the functions are
// templates over a transaction type with `version` (int32), `locktime`
// (uint32) and `vin[i].sequence` (uint32), as every coin's MutableTransaction
// here has.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <utility>

namespace core::coin
{

// script.h: below it nLockTime is a block height, from it on a time.
inline constexpr int64_t  LOCKTIME_THRESHOLD = 500000000;   // Tue Nov  5 00:53:20 1985 UTC
// primitives/transaction.h, CTxIn.
inline constexpr uint32_t SEQUENCE_FINAL                 = 0xffffffff;
inline constexpr uint32_t SEQUENCE_LOCKTIME_DISABLE_FLAG = 1u << 31;
inline constexpr uint32_t SEQUENCE_LOCKTIME_TYPE_FLAG    = 1u << 22;
inline constexpr uint32_t SEQUENCE_LOCKTIME_MASK         = 0x0000ffff;
inline constexpr int      SEQUENCE_LOCKTIME_GRANULARITY  = 9;   // 512 s

/// The block a tx must be final in: its height and the lock-time cutoff, the
/// median time past of its parent (BIP113; Core uses it for relay,
/// CheckFinalTxAtTip, and for templates, BlockAssembler's nLockTimeCutoff).
struct LockTimeCutoff
{
    uint32_t height{0};  // the block's height (tip + 1)
    int64_t  mtp{0};     // the median time past of its parent (the tip)
    /// The median time past of the block at a height below the parent's on
    /// this block's chain; nullopt: unknown. Time-based BIP68 locks need it;
    /// without it they are not satisfied.
    std::function<std::optional<int64_t>(uint32_t)> mtp_at;

    /// CalculateSequenceLocks' coin time: the median time past of the block
    /// before the one holding a coin at `coin_height`
    /// (GetAncestor(std::max(nCoinHeight - 1, 0))->GetMedianTimePast()).
    std::optional<int64_t> coin_time(uint32_t coin_height) const
    {
        const uint32_t h = coin_height > 0 ? coin_height - 1 : 0;
        if (height != 0 && h + 1 == height)
            return mtp;
        if (mtp_at)
            return mtp_at(h);
        return std::nullopt;
    }
};

/// IsFinalTx: nLockTime 0 is final; an nLockTime (a height below
/// LOCKTIME_THRESHOLD, else a time) below the block's height / time is final;
/// otherwise final only when every input's nSequence is SEQUENCE_FINAL.
template <typename Tx>
inline bool is_final_tx(const Tx& tx, uint32_t block_height, int64_t block_time)
{
    if (tx.locktime == 0)
        return true;
    const int64_t lt = static_cast<int64_t>(tx.locktime);
    if (lt < (lt < LOCKTIME_THRESHOLD ? static_cast<int64_t>(block_height) : block_time))
        return true;
    for (const auto& in : tx.vin)
        if (in.sequence != SEQUENCE_FINAL)
            return false;
    return true;
}

/// The last height and time at which the tx is not yet valid (nLockTime
/// semantics; -1: none).
struct SequenceLocks
{
    int64_t height{-1};
    int64_t time{-1};
};

/// BIP68 locks something in `tx`: version >= 2 (compared unsigned) and an
/// input with the disable flag clear.
template <typename Tx>
inline bool has_sequence_locks(const Tx& tx)
{
    if (static_cast<uint32_t>(tx.version) < 2)
        return false;
    for (const auto& in : tx.vin)
        if (!(in.sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG))
            return true;
    return false;
}

/// CalculateSequenceLocks with LOCKTIME_VERIFY_SEQUENCE, for `block`. Each
/// input whose nSequence has the disable flag clear locks the tx until its
/// coin is (low 16 bits) blocks old, or with the type flag that many x 512
/// seconds past the coin time. `coin_height(i)` is input i's coin's height
/// (an unconfirmed parent's: the block's height); nullopt when a locking
/// input's height or time is unknown.
template <typename Tx, typename CoinHeight>
inline std::optional<SequenceLocks> calculate_sequence_locks(const Tx& tx, CoinHeight&& coin_height,
                                                             const LockTimeCutoff& block)
{
    SequenceLocks l;
    if (static_cast<uint32_t>(tx.version) < 2)
        return l;
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const uint32_t seq = tx.vin[i].sequence;
        if (seq & SEQUENCE_LOCKTIME_DISABLE_FLAG)
            continue;
        const std::optional<uint32_t> h = coin_height(i);
        if (!h)
            return std::nullopt;
        const int64_t value = static_cast<int64_t>(seq & SEQUENCE_LOCKTIME_MASK);
        if (seq & SEQUENCE_LOCKTIME_TYPE_FLAG) {
            const std::optional<int64_t> t = block.coin_time(*h);
            if (!t)
                return std::nullopt;
            l.time = std::max(l.time, *t + (value << SEQUENCE_LOCKTIME_GRANULARITY) - 1);
        } else {
            l.height = std::max(l.height, static_cast<int64_t>(*h) + value - 1);
        }
    }
    return l;
}

/// EvaluateSequenceLocks: the block at block.height, whose parent's median
/// time past is block.mtp, satisfies `l`.
inline bool evaluate_sequence_locks(const LockTimeCutoff& block, const SequenceLocks& l)
{
    return !(l.height >= static_cast<int64_t>(block.height) || l.time >= block.mtp);
}

/// Both checks for a tx in `block` (Core CheckFinalTxAtTip +
/// CheckSequenceLocksAtTip): final, and its BIP68 locks (when it has any)
/// satisfied. A lock whose coin height or time is unknown is not satisfied.
template <typename Tx, typename CoinHeight>
inline bool final_in_block(const Tx& tx, CoinHeight&& coin_height, const LockTimeCutoff& block)
{
    if (!is_final_tx(tx, block.height, block.mtp))
        return false;
    if (!has_sequence_locks(tx))
        return true;
    const auto l = calculate_sequence_locks(tx, std::forward<CoinHeight>(coin_height), block);
    return l && evaluate_sequence_locks(block, *l);
}

} // namespace core::coin
