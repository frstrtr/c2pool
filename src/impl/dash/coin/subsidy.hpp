// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Phase C-TEMPLATE step 1: block-subsidy + MN-payment formula vendor.
///
/// Direct port of dashcore validation.cpp::GetBlockSubsidyHelper +
/// GetMasternodePayment @ cfad414. The functions are pure (no chain
/// state needed), so we can call them on every observed block to do
/// shadow validation against the actual coinbase outputs.
///
/// We DELIBERATELY simplify by hard-coding the post-V20 / post-BRR
/// path: c2pool-dash's header checkpoint is at h=2,400,000, well past
/// V20Height (1,987,776) and BRRHeight (1,374,912), so we will never
/// observe a block where these aren't active. The pre-V20 / pre-BRR
/// paths (with the 9-step historical MN-payment-increase ladder + the
/// difficulty-driven nSubsidyBase formula) are NOT vendored. If we
/// ever observe a block at h<V20Height we'd log a SHADOW-SKIP and
/// move on; in practice it can't happen post-checkpoint.
///
/// Mainnet constants (chainparams.cpp:162-194):
///   nSubsidyHalvingInterval = 210240
///   nBudgetPaymentsStartBlock = 328008  (always passed by 2.4M)
///   BRRHeight = 1,374,912
///   V20Height = 1,987,776
///   nSuperblockCycle = 16616  (~30 days on mainnet)
///
/// Reference flow at block height H (post-V20 always true):
///   nSubsidyBase = 5  (fixed since V20)
///   nSubsidy     = nSubsidyBase * COIN  (= 500_000_000 sat)
///   for i = 210240; i <= H-1; i += 210240:
///       nSubsidy -= nSubsidy / 14    // ~7.14% yearly decline
///   nSuperblockPart = nSubsidy / 5    // 20% to treasury (V20 active)
///   block_reward    = nSubsidy - nSuperblockPart
///   mn_payment      = block_reward * 3 / 4    // 75% (post-realloc + V20)
///   miner_share     = block_reward / 4         // 25% + tx fees

#include <cstdint>

namespace dash {
namespace coin {

inline constexpr int64_t COIN_SAT = 100'000'000LL;

inline constexpr int DASH_SUBSIDY_HALVING_INTERVAL = 210240;
inline constexpr int DASH_V20_HEIGHT_MAINNET       = 1'987'776;
inline constexpr int DASH_BRR_HEIGHT_MAINNET       = 1'374'912;
inline constexpr int DASH_MN_RR_HEIGHT_MAINNET     = 2'128'896;
// Testnet activation heights (dashcore chainparams.cpp CTestNetParams;
// cross-checked live against testnet dashd getblockchaininfo softforks:
// v20 buried @905100, mn_rr buried @1066900). MN_RR gates the DIP-0027
// platform-share credit-pool accrual — using the MAINNET height on testnet
// makes the per-block platform reward evaluate to 0 for every testnet
// height in [1066900, 2128896), i.e. a constant −66,966,830-duff
// creditPoolBalance bias at current testnet heights (E4 re-soak finding).
inline constexpr int DASH_V20_HEIGHT_TESTNET       = 905'100;
inline constexpr int DASH_MN_RR_HEIGHT_TESTNET     = 1'066'900;
inline constexpr int DASH_SUPERBLOCK_CYCLE_MAINNET = 16616;
inline constexpr int DASH_SUPERBLOCK_CYCLE_TESTNET = 24;   // dashcore testnet nSuperblockCycle
inline constexpr int DASH_SUPERBLOCK_CYCLE_REGTEST = 10;   // dashcore regtest nSuperblockCycle
/// chainparams nSuperblockMaturityWindow (Dash Core v24 chainparams.cpp:174
/// mainnet "~3 days before actual Superblock is emitted", :386 testnet):
/// masternodes create triggers for H only from tip H - window on
/// (governance/signing.cpp CreateSuperblockCandidate).
inline constexpr int DASH_SUPERBLOCK_MATURITY_WINDOW_MAINNET = 1662;
inline constexpr int DASH_SUPERBLOCK_MATURITY_WINDOW_TESTNET = 8;

/// Returns the BLOCK reward (excluding tx fees) for a block at height
/// `height` on Dash mainnet. Equivalent to dashcore's
/// GetBlockSubsidyInner @ height when V20 is active.
inline int64_t compute_dash_block_reward_post_v20(uint32_t height)
{
    // Mirror dashcore's prev_height-based loop.
    int prev_height = static_cast<int>(height) - 1;
    int64_t nSubsidy = 5 * COIN_SAT;
    for (int i = DASH_SUBSIDY_HALVING_INTERVAL;
         i <= prev_height;
         i += DASH_SUBSIDY_HALVING_INTERVAL) {
        nSubsidy -= nSubsidy / 14;
    }
    int64_t nSuperblockPart = nSubsidy / 5;
    return nSubsidy - nSuperblockPart;
}

/// Returns the MN payment amount given the block reward (excluding
/// fees). Equivalent to dashcore's GetMasternodePayment @ post-realloc
/// + V20-active path: blockValue * 3 / 4.
///
/// Note: dashcore passes blockValue = block_reward + tx_fees (i.e.,
/// MN gets 75% of subsidy + 75% of fees). For shadow validation
/// against observed coinbases we must include fees the same way.
inline int64_t compute_dash_mn_payment_post_v20(int64_t block_value)
{
    return block_value * 3 / 4;
}

/// Platform Credit Pool burn (DIP-0027 / Asset Lock) per-block share.
/// Activates when both V20 AND MN_RR are deployed (mainnet h>=MN_RR=2,128,896,
/// our checkpoint h=2.4M is always past). Mirror of dashcore PlatformShare()
/// at masternode/payments.cpp: PlatformShare(GetMasternodePayment(h, subsidy, true))
/// = (subsidy * 3/4) * 375/1000. Integer-arithmetic order matters: dashcore
/// truncates between the two divisions, so we replicate that order exactly.
/// The result is added as an OP_RETURN coinbase output and DEDUCTED from the
/// MN's portion (miner share is unaffected).
///
/// `mn_rr_height` is the NETWORK'S MN_RR activation height (dashcore keys this
/// off Params().GetConsensus().MN_RRHeight, i.e. per-chainparams). Defaults to
/// MAINNET; callers on testnet MUST pass DASH_MN_RR_HEIGHT_TESTNET — the E4
/// re-soak proved that gating testnet heights on the mainnet constant returns
/// 0 here and biases every committed creditPoolBalance low by exactly one
/// block's platform reward (66,966,830 duffs at testnet h≈1.519M).
inline int64_t compute_dash_platform_reward_post_v20_mn_rr(
    uint32_t height, int mn_rr_height = DASH_MN_RR_HEIGHT_MAINNET)
{
    if (static_cast<int>(height) < mn_rr_height) return 0;
    int64_t mn_subsidy_share = compute_dash_block_reward_post_v20(height) * 3 / 4;
    return mn_subsidy_share * 375 / 1000;
}

/// dashcore nSuperblockCycle of a network: mainnet 16616, testnet 24, regtest
/// 10. The ONE definition every DASH superblock-height check takes its cycle
/// from (the work source's store brake, the embedded arm's superblock guard,
/// the dashboard's block info, the oracle shadow's height classes). DASH rides
/// the testnet identity for --regtest (testnet is true there too), so regtest
/// is decided first.
inline constexpr int dash_superblock_cycle(bool testnet, bool regtest)
{
    return regtest ? DASH_SUPERBLOCK_CYCLE_REGTEST
                   : (testnet ? DASH_SUPERBLOCK_CYCLE_TESTNET : DASH_SUPERBLOCK_CYCLE_MAINNET);
}
static_assert(dash_superblock_cycle(false, false) == 16616);
static_assert(dash_superblock_cycle(true, false) == 24);
static_assert(dash_superblock_cycle(true, true) == 10);

/// dashcore nSuperblockStartBlock of a network (chainparams.cpp: mainnet
/// 614820, testnet 4200, regtest 1500): no superblock below it
/// (CSuperblock::IsValidBlockHeight). Regtest is decided first, as above.
inline constexpr int DASH_SUPERBLOCK_START_MAINNET = 614'820;
inline constexpr int DASH_SUPERBLOCK_START_TESTNET = 4'200;
inline constexpr int DASH_SUPERBLOCK_START_REGTEST = 1'500;
inline constexpr int dash_superblock_start_block(bool testnet, bool regtest)
{
    return regtest ? DASH_SUPERBLOCK_START_REGTEST
                   : (testnet ? DASH_SUPERBLOCK_START_TESTNET : DASH_SUPERBLOCK_START_MAINNET);
}
static_assert(dash_superblock_start_block(false, false) == 614'820);
static_assert(dash_superblock_start_block(true, false) == 4'200);
static_assert(dash_superblock_start_block(true, true) == 1'500);

/// True if `height` is a superblock height (treasury budget payout).
inline bool is_superblock_height(uint32_t height,
                                 int cycle = DASH_SUPERBLOCK_CYCLE_MAINNET)
{
    return cycle > 0 && (height % static_cast<uint32_t>(cycle)) == 0;
}

} // namespace coin
} // namespace dash

#include "block.hpp"
#include "transaction.hpp"
#include <core/coin/utxo_view_cache.hpp>
#include <map>
#include <optional>

namespace dash {
namespace coin {

/// Sum of all coinbase output values. = block_reward + total_block_fees
/// for any accepted block. Used as one half of the cross-check in
/// Phase C-TEMPLATE step 2 shadow validation.
inline int64_t observed_coinbase_value(const dash::coin::BlockType& block)
{
    if (block.m_txs.empty()) return 0;
    int64_t sum = 0;
    for (const auto& vo : block.m_txs[0].vout) sum += vo.value;
    return sum;
}

/// Compute total block fees from UTXO + same-block parent outputs.
/// Walks non-coinbase txs; for each, sums input values via UTXO
/// lookups (with same-block parent-tx output fallback for chained
/// txs inside the block) and subtracts output values.
///
/// Returns nullopt when ANY input is missing from UTXO + same-block
/// parent. That happens during cold start (rolling-288 UTXO window
/// doesn't cover deeper inputs) or when the block contains txs
/// spending outputs from blocks we've never observed. Caller treats
/// nullopt as "skip the cross-check this block, retry next block".
inline std::optional<int64_t> computed_block_fees(
    const dash::coin::BlockType& block,
    ::core::coin::UTXOViewCache* utxo)
{
    if (!utxo || block.m_txs.size() <= 1) return int64_t{0};

    // Pre-index this block's outputs so chained txs (parent + child
    // in same block) can fall back to the parent's vout values when
    // the parent isn't yet in UTXO.
    std::map<uint256, const dash::coin::MutableTransaction*> in_block_txs;
    for (size_t i = 1; i < block.m_txs.size(); ++i) {
        in_block_txs[dash::coin::dash_txid(block.m_txs[i])] = &block.m_txs[i];
    }

    int64_t total_fees = 0;
    for (size_t i = 1; i < block.m_txs.size(); ++i) {
        const auto& tx = block.m_txs[i];
        int64_t in_sum = 0, out_sum = 0;
        for (const auto& vin : tx.vin) {
            ::core::coin::Outpoint op(vin.prevout.hash, vin.prevout.index);
            ::core::coin::Coin coin;
            if (utxo->get_coin(op, coin)) {
                in_sum += coin.value;
                continue;
            }
            // Same-block parent fallback.
            auto pit = in_block_txs.find(vin.prevout.hash);
            if (pit != in_block_txs.end()
                && vin.prevout.index < pit->second->vout.size()) {
                in_sum += pit->second->vout[vin.prevout.index].value;
                continue;
            }
            // Input missing → can't compute fees this block.
            return std::nullopt;
        }
        for (const auto& vo : tx.vout) out_sum += vo.value;
        if (in_sum < out_sum) return std::nullopt;
        total_fees += (in_sum - out_sum);
    }
    return total_fees;
}

} // namespace coin
} // namespace dash