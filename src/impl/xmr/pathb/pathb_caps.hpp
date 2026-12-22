// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/impl/xmr/pathb/pathb_caps.hpp
// Path B derived caps and horizons. Every value is a formula over Monero
// symbols and lane parameters:
//
//   w_min        = weight of the smallest valid non-coinbase transaction      (1,459 at hf 16 and 17)
//   X(hf)        = 0, or kFcmpContentHashExtraLeaves from HF_VERSION_FCMP_PLUS_PLUS
//   D_max(hf, A) = floor(log2(X(hf) + 1 + floor(2 x SURGE(hf) x max(zone(hf), Z_lt(A)) / w_min)))
//   consensus caps (K18), at the receipt's own P_r (admission; above: STRIKE):
//     RECEIPT_CAP(hf, P_r) = RECEIPT_MAX(D_max(hf, P_r)) = 465 + 32 D_max      (913 at v16, 849 at v17)
//     FRAME_CAP = FH + 1 + 1 + (1 + R_MAX) x RECEIPT_CAP                       (15,529 at v16, 14,441 at v17)
//   I/O buffers (P-10, P-11), at the node's view; longer input: OverCap (drop, no verdict):
//     receipt buffer = RECEIPT_MAX(D_max(hf, P_view) + 1)                      (945 at v16, 881 at v17)
//     frame buffer   = FH + 1 + 1 + (1 + R_MAX) x receipt buffer               (16,073 at v16, 14,985 at v17)
//     check_relay_buffers: receipt buffer >= RECEIPT_MAX(D_max(hf, P_view) + 1) and
//                          frame buffer >= the matching frame size; raise only
//   size rules   : tx_count - 1 <= floor(2 Z(P_r) / w_min); D == floor(log2(tx_count + X(hf)))
//   blob_cap_own(hf, Z_A, Z_P) = HDR_max + OVH + N_max x OUT + 32 n + V(n) + TRAILER(hf)
//                  N_max = max(1, floor((Z_A - OVH) / OUT)), <= FCMP_PLUS_PLUS_MAX_MINER_OUTPUTS from hf 17
//                  n = floor(2 Z_P / w_min)                          (313,166 at v16, 652,401 at v17)
//   blob_cap_ctx(hf, Z) = HDR_ctx + 2 Z + V(0) + TRAILER(hf)       (600,051 at v16, 1,250,084 at v17)
//                  HDR_ctx = major, minor, timestamp varints at their type bounds + prev_id + nonce (50)
//                  TRAILER(hf) = 0; from HF_VERSION_FCMP_PLUS_PLUS n_tree_layers u8 + tree_root 32 (33)
//   J            = max(P_heal x 3600 / T, F x 120 / T + D_fin)                 (1,152)
//   index_horizon   = F + Fresh + 1                                            (99)
//   backfill        = max(F x 120 / T + D_fin, J)                              (1,152)
//   ctx_window      = ceil(J x T / 120) + Fresh + 1                            (99)
//   ctx_max_depth   = Fresh + 1                                                (3)
//   index_retention = Monero rows kept = max(rows_window, k_alt + DIFFICULTY_BLOCKS_COUNT)
//                     default k_alt + DIFFICULTY_BLOCKS_COUNT                  (1,455)
//                     rows_window = M - h_floor + 1,
//                     h_floor = min(H(L - J), H(L - D_fin) - F - Fresh + 1) - 1 - delta_win,
//                     delta_win = max(DIFFICULTY_BLOCKS_COUNT,
//                                     CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW + CRYPTONOTE_REWARD_BLOCKS_WINDOW,
//                                     BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW) - 1   (734)
//                     (seed ids are kept from lane genesis, outside the rows)
//                     rows_floor: h_floor of two given records; a pool node keeps its rows down
//                     to it at the record of the lowest pool block it holds, and lower for the
//                     headers of a join (PathbNode::monero_rows_floor), however far below M
//   pending_cap     = F x 120 / T x R_MAX                                      (18,432)
// (values at T 10, F 96, D_fin 0, Fresh 2, R_MAX 16, P_heal 3 h, k_alt 720). 120 is
// DIFFICULTY_TARGET_V2. Divisions over lane parameters round up.
// ---------------------------------------------------------------------------
#pragma once

#include <algorithm>
#include <cstdint>
#include <optional>

#include "impl/xmr/native/consensus/xmr_timestamp.hpp"  // BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW

#include "pathb_params.hpp"
#include "pathb_wire_v3.hpp"

namespace c2pool::xmr::pathb {

// ---------------------------------------------------------------------------
// w_min: the smallest valid non-coinbase transaction (one input with a ring of
// hf_ring_size members, two outputs, BP+ range proof, CLSAG, empty extra,
// every varint one byte). Its weight equals its size (no clawback at two
// outputs).
// ---------------------------------------------------------------------------
namespace min_tx {
inline constexpr std::uint64_t kVarint1 = varint_len(0);
inline constexpr std::uint64_t kRing = ::c2pool::xmr::native::hf_ring_size(::c2pool::xmr::native::MAX_IMPLEMENTED_HF_VERSION);
inline constexpr std::uint64_t kInputs = 1;
// HF_VERSION_MIN_2_OUTPUTS: at least two outputs.
inline constexpr std::uint64_t kOutputs = 2;
// rct ecdhTuple amount (v2), bytes.
inline constexpr std::uint64_t kEcdhAmountBytes = kU64Bytes;
// BulletproofPlus fixed elements: A, A1, B, r1, s1, d1.
inline constexpr std::uint64_t kBpPlusFixedElements = 6;
// bulletproofs_plus.cc maxN: bits per amount.
inline constexpr std::uint64_t kBpPlusBitsPerAmount = 64;
// BulletproofPlus round vectors: L, R.
inline constexpr std::uint64_t kBpPlusRoundVectors = 2;
// CLSAG fixed elements: c1, D.
inline constexpr std::uint64_t kClsagFixedElements = 2;

// L and R rounds: log2(maxN x outputs).
inline constexpr std::uint64_t kBpPlusRounds = floor_log2(kBpPlusBitsPerAmount * kOutputs);

// version | unlock_time | vin count | txin_to_key (tag, amount, offset count,
// ring offsets, key image) | vout count | outputs (amount, tag, key, view tag) | extra length
inline constexpr std::uint64_t kPrefixBytes =
        kVarint1 + kVarint1 + kVarint1
        + kInputs * (kU8Bytes + kVarint1 + varint_len(kRing) + kRing * kVarint1 + kHashBytes)
        + kVarint1
        + kOutputs * (kVarint1 + kU8Bytes + kHashBytes + kU8Bytes)
        + kVarint1;
// type | fee | ecdh amounts | output commitments
inline constexpr std::uint64_t kRctBaseBytes = kU8Bytes + kVarint1 + kOutputs * kEcdhAmountBytes + kOutputs * kHashBytes;
// BP+ (count, fixed elements, L, R) | CLSAG per input (s[ring], c1, D) | pseudo outputs
inline constexpr std::uint64_t kPrunableBytes =
        kVarint1 + kBpPlusFixedElements * kHashBytes + kBpPlusRoundVectors * (varint_len(kBpPlusRounds) + kBpPlusRounds * kHashBytes)
        + kInputs * (kRing * kHashBytes + kClsagFixedElements * kHashBytes)
        + kInputs * kHashBytes;
}  // namespace min_tx

inline constexpr std::uint64_t kMinTxWeight = min_tx::kPrefixBytes + min_tx::kRctBaseBytes + min_tx::kPrunableBytes;

// ---------------------------------------------------------------------------
// Monero block-weight symbols by hf
// ---------------------------------------------------------------------------
// Penalty-free zone: get_min_block_weight (FCMP++ branch: ZONE_V17 from hf 17).
inline constexpr std::uint64_t zone(std::uint8_t hf) noexcept {
    return hf >= HF_VERSION_FCMP_PLUS_PLUS ? CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V17
                                           : ::c2pool::xmr::native::min_block_weight(hf);
}

// Short-term surge factor of the effective median (hf >= 10).
inline constexpr std::uint64_t surge_factor(std::uint8_t hf) noexcept {
    return hf >= HF_VERSION_FCMP_PLUS_PLUS ? CRYPTONOTE_SHORT_TERM_BLOCK_SURGE_FACTOR_V17
                                           : CRYPTONOTE_SHORT_TERM_BLOCK_SURGE_FACTOR_V10;
}

// Extra Merkle leaves after the miner tx.
inline constexpr std::uint64_t tree_extra_leaves(std::uint8_t hf) noexcept {
    return hf >= HF_VERSION_FCMP_PLUS_PLUS ? kFcmpContentHashExtraLeaves : 0;
}

// Merkle leaves of the miner tx.
inline constexpr std::uint64_t kMinerTxLeaves = 1;

// Block weight limit as a multiple of the effective median (blockchain.cpp:
// cumulative weight limit = median x 2).
inline constexpr std::uint64_t kBlockWeightLimitPerMedian = 2;

// ---------------------------------------------------------------------------
// Receipt cap
// ---------------------------------------------------------------------------
// D_max(hf, A); nullopt when 2 x SURGE x max(zone, Z_lt) exceeds u64 (an overflow guard no real median reaches:
// Monero's medians are bounded by block weights, far below u64 / (2 x SURGE)).
inline constexpr std::optional<std::uint64_t> d_max(std::uint8_t hf, std::uint64_t z_lt) noexcept {
    const std::uint64_t z = std::max(zone(hf), z_lt);
    const std::uint64_t mult = kBlockWeightLimitPerMedian * surge_factor(hf);
    if (z > UINT64_MAX / mult) return std::nullopt;
    const std::uint64_t n_tx = (mult * z) / kMinTxWeight;
    return floor_log2(tree_extra_leaves(hf) + kMinerTxLeaves + n_tx);
}

// RECEIPT_CAP(hf, P_r) = RECEIPT_MAX(D_max(hf, Z_lt(P_r))) (K18, consensus).
inline constexpr std::optional<std::uint64_t> receipt_cap(std::uint8_t hf, std::uint64_t z_lt) noexcept {
    const std::optional<std::uint64_t> d = d_max(hf, z_lt);
    if (!d) return std::nullopt;
    return receipt_max(*d);
}

// FRAME_CAP = FH + 1 + 1 + (1 + R_MAX) x RECEIPT_CAP, at the largest receipt cap
// among the frame's bodies (K18, consensus).
inline constexpr std::uint64_t frame_cap(std::uint64_t receipt_cap_bytes, std::uint64_t r_max) noexcept {
    return frame_size(receipt_cap_bytes, r_max);
}

// Admission: a body length against RECEIPT_CAP at the receipt's own P_r;
// false (above the cap, or Z_lt outside the domain) is STRIKE.
inline constexpr bool within_receipt_cap(std::uint8_t hf, std::uint64_t z_lt_pr, std::uint64_t body_bytes) noexcept {
    const std::optional<std::uint64_t> cap = receipt_cap(hf, z_lt_pr);
    return cap.has_value() && body_bytes <= *cap;
}

// ---------------------------------------------------------------------------
// I/O buffers (P-10, P-11) at the node's Monero view
// ---------------------------------------------------------------------------
// Depth levels of the receipt buffer above D_max(hf, P_view).
inline constexpr std::uint64_t kBufferDepthMargin = 1;

struct RelayBuffers {
    std::uint64_t receipt = 0;  // P-10, bytes
    std::uint64_t frame = 0;    // P-11, bytes

    friend bool operator==(const RelayBuffers&, const RelayBuffers&) = default;
};

// Default buffers: RECEIPT_MAX(D_max(hf, P_view) + 1) and its frame size.
inline constexpr std::optional<RelayBuffers> relay_buffers_default(std::uint8_t hf, std::uint64_t z_lt_view,
                                                                   std::uint64_t r_max) noexcept {
    const std::optional<std::uint64_t> d = d_max(hf, z_lt_view);
    if (!d) return std::nullopt;
    const std::uint64_t receipt = receipt_max(*d + kBufferDepthMargin);
    return RelayBuffers{receipt, frame_size(receipt, r_max)};
}

enum class BufferCheck : std::uint8_t { Ok, ReceiptBelowMinimum, FrameBelowMinimum, ViewOutOfDomain };

// Start-up check, re-run at each change of the view's hf or Z_lt: a buffer
// below the default is refused.
inline constexpr BufferCheck check_relay_buffers(std::uint8_t hf, std::uint64_t z_lt_view, std::uint64_t r_max,
                                                 const RelayBuffers& configured) noexcept {
    const std::optional<RelayBuffers> need = relay_buffers_default(hf, z_lt_view, r_max);
    if (!need) return BufferCheck::ViewOutOfDomain;
    if (configured.receipt < need->receipt) return BufferCheck::ReceiptBelowMinimum;
    if (configured.frame < need->frame) return BufferCheck::FrameBelowMinimum;
    return BufferCheck::Ok;
}

// Codec limits from configured buffers.
inline constexpr ReceiptLimits receipt_limits(const RelayBuffers& b) noexcept {
    return ReceiptLimits{b.receipt};
}

inline constexpr CarrierLimits carrier_limits(const RelayBuffers& b, std::uint64_t r_max) noexcept {
    return CarrierLimits{b.receipt, r_max};
}

// ---------------------------------------------------------------------------
// One budget (X-6): the relay verify budget and the admission budget are the
// SAME receipt I/O buffer P-10; a carrier's lane budget is R_MAX x P-10.
//   PER_RECEIPT_BUDGET (admission) == kFbReceiptBudget (relay) == P-10
//   PER_LANE_BUDGET == R_MAX x P-10
// The S2 engine sizes them apart (relay kFbReceiptBudget 1024, admission
// PER_RECEIPT_BUDGET 768); v2.4 derives both from one formula.
// ---------------------------------------------------------------------------
// Admission per-receipt budget = the receipt I/O buffer P-10.
inline constexpr std::optional<std::uint64_t> per_receipt_budget(std::uint8_t hf, std::uint64_t z_lt_view,
                                                                std::uint64_t r_max) noexcept {
    const std::optional<RelayBuffers> b = relay_buffers_default(hf, z_lt_view, r_max);
    if (!b) return std::nullopt;
    return b->receipt;
}

// Relay per-receipt verify budget kFbReceiptBudget = the same one formula.
inline constexpr std::optional<std::uint64_t> fb_receipt_budget(std::uint8_t hf, std::uint64_t z_lt_view,
                                                               std::uint64_t r_max) noexcept {
    return per_receipt_budget(hf, z_lt_view, r_max);
}

// PER_LANE_BUDGET = R_MAX x P-10.
inline constexpr std::optional<std::uint64_t> per_lane_budget(std::uint8_t hf, std::uint64_t z_lt_view,
                                                             std::uint64_t r_max) noexcept {
    const std::optional<std::uint64_t> p = per_receipt_budget(hf, z_lt_view, r_max);
    if (!p) return std::nullopt;
    return r_max * *p;
}

// One budget: the relay verify budget and the admission budget are one formula.
static_assert(per_receipt_budget(16, 0, kRuledLaneParams.r_max).value()
                      == fb_receipt_budget(16, 0, kRuledLaneParams.r_max).value(),
              "relay and admission per-receipt budgets are one formula (P-10)");
static_assert(per_receipt_budget(16, 0, kRuledLaneParams.r_max).value() == 945,
              "P-10 at hf 16 = RECEIPT_MAX(D_max + 1) = 945");
static_assert(per_lane_budget(16, 0, kRuledLaneParams.r_max).value() == kRuledLaneParams.r_max * 945,
              "PER_LANE_BUDGET = R_MAX x P-10");

// Largest non-coinbase transaction count a block of median Z can carry.
inline constexpr std::uint64_t max_tx_count(std::uint64_t z) noexcept {
    return (kBlockWeightLimitPerMedian * z) / kMinTxWeight;
}

// ---------------------------------------------------------------------------
// Size rules of a receipt body judged on its own bytes and its Monero branch:
//   tx_count >= 1 (the hashing-blob count includes the miner tx)
//   tx_count - 1 <= floor(2 Z(P_r) / w_min)
//   D == floor(log2(tx_count + X(hf)))
// ---------------------------------------------------------------------------
inline constexpr std::uint64_t kMinerTxCount = 1;

// The Merkle depth of leaf 0 for a block whose hashing blob counts tx_count transactions.
inline constexpr std::uint64_t receipt_depth_for(std::uint8_t hf, std::uint64_t tx_count) noexcept {
    return floor_log2(tx_count + tree_extra_leaves(hf));
}

enum class SizeRule : std::uint8_t { Ok, TxCount, Depth };

inline constexpr SizeRule receipt_size_rules(std::uint8_t hf, std::uint64_t z_parent, std::uint64_t tx_count,
                                             std::uint64_t depth) noexcept {
    if (tx_count < kMinerTxCount) return SizeRule::TxCount;
    // an overflow guard no real median reaches (Z <= SURGE x Z_lt, both bounded by block weights)
    if (z_parent > UINT64_MAX / kBlockWeightLimitPerMedian) return SizeRule::TxCount;
    if (tx_count - kMinerTxCount > max_tx_count(z_parent)) return SizeRule::TxCount;
    if (depth != receipt_depth_for(hf, tx_count)) return SizeRule::Depth;
    return SizeRule::Ok;
}

// ---------------------------------------------------------------------------
// Block blob caps
//   block blob = header | miner_tx | varint n | n x tx hash | TRAILER(hf)
// ---------------------------------------------------------------------------
// Block fields after the tx hashes from HF_VERSION_FCMP_PLUS_PLUS (FCMP++
// branch cryptonote_basic.h, block serialization): fcmp_pp_n_tree_layers (u8)
// and fcmp_pp_tree_root (32).
inline constexpr std::uint64_t kFcmpTreeLayersBytes = kU8Bytes;

inline constexpr std::uint64_t block_trailer_bytes(std::uint8_t hf) noexcept {
    return hf >= HF_VERSION_FCMP_PLUS_PLUS ? kFcmpTreeLayersBytes + kHashBytes : 0;
}

// HDR_ctx: Monero block_header serialization with each varint at its type
// bound (major u8, minor u8, timestamp u64), prev_id, nonce.
inline constexpr std::uint64_t kMoneroHeaderMaxBytes = varint_len(UINT8_MAX) + varint_len(UINT8_MAX)
                                                       + varint_len(UINT64_MAX) + kHashBytes + kHeaderNonceBytes;

// N_min (N rule): one coinbase output.
inline constexpr std::uint64_t kCoinbaseMinOutputs = 1;

// Coinbase layout of the hf: bytes outside the outputs and bytes per output.
struct CoinbaseLayout {
    std::uint64_t ovh = 0;  // OVH(hf)
    std::uint64_t out = 0;  // OUT(hf, S)
};

// Domain of a zone in the cap formulas.
inline constexpr std::uint64_t kZoneDomainMax = UINT64_MAX / (kBlockWeightLimitPerMedian * kHashBytes);

// Own found block (built from a lane template):
//   blob_cap_own = HDR_max + OVH + N_max x OUT + 32 n + V(n) + TRAILER(hf)
//   N_max = max(1, floor((Z_A - OVH) / OUT)), at most FCMP_PLUS_PLUS_MAX_MINER_OUTPUTS from hf 17
//   n     = floor(2 Z_P / w_min)
//   Z_A: the zone the template's N rule read (A_t of its tip); Z_P: the zone at the block's parent.
// nullopt when OUT is zero or an input is outside the domain of the formula.
inline constexpr std::optional<std::uint64_t> blob_cap_own(std::uint8_t hf, const CoinbaseLayout& l,
                                                           std::uint64_t z_a, std::uint64_t z_p) noexcept {
    if (l.out == 0 || l.ovh > UINT32_MAX || l.out > UINT32_MAX) return std::nullopt;
    if (z_a > kZoneDomainMax || z_p > kZoneDomainMax) return std::nullopt;
    std::uint64_t n_out = std::max(z_a > l.ovh ? (z_a - l.ovh) / l.out : 0, kCoinbaseMinOutputs);
    if (hf >= HF_VERSION_FCMP_PLUS_PLUS) n_out = std::min(n_out, FCMP_PLUS_PLUS_MAX_MINER_OUTPUTS);
    const std::uint64_t n_tx = max_tx_count(z_p);
    return kHashingHeaderMaxBytes + l.ovh + n_out * l.out + kHashBytes * n_tx + varint_len(n_tx)
           + block_trailer_bytes(hf);
}

// Context block (any Monero block), Z = the effective median for a child of its parent:
//   blob_cap_ctx = HDR_ctx + 2 Z + V(0) + TRAILER(hf)
// nullopt when Z is outside the u64 domain of the formula.
inline constexpr std::optional<std::uint64_t> blob_cap_ctx(std::uint8_t hf, std::uint64_t z) noexcept {
    const std::uint64_t fixed = kMoneroHeaderMaxBytes + varint_len(0) + block_trailer_bytes(hf);
    if (z > (UINT64_MAX - fixed) / kBlockWeightLimitPerMedian) return std::nullopt;
    return fixed + kBlockWeightLimitPerMedian * z;
}

// ---------------------------------------------------------------------------
// Journal depth and relay horizons
// ---------------------------------------------------------------------------
// Positions from a carrier to the carrier that folds its bin plus D_fin: F x 120 / T + D_fin.
inline constexpr std::uint64_t fold_crossing_depth(const LaneParams& p) noexcept {
    return positions_for_heights(p, p.open_bins) + seal_depth(p);
}

// J (K27): rewind depth of the journal, in positions.
inline constexpr std::uint64_t journal_depth(const LaneParams& p) noexcept {
    return std::max(ceil_div(p.heal_period_h * kSecondsPerHour, p.carrier_interval_s), fold_crossing_depth(p));
}

struct RelayHorizons {
    std::uint64_t index_horizon = 0;    // heights
    std::uint64_t backfill = 0;         // positions
    std::uint64_t ctx_window = 0;       // heights
    std::uint64_t ctx_max_depth = 0;    // blocks per unsolicited receipt
    std::uint64_t index_retention = 0;  // Monero rows kept (default)
    std::uint64_t pending_cap = 0;      // receipts

    friend bool operator==(const RelayHorizons&, const RelayHorizons&) = default;
};

// P-07 k_alt, Monero blocks: the follower's alt depth
// (ChainIndexOptions::max_reorg_depth, native/chain/xmr_chain_index.hpp).
inline constexpr std::uint64_t kAltDepth = 720;

// delta_win = max(DIFFICULTY_BLOCKS_COUNT, CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW +
// CRYPTONOTE_REWARD_BLOCKS_WINDOW, BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW) - 1.
inline constexpr std::uint64_t kRowsWindowDelta =
        std::max({DIFFICULTY_BLOCKS_COUNT,
                  CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW + ::c2pool::xmr::native::CRYPTONOTE_REWARD_BLOCKS_WINDOW,
                  ::c2pool::xmr::native::BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW})
        - 1;

// Default of the Monero rows kept: k_alt + DIFFICULTY_BLOCKS_COUNT.
inline constexpr std::uint64_t monero_rows_default(std::uint64_t k_alt) noexcept {
    return k_alt + DIFFICULTY_BLOCKS_COUNT;
}

// h_floor at a carrier chain whose tip L has records H(L - J) and H(L - D_fin): the lowest Monero height the window of a
// carrier on a parent at L - J or above, or of a receipt in a bin open at L, reads. The receipts a carrier on an older
// parent carries read up to F + Fresh - 1 lower: a caller that covers those too gives the record of a position under every
// tip they can stand on (PathbNode::monero_rows_floor: the lowest pool block it holds). Heights below 0 clamp to 0.
inline constexpr std::uint64_t rows_floor(const LaneParams& p, std::uint64_t record_back_j,
                                          std::uint64_t record_back_dfin) noexcept {
    const std::uint64_t open_span = p.open_bins + p.fresh_max - 1;
    const std::uint64_t open_floor = record_back_dfin > open_span ? record_back_dfin - open_span : 0;
    const std::uint64_t lowest = std::min(record_back_j, open_floor);
    return lowest > 1 + kRowsWindowDelta ? lowest - 1 - kRowsWindowDelta : 0;
}

// rows_window at the same chain, with Monero tip height M: the rows from h_floor to M.
inline constexpr std::uint64_t rows_window(const LaneParams& p, std::uint64_t monero_tip, std::uint64_t record_back_j,
                                           std::uint64_t record_back_dfin) noexcept {
    const std::uint64_t h_floor = rows_floor(p, record_back_j, record_back_dfin);
    return monero_tip >= h_floor ? monero_tip - h_floor + 1 : 0;
}

// Monero rows kept: max(rows_window, default).
inline constexpr std::uint64_t monero_rows_keep(const LaneParams& p, std::uint64_t k_alt, std::uint64_t monero_tip,
                                                std::uint64_t record_back_j, std::uint64_t record_back_dfin) noexcept {
    return std::max(rows_window(p, monero_tip, record_back_j, record_back_dfin), monero_rows_default(k_alt));
}

inline constexpr RelayHorizons relay_horizons(const LaneParams& p) noexcept {
    const std::uint64_t j = journal_depth(p);
    const std::uint64_t j_heights = heights_for_positions(p, j);
    RelayHorizons h;
    h.index_horizon = p.open_bins + p.fresh_max + 1;
    h.backfill = std::max(fold_crossing_depth(p), j);
    h.ctx_window = j_heights + p.fresh_max + 1;
    h.ctx_max_depth = p.fresh_max + 1;
    h.index_retention = monero_rows_default(kAltDepth);
    h.pending_cap = positions_for_heights(p, p.open_bins) * p.r_max;
    return h;
}

}  // namespace c2pool::xmr::pathb
