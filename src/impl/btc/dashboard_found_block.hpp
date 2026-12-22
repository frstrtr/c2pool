// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
//
// dashboard_found_block.hpp -- the BTC /recent_blocks row of a won block,
// from the block itself.
//
// The won-block reporter (main_btc.cpp) runs for a verified share of any pool
// member whose block the tracker relays (fire_block_found_checked), a share
// learned some blocks after its block was found included. Its row takes every
// block fact from the reconstructed block it is handed:
//
//   ts                  the header's nTime;
//   network_difficulty  the header's nBits;
//   height              the BIP34 height the coinbase scriptSig pushes first;
//   subsidy             the coinbase value: the sum of the coinbase outputs
//                       (subsidy + fees).
//
// What the block does not say is left 0 (unknown): a coinbase that does not
// parse, or whose outputs are not money amounts, has no subsidy here, and
// record_found_block fills a 0 subsidy from the live template's
// coinbasevalue. A coinbase without a BIP34 push takes its height from
// won_block_height.
//
// Display only: nothing here reaches a submit, a target or a payout.

#include <core/found_block_submit.hpp>   // core::bip34_height_from_script_sig
#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/target_utils.hpp>
#include <core/uint256.hpp>

#include <impl/btc/coin/block.hpp>

#include <cstdint>
#include <exception>
#include <optional>
#include <span>
#include <vector>

namespace btc::dashboard {

/// Bitcoin's MAX_MONEY (amount.h): 21,000,000 BTC in satoshis.
inline constexpr int64_t kMaxMoney = 21'000'000LL * 100'000'000LL;

/// The record_found_block fields that are facts of the block.
struct WonBlockRow
{
    uint256  block_hash;               ///< SHA256d of the 80-byte header
    uint256  prev_hash;                ///< the header's hashPrevBlock
    uint64_t timestamp{0};             ///< the header's nTime
    double   network_difficulty{0.0};  ///< the header's nBits; 0 = none
    uint64_t height{0};                ///< BIP34 height; 0 = none in the coinbase
    uint64_t subsidy{0};               ///< sum of the coinbase outputs; 0 = unknown
};

/// The height a won block is recorded at, and whether it is the block's own
/// (record_found_block's height_from_block: such a height corrects a stored
/// one; any other only fills a 0).
struct WonBlockHeight
{
    uint64_t height{0};
    bool     from_block{false};
};

/// The BIP34 height of the row; else the height `prev_height` gives the
/// block's prev (std::optional<uint64_t>(const uint256&), nullopt = not held)
/// + 1; else `tip_height` + 1. Only the BIP34 height is the block's own.
template <class PrevHeightFn>
inline WonBlockHeight won_block_height(const WonBlockRow& row, PrevHeightFn&& prev_height,
                                       uint64_t tip_height)
{
    if (row.height != 0)
        return {row.height, true};
    if (const std::optional<uint64_t> prev = prev_height(row.prev_hash))
        return {*prev + 1, false};
    return {tip_height + 1, false};
}

/// The row of a serialized block (header, tx count, coinbase first; the
/// witness serialization or the legacy one). nullopt: shorter than a header.
/// A coinbase that does not parse leaves height and subsidy 0; an output
/// value below 0 or above kMaxMoney, or a sum above kMaxMoney, leaves the
/// subsidy 0.
inline std::optional<WonBlockRow> row_from_won_block(const std::vector<unsigned char>& block_bytes)
{
    if (block_bytes.size() < 80)
        return std::nullopt;
    WonBlockRow row;
    row.block_hash = Hash(std::span<const unsigned char>(block_bytes.data(), 80));
    PackStream ps(block_bytes);
    btc::coin::BlockHeaderType header;
    try {
        ps >> header;
    } catch (const std::exception&) {
        return std::nullopt;
    }
    row.prev_hash = header.m_previous_block;
    row.timestamp = header.m_timestamp;
    if (header.m_bits != 0)
        row.network_difficulty =
            chain::target_to_difficulty(chain::bits_to_target(header.m_bits));
    try {
        if (ReadCompactSize(ps) == 0)
            return row;
        btc::coin::MutableTransaction coinbase;
        btc::coin::UnserializeTransaction(coinbase, ps, btc::coin::TX_WITH_WITNESS);
        if (!coinbase.vin.empty())
            row.height = core::bip34_height_from_script_sig(coinbase.vin[0].scriptSig.m_data);
        int64_t value = 0;
        bool money = true;
        for (const auto& out : coinbase.vout) {
            if (out.value < 0 || out.value > kMaxMoney || value > kMaxMoney - out.value) {
                money = false;
                break;
            }
            value += out.value;
        }
        row.subsidy = money ? static_cast<uint64_t>(value) : 0;
    } catch (const std::exception&) {
        row.height = 0;
        row.subsidy = 0;
    }
    return row;
}

} // namespace btc::dashboard
