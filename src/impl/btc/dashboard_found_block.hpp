// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
//
// dashboard_found_block.hpp -- the BTC /recent_blocks row of a won block,
// from the block itself.
//
// The won-block reporter (main_btc.cpp) runs for every verified share of any
// pool member that meets the block target, a share learned long after its
// block was found included. Its row takes every block fact from the
// reconstructed block it is handed:
//
//   ts                  the header's nTime;
//   network_difficulty  the header's nBits;
//   height              the BIP34 height the coinbase scriptSig pushes first;
//   subsidy             the coinbase value: the sum of the coinbase outputs
//                       (subsidy + fees).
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

/// The row of a serialized block (header, tx count, coinbase first; the
/// witness serialization or the legacy one). nullopt: shorter than a header.
/// A coinbase that does not parse leaves height and subsidy 0.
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
        uint64_t value = 0;
        for (const auto& out : coinbase.vout)
            if (out.value > 0)
                value += static_cast<uint64_t>(out.value);
        row.subsidy = value;
    } catch (const std::exception&) {
        row.height = 0;
        row.subsidy = 0;
    }
    return row;
}

} // namespace btc::dashboard
