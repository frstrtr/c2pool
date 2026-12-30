// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
//
// dashboard_found_block.hpp -- the BCH /recent_blocks row of a block found by
// any node of the pool, built from the share that won it.
//
// /recent_blocks, last_block, luck and effort read MiningInterface's
// found-block ledger, and record_found_block() is what adds to it. The stratum
// arm (BCHWorkSource's found-block sink) records the blocks this node's miners
// find. A block found through another node reaches this node as a share whose
// header also meets the BCH block target: the tracker marks it a block solution
// and fires m_on_block_found. NodeImpl's handler builds the row here and hands
// it to the recorder the entrypoint wires (pool_entrypoint.hpp), which records
// it as a sharechain peer's block.
//
// The share carries every fact of the row: on a p2pool chain the share hash IS
// the block header hash; its coinbase scriptSig starts with the block's BIP34
// height (BCH nodes refuse a block without it); its payout script names the
// miner; m_subsidy is the coinbase value it committed to; its header's nBits
// are the block's.
//
// DEDUP. A block this node's miners find is recorded by the stratum arm (as
// this node's) and again here when its share is verified (as a sharechain
// peer's). Both rows carry the same hash (BCH: share hash == SHA256d(header)
// == the block id the stratum arm records) and the chain label
// bch::found_block_ledger::kChainLabel; record_found_block() dedups on
// (hash, chain) and the authorship only climbs, so the block stays this node's
// whichever of the two comes first.
//
// Display only: nothing here reaches a block submit, a share, a target or a
// payout.

#include <impl/bch/share_check.hpp>        // bch::get_share_script

#include <core/address_utils.hpp>          // core::script_to_address
#include <core/found_block_submit.hpp>     // core::bip34_height_from_script_sig
#include <core/target_utils.hpp>           // chain::bits_to_target / target_to_difficulty
#include <core/uint256.hpp>

#include <cstdint>
#include <exception>
#include <string>
#include <vector>

namespace bch::dashboard {

/// The facts of a found block that record_found_block() takes from a share.
/// The pool hashrate is a node reading taken when the row is recorded.
struct FoundBlockRow
{
    uint64_t    height{0};              ///< BIP34 height of the coinbase; 0 = none
    uint256     block_hash;             ///< == the share hash on BCH
    uint64_t    timestamp{0};           ///< the block header's nTime
    std::string miner;                  ///< the share's payout address; "" = none
    std::string share_hash;
    double      share_difficulty{0.0};  ///< from the share's own bits; 0 = none
    uint64_t    subsidy{0};             ///< coinbase value the share committed to
    double      network_difficulty{0.0};///< from the header's nBits; 0 = none
};

/// The difficulty `bits` state; 0 for no bits.
inline double difficulty_from_bits(uint32_t bits)
{
    return bits != 0 ? chain::target_to_difficulty(chain::bits_to_target(bits)) : 0.0;
}

/// The address the share pays, written the way the dashboard writes every BCH
/// address (CashAddr without the prefix once the BCH display encoder is
/// registered). "" when the share's script cannot be read or shown.
template <class ShareT>
inline std::string share_miner(const ShareT& s, bool testnet)
{
    try {
        const std::vector<unsigned char> script = bch::get_share_script(&s);
        if (script.empty())
            return {};
        return core::script_to_address(script, /*is_litecoin=*/false, testnet);
    } catch (const std::exception&) {
        return {};
    }
}

/// The row of a verified share that met the BCH block target. `share_hash` is
/// the tracker's key for the share, which on BCH is the block's hash.
template <class ShareT>
inline FoundBlockRow row_from_share(const uint256& share_hash, const ShareT& s, bool testnet)
{
    FoundBlockRow row;
    row.block_hash         = share_hash;
    row.share_hash         = share_hash.GetHex();
    row.timestamp          = static_cast<uint64_t>(s.m_min_header.m_timestamp);
    row.height             = core::bip34_height_from_script_sig(s.m_coinbase.m_data);
    row.miner              = share_miner(s, testnet);
    row.share_difficulty   = difficulty_from_bits(s.m_bits);
    row.subsidy            = s.m_subsidy;
    row.network_difficulty = difficulty_from_bits(s.m_min_header.m_bits);
    return row;
}

} // namespace bch::dashboard
