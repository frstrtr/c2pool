// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// Synthetic BCH blocks for network-free tests. No chain data is read.
//
//   * minable_params(root): test-only header-chain params with an anchored
//     root and minable PoW: BCHN regtest difficulty (fPowNoRetargeting,
//     powLimit 0x207fffff), min-difficulty off. Every header is PoW-checked
//     against that limit as on any chain.
//   * synth_chain(params, ...): a run of headers on a given parent, linked by
//     prev-hash, strictly increasing timestamps. On minable params each header
//     carries the powLimit bits and is mined (about two hashes each). On real
//     params it carries the ASERT bits the chain expects and is NOT mined, so
//     the chain rejects it on PoW (rule tests). `salt` makes two runs from one
//     parent differ (a fork). `first_time` (0 = parent_time + spacing) lets a
//     run start near the wall clock (a synced tip). synth_chain<true> gives
//     each block one coinbase-position tx and the matching merkle root (needs
//     the coin/transaction.cpp TU).

#include "../coin/block.hpp"
#include "../coin/header_chain.hpp"
#include "../coin/mempool.hpp"     // compute_txid
#include "../coin/merkle.hpp"
#include "../coin/transaction.hpp"

#include <core/uint256.hpp>

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace bch::test {

struct SynthBlock {
    coin::BlockType block;
    uint256         hash;
    uint32_t        height;
};

/// Test-only params: root {height, hash, time, median_time} with minable PoW.
inline coin::BCHChainParams minable_params(uint32_t root_height, const uint256& root_hash,
                                           uint32_t root_time, uint32_t root_median_time)
{
    coin::BCHChainParams p = coin::BCHChainParams::regtest();
    p.allow_min_difficulty = false;
    p.asert.allow_min_difficulty = false;
    coin::BCHChainParams::Checkpoint cp;
    cp.height = root_height;
    cp.hash = root_hash;
    cp.time = root_time;
    cp.bits = p.pow_limit.GetCompact();
    cp.median_time = root_median_time;
    p.fast_start_checkpoint = cp;
    return p;
}

inline coin::MutableTransaction synth_coinbase(uint32_t salt, uint32_t height)
{
    coin::MutableTransaction tx;
    coin::TxIn in;
    char buf[65];
    std::snprintf(buf, sizeof(buf), "%056x%08x", salt, height);
    in.prevout.hash.SetHex(buf);
    in.prevout.index = 0xffffffff;
    in.sequence = 0xffffffff;
    tx.vin.push_back(in);
    coin::TxOut out;
    out.value = 312500000;
    tx.vout.push_back(out);
    return tx;
}

template <bool WithCoinbase = false>
std::vector<SynthBlock> synth_chain(const coin::BCHChainParams& params,
                                    uint32_t parent_height, uint256 parent_hash,
                                    uint32_t parent_time, uint32_t n,
                                    uint32_t spacing, uint32_t salt,
                                    uint32_t first_time = 0)
{
    std::vector<SynthBlock> out;
    out.reserve(n);
    for (uint32_t i = 0; i < n; ++i) {
        coin::BlockType b;
        b.m_version = 0x20000000;
        b.m_previous_block = parent_hash;
        b.m_timestamp = (i == 0 && first_time != 0) ? first_time : parent_time + spacing;
        if constexpr (WithCoinbase) {
            b.m_txs.push_back(synth_coinbase(salt, parent_height + 1));
            b.m_merkle_root = coin::compute_merkle_root({coin::compute_txid(b.m_txs[0])});
        } else {
            b.m_merkle_root.SetHex(std::to_string(salt) + "00" + std::to_string(i + 1));
        }
        b.m_bits = params.no_retargeting
            ? params.pow_limit.GetCompact()
            : coin::get_next_work_required(parent_height, parent_time, b.m_timestamp, params);
        b.m_nonce = salt * 1000003u + i;
        if (params.no_retargeting) {
            while (!coin::check_pow(coin::block_hash(static_cast<const coin::BlockHeaderType&>(b)),
                                    b.m_bits, params.pow_limit))
                ++b.m_nonce;
        }
        const uint256 h = coin::block_hash(static_cast<const coin::BlockHeaderType&>(b));
        out.push_back(SynthBlock{b, h, parent_height + 1});
        parent_height += 1;
        parent_hash = h;
        parent_time = b.m_timestamp;
    }
    return out;
}

inline std::vector<coin::BlockHeaderType> headers_of(const std::vector<SynthBlock>& v)
{
    std::vector<coin::BlockHeaderType> hs;
    hs.reserve(v.size());
    for (const auto& s : v)
        hs.push_back(static_cast<const coin::BlockHeaderType&>(s.block));
    return hs;
}

} // namespace bch::test
