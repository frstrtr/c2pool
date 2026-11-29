// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// Synthetic BCH mainnet blocks for network-free tests: a run of headers on top
// of a given parent, each carrying the ASERT bits the header chain expects
// (get_next_work_required from the parent's height and time), linked by
// prev-hash. `salt` makes two runs from the same parent differ (a fork). The
// PoW is NOT valid: a test that adds these headers sets the chain's peer tip
// far above them, so the header chain checks linkage and bits only (its
// existing fast-sync rule). `first_time` (0 = parent_time + spacing) lets the
// run start near the wall clock (a synced tip) while the first block's bits
// are still computed from its real parent. No chain data is read.

#include "../coin/block.hpp"
#include "../coin/header_chain.hpp"

#include <core/uint256.hpp>

#include <cstdint>
#include <string>
#include <vector>

namespace bch::test {

struct SynthBlock {
    coin::BlockType block;
    uint256         hash;
    uint32_t        height;
};

inline std::vector<SynthBlock> synth_chain(const coin::BCHChainParams& params,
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
        b.m_merkle_root.SetHex(std::to_string(salt) + "00" + std::to_string(i + 1));
        b.m_timestamp = (i == 0 && first_time != 0) ? first_time : parent_time + spacing;
        b.m_bits = coin::get_next_work_required(parent_height, parent_time,
                                                b.m_timestamp, params);
        b.m_nonce = salt * 1000003u + i;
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
