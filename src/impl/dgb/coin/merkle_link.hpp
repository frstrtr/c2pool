// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// The merkle helpers a DGB job with transactions needs, exactly as the python
// DGB network computes them (p2pool bitcoin/data.py):
//   - coinbase_merkle_branch(h): calculate_merkle_link([None] + h, 0)['branch'],
//     the stratum branch from the coinbase leaf up (Bitcoin's duplicate-last
//     tree; the coinbase position is index 0);
//   - check_coinbase_merkle_branch(c, b): check_merkle_link(c, {index 0, b}),
//     the header merkle root over coinbase txid `c`;
//   - witness_merkle_root(w): merkle_hash([0] + w), the V35 segwit_data
//     wtxid_merkle_root (the coinbase wtxid is 0).
// Hashes are uint256 in internal byte order (python's int of hash256).
// ---------------------------------------------------------------------------

#include <cstddef>
#include <vector>

#include <core/hash.hpp>
#include <core/uint256.hpp>

#include "merkle_root.hpp"   // build_block_merkle_root (merkle_hash)

namespace dgb {
namespace coin {

inline std::vector<uint256> coinbase_merkle_branch(const std::vector<uint256>& tx_hashes)
{
    // At each level the coinbase path node is first; its sibling is the
    // first other node, and the next level's other nodes pair up the rest
    // (the last one doubled when the full level is odd).
    std::vector<uint256> branch;
    std::vector<uint256> rest = tx_hashes;
    while (!rest.empty()) {
        branch.push_back(rest.front());
        rest.erase(rest.begin());
        if (rest.empty())
            break;
        if (rest.size() % 2 == 1)
            rest.push_back(rest.back());
        std::vector<uint256> next;
        next.reserve(rest.size() / 2);
        for (std::size_t i = 0; i + 1 < rest.size(); i += 2)
            next.push_back(Hash(rest[i], rest[i + 1]));
        rest = std::move(next);
    }
    return branch;
}

inline uint256 check_coinbase_merkle_branch(const uint256& coinbase_txid, const std::vector<uint256>& branch)
{
    uint256 h = coinbase_txid;
    for (const auto& b : branch)
        h = Hash(h, b);
    return h;
}

inline uint256 witness_merkle_root(const std::vector<uint256>& wtxids)
{
    std::vector<uint256> leaves;
    leaves.reserve(1 + wtxids.size());
    leaves.push_back(uint256());
    leaves.insert(leaves.end(), wtxids.begin(), wtxids.end());
    return build_block_merkle_root(std::move(leaves));
}

} // namespace coin
} // namespace dgb
