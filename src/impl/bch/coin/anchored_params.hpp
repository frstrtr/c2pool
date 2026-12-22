// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// bch::coin::anchored_mainnet_params -- BCH mainnet header-chain params rooted
// at the operator-approved BCHN anchor record: the record block is the only
// root (height 955700, its hash, time, nBits, chain work and median time), and
// no header at or below it is accepted. Used by the embedded daemon on mainnet.

#include "bchn_anchor_record.hpp"
#include "header_chain.hpp"

#include <core/uint256.hpp>

#include <string>

namespace bch {
namespace coin {

inline BCHChainParams anchored_mainnet_params()
{
    using Rec = BchnAnchorRecord;
    BCHChainParams p = BCHChainParams::mainnet();
    BCHChainParams::Checkpoint cp;
    cp.height      = Rec::height;
    cp.hash        = uint256S(std::string(Rec::hash));
    cp.time        = Rec::time;
    cp.bits        = Rec::bits;
    cp.chain_work  = uint256S(std::string(Rec::chainwork));
    cp.median_time = Rec::mediantime;
    p.fast_start_checkpoint = cp;
    return p;
}

} // namespace coin
} // namespace bch
