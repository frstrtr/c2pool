// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// Regtest headers for the m3 KATs: version-1 headers (nBits 0x207fffff)
// mined onto a HeaderChain's tip, each with the nTime it is given.

#include <impl/bip110/coin/header_chain.hpp>

#include <cstdint>

/// Mines `n` headers onto `chain`'s tip, the i-th (from 1) with nTime
/// t0 + step * i; true when every one was taken.
inline bool kat_extend_chain(bip110::coin::HeaderChain& chain, uint32_t n, uint32_t t0, uint32_t step)
{
    for (uint32_t i = 1; i <= n; ++i) {
        const auto tip = chain.tip();
        if (!tip)
            return false;
        bip110::coin::BlockHeaderType h;
        h.m_version = 0x20000000;
        h.m_previous_block = tip->block_hash;
        h.m_merkle_root.SetHex("0000000000000000000000000000000000000000000000000000000000000abc");
        h.m_timestamp = t0 + step * (tip->height + 1);
        h.m_bits = 0x207fffff;
        bool taken = false;
        for (uint32_t nonce = 0; nonce < 4096 && !taken; ++nonce) {
            h.m_nonce = nonce;
            taken = chain.add_header(h);
        }
        if (!taken)
            return false;
    }
    return true;
}
