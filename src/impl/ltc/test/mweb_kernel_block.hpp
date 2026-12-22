// SPDX-License-Identifier: AGPL-3.0-or-later
// A serialized mw::Block that holds kernels only (one or two), for the MWEB
// KATs that need a block no fixture has: several peg-ins, several peg-outs
// in one kernel, a kernel with the peg-out feature and no peg-out. The
// header commits to the kernels (kernel MMR root and size); its other roots
// and its offsets are zero, which libmw's Block::Validate accepts for a
// body without inputs and outputs.
// Written from libmw's Kernel.h (Serialize, GetSignatureMessage), Header.h,
// PegOutCoin.h, Leaf.h and MMRUtil.cpp (CalcParentHash).
#pragma once

#include <btclibs/crypto/blake3/blake3.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

namespace ltc_mweb_kernel_block {

using Bytes = std::vector<unsigned char>;
using Hash32 = std::array<uint8_t, 32>;

struct PegOut {
    int64_t amount = 0;
    Bytes script;
};

struct Kernel {
    uint8_t features = 0;
    int64_t fee = 0;     // feature 0x01
    int64_t pegin = 0;   // feature 0x02
    std::vector<PegOut> pegouts;   // feature 0x04
    Bytes excess = Bytes(33, 0x08);
    Bytes sig = Bytes(64, 0x00);
};

inline void put(Bytes& b, const Bytes& v) { b.insert(b.end(), v.begin(), v.end()); }
inline void put(Bytes& b, const Hash32& v) { b.insert(b.end(), v.begin(), v.end()); }

inline void put_varint(Bytes& b, uint64_t n)   // VARINT of serialize.h
{
    Bytes t;
    for (;;) {
        t.push_back(static_cast<unsigned char>((n & 0x7f) | (t.empty() ? 0x00 : 0x80)));
        if (n <= 0x7f) break;
        n = (n >> 7) - 1;
    }
    b.insert(b.end(), t.rbegin(), t.rend());
}

inline void put_size(Bytes& b, size_t n)   // a compact size
{
    if (n >= 253) throw std::runtime_error("size not used by these tests");
    b.push_back(static_cast<unsigned char>(n));
}

inline void put_le64(Bytes& b, uint64_t n)
{
    for (int i = 0; i < 8; ++i) b.push_back(static_cast<unsigned char>(n >> (8 * i)));
}

inline Hash32 hash_of(const Bytes& b)
{
    Hash32 h{};
    blake3_hasher x;
    blake3_hasher_init(&x);
    blake3_hasher_update(&x, b.data(), b.size());
    blake3_hasher_finalize(&x, h.data(), h.size());
    return h;
}

inline void put_amounts(Bytes& b, const Kernel& k, bool wire)
{
    if (k.features & 0x01) put_varint(b, static_cast<uint64_t>(k.fee));
    if (k.features & 0x02) put_varint(b, static_cast<uint64_t>(k.pegin));
    // libmw reads the list when the feature is set and writes it only when
    // it is not empty: the ids of such a kernel leave the empty list out.
    if ((k.features & 0x04) && (wire || !k.pegouts.empty())) {
        put_size(b, k.pegouts.size());
        for (const PegOut& p : k.pegouts) {
            put_varint(b, static_cast<uint64_t>(p.amount));
            put_size(b, p.script.size());
            put(b, p.script);
        }
    }
}

// The kernel as a block carries it (`wire`), or as libmw hashes it.
inline Bytes kernel_bytes(const Kernel& k, bool wire)
{
    Bytes b{k.features};
    put_amounts(b, k, wire);
    put(b, k.excess);
    put(b, k.sig);
    return b;
}

inline Hash32 kernel_id(const Kernel& k) { return hash_of(kernel_bytes(k, false)); }

// What the kernel's signature signs.
inline Hash32 sig_message(const Kernel& k)
{
    Bytes b{k.features};
    put(b, k.excess);
    put_amounts(b, k, false);
    return hash_of(b);
}

inline Hash32 kernel_root(const std::vector<Kernel>& ks)
{
    const auto leaf = [](uint64_t position, const Bytes& data) {
        Bytes b;
        put_le64(b, position);
        put_size(b, data.size());
        put(b, data);
        return hash_of(b);
    };
    if (ks.empty() || ks.size() > 2) throw std::runtime_error("one or two kernels");
    const Hash32 first = leaf(0, kernel_bytes(ks[0], false));
    if (ks.size() == 1) return first;
    Bytes b;
    put_le64(b, 2);   // the parent of positions 0 and 1
    put(b, first);
    put(b, leaf(1, kernel_bytes(ks[1], false)));
    return hash_of(b);
}

inline Bytes header_bytes(uint32_t height, const std::vector<Kernel>& ks)
{
    Bytes b;
    put_varint(b, height);
    put(b, Hash32{});          // output root
    put(b, kernel_root(ks));
    put(b, Hash32{});          // leafset root
    put(b, Hash32{});          // kernel offset
    put(b, Hash32{});          // stealth offset
    put_varint(b, 0);          // output MMR size
    put_varint(b, ks.size());  // kernel MMR size
    return b;
}

// Kernels in libmw's order: the highest supply change first.
inline Bytes block_bytes(uint32_t height, const std::vector<Kernel>& ks)
{
    Bytes b = header_bytes(height, ks);
    put_size(b, 0);   // inputs
    put_size(b, 0);   // outputs
    put_size(b, ks.size());
    for (const Kernel& k : ks) put(b, kernel_bytes(k, true));
    return b;
}

} // namespace ltc_mweb_kernel_block
