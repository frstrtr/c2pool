// SPDX-License-Identifier: AGPL-3.0-or-later
// Field offsets of a serialized mw::Block, for the MWEB KATs that change
// chosen bytes (mweb_native_kat_test.cpp, mweb_advisor_kat_test.cpp).
// Read from libmw's IMPL_SERIALIZABLE methods of Header, TxBody, Input,
// Output, OutputMessage and Kernel.
#pragma once

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

namespace ltc_mweb_layout {

using Bytes = std::vector<unsigned char>;

struct Reader {
    const Bytes& b;
    size_t p = 0;

    void need(size_t n) const
    {
        if (p + n > b.size()) throw std::runtime_error("fixture too short");
    }
    uint8_t u8()
    {
        need(1);
        return b[p++];
    }
    void skip(size_t n)
    {
        need(n);
        p += n;
    }
    uint64_t compact()
    {
        const uint8_t x = u8();
        if (x < 253) return x;
        const size_t n = x == 253 ? 2 : x == 254 ? 4 : 8;
        need(n);
        uint64_t v = 0;
        for (size_t i = 0; i < n; ++i) v |= uint64_t{b[p + i]} << (8 * i);
        p += n;
        return v;
    }
    uint64_t varint()  // VARINT of serialize.h
    {
        uint64_t n = 0;
        for (;;) {
            const uint8_t c = u8();
            n = (n << 7) | (c & 0x7f);
            if (!(c & 0x80)) return n;
            ++n;
        }
    }
    void vec() { skip(compact()); }
};

struct Layout {
    struct Input { size_t start, sig; };
    struct Output { size_t start, message, proof, sig; };
    struct Kernel { size_t start, sig, end; };
    std::vector<Input> inputs;
    std::vector<Output> outputs;
    std::vector<Kernel> kernels;
    size_t kernel_count_at = 0;
    size_t end = 0;
};

inline Layout layout(const Bytes& b)
{
    Reader r{b};
    Layout l;
    r.varint();                    // height
    r.skip(5 * 32);                // 3 roots, kernel offset, stealth offset
    r.varint();                    // output MMR size
    r.varint();                    // kernel MMR size
    for (uint64_t n = r.compact(); n; --n) {
        Layout::Input in{r.p, 0};
        const uint8_t f = r.u8();
        r.skip(32 + 33 + 33);      // output id, commitment, output pubkey
        if (f & 0x01) r.skip(33);  // input pubkey
        if (f & 0x02) r.vec();     // extra data
        in.sig = r.p;
        r.skip(64);
        l.inputs.push_back(in);
    }
    for (uint64_t n = r.compact(); n; --n) {
        Layout::Output out{r.p, 0, 0, 0};
        r.skip(3 * 33);            // commitment, sender and receiver pubkeys
        out.message = r.p;
        const uint8_t f = r.u8();
        if (f & 0x01) r.skip(33 + 1 + 8 + 16);
        if (f & 0x02) r.vec();
        out.proof = r.p;
        r.skip(675);
        out.sig = r.p;
        r.skip(64);
        l.outputs.push_back(out);
    }
    l.kernel_count_at = r.p;
    for (uint64_t n = r.compact(); n; --n) {
        Layout::Kernel k{r.p, 0, 0};
        const uint8_t f = r.u8();
        if (f & 0x01) r.varint();  // fee
        if (f & 0x02) r.varint();  // peg-in amount
        if (f & 0x04) {
            for (uint64_t m = r.compact(); m; --m) {  // peg-outs
                r.varint();
                r.vec();
            }
        }
        if (f & 0x08) r.varint();  // lock height
        if (f & 0x10) r.skip(33);  // stealth excess
        if (f & 0x20) r.vec();     // extra data
        r.skip(33);                // excess
        k.sig = r.p;
        r.skip(64);
        k.end = r.p;
        l.kernels.push_back(k);
    }
    l.end = r.p;
    return l;
}

} // namespace ltc_mweb_layout
