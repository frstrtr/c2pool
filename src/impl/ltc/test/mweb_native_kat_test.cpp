// SPDX-License-Identifier: AGPL-3.0-or-later
// ltc::mweb::native, the vendored libmw (Litecoin v0.21.5.8), on mainnet
// MWEB blocks:
//   - each trimmed block (ltc_mweb_native_fixtures.hpp) is bound to its
//     block hash: sha256d(header) is the hash, the HogEx's merkle branch
//     gives the header's merkle root, and HogEx vout[0] is OP_8 PUSH32
//     <mw::Header hash> (litecoin mweb/mweb_miner.cpp:167 @ec1b6489);
//   - check_block is ok on every MWEB block of the fixtures and refuses a
//     changed signature, range proof or output message byte, a kernel count
//     that differs from the header, and bytes missing or left over;
//   - check_block_sums is ok against the previous block's kernel offset
//     and refuses another offset;
//   - check_tx and block_ids on known values;
//   - check_block_sums and block_ids refuse a block check_block refuses;
//   - every prefix of each block and each block with one byte changed
//     give a verdict from every block entry; libmw's asserts are on in
//     the object, so an input that reaches one ends this binary.
// This binary also links c2pool's btclibs, which defines functions with the
// same names and signatures as Litecoin code inside the libmw object
// (HexStr, EncodeBase64). Both sides run their own code.

#include <impl/ltc/mweb_native/mweb_native.hpp>

#include "ltc_mweb_native_fixtures.hpp"
#include "ltc_mweb_tx_fixtures.hpp"

#include <btclibs/hash.h>
#include <btclibs/uint256.h>
#include <btclibs/util/strencodings.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

namespace mwn = ltc::mweb::native;
namespace fx = ltc_mweb_native_fixture;
namespace tx = ltc_mweb_tx_fixture;
using Bytes = std::vector<unsigned char>;
using Hash32 = std::array<uint8_t, 32>;

Bytes from_hex(const char* hex)
{
    return ParseHex(hex);
}

Hash32 sha256d(const Bytes& b)
{
    const legacy::uint256 h = legacy::Hash(b);
    Hash32 out;
    std::memcpy(out.data(), h.begin(), out.size());
    return out;
}

std::string hex(const Hash32& h)
{
    return HexStr(h);
}

std::string rpc_hex(Hash32 h)
{
    std::reverse(h.begin(), h.end());
    return HexStr(h);
}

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

// Field offsets of a serialized mw::Block (libmw's IMPL_SERIALIZABLE
// methods of Header, TxBody, Input, Output, OutputMessage and Kernel).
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

Layout layout(const Bytes& b)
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

// vout[0].scriptPubKey of a tx, serialized with or without the marker.
Bytes vout0_script(const Bytes& t)
{
    Reader r{t};
    r.skip(4);
    uint64_t n_in = r.compact();
    if (n_in == 0) {
        r.u8();  // flags
        n_in = r.compact();
    }
    for (; n_in; --n_in) {
        r.skip(36);
        r.vec();
        r.skip(4);
    }
    if (r.compact() == 0) throw std::runtime_error("no outputs");
    r.skip(8);
    const uint64_t len = r.compact();
    r.need(len);
    return Bytes(t.begin() + r.p, t.begin() + r.p + len);
}

// E-3: the HogEx commits to the MWEB block by its header hash.
bool hogex_binds(const Bytes& hogex, const Hash32& mweb_header_hash)
{
    Bytes want{0x58, 0x20};  // OP_8 PUSH32
    want.insert(want.end(), mweb_header_hash.begin(), mweb_header_hash.end());
    return vout0_script(hogex) == want;
}

Hash32 merkle_root(Hash32 node, uint32_t index, const Bytes& branch)
{
    for (size_t i = 0; i + 32 <= branch.size(); i += 32, index >>= 1) {
        Bytes cat;
        if (index & 1) {
            cat.assign(branch.begin() + i, branch.begin() + i + 32);
            cat.insert(cat.end(), node.begin(), node.end());
        } else {
            cat.assign(node.begin(), node.end());
            cat.insert(cat.end(), branch.begin() + i, branch.begin() + i + 32);
        }
        node = sha256d(cat);
    }
    return node;
}

mwn::Result check(const Bytes& b, mwn::BlockInfo* info = nullptr)
{
    return mwn::check_block(b.data(), b.size(), info);
}

const fx::TrimmedBlock& trimmed(uint32_t height)
{
    for (const auto& blk : fx::kBlocks) {
        if (blk.height == height) return blk;
    }
    throw std::runtime_error("no fixture");
}

mwn::BlockInfo info_of(const Bytes& mweb)
{
    mwn::BlockInfo info;
    const auto r = check(mweb, &info);
    EXPECT_EQ(r.verdict, mwn::Verdict::Ok) << r.message;
    return info;
}

void expect_rule(const mwn::Result& r, const char* rule, const std::string& what)
{
    EXPECT_EQ(r.verdict, mwn::Verdict::Bad) << what;
    EXPECT_EQ(r.code, mwn::kRuleError) << what;
    EXPECT_NE(r.message.find(rule), std::string::npos) << what << ": " << r.message;
}

void expect_parse_error(const mwn::Result& r, const std::string& what)
{
    EXPECT_EQ(r.verdict, mwn::Verdict::Bad) << what;
    EXPECT_EQ(r.code, mwn::kParseError) << what << ": " << r.message;
}

Bytes flipped(Bytes b, size_t at)
{
    b.at(at) ^= 0x01;
    return b;
}

} // namespace

TEST(LtcMwebNative, TrimmedBlocksAreBoundToTheirHash)
{
    for (const auto& blk : fx::kBlocks) {
        SCOPED_TRACE(blk.height);
        const Bytes header = from_hex(blk.header_hex);
        ASSERT_EQ(header.size(), 80u);
        EXPECT_EQ(rpc_hex(sha256d(header)), blk.hash);

        const Bytes hogex = from_hex(blk.hogex_hex);
        const Hash32 root = merkle_root(sha256d(hogex), blk.hogex_index, from_hex(blk.branch_hex));
        EXPECT_TRUE(std::equal(root.begin(), root.end(), header.begin() + 36));

        mwn::BlockInfo info;
        const Bytes mweb = from_hex(blk.mweb_hex);
        const auto r = check(mweb, &info);
        EXPECT_EQ(r.verdict, mwn::Verdict::Ok) << r.message;
        EXPECT_EQ(r.code, 0);
        EXPECT_EQ(info.height, static_cast<int32_t>(blk.height));
        EXPECT_TRUE(hogex_binds(hogex, info.header_hash));
    }
}

// N-5: MWEB bytes taken from another block do not bind to a block's HogEx.
TEST(LtcMwebNative, MwebBytesOfAnotherBlockDoNotBind)
{
    for (const auto& a : fx::kBlocks) {
        const Bytes hogex = from_hex(a.hogex_hex);
        for (const auto& b : fx::kBlocks) {
            if (a.height == b.height) continue;
            const mwn::BlockInfo other = info_of(from_hex(b.mweb_hex));
            EXPECT_FALSE(hogex_binds(hogex, other.header_hash)) << a.height << " " << b.height;
        }
    }
}

TEST(LtcMwebNative, InTreeMwebBlocksAreOk)
{
    const mwn::BlockInfo b3200603 = info_of(from_hex(tx::kBlock3200603MwebRawHex));
    EXPECT_EQ(b3200603.height, 3200603);
    EXPECT_TRUE(hogex_binds(from_hex(tx::kBlock3200603HogexHex), b3200603.header_hash));

    const mwn::BlockInfo b3200604 = info_of(from_hex(tx::kBlock3200604MwebRawHex));
    EXPECT_EQ(b3200604.height, 3200604);
    EXPECT_EQ(hex(b3200604.header_hash), tx::kBlock3200604MwebHash);
    EXPECT_TRUE(hogex_binds(from_hex(tx::kBlock3200604HogexHex), b3200604.header_hash));

    EXPECT_EQ(info_of(from_hex(tx::kBlock3200424MwebRawHex)).height, 3200424);
    EXPECT_EQ(info_of(from_hex(tx::kGbt3200605MwebHex)).height, 3200605);
}

TEST(LtcMwebNative, KernelSumsAgainstThePreviousBlock)
{
    struct Pair { Bytes block, prev, other; };
    const Bytes b3200571 = from_hex(trimmed(3200571).mweb_hex);
    const Bytes b3200572 = from_hex(trimmed(3200572).mweb_hex);
    const Bytes b3200600 = from_hex(trimmed(3200600).mweb_hex);
    const Bytes b3200602 = from_hex(trimmed(3200602).mweb_hex);
    const Bytes b3200603 = from_hex(tx::kBlock3200603MwebRawHex);
    const Bytes b3200604 = from_hex(tx::kBlock3200604MwebRawHex);
    const std::vector<Pair> pairs{
        {b3200572, b3200571, b3200602},
        {b3200603, b3200602, b3200600},
        {b3200604, b3200603, b3200602},
    };
    for (const auto& p : pairs) {
        const mwn::BlockInfo self = info_of(p.block);
        SCOPED_TRACE(self.height);
        const auto ok = mwn::check_block_sums(p.block.data(), p.block.size(),
                                              info_of(p.prev).kernel_offset);
        EXPECT_EQ(ok.verdict, mwn::Verdict::Ok) << ok.message;
        expect_rule(mwn::check_block_sums(p.block.data(), p.block.size(),
                                          info_of(p.other).kernel_offset),
                    "BLOCK_SUMS", "another block's offset");
        expect_rule(mwn::check_block_sums(p.block.data(), p.block.size(), Hash32{}),
                    "BLOCK_SUMS", "zero offset");
    }

    // A signature is not part of the sums; the block checks run first.
    const Bytes bad = flipped(b3200572, layout(b3200572).outputs.at(0).sig + 10);
    expect_rule(mwn::check_block_sums(bad.data(), bad.size(), info_of(b3200571).kernel_offset),
                "INVALID_SIG", "sums of a block with a changed signature");
}

// One output and one kernel (3172640, 3200572), one input and one kernel
// (3073882): a changed byte cannot reorder the body, so the signature
// check is the one that refuses it. An output signature covers the
// output message and the range proof hashes.
TEST(LtcMwebNative, ChangedSignedBytesAreRefused)
{
    for (const uint32_t height : {3073882u, 3172640u, 3200572u}) {
        SCOPED_TRACE(height);
        const Bytes b = from_hex(trimmed(height).mweb_hex);
        const Layout l = layout(b);
        ASSERT_EQ(l.end, b.size());
        ASSERT_EQ(l.kernels.size(), 1u);
        for (const auto& in : l.inputs) {
            expect_rule(check(flipped(b, in.sig + 10)), "INVALID_SIG", "input signature");
        }
        for (const auto& out : l.outputs) {
            expect_rule(check(flipped(b, out.sig + 10)), "INVALID_SIG", "output signature");
            expect_rule(check(flipped(b, out.proof + 100)), "INVALID_SIG", "range proof");
            expect_rule(check(flipped(b, out.message + 1)), "INVALID_SIG", "output message");
        }
        expect_rule(check(flipped(b, l.kernels[0].sig + 10)), "INVALID_SIG", "kernel signature");
    }
    // 3200603: 6 inputs; an input's place in the body is its spent id.
    const Bytes b = from_hex(tx::kBlock3200603MwebRawHex);
    const Layout l = layout(b);
    ASSERT_EQ(l.end, b.size());
    ASSERT_EQ(l.inputs.size(), 6u);
    for (const auto& in : l.inputs) {
        expect_rule(check(flipped(b, in.sig + 63)), "INVALID_SIG", "input signature");
    }
}

TEST(LtcMwebNative, KernelCountMustMatchTheHeader)
{
    Bytes b = from_hex(tx::kBlock3200603MwebRawHex);
    const Layout l = layout(b);
    ASSERT_EQ(l.kernels.size(), 2u);
    ASSERT_EQ(b[l.kernel_count_at], 2);
    b[l.kernel_count_at] = 1;
    b.erase(b.begin() + l.kernels[1].start, b.begin() + l.kernels[1].end);
    expect_rule(check(b), "MMR_MISMATCH", "one kernel dropped");
}

TEST(LtcMwebNative, BytesMissingOrLeftOverAreParseErrors)
{
    const Bytes b = from_hex(trimmed(3172640).mweb_hex);
    Bytes longer = b;
    longer.push_back(0);
    expect_parse_error(check(longer), "one byte left over");
    expect_parse_error(check(Bytes(b.begin(), b.end() - 1)), "one byte missing");
    expect_parse_error(check(Bytes{}), "empty");
    expect_parse_error(mwn::check_block_sums(longer.data(), longer.size(), Hash32{}),
                       "sums, one byte left over");
}

// kPeginTxHex: flags 0x09, so the mw::Transaction (1998 B) follows the
// witness after a presence byte 01, and the 4-byte lock time ends the tx.
TEST(LtcMwebNative, CheckTx)
{
    const Bytes t = from_hex(tx::kPeginTxHex);
    constexpr size_t kMwTxSize = 1998;
    ASSERT_GT(t.size(), kMwTxSize + 5);
    const size_t at = t.size() - 4 - kMwTxSize;
    ASSERT_EQ(t[at - 1], 0x01);
    const Bytes mw(t.begin() + at, t.end() - 4);
    const auto ok = mwn::check_tx(mw.data(), mw.size());
    EXPECT_EQ(ok.verdict, mwn::Verdict::Ok) << ok.message;

    // The last 64 bytes are the signature of the tx's one kernel.
    const Bytes bad = flipped(mw, mw.size() - 10);
    expect_rule(mwn::check_tx(bad.data(), bad.size()), "INVALID_SIG", "kernel signature");
    Bytes longer = mw;
    longer.push_back(0);
    expect_parse_error(mwn::check_tx(longer.data(), longer.size()), "one byte left over");
}

TEST(LtcMwebNative, BlockIds)
{
    const Bytes b = from_hex(tx::kBlock3200603MwebRawHex);
    const Layout l = layout(b);
    mwn::BlockIds ids;
    const auto r = mwn::block_ids(b.data(), b.size(), &ids);
    ASSERT_EQ(r.verdict, mwn::Verdict::Ok) << r.message;
    EXPECT_EQ(ids.kernel_ids.size(), 2u);
    EXPECT_EQ(ids.output_ids.size(), 2u);
    ASSERT_EQ(ids.spent_ids.size(), l.inputs.size());
    for (size_t i = 0; i < l.inputs.size(); ++i) {
        // An input carries the id of the output it spends after its
        // features byte.
        EXPECT_TRUE(std::equal(ids.spent_ids[i].begin(), ids.spent_ids[i].end(),
                               b.begin() + l.inputs[i].start + 1));
    }
    for (const auto& out : ids.output_ids) {
        EXPECT_EQ(std::count(ids.spent_ids.begin(), ids.spent_ids.end(), out), 0);
    }

    // 3200572's one kernel is the one its peg-in tx names.
    const Bytes b3200572 = from_hex(trimmed(3200572).mweb_hex);
    ASSERT_EQ(mwn::block_ids(b3200572.data(), b3200572.size(), &ids).verdict, mwn::Verdict::Ok);
    ASSERT_EQ(ids.kernel_ids.size(), 1u);
    EXPECT_EQ(hex(ids.kernel_ids[0]), fx::kKernelId3200572);
    EXPECT_NE(std::string(tx::kBlock3200572Hex).find(std::string("225920") + fx::kKernelId3200572),
              std::string::npos);
    EXPECT_TRUE(ids.spent_ids.empty());
    EXPECT_EQ(ids.output_ids.size(), 1u);

    const Bytes empty = from_hex(trimmed(3200600).mweb_hex);
    ASSERT_EQ(mwn::block_ids(empty.data(), empty.size(), &ids).verdict, mwn::Verdict::Ok);
    EXPECT_TRUE(ids.kernel_ids.empty());
    EXPECT_TRUE(ids.output_ids.empty());
    EXPECT_TRUE(ids.spent_ids.empty());

    // No ids for a block the block checks refuse; `out` keeps its values.
    const Bytes bad = flipped(b3200572, layout(b3200572).kernels.at(0).sig + 10);
    ids.kernel_ids.assign(1, Hash32{});
    expect_rule(mwn::block_ids(bad.data(), bad.size(), &ids), "INVALID_SIG", "ids of a refused block");
    EXPECT_EQ(ids.kernel_ids.size(), 1u);
}

// Prefixes are parse errors for every entry. A changed byte (low or high
// bit) is Ok or Bad, never Fault, through all three block entries; a
// changed commitment prefix byte is kCryptoError. The counts are the
// verdicts of libmw at ec1b6489 on these bytes.
TEST(LtcMwebNative, MalformedBytesNeverAbort)
{
    std::vector<Bytes> blocks;
    for (const auto& blk : fx::kBlocks) blocks.push_back(from_hex(blk.mweb_hex));
    for (const char* h : {tx::kBlock3200603MwebRawHex, tx::kBlock3200604MwebRawHex,
                          tx::kBlock3200424MwebRawHex, tx::kGbt3200605MwebHex}) {
        blocks.push_back(from_hex(h));
    }
    const Hash32 zero{};
    mwn::BlockIds ids;
    size_t bytes = 0, ok = 0, bad = 0, crypto = 0, faults = 0;
    size_t ok_by[3] = {0, 0, 0};  // check_block, check_block_sums, block_ids
    size_t differ = 0;            // check_block and block_ids disagree
    std::string first_faults;
    for (const Bytes& b : blocks) {
        bytes += b.size();
        for (size_t n = 0; n < b.size(); ++n) {
            const std::string what = "first " + std::to_string(n) + " of " + std::to_string(b.size());
            expect_parse_error(mwn::check_block(b.data(), n, nullptr), what);
            expect_parse_error(mwn::check_block_sums(b.data(), n, zero), what);
            expect_parse_error(mwn::block_ids(b.data(), n, &ids), what);
        }
        Bytes m = b;
        for (size_t at = 0; at < m.size(); ++at) {
            for (const uint8_t bit : {uint8_t{0x01}, uint8_t{0x80}}) {
                m[at] ^= bit;
                mwn::BlockInfo info;
                const mwn::Result rs[] = {mwn::check_block(m.data(), m.size(), &info),
                                          mwn::check_block_sums(m.data(), m.size(), zero),
                                          mwn::block_ids(m.data(), m.size(), &ids)};
                m[at] ^= bit;
                if (rs[0].verdict != rs[2].verdict || rs[0].code != rs[2].code) ++differ;
                for (size_t e = 0; e < 3; ++e) {
                    const mwn::Result& r = rs[e];
                    if (r.verdict == mwn::Verdict::Fault) {
                        if (faults++ < 5) {
                            first_faults += "\nbyte " + std::to_string(at) + " of " +
                                            std::to_string(b.size()) + " ^ " + std::to_string(bit) +
                                            ": " + r.message;
                        }
                        continue;
                    }
                    if (r.verdict == mwn::Verdict::Ok) {
                        ++ok;
                        ++ok_by[e];
                    } else {
                        ++bad;
                    }
                    if (r.code == mwn::kCryptoError) ++crypto;
                }
            }
        }
    }
    EXPECT_EQ(faults, 0u) << first_faults;
    // check_block and block_ids run the same checks, so each changed byte
    // gets the same verdict and code from both.
    EXPECT_EQ(differ, 0u);
    EXPECT_EQ(bytes, 7742u);
    EXPECT_EQ(ok, 5700u);
    EXPECT_EQ(bad, 40752u);
    EXPECT_EQ(crypto, 2831u);
    std::printf("MalformedBytesNeverAbort: %zu blocks, %zu bytes, changed bytes: "
                "ok %zu (check_block %zu, sums %zu, ids %zu) bad %zu (kCryptoError %zu) fault %zu\n",
                blocks.size(), bytes, ok, ok_by[0], ok_by[1], ok_by[2], bad, crypto, faults);
}

// HexStr(Span<const uint8_t>) and EncodeBase64(Span<const unsigned char>)
// exist in this binary twice: in c2pool's btclibs and, local, inside the
// libmw object. Each caller gets its own.
TEST(LtcMwebNative, SameNamesInC2poolKeepTheirCode)
{
    const Bytes data{0x00, 0x01, 0xab, 0xff};
    EXPECT_EQ(HexStr(data), "0001abff");
    EXPECT_EQ(EncodeBase64(data), "AAGr/w==");

    const Bytes b = from_hex(trimmed(3172640).mweb_hex);
    EXPECT_EQ(check(b).verdict, mwn::Verdict::Ok);
    expect_rule(check(flipped(b, layout(b).kernels[0].sig)), "INVALID_SIG", "after c2pool calls");
}
