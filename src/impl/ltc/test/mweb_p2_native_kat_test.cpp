// SPDX-License-Identifier: AGPL-3.0-or-later
// MWEB P2 (#2137): the helper's libmw steps (mweb_native.hpp check_block_p2,
// check_block_pegs, check_kernel_features) on mainnet MWEB blocks:
//   - the peg lists the node sends (peg-in outputs, HogEx vout[1..]) are the
//     block's kernel pegs: read from the kernels here, the peg-outs equal the
//     HogEx outputs and the peg-ins equal the known peg-in outputs of 3200572
//     and 3200601;
//   - check_block_p2 names no rule on any fixture with its own lists, and
//     reports the fee and the supply change;
//   - the first failing rule ends the steps: #8 (another header hash), #10
//     (a kernel byte changed), #15 (a peg list or an output byte changed);
//     a Bad kernel sum does not end steps 7-8; bytes that do not parse name
//     no rule;
//   - #11 and #12 per kernel from their feature heights (>=), #11 first;
//   - #22: an input whose output id is ParseHex of a frozen id hits it
//     (litecoin chainparams.cpp:60-65 @ec1b6489 builds the id with
//     uint256(ParseHex(..)), mweb_node.cpp:283-284 compares raw bytes); the
//     mainnet frozen id hits no fixture;
//   - C-2: check_block_pegs (the port of node/BlockValidator.cpp:26-72) and
//     libmw's own BlockValidator::ValidateBlock agree on every fixture and
//     on every changed peg-in and peg-out list below, also for blocks with
//     two peg-ins and with two peg-outs in one kernel (no fixture has them:
//     mweb_kernel_block.hpp builds them, signed here);
//   - an allocation failure anywhere in check_block_p2 is a Fault or ends
//     the process, never a rule: each allocation of one job fails once, in
//     its own child process; one of them fails inside step 5.
//     (BlockValidator::ValidateBlock would turn it into "invalid".)

#include <impl/ltc/mweb_native/mweb_native.hpp>

#include "ltc_mweb_ext_fixtures.hpp"
#include "ltc_mweb_native_fixtures.hpp"
#include "ltc_mweb_tx_fixtures.hpp"
#include "ltc_secp256k1_zkp.h"
#include "mweb_block_layout.hpp"
#include "mweb_kernel_block.hpp"

#include <btclibs/crypto/blake3/blake3.h>
#include <btclibs/util/strencodings.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <map>
#include <new>
#include <stdexcept>
#include <string>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

// One-shot allocation failure for this binary (the libmw object's calls to
// operator new resolve here): when armed, allocation number t_fail_at of
// this thread throws std::bad_alloc once. Inert unless armed.
namespace {
thread_local long t_fail_at = -1;
thread_local long t_allocs = 0;
} // namespace

void* operator new(std::size_t n)
{
    if (t_fail_at >= 0 && t_allocs++ == t_fail_at) {
        t_fail_at = -1;
        throw std::bad_alloc();
    }
    if (void* p = std::malloc(n == 0 ? 1 : n)) return p;
    throw std::bad_alloc();
}
void* operator new[](std::size_t n) { return ::operator new(n); }
void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t) noexcept { std::free(p); }
// The nothrow forms too (std::stable_sort's buffer uses them), so every
// allocation here is malloc and every release free.
void* operator new(std::size_t n, const std::nothrow_t&) noexcept
{
    try {
        return ::operator new(n);
    } catch (...) {
        return nullptr;
    }
}
void* operator new[](std::size_t n, const std::nothrow_t& t) noexcept { return ::operator new(n, t); }
void operator delete(void* p, const std::nothrow_t&) noexcept { std::free(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { std::free(p); }

namespace {

namespace mwn = ltc::mweb::native;
namespace fx = ltc_mweb_native_fixture;
namespace tx = ltc_mweb_tx_fixture;
namespace ext = ltc_mweb_ext_fixture;
using Bytes = std::vector<unsigned char>;
using Hash32 = std::array<uint8_t, 32>;
using ltc_mweb_layout::Layout;
using ltc_mweb_layout::Reader;
using ltc_mweb_layout::layout;

// Mainnet values (litecoin chainparams.cpp:60-65, :111-112 @ec1b6489).
constexpr uint32_t kPegoutFeatureHeight = 3154440;
constexpr uint32_t kExtraDataFeatureHeight = 3172640;
constexpr const char* kFrozenHex = "2f3a08d9f5ef5f388386c11efe935394b14b524220cff4ec5c81942b82e694f7";

Bytes from_hex(const char* hex) { return ParseHex(hex); }

Hash32 to_id(const Bytes& b)
{
    if (b.size() != 32) throw std::runtime_error("not 32 bytes");
    Hash32 h;
    std::copy(b.begin(), b.end(), h.begin());
    return h;
}

Hash32 blake3(const unsigned char* p, size_t n)
{
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, p, n);
    Hash32 out;
    blake3_hasher_finalize(&h, out.data(), out.size());
    return out;
}

struct P2Block {
    uint32_t height;
    Bytes mweb;
    Bytes hogex;
};

std::vector<P2Block> p2_blocks()
{
    std::vector<P2Block> v;
    for (const auto& b : fx::kBlocks) v.push_back({b.height, from_hex(b.mweb_hex), from_hex(b.hogex_hex)});
    v.push_back({ext::kHeight3200601, from_hex(tx::kBlock3200601MwebRawHex), from_hex(tx::kBlock3200601HogexHex)});
    v.push_back({tx::kBlock3200603Height, from_hex(tx::kBlock3200603MwebRawHex), from_hex(tx::kBlock3200603HogexHex)});
    v.push_back({tx::kBlock3200604Height, from_hex(tx::kBlock3200604MwebRawHex), from_hex(tx::kBlock3200604HogexHex)});
    return v;
}

const P2Block& block_at(const std::vector<P2Block>& v, uint32_t height)
{
    for (const auto& b : v)
        if (b.height == height) return b;
    throw std::runtime_error("no fixture");
}

// The HogEx's outputs (value, script), with or without the MWEB marker.
struct TxOut {
    int64_t value;
    Bytes script;
};

struct HogexShape {
    size_t inputs = 0;
    std::vector<TxOut> outputs;
};

HogexShape hogex_shape(const Bytes& t)
{
    Reader r{t};
    HogexShape s;
    r.skip(4);
    uint64_t n_in = r.compact();
    if (n_in == 0) {
        r.u8();
        n_in = r.compact();
    }
    s.inputs = n_in;
    for (; n_in; --n_in) {
        r.skip(36);
        r.vec();
        r.skip(4);
    }
    for (uint64_t n = r.compact(); n; --n) {
        r.need(8);
        int64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= int64_t{t[r.p + i]} << (8 * i);
        r.skip(8);
        const uint64_t len = r.compact();
        r.need(len);
        s.outputs.push_back({v, Bytes(t.begin() + r.p, t.begin() + r.p + len)});
        r.skip(len);
    }
    return s;
}

// The pegs the kernels carry, read with the kernel layout of
// mweb_block_layout.hpp; a kernel's id is the blake3 hash of its bytes.
struct Pegs {
    std::vector<mwn::PegInData> pegins;
    std::vector<mwn::PegOutData> pegouts;
};

Pegs kernel_pegs(const Bytes& mweb)
{
    Pegs p;
    for (const Layout::Kernel& k : layout(mweb).kernels) {
        Reader r{mweb, k.start};
        const uint8_t f = r.u8();
        if (f & 0x01) r.varint();
        if (f & 0x02) {
            const auto amount = static_cast<int64_t>(r.varint());
            p.pegins.push_back({amount, blake3(mweb.data() + k.start, k.end - k.start)});
        }
        if (f & 0x04) {
            for (uint64_t m = r.compact(); m; --m) {
                const auto amount = static_cast<int64_t>(r.varint());
                const uint64_t len = r.compact();
                r.need(len);
                p.pegouts.push_back({amount, std::vector<uint8_t>(mweb.begin() + r.p, mweb.begin() + r.p + len)});
                r.skip(len);
            }
        }
    }
    return p;
}

// The lists the node sends: peg-outs from HogEx vout[1..] (mweb_node.cpp:
// 187-195); peg-ins from the kernels (the peg-in outputs carry the same
// pairs, checked against two blocks in PegListsAreTheKernelPegs).
Pegs node_pegs(const P2Block& b)
{
    Pegs p;
    p.pegins = kernel_pegs(b.mweb).pegins;
    const HogexShape s = hogex_shape(b.hogex);
    for (size_t i = 1; i < s.outputs.size(); ++i)
        p.pegouts.push_back({s.outputs[i].value, s.outputs[i].script});
    return p;
}

mwn::BlockInfo info_of(const Bytes& mweb)
{
    mwn::BlockInfo info;
    const auto r = mwn::check_block(mweb.data(), mweb.size(), &info);
    EXPECT_EQ(r.verdict, mwn::Verdict::Ok) << r.message;
    return info;
}

mwn::P2Request request_for(const P2Block& b)
{
    mwn::P2Request q;
    q.height = b.height;
    q.expected_header_hash = info_of(b.mweb).header_hash;
    q.pegout_feature_height = kPegoutFeatureHeight;
    q.extradata_feature_height = kExtraDataFeatureHeight;
    q.has_frozen = true;
    q.frozen_id = to_id(from_hex(kFrozenHex));
    const Pegs p = node_pegs(b);
    q.pegins = p.pegins;
    q.pegouts = p.pegouts;
    return q;
}

mwn::P2Result run(const Bytes& mweb, const mwn::P2Request& q)
{
    mwn::P2Result r;
    mwn::check_block_p2(mweb.data(), mweb.size(), q, &r);
    return r;
}

uint8_t bits(std::initializer_list<int> steps)
{
    uint8_t b = 0;
    for (int s : steps) b |= static_cast<uint8_t>(1u << (s - 1));
    return b;
}

Bytes flipped(Bytes b, size_t at)
{
    b.at(at) ^= 0x01;
    return b;
}

bool same_pegins(const std::vector<mwn::PegInData>& a, const std::vector<mwn::PegInData>& b)
{
    return a.size() == b.size()
        && std::equal(a.begin(), a.end(), b.begin(), [](const mwn::PegInData& x, const mwn::PegInData& y) {
               return x.amount == y.amount && x.kernel_id == y.kernel_id;
           });
}

bool same_pegouts(const std::vector<mwn::PegOutData>& a, const std::vector<mwn::PegOutData>& b)
{
    return a.size() == b.size()
        && std::equal(a.begin(), a.end(), b.begin(), [](const mwn::PegOutData& x, const mwn::PegOutData& y) {
               return x.amount == y.amount && x.script == y.script;
           });
}

} // namespace

TEST(LtcMwebP2Native, PegListsAreTheKernelPegs)
{
    const auto blocks = p2_blocks();
    // Peg-ins: the two blocks whose peg-in outputs the fixtures carry.
    const Pegs b3200572 = kernel_pegs(block_at(blocks, 3200572).mweb);
    ASSERT_EQ(b3200572.pegins.size(), 1u);
    EXPECT_EQ(b3200572.pegins[0].amount, tx::kBlock3200572PeginValue);
    EXPECT_EQ(HexStr(b3200572.pegins[0].kernel_id), fx::kKernelId3200572);
    const Pegs b3200601 = kernel_pegs(block_at(blocks, 3200601).mweb);
    ASSERT_EQ(b3200601.pegins.size(), 1u);
    EXPECT_EQ(b3200601.pegins[0].amount, ext::kPegin3200601);
    EXPECT_EQ(HexStr(b3200601.pegins[0].kernel_id), tx::kBlock3200601PeginKernelId);
    ASSERT_EQ(b3200601.pegouts.size(), 1u);
    EXPECT_EQ(b3200601.pegouts[0].amount, ext::kPegout3200601);
    EXPECT_EQ(HexStr(b3200601.pegouts[0].script), tx::kBlock3200601PegoutScript);

    size_t pegins = 0, pegouts = 0;
    for (const auto& b : blocks) {
        SCOPED_TRACE(b.height);
        const Pegs k = kernel_pegs(b.mweb);
        const Pegs n = node_pegs(b);
        // Peg-outs: HogEx vout[1..] are the kernels' peg-outs, in order.
        EXPECT_TRUE(same_pegouts(k.pegouts, n.pegouts));
        // Peg-ins: every HogEx input but the previous HogEx is a peg-in.
        EXPECT_EQ(hogex_shape(b.hogex).inputs, k.pegins.size() + 1);
        pegins += k.pegins.size();
        pegouts += k.pegouts.size();
    }
    EXPECT_GE(pegins, 3u);   // 3172640, 3200572, 3200601
    EXPECT_GE(pegouts, 4u);  // 3073882, 3172640, 3200601, 3200603
}

TEST(LtcMwebP2Native, EveryFixturePassesWithItsOwnLists)
{
    for (const auto& b : p2_blocks()) {
        SCOPED_TRACE(b.height);
        const mwn::P2Request q = request_for(b);
        const mwn::P2Result r = run(b.mweb, q);
        EXPECT_EQ(r.rule, 0) << r.block.message;
        EXPECT_EQ(r.fault_step, 0) << r.fault_message;
        EXPECT_EQ(r.block.verdict, mwn::Verdict::Ok) << r.block.message;
        EXPECT_TRUE(r.binding_match);
        EXPECT_FALSE(r.sums_ran);
        EXPECT_EQ(r.steps_done, bits({1, 2, 3, 4, 5, 6, 7, 8}));
        EXPECT_FALSE(r.frozen_hit);
        EXPECT_EQ(r.info.height, static_cast<int32_t>(b.height));
        // The fee and the supply change (TxBody.cpp:52-89): the kernel
        // fees; peg-ins minus peg-outs minus fees.
        ASSERT_TRUE(r.fee_present);
        ASSERT_TRUE(r.supply_present);
        int64_t pegin_sum = 0, pegout_sum = 0;
        for (const auto& p : q.pegins) pegin_sum += p.amount;
        for (const auto& p : q.pegouts) pegout_sum += p.amount;
        EXPECT_EQ(r.supply_change, pegin_sum - pegout_sum - r.fee);
        EXPECT_GE(r.fee, 0);
    }
    // Known fees.
    const auto blocks = p2_blocks();
    EXPECT_EQ(run(block_at(blocks, 3200601).mweb, request_for(block_at(blocks, 3200601))).fee,
              ext::kKernelFees3200601);
    EXPECT_EQ(run(block_at(blocks, 3200603).mweb, request_for(block_at(blocks, 3200603))).fee,
              ext::kKernelFees3200603);
    EXPECT_EQ(run(block_at(blocks, 3200604).mweb, request_for(block_at(blocks, 3200604))).fee, 0);
}

TEST(LtcMwebP2Native, AnotherHeaderHashIsRule8AndEndsTheSteps)
{
    const auto blocks = p2_blocks();
    const P2Block& b = block_at(blocks, 3200601);
    mwn::P2Request q = request_for(b);
    q.expected_header_hash[0] ^= 0x01;
    const mwn::P2Result r = run(b.mweb, q);
    EXPECT_EQ(r.rule, 8);
    EXPECT_EQ(r.block.verdict, mwn::Verdict::Bad);
    EXPECT_EQ(r.block.code, mwn::kRuleError);
    EXPECT_FALSE(r.binding_match);
    EXPECT_EQ(r.steps_done, bits({1, 2}));
    EXPECT_FALSE(r.fee_present);
}

TEST(LtcMwebP2Native, AChangedKernelIsRule10BeforeTheBlockChecks)
{
    // A kernel's bytes are its MMR leaf: any change breaks the kernel root
    // (mweb_node.cpp:101-103), checked before Block::Validate (:164-199).
    const auto blocks = p2_blocks();
    for (uint32_t h : {3073882u, 3200572u, 3200601u}) {
        SCOPED_TRACE(h);
        const P2Block& b = block_at(blocks, h);
        const Layout l = layout(b.mweb);
        const mwn::P2Request q = request_for(b);
        for (size_t at : {l.kernels.at(0).sig + 3, l.kernels.at(0).sig + 40}) {
            const mwn::P2Result r = run(flipped(b.mweb, at), q);
            EXPECT_EQ(r.rule, 10) << at << ": " << r.block.message;
            EXPECT_EQ(r.steps_done, bits({1, 2, 3}));
            EXPECT_TRUE(r.binding_match);
        }
    }
}

TEST(LtcMwebP2Native, AChangedOutputOrPegListIsRule15)
{
    const auto blocks = p2_blocks();
    const P2Block& b = block_at(blocks, 3200601);
    const mwn::P2Request q = request_for(b);
    const Layout l = layout(b.mweb);

    // An output's range proof byte: Block::Validate.
    mwn::P2Result r = run(flipped(b.mweb, l.outputs.at(0).proof + 100), q);
    EXPECT_EQ(r.rule, 15) << r.block.message;
    EXPECT_EQ(r.block.verdict, mwn::Verdict::Bad);
    EXPECT_EQ(r.steps_done, bits({1, 2, 3, 4, 5}));
    EXPECT_FALSE(r.fee_present);

    // The peg lists.
    mwn::P2Request q2 = q;
    q2.pegins.clear();
    r = run(b.mweb, q2);
    EXPECT_EQ(r.rule, 15);
    EXPECT_NE(r.block.message.find("PEGIN_MISMATCH"), std::string::npos) << r.block.message;
    q2 = q;
    q2.pegouts.at(0).amount += 1;
    r = run(b.mweb, q2);
    EXPECT_EQ(r.rule, 15);
    EXPECT_NE(r.block.message.find("PEGOUT_MISMATCH"), std::string::npos) << r.block.message;
    EXPECT_EQ(r.steps_done, bits({1, 2, 3, 4, 5}));
}

TEST(LtcMwebP2Native, ABadKernelSumDoesNotEndSteps7And8)
{
    const auto blocks = p2_blocks();
    const P2Block& b = block_at(blocks, 3200603);
    mwn::P2Request q = request_for(b);
    q.sums = true;
    q.prev_kernel_offset = info_of(block_at(blocks, 3200602).mweb).kernel_offset;
    mwn::P2Result r = run(b.mweb, q);
    EXPECT_TRUE(r.sums_ran);
    EXPECT_EQ(r.sums.verdict, mwn::Verdict::Ok) << r.sums.message;
    EXPECT_EQ(r.steps_done, bits({1, 2, 3, 4, 5, 6, 7, 8}));

    q.prev_kernel_offset = info_of(block_at(blocks, 3200600).mweb).kernel_offset;
    q.frozen_id = to_id(Bytes(b.mweb.begin() + layout(b.mweb).inputs.at(0).start + 1,
                              b.mweb.begin() + layout(b.mweb).inputs.at(0).start + 33));
    r = run(b.mweb, q);
    EXPECT_TRUE(r.sums_ran);
    EXPECT_EQ(r.sums.verdict, mwn::Verdict::Bad);
    EXPECT_EQ(r.steps_done, bits({1, 2, 3, 4, 5, 6, 7, 8}));
    EXPECT_TRUE(r.fee_present);
    EXPECT_EQ(r.fee, ext::kKernelFees3200603);
    EXPECT_TRUE(r.frozen_hit);
    EXPECT_EQ(r.rule, 22);
    EXPECT_EQ(r.block.verdict, mwn::Verdict::Ok);
}

TEST(LtcMwebP2Native, BytesThatDoNotParseNameNoRule)
{
    const auto blocks = p2_blocks();
    const P2Block& b = block_at(blocks, 3200572);
    const mwn::P2Request q = request_for(b);
    for (size_t cut : {size_t{0}, size_t{1}, b.mweb.size() / 2, b.mweb.size() - 1}) {
        const Bytes part(b.mweb.begin(), b.mweb.begin() + cut);
        const mwn::P2Result r = run(part, q);
        EXPECT_EQ(r.rule, 0) << cut;
        EXPECT_EQ(r.steps_done, 0u) << cut;
        EXPECT_EQ(r.block.verdict, mwn::Verdict::Bad) << cut;
        EXPECT_EQ(r.block.code, mwn::kParseError) << cut;
        EXPECT_EQ(r.fault_step, 0) << cut;
    }
    Bytes longer = b.mweb;
    longer.push_back(0);
    const mwn::P2Result r = run(longer, q);
    EXPECT_EQ(r.rule, 0);
    EXPECT_EQ(r.block.code, mwn::kParseError);
}

TEST(LtcMwebP2Native, FrozenOutputRule22)
{
    const auto blocks = p2_blocks();
    // The mainnet id hits no fixture (EveryFixturePassesWithItsOwnLists).
    // An input's output id, written as hex and read back with ParseHex the
    // way chainparams builds the frozen id, hits.
    for (uint32_t h : {3073882u, 3200601u, 3200603u}) {
        SCOPED_TRACE(h);
        const P2Block& b = block_at(blocks, h);
        const Layout l = layout(b.mweb);
        ASSERT_FALSE(l.inputs.empty());
        const Bytes id(b.mweb.begin() + l.inputs.back().start + 1, b.mweb.begin() + l.inputs.back().start + 33);
        mwn::P2Request q = request_for(b);
        q.frozen_id = to_id(ParseHex(HexStr(id)));
        mwn::P2Result r = run(b.mweb, q);
        EXPECT_TRUE(r.frozen_hit);
        EXPECT_EQ(r.rule, 22);
        EXPECT_EQ(r.steps_done, bits({1, 2, 3, 4, 5, 6, 7, 8}));
        EXPECT_EQ(r.block.verdict, mwn::Verdict::Ok);
        // Byte order: the reversed id does not hit.
        Bytes rev = id;
        std::reverse(rev.begin(), rev.end());
        q.frozen_id = to_id(rev);
        EXPECT_FALSE(run(b.mweb, q).frozen_hit);
        // No frozen id (testnet4): never.
        q.frozen_id = to_id(id);
        q.has_frozen = false;
        r = run(b.mweb, q);
        EXPECT_FALSE(r.frozen_hit);
        EXPECT_EQ(r.rule, 0);
    }
}

namespace {

// A kernel without the peg-out and extra-data bits, with either bit set
// and an empty list or vector written in its field's place: the
// non-canonical encodings of #11 and #12 (Kernel.h field order: fee,
// peg-in, peg-outs, lock height, stealth excess, extra data, excess, sig).
Bytes kernel_with(const Bytes& mweb, const Layout::Kernel& k, bool empty_pegout, bool empty_extra)
{
    Reader r{mweb, k.start};
    const uint8_t f = r.u8();
    if (f & 0x24) throw std::runtime_error("want a kernel without peg-outs or extra data");
    if (f & 0x01) r.varint();
    if (f & 0x02) r.varint();
    const size_t pegout_at = r.p;
    if (f & 0x08) r.varint();
    if (f & 0x10) r.skip(33);
    const size_t extra_at = r.p;
    Bytes out;
    out.push_back(static_cast<uint8_t>(f | (empty_pegout ? 0x04 : 0) | (empty_extra ? 0x20 : 0)));
    out.insert(out.end(), mweb.begin() + k.start + 1, mweb.begin() + pegout_at);
    if (empty_pegout) out.push_back(0x00);  // no peg-outs
    out.insert(out.end(), mweb.begin() + pegout_at, mweb.begin() + extra_at);
    if (empty_extra) out.push_back(0x00);   // no extra data
    out.insert(out.end(), mweb.begin() + extra_at, mweb.begin() + k.end);
    return out;
}

int feature_rule(const Bytes& kernel, uint32_t height, uint32_t pegout_h = kPegoutFeatureHeight,
                 uint32_t extra_h = kExtraDataFeatureHeight)
{
    int rule = -1;
    const auto r = mwn::check_kernel_features(kernel.data(), kernel.size(), height, pegout_h, extra_h, &rule);
    EXPECT_EQ(r.verdict, mwn::Verdict::Ok) << r.message;
    return rule;
}

} // namespace

TEST(LtcMwebP2Native, KernelFeatureRules11And12)
{
    // The peg-in kernel of 3200601 (features 0x13: fee, peg-in, stealth).
    const Bytes m = from_hex(tx::kBlock3200601MwebRawHex);
    const Layout l = layout(m);
    const Layout::Kernel* fee_only = nullptr;
    for (const auto& k : l.kernels)
        if ((m[k.start] & 0x24) == 0 && fee_only == nullptr) fee_only = &k;
    ASSERT_NE(fee_only, nullptr);
    EXPECT_EQ(m[fee_only->start], 0x13);

    const Bytes plain(m.begin() + fee_only->start, m.begin() + fee_only->end);
    const Bytes pegout = kernel_with(m, *fee_only, true, false);
    const Bytes extra = kernel_with(m, *fee_only, false, true);
    const Bytes both = kernel_with(m, *fee_only, true, true);

    for (uint32_t h : {kPegoutFeatureHeight - 1, kPegoutFeatureHeight, kExtraDataFeatureHeight - 1,
                       kExtraDataFeatureHeight, 3200603u}) {
        SCOPED_TRACE(h);
        EXPECT_EQ(feature_rule(plain, h), 0);
        EXPECT_EQ(feature_rule(pegout, h), h >= kPegoutFeatureHeight ? 11 : 0);
        EXPECT_EQ(feature_rule(extra, h), h >= kExtraDataFeatureHeight ? 12 : 0);
        EXPECT_EQ(feature_rule(both, h),
                  h >= kPegoutFeatureHeight ? 11 : h >= kExtraDataFeatureHeight ? 12 : 0);
    }
    // #12 alone when only the extra-data rule is active.
    EXPECT_EQ(feature_rule(both, 10, 100, 0), 12);
    // Testnet4 and regtest: both rules from height 0.
    EXPECT_EQ(feature_rule(pegout, 0, 0, 0), 11);
    EXPECT_EQ(feature_rule(extra, 0, 0, 0), 12);

    // Across kernels #11 comes first: a kernel failing #12 before one
    // failing #11 still gives #11 (two loops, as mweb_node.cpp:105-125).
    Bytes two = extra;
    two.insert(two.end(), pegout.begin(), pegout.end());
    EXPECT_EQ(feature_rule(two, kPegoutFeatureHeight), 11);
    EXPECT_EQ(feature_rule(two, kExtraDataFeatureHeight), 11);   // both rules apply
    EXPECT_EQ(feature_rule(two, kExtraDataFeatureHeight, kExtraDataFeatureHeight + 1), 12);
    Bytes two_plain = plain;
    two_plain.insert(two_plain.end(), extra.begin(), extra.end());
    EXPECT_EQ(feature_rule(two_plain, kExtraDataFeatureHeight), 12);

    // The kernels of every fixture are canonical at every height.
    for (const auto& b : p2_blocks()) {
        for (const auto& k : layout(b.mweb).kernels) {
            const Bytes kb(b.mweb.begin() + k.start, b.mweb.begin() + k.end);
            EXPECT_EQ(feature_rule(kb, b.height, 0, 0), 0) << b.height;
        }
    }

    // Not whole kernels: Bad, no rule.
    int rule = -1;
    Bytes longer = plain;
    longer.push_back(0);
    auto r = mwn::check_kernel_features(longer.data(), longer.size(), 0, 0, 0, &rule);
    EXPECT_EQ(r.verdict, mwn::Verdict::Bad);
    EXPECT_EQ(rule, 0);
    r = mwn::check_kernel_features(plain.data(), plain.size() - 1, 0, 0, 0, &rule);
    EXPECT_EQ(r.verdict, mwn::Verdict::Bad);
    EXPECT_EQ(rule, 0);
}

namespace {

// C-2: one list pair, both checks, the same answer; the port never faults.
void expect_agree(const Bytes& mweb, const std::vector<mwn::PegInData>& in,
                  const std::vector<mwn::PegOutData>& out, const std::string& what, int* valid_n)
{
    const mwn::Result port = mwn::check_block_pegs(mweb.data(), mweb.size(), in, out);
    const int ref = mwn::reference_validate_block(mweb.data(), mweb.size(), in, out);
    EXPECT_NE(port.verdict, mwn::Verdict::Fault) << what << ": " << port.message;
    ASSERT_NE(ref, -1) << what;
    EXPECT_EQ(port.verdict == mwn::Verdict::Ok, ref == 1) << what << ": " << port.message;
    if (port.verdict != mwn::Verdict::Ok) EXPECT_EQ(port.code, mwn::kRuleError) << what;
    if (ref == 1) ++*valid_n;
}

} // namespace

TEST(LtcMwebP2Native, PegChecksAgreeWithLibmwValidateBlock)
{
    int valid_n = 0, cases = 0;
    const auto count = [&](auto&&... a) {
        ++cases;
        expect_agree(a..., &valid_n);
    };
    const auto blocks = p2_blocks();
    for (const auto& b : blocks) {
        SCOPED_TRACE(b.height);
        const Pegs p = node_pegs(b);
        const auto& in = p.pegins;
        const auto& out = p.pegouts;
        count(b.mweb, in, out, "own lists");
        count(b.mweb, std::vector<mwn::PegInData>{}, std::vector<mwn::PegOutData>{}, "empty lists");

        // Peg-ins: drop, repeat, change amount or id, add, reorder.
        for (size_t i = 0; i < in.size(); ++i) {
            auto v = in;
            v.erase(v.begin() + i);
            count(b.mweb, v, out, "pegin dropped");
            v = in;
            v.push_back(in[i]);
            count(b.mweb, v, out, "pegin repeated");
            v = in;
            v[i].amount += 1;
            count(b.mweb, v, out, "pegin amount +1");
            v = in;
            v[i].amount -= 1;
            count(b.mweb, v, out, "pegin amount -1");
            v = in;
            v[i].kernel_id[31] ^= 0x01;
            count(b.mweb, v, out, "pegin id changed");
            v = in;
            v[i].amount = 0;
            count(b.mweb, v, out, "pegin amount 0");
        }
        {
            auto v = in;
            v.push_back({1, Hash32{}});
            count(b.mweb, v, out, "pegin added");
            v = in;
            std::reverse(v.begin(), v.end());
            count(b.mweb, v, out, "pegins reversed");
        }
        // Peg-outs: drop, repeat, change amount or script, add, reorder.
        for (size_t i = 0; i < out.size(); ++i) {
            auto v = out;
            v.erase(v.begin() + i);
            count(b.mweb, in, v, "pegout dropped");
            v = out;
            v.push_back(out[i]);
            count(b.mweb, in, v, "pegout repeated");
            v = out;
            v[i].amount += 1;
            count(b.mweb, in, v, "pegout amount +1");
            v = out;
            v[i].script.back() ^= 0x01;
            count(b.mweb, in, v, "pegout script byte");
            v = out;
            v[i].script.push_back(0x00);
            count(b.mweb, in, v, "pegout script longer");
            v = out;
            v[i].script.pop_back();
            count(b.mweb, in, v, "pegout script shorter");
        }
        {
            auto v = out;
            v.push_back({1, {0x51}});
            count(b.mweb, in, v, "pegout added");
            v = out;
            std::reverse(v.begin(), v.end());
            count(b.mweb, in, v, "pegouts reversed");
        }
        // Another block's lists.
        for (const auto& o : blocks) {
            if (o.height == b.height) continue;
            const Pegs q = node_pegs(o);
            if (same_pegins(q.pegins, in) && same_pegouts(q.pegouts, out)) continue;
            count(b.mweb, q.pegins, out, "another block's pegins");
            count(b.mweb, in, q.pegouts, "another block's pegouts");
        }
        // Bytes Block::Validate refuses: both refuse.
        const Layout l = layout(b.mweb);
        if (!l.outputs.empty()) count(flipped(b.mweb, l.outputs.at(0).proof + 7), in, out, "proof byte");
    }
    // The lists the KAT ran: both checks pass exactly the own lists, the
    // reorders, and the empty lists of a block without pegs.
    EXPECT_GT(cases, 200);
    EXPECT_GE(valid_n, static_cast<int>(blocks.size()));
}

namespace {

namespace kb = ltc_mweb_kernel_block;

// A kernel with its excess (blind * G) and its signature, as libmw's
// Kernel::Create makes them.
kb::Kernel signed_kernel(uint8_t seed, uint8_t features, int64_t fee, int64_t pegin,
                         std::vector<kb::PegOut> pegouts)
{
    static secp256k1_context* const ctx =
        secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    kb::Kernel k;
    k.features = features;
    k.fee = fee;
    k.pegin = pegin;
    k.pegouts = std::move(pegouts);
    Hash32 blind{};
    blind.fill(seed);
    secp256k1_pedersen_commitment c;
    secp256k1_schnorrsig sig;
    if (secp256k1_pedersen_commit(ctx, &c, blind.data(), 0, &secp256k1_generator_const_h,
                                  &secp256k1_generator_const_g) != 1
        || secp256k1_pedersen_commitment_serialize(ctx, k.excess.data(), &c) != 1)
        throw std::runtime_error("no excess");
    const Hash32 msg = kb::sig_message(k);
    if (secp256k1_schnorrsig_sign(ctx, &sig, nullptr, msg.data(), blind.data(), nullptr, nullptr) != 1
        || secp256k1_schnorrsig_serialize(ctx, k.sig.data(), &sig) != 1)
        throw std::runtime_error("no signature");
    return k;
}

constexpr uint32_t kBuiltHeight = 3'200'700;

} // namespace

// C-2 on blocks with two peg-ins, and with two peg-outs in one kernel.
TEST(LtcMwebP2Native, PegChecksAgreeWithSeveralPegs)
{
    using PegIns = std::vector<mwn::PegInData>;
    using PegOuts = std::vector<mwn::PegOutData>;
    int valid_n = 0;
    const auto check = [&](const Bytes& mweb, const PegIns& in, const PegOuts& out, bool want,
                           const char* what) {
        const int before = valid_n;
        expect_agree(mweb, in, out, what, &valid_n);
        EXPECT_EQ(valid_n - before, want ? 1 : 0) << what;
    };

    // Two peg-in kernels, the larger amount first (libmw's kernel order).
    const std::vector<kb::Kernel> two{signed_kernel(0x11, 0x03, 1'000, 900'000, {}),
                                      signed_kernel(0x12, 0x03, 1'000, 500'000, {})};
    const Bytes pegin_block = kb::block_bytes(kBuiltHeight, two);
    const Hash32 a = kb::kernel_id(two[0]), b = kb::kernel_id(two[1]);
    check(pegin_block, {{900'000, a}, {500'000, b}}, {}, true, "two peg-ins");
    check(pegin_block, {{500'000, b}, {900'000, a}}, {}, true, "two peg-ins, reordered");
    check(pegin_block, {{500'000, a}, {900'000, b}}, {}, false, "amounts swapped");
    check(pegin_block, {{900'000, a}, {900'000, a}}, {}, false, "the first one twice");
    check(pegin_block, {{900'000, a}, {500'000, a}}, {}, false, "one id, both amounts");
    check(pegin_block, {{900'000, a}}, {}, false, "one of two");
    check(pegin_block, {{900'000, a}, {500'000, b}, {1, Hash32{}}}, {}, false, "one more");
    check(pegin_block, {{900'000, a}, {-500'000, b}}, {}, false, "a negative amount");
    check(pegin_block, {{900'000, a}, {INT64_MAX, b}}, {}, false, "the largest amount");
    check(pegin_block, {{900'000, a}, {500'000, b}}, {{1, {0x51}}}, false, "a peg-out added");

    // Two different peg-outs in one kernel.
    const Bytes x{0x00, 0x14, 0x01}, y{0x51};
    const Bytes pegout_block =
        kb::block_bytes(kBuiltHeight, {signed_kernel(0x13, 0x05, 2'000, 0, {{700, x}, {700, y}})});
    check(pegout_block, {}, {{700, x}, {700, y}}, true, "two peg-outs");
    check(pegout_block, {}, {{700, y}, {700, x}}, true, "two peg-outs, reordered");
    check(pegout_block, {}, {{700, x}, {700, x}}, false, "the first one twice");
    check(pegout_block, {}, {{700, y}, {700, y}}, false, "the second one twice");
    check(pegout_block, {}, {{700, x}}, false, "one of two");
    check(pegout_block, {}, {{700, x}, {700, y}, {700, y}}, false, "one more");
    check(pegout_block, {}, {{700, x}, {700, {}}}, false, "an empty script");
    check(pegout_block, {}, {{700, x}, {-700, y}}, false, "a negative amount");
    check(pegout_block, {}, {{700, x}, {INT64_MAX, y}}, false, "the largest amount");

    // The same peg-out twice: each entry of the list counts once.
    const Bytes twice_block =
        kb::block_bytes(kBuiltHeight, {signed_kernel(0x14, 0x05, 2'000, 0, {{700, x}, {700, x}})});
    check(twice_block, {}, {{700, x}, {700, x}}, true, "the same peg-out twice");
    check(twice_block, {}, {{700, x}, {700, y}}, false, "a list with it once");
    check(twice_block, {}, {{700, x}, {701, x}}, false, "another amount");
    EXPECT_EQ(valid_n, 5);
}

// #11 through the helper's steps, on a block whose header commits to its
// kernel: step 4 reads the height of the request.
TEST(LtcMwebP2Native, FeatureRulesReadTheRequestsHeight)
{
    kb::Kernel k;
    k.features = 0x05;   // a fee, and the peg-out feature without a peg-out
    const Bytes mweb = kb::block_bytes(kBuiltHeight, {k});
    mwn::P2Request q;
    q.expected_header_hash = kb::hash_of(kb::header_bytes(kBuiltHeight, {k}));
    q.pegout_feature_height = kPegoutFeatureHeight;
    q.extradata_feature_height = kExtraDataFeatureHeight;
    for (const auto& [height, rule] : std::map<uint32_t, int>{
             {0, 15}, {kPegoutFeatureHeight - 1, 15}, {kPegoutFeatureHeight, 11}, {kBuiltHeight, 11}}) {
        SCOPED_TRACE(height);
        q.height = height;
        const mwn::P2Result r = run(mweb, q);
        EXPECT_EQ(r.fault_step, 0) << r.fault_message;
        EXPECT_EQ(r.rule, rule) << r.block.message;   // #15: the kernel is not signed
    }
}

TEST(LtcMwebP2Native, ParseFailureIsMinusOneInTheReference)
{
    const Bytes m = from_hex(fx::kBlocks[0].mweb_hex);
    const Bytes part(m.begin(), m.begin() + 10);
    EXPECT_EQ(mwn::reference_validate_block(part.data(), part.size(), {}, {}), -1);
    const mwn::Result r = mwn::check_block_pegs(part.data(), part.size(), {}, {});
    EXPECT_EQ(r.verdict, mwn::Verdict::Bad);
    EXPECT_EQ(r.code, mwn::kParseError);
}

namespace {

constexpr int kTerminated = 70;

struct Outcome {
    bool died = false;
    int how = 0;   // when died: the exit status, or 128 + the signal
    int rule = 0;
    int fault_step = 0;
    int steps_done = 0;
    int verdict = 0;
};

// check_block_p2 in a child process with allocation `n` failing once.
Outcome run_failing_at(const Bytes& mweb, const mwn::P2Request& q, long n)
{
    Outcome o;
    int fd[2];
    if (::pipe(fd) != 0) {
        o.died = true;
        return o;
    }
    const pid_t pid = ::fork();
    if (pid == 0) {
        ::close(fd[0]);
        std::set_terminate([] { ::_exit(kTerminated); });
        mwn::P2Result r;
        t_allocs = 0;
        t_fail_at = n;
        mwn::check_block_p2(mweb.data(), mweb.size(), q, &r);
        t_fail_at = -1;
        const int out[4] = {r.rule, r.fault_step, r.steps_done, static_cast<int>(r.block.verdict)};
        const ssize_t w = ::write(fd[1], out, sizeof out);
        ::_exit(w == ssize_t(sizeof out) ? 0 : 1);
    }
    ::close(fd[1]);
    int in[4] = {0, 0, 0, 0};
    const ssize_t got = pid > 0 ? ::read(fd[0], in, sizeof in) : -1;
    ::close(fd[0]);
    int status = 0;
    if (pid > 0) ::waitpid(pid, &status, 0);
    if (got != ssize_t(sizeof in) || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        o.died = true;
        o.how = WIFSIGNALED(status) ? 128 + WTERMSIG(status) : WEXITSTATUS(status);
        return o;
    }
    o.rule = in[0];
    o.fault_step = in[1];
    o.steps_done = in[2];
    o.verdict = in[3];
    return o;
}

} // namespace

TEST(LtcMwebP2Native, AllocationFailureIsAFaultNeverARule)
{
    const auto blocks = p2_blocks();
    const P2Block& b = block_at(blocks, 3200601);
    mwn::P2Request q = request_for(b);
    q.sums = true;
    q.prev_kernel_offset = info_of(block_at(blocks, 3200600).mweb).kernel_offset;

    // A first run sets up what libmw keeps between calls; the children,
    // forked after it, start from there too.
    mwn::P2Result warm;
    mwn::check_block_p2(b.mweb.data(), b.mweb.size(), q, &warm);
    // The job's allocations, counted with nothing failing.
    mwn::P2Result base;
    t_allocs = 0;
    t_fail_at = LONG_MAX;
    mwn::check_block_p2(b.mweb.data(), b.mweb.size(), q, &base);
    const long total = t_allocs;
    t_fail_at = -1;
    ASSERT_EQ(base.rule, 0);
    ASSERT_EQ(base.fault_step, 0);
    ASSERT_GT(total, 0);

    const long stride = total <= 1200 ? 1 : (total + 1199) / 1200;
    int faults = 0, died = 0, unchanged = 0, in_step5 = 0;
    std::map<int, int> ended_by;
    for (long n = 0; n < total; n += stride) {
        const Outcome o = run_failing_at(b.mweb, q, n);
        if (o.died) {
            ++died;
            ++ended_by[o.how];
            continue;
        }
        EXPECT_EQ(o.rule, 0) << "allocation " << n << " of " << total << " named rule " << o.rule;
        EXPECT_NE(o.verdict, static_cast<int>(mwn::Verdict::Bad)) << "allocation " << n;
        if (o.fault_step != 0) {
            ++faults;
            in_step5 += o.fault_step == mwn::kStepValidate;
            EXPECT_EQ(o.steps_done & (1 << (o.fault_step - 1)), 0) << n;
        } else {
            ++unchanged;
            EXPECT_EQ(o.steps_done, base.steps_done) << n;
        }
    }
    std::printf("[P2 alloc] %ld allocations, stride %ld: %d fault (%d in step 5), %d unchanged, %d ended\n",
                total, stride, faults, in_step5, unchanged, died);
    for (const auto& [how, n] : ended_by)
        std::printf("[P2 alloc] ended %s %d: %d\n", how == kTerminated ? "by terminate, status" :
                    how > 128 ? "by signal" : "with status", how > 128 ? how - 128 : how, n);
    EXPECT_GT(in_step5, 0);
}
