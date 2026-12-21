// SPDX-License-Identifier: AGPL-3.0-or-later
// The header store rules of the DASH HeaderChain (header_chain.hpp):
//   * the work floor over one headers message (core/coin/header_work_floor.hpp):
//     the tip's work less 144 tip blocks, none on testnet;
//   * the fast-start anchor is the store's checkpoint: a header's parent is the
//     anchor or lies above it (Dash Core v24.0.2 validation.cpp:4506-4516);
//   * a header whose own DGW window is not fully held is refused on mainnet;
//   * time: above the median time past of the parent, at most two hours ahead
//     of the clock (validation.cpp:4518-4525, chain.h:24).
//
// Every header below is mined for real (its X11 hash meets its bits) under a
// test pow_limit of 2^248 - 1, and every store reads a fixed clock. The DGW
// arithmetic multiplies a target by its window's timespan in 256 bits, so every
// DGW target here stays below 2^256 / 3600 (about 2^244.2), as mainnet's do.

#include <gtest/gtest.h>

#include <impl/dash/coin/header_chain.hpp>
#include <impl/dash/coin/block.hpp>

#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <boost/log/core.hpp>
#include <boost/log/expressions.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/make_shared.hpp>
#include <boost/shared_ptr.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

// Real mainnet blocks 2,516,756 .. 2,516,760 (dash-cli getblock <hash> 0).
#include "data/dash_replay_block_2516756.inc"
#include "data/dash_replay_block_2516757.inc"
#include "data/dash_replay_block_2516758.inc"
#include "data/dash_replay_block_2516759.inc"
#include "data/dash_replay_block_2516760.inc"

using namespace dash::coin;

namespace {

constexpr int64_t  kNow     = 1'800'000'000;   // the stores' clock
constexpr int64_t  kFuture  = 2 * 60 * 60;     // chain.h:24
constexpr uint32_t kBits241 = 0x1f020000u;     // target 2^241: 32768 hashes a header
constexpr uint32_t kBits244 = 0x1f100000u;     // target 2^244: 4096 hashes a header
constexpr uint32_t kBits246 = 0x1f400000u;     // target 2^246 (near the anchor only)

DashChainParams mainnet_rules()
{
    DashChainParams p;
    p.target_timespan = 3600;
    p.target_spacing  = 150;
    p.allow_min_difficulty = false;
    p.no_retargeting = false;
    p.pow_limit.SetHex("00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    p.genesis_hash.SetHex("00000000000000000000000000000000000000000000000000000000000000aa");
    p.halving_interval = 210240;
    p.initial_subsidy = 500000000ULL;
    p.pow_func = [](std::span<const unsigned char> data) -> uint256 {
        return dash::crypto::hash_x11(data);
    };
    p.block_hash_func = p.pow_func;
    return p;
}

DashChainParams testnet_rules()
{
    DashChainParams p = mainnet_rules();
    p.allow_min_difficulty = true;
    return p;
}

uint256 target_of(uint32_t bits)
{
    uint256 t;
    t.SetCompact(bits);
    return t;
}

// A header on `prev` with the smallest nonce whose X11 hash meets `bits`
// (searched on up to 8 threads, the same answer on any machine). `salt` is the
// merkle root, so headers with the same parent, time and bits still differ.
BlockHeaderType mine(const uint256& prev, int64_t time, uint32_t bits, const uint256& pow_limit,
                     uint32_t salt)
{
    BlockHeaderType base;
    base.m_version = 0x20000000;
    base.m_previous_block = prev;
    base.m_merkle_root = uint256::ZERO;
    std::memcpy(base.m_merkle_root.data(), &salt, sizeof salt);
    base.m_timestamp = static_cast<uint32_t>(time);
    base.m_bits = bits;
    constexpr uint64_t kNonces = 50'000'000;
    const unsigned n = std::clamp(std::thread::hardware_concurrency(), 1u, 8u);
    std::atomic<uint64_t> best{kNonces};
    // Thread t tries t, t+n, ... in order and stops at its first hit or once
    // past the best hit so far, so the smallest hit is always found.
    auto scan = [&](unsigned t) {
        BlockHeaderType h = base;
        for (uint64_t nonce = t; nonce < best.load(std::memory_order_relaxed); nonce += n) {
            h.m_nonce = static_cast<uint32_t>(nonce);
            if (check_pow(x11_hash(h), bits, pow_limit)) {
                uint64_t cur = best.load();
                while (nonce < cur && !best.compare_exchange_weak(cur, nonce)) {}
                return;
            }
        }
    };
    std::vector<std::thread> pool;
    for (unsigned t = 0; t < n; ++t) pool.emplace_back(scan, t);
    for (auto& th : pool) th.join();
    if (best.load() == kNonces) ADD_FAILURE() << "nonce range exhausted";
    base.m_nonce = static_cast<uint32_t>(best.load());
    return base;
}

// Consecutive headers from height `base` up.
struct Line {
    uint32_t base{0};
    std::vector<BlockHeaderType> hdr;
    std::vector<uint256> hash;

    uint32_t top() const { return base + static_cast<uint32_t>(hdr.size()) - 1; }
    const BlockHeaderType& at(uint32_t h) const { return hdr.at(h - base); }
    const uint256& hash_at(uint32_t h) const { return hash.at(h - base); }
    void push(const BlockHeaderType& h)
    {
        hdr.push_back(h);
        hash.push_back(x11_hash(h));
    }
    // The line up to and including height h.
    Line upto(uint32_t h) const
    {
        Line l;
        l.base = base;
        l.hdr.assign(hdr.begin(), hdr.begin() + (h - base + 1));
        l.hash.assign(hash.begin(), hash.begin() + (h - base + 1));
        return l;
    }
    std::vector<BlockHeaderType> range(uint32_t from, uint32_t to) const
    {
        return {hdr.begin() + (from - base), hdr.begin() + (to - base + 1)};
    }
};

// The DGW bits of the header after `l.top()`, over the window `l` holds.
uint32_t dgw_next(const Line& l, const DashChainParams& p)
{
    const uint32_t top = l.top();
    auto anc = [&l, top](uint32_t h) -> std::optional<IndexEntry> {
        if (h < l.base || h > top) return std::nullopt;
        IndexEntry e;
        e.height = h;
        e.header = l.at(h);
        return e;
    };
    return dark_gravity_wave(anc, top, p);
}

// The median of the last 11 times of `l` (the median time past of l.top()).
int64_t mtp_of(const Line& l)
{
    std::vector<int64_t> t;
    for (std::size_t k = l.hdr.size() - 11; k < l.hdr.size(); ++k)
        t.push_back(l.hdr[k].m_timestamp);
    std::sort(t.begin(), t.end());
    return t[5];
}

// Mine the next header of `l` at `time`: `near_bits` up to anchor+24, the
// DGW bits of its own window after that.
void extend(Line& l, uint32_t anchor, int64_t time, uint32_t near_bits, const DashChainParams& p,
            uint32_t salt)
{
    const uint32_t h = l.top() + 1;
    const uint32_t bits = (h <= anchor + static_cast<uint32_t>(DGW_PAST_BLOCKS)) ? near_bits
                                                                                 : dgw_next(l, p);
    l.push(mine(l.hash.back(), time, bits, p.pow_limit, salt));
}

// The step from height h-1 to h: 12 of every 23 are 157 s and 11 are 156 s,
// so any 23 consecutive steps are 3600 s, the DGW target timespan, and a
// window of equal bits retargets to those same bits.
int64_t step(uint32_t h) { return (h % 23) < 12 ? 157 : 156; }

// A chain under mainnet rules through a fast-start anchor at height A whose
// header is pinned in params, as mainnet's is: `below` headers under the
// anchor (for the pre-anchor span), the anchor, and `above` headers over it,
// all at `bits`, timed so the tip is at `tip_time`.
struct Anchored {
    DashChainParams params;
    uint32_t A{0};
    Line line;
};

Anchored make_anchored(uint32_t A, uint32_t below, uint32_t above, uint32_t bits, int64_t tip_time,
                       const char* root_hex)
{
    Anchored a;
    a.params = mainnet_rules();
    a.A = A;
    const uint32_t bottom = A - below, top = A + above;
    std::vector<int64_t> times(top - bottom + 1);
    times.back() = tip_time;
    for (uint32_t h = top; h > bottom; --h)
        times[h - 1 - bottom] = times[h - bottom] - step(h);
    uint256 root;
    root.SetHex(root_hex);
    a.line.base = bottom;
    a.line.push(mine(root, times[0], bits, a.params.pow_limit, bottom));
    for (uint32_t h = bottom + 1; h <= top; ++h)
        a.line.push(mine(a.line.hash.back(), times[h - bottom], bits, a.params.pow_limit, h));
    const BlockHeaderType& ah = a.line.at(A);
    DashChainParams::Checkpoint cp{};
    cp.height = A;
    cp.hash = a.line.hash_at(A);
    cp.has_header = true;
    cp.hdr_version = ah.m_version;
    cp.hdr_prev_block = ah.m_previous_block;
    cp.hdr_merkle_root = ah.m_merkle_root;
    cp.hdr_time = ah.m_timestamp;
    cp.hdr_bits = ah.m_bits;
    cp.hdr_nonce = ah.m_nonce;
    a.params.fast_start_checkpoint = cp;
    return a;
}

// A store cold-started from the anchor, then given the headers above it in
// replies of at most 2000.
void sync_above(HeaderChain& hc, const Anchored& a)
{
    for (uint32_t from = a.A + 1; from <= a.line.top(); from += 2000) {
        const uint32_t to = std::min(a.line.top(), from + 1999);
        ASSERT_EQ(hc.add_headers(a.line.range(from, to)), static_cast<int>(to - from + 1));
    }
}

std::unique_ptr<HeaderChain> cold_store(const DashChainParams& p, int64_t now = kNow)
{
    auto hc = std::make_unique<HeaderChain>(p, "");
    hc->set_clock([now] { return now; });
    EXPECT_TRUE(hc->init());
    return hc;
}

// 160 headers above an anchor at 34200 at target 2^244: the work floor is the
// work at anchor+16, 144 tip blocks below the tip (the anchor entry's work is 1).
const Anchored& line160()
{
    static const Anchored a = make_anchored(34200, 0, 160, kBits244, kNow - 60,
        "00000000000000000000000000000000000000000000000000000000000c0160");
    return a;
}

// 26 headers above an anchor at 34200 at target 2^241, room for a DGW walk
// down to 8x that target with no overflow.
const Anchored& line26()
{
    static const Anchored a = make_anchored(34200, 0, 26, kBits241, kNow - 60,
        "00000000000000000000000000000000000000000000000000000000000c0026");
    return a;
}

BlockHeaderType parse_header(const char* hex_text)
{
    std::string hex;
    for (const char* p = hex_text; *p && hex.size() < 160; ++p)
        if (*p != '\n' && *p != '\r') hex.push_back(*p);
    std::vector<uint8_t> bytes;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
        bytes.push_back(static_cast<uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    PackStream ps(bytes);
    BlockHeaderType h;
    ps >> h;
    return h;
}

} // namespace

// ── The fast-start anchor is the store's checkpoint ────────────────────────
// A header on a pre-anchor span entry is refused and not stored: on the
// bottom entry (its own DGW window not held) at pow_limit bits, and on the top
// entry with the DGW bits of its fully held window.
TEST(DashHeaderStoreRules, AHeaderOnThePreAnchorSpanIsRefusedAndNotStored)
{
    constexpr uint32_t A = 34300;
    const Anchored a = make_anchored(A, 30, 5, kBits244, kNow - 60,
        "00000000000000000000000000000000000000000000000000000000000c0a00");
    auto hc = cold_store(a.params);
    ASSERT_EQ(hc->install_preanchor_span(a.line.hash_at(A), a.line.range(A - 30, A)), 30u);
    sync_above(*hc, a);
    ASSERT_EQ(hc->height(), A + 5);
    const std::size_t held = hc->size();

    const uint32_t pow_limit_bits = a.params.pow_limit.GetCompact();
    const auto bottom = mine(a.line.hash_at(A - 30), a.line.at(A - 30).m_timestamp + 157,
                             pow_limit_bits, a.params.pow_limit, 0xa1);
    const auto bottom_child = mine(x11_hash(bottom), a.line.at(A - 30).m_timestamp + 314,
                                   pow_limit_bits, a.params.pow_limit, 0xa2);
    EXPECT_FALSE(hc->add_header(bottom)) << "on the bottom span entry, at pow_limit";
    EXPECT_EQ(hc->add_headers({bottom, bottom_child}), 0);
    EXPECT_FALSE(hc->has_header(x11_hash(bottom)));
    EXPECT_FALSE(hc->has_header(x11_hash(bottom_child)));

    const Line span = a.line.upto(A - 1);
    const uint32_t dgw = dgw_next(span, a.params);
    const auto top = mine(a.line.hash_at(A - 1), a.line.at(A).m_timestamp, dgw, a.params.pow_limit, 0xa3);
    EXPECT_FALSE(hc->add_header(top)) << "on the top span entry, with its window's DGW bits";
    EXPECT_FALSE(hc->has_header(x11_hash(top)));

    EXPECT_EQ(hc->size(), held) << "nothing stored";
    EXPECT_EQ(hc->height(), A + 5);
    EXPECT_EQ(hc->tip()->hash, a.line.hash_at(A + 5));
}

// ── A DGW window that is not fully held ────────────────────────────────────
// Under mainnet rules a header whose window is not fully held is refused (here
// on a lone root far above the DGW start, in a store without an anchor);
// under testnet rules it is accepted, as before.
TEST(DashHeaderStoreRules, AHeaderWhoseDgwWindowIsNotFullyHeldIsRefusedOnMainnetOnly)
{
    uint256 root;
    root.SetHex("00000000000000000000000000000000000000000000000000000000000c0b00");
    for (const bool testnet : {false, true}) {
        const DashChainParams p = testnet ? testnet_rules() : mainnet_rules();
        auto hc = cold_store(p);
        hc->set_dynamic_checkpoint(40000, root);
        const auto h = mine(root, kNow - 100, p.pow_limit.GetCompact(), p.pow_limit, 0xb1);
        EXPECT_EQ(hc->add_header(h), testnet) << "testnet=" << testnet;
        EXPECT_EQ(hc->has_header(x11_hash(h)), testnet) << "testnet=" << testnet;
    }
}

// ── Time: above the median time past of the parent, at most now + 7200 ─────
TEST(DashHeaderStoreRules, TimeMustBeAboveTheMedianTimePastAndAtMostTwoHoursAhead)
{
    constexpr uint32_t A = 34200;
    const Anchored a = make_anchored(A, 0, 30, kBits244, kNow - 600,
        "00000000000000000000000000000000000000000000000000000000000c0c00");
    auto hc = cold_store(a.params);
    sync_above(*hc, a);
    const uint32_t tip = A + 30;
    const int64_t mtp = mtp_of(a.line);
    const auto held_mtp = hc->median_time_past_at(a.line.hash_at(tip));
    ASSERT_TRUE(held_mtp.has_value());
    ASSERT_EQ(static_cast<int64_t>(*held_mtp), mtp);
    const uint32_t bits = dgw_next(a.line, a.params);
    const uint256& parent = a.line.hash_at(tip);

    auto at = [&](int64_t t, uint32_t salt) { return mine(parent, t, bits, a.params.pow_limit, salt); };
    const auto eq_mtp = at(mtp, 0xc1), above_mtp = at(mtp + 1, 0xc2);
    const auto at_limit = at(kNow + kFuture, 0xc3), past_limit = at(kNow + kFuture + 1, 0xc4);
    EXPECT_FALSE(hc->add_header(eq_mtp)) << "time == the median time past";
    EXPECT_TRUE(hc->add_header(above_mtp)) << "the median time past + 1";
    EXPECT_TRUE(hc->add_header(at_limit)) << "now + 7200";
    EXPECT_FALSE(hc->add_header(past_limit)) << "now + 7201";
    EXPECT_FALSE(hc->has_header(x11_hash(eq_mtp)));
    EXPECT_FALSE(hc->has_header(x11_hash(past_limit)));
}

// ── Near the anchor: the least value the median time past can have ─────────
// Within 10 blocks above the anchor the store does not hold all 11 times (the
// anchor entry carries none). With k held the floor is the (k-6)-th smallest
// held time (0-based); with k < 6 there is none; with all 11 it is the median.
TEST(DashHeaderStoreRules, NearTheAnchorTheTimeFloorIsTheLeastPossibleMedian)
{
    constexpr uint32_t A = 34200;
    const int64_t t0 = kNow - 20000;
    // Times of anchor+1 .. anchor+11 (each above the floor its parent gives).
    const int64_t off[11] = {300, 100, 500, 200, 400, 900, 600, 800, 700, 1100, 1000};
    const Anchored base = make_anchored(A, 0, 0, kBits246, t0,
        "00000000000000000000000000000000000000000000000000000000000c0d00");
    Line l = base.line;
    for (int k = 0; k < 11; ++k)
        extend(l, A, t0 + off[k], kBits246, base.params, 0xd00 + k);
    auto hc = cold_store(base.params);
    ASSERT_EQ(hc->add_headers(l.range(A + 1, A + 11)), 11);
    const auto held_mtp = hc->median_time_past_at(l.hash_at(A + 11));
    ASSERT_TRUE(held_mtp.has_value());
    ASSERT_EQ(static_cast<int64_t>(*held_mtp), t0 + 600);

    auto on = [&](uint32_t h, int64_t t, uint32_t salt) {
        return hc->add_header(mine(l.hash_at(h), t, kBits246, base.params.pow_limit, salt));
    };
    // 5 held: no floor, any time is above it.
    EXPECT_TRUE(on(A + 5, t0 + 1, 0xd1)) << "5 of 11 held";
    // 6 held (100 300 500 200 400 900): the smallest.
    EXPECT_FALSE(on(A + 6, t0 + 100, 0xd2));
    EXPECT_TRUE(on(A + 6, t0 + 101, 0xd3)) << "6 of 11 held: above the smallest";
    // 10 held: the 5th smallest of 100..900, 1100 is 500.
    EXPECT_FALSE(on(A + 10, t0 + 500, 0xd4));
    EXPECT_TRUE(on(A + 10, t0 + 501, 0xd5)) << "10 of 11 held: above the 5th smallest";
    // 11 held: the median, 600.
    EXPECT_FALSE(on(A + 11, t0 + 600, 0xd6));
    EXPECT_TRUE(on(A + 11, t0 + 601, 0xd7)) << "11 held: above the median";
}

// ── A cold start from the anchor syncs ─────────────────────────────────────
// 60 headers above the pinned anchor, the DGW bits of their own windows from
// anchor+25 on, and anchor+3 timed 100 s before anchor+2 (a time the full rule
// accepts over a monotone history below the anchor).
TEST(DashHeaderStoreRules, AColdStartFromThePinnedAnchorSyncs)
{
    constexpr uint32_t A = 34200;
    const int64_t t0 = kNow - 61 * 150;
    const Anchored base = make_anchored(A, 0, 0, kBits244, t0,
        "00000000000000000000000000000000000000000000000000000000000c0e00");
    Line l = base.line;
    for (uint32_t k = 1; k <= 60; ++k) {
        int64_t t = t0 + 150 * k;
        if (k == 3) t = t0 + 150 * 2 - 100;
        extend(l, A, t, kBits244, base.params, 0xe00 + k);
    }
    ASSERT_LT(l.at(A + 3).m_timestamp, l.at(A + 2).m_timestamp);
    auto hc = cold_store(base.params);
    ASSERT_EQ(hc->height(), A);
    EXPECT_EQ(hc->add_headers(l.range(A + 1, A + 60)), 60);
    EXPECT_EQ(hc->height(), A + 60);
    ASSERT_TRUE(hc->tip().has_value());
    EXPECT_EQ(hc->tip()->hash, l.hash_at(A + 60));
    EXPECT_EQ(hc->headers_below_work_floor(), 0u);
}

// ── Real mainnet headers still connect ──────────────────────────────────────
// Mainnet blocks 2,516,757 .. 2,516,760 on 2,516,756 pinned as the anchor.
TEST(DashHeaderStoreRules, RealMainnetHeaders2516757To2516760ConnectOnTheirAnchor)
{
    const BlockHeaderType h[5] = {
        parse_header(kDashReplayBlock2516756), parse_header(kDashReplayBlock2516757),
        parse_header(kDashReplayBlock2516758), parse_header(kDashReplayBlock2516759),
        parse_header(kDashReplayBlock2516760)};
    for (int k = 1; k < 5; ++k)
        ASSERT_EQ(h[k].m_previous_block, x11_hash(h[k - 1])) << "fixture link " << k;

    DashChainParams p = make_dash_chain_params_mainnet();
    DashChainParams::Checkpoint cp{};
    cp.height = 2516756;
    cp.hash = x11_hash(h[0]);
    cp.has_header = true;
    cp.hdr_version = h[0].m_version;
    cp.hdr_prev_block = h[0].m_previous_block;
    cp.hdr_merkle_root = h[0].m_merkle_root;
    cp.hdr_time = h[0].m_timestamp;
    cp.hdr_bits = h[0].m_bits;
    cp.hdr_nonce = h[0].m_nonce;
    p.fast_start_checkpoint = cp;
    auto hc = cold_store(p, static_cast<int64_t>(h[4].m_timestamp) + 600);
    ASSERT_EQ(hc->height(), 2516756u);
    EXPECT_EQ(hc->add_headers({h[1], h[2], h[3], h[4]}), 4);
    EXPECT_EQ(hc->height(), 2516760u);
    ASSERT_TRUE(hc->tip().has_value());
    EXPECT_EQ(hc->tip()->hash, x11_hash(h[4]));
}

// ── The work floor over a headers message ──────────────────────────────────
// 160 headers above the anchor: the floor is the work at anchor+16. A branch
// from anchor+4 whose headers reach anchor+15 is below it: not stored, and not
// counted as a bad proof of work. Reaching anchor+16 it is at the floor:
// stored. A branch that reaches the floor only through a header whose proof of
// work misses its bits is refused as a bad proof of work.
TEST(DashHeaderStoreRules, AHeadersMessageBelowTheWorkFloorIsNotStoredAndAtItIsStored)
{
    const Anchored& a = line160();
    const uint32_t A = a.A, F = A + 4;
    auto hc = cold_store(a.params);
    sync_above(*hc, a);
    ASSERT_EQ(hc->height(), A + 160);

    // The branch: the honest bits and times, another merkle root.
    Line br = a.line.upto(F);
    for (uint32_t h = F + 1; h <= A + 16; ++h)
        br.push(mine(br.hash.back(), a.line.at(h).m_timestamp, a.line.at(h).m_bits,
                     a.params.pow_limit, 0xf000 + h));

    EXPECT_EQ(hc->add_headers(br.range(F + 1, A + 15)), 0) << "below the floor";
    for (uint32_t h = F + 1; h <= A + 15; ++h)
        EXPECT_FALSE(hc->has_header(br.hash_at(h))) << "h=A+" << (h - A);
    EXPECT_EQ(hc->headers_below_work_floor(), 1u);
    EXPECT_EQ(hc->headers_bad_proof(), 0u) << "a chain below the floor is not a bad proof of work";
    EXPECT_EQ(hc->height(), A + 160);

    EXPECT_EQ(hc->add_headers(br.range(F + 1, A + 16)), 12) << "at the floor";
    for (uint32_t h = F + 1; h <= A + 16; ++h)
        EXPECT_TRUE(hc->has_header(br.hash_at(h))) << "h=A+" << (h - A);
    EXPECT_EQ(hc->height(), A + 160) << "less work than the tip";

    // Linked headers that claim the floor, one of them without its proof of work.
    Line bad = a.line.upto(F);
    for (uint32_t h = F + 1; h <= A + 16; ++h) {
        BlockHeaderType hd = mine(bad.hash.back(), a.line.at(h).m_timestamp, a.line.at(h).m_bits,
                                  a.params.pow_limit, 0xf800 + h);
        if (h == F + 5)
            while (check_pow(x11_hash(hd), hd.m_bits, a.params.pow_limit)) ++hd.m_nonce;
        bad.push(hd);
    }
    EXPECT_EQ(hc->add_headers(bad.range(F + 1, A + 16)), 0);
    EXPECT_FALSE(hc->has_header(bad.hash_at(F + 1)));
    EXPECT_EQ(hc->headers_below_work_floor(), 2u);
    EXPECT_EQ(hc->headers_bad_proof(), 1u);
}

// ── A one-block fork at the tip ─────────────────────────────────────────────
// Equal work at the tip's height: stored, and the tip stays on the header seen
// first (Dash Core: only more work moves the tip).
TEST(DashHeaderStoreRules, AOneBlockForkAtTheTipIsStored)
{
    const Anchored& a = line160();
    const uint32_t tip = a.A + 160;
    auto hc = cold_store(a.params);
    sync_above(*hc, a);
    const Line upto = a.line.upto(tip - 1);
    const auto sib = mine(a.line.hash_at(tip - 1), a.line.at(tip).m_timestamp + 1,
                          dgw_next(upto, a.params), a.params.pow_limit, 0x5ab);
    ASSERT_EQ(get_block_proof(sib.m_bits), get_block_proof(a.line.at(tip).m_bits));
    int changes = 0;
    hc->set_on_tip_changed([&changes](const uint256&, uint32_t, const uint256&, uint32_t, bool) {
        ++changes;
    });
    EXPECT_TRUE(hc->add_header(sib));
    EXPECT_TRUE(hc->has_header(x11_hash(sib)));
    EXPECT_EQ(hc->height(), tip);
    EXPECT_EQ(hc->tip()->hash, a.line.hash_at(tip)) << "the header seen first stays the tip";
    EXPECT_EQ(changes, 0) << "no tip change, so no work on the second header";
    EXPECT_EQ(hc->headers_below_work_floor(), 0u);
}

// ── A verified ChainLock decides between two headers at one height ─────────
// Two headers of equal work at the tip's height: the one seen first is the
// tip. A ChainLock the caller verified (apply_verified_chainlock) for the
// other one moves the tip to it, once, as a branch switch; a header that is
// not on the locked block's chain no longer takes the tip, whatever its work.

namespace {

struct TipChange {
    uint256 old_tip;
    uint32_t old_height{0};
    uint256 new_tip;
    uint32_t new_height{0};
    bool was_reorg{false};
};

struct TwoAtOneHeight {
    const Anchored& a = line160();
    const uint32_t tip = a.A + 160;
    std::unique_ptr<HeaderChain> hc;
    BlockHeaderType sib;            // the second header at `tip`
    uint256 first, second;          // their hashes
    std::vector<TipChange> changes;

    TwoAtOneHeight()
    {
        hc = cold_store(a.params);
        sync_above(*hc, a);
        const Line upto = a.line.upto(tip - 1);
        sib = mine(a.line.hash_at(tip - 1), a.line.at(tip).m_timestamp + 1,
                   dgw_next(upto, a.params), a.params.pow_limit, 0x5ac);
        first = a.line.hash_at(tip);
        second = x11_hash(sib);
        hc->set_on_tip_changed([this](const uint256& ot, uint32_t oh, const uint256& nt,
                                      uint32_t nh, bool r) {
            changes.push_back({ot, oh, nt, nh, r});
        });
    }

    // A header on `parent` (at height h - 1) with the DGW bits of `line`'s
    // window, `line` ending at `parent`.
    BlockHeaderType child_of(const Line& line, int64_t time, uint32_t salt) const
    {
        return mine(line.hash.back(), time, dgw_next(line, a.params), a.params.pow_limit, salt);
    }

    Line line_through_second() const
    {
        Line l = a.line.upto(tip - 1);
        l.push(sib);
        return l;
    }
};

}  // namespace

TEST(DashHeaderStoreRules, ChainLockMovesTheTipToTheLockedHeaderSeenSecond)
{
    TwoAtOneHeight t;
    ASSERT_TRUE(t.hc->add_header(t.sib));
    ASSERT_EQ(t.hc->tip()->hash, t.first);
    ASSERT_TRUE(t.changes.empty());

    EXPECT_TRUE(t.hc->apply_verified_chainlock(t.tip, t.second));
    EXPECT_EQ(t.hc->tip()->hash, t.second);
    EXPECT_EQ(t.hc->height(), t.tip);
    ASSERT_TRUE(t.hc->get_header_by_height(t.tip).has_value());
    EXPECT_EQ(t.hc->get_header_by_height(t.tip)->hash, t.second) << "the height index follows";
    ASSERT_EQ(t.changes.size(), 1u) << "one tip change: the work is re-issued on it";
    EXPECT_EQ(t.changes[0].old_tip, t.first);
    EXPECT_EQ(t.changes[0].new_tip, t.second);
    EXPECT_EQ(t.changes[0].new_height, t.tip);
    EXPECT_TRUE(t.changes[0].was_reorg) << "a branch switch: the list of the old block is dropped";

    // The same lock again changes nothing.
    EXPECT_FALSE(t.hc->apply_verified_chainlock(t.tip, t.second));
    EXPECT_EQ(t.changes.size(), 1u);

    // A child of the header seen first has more work than the tip, and it is
    // not on the locked block's chain: it is stored and does not take the tip.
    const auto c1 = t.child_of(t.a.line, t.a.line.at(t.tip).m_timestamp + 157, 0x5ad);
    EXPECT_TRUE(t.hc->add_header(c1));
    EXPECT_TRUE(t.hc->has_header(x11_hash(c1)));
    EXPECT_EQ(t.hc->tip()->hash, t.second);
    EXPECT_EQ(t.changes.size(), 1u);

    // A child of the locked header takes it.
    const auto c2 = t.child_of(t.line_through_second(), t.sib.m_timestamp + 157, 0x5ae);
    EXPECT_TRUE(t.hc->add_header(c2));
    EXPECT_EQ(t.hc->tip()->hash, x11_hash(c2));
    ASSERT_EQ(t.changes.size(), 2u);
    EXPECT_FALSE(t.changes[1].was_reorg);
}

TEST(DashHeaderStoreRules, ChainLockOnTheTipMovesNothing)
{
    TwoAtOneHeight t;
    ASSERT_TRUE(t.hc->add_header(t.sib));
    EXPECT_FALSE(t.hc->apply_verified_chainlock(t.tip, t.first));
    EXPECT_EQ(t.hc->tip()->hash, t.first);
    EXPECT_TRUE(t.changes.empty());
    ASSERT_TRUE(t.hc->chainlock().has_value());
    EXPECT_EQ(t.hc->chainlock()->hash, t.first);

    // Another block at the locked height changes nothing either.
    EXPECT_FALSE(t.hc->apply_verified_chainlock(t.tip, t.second));
    EXPECT_EQ(t.hc->chainlock()->hash, t.first);
    EXPECT_EQ(t.hc->tip()->hash, t.first);

    // A child of the other header is stored and does not take the tip.
    const auto c = t.child_of(t.line_through_second(), t.sib.m_timestamp + 157, 0x5af);
    EXPECT_TRUE(t.hc->add_header(c));
    EXPECT_TRUE(t.hc->has_header(x11_hash(c)));
    EXPECT_EQ(t.hc->tip()->hash, t.first);
    EXPECT_TRUE(t.changes.empty());

    // A lock below the one held changes nothing.
    EXPECT_FALSE(t.hc->apply_verified_chainlock(t.tip - 1, t.a.line.hash_at(t.tip - 1)));
    EXPECT_EQ(t.hc->chainlock()->height, t.tip);
}

TEST(DashHeaderStoreRules, ChainLockBeforeItsHeaderMovesTheTipWhenTheHeaderArrives)
{
    TwoAtOneHeight t;
    EXPECT_FALSE(t.hc->apply_verified_chainlock(t.tip, t.second)) << "its header is not held yet";
    EXPECT_EQ(t.hc->tip()->hash, t.first);
    EXPECT_TRUE(t.changes.empty());

    EXPECT_TRUE(t.hc->add_header(t.sib));
    EXPECT_EQ(t.hc->tip()->hash, t.second);
    ASSERT_EQ(t.changes.size(), 1u);
    EXPECT_EQ(t.changes[0].old_tip, t.first);
    EXPECT_EQ(t.changes[0].new_tip, t.second);
    EXPECT_TRUE(t.changes[0].was_reorg);
}

// ── A fork within 144 blocks of the tip is judged by DGW ───────────────────
// From anchor+150 (10 below the tip, above the work floor): its window's DGW
// bits are accepted, pow_limit bits are refused.
TEST(DashHeaderStoreRules, AForkWithin144BlocksOfTheTipIsJudgedByDgw)
{
    const Anchored& a = line160();
    const uint32_t F = a.A + 150;
    auto hc = cold_store(a.params);
    sync_above(*hc, a);
    const Line upto = a.line.upto(F);
    const int64_t t = a.line.at(F + 1).m_timestamp;
    const auto easy = mine(a.line.hash_at(F), t, a.params.pow_limit.GetCompact(), a.params.pow_limit, 0x9a);
    const auto own = mine(a.line.hash_at(F), t, dgw_next(upto, a.params), a.params.pow_limit, 0x9b);
    EXPECT_FALSE(hc->add_header(easy)) << "pow_limit bits on a fork 10 below the tip";
    EXPECT_FALSE(hc->has_header(x11_hash(easy)));
    EXPECT_TRUE(hc->add_header(own)) << "its own window's DGW bits";
    EXPECT_TRUE(hc->has_header(x11_hash(own)));
    EXPECT_EQ(hc->headers_below_work_floor(), 0u);
    EXPECT_EQ(hc->height(), a.A + 160);
}

// ── Above anchor+24 the time rules bound a branch's DGW walk-down ──────────
// A branch from anchor+25 (1 below the tip, target 2^241, 128x below
// pow_limit) with the DGW bits of its own windows:
//   1. +450 s a header until now + 7200: stored; the first header past now +
//      7200 is refused and nothing after it is stored;
//   2. then 1 in 3 at now + 7200 and the rest one second above the median time
//      past: stored, and the target stays at most 8x the chain's (it does not
//      reach pow_limit) and turns back;
//   3. a branch that alternates a later time with a time 3000 s before the fork
//      point: its first early header is refused (not above the median time
//      past) and nothing after it is stored.
TEST(DashHeaderStoreRules, AboveTheAnchorWindowTheTimeRulesBoundABranchWalkDown)
{
    const Anchored& a = line26();
    const uint32_t A = a.A, F = A + 25;
    const uint256 t0 = target_of(kBits241);
    auto hc = cold_store(a.params);
    sync_above(*hc, a);
    ASSERT_EQ(hc->height(), A + 26);
    const std::size_t held = hc->size();

    // 1. The climb.
    Line br = a.line.upto(F);
    std::size_t first_past = 0;
    while (true) {
        const int64_t t = static_cast<int64_t>(br.hdr.back().m_timestamp) + 450;
        extend(br, A, t, kBits241, a.params, 0x1000 + br.top());
        if (t > kNow + kFuture) {
            if (first_past == 0) first_past = br.hdr.size() - 1;
            if (br.hdr.size() - 1 >= first_past + 2) break;
        }
    }
    const uint32_t refused_h = br.base + static_cast<uint32_t>(first_past);
    const int stored = static_cast<int>(refused_h - (F + 1));
    ASSERT_GE(stored, 12);
    EXPECT_EQ(hc->add_headers(br.range(F + 1, br.top())), stored);
    for (uint32_t h = F + 1; h <= br.top(); ++h)
        EXPECT_EQ(hc->has_header(br.hash_at(h)), h < refused_h) << "climb h=A+" << (h - A);
    EXPECT_EQ(hc->size(), held + static_cast<std::size_t>(stored));

    // 2. At the ceiling: 1 in 3 at now + 7200, the rest just above the median.
    Line cont = br.upto(refused_h - 1);
    for (int k = 0; k < 24; ++k) {
        const int64_t t = (k % 3 == 0) ? kNow + kFuture : mtp_of(cont) + 1;
        extend(cont, A, t, kBits241, a.params, 0x2000 + k);
    }
    EXPECT_EQ(hc->add_headers(cont.range(refused_h, cont.top())), 24);
    uint256 max_target = t0;
    for (uint32_t h = F + 1; h <= cont.top(); ++h) {
        ASSERT_TRUE(hc->has_header(cont.hash_at(h))) << "h=A+" << (h - A);
        const uint256 tg = target_of(cont.at(h).m_bits);
        if (tg > max_target) max_target = tg;
    }
    uint256 eight = t0;
    eight *= 8u;
    EXPECT_TRUE(max_target <= eight) << "the walk-down is bounded: max target "
                                     << max_target.GetHex() << " > 8x " << t0.GetHex();
    EXPECT_TRUE(max_target < a.params.pow_limit);
    EXPECT_TRUE(target_of(cont.hdr.back().m_bits) < max_target) << "the target turns back";

    // 3. Alternating times.
    Line alt = a.line.upto(F);
    const int64_t fork_time = a.line.at(F).m_timestamp;
    int64_t late = fork_time;
    for (int k = 0; k < 4; ++k) {
        int64_t t;
        if (k % 2 == 0) {
            late += 900;
            t = late;
        } else {
            t = fork_time - 3000;
        }
        extend(alt, A, t, kBits241, a.params, 0x3000 + k);
    }
    ASSERT_LE(static_cast<int64_t>(alt.at(F + 2).m_timestamp), mtp_of(alt.upto(F + 1)));
    EXPECT_EQ(hc->add_headers(alt.range(F + 1, alt.top())), 1);
    EXPECT_TRUE(hc->has_header(alt.hash_at(F + 1)));
    for (uint32_t h = F + 2; h <= alt.top(); ++h)
        EXPECT_FALSE(hc->has_header(alt.hash_at(h))) << "alternating h=A+" << (h - A);
}

// ── Testnet has no work floor ───────────────────────────────────────────────
// 160 headers on a genesis stub at pow_limit; a 3-header branch from height 5
// is far below the work a mainnet floor would ask: stored under testnet rules,
// refused under mainnet rules.
TEST(DashHeaderStoreRules, OnTestnetABranchBelowTheMainnetWorkFloorIsStored)
{
    const DashChainParams tn = testnet_rules();
    const uint32_t bits = tn.pow_limit.GetCompact();
    Line l;
    l.base = 0;
    l.hdr.emplace_back();   // the genesis stub's place (its hash is the params')
    l.hash.push_back(tn.genesis_hash);
    for (uint32_t h = 1; h <= 160; ++h)
        l.push(mine(l.hash.back(), kNow - 60 - (160 - h) * 150, bits, tn.pow_limit, h));
    Line br = l.upto(5);
    for (uint32_t h = 6; h <= 8; ++h)
        br.push(mine(br.hash.back(), l.at(h).m_timestamp + 1, bits, tn.pow_limit, 0x700 + h));

    for (const bool testnet : {true, false}) {
        auto hc = cold_store(testnet ? tn : mainnet_rules());
        ASSERT_EQ(hc->add_headers(l.range(1, 160)), 160) << "testnet=" << testnet;
        EXPECT_EQ(hc->add_headers(br.range(6, 8)), testnet ? 3 : 0) << "testnet=" << testnet;
        EXPECT_EQ(hc->has_header(br.hash_at(6)), testnet);
        EXPECT_EQ(hc->headers_below_work_floor(), testnet ? 0u : 1u);
        EXPECT_EQ(hc->height(), 160u);
    }
}

namespace {
// Every log message written while it lives, as text (message only).
class LogCapture {
public:
    LogCapture()
    {
        auto backend = boost::make_shared<boost::log::sinks::text_ostream_backend>();
        backend->add_stream(os_);
        backend->auto_flush(true);
        sink_ = boost::make_shared<Sink>(backend);
        sink_->set_formatter(boost::log::expressions::stream << boost::log::expressions::smessage);
        boost::log::core::get()->add_sink(sink_);
    }
    ~LogCapture() { boost::log::core::get()->remove_sink(sink_); }
    LogCapture(const LogCapture&) = delete;
    LogCapture& operator=(const LogCapture&) = delete;
    // The captured lines that start with `prefix`.
    std::vector<std::string> lines(const std::string& prefix)
    {
        sink_->flush();
        std::string t;
        {
            auto backend = sink_->locked_backend();
            t = os_->str();
        }
        std::vector<std::string> out;
        std::istringstream in(t);
        for (std::string l; std::getline(in, l);)
            if (l.rfind(prefix, 0) == 0) out.push_back(l);
        return out;
    }

private:
    using Sink = boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>;
    boost::shared_ptr<std::ostringstream> os_ = boost::make_shared<std::ostringstream>();
    boost::shared_ptr<Sink> sink_;
};
} // namespace

// ── init() states the active rules, once ───────────────────────────────────
// Mainnet: the work floor, the anchor, the DGW window and the time rules;
// --header-dgw-log-only adds that a mismatch is logged only; testnet: no
// work floor, no anchor, DGW logged only.
TEST(DashHeaderStoreRules, InitLogsTheActiveRulesOnce)
{
    const std::string prefix = "[EMB-DASH] header store rules: ";
    {
        LogCapture cap;
        HeaderChain hc(make_dash_chain_params_mainnet(), "");
        ASSERT_TRUE(hc.init());
        const auto got = cap.lines(prefix);
        ASSERT_EQ(got.size(), 1u);
        EXPECT_EQ(got[0], "[EMB-DASH] header store rules: work floor 144 blocks (min_chain_work 0),"
                          " parent at or above the anchor h=2563800, DGW window fully held,"
                          " time > MTP and <= now+7200 s");
        hc.add_headers({});
        EXPECT_EQ(cap.lines(prefix).size(), 1u) << "once per start";
    }
    {
        LogCapture cap;
        HeaderChain hc(make_dash_chain_params_mainnet(), "");
        hc.set_refuse_dgw_mismatch(false);
        ASSERT_TRUE(hc.init());
        const auto got = cap.lines(prefix);
        ASSERT_EQ(got.size(), 1u);
        EXPECT_EQ(got[0], "[EMB-DASH] header store rules: work floor 144 blocks (min_chain_work 0),"
                          " parent at or above the anchor h=2563800, DGW window fully held,"
                          " mismatch logged only, time > MTP and <= now+7200 s");
    }
    {
        LogCapture cap;
        HeaderChain hc(make_dash_chain_params_testnet(), "");
        ASSERT_TRUE(hc.init());
        const auto got = cap.lines(prefix);
        ASSERT_EQ(got.size(), 1u);
        EXPECT_EQ(got[0], "[EMB-DASH] header store rules: work floor off, no anchor,"
                          " DGW logged only, time > MTP and <= now+7200 s");
    }
}

// Timing, run by hand (disabled in the suite): a verified ChainLock on the
// header seen second at the tip height, on a store of N headers loaded from
// LevelDB as at a start (C2POOL_DASH_HC_BENCH_N, default 2,600,000). Prints
// how long apply_verified_chainlock holds the store lock: the scan for the
// most-work header on the locked block's chain, the tip move with its height
// index re-pointed from the fork point, and the tip write.
//   test_dash_header_chain --gtest_also_run_disabled_tests \
//       --gtest_filter='*ChainLockOnALargeStoreTiming*'
TEST(DashHeaderStoreRules, DISABLED_ChainLockOnALargeStoreTiming)
{
    uint32_t n = 2'600'000;
    if (const char* v = std::getenv("C2POOL_DASH_HC_BENCH_N")) n = static_cast<uint32_t>(std::strtoul(v, nullptr, 10));
    ASSERT_GE(n, 100u);
    namespace fs = std::filesystem;
    const fs::path dir = fs::temp_directory_path()
                       / ("c2pool-dash-hc-bench-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    fs::remove_all(dir);
    using clock = std::chrono::steady_clock;
    const auto ms = [](clock::time_point a, clock::time_point b) {
        return std::chrono::duration<double, std::milli>(b - a).count();
    };

    // The store: one line of N headers, heights 0..N-1, 150 s apart, and a
    // second header of equal work at the tip height.
    uint256 tip, second;
    const auto w0 = clock::now();
    {
        core::LevelDBStore db(dir.string(), core::LevelDBOptions{});
        ASSERT_TRUE(db.open());
        const auto put = [](core::LevelDBStore::BatchWriter& batch, const IndexEntry& e) {
            auto packed = pack(e);
            std::vector<uint8_t> data(reinterpret_cast<const uint8_t*>(packed.data()),
                                      reinterpret_cast<const uint8_t*>(packed.data()) + packed.size());
            std::string key = "h";
            key.append(reinterpret_cast<const char*>(e.hash.data()), 32);
            batch.put(key, data);
        };
        uint256 prev;
        for (uint32_t from = 0; from < n; from += 200'000) {
            auto batch = db.create_batch();
            const uint32_t to = std::min<uint32_t>(n, from + 200'000);
            for (uint32_t i = from; i < to; ++i) {
                IndexEntry e;
                e.header.m_version        = 0x20000000u;
                e.header.m_previous_block = prev;
                e.header.m_timestamp      = 1'400'000'000u + 150u * i;
                e.header.m_bits           = kBits244;
                e.header.m_nonce          = i;
                e.hash       = x11_hash(e.header);
                e.height     = i;
                e.chain_work = uint256(static_cast<uint64_t>(i) + 1);
                e.prev_hash  = prev;
                e.status     = HEADER_VALID_TREE;
                put(batch, e);
                if (i + 1 == n) {
                    tip = e.hash;
                    IndexEntry s = e;
                    s.header.m_nonce = 0xffffffffu;
                    s.hash = x11_hash(s.header);
                    put(batch, s);
                    second = s.hash;
                }
                prev = e.hash;
            }
            if (to == n)
                batch.put("tip", std::vector<uint8_t>(tip.data(), tip.data() + 32));
            ASSERT_TRUE(batch.commit_sync());
        }
    }
    const auto w1 = clock::now();

    DashChainParams p = make_dash_chain_params_mainnet();
    p.fast_start_checkpoint.reset();
    {
        HeaderChain hc(p, dir.string());
        const auto l0 = clock::now();
        ASSERT_TRUE(hc.init());
        const auto l1 = clock::now();
        ASSERT_EQ(hc.height(), n - 1);
        ASSERT_EQ(hc.tip()->hash, tip);
        ASSERT_TRUE(hc.has_header(second));

        const auto a0 = clock::now();
        const bool moved = hc.apply_verified_chainlock(n - 1, second);
        const auto a1 = clock::now();
        EXPECT_TRUE(moved);
        EXPECT_EQ(hc.tip()->hash, second);

        // The same lock again: held, on the chain, nothing to scan.
        const auto b0 = clock::now();
        EXPECT_FALSE(hc.apply_verified_chainlock(n - 1, second));
        const auto b1 = clock::now();

        std::printf("[BENCH] headers=%u store_write_ms=%.0f load_ms=%.0f "
                    "chainlock_move_ms=%.1f chainlock_repeat_ms=%.3f\n",
                    n + 1, ms(w0, w1), ms(l0, l1), ms(a0, a1), ms(b0, b1));
        RecordProperty("chainlock_move_ms", std::to_string(ms(a0, a1)));
    }
    fs::remove_all(dir);
}
