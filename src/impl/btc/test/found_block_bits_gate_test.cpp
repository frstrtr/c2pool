// SPDX-License-Identifier: AGPL-3.0-or-later
// Found-block relay uses the network's bits for the block's parent (BTC).
//
// The found-block hook rebuilds a block-solving share's block, relays it to
// the coin network (embedded P2P to the coin peer + bitcoind submitblock) and
// records it. It fires only when the share's header bits are the bits the
// network requires after its parent block, as our BTC header chain computes
// them (ShareTracker::m_expected_block_bits -> HeaderChain::expected_bits_after,
// parent at most FOUND_BLOCK_MAX_PARENT_DEPTH below the tip). Other bits, a
// parent the header chain cannot answer for, or no header chain at all:
// nothing is rebuilt, relayed or recorded. Both fire points go through
// ShareTracker::fire_block_found_checked: the verify path (attempt_verify ->
// check_verified_block_solution) and the chain scan (scan_chain_for_blocks).
// The rebuilt block is checked once more before either sink
// (make_won_block_relay_check -> coin::won_block_relay_check).
//
// Driven through the REAL btc::ShareTracker, a REAL btc::coin::HeaderChain (in
// memory) and the REAL make_on_block_found dispatcher; hooks, oracles and sinks
// are counting fakes. No network.
//
// Built in the btc_share_test target.

#include <cctype>
#include <concepts>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <map>
#include <optional>
#include <regex>
#include <span>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/target_utils.hpp>
#include <core/uint256.hpp>
#include <impl/btc/share.hpp>
#include <impl/btc/share_tracker.hpp>
#include <impl/btc/found_block_oracle.hpp>
#include <impl/btc/coin/header_chain.hpp>
#include <impl/btc/coin/won_block_dispatch.hpp>
#include <impl/btc/coin/won_block_relay_check.hpp>

#ifndef BTC_SHARE_TRACKER_SRC
#error "BTC_SHARE_TRACKER_SRC must be defined by CMake"
#endif
#ifndef BTC_MAIN_SRC
#error "BTC_MAIN_SRC must be defined by CMake"
#endif

namespace {

uint256 hx(const std::string& tail)
{
    uint256 v;
    v.SetHex(std::string(64 - tail.size(), '0') + tail);
    return v;
}

uint256 hn(uint64_t n)
{
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%llx", static_cast<unsigned long long>(n));
    return hx(buf);
}

constexpr uint32_t kShareBits   = 0x1e0fffff;
constexpr uint32_t kBlockBits   = 0x17034219;   // the network's bits after kParentBlock
constexpr uint32_t kEasyBits    = 0x207fffff;
constexpr uint32_t kHeaderTime  = 1792690954;
const uint256 kParentBlock   = hx("b7c0c001");
const uint256 kUnknownParent = hx("b7c0cbad");

void add_share(btc::ShareTracker& t, const uint256& h, const uint256& prev,
               const uint256& parent_block, uint32_t header_bits,
               uint32_t header_time = kHeaderTime)
{
    auto* sh = new btc::MergedMiningShare();
    sh->m_hash = h;
    sh->m_prev_hash = prev;
    sh->m_desired_version = 36;
    sh->m_bits = kShareBits;
    sh->m_max_bits = kShareBits;
    sh->m_min_header.m_version = 0x20000000;
    sh->m_min_header.m_previous_block = parent_block;
    sh->m_min_header.m_bits = header_bits;
    sh->m_min_header.m_timestamp = header_time;
    btc::ShareType st;
    st = sh;
    t.add(st);
}

uint256 pow_meeting(uint32_t bits) { return chain::bits_to_target(bits); }

struct OracleCall { uint256 prev_block; int64_t block_time; };

void bind_model_oracle(btc::ShareTracker& t, std::vector<OracleCall>& calls)
{
    t.m_expected_block_bits = [&calls](const uint256& prev_block, int64_t block_time)
        -> std::optional<uint32_t> {
        calls.push_back({prev_block, block_time});
        if (prev_block == kParentBlock) return kBlockBits;
        return std::nullopt;
    };
}

void bind_counting_hook(btc::ShareTracker& t, std::vector<uint256>& fired)
{
    t.set_on_block_found([&fired](const uint256& h) { fired.push_back(h); });
}

std::string read_text(const std::string& path)
{
    std::ifstream in(path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// Source text with // and /* */ comments removed (string literals kept).
std::string strip_comments(const std::string& s)
{
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '"') {
            out += s[i++];
            while (i < s.size() && s[i] != '"') {
                if (s[i] == '\\' && i + 1 < s.size()) out += s[i++];
                out += s[i++];
            }
            if (i < s.size()) out += s[i];
        } else if (s.compare(i, 2, "//") == 0) {
            while (i < s.size() && s[i] != '\n') ++i;
            out += '\n';
        } else if (s.compare(i, 2, "/*") == 0) {
            i += 2;
            while (i + 1 < s.size() && s.compare(i, 2, "*/") != 0) ++i;
            ++i;
        } else {
            out += s[i];
        }
    }
    return out;
}

size_t count_of(const std::string& hay, const std::string& needle)
{
    size_t n = 0;
    for (size_t p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + 1)) ++n;
    return n;
}

std::string function_body(const std::string& code, const std::string& sig)
{
    const size_t at = code.find(sig);
    if (at == std::string::npos) return {};
    const size_t open = code.find('{', at);
    if (open == std::string::npos) return {};
    int depth = 0;
    for (size_t i = open; i < code.size(); ++i) {
        if (code[i] == '{') ++depth;
        else if (code[i] == '}' && --depth == 0) return code.substr(open, i - open + 1);
    }
    return {};
}

} // namespace

// ── the verdict table ───────────────────────────────────────────────────────

TEST(BtcFoundBlock, FoundBlockBitsVerdicts)
{
    using btc::FoundBlockBits;
    struct Row { uint32_t bits; bool have_oracle; std::optional<uint32_t> expected;
                 FoundBlockBits verdict; bool fires; };
    const Row rows[] = {
        {kBlockBits, true,  kBlockBits,   FoundBlockBits::Match,         true},
        {kEasyBits,  true,  kBlockBits,   FoundBlockBits::Mismatch,      false},
        {0x16034219, true,  kBlockBits,   FoundBlockBits::Mismatch,      false},
        {kBlockBits, true,  std::nullopt, FoundBlockBits::UnknownParent, false},
        {kBlockBits, false, std::nullopt, FoundBlockBits::NoOracle,      false},
        {kBlockBits, false, kBlockBits,   FoundBlockBits::NoOracle,      false},
    };
    for (const auto& r : rows) {
        const auto v = btc::found_block_bits(r.bits, r.have_oracle, r.expected);
        EXPECT_EQ(v, r.verdict);
        EXPECT_EQ(btc::found_block_may_fire(v), r.fires);
    }
    // BTC relays on Match only.
    EXPECT_FALSE(btc::found_block_may_fire(FoundBlockBits::NoOracle));
    EXPECT_EQ(btc::FOUND_BLOCK_MAX_PARENT_DEPTH, 6u);
}

// ── the verify path (attempt_verify -> check_verified_block_solution) ──────

TEST(BtcFoundBlock, BlockAtTheNetworksBitsIsRelayed)
{
    btc::ShareTracker t;
    std::vector<OracleCall> calls;
    std::vector<uint256> fired;
    bind_model_oracle(t, calls);
    bind_counting_hook(t, fired);
    const uint256 h = hn(0xA001);
    add_share(t, h, uint256(), kParentBlock, kBlockBits);

    EXPECT_TRUE(t.check_verified_block_solution(h, pow_meeting(kBlockBits)));
    ASSERT_EQ(fired.size(), 1u);
    EXPECT_EQ(fired[0], h);
    EXPECT_TRUE(t.chain.get_index(h)->is_block_solution);
    ASSERT_EQ(calls.size(), 1u);
    EXPECT_EQ(calls[0].prev_block, kParentBlock) << "the oracle is asked about the share's own parent";
    EXPECT_EQ(calls[0].block_time, static_cast<int64_t>(kHeaderTime)) << "at the share's header time";

    const uint256 miss = hn(0xA002);
    add_share(t, miss, uint256(), kParentBlock, kBlockBits);
    EXPECT_FALSE(t.check_verified_block_solution(miss, pow_meeting(kBlockBits) + uint256(1)));
    EXPECT_EQ(fired.size(), 1u);
    EXPECT_EQ(calls.size(), 1u);
    EXPECT_FALSE(t.chain.get_index(miss)->is_block_solution);
}

TEST(BtcFoundBlock, BlockAtOtherThanTheNetworksBitsIsNotRelayed)
{
    btc::ShareTracker t;
    std::vector<OracleCall> calls;
    std::vector<uint256> fired;
    bind_model_oracle(t, calls);
    bind_counting_hook(t, fired);
    const uint256 easy = hn(0xB001), hard = hn(0xB002);
    add_share(t, easy, uint256(), kParentBlock, kEasyBits);
    add_share(t, hard, uint256(), kParentBlock, 0x16034219);

    EXPECT_FALSE(t.check_verified_block_solution(easy, pow_meeting(kEasyBits)));
    EXPECT_FALSE(t.check_verified_block_solution(hard, pow_meeting(0x16034219)));
    EXPECT_TRUE(fired.empty());
    EXPECT_EQ(calls.size(), 2u);
    EXPECT_TRUE(t.chain.get_index(easy)->is_block_solution);
    EXPECT_TRUE(t.chain.get_index(hard)->is_block_solution);
}

TEST(BtcFoundBlock, BlockOnAParentTheOracleCannotAnswerIsNotRelayed)
{
    btc::ShareTracker t;
    std::vector<OracleCall> calls;
    std::vector<uint256> fired;
    bind_model_oracle(t, calls);
    bind_counting_hook(t, fired);
    const uint256 h = hn(0xC001);
    add_share(t, h, uint256(), kUnknownParent, kBlockBits);

    EXPECT_FALSE(t.check_verified_block_solution(h, pow_meeting(kBlockBits)));
    EXPECT_TRUE(fired.empty());
    ASSERT_EQ(calls.size(), 1u);
    EXPECT_EQ(calls[0].prev_block, kUnknownParent);
}

TEST(BtcFoundBlock, BlockWithNoHeaderChainBoundIsNotRelayed)
{
    btc::ShareTracker t;
    std::vector<uint256> fired;
    bind_counting_hook(t, fired);
    ASSERT_FALSE(static_cast<bool>(t.m_expected_block_bits));
    const uint256 h = hn(0xD001);
    add_share(t, h, uint256(), kParentBlock, kBlockBits);

    EXPECT_FALSE(t.check_verified_block_solution(h, pow_meeting(kBlockBits)));
    EXPECT_TRUE(fired.empty());
}

// The hook is private: nothing outside the tracker can call it (or set it
// other than through set_on_block_found).
template <class T>
concept HookIsPublic = requires(T& t) { t.m_on_block_found; };
static_assert(!HookIsPublic<btc::ShareTracker>,
              "m_on_block_found must stay private: only fire_block_found_checked calls it");

// Inside the tracker the hook is named only where it is declared, set, tested
// and called once by fire_block_found_checked.
TEST(BtcFoundBlock, EveryFirePointGoesThroughTheCheck)
{
    const std::string code = strip_comments(read_text(BTC_SHARE_TRACKER_SRC));
    ASSERT_FALSE(code.empty());
    const std::string verify = function_body(code, "bool attempt_verify(const uint256& share_hash)");
    ASSERT_FALSE(verify.empty());
    EXPECT_NE(verify.find("check_verified_block_solution(share_hash, pow_hash)"), std::string::npos);
    const std::string scan = function_body(code, "void scan_chain_for_blocks(const uint256& tip, int max_shares)");
    ASSERT_FALSE(scan.empty());
    EXPECT_NE(scan.find("fire_block_found_checked("), std::string::npos);
    const std::string checked = function_body(code, "bool fire_block_found_checked(");
    EXPECT_EQ(count_of(checked, "m_on_block_found("), 1u);
    const std::regex name("\\bm_on_block_found\\b");
    EXPECT_EQ(std::distance(std::sregex_iterator(code.begin(), code.end(), name),
                            std::sregex_iterator()), 6)
        << "m_on_block_found is named outside its declaration, setter, tests and the "
           "one call in fire_block_found_checked";
}

// ── the chain scan path (scan_chain_for_blocks) ────────────────────────────

TEST(BtcFoundBlock, ChainScanRelaysOnlyAtTheNetworksBits)
{
    btc::ShareTracker t;
    std::vector<OracleCall> calls;
    std::vector<uint256> fired;
    bind_model_oracle(t, calls);
    bind_counting_hook(t, fired);
    const uint256 s1 = hn(0xE001), s2 = hn(0xE002), s3 = hn(0xE003), s4 = hn(0xE004);
    add_share(t, s1, uint256(), kParentBlock, kBlockBits);
    add_share(t, s2, s1, kParentBlock, kEasyBits);
    add_share(t, s3, s2, kUnknownParent, kBlockBits);
    add_share(t, s4, s3, kParentBlock, kBlockBits);
    t.chain.get_index(s1)->pow_hash = pow_meeting(kBlockBits);
    t.chain.get_index(s2)->pow_hash = pow_meeting(kEasyBits);
    t.chain.get_index(s3)->pow_hash = pow_meeting(kBlockBits);
    t.chain.get_index(s4)->pow_hash = pow_meeting(kBlockBits) + uint256(1);

    t.scan_chain_for_blocks(s4, 10);
    ASSERT_EQ(fired.size(), 1u);
    EXPECT_EQ(fired[0], s1);
    EXPECT_EQ(calls.size(), 3u);   // s3, s2, s1; s4 is no block
    bool asked_s1 = false;
    for (const auto& c : calls)
        if (c.prev_block == kParentBlock && c.block_time == static_cast<int64_t>(kHeaderTime))
            asked_s1 = true;
    EXPECT_TRUE(asked_s1);
    for (const auto& h : {s1, s2, s3})
        EXPECT_TRUE(t.chain.get_index(h)->is_block_solution);
    EXPECT_FALSE(t.chain.get_index(s4)->is_block_solution);

    btc::ShareTracker u;
    std::vector<uint256> fired_u;
    bind_counting_hook(u, fired_u);
    add_share(u, s1, uint256(), kParentBlock, kBlockBits);
    u.chain.get_index(s1)->pow_hash = pow_meeting(kBlockBits);
    u.scan_chain_for_blocks(s1, 10);
    EXPECT_TRUE(fired_u.empty());
}

// ── the header chain oracle ────────────────────────────────────────────────

namespace {

constexpr uint32_t kInterval = 32;                       // retarget period, blocks
constexpr uint32_t kSpacing  = 8;                        // target spacing, seconds
constexpr uint32_t kK        = 400;                      // retarget period index
constexpr uint32_t kSeedH    = kInterval * kK - 10;      // checkpoint height
constexpr uint32_t kT0       = 1700000000;
constexpr uint32_t kChainBits = 0x1f7fffff;

btc::coin::BlockHeaderType make_header(const uint256& prev, uint32_t time, uint32_t bits,
                                       uint32_t nonce = 0)
{
    btc::coin::BlockHeaderType hdr;
    hdr.m_version = 0x20000000;
    hdr.m_previous_block = prev;
    hdr.m_merkle_root = hn(0x5eed0000ull + time);
    hdr.m_timestamp = time;
    hdr.m_bits = bits;
    hdr.m_nonce = nonce;
    return hdr;
}

// Mainnet rules with an easy pow limit and a short retarget period, so a test
// can solve its headers.
btc::coin::BTCChainParams easy_mainnet()
{
    auto p = btc::coin::BTCChainParams::mainnet();
    p.pow_limit.SetHex("7fffff0000000000000000000000000000000000000000000000000000000000");
    p.target_spacing = kSpacing;
    p.target_timespan = kInterval * kSpacing;
    return p;
}

// make_header with the first nonce from `nonce` on whose hash meets `bits`.
btc::coin::BlockHeaderType solved_header(const uint256& prev, uint32_t time, uint32_t bits,
                                         uint32_t nonce = 0)
{
    auto hdr = make_header(prev, time, bits, nonce);
    while (!(btc::coin::block_hash(hdr) <= chain::bits_to_target(bits))) ++hdr.m_nonce;
    return hdr;
}

// A mainnet header chain from a checkpoint seed at kSeedH through one full
// retarget period: heights kSeedH+1 .. kInterval*(kK+1) - 1 at kChainBits,
// kSpacing apart, plus the retarget-boundary block at kInterval*(kK+1) carrying
// the bits expected_bits_after names for its parent (accepted by
// validate_difficulty; the same header with other bits is refused). `ids[i]` is
// the hash at height kSeedH + i.
struct MainnetChain {
    btc::coin::HeaderChain chain;
    std::vector<uint256> ids;
    uint256 fork;   // a sibling below the tip, off the best chain
    bool rule_agrees = true;
    uint32_t boundary_bits = 0;

    explicit MainnetChain(btc::coin::BTCChainParams params = easy_mainnet(),
                          uint32_t chain_bits = kChainBits,
                          uint32_t last_height = kInterval * (kK + 1) + 3)
        : chain(params, "")
    {
        chain.init();
        const uint256 seed = hx("5eed0b7c0000");
        chain.set_dynamic_checkpoint(kSeedH, seed);
        ids.push_back(seed);
        uint32_t t = kT0;
        const uint32_t boundary = kInterval * (kK + 1);
        for (uint32_t h = kSeedH + 1; h <= last_height; ++h) {
            t += kSpacing;
            uint32_t bits = chain_bits;
            if (h == boundary) {
                const auto want = chain.expected_bits_after(ids.back(), t);
                if (!want) { rule_agrees = false; return; }
                bits = *want;
                boundary_bits = bits;
                if (chain.add_header(solved_header(ids.back(), t, bits + 1))) rule_agrees = false;
            } else if (h > boundary) {
                bits = boundary_bits;
            }
            auto hdr = solved_header(ids.back(), t, bits);
            if (!chain.add_header(hdr)) { rule_agrees = false; return; }
            ids.push_back(btc::coin::block_hash(hdr));
            if (h == boundary - 3) {
                // a sibling of the block at boundary-3, added once the tip is past it
                auto sib = solved_header(ids[ids.size() - 2], t, bits, hdr.m_nonce + 1);
                pending_sibling = sib;
            }
        }
        if (!chain.add_header(pending_sibling)) rule_agrees = false;
        fork = btc::coin::block_hash(pending_sibling);
    }

    btc::coin::BlockHeaderType pending_sibling;
    uint256 at(uint32_t height) const { return ids[height - kSeedH]; }
};

} // namespace

TEST(BtcFoundBlock, HeaderChainAnswersOnlyForAKnownRecentParent)
{
    MainnetChain m;
    ASSERT_TRUE(m.rule_agrees) << "validate_difficulty and expected_bits_after disagree";
    const uint32_t boundary = kInterval * (kK + 1);
    const uint32_t tip = boundary + 3;
    ASSERT_EQ(m.chain.height(), tip);

    // The retarget boundary: a period of 31 * kSpacing (Core measures 31
    // intervals) tightens slightly -- other bits than the period's.
    EXPECT_NE(m.boundary_bits, kChainBits);
    EXPECT_EQ(m.boundary_bits, btc::coin::calculate_next_work_required(
        kChainBits, kT0 + kSpacing * (boundary - 1 - kSeedH), kT0 + kSpacing * (kInterval * kK - kSeedH),
        easy_mainnet()));
    // A non-boundary height carries its parent's bits.
    const int64_t next = kT0 + kSpacing * (tip - kSeedH + 1);
    EXPECT_EQ(m.chain.expected_bits_after(m.at(tip), next), std::optional<uint32_t>(m.boundary_bits));
    // Depth: the tip is depth 0; tip-6 answers, tip-7 does not (with 6).
    EXPECT_TRUE(m.chain.expected_bits_after(m.at(tip - 6), next, 6).has_value());
    EXPECT_FALSE(m.chain.expected_bits_after(m.at(tip - 7), next, 6).has_value());
    EXPECT_TRUE(m.chain.expected_bits_after(m.at(tip - 7), next).has_value());
    // Unknown, the seed: no answer.
    EXPECT_FALSE(m.chain.expected_bits_after(kUnknownParent, next).has_value());
    EXPECT_FALSE(m.chain.expected_bits_after(m.at(kSeedH), next).has_value());
    // A period whose first block is below the seed: the block before the first
    // retarget boundary has no answer, the blocks around it do.
    const uint32_t first = kInterval * kK;
    EXPECT_TRUE(m.chain.expected_bits_after(m.at(first - 2), next).has_value());
    EXPECT_FALSE(m.chain.expected_bits_after(m.at(first - 1), next).has_value());
    EXPECT_TRUE(m.chain.expected_bits_after(m.at(first), next).has_value());
}

// A parent on a side branch has an answer when its branch leaves the best chain
// at most the depth limit below the tip: the tip's equal-work sibling does. A
// branch that leaves lower has none, however close to the tip it reaches.
TEST(BtcFoundBlock, HeaderChainAnswersForARecentSideBranchParent)
{
    MainnetChain m;
    ASSERT_TRUE(m.rule_agrees);
    const uint32_t boundary = kInterval * (kK + 1);
    const uint32_t tip = boundary + 3;
    auto time_at = [](uint32_t h) { return kT0 + kSpacing * (h - kSeedH); };

    // `m.fork` is the sibling at tip - 6: its branch leaves the best chain at
    // tip - 7.
    EXPECT_EQ(m.chain.expected_bits_after(m.fork, time_at(boundary - 2), 7), std::optional<uint32_t>(kChainBits));
    EXPECT_FALSE(m.chain.expected_bits_after(m.fork, time_at(boundary - 2), 6).has_value());
    EXPECT_TRUE(m.chain.median_time_past_of(m.fork, 7).has_value());
    EXPECT_FALSE(m.chain.median_time_past_of(m.fork, 6).has_value());

    // A sibling of the tip takes the tip's place (equal work); the block that
    // was the tip still has an answer, for its bits and its median time.
    const auto sibling = solved_header(m.at(tip - 1), time_at(tip) + 1, m.boundary_bits);
    ASSERT_TRUE(m.chain.add_header(sibling));
    ASSERT_EQ(m.chain.tip()->block_hash, btc::coin::block_hash(sibling));
    EXPECT_EQ(m.chain.expected_bits_after(m.at(tip), time_at(tip + 1), 6), std::optional<uint32_t>(m.boundary_bits));
    EXPECT_EQ(m.chain.median_time_past_of(m.at(tip), 6), std::optional<int64_t>(time_at(tip - 5)));

    // A branch from tip - 7 up to tip - 1: one block below the tip, no answer.
    uint256 side = m.at(tip - 7);
    for (uint32_t h = tip - 6; h < tip; ++h) {
        const auto bits = m.chain.expected_bits_after(side, time_at(h) + 2);
        ASSERT_TRUE(bits.has_value()) << h;
        const auto hdr = solved_header(side, time_at(h) + 2, *bits);
        ASSERT_TRUE(m.chain.add_header(hdr)) << h;
        side = btc::coin::block_hash(hdr);
    }
    EXPECT_TRUE(m.chain.expected_bits_after(side, time_at(tip)).has_value());
    EXPECT_FALSE(m.chain.expected_bits_after(side, time_at(tip), 6).has_value());
}

// A side branch that reaches above the tip with less work: its blocks above the
// tip have no answer at any depth.
TEST(BtcFoundBlock, HeaderChainHasNoAnswerForAParentAboveTheTip)
{
    MainnetChain m;
    ASSERT_TRUE(m.rule_agrees);
    const uint32_t boundary = kInterval * (kK + 1);
    const uint32_t tip = boundary + 3;
    const uint256 best = m.chain.tip()->block_hash;
    uint256 side = m.at(kSeedH);
    uint32_t bits = 0x2000ffff;
    for (uint32_t h = kSeedH + 1; h <= tip + 1; ++h) {
        const uint32_t time = kT0 + kSpacing * (h - kSeedH) + 3;
        if (h == boundary) {
            const auto want = m.chain.expected_bits_after(side, time);
            ASSERT_TRUE(want.has_value());
            bits = *want;
        }
        const auto hdr = solved_header(side, time, bits);
        ASSERT_TRUE(m.chain.add_header(hdr)) << h;
        side = btc::coin::block_hash(hdr);
        if (h == tip) {
            EXPECT_TRUE(m.chain.expected_bits_after(side, time).has_value());
        }
    }
    ASSERT_EQ(m.chain.tip()->block_hash, best);
    const int64_t next = kT0 + kSpacing * (tip + 2 - kSeedH);
    EXPECT_FALSE(m.chain.expected_bits_after(side, next).has_value());
    EXPECT_FALSE(m.chain.median_time_past_of(side).has_value());
}

TEST(BtcFoundBlock, TheOracleIsTheHeaderChainsBoundedAnswer)
{
    MainnetChain m;
    ASSERT_TRUE(m.rule_agrees);
    const uint32_t tip = kInterval * (kK + 1) + 3;
    const int64_t next = kT0 + kSpacing * (tip - kSeedH + 1);

    btc::ShareTracker t;
    btc::bind_found_block_oracle(t, m.chain);
    ASSERT_TRUE(static_cast<bool>(t.m_expected_block_bits));
    for (uint32_t d = 0; d <= 8; ++d)
        EXPECT_EQ(t.m_expected_block_bits(m.at(tip - d), next),
                  m.chain.expected_bits_after(m.at(tip - d), next, btc::FOUND_BLOCK_MAX_PARENT_DEPTH))
            << "depth " << d;
    EXPECT_TRUE(t.m_expected_block_bits(m.at(tip - 6), next).has_value());
    EXPECT_FALSE(t.m_expected_block_bits(m.at(tip - 7), next).has_value());

    std::vector<uint256> fired;
    bind_counting_hook(t, fired);
    const uint256 good = hn(0xF001), easy = hn(0xF002);
    add_share(t, good, uint256(), m.at(tip), m.boundary_bits, static_cast<uint32_t>(next));
    add_share(t, easy, uint256(), m.at(tip), kEasyBits, static_cast<uint32_t>(next));
    EXPECT_TRUE(t.check_verified_block_solution(good, pow_meeting(m.boundary_bits)));
    EXPECT_FALSE(t.check_verified_block_solution(easy, pow_meeting(kEasyBits)));
    ASSERT_EQ(fired.size(), 1u);
    EXPECT_EQ(fired[0], good);

    // main_btc binds the oracle before it sets the found-block hook.
    const std::string main_src = strip_comments(read_text(BTC_MAIN_SRC));
    const size_t bind_at = main_src.find("btc::bind_found_block_oracle(p2p_node_raw->tracker(), header_chain)");
    const size_t hook_at = main_src.find("p2p_node_raw->tracker().set_on_block_found(");
    ASSERT_NE(bind_at, std::string::npos);
    ASSERT_NE(hook_at, std::string::npos);
    EXPECT_LT(bind_at, hook_at);
}

// ── the rebuilt block, checked again before either sink ────────────────────

namespace {

std::vector<unsigned char> header_bytes(const btc::coin::BlockHeaderType& hdr)
{
    auto ps = pack(hdr);
    auto sp = ps.get_span();
    return std::vector<unsigned char>(reinterpret_cast<const unsigned char*>(sp.data()),
                                      reinterpret_cast<const unsigned char*>(sp.data()) + sp.size());
}

uint256 hash80(const std::vector<unsigned char>& b)
{
    return Hash(std::span<const unsigned char>(b.data(), 80));
}

} // namespace

TEST(BtcFoundBlock, RebuiltBlockIsCheckedBeforeRelay)
{
    std::vector<unsigned char> block;
    for (uint32_t n = 0; n < 1000; ++n) {
        block = header_bytes(make_header(kParentBlock, kHeaderTime, kEasyBits, n));
        if (hash80(block) <= chain::bits_to_target(kEasyBits)) break;
    }
    ASSERT_EQ(block.size(), 80u);
    block.push_back(0x01);
    const uint256 share_hash = hash80(block);
    auto span_of = [](const std::vector<unsigned char>& b) {
        return std::span<const unsigned char>(b.data(), b.size());
    };
    using btc::coin::won_block_relay_check;

    EXPECT_EQ(won_block_relay_check(span_of(block), share_hash, kEasyBits), "");
    EXPECT_NE(won_block_relay_check(span_of(block), share_hash, kBlockBits), "");
    EXPECT_NE(won_block_relay_check(span_of(block), share_hash, std::nullopt), "");
    EXPECT_NE(won_block_relay_check(span_of(block), hn(0x1234), kEasyBits), "");
    auto rerooted = block;
    rerooted[36] ^= 0x01;
    EXPECT_NE(won_block_relay_check(span_of(rerooted), share_hash, kEasyBits), "");
    const auto hard = header_bytes(make_header(kParentBlock, kHeaderTime, 0x1d00ffff, 7));
    EXPECT_NE(won_block_relay_check(span_of(hard), hash80(hard), 0x1d00ffff), "");
    const std::vector<unsigned char> stub(79, 0);
    EXPECT_NE(won_block_relay_check(span_of(stub), share_hash, kEasyBits), "");

    // Through the real dispatcher: a refused rebuild reaches neither sink and
    // is not recorded; a passing one reaches both sinks and the recorder.
    for (const bool pass : {false, true}) {
        const std::vector<unsigned char> bytes = pass ? block : rerooted;
        btc::coin::WonBlockReconstructor rebuild =
            [bytes](const uint256&) -> std::optional<std::pair<std::vector<unsigned char>, std::string>> {
                return std::make_pair(bytes, std::string("00"));
            };
        rebuild = btc::coin::with_relay_check(std::move(rebuild),
            [](const uint256& h, const std::vector<unsigned char>& b) {
                return won_block_relay_check(std::span<const unsigned char>(b.data(), b.size()), h, kEasyBits);
            });
        int relayed = 0, submitted = 0, recorded = 0;
        auto on_found = btc::coin::make_on_block_found(
            std::move(rebuild),
            [&relayed](const std::vector<unsigned char>&) { ++relayed; return true; },
            [&submitted](const std::string&) { ++submitted; return true; },
            [&recorded](const uint256&, const std::vector<unsigned char>&, const std::string&) { ++recorded; });
        on_found(share_hash);
        EXPECT_EQ(relayed, pass ? 1 : 0);
        EXPECT_EQ(submitted, pass ? 1 : 0);
        EXPECT_EQ(recorded, pass ? 1 : 0);
    }

    const std::string main_src = strip_comments(read_text(BTC_MAIN_SRC));
    const size_t wrap_at = main_src.find("reconstruct = btc::coin::with_relay_check(");
    const size_t dispatch_at = main_src.find("btc::coin::make_on_block_found(");
    ASSERT_NE(wrap_at, std::string::npos);
    ASSERT_NE(dispatch_at, std::string::npos);
    EXPECT_LT(wrap_at, dispatch_at);
    std::string wrap;
    for (char c : main_src.substr(wrap_at, main_src.find(';', wrap_at) - wrap_at))
        if (!std::isspace(static_cast<unsigned char>(c))) wrap += c;
    EXPECT_EQ(wrap, "reconstruct=btc::coin::with_relay_check(std::move(reconstruct),"
                    "btc::make_won_block_relay_check(p2p_node_raw->tracker()))");
}

// A block on the former tip, after an equal-work sibling took its place: the
// share fires the hook, and the rebuilt block reaches both sinks and the record.
TEST(BtcFoundBlock, BlockOnAnEqualWorkSiblingOfTheTipIsRelayedAndRecorded)
{
    MainnetChain m;
    ASSERT_TRUE(m.rule_agrees);
    const uint32_t tip = kInterval * (kK + 1) + 3;
    const uint32_t next_time = kT0 + kSpacing * (tip - kSeedH + 1);
    const auto sibling = solved_header(m.at(tip - 1), next_time - kSpacing + 1, m.boundary_bits);
    ASSERT_TRUE(m.chain.add_header(sibling));
    ASSERT_EQ(m.chain.tip()->block_hash, btc::coin::block_hash(sibling));

    auto block = header_bytes(solved_header(m.at(tip), next_time, m.boundary_bits));
    const uint256 share_hash = hash80(block);
    block.push_back(0x01);
    btc::ShareTracker t;
    btc::bind_found_block_oracle(t, m.chain);
    btc::coin::WonBlockReconstructor rebuild =
        [block](const uint256&) -> std::optional<std::pair<std::vector<unsigned char>, std::string>> {
            return std::make_pair(block, std::string("00"));
        };
    int relayed = 0, submitted = 0, recorded = 0;
    t.set_on_block_found(btc::coin::make_on_block_found(
        btc::coin::with_relay_check(std::move(rebuild), btc::make_won_block_relay_check(t)),
        [&relayed](const std::vector<unsigned char>&) { ++relayed; return true; },
        [&submitted](const std::string&) { ++submitted; return true; },
        [&recorded](const uint256&, const std::vector<unsigned char>&, const std::string&) { ++recorded; }));
    add_share(t, share_hash, uint256(), m.at(tip), m.boundary_bits, next_time);
    EXPECT_TRUE(t.check_verified_block_solution(share_hash, share_hash));
    EXPECT_EQ(relayed, 1);
    EXPECT_EQ(submitted, 1);
    EXPECT_EQ(recorded, 1);
}

// ── the production relay check, on a real header chain ─────────────────────

// make_won_block_relay_check is the check main_btc wraps its reconstructor
// with. Driven with a real tracker bound to a real header chain (mainnet rules
// with an easy powLimit; the tip is short of the retarget, and the next block
// carries the tip's bits): a
// block solved on the tip at the bits the chain names passes, through the real
// dispatcher, to both sinks; the same block on a parent the chain cannot answer
// for reaches neither.
TEST(BtcFoundBlock, TheProductionRelayCheckUsesTheNetworksBits)
{
    const uint32_t tip = kInterval * (kK + 1) - 2;
    MainnetChain m(easy_mainnet(), 0x207fffff, tip);
    ASSERT_TRUE(m.rule_agrees);
    const uint32_t next_time = kT0 + kSpacing * (tip - kSeedH + 1);
    const auto bits = m.chain.expected_bits_after(m.at(tip), next_time);
    ASSERT_TRUE(bits.has_value());
    EXPECT_EQ(*bits, 0x207fffffu);

    // A block on the tip, solved at those bits.
    std::vector<unsigned char> block;
    btc::coin::BlockHeaderType hdr;
    for (uint32_t n = 0; n < 1000; ++n) {
        hdr = make_header(m.at(tip), next_time, *bits, n);
        block = header_bytes(hdr);
        if (hash80(block) <= chain::bits_to_target(*bits)) break;
    }
    ASSERT_TRUE(hash80(block) <= chain::bits_to_target(*bits));
    block.push_back(0x01);
    const uint256 share_hash = hash80(block);

    btc::ShareTracker t;
    btc::bind_found_block_oracle(t, m.chain);
    add_share(t, share_hash, uint256(), m.at(tip), *bits, next_time);
    const auto check = btc::make_won_block_relay_check(t);
    EXPECT_EQ(check(share_hash, block), "");

    int relayed = 0, submitted = 0;
    auto dispatch = [&](const std::function<std::string(const uint256&, const std::vector<unsigned char>&)>& c) {
        btc::coin::WonBlockReconstructor rebuild =
            [block](const uint256&) -> std::optional<std::pair<std::vector<unsigned char>, std::string>> {
                return std::make_pair(block, std::string("00"));
            };
        auto on_found = btc::coin::make_on_block_found(
            btc::coin::with_relay_check(std::move(rebuild), c),
            [&relayed](const std::vector<unsigned char>&) { ++relayed; return true; },
            [&submitted](const std::string&) { ++submitted; return true; });
        on_found(share_hash);
    };
    dispatch(check);
    EXPECT_EQ(relayed, 1);
    EXPECT_EQ(submitted, 1);

    // The same share, a parent the chain cannot answer for (seven blocks down):
    // refused, neither sink.
    btc::ShareTracker deep;
    btc::bind_found_block_oracle(deep, m.chain);
    add_share(deep, share_hash, uint256(), m.at(tip - 7), *bits, next_time);
    EXPECT_NE(btc::make_won_block_relay_check(deep)(share_hash, block), "");
    dispatch(btc::make_won_block_relay_check(deep));
    EXPECT_EQ(relayed, 1);
    EXPECT_EQ(submitted, 1);
    // A share the tracker does not hold: refused.
    EXPECT_NE(check(hn(0x9999), block), "");
}

// ── regtest ─────────────────────────────────────────────────────────────────

// Regtest does not retarget and starts at powLimit: every block carries
// powLimit (Core GetNextWorkRequired). The oracle answers that for any known
// best-chain parent, the genesis seed included.
TEST(BtcFoundBlock, RegtestAnswersPowLimit)
{
    const auto params = btc::coin::BTCChainParams::regtest();
    btc::coin::HeaderChain chain(params, "");
    chain.init();
    const uint32_t pow_limit_bits = 0x207fffff;
    EXPECT_EQ(chain.expected_bits_after(params.genesis_hash, kT0), std::optional<uint32_t>(pow_limit_bits));

    // Block 1 on the genesis, solved at powLimit.
    btc::coin::BlockHeaderType h1;
    for (uint32_t n = 0; n < 1000; ++n) {
        h1 = make_header(params.genesis_hash, kT0, pow_limit_bits, n);
        if (btc::coin::block_hash(h1) <= chain::bits_to_target(pow_limit_bits)) break;
    }
    ASSERT_TRUE(chain.add_header(h1));
    const uint256 id1 = btc::coin::block_hash(h1);
    EXPECT_EQ(chain.expected_bits_after(id1, kT0 + 1), std::optional<uint32_t>(pow_limit_bits));
    EXPECT_EQ(chain.expected_bits_after(id1, kT0 + 100000), std::optional<uint32_t>(pow_limit_bits));
    EXPECT_FALSE(chain.expected_bits_after(kUnknownParent, kT0).has_value());

    // Through the tracker: a share on block 1 at powLimit fires.
    btc::ShareTracker t;
    btc::bind_found_block_oracle(t, chain);
    std::vector<uint256> fired;
    bind_counting_hook(t, fired);
    const uint256 s = hn(0xAE01);
    add_share(t, s, uint256(), id1, pow_limit_bits, kT0 + 600);
    EXPECT_TRUE(t.check_verified_block_solution(s, pow_meeting(pow_limit_bits)));
    EXPECT_EQ(fired.size(), 1u);
}

// ── the median-time-past rule on the relay of a rebuilt block ──────────────

// median_time_past_of is Core's GetMedianTimePast for a recent parent: the
// median of the parent's and its 10 ancestors' timestamps. Unknown, deeper than
// max_depth, or a window reaching the checkpoint seed (no header, no time): no
// answer.
TEST(BtcFoundBlock, HeaderChainMedianTimePastOfAParent)
{
    MainnetChain m;
    ASSERT_TRUE(m.rule_agrees);
    const uint32_t tip = kInterval * (kK + 1) + 3;
    auto time_at = [](uint32_t h) { return static_cast<int64_t>(kT0) + kSpacing * (h - kSeedH); };
    // 11 timestamps tip-10 .. tip, kSpacing apart: the median is the 6th.
    EXPECT_EQ(m.chain.median_time_past_of(m.at(tip)), std::optional<int64_t>(time_at(tip - 5)));
    EXPECT_EQ(m.chain.median_time_past_of(m.at(tip - 6), 6), std::optional<int64_t>(time_at(tip - 11)));
    EXPECT_FALSE(m.chain.median_time_past_of(m.at(tip - 7), 6).has_value());
    // The first parent whose 11-block window holds only real headers.
    EXPECT_EQ(m.chain.median_time_past_of(m.at(kSeedH + 11)), std::optional<int64_t>(time_at(kSeedH + 6)));
    EXPECT_FALSE(m.chain.median_time_past_of(m.at(kSeedH + 10)).has_value());
    EXPECT_FALSE(m.chain.median_time_past_of(kUnknownParent).has_value());

    // Out-of-order times: the last 11 headers carry
    // T + {0, 30, 15, 60, 45, 90, 75, 120, 105, 150, 135} (each still after
    // the median before it). The sorted median is T + 75; the 6th-newest
    // header carries T + 90.
    const auto rparams = btc::coin::BTCChainParams::regtest();
    btc::coin::HeaderChain r(rparams, "");
    r.init();
    const uint32_t T = kT0 + 600 * 6;
    const uint32_t offs[11] = {0, 30, 15, 60, 45, 90, 75, 120, 105, 150, 135};
    uint256 prev = rparams.genesis_hash;
    for (uint32_t h = 1; h <= 16; ++h) {
        const uint32_t time = h <= 5 ? kT0 + 600 * h : T + offs[h - 6];
        btc::coin::BlockHeaderType hdr;
        for (uint32_t n = 0; n < 1000; ++n) {
            hdr = make_header(prev, time, 0x207fffff, n);
            if (btc::coin::block_hash(hdr) <= chain::bits_to_target(0x207fffff)) break;
        }
        ASSERT_TRUE(r.add_header(hdr)) << h;
        prev = btc::coin::block_hash(hdr);
    }
    EXPECT_EQ(r.median_time_past_of(prev), std::optional<int64_t>(T + 75));
    EXPECT_NE(r.median_time_past_of(prev), std::optional<int64_t>(T + 90));
}

// A rebuilt block is relayed only when its header time is after the median
// time past of its parent; at or before it, it reaches neither sink. With that
// median unknown it is relayed. The share is not judged by the time: the gate fires
// for it and its block-solution flag is set.
TEST(BtcFoundBlock, RebuiltBlockNotAfterTheMedianTimePastIsNotRelayed)
{
    using btc::coin::won_block_time_check;
    std::vector<unsigned char> hdr80(80, 0);
    auto with_time = [&hdr80](uint32_t t) {
        auto b = hdr80;
        b[68] = t & 0xff; b[69] = (t >> 8) & 0xff; b[70] = (t >> 16) & 0xff; b[71] = t >> 24;
        return b;
    };
    const auto span_of = [](const std::vector<unsigned char>& b) {
        return std::span<const unsigned char>(b.data(), b.size());
    };
    EXPECT_EQ(won_block_time_check(span_of(with_time(1001)), 1000), "");
    EXPECT_NE(won_block_time_check(span_of(with_time(1000)), 1000), "");
    EXPECT_NE(won_block_time_check(span_of(with_time(999)), 1000), "");
    // An unknown median (the parent known, its 11-header window not held)
    // does not refuse the relay; it is logged.
    EXPECT_EQ(won_block_time_check(span_of(with_time(1001)), std::nullopt), "");
    EXPECT_EQ(won_block_time_check(span_of(with_time(999)), std::nullopt), "");
    EXPECT_NE(won_block_time_check(span_of(std::vector<unsigned char>(79, 0)), 0), "");

    // Through the production binding on a real header chain (easy powLimit,
    // the tip short of the retarget, as in TheProductionRelayCheckUsesTheNetworksBits).
    const uint32_t tip = kInterval * (kK + 1) - 2;
    MainnetChain m(easy_mainnet(), 0x207fffff, tip);
    ASSERT_TRUE(m.rule_agrees);
    const int64_t mtp = static_cast<int64_t>(kT0) + kSpacing * (tip - 5 - kSeedH);
    ASSERT_EQ(m.chain.median_time_past_of(m.at(tip)), std::optional<int64_t>(mtp));

    auto solved_at = [&](uint32_t time) {
        std::vector<unsigned char> block;
        for (uint32_t n = 0; n < 1000; ++n) {
            block = header_bytes(make_header(m.at(tip), time, 0x207fffff, n));
            if (hash80(block) <= chain::bits_to_target(0x207fffff)) break;
        }
        block.push_back(0x01);
        return block;
    };
    for (const int64_t time : {mtp - kSpacing, mtp, mtp + 1}) {
        const auto block = solved_at(static_cast<uint32_t>(time));
        ASSERT_TRUE(hash80(block) <= chain::bits_to_target(0x207fffff));
        const uint256 share_hash = hash80(block);
        btc::ShareTracker t;
        btc::bind_found_block_oracle(t, m.chain);
        std::vector<uint256> fired;
        bind_counting_hook(t, fired);
        add_share(t, share_hash, uint256(), m.at(tip), 0x207fffff, static_cast<uint32_t>(time));
        // The gate does not read the time: the share fires and keeps its flag.
        EXPECT_TRUE(t.check_verified_block_solution(share_hash, pow_meeting(0x207fffff)));
        EXPECT_EQ(fired.size(), 1u);
        EXPECT_TRUE(t.chain.get_index(share_hash)->is_block_solution);
        // The relay check refuses unless the time is after the median.
        const bool after = time > mtp;
        EXPECT_EQ(btc::make_won_block_relay_check(t)(share_hash, block).empty(), after) << time;
        int relayed = 0, submitted = 0;
        btc::coin::WonBlockReconstructor rebuild =
            [block](const uint256&) -> std::optional<std::pair<std::vector<unsigned char>, std::string>> {
                return std::make_pair(block, std::string("00"));
            };
        btc::coin::make_on_block_found(
            btc::coin::with_relay_check(std::move(rebuild), btc::make_won_block_relay_check(t)),
            [&relayed](const std::vector<unsigned char>&) { ++relayed; return true; },
            [&submitted](const std::string&) { ++submitted; return true; })(share_hash);
        EXPECT_EQ(relayed, after ? 1 : 0) << time;
        EXPECT_EQ(submitted, after ? 1 : 0) << time;
    }
}

// A block-solving share whose header time is at or before its parent's median
// time past is not relayed on either path that fires the hook: a peer's share
// through the verify path (check_verified_block_solution, as attempt_verify
// calls it), and a stored share a chain scan re-fires
// (scan_chain_for_blocks). The hook is the production shape: the real
// dispatcher over the relay check main_btc binds. The share stays in the chain
// with its block-solution flag either way; a share after the median is relayed.
TEST(BtcFoundBlock, PeerAndChainScanBlocksNotAfterTheMedianTimePastAreNotRelayed)
{
    const uint32_t tip = kInterval * (kK + 1) - 2;
    MainnetChain m(easy_mainnet(), 0x207fffff, tip);
    ASSERT_TRUE(m.rule_agrees);
    const int64_t mtp = static_cast<int64_t>(kT0) + kSpacing * (tip - 5 - kSeedH);
    ASSERT_EQ(m.chain.median_time_past_of(m.at(tip)), std::optional<int64_t>(mtp));

    std::map<uint256, std::vector<unsigned char>> blocks;
    auto solved_at = [&](int64_t time) {
        std::vector<unsigned char> block;
        for (uint32_t n = 0; n < 1000; ++n) {
            block = header_bytes(make_header(m.at(tip), static_cast<uint32_t>(time), 0x207fffff, n));
            if (hash80(block) <= chain::bits_to_target(0x207fffff)) break;
        }
        block.push_back(0x01);
        const uint256 h = hash80(block);
        blocks[h] = block;
        return h;
    };
    const uint256 old_block = solved_at(mtp), new_block = solved_at(mtp + 1);

    struct Wired {
        btc::ShareTracker t;
        int relayed = 0, submitted = 0;
    };
    auto wire = [&](Wired& w) {
        btc::bind_found_block_oracle(w.t, m.chain);
        btc::coin::WonBlockReconstructor rebuild =
            [&blocks](const uint256& h) -> std::optional<std::pair<std::vector<unsigned char>, std::string>> {
                auto it = blocks.find(h);
                if (it == blocks.end()) return std::nullopt;
                return std::make_pair(it->second, std::string("00"));
            };
        w.t.set_on_block_found(btc::coin::make_on_block_found(
            btc::coin::with_relay_check(std::move(rebuild), btc::make_won_block_relay_check(w.t)),
            [&w](const std::vector<unsigned char>&) { ++w.relayed; return true; },
            [&w](const std::string&) { ++w.submitted; return true; }));
    };

    // A peer's shares through the verify path.
    Wired peer;
    wire(peer);
    add_share(peer.t, old_block, uint256(), m.at(tip), 0x207fffff, static_cast<uint32_t>(mtp));
    add_share(peer.t, new_block, uint256(), m.at(tip), 0x207fffff, static_cast<uint32_t>(mtp + 1));
    EXPECT_TRUE(peer.t.check_verified_block_solution(old_block, pow_meeting(0x207fffff)));
    EXPECT_EQ(peer.relayed, 0);
    EXPECT_EQ(peer.submitted, 0);
    EXPECT_TRUE(peer.t.chain.contains(old_block));
    EXPECT_TRUE(peer.t.chain.get_index(old_block)->is_block_solution);
    EXPECT_TRUE(peer.t.check_verified_block_solution(new_block, pow_meeting(0x207fffff)));
    EXPECT_EQ(peer.relayed, 1);
    EXPECT_EQ(peer.submitted, 1);

    // Stored shares re-fired by the chain scan.
    Wired scan;
    wire(scan);
    add_share(scan.t, old_block, uint256(), m.at(tip), 0x207fffff, static_cast<uint32_t>(mtp));
    add_share(scan.t, new_block, old_block, m.at(tip), 0x207fffff, static_cast<uint32_t>(mtp + 1));
    scan.t.chain.get_index(old_block)->pow_hash = pow_meeting(0x207fffff);
    scan.t.chain.get_index(new_block)->pow_hash = pow_meeting(0x207fffff);
    scan.t.scan_chain_for_blocks(new_block, 10);
    EXPECT_EQ(scan.relayed, 1);     // the share after the median only
    EXPECT_EQ(scan.submitted, 1);
    EXPECT_TRUE(scan.t.chain.contains(old_block));
    EXPECT_TRUE(scan.t.chain.get_index(old_block)->is_block_solution);
    EXPECT_TRUE(scan.t.chain.get_index(new_block)->is_block_solution);
}
