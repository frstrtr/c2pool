// SPDX-License-Identifier: AGPL-3.0-or-later
//
// drop_tails_hint (clean_drop_tails.hpp, #2263): the supersede hint Step 3
// hands to drop_tails keeps the converging challenger's bottom only when its
// segment key is not null and is not the incumbent's own segment key, the
// incumbent taken at Step 3. The hints come from the real
// ShareTracker::compute_supersede_hint; the chains are at the testnet ratio
// (CHAIN_LENGTH 400, the drop threshold 2*CL+10 = 810).
//
//   DisjointChallengerKeepsItsBottom      the challenger has its own key: its
//                                         810+ shares stay, the incumbent
//                                         drains as with no hint
//   SharedKeyKeepsNothing                 the challenger forks inside the
//                                         incumbent's segment: one key; the
//                                         pass drops what a pass with no hint
//                                         drops (the raw hint keeps it all)
//   FlipOntoTheChallengerKeepsNothing     Step 1 made the challenger the best:
//                                         its forest drains as with no hint
//   NullKeyKeepsNothing                   a null key (a segment rooted at a
//                                         null prev) exempts nothing
//   ChildrenFirstChallengerKeepsItsBottom the challenger arrived children first
//                                         at exactly 810 shares: kept (no hint:
//                                         its bottom share drops)
//   HintEndsWhenTheChallengerVerifies     verified to CHAIN_LENGTH: no hint,
//                                         the challenger drains
//   Pin.Step3PassesThePostThinkIncumbent  clean_tracker's Step 3 passes
//                                         drop_tails_hint(.., m_best_share_hash)
//                                         after Step 1 set m_best_share_hash
//   Pin.NoHintWithoutASegmentKey          compute_supersede_hint returns no
//                                         hint when get_last throws
//
// Folded into the existing allowlisted `share_test` target.

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <boost/log/core.hpp>

#include <core/uint256.hpp>
#include <impl/ltc/clean_drop_tails.hpp>
#include <impl/ltc/config_pool.hpp>
#include <impl/ltc/share.hpp>
#include <impl/ltc/share_tracker.hpp>

#ifndef C2POOL_IMPL_DIR
#error "C2POOL_IMPL_DIR must be defined by CMake to the path of src/impl"
#endif

namespace {

constexpr uint32_t kBits = 0x1e0fffff;  // the same work on every share
constexpr int kBudget = 400;

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

uint256 key(uint32_t salt, uint32_t n)
{
    char buf[40];
    std::snprintf(buf, sizeof buf, "%08x%08x", 0x2263u + salt, n + 1);
    uint256 v;
    v.SetHex(std::string(64 - 16, '0') + buf);
    return v;
}

void add_share(ltc::ShareTracker& t, const uint256& h, const uint256& prev)
{
    auto* sh = new ltc::MergedMiningShare();
    sh->m_hash = h;
    sh->m_prev_hash = prev;
    sh->m_desired_version = 36;
    sh->m_bits = kBits;
    sh->m_max_bits = kBits;
    ltc::ShareType st;
    st = sh;
    t.add(st);
}

// `count` shares on `root_prev` (absent from the chain, or null), parents
// first unless `children_first`. Returns the hashes, deepest first.
std::vector<uint256> run(ltc::ShareTracker& t, int count, const uint256& root_prev,
                         uint32_t salt, bool children_first = false)
{
    std::vector<uint256> hs;
    for (int i = 0; i < count; ++i)
        hs.push_back(key(salt, static_cast<uint32_t>(i)));
    if (children_first) {
        for (int i = count - 1; i >= 0; --i)
            add_share(t, hs[i], i == 0 ? root_prev : hs[i - 1]);
    } else {
        for (int i = 0; i < count; ++i)
            add_share(t, hs[i], i == 0 ? root_prev : hs[i - 1]);
    }
    return hs;
}

// Verifies a run deepest first, as load_persisted_shares() does.
void verify_all(ltc::ShareTracker& t, const std::vector<uint256>& hs)
{
    for (const auto& h : hs)
        if (!t.verified.contains(h))
            t.verified.add(t.chain.get_share(h));
}

int32_t cl() { return static_cast<int32_t>(ltc::PoolConfig::chain_length()); }

std::vector<uint256> drop(ltc::ShareTracker& t, const ltc::SupersedeHint& h,
                          ltc::DropTailsResult* out = nullptr)
{
    std::vector<uint256> removed;
    const auto res = ltc::drop_tails(t, h, cl(), /*diag_log=*/false, &removed);
    if (out)
        *out = res;
    return removed;
}

size_t count_in(const ltc::ShareTracker& t, const std::vector<uint256>& hs)
{
    size_t n = 0;
    for (const auto& h : hs)
        n += t.chain.contains(h) ? 1 : 0;
    return n;
}

class LtcDropTailsHint : public ::testing::Test
{
protected:
    void SetUp() override
    {
        was_testnet_ = ltc::PoolConfig::is_testnet;
        ltc::PoolConfig::is_testnet = true;
        ASSERT_EQ(cl(), 400);
    }
    void TearDown() override { ltc::PoolConfig::is_testnet = was_testnet_; }
    bool was_testnet_{false};
    QuietLog quiet_;
};

// The challenger is its own segment (its own missing parent): its bottom is
// kept, every share of it stays, and the incumbent drains to 2*CL+9 exactly
// as with no hint.
TEST_F(LtcDropTailsHint, DisjointChallengerKeepsItsBottom)
{
    const uint256 pi = key(90, 0), pc = key(91, 0);
    auto build = [&](ltc::ShareTracker& t, std::vector<uint256>& inc, std::vector<uint256>& ch) {
        inc = run(t, 900, pi, 1);
        verify_all(t, inc);
        ch = run(t, 905, pc, 2);
    };
    ltc::ShareTracker t, plain;
    std::vector<uint256> inc, ch, inc2, ch2;
    build(t, inc, ch);
    build(plain, inc2, ch2);

    const auto hint = t.compute_supersede_hint(inc.back(), kBudget);
    ASSERT_TRUE(hint.active);
    ASSERT_EQ(hint.target_segment_last, pc);
    const auto step3 = ltc::drop_tails_hint(t, hint, inc.back());
    EXPECT_TRUE(step3.active) << "a disjoint challenger keeps its exemption";

    ltc::DropTailsResult res;
    const auto removed = drop(t, step3, &res);
    EXPECT_GT(res.exempted, 0);
    EXPECT_EQ(count_in(t, ch), ch.size()) << "the challenger keeps every share";
    EXPECT_EQ(t.chain.get_height(inc.back()), 2 * cl() + 9);

    // The incumbent's removals are those of a pass with no hint.
    std::vector<uint256> inc_only;
    for (const auto& h : drop(plain, ltc::SupersedeHint{}))
        if (std::find(inc2.begin(), inc2.end(), h) != inc2.end())
            inc_only.push_back(h);
    EXPECT_EQ(removed, inc_only);
}

// The challenger forks off the incumbent at share 100 and out-works it, so
// compute_supersede_hint names the incumbent's own missing parent. The raw
// hint keeps the whole forest; Step 3's hint drops what no hint drops.
TEST_F(LtcDropTailsHint, SharedKeyKeepsNothing)
{
    const uint256 pi = key(92, 0);
    auto build = [&](ltc::ShareTracker& t, std::vector<uint256>& inc, std::vector<uint256>& ch) {
        inc = run(t, 900, pi, 3);
        verify_all(t, inc);
        ch = run(t, 805, inc[99], 4);   // head at height 905
    };
    ltc::ShareTracker t, raw, plain;
    std::vector<uint256> inc, ch, a, b, c, d;
    build(t, inc, ch);
    build(raw, a, b);
    build(plain, c, d);

    const auto hint = t.compute_supersede_hint(inc.back(), kBudget);
    ASSERT_TRUE(hint.active);
    ASSERT_EQ(hint.target_head, ch.back());
    ASSERT_EQ(hint.target_segment_last, pi) << "one key for both: the collision";
    ASSERT_EQ(t.chain.get_last(inc.back()), pi);

    EXPECT_FALSE(ltc::drop_tails_hint(t, hint, inc.back()).active);
    EXPECT_TRUE(drop(raw, hint).empty()) << "the raw hint keeps the incumbent's forest";

    const auto removed = drop(t, ltc::drop_tails_hint(t, hint, inc.back()));
    const auto none = drop(plain, ltc::SupersedeHint{});
    ASSERT_FALSE(none.empty());
    EXPECT_EQ(removed, none);
    EXPECT_EQ(t.chain.get_height(inc.back()), 2 * cl() + 9);
}

// The hint is taken with incumbent A; Step 1's think then elects the
// challenger B. Step 3 passes B as the incumbent: B's key is its own, so its
// forest drains as with no hint (the raw hint keeps all of B).
TEST_F(LtcDropTailsHint, FlipOntoTheChallengerKeepsNothing)
{
    const uint256 pa = key(93, 0), pb = key(94, 0);
    auto build = [&](ltc::ShareTracker& t, std::vector<uint256>& a, std::vector<uint256>& b) {
        a = run(t, 900, pa, 5);
        verify_all(t, a);
        b = run(t, 905, pb, 6);
    };
    ltc::ShareTracker t, raw, plain;
    std::vector<uint256> a, b, a2, b2, a3, b3;
    build(t, a, b);
    build(raw, a2, b2);
    build(plain, a3, b3);

    const auto hint = t.compute_supersede_hint(a.back(), kBudget);
    ASSERT_TRUE(hint.active);
    ASSERT_EQ(hint.target_segment_last, pb);

    // Step 1: B verified and elected.
    verify_all(t, b);
    verify_all(raw, b2);
    verify_all(plain, b3);
    const uint256 best_after_think = b.back();

    EXPECT_FALSE(ltc::drop_tails_hint(t, hint, best_after_think).active);
    const auto removed = drop(t, ltc::drop_tails_hint(t, hint, best_after_think));
    const auto none = drop(plain, ltc::SupersedeHint{});
    EXPECT_EQ(removed, none);
    EXPECT_EQ(t.chain.get_height(b.back()), 2 * cl() + 9);
    EXPECT_EQ(t.chain.get_height(a.back()), 2 * cl() + 9);

    drop(raw, hint);
    EXPECT_EQ(count_in(raw, b2), b2.size()) << "the raw hint keeps the new incumbent's forest";
}

// A segment rooted at a null prev has the null key, which every such segment
// shares: an active hint with that key exempts nothing.
TEST_F(LtcDropTailsHint, NullKeyKeepsNothing)
{
    ltc::ShareTracker t, plain;
    const uint256 pi = key(95, 0);
    std::vector<uint256> inc = run(t, 900, pi, 7);
    verify_all(t, inc);
    std::vector<uint256> ch = run(t, 905, uint256(), 8);
    std::vector<uint256> inc2 = run(plain, 900, pi, 7);
    verify_all(plain, inc2);
    run(plain, 905, uint256(), 8);

    const auto hint = t.compute_supersede_hint(inc.back(), kBudget);
    ASSERT_TRUE(hint.active);
    ASSERT_TRUE(hint.target_segment_last.IsNull()) << "a null-rooted challenger";
    EXPECT_FALSE(ltc::drop_tails_hint(t, hint, inc.back()).active);

    ltc::SupersedeHint bare;
    bare.active = true;   // a null key, whatever the incumbent
    EXPECT_FALSE(ltc::drop_tails_hint(t, bare, inc.back()).active);
    EXPECT_FALSE(ltc::drop_tails_hint(t, bare, uint256()).active);

    ltc::DropTailsResult res;
    const auto removed = drop(t, ltc::drop_tails_hint(t, hint, inc.back()), &res);
    EXPECT_EQ(res.exempted, 0);
    EXPECT_EQ(removed, drop(plain, ltc::SupersedeHint{}));
    EXPECT_EQ(t.chain.get_height(ch.back()), 2 * cl() + 9);
}

// The challenger arrived children first (its tail re-keyed share by share)
// and is exactly 2*CL+10 tall, the depth its backfill stops at, against an
// incumbent of 2*CL+5 verified shares. Its key is the one its deepest share's
// prev gives; its bottom is kept, where a pass with no hint drops one layer.
TEST_F(LtcDropTailsHint, ChildrenFirstChallengerKeepsItsBottom)
{
    const uint256 pi = key(96, 0), pc = key(97, 0);
    auto build = [&](ltc::ShareTracker& t, std::vector<uint256>& inc, std::vector<uint256>& ch) {
        inc = run(t, 2 * cl() + 5, pi, 9);
        verify_all(t, inc);
        ch = run(t, 2 * cl() + 10, pc, 10, /*children_first=*/true);
    };
    ltc::ShareTracker t, plain;
    std::vector<uint256> inc, ch, inc2, ch2;
    build(t, inc, ch);
    build(plain, inc2, ch2);
    ASSERT_EQ(t.chain.get_last(ch.back()), pc);
    ASSERT_EQ(t.chain.get_height(ch.back()), 2 * cl() + 10);

    const auto hint = t.compute_supersede_hint(inc.back(), kBudget);
    ASSERT_TRUE(hint.active);
    ASSERT_EQ(hint.target_segment_last, pc);
    const auto step3 = ltc::drop_tails_hint(t, hint, inc.back());
    ASSERT_TRUE(step3.active);

    ltc::DropTailsResult res;
    EXPECT_TRUE(drop(t, step3, &res).empty());
    EXPECT_GT(res.exempted, 0);
    EXPECT_EQ(count_in(t, ch), ch.size());

    // With no hint the same challenger loses its bottom share.
    EXPECT_EQ(drop(plain, ltc::SupersedeHint{}), std::vector<uint256>{ch2.front()});
    EXPECT_EQ(plain.chain.get_height(ch2.back()), 2 * cl() + 9);
}

// Once the challenger has verified to CHAIN_LENGTH there is no hint, so
// nothing is exempt and it drains as with no hint.
TEST_F(LtcDropTailsHint, HintEndsWhenTheChallengerVerifies)
{
    ltc::ShareTracker t, plain;
    const uint256 pi = key(98, 0), pc = key(99, 0);
    std::vector<uint256> inc = run(t, 900, pi, 12);
    verify_all(t, inc);
    std::vector<uint256> ch = run(t, 905, pc, 13);
    ASSERT_TRUE(t.compute_supersede_hint(inc.back(), kBudget).active);

    verify_all(t, ch);   // verified past CHAIN_LENGTH
    const auto hint = t.compute_supersede_hint(inc.back(), kBudget);
    EXPECT_FALSE(hint.active);

    std::vector<uint256> inc2 = run(plain, 900, pi, 12);
    verify_all(plain, inc2);
    std::vector<uint256> ch2 = run(plain, 905, pc, 13);
    verify_all(plain, ch2);

    ltc::DropTailsResult res;
    const auto removed = drop(t, ltc::drop_tails_hint(t, hint, inc.back()), &res);
    EXPECT_EQ(res.exempted, 0);
    EXPECT_EQ(removed, drop(plain, ltc::SupersedeHint{}));
    EXPECT_EQ(t.chain.get_height(ch.back()), 2 * cl() + 9);
}

// ── Source pins (comments stripped) ─────────────────────────────────────────

std::string read_text(const std::string& path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

std::string code_only(const std::string& s)
{
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ) {
        if (s.compare(i, 2, "//") == 0) {
            while (i < s.size() && s[i] != '\n') ++i;
        } else if (s.compare(i, 2, "/*") == 0) {
            const size_t e = s.find("*/", i + 2);
            i = (e == std::string::npos) ? s.size() : e + 2;
        } else {
            out += s[i++];
        }
    }
    return out;
}

std::string squash(const std::string& s)
{
    std::string out;
    for (char c : s)
        if (c != ' ' && c != '\n' && c != '\t' && c != '\r')
            out += c;
    return out;
}

TEST(LtcDropTailsHintPin, Step3PassesThePostThinkIncumbent)
{
    const std::string src = squash(code_only(read_text(std::string(C2POOL_IMPL_DIR) + "/ltc/node.cpp")));
    ASSERT_FALSE(src.empty());
    const std::string call =
        "ltc::drop_tails(m_tracker,ltc::drop_tails_hint(m_tracker,m_supersede_hint,m_best_share_hash),CL)";
    const size_t at = src.find(call);
    ASSERT_NE(at, std::string::npos) << "Step 3 passes the hint through drop_tails_hint";
    EXPECT_EQ(src.find(call, at + 1), std::string::npos) << "one Step 3 call";
    EXPECT_EQ(src.find("ltc::drop_tails(m_tracker,m_supersede_hint"), std::string::npos)
        << "no call passes the raw hint";

    // Step 1 sets m_best_share_hash from its think before Step 3 runs.
    const size_t step1 = src.rfind("m_best_share_hash=result.best;", at);
    ASSERT_NE(step1, std::string::npos);
    const size_t fn = src.rfind("voidNodeImpl::clean_tracker(", at);
    ASSERT_NE(fn, std::string::npos);
    EXPECT_LT(fn, step1) << "the assignment is clean_tracker's Step 1, before Step 3";
}

TEST(LtcDropTailsHintPin, NoHintWithoutASegmentKey)
{
    const std::string src = squash(code_only(read_text(std::string(C2POOL_IMPL_DIR) + "/ltc/share_tracker.hpp")));
    ASSERT_FALSE(src.empty());
    EXPECT_NE(src.find("try{segment_last=chain.get_last(best_ch);}catch(...){returnhint;}"),
              std::string::npos)
        << "a throw from get_last leaves the hint inactive";
    EXPECT_EQ(src.find("try{hint.target_segment_last=chain.get_last(best_ch);}catch(...){}"),
              std::string::npos)
        << "no active hint with an unset key";
    const size_t fn = src.find("SupersedeHintcompute_supersede_hint(");
    ASSERT_NE(fn, std::string::npos);
    const size_t take = src.find("try{segment_last=chain.get_last(best_ch);}catch(...){returnhint;}", fn);
    const size_t on_at = src.find("hint.active=true;", fn);
    const size_t key_at = src.find("hint.target_segment_last=segment_last;", fn);
    ASSERT_NE(take, std::string::npos);
    ASSERT_NE(on_at, std::string::npos);
    ASSERT_NE(key_at, std::string::npos);
    EXPECT_LT(take, on_at) << "the key is taken before the hint goes on";
    EXPECT_LT(on_at, key_at);
}

}  // namespace
