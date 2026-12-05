// SPDX-License-Identifier: AGPL-3.0-or-later
// Share versions this node loads and the transitions between them.
//
// p2pool-dgb-scrypt@22761e7 loads only version 35 (data.py:641
// share_versions = {35}; load_share data.py:51-61 refuses a lower type as an
// obsolete share) and refuses a share that is neither its parent's type nor
// its SUCCESSOR (data.py:496-510). With --v36-ratchet this node also loads 36
// (p2pool-merged-v36 check(): 35 -> 36 by the 60% rule, V35 may follow V36).
//
//   accepted set   : 35; 35 and 36 with the ratchet
//   load_share     : a type below 35 is refused before it is parsed
//   share_init_verify: a type below 35 is refused
//   share_check    : same version, 35 -> 36 (history + 60%), 36 -> 35 with the
//                    ratchet; every other pair refused, with or without history
//   stored shares  : a version not accepted is not loaded, nor its descendants

#include <impl/dgb/params.hpp>
#include <impl/dgb/share.hpp>
#include <impl/dgb/share_check.hpp>
#include <impl/dgb/share_tracker.hpp>
#include <impl/dgb/stored_share_filter.hpp>

#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <gtest/gtest.h>

#include <cstdio>
#include <string>
#include <vector>

namespace {

// Sets the process-wide V36 acceptance for one test and restores it.
struct RatchetFlag
{
    bool saved;
    explicit RatchetFlag(bool on) : saved(dgb::v36_shares_accepted()) { dgb::v36_shares_accepted_flag().store(on); }
    ~RatchetFlag() { dgb::v36_shares_accepted_flag().store(saved); }
};

uint256 hx(uint64_t v)
{
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%llx", static_cast<unsigned long long>(v));
    uint256 h;
    h.SetHex(buf);
    return h;
}

template <typename S>
std::string init_refusal()
{
    const auto params = dgb::make_coin_params(false);
    S s;
    s.m_coinbase.m_data = {0x03, 0x01, 0x02, 0x03};
    try {
        dgb::share_init_verify(s, params, /*check_pow=*/false);
    } catch (const std::exception& e) {
        return e.what();
    }
    return {};
}

// A linear run of `count` shares of type S on `prev`; returns the tip.
template <typename S>
uint256 build_run(dgb::ShareTracker& tracker, int count, uint256 prev, uint64_t salt)
{
    for (int i = 0; i < count; ++i) {
        const uint256 h = hx((salt << 24) + 0x7e00 + static_cast<uint64_t>(i));
        auto* sh = new S();
        sh->m_hash = h;
        sh->m_prev_hash = prev;
        sh->m_desired_version = S::version;
        sh->m_bits = 0x1e0fffff;
        sh->m_max_bits = 0x1e0fffff;
        dgb::ShareType st;
        st = sh;
        tracker.add(st);
        prev = h;
    }
    return prev;
}

// The refusal share_check gives a child of type S on `parent`.
template <typename S>
std::string check_refusal(dgb::ShareTracker& tracker, const uint256& parent)
{
    const auto params = dgb::make_coin_params(false);
    S child;
    child.m_prev_hash = parent;
    child.m_timestamp = 0;
    try {
        dgb::share_check(child, hx(0xc41d), uint256(), tracker, params);
    } catch (const std::exception& e) {
        return e.what();
    }
    return {};
}

// A V35 run of `count` shares on a null root; the deepest `k36` desire 36.
uint256 build_v35_window(dgb::ShareTracker& tracker, int count, int k36, uint64_t salt)
{
    uint256 prev;
    for (int i = 0; i < count; ++i) {
        const uint256 h = hx((salt << 24) + 0x7e00 + static_cast<uint64_t>(i));
        auto* sh = new dgb::PaddingBugfixShare();
        sh->m_hash = h;
        sh->m_prev_hash = prev;
        sh->m_desired_version = i < k36 ? 36 : 35;
        sh->m_bits = 0x1e0fffff;
        sh->m_max_bits = 0x1e0fffff;
        dgb::ShareType st;
        st = sh;
        tracker.add(st);
        prev = h;
    }
    return prev;
}

int64_t version_of(dgb::ShareType& st)
{
    int64_t v = 0;
    st.invoke([&](auto* o) { v = std::remove_pointer_t<decltype(o)>::version; });
    return v;
}

bool is_version_refusal(const std::string& why)
{
    return why.find("invalid version jump") != std::string::npos
        || why.find("is not accepted") != std::string::npos
        || why.find("switch without") != std::string::npos;
}

std::string rule(int64_t parent, int64_t share, bool history, bool* weight = nullptr)
{
    return dgb::version_transition_refusal(parent, share, history, weight);
}

} // namespace

TEST(DgbShareVersionSet, AcceptedSetIs35And36WithTheRatchet)
{
    {
        RatchetFlag held(false);
        EXPECT_TRUE(dgb::share_version_accepted(35));
        for (int64_t v : {17, 33, 34, 36, 37})
            EXPECT_FALSE(dgb::share_version_accepted(v)) << v;
    }
    {
        RatchetFlag ratchet(true);
        EXPECT_TRUE(dgb::share_version_accepted(35));
        EXPECT_TRUE(dgb::share_version_accepted(36));
        for (int64_t v : {17, 33, 34, 37})
            EXPECT_FALSE(dgb::share_version_accepted(v)) << v;
    }
}

TEST(DgbShareVersionSet, LoadShareRefusesTypesBelow35BeforeParsing)
{
    for (int64_t type : {17, 33, 34}) {
        std::vector<unsigned char> none;
        PackStream ps(none);
        try {
            dgb::load_share(type, ps, NetService{"test", 0});
            ADD_FAILURE() << "type " << type << " loaded";
        } catch (const std::exception& e) {
            EXPECT_EQ(std::string(e.what()), "obsolete share version " + std::to_string(type));
        }
        chain::RawShare raw(static_cast<uint64_t>(type), BaseScript());
        try {
            dgb::load_share(raw, NetService{"test", 0});
            ADD_FAILURE() << "raw type " << type << " loaded";
        } catch (const std::exception& e) {
            EXPECT_EQ(std::string(e.what()), "obsolete share version " + std::to_string(type));
        }
    }

    // A packed V35 share loads through both overloads.
    dgb::PaddingBugfixShare v35;
    v35.m_coinbase.m_data = {0x03, 0x01, 0x02, 0x03};
    v35.m_hash_link.m_state.m_data.assign(32, 0x00);
    dgb::ShareType packed_st;
    packed_st = new dgb::PaddingBugfixShare(v35);
    auto packed = pack(packed_st);
    const std::vector<unsigned char> bytes(reinterpret_cast<const unsigned char*>(packed.data()),
                                           reinterpret_cast<const unsigned char*>(packed.data()) + packed.size());
    {
        std::vector<unsigned char> copy = bytes;
        PackStream ps(copy);
        auto loaded = dgb::load_share(35, ps, NetService{"test", 0});
        EXPECT_EQ(version_of(loaded), 35);
    }
    {
        chain::RawShare raw(35, BaseScript(bytes));
        auto loaded = dgb::load_share(raw, NetService{"test", 0});
        EXPECT_EQ(version_of(loaded), 35);
    }
}

TEST(DgbShareVersionSet, InitVerifyRefusesTypesBelow35)
{
    for (bool ratchet : {false, true}) {
        RatchetFlag flag(ratchet);
        EXPECT_EQ(init_refusal<dgb::Share>(), "obsolete share version 17") << ratchet;
        EXPECT_EQ(init_refusal<dgb::NewShare>(), "obsolete share version 33") << ratchet;
        EXPECT_EQ(init_refusal<dgb::SegwitMiningShare>(), "obsolete share version 34") << ratchet;
        EXPECT_EQ(init_refusal<dgb::PaddingBugfixShare>().find("obsolete"), std::string::npos) << ratchet;
    }
}

TEST(DgbShareVersionSet, TransitionsWhileHeld)
{
    RatchetFlag held(false);
    for (bool history : {false, true}) {
        bool weight = true;
        EXPECT_EQ(rule(35, 35, history, &weight), "") << history;
        EXPECT_FALSE(weight);
        EXPECT_EQ(rule(35, 34, history), "share version 34 is not accepted") << history;
        EXPECT_EQ(rule(34, 34, history), "share version 34 is not accepted") << history;
        EXPECT_EQ(rule(35, 33, history), "share version 33 is not accepted") << history;
        EXPECT_EQ(rule(35, 17, history), "share version 17 is not accepted") << history;
        EXPECT_EQ(rule(34, 35, history), "invalid version jump from 34 to 35") << history;
        EXPECT_EQ(rule(35, 36, history), "share version 36 is not accepted") << history;
        EXPECT_EQ(rule(36, 35, history), "invalid version jump from 36 to 35") << history;
    }
}

TEST(DgbShareVersionSet, TransitionsWithTheRatchet)
{
    RatchetFlag ratchet(true);
    bool weight = false;
    EXPECT_EQ(rule(35, 36, true, &weight), "");
    EXPECT_TRUE(weight) << "35 -> 36 goes on to the 60% rule";
    EXPECT_EQ(rule(35, 36, false, &weight), "switch without enough history");
    for (bool history : {false, true}) {
        weight = true;
        EXPECT_EQ(rule(36, 35, history, &weight), "") << history;
        EXPECT_FALSE(weight);
        EXPECT_EQ(rule(36, 36, history, &weight), "") << history;
        EXPECT_EQ(rule(35, 35, history), "") << history;
        EXPECT_EQ(rule(36, 34, history), "share version 34 is not accepted") << history;
        EXPECT_EQ(rule(35, 34, history), "share version 34 is not accepted") << history;
        EXPECT_EQ(rule(34, 35, history), "invalid version jump from 34 to 35") << history;
        EXPECT_EQ(rule(34, 36, history), "invalid version jump from 34 to 36") << history;
    }
}

// share_check on a real tracker: the parent's depth decides "history".
TEST(DgbShareVersionSet, ShareCheckRefusesAV34OnAV35ParentWithAndWithoutHistory)
{
    RatchetFlag held(false);
    const auto params = dgb::make_coin_params(false);
    dgb::ShareTracker shallow;
    const uint256 tip1 = build_run<dgb::PaddingBugfixShare>(shallow, 1, uint256(), 1);
    EXPECT_EQ(check_refusal<dgb::SegwitMiningShare>(shallow, tip1), "share version 34 is not accepted");

    dgb::ShareTracker deep;
    const uint256 tip2 = build_run<dgb::PaddingBugfixShare>(
        deep, static_cast<int>(params.chain_length) + 1, uint256(), 2);
    ASSERT_GE(deep.chain.get_height(tip2), static_cast<int32_t>(params.chain_length));
    EXPECT_EQ(check_refusal<dgb::SegwitMiningShare>(deep, tip2), "share version 34 is not accepted");
}

TEST(DgbShareVersionSet, ShareCheckRefusesV35OnV36WhileHeldAndAShallowUpgrade)
{
    dgb::ShareTracker tracker;
    const uint256 v36 = build_run<dgb::MergedMiningShare>(tracker, 1, uint256(), 3);
    const uint256 v35 = build_run<dgb::PaddingBugfixShare>(tracker, 1, uint256(), 4);
    {
        RatchetFlag held(false);
        EXPECT_EQ(check_refusal<dgb::PaddingBugfixShare>(tracker, v36), "invalid version jump from 36 to 35");
    }
    {
        RatchetFlag ratchet(true);
        EXPECT_EQ(check_refusal<dgb::MergedMiningShare>(tracker, v35), "switch without enough history");
    }
}

TEST(DgbShareVersionSet, StoredSharesOfAVersionNotAcceptedAndTheirDescendantsAreNotLoaded)
{
    {
        RatchetFlag held(false);
        dgb::StoredShareFilter f;
        // A V35 run, a V34 share on it, then V35 shares on the V34.
        EXPECT_FALSE(f.version_refused(35, hx(1)));
        EXPECT_FALSE(f.parent_refused(uint256(), hx(1)));
        EXPECT_TRUE(f.version_refused(34, hx(2)));
        EXPECT_FALSE(f.version_refused(35, hx(3)));
        EXPECT_TRUE(f.parent_refused(hx(2), hx(3)));       // child of the V34
        EXPECT_FALSE(f.version_refused(35, hx(4)));
        EXPECT_TRUE(f.parent_refused(hx(3), hx(4)));       // grandchild
        EXPECT_FALSE(f.version_refused(35, hx(5)));
        EXPECT_FALSE(f.parent_refused(hx(1), hx(5)));      // sibling on the V35 run
        EXPECT_TRUE(f.version_refused(36, hx(6)));         // V36 while held
        EXPECT_FALSE(f.version_refused(35, hx(7)));
        EXPECT_TRUE(f.parent_refused(hx(6), hx(7)));
        for (int64_t v : {17, 33})
            EXPECT_TRUE(f.version_refused(v, hx(100 + static_cast<uint64_t>(v))));
        EXPECT_EQ(f.skipped, 7);
    }
    {
        RatchetFlag ratchet(true);
        dgb::StoredShareFilter f;
        EXPECT_FALSE(f.version_refused(36, hx(6)));
        EXPECT_FALSE(f.version_refused(35, hx(7)));
        EXPECT_FALSE(f.parent_refused(hx(6), hx(7)));
        EXPECT_TRUE(f.version_refused(34, hx(8)));
        EXPECT_EQ(f.skipped, 1);
    }
}

// With the ratchet, 35 -> 36 on a parent exactly chain_length deep: the
// window [CL*9/10, CL) behind the parent (288 shares) needs >= 60% of its
// work desiring 36 (173 of 288 shares; 172 is refused).
TEST(DgbShareVersionSet, ShareCheckUpgradeTo36NeedsSixtyPercentOfTheWindow)
{
    RatchetFlag ratchet(true);
    const auto params = dgb::make_coin_params(false);
    const int cl = static_cast<int>(params.chain_length);
    ASSERT_EQ(cl, 2880);
    const int window = cl / 10;
    const int at60 = (window * 60 + 99) / 100;
    ASSERT_EQ(at60, 173);

    dgb::ShareTracker under;
    const uint256 tip_under = build_v35_window(under, cl, at60 - 1, 5);
    ASSERT_EQ(under.chain.get_height(tip_under), cl);
    EXPECT_EQ(check_refusal<dgb::MergedMiningShare>(under, tip_under), "switch without enough hash power upgraded");

    dgb::ShareTracker enough;
    const uint256 tip_enough = build_v35_window(enough, cl, at60, 6);
    ASSERT_EQ(enough.chain.get_height(tip_enough), cl);
    const std::string why = check_refusal<dgb::MergedMiningShare>(enough, tip_enough);
    EXPECT_FALSE(is_version_refusal(why)) << why;
}

TEST(DgbShareVersionSet, ShareCheckV35OnV36PassesTheGateWithTheRatchet)
{
    RatchetFlag ratchet(true);
    dgb::ShareTracker tracker;
    const uint256 v36 = build_run<dgb::MergedMiningShare>(tracker, 1, uint256(), 7);
    const std::string why = check_refusal<dgb::PaddingBugfixShare>(tracker, v36);
    EXPECT_FALSE(is_version_refusal(why)) << why;
}
