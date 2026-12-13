// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Which headers the LTC and DOGE header chains store.
//  - Work: a branch that ends more than 144 of the tip's block proofs below the
//    tip is not stored (core/coin/header_work_floor.hpp). A real chain switch,
//    a fresh start and a catch-up after downtime are.
//  - Time: after the median time past, and at
//    most 7200 s ahead of the clock.
// ---------------------------------------------------------------------------

#include "ltc_mined_headers.hpp"

#include <gtest/gtest.h>

#include <core/coin/header_work_floor.hpp>
#include <impl/doge/coin/header_chain.hpp>
#include <impl/ltc/coin/header_chain.hpp>

#include <algorithm>
#include <memory>
#include <span>
#include <cstdint>
#include <string>
#include <vector>

namespace {

using LtcChain = ltc::coin::HeaderChain;
using Header = ltc::coin::BlockHeaderType;

/// A chain on easy testnet parameters, with a clock the test moves.
struct LtcRig {
    ltc::coin::LTCChainParams params = [] {
        auto p = ltc_test::easy_testnet_params();
        p.allow_min_difficulty = false;   // the floor is off on min-difficulty networks
        return p;
    }();
    LtcChain chain{params};
    Header genesis = ltc_test::easy_testnet_genesis();
    int64_t clock = static_cast<int64_t>(genesis.m_timestamp) + 100 * 24 * 3600;

    LtcRig()
    {
        chain.set_clock([this] { return clock; });
        EXPECT_TRUE(chain.add_header(genesis));
    }

    /// `n` mined headers on `from`, `step` seconds apart; `salt` keeps branches apart.
    std::vector<Header> branch(const Header& from, size_t n, uint32_t salt, int64_t step = 150)
    {
        std::vector<Header> out;
        Header prev = from;
        for (size_t i = 0; i < n; ++i) {
            Header h;
            h.m_version = 4;
            h.m_previous_block = ltc::coin::block_hash(prev);
            h.m_merkle_root.SetHex(std::to_string(1'000'000u * salt + i));
            h.m_timestamp = static_cast<uint32_t>(prev.m_timestamp + step);
            h.m_bits = ltc_test::kEasyBits;
            h.m_nonce = 0;
            ltc_test::mine(h, params);
            out.push_back(h);
            prev = h;
        }
        return out;
    }

    /// The main chain, `n` headers on the genesis.
    std::vector<Header> main(size_t n)
    {
        auto v = branch(genesis, n, 1);
        EXPECT_EQ(chain.add_headers(v), static_cast<int>(n));
        return v;
    }

    bool has(const Header& h) const { return chain.has_header(ltc::coin::block_hash(h)); }
};

} // namespace

// The main chain has 300 blocks' work on the genesis. The floor is 144 proofs below
// it: genesis + 156 blocks, 157 proofs.
TEST(LtcHeaderWorkFloor, ABranchOneProofShortIsNotStored)
{
    LtcRig r;
    r.main(300);
    const auto shorter = r.branch(r.genesis, 155, 2);
    EXPECT_EQ(r.chain.add_headers(shorter), 0);
    EXPECT_FALSE(r.has(shorter.front()));
    EXPECT_FALSE(r.has(shorter.back()));
    EXPECT_EQ(r.chain.low_work_batches(), 1u);

    const auto enough = r.branch(r.genesis, 156, 3);
    EXPECT_EQ(r.chain.add_headers(enough), 156);
    EXPECT_TRUE(r.has(enough.back()));
}

// Headers that would reach the floor only by a claim their proof of work does not back.
TEST(LtcHeaderWorkFloor, ClaimedWorkWithoutItsProofStoresNothing)
{
    LtcRig r;
    r.main(300);
    auto light = r.branch(r.genesis, 20, 2);
    Header heavy;
    heavy.m_version = 4;
    heavy.m_previous_block = ltc::coin::block_hash(light.back());
    heavy.m_merkle_root.SetHex("777");
    heavy.m_timestamp = light.back().m_timestamp + 150;
    heavy.m_bits = 0x1d00ffff;   // far harder than the header's real hash
    heavy.m_nonce = 0;
    ASSERT_FALSE(ltc::coin::check_pow(ltc::coin::pow_hash(heavy, r.params.pow_func), heavy.m_bits,
                                      r.params.pow_limit));
    light.push_back(heavy);
    EXPECT_EQ(r.chain.add_headers(light), 0);
    EXPECT_FALSE(r.has(light.front()));
}

TEST(LtcHeaderWorkFloor, ASingleHeaderIsHeldToTheSameFloor)
{
    LtcRig r;
    const auto main = r.main(300);
    const auto low = r.branch(r.genesis, 1, 2);
    EXPECT_FALSE(r.chain.add_header(low[0]));
    const auto sibling = r.branch(main[298], 1, 3);   // beside the tip
    EXPECT_TRUE(r.chain.add_header(sibling[0]));
}

TEST(LtcHeaderWorkFloor, ARealChainSwitchIsStoredAndTakesTheTip)
{
    LtcRig r;
    const auto main = r.main(300);
    // Forks 250 deep, below the floor: the whole message has the work.
    const auto heavier = r.branch(main[49], 300, 2);
    EXPECT_EQ(r.chain.add_headers(heavier), 300);
    EXPECT_TRUE(r.has(heavier.front()));
    EXPECT_EQ(r.chain.height(), 350u);
    EXPECT_EQ(r.chain.tip()->block_hash, ltc::coin::block_hash(heavier.back()));
}

TEST(LtcHeaderWorkFloor, AFreshStartAndACatchUpAreStored)
{
    LtcRig r;
    EXPECT_EQ(r.chain.low_work_batches(), 0u);
    const auto first = r.main(50);                          // no tip work yet
    r.clock += 20 * 24 * 3600;                               // 20 days without a peer
    const auto later = r.branch(first.back(), 1000, 2);
    EXPECT_EQ(r.chain.add_headers(later), 1000);
    EXPECT_EQ(r.chain.height(), 1050u);
    EXPECT_EQ(r.chain.low_work_batches(), 0u);
}

// A chain re-rooted at a checkpoint above its tip: the first header on the root
// has no bits to be held to.
TEST(LtcHeaderChainRoot, AHeaderOnACheckpointRootIsTakenWhateverIsStoredBelow)
{
    LtcRig r;
    r.main(2100);   // more than a difficulty window
    uint256 root;
    root.SetHex("c0ffee");
    r.chain.set_dynamic_checkpoint(5000, root);
    Header h = r.branch(r.genesis, 1, 2)[0];
    h.m_previous_block = root;
    h.m_timestamp = static_cast<uint32_t>(r.clock);
    ltc_test::mine(h, r.params);
    EXPECT_TRUE(r.chain.add_header(h));
    EXPECT_EQ(r.chain.height(), 5001u);
}

// A headers message is one linked chain: headers after a break are ignored.
TEST(LtcHeaderWorkFloor, HeadersAfterABreakInABatchAreIgnored)
{
    LtcRig r;
    const auto main = r.main(5);
    auto batch = r.branch(main.back(), 3, 2);
    const auto other = r.branch(main[3], 2, 3);
    batch.insert(batch.end(), other.begin(), other.end());
    EXPECT_EQ(r.chain.add_headers(batch), 3);
    EXPECT_FALSE(r.has(other[0]));
}

TEST(LtcHeaderTime, AHeaderIsLaterThanTheMedianTimePast)
{
    LtcRig r;
    const auto main = r.main(20);   // 150 s apart: the median of 11 is the 6th from the end
    Header h = r.branch(main.back(), 1, 2)[0];
    h.m_timestamp = main[main.size() - 6].m_timestamp;   // the median itself
    ltc_test::mine(h, r.params);
    EXPECT_FALSE(r.chain.add_header(h));
    ++h.m_timestamp;
    ltc_test::mine(h, r.params);
    EXPECT_TRUE(r.chain.add_header(h));
}

// The refusal is temporary: the same header is taken once the clock reaches it.
TEST(LtcHeaderTime, AHeaderAtMostTwoHoursAheadOfTheClockIsTaken)
{
    LtcRig r;
    const auto main = r.main(20);
    const int64_t edge = r.clock + core::coin::MAX_HEADER_FUTURE_S;
    Header h = r.branch(main.back(), 1, 2)[0];
    h.m_timestamp = static_cast<uint32_t>(edge + 1);
    ltc_test::mine(h, r.params);
    EXPECT_FALSE(r.chain.add_header(h));
    EXPECT_FALSE(r.has(h));
    r.clock += 1;
    EXPECT_TRUE(r.chain.add_header(h));
}

// The header at a retarget height is held to the 2 h rule like any other.
TEST(LtcHeaderTime, TheRetargetHeaderCannotDateItselfAhead)
{
    LtcRig r;
    const auto main = r.main(2015);   // the next header, height 2016, retargets
    r.clock = main.back().m_timestamp;
    Header late = r.branch(main.back(), 1, 2)[0];
    late.m_timestamp = static_cast<uint32_t>(r.clock + 30 * 24 * 3600);
    ltc_test::mine(late, r.params);
    EXPECT_FALSE(r.chain.add_header(late));
    EXPECT_TRUE(r.chain.add_header(r.branch(main.back(), 1, 3)[0]));
}

// Mainnet parameters and real difficulty, with a proof of work that always
// passes and is counted.
namespace {

struct LtcRealBits {
    static constexpr uint32_t kBits = 0x1a01d2c3;
    std::shared_ptr<int> hashed = std::make_shared<int>(0);
    ltc::coin::LTCChainParams params;
    std::unique_ptr<LtcChain> chain;
    int64_t clock = 1'800'000'000;
    uint256 old_tip;       // of the chain below the second root
    uint32_t old_time = 0;

    LtcRealBits()
    {
        params = ltc::coin::make_ltc_chain_params_mainnet();
        params.pow_func = [n = hashed](std::span<const unsigned char>) { ++*n; return uint256(uint64_t{1}); };
        chain = std::make_unique<LtcChain>(params);
        chain->set_clock([this] { return clock; });
        // 2,100 headers on a first checkpoint: more than a difficulty window.
        uint256 root;
        root.SetHex("aa01");
        chain->set_dynamic_checkpoint(100'000, root);
        const auto v = run(root, 1'600'000'000, 2100, kBits, 1);
        EXPECT_EQ(chain->add_headers(v), 2100);
        old_tip = ltc::coin::block_hash(v.back());
        old_time = v.back().m_timestamp;
    }

    std::vector<Header> run(uint256 prev, uint32_t time, size_t n, uint32_t bits, uint32_t salt) const
    {
        std::vector<Header> out;
        for (size_t i = 0; i < n; ++i) {
            Header h;
            h.m_version = 0x20000000;
            h.m_previous_block = prev;
            h.m_merkle_root.SetHex(std::to_string(1'000'000u * salt + i));
            h.m_timestamp = static_cast<uint32_t>(time + 150 * (i + 1));
            h.m_bits = bits;
            h.m_nonce = 0;
            out.push_back(h);
            prev = ltc::coin::block_hash(h);
        }
        return out;
    }

    /// kBits with its target shifted `n` bits down (harder).
    static uint32_t harder(unsigned n)
    {
        uint256 t;
        t.SetCompact(kBits);
        t >>= n;
        return t.GetCompact();
    }
};

} // namespace

// The first retarget above a checkpoint root reads a block below it: bits one
// retarget could give are taken, others are not.
TEST(LtcHeaderChainRoot, TheFirstRetargetAboveTheRootTakesWhatARetargetCouldGive)
{
    LtcRealBits r;
    uint256 root;
    root.SetHex("aa02");
    r.chain->set_dynamic_checkpoint(201'598, root);   // 201,600 retargets
    const auto one = r.run(root, 1'700'000'000, 1, LtcRealBits::kBits, 2);
    ASSERT_TRUE(r.chain->add_header(one[0]));
    const uint256 prev = ltc::coin::block_hash(one[0]);
    EXPECT_FALSE(r.chain->add_header(r.run(prev, 1'700'000'200, 1, LtcRealBits::harder(3), 3)[0]));
    EXPECT_TRUE(r.chain->add_header(r.run(prev, 1'700'000'200, 1, LtcRealBits::harder(1), 4)[0]));
    EXPECT_EQ(r.chain->height(), 201'600u);
}

// A re-rooted chain is not taken back below its checkpoint.
TEST(LtcHeaderChainRoot, AHeaderBelowTheStoredCheckpointIsRefused)
{
    LtcRealBits r;
    uint256 root;
    root.SetHex("aa02");
    r.chain->set_dynamic_checkpoint(201'598, root);
    EXPECT_FALSE(r.chain->add_header(r.run(r.old_tip, r.old_time, 1, LtcRealBits::kBits, 5)[0]));
    EXPECT_EQ(r.chain->height(), 201'598u);
}

// The first header refused ends its batch: at most one step is hashed.
TEST(LtcHeaderWorkFloor, ARefusedBatchCostsOneStepOfHashes)
{
    LtcRealBits r;
    const auto batch = r.run(r.old_tip, r.old_time, 2000, LtcRealBits::harder(1), 6);   // not the expected bits
    for (int i = 0; i < 2; ++i) {
        const int before = *r.hashed;
        EXPECT_EQ(r.chain->add_headers(batch), 0);
        EXPECT_LE(*r.hashed - before, 100);
    }
}

// ── DOGE ────────────────────────────────────────────────────────────────────

namespace {

/// testnet4alpha's parameters with the most permissive PoW limit, AuxPoW far
/// off: a header's own scrypt is its proof of work.
struct DogeRig {
    doge::coin::DOGEChainParams params = doge::coin::DOGEChainParams::testnet4alpha();
    Header genesis;
    std::unique_ptr<doge::coin::HeaderChain> chain;
    int64_t clock = 0;

    DogeRig()
    {
        params.pow_limit.SetCompact(ltc_test::kEasyBits);
        params.allow_min_difficulty = false;   // the floor is off on min-difficulty networks
        params.auxpow_height = 1'000'000;
        params.digishield_height = 1'000'000;   // 240-block retargets only: bits stay put
        genesis.m_version = 1;
        genesis.m_previous_block.SetNull();
        genesis.m_merkle_root.SetHex("5b2a3f53f605d62c53e62932dac6925e3d74afa5a4b459745c36d42d0ed26a69");
        genesis.m_timestamp = 1391503289;
        genesis.m_bits = ltc_test::kEasyBits;
        genesis.m_nonce = 0;
        params.genesis_hash = doge::coin::block_hash(genesis);
        clock = static_cast<int64_t>(genesis.m_timestamp) + 100 * 24 * 3600;
        chain = std::make_unique<doge::coin::HeaderChain>(params);
        chain->set_clock([this] { return clock; });
        EXPECT_TRUE(chain->add_header(genesis));
    }

    Header child(const Header& prev, uint32_t salt, uint32_t i, int64_t step = 60) const
    {
        Header h;
        h.m_version = 4;
        h.m_previous_block = doge::coin::block_hash(prev);
        h.m_merkle_root.SetHex(std::to_string(1'000'000u * salt + i));
        h.m_timestamp = static_cast<uint32_t>(prev.m_timestamp + step);
        h.m_bits = ltc_test::kEasyBits;
        h.m_nonce = 0;
        while (!doge::coin::check_pow(doge::coin::scrypt_hash(h), h.m_bits, params.pow_limit))
            ++h.m_nonce;
        return h;
    }

    std::vector<Header> branch(const Header& from, size_t n, uint32_t salt, int64_t step = 60) const
    {
        std::vector<Header> out;
        Header prev = from;
        for (size_t i = 0; i < n; ++i)
            out.push_back(prev = child(prev, salt, static_cast<uint32_t>(i), step));
        return out;
    }

    bool has(const Header& h) const { return chain->has_header(doge::coin::block_hash(h)); }
};

} // namespace

TEST(DogeHeaderWorkFloor, ABranchOneProofShortIsNotStored)
{
    DogeRig r;
    EXPECT_EQ(r.chain->add_headers(r.branch(r.genesis, 200, 1)), 200);   // floor: 57 proofs
    const auto shorter = r.branch(r.genesis, 55, 2);
    EXPECT_EQ(r.chain->add_headers(shorter), 0);
    EXPECT_FALSE(r.has(shorter.front()));
    EXPECT_EQ(r.chain->low_work_batches(), 1u);
    const auto enough = r.branch(r.genesis, 56, 3);
    EXPECT_EQ(r.chain->add_headers(enough), 56);
}

TEST(DogeHeaderWorkFloor, ClaimedWorkWithoutItsProofStoresNothing)
{
    DogeRig r;
    EXPECT_EQ(r.chain->add_headers(r.branch(r.genesis, 200, 1)), 200);
    auto light = r.branch(r.genesis, 20, 2);
    Header heavy = r.child(light.back(), 2, 99);
    heavy.m_bits = 0x1d00ffff;   // far harder than the header's real hash
    ASSERT_FALSE(doge::coin::check_pow(doge::coin::scrypt_hash(heavy), heavy.m_bits, r.params.pow_limit));
    light.push_back(heavy);
    EXPECT_EQ(r.chain->add_headers(light), 0);
    EXPECT_FALSE(r.has(light.front()));
}

// A chain re-rooted at a checkpoint above its tip: the first header on the root
// has no bits to be held to.
TEST(DogeHeaderChainRoot, AHeaderOnACheckpointRootIsTakenWhateverIsStoredBelow)
{
    DogeRig r;
    const auto main = r.branch(r.genesis, 200, 1);
    EXPECT_EQ(r.chain->add_headers(main), 200);
    EXPECT_EQ(r.chain->add_headers(r.branch(main[99], 60, 2)), 60);   // more than 250 headers stored
    uint256 root;
    root.SetHex("c0ffee");
    r.chain->set_dynamic_checkpoint(5000, root);
    Header h = r.child(main[0], 3, 0);
    h.m_previous_block = root;
    h.m_timestamp = static_cast<uint32_t>(r.clock);
    while (!doge::coin::check_pow(doge::coin::scrypt_hash(h), h.m_bits, r.params.pow_limit))
        ++h.m_nonce;
    EXPECT_TRUE(r.chain->add_header(h));
    EXPECT_EQ(r.chain->height(), 5001u);
}

TEST(DogeHeaderWorkFloor, ASingleHeaderIsHeldToTheSameFloor)
{
    DogeRig r;
    const auto main = r.branch(r.genesis, 200, 1);
    EXPECT_EQ(r.chain->add_headers(main), 200);
    EXPECT_FALSE(r.chain->add_header(r.child(r.genesis, 2, 0)));
    EXPECT_TRUE(r.chain->add_header(r.child(main[198], 3, 0)));   // beside the tip
}

TEST(DogeHeaderWorkFloor, ARealChainSwitchAndACatchUpAreStored)
{
    DogeRig r;
    const auto main = r.branch(r.genesis, 200, 1);
    EXPECT_EQ(r.chain->add_headers(main), 200);
    const auto heavier = r.branch(main[99], 110, 2);   // forks 100 deep, 10 longer
    EXPECT_EQ(r.chain->add_headers(heavier), 110);
    EXPECT_EQ(r.chain->height(), 210u);
    r.clock += 30 * 24 * 3600;
    // Below height 240, DOGE's next retarget.
    EXPECT_EQ(r.chain->add_headers(r.branch(heavier.back(), 20, 3)), 20);
    EXPECT_EQ(r.chain->height(), 230u);
    EXPECT_EQ(r.chain->low_work_batches(), 0u);
}

// A branch that dates itself ahead stops two hours past the clock.
TEST(DogeHeaderTime, ABranchsTimesStopTwoHoursAheadOfTheClock)
{
    DogeRig r;
    const auto main = r.branch(r.genesis, 200, 1);
    EXPECT_EQ(r.chain->add_headers(main), 200);
    r.clock = main.back().m_timestamp;
    const auto ahead = r.branch(main[189], 40, 2, 300);   // 300 s a header: over the edge at the 25th
    const int taken = r.chain->add_headers(ahead);
    EXPECT_EQ(taken, static_cast<int>((r.clock + core::coin::MAX_HEADER_FUTURE_S - main[189].m_timestamp) / 300));
    EXPECT_LT(taken, 40);
    EXPECT_FALSE(r.has(ahead.back()));
}

TEST(DogeHeaderTime, AHeaderIsLaterThanTheMedianTimePast)
{
    DogeRig r;
    const auto main = r.branch(r.genesis, 20, 1);
    EXPECT_EQ(r.chain->add_headers(main), 20);
    Header h = r.child(main.back(), 2, 0, 60);
    h.m_timestamp = main[main.size() - 6].m_timestamp;
    const auto mine = [&] {
        while (!doge::coin::check_pow(doge::coin::scrypt_hash(h), h.m_bits, r.params.pow_limit))
            ++h.m_nonce;
    };
    mine();
    EXPECT_FALSE(r.chain->add_header(h));
    ++h.m_timestamp;
    mine();
    EXPECT_TRUE(r.chain->add_header(h));
}

// ── DOGE at real difficulty ─────────────────────────────────────────────────

namespace {

/// Mainnet parameters, AuxPoW headers taken without their proof.
struct DogeRealBits {
    static constexpr uint32_t kBits = 0x1a01d2c3;
    doge::coin::HeaderChain chain{doge::coin::DOGEChainParams::mainnet()};
    uint256 old_tip;
    uint32_t old_time = 0;

    DogeRealBits()
    {
        chain.set_require_auxpow_proof(false);
        chain.set_clock([] { return int64_t{1'800'000'000}; });
        uint256 root;
        root.SetHex("dd01");
        chain.set_dynamic_checkpoint(5'000'000, root);
        const auto v = run(root, 1'600'000'000, 300, kBits, 1);
        EXPECT_EQ(chain.add_headers(v), 300);
        old_tip = doge::coin::block_hash(v.back());
        old_time = v.back().m_timestamp;
        root.SetHex("dd02");
        chain.set_dynamic_checkpoint(6'000'000, root);
    }

    static std::vector<Header> run(uint256 prev, uint32_t time, size_t n, uint32_t bits, uint32_t salt)
    {
        std::vector<Header> out;
        for (size_t i = 0; i < n; ++i) {
            Header h;
            h.m_version = 0x00620104;
            h.m_previous_block = prev;
            h.m_merkle_root.SetHex(std::to_string(1'000'000u * salt + i));
            h.m_timestamp = static_cast<uint32_t>(time + 60 * (i + 1));
            h.m_bits = bits;
            h.m_nonce = 0;
            out.push_back(h);
            prev = doge::coin::block_hash(h);
        }
        return out;
    }
};

} // namespace

// The second header above a checkpoint root retargets on the root's time, which
// is not stored: bits one retarget could give are taken, others are not.
TEST(DogeHeaderChainRoot, TheSecondHeaderAboveTheRootTakesWhatARetargetCouldGive)
{
    DogeRealBits r;
    uint256 root;
    root.SetHex("dd02");
    const auto first = r.run(root, 1'700'000'000, 1, DogeRealBits::kBits, 2);
    ASSERT_TRUE(r.chain.add_header(first[0]));
    const uint256 prev = doge::coin::block_hash(first[0]);
    uint256 t;
    t.SetCompact(DogeRealBits::kBits);
    t >>= 1;
    EXPECT_FALSE(r.chain.add_header(r.run(prev, 1'700'000'060, 1, t.GetCompact(), 3)[0]));
    EXPECT_TRUE(r.chain.add_header(r.run(prev, 1'700'000'060, 1, DogeRealBits::kBits, 4)[0]));
    EXPECT_EQ(r.chain.height(), 6'000'002u);
}

TEST(DogeHeaderChainRoot, AHeaderBelowTheStoredCheckpointIsRefused)
{
    DogeRealBits r;
    EXPECT_FALSE(r.chain.add_header(r.run(r.old_tip, r.old_time, 1, DogeRealBits::kBits, 5)[0]));
    EXPECT_EQ(r.chain.height(), 6'000'000u);
}
