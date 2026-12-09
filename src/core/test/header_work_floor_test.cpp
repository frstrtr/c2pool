// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// core::coin::header_work_floor (core/coin/header_work_floor.hpp): the total
// work a chain of headers from a coin peer needs before it is stored, over a
// toy header store (hashes are numbers, every block has its own proof).
//   - header_work_floor: the tip's work less 144 tip blocks, at least the
//     minimum chain work; none below it;
//   - HeaderBatchWork: a chain inside the buffer, a longer one that ends at the
//     floor, one that ends below it; a claim without its proof of work; headers
//     that are not linked.
// Rides core_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <core/coin/header_work_floor.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <vector>

using core::coin::header_work_floor;
using core::coin::HeaderBatchWork;

namespace {

uint256 n(uint64_t v) { return uint256(v); }

struct Header
{
    uint256  m_previous_block;
    uint64_t id{0};
    uint64_t proof{0};
    bool     pow{true};
};

// A header store that asks HeaderBatchWork as a header chain does.
struct Store
{
    std::map<uint64_t, uint256> work;   // id -> total work
    uint256 tip_work, tip_proof, min_work;
    std::size_t pow_checks = 0, hashes = 0, refused = 0, bad_proof = 0;

    // `blocks` blocks of `proof` each, ids 1..blocks.
    Store(uint64_t blocks, uint64_t proof, uint64_t min = 0) : tip_proof(proof), min_work(min)
    {
        for (uint64_t h = 1; h <= blocks; ++h)
            work[h] = n(h * proof);
        tip_work = n(blocks * proof);
    }

    std::size_t add(const std::vector<Header>& headers)
    {
        HeaderBatchWork gate(headers, header_work_floor(tip_work, tip_proof, min_work));
        std::size_t stored = 0;
        for (std::size_t i = 0; i < headers.size(); ++i) {
            const Header& h = headers[i];
            if (work.count(h.id)) continue;
            const auto parent = work.find(h.m_previous_block.GetLow64());
            if (parent == work.end()) continue;
            if (!gate.allows(i, parent->second,
                             [this](const Header& x) { ++hashes; return n(x.id); },
                             [](const Header& x) { return n(x.proof); },
                             [&](std::size_t k) { ++pow_checks; return headers[k].pow; }))
                continue;
            if (!h.pow) continue;
            work[h.id] = parent->second + n(h.proof);
            ++stored;
        }
        refused += gate.refused();
        bad_proof += gate.bad_proof();
        return stored;
    }
};

// `count` linked headers on block `parent`, ids from `first` on.
std::vector<Header> chain_on(uint64_t parent, std::size_t count, uint64_t proof, uint64_t first = 1'000'000)
{
    std::vector<Header> v;
    for (std::size_t i = 0; i < count; ++i) {
        v.push_back(Header{n(parent), first + i, proof, true});
        parent = first + i;
    }
    return v;
}

constexpr uint64_t kProof = 1000;

} // namespace

TEST(HeaderWorkFloor, TipLess144BlocksAndTheMinimum)
{
    EXPECT_EQ(header_work_floor(n(1'000'000), n(1000), n(0)), n(856'000));
    EXPECT_EQ(header_work_floor(n(1'000'000), n(1000), n(0), 576), n(424'000));
    EXPECT_EQ(header_work_floor(n(144'000), n(1000), n(0)), n(0));
    EXPECT_EQ(header_work_floor(n(1000), n(1000), n(0)), n(0));
    // Never below the minimum chain work once the tip has it.
    EXPECT_EQ(header_work_floor(n(1'000'000), n(1000), n(900'000)), n(900'000));
    EXPECT_EQ(header_work_floor(n(1'000'000), n(1000), n(1'000'000)), n(1'000'000));
    // The tip has less than the minimum.
    EXPECT_EQ(header_work_floor(n(999'999), n(1000), n(1'000'000)), n(0));
}

TEST(HeaderWorkFloor, HeadersOnTheTipAreStoredWithoutAnyExtraWork)
{
    Store s(2000, kProof);
    EXPECT_EQ(s.add(chain_on(2000, 2000, 1)), 2000u);
    EXPECT_EQ(s.hashes, 0u);
    EXPECT_EQ(s.pow_checks, 0u);
}

TEST(HeaderWorkFloor, AChainSwitchWithin144BlocksIsStored)
{
    // The branch may end 144 blocks of work below the tip, not more.
    for (uint64_t below : {1u, 100u, 144u, 145u}) {
        Store s(2000, kProof);
        EXPECT_EQ(s.add(chain_on(2000 - below, 1, kProof)), 1u) << below;
        EXPECT_EQ(s.refused, 0u) << below;
    }
    Store s(2000, kProof);
    EXPECT_EQ(s.add(chain_on(2000 - 146, 1, kProof)), 0u);
    EXPECT_EQ(s.refused, 1u);
    EXPECT_EQ(s.add(chain_on(2000 - 146, 2, kProof)), 2u);
}

TEST(HeaderWorkFloor, ALongerBranchIsStoredWhenItsMessageReachesTheFloor)
{
    Store s(5000, kProof);
    EXPECT_EQ(s.add(chain_on(3100, 2000, kProof)), 2000u);
    EXPECT_EQ(s.refused, 0u);
}

TEST(HeaderWorkFloor, AChainBelowTheFloorIsNotStored)
{
    Store s(5000, kProof);
    const auto chain = chain_on(1, 2000, 1);
    EXPECT_EQ(s.add(chain), 0u);
    EXPECT_EQ(s.refused, 1u);
    EXPECT_EQ(s.pow_checks, 0u);              // refused on its claims alone
    EXPECT_LE(s.hashes, 2000u);
    // The rest of it has no stored parent.
    EXPECT_EQ(s.add(chain_on(chain.back().id, 2000, 1, 2'000'000)), 0u);
    EXPECT_EQ(s.work.size(), 5000u);
}

TEST(HeaderWorkFloor, ClaimedWorkCountsOnlyWithItsProofOfWork)
{
    Store s(5000, kProof);
    auto chain = chain_on(1, 2000, 1);
    chain.back().proof = 10'000'000;
    chain.back().pow = false;
    EXPECT_EQ(s.add(chain), 0u);
    EXPECT_EQ(s.refused, 1u);
    EXPECT_EQ(s.bad_proof, 1u);
    EXPECT_EQ(s.pow_checks, 1u);              // the largest claim is checked first
    EXPECT_EQ(s.work.size(), 5000u);
    // The claim has its proof: the chain is stored, after that one check.
    s.pow_checks = 0;
    chain.back().pow = true;
    EXPECT_EQ(s.add(chain), 2000u);
    EXPECT_EQ(s.pow_checks, 1u);
    EXPECT_EQ(s.bad_proof, 1u);
}

TEST(HeaderWorkFloor, ProofIsCheckedUntilTheWorkIsEnough)
{
    // 200 blocks below the tip: the floor is 56 blocks' work away.
    Store s(5000, kProof);
    EXPECT_EQ(s.add(chain_on(4800, 300, kProof)), 300u);
    EXPECT_EQ(s.pow_checks, 56u);
    // Equal claims are checked in order.
    Store t(5000, kProof);
    auto chain = chain_on(4800, 300, kProof);
    chain[10].pow = false;
    EXPECT_EQ(t.add(chain), 0u);
    EXPECT_EQ(t.pow_checks, 11u);
    EXPECT_EQ(t.bad_proof, 1u);
}

TEST(HeaderWorkFloor, HeadersTheStoreHoldsAreNoReasonToRefuse)
{
    Store s(5000, kProof);
    // Blocks 4990..5000, then 10 new ones.
    std::vector<Header> v;
    for (uint64_t h = 4990; h <= 5000; ++h)
        v.push_back(Header{n(h - 1), h, kProof, true});
    const auto more = chain_on(5000, 10, kProof);
    v.insert(v.end(), more.begin(), more.end());
    EXPECT_EQ(s.add(v), 10u);
    EXPECT_EQ(s.refused, 0u);
}

TEST(HeaderWorkFloor, OnlyLinkedHeadersCountTogether)
{
    Store s(5000, kProof);
    // Siblings on block 1: each is a chain of its own.
    std::vector<Header> siblings;
    for (uint64_t i = 0; i < 2000; ++i)
        siblings.push_back(Header{n(1), 1'000'000 + i, 5000, true});
    EXPECT_EQ(s.add(siblings), 0u);
    EXPECT_EQ(s.refused, 2000u);
    // One message: a chain that reaches the floor, then one that does not.
    auto mixed = chain_on(4000, 1500, kProof);
    const auto low = chain_on(1, 400, 1, 3'000'000);
    mixed.insert(mixed.end(), low.begin(), low.end());
    EXPECT_EQ(s.add(mixed), 1500u);
    EXPECT_EQ(s.refused, 2001u);
}

TEST(HeaderWorkFloor, TheFloorStartsAtTheMinimumChainWork)
{
    Store s(5000, kProof, /*min=*/6'000'000);
    EXPECT_EQ(s.add(chain_on(1, 2000, 1)), 2000u);
    Store synced(5000, kProof, /*min=*/5'000'000);
    EXPECT_EQ(synced.add(chain_on(1, 2000, 1)), 0u);
}
