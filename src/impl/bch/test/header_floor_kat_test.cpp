// SPDX-License-Identifier: AGPL-3.0-or-later
// KAT: a chain of headers with too little work is not stored
// (core/coin/header_work_floor.hpp in HeaderChain::add_headers / add_header),
// and the time rules hold on a branch. Pure, network-free.
//
// On minable params, 200 headers above the root: a branch from the root needs
// the tip's work less 144 tip blocks. 55 headers are refused (nothing stored),
// 56 are stored. A single header at the root is refused; one on the parent of
// the tip is stored. On a branch within 144 blocks of the tip, a header more
// than 7200 s ahead of now and one at its parent's median time past are refused.
// On real mainnet ASERT, a parent 7200 s ahead of schedule eases the next
// block's target by less than 4 percent.
//
// Rides the allowlisted bch_asert_kat_test (its main() calls
// run_header_floor_checks()).

#include <cstdint>
#include <ctime>
#include <iostream>
#include <string>
#include <vector>

#include "../coin/anchored_params.hpp"
#include "../coin/bchn_anchor_record.hpp"
#include "../coin/header_chain.hpp"
#include "synthetic_chain.hpp"

namespace {

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " #cond " @ header_floor_kat_test.cpp:" << __LINE__ << "\n"; ++failures; } } while (0)

using bch::coin::BCHChainParams;
using bch::coin::HeaderChain;
using Rec = bch::coin::BchnAnchorRecord;

const uint256 kRoot = uint256S(std::string(Rec::hash));
constexpr uint32_t kMain = 200;

// 200 headers on the root, ending 600 s before now.
void build(HeaderChain& chain, std::vector<bch::test::SynthBlock>& main, uint32_t now)
{
    CHECK(chain.init());
    main = bch::test::synth_chain(chain.params(), Rec::height, kRoot, now - (kMain + 1) * 600, kMain, 600, /*salt=*/5);
    CHECK(chain.add_headers(bch::test::headers_of(main)) == static_cast<int>(kMain));
    CHECK(chain.height() == Rec::height + kMain);
}

std::vector<bch::coin::BlockHeaderType> side(const HeaderChain& chain, uint32_t height, const uint256& parent,
                                             uint32_t parent_time, uint32_t n, uint32_t salt, uint32_t first_time = 0)
{
    return bch::test::headers_of(
        bch::test::synth_chain(chain.params(), height, parent, parent_time, n, 600, salt, first_time));
}

void branch_needs_the_tips_work()
{
    const uint32_t now = static_cast<uint32_t>(std::time(nullptr));
    HeaderChain chain(bch::test::minable_params(Rec::height, kRoot, now - (kMain + 1) * 600, now - (kMain + 1) * 600 - 3600));
    std::vector<bch::test::SynthBlock> main;
    build(chain, main, now);
    const uint32_t root_time = now - (kMain + 1) * 600;

    const auto low = side(chain, Rec::height, kRoot, root_time, 55, /*salt=*/6);
    CHECK(chain.add_headers(low) == 0);
    CHECK(!chain.is_connected(bch::coin::block_hash(low.front())));

    const auto enough = side(chain, Rec::height, kRoot, root_time, 56, /*salt=*/7);
    CHECK(chain.add_headers(enough) == 56);
    CHECK(chain.is_connected(bch::coin::block_hash(enough.back())));
    CHECK(chain.height() == Rec::height + kMain);   // the branch has less work than the tip

    // One header: the block path (a received block's header).
    CHECK(!chain.add_header(side(chain, Rec::height, kRoot, root_time, 1, /*salt=*/8).front()));
    const auto& below_tip = main[main.size() - 2];
    const auto sibling = side(chain, below_tip.height, below_tip.hash, below_tip.block.m_timestamp, 1, /*salt=*/9);
    CHECK(chain.add_header(sibling.front()));
}

void time_rules_on_a_branch()
{
    const uint32_t now = static_cast<uint32_t>(std::time(nullptr));
    HeaderChain chain(bch::test::minable_params(Rec::height, kRoot, now - (kMain + 1) * 600, now - (kMain + 1) * 600 - 3600));
    std::vector<bch::test::SynthBlock> main;
    build(chain, main, now);
    const auto& parent = main[main.size() - 20];   // 20 below the tip: within the 144-block buffer
    const auto on = [&](uint32_t time, uint32_t salt) {
        return side(chain, parent.height, parent.hash, parent.block.m_timestamp, 1, salt, time).front();
    };
    CHECK(!chain.add_header(on(now + 7200 + 60, /*salt=*/10)));   // more than 2 h ahead of now
    CHECK(chain.add_header(on(now + 7200 - 60, /*salt=*/11)));
    const auto mtp = static_cast<uint32_t>(chain.median_time_past(parent.hash));
    CHECK(!chain.add_header(on(mtp, /*salt=*/12)));               // not after its median time past
    CHECK(chain.add_header(on(mtp + 1, /*salt=*/13)));
}

// The time bound limits what ASERT can give a branch that forks within the
// buffer.
void asert_eases_little_within_the_time_bound()
{
    const auto p = bch::coin::anchored_mainnet_params();
    const uint32_t bits_on_time = bch::coin::get_next_work_required(Rec::height, Rec::time, Rec::time + 600, p);
    const uint32_t bits_ahead =
        bch::coin::get_next_work_required(Rec::height, Rec::time + 7200, Rec::time + 7200 + 600, p);
    uint256 t0, t1;
    t0.SetCompact(bits_on_time);
    t1.SetCompact(bits_ahead);
    CHECK(t1 > t0);
    t1 *= 100;
    t0 *= 104;
    CHECK(t1 < t0);   // less than 4 percent easier
}

} // namespace

int run_header_floor_checks()
{
    branch_needs_the_tips_work();
    time_rules_on_a_branch();
    asert_eases_little_within_the_time_bound();
    std::cout << "header_floor_kat: " << (failures == 0 ? "PASS" : "FAIL") << "\n";
    return failures;
}
