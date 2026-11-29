// SPDX-License-Identifier: AGPL-3.0-or-later
// KAT: the first header above a time-carrying anchor seed is held to its ASERT
// bits (pure, network-free; synthetic headers).
//
// The pool-mode header origin is the operator-approved BCHN anchor record. The
// record carries the anchor block's timestamp, and ASERT needs only the
// parent's height and time, so the header at anchor+1 is checked like every
// other header. A seed given only {height, hash} (time unknown) keeps the
// one-block trust it always had. The check is added; nothing is relaxed.
//
// Rides the allowlisted bch_asert_kat_test executable (its main() calls
// run_seed_time_asert_checks()): a new add_executable is not in build.yml's
// --target list, so CI would never build it.

#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

#include "../coin/bchn_anchor_record.hpp"
#include "../coin/header_chain.hpp"
#include "synthetic_chain.hpp"

namespace {

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " #cond " @ line " << __LINE__ << "\n"; ++failures; } } while (0)

using bch::coin::BCHChainParams;
using bch::coin::HeaderChain;
using Rec = bch::coin::BchnAnchorRecord;

const uint256 kAnchor = uint256S(std::string(Rec::hash));

// One header on the anchor, its bits off by `bits_delta` from ASERT's.
bch::coin::BlockHeaderType first_header(int32_t bits_delta) {
    auto run = bch::test::synth_chain(BCHChainParams::mainnet(), Rec::height, kAnchor,
                                      Rec::time, 1, 600, /*salt=*/5);
    bch::coin::BlockHeaderType h = run[0].block;
    h.m_bits = static_cast<uint32_t>(static_cast<int64_t>(h.m_bits) + bits_delta);
    return h;
}

uint32_t try_add(bool seed_with_time, int32_t bits_delta) {
    HeaderChain chain(BCHChainParams::mainnet());
    CHECK(chain.init());
    if (seed_with_time)
        chain.set_dynamic_checkpoint(Rec::height, kAnchor, Rec::time, Rec::bits);
    else
        chain.set_dynamic_checkpoint(Rec::height, kAnchor);
    CHECK(chain.height() == Rec::height);
    chain.set_peer_tip_height(Rec::height + 100000);   // synthetic PoW: fast-sync rule
    chain.add_headers({first_header(bits_delta)});
    return chain.height();
}

// Fixed vector (chain metadata, no network): block 955701 is stamped
// 2026-06-17 12:29:42 UTC and its nBits is 0x18025820; aserti3-2d from the
// anchor's {height, time} must give exactly that, or a real sync would stop at
// the anchor.
constexpr uint32_t kTime955701 = 1781699382u;
constexpr uint32_t kBits955701 = 0x18025820u;

} // namespace

int run_seed_time_asert_checks() {
    failures = 0;
    CHECK(bch::coin::get_next_work_required(Rec::height, Rec::time, kTime955701,
                                            BCHChainParams::mainnet()) == kBits955701);
    {
        HeaderChain chain(BCHChainParams::mainnet());
        CHECK(chain.init());
        chain.set_dynamic_checkpoint(Rec::height, kAnchor, Rec::time, Rec::bits);
        const auto tip = chain.tip();
        CHECK(tip && tip->header.m_timestamp == Rec::time);   // the seed carries the time
        CHECK(tip && tip->header.m_bits == Rec::bits);        // and the nBits
    }
    // Time-carrying seed: ASERT bits accepted, any other bits rejected.
    CHECK(try_add(true, 0) == Rec::height + 1);
    CHECK(try_add(true, +1) == Rec::height);
    CHECK(try_add(true, -1) == Rec::height);
    // {height, hash} seed: the one-block trust is unchanged.
    CHECK(try_add(false, 0) == Rec::height + 1);
    CHECK(try_add(false, +1) == Rec::height + 1);
    // The seed keeps its time across a store round-trip is covered by
    // cold_start_restart_kat_test (the stored seed reloads, headers above it
    // follow).
    if (failures == 0)
        std::cout << "seed_time_asert_kat_test: ALL PASS\n";
    else
        std::cerr << "seed_time_asert_kat_test: " << failures << " FAILURE(S)\n";
    return failures;
}
