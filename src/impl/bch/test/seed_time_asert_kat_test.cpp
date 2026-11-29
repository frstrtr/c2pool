// SPDX-License-Identifier: AGPL-3.0-or-later
// KAT: header rules on the mainnet anchored root (pure, network-free).
//
// On real mainnet params (anchored_mainnet_params, the production root):
//   * aserti3-2d from the anchor {955700, 1781698703} at 1781699382 gives
//     0x18025820, and the real header of block 955701 (fixed vector, chain
//     metadata) is accepted: PoW, ASERT bits, time > MTP, time <= now + 2 h;
//   * the root entry carries the record's time, nBits and chain work; the
//     MTP at the root is the record's median time;
//   * a header that fails PoW is rejected;
//   * a child of genesis is rejected, and so is the genesis block itself;
//   * ASERT bits: the real 955701 and 955702 headers connect; the same 955701
//     header on a root whose time differs by 3600 s (ASERT expects other bits)
//     is rejected; a dynamic checkpoint never moves the anchored root.
// On minable params rooted at the record's height, hash, time and median time:
//   * the header on the root with time <= 1781697829 is rejected, with
//     1781697830 it is accepted;
//   * a header more than 7200 s ahead of now is rejected; 7200 s is accepted.
//
// Rides the allowlisted bch_asert_kat_test executable (its main() calls
// run_seed_time_asert_checks()): a new add_executable is not in build.yml's
// --target list, so CI would never build it.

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
    std::cerr << "FAIL: " #cond " @ seed_time_asert_kat_test.cpp:" << __LINE__ << "\n"; ++failures; } } while (0)

using bch::coin::BCHChainParams;
using bch::coin::HeaderChain;
using Rec = bch::coin::BchnAnchorRecord;

const uint256 kAnchor = uint256S(std::string(Rec::hash));

// Block 955701 (chain metadata): 2026-06-17 12:29:42 UTC, nBits 0x18025820.
constexpr uint32_t kTime955701 = 1781699382u;
constexpr uint32_t kBits955701 = 0x18025820u;

bch::coin::BlockHeaderType header_955701() {
    bch::coin::BlockHeaderType h;
    h.m_version = 0x20400000;
    h.m_previous_block = kAnchor;
    h.m_merkle_root.SetHex("5e03c832dcac5fe1a762b7d2b6585c5af6a15f25f4a34156df7a8c7d60870867");
    h.m_timestamp = kTime955701;
    h.m_bits = kBits955701;
    h.m_nonce = 2711633929u;
    return h;
}

void mainnet_root_and_the_real_next_header() {
    CHECK(bch::coin::get_next_work_required(Rec::height, Rec::time, kTime955701,
                                            BCHChainParams::mainnet()) == kBits955701);
    HeaderChain chain(bch::coin::anchored_mainnet_params());
    CHECK(chain.init());
    CHECK(chain.height() == Rec::height);
    const auto root = chain.tip();
    CHECK(root && root->block_hash == kAnchor);
    CHECK(root && root->header.m_timestamp == Rec::time);
    CHECK(root && root->header.m_bits == Rec::bits);
    CHECK(root && root->chain_work == uint256S(std::string(Rec::chainwork)));
    CHECK(chain.median_time_past(kAnchor) == static_cast<int64_t>(Rec::mediantime));

    const auto h = header_955701();
    CHECK(bch::coin::block_hash(h).GetHex()
          == "00000000000000000024baea7c79c7b84f9fc71e5aeb046c4b4aeb5d72e64a54");
    CHECK(chain.add_headers({h}) == 1);
    CHECK(chain.height() == Rec::height + 1);

    // A header that fails PoW (ASERT bits, not mined) is rejected.
    auto bad = bch::test::synth_chain(BCHChainParams::mainnet(), Rec::height + 1,
                                      chain.tip()->block_hash, kTime955701, 1, 600, /*salt=*/1);
    CHECK(chain.add_headers(bch::test::headers_of(bad)) == 0);
    CHECK(chain.height() == Rec::height + 1);
}

// Block 955702 (chain metadata): 2026-06-17 12:50:46 UTC, nBits 0x18025850.
bch::coin::BlockHeaderType header_955702() {
    bch::coin::BlockHeaderType h;
    h.m_version = 0x30000000;
    h.m_previous_block.SetHex("00000000000000000024baea7c79c7b84f9fc71e5aeb046c4b4aeb5d72e64a54");
    h.m_merkle_root.SetHex("ef5648eda00177cf9b01b692daa04be057ad17f3851b36c07f5f48ecbff6d2ee");
    h.m_timestamp = 1781700646u;
    h.m_bits = 0x18025850u;
    h.m_nonce = 818718503u;
    return h;
}

void asert_bits_on_real_params() {
    // Right bits: the real 955701 and 955702 headers connect.
    {
        HeaderChain chain(bch::coin::anchored_mainnet_params());
        CHECK(chain.init());
        CHECK(chain.add_headers({header_955701()}) == 1);
        const auto h2 = header_955702();
        CHECK(bch::coin::block_hash(h2).GetHex()
              == "0000000000000000003c9055ead01e5135ff1749f5eb81f40762f177b873c8ce");
        CHECK(chain.add_headers({h2}) == 1);
        CHECK(chain.height() == Rec::height + 2);
    }
    // Wrong bits: the same 955701 header (valid PoW, time > MTP) on a root
    // whose time differs by 3600 s, so ASERT expects other bits: rejected.
    {
        auto p = bch::coin::anchored_mainnet_params();
        p.fast_start_checkpoint->time = Rec::time + 3600;
        CHECK(bch::coin::get_next_work_required(Rec::height, Rec::time + 3600, kTime955701, p)
              != kBits955701);
        HeaderChain chain(p);
        CHECK(chain.init());
        CHECK(chain.add_headers({header_955701()}) == 0);
        CHECK(chain.height() == Rec::height);
    }
    // A dynamic checkpoint never moves an anchored root.
    {
        HeaderChain chain(bch::coin::anchored_mainnet_params());
        CHECK(chain.init());
        uint256 x;
        x.SetHex("1234");
        chain.set_dynamic_checkpoint(Rec::height + 100, x);
        chain.set_dynamic_checkpoint(Rec::height + 100, x, Rec::time, Rec::bits);
        CHECK(chain.height() == Rec::height);
        CHECK(chain.tip() && chain.tip()->block_hash == kAnchor);
    }
}

void nothing_below_the_root() {
    HeaderChain chain(bch::coin::anchored_mainnet_params());
    CHECK(chain.init());
    // The genesis block itself (BTC/BCH shared genesis header).
    bch::coin::BlockHeaderType g;
    g.m_version = 1;
    g.m_merkle_root.SetHex("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b");
    g.m_timestamp = 1231006505;
    g.m_bits = 0x1d00ffff;
    g.m_nonce = 2083236893;
    CHECK(bch::coin::block_hash(g) == BCHChainParams::mainnet().genesis_hash);
    CHECK(chain.add_headers({g}) == 0);
    // Block 1 (a child of genesis, real PoW).
    bch::coin::BlockHeaderType b1;
    b1.m_version = 1;
    b1.m_previous_block = BCHChainParams::mainnet().genesis_hash;
    b1.m_merkle_root.SetHex("0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098");
    b1.m_timestamp = 1231469665;
    b1.m_bits = 0x1d00ffff;
    b1.m_nonce = 2573394689u;
    CHECK(bch::coin::block_hash(b1).GetHex()
          == "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048");
    CHECK(chain.add_headers({b1}) == 0);
    CHECK(chain.height() == Rec::height);
    CHECK(!chain.get_header_by_height(0).has_value());
    CHECK(!chain.get_header_by_height(1).has_value());
}

uint32_t add_on_root(uint32_t first_time) {
    HeaderChain chain(bch::test::minable_params(Rec::height, kAnchor, Rec::time, Rec::mediantime));
    CHECK(chain.init());
    const auto run = bch::test::synth_chain(chain.params(), Rec::height, kAnchor, Rec::time,
                                            1, 600, /*salt=*/2, first_time);
    chain.add_headers(bch::test::headers_of(run));
    return chain.height();
}

void time_rules() {
    CHECK(add_on_root(Rec::mediantime) == Rec::height);              // == MTP: rejected
    CHECK(add_on_root(Rec::mediantime - 1) == Rec::height);
    CHECK(add_on_root(Rec::mediantime + 1) == Rec::height + 1);      // 1781697830: passes
    const uint32_t now = static_cast<uint32_t>(std::time(nullptr));
    CHECK(add_on_root(now + 7200 + 60) == Rec::height);              // too far ahead
    CHECK(add_on_root(now + 7200 - 60) == Rec::height + 1);
}

} // namespace

int run_seed_time_asert_checks() {
    failures = 0;
    mainnet_root_and_the_real_next_header();
    asert_bits_on_real_params();
    nothing_below_the_root();
    time_rules();
    if (failures == 0)
        std::cout << "seed_time_asert_kat_test: ALL PASS\n";
    else
        std::cerr << "seed_time_asert_kat_test: " << failures << " FAILURE(S)\n";
    return failures;
}
