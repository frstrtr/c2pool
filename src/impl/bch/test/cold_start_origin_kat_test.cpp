// SPDX-License-Identifier: AGPL-3.0-or-later
// KAT: a pool-mode start puts the header origin at the BCHN anchor on mainnet.
//
// bch.voidbind, 2026-11-29: both the dev build and v0.2.12.18 started header
// IBD from genesis on every restart (~980k headers, ~3 h) because the pool
// path never seeded the header chain at the operator-approved anchor that the
// ABLA pin already uses. This KAT drives the production bring-up sequence
// (arm_p2p_no_rpc: run() minus the external RPC, no peer configured, so
// network-free) and asserts:
//   * mainnet: header tip == BchnAnchorRecord {height, hash}, ABLA cursor at
//     the same height (a fresh start syncs anchor -> tip, ~24k headers);
//   * testnet3 / testnet4: no anchor record -> the network's genesis origin;
//   * the production constructor builds the real mainnet params: the anchor
//     record as the only root (time, nBits, chain work, median time), the real
//     powLimit, retargeting on, min-difficulty off.
// Also pins the record's own consensus fields: nBits is 0x18025987 (it was
// once the hex digits written as a decimal), and the seed uses exactly the
// record's height and hash.
// Uses only APIs that exist before the fix, so it fails by assertion there.

// Rides the allowlisted bch_embedded_daemon_assembly_test executable (its main() calls
// run_cold_start_origin_checks()): a new add_executable is not in build.yml's --target
// list, so CI would never build it.

#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

#include <boost/asio/io_context.hpp>

#include <core/netaddress.hpp>
#include "../coin/bchn_anchor_record.hpp"
#include "../coin/embedded_daemon.hpp"

namespace {

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " #cond " @ line " << __LINE__ << "\n"; ++failures; } } while (0)

struct TestConfig {
    bool m_testnet = false;
    bool m_testnet4 = false;
    struct P2P { std::vector<std::byte> prefix; NetService address; };
    struct Coin { P2P m_p2p; };
    Coin m_coin;
    const Coin* coin() const { return &m_coin; }
};

using Rec = bch::coin::BchnAnchorRecord;

void record_fields() {
    CHECK(Rec::height == 955700u);
    CHECK(Rec::hash == "000000000000000002065e870dae738e8d5a5ee26fe6e2969f0581e4076d8493");
    CHECK(Rec::time == 1781698703u);          // 2026-06-17 12:18:23 UTC
    CHECK(Rec::bits == 0x18025987u);          // block 955700 nBits
    CHECK((Rec::bits >> 24) == 0x18);         // a mainnet-size target exponent
    CHECK(Rec::version == 0x200ce000u);
}

void mainnet_origin_is_the_anchor() {
    boost::asio::io_context ioc;
    TestConfig cfg;
    bch::coin::EmbeddedDaemon<TestConfig> daemon(&ioc, &cfg, /*anchor_height=*/0);
    CHECK(!daemon.arm_p2p_no_rpc());                 // no peer: network-free
    CHECK(daemon.chain().height() == Rec::height);
    const auto tip = daemon.chain().tip();
    CHECK(tip && tip->block_hash == uint256S(std::string(Rec::hash)));
    CHECK(tip && tip->header.m_timestamp == Rec::time);   // the seed carries the record's time
    CHECK(tip && tip->header.m_bits == Rec::bits);        // ...and its nBits
    CHECK(daemon.abla().tracker().cursor_height() == Rec::height);
    CHECK(daemon.abla().tracker().budget_for_tip(Rec::height) == Rec::abla_blocksizelimit);

    // The production path's params are the real ones.
    const auto& p = daemon.chain().params();
    const auto real = bch::coin::BCHChainParams::mainnet();
    CHECK(p.pow_limit == real.pow_limit);
    CHECK(!p.no_retargeting);
    CHECK(!p.allow_min_difficulty);
    CHECK(p.asert.anchor.height == real.asert.anchor.height);
    CHECK(p.genesis_hash == real.genesis_hash);
    CHECK(p.fast_start_checkpoint.has_value());
    if (p.fast_start_checkpoint) {
        const auto& cp = *p.fast_start_checkpoint;
        CHECK(cp.height == Rec::height);
        CHECK(cp.hash == uint256S(std::string(Rec::hash)));
        CHECK(cp.time == Rec::time);
        CHECK(cp.bits == Rec::bits);
        CHECK(cp.chain_work == uint256S(std::string(Rec::chainwork)));
        CHECK(cp.median_time == Rec::mediantime);
    }
    CHECK(p.root_height() == Rec::height);
}

void testnets_keep_genesis(bool testnet4) {
    boost::asio::io_context ioc;
    TestConfig cfg;
    cfg.m_testnet = true;
    cfg.m_testnet4 = testnet4;
    bch::coin::EmbeddedDaemon<TestConfig> daemon(&ioc, &cfg, /*anchor_height=*/0);
    CHECK(!daemon.arm_p2p_no_rpc());
    const auto params = testnet4 ? bch::coin::BCHChainParams::testnet4()
                                 : bch::coin::BCHChainParams::testnet();
    CHECK(daemon.chain().height() == 0);
    const auto tip = daemon.chain().tip();
    CHECK(tip && tip->block_hash == params.genesis_hash);
}

} // namespace

int run_cold_start_origin_checks() {
    failures = 0;
    record_fields();
    mainnet_origin_is_the_anchor();
    testnets_keep_genesis(false);
    testnets_keep_genesis(true);
    if (failures == 0)
        std::cout << "cold_start_origin_kat_test: ALL PASS\n";
    else
        std::cerr << "cold_start_origin_kat_test: " << failures << " FAILURE(S)\n";
    return failures;
}
