// SPDX-License-Identifier: AGPL-3.0-or-later
// KAT: the pool-mode body policy and restart persistence of the embedded BCH
// daemon (network-free; synthetic headers on top of the BCHN anchor record).
//
//   1. no body during header IBD: while the header tip is more than
//      AblaBackfill::MAX_HEADERS_BEHIND behind the peer, no tip-follow body is
//      wanted and the backfill plans nothing;
//   2. after header IBD: only best-chain tip bodies above the ABLA cursor are
//      tip-followed; never a body at or below the anchor; the backfill plans
//      at most MAX_OUTSTANDING heights, all above the cursor;
//   3. the policy is bound on the P2P transport the pool path starts;
//   4. restart: headers and the ABLA cursor reload from <state_dir>, and no
//      body at or below the reloaded cursor is requested again.

// Rides the allowlisted bch_embedded_daemon_assembly_test executable (its main() calls
// run_cold_start_restart_checks()): a new add_executable is not in build.yml's --target
// list, so CI would never build it.

#include <cstdint>
#include <ctime>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

#include <unistd.h>

#include <boost/asio/io_context.hpp>

#include <core/netaddress.hpp>
#include "../coin/abla_backfill.hpp"
#include "../coin/bchn_anchor_record.hpp"
#include "../coin/embedded_daemon.hpp"
#include "synthetic_chain.hpp"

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

using Daemon = bch::coin::EmbeddedDaemon<TestConfig>;
using bch::coin::AblaBackfill;
using Rec = bch::coin::BchnAnchorRecord;

const uint256 kAnchor = uint256S(std::string(Rec::hash));

// n synthetic headers on the anchor, the last one `last_age_s` seconds old.
std::vector<bch::test::SynthBlock> add_headers(Daemon& d, uint32_t n, uint32_t last_age_s) {
    const uint32_t first_time = static_cast<uint32_t>(std::time(nullptr)) - last_age_s - (n - 1) * 600;
    // Parent = the anchor block (its real time); the run starts near now.
    auto blocks = bch::test::synth_chain(bch::coin::BCHChainParams::mainnet(), Rec::height,
                                         kAnchor, Rec::time, n, 600, /*salt=*/7, first_time);
    d.chain().set_peer_tip_height(Rec::height + 100000);   // synthetic PoW: fast-sync rule
    d.chain().add_headers(bch::test::headers_of(blocks));
    return blocks;
}

uint64_t now_ms() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count()) + 1;
}

void no_body_during_header_ibd_then_tip_follow_only() {
    boost::asio::io_context ioc;
    TestConfig cfg;
    Daemon d(&ioc, &cfg, 0);
    CHECK(!d.arm_p2p_no_rpc());
    const auto blocks = add_headers(d, 20, /*last_age_s=*/60);
    const uint32_t tip = Rec::height + 20;
    CHECK(d.chain().height() == tip);
    CHECK(d.chain().is_synced());

    // 1. Header IBD: the peer is 7 ahead.
    d.chain().set_peer_tip_height(tip + AblaBackfill::MAX_HEADERS_BEHIND + 1);
    for (const auto& b : blocks)
        CHECK(!d.wants_tip_body(b.hash));
    CHECK(d.backfill_plan(now_ms(), d.chain().is_synced(), d.chain().peer_tip_height()).empty());

    // 2. Caught up.
    d.chain().set_peer_tip_height(tip);
    CHECK(d.wants_tip_body(blocks.back().hash));                 // the tip: tip-follow
    CHECK(d.wants_tip_body(blocks[20 - 1 - AblaBackfill::MAX_HEADERS_BEHIND].hash));
    CHECK(!d.wants_tip_body(blocks[20 - 2 - AblaBackfill::MAX_HEADERS_BEHIND].hash)); // older: backfill's
    CHECK(!d.wants_tip_body(kAnchor));                           // never at/below the anchor
    const auto plan = d.backfill_plan(now_ms(), true, tip);
    CHECK(plan.size() == AblaBackfill::MAX_OUTSTANDING);
    for (uint32_t h : plan)
        CHECK(h > Rec::height && h > d.abla().tracker().cursor_height());

    // Fold three bodies: the cursor moves, those heights are no longer wanted.
    for (int i = 0; i < 3; ++i)
        d.node().full_block.happened(blocks[i].block);
    CHECK(d.abla().tracker().cursor_height() == Rec::height + 3);
    const auto plan2 = d.backfill_plan(now_ms(), true, tip);
    CHECK(!plan2.empty() && plan2.front() == Rec::height + 4);

    // A testnet-style unknown hash is never wanted.
    uint256 unknown;
    unknown.SetHex("1234");
    CHECK(!d.wants_tip_body(unknown));

    // A body that arrives before its header (inv / unsolicited): the block
    // connector indexes the header first, so the ABLA feed holds the body
    // instead of dropping it (no second download by the backfill).
    const auto next = bch::test::synth_chain(bch::coin::BCHChainParams::mainnet(), tip,
                                             blocks.back().hash, blocks.back().block.m_timestamp,
                                             1, 600, /*salt=*/8);
    d.chain().set_peer_tip_height(Rec::height + 100000);   // synthetic PoW
    d.node().full_block.happened(next[0].block);
    CHECK(d.chain().height() == tip + 1);
    CHECK(d.abla().feed().has_pending(tip + 1));
}

void policy_is_bound_on_the_pool_transport() {
    boost::asio::io_context ioc;
    TestConfig cfg;
    cfg.m_coin.m_p2p.address = NetService(std::string("127.0.0.1"), 1);  // never dialed: ioc not run
    Daemon d(&ioc, &cfg, 0);
    CHECK(d.arm_p2p_no_rpc());
    CHECK(d.node().has_p2p());
    CHECK(d.node().p2p()->has_body_filter());
    d.stop();
}

void restart_reloads_headers_and_cursor() {
    const auto dir = std::filesystem::temp_directory_path()
                   / ("bch_cold_start_restart_kat_" + std::to_string(::getpid()));
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    std::vector<bch::test::SynthBlock> blocks;
    {
        boost::asio::io_context ioc;
        TestConfig cfg;
        Daemon d(&ioc, &cfg, 0, false, dir.string());
        CHECK(!d.arm_p2p_no_rpc());
        CHECK(d.chain().height() == Rec::height);                // fresh store: the anchor
        blocks = add_headers(d, 20, 60);
        for (int i = 0; i < 12; ++i)
            d.node().full_block.happened(blocks[i].block);
        CHECK(d.abla().tracker().cursor_height() == Rec::height + 12);
        d.stop();                                                // saves the cursor
    }
    CHECK(std::filesystem::exists(dir / "abla_cursor.json"));
    CHECK(std::filesystem::exists(dir / "embedded_headers"));
    {
        boost::asio::io_context ioc;
        TestConfig cfg;
        Daemon d(&ioc, &cfg, 0, false, dir.string());
        CHECK(!d.arm_p2p_no_rpc());
        CHECK(d.chain().height() == Rec::height + 20);           // headers reloaded
        const auto tip = d.chain().tip();
        CHECK(tip && tip->block_hash == blocks.back().hash);
        CHECK(d.abla().tracker().cursor_height() == Rec::height + 12);  // cursor reloaded
        CHECK(d.abla().tracker().cursor_hash() == blocks[11].hash);
        d.chain().set_peer_tip_height(Rec::height + 20);
        // Zero bodies at or below the reloaded cursor.
        for (int i = 0; i < 12; ++i)
            CHECK(!d.wants_tip_body(blocks[i].hash));
        const auto plan = d.backfill_plan(now_ms(), true, Rec::height + 20);
        CHECK(!plan.empty() && plan.front() == Rec::height + 13);
        for (uint32_t h : plan)
            CHECK(h > Rec::height + 12);
        // Re-delivering an old body changes nothing.
        d.node().full_block.happened(blocks[5].block);
        CHECK(d.abla().tracker().cursor_height() == Rec::height + 12);
    }
    {
        // A cursor file that is not on the stored chain is ignored (record pin stays).
        boost::asio::io_context ioc;
        TestConfig cfg;
        const auto other = std::filesystem::temp_directory_path()
                         / ("bch_cold_start_restart_kat_other_" + std::to_string(::getpid()));
        std::filesystem::remove_all(other);
        std::filesystem::create_directories(other);
        std::filesystem::copy_file(dir / "abla_cursor.json", other / "abla_cursor.json");
        Daemon d(&ioc, &cfg, 0, false, other.string());
        CHECK(!d.arm_p2p_no_rpc());
        CHECK(d.chain().height() == Rec::height);
        CHECK(d.abla().tracker().cursor_height() == Rec::height);
        CHECK(d.abla().tracker().cursor_hash() == kAnchor);
        d.stop();
        std::filesystem::remove_all(other);
    }
    std::filesystem::remove_all(dir);
}

} // namespace

int run_cold_start_restart_checks() {
    failures = 0;
    no_body_during_header_ibd_then_tip_follow_only();
    policy_is_bound_on_the_pool_transport();
    restart_reloads_headers_and_cursor();
    if (failures == 0)
        std::cout << "cold_start_restart_kat_test: ALL PASS\n";
    else
        std::cerr << "cold_start_restart_kat_test: " << failures << " FAILURE(S)\n";
    return failures;
}
