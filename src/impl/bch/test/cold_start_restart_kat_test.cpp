// SPDX-License-Identifier: AGPL-3.0-or-later
// KAT: the pool-mode body policy and restart persistence of the embedded BCH
// daemon, through the real P2P paths (NodeP2P::handle for "headers" and
// "block", the download window, emit_full_block's merkle check).
//
//   1. header IBD (tip time old): a headers batch queues no body at all;
//   2. synced: the bodies of the top MAX_HEADERS_BEHIND+1 heights are queued
//      at the front of the window (tip-follow), whatever height the peer
//      reports; nothing at or below the cursor / root;
//   3. backfill: only from a NODE_NETWORK peer, at most MAX_OUTSTANDING
//      bodies in the window, behind every tip-follow body, never above
//      tip - MAX_HEADERS_BEHIND;
//   4. a body passes emit_full_block's merkle check before it is folded; a
//      body whose txs do not match its merkle root, or whose tx list is
//      mutated (same root, duplicated subtree), is dropped;
//   4b. a notfound frees only a requested hash;
//   5. restart: headers, the root's time and the ABLA cursor reload from
//      <state_dir>; no body at or below the cursor is requested again; a
//      cursor file on a stale index row above the tip, or with a State
//      outside the ABLA bounds, is ignored.
//
// Headers are synthetic and mined on TEST-ONLY params (an anchored root with
// minable PoW, EmbeddedDaemon::TestChainParams); no chain data is read.
//
// Rides the allowlisted bch_embedded_daemon_assembly_test executable (its
// main() calls run_cold_start_restart_checks()): a new add_executable is not
// in build.yml's --target list, so CI would never build it.

#include <algorithm>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include <unistd.h>

#include <boost/asio/io_context.hpp>
#include <nlohmann/json.hpp>

#include <core/leveldb_store.hpp>
#include <core/netaddress.hpp>
#include "../coin/abla_backfill.hpp"
#include "../coin/bchn_anchor_record.hpp"
#include "../coin/embedded_daemon.hpp"
#include "synthetic_chain.hpp"

namespace {

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " #cond " @ cold_start_restart_kat_test.cpp:" << __LINE__ << "\n"; ++failures; } } while (0)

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
using bch::test::SynthBlock;
using Rec = bch::coin::BchnAnchorRecord;
namespace p2pm = bch::coin::p2p;

const uint256 kAnchor = uint256S(std::string(Rec::hash));
constexpr uint32_t kSpacing = 600;

Daemon::TestChainParams test_params() {
    return {bch::test::minable_params(Rec::height, kAnchor, Rec::time, Rec::mediantime)};
}

uint32_t now_s() { return static_cast<uint32_t>(std::time(nullptr)); }

// n mined blocks (one coinbase each) on `parent`, the last `last_age_s` old.
std::vector<SynthBlock> mined(uint32_t parent_h, const uint256& parent, uint32_t parent_time,
                              uint32_t n, uint32_t last_age_s, uint32_t salt) {
    const uint32_t first = now_s() - last_age_s - (n - 1) * kSpacing;
    return bch::test::synth_chain<true>(test_params().params, parent_h, parent, parent_time,
                                        n, kSpacing, salt, first);
}

void send_headers(Daemon& d, const std::vector<SynthBlock>& blocks) {
    std::vector<bch::coin::BlockType> hs;
    for (const auto& b : blocks) {
        bch::coin::BlockType h;
        static_cast<bch::coin::BlockHeaderType&>(h) = static_cast<const bch::coin::BlockHeaderType&>(b.block);
        hs.push_back(h);
    }
    d.node().p2p()->handle(p2pm::message_headers::make_raw(hs, std::vector<uint8_t>{}), NetService());
}

void send_block(Daemon& d, const bch::coin::BlockType& b) {
    d.node().p2p()->handle(p2pm::message_block::make_raw(b, std::vector<uint8_t>{}), NetService());
}

std::vector<uint256> queued(Daemon& d) { return d.node().p2p()->block_window().queued_order(); }

std::size_t count_in(const std::vector<uint256>& v, const std::vector<uint256>& of) {
    std::size_t n = 0;
    for (const auto& h : v)
        if (std::find(of.begin(), of.end(), h) != of.end()) ++n;
    return n;
}

void policy_through_the_p2p_paths() {
    boost::asio::io_context ioc;   // never run: the dial never completes
    TestConfig cfg;
    cfg.m_coin.m_p2p.address = NetService(std::string("127.0.0.1"), 1);
    Daemon d(&ioc, &cfg, 0, test_params());
    CHECK(d.arm_p2p_no_rpc());
    CHECK(d.node().has_p2p() && d.node().p2p()->has_body_filter());
    CHECK(d.chain().height() == Rec::height);

    // 1. Header IBD: 30 headers, tip three days old.
    const auto old = mined(Rec::height, kAnchor, Rec::time, 30, 3 * 24 * 3600, /*salt=*/1);
    send_headers(d, old);
    CHECK(d.chain().height() == Rec::height + 30);
    CHECK(!d.chain().is_synced());
    CHECK(queued(d).empty());

    // 2. Synced: 20 more, tip one minute old -> the top 7 heights, at the front.
    const auto fresh = mined(old.back().height, old.back().hash, old.back().block.m_timestamp,
                             20, 60, /*salt=*/2);
    send_headers(d, fresh);
    const uint32_t tip = Rec::height + 50;
    CHECK(d.chain().height() == tip);
    CHECK(d.chain().is_synced());
    auto q = queued(d);
    CHECK(q.size() == AblaBackfill::MAX_HEADERS_BEHIND + 1);
    for (std::size_t i = 0; i < q.size() && i + 13 < fresh.size(); ++i)
        CHECK(q[i] == fresh[13 + i].hash);                              // heights tip-6 .. tip

    // A peer height far above the tip does not change tip-follow.
    d.chain().set_peer_tip_height(tip + 100000);
    const auto t1 = mined(tip, fresh.back().hash, fresh.back().block.m_timestamp, 1, 30, /*salt=*/3);
    send_headers(d, t1);
    q = queued(d);
    CHECK(!q.empty() && q.front() == t1[0].hash);
    d.chain().set_peer_tip_height(0);

    // 3. Backfill: none from a peer without NODE_NETWORK; from one, <= 2,
    //    behind the tip-follow bodies, below tip - 6.
    const uint64_t now = Daemon::monotonic_ms();
    CHECK(d.headers_caught_up());
    // Heights H+1 .. H+43: below every tip-follow body queued so far (the
    // fresh batch tip-followed H+44 .. H+50).
    std::vector<uint256> lower;
    for (const auto& b : old) lower.push_back(b.hash);
    for (std::size_t i = 0; i < 13; ++i) lower.push_back(fresh[i].hash);
    d.backfill_round(now, true, /*peer_services=*/0);           // the tip sweep only
    const std::size_t before = queued(d).size();
    d.backfill_round(now, true, /*peer_services=*/0);           // no NODE_NETWORK: no backfill
    CHECK(queued(d).size() == before);
    for (int round = 0; round < 4; ++round)
        d.backfill_round(now + round, true, Daemon::NODE_NETWORK);
    q = queued(d);
    CHECK(count_in(q, lower) == AblaBackfill::MAX_OUTSTANDING);
    CHECK(q.size() == before + AblaBackfill::MAX_OUTSTANDING);
    CHECK(q.size() >= before + 2 && q[before] == old[0].hash && q[before + 1] == old[1].hash);
    // A new tip body goes in front of both.
    const auto t2 = mined(tip + 1, t1[0].hash, t1[0].block.m_timestamp, 1, 10, /*salt=*/4);
    send_headers(d, t2);
    q = queued(d);
    CHECK(!q.empty() && q.front() == t2[0].hash);
    CHECK(count_in(q, lower) <= AblaBackfill::MAX_OUTSTANDING);

    // 4. Bodies through emit_full_block: H+1 folds; a body whose txs do not
    //    match its merkle root is dropped; then the right one folds.
    send_block(d, old[0].block);
    CHECK(d.abla().tracker().cursor_height() == Rec::height + 1);
    auto tampered = old[1].block;
    tampered.m_txs.push_back(bch::test::synth_coinbase(99, 99));
    send_block(d, tampered);
    CHECK(d.abla().tracker().cursor_height() == Rec::height + 1);
    send_block(d, old[1].block);
    CHECK(d.abla().tracker().cursor_height() == Rec::height + 2);
    CHECK(!d.wants_tip_body(kAnchor));
    CHECK(!d.wants_tip_body(old[0].hash));

    // 5. A notfound frees only a requested hash: one for an unknown hash and
    //    for a queued (never requested) one leaves the window unchanged.
    {
        const auto& w = d.node().p2p()->block_window();
        const auto before_q = queued(d);
        const auto before_rejects = w.reject_count();
        const auto before_tracked = w.rejects_tracked();
        const auto before_flight = w.in_flight();
        CHECK(!before_q.empty());
        uint256 unknown;
        unknown.SetHex("abcdef");
        std::vector<p2pm::inventory_type> invs = {
            p2pm::inventory_type(p2pm::inventory_type::block, unknown)};
        if (!before_q.empty())
            invs.emplace_back(p2pm::inventory_type::block, before_q.back());
        d.node().p2p()->handle(p2pm::message_notfound::make_raw(invs), NetService());
        CHECK(queued(d) == before_q);
        CHECK(w.reject_count() == before_rejects);
        CHECK(w.rejects_tracked() == before_tracked);
        CHECK(w.in_flight() == before_flight);
    }

    // 6. A body whose tx list is mutated (a duplicated last tx: same merkle
    //    root) is not emitted; the matching body is.
    {
        int emitted = 0;
        auto sub = d.node().full_block.subscribe([&](const bch::coin::BlockType&) { ++emitted; });
        bch::coin::BlockType b;
        b.m_version = 0x20000000;
        b.m_previous_block = t2[0].hash;
        b.m_timestamp = t2[0].block.m_timestamp + 600;
        b.m_bits = test_params().params.pow_limit.GetCompact();
        b.m_txs = {bch::test::synth_coinbase(41, 1), bch::test::synth_coinbase(42, 2),
                   bch::test::synth_coinbase(43, 3)};
        b.m_merkle_root = bch::coin::compute_merkle_root(
            {bch::coin::compute_txid(b.m_txs[0]), bch::coin::compute_txid(b.m_txs[1]),
             bch::coin::compute_txid(b.m_txs[2])});
        b.m_nonce = 0;   // mined on the test powLimit, like every header here
        while (!bch::coin::check_pow(
                   bch::coin::block_hash(static_cast<const bch::coin::BlockHeaderType&>(b)),
                   b.m_bits, test_params().params.pow_limit))
            ++b.m_nonce;
        auto mutated = b;
        mutated.m_txs.push_back(mutated.m_txs.back());
        send_block(d, mutated);
        CHECK(emitted == 0);
        send_block(d, b);
        CHECK(emitted == 1);
        sub->dispose();
    }
    d.stop();
}

nlohmann::json read_json(const std::filesystem::path& p) {
    std::ifstream f(p);
    return nlohmann::json::parse(f);
}

void write_json(const std::filesystem::path& p, const nlohmann::json& j) {
    std::ofstream f(p, std::ios::trunc);
    f << j.dump();
}

std::string height_key(uint32_t h) {
    std::string k = "i";
    k.push_back(static_cast<char>((h >> 24) & 0xFF));
    k.push_back(static_cast<char>((h >> 16) & 0xFF));
    k.push_back(static_cast<char>((h >> 8) & 0xFF));
    k.push_back(static_cast<char>(h & 0xFF));
    return k;
}

void restart_reloads_headers_and_cursor() {
    namespace fs = std::filesystem;
    const fs::path dir = fs::temp_directory_path()
                       / ("bch_cold_start_restart_kat_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    const auto blocks = mined(Rec::height, kAnchor, Rec::time, 20, 60, /*salt=*/5);
    {
        boost::asio::io_context ioc;
        TestConfig cfg;
        Daemon d(&ioc, &cfg, 0, test_params(), dir.string());
        CHECK(!d.arm_p2p_no_rpc());
        CHECK(d.chain().height() == Rec::height);                // fresh store: the root
        CHECK(d.chain().add_headers(bch::test::headers_of(blocks)) == 20);
        for (int i = 0; i < 12; ++i)
            d.node().full_block.happened(blocks[i].block);
        CHECK(d.abla().tracker().cursor_height() == Rec::height + 12);
        d.stop();                                                // saves the cursor
    }
    CHECK(fs::exists(dir / "abla_cursor.json"));
    CHECK(fs::exists(dir / "embedded_headers"));
    const auto saved = read_json(dir / "abla_cursor.json");
    {
        boost::asio::io_context ioc;
        TestConfig cfg;
        Daemon d(&ioc, &cfg, 0, test_params(), dir.string());
        CHECK(!d.arm_p2p_no_rpc());
        CHECK(d.chain().height() == Rec::height + 20);           // headers reloaded
        CHECK(d.chain().tip() && d.chain().tip()->block_hash == blocks.back().hash);
        const auto root = d.chain().get_header_by_height(Rec::height);
        CHECK(root && root->header.m_timestamp == Rec::time);    // the root's time reloaded
        CHECK(d.abla().tracker().cursor_height() == Rec::height + 12);
        CHECK(d.abla().tracker().cursor_hash() == blocks[11].hash);
        for (int i = 0; i < 12; ++i)
            CHECK(!d.wants_tip_body(blocks[i].hash));            // nothing at/below the cursor
        const auto plan = d.backfill_plan(Daemon::monotonic_ms(), true);
        CHECK(!plan.empty() && plan.front() == Rec::height + 13);
        for (uint32_t h : plan)
            CHECK(h > Rec::height + 12 && h <= Rec::height + 20 - AblaBackfill::MAX_HEADERS_BEHIND);
        d.node().full_block.happened(blocks[5].block);           // an old body: no change
        CHECK(d.abla().tracker().cursor_height() == Rec::height + 12);
        d.stop();
    }
    {   // A cursor file on a stale index row above the tip is ignored.
        {
            core::LevelDBOptions o;
            core::LevelDBStore s((dir / "embedded_headers").string(), o);
            CHECK(s.open());
            uint256 x;
            x.SetHex("77");
            std::vector<uint8_t> v(x.data(), x.data() + 32);
            CHECK(s.put(height_key(Rec::height + 21), v));
            s.close();
            auto j = saved;
            j["height"] = Rec::height + 21;
            j["hash"] = x.GetHex();
            write_json(dir / "abla_cursor.json", j);
        }
        boost::asio::io_context ioc;
        TestConfig cfg;
        Daemon d(&ioc, &cfg, 0, test_params(), dir.string());
        CHECK(!d.arm_p2p_no_rpc());
        CHECK(d.chain().height() == Rec::height + 20);
        CHECK(!d.chain().get_header_by_height(Rec::height + 21).has_value());
        CHECK(d.abla().tracker().cursor_height() == Rec::height);  // the record pin stays
        d.stop();
    }
    {   // A State outside the ABLA bounds is ignored.
        auto j = saved;
        j["control_block_size"] = bch::coin::abla::mainnet_config().epsilon0 - 1;
        write_json(dir / "abla_cursor.json", j);
        boost::asio::io_context ioc;
        TestConfig cfg;
        Daemon d(&ioc, &cfg, 0, test_params(), dir.string());
        CHECK(!d.arm_p2p_no_rpc());
        CHECK(d.abla().tracker().cursor_height() == Rec::height);
        d.stop();
    }
    {   // The untampered file restores.
        write_json(dir / "abla_cursor.json", saved);
        boost::asio::io_context ioc;
        TestConfig cfg;
        Daemon d(&ioc, &cfg, 0, test_params(), dir.string());
        CHECK(!d.arm_p2p_no_rpc());
        CHECK(d.abla().tracker().cursor_height() == Rec::height + 12);
        d.stop();
    }
    fs::remove_all(dir);
}

} // namespace

int run_cold_start_restart_checks() {
    failures = 0;
    policy_through_the_p2p_paths();
    restart_reloads_headers_and_cursor();
    if (failures == 0)
        std::cout << "cold_start_restart_kat_test: ALL PASS\n";
    else
        std::cerr << "cold_start_restart_kat_test: " << failures << " FAILURE(S)\n";
    return failures;
}
