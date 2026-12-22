// SPDX-License-Identifier: AGPL-3.0-or-later
// KAT: the BCH dashboard feeds that read zero on bch.voidbind (2026-11-29).
//
//   1. pool_hash_rate: bch::pool_hashrate_hps is p2pool's
//      get_pool_attempts_per_second over the share chain (> 0 on a chain of
//      shares, 0 on fewer than two), and NodeImpl::publish_snapshot fills the
//      snapshot's pool_hashrate with it (source check: before the fix the field
//      was never assigned, so /global_stats read 0 with 4320 shares);
//   2. /api/node_topology embedded_peers counts a completed handshake, not a
//      transport object that is still dialing;
//   3. /api/coin_peers falls back to the connected peer when no CoinAddrMan
//      manager is armed (source check of pool_entrypoint.hpp).
// Shares are synthetic; no chain data is read.
//
// Rides the allowlisted bch_embedded_block_broadcast_test executable (its
// main() calls run_dashboard_feeds_checks()): a new add_executable is not in
// build.yml's --target list, so CI would never build it.

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include <boost/asio/io_context.hpp>

#include <core/netaddress.hpp>
#include <core/uint256.hpp>
#include <impl/bch/coin/embedded_daemon.hpp>
#include <impl/bch/pool_hashrate.hpp>
#include <impl/bch/share.hpp>
#include <impl/bch/share_tracker.hpp>

namespace {

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " #cond " @ line " << __LINE__ << "\n"; ++failures; } } while (0)

uint256 hx(const std::string& head) {
    uint256 v;
    v.SetHex(head + std::string(64 - head.size(), '0'));
    return v;
}

constexpr uint32_t kBits = 0x1d00ffffu;     // share target: ~2^32 attempts each
constexpr uint32_t kSpacing = 30;           // seconds between shares

std::vector<uint256> build_chain(bch::ShareTracker& tracker, int count) {
    std::vector<uint256> hashes;
    uint256 prev;
    for (int i = 0; i < count; ++i) {
        char buf[24];
        std::snprintf(buf, sizeof(buf), "bd5%x", 0x100 + i);
        const uint256 h = hx(buf);
        auto* s = new bch::MergedMiningShare(h, i == 0 ? uint256::ZERO : prev);
        s->m_bits            = kBits;
        s->m_max_bits        = kBits;
        s->m_donation        = 655;
        s->m_desired_version = 36;
        s->m_stale_info      = bch::StaleInfo::none;
        s->m_pubkey_type     = 0;
        s->m_pubkey_hash.SetNull();
        s->m_pubkey_hash.begin()[0] = static_cast<unsigned char>(0x40 + i);
        s->m_min_header.m_version   = 0x20000000;
        s->m_min_header.m_bits      = 0x18034219u;
        s->m_min_header.m_timestamp = 1790000000u + kSpacing * i;
        s->m_min_header.m_nonce     = 11u + i;
        s->m_timestamp  = 1790000000u + kSpacing * i;
        s->m_absheight  = 500 + i;
        s->m_nonce      = 9000u + i;
        s->m_subsidy    = 312500000ull;
        s->m_last_txout_nonce = 0x0102030405060708ull;
        s->m_coinbase.m_data = {0x03, 0x04, 0x05, 0x06};
        s->m_far_share_hash = (i >= 2) ? hashes[i - 2] : uint256::ZERO;
        tracker.add(s);
        hashes.push_back(h);
        prev = h;
    }
    return hashes;
}

void pool_hashrate_from_the_share_chain() {
    bch::ShareTracker empty;
    CHECK(bch::pool_hashrate_hps(empty, uint256()) == 0.0);

    bch::ShareTracker one;
    const auto h1 = build_chain(one, 1);
    CHECK(bch::pool_hashrate_hps(one, h1.back()) == 0.0);

    bch::ShareTracker tracker;
    const auto hashes = build_chain(tracker, 10);
    const double hr = bch::pool_hashrate_hps(tracker, hashes.back());
    // 9 shares of ~2^32 attempts over 9 * 30 s: ~143 MH/s.
    const double expect = 9.0 * 4295032833.0 / (9.0 * kSpacing);
    CHECK(hr > 0.0);
    CHECK(hr > expect * 0.9 && hr < expect * 1.1);
    // A best hint that is not in the chain falls back to the tallest head.
    CHECK(bch::pool_hashrate_hps(tracker, hx("dead")) == hr);
    CHECK(bch::pool_hashrate_hps(tracker, uint256()) == hr);
}

std::string slurp(const char* path) {
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

void snapshot_and_coin_peers_are_wired() {
    const std::string node = slurp(BCH_NODE_HPP_SRC);
    CHECK(!node.empty());
    const auto pub = node.find("void publish_snapshot()");
    const auto end = node.find("m_snapshot = s;", pub);
    CHECK(pub != std::string::npos && end != std::string::npos);
    if (pub != std::string::npos && end != std::string::npos)
        CHECK(node.substr(pub, end - pub).find("s.pool_hashrate =") != std::string::npos);

    const std::string ep = slurp(BCH_POOL_ENTRYPOINT_SRC);
    CHECK(!ep.empty());
    const auto fn = ep.find("set_coin_peers_fn(");
    CHECK(fn != std::string::npos);
    if (fn != std::string::npos)
        CHECK(ep.find("daemon.connected_peer()", fn) < ep.find("set_coin_sync_status_fn(", fn));
    // The in-use hook reports the daemon's in-use sets (every connected peer
    // and the resolved pins; coin_peer_pool_kat_test.cpp,
    // InUseListsEveryPooledPeerAndTheResolvedPin), so /api/coin_peers leaves
    // them out for a viewer that is not direct local.
    const auto in_use = ep.find("set_coin_peers_in_use_fn(");
    CHECK(in_use != std::string::npos);
    if (in_use != std::string::npos)
        CHECK(ep.find("daemon.coin_peers_in_use()", in_use) < ep.find("set_coin_sync_status_fn(", in_use));
}

struct TestConfig {
    bool m_testnet = false;
    bool m_testnet4 = false;
    struct P2P { std::vector<std::byte> prefix; NetService address; };
    struct Coin { P2P m_p2p; };
    Coin m_coin;
    const Coin* coin() const { return &m_coin; }
};

void embedded_peers_counts_a_handshake() {
    boost::asio::io_context ioc;   // never run: the dial never completes
    TestConfig cfg;
    cfg.m_coin.m_p2p.address = NetService(std::string("127.0.0.1"), 1);
    bch::coin::EmbeddedDaemon<TestConfig> d(&ioc, &cfg, 0);
    CHECK(d.arm_p2p_no_rpc());
    CHECK(d.node().has_p2p());                         // a transport exists...
    CHECK(!d.connected_peer().has_value());            // ...but no handshake
    const auto topo = d.dashboard_topology();
    CHECK(topo["embedded_peers"].get<int>() == 0);
    CHECK(topo["broadcast_route"].get<std::string>() == "p2p");
    d.stop();
}

} // namespace

int run_dashboard_feeds_checks() {
    failures = 0;
    pool_hashrate_from_the_share_chain();
    snapshot_and_coin_peers_are_wired();
    embedded_peers_counts_a_handshake();
    if (failures == 0)
        std::cout << "dashboard_feeds_kat_test: ALL PASS\n";
    else
        std::cerr << "dashboard_feeds_kat_test: " << failures << " FAILURE(S)\n";
    return failures;
}
