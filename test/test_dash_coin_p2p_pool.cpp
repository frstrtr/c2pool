// SPDX-License-Identifier: AGPL-3.0-or-later
/// DASH embedded coin-network P2P client — MULTI-PEER POOL KATs
///
/// Exercises the pool added to src/impl/dash/coin/p2p_client.hpp. The point of
/// the pool is NOT bandwidth: a DKG final commitment (qfcommit) and a ChainLock
/// (clsig) are each announced EXACTLY ONCE by inv and served only by their own
/// digest, so an announcement we did not witness is an object we can never
/// fetch. Holding one peer made "we didn't hear it, therefore it is null" a
/// guess; holding N peers makes it evidence. Every KAT below pins a property
/// that guess-to-evidence conversion depends on:
///
///   (A) CONCURRENCY — N peers are held at once and all reach handshake, with
///       N DISTINCT addresses. (The bug this replaces: 9h of logs showing 3
///       distinct addresses because one connection rotated through a plan.)
///
///   (B) PER-PEER STATE ISOLATION — the liveness policy, ping nonce, handshake
///       tracker and unhandled-command set are per connection. A pong from peer
///       A must NOT close peer B's outstanding ping; if it could, a dead peer
///       would be held "alive" indefinitely by its healthy neighbours and the
///       pool would silently degrade to fewer real witnesses than it reports.
///
///   (C) INDEPENDENT REAPING — a peer that goes silent matures ITS OWN
///       unanswered-ping deadline and is dropped, while the others stay
///       connected and keep delivering messages.
///
///   (D) FAN-IN COLLAPSE — the same inv now arrives from several peers; exactly
///       ONE getdata is issued, not N.
///
///   (E) THE DEDUP SET IS BOUNDED — proven by eviction, both bounds, not
///       asserted in a comment. This node runs for weeks; an unbounded
///       (type, hash) set is a leak that only shows up in production.
///
///   (F) REFILL — losing a peer does not stop the node; the pool re-dials from
///       the scored candidate set and does not re-dial peers it already holds.
///
///   (G) WON-BLOCK RELAY POLICY — broadcast to every handshaked peer. Money
///       path: duplicate submission of a found block is a non-event, a missed
///       submission is a lost block with no retry.
///
/// SCOPE NOTE (honest): as with the sibling single-peer TU, the transport is
/// direct handle() delivery rather than live TCP — everything ABOVE the socket
/// (demux by peer address, per-peer state, liveness, primary election, dedup,
/// broadcast) is the real code. Reliable qfcommit acquisition itself is
/// UNPROVEN until a soak observes it on a live wire; these KATs pin the
/// mechanism, not the outcome.
///
/// This TU compiles into the EXISTING allowlisted test_dash_p2p_node target
/// (fourth source; no new test target, no workflow edit).

#include <gtest/gtest.h>

#include <impl/dash/coin/p2p_client.hpp>
#include <impl/dash/coin/coin_peer_manager.hpp>   // scored dial plan (no-service drop KAT)
#include <impl/dash/coin/govsync_status.hpp>   // R5 coverage wiring proof
#include <impl/dash/config.hpp>

#include <core/netaddress.hpp>
#include <core/socket.hpp>
#include <core/uint256.hpp>
#include <btclibs/util/strencodings.h>   // ParseHexBytes (wire-magic bytes)

#include <boost/asio.hpp>

#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#ifndef DASH_MAIN_SRC
#error "DASH_MAIN_SRC must be defined by CMake to src/c2pool/main_dash.cpp"
#endif

using dash::coin::p2p::CoinClient;
using dash::coin::p2p::InvDedup;
using dash::coin::p2p::PeerSession;

namespace {

namespace p2p = dash::coin::p2p;

// ── Multi-peer rig ────────────────────────────────────────────────────────
//
// attach_peer_for_test() stands a session up with a synthetic endpoint and a
// null socket, the way Factory does on a live connect. The explicit address is
// what makes a MULTI-peer rig possible at all: socketless peers would otherwise
// all key to the same ":0" and the demux would be untestable.
struct PoolRig
{
    boost::asio::io_context ioc;
    dash::interfaces::Node coin_state;
    dash::Config config;
    CoinClient<dash::Config> client;

    PoolRig()
        : config("dash-coin-p2p-pool-kat")
        , client(&ioc, &coin_state, &config, "COIN-P2P-POOL-KAT")
    {
        config.coin()->m_p2p.prefix = ParseHexBytes("cee2caff");   // testnet magic
        // The rig is a node past its initial block download, where a
        // NODE_NETWORK_LIMITED peer is kept (Dash Core protocol.cpp:252-257).
        // The client's own default is false, as in Core; the IBD KATs clear it.
        client.set_initial_block_download_completed(true);
    }

    // ── simulated clock ──────────────────────────────────────────────────
    // Same rationale as the sibling single-peer TU: every deadline in the
    // client is a comparison against its now_sec(), so the liveness tests drive
    // SIMULATED seconds and assert on exact decisions. No wall clock means no
    // race with a sanitizer-slowed runner, and the SHIPPED 120s/1200s constants
    // become free to assert against.
    int64_t fake_now{1'000'000};
    void use_fake_clock() { client.set_now_fn([this]{ return fake_now; }); }

    /// One simulated second at a time, running the pool tick on each — the
    /// cadence the real repeating timer produces. `on_second` stands in for the
    /// peers' replies.
    void run_seconds(int64_t seconds,
                     const std::function<void(int64_t)>& on_second = nullptr)
    {
        for (int64_t i = 0; i < seconds; ++i)
        {
            ++fake_now;
            client.tick_for_test();
            if (on_second) on_second(fake_now);
        }
    }

    static NetService peer_addr(int n)
    {
        // RFC 5737 TEST-NET-1 literals: never resolvable, never routable, and
        // parsed without touching DNS.
        return NetService{"192.0.2." + std::to_string(n), 19999};
    }
    static std::string peer_key(int n) { return peer_addr(n).to_string(); }

    void attach(int n) { client.attach_peer_for_test(peer_addr(n)); }

    void deliver(int n, std::unique_ptr<RawMessage> rmsg)
    {
        client.handle(std::move(rmsg), peer_addr(n));
    }

    std::unique_ptr<RawMessage> version_msg(uint32_t height,
                                            const std::string& subver = "/Dash Core:21.1.0/",
                                            uint64_t services = 1)
    {
        return p2p::message_version::make_raw(
            70230, services, /*timestamp=*/1234567890ull,
            addr_t{services, NetService{"127.0.0.1", 19999}},
            addr_t{services, NetService{"127.0.0.1", 19999}},
            /*nonce=*/0x1122334455667788ull, subver, height);
    }

    /// Full attach + version/verack for peer n.
    void handshake(int n, uint32_t height = 1000)
    {
        attach(n);
        deliver(n, version_msg(height));
        deliver(n, p2p::message_verack::make_raw());
    }

    /// Full attach + version/verack for peer n advertising a SPECIFIC service
    /// bitfield — the CanServeBlocks convergence KATs stand up mixed
    /// archival(NODE_NETWORK) / pruned(NODE_NETWORK_LIMITED) pools this way.
    void handshake_services(int n, uint64_t services, uint32_t height = 1000)
    {
        attach(n);
        deliver(n, version_msg(height, "/Dash Core:21.1.0/", services));
        deliver(n, p2p::message_verack::make_raw());
    }

    static std::unique_ptr<RawMessage> block_notfound(const uint256& h)
    {
        return p2p::message_notfound::make_raw(std::vector<p2p::inventory_type>{
            p2p::inventory_type(p2p::inventory_type::block, h)});
    }

    const PeerSession* session(int n) const
    {
        return client.peer_session(peer_key(n));
    }

    static std::unique_ptr<RawMessage> qfcommit_inv(const uint256& h)
    {
        return p2p::message_inv::make_raw(std::vector<p2p::inventory_type>{
            p2p::inventory_type(p2p::inventory_type::quorum_final_commitment, h)});
    }
    static std::unique_ptr<RawMessage> block_inv(const uint256& h)
    {
        return p2p::message_inv::make_raw(std::vector<p2p::inventory_type>{
            p2p::inventory_type(p2p::inventory_type::block, h)});
    }
};

uint256 hash_n(uint32_t n)
{
    uint256 h;
    // Distinct, deterministic, and cheap — the dedup key only needs distinctness.
    auto* p = reinterpret_cast<unsigned char*>(&h);
    p[0] = static_cast<unsigned char>(n & 0xff);
    p[1] = static_cast<unsigned char>((n >> 8) & 0xff);
    p[2] = static_cast<unsigned char>((n >> 16) & 0xff);
    p[3] = static_cast<unsigned char>((n >> 24) & 0xff);
    return h;
}

// ══════════════════════════════════════════════════════════════════════════
// (A) CONCURRENCY — N peers at once, all handshaked, N distinct addresses
// ══════════════════════════════════════════════════════════════════════════

TEST(DashCoinP2PPool, eight_peers_connect_concurrently_and_all_handshake)
{
    PoolRig rig;
    rig.client.set_max_peers(8);
    ASSERT_EQ(rig.client.max_peers(), 8u);

    for (int i = 1; i <= 8; ++i)
        rig.handshake(i, /*height=*/1000u + static_cast<uint32_t>(i));

    EXPECT_EQ(rig.client.connected_peer_count(), 8u)
        << "the pool did not hold eight concurrent peers";
    EXPECT_EQ(rig.client.handshaked_peer_count(), 8u)
        << "not every peer reached version/verack";
    EXPECT_EQ(rig.client.distinct_peer_addresses(), 8u)
        << "eight connections but fewer distinct addresses — the exact failure "
           "the single-connection dial rotation produced unnoticed";
    EXPECT_TRUE(rig.client.is_connected());
    EXPECT_TRUE(rig.client.is_handshake_complete());

    // Exactly one primary, and it is the FIRST peer to have handshaked — the
    // request/response legs must have exactly one carrier.
    EXPECT_EQ(rig.client.peer_key(), PoolRig::peer_key(1));
    int primaries = 0;
    for (int i = 1; i <= 8; ++i)
        if (rig.session(i) && rig.session(i)->primary) ++primaries;
    EXPECT_EQ(primaries, 1);
}

TEST(DashCoinP2PPool, pool_is_hard_capped_and_refuses_duplicate_addresses)
{
    PoolRig rig;
    // Over-cap request is clamped, never honoured.
    rig.client.set_max_peers(9999);
    EXPECT_EQ(rig.client.max_peers(),
              CoinClient<dash::Config>::POOL_PEERS_HARD_CAP);

    rig.client.set_max_peers(3);
    for (int i = 1; i <= 6; ++i) rig.handshake(i);
    EXPECT_EQ(rig.client.connected_peer_count(), 3u)
        << "the pool grew past its configured target";

    // The same endpoint twice must not burn a second slot: one node cannot
    // witness an announcement twice, and a duplicate key breaks the demux.
    PoolRig rig2;
    rig2.client.set_max_peers(4);
    rig2.handshake(1);
    rig2.attach(1);
    EXPECT_EQ(rig2.client.connected_peer_count(), 1u);
    EXPECT_EQ(rig2.client.distinct_peer_addresses(), 1u);
}

TEST(DashCoinP2PPool, peer_metadata_is_per_peer_not_shared)
{
    PoolRig rig;
    rig.client.set_max_peers(4);
    rig.attach(1);
    rig.deliver(1, rig.version_msg(1500000, "/Dash Core:21.1.0/"));
    rig.deliver(1, p2p::message_verack::make_raw());
    rig.attach(2);
    rig.deliver(2, rig.version_msg(1400000, "/Dash Core:22.0.0/"));
    rig.deliver(2, p2p::message_verack::make_raw());

    ASSERT_NE(rig.session(1), nullptr);
    ASSERT_NE(rig.session(2), nullptr);
    EXPECT_EQ(rig.session(1)->subver, "/Dash Core:21.1.0/");
    EXPECT_EQ(rig.session(2)->subver, "/Dash Core:22.0.0/")
        << "peer 2's version message overwrote peer 1's metadata (or vice versa)";
    EXPECT_EQ(rig.session(1)->start_height, 1500000u);
    EXPECT_EQ(rig.session(2)->start_height, 1400000u);

    // The pool's advertised best height is MONOTONE: peer 2 is behind, and a
    // lagging member must not walk the sync-progress target backwards.
    EXPECT_EQ(rig.client.best_peer_height(), 1500000u);
    // The single-peer accessors describe the PRIMARY, which is peer 1.
    EXPECT_EQ(rig.client.peer_start_height(), 1500000u);
    EXPECT_EQ(rig.client.peer_subver(), "/Dash Core:21.1.0/");
}

TEST(DashCoinP2PPool, unhandled_command_set_is_per_peer)
{
    // dashd pushes commands outside our Handler set. The first occurrence per
    // (peer, command) is WARNed, the rest are silent. Per-peer, because a
    // shared set would let the first peer's vocabulary mask every later peer's
    // — and the interesting signal is "THIS peer speaks something we don't".
    PoolRig rig;
    rig.client.set_max_peers(3);
    rig.handshake(1);
    rig.handshake(2);

    rig.deliver(1, std::make_unique<RawMessage>("senddsq", PackStream{}));
    rig.deliver(1, std::make_unique<RawMessage>("senddsq", PackStream{}));
    ASSERT_NE(rig.session(1), nullptr);
    EXPECT_EQ(rig.session(1)->unhandled_seen.size(), 1u);
    ASSERT_NE(rig.session(2), nullptr);
    EXPECT_EQ(rig.session(2)->unhandled_seen.size(), 0u)
        << "peer 1's unhandled-command set leaked into peer 2";

    rig.deliver(2, std::make_unique<RawMessage>("senddsq", PackStream{}));
    EXPECT_EQ(rig.session(2)->unhandled_seen.size(), 1u);
    // Both sessions survive unknown traffic.
    EXPECT_EQ(rig.client.connected_peer_count(), 2u);
}

TEST(DashCoinP2PPool, message_from_an_unattached_peer_is_dropped_not_misattributed)
{
    // The demux keys on the delivering socket's own address (core/socket.cpp
    // tags every message with it). A message from a socket we do not hold must
    // be dropped rather than routed into whichever session happens to be
    // current — misattribution would corrupt that peer's liveness and metadata.
    PoolRig rig;
    rig.client.set_max_peers(3);
    rig.handshake(1, /*height=*/900000);
    ASSERT_NE(rig.session(1), nullptr);
    const uint64_t before = rig.session(1)->msgs_sent;

    rig.deliver(7, rig.version_msg(1234567, "/Impostor/"));   // peer 7 never attached
    EXPECT_EQ(rig.client.connected_peer_count(), 1u);
    EXPECT_EQ(rig.session(1)->subver, "/Dash Core:21.1.0/")
        << "a message from an unattached socket rewrote an attached peer's state";
    EXPECT_EQ(rig.session(1)->msgs_sent, before)
        << "we replied to a peer we do not hold";
}

// ══════════════════════════════════════════════════════════════════════════
// (B) PER-PEER STATE ISOLATION — A's pong must not answer B's ping
// ══════════════════════════════════════════════════════════════════════════

TEST(DashCoinP2PPool, a_pong_from_one_peer_never_closes_another_peers_ping)
{
    PoolRig rig;
    rig.client.set_max_peers(3);
    rig.use_fake_clock();                 // SHIPPED thresholds: 120s / 1200s
    rig.handshake(1);
    rig.handshake(2);
    ASSERT_EQ(rig.client.handshaked_peer_count(), 2u);

    // Advance to the ping interval so the pool tick probes BOTH peers. Neither
    // answers, which is what leaves two outstanding pings to confuse.
    rig.run_seconds(rig.client.ping_interval_sec());

    const PeerSession* p1 = rig.session(1);
    const PeerSession* p2 = rig.session(2);
    ASSERT_NE(p1, nullptr);
    ASSERT_NE(p2, nullptr);
    ASSERT_TRUE(p1->liveness.ping_outstanding()) << "peer 1 was never pinged";
    ASSERT_TRUE(p2->liveness.ping_outstanding()) << "peer 2 was never pinged";
    const uint64_t nonce1 = p1->liveness.ping_nonce();
    const uint64_t nonce2 = p2->liveness.ping_nonce();
    ASSERT_NE(nonce1, nonce2)
        << "both peers were issued the SAME ping nonce — the nonce is shared";

    // Peer 2 answers with PEER 1's nonce. This must satisfy nobody: not peer 1
    // (it did not speak) and not peer 2 (wrong nonce).
    rig.deliver(2, p2p::message_pong::make_raw(nonce1));
    EXPECT_TRUE(p1->liveness.ping_outstanding())
        << "peer 2's pong closed PEER 1's outstanding ping — the nonce is "
           "shared across the pool, so a dead peer can be held alive forever "
           "by a healthy neighbour";
    EXPECT_TRUE(p2->liveness.ping_outstanding())
        << "a wrong-nonce pong closed the ping it did not answer";
    EXPECT_EQ(p2->liveness.pongs_matched(), 0u);

    // Peer 2 now answers correctly: only peer 2's ping closes.
    rig.deliver(2, p2p::message_pong::make_raw(nonce2));
    EXPECT_FALSE(p2->liveness.ping_outstanding());
    EXPECT_EQ(p2->liveness.pongs_matched(), 1u);
    EXPECT_TRUE(p1->liveness.ping_outstanding())
        << "peer 2 answering its own ping also closed peer 1's";
    EXPECT_EQ(p1->liveness.pongs_matched(), 0u);
}

TEST(DashCoinP2PPool, inbound_traffic_to_one_peer_does_not_refresh_another)
{
    // Liveness is evidence about a SPECIFIC peer. If one peer's traffic pushed
    // the whole pool's deadline out, a silent peer would never be reaped for as
    // long as any neighbour was chatty — which is a pool that reports eight
    // witnesses and has one.
    PoolRig rig;
    rig.client.set_max_peers(3);
    rig.client.set_keepalive_for_test(/*ping*/60, /*peer_timeout*/600, /*tick*/1);
    rig.handshake(1);
    rig.handshake(2);
    const PeerSession* p1 = rig.session(1);
    const PeerSession* p2 = rig.session(2);
    ASSERT_NE(p1, nullptr);
    ASSERT_NE(p2, nullptr);
    const int64_t p2_before = p2->liveness.last_recv();

    // Hammer peer 1 with inbound traffic.
    for (int i = 0; i < 5; ++i)
        rig.deliver(1, std::make_unique<RawMessage>("senddsq", PackStream{}));

    EXPECT_EQ(p2->liveness.last_recv(), p2_before)
        << "peer 1's inbound traffic refreshed peer 2's liveness deadline";
}

// ══════════════════════════════════════════════════════════════════════════
// (C) INDEPENDENT REAPING — the silent one dies, the others keep delivering
// ══════════════════════════════════════════════════════════════════════════

TEST(DashCoinP2PPool, silent_peer_is_dropped_while_the_others_keep_delivering)
{
    PoolRig rig;
    rig.client.set_max_peers(3);
    rig.use_fake_clock();                 // SHIPPED thresholds: 120s / 1200s
    rig.handshake(1);
    rig.handshake(2);
    rig.handshake(3);
    ASSERT_EQ(rig.client.handshaked_peer_count(), 3u);
    const int64_t t0 = rig.fake_now;

    std::set<std::string> dropped;
    rig.client.set_on_peer_disconnected(
        [&](const NetService& s){ dropped.insert(s.to_string()); });

    // Peers 1 and 2 answer every ping. Peer 3 says nothing, ever.
    const auto answer_1_and_2 = [&](int64_t){
        for (int n : {1, 2}) {
            const PeerSession* s = rig.session(n);
            if (s && s->liveness.ping_outstanding())
                rig.deliver(n, p2p::message_pong::make_raw(
                    s->liveness.ping_nonce()));
        }
    };

    // One second BEFORE peer 3's own deadline, all three are still held: the
    // silent peer is not reaped early, and the chatty ones have not dragged it
    // along either.
    rig.run_seconds(rig.client.peer_timeout_sec() - 1, answer_1_and_2);
    EXPECT_EQ(rig.client.connected_peer_count(), 3u)
        << "a peer was reaped before its own deadline matured";
    EXPECT_TRUE(dropped.empty());

    // The very next second, peer 3 — and ONLY peer 3 — is gone.
    rig.run_seconds(1, answer_1_and_2);
    ASSERT_EQ(rig.fake_now - t0, rig.client.peer_timeout_sec());
    EXPECT_EQ(dropped.size(), 1u) << "reaping the silent peer took others with it";
    EXPECT_EQ(dropped.count(PoolRig::peer_key(3)), 1u)
        << "the fully silent peer was never reaped";
    EXPECT_EQ(rig.session(3), nullptr);
    // GRACEFUL DEGRADATION: the survivors are untouched and still answerable.
    EXPECT_EQ(rig.client.connected_peer_count(), 2u)
        << "reaping one peer disturbed the others";
    EXPECT_NE(rig.session(1), nullptr);
    EXPECT_NE(rig.session(2), nullptr);
    EXPECT_TRUE(rig.client.is_handshake_complete());
    // EXACT: one ping per PING_INTERVAL_SEC over the window, every one answered.
    const uint64_t expected_pings =
        static_cast<uint64_t>(rig.client.peer_timeout_sec() /
                              rig.client.ping_interval_sec());
    EXPECT_EQ(rig.session(1)->liveness.pings_sent(), expected_pings);
    EXPECT_EQ(rig.session(1)->liveness.pongs_matched(), expected_pings);
    EXPECT_EQ(rig.session(2)->liveness.pongs_matched(), expected_pings);

    // ...and they KEEP DELIVERING: a fresh inv from a survivor is still acted on.
    int fired = 0;
    rig.coin_state.new_block.subscribe([&](uint256){ ++fired; });
    rig.deliver(2, PoolRig::block_inv(hash_n(4242)));
    EXPECT_EQ(fired, 1) << "a survivor's inbound message stopped being dispatched";
}

TEST(DashCoinP2PPool, losing_the_primary_promotes_a_survivor_and_rekicks_sync)
{
    // The primary carries every request/response leg. Losing it must promote a
    // survivor and re-fire the handshake-complete seam — the same re-ask the
    // single-peer client performed on every reconnect. Otherwise the sync legs
    // would go quiet with peers still connected.
    PoolRig rig;
    rig.client.set_max_peers(3);
    int kicks = 0;
    rig.client.set_on_handshake_complete([&]{ ++kicks; });

    rig.handshake(1);
    EXPECT_EQ(kicks, 1);
    rig.handshake(2);
    EXPECT_EQ(kicks, 1) << "a witness peer joining re-kicked the sync legs";
    EXPECT_EQ(rig.client.peer_key(), PoolRig::peer_key(1));

    rig.client.error(std::string("KAT: primary dropped"), PoolRig::peer_addr(1));
    EXPECT_EQ(rig.client.connected_peer_count(), 1u);
    EXPECT_EQ(rig.client.peer_key(), PoolRig::peer_key(2))
        << "the primary was lost and nothing took over the request legs";
    EXPECT_EQ(kicks, 2) << "promotion did not re-kick the sync legs";
    EXPECT_TRUE(rig.client.is_handshake_complete());

    // Losing the LAST peer leaves the node alive and unanswerable, not crashed.
    rig.client.error(std::string("KAT: last peer dropped"), PoolRig::peer_addr(2));
    EXPECT_EQ(rig.client.connected_peer_count(), 0u);
    EXPECT_FALSE(rig.client.is_handshake_complete());
    EXPECT_EQ(rig.client.peer_key(), std::string());
}

TEST(DashCoinP2PPool, error_removes_exactly_one_peer)
{
    PoolRig rig;
    rig.client.set_max_peers(4);
    for (int i = 1; i <= 4; ++i) rig.handshake(i);
    ASSERT_EQ(rig.client.connected_peer_count(), 4u);

    rig.client.error(std::string("KAT: peer 3 blew up"), PoolRig::peer_addr(3));
    EXPECT_EQ(rig.client.connected_peer_count(), 3u);
    EXPECT_EQ(rig.session(3), nullptr);
    for (int i : {1, 2, 4}) EXPECT_NE(rig.session(i), nullptr) << "peer " << i;

    // A double-fire (socket error racing our own teardown) must be a no-op.
    EXPECT_NO_THROW(rig.client.error(std::string("KAT: again"), PoolRig::peer_addr(3)));
    EXPECT_EQ(rig.client.connected_peer_count(), 3u);
    // An error naming a socket we never held must not remove a random peer.
    EXPECT_NO_THROW(rig.client.error(std::string("KAT: stranger"), PoolRig::peer_addr(9)));
    EXPECT_EQ(rig.client.connected_peer_count(), 3u);
}

// ══════════════════════════════════════════════════════════════════════════
// (D) FAN-IN COLLAPSE — one getdata, not N
// ══════════════════════════════════════════════════════════════════════════

TEST(DashCoinP2PPool, same_qfcommit_inv_from_three_peers_issues_exactly_one_getdata)
{
    PoolRig rig;
    rig.client.set_max_peers(3);
    rig.handshake(1);
    rig.handshake(2);
    rig.handshake(3);
    ASSERT_EQ(rig.client.handshaked_peer_count(), 3u);

    const uint64_t before = rig.client.total_msgs_sent();
    const auto d0 = rig.client.inv_dedup().stats();
    const uint256 fqc = hash_n(0xC0FFEE);

    rig.deliver(1, PoolRig::qfcommit_inv(fqc));
    rig.deliver(2, PoolRig::qfcommit_inv(fqc));
    rig.deliver(3, PoolRig::qfcommit_inv(fqc));

    const uint64_t after = rig.client.total_msgs_sent();
    EXPECT_EQ(after - before, 1u)
        << "three announcements of ONE commitment produced " << (after - before)
        << " outbound messages — the fan-in did not collapse";

    const auto d1 = rig.client.inv_dedup().stats();
    EXPECT_EQ(d1.admitted - d0.admitted, 1u);
    EXPECT_EQ(d1.suppressed - d0.suppressed, 2u);

    // The getdata went to the peer that ANNOUNCED it first — it demonstrably
    // holds the object, and its reply routes back to that same session.
    ASSERT_NE(rig.session(1), nullptr);
    ASSERT_NE(rig.session(2), nullptr);
    ASSERT_NE(rig.session(3), nullptr);
    EXPECT_GT(rig.session(1)->msgs_sent, rig.session(2)->msgs_sent);
    EXPECT_EQ(rig.session(2)->msgs_sent, rig.session(3)->msgs_sent);

    // A DIFFERENT commitment is a different key and is still pulled.
    rig.deliver(2, PoolRig::qfcommit_inv(hash_n(0xBEEF)));
    EXPECT_EQ(rig.client.total_msgs_sent() - after, 1u);
}

TEST(DashCoinP2PPool, same_block_inv_from_three_peers_fires_new_block_once)
{
    // Block invs do not take the getdata branch; they fire new_block, which
    // fans into every downstream ingest leg. N peers announcing one block must
    // still be ONE event, or the ingest legs are multiplied by the pool size.
    PoolRig rig;
    rig.client.set_max_peers(3);
    for (int i = 1; i <= 3; ++i) rig.handshake(i);

    int fired = 0;
    rig.coin_state.new_block.subscribe([&](uint256){ ++fired; });
    const uint256 blk = hash_n(777);
    rig.deliver(1, PoolRig::block_inv(blk));
    rig.deliver(2, PoolRig::block_inv(blk));
    rig.deliver(3, PoolRig::block_inv(blk));
    EXPECT_EQ(fired, 1) << "one block announced by three peers fired new_block "
                        << fired << " times";

    rig.deliver(3, PoolRig::block_inv(hash_n(778)));
    EXPECT_EQ(fired, 2) << "a genuinely new block was suppressed";
}

TEST(DashCoinP2PPool, non_actionable_inv_types_do_not_consume_dedup_slots)
{
    // MSG_TX is neither pulled nor block: it must not spend a bounded dedup
    // slot, or a busy mempool would evict the qfcommit/clsig keys we care about.
    PoolRig rig;
    rig.client.set_max_peers(2);
    rig.handshake(1);
    const std::size_t before = rig.client.inv_dedup().size();
    for (uint32_t i = 0; i < 50; ++i)
        rig.deliver(1, p2p::message_inv::make_raw(std::vector<p2p::inventory_type>{
            p2p::inventory_type(p2p::inventory_type::tx, hash_n(9000 + i))}));
    EXPECT_EQ(rig.client.inv_dedup().size(), before);
}

// ══════════════════════════════════════════════════════════════════════════
// (E) THE DEDUP SET IS BOUNDED — eviction PROVEN, both bounds
// ══════════════════════════════════════════════════════════════════════════

TEST(DashInvDedup, first_announcement_admitted_rest_suppressed)
{
    InvDedup d;
    const uint256 h = hash_n(1);
    EXPECT_TRUE(d.admit(21, h, 100));
    EXPECT_FALSE(d.admit(21, h, 100));
    EXPECT_FALSE(d.admit(21, h, 101));
    EXPECT_EQ(d.stats().admitted, 1u);
    EXPECT_EQ(d.stats().suppressed, 2u);
    // The TYPE is part of the key: MSG_CLSIG(29) and MSG_QFCOMMIT(21) with the
    // same digest are different objects.
    EXPECT_TRUE(d.admit(29, h, 101));
    EXPECT_EQ(d.size(), 2u);
}

TEST(DashInvDedup, capacity_bound_evicts_oldest_first_and_size_never_exceeds_it)
{
    InvDedup d;
    d.configure(/*capacity=*/8, /*ttl_sec=*/1000000);   // TTL out of the way

    for (uint32_t i = 0; i < 20; ++i)
    {
        EXPECT_TRUE(d.admit(21, hash_n(i), 1000));
        EXPECT_LE(d.size(), 8u) << "the set exceeded its capacity at i=" << i;
        EXPECT_EQ(d.size(), d.index_size())
            << "the eviction queue and the membership index desynchronised at i="
            << i << " — that gap IS the leak";
    }

    EXPECT_EQ(d.size(), 8u);
    EXPECT_EQ(d.stats().evicted_capacity, 12u);
    EXPECT_EQ(d.stats().evicted_ttl, 0u);

    // The 12 OLDEST are gone (strict FIFO), the 8 newest are still held.
    for (uint32_t i = 0; i < 12; ++i)
        EXPECT_FALSE(d.contains(21, hash_n(i))) << "entry " << i << " survived eviction";
    for (uint32_t i = 12; i < 20; ++i)
        EXPECT_TRUE(d.contains(21, hash_n(i))) << "entry " << i << " was evicted early";

    // ...and an evicted key is genuinely re-admittable (nothing is stranded in
    // the index pretending to be present).
    EXPECT_TRUE(d.admit(21, hash_n(0), 1000));
}

TEST(DashInvDedup, ttl_bound_expires_entries_and_reclaims_them)
{
    InvDedup d;
    d.configure(/*capacity=*/100000, /*ttl_sec=*/10);   // capacity out of the way
    const uint256 h = hash_n(42);

    EXPECT_TRUE(d.admit(21, h, /*now=*/1000));
    EXPECT_FALSE(d.admit(21, h, /*now=*/1005)) << "suppressed inside the TTL";
    EXPECT_EQ(d.size(), 1u);

    // At exactly TTL the entry ages out: reclaimed, and re-admittable.
    EXPECT_TRUE(d.admit(21, h, /*now=*/1010));
    EXPECT_EQ(d.stats().evicted_ttl, 1u);
    EXPECT_EQ(d.size(), 1u);
    EXPECT_EQ(d.size(), d.index_size());

    // A whole generation ages out together, leaving an EMPTY set — the direct
    // proof that a quiet node does not carry yesterday's keys forever.
    InvDedup d2;
    d2.configure(1000, 10);
    for (uint32_t i = 0; i < 500; ++i) d2.admit(21, hash_n(i), 2000);
    EXPECT_EQ(d2.size(), 500u);
    EXPECT_FALSE(d2.admit(29, hash_n(0), 2010) == false);   // forces an expire pass
    EXPECT_EQ(d2.size(), 1u) << "500 aged-out entries were not reclaimed";
    EXPECT_EQ(d2.index_size(), 1u);
    EXPECT_EQ(d2.stats().evicted_ttl, 500u);
}

TEST(DashInvDedup, long_running_arrival_stream_is_bounded_not_a_leak)
{
    // THE PRODUCTION QUESTION, asked directly: this node runs for weeks. Feed
    // it 200k distinct announcements with an out-of-the-way TTL and assert the
    // resident set never exceeds the capacity bound. An unbounded set would
    // grow to 200k here and to millions in production.
    InvDedup d;
    d.configure(/*capacity=*/4096, /*ttl_sec=*/1000000);
    for (uint32_t i = 0; i < 200000; ++i)
    {
        d.admit(21, hash_n(i), 5000);
        if ((i % 5000) == 0)
        {
            ASSERT_LE(d.size(), 4096u) << "unbounded growth at i=" << i;
            ASSERT_EQ(d.size(), d.index_size()) << "index desync at i=" << i;
        }
    }
    EXPECT_EQ(d.size(), 4096u);
    EXPECT_EQ(d.index_size(), 4096u);
    EXPECT_EQ(d.stats().admitted, 200000u);
    EXPECT_EQ(d.stats().evicted_capacity, 200000u - 4096u);
}

TEST(DashInvDedup, capacity_is_floored_at_one_so_dedup_cannot_be_configured_off)
{
    InvDedup d;
    d.configure(/*capacity=*/0, /*ttl_sec=*/600);
    EXPECT_GE(d.capacity(), 1u);
    const uint256 h = hash_n(5);
    EXPECT_TRUE(d.admit(21, h, 10));
    EXPECT_FALSE(d.admit(21, h, 10))
        << "the entry just admitted was immediately evicted — dedup is off";
}

TEST(DashCoinP2PPool, client_dedup_bound_is_configurable_and_enforced_end_to_end)
{
    PoolRig rig;
    rig.client.set_max_peers(2);
    rig.client.configure_inv_dedup(/*capacity=*/16, /*ttl_sec=*/1000000);
    rig.handshake(1);
    for (uint32_t i = 0; i < 200; ++i)
        rig.deliver(1, PoolRig::qfcommit_inv(hash_n(i)));
    EXPECT_EQ(rig.client.inv_dedup().size(), 16u)
        << "the client's dedup set grew past its configured bound";
    EXPECT_EQ(rig.client.inv_dedup().stats().evicted_capacity, 200u - 16u);
}

// ══════════════════════════════════════════════════════════════════════════
// (F) REFILL — the pool re-dials after a loss, and never re-dials what it holds
// ══════════════════════════════════════════════════════════════════════════

TEST(DashCoinP2PPool, initial_connect_dials_up_to_the_pool_target)
{
    // The io_context is deliberately NOT run: the dials stay in flight, which
    // is exactly what we want to count. (On master the reconnect loop is
    // guarded on holding ZERO peers, so it could only ever have one in flight.)
    PoolRig rig;
    rig.client.set_max_peers(3);
    rig.client.connect({PoolRig::peer_addr(1), PoolRig::peer_addr(2),
                        PoolRig::peer_addr(3), PoolRig::peer_addr(4),
                        PoolRig::peer_addr(5)});
    EXPECT_EQ(rig.client.dialing_count(), 3u)
        << "connect() did not open the pool up to its target concurrently";
    EXPECT_EQ(rig.client.connected_peer_count(), 0u);
}

TEST(DashCoinP2PPool, refill_skips_peers_already_held_and_fills_only_the_gap)
{
    PoolRig rig;
    rig.client.set_max_peers(3);
    const std::vector<NetService> plan{
        PoolRig::peer_addr(1), PoolRig::peer_addr(2),
        PoolRig::peer_addr(3), PoolRig::peer_addr(4)};

    rig.client.connect(plan);
    ASSERT_EQ(rig.client.dialing_count(), 3u);
    // The pass starts at the plan's FIRST entry — in the discover posture that
    // is the pinned local dashd, which must not be reachable only after a lap.
    {
        auto d = rig.client.dialing_keys();
        std::set<std::string> s(d.begin(), d.end());
        EXPECT_EQ(s.count(PoolRig::peer_key(1)), 1u)
            << "the first plan entry (pinned node) was skipped by the dial pass";
    }

    // Those three come up (attach clears their in-flight slot).
    rig.handshake(1);
    rig.handshake(2);
    rig.handshake(3);
    EXPECT_EQ(rig.client.connected_peer_count(), 3u);
    EXPECT_EQ(rig.client.dialing_count(), 0u);

    // A full pool must not dial at all.
    rig.client.update_dial_targets(plan);
    EXPECT_EQ(rig.client.dialing_count(), 0u)
        << "a full pool issued a dial";

    // Lose one. GRACEFUL DEGRADATION: node keeps running on the survivors...
    rig.client.error(std::string("KAT: peer 2 lost"), PoolRig::peer_addr(2));
    ASSERT_EQ(rig.client.connected_peer_count(), 2u);
    EXPECT_TRUE(rig.client.is_handshake_complete());

    // ...and the refill closes exactly the one gap, choosing a target we do NOT
    // already hold.
    rig.client.update_dial_targets(plan);
    ASSERT_EQ(rig.client.dialing_count(), 1u)
        << "the pool did not refill after losing a peer";
    const auto dialing = rig.client.dialing_keys();
    ASSERT_EQ(dialing.size(), 1u);
    EXPECT_NE(dialing[0], PoolRig::peer_key(1)) << "re-dialed a peer we hold";
    EXPECT_NE(dialing[0], PoolRig::peer_key(3)) << "re-dialed a peer we hold";
    EXPECT_TRUE(dialing[0] == PoolRig::peer_key(2) ||
                dialing[0] == PoolRig::peer_key(4))
        << "refill dialed something outside the plan: " << dialing[0];
}

TEST(DashCoinP2PPool, empty_connect_arms_without_wedging_and_starts_on_first_seeds)
{
    // Cold start (--coin-p2p-discover, fresh peer-db + DNS unavailable): an
    // empty plan must arm and idle, then dial the moment seeds land.
    PoolRig rig;
    rig.client.set_max_peers(4);
    EXPECT_NO_THROW(rig.client.connect({}));
    EXPECT_EQ(rig.client.connected_peer_count(), 0u);
    EXPECT_EQ(rig.client.dialing_count(), 0u);
    EXPECT_NO_THROW(rig.client.update_dial_targets({}));   // empty refresh: no-op
    EXPECT_EQ(rig.client.dialing_count(), 0u);

    rig.client.update_dial_targets({PoolRig::peer_addr(1), PoolRig::peer_addr(2)});
    EXPECT_EQ(rig.client.dialing_count(), 2u)
        << "seed-discovered targets did not start the cold-start dial";
}

// ══════════════════════════════════════════════════════════════════════════
// (G) WON-BLOCK RELAY POLICY — broadcast to every handshaked peer (money path)
// ══════════════════════════════════════════════════════════════════════════

TEST(DashCoinP2PPool, won_block_is_broadcast_to_every_handshaked_peer)
{
    PoolRig rig;
    rig.client.set_max_peers(4);
    rig.handshake(1);
    rig.handshake(2);
    rig.handshake(3);
    rig.attach(4);                       // connected but NOT handshaked

    std::vector<uint64_t> before;
    for (int i = 1; i <= 4; ++i) before.push_back(rig.session(i)->msgs_sent);

    const std::vector<unsigned char> raw_block(256, 0xAB);
    EXPECT_EQ(rig.client.submit_block_p2p_raw(raw_block), 3u)
        << "the found block did not reach every handshaked peer";

    for (int i = 1; i <= 3; ++i)
        EXPECT_EQ(rig.session(i)->msgs_sent, before[i - 1] + 1)
            << "peer " << i << " did not receive the won block";
    // A peer still mid-handshake cannot be written to meaningfully.
    EXPECT_EQ(rig.session(4)->msgs_sent, before[3]);
}

TEST(DashCoinP2PPool, won_block_with_no_handshaked_peer_reports_zero_not_success)
{
    // The dual-path broadcaster's NEVER-SILENT-DROP contract depends on this
    // count being honest: 0 means the caller MUST fall back to submitblock RPC.
    PoolRig rig;
    rig.client.set_max_peers(2);
    EXPECT_EQ(rig.client.submit_block_p2p_raw({1, 2, 3}), 0u);
    rig.attach(1);                       // socket up, handshake not done
    EXPECT_EQ(rig.client.submit_block_p2p_raw({1, 2, 3}), 0u)
        << "claimed a relay to a peer that has not completed its handshake";
    rig.deliver(1, rig.version_msg(100));
    rig.deliver(1, p2p::message_verack::make_raw());
    EXPECT_EQ(rig.client.submit_block_p2p_raw({1, 2, 3}), 1u);
}

// ── request/response legs stay bound to ONE peer ──────────────────────────

TEST(DashCoinP2PPool, stateful_request_legs_go_to_the_primary_only)
{
    // getmnlistd / getqrinfo / getheaders / mempool are STATEFUL, CURSOR-MATCHED
    // QUESTIONS whose answers must be matched to the peer that was asked (routing
    // class 1): the reply is computed FROM a requester-supplied cursor and applied
    // against the asking session. Fanning them out would mis-route the reply and
    // multiply the stream by the pool size for no extra evidence. (govsync is NOT
    // here — it is a coverage-prime, routing class 3; see
    // govsync_prime_covers_every_handshaked_peer_exactly_once below.)
    PoolRig rig;
    rig.client.set_max_peers(3);
    rig.handshake(1);
    rig.handshake(2);
    rig.handshake(3);

    std::vector<uint64_t> before;
    for (int i = 1; i <= 3; ++i) before.push_back(rig.session(i)->msgs_sent);

    rig.client.send_getheaders(70230, {}, uint256::ZERO);
    rig.client.send_getmnlistd(uint256::ZERO, uint256::ONE, dash::coin::AskPurpose::Tip);
    rig.client.send_mempool();

    EXPECT_EQ(rig.session(1)->msgs_sent, before[0] + 3u)
        << "the request legs did not land on the primary";
    EXPECT_EQ(rig.session(2)->msgs_sent, before[1])
        << "a stateful request was fanned out to a witness peer";
    EXPECT_EQ(rig.session(3)->msgs_sent, before[2]);
}

// ── govsync (nProp=0) is a COVERAGE-PRIME: each peer asked EXACTLY once ────────

TEST(DashCoinP2PPool, govsync_prime_covers_every_handshaked_peer_exactly_once)
{
    // govsync(nProp=0) is neither a primary-only stateful question nor a
    // repeat-safe getaddr broadcast: its reply (full object invs) merges into the
    // ONE GovernanceStore regardless of which peer sent it, so multi-peer coverage
    // is the defence against a single peer hiding the winning funding trigger —
    // BUT dashd PUNISHES a repeated full govsync from the same address with
    // Misbehaving(20) (CGovernanceManager::SyncObjects). So the prime must reach
    // every handshaked peer, and reach each one AT MOST ONCE per expiry window.
    PoolRig rig;
    rig.use_fake_clock();
    rig.client.set_max_peers(3);
    rig.handshake(1);
    rig.handshake(2);
    rig.handshake(3);

    std::vector<uint64_t> before;
    for (int i = 1; i <= 3; ++i) before.push_back(rig.session(i)->msgs_sent);

    // First prime: every handshaked peer is asked exactly once; the returned
    // vector is the coverage record (3 distinct keys).
    auto primed1 = rig.client.send_govsync_prime();
    EXPECT_EQ(primed1.size(), 3u) << "the prime did not cover all 3 handshaked peers";
    for (int i = 1; i <= 3; ++i)
        EXPECT_EQ(rig.session(i)->msgs_sent, before[i - 1] + 1u)
            << "peer " << i << " was not primed";

    // Second prime (same expiry window): NOBODY is re-asked — a repeat would earn
    // dashd's Misbehaving(20). Returns empty (no new coverage), no bytes written.
    auto primed2 = rig.client.send_govsync_prime();
    EXPECT_TRUE(primed2.empty()) << "a repeat prime re-asked an already-primed peer "
                                    "(dashd Misbehaving(20) / ban vector)";
    for (int i = 1; i <= 3; ++i)
        EXPECT_EQ(rig.session(i)->msgs_sent, before[i - 1] + 1u)
            << "peer " << i << " was re-primed inside the expiry window";
}

TEST(DashCoinP2PPool, govsync_prime_is_incremental_for_late_handshakes)
{
    // The pool-wide walker (send_govsync_prime) primes each not-yet-primed
    // handshaked peer exactly once: called after a new handshake it writes to
    // exactly the ONE newly-handshaked (still-unprimed) peer, never re-touch the
    // peers already primed. (In production the per-session prime is driven from
    // the verack handler; this exercises the retained walker/test seam directly.)
    PoolRig rig;
    rig.use_fake_clock();
    rig.client.set_max_peers(3);
    rig.handshake(1);
    rig.handshake(2);

    // Prime the first two.
    auto r1 = rig.client.send_govsync_prime();
    EXPECT_EQ(r1.size(), 2u);
    const uint64_t s1 = rig.session(1)->msgs_sent;
    const uint64_t s2 = rig.session(2)->msgs_sent;

    // A third peer completes its handshake; prime again.
    rig.handshake(3);
    const uint64_t s3_before = rig.session(3)->msgs_sent;
    auto r2 = rig.client.send_govsync_prime();

    ASSERT_EQ(r2.size(), 1u) << "the incremental prime touched more than the new peer";
    EXPECT_EQ(r2[0], PoolRig::peer_key(3));
    EXPECT_EQ(rig.session(1)->msgs_sent, s1) << "peer 1 re-primed on a later handshake";
    EXPECT_EQ(rig.session(2)->msgs_sent, s2) << "peer 2 re-primed on a later handshake";
    EXPECT_EQ(rig.session(3)->msgs_sent, s3_before + 1u) << "the new peer was not primed";
}

TEST(DashCoinP2PPool, govsync_prime_reprime_after_expiry)
{
    // The once-only guard is an EXPIRY window (dashd's per-request fulfilled
    // window, ~1h on mainnet), not a permanent latch: once it lapses the peer may
    // be re-asked (dashcore re-syncs governance after its fulfilled request
    // expires). set_govsync_reprime_secs(0) collapses the window so a second call
    // re-primes, proving the TTL semantics rather than a one-shot flag.
    PoolRig rig;
    rig.use_fake_clock();
    rig.client.set_max_peers(2);
    rig.client.set_govsync_reprime_secs(0);   // window lapses immediately
    rig.handshake(1);
    rig.handshake(2);

    auto r1 = rig.client.send_govsync_prime();
    EXPECT_EQ(r1.size(), 2u);
    auto r2 = rig.client.send_govsync_prime();
    EXPECT_EQ(r2.size(), 2u) << "a lapsed expiry window did not permit a re-prime";
}

TEST(DashCoinP2PPool, govsync_prime_returned_keys_drive_R5_to_two_peer_completeness)
{
    // THE MACHINE-CHECKED STATEMENT that a single peer can NEVER be the sole
    // governance source: feed the keys RETURNED by the prime across handshakes
    // into the production GovSyncStatus (the R5 completeness predicate the
    // superblock serve path consults). One peer must stay INCOMPLETE; two DISTINCT
    // primed peers must be able to cross the min_peers=2 floor and, after settle +
    // quiescence, flip is_complete() TRUE — exactly the wiring main_dash performs
    // (`for (pk : cp->send_govsync_prime()) maint->note_govsync_requested(pk)`).
    using dash::coin::GovSyncStatus;
    GovSyncStatus gov;                      // defaults: min_peers=2, settle=60, quiesce=30
    const int64_t t0 = 1'000'000;

    PoolRig rig;
    rig.use_fake_clock();
    rig.fake_now = t0;
    rig.client.set_max_peers(2);
    rig.client.set_on_govsync_coverage([&](const std::string& pk, bool covered) {
        if (covered) gov.note_govsync_answered(pk, rig.fake_now);
        else         gov.note_govsync_unanswered(pk);
    });

    // First peer handshakes and is primed -> record its returned key.
    rig.handshake(1);
    for (const auto& pk : rig.client.send_govsync_prime())
        gov.note_govsync_requested(pk, rig.fake_now);
    EXPECT_EQ(gov.requested_peer_count(), 1u);
    EXPECT_FALSE(gov.is_complete(t0 + 10'000))
        << "a single primed peer must never be a complete governance view";

    // Second DISTINCT peer handshakes later and is primed -> coverage reaches 2.
    rig.fake_now = t0 + 5;
    rig.handshake(2);
    for (const auto& pk : rig.client.send_govsync_prime())
        gov.note_govsync_requested(pk, rig.fake_now);
    EXPECT_EQ(gov.requested_peer_count(), 2u)
        << "two handshakes did not accrue two DISTINCT primed peers";
    // Requested is NOT coverage: two silent peers (pruned / -disablegovernance
    // / unsynced dashd never answer) must never make the view complete.
    EXPECT_FALSE(gov.is_complete(t0 + 10'000))
        << "requested-but-silent peers counted as coverage";

    // Both ANSWER the prime: SYNCSTATUSCOUNT(GOVOBJ, 0) — an empty governance
    // set, nothing announced, nothing pending.
    rig.deliver(1, p2p::message_ssc::make_raw(p2p::DASH_MASTERNODE_SYNC_GOVOBJ, 0));
    rig.deliver(2, p2p::message_ssc::make_raw(p2p::DASH_MASTERNODE_SYNC_GOVOBJ, 0));
    EXPECT_EQ(gov.answered_peer_count(), 2u);
    // Not settled yet (60s floor since first request).
    EXPECT_FALSE(gov.is_complete(t0 + 30));
    // After the settle floor AND the quiescence window with no new arrivals, the
    // >=2-peer ANSWERED view is COMPLETE — the serve path may now trust it.
    EXPECT_TRUE(gov.is_complete(t0 + 61 + 30))
        << "a >=2-peer answered, settled, quiesced governance view was not declared complete";
}

// ── VERACK-DRIVEN PRIME: every handshaked peer covered, once, per session ─────
// The live-wire failure mode reproduced: with --embedded-govsync armed the
// govsync prime must fire from the VERACK handler for EVERY peer — the future
// primary AND every witness — so the R5 >=2-peer coverage floor can flip. On
// master the prime was driven only from promote_primary -> on_handshake_complete,
// which primed the first verack alone, so gov_peers stuck at 1 forever.

TEST(DashCoinP2PPool, verack_primes_every_handshaked_peer_for_R5_coverage)
{
    using dash::coin::GovSyncStatus;

    // Baseline: an UNARMED rig — set_gov_pull is NEVER called, so the verack path
    // stays silent and a witness handshake writes NO govsync. This is the
    // per-handshake message count the armed rig is measured against (+1 govsync).
    uint64_t unarmed_witness_msgs;
    {
        PoolRig base;
        base.use_fake_clock();
        base.client.set_max_peers(3);
        base.handshake(1);
        base.handshake(2);
        unarmed_witness_msgs = base.session(2)->msgs_sent;
    }

    GovSyncStatus gov;   // defaults: min_peers=2, settle=60, quiesce=30
    const int64_t t0 = 1'000'000;

    PoolRig rig;
    rig.use_fake_clock();
    rig.fake_now = t0;
    rig.client.set_max_peers(3);
    rig.client.set_gov_pull(true);                     // = --embedded-govsync armed
    rig.client.set_on_govsync_primed(
        [&](const std::string& pk){ gov.note_govsync_requested(pk, rig.fake_now); });
    rig.client.set_on_govsync_coverage([&](const std::string& pk, bool covered) {
        if (covered) gov.note_govsync_answered(pk, rig.fake_now);
        else         gov.note_govsync_unanswered(pk);
    });

    // The FUTURE PRIMARY (first verack) is primed at its own handshake — not
    // gated behind primary election.
    rig.handshake(1);
    EXPECT_EQ(gov.requested_peer_count(), 1u)
        << "the first (primary) peer was not primed at its verack";
    EXPECT_FALSE(gov.is_complete(t0 + 10'000))
        << "a single primed peer must never be a complete governance view";

    // The WITNESS peer — the one master NEVER primed — handshakes later and is
    // primed too. THIS is the coverage gap that kept gov_peers stuck at 1.
    rig.fake_now = t0 + 5;
    rig.handshake(2);
    EXPECT_EQ(gov.requested_peer_count(), 2u)
        << "the witness peer was not primed at its verack (the live-wire gap)";

    // Per-peer WIRE proof: the witness wrote exactly ONE more message than the
    // unarmed baseline — a single govsync, no fanout.
    EXPECT_EQ(rig.session(2)->msgs_sent, unarmed_witness_msgs + 1u)
        << "the witness prime was not exactly one govsync (fanout or missing)";

    // No residual double-drive: everyone was already primed at their verack, so a
    // pool-wide walk now returns EMPTY (proves the old promote_primary drive is
    // gone — nobody is left for it to re-prime).
    EXPECT_TRUE(rig.client.send_govsync_prime().empty())
        << "a peer was left unprimed by the verack path (residual drive gap)";

    // >=2 DISTINCT primed peers are NOT yet coverage: neither has answered.
    EXPECT_FALSE(gov.is_complete(t0 + 10'000)) << "silent primed peers counted";
    // Both answer -> the min_peers=2 floor is crossable; after the settle floor
    // AND quiescence the view flips COMPLETE -> gov_complete=1.
    rig.deliver(1, p2p::message_ssc::make_raw(p2p::DASH_MASTERNODE_SYNC_GOVOBJ, 0));
    rig.deliver(2, p2p::message_ssc::make_raw(p2p::DASH_MASTERNODE_SYNC_GOVOBJ, 0));
    EXPECT_FALSE(gov.is_complete(t0 + 30)) << "settled before the 60s floor";
    EXPECT_TRUE(gov.is_complete(t0 + 5 + 61 + 30))
        << "a >=2-peer answered settled quiesced governance view was not declared complete";
}

TEST(DashCoinP2PPool, primary_election_does_not_double_prime_the_primary)
{
    // KAT-3: promote_primary fires on the first verack (m_on_handshake_complete),
    // but the govsync drive no longer lives there — so the primary is primed
    // exactly ONCE, by the same verack-site line as any peer. Armed handshake(1)
    // writes exactly one govsync to peer 1 (delta vs an unarmed handshake == +1),
    // and a following pool-wide walk finds nothing to re-prime.
    uint64_t unarmed_primary_msgs;
    {
        PoolRig base;
        base.use_fake_clock();
        base.client.set_max_peers(2);
        base.handshake(1);
        unarmed_primary_msgs = base.session(1)->msgs_sent;
    }

    int primed_reports = 0;
    PoolRig rig;
    rig.use_fake_clock();
    rig.client.set_max_peers(2);
    rig.client.set_gov_pull(true);
    rig.client.set_on_govsync_primed([&](const std::string&){ ++primed_reports; });

    rig.handshake(1);   // triggers promote_primary -> m_on_handshake_complete
    EXPECT_EQ(rig.session(1)->msgs_sent, unarmed_primary_msgs + 1u)
        << "the primary was double-primed (or not primed) at its verack";
    EXPECT_EQ(primed_reports, 1)
        << "the primary's prime reported other than exactly once";
    EXPECT_TRUE(rig.client.send_govsync_prime().empty())
        << "the primary was left unprimed / re-primeable after its verack";
}

TEST(DashCoinP2PPool, verack_reprime_on_reconnect_and_window_margin)
{
    // MED-A: dashd keys its fulfilled-request window by the CService it sees —
    // our address INCLUDING the ephemeral source port (netfulfilledman.cpp) —
    // so a NEW connection is a new requester and may be re-primed at once. On
    // the SAME connection the once-per-window guard still holds, and the
    // window carries a 60 s margin over dashd's 3600 s expiry (re-asking at
    // the exact edge is the Misbehaving(20) case).
    using dash::coin::GovSyncStatus;
    GovSyncStatus gov;
    int primed_reports = 0;

    PoolRig rig;
    rig.use_fake_clock();
    rig.client.set_max_peers(3);
    rig.client.set_gov_pull(true);
    EXPECT_EQ(rig.client.govsync_reprime_secs(), 3660);
    rig.client.set_on_govsync_primed([&](const std::string& pk){
        ++primed_reports;
        gov.note_govsync_requested(pk, rig.fake_now);
    });
    rig.client.set_on_govsync_coverage([&](const std::string& pk, bool c) {
        if (c) gov.note_govsync_answered(pk, rig.fake_now);
        else   gov.note_govsync_unanswered(pk);
    });

    rig.handshake(1);
    rig.handshake(2);
    ASSERT_EQ(primed_reports, 2);

    // Same connection, inside the window: never re-primed.
    EXPECT_TRUE(rig.client.send_govsync_prime().empty());
    rig.fake_now += 3600;                       // exactly dashd's expiry: still not
    EXPECT_TRUE(rig.client.send_govsync_prime().empty())
        << "re-primed at the exact 3600 s edge (Misbehaving(20) risk)";
    rig.fake_now += 61;
    EXPECT_EQ(rig.client.send_govsync_prime().size(), 2u) << "margin elapsed";
    primed_reports = 2;                           // walker does not report

    // Peer 2 answers and covers; then it is reaped and RECONNECTS well inside
    // the window — the new connection is re-primed at its verack and can prove
    // coverage again right away (no wait for leg B).
    rig.deliver(2, p2p::message_ssc::make_raw(p2p::DASH_MASTERNODE_SYNC_GOVOBJ, 0));
    ASSERT_TRUE(rig.client.gov_peer_covered(PoolRig::peer_key(2)));
    const auto answer_peer1 = [&](int64_t){
        const PeerSession* s = rig.session(1);
        if (s && s->liveness.ping_outstanding())
            rig.deliver(1, p2p::message_pong::make_raw(s->liveness.ping_nonce()));
    };
    rig.run_seconds(rig.client.peer_timeout_sec(), answer_peer1);
    ASSERT_EQ(rig.session(2), nullptr) << "the witness peer was not reaped";
    EXPECT_FALSE(rig.client.gov_peer_covered(PoolRig::peer_key(2)));
    EXPECT_EQ(gov.answered_peer_count(), 0u) << "a gone peer must uncover";
    rig.handshake(2);
    EXPECT_EQ(primed_reports, 3) << "a reconnect was not re-primed";
    rig.deliver(2, p2p::message_ssc::make_raw(p2p::DASH_MASTERNODE_SYNC_GOVOBJ, 0));
    EXPECT_TRUE(rig.client.gov_peer_covered(PoolRig::peer_key(2)));
}

TEST(DashCoinP2PPool, getaddr_is_broadcast_because_discovery_breadth_refills_the_pool)
{
    // An addr reply carries no per-peer matching state, and address breadth is
    // what refills the pool after a loss — so this one leg IS fanned out.
    PoolRig rig;
    rig.client.set_max_peers(3);
    rig.handshake(1);
    rig.handshake(2);
    rig.handshake(3);

    std::vector<uint64_t> before;
    for (int i = 1; i <= 3; ++i) before.push_back(rig.session(i)->msgs_sent);
    rig.client.send_getaddr();
    for (int i = 1; i <= 3; ++i)
        EXPECT_EQ(rig.session(i)->msgs_sent, before[i - 1] + 1)
            << "peer " << i << " was not asked for addresses";
}

TEST(DashCoinP2PPool, addr_discovery_feed_accepts_records_from_any_pool_peer)
{
    PoolRig rig;
    rig.client.set_max_peers(3);
    std::vector<std::string> discovered;
    rig.client.set_addr_callback([&](const std::vector<NetService>& v){
        for (auto& a : v) discovered.push_back(a.to_string());
    });
    rig.handshake(1);
    rig.handshake(2);

    std::vector<p2p::btc_addr_record_t> recs;
    p2p::btc_addr_record_t rec;
    rec.m_endpoint = NetService{"198.51.100.7", 9999};
    recs.push_back(rec);
    rig.deliver(2, p2p::message_addr::make_raw(recs));
    ASSERT_EQ(discovered.size(), 1u)
        << "a witness peer's addr records were dropped";
    EXPECT_EQ(discovered[0], "198.51.100.7:9999");
}

// ── read-loop preservation, per peer ──────────────────────────────────────

TEST(DashCoinP2PPool, a_throwing_subscriber_costs_one_message_not_the_pool)
{
    // core::Socket re-arms its read only on the line AFTER message_processing(),
    // so an exception escaping handle() leaves that socket open but permanently
    // deaf. With a pool the blast radius question is sharper: it must cost ONE
    // message on ONE peer, never the pool.
    PoolRig rig;
    rig.client.set_max_peers(3);
    rig.handshake(1);
    rig.handshake(2);

    int fired = 0;
    rig.coin_state.new_block.subscribe([&](uint256){
        ++fired;
        throw std::runtime_error("KAT: subscriber blew up");
    });

    EXPECT_NO_THROW(rig.deliver(1, PoolRig::block_inv(hash_n(11))));
    EXPECT_EQ(fired, 1);
    EXPECT_EQ(rig.client.connected_peer_count(), 2u);
    EXPECT_TRUE(rig.client.is_handshake_complete());

    // Both peers are still dispatched afterwards.
    EXPECT_NO_THROW(rig.deliver(2, PoolRig::block_inv(hash_n(12))));
    EXPECT_EQ(fired, 2);
    ASSERT_NE(rig.session(2), nullptr);
    // A ping is answered with a pong: the write is the observable (a second
    // version is ignored, Dash Core net_processing.cpp:3944-3948).
    const uint64_t sent = rig.session(2)->msgs_sent;
    rig.deliver(2, p2p::message_ping::make_raw(0x5151));
    EXPECT_EQ(rig.session(2)->msgs_sent, sent + 1)
        << "inbound dispatch stopped after a handler threw";
}

// ══════════════════════════════════════════════════════════════════════════
// LOST-BODY WATCHDOG (#1089 208 s tail; same defect class as the #1077
// rotated-pending wedge: a request with no timeout). request_block_tracked's
// getdata unanswered for its per-slot stall window is re-issued from a DIFFERENT
// handshaked peer, rotating on successive attempts; a chronic staller is
// disconnected after BODY_REREQUEST_MAX stalls, each named (`cause=body-rerequest`) —
// killing the 208 s / 600 s inv-TTL tail. FAILS-ON-MASTER: request_block has
// no tracking, no timeout, no re-request at all.
// ══════════════════════════════════════════════════════════════════════════

TEST(DashCoinP2PPool, lost_tip_body_is_rerequested_from_a_rotated_peer_at_T)
{
    PoolRig rig;
    rig.use_fake_clock();
    for (int i = 1; i <= 3; ++i) rig.handshake(i);

    const uint256 h = hash_n(0xB0D7);
    const uint64_t p1_before = rig.session(1)->msgs_sent;
    const uint64_t p2_before = rig.session(2)->msgs_sent;
    const uint64_t p3_before = rig.session(3)->msgs_sent;

    rig.client.request_block_tracked(h);
    EXPECT_EQ(rig.client.pending_body_count(), 1u);
    // The initial getdata goes to the primary (peer 1), like request_block.
    EXPECT_EQ(rig.session(1)->msgs_sent, p1_before + 1);

    // One second of silence (< the 2 s initial stall window): no re-request.
    rig.run_seconds(1);
    EXPECT_EQ(rig.client.body_rerequests_total(), 0u)
        << "re-requested before the initial stall window elapsed";

    // Crossing the window: exactly one re-request, and NOT to the failing peer.
    rig.run_seconds(1);
    EXPECT_EQ(rig.client.body_rerequests_total(), 1u)
        << "an unanswered tracked body request must be re-requested at the"
           " dashd stall window (2 s, doubling)";
    EXPECT_EQ(rig.session(1)->msgs_sent, p1_before + 1)
        << "the re-request must rotate OFF the peer that did not answer";
    EXPECT_EQ((rig.session(2)->msgs_sent - p2_before)
                  + (rig.session(3)->msgs_sent - p3_before),
              1u)
        << "exactly one re-request, to one other peer";
    EXPECT_EQ(rig.client.pending_body_count(), 1u) << "still unanswered";
}

// A caller that re-drives a missing body on its OWN clock (PayeeFoldFeeder:
// first ask, then every ~12 s) must not mute the watchdog. Every
// request_block_tracked() re-ask refreshes the slot's last_req. With one peer
// the watchdog re-asks that same peer on a DOUBLING window (2,4,8,16,32,64 s),
// so once the window passes 12 s a 12 s caller re-ask keeps it from ever
// expiring: the stall schedule (and with it the strike that churns a staller
// out) stops. request_block_if_untracked leaves a tracked slot alone, so the
// watchdog keeps stalling and re-requesting on its own schedule. (In a
// rotating multi-peer pool the window resets to 2 s per rotation and a 12 s
// re-ask only costs a duplicate getdata.)
TEST(DashCoinP2PPool, reask_on_a_caller_clock_does_not_mute_the_stall_schedule)
{
    PoolRig rig;
    rig.use_fake_clock();
    rig.handshake(1);
    const uint256 h = hash_n(0xFEED);

    EXPECT_FALSE(rig.client.body_tracked(h));
    rig.client.request_block_if_untracked(h);
    EXPECT_TRUE(rig.client.body_tracked(h));
    EXPECT_EQ(rig.client.pending_body_count(), 1u);

    // The feeder's cadence: one re-ask every 12 s, for 300 s, nobody answers.
    rig.run_seconds(300, [&](int64_t t) {
        if (t % 12 == 0) rig.client.request_block_if_untracked(h);
    });
    EXPECT_EQ(rig.client.pending_body_count(), 1u) << "one slot, never duplicated";
    // Unmuted: stalls at ~2, 6, 14, 30, 62, 126, 190, 254 s.
    EXPECT_GE(rig.client.body_rerequests_total(), 6u)
        << "the watchdog's doubling stall schedule must keep running under a"
           " caller re-ask (a last_req refresh every 12 s freezes it at ~3)";
}

// ANTI-WEDGE (dashd mapBlocksInFlight + disconnect-on-stall). The height-967736
// wedge: connected=8/8 but none serves THAT body; master ERASED the slot after
// BODY_REREQUEST_MAX tries and the lane froze forever. dashd never abandons a
// needed block — the slot stays in flight, the per-slot stall window doubles,
// and a chronic staller is DISCONNECTED so the pool churns to a peer that has
// it. FAILS-ON-MASTER: the exhaust branch erased the slot and stopped retrying.
TEST(DashCoinP2PPool, stalled_body_is_never_abandoned_and_evicts_the_staller)
{
    PoolRig rig;
    rig.use_fake_clock();
    for (int i = 1; i <= 2; ++i) rig.handshake(i);

    rig.client.request_block_tracked(hash_n(0xDEAD));

    // Nothing ever answers, for a long time.
    rig.run_seconds(300);

    EXPECT_EQ(rig.client.pending_body_count(), 1u)
        << "ANTI-WEDGE: a stalled slot must NEVER be erased (master released it "
           "after 4 tries and the lane wedged forever)";
    EXPECT_GT(rig.client.body_rerequests_total(), 4u)
        << "re-requests must continue past the old BODY_REREQUEST_MAX cap";
    EXPECT_GE(rig.client.body_stall_evictions(), 1u)
        << "a chronic staller must be disconnected (dashd disconnect-on-stall)";
    EXPECT_EQ(rig.client.connected_peer_count(), 1u)
        << "the staller was churned out; the survivor keeps the slot live — the "
           "pool is not drained to zero over one missing block";
}

// THE REQUIRED RECOVERY KAT. A block whose FIRST-tried peer never serves the
// body is recovered from a SECOND peer, and the tracked cursor advances (the
// slot disarms) — no permanent wedge. Recovery is by ROTATION, before any
// staller eviction, so it is deterministic. FAILS-ON-MASTER: after the cap the
// slot was erased, so a later delivery had nothing to disarm and the reseed
// cursor never advanced.
TEST(DashCoinP2PPool, lost_body_first_peer_stalls_recovers_from_the_second_peer)
{
    PoolRig rig;
    rig.use_fake_clock();
    for (int i = 1; i <= 2; ++i) rig.handshake(i);   // peer 1 is primary

    dash::coin::BlockType blk;
    blk.m_version = 0x20000000;
    blk.m_timestamp = 1'700'000'000u;
    // #968a: a body must bind to its header (merkle root over its txs) to be
    // accepted at all, so the block carries one tx and commits to it.
    {
        dash::coin::MutableTransaction cb;
        cb.locktime = 1;
        bitcoin_family::coin::TxOut out;
        out.value = 1;
        cb.vout.push_back(out);
        blk.m_txs.push_back(cb);
        blk.m_merkle_root = dash::coin::compute_merkle_root({dash::coin::dash_txid(cb)});
    }
    auto packed_hdr =
        pack(static_cast<const dash::coin::BlockHeaderType&>(blk));
    const uint256 bh = dash::crypto::hash_x11(packed_hdr.get_span());

    const uint64_t p1_before = rig.session(1)->msgs_sent;
    const uint64_t p2_before = rig.session(2)->msgs_sent;

    // Initial getdata -> primary (peer 1) = the "first-tried peer".
    rig.client.request_block_tracked(bh);
    ASSERT_EQ(rig.client.pending_body_count(), 1u);
    EXPECT_EQ(rig.session(1)->msgs_sent, p1_before + 1)
        << "the initial body getdata goes to the primary (peer 1)";

    // Peer 1 never serves it. When its stall window (2 s) elapses the watchdog
    // rotates OFF the staller and re-requests from the SECOND peer.
    rig.run_seconds(2);
    EXPECT_GE(rig.client.body_rerequests_total(), 1u);
    EXPECT_EQ(rig.session(2)->msgs_sent, p2_before + 1)
        << "the re-request must rotate to the second peer (peer 1 stalled)";
    EXPECT_EQ(rig.client.pending_body_count(), 1u)
        << "still outstanding — and NOT abandoned";
    ASSERT_EQ(rig.client.connected_peer_count(), 2u)
        << "recovery is by rotation; no eviction after a single stall";

    // Peer 2 serves the body: RECOVERY. The tracked slot disarms — in
    // production the reseed-tail cursor advances here — and no wedge remains.
    rig.deliver(2, p2p::message_block::make_raw(blk));
    EXPECT_EQ(rig.client.pending_body_count(), 0u)
        << "delivery from the rotated-to peer recovers the block; the cursor "
           "advances instead of wedging";

    // And nothing re-requests afterwards.
    const uint64_t total_after = rig.client.body_rerequests_total();
    rig.run_seconds(60);
    EXPECT_EQ(rig.client.body_rerequests_total(), total_after)
        << "a delivered body stops the watchdog";
}

TEST(DashCoinP2PPool, body_arrival_disarms_the_watchdog)
{
    PoolRig rig;
    rig.use_fake_clock();
    for (int i = 1; i <= 2; ++i) rig.handshake(i);

    // A real (if empty-bodied) block whose X11 header hash the handler will
    // compute — track exactly that hash.
    dash::coin::BlockType blk;
    blk.m_version = 0x20000000;
    blk.m_timestamp = 1'700'000'000u;
    // #968a: a body must bind to its header (merkle root over its txs) to be
    // accepted at all, so the block carries one tx and commits to it.
    {
        dash::coin::MutableTransaction cb;
        cb.locktime = 1;
        bitcoin_family::coin::TxOut out;
        out.value = 1;
        cb.vout.push_back(out);
        blk.m_txs.push_back(cb);
        blk.m_merkle_root = dash::coin::compute_merkle_root({dash::coin::dash_txid(cb)});
    }
    auto packed_hdr =
        pack(static_cast<const dash::coin::BlockHeaderType&>(blk));
    const uint256 bh = dash::crypto::hash_x11(packed_hdr.get_span());

    rig.client.request_block_tracked(bh);
    EXPECT_EQ(rig.client.pending_body_count(), 1u);

    // The body arrives — from the OTHER peer, which must disarm it too.
    rig.deliver(2, p2p::message_block::make_raw(blk));
    EXPECT_EQ(rig.client.pending_body_count(), 0u)
        << "receipt from any peer must disarm the watchdog";

    // And no re-request ever fires afterwards.
    rig.run_seconds(60);
    EXPECT_EQ(rig.client.body_rerequests_total(), 0u);
}

// ══════════════════════════════════════════════════════════════════════════
// (H) TIP-BODY ROUTING — the body-fetch getdata goes to the peer that
// ANNOUNCED the block, which holds it by definition, NOT to an arbitrary
// primary. On a WARM node (pool of 8, announcer usually != primary) the block
// body announced by peer B was fetched from primary A; when A was behind or
// wedged it silently never delivered (no notfound), the watchdog rotated
// through a fixed subset that also lacked the block, and body-first serve-tip
// stayed at have_tip=0 forever — the embedded arm never served. The fresh
// soak's sequential catch-up (getheaders->getdata to the primary it was
// syncing from) never exercised the inv-driven announcer!=primary path, which
// is why only the warm production node surfaced it.
//
// FAILS-ON-MASTER: request_block writes unconditionally to m_primary, so the
// getdata lands on peer 1 (primary), never on the announcing peer 3.
// ══════════════════════════════════════════════════════════════════════════

TEST(DashCoinP2PPool, tip_body_getdata_targets_the_announcing_peer_not_the_primary)
{
    PoolRig rig;
    for (int i = 1; i <= 3; ++i) rig.handshake(i);   // peer 1 handshakes first
    ASSERT_TRUE(rig.session(1) && rig.session(1)->primary)
        << "peer 1 must be the primary for this test to isolate the routing";

    const uint256 h = hash_n(0xB0D9);

    // Peer 3 — NOT the primary — announces the new block via inv.
    rig.deliver(3, PoolRig::block_inv(h));

    const uint64_t p1_before = rig.session(1)->msgs_sent;
    const uint64_t p3_before = rig.session(3)->msgs_sent;

    // The tip-follow body pull for that block (what the new_block subscriber
    // fires in production).
    rig.client.request_block_tracked(h);

    EXPECT_EQ(rig.session(3)->msgs_sent, p3_before + 1)
        << "the body getdata must go to the peer that ANNOUNCED the block "
           "(it holds it by definition)";
    EXPECT_EQ(rig.session(1)->msgs_sent, p1_before)
        << "the body getdata must NOT be routed to an arbitrary primary that, "
           "on a warm node, may be behind/wedged and never deliver";
}

// ══════════════════════════════════════════════════════════════════════════
// TASK #138 — a TRACKED request that DIED LOCALLY must (a) say so, and
// (b) still arm the watchdog, which puts the getdata on the wire the moment
// a route exists.
//
// This is the p2p half of the reseed-tail contract. The mn-ckpt lane's
// request ledger only advances on TRUE (ledger honesty, its own tests in
// test_dash_mn_checkpoint.cpp), and the tail of the reseed window is
// requested TRACKED so the wedge shape — no announcer for a historical tip
// body, primary churned out — is owned by service_pending_bodies() instead
// of dying silently. FAILS-ON-MASTER twice over: request_block_tracked
// returned void, and a dead initial send parked the slot for a full
// a full per-slot stall window before the first retry.
// ══════════════════════════════════════════════════════════════════════════

TEST(DashCoinP2PPool, tracked_request_that_died_locally_reports_it_and_recovers_via_watchdog)
{
    PoolRig rig;
    rig.use_fake_clock();

    // No handshaked peer at all: block_source() has neither announcer nor
    // primary — the initial getdata cannot reach anyone.
    const uint256 h = hash_n(0x138);
    EXPECT_FALSE(rig.client.request_block_tracked(h))
        << "#138: a tracked request with no route must SAY so — the caller's"
           " request ledger must not count a getdata no peer heard";
    EXPECT_EQ(rig.client.pending_body_count(), 1u)
        << "the watchdog slot must be armed anyway: the locally-dead request"
           " is exactly the one that needs the retry";
    EXPECT_EQ(rig.client.body_rerequests_total(), 0u);

    // The pool heals. The WATCHDOG — not the caller — must put the getdata on
    // the wire, and immediately: a send that never happened must not have
    // started the 10 s unanswered-clock.
    rig.handshake(1);
    const uint64_t before = rig.session(1)->msgs_sent;
    rig.run_seconds(1);
    EXPECT_EQ(rig.client.body_rerequests_total(), 1u)
        << "the armed slot must be serviced on the first tick after a"
           " handshaked peer exists — not a full stall window later";
    EXPECT_EQ(rig.session(1)->msgs_sent, before + 1)
        << "exactly one getdata, to the peer that now exists";

    // A dead RE-ask (the lane's pump re-driving the same height while the
    // route is down again) must not push the watchdog's own timer out — the
    // slot keeps its cadence. Modelled by asking again for the same hash:
    // peer 1 answers routing now, so this send SUCCEEDS and refreshes.
    EXPECT_TRUE(rig.client.request_block_tracked(h))
        << "with a primary up the tracked re-ask reaches the wire";
    EXPECT_EQ(rig.client.pending_body_count(), 1u)
        << "re-asking an already-tracked hash must not grow the slots";
}

// ââââââââââââââââââââââââââââââââââââââââââââââââââââââââââââââââââââââââââââ
// DASHD-CUT — the anchor->tip mn-checkpoint BULK fold must fan its block-body
// getdata across the WHOLE handshaked pool and disconnect a stalling peer, the
// way dashd's FindNextBlocksToDownload / mapBlocksInFlight downloads a deep IBD
// window in parallel across peers and drops a staller (BLOCK_STALLING_TIMEOUT).
//
// The wedge these cover (measured on vm905, wf wt1q31gh2, belt+control both
// FROZE at cursor=2513065 applied=64): #1250 seeds the mn-ckpt anchor ~9.5k
// blocks BELOW the header tip, so the ENTIRE fold is the deep-historical
// (no-announcer) regime. On master every such body was routed to a single
// m_primary (block_source fallback) and the fixed PENDING_BODY_CAP=8 evicted
// all but the newest 8 tracked slots — so a slow / churning primary froze the
// fold at the first 64-block window and only that one peer was ever re-asked.
//
// FAILS-ON-MASTER: (1) all getdata funnel at the primary (peers_asked==1),
// (2) the window is evicted to 8 tracked slots (pending_body_count==8 not 64).
// ââââââââââââââââââââââââââââââââââââââââââââââââââââââââââââââââââââââââââââ

TEST(DashCoinP2PPool, bulk_fold_getdata_fans_out_across_the_whole_pool)
{
    PoolRig rig;
    rig.client.set_max_peers(8);
    for (int i = 1; i <= 8; ++i) rig.handshake(i, /*height=*/2513000u + i);
    ASSERT_EQ(rig.client.handshaked_peer_count(), 8u);

    // Per-peer outbound baseline (the handshake itself sent our version).
    std::vector<uint64_t> base(9, 0);
    for (int i = 1; i <= 8; ++i) base[i] = rig.session(i)->msgs_sent;

    // A full fold window of BURIED blocks — none announced (no inv delivered),
    // exactly the deep anchor->tip regime.
    const uint32_t W = 64;
    for (uint32_t k = 0; k < W; ++k)
        ASSERT_TRUE(rig.client.request_block_tracked(hash_n(500000u + k)))
            << "with 8 handshaked peers every bulk body must reach the wire";

    int peers_asked = 0;
    uint64_t max_on_one = 0, total = 0;
    for (int i = 1; i <= 8; ++i) {
        const uint64_t got = rig.session(i)->msgs_sent - base[i];
        if (got > 0) ++peers_asked;
        if (got > max_on_one) max_on_one = got;
        total += got;
    }
    EXPECT_EQ(total, static_cast<uint64_t>(W))
        << "every window body must reach exactly one peer";
    EXPECT_EQ(peers_asked, 8)
        << "the fold window must fan out across the WHOLE handshaked pool "
           "(dashd FindNextBlocksToDownload), not funnel at m_primary";
    EXPECT_LE(max_on_one, static_cast<uint64_t>(W / 8 + 1))
        << "no peer may carry more than its round-robin share of the window";

    // ...and the full window stays TRACKED by the lost-body watchdog: the
    // in-flight bound is dashd's MAX_BLOCKS_IN_TRANSIT_PER_PEER(16) x 8 peers
    // = 128 >= 64, not the fixed cap of 8 that used to strand the bulk fold.
    EXPECT_EQ(rig.client.pending_body_count(), static_cast<std::size_t>(W))
        << "the whole fold window must stay in service_pending_bodies so a "
           "stalled body is re-requested from another peer, not lost";
}

TEST(DashCoinP2PPool, a_stalling_bulk_peer_is_disconnected_so_the_fold_advances)
{
    PoolRig rig;
    rig.use_fake_clock();
    rig.client.set_max_peers(8);
    for (int i = 1; i <= 8; ++i) rig.handshake(i, /*height=*/2513000u + i);
    ASSERT_EQ(rig.client.handshaked_peer_count(), 8u);

    // A fold window that NOBODY ever delivers — every assigned peer stalls the
    // body it was handed. The watchdog must re-request each stalled body from a
    // DIFFERENT peer and, once a peer has chronically stalled, DISCONNECT it
    // (dashd disconnect-on-stall + reassign), so the fold keeps advancing
    // instead of freezing behind one silent peer at the first window.
    const uint32_t W = 64;
    for (uint32_t k = 0; k < W; ++k)
        ASSERT_TRUE(rig.client.request_block_tracked(hash_n(600000u + k)));
    ASSERT_EQ(rig.client.pending_body_count(), static_cast<std::size_t>(W))
        << "the full bulk window is tracked (this assert also fails on master, "
           "where the window is evicted to the fixed cap of 8)";

    const uint64_t rr0 = rig.client.body_rerequests_total();
    rig.run_seconds(600);   // ten minutes of stall service; no peer answers

    EXPECT_GT(rig.client.body_rerequests_total(), rr0)
        << "a stalled bulk window must be re-requested by the watchdog, not "
           "left on one peer forever";
    EXPECT_GE(rig.client.body_stall_evictions(), 1u)
        << "a chronically stalling peer must be disconnected so the pool churns "
           "to a peer that serves the body (dashd disconnect-on-stall)";
    EXPECT_GT(rig.client.handshaked_peer_count(), 0u)
        << "graceful degradation: a stall must never drain the pool to zero";
}

} // namespace

// ══════════════════════════════════════════════════════════════════════════
// (H) CanServeBlocks CONVERGENCE — dashd net_processing service-flag gate +
//     per-peer download-failure demotion, ported onto the #1253 bulk-fold
//     round-robin. The mn-checkpoint anchor->tip fold must target ONLY peers
//     that advertise they can serve the block (NODE_NETWORK, not pruned-only)
//     and must CONVERGE away from peers that fail to serve (NOTFOUND / stall
//     eviction) so a deep IBD window re-homes onto archival deliverers.
//
//     RED on #1253 (blind round-robin, service-flag-/demotion-blind): a
//     limited-only peer is selected for a deep body it cannot serve, and a
//     peer that keeps answering NOTFOUND keeps being re-asked.
//     GREEN with the port: the pruned peer is never selected, the failing peer
//     is demoted out, and selection converges onto the full-block peers.
// ══════════════════════════════════════════════════════════════════════════

// NODE_NETWORK=0x1, NODE_NETWORK_LIMITED=0x400 (dashd protocol.h).
static constexpr uint64_t SVC_NETWORK        = 0x1;
static constexpr uint64_t SVC_LIMITED        = 0x400;
static constexpr uint64_t SVC_FULL           = 0x1 | 0x400;   // archival: both
static constexpr uint64_t SVC_LIMITED_ONLY   = 0x400;         // pruned

TEST(DashBulkCanServe, limited_only_peer_is_never_selected_for_a_deep_bulk_body)
{
    PoolRig rig;
    // Two archival (full-block) peers and one pruned (limited-only) peer.
    rig.handshake_services(1, SVC_FULL);
    rig.handshake_services(2, SVC_FULL);
    rig.handshake_services(3, SVC_LIMITED_ONLY);
    ASSERT_EQ(rig.client.handshaked_peer_count(), 3u);

    // Announcer-less (deep-historical) body selection, many rounds so a blind
    // round-robin would land on peer 3 repeatedly.
    std::map<std::string, int> hits;
    for (uint32_t k = 0; k < 60; ++k)
        hits[rig.client.select_bulk_peer_key_for_test(hash_n(1000 + k))]++;

    // GREEN: the pruned peer is EXCLUDED entirely; both archival peers serve.
    EXPECT_EQ(hits[PoolRig::peer_key(3)], 0)
        << "a limited-only (pruned) peer must never be asked for ~9.5k-deep "
           "history — dashd IsLimitedPeer gate";
    EXPECT_GT(hits[PoolRig::peer_key(1)], 0);
    EXPECT_GT(hits[PoolRig::peer_key(2)], 0);
    EXPECT_EQ(hits[PoolRig::peer_key(1)] + hits[PoolRig::peer_key(2)], 60);
}

TEST(DashBulkCanServe, notfound_demotes_a_nonserver_and_selection_converges)
{
    PoolRig rig;
    rig.handshake_services(1, SVC_FULL);
    rig.handshake_services(2, SVC_FULL);
    rig.handshake_services(3, SVC_FULL);
    ASSERT_EQ(rig.client.handshaked_peer_count(), 3u);

    // Peer 2 keeps answering NOTFOUND for deep bodies (advertises NODE_NETWORK
    // but does not actually serve buried history — the live-network symptom).
    for (int i = 0; i < 2; ++i)   // BULK_NONSERVER_STRIKE_MAX
        rig.deliver(2, PoolRig::block_notfound(hash_n(7000 + i)));

    EXPECT_TRUE(rig.client.bulk_demoted_for_test(PoolRig::peer_key(2)))
        << "a peer that repeatedly answers NOTFOUND must be demoted "
           "(dashd per-peer download-failure demotion)";

    // GREEN: selection now CONVERGES onto the two delivering peers; the demoted
    // non-server is never chosen again.
    std::map<std::string, int> hits;
    for (uint32_t k = 0; k < 60; ++k)
        hits[rig.client.select_bulk_peer_key_for_test(hash_n(8000 + k))]++;
    EXPECT_EQ(hits[PoolRig::peer_key(2)], 0);
    EXPECT_GT(hits[PoolRig::peer_key(1)], 0);
    EXPECT_GT(hits[PoolRig::peer_key(3)], 0);
}

TEST(DashBulkCanServe, delivering_a_body_forgives_a_demoted_peer)
{
    PoolRig rig;
    rig.handshake_services(1, SVC_FULL);
    rig.handshake_services(2, SVC_FULL);
    for (int i = 0; i < 2; ++i)
        rig.deliver(2, PoolRig::block_notfound(hash_n(100 + i)));
    ASSERT_TRUE(rig.client.bulk_demoted_for_test(PoolRig::peer_key(2)));

    // A single clean body delivery from peer 2 clears the strike — it
    // demonstrably serves blocks now (dashd forgives on a satisfied download).
    rig.client.forgive_bulk_nonserver_for_test(PoolRig::peer_key(2));
    EXPECT_FALSE(rig.client.bulk_demoted_for_test(PoolRig::peer_key(2)));
    EXPECT_EQ(rig.client.bulk_nonserver_strikes_for_test(PoolRig::peer_key(2)), 0);
}

TEST(DashBulkCanServe, no_eligible_peer_falls_back_never_wedges_the_selection)
{
    PoolRig rig;
    // Pathological scarcity: EVERY reachable peer is pruned (limited-only).
    // The port must NOT wedge on an empty selection — it falls back to the
    // handshaked pool exactly as #1253 did (non-regression: never worse than
    // the blind rotation on a peer set with no archival deliverer).
    rig.handshake_services(1, SVC_LIMITED_ONLY);
    rig.handshake_services(2, SVC_LIMITED_ONLY);
    ASSERT_EQ(rig.client.handshaked_peer_count(), 2u);

    std::set<std::string> chosen;
    for (uint32_t k = 0; k < 20; ++k)
    {
        std::string key = rig.client.select_bulk_peer_key_for_test(hash_n(200 + k));
        EXPECT_FALSE(key.empty()) << "selection must never return no peer";
        chosen.insert(key);
    }
    // Both limited peers still get used (fallback pass spreads across the pool).
    EXPECT_EQ(chosen.size(), 2u);
}


// ══════════════════════════════════════════════════════════════════════════
// (I) STATEFUL FOLD LEG — getmnlistd rotate-on-stall (dashd sync-peer parity)
//
//     The mn-checkpoint anchor->tip fold requests its per-height masternode
//     snapshot with getmnlistd(ZERO, hash_at(H)). On master (#1253/#1254) that
//     request is pinned to m_primary and, on no reply, tick_pending_fold()
//     RE-ASKS THE SAME PRIMARY. A live cold soak froze 26 min behind ONE slow
//     primary waiting for the deep base->anchor snapshot while 7 other archival
//     peers sat idle (LANE-WATCHDOG waiting_for=fold-mnlist-reply, warn 1..9).
//
//     dashd picks a sync peer for a mnlistdiff and ROTATES to another on stall.
//     send_getmnlistd_rotating() ports that: the fold's snapshot request (and
//     every re-ask) fans out across the eligible CanServeBlocks pool, preferring
//     a carrier OTHER than the last one, so a slow-but-alive primary can no
//     longer wedge the fold. Reply is matched by block hash and only one
//     getmnlistd is ever outstanding, so any carrier's reply satisfies the await.
//
//     RED (pinned path, still used by the LIVE tip follower): send_getmnlistd
//     lands every ask on the primary — asserted below as the contrast.
//     GREEN (fold path): send_getmnlistd_rotating spreads consecutive asks
//     across the archival peers and skips the pruned one.
// ══════════════════════════════════════════════════════════════════════════

TEST(DashStatefulFold, fold_getmnlistd_rotates_across_archival_peers_and_skips_pruned)
{
    PoolRig rig;
    rig.handshake_services(1, SVC_FULL);          // primary (first handshaked)
    rig.handshake_services(2, SVC_FULL);
    rig.handshake_services(3, SVC_FULL);
    rig.handshake_services(4, SVC_LIMITED_ONLY);  // pruned — cannot serve deep
    ASSERT_EQ(rig.client.handshaked_peer_count(), 4u);

    // CONTRAST (the RED behaviour the fix replaces): the PINNED leg — the one
    // the live tip follower still uses — puts every ask on the primary.
    const uint64_t p1_before_pinned = rig.session(1)->msgs_sent;
    for (int i = 0; i < 3; ++i)
        rig.client.send_getmnlistd(uint256::ZERO, hash_n(500 + i), dash::coin::AskPurpose::Tip);
    EXPECT_EQ(rig.session(1)->msgs_sent, p1_before_pinned + 3u)
        << "the pinned getmnlistd leg must still land on the primary";

    // GREEN: the ROTATING fold leg fans out. Three consecutive asks over three
    // eligible archival peers hit three DISTINCT carriers (preferring a peer
    // other than the last), and the pruned peer is never asked.
    std::vector<uint64_t> before;
    for (int i = 1; i <= 4; ++i) before.push_back(rig.session(i)->msgs_sent);
    for (int i = 0; i < 3; ++i)
        rig.client.send_getmnlistd_rotating(uint256::ZERO, hash_n(9000 + i), dash::coin::AskPurpose::Historical);

    const uint64_t d1 = rig.session(1)->msgs_sent - before[0];
    const uint64_t d2 = rig.session(2)->msgs_sent - before[1];
    const uint64_t d3 = rig.session(3)->msgs_sent - before[2];
    const uint64_t d4 = rig.session(4)->msgs_sent - before[3];

    EXPECT_EQ(d1 + d2 + d3, 3u) << "all three asks must reach an archival peer";
    EXPECT_EQ(d4, 0u)
        << "a pruned (limited-only) peer must never carry the deep fold "
           "snapshot — it cannot serve ~9.5k-deep history";
    // True fan-out: no single archival peer absorbed all three (the 26-min
    // single-primary freeze the fix exists to prevent). With three eligible
    // peers and last-carrier avoidance, each gets exactly one.
    EXPECT_EQ(d1, 1u);
    EXPECT_EQ(d2, 1u);
    EXPECT_EQ(d3, 1u);
}

TEST(DashStatefulFold, fold_getmnlistd_reask_leaves_the_slow_primary_for_a_neighbour)
{
    PoolRig rig;
    rig.handshake_services(1, SVC_FULL);   // primary
    rig.handshake_services(2, SVC_FULL);
    ASSERT_EQ(rig.client.handshaked_peer_count(), 2u);

    // First ask (fold snapshot) — allowed to pick the primary.
    const std::string first = rig.client.select_stateful_peer_key_for_test();
    EXPECT_FALSE(first.empty());
    // The RE-ask (tick_pending_fold on no reply) must move OFF that carrier so
    // a slow-but-alive primary cannot wedge the fold. On master the re-ask hit
    // the same primary every time; here it rotates to the neighbour.
    const std::string second = rig.client.select_stateful_peer_key_for_test();
    EXPECT_FALSE(second.empty());
    EXPECT_NE(second, first)
        << "the fold re-ask must rotate to a DIFFERENT eligible peer, not "
           "re-hammer the slow primary (dashd rotate-on-stall)";
}

TEST(DashStatefulFold, fold_getmnlistd_never_wedges_when_only_pruned_peers_exist)
{
    PoolRig rig;
    // Pathological: every reachable peer is pruned. The rotating leg must still
    // send (fallback pass), never drop the fold silently — non-regression vs
    // the pinned path, which would also have used the (pruned) primary.
    rig.handshake_services(1, SVC_LIMITED_ONLY);
    rig.handshake_services(2, SVC_LIMITED_ONLY);
    ASSERT_EQ(rig.client.handshaked_peer_count(), 2u);

    std::vector<uint64_t> before{rig.session(1)->msgs_sent,
                                 rig.session(2)->msgs_sent};
    for (int i = 0; i < 4; ++i)
        rig.client.send_getmnlistd_rotating(uint256::ZERO, hash_n(300 + i), dash::coin::AskPurpose::Historical);
    const uint64_t sent = (rig.session(1)->msgs_sent - before[0])
                        + (rig.session(2)->msgs_sent - before[1]);
    EXPECT_EQ(sent, 4u) << "the fold request must never be dropped even when no "
                           "archival peer exists (fallback to the handshaked pool)";
}

// (STATEFUL-STALL B) THE DIRECT EXPANSION SIGNAL (2026-08-19 ondemand freeze).
// (STATEFUL-STALL A) below demotes the carrier via TWO re-asks landing on the
// SAME peer — which reaches BULK_NONSERVER_STRIKE_MAX only when the pool has a
// SINGLE eligible carrier. On the live ondemand-mnlist freeze the re-asks
// ROTATE across many peers, so no single carrier ever accumulates two strikes
// and the block-body demotion tally stays EMPTY even after 22 minutes frozen.
// The mn-ckpt lane's wall-clock watchdog therefore signals the stall DIRECTLY
// (dashd TipMayBeStale -> SetTryNewOutboundPeer): note_stateful_stall(true)
// raises outbound_behind() with ZERO demoted peers, so the pool dials past its
// base target and rotates onto a peer that will answer. It self-clears the
// moment the leg is served. RED contrast: pre-port, outbound_behind() read
// ONLY the demotion tally, so a rotation-spread getmnlistd stall was invisible
// and the pool stayed frozen at 8.
TEST(DashStatefulFold, a_frozen_bridging_getmnlistd_expands_outbound_directly)
{
    PoolRig rig;
    rig.use_fake_clock();
    rig.client.set_max_peers(8);

    std::vector<NetService> plan;
    for (int i = 1; i <= 8; ++i) plan.push_back(PoolRig::peer_addr(i));
    rig.client.connect(plan);
    for (int i = 1; i <= 8; ++i) rig.handshake_services(i, SVC_FULL);
    ASSERT_EQ(rig.client.connected_peer_count(), 8u);

    // Fresh archival candidates the frozen set never reached.
    rig.client.update_dial_targets({PoolRig::peer_addr(9), PoolRig::peer_addr(10)});

    // Healthy AND with NO demoted peer: (STATEFUL-STALL A)'s demotion path
    // cannot be what expands here — the tally is empty.
    EXPECT_FALSE(rig.client.outbound_behind_for_test());
    EXPECT_EQ(rig.client.effective_max_peers_for_test(), 8u);

    // The lane's wall-clock watchdog found a bridging getmnlistd frozen and
    // raised the direct stall signal. Expansion engages with ZERO strikes.
    rig.client.note_stateful_stall(true);
    EXPECT_TRUE(rig.client.outbound_behind_for_test())
        << "a frozen ondemand-mnlist must expand the pool WITHOUT waiting for a "
           "carrier to accumulate block-body strikes";
    EXPECT_EQ(rig.client.effective_max_peers_for_test(), 10u)
        << "a frozen stateful leg must raise the dial target directly";

    // A pool tick dials the extra fresh archival outbound (dashd extra outbound).
    rig.run_seconds(1);
    EXPECT_GE(rig.client.dialing_count(), 1u)
        << "behind on a frozen stateful leg, the pool must acquire a fresh peer";

    // The (rotated) peer answers => the lane clears the signal => the pool
    // contracts back to its base target (dashd stops opening extras on recovery).
    rig.client.note_stateful_stall(false);
    EXPECT_FALSE(rig.client.outbound_behind_for_test());
    EXPECT_EQ(rig.client.effective_max_peers_for_test(), 8u)
        << "once the leg is served the expansion signal must drop, not latch";
}

// (STATEFUL-STALL A) THE EXPANSION HALF, DRIVEN BY A STATEFUL STALL.
// The live A/B (wf w8cr3yepg) proved the acquisition ROTATION fired but the
// effective_max_peers EXPANSION never engaged: the near-tip window was
// dominated by the STATEFUL getmnlistd leg, and "behind" was fed ONLY by the
// block-body demotion tally — blind to a getmnlistd stall. send_getmnlistd_
// reask() closes it: a timeout re-ask strikes the stalled carrier through the
// SAME tally, so outbound_behind() sees the demoted slot-holder, the dial
// target rises (GetExtraFullOutboundCount) and refill dials fresh archival
// peers. RED contrast: the pre-port rotating send never strikes, so the
// identical stall stays invisible and the pool stays frozen at its base size.
TEST(DashStatefulFold, stateful_getmnlistd_stall_expands_outbound_like_a_body_stall)
{
    PoolRig rig;
    rig.use_fake_clock();
    rig.client.set_max_peers(8);

    // Come up full: 8 handshaked peers, exactly ONE archival (peer 1); the
    // rest pruned, so the stateful leg can only ride peer 1 — the single-
    // carrier topology the live 26-min freeze happened on.
    std::vector<NetService> plan;
    for (int i = 1; i <= 8; ++i) plan.push_back(PoolRig::peer_addr(i));
    rig.client.connect(plan);
    rig.handshake_services(1, SVC_FULL);
    for (int i = 2; i <= 8; ++i) rig.handshake_services(i, SVC_LIMITED_ONLY);
    ASSERT_EQ(rig.client.connected_peer_count(), 8u);

    // Fresh archival candidates the frozen set never reached.
    rig.client.update_dial_targets({PoolRig::peer_addr(9), PoolRig::peer_addr(10),
                                    PoolRig::peer_addr(11), PoolRig::peer_addr(12)});

    // Healthy to begin with: not behind, base target.
    EXPECT_FALSE(rig.client.outbound_behind_for_test());
    EXPECT_EQ(rig.client.effective_max_peers_for_test(), 8u);

    // The fold asks peer 1 (records it as the stateful carrier), then two
    // timeout re-asks go unanswered — each strikes the carrier. Two strikes =
    // BULK_NONSERVER_STRIKE_MAX => demoted.
    rig.client.send_getmnlistd_rotating(uint256::ZERO, hash_n(700), dash::coin::AskPurpose::Historical);   // first ask
    ASSERT_EQ(rig.client.bulk_nonserver_strikes_for_test(PoolRig::peer_key(1)), 0);
    rig.client.send_getmnlistd_reask(uint256::ZERO, hash_n(700), dash::coin::AskPurpose::Historical);      // re-ask #1
    rig.client.send_getmnlistd_reask(uint256::ZERO, hash_n(700), dash::coin::AskPurpose::Historical);      // re-ask #2
    EXPECT_GE(rig.client.bulk_nonserver_strikes_for_test(PoolRig::peer_key(1)), 2);
    ASSERT_TRUE(rig.client.bulk_demoted_for_test(PoolRig::peer_key(1)))
        << "a chronically-unanswered stateful carrier must demote, exactly like "
           "a chronically-unanswered block-body peer";

    // EXPANSION now engages — the half that never fired in the live run.
    EXPECT_TRUE(rig.client.outbound_behind_for_test());
    EXPECT_EQ(rig.client.effective_max_peers_for_test(), 10u)
        << "a stateful-leg stall must raise the dial target, not only a body stall";

    // One pool tick dials the extra fresh archival outbound.
    rig.run_seconds(1);
    EXPECT_EQ(rig.client.dialing_count(), 2u)
        << "behind on the stateful leg, the pool must acquire MORE archival peers";
    for (const auto& k : rig.client.dialing_keys())
    {
        bool fresh = k == PoolRig::peer_key(9)  || k == PoolRig::peer_key(10) ||
                     k == PoolRig::peer_key(11) || k == PoolRig::peer_key(12);
        EXPECT_TRUE(fresh) << "extra outbound dialed a non-fresh target: " << k;
    }

    // RED CONTRAST: the pre-port rotating send (no strike) leaves the identical
    // stall invisible — no demotion, no expansion, the frozen pool of the run.
    PoolRig red;
    red.use_fake_clock();
    red.client.set_max_peers(8);
    red.client.connect(plan);
    red.handshake_services(1, SVC_FULL);
    for (int i = 2; i <= 8; ++i) red.handshake_services(i, SVC_LIMITED_ONLY);
    red.client.update_dial_targets({PoolRig::peer_addr(9), PoolRig::peer_addr(10),
                                    PoolRig::peer_addr(11), PoolRig::peer_addr(12)});
    red.client.send_getmnlistd_rotating(uint256::ZERO, hash_n(700), dash::coin::AskPurpose::Historical);
    red.client.send_getmnlistd_rotating(uint256::ZERO, hash_n(700), dash::coin::AskPurpose::Historical);
    red.client.send_getmnlistd_rotating(uint256::ZERO, hash_n(700), dash::coin::AskPurpose::Historical);
    red.run_seconds(5);
    EXPECT_EQ(red.client.bulk_nonserver_strikes_for_test(PoolRig::peer_key(1)), 0)
        << "the plain rotating send must never strike — that is why EXPANSION "
           "never engaged in the live A/B";
    EXPECT_FALSE(red.client.outbound_behind_for_test());
    EXPECT_EQ(red.client.effective_max_peers_for_test(), 8u);
    EXPECT_EQ(red.client.dialing_count(), 0u);
}

// (STATEFUL-STALL B) The re-ask STRIKES the stalled carrier; the plain first-
// ask rotating send never does. This is the reward-safe demote-on-stall the
// tip-follow SmlResyncWatchdog re-request now feeds so a slow/limited primary
// can neither wedge the SML nor stay invisible to the acquisition pump.
TEST(DashStatefulFold, getmnlistd_reask_strikes_the_stalled_carrier)
{
    PoolRig rig;
    rig.handshake_services(1, SVC_FULL);
    rig.handshake_services(2, SVC_FULL);
    rig.handshake_services(3, SVC_FULL);

    const std::string c1 = rig.client.select_stateful_peer_key_for_test();
    ASSERT_FALSE(c1.empty());
    ASSERT_EQ(rig.client.bulk_nonserver_strikes_for_test(c1), 0);

    // A timeout re-ask strikes THAT carrier (it did not answer in time).
    rig.client.send_getmnlistd_reask(uint256::ZERO, hash_n(11), dash::coin::AskPurpose::Historical);
    EXPECT_EQ(rig.client.bulk_nonserver_strikes_for_test(c1), 1)
        << "the stalled stateful carrier must be struck (dashd disconnect-on-stall)";

    // RED: the first-ask rotating send is not a stall signal and never demotes.
    PoolRig red;
    red.handshake_services(1, SVC_FULL);
    red.handshake_services(2, SVC_FULL);
    const std::string rc = red.client.select_stateful_peer_key_for_test();
    ASSERT_FALSE(rc.empty());
    red.client.send_getmnlistd_rotating(uint256::ZERO, hash_n(12), dash::coin::AskPurpose::Historical);
    EXPECT_EQ(red.client.bulk_nonserver_strikes_for_test(rc), 0)
        << "a first-ask rotating send must not demote its carrier";
}

// ══════════════════════════════════════════════════════════════════════════
// (H) OUTBOUND ACQUISITION — dashd never stays starved on a full-but-shallow
//     peer set. While it is behind it opens EXTRA full-relay outbound
//     (GetExtraFullOutboundCount) and it DISCONNECTS a peer that holds a
//     download slot without serving (BLOCK_STALLING_TIMEOUT) so the freed slot
//     refills with a FRESH addrman candidate (ThreadOpenConnections) —
//     rotating until every download slot holds an archival peer and the
//     block-download window fills. Our pool used to LATCH: a full pool
//     early-returned from refill_pool() and the bulk lane only DEMOTED a
//     demonstrated non-server (held it off fresh ranges) without ever freeing
//     its slot, so the large addrman bank behind the working set was never
//     re-drawn. These KATs are RED with the pump disabled (byte-identical
//     pre-port frozen full pool) and GREEN with it on (default).
// ══════════════════════════════════════════════════════════════════════════

// (H1) dashd GetExtraFullOutboundCount: a demonstrated deep-body non-server
// occupying a slot means we are BEHIND on archival coverage — the effective
// dial target expands and a full-at-base pool dials MORE fresh candidates to
// reach archival servers beyond the frozen set.
TEST(DashCoinP2PPool, behind_on_archival_coverage_expands_outbound_and_dials_more)
{
    PoolRig rig;
    rig.use_fake_clock();
    rig.client.set_max_peers(8);

    // Come up full: 8 handshaked peers dialed from the plan.
    std::vector<NetService> plan;
    for (int i = 1; i <= 8; ++i) plan.push_back(PoolRig::peer_addr(i));
    rig.client.connect(plan);
    for (int i = 1; i <= 8; ++i) rig.handshake(i);
    ASSERT_EQ(rig.client.connected_peer_count(), 8u);

    // Healthy full pool: base target, NOT behind, and (the pre-#1272 rule that
    // still holds) a full pool does not dial.
    EXPECT_FALSE(rig.client.outbound_behind_for_test());
    EXPECT_EQ(rig.client.effective_max_peers_for_test(), 8u);

    // Supply FRESH archival candidates the frozen set never reached.
    rig.client.update_dial_targets({PoolRig::peer_addr(9), PoolRig::peer_addr(10),
                                    PoolRig::peer_addr(11), PoolRig::peer_addr(12)});
    ASSERT_EQ(rig.client.dialing_count(), 0u) << "a healthy full pool must not dial";

    // Peer 1 demonstrates it does not serve deep bodies (two NOTFOUND/stall
    // strikes = BULK_NONSERVER_STRIKE_MAX) — it is now demoted, holding a slot.
    rig.client.note_bulk_nonserver_for_test(PoolRig::peer_key(1));
    rig.client.note_bulk_nonserver_for_test(PoolRig::peer_key(1));
    ASSERT_TRUE(rig.client.bulk_demoted_for_test(PoolRig::peer_key(1)));

    // GetExtraFullOutboundCount: behind ⇒ target raised by OUTBOUND_BEHIND_EXTRA.
    EXPECT_TRUE(rig.client.outbound_behind_for_test());
    EXPECT_EQ(rig.client.effective_max_peers_for_test(), 10u)
        << "the dial target must expand while behind so we reach MORE peers";

    // One pool tick runs the acquisition pump: 8 held < 10 effective ⇒ dial 2
    // FRESH candidates (no eviction needed — pure extra outbound).
    rig.run_seconds(1);
    EXPECT_EQ(rig.client.dialing_count(), 2u)
        << "behind, a full-at-base pool must dial the extra outbound slots";
    for (const auto& k : rig.client.dialing_keys())
    {
        bool fresh = k == PoolRig::peer_key(9)  || k == PoolRig::peer_key(10) ||
                     k == PoolRig::peer_key(11) || k == PoolRig::peer_key(12);
        EXPECT_TRUE(fresh) << "extra outbound dialed a non-fresh target: " << k;
    }
    EXPECT_EQ(rig.client.outbound_rotations_for_test(), 0u)
        << "the extra-outbound path must NOT evict anyone (no peer disconnected)";

    // RED proof (pump disabled = byte-identical pre-port): frozen full pool.
    PoolRig red;
    red.use_fake_clock();
    red.client.set_outbound_rotate_enabled_for_test(false);
    red.client.set_max_peers(8);
    red.client.connect(plan);
    for (int i = 1; i <= 8; ++i) red.handshake(i);
    red.client.update_dial_targets({PoolRig::peer_addr(9), PoolRig::peer_addr(10),
                                    PoolRig::peer_addr(11), PoolRig::peer_addr(12)});
    red.client.note_bulk_nonserver_for_test(PoolRig::peer_key(1));
    red.client.note_bulk_nonserver_for_test(PoolRig::peer_key(1));
    red.run_seconds(5);
    EXPECT_EQ(red.client.effective_max_peers_for_test(), 8u);
    EXPECT_EQ(red.client.dialing_count(), 0u)
        << "PRE-PORT: a full pool of non-servers never dials more (the frozen pool)";
}

// (H2) dashd BLOCK_STALLING_TIMEOUT + ThreadOpenConnections: when even the
// EXPANDED pool is saturated and still holds demoted non-servers, the worst one
// (most strikes) is disconnected and the freed slot refills from the addrman-fed
// plan with a FRESH candidate. Non-demoted peers are never evicted.
TEST(DashCoinP2PPool, saturated_pool_rotates_worst_nonserver_out_for_a_fresh_dial)
{
    PoolRig rig;
    rig.use_fake_clock();
    // At the hard cap the effective target cannot expand (min(16+2,16)==16), so
    // a full+behind pool takes the EVICT-then-refill branch deterministically.
    rig.client.set_max_peers(16);

    std::vector<NetService> plan;
    for (int i = 1; i <= 16; ++i) plan.push_back(PoolRig::peer_addr(i));
    rig.client.connect(plan);
    for (int i = 1; i <= 16; ++i) rig.handshake(i);
    ASSERT_EQ(rig.client.connected_peer_count(), 16u);

    // A fresh archival candidate the frozen 16-set never reached.
    rig.client.update_dial_targets({PoolRig::peer_addr(17)});

    // Two demoted non-servers; peer 6 is the WORST (3 strikes vs peer 9's 2).
    for (int s = 0; s < 2; ++s) rig.client.note_bulk_nonserver_for_test(PoolRig::peer_key(9));
    for (int s = 0; s < 3; ++s) rig.client.note_bulk_nonserver_for_test(PoolRig::peer_key(6));
    ASSERT_TRUE(rig.client.bulk_demoted_for_test(PoolRig::peer_key(6)));
    ASSERT_TRUE(rig.client.bulk_demoted_for_test(PoolRig::peer_key(9)));
    EXPECT_TRUE(rig.client.outbound_behind_for_test());
    EXPECT_EQ(rig.client.effective_max_peers_for_test(), 16u)
        << "at the hard cap there is no room to expand — rotation is the lever";

    // One tick: evict the worst non-server (peer 6) and redial a fresh archival.
    rig.run_seconds(1);
    EXPECT_EQ(rig.client.outbound_rotations_for_test(), 1u);
    EXPECT_EQ(rig.client.connected_peer_count(), 15u)
        << "the demoted slot-holder must be freed";
    EXPECT_EQ(rig.client.peer_session(PoolRig::peer_key(6)), nullptr)
        << "peer 6 (most strikes) must be the one rotated out";
    EXPECT_NE(rig.client.peer_session(PoolRig::peer_key(9)), nullptr)
        << "the LESS-struck non-server must survive this rotation (one at a time)";
    // Non-demoted peers are untouched.
    EXPECT_NE(rig.client.peer_session(PoolRig::peer_key(1)), nullptr);
    // The freed slot refills with the FRESH candidate, not the just-evicted peer.
    ASSERT_EQ(rig.client.dialing_count(), 1u) << "the freed slot must redial";
    EXPECT_EQ(rig.client.dialing_keys().front(), PoolRig::peer_key(17))
        << "refill must draw a fresh candidate, never re-dial the rotated-out peer";

    // RED proof: pump off ⇒ the frozen full pool never rotates.
    PoolRig red;
    red.use_fake_clock();
    red.client.set_outbound_rotate_enabled_for_test(false);
    red.client.set_max_peers(16);
    red.client.connect(plan);
    for (int i = 1; i <= 16; ++i) red.handshake(i);
    red.client.update_dial_targets({PoolRig::peer_addr(17)});
    for (int s = 0; s < 3; ++s) red.client.note_bulk_nonserver_for_test(PoolRig::peer_key(6));
    red.run_seconds(10);
    EXPECT_EQ(red.client.outbound_rotations_for_test(), 0u);
    EXPECT_EQ(red.client.connected_peer_count(), 16u)
        << "PRE-PORT: a full pool of demoted non-servers stays frozen at 16/16";
    EXPECT_EQ(red.client.dialing_count(), 0u);
}

// (H3) GUARDRAILS — the pump is reward-safe connection management: it never
// churns a healthy pool, never disconnects when it cannot replace, and rate-
// limits rotations so a transiently-quiet peer is not thrashed.
TEST(DashCoinP2PPool, archival_rotation_is_bounded_and_never_churns_a_healthy_pool)
{
    // (a) A healthy full pool (no demoted peer) is byte-identical to before:
    // not behind, base target, zero dials, zero rotations across many ticks.
    {
        PoolRig rig;
        rig.use_fake_clock();
        rig.client.set_max_peers(16);
        std::vector<NetService> plan;
        for (int i = 1; i <= 16; ++i) plan.push_back(PoolRig::peer_addr(i));
        rig.client.connect(plan);
        for (int i = 1; i <= 16; ++i) rig.handshake(i);
        rig.client.update_dial_targets({PoolRig::peer_addr(17)});
        rig.run_seconds(30);
        EXPECT_FALSE(rig.client.outbound_behind_for_test());
        EXPECT_EQ(rig.client.effective_max_peers_for_test(), 16u);
        EXPECT_EQ(rig.client.outbound_rotations_for_test(), 0u);
        EXPECT_EQ(rig.client.connected_peer_count(), 16u);
        EXPECT_EQ(rig.client.dialing_count(), 0u)
            << "a healthy full pool must never dial or churn";
    }

    // (b) Full+behind but NO fresh candidate ⇒ HOLD: never disconnect a peer we
    // cannot replace (would only re-dial the same non-server).
    {
        PoolRig rig;
        rig.use_fake_clock();
        rig.client.set_max_peers(16);
        std::vector<NetService> plan;
        for (int i = 1; i <= 16; ++i) plan.push_back(PoolRig::peer_addr(i));
        rig.client.connect(plan);
        for (int i = 1; i <= 16; ++i) rig.handshake(i);
        // Plan holds ONLY addresses we already hold ⇒ no fresh candidate.
        for (int s = 0; s < 3; ++s) rig.client.note_bulk_nonserver_for_test(PoolRig::peer_key(6));
        rig.run_seconds(30);
        EXPECT_EQ(rig.client.outbound_rotations_for_test(), 0u)
            << "no fresh candidate ⇒ the pump must NOT disconnect (no thrash)";
        EXPECT_EQ(rig.client.connected_peer_count(), 16u);
    }

    // (c) Rate limit: two demoted non-servers, one fresh candidate. The pump
    // rotates ONE per OUTBOUND_ROTATE_INTERVAL_SEC, not both at once.
    {
        PoolRig rig;
        rig.use_fake_clock();
        rig.client.set_max_peers(16);
        std::vector<NetService> plan;
        for (int i = 1; i <= 16; ++i) plan.push_back(PoolRig::peer_addr(i));
        rig.client.connect(plan);
        for (int i = 1; i <= 16; ++i) rig.handshake(i);
        rig.client.update_dial_targets({PoolRig::peer_addr(17), PoolRig::peer_addr(18)});
        for (int s = 0; s < 3; ++s) rig.client.note_bulk_nonserver_for_test(PoolRig::peer_key(6));
        for (int s = 0; s < 3; ++s) rig.client.note_bulk_nonserver_for_test(PoolRig::peer_key(9));
        rig.run_seconds(1);
        EXPECT_EQ(rig.client.outbound_rotations_for_test(), 1u)
            << "only ONE rotation may fire per stall interval";
        // Within the interval, no further rotation even though a 2nd demoted
        // non-server and a 2nd fresh candidate both exist.
        rig.run_seconds(5);
        EXPECT_EQ(rig.client.outbound_rotations_for_test(), 1u)
            << "a second rotation must wait out OUTBOUND_ROTATE_INTERVAL_SEC";
    }
}

// ── E-SUPERBLOCK C4: per-object vote sync — once per (peer, object) window ────
// Dash Core v24 net_governance.cpp:116-133 records a per-object vote sync as a
// fulfilled request and answers a repeat inside nFulfilledRequestExpireTime
// (mainnet 1 h, testnet 5 min) with Misbehaving(20). Re-syncs at H - window,
// H - late lead and H - 2 must therefore never re-ask the same peer for the
// same object inside the window, while a DIFFERENT object or an expired
// window is fine.
TEST(DashCoinP2PPool, govsync_vote_sync_once_per_peer_object_window)
{
    PoolRig rig;
    rig.use_fake_clock();
    rig.client.set_max_peers(2);
    rig.handshake(1);
    rig.handshake(2);
    uint256 h1, h2;
    h1.data()[0] = 0x11;
    h2.data()[0] = 0x22;

    EXPECT_EQ(rig.client.send_govsync(h1), 2u);
    EXPECT_EQ(rig.client.send_govsync(h1), 0u) << "re-asked inside the fulfilled window";
    EXPECT_EQ(rig.client.govsync_votes_skipped(), 2u);
    EXPECT_EQ(rig.client.send_govsync(h2), 2u) << "a different object is a different request";
    rig.fake_now += 3661;                          // mainnet window (+ margin) default
    EXPECT_EQ(rig.client.send_govsync(h1), 2u) << "an expired window must permit a re-ask";

    // Testnet window (main_dash sets 360 s for a 300 s nFulfilledRequestExpireTime).
    rig.client.set_govsync_votes_resync_secs(360);
    EXPECT_EQ(rig.client.send_govsync(h2), 2u);    // last asked 3661 s ago
    EXPECT_EQ(rig.client.send_govsync(h2), 0u) << "re-asked inside the 360 s window";
    rig.fake_now += 361;
    EXPECT_EQ(rig.client.send_govsync(h2), 2u);

    // The object fetch (empty filter) is not a tracked request: never gated.
    EXPECT_EQ(rig.client.send_govobject_fetch(h1), 2u);
    EXPECT_EQ(rig.client.send_govobject_fetch(h1), 2u);
}

// An explicit vote re-sync forgets the vote-type inv dedup so votes pulled and
// dropped inside the 600 s TTL are pulled again; other types are untouched.
TEST(DashCoinP2PPool, inv_dedup_forget_type_only_drops_that_type)
{
    InvDedup d;
    uint256 a, b, c;
    a.data()[0] = 1; b.data()[0] = 2; c.data()[0] = 3;
    const uint32_t VOTE = 18, OBJ = 17;
    ASSERT_TRUE(d.admit(VOTE, a, 100));
    ASSERT_TRUE(d.admit(OBJ, b, 101));
    ASSERT_TRUE(d.admit(VOTE, c, 102));
    EXPECT_EQ(d.forget_type(VOTE), 2u);
    EXPECT_FALSE(d.contains(VOTE, a));
    EXPECT_FALSE(d.contains(VOTE, c));
    EXPECT_TRUE(d.contains(OBJ, b));
    EXPECT_EQ(d.size(), d.index_size()) << "queue/index lockstep (leak invariant)";
    EXPECT_EQ(d.size(), 1u);
    EXPECT_TRUE(d.admit(VOTE, a, 103)) << "a forgotten vote inv is pulled again";
}


// ── HIGH-1: govsync coverage = ANSWERED, and every announced object received ──
namespace {
std::unique_ptr<RawMessage> gov_obj_inv(const uint256& h)
{
    return p2p::message_inv::make_raw(std::vector<p2p::inventory_type>{
        p2p::inventory_type(p2p::inventory_type::govobject, h)});
}
// A proposal-type governance object and its identity hash (what the inv
// announces and the handler recomputes).
struct GovObjFixture {
    std::vector<uint8_t> data;
    int64_t              time{1700000000};
    uint256 hash() const {
        return dash::coin::govobject_hash(uint256(), 1, time, data, uint256(), 0xffffffffu, {});
    }
    std::unique_ptr<RawMessage> msg() const {
        p2p::GovOutPoint op;
        op.hash = uint256();
        op.index = 0xffffffffu;
        return p2p::message_govobj::make_raw(uint256(), 1, time, uint256(), data,
                                             int32_t{1}, op, std::vector<uint8_t>{});
    }
};
} // namespace

TEST(DashCoinP2PPool, govsync_coverage_requires_answer_and_every_announced_object)
{
    PoolRig rig;
    rig.use_fake_clock();
    rig.client.set_max_peers(2);
    rig.client.set_gov_pull(true);                      // primes at verack
    std::map<std::string, bool> covered;
    rig.client.set_on_govsync_coverage(
        [&](const std::string& pk, bool c) { covered[pk] = c; });
    rig.handshake(1);
    rig.handshake(2);
    const auto k1 = PoolRig::peer_key(1), k2 = PoolRig::peer_key(2);

    // Primed, silent: never covered, however long we wait.
    rig.run_seconds(120);
    EXPECT_FALSE(rig.client.gov_peer_covered(k1));
    EXPECT_FALSE(rig.client.gov_peer_covered(k2));

    GovObjFixture a{std::vector<uint8_t>{'{', '}'}};
    GovObjFixture b{std::vector<uint8_t>{'[', ']'}};
    // Peer 1 answers "2 objects" before relaying them: not covered yet.
    rig.deliver(1, p2p::message_ssc::make_raw(p2p::DASH_MASTERNODE_SYNC_GOVOBJ, 2));
    EXPECT_FALSE(rig.client.gov_peer_covered(k1)) << "ssc alone is not coverage";
    rig.deliver(1, gov_obj_inv(a.hash()));
    rig.deliver(1, gov_obj_inv(b.hash()));
    EXPECT_FALSE(rig.client.gov_peer_covered(k1)) << "announced but not received";
    rig.deliver(1, a.msg());
    EXPECT_FALSE(rig.client.gov_peer_covered(k1)) << "one object still pending";
    rig.deliver(1, b.msg());
    EXPECT_TRUE(rig.client.gov_peer_covered(k1));
    EXPECT_TRUE(covered[k1]);

    // Peer 2 claims 3 objects but only ever announces the 2 we hold: its
    // proof never closes (it announced fewer than it said it has).
    rig.deliver(2, p2p::message_ssc::make_raw(p2p::DASH_MASTERNODE_SYNC_GOVOBJ, 3));
    rig.deliver(2, gov_obj_inv(a.hash()));
    rig.deliver(2, gov_obj_inv(b.hash()));
    EXPECT_FALSE(rig.client.gov_peer_covered(k2));
    EXPECT_EQ(rig.client.gov_covered_peer_count(), 1u);

    // A re-prime re-opens the proof: peer 1 must answer again.
    rig.client.set_govsync_reprime_secs(0);
    rig.client.send_govsync_prime();
    EXPECT_FALSE(rig.client.gov_peer_covered(k1));
    EXPECT_FALSE(covered[k1]);
    // Its inv-known filter suppresses re-announcing what it already sent us:
    // the per-connection announced set still satisfies the count.
    rig.deliver(1, p2p::message_ssc::make_raw(p2p::DASH_MASTERNODE_SYNC_GOVOBJ, 2));
    EXPECT_TRUE(rig.client.gov_peer_covered(k1));
}

// ── HIGH-2: a silent first announcer cannot starve a governance object ───────
TEST(DashCoinP2PPool, gov_pull_retries_from_another_announcer_after_timeout)
{
    PoolRig rig;
    rig.use_fake_clock();
    rig.client.set_max_peers(2);
    rig.client.set_gov_pull(true);
    rig.client.set_gov_pull_timing(/*timeout=*/20, /*giveup=*/600);
    rig.handshake(1);
    rig.handshake(2);
    GovObjFixture a{std::vector<uint8_t>{'{', '}'}};

    const uint64_t s1 = rig.session(1)->msgs_sent;
    const uint64_t s2 = rig.session(2)->msgs_sent;
    rig.deliver(1, gov_obj_inv(a.hash()));          // first announcer: asked
    rig.deliver(2, gov_obj_inv(a.hash()));          // second: remembered, not asked
    EXPECT_EQ(rig.session(1)->msgs_sent, s1 + 1u);
    EXPECT_EQ(rig.session(2)->msgs_sent, s2);
    EXPECT_EQ(rig.client.gov_inflight_count(), 1u);

    // Peer 1 stays silent past the timeout: the pull moves to peer 2.
    rig.run_seconds(21);
    EXPECT_GE(rig.session(2)->msgs_sent, s2 + 1u) << "not re-asked from the other announcer";
    EXPECT_EQ(rig.client.gov_pull_retried_count(), 1u);
    rig.deliver(2, a.msg());
    EXPECT_EQ(rig.client.gov_inflight_count(), 0u);

    // A notfound from the asked peer hands the pull over on the next tick.
    GovObjFixture b{std::vector<uint8_t>{'[', ']'}};
    rig.deliver(1, gov_obj_inv(b.hash()));
    rig.deliver(2, gov_obj_inv(b.hash()));
    const uint64_t s2b = rig.session(2)->msgs_sent;
    rig.deliver(1, p2p::message_notfound::make_raw(std::vector<p2p::inventory_type>{
        p2p::inventory_type(p2p::inventory_type::govobject, b.hash())}));
    rig.run_seconds(1);
    EXPECT_GE(rig.session(2)->msgs_sent, s2b + 1u) << "notfound did not hand the pull over";
}

// ── Round 3: bounds, fetch bypass, vote re-pull, chunking, zero-count ssc ────
namespace {
std::unique_ptr<RawMessage> gov_invs(p2p::inventory_type::inv_type t,
                                     const std::vector<uint256>& hs)
{
    std::vector<p2p::inventory_type> v;
    v.reserve(hs.size());
    for (const auto& h : hs) v.emplace_back(t, h);
    return p2p::message_inv::make_raw(v);
}
uint256 nth_hash(uint32_t n, uint8_t salt)
{
    uint256 h;
    h.data()[0] = static_cast<unsigned char>(n & 0xff);
    h.data()[1] = static_cast<unsigned char>((n >> 8) & 0xff);
    h.data()[2] = static_cast<unsigned char>((n >> 16) & 0xff);
    h.data()[31] = salt;
    return h;
}
} // namespace

// MED-B: a peer announcing more objects than any real network carries stops
// being tracked and can never cover; in-flight pulls per peer are capped.
TEST(DashCoinP2PPool, gov_hostile_announcer_is_bounded_and_never_covers)
{
    PoolRig rig;
    rig.use_fake_clock();
    rig.client.set_max_peers(2);
    rig.client.set_gov_pull(true);
    rig.handshake(1);
    rig.deliver(1, p2p::message_ssc::make_raw(p2p::DASH_MASTERNODE_SYNC_GOVOBJ, 1));
    std::vector<uint256> objs;
    for (uint32_t i = 0; i < 4097; ++i) objs.push_back(nth_hash(i, 0x01));
    rig.deliver(1, gov_invs(p2p::inventory_type::govobject, objs));
    EXPECT_TRUE(rig.client.gov_peer_overflowed(PoolRig::peer_key(1)));
    EXPECT_FALSE(rig.client.gov_peer_covered(PoolRig::peer_key(1)));

    std::vector<uint256> votes;
    for (uint32_t i = 0; i < 20000; ++i) votes.push_back(nth_hash(i, 0x02));
    rig.deliver(1, gov_invs(p2p::inventory_type::govobjectvote, votes));
    EXPECT_LE(rig.client.gov_inflight_count(), 20000u) << "per-announcer in-flight cap";
    EXPECT_GE(rig.client.gov_pull_capped_count(), 4097u)
        << "announcements past the cap must not be requested";
    // The tick pops only what timed out, a bounded number per tick, and the
    // map drains to the give-up window without a full walk per tick.
    rig.client.set_gov_pull_timing(20, 60);
    rig.run_seconds(70);
    EXPECT_LT(rig.client.gov_inflight_count(), 20000u);
    rig.run_seconds(10);
    EXPECT_EQ(rig.client.gov_inflight_count(), 0u) << "exhausted entries given up";
}

// MED-C: an explicit object fetch bypasses the "already received" marker.
TEST(DashCoinP2PPool, gov_explicit_fetch_repulls_a_received_object)
{
    PoolRig rig;
    rig.use_fake_clock();
    rig.client.set_max_peers(2);
    rig.client.set_gov_pull(true);
    rig.handshake(1);
    GovObjFixture a{std::vector<uint8_t>{'{', '}'}};
    rig.deliver(1, gov_obj_inv(a.hash()));
    rig.deliver(1, a.msg());
    const uint64_t s1 = rig.session(1)->msgs_sent;
    rig.deliver(1, gov_obj_inv(a.hash()));
    EXPECT_EQ(rig.session(1)->msgs_sent, s1) << "a received object is not re-pulled";
    EXPECT_EQ(rig.client.send_govobject_fetch(a.hash()), 1u);
    const uint64_t s2 = rig.session(1)->msgs_sent;   // + the fetch itself
    rig.deliver(1, gov_obj_inv(a.hash()));           // v24 answers with the inv
    EXPECT_EQ(rig.session(1)->msgs_sent, s2 + 1u) << "the fetched object was not pulled";
}

// LOW: an explicit per-object vote re-sync can re-pull votes received before.
TEST(DashCoinP2PPool, gov_vote_resync_repulls_received_votes)
{
    PoolRig rig;
    rig.use_fake_clock();
    rig.client.set_max_peers(2);
    rig.client.set_gov_pull(true);
    rig.handshake(1);
    p2p::GovOutPoint op;
    op.hash = nth_hash(7, 0x07);
    op.index = 3;
    const uint256 parent = nth_hash(8, 0x08);
    const int64_t t = 1700000000;
    const uint256 vid = dash::coin::govvote_identity_hash(op.hash, op.index, parent,
                                                         1, 1, t);
    rig.deliver(1, gov_invs(p2p::inventory_type::govobjectvote, {vid}));
    rig.deliver(1, p2p::message_govobjvote::make_raw(op, parent, int32_t{1}, int32_t{1}, t,
                                                     std::vector<uint8_t>(96, 0x01)));
    const uint64_t s1 = rig.session(1)->msgs_sent;
    rig.deliver(1, gov_invs(p2p::inventory_type::govobjectvote, {vid}));
    EXPECT_EQ(rig.session(1)->msgs_sent, s1) << "a received vote is not re-pulled";
    EXPECT_EQ(rig.client.send_govsync(parent), 1u);
    const uint64_t s2 = rig.session(1)->msgs_sent;
    rig.deliver(1, gov_invs(p2p::inventory_type::govobjectvote, {vid}));
    EXPECT_EQ(rig.session(1)->msgs_sent, s2 + 1u) << "the re-synced vote was not re-pulled";
}

// LOW: retry getdata is chunked at MAX_INV_SZ (seam: chunk of 2 here).
TEST(DashCoinP2PPool, gov_retry_getdata_is_chunked)
{
    PoolRig rig;
    rig.use_fake_clock();
    rig.client.set_max_peers(2);
    rig.client.set_gov_pull(true);
    rig.client.set_gov_getdata_chunk_for_test(2);
    rig.handshake(1);
    rig.handshake(2);
    std::vector<uint256> objs;
    for (uint32_t i = 0; i < 5; ++i) objs.push_back(nth_hash(i, 0x05));
    rig.deliver(1, gov_invs(p2p::inventory_type::govobject, objs));
    rig.deliver(2, gov_invs(p2p::inventory_type::govobject, objs));
    const uint64_t s2 = rig.session(2)->msgs_sent;
    rig.run_seconds(21);
    EXPECT_EQ(rig.session(2)->msgs_sent, s2 + 3u) << "5 retries in chunks of 2 = 3 getdata";
}

// LOW: a zero-object answer does not count once objects demonstrably exist.
TEST(DashCoinP2PPool, govsync_zero_count_answer_does_not_cover_when_objects_exist)
{
    PoolRig rig;
    rig.use_fake_clock();
    rig.client.set_max_peers(2);
    rig.client.set_gov_pull(true);
    rig.handshake(1);
    rig.handshake(2);
    GovObjFixture a{std::vector<uint8_t>{'{', '}'}};
    rig.deliver(1, gov_obj_inv(a.hash()));
    rig.deliver(1, a.msg());
    rig.deliver(2, p2p::message_ssc::make_raw(p2p::DASH_MASTERNODE_SYNC_GOVOBJ, 0));
    EXPECT_FALSE(rig.client.gov_peer_covered(PoolRig::peer_key(2)))
        << "\"I have nothing\" while an object exists is not coverage";
    rig.deliver(1, p2p::message_ssc::make_raw(p2p::DASH_MASTERNODE_SYNC_GOVOBJ, 1));
    EXPECT_TRUE(rig.client.gov_peer_covered(PoolRig::peer_key(1)));
}

// ══════════════════════════════════════════════════════════════════════════
// LOCK DRAIN — `mempool` to learn the InstantSend locks of a peer's pool
// ══════════════════════════════════════════════════════════════════════════
//
// Dash Core re-serves the ISDLOCK invs of its pool only in reply to `mempool`
// (net_processing.cpp:6635-6665@v24.0.5). The drain asks up to two peers
// that offer NODE_BLOOM, one at a time; while its window is open on a peer,
// that peer's isdlock invs are asked for in one getdata and its tx and dstx
// invs earn no getdata and no dedup slot. Every other peer, and every other
// inv type, is handled as always.

namespace {

constexpr uint64_t kFullBloom = 1u | (1u << 2);   // NODE_NETWORK | NODE_BLOOM
using DrainClient = CoinClient<dash::Config>;

/// The (type, hash) entries of an inv or getdata payload (CompactSize count).
std::vector<std::pair<uint32_t, uint256>> inv_entries(const RawMessage& m)
{
    PackStream ps = m.m_data;
    auto sp = ps.get_span();
    const auto* p = reinterpret_cast<const unsigned char*>(sp.data());
    std::vector<std::pair<uint32_t, uint256>> out;
    if (sp.size() < 1) return out;
    size_t n = 0, off = 0;
    if (p[0] < 253) { n = p[0]; off = 1; }
    else if (p[0] == 253 && sp.size() >= 3) { n = p[1] | (size_t(p[2]) << 8); off = 3; }
    else if (p[0] == 254 && sp.size() >= 5) {
        n = p[1] | (size_t(p[2]) << 8) | (size_t(p[3]) << 16) | (size_t(p[4]) << 24);
        off = 5;
    }
    for (size_t i = 0; i < n && off + (i + 1) * 36 <= sp.size(); ++i) {
        const unsigned char* q = p + off + i * 36;
        const uint32_t type = q[0] | (q[1] << 8) | (q[2] << 16) | (static_cast<uint32_t>(q[3]) << 24);
        uint256 h;
        std::memcpy(h.data(), q + 4, 32);
        out.emplace_back(type, h);
    }
    return out;
}

struct DrainRig : PoolRig
{
    struct Wrote {
        std::string cmd;
        std::vector<std::pair<uint32_t, uint256>> items;
        size_t payload{0};
    };
    std::map<std::string, std::vector<Wrote>> wrote;   // per peer, in order
    std::map<std::string, uint64_t> last_ping;          // per peer: the last ping's nonce

    DrainRig()
    {
        use_fake_clock();
        client.set_max_peers(8);
        client.set_write_tap_for_test([this](const std::string& k, const RawMessage& m) {
            Wrote w{m.m_command, {}, 0};
            PackStream ps = m.m_data;
            w.payload = ps.get_span().size();
            if (m.m_command == "getdata") w.items = inv_entries(m);
            if (m.m_command == "ping" && ps.get_span().size() == 8) {
                const auto* b = reinterpret_cast<const unsigned char*>(ps.get_span().data());
                uint64_t nonce = 0;
                for (int i = 7; i >= 0; --i) nonce = (nonce << 8) | b[i];
                last_ping[k] = nonce;
            }
            wrote[k].push_back(std::move(w));
        });
    }
    void handshake_as(int n, uint64_t services, uint32_t height,
                      const std::string& subver = "/Dash Core:24.0.5/")
    {
        attach(n);
        deliver(n, version_msg(height, subver, services));
        deliver(n, p2p::message_verack::make_raw());
    }
    size_t count(int n, const std::string& cmd) const
    {
        const auto it = wrote.find(peer_key(n));
        if (it == wrote.end()) return 0;
        return static_cast<size_t>(std::count_if(it->second.begin(), it->second.end(),
                                                  [&](const Wrote& w) { return w.cmd == cmd; }));
    }
    /// getdata entries written to peer n, from its `from`-th message on.
    std::vector<std::pair<uint32_t, uint256>> asked(int n, size_t from = 0) const
    {
        std::vector<std::pair<uint32_t, uint256>> out;
        const auto it = wrote.find(peer_key(n));
        if (it == wrote.end()) return out;
        for (size_t i = from; i < it->second.size(); ++i)
            out.insert(out.end(), it->second[i].items.begin(), it->second[i].items.end());
        return out;
    }
    size_t written(int n) const
    {
        const auto it = wrote.find(peer_key(n));
        return it == wrote.end() ? 0 : it->second.size();
    }
    /// Peer n answers the last ping it was sent (none sent: nothing).
    void pong(int n)
    {
        const auto it = last_ping.find(peer_key(n));
        if (it != last_ping.end()) deliver(n, p2p::message_pong::make_raw(it->second));
    }
    static std::unique_ptr<RawMessage> inv(const std::vector<std::pair<uint32_t, uint256>>& e)
    {
        std::vector<p2p::inventory_type> v;
        for (const auto& [t, h] : e)
            v.emplace_back(static_cast<p2p::inventory_type::inv_type>(t), h);
        return p2p::message_inv::make_raw(v);
    }
};

constexpr uint32_t kTx = 1, kDstx = 16, kClsig = 29, kIsd = 31;

/// An isdlock message and its inv hash (SerializeHash of the payload).
std::pair<std::unique_ptr<RawMessage>, uint256> isdlock_msg(uint32_t seed)
{
    std::vector<p2p::GovOutPoint> in(1);
    in[0].hash = hash_n(0x09000000u + seed);
    in[0].index = 0;
    auto m = p2p::message_isdlock::make_raw(uint8_t{1}, in, hash_n(0x0a000000u + seed),
                                            hash_n(0x0c), std::vector<uint8_t>(96, 0xab));
    PackStream ps = m->m_data;
    const uint256 h = ::Hash(ps.get_span());
    return {std::move(m), h};
}

/// The drain on peer n sees its reply (an inv carrying a clsig inv) and runs
/// its tail out, so it closes.
void reply_and_close(DrainRig& rig, int n, uint32_t seed)
{
    rig.pong(n);
    rig.deliver(n, DrainRig::inv({{kClsig, hash_n(0x0b000000u + seed)}}));
    rig.run_seconds(DrainClient::LOCK_DRAIN_TAIL_SEC + 1);
}

} // namespace

TEST(DashCoinP2PLockDrain, takes_the_isdlock_invs_of_the_reply_only)
{
    DrainRig rig;
    rig.client.set_tx_pull(true);
    rig.client.set_dstx_pull(true);
    rig.client.set_lock_drain(true);
    for (int n = 1; n <= 3; ++n) rig.handshake_as(n, kFullBloom, 1000);
    rig.run_seconds(1);
    ASSERT_EQ(rig.count(1, "mempool"), 1u) << "the first of the equally ranked peers is asked";
    EXPECT_EQ(rig.count(2, "mempool") + rig.count(3, "mempool"), 0u) << "one drain at a time";
    const size_t mark = rig.written(1);

    const uint256 t1 = hash_n(0x7101), d1 = hash_n(0x7102), l1 = hash_n(0x7103),
                  l2 = hash_n(0x7104), c1 = hash_n(0x7105);
    rig.deliver(1, DrainRig::inv({{kTx, t1}, {kIsd, l1}, {kDstx, d1}, {kIsd, l2}, {kClsig, c1}}));

    const auto got = rig.asked(1, mark);
    const std::vector<std::pair<uint32_t, uint256>> want{{kClsig, c1}, {kIsd, l1}, {kIsd, l2}};
    EXPECT_EQ(got, want) << "the clsig as always, the isdlock invs in one getdata, no tx or dstx";
    EXPECT_EQ(rig.client.tx_pull_sent_count(), 0u);
    EXPECT_EQ(rig.client.tx_pull_inflight(), 0u);
    EXPECT_EQ(rig.client.dstx_pull_sent_count(), 0u);
    EXPECT_NE(rig.client.tx_ingest_status().find("tx_inv_offered=0 "), std::string::npos)
        << "a drained tx inv is not counted as relay";
    const auto* s = rig.session(1);
    ASSERT_NE(s, nullptr);
    EXPECT_EQ(s->lock_drain.isdlock_pulled, 2u);
    EXPECT_EQ(s->lock_drain.tx_invs, 1u);
    EXPECT_EQ(s->lock_drain.dstx_invs, 1u);
    EXPECT_EQ(s->lock_drain.other_invs, 1u);
    EXPECT_EQ(rig.client.lock_drain_tx_skipped_count(), 2u);
    EXPECT_FALSE(rig.client.inv_dedup().contains(kIsd, l1)) << "the drain's asks stay out of the relay dedup";
    EXPECT_FALSE(rig.client.inv_dedup().contains(kTx, t1));

    // The same tx announced by another peer is pulled from it: the drain took
    // no dedup slot. Relay handles that peer's isdlock inv as always.
    const size_t mark2 = rig.written(2);
    rig.deliver(2, DrainRig::inv({{kTx, t1}, {kIsd, l1}}));
    const std::vector<std::pair<uint32_t, uint256>> want2{{kTx, t1}, {kIsd, l1}};
    EXPECT_EQ(rig.asked(2, mark2), want2);
    EXPECT_EQ(rig.client.tx_pull_sent_count(), 1u);
}

// The same inv sequences handled with the drain armed and not armed: a peer
// without an open drain, and the drained peer once both drains have closed,
// are asked exactly the same.
TEST(DashCoinP2PLockDrain, inv_handling_outside_the_drain_is_unchanged)
{
    DrainRig on, off;
    for (DrainRig* r : {&on, &off}) {
        r->client.set_tx_pull(true);
        for (int n = 1; n <= 3; ++n) r->handshake_as(n, kFullBloom, 1000);
    }
    on.client.set_lock_drain(true);
    on.run_seconds(1);
    off.run_seconds(1);
    ASSERT_EQ(on.count(1, "mempool"), 1u);
    ASSERT_EQ(off.count(1, "mempool") + off.count(2, "mempool") + off.count(3, "mempool"), 0u);

    const std::vector<std::pair<uint32_t, uint256>> seq3{
        {kTx, hash_n(0x7201)}, {kIsd, hash_n(0x7202)}, {kDstx, hash_n(0x7203)},
        {kClsig, hash_n(0x7204)}, {2, hash_n(0x7205)}};
    const size_t on3 = on.written(3), off3 = off.written(3);
    on.deliver(3, DrainRig::inv(seq3));
    off.deliver(3, DrainRig::inv(seq3));
    EXPECT_EQ(on.asked(3, on3), off.asked(3, off3)) << "a peer without an open drain";
    EXPECT_EQ(on.written(3) - on3, off.written(3) - off3);
    EXPECT_EQ(on.client.tx_pull_sent_count(), off.client.tx_pull_sent_count());

    // Both drains see their reply and close (peer 1, then peer 2); then peer 1
    // again.
    for (DrainRig* r : {&on, &off}) reply_and_close(*r, 1, 1);
    ASSERT_EQ(on.count(2, "mempool"), 1u);
    for (DrainRig* r : {&on, &off}) reply_and_close(*r, 2, 2);
    ASSERT_EQ(on.client.lock_drains_done(), 2u);
    const std::vector<std::pair<uint32_t, uint256>> seq1{
        {kTx, hash_n(0x7301)}, {kIsd, hash_n(0x7302)}, {kTx, hash_n(0x7303)}};
    const size_t on1 = on.written(1), off1 = off.written(1);
    on.deliver(1, DrainRig::inv(seq1));
    off.deliver(1, DrainRig::inv(seq1));
    EXPECT_EQ(on.asked(1, on1), off.asked(1, off1)) << "the drained peer after its drain";
    EXPECT_EQ(on.written(1) - on1, off.written(1) - off1) << "one getdata per inv, as always";
}

// Count: at most LOCK_DRAIN_MAX_LOCKS isdlocks asked for per drain. Time: a
// drain whose reply never comes closes LOCK_DRAIN_CAP_SEC after the request.
TEST(DashCoinP2PLockDrain, the_drain_is_bounded_by_count_and_by_its_cap)
{
    DrainRig rig;
    rig.client.set_tx_pull(true);
    rig.client.set_lock_drain(true);
    for (int n = 1; n <= 3; ++n) rig.handshake_as(n, kFullBloom, 1000);
    rig.run_seconds(1);
    ASSERT_EQ(rig.count(1, "mempool"), 1u);
    const int64_t started = rig.session(1)->lock_drain.started;
    ASSERT_EQ(started, rig.fake_now);

    // Count: a full inv message (Dash Core's MAX_INV_SZ), then five more.
    std::vector<std::pair<uint32_t, uint256>> many, more;
    for (uint32_t i = 0; i < DrainClient::LOCK_DRAIN_MAX_LOCKS; ++i)
        many.emplace_back(kIsd, hash_n(0x01000000u + i));
    for (uint32_t i = 0; i < 5; ++i) more.emplace_back(kIsd, hash_n(0x01800000u + i));
    const size_t mark = rig.written(1);
    rig.deliver(1, DrainRig::inv(many));
    EXPECT_EQ(rig.written(1) - mark, 1u) << "one getdata for the message";
    rig.deliver(1, DrainRig::inv(more));
    EXPECT_EQ(rig.asked(1, mark).size(), DrainClient::LOCK_DRAIN_MAX_LOCKS);
    EXPECT_EQ(rig.written(1) - mark, 1u) << "nothing past the bound";
    EXPECT_EQ(rig.session(1)->lock_drain.isdlock_over, 5u);
    EXPECT_EQ(rig.session(1)->lock_drain.reply_at, 0) << "isdlock invs do not mark the reply";

    // Cap: no tx, dstx or clsig inv ever came.
    rig.fake_now = started + DrainClient::LOCK_DRAIN_CAP_SEC - 1;
    rig.deliver(1, DrainRig::inv({{kIsd, hash_n(0x7401)}}));
    rig.client.tick_for_test();
    EXPECT_TRUE(rig.session(1)->lock_drain.active);
    rig.fake_now = started + DrainClient::LOCK_DRAIN_CAP_SEC;
    const size_t mark2 = rig.written(1);
    rig.deliver(1, DrainRig::inv({{kTx, hash_n(0x7402)}}));
    const std::vector<std::pair<uint32_t, uint256>> want{{kTx, hash_n(0x7402)}};
    EXPECT_EQ(rig.asked(1, mark2), want) << "at the cap the tx inv is pulled as always";
    rig.client.tick_for_test();
    EXPECT_FALSE(rig.session(1)->lock_drain.active);
    EXPECT_EQ(rig.client.lock_drains_done(), 1u);
}

// The reply may come late: until the first inv carrying a tx, dstx or clsig
// inv after `mempool`, and LOCK_DRAIN_TAIL_SEC after it (and
// LOCK_DRAIN_QUIET_SEC after the last inv carrying tx invs), the peer's tx
// invs are not pulled.
TEST(DashCoinP2PLockDrain, a_late_reply_is_not_pulled_as_tx_invs)
{
    DrainRig rig;
    rig.client.set_tx_pull(true);
    rig.client.set_lock_drain(true);
    for (int n = 1; n <= 3; ++n) rig.handshake_as(n, kFullBloom, 1000);
    rig.run_seconds(1);
    ASSERT_EQ(rig.count(1, "mempool"), 1u);
    const int64_t started = rig.fake_now;
    rig.pong(1);

    rig.fake_now = started + 70;   // relayed isdlocks meanwhile: not the reply
    rig.deliver(1, DrainRig::inv({{kIsd, hash_n(0x7501)}}));
    rig.client.tick_for_test();
    ASSERT_TRUE(rig.session(1)->lock_drain.active);

    const int64_t reply = started + 120;
    rig.fake_now = reply;
    rig.deliver(1, DrainRig::inv({{kTx, hash_n(0x7502)}, {kIsd, hash_n(0x7503)},
                                  {kTx, hash_n(0x7504)}, {kClsig, hash_n(0x7505)}}));
    EXPECT_EQ(rig.session(1)->lock_drain.reply_at, reply);
    rig.fake_now = reply + DrainClient::LOCK_DRAIN_TAIL_SEC - 1;
    rig.deliver(1, DrainRig::inv({{kTx, hash_n(0x7506)}}));   // still within the tail
    rig.client.tick_for_test();
    EXPECT_TRUE(rig.session(1)->lock_drain.active);
    rig.fake_now = reply + DrainClient::LOCK_DRAIN_TAIL_SEC;
    rig.client.tick_for_test();
    EXPECT_TRUE(rig.session(1)->lock_drain.active) << "tx invs came less than the quiet time ago";
    EXPECT_EQ(rig.client.tx_pull_sent_count(), 0u) << "no tx inv of the late reply is pulled";

    rig.fake_now = reply + DrainClient::LOCK_DRAIN_TAIL_SEC - 1 + DrainClient::LOCK_DRAIN_QUIET_SEC;
    rig.client.tick_for_test();
    EXPECT_FALSE(rig.session(1)->lock_drain.active);
    rig.deliver(1, DrainRig::inv({{kTx, hash_n(0x7507)}}));
    EXPECT_EQ(rig.client.tx_pull_sent_count(), 1u) << "after its reply the peer is relay again";
}

// Only NODE_BLOOM peers are asked (Dash Core disconnects any other asker,
// net_processing.cpp:5444-5455@v24.0.5); then peers at the best height,
// Dash Core peers, full nodes first; at most LOCK_DRAIN_PEERS drains, one at
// a time.
TEST(DashCoinP2PLockDrain, asks_bloom_peers_best_first_one_at_a_time)
{
    DrainRig rig;
    rig.client.set_tx_pull(true);
    rig.client.set_lock_drain(true);
    rig.handshake_as(1, /*NODE_NETWORK only*/ 1u, 1000);
    // Not a full node; NODE_NETWORK_LIMITED keeps it past the initial block
    // download (an outbound peer without block service is disconnected at
    // its version).
    rig.handshake_as(2, /*NODE_NETWORK_LIMITED | NODE_BLOOM*/ SVC_LIMITED | (1u << 2), 1000);
    rig.handshake_as(3, kFullBloom, 990);                     // behind the best height
    rig.handshake_as(4, kFullBloom, 1000);
    rig.handshake_as(5, kFullBloom, 1000, "/Satoshi:0.1/");   // other software
    rig.run_seconds(1);
    EXPECT_EQ(rig.count(4, "mempool"), 1u) << "at the best height, Dash Core, full";
    for (int n : {1, 2, 3, 5}) EXPECT_EQ(rig.count(n, "mempool"), 0u) << "peer " << n;

    reply_and_close(rig, 4, 4);
    EXPECT_EQ(rig.client.lock_drains_done(), 1u);
    EXPECT_EQ(rig.count(2, "mempool"), 1u) << "then at the best height, Dash Core";
    for (int n : {1, 3, 5}) EXPECT_EQ(rig.count(n, "mempool"), 0u) << "peer " << n;

    reply_and_close(rig, 2, 2);
    rig.run_seconds(5);
    EXPECT_EQ(rig.client.lock_drains_done(), DrainClient::LOCK_DRAIN_PEERS);
    EXPECT_EQ(rig.client.lock_drain_attempts(), DrainClient::LOCK_DRAIN_PEERS);
    EXPECT_EQ(rig.count(1, "mempool"), 0u) << "a peer without NODE_BLOOM is never asked";
    EXPECT_EQ(rig.count(3, "mempool") + rig.count(5, "mempool"), 0u);
}

// Fewer than LOCK_DRAIN_SETTLE_PEERS handshaked peers: the first drain waits
// LOCK_DRAIN_SETTLE_SEC. A peer that leaves inside its drain does not count;
// the next peer is asked, and the requests are bounded.
TEST(DashCoinP2PLockDrain, settles_first_and_a_peer_leaving_frees_the_slot)
{
    DrainRig rig;
    rig.client.set_tx_pull(true);
    rig.client.set_lock_drain(true);
    rig.handshake_as(1, kFullBloom, 1000);
    rig.run_seconds(DrainClient::LOCK_DRAIN_SETTLE_SEC - 1);
    EXPECT_EQ(rig.count(1, "mempool"), 0u) << "one peer: the drain waits for others";
    rig.run_seconds(1);
    ASSERT_EQ(rig.count(1, "mempool"), 1u);

    rig.handshake_as(2, kFullBloom, 1000);
    rig.client.misbehaving_for_test(PoolRig::peer_key(1), 100);
    rig.run_seconds(1);   // peer 1 leaves; its drain does not count
    EXPECT_EQ(rig.client.lock_drains_done(), 0u);
    rig.run_seconds(1);
    EXPECT_EQ(rig.count(2, "mempool"), 1u) << "the next peer is asked";
    for (int n = 3; n <= 6; ++n) {
        rig.handshake_as(n, kFullBloom, 1000);
        rig.client.misbehaving_for_test(PoolRig::peer_key(n - 1), 100);
        rig.run_seconds(2);
    }
    EXPECT_EQ(rig.client.lock_drain_attempts(), DrainClient::LOCK_DRAIN_MAX_ATTEMPTS);
    EXPECT_EQ(rig.client.lock_drains_done(), 0u);
    size_t asked = 0;
    for (int n = 1; n <= 6; ++n) asked += rig.count(n, "mempool");
    EXPECT_EQ(asked, DrainClient::LOCK_DRAIN_MAX_ATTEMPTS) << "the requests are bounded";
}

// The drain's isdlock asks: a delivered one is not asked for again by the
// next drain; one not delivered when its peer leaves is; none of them takes
// a relay dedup slot, so a reply wider than the relay dedup evicts none of
// its entries.
TEST(DashCoinP2PLockDrain, undelivered_isdlocks_are_freed_when_the_peer_leaves)
{
    DrainRig rig;
    rig.client.set_tx_pull(true);
    rig.client.set_lock_drain(true);
    for (int n = 1; n <= 3; ++n) rig.handshake_as(n, kFullBloom, 1000);
    const uint256 relayed = hash_n(0x7601);
    rig.deliver(3, DrainRig::inv({{kClsig, relayed}}));   // a relay dedup entry
    ASSERT_TRUE(rig.client.inv_dedup().contains(kClsig, relayed));
    const size_t dedup_before = rig.client.inv_dedup().size();
    rig.run_seconds(1);
    ASSERT_EQ(rig.count(1, "mempool"), 1u);

    auto [m1, h1] = isdlock_msg(1);
    auto [m2, h2] = isdlock_msg(2);
    std::vector<std::pair<uint32_t, uint256>> wide{{kIsd, h1}, {kIsd, h2}};
    for (uint32_t i = 0; i < 2 * InvDedup::DEFAULT_CAPACITY; ++i)
        wide.emplace_back(kIsd, hash_n(0x02000000u + i));
    rig.deliver(1, DrainRig::inv(wide));
    EXPECT_EQ(rig.session(1)->lock_drain.isdlock_pulled, wide.size());
    EXPECT_TRUE(rig.client.inv_dedup().contains(kClsig, relayed))
        << "a wide reply must not evict the relay dedup";
    EXPECT_EQ(rig.client.inv_dedup().size(), dedup_before);

    rig.deliver(1, std::move(m1));   // h1 delivered, h2 and the rest not
    EXPECT_EQ(rig.session(1)->lock_drain.isdlock_delivered, 1u);
    EXPECT_EQ(rig.client.lock_drain_delivered_count(), 1u);
    rig.client.misbehaving_for_test(PoolRig::peer_key(1), 100);
    rig.run_seconds(DrainClient::LOCK_DRAIN_SETTLE_SEC);   // peer 1 leaves; peer 2 is asked next
    ASSERT_EQ(rig.count(2, "mempool"), 1u);
    EXPECT_EQ(rig.client.lock_drain_known_count(), 1u) << "only the delivered one stays known";

    const size_t mark = rig.written(2);
    rig.deliver(2, DrainRig::inv({{kIsd, h1}, {kIsd, h2}}));
    const std::vector<std::pair<uint32_t, uint256>> want{{kIsd, h2}};
    EXPECT_EQ(rig.asked(2, mark), want) << "the undelivered one is asked for again, the delivered one not";
    rig.deliver(2, std::move(m2));
    EXPECT_EQ(rig.session(2)->lock_drain.isdlock_delivered, 1u);
}

// tx invs a drain did not pull are watched: announced by a peer without an
// open drain, or received, they count as seen; otherwise, after
// LOCK_DRAIN_WATCH_SEC, as unseen.
TEST(DashCoinP2PLockDrain, counts_the_undrained_txs_seen_elsewhere)
{
    DrainRig rig;
    rig.client.set_tx_pull(true);
    rig.client.set_lock_drain(true);
    for (int n = 1; n <= 3; ++n) rig.handshake_as(n, kFullBloom, 1000);
    rig.run_seconds(1);
    ASSERT_EQ(rig.count(1, "mempool"), 1u);
    rig.deliver(1, DrainRig::inv({{kTx, hash_n(0x7701)}, {kTx, hash_n(0x7702)},
                                  {kDstx, hash_n(0x7703)}}));
    rig.deliver(3, DrainRig::inv({{kTx, hash_n(0x7701)}}));
    EXPECT_EQ(rig.client.lock_drain_skipped_seen_count(), 1u);
    rig.run_seconds(DrainClient::LOCK_DRAIN_WATCH_SEC);
    EXPECT_EQ(rig.client.lock_drain_skipped_unseen_count(), 2u);
    EXPECT_EQ(rig.client.lock_drain_skipped_unwatched_count(), 0u);
    EXPECT_NE(rig.client.tx_ingest_status().find("drain_tx_not_pulled=3 "), std::string::npos)
        << rig.client.tx_ingest_status();
}

// Not armed: no `mempool` is sent and every inv is handled as before.
TEST(DashCoinP2PLockDrain, off_by_default)
{
    DrainRig rig;
    rig.client.set_tx_pull(true);
    EXPECT_FALSE(rig.client.lock_drain_enabled());
    for (int n = 1; n <= 3; ++n) rig.handshake_as(n, kFullBloom, 1000);
    rig.run_seconds(DrainClient::LOCK_DRAIN_SETTLE_SEC + 1);
    for (int n = 1; n <= 3; ++n) EXPECT_EQ(rig.count(n, "mempool"), 0u);
    rig.deliver(1, DrainRig::inv({{kTx, hash_n(0x7801)}}));
    EXPECT_EQ(rig.client.tx_pull_sent_count(), 1u);
}

// The drain's traffic counters against the serialized messages of a
// Core-shaped reply: N pool txs, L of them locked (an ISDLOCK inv each), one
// ChainLock inv; then the L locks it asked for, two inputs each.
TEST(DashCoinP2PLockDrain, counts_the_reply_traffic_in_wire_bytes)
{
    DrainRig rig;
    rig.client.set_tx_pull(true);
    rig.client.set_lock_drain(true);
    for (int n = 1; n <= 3; ++n) rig.handshake_as(n, kFullBloom, 1000);
    rig.run_seconds(1);
    ASSERT_EQ(rig.count(1, "mempool"), 1u);
    const auto& sent = rig.wrote[PoolRig::peer_key(1)];
    ASSERT_GE(sent.size(), 2u);
    EXPECT_EQ(sent[sent.size() - 2].cmd, "mempool");
    EXPECT_EQ(sent[sent.size() - 2].payload, 0u) << "`mempool` has no payload";
    EXPECT_EQ(sent.back().cmd, "ping") << "a ping right after it";

    constexpr uint32_t N = 300, L = 270;
    std::vector<std::pair<uint32_t, uint256>> reply;
    for (uint32_t i = 0; i < N; ++i) {
        reply.emplace_back(kTx, hash_n(0x02000000u + i));
        if (i < L) reply.emplace_back(kIsd, hash_n(0x03000000u + i));
    }
    reply.emplace_back(kClsig, hash_n(0x04000000u));
    auto inv = DrainRig::inv(reply);
    PackStream ps = inv->m_data;
    const uint64_t inv_payload = ps.get_span().size();
    const size_t mark = rig.written(1);
    rig.deliver(1, std::move(inv));

    const auto& d = rig.session(1)->lock_drain;
    EXPECT_EQ(inv_payload, 3u + 36u * (N + L + 1));
    EXPECT_EQ(d.inv_bytes, 24u + inv_payload);
    // The clsig's own getdata (normal path) first, then the drain's one.
    ASSERT_EQ(rig.written(1), mark + 2);
    const auto& getdata = rig.wrote[PoolRig::peer_key(1)][mark + 1];
    EXPECT_EQ(getdata.cmd, "getdata");
    EXPECT_EQ(getdata.items.size(), L);
    EXPECT_EQ(d.getdata_bytes, 24u + getdata.payload);

    uint64_t lock_bytes = 0;
    for (uint32_t i = 0; i < L; ++i) {
        std::vector<p2p::GovOutPoint> in(2);
        in[0].hash = hash_n(0x05000000u + i);
        in[0].index = 0;
        in[1].hash = hash_n(0x06000000u + i);
        in[1].index = 1;
        auto m = p2p::message_isdlock::make_raw(uint8_t{1}, in, hash_n(0x02000000u + i),
                                                hash_n(0x0c), std::vector<uint8_t>(96, 0xab));
        PackStream mp = m->m_data;
        lock_bytes += 24 + mp.get_span().size();
        rig.deliver(1, std::move(m));
    }
    EXPECT_EQ(d.locks_received, L);
    EXPECT_EQ(d.lock_bytes, lock_bytes);
    EXPECT_EQ(lock_bytes, uint64_t{L} * (24 + 1 + 1 + 72 + 32 + 32 + 96));
    // N=300, L=270: inv 20,583 B, getdata 9,747 B, locks 69,660 B.
    EXPECT_EQ(d.inv_bytes, 20'583u);
    EXPECT_EQ(d.getdata_bytes, 9'747u);
    EXPECT_EQ(d.lock_bytes, 69'660u);
}

// The reply starts only after the pong that answers the ping sent right after
// `mempool`: Dash Core keeps sending relayed tx invs while the request waits
// behind the peer's getdata requests (net_processing.cpp:5899-5915@v24.0.5).
// A tx inv before that pong starts no tail.
TEST(DashCoinP2PLockDrain, the_reply_starts_only_after_the_pong)
{
    DrainRig rig;
    rig.client.set_tx_pull(true);
    rig.client.set_lock_drain(true);
    for (int n = 1; n <= 3; ++n) rig.handshake_as(n, kFullBloom, 1000);
    rig.run_seconds(1);
    ASSERT_EQ(rig.count(1, "mempool"), 1u);
    ASSERT_EQ(rig.count(1, "ping"), 1u);
    const int64_t started = rig.fake_now;

    rig.deliver(1, DrainRig::inv({{kTx, hash_n(0x7901)}, {kClsig, hash_n(0x7902)}}));   // relayed
    EXPECT_EQ(rig.session(1)->lock_drain.reply_at, 0) << "before the pong: not the reply";
    rig.fake_now = started + DrainClient::LOCK_DRAIN_TAIL_SEC + DrainClient::LOCK_DRAIN_QUIET_SEC + 5;
    rig.client.tick_for_test();
    ASSERT_TRUE(rig.session(1)->lock_drain.active) << "no tail started";
    rig.deliver(1, p2p::message_pong::make_raw(rig.last_ping.at(PoolRig::peer_key(1)) ^ 2u));
    EXPECT_FALSE(rig.session(1)->lock_drain.pong_seen) << "another nonce";

    rig.pong(1);
    EXPECT_TRUE(rig.session(1)->lock_drain.pong_seen);
    const int64_t reply = rig.fake_now;
    rig.deliver(1, DrainRig::inv({{kTx, hash_n(0x7903)}, {kClsig, hash_n(0x7904)}}));
    EXPECT_EQ(rig.session(1)->lock_drain.reply_at, reply);
    EXPECT_EQ(rig.client.tx_pull_sent_count(), 0u);
    rig.fake_now = reply + DrainClient::LOCK_DRAIN_TAIL_SEC;
    rig.client.tick_for_test();
    EXPECT_FALSE(rig.session(1)->lock_drain.active);
}

// The drain waits for the lock checker (set_lock_drain_ready_fn), and starts
// LOCK_DRAIN_READY_WAIT_SEC after the first handshake in any case.
TEST(DashCoinP2PLockDrain, waits_for_the_lock_checker)
{
    for (const bool becomes_ready : {true, false}) {
        SCOPED_TRACE(becomes_ready ? "ready later" : "never ready");
        DrainRig rig;
        rig.client.set_tx_pull(true);
        rig.client.set_lock_drain(true);
        bool ready = false;
        int asked = 0;
        rig.client.set_lock_drain_ready_fn([&] { ++asked; return ready; });
        const int64_t first = rig.fake_now;
        for (int n = 1; n <= 3; ++n) rig.handshake_as(n, kFullBloom, 1000);
        rig.run_seconds(DrainClient::LOCK_DRAIN_SETTLE_SEC + 20);
        EXPECT_GT(asked, 0);
        for (int n = 1; n <= 3; ++n) EXPECT_EQ(rig.count(n, "mempool"), 0u) << "the checker is not ready";
        if (becomes_ready) {
            ready = true;
            rig.run_seconds(1);
            EXPECT_EQ(rig.count(1, "mempool"), 1u);
        } else {
            rig.run_seconds(first + DrainClient::LOCK_DRAIN_READY_WAIT_SEC - 1 - rig.fake_now);
            EXPECT_EQ(rig.count(1, "mempool"), 0u);
            rig.run_seconds(1);
            EXPECT_EQ(rig.count(1, "mempool"), 1u) << "the drain runs after the longest wait";
        }
    }
}

// The lock checker reads the median start height of the handshaked peers: the
// middle one for an odd count, the lower middle one for an even count.
TEST(DashCoinP2PLockDrain, median_peer_height_is_the_lower_middle)
{
    DrainRig rig;
    EXPECT_EQ(rig.client.median_peer_start_height(), 0u) << "no peer";
    rig.handshake_as(1, kFullBloom, 1000);
    rig.handshake_as(2, kFullBloom, 999'999);
    EXPECT_EQ(rig.client.median_peer_start_height(), 1000u) << "two peers: the lower middle one";
    rig.handshake_as(3, kFullBloom, 1001);
    EXPECT_EQ(rig.client.median_peer_start_height(), 1001u);
    EXPECT_EQ(rig.client.best_peer_height(), 999'999u) << "the highest announced";
}

// A peer announcing start height 0 is left out of the median.
TEST(DashCoinP2PLockDrain, median_peer_height_leaves_out_a_peer_announcing_zero)
{
    DrainRig rig;
    rig.handshake_as(1, kFullBloom, 0);
    EXPECT_EQ(rig.client.median_peer_start_height(), 0u) << "only a peer announcing 0: none";
    rig.handshake_as(2, kFullBloom, 1000);
    EXPECT_EQ(rig.client.median_peer_start_height(), 1000u) << "two peers, one announcing 0";
    rig.handshake_as(3, kFullBloom, 1002);
    EXPECT_EQ(rig.client.median_peer_start_height(), 1000u) << "the lower middle of 1000 and 1002";
}

// Tip-change SECOND carrier (orphan h=2584571, 2026-12-07). The tip-change
// getmnlistd goes to the primary; when the primary does not have the block yet
// it never answers. send_getmnlistd_second() asks one more peer at the same
// moment, never the primary, and only for an incremental (non-ZERO base) ask.
TEST(DashTipSml, tip_getmnlistd_second_ask_goes_to_a_peer_other_than_the_primary)
{
    PoolRig rig;
    rig.handshake_services(1, SVC_FULL);   // primary (first handshaked)
    rig.handshake_services(2, SVC_FULL);
    rig.handshake_services(3, SVC_FULL);
    ASSERT_EQ(rig.client.handshaked_peer_count(), 3u);

    const uint256 base = hash_n(7100);
    for (int round = 0; round < 6; ++round) {
        std::vector<uint64_t> before;
        for (int i = 1; i <= 3; ++i) before.push_back(rig.session(i)->msgs_sent);
        const uint256 tip = hash_n(7200 + round);
        rig.client.send_getmnlistd(base, tip, dash::coin::AskPurpose::Tip);
        const std::string second = rig.client.send_getmnlistd_second(base, tip);

        EXPECT_EQ(rig.session(1)->msgs_sent - before[0], 1u)
            << "round " << round << ": the primary gets exactly the first ask";
        ASSERT_FALSE(second.empty()) << "round " << round << ": a second peer must be asked";
        EXPECT_NE(second, PoolRig::peer_key(1))
            << "round " << round << ": the second ask must not go to the primary";
        EXPECT_EQ((rig.session(2)->msgs_sent - before[1])
                      + (rig.session(3)->msgs_sent - before[2]), 1u)
            << "round " << round << ": exactly one non-primary peer is asked";
    }
}

TEST(DashTipSml, tip_getmnlistd_second_ask_skips_full_list_and_lone_primary)
{
    PoolRig rig;
    rig.handshake_services(1, SVC_FULL);   // primary
    rig.handshake_services(2, SVC_FULL);

    // A ZERO base asks for the whole list: never sent twice.
    const uint64_t p2_before = rig.session(2)->msgs_sent;
    EXPECT_TRUE(rig.client.send_getmnlistd_second(uint256::ZERO, hash_n(7300)).empty());
    EXPECT_EQ(rig.session(2)->msgs_sent, p2_before);

    // One other peer: it gets the second ask every time, also when it was the
    // last carrier (the rotating picker would skip it and land on the primary).
    for (int round = 0; round < 3; ++round) {
        const uint64_t p1 = rig.session(1)->msgs_sent;
        const uint64_t p2 = rig.session(2)->msgs_sent;
        EXPECT_EQ(rig.client.send_getmnlistd_second(hash_n(7400), hash_n(7410 + round)),
                  PoolRig::peer_key(2)) << "round " << round;
        EXPECT_EQ(rig.session(1)->msgs_sent, p1) << "round " << round;
        EXPECT_EQ(rig.session(2)->msgs_sent, p2 + 1u) << "round " << round;
    }

    // Only the primary is up: no second ask (it already has the first one).
    PoolRig lone;
    lone.handshake_services(1, SVC_FULL);
    const uint64_t p1_before = lone.session(1)->msgs_sent;
    EXPECT_TRUE(lone.client.send_getmnlistd_second(hash_n(7301), hash_n(7302)).empty());
    EXPECT_EQ(lone.session(1)->msgs_sent, p1_before);
}

// The peer that announced the block holds it, so it gets the second ask ahead
// of the rotation; an announcement by the primary falls back to the rotation.
TEST(DashTipSml, tip_getmnlistd_second_ask_prefers_the_block_announcer)
{
    PoolRig rig;
    rig.handshake_services(1, SVC_FULL);   // primary
    rig.handshake_services(2, SVC_FULL);
    rig.handshake_services(3, SVC_FULL);
    rig.handshake_services(4, SVC_FULL);

    for (int round = 0; round < 4; ++round) {
        const uint256 tip = hash_n(7500 + round);
        rig.client.record_block_announcer_for_test(tip, PoolRig::peer_key(3));
        EXPECT_EQ(rig.client.send_getmnlistd_second(hash_n(7499), tip), PoolRig::peer_key(3))
            << "round " << round << ": the announcer must be asked, not the next in rotation";
    }

    const uint256 own = hash_n(7600);
    rig.client.record_block_announcer_for_test(own, PoolRig::peer_key(1));
    const std::string k = rig.client.send_getmnlistd_second(hash_n(7499), own);
    EXPECT_FALSE(k.empty());
    EXPECT_NE(k, PoolRig::peer_key(1)) << "an announcing primary never gets the second ask";
}

// The second ask must not take over the "last carrier" slot: a later re-ask
// strikes the carrier of the rotating (fold) ask that stayed silent, never the
// peer that only got the extra tip ask.
TEST(DashTipSml, reask_strikes_the_fold_carrier_not_the_second_tip_peer)
{
    PoolRig rig;
    rig.handshake_services(1, SVC_FULL);   // primary
    rig.handshake_services(2, SVC_FULL);
    rig.handshake_services(3, SVC_FULL);

    const std::string x = rig.client.select_stateful_peer_key_for_test();  // fold carrier
    ASSERT_FALSE(x.empty());
    const std::string y = rig.client.send_getmnlistd_second(hash_n(7700), hash_n(7701));
    ASSERT_FALSE(y.empty());
    ASSERT_NE(x, y);

    rig.client.send_getmnlistd_reask(hash_n(7700), hash_n(7702), dash::coin::AskPurpose::Tip);
    EXPECT_EQ(rig.client.bulk_nonserver_strikes_for_test(x), 1)
        << "the silent fold carrier is the one struck";
    EXPECT_EQ(rig.client.bulk_nonserver_strikes_for_test(y), 0)
        << "the second tip peer must not be struck for the fold's silence";
}

// A tip ask sent again (the timeout re-ask) goes to a carrier not asked for
// that block yet: the full list ask after a wipe goes to the primary, and its
// repeat must not go back to it when it stayed silent.
TEST(DashTipSml, tip_reask_goes_to_a_peer_not_asked_for_that_block)
{
    using dash::coin::AskPurpose;
    PoolRig rig;
    rig.handshake_services(1, SVC_FULL);   // primary
    rig.handshake_services(2, SVC_FULL);
    rig.handshake_services(3, SVC_FULL);
    const auto& book = rig.client.tip_ask_book();
    const uint256 t = hash_n(7900);

    rig.client.send_getmnlistd(uint256::ZERO, t, AskPurpose::Tip);
    ASSERT_TRUE(book.has_ask(t, PoolRig::peer_key(1)));
    ASSERT_EQ(book.ask_count(), 1u);

    rig.client.send_getmnlistd_reask(uint256::ZERO, t, AskPurpose::Tip);
    EXPECT_EQ(book.ask_count(), 2u) << "the repeat went to a peer not asked before";
    rig.client.send_getmnlistd_reask(uint256::ZERO, t, AskPurpose::Tip);
    EXPECT_EQ(book.ask_count(), 3u);
    for (int i = 1; i <= 3; ++i)
        EXPECT_TRUE(book.has_ask(t, PoolRig::peer_key(i))) << "peer " << i;

    // Every carrier was asked: the repeat still goes out.
    const uint64_t before = rig.client.total_msgs_sent();
    rig.client.send_getmnlistd_reask(uint256::ZERO, t, AskPurpose::Tip);
    EXPECT_EQ(rig.client.total_msgs_sent() - before, 1u);
}

// The first repeats of a full list ask for an empty list do not strike the
// carrier asked last; the striking re-ask does. Both go to a carrier not yet
// asked for that block.
TEST(DashTipSml, empty_list_reask_without_strike_leaves_the_carrier)
{
    using dash::coin::AskPurpose;
    PoolRig rig;
    rig.handshake_services(1, SVC_FULL);   // primary
    rig.handshake_services(2, SVC_FULL);
    rig.handshake_services(3, SVC_FULL);
    const auto& book = rig.client.tip_ask_book();
    const uint256 t = hash_n(7950);

    const std::string x = rig.client.select_stateful_peer_key_for_test();
    ASSERT_FALSE(x.empty());
    rig.client.send_getmnlistd_reask_no_strike(uint256::ZERO, t);
    rig.client.send_getmnlistd_reask_no_strike(uint256::ZERO, t);
    for (int i = 1; i <= 3; ++i)
        EXPECT_EQ(rig.client.bulk_nonserver_strikes_for_test(PoolRig::peer_key(i)), 0)
            << "attempts 1 and 2 strike nobody (peer " << i << ")";
    EXPECT_EQ(book.ask_count(), 2u) << "each repeat went to a carrier not asked before";

    // From attempt 3 the maintainer sends the striking re-ask: the carrier
    // asked last (the second repeat's) is struck once.
    rig.client.send_getmnlistd_reask(uint256::ZERO, t, AskPurpose::Tip);
    int struck = 0;
    for (int i = 1; i <= 3; ++i)
        struck += rig.client.bulk_nonserver_strikes_for_test(PoolRig::peer_key(i));
    EXPECT_EQ(struck, 1) << "attempt 3 strikes one carrier";
}

// Only a getmnlistd sent for the tip feed (AskPurpose::Tip) is recorded in
// the tip ask book. A historical ask (member-set, fold or anchor snapshot) is
// written to the peer and not recorded, through every send function.
TEST(DashTipSml, only_tip_getmnlistd_asks_enter_the_tip_ask_book)
{
    using dash::coin::AskPurpose;
    PoolRig rig;
    rig.handshake_services(1, SVC_FULL);   // primary
    rig.handshake_services(2, SVC_FULL);
    rig.handshake_services(3, SVC_FULL);
    const auto sent = [&] {
        uint64_t n = 0;
        for (int i = 1; i <= 3; ++i) n += rig.session(i)->msgs_sent;
        return n;
    };
    const auto& book = rig.client.tip_ask_book();
    ASSERT_EQ(book.ask_count(), 0u);

    uint64_t before = sent();
    rig.client.send_getmnlistd(uint256::ZERO, hash_n(7801), AskPurpose::Historical);
    rig.client.send_getmnlistd_rotating(uint256::ZERO, hash_n(7802), AskPurpose::Historical);
    rig.client.send_getmnlistd_reask(uint256::ZERO, hash_n(7802), AskPurpose::Historical);
    EXPECT_GE(sent() - before, 3u) << "the three historical asks were written";
    EXPECT_EQ(book.ask_count(), 0u) << "a historical ask is not a tip ask";

    before = sent();
    const uint256 base = hash_n(7810);
    rig.client.send_getmnlistd(base, hash_n(7811), AskPurpose::Tip);
    EXPECT_TRUE(book.has_ask(hash_n(7811), PoolRig::peer_key(1)))
        << "the tip ask to the primary is recorded";
    const std::string second = rig.client.send_getmnlistd_second(base, hash_n(7811));
    ASSERT_FALSE(second.empty());
    EXPECT_TRUE(book.has_ask(hash_n(7811), second)) << "the second tip ask is recorded";
    rig.client.send_getmnlistd_rotating(base, hash_n(7812), AskPurpose::Tip);
    rig.client.send_getmnlistd_reask(base, hash_n(7813), AskPurpose::Tip);
    rig.client.send_getmnlistd_reask_refused(base, hash_n(7814), PoolRig::peer_key(2));
    EXPECT_GE(sent() - before, 5u);
    EXPECT_EQ(book.ask_count(), 5u) << "every tip ask is recorded";
    EXPECT_EQ(book.target_count(), 4u);
}

// A historical ask answered twice by the peer that was asked. The consumer
// claims the first reply and drops its await (as the quorum member source
// does), so the second copy reaches the tip feed. It arrives there as not
// solicited: the historical ask was never a tip ask. A tip ask is the
// control: its first reply is solicited, a second copy is not.
TEST(DashTipSml, second_copy_of_a_historical_reply_is_unsolicited_on_the_tip_feed)
{
    using dash::coin::AskPurpose;
    using dash::coin::vendor::CSimplifiedMNListDiff;
    PoolRig rig;
    rig.handshake_services(1, SVC_FULL);   // primary
    rig.handshake_services(2, SVC_FULL);

    const uint256 old_block = hash_n(7820);
    bool awaiting = true;
    rig.client.add_historical_mnlistdiff_filter(
        [&](const CSimplifiedMNListDiff& d) {
            if (!awaiting || d.blockHash != old_block) return false;
            awaiting = false;
            return true;
        });
    std::vector<dash::coin::TipDiffContext> fed;
    rig.coin_state.new_mnlistdiff.subscribe(
        [&](const CSimplifiedMNListDiff&) {
            fed.push_back(rig.client.current_tip_diff_context());
        });

    const uint64_t p1 = rig.session(1)->msgs_sent;
    rig.client.send_getmnlistd(uint256::ZERO, old_block, AskPurpose::Historical);
    ASSERT_EQ(rig.session(1)->msgs_sent, p1 + 1u) << "the ask went to the primary";
    EXPECT_EQ(rig.client.tip_ask_book().ask_count(), 0u);

    CSimplifiedMNListDiff reply;   // ZERO base
    reply.blockHash = old_block;
    rig.deliver(1, p2p::message_mnlistdiff::make_raw(reply));
    EXPECT_FALSE(awaiting) << "the historical consumer claimed the first reply";
    EXPECT_TRUE(fed.empty()) << "a claimed reply does not reach the tip feed";
    rig.deliver(1, p2p::message_mnlistdiff::make_raw(reply));
    ASSERT_EQ(fed.size(), 1u) << "the second copy reaches the tip feed";
    EXPECT_EQ(fed[0].peer_key, PoolRig::peer_key(1));
    EXPECT_FALSE(fed[0].solicited) << "a historical ask does not make a tip diff solicited";

    const uint256 tip = hash_n(7821);
    rig.client.send_getmnlistd(uint256::ZERO, tip, AskPurpose::Tip);
    CSimplifiedMNListDiff tip_reply;
    tip_reply.blockHash = tip;
    rig.deliver(1, p2p::message_mnlistdiff::make_raw(tip_reply));
    rig.deliver(1, p2p::message_mnlistdiff::make_raw(tip_reply));
    ASSERT_EQ(fed.size(), 3u);
    EXPECT_TRUE(fed[1].solicited) << "the reply to a tip ask is solicited";
    EXPECT_FALSE(fed[2].solicited) << "one ask covers one reply";
}

namespace {

// Puts the process-wide K-carrier fan-out flag and width
// (fresh_datum_race_enabled / fresh_datum_race_k) and the getmnlistd tracker
// flag back as they were when the test ends.
struct GetmnlistdFlagsGuard
{
    bool fanout  = dash::coin::fresh_datum_race_enabled();
    int  k       = dash::coin::fresh_datum_race_k();
    bool tracker = dash::coin::embedded_getmnlistd_tracker_enabled();
    ~GetmnlistdFlagsGuard()
    {
        dash::coin::set_fresh_datum_race_enabled(fanout);
        dash::coin::set_fresh_datum_race_k(k);
        dash::coin::set_embedded_getmnlistd_tracker_enabled(tracker);
    }
};

// Full attach + version/verack for a peer at `addr`, advertising SVC_FULL.
void handshake_full_at(PoolRig& rig, const NetService& addr)
{
    rig.client.attach_peer_for_test(addr);
    rig.client.handle(rig.version_msg(1000, "/Dash Core:21.1.0/", SVC_FULL), addr);
    rig.client.handle(p2p::message_verack::make_raw(), addr);
}

uint64_t msgs_sent_to(const PoolRig& rig, const std::vector<std::string>& keys)
{
    uint64_t n = 0;
    for (const auto& key : keys)
        if (const PeerSession* s = rig.client.peer_session(key)) n += s->msgs_sent;
    return n;
}

} // namespace

// The two re-ask send paths other than the single rotating carrier record a
// Tip ask for every carrier they write to, and nothing for a historical
// re-ask:
//   * the K-carrier fan-out (race_getmnlistd; fresh_datum_race_enabled on,
//     K = 2), three peers in three /16 groups: every re-ask goes to two of
//     them;
//   * the slot tracker (reask_via_tracker; tracker flag on, fan-out off, so
//     K = 1): every re-ask goes to one capable peer.
TEST(DashTipSml, fanout_and_tracker_reasks_record_tip_asks_only)
{
    using dash::coin::AskPurpose;
    GetmnlistdFlagsGuard flags;
    {   // K-carrier fan-out
        PoolRig rig;
        const std::vector<NetService> addrs{PoolRig::peer_addr(1),
                                            NetService{std::string("198.51.100.1"), 19999},
                                            NetService{std::string("203.0.113.1"), 19999}};
        std::vector<std::string> keys;
        for (const auto& a : addrs) {
            handshake_full_at(rig, a);
            keys.push_back(a.to_string());
        }
        ASSERT_EQ(rig.client.handshaked_peer_count(), 3u);
        dash::coin::set_fresh_datum_race_enabled(true);
        dash::coin::set_fresh_datum_race_k(2);
        ASSERT_EQ(dash::coin::fresh_datum_race_width(), 2);
        const auto& book = rig.client.tip_ask_book();

        uint64_t before = msgs_sent_to(rig, keys);
        rig.client.send_getmnlistd_reask(uint256::ZERO, hash_n(7850), AskPurpose::Historical);
        EXPECT_EQ(msgs_sent_to(rig, keys) - before, 2u)
            << "the historical re-ask goes to two peers";
        EXPECT_EQ(book.ask_count(), 0u) << "a historical re-ask is not a tip ask";

        const uint256 base = hash_n(7851);
        before = msgs_sent_to(rig, keys);
        rig.client.send_getmnlistd_reask(base, hash_n(7852), AskPurpose::Tip);
        rig.client.send_getmnlistd_reask_refused(base, hash_n(7853), std::string());
        EXPECT_EQ(msgs_sent_to(rig, keys) - before, 4u)
            << "each tip re-ask goes to two peers";
        EXPECT_EQ(book.ask_count(), 4u) << "every tip ask of the fan-out is recorded";
        EXPECT_EQ(book.target_count(), 2u);
        size_t asked = 0;
        for (const auto& key : keys) asked += book.has_ask(hash_n(7852), key) ? 1u : 0u;
        EXPECT_EQ(asked, 2u);
    }
    for (const AskPurpose purpose : {AskPurpose::Historical, AskPurpose::Tip}) {
        SCOPED_TRACE(purpose == AskPurpose::Tip ? "tracker, tip re-ask"
                                                : "tracker, historical re-ask");
        PoolRig rig;
        rig.handshake_services(1, SVC_FULL);   // primary
        rig.handshake_services(2, SVC_FULL);
        rig.handshake_services(3, SVC_FULL);
        dash::coin::set_fresh_datum_race_enabled(false);
        dash::coin::set_embedded_getmnlistd_tracker_enabled(true);
        ASSERT_EQ(dash::coin::fresh_datum_race_width(), 1);
        const std::vector<std::string> keys{PoolRig::peer_key(1), PoolRig::peer_key(2),
                                            PoolRig::peer_key(3)};
        const uint64_t before = msgs_sent_to(rig, keys);
        rig.client.send_getmnlistd_reask(hash_n(7860), hash_n(7861), purpose);
        EXPECT_EQ(msgs_sent_to(rig, keys) - before, 1u) << "the tracker asks one capable peer";
        EXPECT_EQ(rig.client.tip_ask_book().ask_count(), purpose == AskPurpose::Tip ? 1u : 0u);
        dash::coin::set_embedded_getmnlistd_tracker_enabled(false);
    }
}

// The refusal re-ask strikes the peer whose reply was refused (the key the
// maintainer passes), not the last stateful carrier. An empty key strikes
// nobody.
TEST(DashTipSml, refusal_reask_strikes_the_refused_peer_not_the_last_carrier)
{
    PoolRig rig;
    rig.handshake_services(1, SVC_FULL);   // primary
    rig.handshake_services(2, SVC_FULL);
    rig.handshake_services(3, SVC_FULL);

    rig.client.send_getmnlistd_reask_refused(hash_n(7870), hash_n(7871), std::string());
    for (int i = 1; i <= 3; ++i)
        EXPECT_EQ(rig.client.bulk_nonserver_strikes_for_test(PoolRig::peer_key(i)), 0)
            << "an empty key strikes nobody (peer " << i << ")";

    const std::string last = rig.client.select_stateful_peer_key_for_test();
    ASSERT_FALSE(last.empty());
    const std::string refused =
        last == PoolRig::peer_key(2) ? PoolRig::peer_key(3) : PoolRig::peer_key(2);
    rig.client.send_getmnlistd_reask_refused(hash_n(7870), hash_n(7872), refused);
    EXPECT_EQ(rig.client.bulk_nonserver_strikes_for_test(refused), 1)
        << "the peer whose reply was refused is struck";
    EXPECT_EQ(rig.client.bulk_nonserver_strikes_for_test(last), 0)
        << "the last stateful carrier is not struck for another peer's reply";
}

// ══════════════════════════════════════════════════════════════════════════
// OUTBOUND SERVICE FLAGS — Dash Core VERSION HasAllDesirableServiceFlags
// ══════════════════════════════════════════════════════════════════════════
//
// Oracle: Dash Core v24.0.2.
//   net_processing.cpp:3972-3977  ExpectServicesFromConn() &&
//                                 !HasAllDesirableServiceFlags -> fDisconnect
//   net.h:939-949                 ExpectServicesFromConn: false for inbound,
//                                 manual and feeler connections
//   protocol.cpp:12               g_initial_block_download_completed(false)
//   protocol.cpp:252-257          GetDesirableServiceFlags
//   protocol.cpp:259-261          SetServiceFlagsIBDCache
//   protocol.h:383-386            HasAllDesirableServiceFlags
//   net_processing.cpp:2281       UpdatedBlockTip: SetServiceFlagsIBDCache(!fInitialDownload)
//   net_processing.cpp:3944-3948  a redundant version is logged and ignored
//   net_processing.cpp:4186-4190  a message before the version is logged and ignored
//   net_processing.cpp:4194-4199  a redundant verack is ignored
//
// Like Dash Core, an outbound peer that is not a manual connection and does
// not offer the desirable services is disconnected at its version: no
// verack, flagged, counted, and its address is held off the dial plan. In the
// initial block download that means NODE_NETWORK; after it, NODE_NETWORK or
// NODE_NETWORK_LIMITED. A protected peer (pinned key, loopback, private LAN)
// is our manual connection and is kept. elect_primary() prefers a peer that
// can serve blocks. The PoolRig addresses (192.0.2.x) are not protected, and
// PoolRig stands for a node past its initial block download.

namespace {

constexpr uint64_t kSvcBloomOnly = 1u << 2;   // NODE_BLOOM: no block service

struct ServiceRig : PoolRig
{
    std::map<std::string, std::vector<std::string>> wrote;   // per peer: commands, in order
    int height_callbacks{0};

    ServiceRig()
    {
        use_fake_clock();
        client.set_max_peers(8);
        client.set_write_tap_for_test([this](const std::string& k, const RawMessage& m) {
            wrote[k].push_back(m.m_command);
        });
        client.set_on_peer_height([this](uint32_t) { ++height_callbacks; });
    }
    /// attach + version + verack for a peer at `a` advertising `services`.
    void handshake_at(const NetService& a, uint64_t services, uint32_t height = 1000)
    {
        client.attach_peer_for_test(a);
        client.handle(version_msg(height, "/Dash Core:24.0.5/", services), a);
        client.handle(p2p::message_verack::make_raw(), a);
    }
    size_t count(const NetService& a, const std::string& cmd) const
    {
        const auto it = wrote.find(a.to_string());
        if (it == wrote.end()) return 0;
        return static_cast<size_t>(std::count(it->second.begin(), it->second.end(), cmd));
    }
    bool handshaked(const NetService& a) const
    {
        const PeerSession* s = client.peer_session(a.to_string());
        return s && s->handshake.complete();
    }
    bool is_primary(const NetService& a) const
    {
        const PeerSession* s = client.peer_session(a.to_string());
        return s && s->primary;
    }
    bool flagged(const NetService& a) const
    {
        return client.flagged_for_disconnect_for_test(a.to_string());
    }
};

/// The peer at `a` was kept: answered with one verack, handshaked, not
/// flagged, not counted, not on cooldown.
void expect_kept(const ServiceRig& rig, const NetService& a, const char* what)
{
    EXPECT_FALSE(rig.flagged(a)) << what;
    EXPECT_EQ(rig.count(a, "verack"), 1u) << what;
    EXPECT_TRUE(rig.handshaked(a)) << what;
    EXPECT_EQ(rig.client.no_block_service_disconnects(), 0u) << what;
    EXPECT_FALSE(rig.client.rotation_cooled_for_test(a.to_string())) << what;
}

/// A non-protected peer advertising `svc` (no block service) at its version.
void expect_no_block_service_disconnect(uint64_t svc)
{
    const std::string what = "services=" + std::to_string(svc);
    ServiceRig rig;
    const NetService a = PoolRig::peer_addr(1);
    rig.handshake_at(a, svc, /*height=*/5000);

    EXPECT_TRUE(rig.flagged(a)) << what;
    EXPECT_EQ(rig.count(a, "version"), 1u) << what << ": our own version went out at attach";
    EXPECT_EQ(rig.count(a, "verack"), 0u) << what << ": a peer without block service gets no verack";
    EXPECT_FALSE(rig.handshaked(a)) << what << ": its verack is dropped, the handshake never completes";
    EXPECT_FALSE(rig.is_primary(a)) << what;
    EXPECT_FALSE(rig.client.is_handshake_complete()) << what;
    EXPECT_EQ(rig.client.handshaked_peer_count(), 0u) << what;
    EXPECT_EQ(rig.client.no_block_service_disconnects(), 1u) << what;
    EXPECT_EQ(rig.client.best_peer_height(), 0u) << what << ": the height of a dropped peer is not used";
    EXPECT_EQ(rig.height_callbacks, 0) << what;

    // Held off the dial plan for the backoff, from the version on.
    EXPECT_TRUE(rig.client.rotation_cooled_for_test(a.to_string())) << what;
    const int64_t at = rig.fake_now;

    // The pool tick removes it; the cooldown outlives the session.
    rig.run_seconds(1);
    EXPECT_EQ(rig.client.peer_session(a.to_string()), nullptr) << what;
    EXPECT_EQ(rig.client.connected_peer_count(), 0u) << what;
    EXPECT_TRUE(rig.client.rotation_cooled_for_test(a.to_string())) << what;
    // 1800 s, as a number: the symbol alone would follow any change to it.
    EXPECT_EQ(CoinClient<dash::Config>::NO_BLOCK_SERVICE_BACKOFF_SEC, 1800) << what;
    rig.fake_now = at + 1800 - 1;
    EXPECT_TRUE(rig.client.rotation_cooled_for_test(a.to_string())) << what;
    rig.fake_now = at + 1800;
    EXPECT_FALSE(rig.client.rotation_cooled_for_test(a.to_string())) << what;

    // A peer that serves blocks is the first primary.
    const NetService b = PoolRig::peer_addr(2);
    rig.handshake_at(b, SVC_NETWORK);
    EXPECT_TRUE(rig.is_primary(b)) << what;
    EXPECT_EQ(rig.client.no_block_service_disconnects(), 1u) << what;
}

} // namespace

TEST(DashCoinP2PServiceFlags, outbound_peer_without_block_service_is_disconnected)
{
    expect_no_block_service_disconnect(0);
}

TEST(DashCoinP2PServiceFlags, outbound_peer_with_only_node_bloom_is_disconnected)
{
    expect_no_block_service_disconnect(kSvcBloomOnly);
}

TEST(DashCoinP2PServiceFlags, outbound_peer_with_only_node_network_limited_is_kept)
{
    ServiceRig rig;   // past the initial block download (PoolRig)
    ASSERT_TRUE(rig.client.initial_block_download_completed());
    const NetService a = PoolRig::peer_addr(1);
    rig.handshake_at(a, SVC_LIMITED_ONLY, /*height=*/5000);
    expect_kept(rig, a, "NODE_NETWORK_LIMITED only");
    EXPECT_TRUE(rig.is_primary(a));
    EXPECT_EQ(rig.client.best_peer_height(), 5000u);
    EXPECT_EQ(rig.height_callbacks, 1);
}

TEST(DashCoinP2PServiceFlags, outbound_peer_with_only_node_network_is_kept)
{
    ServiceRig rig;
    const NetService a = PoolRig::peer_addr(1);
    rig.handshake_at(a, SVC_NETWORK, /*height=*/5000);
    expect_kept(rig, a, "NODE_NETWORK only");
    EXPECT_TRUE(rig.is_primary(a));
    EXPECT_EQ(rig.client.best_peer_height(), 5000u);
}

TEST(DashCoinP2PServiceFlags, protected_peer_without_block_service_is_kept)
{
    {
        ServiceRig rig;   // operator-pinned (--coin-p2p-connect) key
        const NetService a = PoolRig::peer_addr(1);
        rig.client.set_protected_peer_keys({a.to_string()});
        rig.handshake_at(a, 0);
        expect_kept(rig, a, "pinned key");
        // The first answerable peer is still promoted.
        EXPECT_TRUE(rig.is_primary(a));
    }
    {
        ServiceRig rig;   // loopback
        const NetService a{"127.0.0.1", 19999};
        rig.handshake_at(a, 0);
        expect_kept(rig, a, "loopback");
        EXPECT_TRUE(rig.is_primary(a));
    }
    {
        ServiceRig rig;   // private LAN
        const NetService a{"10.0.0.1", 9999};
        rig.handshake_at(a, kSvcBloomOnly);
        expect_kept(rig, a, "private LAN");
    }
}

TEST(DashCoinP2PServiceFlags, elect_primary_prefers_a_block_serving_peer)
{
    ServiceRig rig;
    const NetService first   = PoolRig::peer_addr(1);   // the first primary
    const NetService pinned  = PoolRig::peer_addr(2);   // older, protected, no services
    const NetService serving = PoolRig::peer_addr(3);   // younger, NODE_NETWORK
    rig.client.set_protected_peer_keys({pinned.to_string()});
    rig.handshake_at(first, SVC_FULL);
    rig.handshake_at(pinned, 0);
    rig.handshake_at(serving, SVC_NETWORK);
    ASSERT_EQ(rig.client.handshaked_peer_count(), 3u);
    ASSERT_TRUE(rig.is_primary(first));

    rig.client.error(std::string("KAT: primary lost"), first);
    EXPECT_TRUE(rig.is_primary(serving))
        << "the oldest peer that can serve blocks takes over";
    EXPECT_FALSE(rig.is_primary(pinned))
        << "an older peer without block service is passed over";
    EXPECT_EQ(rig.client.peer_key(), serving.to_string());
}

TEST(DashCoinP2PServiceFlags, elect_primary_falls_back_to_the_oldest_when_none_serves_blocks)
{
    ServiceRig rig;
    const NetService first = PoolRig::peer_addr(1);
    const NetService older{"127.0.0.1", 19998};   // loopback: protected
    const NetService younger{"127.0.0.1", 19997};
    rig.handshake_at(first, SVC_FULL);
    rig.handshake_at(older, 0);
    rig.handshake_at(younger, 0);
    ASSERT_EQ(rig.client.handshaked_peer_count(), 3u);

    rig.client.error(std::string("KAT: primary lost"), first);
    EXPECT_TRUE(rig.is_primary(older))
        << "with no block-serving peer left, the oldest handshaked peer is primary";
    EXPECT_FALSE(rig.is_primary(younger));
    EXPECT_TRUE(rig.client.is_handshake_complete());
}

// ── (a) initial block download: GetDesirableServiceFlags ─────────────────
//
// protocol.cpp:12 starts the flag false. protocol.cpp:252-257: a peer that
// offers NODE_NETWORK_LIMITED needs only that once the initial block download
// is completed; every other peer needs NODE_NETWORK. protocol.h:383-386:
// HasAllDesirableServiceFlags = !(desirable & ~services).
TEST(DashCoinP2PServiceFlags, desirable_service_flags_follow_the_ibd_flag)
{
    boost::asio::io_context ioc;
    dash::interfaces::Node coin_state;
    dash::Config config("dash-coin-p2p-ibd-flag-kat");
    CoinClient<dash::Config> c(&ioc, &coin_state, &config, "IBD-FLAG-KAT");

    EXPECT_FALSE(c.initial_block_download_completed()) << "protocol.cpp:12: false at start";
    EXPECT_EQ(c.desirable_service_flags(0), SVC_NETWORK);
    EXPECT_EQ(c.desirable_service_flags(SVC_LIMITED_ONLY), SVC_NETWORK);
    EXPECT_EQ(c.desirable_service_flags(SVC_FULL), SVC_NETWORK);
    EXPECT_FALSE(c.has_all_desirable_service_flags(SVC_LIMITED_ONLY));
    EXPECT_FALSE(c.has_all_desirable_service_flags(SVC_LIMITED_ONLY | kSvcBloomOnly));
    EXPECT_TRUE(c.has_all_desirable_service_flags(SVC_NETWORK));
    EXPECT_TRUE(c.has_all_desirable_service_flags(SVC_FULL));
    EXPECT_FALSE(c.has_all_desirable_service_flags(kSvcBloomOnly));
    EXPECT_FALSE(c.has_all_desirable_service_flags(0));

    c.set_initial_block_download_completed(true);   // protocol.cpp:259-261
    EXPECT_TRUE(c.initial_block_download_completed());
    EXPECT_EQ(c.desirable_service_flags(0), SVC_NETWORK);
    EXPECT_EQ(c.desirable_service_flags(SVC_NETWORK), SVC_NETWORK);
    EXPECT_EQ(c.desirable_service_flags(SVC_LIMITED_ONLY), SVC_LIMITED_ONLY);
    EXPECT_EQ(c.desirable_service_flags(SVC_FULL), SVC_LIMITED_ONLY);
    EXPECT_TRUE(c.has_all_desirable_service_flags(SVC_LIMITED_ONLY));
    EXPECT_TRUE(c.has_all_desirable_service_flags(SVC_LIMITED_ONLY | kSvcBloomOnly));
    EXPECT_TRUE(c.has_all_desirable_service_flags(SVC_NETWORK));
    EXPECT_TRUE(c.has_all_desirable_service_flags(SVC_FULL));
    EXPECT_FALSE(c.has_all_desirable_service_flags(kSvcBloomOnly));
    EXPECT_FALSE(c.has_all_desirable_service_flags(0));
    EXPECT_EQ(CoinClient<dash::Config>::services_hex(SVC_LIMITED_ONLY), "00000400");
}

// In the initial block download (net_processing.cpp:3972-3977 with
// protocol.cpp:252-257 and the flag false): a NODE_NETWORK_LIMITED-only
// outbound peer is disconnected; NODE_NETWORK peers are kept, and so is a
// protected peer with NODE_NETWORK_LIMITED only (net.h:939-949).
TEST(DashCoinP2PServiceFlags, in_initial_block_download_a_limited_only_peer_is_disconnected)
{
    ServiceRig rig;
    rig.client.set_initial_block_download_completed(false);
    const NetService limited = PoolRig::peer_addr(1);
    const NetService network = PoolRig::peer_addr(2);
    const NetService both    = PoolRig::peer_addr(3);
    const NetService local{"127.0.0.1", 19999};

    rig.handshake_at(limited, SVC_LIMITED_ONLY, /*height=*/5000);
    EXPECT_TRUE(rig.flagged(limited));
    EXPECT_EQ(rig.count(limited, "verack"), 0u);
    EXPECT_FALSE(rig.handshaked(limited));
    EXPECT_FALSE(rig.is_primary(limited));
    EXPECT_EQ(rig.client.no_block_service_disconnects(), 1u);
    EXPECT_TRUE(rig.client.rotation_cooled_for_test(limited.to_string()));
    EXPECT_EQ(rig.client.best_peer_height(), 0u);

    rig.handshake_at(network, SVC_NETWORK);
    EXPECT_FALSE(rig.flagged(network));
    EXPECT_TRUE(rig.handshaked(network));
    EXPECT_TRUE(rig.is_primary(network));
    rig.handshake_at(both, SVC_FULL);
    EXPECT_FALSE(rig.flagged(both));
    EXPECT_TRUE(rig.handshaked(both));
    rig.handshake_at(local, SVC_LIMITED_ONLY);
    EXPECT_FALSE(rig.flagged(local)) << "a protected peer is exempt";
    EXPECT_TRUE(rig.handshaked(local));
    EXPECT_EQ(rig.client.no_block_service_disconnects(), 1u);
}

// After the initial block download (the flag set, protocol.cpp:259-261):
// NODE_NETWORK_LIMITED is enough; a peer without either flag is still
// disconnected.
TEST(DashCoinP2PServiceFlags, after_initial_block_download_a_limited_only_peer_is_kept)
{
    ServiceRig rig;
    rig.client.set_initial_block_download_completed(false);
    rig.client.set_initial_block_download_completed(true);
    const NetService limited = PoolRig::peer_addr(1);
    rig.handshake_at(limited, SVC_LIMITED_ONLY, /*height=*/5000);
    expect_kept(rig, limited, "NODE_NETWORK_LIMITED only, after IBD");
    EXPECT_TRUE(rig.is_primary(limited));
    EXPECT_EQ(rig.client.best_peer_height(), 5000u);

    const NetService none = PoolRig::peer_addr(2);
    rig.handshake_at(none, kSvcBloomOnly);
    EXPECT_TRUE(rig.flagged(none));
    EXPECT_EQ(rig.client.no_block_service_disconnects(), 1u);
}

// main_dash's header tip-changed callback, read from the shipped source. The
// body is the shared on_header_tip callback; HeaderChain runs it through the
// thin wrapper passed to header_chain->set_on_tip_changed(), and the startup
// tip event (startup_tip_event.hpp) runs it once directly. These helpers cut
// out the body and the wrapper, so the pins below read the code that runs on a
// tip change, not the wrapper around it.
namespace {
std::string read_main_dash()
{
    std::ifstream in(DASH_MAIN_SRC);
    EXPECT_TRUE(in.good()) << "cannot open " << DASH_MAIN_SRC;
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

constexpr const char* kTipBodyHead =
    "on_header_tip = std::make_shared<dash::coin::HeaderChain::TipChangedCallback>(";
constexpr const char* kTipWrapperHead = "header_chain->set_on_tip_changed(";
constexpr const char* kStatementEnd = "\n            });";

// [begin, end) of the statement that starts at `head`, or {npos, npos}.
std::pair<size_t, size_t> statement_at(const std::string& src, const char* head)
{
    const auto at = src.find(head);
    if (at == std::string::npos) return {std::string::npos, std::string::npos};
    const auto end = src.find(kStatementEnd, at);
    if (end == std::string::npos) return {std::string::npos, std::string::npos};
    return {at, end};
}
} // namespace

// main_dash feeds the flag the way PeerManagerImpl::UpdatedBlockTip does
// (net_processing.cpp:2281, SetServiceFlagsIBDCache(!fInitialDownload)): on
// every header tip change, from the latched HeaderChain::is_initial_block_
// download() (validation.cpp:1981-2003; its KATs are in
// test_dash_header_chain.cpp, DashHeaderChainIbd).
TEST(DashCoinP2PServiceFlags, main_dash_feeds_the_ibd_flag_on_every_header_tip_change)
{
    const std::string src = read_main_dash();

    const auto [at, end] = statement_at(src, kTipBodyHead);
    ASSERT_NE(at, std::string::npos) << "the tip-changed body is not on_header_tip";
    ASSERT_NE(end, std::string::npos);
    const std::string body = src.substr(at, end - at);
    EXPECT_NE(body.find("cp = coin_p2p.get()"), std::string::npos);
    EXPECT_NE(body.find("hc = header_chain.get()"), std::string::npos);
    EXPECT_NE(body.find(
                  "if (cp) cp->set_initial_block_download_completed(!hc->is_initial_block_download());"),
              std::string::npos)
        << "the tip-changed callback must feed !is_initial_block_download() to the coin client";

    // HeaderChain's callback is the wrapper, and the wrapper runs that body.
    const auto [w_at, w_end] = statement_at(src, kTipWrapperHead);
    ASSERT_NE(w_at, std::string::npos);
    ASSERT_NE(w_end, std::string::npos);
    const std::string wrapper = src.substr(w_at, w_end - w_at);
    EXPECT_NE(wrapper.find("cb = on_header_tip"), std::string::npos);
    EXPECT_NE(wrapper.find("(*cb)(old_tip, old_height, new_tip, new_height, branch_switch);"),
              std::string::npos)
        << "the header chain's tip-changed callback must run on_header_tip";
}

// main_dash sets the flag nowhere else: not at startup from HeaderChain::init()
// and not after the store loads. Dash Core's only SetServiceFlagsIBDCache
// caller is UpdatedBlockTip (net_processing.cpp:2281), which is sent only when
// blocks were connected (validation.cpp:3826 and 3833-3836); PeerManagerImpl
// has no InitializeCurrentBlockTip handler. The one writer is the
// on_header_tip body, and that body has two callers: the header chain's
// tip-changed wrapper, and the startup tip event (startup_tip_event.hpp),
// which runs it once when a restored leg lags the stored header tip.
TEST(DashCoinP2PServiceFlags, main_dash_sets_the_ibd_flag_only_on_a_header_tip_change)
{
    const std::string src = read_main_dash();

    const std::string setter = "set_initial_block_download_completed(";
    size_t setters = 0;
    for (auto at = src.find(setter); at != std::string::npos; at = src.find(setter, at + 1))
        ++setters;
    EXPECT_EQ(setters, 1u) << "the tip-changed callback is the only writer";

    const auto [cb, end] = statement_at(src, kTipBodyHead);
    ASSERT_NE(cb, std::string::npos);
    ASSERT_NE(end, std::string::npos);
    const auto set = src.find(setter);
    EXPECT_TRUE(cb < set && set < end) << "and that writer is inside the on_header_tip body";

    // The body's callers: the wrapper's (*cb)(...) and the startup tip
    // event's (*on_header_tip)(...), once each.
    const auto [w_at, w_end] = statement_at(src, kTipWrapperHead);
    ASSERT_NE(w_at, std::string::npos);
    ASSERT_NE(w_end, std::string::npos);
    EXPECT_NE(src.substr(w_at, w_end - w_at).find("(*cb)("), std::string::npos);
    const std::string direct = "(*on_header_tip)(";
    const auto first = src.find(direct);
    ASSERT_NE(first, std::string::npos);
    EXPECT_EQ(src.find(direct, first + 1), std::string::npos)
        << "the startup tip event is the only direct caller of on_header_tip";
    const auto check = src.rfind("auto startup_tip_check = [&]() {", first);
    ASSERT_NE(check, std::string::npos);
    const auto check_end = src.find("\n    };", check);
    ASSERT_NE(check_end, std::string::npos);
    EXPECT_GT(check_end, first) << "the direct call sits inside startup_tip_check";
}

// ── warm restart: the flag waits for the first header tip change ─────────
//
// A restarted process starts with the flag false (protocol.cpp:12), and only
// the on_header_tip body sets it (the two pins above): on a header tip change,
// or once from the startup tip event when a restored leg lags the stored tip. So after a restart, until
// the first header tip change, an outbound non-protected peer that offers
// only NODE_NETWORK_LIMITED is disconnected, even when the stored tip is fresh
// and HeaderChain::is_initial_block_download() would already answer false
// (DashHeaderChainIbd.WarmRestartOnAFreshStoredTipIsOutOfIbdAtTheFirstQuery).
// Dash Core behaves the same way (net_processing.cpp:2281; validation.cpp:3826
// and 3833-3836). Its hold on the dial plan ends when the flag is set: Dash
// Core skips such an address only while the flag is false (net.cpp:3255). A
// peer with neither flag stays held for the whole 1800 s.
TEST(DashCoinP2PServiceFlags, warm_restart_requires_node_network_until_the_first_tip_change)
{
    ServiceRig rig;
    rig.client.set_initial_block_download_completed(false);   // a new process
    // What main_dash's tip-changed callback does with the header chain's
    // is_initial_block_download() answer (pinned above).
    const auto on_header_tip_change = [&rig](bool initial_block_download) {
        rig.client.set_initial_block_download_completed(!initial_block_download);
    };

    // Before the first header tip change.
    const NetService limited = PoolRig::peer_addr(1);
    const NetService network = PoolRig::peer_addr(2);
    const NetService none    = PoolRig::peer_addr(4);
    rig.handshake_at(limited, SVC_LIMITED_ONLY, /*height=*/5000);
    EXPECT_TRUE(rig.flagged(limited)) << "NODE_NETWORK_LIMITED only, before the first tip change";
    EXPECT_EQ(rig.count(limited, "verack"), 0u);
    EXPECT_FALSE(rig.handshaked(limited));
    EXPECT_EQ(rig.client.no_block_service_disconnects(), 1u);
    const int64_t at = rig.fake_now;
    rig.handshake_at(none, kSvcBloomOnly);
    EXPECT_TRUE(rig.flagged(none)) << "neither NODE_NETWORK nor NODE_NETWORK_LIMITED";
    EXPECT_EQ(rig.client.no_block_service_disconnects(), 2u);
    rig.handshake_at(network, SVC_NETWORK, /*height=*/5000);
    EXPECT_FALSE(rig.flagged(network));
    EXPECT_TRUE(rig.handshaked(network));
    EXPECT_TRUE(rig.is_primary(network));

    // Both are held off the dial plan while the flag is false.
    rig.run_seconds(1);
    EXPECT_EQ(rig.client.peer_session(limited.to_string()), nullptr);
    EXPECT_EQ(rig.client.peer_session(none.to_string()), nullptr);
    rig.fake_now = at + 600;
    EXPECT_TRUE(rig.client.rotation_cooled_for_test(limited.to_string()));
    EXPECT_TRUE(rig.client.rotation_cooled_for_test(none.to_string()));

    // The first header tip change, on a tip within the max tip age.
    on_header_tip_change(/*initial_block_download=*/false);
    ASSERT_TRUE(rig.client.initial_block_download_completed());

    // The NODE_NETWORK_LIMITED peer passes the check now, so its hold ends at
    // once; the peer with neither flag keeps the whole 1800 s.
    EXPECT_FALSE(rig.client.rotation_cooled_for_test(limited.to_string()))
        << "a drop caused only by the IBD rule ends when the flag is set";
    EXPECT_TRUE(rig.client.rotation_cooled_for_test(none.to_string()));
    rig.fake_now = at + 1800 - 1;
    EXPECT_TRUE(rig.client.rotation_cooled_for_test(none.to_string()));
    rig.fake_now = at + 1800;
    EXPECT_FALSE(rig.client.rotation_cooled_for_test(none.to_string()));

    const NetService later = PoolRig::peer_addr(3);
    rig.handshake_at(later, SVC_LIMITED_ONLY, /*height=*/5001);
    EXPECT_FALSE(rig.flagged(later)) << "NODE_NETWORK_LIMITED only, after the first tip change";
    EXPECT_EQ(rig.count(later, "verack"), 1u);
    EXPECT_TRUE(rig.handshaked(later));
    EXPECT_FALSE(rig.client.rotation_cooled_for_test(later.to_string()));
    EXPECT_EQ(rig.client.no_block_service_disconnects(), 2u);

    // The peer dropped before the change is dialed again and kept.
    rig.handshake_at(limited, SVC_LIMITED_ONLY, /*height=*/5001);
    EXPECT_FALSE(rig.flagged(limited));
    EXPECT_TRUE(rig.handshaked(limited));
    EXPECT_EQ(rig.client.no_block_service_disconnects(), 2u);
}

// ── a pinned HOST:PORT target is protected where it lands ───────────────
//
// The protected set holds the --coin-p2p-connect targets as given, so a pin
// given as a name is "name:port", while the session key is the address the
// dial landed on. The pin is read from the dial target (core::Socket::
// dial_target(), set by the Factory): Dash Core marks -connect/-addnode by
// connection type (MANUAL), whatever the name, and ExpectServicesFromConn is
// false for it (net.h:939-949). Here the name lands on a public address (not
// loopback, not LAN), in the initial block download, and the peer offers
// NODE_NETWORK_LIMITED only: it is kept and never held off the dial plan.
TEST(DashCoinP2PServiceFlags, a_pinned_hostname_is_protected_at_the_address_it_resolved_to)
{
    ServiceRig rig;
    rig.client.set_initial_block_download_completed(false);
    const NetService pin{"dashd.pinned.example", 19999};
    const NetService landed{"198.51.100.7", 19999};   // RFC 5737 TEST-NET-2: public
    rig.client.set_protected_peer_keys({pin.to_string()});

    rig.client.attach_dialed_peer_for_test(landed, pin);
    const PeerSession* s = rig.client.peer_session(landed.to_string());
    ASSERT_NE(s, nullptr);
    EXPECT_TRUE(s->pinned);
    rig.client.handle(rig.version_msg(5000, "/Dash Core:24.0.2/", SVC_LIMITED_ONLY), landed);
    rig.client.handle(p2p::message_verack::make_raw(), landed);
    expect_kept(rig, landed, "pinned name, NODE_NETWORK_LIMITED only, in IBD");
    EXPECT_TRUE(rig.is_primary(landed));
    EXPECT_FALSE(rig.client.rotation_cooled_for_test(pin.to_string()));
    rig.run_seconds(1);
    EXPECT_NE(rig.client.peer_session(landed.to_string()), nullptr) << "still held after the tick";
    EXPECT_FALSE(rig.client.rotation_cooled_for_test(landed.to_string()));
    EXPECT_FALSE(rig.client.rotation_cooled_for_test(pin.to_string()));

    // The same kind of peer dialed for a name that is not pinned is dropped.
    const NetService other{"other.example", 19999};
    const NetService landed2{"198.51.100.8", 19999};
    rig.client.attach_dialed_peer_for_test(landed2, other);
    ASSERT_NE(rig.client.peer_session(landed2.to_string()), nullptr);
    EXPECT_FALSE(rig.client.peer_session(landed2.to_string())->pinned);
    rig.client.handle(rig.version_msg(5000, "/Dash Core:24.0.2/", SVC_LIMITED_ONLY), landed2);
    EXPECT_TRUE(rig.flagged(landed2));
    EXPECT_EQ(rig.client.no_block_service_disconnects(), 1u);
    EXPECT_TRUE(rig.client.rotation_cooled_for_test(landed2.to_string()));
}

// connected() reads the pin from the socket's dial target. A real loopback
// socket (its address is loopback, so it is protected anyway; the pinned flag
// is what this checks).
TEST(DashCoinP2PServiceFlags, connected_takes_the_pin_from_the_socket_dial_target)
{
    using boost::asio::ip::tcp;
    ServiceRig rig;
    const NetService pin{"dashd.pinned.example", 19999};
    rig.client.set_protected_peer_keys({pin.to_string()});

    // One listener per socket: the session key is the remote endpoint, and
    // the client holds one session per endpoint.
    const auto open = [&](const std::optional<NetService>& dialed) {
        tcp::acceptor acceptor(rig.ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
        auto ours = std::make_unique<tcp::socket>(rig.ioc);
        ours->connect(acceptor.local_endpoint());
        auto theirs = std::make_shared<tcp::socket>(acceptor.accept());
        auto sock = std::make_shared<core::Socket>(
            std::move(ours), core::outgoing, &rig.client,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        if (dialed) sock->set_dial_target(*dialed);
        rig.client.connected(sock);
        return std::make_pair(sock->get_addr(), theirs);
    };

    const auto [pinned_addr, pinned_peer] = open(pin);
    const PeerSession* a = rig.client.peer_session(pinned_addr.to_string());
    ASSERT_NE(a, nullptr);
    EXPECT_TRUE(a->pinned) << "dialed for the pinned name";

    const auto [plain_addr, plain_peer] = open(NetService{"other.example", 19999});
    ASSERT_NE(plain_addr.to_string(), pinned_addr.to_string());
    const PeerSession* b = rig.client.peer_session(plain_addr.to_string());
    ASSERT_NE(b, nullptr);
    EXPECT_FALSE(b->pinned) << "dialed for a name that is not pinned";
}

// ── a peer dropped at its version is scored as a failed dial ─────────────
//
// m_on_peer_connected fires at the verack, so a peer disconnected at its
// version is never credited (no score, no tried entry, no anchor, no addrman
// good()), and the drop fires m_on_dial_failed (record_dial_failed: score -15,
// attempt and backoff). With 8 known peers that lack block service and a
// pool target of 8, the dial plan (get_peers_to_connect, as main_dash builds
// it every 60 s) still reaches the peers that serve blocks. The manager does
// not persist the time of the last attempt, so a reload stands for its
// backoff having run out while the client still holds the 8 off its dial
// plan.
namespace {
std::string pm_tmp_dir(const std::string& tag)
{
    const auto dir = std::filesystem::temp_directory_path()
        / ("c2pool_dash_pool_pm_" + tag + "_" + std::to_string(::getpid()));
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    return dir.string();
}
} // namespace

TEST(DashCoinP2PServiceFlags, peers_without_block_service_are_scored_as_failed_dials)
{
    using dash::coin::DashCoinPeerManager;
    ServiceRig rig;
    boost::asio::io_context pm_ioc;   // never run: no seed lookups, no timers fire
    const std::string dir = pm_tmp_dir("nbs");
    dash::coin::DashPeerManagerConfig cfg;
    cfg.valid_ports = {19999};
    cfg.max_concurrent_connections = 8;   // main_dash: the pool target
    cfg.max_connections_per_cycle = 8;

    std::vector<NetService> no_service, serving;
    for (int i = 1; i <= 8; ++i)
        no_service.push_back(NetService{"11." + std::to_string(i) + ".0.1", 19999});
    for (int i = 1; i <= 2; ++i)
        serving.push_back(NetService{"22." + std::to_string(i) + ".0.1", 19999});

    {
        DashCoinPeerManager pm(pm_ioc, "DASH", dir, cfg);
        pm.start();
        for (const auto& a : no_service) pm.add_discovered_peer(a);
        for (const auto& a : serving) pm.add_discovered_peer(a);
        ASSERT_EQ(pm.peer_count(), 10u);
        // Wired as main_dash wires it.
        rig.client.set_on_peer_connected(
            [&pm](const NetService& s) { pm.notify_connected(s.to_string()); });
        rig.client.set_on_peer_disconnected(
            [&pm](const NetService& s) { pm.notify_disconnected(s.to_string()); });
        rig.client.set_on_dial_failed(
            [&pm](const NetService& s) { pm.notify_dial_failed(s.to_string()); });

        for (const auto& a : no_service) rig.handshake_at(a, kSvcBloomOnly);
        rig.run_seconds(1);
        EXPECT_EQ(rig.client.no_block_service_disconnects(), 8u);
        EXPECT_EQ(rig.client.connected_peer_count(), 0u);
        const auto st = pm.peer_stats();
        EXPECT_EQ(st.anchor_count, 0) << "a peer dropped at its version is no anchor";
        EXPECT_EQ(st.tried, 0) << "nor a tried peer";
        EXPECT_EQ(pm.addrman().tried_count(), 0u) << "nor good() in the address table";
        // The order of equal scores decides nothing here: every dropped peer
        // now scores below every serving peer, which was never dialed.
        for (const auto& d : no_service) {
            const auto sd = pm.peer_score(d.to_string());
            ASSERT_TRUE(sd.has_value()) << d.to_string();
            for (const auto& s : serving) {
                const auto ss = pm.peer_score(s.to_string());
                ASSERT_TRUE(ss.has_value()) << s.to_string();
                EXPECT_LT(*sd, *ss) << d.to_string() << " scores below " << s.to_string();
            }
        }
        rig.client.set_on_peer_connected(nullptr);
        rig.client.set_on_peer_disconnected(nullptr);
        rig.client.set_on_dial_failed(nullptr);
        pm.stop();
    }

    DashCoinPeerManager pm(pm_ioc, "DASH", dir, cfg);
    pm.start();
    std::vector<NetService> plan;
    for (const auto& ep : pm.get_peers_to_connect({})) plan.push_back(ep.to_net_service());
    ASSERT_FALSE(plan.empty());
    std::set<std::string> in_plan;
    for (const auto& t : plan) in_plan.insert(t.to_string());
    for (const auto& a : serving)
        EXPECT_EQ(in_plan.count(a.to_string()), 1u) << a.to_string() << " is in the dial plan";

    rig.client.connect(plan);
    const auto d = rig.client.dialing_keys();
    const std::set<std::string> dialing(d.begin(), d.end());
    for (const auto& a : serving)
        EXPECT_EQ(dialing.count(a.to_string()), 1u) << a.to_string() << " is dialed";
    for (const auto& a : no_service)
        EXPECT_EQ(dialing.count(a.to_string()), 0u) << a.to_string() << " is still held off";

    // A serving peer is credited when its handshake completes, not before.
    rig.client.set_on_peer_connected(
        [&pm](const NetService& s) { pm.notify_connected(s.to_string()); });
    rig.client.attach_peer_for_test(serving[0]);
    rig.client.handle(rig.version_msg(1000, "/Dash Core:24.0.2/", SVC_NETWORK), serving[0]);
    EXPECT_EQ(pm.peer_stats().tried, 0) << "an accepted version is not yet a connect";
    rig.client.handle(p2p::message_verack::make_raw(), serving[0]);
    ASSERT_TRUE(rig.handshaked(serving[0]));
    EXPECT_EQ(pm.peer_stats().tried, 1) << "the verack is";
    EXPECT_EQ(pm.peer_stats().anchor_count, 1);
    rig.client.set_on_peer_connected(nullptr);
    pm.stop();
    std::filesystem::remove_all(dir);
}

// ── no reachable peer serves blocks: one WARN ───────────────────────────
//
// While no peer is handshaked, max_peers() peers in a row disconnected at the
// version for missing services log one WARN that names the condition and the
// remedy (a NODE_NETWORK or a pinned peer), and no more than one per
// NO_BLOCK_SERVICE_WARN_INTERVAL_SEC (600 s). A completed handshake resets the
// count, and a drop while a peer is handshaked is not counted. Dash Core has
// the same dead end and no such line.
TEST(DashCoinP2PServiceFlags, no_peer_serving_blocks_is_warned_once_per_interval)
{
    ServiceRig rig;   // a pool target of 8
    ASSERT_EQ(rig.client.max_peers(), 8u);
    rig.client.set_initial_block_download_completed(false);
    EXPECT_EQ(CoinClient<dash::Config>::NO_BLOCK_SERVICE_WARN_INTERVAL_SEC, 600);
    int n = 0;
    const auto drop = [&rig, &n]() {
        rig.handshake_at(PoolRig::peer_addr(++n), SVC_LIMITED_ONLY);
        rig.client.tick_for_test();   // the pool tick removes it
    };

    for (int i = 0; i < 7; ++i) drop();
    EXPECT_EQ(rig.client.no_block_service_disconnects(), 7u);
    EXPECT_EQ(rig.client.no_block_service_warnings(), 0u) << "fewer than a pool's worth";
    drop();
    EXPECT_EQ(rig.client.no_block_service_warnings(), 1u) << "the eighth in a row";
    for (int i = 0; i < 8; ++i) drop();
    EXPECT_EQ(rig.client.no_block_service_disconnects(), 16u);
    EXPECT_EQ(rig.client.no_block_service_warnings(), 1u) << "one WARN, not one per peer";
    rig.fake_now += 599;
    drop();
    EXPECT_EQ(rig.client.no_block_service_warnings(), 1u);
    rig.fake_now += 1;
    drop();
    EXPECT_EQ(rig.client.no_block_service_warnings(), 2u) << "the next one 600 s later";

    // A peer that serves blocks completes its handshake: the count resets,
    // and drops while it is held are not counted.
    const NetService network = PoolRig::peer_addr(200);
    rig.handshake_at(network, SVC_NETWORK);
    ASSERT_TRUE(rig.handshaked(network));
    for (int i = 0; i < 8; ++i) drop();
    EXPECT_EQ(rig.client.no_block_service_disconnects(), 26u);
    EXPECT_EQ(rig.client.no_block_service_warnings(), 2u);

    // It is lost; the drops after it start a new count: neither the 18 drops
    // before its handshake nor the 8 while it was held are counted.
    rig.client.error(std::string("KAT: lost"), network);
    ASSERT_EQ(rig.client.handshaked_peer_count(), 0u);
    rig.fake_now += 600;
    for (int i = 0; i < 7; ++i) drop();
    EXPECT_EQ(rig.client.no_block_service_warnings(), 2u) << "the count restarted at the handshake";
    drop();
    EXPECT_EQ(rig.client.no_block_service_warnings(), 3u);
}

// ── (b) a redundant version: net_processing.cpp:3944-3948 ────────────────
//
// A version after the accepted one is logged and ignored: no misbehaviour,
// never the service check, and nothing about the peer changes.
TEST(DashCoinP2PServiceFlags, redundant_version_after_the_handshake_changes_nothing)
{
    ServiceRig rig;
    const NetService a = PoolRig::peer_addr(1);
    rig.handshake_at(a, SVC_NETWORK, /*height=*/1000);
    ASSERT_TRUE(rig.handshaked(a));
    ASSERT_TRUE(rig.is_primary(a));
    const PeerSession* s = rig.client.peer_session(a.to_string());
    ASSERT_NE(s, nullptr);
    const std::string subver = s->subver;
    const uint32_t version = s->version;
    ASSERT_EQ(rig.height_callbacks, 1);

    rig.client.handle(p2p::message_version::make_raw(
                          70231, /*services=*/0, 1234567890ull,
                          addr_t{0, NetService{"127.0.0.1", 19999}},
                          addr_t{0, NetService{"127.0.0.1", 19999}},
                          0x99ull, "/Other:9.9/", /*height=*/9999),
                      a);

    EXPECT_FALSE(rig.flagged(a)) << "a redundant version never reaches the service check";
    EXPECT_TRUE(rig.handshaked(a));
    EXPECT_TRUE(rig.is_primary(a));
    EXPECT_EQ(s->services, SVC_NETWORK);
    EXPECT_EQ(s->version, version);
    EXPECT_EQ(s->subver, subver);
    EXPECT_EQ(s->start_height, 1000u);
    EXPECT_EQ(s->misbehavior, 0);
    EXPECT_EQ(rig.client.best_peer_height(), 1000u);
    EXPECT_EQ(rig.height_callbacks, 1) << "the height callback does not fire";
    EXPECT_EQ(rig.count(a, "verack"), 1u) << "no second verack";
    EXPECT_EQ(rig.client.no_block_service_disconnects(), 0u);
    rig.run_seconds(1);
    EXPECT_NE(rig.client.peer_session(a.to_string()), nullptr) << "still connected";
}

// ── (c) messages before the version: net_processing.cpp:4186-4190 ────────
//
// A verack, or any other message, from a peer whose version has not been
// accepted is logged and ignored: the handshake does not advance and no
// primary is elected. Its version is then checked as usual.
TEST(DashCoinP2PServiceFlags, verack_before_version_is_ignored_then_the_version_is_checked)
{
    ServiceRig rig;
    const NetService a = PoolRig::peer_addr(1);
    rig.client.attach_peer_for_test(a);
    rig.client.handle(p2p::message_verack::make_raw(), a);
    EXPECT_FALSE(rig.handshaked(a)) << "a verack before the version does not advance the handshake";
    EXPECT_FALSE(rig.is_primary(a));
    EXPECT_FALSE(rig.client.is_handshake_complete());
    rig.client.handle(p2p::message_ping::make_raw(0x77), a);
    EXPECT_EQ(rig.count(a, "pong"), 0u) << "a ping before the version is not answered";

    rig.client.handle(rig.version_msg(1000, "/Dash Core:24.0.5/", /*services=*/0), a);
    EXPECT_TRUE(rig.flagged(a)) << "disconnected through the service check";
    EXPECT_EQ(rig.client.no_block_service_disconnects(), 1u);
    EXPECT_EQ(rig.count(a, "verack"), 0u);
    EXPECT_FALSE(rig.handshaked(a));
    EXPECT_FALSE(rig.is_primary(a));
    rig.run_seconds(1);
    EXPECT_EQ(rig.client.peer_session(a.to_string()), nullptr);
}

// The order Dash Core expects still completes: version, then verack.
TEST(DashCoinP2PServiceFlags, verack_after_version_completes_the_handshake)
{
    ServiceRig rig;
    const NetService a = PoolRig::peer_addr(1);
    rig.client.attach_peer_for_test(a);
    rig.client.handle(rig.version_msg(1000, "/Dash Core:24.0.5/", SVC_NETWORK), a);
    EXPECT_EQ(rig.count(a, "verack"), 1u);
    EXPECT_FALSE(rig.handshaked(a));
    rig.client.handle(p2p::message_verack::make_raw(), a);
    EXPECT_TRUE(rig.handshaked(a));
    EXPECT_TRUE(rig.is_primary(a));
    rig.client.handle(p2p::message_verack::make_raw(), a);   // redundant: ignored
    EXPECT_TRUE(rig.handshaked(a));
    EXPECT_TRUE(rig.is_primary(a));
    rig.client.handle(p2p::message_ping::make_raw(0x78), a);
    EXPECT_EQ(rig.count(a, "pong"), 1u);
}

// A second version between the version and the verack is ignored like one
// after the verack: Dash Core's check is pfrom.nVersion != 0
// (net_processing.cpp:3944-3948), and nVersion is set when the first version
// is accepted, not at the verack. No misbehaviour, never the service check,
// no second verack, and nothing about the peer changes.
TEST(DashCoinP2PServiceFlags, second_version_before_the_verack_is_ignored)
{
    ServiceRig rig;
    const NetService a = PoolRig::peer_addr(1);
    rig.client.attach_peer_for_test(a);
    rig.client.handle(rig.version_msg(1000, "/Dash Core:24.0.5/", SVC_NETWORK), a);
    ASSERT_EQ(rig.count(a, "verack"), 1u);
    const PeerSession* s = rig.client.peer_session(a.to_string());
    ASSERT_NE(s, nullptr);
    ASSERT_FALSE(s->handshake.complete()) << "between the version and the verack";
    const uint32_t version = s->version;

    rig.client.handle(p2p::message_version::make_raw(
                          70231, /*services=*/0, 1234567890ull,
                          addr_t{0, NetService{"127.0.0.1", 19999}},
                          addr_t{0, NetService{"127.0.0.1", 19999}},
                          0x99ull, "/Other:9.9/", /*height=*/9999),
                      a);
    EXPECT_FALSE(rig.flagged(a)) << "the second version never reaches the service check";
    EXPECT_EQ(s->services, SVC_NETWORK);
    EXPECT_EQ(s->version, version);
    EXPECT_EQ(s->subver, "/Dash Core:24.0.5/");
    EXPECT_EQ(s->start_height, 1000u);
    EXPECT_EQ(s->misbehavior, 0);
    EXPECT_EQ(rig.count(a, "verack"), 1u) << "no second verack";
    EXPECT_EQ(rig.client.no_block_service_disconnects(), 0u);

    rig.client.handle(p2p::message_verack::make_raw(), a);
    EXPECT_TRUE(rig.handshaked(a));
    EXPECT_TRUE(rig.is_primary(a));
    EXPECT_EQ(rig.client.best_peer_height(), 1000u);
}

// A message before the version does not extend the pre-handshake deadline
// (CONNECT_TIMEOUT_SEC, 10 s from the attach): Dash Core ignores it
// (net_processing.cpp:4186-4190). The peer is removed at the deadline set when
// it was attached.
TEST(DashCoinP2PServiceFlags, a_message_before_the_version_does_not_extend_the_handshake_deadline)
{
    ServiceRig rig;
    const NetService a = PoolRig::peer_addr(1);
    rig.client.attach_peer_for_test(a);
    const PeerSession* s = rig.client.peer_session(a.to_string());
    ASSERT_NE(s, nullptr);
    const int64_t deadline = s->handshake_deadline;
    EXPECT_EQ(deadline, rig.fake_now + 10);

    rig.fake_now = deadline - 1;
    rig.client.handle(p2p::message_ping::make_raw(0x79), a);
    rig.client.handle(p2p::message_verack::make_raw(), a);
    EXPECT_EQ(s->handshake_deadline, deadline) << "not extended";
    rig.client.tick_for_test();
    ASSERT_NE(rig.client.peer_session(a.to_string()), nullptr) << "1 s before the deadline";

    rig.fake_now = deadline;
    rig.client.tick_for_test();
    EXPECT_EQ(rig.client.peer_session(a.to_string()), nullptr)
        << "removed at the deadline set at the attach";
}

// ── wire framing: a command arrives NUL padded ───────────────────────────
//
// core::Socket::read_command reads the header's 12-byte command, and
// core::Packet::to_message() keeps its NUL padding ("version\0\0\0\0\0"); only
// MessageHandler::parse() strips it, after the pre-version gate. Dash Core
// compares the parsed msg_type (net_processing.cpp:3944, 4186), so the gate
// compares the command without the padding.

namespace {

/// `m` as core::Socket hands it over: rebuilt by core::Packet::to_message()
/// from a 12-byte, NUL-padded command.
std::unique_ptr<RawMessage> padded_off_the_wire(std::unique_ptr<RawMessage> m)
{
    core::Packet p(4);
    p.command = m->m_command;
    p.command.resize(12);
    p.message_length = static_cast<uint32_t>(m->m_data.size());
    const std::byte* b = m->m_data.data();
    p.payload.assign(b, b + m->m_data.size());
    return p.to_message();
}

} // namespace

TEST(DashCoinP2PServiceFlags, padded_wire_commands_complete_the_handshake)
{
    ServiceRig rig;
    const NetService a = PoolRig::peer_addr(1);
    rig.client.attach_peer_for_test(a);

    // A padded verack before the version is still ignored.
    auto early = padded_off_the_wire(p2p::message_verack::make_raw());
    ASSERT_EQ(early->m_command.size(), 12u) << "padded, as off the wire";
    rig.client.handle(std::move(early), a);
    EXPECT_FALSE(rig.handshaked(a));
    EXPECT_FALSE(rig.is_primary(a));
    EXPECT_FALSE(rig.client.is_handshake_complete());

    // A padded version is the version: checked, accepted and answered.
    auto version = padded_off_the_wire(
        rig.version_msg(1000, "/Dash Core:24.0.5/", SVC_NETWORK));
    ASSERT_EQ(version->m_command.size(), 12u) << "padded, as off the wire";
    rig.client.handle(std::move(version), a);
    EXPECT_FALSE(rig.flagged(a));
    EXPECT_EQ(rig.count(a, "verack"), 1u) << "the peer gets our verack";
    const PeerSession* s = rig.client.peer_session(a.to_string());
    ASSERT_NE(s, nullptr);
    EXPECT_EQ(s->services, SVC_NETWORK);
    EXPECT_EQ(s->start_height, 1000u);
    EXPECT_FALSE(rig.handshaked(a));

    // The padded verack after it completes the handshake; a NODE_NETWORK
    // peer becomes primary.
    auto verack = padded_off_the_wire(p2p::message_verack::make_raw());
    ASSERT_EQ(verack->m_command.size(), 12u) << "padded, as off the wire";
    rig.client.handle(std::move(verack), a);
    EXPECT_TRUE(rig.handshaked(a));
    EXPECT_TRUE(rig.is_primary(a));
    EXPECT_TRUE(rig.client.is_handshake_complete());
    EXPECT_EQ(rig.client.best_peer_height(), 1000u);
    EXPECT_EQ(rig.client.no_block_service_disconnects(), 0u);
}
