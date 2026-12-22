// SPDX-License-Identifier: AGPL-3.0-or-later
//
// A best share a peer names is parked while the tracker is busy, never dropped.
//
// handle_version parks the best share a peer names in its version message; the
// drain (the IO phase of think() and the 2 s advert timer) reads the chain under
// one shared try-lock and asks for every share it does not hold. Rules:
//   1. A drain that finds the tracker busy keeps every entry.
//   2. A request whose stops build finds the tracker busy sends nothing,
//      download_shares returns false, and the share is parked again with the
//      age it had; the next drain asks for it.
//   3. One entry per share: a second peer naming it adds nothing, and takes the
//      entry over only when the peer it waited on has gone.
//   4. At most 256 entries. At the cap, entries whose peer has gone go first;
//      only then the oldest live entry. A new naming makes an entry the newest.
//   5. A drain drops an entry whose peer has gone; with no peers it keeps the
//      queue.
//
// On the REAL dash::Node: links are attached through the real connected() over
// loopback TCP pairs and the handshake goes through the real NodeBridge::handle().
// The tracker is held exclusively from a second thread, as think() holds it on
// the compute thread.
//
// Folded into the existing allowlisted test_dash_node target.

#include <gtest/gtest.h>

#include "dash_socket_harness.hpp"

#include <impl/dash/node.hpp>
#include <impl/dash/config.hpp>
#include <impl/dash/messages.hpp>

#include <core/filesystem.hpp>
#include <core/netaddress.hpp>
#include <core/uint256.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

namespace {

using namespace dash_socket_harness;

struct ParkNode : dash::Node
{
    ParkNode(boost::asio::io_context* ctx, dash::Config* cfg)
        : dash::NodeImpl(ctx, cfg), dash::Node(ctx, cfg) {}

    dash::NodeImpl::peer_ptr connection(const NetService& a)
    {
        auto it = m_connections.find(a);
        return it == m_connections.end() ? nullptr : it->second;
    }
    std::size_t queued() const { return m_peer_best_adverts.size(); }
    bool parked(const uint256& h) const { return m_peer_best_adverts.contains(h); }
    uint64_t seq_of(const uint256& h) const { return m_peer_best_adverts.at(h).seq; }
    dash::NodeImpl::peer_ptr waits_on(const uint256& h) const
    {
        return m_peer_best_adverts.at(h).peer.lock();
    }
    std::size_t requests() const { return m_pending_share_reqs.size(); }
    uint64_t busy() const { return m_advert_busy_deferrals; }
    uint64_t cap_dropped() const { return m_advert_cap_dropped; }
    uint64_t peer_gone() const { return m_advert_peer_gone; }
    static constexpr std::size_t cap() { return kPeerBestAdvertCap; }

    void park(const uint256& h, std::weak_ptr<peer_t> p, uint64_t seq = 0)
    {
        park_best_advert(h, std::move(p), seq);
    }
    void drain() { drain_peer_best_adverts(); }
    void ask(std::weak_ptr<peer_t> p, const uint256& h, uint64_t seq = 0)
    {
        request_or_park(std::move(p), h, seq);
    }
    bool download(dash::NodeImpl::peer_ptr p, const uint256& h) { return download_shares(p, h); }
};

struct Link
{
    LoopbackPair pair;
    NetService addr;
    dash::NodeImpl::peer_ptr peer;
};

// Holds the tracker exclusively on its own thread until release().
struct TrackerHeld
{
    std::promise<void> held;
    std::promise<void> go;
    std::thread t;

    explicit TrackerHeld(std::shared_mutex& m)
    {
        auto acquired = held.get_future();
        t = std::thread([this, &m] {
            std::unique_lock lk(m);
            held.set_value();
            go.get_future().wait();
        });
        acquired.wait();
    }
    void release()
    {
        if (t.joinable()) {
            go.set_value();
            t.join();
        }
    }
    ~TrackerHeld() { release(); }
};

std::string unique_config_name()
{
    const auto ticks = std::chrono::steady_clock::now().time_since_epoch().count();
    return std::string("dash-advert-park-kat-") + std::to_string(ticks);
}

uint256 share_hash(uint64_t n) { return uint256(0x5a5a000000000000ull + n); }

struct ParkRig
{
    boost::asio::io_context ioc;
    std::string name = unique_config_name();
    dash::Config cfg{name};
    StubCommunicator stub;
    std::vector<std::unique_ptr<Link>> links;
    std::vector<std::unique_ptr<LoopbackPair>> loose_pairs;
    std::vector<dash::NodeImpl::peer_ptr> loose_peers;
    std::unique_ptr<ParkNode> node;

    ParkRig()
    {
        cfg.pool()->m_prefix = test_prefix();
        node = std::make_unique<ParkNode>(&ioc, &cfg);
    }
    ~ParkRig()
    {
        node->join_compute_pools();
        ioc.restart();
        ioc.poll();
        node->shutdown_persistence();
        for (auto& l : links) l->peer.reset();
        loose_peers.clear();
        node.reset();
        ioc.restart();
        ioc.poll();
        links.clear();
        loose_pairs.clear();
        std::error_code ec;
        std::filesystem::remove_all(core::filesystem::config_path() / name, ec);
    }

    Link& attach()
    {
        links.push_back(std::make_unique<Link>());
        Link& l = *links.back();
        auto sock = std::make_shared<core::Socket>(
            std::move(l.pair.ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        l.addr = sock->get_addr();
        node->connected(sock);
        l.peer = node->connection(l.addr);
        return l;
    }

    // A handshaken peer whose version message names `best`.
    Link& handshake(uint64_t nonce, const uint256& best)
    {
        Link& l = attach();
        const uint32_t proto = dash::SharechainConfig::share_profile().advertised_protocol_version;
        IoThread io(l.pair.ioc_node);
        node->handle(dash::message_version::make_raw(
            proto, uint64_t{0},
            addr_t(1u, NetService("203.0.113.1", 9999)),
            addr_t(1u, NetService("203.0.113.2", 8888)),
            nonce, std::string("c2pool-dash-advert-park-kat"), 1u, best), l.addr);
        io.stop(l.pair.ioc_node);
        return l;
    }

    // A peer the node never connected: alive while the rig keeps it.
    std::weak_ptr<dash::NodeImpl::peer_t> outside_peer()
    {
        loose_pairs.push_back(std::make_unique<LoopbackPair>());
        loose_peers.push_back(make_socket_peer(*loose_pairs.back(), stub));
        return loose_peers.back();
    }

    // A peer that has gone.
    std::weak_ptr<dash::NodeImpl::peer_t> gone_peer()
    {
        loose_pairs.push_back(std::make_unique<LoopbackPair>());
        auto p = make_socket_peer(*loose_pairs.back(), stub);
        std::weak_ptr<dash::NodeImpl::peer_t> w = p;
        p.reset();
        return w;
    }
};

} // namespace

// 1 + 2. The share a peer names while the tracker is busy is kept by a busy
// drain, and asked for at the first drain that finds it free.
TEST(DashBestAdvertPark, ANamedShareIsKeptWhileBusyAndAskedForAtTheNextDrain)
{
    ParkRig rig;
    const uint256 best = share_hash(1);
    Link& l = rig.handshake(0x7061726b00000001ull, best);
    ASSERT_TRUE(l.peer) << "fixture: the handshake completes";
    ASSERT_TRUE(rig.node->parked(best)) << "the version message's best share is parked";

    {
        TrackerHeld held(rig.node->tracker_mutex());
        rig.node->drain();
        EXPECT_TRUE(rig.node->parked(best)) << "a busy drain keeps the entry";
        EXPECT_EQ(rig.node->requests(), 0u);
        EXPECT_EQ(rig.node->busy(), 1u);
    }
    rig.node->drain();
    EXPECT_EQ(rig.node->requests(), 1u) << "the first free drain asks for the share";
    EXPECT_EQ(rig.node->queued(), 0u);
}

// 2. A request whose stops build finds the tracker busy sends nothing and is
// parked again with its age; the next drain asks for it.
TEST(DashBestAdvertPark, ABusyStopsBuildParksTheShareWithItsAge)
{
    ParkRig rig;
    Link& l = rig.handshake(0x7061726b00000002ull, uint256());
    ASSERT_TRUE(l.peer);
    ASSERT_EQ(rig.node->queued(), 0u) << "fixture: a null best share parks nothing";
    const uint256 first = share_hash(2), second = share_hash(3), asked = share_hash(4);
    rig.node->park(first, l.peer);
    rig.node->park(second, l.peer);
    const uint64_t first_seq = rig.node->seq_of(first);
    ASSERT_LT(first_seq, rig.node->seq_of(second));

    {
        TrackerHeld held(rig.node->tracker_mutex());
        EXPECT_FALSE(rig.node->download(l.peer, share_hash(9)))
            << "download_shares reports a busy stops build";
        // As the drain does: the entry is out of the queue, then asked for.
        rig.node->ask(l.peer, asked, first_seq);
        EXPECT_EQ(rig.node->requests(), 0u) << "nothing is sent while busy";
        ASSERT_TRUE(rig.node->parked(asked)) << "the share is parked, not dropped";
        EXPECT_EQ(rig.node->seq_of(asked), first_seq) << "a re-park keeps its age";
        EXPECT_LT(rig.node->seq_of(asked), rig.node->seq_of(second));
        EXPECT_EQ(rig.node->busy(), 1u);
    }
    EXPECT_TRUE(rig.node->download(l.peer, share_hash(9)))
        << "a free stops build sends the request";
    const std::size_t sent = rig.node->requests();
    ASSERT_EQ(sent, 1u);
    rig.node->drain();
    EXPECT_EQ(rig.node->requests(), sent + 3) << "the next drain asks for every parked share";
    EXPECT_EQ(rig.node->queued(), 0u);
}

// A new naming makes an entry the newest; a re-park does not.
TEST(DashBestAdvertPark, ANewNamingMakesAnEntryTheNewest)
{
    ParkRig rig;
    const auto live = rig.outside_peer();
    rig.node->park(share_hash(20), live);
    rig.node->park(share_hash(21), live);
    const uint64_t old_seq = rig.node->seq_of(share_hash(20));
    rig.node->park(share_hash(20), live, old_seq);
    EXPECT_EQ(rig.node->seq_of(share_hash(20)), old_seq) << "a re-park keeps the age";
    rig.node->park(share_hash(20), live);
    EXPECT_GT(rig.node->seq_of(share_hash(20)), rig.node->seq_of(share_hash(21)))
        << "a share named again is the newest";
}

// 3. One entry per share. A later namer takes it over only when the peer it
// waited on has gone.
TEST(DashBestAdvertPark, PeersNamingOneShareMakeOneEntry)
{
    ParkRig rig;
    const uint256 best = share_hash(4);
    Link& a = rig.handshake(0x7061726b00000003ull, best);
    Link& b = rig.handshake(0x7061726b00000004ull, best);
    ASSERT_TRUE(a.peer);
    ASSERT_TRUE(b.peer);
    EXPECT_EQ(rig.node->queued(), 1u) << "two peers naming one share make one entry";
    EXPECT_EQ(rig.node->waits_on(best), a.peer) << "the entry waits on the first namer";

    const auto gone = rig.gone_peer();
    const uint256 other = share_hash(5);
    rig.node->park(other, gone);
    rig.node->park(other, b.peer);
    EXPECT_EQ(rig.node->waits_on(other), b.peer)
        << "a namer takes over an entry whose peer has gone";
    rig.node->park(best, b.peer);
    EXPECT_EQ(rig.node->waits_on(best), a.peer)
        << "a live peer keeps its entry when another names the share";
}

// 4. The cap: gone entries go first, then the oldest live one; a new naming
// makes an entry the newest; the new share is never turned away.
TEST(DashBestAdvertPark, TheQueueDropsGoneThenOldestAtTheCap)
{
    ParkRig rig;
    const auto live = rig.outside_peer();
    const std::size_t cap = ParkNode::cap();
    ASSERT_EQ(cap, 256u);
    rig.node->park(share_hash(99), rig.gone_peer());   // the oldest; its peer has gone
    for (uint64_t i = 0; i + 1 < cap; ++i)
        rig.node->park(share_hash(100 + i), live);
    ASSERT_EQ(rig.node->queued(), cap);

    rig.node->park(share_hash(1000), live);
    EXPECT_EQ(rig.node->queued(), cap);
    EXPECT_TRUE(rig.node->parked(share_hash(1000))) << "the new share is parked";
    EXPECT_FALSE(rig.node->parked(share_hash(99))) << "an entry whose peer has gone goes first";
    EXPECT_TRUE(rig.node->parked(share_hash(100))) << "no live entry is dropped then";
    EXPECT_EQ(rig.node->peer_gone(), 1u);
    EXPECT_EQ(rig.node->cap_dropped(), 0u);

    rig.node->park(share_hash(100), live);   // named again: now the newest
    rig.node->park(share_hash(1001), live);
    EXPECT_EQ(rig.node->queued(), cap);
    EXPECT_TRUE(rig.node->parked(share_hash(1001))) << "the new share is parked";
    EXPECT_TRUE(rig.node->parked(share_hash(100))) << "a share named again is young";
    EXPECT_FALSE(rig.node->parked(share_hash(101))) << "the oldest live entry is dropped";
    EXPECT_EQ(rig.node->cap_dropped(), 1u);
}

// 5. A drain drops an entry whose peer has gone; with no peers it keeps the queue.
TEST(DashBestAdvertPark, ADrainDropsGoneEntriesAndKeepsTheQueueWithNoPeers)
{
    ParkRig rig;
    rig.node->park(share_hash(6), rig.gone_peer());
    rig.node->park(share_hash(7), rig.outside_peer());
    rig.node->drain();
    EXPECT_FALSE(rig.node->parked(share_hash(6))) << "the entry whose peer has gone is dropped";
    EXPECT_EQ(rig.node->peer_gone(), 1u);
    EXPECT_TRUE(rig.node->parked(share_hash(7))) << "with no peers the queue is kept";
    EXPECT_EQ(rig.node->requests(), 0u);
}
