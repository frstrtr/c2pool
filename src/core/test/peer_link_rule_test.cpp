// One link per peer node: the shared rule and records (pool/peer_link_rule.hpp).
// FOLDED into the EXISTING allowlisted core_test target.

#include <pool/peer_link_rule.hpp>
#include <core/socket.hpp>

#include <gtest/gtest.h>

#include <boost/asio/error.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/system/error_code.hpp>

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace {

using namespace pool::link;

constexpr uint64_t kLow  = 0x1111'1111'1111'1111ull;
constexpr uint64_t kHigh = 0x9999'9999'9999'9999ull;

NetService at(const std::string& ip, uint16_t port) { return NetService{ip, port}; }

// The fields the node glue reads from a peer.
struct FakePeer
{
    NetService m_addr;
    std::optional<uint32_t> m_other_version;
    uint64_t m_other_services = 0;
    std::optional<NetService> m_dial;                  // a HOST:PORT dial target
    uint64_t m_nonce = 0;
    bool m_advertised = false;
    bool m_version_waits = false;
    const NetService& addr() const { return m_addr; }
    NetService dialed() const { return m_dial.value_or(m_addr); }
};
using FakePtr = std::shared_ptr<FakePeer>;
using Conns = std::map<NetService, FakePtr>;

FakePtr peer(const NetService& a, bool handshaked, uint64_t services)
{
    auto p = std::make_shared<FakePeer>();
    p->m_addr = a;
    if (handshaked)
        p->m_other_version = 3501;
    p->m_other_services = services;
    return p;
}

} // namespace

TEST(PoolPeerLinkRule, ServicesMapToPeerKinds)
{
    EXPECT_EQ(peer_kind(0), PeerKind::python);
    EXPECT_EQ(peer_kind(1), PeerKind::c2pool_legacy);
    EXPECT_EQ(peer_kind(3), PeerKind::c2pool);
    EXPECT_EQ(peer_kind(2), PeerKind::c2pool);
    EXPECT_EQ(OUR_SERVICES, 3u);
}

TEST(PoolPeerLinkRule, APythonPeerKeepsTheOldLinkInEveryDirection)
{
    for (bool old_out : {false, true})
        for (bool new_out : {false, true})
            for (auto [ours, theirs] : {std::pair{kLow, kHigh}, std::pair{kHigh, kLow}})
                EXPECT_EQ(keep(old_out, new_out, ours, theirs, PeerKind::python), Keep::old_link)
                    << old_out << new_out;
}

TEST(PoolPeerLinkRule, ACrossDialKeepsTheLinkDialedByTheLowerNonce)
{
    // Our nonce is lower: our outbound link stays, whichever came first.
    EXPECT_EQ(keep(/*old_out=*/false, /*new_out=*/true, kLow, kHigh, PeerKind::c2pool), Keep::new_link);
    EXPECT_EQ(keep(/*old_out=*/true, /*new_out=*/false, kLow, kHigh, PeerKind::c2pool), Keep::old_link);
    // Our nonce is higher: our inbound link (the peer's outbound) stays.
    EXPECT_EQ(keep(/*old_out=*/false, /*new_out=*/true, kHigh, kLow, PeerKind::c2pool), Keep::old_link);
    EXPECT_EQ(keep(/*old_out=*/true, /*new_out=*/false, kHigh, kLow, PeerKind::c2pool), Keep::new_link);
}

TEST(PoolPeerLinkRule, BothEndsOfACrossDialPickTheSameLink)
{
    // Link L1 is dialed by A, link L2 by B. From A, L1 is outbound and L2
    // inbound; from B, the opposite. Each end sees the two links in either
    // order; both must keep the same link.
    for (auto [a, b] : {std::pair{kLow, kHigh}, std::pair{kHigh, kLow}}) {
        for (bool a_sees_l1_first : {false, true})
            for (bool b_sees_l1_first : {false, true}) {
                // A: L1 outbound, L2 inbound.
                const bool a_keeps_l1 = a_sees_l1_first
                    ? keep(true, false, a, b, PeerKind::c2pool) == Keep::old_link
                    : keep(false, true, a, b, PeerKind::c2pool) == Keep::new_link;
                // B: L1 inbound, L2 outbound.
                const bool b_keeps_l1 = b_sees_l1_first
                    ? keep(false, true, b, a, PeerKind::c2pool) == Keep::old_link
                    : keep(true, false, b, a, PeerKind::c2pool) == Keep::new_link;
                EXPECT_EQ(a_keeps_l1, b_keeps_l1);
                EXPECT_EQ(a_keeps_l1, a < b) << "L1 is dialed by A: it stays iff A has the lower nonce";
            }
    }
}

TEST(PoolPeerLinkRule, SameDirectionAndLegacyPeersKeepTheNewLink)
{
    for (bool dir : {false, true}) {
        EXPECT_EQ(keep(dir, dir, kLow, kHigh, PeerKind::c2pool), Keep::new_link);
        EXPECT_EQ(keep(dir, dir, kHigh, kLow, PeerKind::c2pool), Keep::new_link);
    }
    for (bool old_out : {false, true})
        for (bool new_out : {false, true})
            EXPECT_EQ(keep(old_out, new_out, kLow, kHigh, PeerKind::c2pool_legacy), Keep::new_link);
}

TEST(PoolPeerLinkRule, UnansweredEndsAreTheTimeouts)
{
    EXPECT_TRUE(ended_unanswered("Connection timed out"));
    EXPECT_TRUE(ended_unanswered("peer timeout!"));
    EXPECT_FALSE(ended_unanswered("Connection reset by peer"));
    EXPECT_FALSE(ended_unanswered("EOF, socket disconnected"));
}

TEST(PoolPeerLinkRule, ARecordHoldsWhileItsNonceIsLive)
{
    LinkRecords rec;
    const auto a = at("10.0.0.1", 5024);
    rec.record(a, kHigh);
    std::set<uint64_t> live{kHigh};
    auto is_live = [&](uint64_t n) { return live.contains(n); };
    EXPECT_TRUE(rec.held(a, 1000, is_live));
    live.clear();
    EXPECT_FALSE(rec.held(a, 1000, is_live));
    rec.forget(kHigh, 1000);
    EXPECT_EQ(rec.record_count(), 0u);
    EXPECT_FALSE(rec.held(at("10.0.0.2", 5024), 1000, is_live));
}

TEST(PoolPeerLinkRule, AHeldNonceSurvivesForgetUntilTheHoldEnds)
{
    LinkRecords rec;
    const auto a = at("10.0.0.1", 5024);
    rec.record(a, kHigh);
    rec.hold(kHigh, 1000 + LinkRecords::PYTHON_HOLD);
    auto none = [](uint64_t) { return false; };
    rec.forget(kHigh, 1000);
    EXPECT_TRUE(rec.held(a, 1000, none));
    EXPECT_TRUE(rec.held(a, 1000 + LinkRecords::PYTHON_HOLD - 1, none));
    EXPECT_FALSE(rec.held(a, 1000 + LinkRecords::PYTHON_HOLD, none));
    rec.forget(kHigh, 1000 + LinkRecords::PYTHON_HOLD);
    EXPECT_EQ(rec.record_count(), 0u);
}

TEST(PoolPeerLinkRule, EarlyEndsBackOffDoublingToTheCapAndClearOnAHandshake)
{
    LinkRecords rec;
    const auto a = at("10.0.0.1", 5024);
    time_t now = 1000;
    time_t expect = LinkRecords::BACKOFF_FIRST;
    for (int i = 0; i < 12; ++i) {
        rec.early_end(a, now);
        EXPECT_TRUE(rec.backed_off(a, now + expect - 1)) << i;
        EXPECT_FALSE(rec.backed_off(a, now + expect)) << i;
        expect = std::min<time_t>(expect * 2, LinkRecords::BACKOFF_MAX);
    }
    rec.handshake_ok(a);
    EXPECT_FALSE(rec.backed_off(a, now));
    rec.early_end(a, now);
    EXPECT_FALSE(rec.backed_off(a, now + LinkRecords::BACKOFF_FIRST)) << "the step starts over after a handshake";
}

TEST(PoolPeerLinkRule, EveryMapIsCappedAndDropsItsOldestEntry)
{
    LinkRecords rec;
    for (uint32_t i = 0; i < LinkRecords::MAX_RECORDS + 100; ++i)
        rec.record(at("10.1." + std::to_string(i / 250) + "." + std::to_string(i % 250), 5024), i);
    EXPECT_EQ(rec.record_count(), LinkRecords::MAX_RECORDS);
    auto all_live = [](uint64_t) { return true; };
    EXPECT_FALSE(rec.held(at("10.1.0.0", 5024), 0, all_live)) << "the oldest record went first";
    EXPECT_TRUE(rec.held(at("10.1.2.111", 5024), 0, all_live)) << "the newest record stays";

    for (uint32_t i = 0; i < LinkRecords::MAX_BACKOFFS + 100; ++i)
        rec.early_end(at("10.2." + std::to_string(i / 250) + "." + std::to_string(i % 250), 5024), 1000);
    EXPECT_EQ(rec.backoff_count(), LinkRecords::MAX_BACKOFFS);
    EXPECT_FALSE(rec.backed_off(at("10.2.0.0", 5024), 1000));

    for (uint64_t n = 0; n < LinkRecords::MAX_DUP_NONCES + 100; ++n)
        rec.note_duplicate(n);
    EXPECT_EQ(rec.duplicate_nonce_count(), LinkRecords::MAX_DUP_NONCES);
}

TEST(PoolPeerLinkRule, OnlyTheFirstDuplicateOfANonceIsLoggedAtInfo)
{
    LinkRecords rec;
    EXPECT_TRUE(rec.note_duplicate(kHigh));
    for (int i = 0; i < 120; ++i)
        EXPECT_FALSE(rec.note_duplicate(kHigh));
    EXPECT_TRUE(rec.note_duplicate(kLow));
    EXPECT_EQ(rec.duplicates_total(), 122u);
    rec.forget(kHigh, 0);
    EXPECT_TRUE(rec.note_duplicate(kHigh)) << "a nonce that left and came back is logged once more";
}

// --- node glue on a fake nonce -> peer map ---------------------------------

TEST(PoolPeerLinkRule, RefuseDuplicateKeepsThePythonLinkAndRecordsTheRefusedDial)
{
    LinkRecords rec;
    std::map<uint64_t, FakePtr> peers;
    std::set<NetService> outbound;
    const auto inbound_addr = at("92.0.0.1", 60474);
    const auto dial_addr = at("92.0.0.1", 5024);
    peers[kHigh] = peer(inbound_addr, true, 0);
    outbound.insert(dial_addr);
    std::vector<NetService> closed;
    const bool refused = refuse_duplicate(rec, peers, outbound, peer(dial_addr, true, 0), kLow, kHigh, /*services=*/0,
                                          [&](const NetService& a) { closed.push_back(a); });
    EXPECT_TRUE(refused);
    EXPECT_TRUE(closed.empty());
    ASSERT_TRUE(peers.contains(kHigh));
    EXPECT_EQ(peers[kHigh]->addr(), inbound_addr);
    EXPECT_TRUE(dial_held(rec, peers, dial_addr, 0)) << "the refused dial is not repeated while the link lives";
}

TEST(PoolPeerLinkRule, RefuseDuplicateClosesTheLosingOldLink)
{
    LinkRecords rec;
    std::map<uint64_t, FakePtr> peers;
    std::set<NetService> outbound;
    const auto inbound_addr = at("10.0.0.9", 40000);
    const auto dial_addr = at("10.0.0.9", 9333);
    peers[kHigh] = peer(inbound_addr, true, 3);
    outbound.insert(dial_addr);
    std::vector<NetService> closed;
    // Our nonce is lower: our new outbound link wins over the old inbound one.
    const bool refused = refuse_duplicate(rec, peers, outbound, peer(dial_addr, true, 3), kLow, kHigh, /*services=*/3,
                                          [&](const NetService& a) { closed.push_back(a); });
    EXPECT_FALSE(refused);
    EXPECT_EQ(closed, std::vector<NetService>{inbound_addr});
    EXPECT_FALSE(peers.contains(kHigh)) << "the caller enters the new link next";
}

TEST(PoolPeerLinkRule, AStaleEntryForTheSameSocketIsDropped)
{
    LinkRecords rec;
    std::map<uint64_t, FakePtr> peers;
    std::set<NetService> outbound;
    const auto a = at("10.0.0.9", 40000);
    peers[kHigh] = peer(a, true, 0);
    bool closed = false;
    EXPECT_FALSE(refuse_duplicate(rec, peers, outbound, peer(a, true, 0), kLow, kHigh, 0, [&](const NetService&) { closed = true; }));
    EXPECT_FALSE(closed);
    EXPECT_FALSE(peers.contains(kHigh));
}

TEST(PoolPeerLinkRule, ADialThatEndsBeforeVersionNextToAnInboundLinkIsThatNode)
{
    LinkRecords rec;
    std::map<uint64_t, FakePtr> peers;
    std::set<NetService> outbound;
    const auto inbound_addr = at("31.0.0.1", 38836);
    const auto dial_addr = at("31.0.0.1", 5024);
    peers[kHigh] = peer(inbound_addr, true, 0);
    outbound.insert(dial_addr);
    auto dialed = peer(dial_addr, /*handshaked=*/false, 0);
    on_link_error(rec, Conns{{dial_addr, dialed}}, peers, outbound, dial_addr, "Connection reset by peer", 1000);
    EXPECT_TRUE(rec.backed_off(dial_addr, 1000));
    EXPECT_TRUE(dial_held(rec, peers, dial_addr, 1000 + LinkRecords::BACKOFF_MAX))
        << "recorded against the inbound link's nonce while it lives";
    peers.clear();
    EXPECT_FALSE(dial_held(rec, peers, dial_addr, 1000 + LinkRecords::BACKOFF_FIRST));
}

TEST(PoolPeerLinkRule, AnInboundEarlyEndIsNotBackedOff)
{
    LinkRecords rec;
    std::map<uint64_t, FakePtr> peers;
    std::set<NetService> outbound;
    const auto a = at("31.0.0.1", 38836);
    on_link_error(rec, Conns{{a, peer(a, false, 0)}}, peers, outbound, a, "Connection reset by peer", 1000);
    EXPECT_FALSE(rec.backed_off(a, 1000));
}

TEST(PoolPeerLinkRule, APythonLinkThatTimesOutHoldsItsAddressesForPythonsTimeout)
{
    for (const std::string err : {"Connection timed out", "peer timeout!"}) {
        LinkRecords rec;
        std::map<uint64_t, FakePtr> peers;
        std::set<NetService> outbound;
        const auto inbound_addr = at("92.0.0.1", 60474);
        const auto advertised = at("92.0.0.1", 5024);
        peers[kHigh] = peer(inbound_addr, true, 0);
        rec.record(advertised, kHigh);                       // from its addrme
        on_link_error(rec, Conns{}, peers, outbound, inbound_addr, err, 1000);
        const auto nonce = nonce_at(peers, inbound_addr);
        peers.clear();                                       // the node's cleanup
        after_link_removed(rec, peers, nonce, 1000);
        EXPECT_TRUE(dial_held(rec, peers, advertised, 1000 + LinkRecords::PYTHON_HOLD - 1)) << err;
        EXPECT_FALSE(dial_held(rec, peers, advertised, 1000 + LinkRecords::PYTHON_HOLD)) << err;
    }
}

TEST(PoolPeerLinkRule, NoHoldForAResetOrForAC2poolPeer)
{
    struct Case { std::string err; uint64_t services; };
    for (const auto& c : {Case{"Connection reset by peer", 0}, Case{"Connection timed out", 3},
                          Case{"Connection timed out", 1}}) {
        LinkRecords rec;
        std::map<uint64_t, FakePtr> peers;
        std::set<NetService> outbound;
        const auto inbound_addr = at("92.0.0.1", 60474);
        const auto advertised = at("92.0.0.1", 5024);
        peers[kHigh] = peer(inbound_addr, true, c.services);
        rec.record(advertised, kHigh);
        on_link_error(rec, Conns{}, peers, outbound, inbound_addr, c.err, 1000);
        const auto nonce = nonce_at(peers, inbound_addr);
        peers.clear();
        after_link_removed(rec, peers, nonce, 1000);
        EXPECT_FALSE(dial_held(rec, peers, advertised, 1000)) << c.err << " services=" << c.services;
    }
}

TEST(PoolPeerLinkRule, OnHandshakeRecordsADialAndClearsItsBackoff)
{
    LinkRecords rec;
    std::map<uint64_t, FakePtr> peers;
    std::set<NetService> outbound;
    const auto a = at("10.0.0.3", 9333);
    rec.early_end(a, 1000);
    outbound.insert(a);
    on_handshake(rec, outbound, peer(a, true, 3), kHigh);
    peers[kHigh] = peer(a, true, 3);
    EXPECT_FALSE(rec.backed_off(a, 1000));
    EXPECT_TRUE(dial_held(rec, peers, a, 1000));
    // An inbound handshake records nothing.
    LinkRecords rec2;
    on_handshake(rec2, std::set<NetService>{}, peer(at("10.0.0.4", 41000), true, 3), kHigh);
    EXPECT_EQ(rec2.record_count(), 0u);
}

TEST(PoolPeerLinkRule, ABackoffGoesWhenItsNodeIsForgotten)
{
    LinkRecords rec;
    const auto a = at("31.0.0.1", 5024);
    rec.record(a, kHigh);
    for (int i = 0; i < 12; ++i)
        rec.early_end(a, 1000);
    ASSERT_TRUE(rec.backed_off(a, 1000 + LinkRecords::BACKOFF_MAX - 1));
    rec.forget(kHigh, 1000);
    EXPECT_FALSE(rec.backed_off(a, 1000)) << "the node is gone: its address is dialed at once";
    EXPECT_FALSE(dial_held(rec, std::map<uint64_t, FakePtr>{}, a, 1000));
}

TEST(PoolPeerLinkRule, AHeldNodeIsDialedWhenItsHoldEndsNotWhenItsBackoffEnds)
{
    LinkRecords rec;
    const auto a = at("31.0.0.1", 5024);
    rec.record(a, kHigh);
    for (int i = 0; i < 12; ++i)
        rec.early_end(a, 1000);
    rec.hold(kHigh, 1000 + LinkRecords::PYTHON_HOLD);
    rec.forget(kHigh, 1000);
    const std::map<uint64_t, FakePtr> none;
    EXPECT_TRUE(dial_held(rec, none, a, 1000 + LinkRecords::PYTHON_HOLD - 1));
    EXPECT_FALSE(dial_held(rec, none, a, 1000 + LinkRecords::PYTHON_HOLD));
}

TEST(PoolPeerLinkRule, AnyHandshakeOfTheNodeClearsItsAddressesBackoffs)
{
    LinkRecords rec;
    const auto a = at("31.0.0.1", 5024);
    rec.record(a, kHigh);
    rec.early_end(a, 1000);
    on_handshake(rec, std::set<NetService>{}, peer(at("31.0.0.1", 41000), true, 0), kHigh);   // inbound
    EXPECT_FALSE(rec.backed_off(a, 1000));
    // Another node's handshake leaves it alone.
    const auto b = at("31.0.0.2", 5024);
    rec.record(b, kLow);
    rec.early_end(b, 1000);
    on_handshake(rec, std::set<NetService>{}, peer(at("31.0.0.1", 41001), true, 0), kHigh);
    EXPECT_TRUE(rec.backed_off(b, 1000));
}

TEST(PoolPeerLinkRule, BootstrapAndAddnodeAddressesBackOffTo120sAtMost)
{
    LinkRecords rec;
    const auto pinned = at("10.0.0.7", 5024);
    const auto other = at("10.0.0.8", 5024);
    rec.pin({pinned});
    for (int i = 0; i < 12; ++i) {
        rec.early_end(pinned, 1000);
        rec.early_end(other, 1000);
    }
    EXPECT_TRUE(rec.backed_off(pinned, 1000 + LinkRecords::BACKOFF_MAX_PINNED - 1));
    EXPECT_FALSE(rec.backed_off(pinned, 1000 + LinkRecords::BACKOFF_MAX_PINNED));
    EXPECT_TRUE(rec.backed_off(other, 1000 + LinkRecords::BACKOFF_MAX - 1));
}

// --- dials made by HOST:PORT name --------------------------------------------

namespace {
FakePtr named(const NetService& endpoint, const NetService& name, bool handshaked, uint64_t services)
{
    auto p = peer(endpoint, handshaked, services);
    p->m_dial = name;
    return p;
}
} // namespace

TEST(PoolPeerLinkRule, ANameDialRecordsTheNameAsWellAsTheEndpoint)
{
    const auto name = at("seed.link-kat.test", 5024);
    const auto endpoint = at("10.9.0.1", 5024);
    LinkRecords rec;
    std::map<uint64_t, FakePtr> peers;
    std::set<NetService> outbound{endpoint};
    rec.early_end(name, 1000);
    auto p = named(endpoint, name, true, 3);
    on_handshake(rec, outbound, p, kHigh);
    peers[kHigh] = p;
    EXPECT_TRUE(dial_held(rec, peers, name, 1000)) << "the name is not redialed while the node is linked";
    EXPECT_TRUE(dial_held(rec, peers, endpoint, 1000));
    EXPECT_FALSE(rec.backed_off(name, 1000)) << "the handshake clears the name's backoff";
    peers.clear();
    after_link_removed(rec, peers, std::optional<uint64_t>{kHigh}, 1000);
    EXPECT_FALSE(dial_held(rec, peers, name, 1000));
}

TEST(PoolPeerLinkRule, ARefusedNameDialRecordsTheName)
{
    const auto name = at("seed.link-kat.test", 5024);
    const auto endpoint = at("92.0.0.1", 5024);
    LinkRecords rec;
    std::map<uint64_t, FakePtr> peers;
    std::set<NetService> outbound{endpoint};
    peers[kHigh] = peer(at("92.0.0.1", 60474), true, 0);
    EXPECT_TRUE(refuse_duplicate(rec, peers, outbound, named(endpoint, name, true, 0), kLow, kHigh, 0,
                                 [](const NetService&) {}));
    EXPECT_TRUE(dial_held(rec, peers, name, 0));
}

TEST(PoolPeerLinkRule, AnEarlyEndOfANameDialBacksOffTheName)
{
    const auto name = at("seed.link-kat.test", 5024);
    const auto endpoint = at("31.0.0.1", 5024);
    LinkRecords rec;
    std::map<uint64_t, FakePtr> peers;
    std::set<NetService> outbound{endpoint};
    peers[kHigh] = peer(at("31.0.0.1", 38836), true, 0);
    auto dialed = named(endpoint, name, false, 0);
    on_link_error(rec, Conns{{endpoint, dialed}}, peers, outbound, endpoint, "Connection reset by peer", 1000);
    EXPECT_TRUE(rec.backed_off(name, 1000));
    EXPECT_TRUE(dial_held(rec, peers, name, 1000 + LinkRecords::BACKOFF_MAX)) << "recorded as the inbound node";
}

TEST(PoolPeerLinkRule, AnEarlyEndIsNotTiedToAnyNodeWhenTwoInboundLinksShareTheIp)
{
    const auto dial_addr = at("31.0.0.1", 5024);
    LinkRecords rec;
    std::map<uint64_t, FakePtr> peers;
    std::set<NetService> outbound{dial_addr};
    peers[kHigh] = peer(at("31.0.0.1", 38836), true, 0);
    peers[kLow] = peer(at("31.0.0.1", 38837), true, 0);
    on_link_error(rec, Conns{{dial_addr, peer(dial_addr, false, 0)}}, peers, outbound, dial_addr,
                  "Connection reset by peer", 1000);
    EXPECT_TRUE(rec.backed_off(dial_addr, 1000));
    EXPECT_FALSE(dial_held(rec, peers, dial_addr, 1000 + LinkRecords::BACKOFF_FIRST))
        << "two nodes behind the IP: the address is neither's";
}

TEST(PoolPeerLinkRule, ADialThatLandsOnALiveEndpointKeepsTheLiveLinkAndHoldsTheName)
{
    const auto name = at("seed.link-kat.test", 5024);
    const auto endpoint = at("10.9.0.1", 5024);
    LinkRecords rec;
    std::map<uint64_t, FakePtr> peers;
    auto live = peer(endpoint, true, 3);
    peers[kHigh] = live;
    EXPECT_TRUE(landed_on_live_link(rec, Conns{{endpoint, live}}, peers, endpoint, name));
    EXPECT_TRUE(dial_held(rec, peers, name, 0)) << "the name is the live link's node";
    EXPECT_FALSE(landed_on_live_link(rec, Conns{}, peers, endpoint, name)) << "a free endpoint";
}

TEST(PoolPeerLinkRule, ADialThatLandsOnALinkBeforeItsHandshakeRecordsNothing)
{
    const auto name = at("seed.link-kat.test", 5024);
    const auto endpoint = at("10.9.0.1", 5024);
    LinkRecords rec;
    std::map<uint64_t, FakePtr> peers;
    EXPECT_TRUE(landed_on_live_link(rec, Conns{{endpoint, peer(endpoint, false, 0)}}, peers, endpoint, name));
    peers[kHigh] = peer(at("10.9.0.2", 5024), true, 3);
    EXPECT_FALSE(dial_held(rec, peers, name, 0));
}

// Only a link's first addrme is its node's own listen port: a later one may be
// a relayed loopback peer's (p2p.py:296-298). None before the handshake.
TEST(PoolPeerLinkRule, OnlyALinksFirstAddrmeIsRecorded)
{
    LinkRecords rec;
    auto p = peer(at("10.9.0.5", 40000), /*handshaked=*/false, 0);
    p->m_nonce = kHigh;
    auto live = [](uint64_t n) { return n == kHigh; };
    on_addrme(rec, p, 5024);
    EXPECT_FALSE(rec.held(at("10.9.0.5", 5024), 0, live)) << "an addrme before the handshake is recorded";
    p->m_other_version = 3501;
    on_addrme(rec, p, 5024);
    on_addrme(rec, p, 5025);
    EXPECT_TRUE(rec.held(at("10.9.0.5", 5024), 0, live));
    EXPECT_FALSE(rec.held(at("10.9.0.5", 5025), 0, live)) << "a relayed addrme is taken as the link's node";
}

// A write in flight when the kernel times the link out reports it through
// core::write_error_text, one fixed text on every platform: the link ended
// unanswered, as for a read. Another write error keeps the system's text.
TEST(PoolPeerLinkRule, AWriteTimeoutEndsALinkUnanswered)
{
    const boost::system::error_code ec = boost::asio::error::timed_out;
    EXPECT_EQ(core::write_error_text(ec), WRITE_TIMED_OUT_TEXT);
    const boost::system::error_code pipe = boost::asio::error::broken_pipe;
    EXPECT_EQ(core::write_error_text(pipe), "Socket::write error: " + pipe.message());
    EXPECT_TRUE(ended_unanswered(WRITE_TIMED_OUT_TEXT));
    EXPECT_TRUE(ended_unanswered(TIMED_OUT_TEXT));
    EXPECT_FALSE(ended_unanswered("Socket::write error: Broken pipe"));
}

// The self path never bans a name that lands on localhost, in either form a
// dual-stack listener hands over (::ffff:127.0.0.1 collapses to 127.0.0.1 in
// NetAddress): the same compare as ban_self_connection and p2p.py:113. A name
// on any other host is banned.
TEST(PoolPeerLinkRule, ASelfNameOnLocalhostIsNotBanned)
{
    struct FakeNode
    {
        std::vector<NetService> banned;
        void ban_name_with(const NetService& name, const NetService&, std::chrono::seconds)
        {
            banned.push_back(name);
        }
    };
    const NetService name{std::string("self.example.test"), 5024};
    for (const char* host : {"127.0.0.1", "::ffff:127.0.0.1"}) {
        FakeNode node;
        auto p = peer(NetService{boost::asio::ip::tcp::endpoint(boost::asio::ip::make_address(host), 5024)},
                      true, 3);
        p->m_dial = name;
        ban_self_name(node, p);
        EXPECT_TRUE(node.banned.empty()) << host;
    }
    FakeNode node;
    auto p = peer(at("10.9.0.7", 5024), true, 3);
    p->m_dial = name;
    ban_self_name(node, p);
    EXPECT_TRUE(node.banned.size() == 1 && node.banned.front() == name);
}

// ---- A node whose links to us end unacknowledged ----

namespace {
const auto kNobody = [](uint64_t) { return false; };
}

TEST(PoolPeerLinkRule, OnlyAKernelTimeoutCountsAsUnacknowledged)
{
    for (const std::string err : {"Connection timed out", "Socket::write error: Connection timed out"})
        EXPECT_TRUE(ended_unacknowledged(err)) << err;
    for (const std::string err : {"peer timeout!", "Connection reset by peer", "EOF, socket disconnected"})
        EXPECT_FALSE(ended_unacknowledged(err)) << err;
}

TEST(PoolPeerLinkRule, TheLastUnacknowledgedEndDecidesWhoseDialIsUsed)
{
    const auto endpoint = at("92.0.0.1", 5024);
    struct Case { bool outbound; std::string err; bool ours; };
    for (const auto& c : {Case{false, "Connection timed out", true},
                          Case{false, "Socket::write error: Connection timed out", true},
                          Case{false, "peer timeout!", false},
                          Case{false, "Connection reset by peer", false},
                          Case{true, "Connection timed out", false}})
        for (const uint64_t services : {0, 1, 3}) {
            LinkRecords rec;
            std::map<uint64_t, FakePtr> peers;
            std::set<NetService> outbound;
            rec.reached(endpoint, kHigh);
            if (c.outbound)
                rec.inbound_ended(kHigh, "92.0.0.1", 0, kNobody);   // an earlier one
            const auto a = c.outbound ? endpoint : at("92.0.0.1", 60474);
            peers[kHigh] = peer(a, true, services);
            if (c.outbound)
                outbound.insert(a);
            on_link_error(rec, Conns{}, peers, outbound, a, c.err, 1000);
            EXPECT_EQ(rec.dial_instead(kHigh, "92.0.0.1").has_value(), c.ours) << c.err;
            EXPECT_EQ(rec.version_waits("92.0.0.1"), c.ours) << c.err;
            // Only p2pool keeps its end of the lost link.
            const bool python = c.ours && services == 0;
            EXPECT_EQ(rec.end_held(endpoint, 1000 + LinkRecords::PYTHON_HOLD - 1), python) << c.err;
            EXPECT_FALSE(rec.end_held(endpoint, 1000 + LinkRecords::PYTHON_HOLD));
        }
}

TEST(PoolPeerLinkRule, OnlyANodeOurDialReachedAtItsIpIsDialedInstead)
{
    const auto endpoint = at("92.0.0.1", 5024);
    LinkRecords rec;
    rec.inbound_ended(kHigh, "92.0.0.1", 0, kNobody);
    EXPECT_FALSE(rec.dial_instead(kHigh, "92.0.0.1")) << "never reached";
    EXPECT_FALSE(rec.version_waits("92.0.0.1"));
    rec.reached(endpoint, kHigh);
    rec.inbound_ended(kHigh, "92.0.0.9", 0, kNobody);
    EXPECT_FALSE(rec.dial_instead(kHigh, "92.0.0.9")) << "it moved to another IP";
    rec.inbound_ended(kHigh, "92.0.0.1", 0, kNobody);
    EXPECT_EQ(rec.dial_instead(kHigh, "92.0.0.1"), std::optional<NetService>{endpoint});
    EXPECT_FALSE(rec.dial_instead(kHigh, "92.0.0.9"));

    // After a restart the node has a new nonce: its addrme names the address.
    // With the old nonce still linked, the address is another node's.
    for (const bool old_live : {false, true}) {
        LinkRecords r;
        r.reached(endpoint, kHigh);
        r.inbound_ended(kLow, "92.0.0.1", 0, kNobody);
        EXPECT_FALSE(r.dial_instead(kLow, "92.0.0.1")) << "no addrme from it";
        r.record(endpoint, kLow);
        r.inbound_ended(kLow, "92.0.0.1", 0, [&](uint64_t n) { return old_live && n == kHigh; });
        EXPECT_EQ(r.dial_instead(kLow, "92.0.0.1").has_value(), !old_live);
    }
}

namespace {

// A link node kHigh dialed to us, and the dials take_over starts.
struct TakeOver
{
    NetService endpoint = at("92.0.0.1", 5024);
    LinkRecords rec;
    std::map<uint64_t, FakePtr> peers;
    std::set<NetService> busy;
    FakePtr link = peer(at("92.0.0.1", 60474), true, 3);
    bool banned = false;
    int dials = 0;

    explicit TakeOver(time_t held_until = 0)
    {
        rec.reached(endpoint, kHigh);
        rec.inbound_ended(kHigh, "92.0.0.1", held_until, kNobody);
        link->m_version_waits = true;
    }
    bool run(time_t now)
    {
        return take_over(rec, peers, link, kHigh, now, [&](const NetService& a) { return busy.contains(a); },
                         [&](const NetService&) { return !banned; },
                         [&](const NetService& a) { EXPECT_EQ(a, endpoint); busy.insert(a); ++dials; });
    }
};

} // namespace

TEST(PoolPeerLinkRule, ATakeOverIsOncePerIntervalAndWaitsForItsDial)
{
    TakeOver t;
    EXPECT_TRUE(t.run(1000));
    EXPECT_TRUE(t.run(1000 + LinkRecords::TAKE_OVER_WAIT - 1)) << "our dial is on its way";
    EXPECT_FALSE(t.run(1000 + LinkRecords::TAKE_OVER_WAIT));
    t.busy.clear();   // it failed
    EXPECT_FALSE(t.run(1001)) << "the node keeps its link at once";
    EXPECT_FALSE(t.run(1000 + LinkRecords::TAKE_OVER_INTERVAL - 1));
    EXPECT_EQ(t.dials, 1);
    EXPECT_TRUE(t.run(1000 + LinkRecords::TAKE_OVER_INTERVAL));
    EXPECT_EQ(t.dials, 2);
}

TEST(PoolPeerLinkRule, ATakeOverUsesADialAlreadyInFlight)
{
    TakeOver t;
    t.busy.insert(t.endpoint);
    EXPECT_TRUE(t.run(1000));
    EXPECT_EQ(t.dials, 0);
    EXPECT_FALSE(t.run(1000 + LinkRecords::TAKE_OVER_WAIT)) << "it counts as the take-over";
}

TEST(PoolPeerLinkRule, NoTakeOverOfAKeptOrBannedLink)
{
    TakeOver read;
    read.link->m_version_waits = false;
    EXPECT_FALSE(read.run(1000)) << "the node has read our version";
    TakeOver banned;
    banned.banned = true;
    EXPECT_FALSE(banned.run(1000));
    TakeOver linked;   // refuse_duplicate decides: never both links closed
    linked.peers[kHigh] = peer(at("92.0.0.1", 60480), true, 3);
    EXPECT_FALSE(linked.run(1000));
    EXPECT_EQ(read.dials + banned.dials + linked.dials, 0);
}

// p2pool keeps its end of a lost link for up to 100 s: until then it would
// refuse our dial, so the node is neither linked nor dialed, and the take-over
// comes after it.
TEST(PoolPeerLinkRule, ATakeOverWaitsForTheNodesEndOfTheLostLink)
{
    TakeOver t(/*held_until=*/1110);
    EXPECT_TRUE(t.run(1000));
    EXPECT_TRUE(t.run(1109));
    EXPECT_EQ(t.dials, 0);
    EXPECT_TRUE(t.run(1110));
    EXPECT_EQ(t.dials, 1);
}

TEST(PoolPeerLinkRule, ADialRefusedAsADuplicateReachedTheNode)
{
    LinkRecords rec;
    std::map<uint64_t, FakePtr> peers;
    std::set<NetService> outbound;
    const auto dial = at("92.0.0.1", 5024);
    peers[kHigh] = peer(at("92.0.0.1", 60474), true, 0);
    outbound.insert(dial);
    ASSERT_TRUE(refuse_duplicate(rec, peers, outbound, peer(dial, true, 0), kLow, kHigh, 0, [](const NetService&) {}));
    rec.inbound_ended(kHigh, "92.0.0.1", 0, kNobody);
    EXPECT_EQ(rec.dial_instead(kHigh, "92.0.0.1"), std::optional<NetService>{dial});
}

// The node dialed us and has not read our version, so it has no duplicate:
// our own link to it stays, whatever the keep rule says for its kind.
TEST(PoolPeerLinkRule, ALinkWhoseNodeHasNotReadOurVersionDoesNotReplaceOurs)
{
    for (const uint64_t services : {0, 1, 3})
        for (const bool waits : {true, false}) {
            LinkRecords rec;
            std::map<uint64_t, FakePtr> peers;
            std::set<NetService> outbound;
            const auto ours = at("92.0.0.1", 5024);
            peers[kLow] = peer(ours, true, services);
            outbound.insert(ours);
            auto in = peer(at("92.0.0.1", 60474), true, services);
            in->m_version_waits = waits;
            // Its nonce is lower: the keep rule would take its dial.
            const bool refused = refuse_duplicate(rec, peers, outbound, in, kHigh, kLow, services, [](const NetService&) {});
            EXPECT_EQ(refused, waits || services == 0) << services;
        }
}

TEST(PoolPeerLinkRule, TheReachedMapIsCapped)
{
    LinkRecords rec;
    for (uint32_t i = 0; i < LinkRecords::MAX_REACHED + 10; ++i)
        rec.reached(at("92.0.0.1", static_cast<uint16_t>(1000 + i)), i);
    EXPECT_EQ(rec.reached_count(), LinkRecords::MAX_REACHED);
    rec.inbound_ended(0, "92.0.0.1", 0, kNobody);
    EXPECT_FALSE(rec.dial_instead(0, "92.0.0.1")) << "the oldest went";
}
