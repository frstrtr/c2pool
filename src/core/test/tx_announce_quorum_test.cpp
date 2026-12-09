// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// core::coin::TxAnnounceQuorum (core/coin/tx_announce_quorum.hpp): a relayed
// transaction (keyed by its wtxid) is template-eligible when the protected
// peer noted it, or peers in at least 2 distinct network groups did. Network
// group (Core GetGroup): IPv4 /16, an IPv6 address carrying an IPv4 one by
// that IPv4's /16, other IPv6 /32 (2001:470::/36 by /36), else one group per
// network. Peer keys as PeerEndpoint::to_string() makes them. Bounded
// (eligible ids the pool does not hold go first, then pending ones; a
// per-peer cap on pending ids) and expiring.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <core/coin/tx_announce_quorum.hpp>
#include <core/netaddress.hpp>

#include <chrono>
#include <string>

namespace {

using core::coin::TxAnnounceQuorum;
using namespace std::chrono_literals;

uint256 id(unsigned n)
{
    uint256 h;
    h.SetHex(std::to_string(1000 + n));
    return h;
}

} // namespace

TEST(TxAnnounceQuorum, OneAnnouncerIsNotEnough)
{
    TxAnnounceQuorum q;
    q.note(id(1), "1.2.3.4:9333");
    EXPECT_FALSE(q.eligible(id(1)));
    q.note(id(1), "1.2.3.4:9333");   // the same peer again
    EXPECT_FALSE(q.eligible(id(1)));
}

TEST(TxAnnounceQuorum, TwoPeersInOneSlash16AreOneGroup)
{
    TxAnnounceQuorum q;
    q.note(id(1), "1.2.3.4:9333");
    q.note(id(1), "1.2.200.9:9333");
    EXPECT_FALSE(q.eligible(id(1))) << "1.2.0.0/16 twice";
}

TEST(TxAnnounceQuorum, TwoDistinctSlash16sAreEligible)
{
    TxAnnounceQuorum q;
    q.note(id(1), "1.2.3.4:9333");
    q.note(id(1), "1.3.3.4:9333");
    EXPECT_TRUE(q.eligible(id(1)));
    EXPECT_FALSE(q.eligible(id(2))) << "a txid nobody noted";
}

TEST(TxAnnounceQuorum, Ipv6Slash32AndMappedIpv4)
{
    EXPECT_EQ(TxAnnounceQuorum::netgroup("2001:db8:1::1"), TxAnnounceQuorum::netgroup("2001:db8:ffff::2"));
    EXPECT_NE(TxAnnounceQuorum::netgroup("2001:db8::1"), TxAnnounceQuorum::netgroup("2001:db9::1"));
    EXPECT_EQ(TxAnnounceQuorum::netgroup("::ffff:1.2.3.4"), TxAnnounceQuorum::netgroup("1.2.9.9"));

    TxAnnounceQuorum q;
    q.note(id(1), "[2001:db8:1::1]:9333");
    q.note(id(1), "[2001:db8:2::1]:9333");
    EXPECT_FALSE(q.eligible(id(1))) << "one /32";
    q.note(id(1), "[::ffff:5.6.7.8]:9333");
    EXPECT_TRUE(q.eligible(id(1))) << "a mapped IPv4 is its own /16 group";

    EXPECT_EQ(TxAnnounceQuorum::host_of("1.2.3.4:9333"), "1.2.3.4");
    EXPECT_EQ(TxAnnounceQuorum::host_of("[2001:db8::1]:9333"), "2001:db8::1");
    EXPECT_EQ(TxAnnounceQuorum::host_of("2001:db8::1:9333"), "2001:db8::1");
    EXPECT_EQ(TxAnnounceQuorum::host_of("1.2.3.4"), "1.2.3.4");
}

// The keys the coin broadcaster hands over are PeerEndpoint::to_string():
// "host:port" with an IPv6 host unbracketed. Their host is the endpoint's,
// and two IPv6 peers in distinct /32s are two groups (not one "name").
TEST(TxAnnounceQuorum, ProductionPeerKeysGroupByTheirHost)
{
    const auto v6a = PeerEndpoint::from("2001:db8:1::1", 22556);
    const auto v6b = PeerEndpoint::from("2001:db8:ffff::2", 22556);
    const auto v6c = PeerEndpoint::from("2a01:4f8::7", 19335);
    const auto v4 = PeerEndpoint::from("203.0.113.9", 22556);
    ASSERT_TRUE(v6a && v6b && v6c && v4);
    for (const auto* e : {&*v6a, &*v6b, &*v6c, &*v4})
        EXPECT_EQ(TxAnnounceQuorum::host_of(e->to_string()), e->host()) << e->to_string();
    EXPECT_EQ(TxAnnounceQuorum::netgroup(TxAnnounceQuorum::host_of(v6a->to_string())), "v6:2001:0db8");

    TxAnnounceQuorum q;
    q.note(id(1), v6a->to_string());
    q.note(id(1), v6b->to_string());
    EXPECT_FALSE(q.eligible(id(1))) << "one /32";
    q.note(id(1), v6c->to_string());
    EXPECT_TRUE(q.eligible(id(1))) << "two IPv6 /32s are two groups";

    q.note(id(2), v6a->to_string());
    q.note(id(2), v4->to_string());
    EXPECT_TRUE(q.eligible(id(2))) << "an IPv6 and an IPv4 peer";
}

TEST(TxAnnounceQuorum, ProtectedPeerAloneIsEnough)
{
    TxAnnounceQuorum q;
    q.set_protected("192.168.86.197:9333");
    q.note(id(1), "192.168.86.197:9333");
    EXPECT_TRUE(q.eligible(id(1)));
    q.note(id(2), "192.168.86.198:9333");   // another LAN host: not the protected one
    EXPECT_FALSE(q.eligible(id(2)));

    q.set_protected(std::nullopt);           // its slot lost the handshake
    q.note(id(3), "192.168.86.197:9333");
    EXPECT_FALSE(q.eligible(id(3))) << "no protected peer: the quorum rule";
}

// Every host that is not an IP address is one group per network: two onion
// peers (or two i2p, or two names) are one group.
TEST(TxAnnounceQuorum, NonIpHostsAreOneGroupPerNetwork)
{
    EXPECT_EQ(TxAnnounceQuorum::netgroup("abc.onion"), TxAnnounceQuorum::netgroup("def.onion"));
    EXPECT_EQ(TxAnnounceQuorum::netgroup("abc.i2p"), TxAnnounceQuorum::netgroup("def.i2p"));
    EXPECT_NE(TxAnnounceQuorum::netgroup("abc.onion"), TxAnnounceQuorum::netgroup("abc.i2p"));
    EXPECT_EQ(TxAnnounceQuorum::netgroup("seed.example.org"), TxAnnounceQuorum::netgroup("node.example.net"));

    TxAnnounceQuorum q;
    q.note(id(1), "abcdefghijklmnop.onion:9333");
    q.note(id(1), "qrstuvwxyzabcdef.onion:9333");
    EXPECT_FALSE(q.eligible(id(1))) << "two onion peers are one group";
    q.note(id(1), "1.2.3.4:9333");
    EXPECT_TRUE(q.eligible(id(1))) << "onion + an IPv4 /16: two groups";
}

// A txid still waiting for its second group is dropped 30 min after its
// first note.
TEST(TxAnnounceQuorum, APendingTxidExpiresAt30Minutes)
{
    TxAnnounceQuorum q;
    const auto t0 = TxAnnounceQuorum::Clock::now();
    q.note(id(1), "1.2.3.4:1", t0);
    q.note(id(2), "1.2.3.4:1", t0 + 29min);
    q.note(id(2), "1.3.3.4:1", t0 + 29min);      // eligible: kept
    q.note(id(3), "9.9.9.9:1", t0 + 30min);      // a note expires what is due
    EXPECT_EQ(q.size(), 2u) << "the pending txid went, the eligible one stayed";
    q.note(id(1), "1.3.3.4:1", t0 + 30min);      // a second group after it went: a fresh record
    EXPECT_FALSE(q.eligible(id(1), t0 + 30min));
}

// An eligible txid stays until forget(), the bound, or the 72 h backstop: a
// low-fee tx waiting hours in the pool keeps its place in templates.
TEST(TxAnnounceQuorum, AnEligibleTxidStaysPastTwoHours)
{
    TxAnnounceQuorum q;
    const auto t0 = TxAnnounceQuorum::Clock::now();
    q.note(id(1), "1.2.3.4:1", t0);
    q.note(id(1), "1.3.3.4:1", t0 + 1min);
    q.note(id(2), "9.9.9.9:1", t0 + 2h);         // runs the expiry
    EXPECT_TRUE(q.eligible(id(1), t0 + 2h));
    EXPECT_TRUE(q.eligible(id(1), t0 + 71h));
    EXPECT_FALSE(q.eligible(id(1), t0 + 72h)) << "the backstop";
    q.note(id(3), "9.9.9.9:1", t0 + 72h);        // runs the backstop: 1 goes (2's pending note went at 2h30)
    EXPECT_EQ(q.size(), 1u);
    EXPECT_EQ(q.index_sizes(), (std::pair<size_t, size_t>{1, 1}));
}

// Past the bound (no eligible id outside the pool) a pending id goes first,
// the oldest of them; an eligible one goes only when none is pending.
TEST(TxAnnounceQuorum, BoundEvictsPendingFirst)
{
    TxAnnounceQuorum::Config c;
    c.max_entries = 3;
    TxAnnounceQuorum q(c);
    const auto t0 = TxAnnounceQuorum::Clock::now();
    for (unsigned i = 1; i <= 2; ++i) {                       // 1, 2 eligible, in the pool
        q.note(id(i), "1.2.3.4:1", t0 + std::chrono::seconds(i));
        q.note(id(i), "1.3.3.4:1", t0 + std::chrono::seconds(i));
        q.set_pooled(id(i), true);
    }
    q.note(id(3), "1.4.3.4:1", t0 + 3s);                     // pending
    q.note(id(4), "1.5.3.4:1", t0 + 4s);                     // past the bound
    EXPECT_EQ(q.size(), 3u);
    EXPECT_FALSE(q.eligible(id(3), t0 + 5s));
    EXPECT_EQ(q.index_sizes().second, 1u) << "the pending id 3 went, not the oldest eligible";
    EXPECT_TRUE(q.eligible(id(1), t0 + 5s));
    EXPECT_TRUE(q.eligible(id(2), t0 + 5s));

    q.note(id(4), "1.6.3.4:1", t0 + 6s);                     // 4 eligible: none pending
    q.set_pooled(id(4), true);
    q.note(id(5), "1.7.3.4:1", t0 + 7s);
    EXPECT_FALSE(q.eligible(id(1), t0 + 8s)) << "none pending: the oldest eligible went";
    EXPECT_TRUE(q.eligible(id(2), t0 + 8s));
    EXPECT_TRUE(q.eligible(id(4), t0 + 8s));
}

// Many pending ids (one note each) past the bound evict no eligible record
// of a tx in the pool.
TEST(TxAnnounceQuorum, ManyPendingIdsEvictNoEligibleRecord)
{
    TxAnnounceQuorum::Config c;
    c.max_entries = 100;
    TxAnnounceQuorum q(c);
    const auto t0 = TxAnnounceQuorum::Clock::now();
    for (unsigned i = 1; i <= 10; ++i) {                      // eligible, in the pool
        q.note(id(i), "1.2.3.4:1", t0);
        q.note(id(i), "1.3.3.4:1", t0);
        q.set_pooled(id(i), true);
    }
    for (unsigned i = 0; i < 5000; ++i)
        q.note(id(1000 + i), "9.9.9." + std::to_string(i % 250) + ":" + std::to_string(1 + i / 250), t0 + 1s);
    EXPECT_EQ(q.size(), 100u);
    for (unsigned i = 1; i <= 10; ++i)
        EXPECT_TRUE(q.eligible(id(i), t0 + 2s)) << i;
}

// A peer first-notes at most max_pending_per_peer pending ids; past that its
// own oldest pending one goes, nobody else's. An id that turned eligible no
// longer counts against it.
TEST(TxAnnounceQuorum, APeerAtItsPendingCapLosesItsOwnOldest)
{
    TxAnnounceQuorum::Config c;
    c.max_pending_per_peer = 3;
    TxAnnounceQuorum q(c);
    const auto t0 = TxAnnounceQuorum::Clock::now();
    const std::string a = "1.2.3.4:1", b = "5.6.7.8:1";
    q.note(id(10), b, t0);                                    // b's pending id
    for (unsigned i = 1; i <= 3; ++i)
        q.note(id(i), a, t0 + std::chrono::seconds(i));
    EXPECT_EQ(q.pending_of(a), 3u);
    q.note(id(4), a, t0 + 4s);
    EXPECT_EQ(q.pending_of(a), 3u);
    EXPECT_EQ(q.size(), 4u) << "a's oldest (1) went, b's 10 stayed";
    q.note(id(1), b, t0 + 5s);                                // a fresh record of 1, first-noted by b
    EXPECT_FALSE(q.eligible(id(1), t0 + 5s)) << "1's note from a went with it";
    EXPECT_EQ(q.pending_of(b), 2u);

    q.note(id(2), b, t0 + 6s);                                // 2 eligible: a's count drops
    EXPECT_TRUE(q.eligible(id(2), t0 + 6s));
    EXPECT_EQ(q.pending_of(a), 2u);
    q.note(id(5), a, t0 + 7s);
    EXPECT_EQ(q.pending_of(a), 3u);
    EXPECT_TRUE(q.eligible(id(2), t0 + 7s)) << "nothing of a's went";
    EXPECT_EQ(q.size(), 6u);
}

// Once eligible an id keeps no more groups.
TEST(TxAnnounceQuorum, GroupsStopGrowingOnceEligible)
{
    TxAnnounceQuorum q;
    q.note(id(1), "1.2.3.4:1");
    q.note(id(1), "1.3.3.4:1");
    for (int i = 4; i < 40; ++i)
        q.note(id(1), "1." + std::to_string(i) + ".3.4:1");
    EXPECT_TRUE(q.eligible(id(1)));
    EXPECT_EQ(q.group_count(id(1)), 2u);
}

TEST(TxAnnounceQuorum, ClearForgetsEverything)
{
    TxAnnounceQuorum q;
    q.note(id(1), "1.2.3.4:1");
    q.note(id(1), "1.3.3.4:1");
    q.note(id(2), "1.2.3.4:1");
    q.clear();
    EXPECT_EQ(q.size(), 0u);
    EXPECT_FALSE(q.eligible(id(1)));
    EXPECT_EQ(q.index_sizes(), (std::pair<size_t, size_t>{0, 0}));
    EXPECT_EQ(q.pending_of("1.2.3.4:1"), 0u);
}

TEST(TxAnnounceQuorum, ForgetRemoves)
{
    TxAnnounceQuorum q;
    q.note(id(1), "1.2.3.4:1");
    q.note(id(1), "1.3.3.4:1");
    ASSERT_TRUE(q.eligible(id(1)));
    q.note(id(2), "1.2.3.4:1");                 // pending
    q.forget(id(1));
    q.forget(id(2));
    EXPECT_FALSE(q.eligible(id(1)));
    EXPECT_EQ(q.size(), 0u);
    const auto [by_first, pending] = q.index_sizes();
    EXPECT_EQ(by_first, 0u) << "forget leaves no order record behind";
    EXPECT_EQ(pending, 0u);
    EXPECT_EQ(q.pending_of("1.2.3.4:1"), 0u);
}

// An IPv6 address carrying an IPv4 one is grouped by that IPv4's /16, as
// Core's GetGroup does: IPv4-mapped, SIIT, NAT64, 6to4 and Teredo (its
// client address inverted). Hurricane Electric's 2001:470::/36 by /36.
TEST(TxAnnounceQuorum, AnIpv6AddressCarryingAnIpv4OneIsItsIpv4Group)
{
    const auto g = TxAnnounceQuorum::netgroup("1.2.3.4");
    ASSERT_EQ(g, "v4:1.2");
    EXPECT_EQ(TxAnnounceQuorum::netgroup("::ffff:1.2.9.9"), g) << "IPv4-mapped";
    EXPECT_EQ(TxAnnounceQuorum::netgroup("::ffff:0:1.2.9.9"), g) << "SIIT";
    EXPECT_EQ(TxAnnounceQuorum::netgroup("64:ff9b::102:909"), g) << "NAT64";
    EXPECT_EQ(TxAnnounceQuorum::netgroup("2002:102:909::1"), g) << "6to4";
    EXPECT_EQ(TxAnnounceQuorum::netgroup("2001:0:4136:e378:8000:63bf:fefd:f6f6"), g) << "Teredo";
    EXPECT_NE(TxAnnounceQuorum::netgroup("2002:103:909::1"), g);
    EXPECT_EQ(TxAnnounceQuorum::netgroup("2001:470:1::1"), TxAnnounceQuorum::netgroup("2001:470:fff::1"));
    EXPECT_NE(TxAnnounceQuorum::netgroup("2001:470:1::1"), TxAnnounceQuorum::netgroup("2001:470:f000::1"))
        << "2001:470::/36 groups by /36";

    TxAnnounceQuorum q;                          // one IPv4 and its 6to4 address: one group
    q.note(id(1), "1.2.3.4:9333");
    q.note(id(1), "2002:102:909::1:9333");
    EXPECT_FALSE(q.eligible(id(1)));
    q.note(id(1), "2002:103:909::1:9333");
    EXPECT_TRUE(q.eligible(id(1)));
}

// Past the bound an eligible id the caller's pool does not hold goes before
// any pending one: a table full of such ids does not keep a new id from
// reaching eligibility.
TEST(TxAnnounceQuorum, EligibleIdsThePoolDoesNotHoldGoFirst)
{
    TxAnnounceQuorum::Config c;
    c.max_entries = 2000;
    TxAnnounceQuorum q(c);
    const auto t0 = TxAnnounceQuorum::Clock::now();
    for (unsigned i = 0; i < 2000; ++i) {
        q.note(id(10000 + i), "1.2.3.4:1", t0);
        q.note(id(10000 + i), "1.3.3.4:1", t0);
    }
    q.set_pooled(id(10000), true);               // one the pool holds
    EXPECT_EQ(q.eligible_unpooled(), 1999u);
    q.note(id(1), "5.6.7.8:1", t0 + 1s);         // a new id, pending
    for (unsigned i = 0; i < 100; ++i)           // more new ids, one note each
        q.note(id(20000 + i), "9.9." + std::to_string(i) + ".1:1", t0 + 2s);
    q.note(id(1), "5.7.7.8:1", t0 + 3s);
    EXPECT_TRUE(q.eligible(id(1), t0 + 3s)) << "the new id was evicted before its second note";
    EXPECT_TRUE(q.eligible(id(10000), t0 + 3s)) << "the id the pool holds went";
    EXPECT_EQ(q.size(), 2000u);

    q.set_pooled(id(1), true);
    q.set_pooled(id(1), false);                  // the pool dropped it again
    EXPECT_EQ(q.eligible_unpooled(), 2000u - 1 - 101 + 1);
}

