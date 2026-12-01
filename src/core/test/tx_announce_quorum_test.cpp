// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// core::coin::TxAnnounceQuorum (core/coin/tx_announce_quorum.hpp): a relayed
// txid is template-eligible when the protected peer noted it, or peers in at
// least 2 distinct network groups did. Network group: IPv4 /16, IPv6 /32, an
// IPv4-mapped address as IPv4, else the host itself. Bounded and expiring.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <core/coin/tx_announce_quorum.hpp>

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
    EXPECT_EQ(TxAnnounceQuorum::host_of("2001:db8::1"), "2001:db8::1");
    EXPECT_EQ(TxAnnounceQuorum::host_of("1.2.3.4"), "1.2.3.4");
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
}

TEST(TxAnnounceQuorum, BoundEvictsTheOldest)
{
    TxAnnounceQuorum::Config c;
    c.max_entries = 3;
    TxAnnounceQuorum q(c);
    const auto t0 = TxAnnounceQuorum::Clock::now();
    for (unsigned i = 1; i <= 3; ++i) {
        q.note(id(i), "1.2.3.4:1", t0 + std::chrono::seconds(i));
        q.note(id(i), "1.3.3.4:1", t0 + std::chrono::seconds(i));
    }
    q.note(id(4), "1.2.3.4:1", t0 + 4s);
    EXPECT_EQ(q.size(), 3u);
    EXPECT_FALSE(q.eligible(id(1), t0 + 5s)) << "the oldest went";
    EXPECT_TRUE(q.eligible(id(2), t0 + 5s));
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
}
