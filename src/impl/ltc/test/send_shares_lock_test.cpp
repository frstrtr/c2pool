// SPDX-License-Identifier: AGPL-3.0-or-later
//
// NodeImpl::send_shares runs under its caller's tracker lock.
//
// broadcast_share and readvertise_best_share take a shared try-lock on
// m_tracker_mutex and, holding it, call send_shares for each peer. A thread
// must not lock a std::shared_mutex a second time (undefined behaviour; a
// writer-preferring implementation refuses it while the compute thread waits
// for the exclusive lock, and the batch is dropped). send_shares takes the
// caller's lock (`held`) and locks nothing itself.
//
// Driven against a REAL ltc::NodeImpl, a REAL sharechain and a peer on a real
// loopback socket:
//   * the caller's shared lock on m_tracker_mutex: the batch is sent;
//   * a lock not owned, with m_tracker_mutex free: nothing is sent (a
//     send_shares that locked for itself would send here);
//   * an owned lock on another mutex: nothing is sent;
//   * broadcast_share and readvertise_best_share pass their own lock: both
//     put the batch on the wire (the de-dup marks / the push record).
//
// Folded into the EXISTING allowlisted share_test target (#769 trap).

#include <gtest/gtest.h>

#include <impl/ltc/node.hpp>
#include <impl/ltc/share.hpp>

#include <core/netaddress.hpp>
#include <core/socket.hpp>
#include <core/uint256.hpp>

#include <boost/asio.hpp>

#include <cstdint>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <vector>

namespace {

using boost::asio::ip::tcp;

uint256 H(uint64_t n) { return uint256(n); }

const std::vector<std::byte>& test_prefix()
{
    static const std::vector<std::byte> prefix{
        std::byte{0xfc}, std::byte{0xc1}, std::byte{0xb7}, std::byte{0xdc}};
    return prefix;
}

struct StubCommunicator : public core::ICommunicator
{
    void error(const message_error_type&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void error(const boost::system::error_code&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    const std::vector<std::byte>& get_prefix() const override { return test_prefix(); }
};

struct SocketPair
{
    boost::asio::io_context ioc;
    std::unique_ptr<tcp::acceptor> acceptor;
    std::unique_ptr<tcp::socket> theirs;
    std::unique_ptr<tcp::socket> ours;

    SocketPair()
    {
        acceptor = std::make_unique<tcp::acceptor>(
            ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
        acceptor->listen();
        ours = std::make_unique<tcp::socket>(ioc);
        ours->connect(acceptor->local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor->accept());
    }
};

struct LockNode : public ltc::NodeImpl
{
    LockNode() : ltc::NodeImpl() { m_chain = &m_tracker.chain; }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using ltc::NodeImpl::m_own_share_rejects;
    using ltc::NodeImpl::m_peers;
    using ltc::NodeImpl::m_shared_share_hashes;
    using ltc::NodeImpl::m_tracker;

    // H(1) <- H(2) <- ... <- H(n), all locally minted. Returns the tip.
    uint256 build_chain(uint64_t n)
    {
        for (uint64_t i = 1; i <= n; ++i)
            m_tracker.chain.add(new ltc::MergedMiningShare(H(i), i == 1 ? uint256::ZERO : H(i - 1)));
        return H(n);
    }

    peer_ptr attach_peer(SocketPair& pair, StubCommunicator& stub, uint64_t nonce)
    {
        auto sock = std::make_shared<core::Socket>(
            std::move(pair.ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        auto peer = std::make_shared<ltc::NodeImpl::peer_t>(sock);
        peer->m_other_version = ltc::PoolConfig::V3601_PROTOCOL_VERSION;
        peer->m_nonce = nonce;
        m_peers[nonce] = peer;
        return peer;
    }
};

const std::vector<uint256> kBatch{H(3), H(2), H(1)};

// The mutex is free: nobody holds it in either mode.
bool tracker_free(LockNode& node)
{
    std::unique_lock<std::shared_mutex> probe(node.tracker_mutex(), std::try_to_lock);
    return probe.owns_lock();
}

} // namespace

TEST(LtcSendSharesLock, TheCallersSharedLockSendsTheBatch)
{
    SocketPair pair;
    StubCommunicator stub;
    LockNode node;
    node.build_chain(3);
    auto peer = node.attach_peer(pair, stub, 0x51);

    std::vector<uint256> sent;
    {
        std::shared_lock<std::shared_mutex> held(node.tracker_mutex(), std::try_to_lock);
        ASSERT_TRUE(held.owns_lock());
        sent = node.send_shares(peer, kBatch, held);
    }
    EXPECT_EQ(sent.size(), kBatch.size());
    EXPECT_TRUE(tracker_free(node)) << "the caller's lock is released by the caller";
}

TEST(LtcSendSharesLock, ALockNotOwnedSendsNothingWithTheMutexFree)
{
    SocketPair pair;
    StubCommunicator stub;
    LockNode node;
    node.build_chain(3);
    auto peer = node.attach_peer(pair, stub, 0x52);

    ASSERT_TRUE(tracker_free(node));
    std::shared_lock<std::shared_mutex> not_owned(node.tracker_mutex(), std::defer_lock);
    EXPECT_TRUE(node.send_shares(peer, kBatch, not_owned).empty())
        << "send_shares takes no lock of its own: without the caller's lock nothing is sent";
    EXPECT_TRUE(tracker_free(node));
}

TEST(LtcSendSharesLock, ALockOnAnotherMutexSendsNothing)
{
    SocketPair pair;
    StubCommunicator stub;
    LockNode node;
    node.build_chain(3);
    auto peer = node.attach_peer(pair, stub, 0x53);

    std::shared_mutex other;
    std::shared_lock<std::shared_mutex> wrong(other);
    ASSERT_TRUE(wrong.owns_lock());
    EXPECT_TRUE(node.send_shares(peer, kBatch, wrong).empty());
}

TEST(LtcSendSharesLock, BroadcastSharePassesItsLock)
{
    SocketPair pair;
    StubCommunicator stub;
    LockNode node;
    const uint256 tip = node.build_chain(3);
    node.attach_peer(pair, stub, 0x54);

    node.broadcast_share(tip);
    EXPECT_EQ(node.broadcast_reached_send_count(), 1u);
    for (const auto& h : kBatch)
        EXPECT_TRUE(node.m_shared_share_hashes.contains(h))
            << "marked only once a peer was sent it (F2)";
    EXPECT_TRUE(tracker_free(node));
}

TEST(LtcSendSharesLock, ReadvertisePassesItsLock)
{
    SocketPair pair;
    StubCommunicator stub;
    LockNode node;
    node.build_chain(3);
    node.attach_peer(pair, stub, 0x55);

    ASSERT_EQ(node.m_own_share_rejects.pending_push_count(), 0u);
    node.readvertise_best_share();
    EXPECT_EQ(node.m_own_share_rejects.pending_push_count(), 1u)
        << "the head walk reached the peer (own shares recorded as pushed)";
    EXPECT_TRUE(tracker_free(node));
}
