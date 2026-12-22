// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// send_shares_lock_test.cpp -- dgb::NodeImpl::send_shares runs under its
// caller's tracker lock (rides dgb_share_test).
//
// broadcast_share() and readvertise_best_share() take a shared try-lock on
// m_tracker_mutex and, still holding it, call send_shares() for each peer.
// send_shares() used to take its own shared try-lock on the same mutex: a
// second shared lock of one std::shared_mutex by the same thread, which is
// undefined. Now the caller passes its lock and send_shares only checks it.
//
//   (1) on the real NodeImpl and a real 127.0.0.1 peer: with the caller's lock
//       the share is written; a lock not owned, or a lock on another mutex,
//       writes nothing;
//   (2) in node.cpp: send_shares' body takes no lock and checks the one it is
//       given before it reads the chain; each of its two calls passes the
//       caller's own lock, the checked try-lock earlier in the same function.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/dgb/node.hpp>
#include <impl/dgb/share.hpp>
#include <core/netaddress.hpp>
#include <core/socket.hpp>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifndef DGB_NODE_SRC
#error "DGB_NODE_SRC (path of src/impl/dgb/node.cpp) is not defined"
#endif
#ifndef DGB_NODE_HPP_SRC
#error "DGB_NODE_HPP_SRC (path of src/impl/dgb/node.hpp) is not defined"
#endif

namespace {

using boost::asio::ip::tcp;

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

// The default dgb::NodeImpl ctor opens no LevelDB and starts no timers.
struct TestNode : public dgb::NodeImpl
{
    TestNode() : dgb::NodeImpl() { m_chain = &m_tracker.chain; }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using dgb::NodeImpl::send_shares;
    using dgb::NodeImpl::m_tracker;
    using dgb::NodeImpl::m_tracker_mutex;
};

const std::vector<std::byte>& test_prefix()
{
    static const std::vector<std::byte> prefix{
        std::byte{0xfa}, std::byte{0xc3}, std::byte{0xb6}, std::byte{0xda}};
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

// A peer on a real 127.0.0.1 TCP pair.
struct SocketPeer
{
    // Runs what our side has queued and returns the bytes the other end has
    // received by now; waits up to `wait` for the first byte.
    std::size_t received(std::chrono::milliseconds wait)
    {
        const auto deadline = std::chrono::steady_clock::now() + wait;
        for (;;) {
            if (ioc.stopped())
                ioc.restart();
            ioc.poll();
            boost::system::error_code ec;
            const std::size_t n = theirs->available(ec);
            if (n > 0 || std::chrono::steady_clock::now() >= deadline)
                return ec ? 0 : n;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }

    boost::asio::io_context ioc;
    tcp::acceptor acceptor{ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0)};
    std::unique_ptr<tcp::socket> theirs;
    StubCommunicator stub;
    dgb::NodeImpl::peer_ptr peer;

    SocketPeer()
    {
        acceptor.listen();
        auto ours = std::make_unique<tcp::socket>(ioc);
        ours->connect(acceptor.local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor.accept());
        auto sock = std::make_shared<core::Socket>(
            std::move(ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        peer = std::make_shared<dgb::NodeImpl::peer_t>(sock);
    }
};

// A share with no transactions: always backable.
dgb::ShareType share_at(const uint256& hash, const uint256& prev, uint32_t height)
{
    auto* s = new dgb::PaddingBugfixShare(hash, prev);
    s->m_bits = 0x1e0fffff;
    s->m_max_bits = 0x1e0fffff;
    s->m_absheight = height;
    dgb::ShareType v;
    v = s;
    return v;
}

std::string read_file(const char* path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// From `head` to the next line that is just "}".
std::string function_body(const std::string& src, const std::string& head)
{
    const auto b = src.find(head);
    if (b == std::string::npos)
        return {};
    const auto e = src.find("\n}\n", b);
    return src.substr(b, e == std::string::npos ? std::string::npos : e - b);
}

bool in_comment(const std::string& src, std::size_t p)
{
    const auto line = src.rfind('\n', p);
    return src.substr(line + 1, p - line - 1).find("//") != std::string::npos;
}

} // namespace

// (1) With the caller's lock the share is written to the peer's socket;
// without it nothing is.
TEST(DgbSendSharesLock, WritesOnlyUnderTheCallersTrackerLock)
{
    QuietLog quiet;
    SocketPeer sp;   // outlives the node: its socket lives on sp's io_context
    TestNode node;
    const uint256 tip(uint64_t{0x51});
    node.m_tracker.add(share_at(tip, uint256(), 1));
    const std::vector<uint256> batch{tip};

    {
        std::shared_lock<std::shared_mutex> not_owned(node.m_tracker_mutex, std::defer_lock);
        EXPECT_TRUE(node.send_shares(sp.peer, batch, not_owned).empty()) << "a lock not owned";
    }
    {
        std::shared_mutex other;
        std::shared_lock<std::shared_mutex> other_lock(other);
        EXPECT_TRUE(node.send_shares(sp.peer, batch, other_lock).empty()) << "a lock on another mutex";
    }
    EXPECT_EQ(sp.received(std::chrono::milliseconds(50)), 0u) << "bytes reached the peer without the caller's lock";
    {
        std::shared_lock<std::shared_mutex> held(node.m_tracker_mutex, std::try_to_lock);
        ASSERT_TRUE(held.owns_lock());
        EXPECT_EQ(node.send_shares(sp.peer, batch, held), batch) << "the caller's lock: the share is reported sent";
    }
    EXPECT_GT(sp.received(std::chrono::seconds(5)), 0u) << "the caller's lock: nothing reached the peer";
}

// (2) send_shares takes no lock of its own and checks the one it is given.
TEST(DgbSendSharesLock, SendSharesTakesNoLockOfItsOwn)
{
    const auto src = read_file(DGB_NODE_SRC);
    const auto body = function_body(src, "std::vector<uint256> NodeImpl::send_shares(");
    ASSERT_FALSE(body.empty()) << "send_shares not found in node.cpp";
    std::size_t named = 0;
    for (auto q = body.find("m_tracker_mutex"); q != std::string::npos; q = body.find("m_tracker_mutex", q + 1))
        ++named;
    EXPECT_EQ(named, 1u) << "send_shares names m_tracker_mutex outside its guard";
    for (const char* helper : {"read_tracker(", "tracker_shared_lock(", "tracker_mutex()", "lock_shared",
                               "std::try_to_lock", "std::shared_lock<std::shared_mutex> "})
        EXPECT_EQ(body.find(helper), std::string::npos) << "send_shares locks the tracker: " << helper;
    EXPECT_NE(body.find("const std::shared_lock<std::shared_mutex>& held"), std::string::npos)
        << "send_shares does not take the caller's lock";
    const auto guard = body.find("if (!held.owns_lock() || held.mutex() != &m_tracker_mutex)");
    ASSERT_NE(guard, std::string::npos) << "send_shares does not check the lock (owned, on m_tracker_mutex)";
    for (const char* read : {"m_chain", "m_tracker.", "m_known_txs", "m_rejected_share_hashes", "peer->"}) {
        const auto first = body.find(read);
        EXPECT_TRUE(first == std::string::npos || guard < first)
            << "send_shares reads " << read << " before it checks the caller's lock";
    }

    const auto hpp = read_file(DGB_NODE_HPP_SRC);
    EXPECT_NE(hpp.find("const std::shared_lock<std::shared_mutex>& held);"), std::string::npos)
        << "node.hpp does not declare send_shares with the caller's lock";
}

// (2) Each call passes the caller's own lock: the checked try-lock earlier in
// the same function (broadcast_share, readvertise_best_share).
TEST(DgbSendSharesLock, EveryCallerPassesItsOwnLock)
{
    const auto src = read_file(DGB_NODE_SRC);
    const auto def = src.find("std::vector<uint256> NodeImpl::send_shares(");
    ASSERT_NE(def, std::string::npos);
    const auto def_name = def + std::string("std::vector<uint256> NodeImpl::").size();
    const std::string try_lock = "std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);";
    std::size_t calls = 0;
    for (auto p = src.find("send_shares("); p != std::string::npos; p = src.find("send_shares(", p + 1)) {
        if (p == def_name || in_comment(src, p))
            continue;
        ++calls;
        const auto close = src.find(");", p);
        const auto args = src.substr(p, close - p);
        EXPECT_TRUE(args.size() > 6 && args.compare(args.size() - 6, 6, ", lock") == 0)
            << "a send_shares call does not pass the caller's lock: " << args;
        const auto fn_start = src.rfind("\n}\n", p);
        const auto lk = src.rfind(try_lock, p);
        const auto chk = lk == std::string::npos ? std::string::npos : src.find("if (!lock.owns_lock())", lk);
        EXPECT_TRUE(lk != std::string::npos && lk > fn_start && chk != std::string::npos && chk < p)
            << "the lock passed at offset " << p << " is not this function's checked try-lock";
        if (lk == std::string::npos || lk < fn_start)
            continue;
        EXPECT_EQ(src.find(try_lock, fn_start), lk)
            << "the function of the call at offset " << p << " takes the tracker lock more than once";
        const auto between = src.substr(lk, p - lk);
        for (const char* drop : {"lock.unlock()", "lock.release()", "std::move(lock)", "lock(m_tracker_mutex"})
            EXPECT_EQ(between.find(drop, std::string(try_lock).size()), std::string::npos)
                << "the lock is dropped or taken again before the call at offset " << p << ": " << drop;
    }
    EXPECT_EQ(calls, 2u) << "send_shares calls (broadcast_share, readvertise_best_share)";
}
