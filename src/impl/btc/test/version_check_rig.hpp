// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// Rig for the version-message best-share tests (version_check_drain_test.cpp,
// version_check_park_test.cpp). A real btc::NodeImpl: no LevelDB; the
// io_context is the test's, so the IO phase of a think() or clean_tracker()
// cycle runs when the test polls it. Peers sit on real 127.0.0.1 TCP pairs.
// The share-request sender records the target of each SHAREREQ that
// download_shares sends. Holder stands in for the compute thread: it holds
// the tracker lock exclusively until released.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <core/netaddress.hpp>
#include <core/socket.hpp>
#include <core/uint256.hpp>
#include <impl/btc/messages.hpp>
#include <impl/btc/node.hpp>
#include <impl/btc/share.hpp>

namespace btc_version_check {

using boost::asio::ip::tcp;

inline uint256 H(uint64_t n) { return uint256(0x700000 + n); }

constexpr uint64_t kOurNonce = 0x5e1f'5e1f'5e1f'5e1full;

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

inline const std::vector<std::byte>& test_prefix()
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

// A peer on a real 127.0.0.1 TCP pair, before its version message. Declare it
// before the node, so it outlives the node's references to it.
struct SocketPeer
{
    boost::asio::io_context ioc;
    tcp::acceptor acceptor{ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0)};
    std::unique_ptr<tcp::socket> theirs;
    StubCommunicator stub;
    btc::NodeImpl::peer_ptr peer;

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
        peer = std::make_shared<btc::NodeImpl::peer_t>(sock);
    }
};

struct CheckNode : public btc::NodeImpl
{
    // The target of each SHAREREQ sent, in order.
    std::vector<uint256> asked;
    // Run after each request is recorded (download_shares has released the
    // tracker lock by then).
    std::function<void()> on_send;

    explicit CheckNode(boost::asio::io_context& ioc) : btc::NodeImpl()
    {
        m_chain = &m_tracker.chain;
        m_context = &ioc;
        m_nonce = kOurNonce;
        m_share_getter = decltype(m_share_getter)(
            &ioc,
            [this](uint256, peer_ptr, std::vector<uint256> hashes, uint64_t, std::vector<uint256>) {
                for (const auto& h : hashes)
                    asked.push_back(h);
                if (on_send)
                    on_send();
            },
            15);
    }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using btc::NodeImpl::m_tracker;
    using btc::NodeImpl::m_peers;
    using btc::NodeImpl::m_think_running;
    using btc::NodeImpl::m_stops_lock_busy;
    using btc::NodeImpl::m_downloading_shares;

    void add_raw(const uint256& hash, const uint256& prev)
    {
        m_tracker.chain.add(new btc::MergedMiningShare(hash, prev));
    }
};

// Another thread holds the tracker lock exclusively (think() on the compute
// thread) until release().
class Holder {
public:
    explicit Holder(std::shared_mutex& m)
        : t_([this, &m] {
              std::unique_lock<std::shared_mutex> l(m);
              {
                  std::lock_guard<std::mutex> g(m_);
                  held_ = true;
              }
              cv_.notify_all();
              std::unique_lock<std::mutex> g(m_);
              cv_.wait(g, [this] { return release_; });
          })
    {
        std::unique_lock<std::mutex> g(m_);
        cv_.wait(g, [this] { return held_; });
    }
    void release()
    {
        {
            std::lock_guard<std::mutex> g(m_);
            release_ = true;
        }
        cv_.notify_all();
        if (t_.joinable())
            t_.join();
    }
    ~Holder() { release(); }

private:
    std::mutex m_;
    std::condition_variable cv_;
    bool held_ = false;
    bool release_ = false;
    std::thread t_;
};

// A version message from a peer whose best share is `best`.
inline std::unique_ptr<RawMessage> version_naming(const uint256& best, uint64_t nonce)
{
    return btc::message_version::make_raw(
        btc::PoolConfig::ADVERTISED_PROTOCOL_VERSION, 1,
        addr_t{1, NetService{"0.0.0.0", 0}},
        addr_t{1, NetService{"0.0.0.0", btc::PoolConfig::P2P_PORT}},
        nonce, std::string("/c2pool:test/"), 1, best);
}

// The handshake of `sp`'s peer, naming `best`.
inline void handshake(CheckNode& node, SocketPeer& sp, const uint256& best, uint64_t nonce)
{
    const auto verdict = node.handle_version(version_naming(best, nonce), sp.peer);
    ASSERT_TRUE(verdict.has_value()) << "the handshake was refused";
}

// Runs the io_context until no cycle is in flight and nothing ran for a while.
inline ::testing::AssertionResult settle(CheckNode& node, boost::asio::io_context& ioc)
{
    using namespace std::chrono;
    const auto deadline = steady_clock::now() + seconds(60);
    int quiet = 0;
    while (steady_clock::now() < deadline) {
        ioc.restart();
        const std::size_t ran = ioc.poll();
        if (ran == 0 && !node.m_think_running.load()) {
            if (++quiet >= 40)
                return ::testing::AssertionSuccess();
        } else {
            quiet = 0;
        }
        std::this_thread::sleep_for(milliseconds(5));
    }
    return ::testing::AssertionFailure() << "the cycle did not go idle in 60 s";
}

// One think() cycle: the compute phase on the compute thread, then its IO
// phase on the test thread.
inline ::testing::AssertionResult think_cycle(CheckNode& node, boost::asio::io_context& ioc)
{
    node.run_think();
    return settle(node, ioc);
}

// One clean_tracker() cycle, as think_cycle.
inline ::testing::AssertionResult clean_cycle(CheckNode& node, boost::asio::io_context& ioc)
{
    node.clean_tracker();
    return settle(node, ioc);
}

} // namespace btc_version_check
