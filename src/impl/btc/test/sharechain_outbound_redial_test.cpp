// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The BTC sharechain node's outbound dial bookkeeping (btc::NodeImpl):
// try_connect_peers() marks an address as being dialed (m_pending_outbound)
// and skips any address so marked. connected(), error() and
// close_connection() clear the mark, and all three need a socket. A dial
// that is refused, times out or does not resolve produces no socket:
// core::Factory reports it through INetwork::connect_failed(addr), which
// clears the mark, so the next maintenance pass dials the address again.
//
//   [1] a refused seed is dialed again by the next pass;
//   [2] a seed that was down at start is reached by the first pass after it
//       comes up, and counts as an outbound peer;
//   [3] one dial per pass, never a second in flight to the same address;
//   [4] the owner letting go mid-dial: the hook runs on a live node, which is
//       freed after it returns.
//
// The REAL btc::Node (real io_context, real core::Factory dial path,
// shared_ptr-owned + set_lifetime as main_btc.cpp owns it) against a
// loopback port. The passes are driven through try_connect_peers(), so no
// 30 s timer wait is involved. Each test's node keeps its on-disk state
// in a private data dir. Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/btc/node.hpp>
#include <core/filesystem.hpp>
#include <core/netaddress.hpp>

#include <boost/asio.hpp>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <unistd.h>

namespace {

// A loopback port with nothing listening on it: bind an ephemeral port to
// learn a free number, then close the acceptor. A connect to it is refused.
std::uint16_t refused_loopback_port()
{
    boost::asio::io_context ioc;
    boost::asio::ip::tcp::acceptor acceptor(
        ioc, boost::asio::ip::tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
    const auto port = acceptor.local_endpoint().port();
    acceptor.close();
    return port;
}

// Per-run config name, so the address store this node writes under the
// config dir never carries addresses from an earlier run into this one.
std::string unique_config_name(const char* tag)
{
    const auto ticks = std::chrono::steady_clock::now().time_since_epoch().count();
    return std::string("btc-redial-kat-") + tag + "-" + std::to_string(ticks);
}

// A private data dir for the node's on-disk state (its sharechain store,
// address store and config), set before the node is built and restored
// after it is gone: the KAT never opens the platform default data dir.
class PrivateDataDir
{
public:
    PrivateDataDir()
    {
        m_prev = core::filesystem::data_dir_override();
        static int seq = 0;
        m_dir = std::filesystem::temp_directory_path()
              / ("c2pool-redial-kat-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
        std::filesystem::remove_all(m_dir);
        std::filesystem::create_directories(m_dir);
        core::filesystem::set_data_dir(m_dir);
    }
    ~PrivateDataDir()
    {
        core::filesystem::set_data_dir(m_prev);
        std::error_code ec;
        std::filesystem::remove_all(m_dir, ec);
    }

private:
    std::filesystem::path m_prev;
    std::filesystem::path m_dir;
};

struct ConfigDirCleanup
{
    std::string name;
    ~ConfigDirCleanup()
    {
        std::error_code ec;
        std::filesystem::remove_all(core::filesystem::config_path() / name, ec);
    }
};

// The real node type main_btc.cpp builds (btc::Node) with read-only views of
// its dial bookkeeping and a counter on the Factory's dial-failure hook,
// which forwards to NodeImpl's own connect_failed. NodeImpl is a virtual
// base, so this most-derived class constructs it.
class RedialProbeNode : public btc::Node
{
public:
    RedialProbeNode(boost::asio::io_context* ctx, btc::Config* cfg)
        : btc::NodeImpl(ctx, cfg), btc::Node(ctx, cfg) {}

    std::shared_ptr<std::map<NetService, int>> failures =
        std::make_shared<std::map<NetService, int>>();

    void connect_failed(const NetService& addr) override
    {
        ++(*failures)[addr];
        btc::NodeImpl::connect_failed(addr);
    }

    bool is_pending(const NetService& addr) const { return m_pending_outbound.contains(addr); }
    bool is_outbound(const NetService& addr) const { return m_outbound_addrs.contains(addr); }
};

int failures_for(const std::map<NetService, int>& m, const NetService& addr)
{
    auto it = m.find(addr);
    return it == m.end() ? 0 : it->second;
}

// Run the io_context in short slices until `done()` holds or the budget runs
// out (the node keeps timers armed, so a plain run() never returns).
template <typename Pred>
bool pump_until(boost::asio::io_context& ioc, Pred done, std::chrono::milliseconds budget)
{
    const auto deadline = std::chrono::steady_clock::now() + budget;
    while (!done() && std::chrono::steady_clock::now() < deadline)
    {
        ioc.restart();
        ioc.run_for(std::chrono::milliseconds(20));
    }
    return done();
}

constexpr std::chrono::milliseconds kDialBudget{8000};

struct Rig
{
    PrivateDataDir data_dir;   // first: set before the node, restored after it
    boost::asio::io_context ioc;
    ConfigDirCleanup cleanup;
    btc::Config cfg;
    NetService dead;
    std::shared_ptr<RedialProbeNode> node;
    std::shared_ptr<std::map<NetService, int>> failures;

    explicit Rig(const char* tag)
        : cleanup{unique_config_name(tag)}, cfg{cleanup.name},
          dead("127.0.0.1", refused_loopback_port())
    {
        cfg.pool()->m_bootstrap_addrs = {dead};   // the --addnode / --connect seed
        node = std::make_shared<RedialProbeNode>(&ioc, &cfg);
        node->set_lifetime(node);                 // main_btc.cpp ownership shape
        failures = node->failures;
    }
};

}  // namespace

// [1]
TEST(BtcSharechainRedial, RefusedDialIsRetriedOnNextMaintenancePass)
{
    Rig r("retry");
    r.node->try_connect_peers();
    EXPECT_TRUE(r.node->is_pending(r.dead)) << "pass 1 dials the seed";
    ASSERT_TRUE(pump_until(r.ioc, [&] { return failures_for(*r.failures, r.dead) >= 1; }, kDialBudget))
        << "harness: the dial to a refused loopback port fails and reaches connect_failed";
    EXPECT_FALSE(r.node->is_pending(r.dead)) << "a refused dial leaves the address retryable";
    EXPECT_FALSE(r.node->is_outbound(r.dead)) << "a dial that never connected is no outbound peer";

    r.node->try_connect_peers();
    EXPECT_TRUE(r.node->is_pending(r.dead)) << "pass 2 dials the seed again";
    EXPECT_TRUE(pump_until(r.ioc, [&] { return failures_for(*r.failures, r.dead) >= 2; }, kDialBudget))
        << "dial failures seen: " << failures_for(*r.failures, r.dead) << ", want 2";
    EXPECT_FALSE(r.node->is_pending(r.dead));
}

// [2]
TEST(BtcSharechainRedial, ASeedDownAtStartIsReachedOnceItComesUp)
{
    Rig r("comes-up");
    r.node->try_connect_peers();
    ASSERT_TRUE(pump_until(r.ioc, [&] { return failures_for(*r.failures, r.dead) >= 1; }, kDialBudget));

    // The peer comes up on the same port.
    boost::asio::ip::tcp::acceptor up(r.ioc);
    const boost::asio::ip::tcp::endpoint ep(boost::asio::ip::address_v4::loopback(), r.dead.port());
    up.open(ep.protocol());
    up.set_option(boost::asio::socket_base::reuse_address(true));
    up.bind(ep);
    up.listen();

    r.node->try_connect_peers();
    EXPECT_TRUE(pump_until(r.ioc, [&] { return r.node->is_outbound(r.dead); }, kDialBudget))
        << "the next pass after the peer came up reaches it as an outbound peer";
    EXPECT_FALSE(r.node->is_pending(r.dead));
    EXPECT_EQ(failures_for(*r.failures, r.dead), 1);
}

// [3]
TEST(BtcSharechainRedial, EachPassDialsTheDeadSeedExactlyOnce)
{
    Rig r("each");
    for (int pass = 1; pass <= 3; ++pass)
    {
        r.node->try_connect_peers();
        r.node->try_connect_peers();   // a second pass while the dial is in flight
        ASSERT_TRUE(pump_until(r.ioc, [&] { return failures_for(*r.failures, r.dead) >= pass; }, kDialBudget))
            << "pass " << pass << " dials the refused seed";
        pump_until(r.ioc, [] { return false; }, std::chrono::milliseconds(100));
        EXPECT_EQ(failures_for(*r.failures, r.dead), pass) << "pass " << pass << " dials it exactly once";
        EXPECT_FALSE(r.node->is_pending(r.dead));
    }
}

// [4]
TEST(BtcSharechainRedial, OwnerReleasedMidDialHookRunsOnLiveNodeThenNodeIsFreed)
{
    Rig r("teardown");
    std::weak_ptr<RedialProbeNode> weak = r.node;
    r.node->try_connect_peers();
    r.node.reset();   // the owner lets go while the dial is in flight
    EXPECT_FALSE(weak.expired()) << "the in-flight dial pins the node";
    EXPECT_TRUE(pump_until(r.ioc, [&] { return weak.expired(); }, kDialBudget))
        << "the node is released once the failed dial's handler returns";
    EXPECT_EQ(failures_for(*r.failures, r.dead), 1);
}
