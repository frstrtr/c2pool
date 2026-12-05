// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The coin peer pool's adapter over a coin P2P driver
// (impl/btc/coin/basic_coin_peer_pool_p2p.hpp), for the coins that port the
// pool (U2):
//   - a driver with stop() is stopped when its slot goes (a dial still in
//     flight is closed unused); a driver without one compiles and is left be;
//   - getheaders carries the coin's protocol version (70016 by default, the
//     coin's kGetheadersVersion when it names one);
//   - services() reports the driver's peer_services() (0 without one);
//   - a block's notfound reaches the pool's hook where the driver reports it.
// Driven with fake drivers. Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/btc/coin/basic_coin_peer_pool_p2p.hpp>
#include <impl/btc/coin/coin_peer_pool.hpp>
#include <core/inetwork.hpp>
#include <core/netaddress.hpp>

#include <boost/asio/io_context.hpp>

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

using namespace btc::coin;

namespace {

struct FakeConfig {};

template <class... A>
struct FakeEvent {
    std::vector<std::function<void(A...)>> subs;
    void subscribe(std::function<void(A...)> f) { subs.push_back(std::move(f)); }
};

struct FakeSink {
    FakeEvent<const std::vector<BlockHeaderType>&> new_headers;
    FakeEvent<const uint256&>                      new_block;
    FakeEvent<const Transaction&>                  new_tx;
    FakeEvent<const BlockType&>                    full_block;
};

struct DriverLog {
    int                                 stops = 0;
    std::vector<uint32_t>               getheaders_versions;
    uint64_t                            services = 0;
    std::function<void(const uint256&)> not_found;
};
DriverLog* g_log = nullptr;

// The driver surface the adapter uses, without stop / services / notfound.
template <class ConfigT>
class PlainDriver : public core::INetwork {
public:
    PlainDriver(boost::asio::io_context*, FakeSink*, ConfigT*, const std::string& label) : m_label(label) {}
    void connected(std::shared_ptr<core::Socket>) override {}
    void disconnect() override {}
    template <class P>
    void set_lifetime(const P& p) { m_life = p; }
    bool lifetime_armed() const { return !m_life.expired(); }
    void set_on_headers_message(std::function<void(size_t)>) {}
    void set_fetch_filter(std::function<bool(const uint256&, bool)>) {}
    void connect(const NetService&) {}
    const std::string& chain_label() const { return m_label; }
    bool is_handshake_complete() const { return false; }
    std::string peer_subver() const { return {}; }
    uint32_t peer_start_height() const { return 0; }
    void send_getheaders(uint32_t version, const std::vector<uint256>&, const uint256&)
    {
        g_log->getheaders_versions.push_back(version);
    }
    bool submit_block_raw(const std::vector<unsigned char>&) { return true; }
    void request_full_block(const uint256&) {}
    void request_tx(const uint256&) {}

private:
    std::string                 m_label;
    std::weak_ptr<core::INetwork> m_life;
};

// ... and with them.
template <class ConfigT>
class StoppableDriver : public PlainDriver<ConfigT> {
public:
    using PlainDriver<ConfigT>::PlainDriver;
    void stop() { ++g_log->stops; }
    uint64_t peer_services() const { return g_log->services; }
    void set_on_not_found(std::function<void(const uint256&)> f) { g_log->not_found = std::move(f); }
};

// A coin that names its own getheaders version.
struct NewerCoin : BtcPoolCoin {
    static constexpr uint32_t kGetheadersVersion = 70019;
};

template <class Coin, template <typename> class D>
using Adapter = BasicNodeP2PPoolPeer<Coin, FakeConfig, D, FakeSink>;

}  // namespace

static_assert(has_stop_v<StoppableDriver<FakeConfig>>);
static_assert(!has_stop_v<PlainDriver<FakeConfig>>);
static_assert(getheaders_version_v<BtcPoolCoin> == 70016);
static_assert(getheaders_version_v<NewerCoin> == 70019);

TEST(BtcCoinPoolPort, TheAdapterStopsItsDriverWhenTheSlotGoes)
{
    DriverLog log;
    g_log = &log;
    boost::asio::io_context ioc;
    FakeConfig cfg;
    const NetService addr("10.0.0.1", 8333);
    {
        Adapter<BtcPoolCoin, StoppableDriver> p(&ioc, &cfg, addr, {});
        EXPECT_EQ(log.stops, 0);
    }
    EXPECT_EQ(log.stops, 1);
    {
        Adapter<BtcPoolCoin, PlainDriver> p(&ioc, &cfg, addr, {});   // no stop(): nothing to call
    }
    EXPECT_EQ(log.stops, 1);
    g_log = nullptr;
}

TEST(BtcCoinPoolPort, GetheadersCarriesTheCoinsVersion)
{
    DriverLog log;
    g_log = &log;
    boost::asio::io_context ioc;
    FakeConfig cfg;
    const NetService addr("10.0.0.2", 8333);
    {
        Adapter<BtcPoolCoin, PlainDriver> p(&ioc, &cfg, addr, {});
        p.send_getheaders({}, uint256::ZERO);
    }
    {
        Adapter<NewerCoin, PlainDriver> p(&ioc, &cfg, addr, {});
        p.send_getheaders({}, uint256::ZERO);
    }
    EXPECT_EQ(log.getheaders_versions, (std::vector<uint32_t>{70016, 70019}));
    g_log = nullptr;
}

TEST(BtcCoinPoolPort, ServicesAndNotFoundComeFromTheDriver)
{
    DriverLog log;
    g_log = &log;
    boost::asio::io_context ioc;
    FakeConfig cfg;
    const NetService addr("10.0.0.3", 8333);
    int not_found = 0;
    BasicPoolPeerHooks<BtcPoolCoin> hooks;
    hooks.not_found = [&not_found](const uint256&) { ++not_found; };
    {
        Adapter<BtcPoolCoin, StoppableDriver> p(&ioc, &cfg, addr, hooks);
        log.services = 1 | 8 | 1024;
        EXPECT_EQ(p.services(), 1u | 8u | 1024u);
        ASSERT_TRUE(log.not_found);
        log.not_found(uint256::ZERO);
        EXPECT_EQ(not_found, 1);
    }
    {
        Adapter<BtcPoolCoin, PlainDriver> p(&ioc, &cfg, addr, {});
        EXPECT_EQ(p.services(), 0u);
    }
    g_log = nullptr;
}
