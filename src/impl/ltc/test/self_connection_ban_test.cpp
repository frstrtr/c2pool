// SPDX-License-Identifier: AGPL-3.0-or-later
//
// LTC self-connection ban KAT, issue #1716 part B.
//
// Part A fixed the addrme self-probe compare. Part B is what happens after the
// node dials its own public endpoint and the version handshake reveals our own
// nonce. The ltc canonical is p2pool-merged-v36. p2pool/p2p.py:188 raises
// PeerMisbehavingError('was connected to self'). packetReceived (:106-108)
// turns that into badPeerHappened() (:110-119), which bans the HOST, never
// 127.0.0.1, for 3600 * banscore^2 seconds. Both the dial loop (:720) and the
// acceptor (:614) skip a banned host. forgive_transgressions (:787-791) takes
// one point off every score each hour (:783-784) and drops it at zero.
//
// Before this fix ltc's handle_version returned nullopt with no ban. The
// endpoint stayed dialable and was redialled on every think tick.
//
// These cases use REAL types, not mocks. They drive the real
// ltc::NodeImpl::handle_version with a peer built from a real accepted TCP
// socket bound to 127.0.0.x. That is loopback to the OS, so it binds without
// privilege.
//
// Every loopback address is exempt, by address type (127.0.0.0/8, ::1,
// v4-mapped), not only the 127.0.0.1 that canonical exempts. So the ban rules
// are driven on TEST-NET-1 hosts: directly through ban_self_connection, and
// from the handshake through Probe's route_to seam, which records each call
// handle_version makes and bans 192.0.2.7 in its place. The score map holds
// at most MAX_BANSCORES hosts. Expired host bans are pruned with the
// forgiveness pass, so the host ban map holds only bans inside their window.
//
//   SelfNonceHandshakeIsRefusedAndBansTheHost   the handshake's call, end to end
//   SelfNonceBansTheHost / RepeatSelfConnectionEscalatesQuadratically /
//   HourlyForgivenessLowersTheNextBan      the ban rule: 3600 * score^2, hourly forgiveness
//   LoopbackSelfConnectionIsNeverBanned    every loopback form
//   BanScoresAreBounded / ExpiredHostBansArePruned
//   ForeignNonceIsNotBanned                only the self arm bans
//
// FOLDED into the EXISTING allowlisted share_test target (#769 trap).

#include <gtest/gtest.h>
#include <boost/log/core.hpp>

#include <impl/ltc/node.hpp>
#include <impl/ltc/messages.hpp>

#include <core/filesystem.hpp>
#include <core/netaddress.hpp>
#include <core/socket.hpp>

#include <boost/asio.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <unistd.h>
#include <vector>

namespace {

using boost::asio::ip::tcp;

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

// Real TCP pair. `ours` is the end wrapped in the core::Socket handed to the
// handler, so peer->addr() is latched from the real remote endpoint.
struct SocketPair
{
    boost::asio::io_context ioc;
    std::unique_ptr<tcp::acceptor> acceptor;
    std::unique_ptr<tcp::socket> theirs;
    std::unique_ptr<tcp::socket> ours;

    explicit SocketPair(const std::string& bind_addr)
    {
        acceptor = std::make_unique<tcp::acceptor>(
            ioc, tcp::endpoint(boost::asio::ip::make_address(bind_addr), 0));
        acceptor->listen();
        ours = std::make_unique<tcp::socket>(ioc);
        ours->connect(acceptor->local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor->accept());
    }
};

// ltc::Legacy is abstract on its own: the raw-frame entry is supplied by
// pool::NodeBridge in production, so it is stubbed here. handle_version and
// is_banned are the real NodeImpl / SharechainNode members.
class Probe : public ltc::Legacy
{
public:
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    void set_nonce(uint64_t n) { this->m_nonce = n; }

    // Run the forgiveness clock as if `hours` had passed since the node started.
    void advance_hours(int hours)
    {
        this->run_forgiveness(this->m_forgiveness_epoch + hours * FORGIVENESS_INTERVAL
                              + std::chrono::seconds(1));
    }

    // The seam: every call handle_version makes is recorded, and with
    // route_to set it bans that non-loopback host instead (every address a
    // test can bind is loopback, which is never banned).
    std::vector<NetService> self_ban_calls;
    std::optional<std::string> route_to;
    void ban_self_connection(const NetService& addr) override
    {
        self_ban_calls.push_back(addr);
        ltc::NodeImpl::ban_self_connection(route_to ? NetService{*route_to, addr.port()} : addr);
    }

    static constexpr size_t kMaxBanscores = ltc::NodeImpl::MAX_BANSCORES;
    size_t banscore_count() const { return this->m_banscores.size(); }
    int banscore(const std::string& host) const
    {
        auto it = this->m_banscores.find(host);
        return it == this->m_banscores.end() ? 0 : it->second;
    }
    void set_ip_ban(const std::string& ip, std::chrono::steady_clock::time_point until)
    {
        this->m_ip_ban_list[ip] = until;
    }
    bool has_ip_ban_entry(const std::string& ip) const { return this->m_ip_ban_list.contains(ip); }

    // Seconds until the host-level ban on `ip` expires, or 0 if none.
    long long ban_seconds_left(const std::string& ip) const
    {
        auto it = this->m_ip_ban_list.find(ip);
        if (it == this->m_ip_ban_list.end()) return 0;
        return std::chrono::duration_cast<std::chrono::seconds>(
            it->second - std::chrono::steady_clock::now()).count();
    }
};

ltc::NodeImpl::peer_ptr make_socket_peer(SocketPair& pair, StubCommunicator& stub)
{
    auto sock = std::make_shared<core::Socket>(
        std::move(pair.ours), core::outgoing, &stub,
        std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
    sock->init();
    return std::make_shared<ltc::NodeImpl::peer_t>(sock);
}

std::unique_ptr<RawMessage> version_with_nonce(
    uint64_t nonce, uint32_t version = ltc::PoolConfig::ADVERTISED_PROTOCOL_VERSION)
{
    return ltc::message_version::make_raw(
        version, 1,
        addr_t{1, NetService{"0.0.0.0", 0}},
        addr_t{1, NetService{"0.0.0.0", ltc::PoolConfig::P2P_PORT}},
        nonce, std::string("/c2pool:test/"), 1, uint256{});
}

// One handshake on a fresh socket from bind_addr. Returns handle_version's
// verdict; the peer's own address is written to *peer_ip.
std::optional<pool::PeerConnectionType>
handshake(Probe& node, const std::string& bind_addr, uint64_t their_nonce,
          std::string* peer_ip = nullptr,
          uint32_t their_version = ltc::PoolConfig::ADVERTISED_PROTOCOL_VERSION)
{
    SocketPair pair(bind_addr);
    StubCommunicator stub;
    auto peer = make_socket_peer(pair, stub);
    if (peer_ip) *peer_ip = peer->addr().address();
    return node.handle_version(version_with_nonce(their_nonce, their_version), peer);
}

constexpr uint64_t kOurNonce   = 0x5e1f'5e1f'5e1f'5e1full;
constexpr uint64_t kOtherNonce = 0x0123'4567'89ab'cdefull;
constexpr long long kSlack     = 60;  // seconds of scheduling headroom

// A default-constructed node's AddrStore is file-backed, so each case gets a
// private data dir (same isolation as legacy_addrme_self_probe_test.cpp).
class LtcSelfConnectionBan : public ::testing::Test
{
protected:
    void SetUp() override
    {
        m_prev = core::filesystem::data_dir_override();
        static int seq = 0;
        m_dir = std::filesystem::temp_directory_path()
              / ("c2pool-1716b-selfban-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
        std::filesystem::remove_all(m_dir);
        std::filesystem::create_directories(m_dir);
        core::filesystem::set_data_dir(m_dir);
    }
    void TearDown() override
    {
        core::filesystem::set_data_dir(m_prev);
        std::error_code ec;
        std::filesystem::remove_all(m_dir, ec);
    }

private:
    std::filesystem::path m_prev;
    std::filesystem::path m_dir;
};

} // namespace

// The ban rules are driven on TEST-NET-1 hosts (192.0.2.0/24): every address
// a test can bind is loopback, and loopback is never banned
// (LoopbackSelfConnectionIsNeverBanned). The handshake's own call reaches a
// TEST-NET host through Probe's route_to seam.
const NetService kTestNetHost{std::string("192.0.2.7"), ltc::PoolConfig::P2P_PORT};

TEST_F(LtcSelfConnectionBan, SelfNonceHandshakeIsRefusedAndBansTheHost)
{
    Probe node;
    node.set_nonce(kOurNonce);
    node.route_to = "192.0.2.7";

    std::string ip;
    auto verdict = handshake(node, "127.0.0.2", kOurNonce, &ip);
    ASSERT_EQ(ip, "127.0.0.2");
    EXPECT_FALSE(verdict.has_value()) << "a self-connection must still be refused";
    ASSERT_EQ(node.self_ban_calls.size(), 1u) << "handle_version calls ban_self_connection once";
    EXPECT_EQ(node.self_ban_calls[0].address(), "127.0.0.2") << "with the peer's own address";

    const auto left = node.ban_seconds_left("192.0.2.7");
    EXPECT_GE(left, 3600 - kSlack) << "first offence through the handshake: 3600 * 1^2";
    EXPECT_LE(left, 3600 + kSlack);
}

TEST_F(LtcSelfConnectionBan, SelfNonceBansTheHost)
{
    Probe node;
    node.ban_self_connection(kTestNetHost);

    // Host-level, as canonical: the dial loop and the acceptor both consult
    // is_banned(), and the redial targets the same host on any port.
    EXPECT_TRUE(node.is_banned(kTestNetHost))
        << "canonical p2p.py:160-161 -> badPeerHappened bans the self host";
    EXPECT_TRUE(node.is_banned(NetService{std::string("192.0.2.7"), 40123}))
        << "the ban is per host, not per host:port";

    const auto left = node.ban_seconds_left("192.0.2.7");
    EXPECT_GE(left, 3600 - kSlack) << "first offence: 3600 * 1^2";
    EXPECT_LE(left, 3600 + kSlack);
}

TEST_F(LtcSelfConnectionBan, RepeatSelfConnectionEscalatesQuadratically)
{
    Probe node;

    // A real self-dial trips BOTH ends (outbound and inbound) of the same
    // connection, so canonical reaches score 2 on the first dial. The KAT pins
    // the per-offence rule, 3600 * n^2, not the per-dial count.
    node.ban_self_connection(kTestNetHost);
    node.ban_self_connection(kTestNetHost);
    const auto left = node.ban_seconds_left("192.0.2.7");
    EXPECT_GE(left, 4 * 3600 - kSlack) << "second offence: 3600 * 2^2";
    EXPECT_LE(left, 4 * 3600 + kSlack);

    node.ban_self_connection(kTestNetHost);
    EXPECT_GE(node.ban_seconds_left("192.0.2.7"), 9 * 3600 - kSlack)
        << "third offence: 3600 * 3^2";
}

TEST_F(LtcSelfConnectionBan, HourlyForgivenessLowersTheNextBan)
{
    Probe node;

    // Score 2 (a real self-dial trips both ends of the connection).
    node.ban_self_connection(kTestNetHost);
    node.ban_self_connection(kTestNetHost);

    // Two hourly passes take the score 2 -> 1 -> 0, and canonical drops the
    // host. The next offence starts over at score 1, so it is a 1 h ban, not
    // the 9 h that score 3 would give.
    node.advance_hours(2);
    node.ban_self_connection(kTestNetHost);

    const auto left = node.ban_seconds_left("192.0.2.7");
    EXPECT_GE(left, 3600 - kSlack)
        << "p2pool-merged-v36 p2p.py:787-791 forgives one point per hour";
    EXPECT_LE(left, 3600 + kSlack)
        << "without forgiveness the third offence is 3600 * 3^2";
}

TEST_F(LtcSelfConnectionBan, LoopbackSelfConnectionIsNeverBanned)
{
    Probe node;
    node.set_nonce(kOurNonce);

    // End to end, on 127.0.0.1 and on another 127.0.0.0/8 address: the call
    // is made, and bans nothing.
    for (const char* bind : {"127.0.0.1", "127.0.0.2"}) {
        SCOPED_TRACE(bind);
        std::string ip;
        node.self_ban_calls.clear();
        auto verdict = handshake(node, bind, kOurNonce, &ip);
        ASSERT_EQ(ip, bind);
        EXPECT_FALSE(verdict.has_value());
        EXPECT_EQ(node.self_ban_calls.size(), 1u);
        EXPECT_FALSE(node.is_banned(NetService{std::string(bind), ltc::PoolConfig::P2P_PORT}))
            << "loopback is never banned (canonical p2p.py:99 exempts localhost)";
        EXPECT_EQ(node.ban_seconds_left(bind), 0);
    }
    // Every loopback form, by address type: the whole of 127.0.0.0/8, ::1 and
    // a v4-mapped 127.x address.
    for (const char* host : {"127.255.255.254", "::1", "::ffff:127.0.0.9"}) {
        SCOPED_TRACE(host);
        node.ban_self_connection(NetService{std::string(host), ltc::PoolConfig::P2P_PORT});
        EXPECT_EQ(node.ban_seconds_left(host), 0);
        EXPECT_EQ(node.banscore(host), 0);
    }
    EXPECT_EQ(node.banscore_count(), 0u);
}

// The score map is bounded: a new host past MAX_BANSCORES evicts the lowest
// score first, so a host scored twice survives a flood of one-time hosts.
TEST_F(LtcSelfConnectionBan, BanScoresAreBounded)
{
    const bool was = boost::log::core::get()->get_logging_enabled();
    boost::log::core::get()->set_logging_enabled(false);   // one warning per host
    Probe node;
    node.ban_self_connection(kTestNetHost);
    node.ban_self_connection(kTestNetHost);   // score 2
    const size_t cap = Probe::kMaxBanscores;
    for (size_t i = 0; i < cap + 10; ++i) {
        const std::string host = "10." + std::to_string((i >> 16) & 0xff) + "." + std::to_string((i >> 8) & 0xff)
                               + "." + std::to_string(i & 0xff);
        node.ban_self_connection(NetService{host, ltc::PoolConfig::P2P_PORT});
    }
    boost::log::core::get()->set_logging_enabled(was);
    EXPECT_EQ(node.banscore_count(), cap);
    EXPECT_EQ(node.banscore("192.0.2.7"), 2) << "the highest score is kept";
}

// Expired host bans leave the map (is_banned only compares the expiry). The
// prune runs with the forgiveness pass: every think cycle, and before a new
// offence is scored, which is the path driven here.
TEST_F(LtcSelfConnectionBan, ExpiredHostBansArePruned)
{
    Probe node;
    const auto now = std::chrono::steady_clock::now();
    node.set_ip_ban("192.0.2.8", now - std::chrono::seconds(1));
    node.set_ip_ban("192.0.2.9", now + std::chrono::seconds(3600));
    node.ban_self_connection(kTestNetHost);
    EXPECT_FALSE(node.has_ip_ban_entry("192.0.2.8")) << "expired: pruned";
    EXPECT_TRUE(node.has_ip_ban_entry("192.0.2.9")) << "inside its window: kept";
    EXPECT_TRUE(node.has_ip_ban_entry("192.0.2.7"));

    // The think cycle's call: the same pass.
    node.set_ip_ban("192.0.2.10", now - std::chrono::seconds(1));
    node.advance_hours(0);
    EXPECT_FALSE(node.has_ip_ban_entry("192.0.2.10"));
}

TEST_F(LtcSelfConnectionBan, ForeignNonceIsNotBanned)
{
    Probe node;
    node.set_nonce(kOurNonce);

    // A foreign nonce must pass the self check without a ban. The peer
    // advertises a protocol below MINIMUM_PROTOCOL_VERSION, so handle_version
    // stops at the pre-insert refusal, the first exit after the self check, and
    // never reaches the addrme write. That write calls
    // core::Server::listen_port(), which on this rig-free node dereferences an
    // EMPTY std::optional acceptor. That is undefined behaviour, not a clean
    // throw: UBSan reports a null reference binding (io_object_impl.hpp:127).
    // The accessor is the unguarded one tracked in #925 and is shared core, so
    // it is out of scope here. This case covers the self-check arm only, not
    // the post-insert handshake.
    // route_to: a self-ban would land on the non-loopback 192.0.2.7, so the
    // checks below fail if the foreign nonce were taken for ours.
    node.route_to = "192.0.2.7";
    static_assert(ltc::PoolConfig::MINIMUM_PROTOCOL_VERSION > 0);
    EXPECT_THROW(handshake(node, "127.0.0.2", kOtherNonce, nullptr,
                           ltc::PoolConfig::MINIMUM_PROTOCOL_VERSION - 1),
                 std::runtime_error)
        << "an old foreign peer is refused pre-insert, not treated as self";

    EXPECT_TRUE(node.self_ban_calls.empty());
    EXPECT_FALSE(node.is_banned(kTestNetHost));
    EXPECT_EQ(node.ban_seconds_left("192.0.2.7"), 0);
}
