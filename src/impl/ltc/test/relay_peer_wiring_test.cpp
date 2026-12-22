// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The peer side of relay eligibility, by behaviour (rides share_test):
//   - NodeP2P's tx handler takes a tx it asked for (inv -> getdata, by txid
//     or wtxid) and drops one nobody asked for; a slot set to take
//     unrequested txs (the local daemon's) takes it;
//   - over real sockets on 127.0.0.1, a CoinBroadcaster with a local daemon:
//       * a daemon that accepts and never answers: no live daemon key, and
//         a tx noted from the daemon's key (note_relayed_tx) is not selected;
//       * a daemon that sends verack without version: no handshake;
//       * a daemon that sends version and verack: the live key is the
//         daemon's, its note alone qualifies a tx, and a tx it pushes
//         unasked reaches on_new_tx; one another peer pushes unasked does
//         not;
//   - a peer drop_peer drops (a tx failing under the mandatory script
//     flags) is not dialed for DISCOURAGE_FOR: the maintenance tick does not
//     dial it while it dials another address it was given; the local
//     daemon's slot and a peer the operator named (connect-only) are never
//     discouraged, and a connect-only peer stays connected; at most
//     MAX_DISCOURAGED addresses are kept, an address dropped again going to
//     the back.
// ---------------------------------------------------------------------------
#include <fstream>
#include <sstream>
#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

// config_coin.hpp first: coin_broadcaster.hpp names ltc::config without
// including it (its mains include it earlier).
#include <impl/ltc/config_coin.hpp>
#include <impl/ltc/coin/node_interface.hpp>
#include <impl/ltc/coin/p2p_node.hpp>
#include <impl/ltc/coin/p2p_messages.hpp>
#include <impl/ltc/coin/relay_note.hpp>
#include <impl/ltc/coin/template_builder.hpp>
#include <c2pool/merged/coin_broadcaster.hpp>
#include <core/coin/utxo_view_cache.hpp>
#include <core/packet.hpp>

namespace {

using boost::asio::ip::tcp;
using namespace std::chrono_literals;
using c2pool::merged::CoinBroadcaster;
using ltc::coin::Mempool;
using ltc::coin::MutableTransaction;

const std::vector<std::byte> kPrefix{std::byte{0xfb}, std::byte{0xc0}, std::byte{0xb6}, std::byte{0xdb}};
constexpr uint32_t TIP = 3'000'001;

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

uint256 tag_hash(uint8_t a, uint8_t b)
{
    uint256 h;
    h.data()[0] = a;
    h.data()[1] = b;
    h.data()[31] = 0x5c;
    return h;
}

MutableTransaction a_spend(const uint256& prev, uint8_t tag, int64_t value = 99'900'000)
{
    MutableTransaction tx;
    tx.version = 1;
    tx.locktime = 0;
    ltc::coin::TxIn in;
    in.prevout.hash = prev;
    in.prevout.index = 0;
    in.sequence = 0xffffffff;
    tx.vin.push_back(in);
    ltc::coin::TxOut out;
    out.value = value;
    out.scriptPubKey.m_data = {0x51, tag};
    tx.vout.push_back(out);
    return tx;
}

// ── NodeP2P with no connection ──────────────────────────────────────────────

class TestConfig {
public:
    struct CoinPart {
        ltc::config::P2PData m_p2p;
        ltc::config::RPCData m_rpc;
    };
    CoinPart* coin() { return &m_coin; }
    const CoinPart* coin() const { return &m_coin; }

private:
    CoinPart m_coin;
};

struct Driver {
    boost::asio::io_context ioc;
    TestConfig config;
    ltc::interfaces::Node coin;
    ltc::coin::p2p::NodeP2P<TestConfig> node{&ioc, &coin, &config, "LTC"};
    std::vector<uint256> delivered;
    Driver()
    {
        coin.new_tx.subscribe([this](const ltc::coin::Transaction& tx) {
            delivered.push_back(ltc::coin::compute_txid(MutableTransaction(tx)));
        });
    }
    void inv(ltc::coin::p2p::inventory_type::inv_type type, const uint256& h)
    {
        node.handle(ltc::coin::p2p::message_inv::make_raw({ltc::coin::p2p::inventory_type(type, h)}), NetService());
    }
    void tx(const MutableTransaction& t)
    {
        node.handle(ltc::coin::p2p::message_tx::make_raw(t), NetService());
    }
};

// ── A coin daemon on 127.0.0.1 ──────────────────────────────────────────────

std::vector<unsigned char> frame(std::unique_ptr<RawMessage> raw)
{
    auto ps = core::Packet::from_message(kPrefix, raw);
    const auto sp = ps.get_span();
    return {reinterpret_cast<const unsigned char*>(sp.data()),
            reinterpret_cast<const unsigned char*>(sp.data()) + sp.size()};
}

std::vector<unsigned char> version_frame()
{
    return frame(ltc::coin::p2p::message_version::make_raw(
        70017, 1, 1700000000, addr_t{1, NetService{"127.0.0.1", 9333}}, addr_t{1, NetService{"127.0.0.1", 9333}},
        42, "/fake:0.21/", TIP));
}

std::vector<unsigned char> verack_frame()
{
    return frame(ltc::coin::p2p::message_verack::make_raw());
}

// Accepts; on each connection writes `script` (frames, in order) and keeps
// it open. An empty script: it never answers.
struct FakeDaemon {
    boost::asio::io_context io;
    tcp::acceptor acc{io};
    uint16_t port = 0;
    std::string host;
    std::vector<unsigned char> script;
    std::atomic<int> accepts{0};
    std::atomic<bool> quit{false};
    std::mutex mu;
    std::vector<std::shared_ptr<tcp::socket>> socks;
    std::thread t;

    static int next_net() { static std::atomic<int> n{31}; return n++; }
    explicit FakeDaemon(std::vector<unsigned char> s)
        : host("127." + std::to_string(next_net()) + ".0.1"), script(std::move(s))
    {
        acc.open(tcp::v4());
        acc.set_option(tcp::acceptor::reuse_address(true));
        acc.bind(tcp::endpoint(boost::asio::ip::make_address(host), 0));
        acc.listen();
        port = acc.local_endpoint().port();
        boost::system::error_code ec;
        acc.non_blocking(true, ec);
        t = std::thread([this] { loop(); });
    }
    ~FakeDaemon()
    {
        quit = true;
        if (t.joinable()) t.join();
        std::lock_guard<std::mutex> l(mu);
        for (auto& s : socks) {
            boost::system::error_code ec;
            s->shutdown(tcp::socket::shutdown_both, ec);
            s->close(ec);
        }
    }
    std::string key() const { return host + ":" + std::to_string(port); }
    void loop()
    {
        while (!quit) {
            auto s = std::make_shared<tcp::socket>(io);
            boost::system::error_code ec;
            acc.accept(*s, ec);
            if (ec) { std::this_thread::sleep_for(10ms); continue; }
            if (!script.empty())
                boost::asio::write(*s, boost::asio::buffer(script), ec);
            std::lock_guard<std::mutex> l(mu);
            socks.push_back(std::move(s));
            ++accepts;
        }
    }
};

template <typename F>
void on_io(boost::asio::io_context& ioc, F f)
{
    std::promise<void> done;
    boost::asio::post(ioc, [&] { f(); done.set_value(); });
    done.get_future().wait();
}

// A broadcaster whose local daemon is `d`, a pool (LTC, relay quorum on) with
// a view holding coins for the test's spends.
struct Rig {
    std::filesystem::path dir;
    boost::asio::io_context ioc;
    std::unique_ptr<CoinBroadcaster> bc;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> guard{boost::asio::make_work_guard(ioc)};
    std::thread io;
    core::coin::UTXOViewCache view{nullptr};
    Mempool pool{core::coin::LTC_LIMITS};
    std::mutex mu;
    std::vector<std::pair<std::string, uint256>> new_txs;   // (peer, txid)

    explicit Rig(const FakeDaemon& d, const FakeDaemon* other = nullptr)
    {
        dir = std::filesystem::temp_directory_path()
            / ("c2pool-ltc-relaywire-" + std::to_string(::getpid()) + "-"
               + std::to_string(reinterpret_cast<uintptr_t>(this)));
        std::filesystem::create_directories(dir);
        c2pool::merged::PeerManagerConfig pm;
        pm.max_peers = 4;
        pm.min_peers = 1;
        if (other)                                     // a peer that is not the daemon
            pm.connect_only = {NetService(other->host, other->port)};
        bc = std::make_unique<CoinBroadcaster>(ioc, "LTC", kPrefix, PeerEndpoint::from(d.host, d.port),
                                               dir.string(), pm);
        bc->set_on_new_tx([this](const std::string& peer, const ltc::coin::Transaction& tx) {
            std::lock_guard<std::mutex> l(mu);
            new_txs.emplace_back(peer, ltc::coin::compute_txid(MutableTransaction(tx)));
        });
        pool.set_utxo(&view);
        pool.set_tip_height(TIP);
        pool.enable_relay_quorum(true);
        io = std::thread([this] { ioc.run(); });
        on_io(ioc, [&] { bc->start(); });
    }
    ~Rig()
    {
        on_io(ioc, [&] { bc->stop(); });
        on_io(ioc, [&] { bc.reset(); });
        guard.reset();
        ioc.stop();
        if (io.joinable()) io.join();
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    std::optional<std::string> live_key()
    {
        std::optional<std::string> k;
        on_io(ioc, [&] { k = bc->live_local_daemon_key(); });
        return k;
    }
    template <typename P>
    bool until(P pred, std::chrono::milliseconds limit)
    {
        const auto end = std::chrono::steady_clock::now() + limit;
        while (std::chrono::steady_clock::now() < end) {
            if (pred()) return true;
            std::this_thread::sleep_for(20ms);
        }
        return pred();
    }
    // A priced spend of a fresh coin, admitted; what main_ltc's on_new_tx
    // does with a copy `peer` sent: note it, then admit it.
    MutableTransaction admitted(uint8_t tag)
    {
        const core::coin::Outpoint op(tag_hash(0x70, tag), 0);
        core::coin::Coin c;
        c.value = 100'000'000;
        c.scriptPubKey.m_data = {0x51};
        c.height = TIP - 200;
        view.add_coin(op, c);
        auto tx = a_spend(op.txid, tag);
        EXPECT_FALSE(pool.admit(tx, &view).has_value());
        return tx;
    }
    void sent(const std::string& peer, const MutableTransaction& tx)
    {
        on_io(ioc, [&] { ltc::coin::note_relayed_tx(pool, *bc, peer, tx); });
    }
    bool selected(const uint256& txid)
    {
        const auto [sel, fees] = pool.get_sorted_txs_with_fees(ltc::coin::TemplateBuilder::MAX_BLOCK_WEIGHT);
        for (const auto& s : sel)
            if (ltc::coin::compute_txid(s.tx) == txid) return true;
        return false;
    }
};

} // namespace

// The tx handler takes what it asked for (inv by txid or wtxid -> getdata)
// and drops what nobody asked for.
TEST(RelayPeerWiring, TheTxHandlerTakesOnlyWhatItAskedFor)
{
    QuietLog quiet;
    using IT = ltc::coin::p2p::inventory_type;
    Driver n;
    const auto asked = a_spend(tag_hash(0x71, 1), 1);
    auto asked_w = a_spend(tag_hash(0x71, 2), 2);         // witness data: its wtxid is not its txid
    asked_w.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(72, 0x30));
    ASSERT_NE(ltc::coin::compute_wtxid(asked_w), ltc::coin::compute_txid(asked_w));
    const auto unasked = a_spend(tag_hash(0x71, 3), 3);
    n.inv(IT::tx, ltc::coin::compute_txid(asked));
    n.inv(IT::wtx, ltc::coin::compute_wtxid(asked_w));
    n.tx(asked);
    n.tx(asked_w);
    n.tx(unasked);
    n.tx(asked);                                                    // taken once
    ASSERT_EQ(n.delivered.size(), 2u);
    EXPECT_EQ(n.delivered[0], ltc::coin::compute_txid(asked));
    EXPECT_EQ(n.delivered[1], ltc::coin::compute_txid(asked_w));
    EXPECT_EQ(n.node.unsolicited_tx_dropped(), 2u);
}

// The local daemon's slot takes a tx nobody asked for (its BIP35 answer can
// outrun the request set).
TEST(RelayPeerWiring, ASlotSetToTakeUnrequestedTxsTakesThem)
{
    QuietLog quiet;
    Driver n;
    n.node.set_takes_unrequested_txs(true);
    const auto tx = a_spend(tag_hash(0x72, 1), 1);
    n.tx(tx);
    ASSERT_EQ(n.delivered.size(), 1u);
    EXPECT_EQ(n.node.unsolicited_tx_dropped(), 0u);
}

// A daemon that accepts and never answers: no live key, so a note from its
// key is one peer's, not the protected peer's.
TEST(RelayPeerWiring, ADaemonWithoutAHandshakeIsNotProtected)
{
    QuietLog quiet;
    FakeDaemon d(std::vector<unsigned char>{});
    Rig r(d);
    ASSERT_TRUE(r.until([&] { return d.accepts.load() >= 1; }, 5s)) << "the broadcaster never dialed its daemon";
    std::this_thread::sleep_for(200ms);
    EXPECT_FALSE(r.live_key().has_value()) << "a daemon slot without a handshake counted as live";
    const auto tx = r.admitted(1);
    r.sent(d.key(), tx);
    EXPECT_FALSE(r.selected(ltc::coin::compute_txid(tx))) << "the configured daemon's note alone qualified a tx";
}

// verack without version completes no handshake.
TEST(RelayPeerWiring, VerackWithoutVersionIsNoHandshake)
{
    QuietLog quiet;
    FakeDaemon d(verack_frame());
    Rig r(d);
    ASSERT_TRUE(r.until([&] { return d.accepts.load() >= 1; }, 5s));
    std::this_thread::sleep_for(300ms);
    EXPECT_FALSE(r.live_key().has_value()) << "a verack alone completed the handshake";
}

// version + verack: the live key is the daemon's; its note alone qualifies
// a tx; a tx it pushes unasked reaches on_new_tx.
TEST(RelayPeerWiring, AHandshakedDaemonIsProtectedAndItsTxsAreTaken)
{
    QuietLog quiet;
    const auto pushed = a_spend(tag_hash(0x73, 9), 9);
    auto script = version_frame();
    const auto v = verack_frame();
    script.insert(script.end(), v.begin(), v.end());
    const auto t = frame(ltc::coin::p2p::message_tx::make_raw(pushed));
    script.insert(script.end(), t.begin(), t.end());
    FakeDaemon d(script);
    Rig r(d);
    ASSERT_TRUE(r.until([&] { return r.live_key().has_value(); }, 5s)) << "the daemon never handshaked";
    EXPECT_EQ(*r.live_key(), d.key());

    const auto tx = r.admitted(2);
    r.sent(d.key(), tx);
    EXPECT_TRUE(r.selected(ltc::coin::compute_txid(tx))) << "the handshaked daemon's note did not qualify";

    ASSERT_TRUE(r.until([&] {
        std::lock_guard<std::mutex> l(r.mu);
        return !r.new_txs.empty();
    }, 5s)) << "a tx the daemon pushed unasked was dropped";
    std::lock_guard<std::mutex> l(r.mu);
    EXPECT_EQ(r.new_txs.front().first, d.key());
    EXPECT_EQ(r.new_txs.front().second, ltc::coin::compute_txid(pushed));
}

// A peer that is not the local daemon, handshaked, pushes a tx unasked: it is
// dropped; the daemon's, pushed the same way, is taken.
TEST(RelayPeerWiring, AnotherPeersUnaskedTxIsDropped)
{
    QuietLog quiet;
    const auto from_daemon = a_spend(tag_hash(0x74, 1), 1);
    const auto from_other = a_spend(tag_hash(0x74, 2), 2);
    auto script = [](const MutableTransaction& tx) {
        auto s = version_frame();
        const auto v = verack_frame();
        s.insert(s.end(), v.begin(), v.end());
        const auto t = frame(ltc::coin::p2p::message_tx::make_raw(tx));
        s.insert(s.end(), t.begin(), t.end());
        return s;
    };
    FakeDaemon d(script(from_daemon));
    FakeDaemon other(script(from_other));
    Rig r(d, &other);
    ASSERT_TRUE(r.until([&] { return other.accepts.load() >= 1 && d.accepts.load() >= 1; }, 5s))
        << "the broadcaster did not dial both";
    ASSERT_TRUE(r.until([&] {
        std::lock_guard<std::mutex> l(r.mu);
        return !r.new_txs.empty();
    }, 5s)) << "the daemon's tx was dropped";
    std::vector<std::string> other_ready;
    ASSERT_TRUE(r.until([&] {
        on_io(r.ioc, [&] { other_ready = r.bc->ready_peers(0); });
        return std::find(other_ready.begin(), other_ready.end(), other.key()) != other_ready.end();
    }, 5s)) << "the other peer never handshaked";
    std::this_thread::sleep_for(300ms);
    std::lock_guard<std::mutex> l(r.mu);
    for (const auto& [peer, txid] : r.new_txs) {
        EXPECT_NE(peer, other.key()) << "another peer's unasked tx was taken";
        EXPECT_NE(txid, ltc::coin::compute_txid(from_other));
    }
}


// drop_peer discourages a peer's address (not dialed for DISCOURAGE_FOR),
// never the local daemon's slot nor a peer the operator named
// (connect-only): that one is still dialed (start() dials the connect-only
// peers at once), and dropped while connected it stays connected.
TEST(RelayPeerWiring, ADroppedPeerIsDiscouragedButNeverTheDaemonOrAManualPeer)
{
    QuietLog quiet;
    FakeDaemon daemon({});
    FakeDaemon other({});
    const auto dir = std::filesystem::temp_directory_path()
        / ("c2pool-ltc-discourage-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    boost::asio::io_context ioc;
    auto guard = boost::asio::make_work_guard(ioc);
    c2pool::merged::PeerManagerConfig pm;
    pm.max_peers = 4;
    pm.min_peers = 1;
    pm.connect_only = {NetService(other.host, other.port)};
    auto bc = std::make_unique<CoinBroadcaster>(ioc, "LTC", kPrefix, PeerEndpoint::from(daemon.host, daemon.port),
                                                dir.string(), pm);
    bc->drop_peer("10.7.0.1:9333");
    bc->drop_peer(other.key());
    bc->drop_peer(daemon.key());
    EXPECT_TRUE(bc->is_discouraged("10.7.0.1:9333"));
    EXPECT_FALSE(bc->is_discouraged(other.key())) << "a connect-only peer is never discouraged";
    EXPECT_FALSE(bc->is_discouraged(daemon.key())) << "never the local daemon's slot";
    std::thread io([&] { ioc.run(); });
    on_io(ioc, [&] { bc->start(); });
    const auto end = std::chrono::steady_clock::now() + 1500ms;
    while (std::chrono::steady_clock::now() < end && (daemon.accepts.load() < 1 || other.accepts.load() < 1))
        std::this_thread::sleep_for(20ms);
    EXPECT_EQ(daemon.accepts.load(), 1) << "the daemon is dialed";
    EXPECT_EQ(other.accepts.load(), 1) << "the connect-only peer is still dialed";
    int before = 0, after = 0;
    on_io(ioc, [&] {
        before = bc->connected_count();
        bc->drop_peer(other.key());
        after = bc->connected_count();
    });
    EXPECT_EQ(before, 2);
    EXPECT_EQ(after, 2) << "a connect-only peer is not disconnected";
    EXPECT_FALSE(bc->is_discouraged(other.key()));
    on_io(ioc, [&] { bc->stop(); });
    on_io(ioc, [&] { bc.reset(); });
    guard.reset();
    ioc.stop();
    io.join();
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// A discouraged address is not dialed: the daemon's getpeerinfo gives two
// addresses (a LAN address is taken from it), one of them dropped before
// start; the maintenance tick dials the other and not that one.
TEST(RelayPeerWiring, ADiscouragedAddressIsNotDialed)
{
    QuietLog quiet;
    FakeDaemon dropped({});
    FakeDaemon kept({});
    const auto dir = std::filesystem::temp_directory_path()
        / ("c2pool-ltc-discouraged-dial-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    boost::asio::io_context ioc;
    auto guard = boost::asio::make_work_guard(ioc);
    c2pool::merged::PeerManagerConfig pm;
    pm.max_peers = 4;
    pm.min_peers = 1;
    auto bc = std::make_unique<CoinBroadcaster>(ioc, "LTC", kPrefix, std::optional<PeerEndpoint>{}, dir.string(), pm);
    bc->peer_manager().set_getpeerinfo_fn([&] {
        return std::vector<NetService>{NetService(dropped.host, dropped.port), NetService(kept.host, kept.port)};
    });
    bc->drop_peer(dropped.key());
    ASSERT_TRUE(bc->is_discouraged(dropped.key()));
    std::thread io([&] { ioc.run(); });
    on_io(ioc, [&] { bc->start(); });
    const auto end = std::chrono::steady_clock::now() + 12s;
    while (std::chrono::steady_clock::now() < end && kept.accepts.load() < 1)
        std::this_thread::sleep_for(20ms);
    std::this_thread::sleep_for(300ms);
    EXPECT_GE(kept.accepts.load(), 1) << "the maintenance tick dials the address it was given";
    EXPECT_EQ(dropped.accepts.load(), 0) << "a discouraged address is not dialed";
    on_io(ioc, [&] { bc->stop(); });
    on_io(ioc, [&] { bc.reset(); });
    guard.reset();
    ioc.stop();
    io.join();
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// At most MAX_DISCOURAGED addresses: the oldest goes first, and an address
// dropped again goes to the back.
TEST(RelayPeerWiring, AtMostMaxDiscouragedAddressesAreKept)
{
    QuietLog quiet;
    const auto dir = std::filesystem::temp_directory_path()
        / ("c2pool-ltc-discourage-cap-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    boost::asio::io_context ioc;
    c2pool::merged::PeerManagerConfig pm;
    {
        CoinBroadcaster bc(ioc, "LTC", kPrefix, std::optional<PeerEndpoint>{}, dir.string(), pm);
        auto key = [](size_t i) { return "10.9." + std::to_string(i / 256) + "." + std::to_string(i % 256) + ":9333"; };
        for (size_t i = 0; i <= CoinBroadcaster::MAX_DISCOURAGED; ++i)
            bc.drop_peer(key(i));
        EXPECT_FALSE(bc.is_discouraged(key(0))) << "the oldest went first";
        EXPECT_TRUE(bc.is_discouraged(key(1)));
        EXPECT_TRUE(bc.is_discouraged(key(CoinBroadcaster::MAX_DISCOURAGED)));
        bc.drop_peer(key(1));                                  // dropped again: to the back
        bc.drop_peer(key(CoinBroadcaster::MAX_DISCOURAGED + 1)); // one more: the oldest now is key(2)
        EXPECT_TRUE(bc.is_discouraged(key(1))) << "refreshed, not evicted";
        EXPECT_FALSE(bc.is_discouraged(key(2)));
    }
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}
