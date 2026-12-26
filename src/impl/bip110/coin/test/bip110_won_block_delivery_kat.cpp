// SPDX-License-Identifier: AGPL-3.0-or-later
//
// bip110_won_block_delivery_kat -- a won block's delivery to one coin peer
// (impl/bip110/coin/p2p_node.hpp over core/coin/won_block_drain.hpp): the
// ping after the block, and the stop's check over the holders of coin peers.
// Each case dials a loopback listener and plays the peer itself: the peer's
// messages go to the driver, what the driver writes is read off the socket.
//
// WonBlockDeliveries alone, beside a ServedBlocks fed the same blocks:
//   [D1] 11 blocks wait; a 12th drops the oldest, and sent() returns it.
//   [D2] past the bound the oldest goes, also when a later block's wait has
//        ended, and a block sent again is the newest: the blocks with a
//        delivery are always the blocks ServedBlocks keeps.
//   [D3] a block sent twice has one wait, ended by the second ping's pong
//        only.
//   [D4] a request answered after the pong opens the wait again; only the
//        new ping's pong ends it. A block not sent here: no new ping.
//
// Proves (a pooled connection, make_pool_peer, unless said otherwise):
//   [W1] a compact block goes out, then a ping with a nonce of our own; the
//        pool peer reports the wait, and its line names the block and the
//        peer.
//   [W2] a getblocktxn for the block is answered (blocktxn), then a new ping;
//        the first ping's pong does not end the wait.
//   [W3] a getdata for another block gets nothing; a MSG_BLOCK getdata for
//        the block gets the bytes sent, then a new ping; a MSG_WITNESS_BLOCK
//        one after it nothing; the block sent again, the bytes and a new ping.
//   [W4] a pong with another nonce changes nothing; the last ping's pong:
//        Delivered, no line.
//   [W5] a full block (a peer without compact blocks): block, then ping.
//   [W6] the connection ends first (disconnect(); the peer closes its
//        socket): NotDelivered, and an error line names the block and the peer.
//   [W7] the stop's drain, nothing posted: false at its limit while the
//        peer is silent; true once its pong comes over the wire.
//   [W8] the fan-out (Bip110Broadcaster, its own slot): not settled while
//        its slot waits, one line naming the block, also while the slot
//        does not count as live (dialing again); settled after the pong.
//   [W9] two blocks on one connection, ours and then another pool node's,
//        and a getblocktxn for ours after both: the pong of the ping after
//        the later block ends its wait only; ours waits for the pong of the
//        ping after the blocktxn, and the wait line names ours alone.
//        While both wait, the line names both ("won blocks A, B ... each").
//   [W10] the connection ends while both wait: not delivered, and one error
//        line for each block.
//   [W11] a getdata for the block after its pong (the first on this
//        connection): the bytes, a new ping; it waits again until that
//        ping's pong.
//   [W12] the pool drops the connection while the block waits (failover,
//        drop_peer): an error line names the block and the peer.
//   [W13] a full block whose header cannot be read: it is sent, no ping and
//        no wait, and a warning says so.
//   [W14] a 12th block while all 11 earlier ones wait: the oldest is
//        dropped from the wait with a warning naming it and the peer; the
//        other 11 wait.
//   [W15] each relay of a block opens one answer to getblocktxn and one to
//        getdata (relayed_block_answers.hpp), for each block kept; a new
//        connection to the peer opens both for every one of them.
//
// Rides bip110_explorer_getblock_kat (in the CI sanitizer job's target
// list); its main() calls run_won_block_delivery_kat().

#include <impl/bip110/coin/broadcaster.hpp>
#include <impl/bip110/coin/coin_peer_pool_p2p.hpp>
#include <impl/bip110/coin/header_chain.hpp>
#include <impl/bip110/coin/node_interface.hpp>
#include <impl/bip110/coin/p2p_node.hpp>
#include <impl/bitcoin_family/test/relayed_block_answers.hpp>

#include <core/coin/won_block_drain.hpp>
#include <core/log.hpp>
#include <core/pack.hpp>
#include <core/socket.hpp>                   // core::Packet: the peer's messages on the wire
#include <core/uint256.hpp>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>
#include <boost/log/expressions.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/make_shared.hpp>
#include <boost/shared_ptr.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

using namespace bip110::coin;

namespace {

int g_wfail = 0;
#define WCHECK(cond, msg) do { \
    if (!(cond)) { std::printf("FAIL: %s\n", msg); ++g_wfail; } \
    else         { std::printf("ok:   %s\n", msg); } \
} while (0)

/// What NodeP2P reads from its config: the network magic.
struct KatConfig {
    struct P2P {
        std::vector<std::byte> prefix{std::byte{0xf9}, std::byte{0xbe}, std::byte{0xb4},
                                      std::byte{0xd9}};
        NetService address;
    };
    struct Coin {
        P2P m_p2p;
        bool m_testnet{false};
    };
    Coin m_coin;
    Coin* coin() { return &m_coin; }
};

using KatNode = p2p::NodeP2P<KatConfig>;
using WonState = core::coin::WonBlockDelivery::State;
using Msgs = std::vector<std::pair<std::string, std::vector<unsigned char>>>;

// Every log line from construction on, in order (logging on meanwhile).
class LogCapture
{
public:
    LogCapture() : m_was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(true);
        auto backend = boost::make_shared<boost::log::sinks::text_ostream_backend>();
        backend->add_stream(m_os);
        backend->auto_flush(true);
        m_sink = boost::make_shared<Sink>(backend);
        m_sink->set_formatter(boost::log::expressions::stream << boost::log::expressions::smessage);
        boost::log::core::get()->add_sink(m_sink);
    }
    ~LogCapture()
    {
        boost::log::core::get()->remove_sink(m_sink);
        boost::log::core::get()->set_logging_enabled(m_was);
    }
    std::string text()
    {
        auto backend = m_sink->locked_backend();
        return m_os->str();
    }

private:
    using Sink = boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>;
    bool m_was;
    boost::shared_ptr<std::ostringstream> m_os = boost::make_shared<std::ostringstream>();
    boost::shared_ptr<Sink> m_sink;
};

/// A won block: a v2 header, a coinbase with the witness reserved value, and
/// one spend (so a compact block has one short id).
BlockType won_block(uint32_t nonce)
{
    BlockType b;
    b.m_version = 0x80000000u | 0x20000000u;
    b.m_previous_block.SetHex("0000000000000000000000000000000000000000000000000000000000000abc");
    b.m_merkle_root.SetHex("0000000000000000000000000000000000000000000000000000000000000def");
    b.m_timestamp = 1790000000;
    b.m_bits = 0x1d00ffff;
    b.m_nonce = nonce;
    b.m_extranonce.fill(0x11);
    b.m_height = 970001;

    MutableTransaction cb;
    TxIn cb_in;
    cb_in.prevout.hash.SetNull();
    cb_in.prevout.index = 0xffffffff;
    cb_in.scriptSig.m_data = {0x03, 0x11, 0xcd, 0x0e};
    cb_in.sequence = 0xffffffff;
    cb_in.scriptWitness.stack = {std::vector<unsigned char>(32, 0x00)};
    cb.vin.push_back(cb_in);
    TxOut cb_out;
    cb_out.value = 312500000;
    cb_out.scriptPubKey.m_data = {0x51};
    cb.vout.push_back(cb_out);
    b.m_txs.push_back(cb);

    MutableTransaction spend;
    TxIn sp_in;
    sp_in.prevout.hash.SetHex("00000000000000000000000000000000000000000000000000000000000000aa");
    sp_in.prevout.index = 0;
    sp_in.scriptSig.m_data = {0x51};
    sp_in.sequence = 0xfffffffe;
    spend.vin.push_back(sp_in);
    TxOut sp_out;
    sp_out.value = 1000;
    sp_out.scriptPubKey.m_data = {0x51};
    spend.vout.push_back(sp_out);
    b.m_txs.push_back(spend);

    b.m_txcount = static_cast<uint16_t>(b.m_txs.size());
    return b;
}

std::vector<unsigned char> bytes_of(const BlockType& b)
{
    PackStream ps;
    ps << b;
    auto sp = ps.get_span();
    return std::vector<unsigned char>(reinterpret_cast<const unsigned char*>(sp.data()),
                                      reinterpret_cast<const unsigned char*>(sp.data()) + sp.size());
}

uint64_t nonce_of(const std::vector<unsigned char>& payload)
{
    uint64_t n = 0;
    for (size_t i = payload.size() < 8 ? payload.size() : 8; i-- > 0;)
        n = (n << 8) | payload[i];
    return n;
}

std::vector<std::string> commands(const Msgs& m)
{
    std::vector<std::string> out;
    for (const auto& msg : m)
        out.push_back(msg.first);
    return out;
}

bool has(const std::string& s, const std::string& what) { return s.find(what) != std::string::npos; }

/// A loopback listener the driver dials, and the peer's side of the
/// connection, played by the test.
struct Wire {
    boost::asio::io_context ioc;
    KatConfig cfg;
    bip110::interfaces::Node sink;
    boost::asio::ip::tcp::acceptor acc{ioc, {boost::asio::ip::make_address("127.0.0.1"), 0}};
    boost::asio::ip::tcp::socket theirs{ioc};
    NetService addr{"127.0.0.1", acc.local_endpoint().port()};
    KatNode* driver = nullptr;   // set by the dial's setup
    bool accepted = false;
    std::vector<unsigned char> buf;

    /// Run the loop a while; every whole message the driver wrote since.
    Msgs take(int rounds = 10)
    {
        for (int i = 0; i < rounds; ++i) {
            if (ioc.stopped())
                ioc.restart();
            ioc.run_for(std::chrono::milliseconds(20));
            if (!accepted)
                continue;
            boost::system::error_code ec;
            const size_t avail = theirs.available(ec);
            if (ec || avail == 0)
                continue;
            std::vector<unsigned char> chunk(avail);
            const size_t n = theirs.read_some(boost::asio::buffer(chunk), ec);
            if (ec)
                break;
            buf.insert(buf.end(), chunk.begin(), chunk.begin() + static_cast<long>(n));
        }
        Msgs out;
        size_t pos = 0;
        while (pos + 24 <= buf.size()) {
            std::string cmd(reinterpret_cast<const char*>(&buf[pos + 4]), 12);
            cmd = cmd.substr(0, cmd.find('\0'));
            const uint32_t len = static_cast<uint32_t>(buf[pos + 16])
                | (static_cast<uint32_t>(buf[pos + 17]) << 8)
                | (static_cast<uint32_t>(buf[pos + 18]) << 16)
                | (static_cast<uint32_t>(buf[pos + 19]) << 24);
            if (pos + 24 + len > buf.size())
                break;
            out.emplace_back(cmd, std::vector<unsigned char>(buf.begin() + static_cast<long>(pos + 24),
                                                             buf.begin() + static_cast<long>(pos + 24 + len)));
            pos += 24 + len;
        }
        buf.erase(buf.begin(), buf.begin() + static_cast<long>(pos));
        return out;
    }

    /// The messages up to the next ping, for at most 5 s.
    Msgs take_to_ping()
    {
        Msgs out;
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while ((out.empty() || out.back().first != "ping") && std::chrono::steady_clock::now() < end)
            for (auto& msg : take(1))
                out.push_back(std::move(msg));
        return out;
    }

    /// A message from the peer, straight to the driver.
    void to_driver(std::unique_ptr<RawMessage> m) { driver->handle(std::move(m), addr); }

    /// A message from the peer, over the wire (read by the driver's socket).
    void send(std::unique_ptr<RawMessage> m)
    {
        PackStream ps = core::Packet::from_message(cfg.coin()->m_p2p.prefix, m);
        auto sp = ps.get_span();
        boost::asio::write(theirs, boost::asio::buffer(sp.data(), sp.size()));
    }

    /// Accept the driver's dial; the peer's version (NODE_NETWORK,
    /// NODE_WITNESS, NODE_BLAKE2B; 70016), its verack and, with `cmpct`, its
    /// sendcmpct (v2) go to the driver. The handshake's output is read off.
    bool accept_and_handshake(bool cmpct)
    {
        acc.async_accept(theirs, [this](const boost::system::error_code& ec) { accepted = !ec; });
        bool version = false;
        for (int i = 0; i < 25 && !version; ++i)
            for (const auto& msg : take(4))
                version = version || msg.first == "version";
        if (!accepted || !version || !driver)
            return false;
        constexpr uint64_t services = 1 | (uint64_t{1} << 3) | p2p::COIN_NODE_BLAKE2B;
        to_driver(p2p::message_version::make_raw(
            70016, services, core::timestamp(), addr_t{services, NetService("127.0.0.1", 8333)},
            addr_t{services, NetService("0.0.0.0", 8333)}, core::random::random_nonce(), "/kat:1.0/", 100));
        to_driver(p2p::message_verack::make_raw());
        if (cmpct)
            to_driver(p2p::message_sendcmpct::make_raw(false, 2));
        (void)take();
        return driver->is_handshake_complete() && driver->supports_compact_blocks() == cmpct;
    }
};

/// A pooled connection to `w`'s listener; `w.driver` is its driver.
std::unique_ptr<PoolPeer> pooled_peer(Wire& w)
{
    return make_pool_peer<KatConfig>(&w.ioc, &w.cfg, w.addr, PoolPeerHooks{},
                                     [&w](KatNode& d) { w.driver = &d; });
}

uint256 unit_hash(unsigned n)
{
    char hex[65];
    std::snprintf(hex, sizeof(hex), "%064x", 0xd0000u + n);
    uint256 u;
    u.SetHex(hex);
    return u;
}

/// [D1]..[D4]: WonBlockDeliveries alone.
void won_block_deliveries_unit()
{
    using p2p::ServedBlocks;
    using p2p::WonBlockDeliveries;
    const ServedBlocks::Bytes some{1, 2, 3};
    const auto same_blocks = [](const WonBlockDeliveries& d, const ServedBlocks& s, unsigned upto) {
        for (unsigned n = 1; n <= upto; ++n)
            if ((s.find(unit_hash(n)) != nullptr) != (d.state(unit_hash(n)) != WonState::None))
                return false;
        return true;
    };

    {
        WonBlockDeliveries d;
        bool none_dropped = true;
        for (unsigned n = 1; n <= 11; ++n)
            none_dropped = !d.sent(unit_hash(n), 100 + n).has_value() && none_dropped;
        WCHECK(WonBlockDeliveries::kOpen == 11 && none_dropped && d.waiting_blocks().size() == 11,
               "[D1] 11 blocks sent: all 11 wait, none dropped");
        const auto dropped = d.sent(unit_hash(12), 112);
        WCHECK(dropped && *dropped == unit_hash(1) && d.state(unit_hash(1)) == WonState::None
                   && d.waiting_blocks().size() == 11 && d.waiting_blocks().front() == unit_hash(2),
               "[D1] a 12th: the oldest is dropped and returned; 11 wait");
    }
    {
        WonBlockDeliveries d;
        ServedBlocks s;
        const auto relay = [&](unsigned n, uint64_t nonce) {
            s.add(unit_hash(n), some);
            return d.sent(unit_hash(n), nonce);
        };
        for (unsigned n = 1; n <= 11; ++n)
            (void)relay(n, 200 + n);
        WCHECK(d.pong(205) == unit_hash(5) && d.state(unit_hash(5)) == WonState::Delivered,
               "[D2] the fifth block's pong: delivered");
        const auto dropped = relay(12, 212);
        WCHECK(dropped && *dropped == unit_hash(1) && d.state(unit_hash(5)) == WonState::Delivered,
               "[D2] a 12th: the oldest goes, not the delivered fifth");
        WCHECK(same_blocks(d, s, 12), "[D2] the blocks with a delivery are the blocks kept for requests");
        (void)relay(3, 303);   // relayed again: the newest
        const auto dropped2 = relay(13, 213);
        WCHECK(dropped2 && *dropped2 == unit_hash(2) && d.state(unit_hash(3)) == WonState::Waiting
                   && same_blocks(d, s, 13),
               "[D2] a block sent again is the newest: the next one past the bound drops the oldest after it");
        (void)d.pong(206);
        (void)d.pong(207);
        for (unsigned n = 14; n <= 16; ++n)
            (void)relay(n, 200 + n);
        WCHECK(same_blocks(d, s, 16), "[D2] ended and waiting blocks alike: still the same blocks");
    }
    {
        WonBlockDeliveries d;
        (void)d.sent(unit_hash(1), 401);
        (void)d.sent(unit_hash(1), 402);
        WCHECK(d.waiting_blocks().size() == 1, "[D3] a block sent twice: one wait");
        WCHECK(!d.pong(401) && d.waiting(), "[D3] the first ping's pong ends nothing");
        WCHECK(d.pong(402) == unit_hash(1) && !d.waiting(), "[D3] the second ping's pong ends it");
    }
    {
        WonBlockDeliveries d;
        (void)d.sent(unit_hash(1), 501);
        WCHECK(d.pong(501) && d.state(unit_hash(1)) == WonState::Delivered, "[D4] delivered");
        WCHECK(d.answered(unit_hash(1), 502) && d.state(unit_hash(1)) == WonState::Waiting,
               "[D4] a request answered after the pong: it waits again");
        WCHECK(!d.pong(501) && d.waiting(), "[D4] the earlier pong again ends nothing");
        WCHECK(d.pong(502) == unit_hash(1) && d.state(unit_hash(1)) == WonState::Delivered,
               "[D4] the new ping's pong ends it");
        WCHECK(!d.answered(unit_hash(2), 503), "[D4] a block not sent here: no new ping");
    }
}

} // namespace

int run_won_block_delivery_kat()
{
    won_block_deliveries_unit();
    using p2p::inventory_type;
    const BlockType won = won_block(61);
    const std::vector<unsigned char> bytes = bytes_of(won);
    const uint256 bh = block_hash(won);   // the pooled driver's identity (BLAKE2b)
    uint256 other;
    other.SetHex("00000000000000000000000000000000000000000000000000000000000000e1");

    // ── [W1]..[W4] a compact block, its parts, the pong ───────────────────────
    {
        Wire w;
        auto peer = pooled_peer(w);
        WCHECK(w.accept_and_handshake(true), "[W] the scripted peer: dialed, handshaked, compact blocks v2");
        WCHECK(!peer->won_block_waiting() && peer->won_block_wait_text().empty(),
               "[W1] before a won block: nothing waits");

        WCHECK(w.driver->submit_block_raw(bytes), "[W1] the won block is sent");
        Msgs m = w.take();
        WCHECK(commands(m) == (std::vector<std::string>{"cmpctblock", "ping"}) && m[1].second.size() == 8,
               "[W1] a compact block, then a ping");
        const uint64_t n1 = m.size() == 2 ? nonce_of(m[1].second) : 0;
        WCHECK(peer->won_block_waiting() && w.driver->won_block_state() == WonState::Waiting,
               "[W1] the peer waits; the pool peer reports it");
        const std::string line = peer->won_block_wait_text();
        WCHECK(has(line, bh.GetHex()) && has(line, w.addr.to_string()),
               "[W1] the wait line names the block and the peer");

        BlockTransactionsRequest req;
        req.blockhash = bh;
        req.indexes = {1};
        w.to_driver(p2p::message_getblocktxn::make_raw(req));
        m = w.take();
        const uint64_t n2 = m.size() == 2 ? nonce_of(m[1].second) : 0;
        WCHECK(commands(m) == (std::vector<std::string>{"blocktxn", "ping"}) && n2 != n1,
               "[W2] a getblocktxn: blocktxn, then a new ping");
        w.to_driver(p2p::message_pong::make_raw(n1));
        WCHECK(peer->won_block_waiting(), "[W2] the first ping's pong does not end the wait");

        w.to_driver(p2p::message_getdata::make_raw({inventory_type(inventory_type::block, other)}));
        w.to_driver(p2p::message_getdata::make_raw({inventory_type(inventory_type::witness_block, other)}));
        WCHECK(w.take().empty(), "[W3] a getdata for another block, of either type: nothing sent");
        w.to_driver(p2p::message_getdata::make_raw({inventory_type(inventory_type::block, bh)}));
        m = w.take();
        const uint64_t n3 = m.size() == 2 ? nonce_of(m[1].second) : 0;
        WCHECK(commands(m) == (std::vector<std::string>{"block", "ping"}) && m[0].second == bytes
                   && n3 != n2 && n3 != n1,
               "[W3] a MSG_BLOCK getdata for the block: the bytes sent, then a new ping");
        w.to_driver(p2p::message_getdata::make_raw({inventory_type(inventory_type::witness_block, bh)}));
        WCHECK(w.take().empty(), "[W3] a MSG_WITNESS_BLOCK getdata after it: nothing sent");
        w.driver->submit_block_raw(bytes);
        (void)w.take_to_ping();
        w.to_driver(p2p::message_getdata::make_raw({inventory_type(inventory_type::witness_block, bh)}));
        m = w.take_to_ping();
        const uint64_t n4 = m.size() == 2 ? nonce_of(m[1].second) : 0;
        WCHECK(commands(m) == (std::vector<std::string>{"block", "ping"}) && m[0].second == bytes
                   && n4 != n3 && n4 != n2 && n4 != n1,
               "[W3] the block sent again, a MSG_WITNESS_BLOCK getdata: the bytes sent, then a new ping");

        w.to_driver(p2p::message_pong::make_raw(n4 + 1));
        w.to_driver(p2p::message_pong::make_raw(n3));
        WCHECK(peer->won_block_waiting(), "[W4] a pong with another nonce, or an earlier ping's, changes nothing");
        w.to_driver(p2p::message_pong::make_raw(n4));
        WCHECK(!peer->won_block_waiting() && w.driver->won_block_state() == WonState::Delivered
                   && peer->won_block_wait_text().empty(),
               "[W4] the last ping's pong: delivered, no line");
    }

    // ── [W5] a full block ─────────────────────────────────────────────────────
    {
        Wire w;
        auto peer = pooled_peer(w);
        WCHECK(w.accept_and_handshake(false), "[W5] a peer without compact blocks: handshaked");
        WCHECK(w.driver->submit_block_raw(bytes), "[W5] the won block is sent");
        const Msgs m = w.take();
        WCHECK(commands(m) == (std::vector<std::string>{"block", "ping"}) && m[0].second == bytes,
               "[W5] the full block, then a ping");
        WCHECK(peer->won_block_waiting(), "[W5] the peer waits");
        w.to_driver(p2p::message_pong::make_raw(m.size() == 2 ? nonce_of(m[1].second) : 0));
        WCHECK(w.driver->won_block_state() == WonState::Delivered, "[W5] its pong: delivered");
    }

    // ── [W6] the connection ends first ────────────────────────────────────────
    {
        LogCapture log;
        Wire w;
        auto peer = pooled_peer(w);
        WCHECK(w.accept_and_handshake(true), "[W6] handshaked");
        w.driver->submit_block_raw(bytes);
        (void)w.take();
        w.driver->disconnect();
        const std::string text = log.text();
        WCHECK(w.driver->won_block_state() == WonState::NotDelivered && !peer->won_block_waiting(),
               "[W6] disconnect() before the pong: not delivered, nothing waits");
        WCHECK(has(text, "won block " + bh.GetHex() + " not delivered to " + w.addr.to_string()),
               "[W6] an error line names the block and the peer");
    }
    {
        LogCapture log;
        Wire w;
        auto peer = pooled_peer(w);
        WCHECK(w.accept_and_handshake(true), "[W6] handshaked (the peer closes)");
        w.driver->submit_block_raw(bytes);
        (void)w.take();
        w.theirs.close();
        (void)w.take();
        WCHECK(w.driver->won_block_state() == WonState::NotDelivered && !peer->won_block_waiting(),
               "[W6] the peer closes its socket before the pong: not delivered");
        WCHECK(has(log.text(), "won block " + bh.GetHex() + " not delivered to " + w.addr.to_string()),
               "[W6] ... and an error line names the block and the peer");
    }

    // ── [W7] the stop's drain ─────────────────────────────────────────────────
    {
        Wire w;
        auto peer = pooled_peer(w);
        WCHECK(w.accept_and_handshake(true), "[W7] handshaked");
        w.driver->submit_block_raw(bytes);
        const Msgs m = w.take();
        const uint64_t n = m.size() == 2 ? nonce_of(m[1].second) : 0;
        const core::coin::WonBlockPosts none_posted;
        const auto settled = [&peer]() { return !peer->won_block_waiting(); };
        WCHECK(!core::coin::drain_won_block_posts(w.ioc, none_posted, settled, std::chrono::milliseconds(300))
                   && peer->won_block_waiting(),
               "[W7] nothing posted, the peer silent: the drain is false at its limit");
        w.send(p2p::message_pong::make_raw(n));
        WCHECK(core::coin::drain_won_block_posts(w.ioc, none_posted, settled, std::chrono::seconds(5))
                   && w.driver->won_block_state() == WonState::Delivered,
               "[W7] its pong over the wire during the drain: true, delivered");
    }

    // ── [W8] the fan-out ──────────────────────────────────────────────────────
    {
        Wire w;
        Bip110Broadcaster<KatConfig> bc(&w.ioc, &w.sink, &w.cfg, 4);
        bc.set_slot_configurator([&w](KatNode& d) {
            w.driver = &d;
            d.set_header_hash_fn([](const BlockHeaderType& h) { return block_hash(h); });
        });
        WCHECK(bc.discover({w.addr}) == 1, "[W8] the fan-out dials one slot");
        WCHECK(w.accept_and_handshake(true), "[W8] the slot is handshaked");
        WCHECK(bc.won_blocks_settled() && bc.won_block_wait_texts().empty(), "[W8] nothing sent: settled");
        WCHECK(bc.submit_block_raw_all(bytes) == 1, "[W8] the won block goes to the slot");
        const Msgs m = w.take();
        WCHECK(commands(m) == (std::vector<std::string>{"cmpctblock", "ping"}), "[W8] a compact block, then a ping");
        const auto lines = bc.won_block_wait_texts();
        WCHECK(!bc.won_blocks_settled() && lines.size() == 1 && has(lines[0], bh.GetHex()),
               "[W8] the slot waits: not settled, one line naming the block");
        bc.set_live_predicate([](const KatNode&) { return false; });
        WCHECK(!bc.won_blocks_settled() && bc.won_block_wait_texts().size() == 1,
               "[W8] the slot not live (dialing again): still not settled, its line");
        bc.set_live_predicate([](const KatNode& n) { return n.is_handshake_complete(); });
        w.to_driver(p2p::message_pong::make_raw(m.size() == 2 ? nonce_of(m[1].second) : 0));
        WCHECK(bc.won_blocks_settled() && bc.won_block_wait_texts().empty(), "[W8] its pong: settled");
    }

    // ── [W9] two blocks, a request for the earlier one ────────────────────────
    const BlockType later = won_block(62);
    const std::vector<unsigned char> later_bytes = bytes_of(later);
    const uint256 lh = block_hash(later);
    {
        Wire w;
        auto peer = pooled_peer(w);
        WCHECK(w.accept_and_handshake(true), "[W9] handshaked");
        WCHECK(w.driver->submit_block_raw(bytes) && w.driver->submit_block_raw(later_bytes),
               "[W9] ours, then another pool node's block, are sent");
        Msgs m = w.take();
        WCHECK(commands(m) == (std::vector<std::string>{"cmpctblock", "ping", "cmpctblock", "ping"}),
               "[W9] each block, then its own ping");
        const uint64_t n_ours = m.size() == 4 ? nonce_of(m[1].second) : 0;
        const uint64_t n_later = m.size() == 4 ? nonce_of(m[3].second) : 0;
        WCHECK(w.driver->won_block_state(bh) == WonState::Waiting
                   && w.driver->won_block_state(lh) == WonState::Waiting,
               "[W9] both wait");
        const std::string both = peer->won_block_wait_text();
        WCHECK(both.rfind("won blocks " + bh.GetHex() + ", " + lh.GetHex() + ": peer " + w.addr.to_string(), 0) == 0
                   && has(both, "after each"),
               "[W9] while both wait, the line names both, the oldest first, and the peer");

        BlockTransactionsRequest req;
        req.blockhash = bh;
        req.indexes = {1};
        w.to_driver(p2p::message_getblocktxn::make_raw(req));
        m = w.take();
        const uint64_t n_answer = m.size() == 2 ? nonce_of(m[1].second) : 0;
        WCHECK(commands(m) == (std::vector<std::string>{"blocktxn", "ping"}) && n_answer != n_ours
                   && n_answer != n_later,
               "[W9] a getblocktxn for ours after the later block: blocktxn, then a new ping");

        w.to_driver(p2p::message_pong::make_raw(n_ours));
        w.to_driver(p2p::message_pong::make_raw(n_later));
        const std::string line = peer->won_block_wait_text();
        WCHECK(w.driver->won_block_state(lh) == WonState::Delivered
                   && w.driver->won_block_state(bh) == WonState::Waiting && peer->won_block_waiting(),
               "[W9] the later block's pong: that block delivered, ours still waits");
        WCHECK(line.rfind("won block " + bh.GetHex() + ": peer " + w.addr.to_string(), 0) == 0
                   && !has(line, lh.GetHex()) && has(line, "after it"),
               "[W9] the wait line names ours alone, and the peer");
        w.to_driver(p2p::message_pong::make_raw(n_answer));
        WCHECK(w.driver->won_block_state(bh) == WonState::Delivered && !peer->won_block_waiting()
                   && peer->won_block_wait_text().empty(),
               "[W9] the pong of the ping after the blocktxn: ours delivered, nothing waits");
    }

    // ── [W10] the connection ends while two blocks wait ───────────────────────
    {
        LogCapture log;
        Wire w;
        auto peer = pooled_peer(w);
        WCHECK(w.accept_and_handshake(true), "[W10] handshaked");
        w.driver->submit_block_raw(bytes);
        w.driver->submit_block_raw(later_bytes);
        (void)w.take();
        w.driver->disconnect();
        const std::string text = log.text();
        WCHECK(w.driver->won_block_state(bh) == WonState::NotDelivered
                   && w.driver->won_block_state(lh) == WonState::NotDelivered && !peer->won_block_waiting(),
               "[W10] disconnect() while both wait: neither delivered, nothing waits");
        WCHECK(has(text, "won block " + bh.GetHex() + " not delivered to " + w.addr.to_string())
                   && has(text, "won block " + lh.GetHex() + " not delivered to " + w.addr.to_string()),
               "[W10] one error line for each block");
    }

    // ── [W11] a request after the pong ────────────────────────────────────────
    {
        Wire w;
        auto peer = pooled_peer(w);
        WCHECK(w.accept_and_handshake(true), "[W11] handshaked");
        w.driver->submit_block_raw(bytes);
        Msgs m = w.take();
        w.to_driver(p2p::message_pong::make_raw(m.size() == 2 ? nonce_of(m[1].second) : 0));
        WCHECK(w.driver->won_block_state(bh) == WonState::Delivered, "[W11] its pong: delivered");
        w.to_driver(p2p::message_getdata::make_raw({inventory_type(inventory_type::block, bh)}));
        m = w.take();
        WCHECK(commands(m) == (std::vector<std::string>{"block", "ping"}) && m[0].second == bytes
                   && w.driver->won_block_state(bh) == WonState::Waiting && peer->won_block_waiting(),
               "[W11] a getdata after the pong: the bytes, a new ping, and it waits again");
        w.to_driver(p2p::message_pong::make_raw(m.size() == 2 ? nonce_of(m[1].second) : 0));
        WCHECK(w.driver->won_block_state(bh) == WonState::Delivered && !peer->won_block_waiting(),
               "[W11] that ping's pong: delivered");
    }

    // ── [W12] the pool drops the connection while the block waits ─────────────
    {
        LogCapture log;
        Wire w;
        auto peer = pooled_peer(w);
        WCHECK(w.accept_and_handshake(true), "[W12] handshaked");
        w.driver->submit_block_raw(bytes);
        (void)w.take();
        WCHECK(peer->won_block_waiting(), "[W12] the block waits");
        peer.reset();   // the pool's drop(): the slot's peer is destroyed
        WCHECK(has(log.text(), "won block " + bh.GetHex() + " not delivered to " + w.addr.to_string()),
               "[W12] the drop: an error line names the block and the peer");
    }

    // ── [W13] a full block whose header cannot be read ───────────────────────
    {
        LogCapture log;
        Wire w;
        auto peer = pooled_peer(w);
        WCHECK(w.accept_and_handshake(false), "[W13] handshaked (no compact blocks)");
        const std::vector<unsigned char> unreadable{0x01, 0x02, 0x03};
        WCHECK(w.driver->submit_block_full(unreadable), "[W13] the bytes are sent");
        const Msgs m = w.take();
        WCHECK(commands(m) == (std::vector<std::string>{"block"}) && !peer->won_block_waiting(),
               "[W13] the block message only: no ping, nothing waits");
        WCHECK(has(log.text(), "full block sent to " + w.addr.to_string() + " without a wait"),
               "[W13] a warning says it is sent without a wait");
    }

    // ── [W14] a 12th block while 11 wait ──────────────────────────────────────
    {
        LogCapture log;
        Wire w;
        auto peer = pooled_peer(w);
        WCHECK(w.accept_and_handshake(true), "[W14] handshaked");
        std::vector<uint256> sent;
        for (uint32_t i = 0; i < 12; ++i) {
            const BlockType b = won_block(70 + i);
            sent.push_back(block_hash(b));
            w.driver->submit_block_raw(bytes_of(b));
        }
        (void)w.take();
        const std::string text = log.text();
        WCHECK(has(text, "won block " + sent[0].GetHex() + " dropped from the wait for " + w.addr.to_string()),
               "[W14] a warning names the oldest block and the peer");
        bool rest_wait = w.driver->won_block_state(sent[0]) == WonState::None;
        for (size_t i = 1; i < sent.size(); ++i)
            rest_wait = rest_wait && w.driver->won_block_state(sent[i]) == WonState::Waiting;
        WCHECK(rest_wait && !has(text, "won block " + sent[1].GetHex() + " dropped"),
               "[W14] the oldest has no wait; the other 11 wait");
    }

    // ── [W15] one answer to each request for each relay ───────────────────────
    {
        Wire w;
        auto peer = pooled_peer(w);
        WCHECK(w.accept_and_handshake(true), "[W15] handshaked");
        const std::vector<unsigned char>* const sent_bytes[] = {&bytes, &later_bytes};
        const uint256 hashes[] = {bh, lh};
        bitcoin_family::test::RelayedBlockPeer p;
        p.relay = [&](int b) { w.driver->submit_block_raw(*sent_bytes[b]); };
        p.relay_full = [&](int b) { w.driver->submit_block_full(*sent_bytes[b]); };
        p.getblocktxn = [&](int b, std::vector<uint32_t> indexes) {
            BlockTransactionsRequest r;
            r.blockhash = hashes[b];
            r.indexes = std::move(indexes);
            w.send(p2p::message_getblocktxn::make_raw(r));
        };
        p.getdata = [&](int b, int times) {
            // MSG_BLOCK and MSG_WITNESS_BLOCK ask for the same bytes.
            std::vector<inventory_type> want;
            for (int i = 0; i < times; ++i)
                want.emplace_back(i % 2 ? inventory_type::block : inventory_type::witness_block, hashes[b]);
            w.send(p2p::message_getdata::make_raw(want));
        };
        uint64_t ping = 0, fence = 0;
        p.pong = [&] { w.send(p2p::message_pong::make_raw(ping)); };
        p.sent = [&] {
            w.send(p2p::message_ping::make_raw(++fence));
            bitcoin_family::test::Commands out;
            const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(30);
            while (std::chrono::steady_clock::now() < until)
                for (const auto& msg : w.take(1)) {
                    if (msg.first == "pong")
                        return out;
                    if (msg.first == "ping")
                        ping = nonce_of(msg.second);
                    out.push_back(msg.first);
                }
            out.push_back("no answer to the ping");
            return out;
        };
        p.waiting = [&] { return peer->won_block_waiting(); };
        p.keeps_several = true;
        for (const auto& c : bitcoin_family::test::relayed_block_answers(p))
            WCHECK(c.ok, ("[W15] " + c.what).c_str());

        // The peer closes the connection and the driver dials again.
        w.theirs.close();
        for (int i = 0; i < 250 && w.driver->is_handshake_complete(); ++i)
            (void)w.take(1);
        w.accepted = false;
        w.buf.clear();
        w.driver->connect(w.addr);
        WCHECK(w.accept_and_handshake(true), "[W15] a new connection, handshaked");
        (void)p.sent();
        const auto ask_for_both = [&p] {
            for (int b : {1, 0}) {
                p.getblocktxn(b, {0});
                p.getdata(b, 1);
            }
            return p.sent();
        };
        WCHECK(ask_for_both() == (bitcoin_family::test::Commands{"blocktxn", "ping", "block", "ping",
                                                                 "blocktxn", "ping", "block", "ping"}),
               "[W15] on the new connection both requests for each kept block are answered");
        WCHECK(ask_for_both().empty(), "[W15] on the new connection each of them once");
    }

    std::printf("%s\n", g_wfail == 0 ? "bip110_won_block_delivery_kat PASS" : "bip110_won_block_delivery_kat FAIL");
    return g_wfail;
}
