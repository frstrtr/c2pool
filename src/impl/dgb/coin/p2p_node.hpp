// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// DGB embedded P2P node. 1:1 mirror of src/impl/btc/coin/p2p_node.hpp (NON-MWEB).
// Speaks the DigiByte Core wire protocol to the embedded daemon; Scrypt-only.
//
// P2P-handshake constants RECONCILED against DigiByte Core source (../digibyte):
//   - protocol_version = 70019  (src/version.h PROTOCOL_VERSION; NOT BTC 70016).
//       WTXID_RELAY_VERSION = 70018 < 70019, so BIP 339 wtxidrelay still applies.
//   - DGB mainnet P2P default port = 12024 (kernel/chainparams.cpp:178; testnet
//       12026, regtest 18444). The connect target is supplied by run_node via
//       NetService; the advertised addr_from port is set to 12024 to match.
// Neither is consensus; both are P2P-layer. run_node passes the real target.

#include <chrono>
#include "p2p_messages.hpp"
#include "p2p_connection.hpp"
#include "node_interface.hpp"
#include "compact_blocks.hpp"
#include "mempool.hpp"
#include "tx_request_tracker.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>

#include <boost/asio.hpp>

#include <core/coin/won_block_drain.hpp>
#include <core/config.hpp>
#include <core/log_text.hpp>
#include <core/log.hpp>
#include <core/random.hpp>
#include <core/factory.hpp>
#include <core/reply_matcher.hpp>
#include <core/timer.hpp>

namespace io = boost::asio;

#define ADD_P2P_HANDLER(name)\
    void handle(std::unique_ptr<dgb::coin::p2p::message_##name> msg)
namespace dgb
{
namespace coin
{

namespace p2p
{

/// A won block goes to a peer as a compact block (BIP 152 v2) when the peer
/// took compact blocks, unless the driver relays full blocks (a pinned
/// digibyted: a compact block it cannot rebuild would wait on a getdata for
/// the missing transactions, which this driver answers only for its last
/// won block, once per connection).
inline bool won_block_as_compact(bool full_block_relay, bool peer_cmpct, uint64_t peer_cmpct_version)
{
    return !full_block_relay && peer_cmpct && peer_cmpct_version >= 2;
}

std::string parse_net_error(const boost::system::error_code& ec);

// Whether a message is the current connection's: core::Socket hands every
// message it reads with a reference to its own address member, so `from`
// is the reading socket's identity, and `current` the current connection's
// (Connection::socket_addr; null when none). Only then is it handled. A
// message whose socket read completed before its connection was dropped,
// delivered after, is not -- even when the next connection is to the same
// IP:port (a different socket).
inline bool from_current_peer(const NetService* current, const NetService& from)
{
    return current != nullptr && current == &from;
}

//-core::ICommmunicator:
// void error(const message_error_type& err, const NetService& service, const std::source_location where = std::source_location::current()) = 0;
// void error(const boost::system::error_code& ec, const NetService& service, const std::source_location where = std::source_location::current()) = 0;
// void handle(std::unique_ptr<RawMessage> rmsg, const NetService& service) = 0;
// const std::vector<std::byte>& get_prefix() const = 0;
//
//-core::INetwork:
// void connected(std::shared_ptr<core::Socket> socket) = 0;
// void disconnect() = 0;

template <typename ConfigType>
class NodeP2P : public core::ICommunicator, public core::INetwork, public core::Factory<core::Client>
{
    using config_t = ConfigType;

private:
    static constexpr time_t CONNECT_TIMEOUT_SEC = 10;
    static constexpr time_t IDLE_TIMEOUT_SEC = 100;
    static constexpr time_t PING_INTERVAL_SEC = 30;

    dgb::interfaces::Node* m_coin;
    io::io_context* m_context;
    config_t* m_config;
    p2p::Handler m_handler;

    std::unique_ptr<Connection> m_peer;
    std::unique_ptr<core::Timer> m_reconnect_timer;
    std::unique_ptr<core::Timer> m_ping_timer;
    std::unique_ptr<core::Timer> m_timeout_timer;
    NetService m_target_addr;
    bool m_reconnect_enabled = false;
    // One dial at a time: the dials started and not yet ended (connected() /
    // connect_failed() end one each). A TCP connect to a host that never
    // answers stays in SYN-SENT for the kernel's SYN retries (~127 s by
    // default), longer than the reconnect tick; a tick that dialed anyway
    // stacked connects, and each pending connect also kept a driver its owner
    // had dropped alive, so that driver kept redialing. When the latest dial
    // is older than DIAL_IN_FLIGHT_MAX the tick dials again (a completion that
    // never reported must not stop redials); counting, not a flag, so the end
    // of an older dial does not count as the end of the newer one.
    static constexpr std::chrono::seconds DIAL_IN_FLIGHT_MAX{180};
    int m_dials_in_flight = 0;
    std::chrono::steady_clock::time_point m_dial_started{};
    std::function<std::chrono::steady_clock::time_point()> m_now = [] { return std::chrono::steady_clock::now(); };
    // stop(): the owner dropped this driver; no dial starts, a dial that still
    // completes is closed.
    bool m_stopped = false;
    int m_reconnect_interval_sec = 30;
    uint64_t m_connection_generation = 0;
    uint64_t m_stale_messages = 0;   // messages from a connection no longer current, dropped
    bool m_handshake_complete = false;
    std::string m_chain_label = "CoinP2P";
    // BIP 152 compact block state
    bool m_peer_supports_cmpct{false};
    uint64_t m_peer_cmpct_version{0};
    bool m_peer_wants_cmpct_announce{false};
    // BIP 339 wtxidrelay state
    bool m_peer_wtxidrelay{false};
    // Peer metadata from version message
    uint64_t m_peer_services{0};
    uint32_t m_peer_version{0};          // protocol version (e.g. 70016)
    std::string m_peer_subver;           // user agent (e.g. "/Satoshi:28.0.0/")
    uint32_t m_peer_start_height{0};     // chain height at connect time
    std::chrono::steady_clock::time_point m_connected_at{std::chrono::steady_clock::now()};
    // BIP 35: request full mempool inventory after handshake
    bool m_request_mempool_on_connect{false};
    // Unknown commands ignored, per command (at most kMaxUnknownCommands
    // names; the rest counted under "other").
    std::map<std::string, uint64_t> m_unknown_commands;
    static constexpr std::size_t kMaxUnknownCommands = 64;
    std::function<std::vector<uint256>()> m_locator_fn;
    std::function<void()> m_on_block_inv;
    // Compact block reconstruction state: pending compact block awaiting blocktxn
    std::unique_ptr<CompactBlock> m_pending_cmpct;
    std::vector<uint32_t> m_pending_missing_indexes;
    // Last compact block we SENT — cached to serve getblocktxn requests
    BlockType m_sent_cmpct_block;
    uint256   m_sent_cmpct_hash;
    bool      m_sent_cmpct_txs_served{false};   // a getblocktxn for it was answered (once a relay)
    // The last won block sent here: its bytes (a getdata for its body is
    // served) and its delivery, until the peer answers the ping after it
    // (core/coin/won_block_drain.hpp).
    std::shared_ptr<const std::vector<unsigned char>> m_won_block_bytes;
    bool m_won_block_served{false};   // its body went out on a getdata (once)
    core::coin::WonBlockDelivery m_won_delivery;
    // External mempool for compact block tx matching
    Mempool* m_mempool{nullptr};
    // The txs asked of this connection by getdata: a `tx` message is taken
    // only as the answer to one of them (cleared on every connect and
    // disconnect).
    TxRequestTracker m_tx_requests;
    uint64_t m_unsolicited_tx_dropped{0};   // `tx` messages no request of ours asked for
    uint64_t m_tx_requests_refused{0};      // txs not requested: kMaxTracked pending
    // The address of the peer whose message is being handled (handle()).
    NetService m_msg_from;

    // Callbacks for broadcaster integration
    using AddrCallback = std::function<void(const std::vector<NetService>&)>;
    AddrCallback m_addr_callback;
    using PeerHeightCallback = std::function<void(uint32_t)>;
    PeerHeightCallback m_on_peer_height;
    // Raw headers parser: if set, called with raw payload data instead of
    // the standard 80+1 byte parser.  Used for DOGE AuxPoW extended headers.
    using RawHeadersParser = std::function<std::vector<BlockHeaderType>(const uint8_t*, size_t)>;
    RawHeadersParser m_raw_headers_parser;
    // Raw block parser: if set, re-parses DOGE AuxPoW full blocks from raw P2P bytes.
    using RawBlockParser = std::function<BlockType(const uint8_t*, size_t)>;
    RawBlockParser m_raw_block_parser;

    // Pooled use (coin_peer_pool_p2p.hpp): the fetch filter is asked before
    // the getdata for an announced block (inv, or a headers announcement of
    // at most 3) or transaction (inv); false skips that item. With a fetch
    // filter set the pool asks for headers and bodies, so this driver sends
    // no getheaders of its own (no walk-forward, no on_block_inv). Unset:
    // every announced item is fetched, as before.
    using FetchFilter = std::function<bool(const uint256& hash, bool is_block)>;
    FetchFilter m_fetch_filter;
    // Called with the entry count of every headers message, an empty one
    // included (new_headers fires only for a non-empty one). Unset: nothing.
    using HeadersMessageCallback = std::function<void(size_t count)>;
    HeadersMessageCallback m_on_headers_message;
    // Called with the hash of each block the peer answered notfound for.
    std::function<void(const uint256& hash)> m_on_not_found;
    // Won blocks as a full block message (won_block_as_compact).
    bool m_full_block_relay{false};

public:
    NodeP2P(io::io_context* context, dgb::interfaces::Node* coin, config_t* config,
            const std::string& chain_label = "CoinP2P")
        : core::Factory<core::Client>(context, this, chain_label)
        , m_context(context), m_coin(coin), m_config(config)
        , m_chain_label(chain_label)
    {
    }

    /// Connect with automatic reconnection on failure/disconnect (every
    /// m_reconnect_interval_sec, 30 s). A tick dials only when no dial is in
    /// flight. After stop(), nothing.
    void connect(NetService addr)
    {
        if (m_stopped) return;
        m_target_addr = addr;
        m_reconnect_enabled = true;
        start_dial();

        // Periodic reconnect check: if m_peer is null and no dial is pending, try again
        m_reconnect_timer = std::make_unique<core::Timer>(m_context, true);
        m_reconnect_timer->start(m_reconnect_interval_sec, [this]() {
            if (!m_peer && m_reconnect_enabled && !m_stopped && !dial_in_flight()) {
                LOG_INFO << "" << "[" << m_chain_label << "] Reconnecting to " << m_target_addr.to_string() << "...";
                start_dial();
            }
        });
    }

    /// The owner drops this driver: no further dial (a pending connect can
    /// still hold it alive until it completes, and is then closed).
    void stop()
    {
        m_stopped = true;
        m_reconnect_enabled = false;
        m_reconnect_timer.reset();
    }

    /// A dial is in flight: started, not yet ended, and younger than
    /// DIAL_IN_FLIGHT_MAX.
    bool dial_in_flight() const
    {
        return m_dials_in_flight > 0 && m_now() - m_dial_started < DIAL_IN_FLIGHT_MAX;
    }

    /// Tests: the reconnect tick (default 30 s), before connect(); the clock
    /// the in-flight expiry reads.
    void set_reconnect_interval(int sec) { m_reconnect_interval_sec = sec; }
    void set_clock(std::function<std::chrono::steady_clock::time_point()> now) { m_now = std::move(now); }
    bool stopped() const { return m_stopped; }

    /// No more reconnecting to the current target (a peer dropped for
    /// misbehaving); the next connect() sets a new one.
    void stop_reconnect() { m_reconnect_enabled = false; }

    /// The current connection's generation (incremented at each connect):
    /// what the header ingest scores a peer by.
    uint64_t connection_generation() const { return m_connection_generation; }

    // INetwork
    void connected(std::shared_ptr<core::Socket> socket) override
    {
        dial_ended();
        if (m_stopped) {   // dialed before the owner dropped this driver
            socket->close();
            return;
        }
        // Dialed for a target the owner has since moved this driver off (the
        // standalone failover dials the next coin peer while the previous
        // dial is still pending): closed unused, so the previous target never
        // becomes the connection the owner's current target is judged by.
        if (socket->dial_target() && *socket->dial_target() != m_target_addr) {
            socket->close();
            return;
        }
        m_peer = std::make_unique<Connection>(m_context, socket);
        ++m_connection_generation;   // a new connection: its messages are its own
        m_handshake_complete = false;
        m_tx_requests.clear();
        LOG_INFO << "" << "[" << m_chain_label << "] Connected to " << m_target_addr.to_string();

        // Require version/verack progress soon after connect.
        ensure_timeout_timer();
        m_timeout_timer->start(CONNECT_TIMEOUT_SEC, [this]() {
            timeout("handshake timeout");
        });

        // BTC service flags + protocol version:
        // BTC: NODE_NETWORK | NODE_WITNESS (no MWEB; LTC-only).
        // DGB Core PROTOCOL_VERSION 70019 (>= WTXID_RELAY_VERSION 70018 => BIP 339 active).
        // (LTC-DOGE conditional removed; this is the BTC-specific module.)
        static constexpr uint64_t NODE_NETWORK = 1;
        static constexpr uint64_t NODE_WITNESS = (1 << 3);
        uint64_t our_services = NODE_NETWORK | NODE_WITNESS;
        uint32_t protocol_version = 70019;  // DigiByte Core PROTOCOL_VERSION (src/version.h)

        auto msg_version = message_version::make_raw(
            protocol_version,
            our_services,
            core::timestamp(),
            addr_t{our_services, m_peer->get_addr()},
            addr_t{our_services, NetService{"192.168.0.1", 12024}},
            core::random::random_nonce(),
            "c2pool-dgb",  // user-agent (subversion): DGB node, not the BTC mirror it forked from
            0
        );

        m_peer->write(msg_version);
    }

    void disconnect() override
    {
        stop_ping_timer();
        stop_timeout_timer();
        m_handshake_complete = false;
        won_block_lost("disconnected");
        m_peer.reset();
        m_tx_requests.clear();
    }

    // A dial that did not connect (refused, unreachable, resolve failed): it
    // ends, whether or not the driver was stopped meanwhile, so the next tick
    // dials again. This driver has no dial-failure hook for its owner.
    void connect_failed(const NetService& /*addr*/) override
    {
        dial_ended();
    }

    /// Send a getheaders request to the connected peer.
    /// @param version  Protocol version (typically 70015 or 70017).
    /// @param locator  Block locator hashes (tip-to-genesis order).
    /// @param stop     Stop hash (uint256::ZERO to request up to tip).
    void send_getheaders(uint32_t version, const std::vector<uint256>& locator, const uint256& stop)
    {
        if (!m_peer) return;
        // Suppress per-request logging — Header sync progress indicator
        // in add_headers() provides the meaningful status update.
        auto msg = message_getheaders::make_raw(version, locator, stop);
        m_peer->write(msg);
    }

    /// Whether the handshake with the peer is complete.
    bool is_handshake_complete() const { return m_handshake_complete; }

    /// Send BIP 35 mempool request — ask peer to announce all mempool txs via inv.
    void send_mempool() {
        if (!m_peer) return;
        auto msg = message_mempool::make_raw();
        m_peer->write(msg);
    }

    /// Send BIP 133 feefilter — advise peer of minimum feerate we accept (sat/kB).
    /// Pass 0 to request all transactions (no filtering).
    void send_feefilter(uint64_t min_feerate_sat_per_kb = 0) {
        if (!m_peer) return;
        auto msg = message_feefilter::make_raw(min_feerate_sat_per_kb);
        m_peer->write(msg);
    }

    // ICommmunicator
    void error(const message_error_type& err, const NetService& service, const std::source_location where = std::source_location::current()) override
    {
        // Copy — the NetService reference may dangle if the socket is already freed
        NetService svc_copy = service;
        LOG_WARNING << "[" << m_chain_label << "] Peer " << svc_copy.to_string()
                    << " disconnected: " << err;
        if (m_peer)
        {
            won_block_lost(err);
            m_peer.reset();
        }
        // else: already disconnected (double-fire race) — safe to ignore

        stop_ping_timer();
        stop_timeout_timer();
        m_handshake_complete = false;
        m_tx_requests.clear();
    }

    void error(const boost::system::error_code& ec, const NetService& service, const std::source_location where = std::source_location::current()) override
    {
        error(parse_net_error(ec), service, where);
    }

    void handle(std::unique_ptr<RawMessage> rmsg, const NetService& service) override
    {
        // A message read on a connection already dropped (its socket's read
        // completed before the close, delivered after) is not the current
        // peer's: dropped, never charged to or acted on for the next peer.
        if (!from_current_peer(m_peer ? m_peer->socket_addr() : nullptr, service)) {
            ++m_stale_messages;
            return;
        }
        on_activity();
        m_msg_from = service;

        p2p::Handler::result_t result;
        try 
        {
            result = m_handler.parse(rmsg);
        } catch (const std::runtime_error& ec)
        {
            LOG_ERROR << "NodeP2P handle(" << core::log_text(rmsg->m_command) << ", "
                      << rmsg->m_data.size() << " bytes): " << core::log_text(ec.what(), 512);
            // todo: error
            return;
        } catch (const std::out_of_range& ec)
        {
            // A command outside our handler set (the handler map's own
            // refusal, "MessageHandler not contain <cmd>"): newer DigiByte
            // Core nodes push their oracle traffic (oracleprice, oraclehb,
            // getoracles, oramusnonce, ...) unsolicited. Ignored, as Core
            // ignores an unknown command; counted, and logged once per
            // command (it was an ERROR line per message: ~400 per 10 minutes
            // on mainnet). An out_of_range from a known handler is an error.
            if (std::string(ec.what()).rfind("MessageHandler not contain ", 0) == 0)
                note_unknown_command(rmsg->m_command, rmsg->m_data.size());
            else
                LOG_ERROR << "NodeP2P handle(" << core::log_text(rmsg->m_command) << ", " << rmsg->m_data.size()
                          << " bytes): " << core::log_text(ec.what(), 512);
            return;
        }

        std::visit([&](auto& msg){ handle(std::move(msg)); }, result);
    }

    const std::vector<std::byte>& get_prefix() const override
    {
        return m_config->coin()->m_p2p.prefix;
    }

    /// The getheaders locator the walk-forward sends (main_dgb: the header
    /// chain's, getheaders_locator); unset: the batch's last header alone.
    void set_locator_fn(std::function<std::vector<uint256>()> fn) { m_locator_fn = std::move(fn); }
    /// Called on an inv(block): main_dgb asks for headers with the chain's
    /// locator, so a coin node announcing by inv still extends the header chain.
    void set_on_block_inv(std::function<void()> fn) { m_on_block_inv = std::move(fn); }

    /// Unknown commands ignored so far, per command name.
    const std::map<std::string, uint64_t>& unknown_commands() const { return m_unknown_commands; }

    void note_unknown_command(const std::string& command, std::size_t bytes)
    {
        const bool known_name = m_unknown_commands.count(command) != 0;
        const std::string key =
            known_name || m_unknown_commands.size() < kMaxUnknownCommands ? command : std::string("other");
        if (++m_unknown_commands[key] == 1)
            LOG_INFO << "[" << m_chain_label << "] ignoring unknown command '" << core::log_text(key) << "' (" << bytes
                     << " bytes; counted, logged once per command)";
    }

    void submit_block(BlockType& block)
    {
        if (m_peer)
        {
            auto rmsg = dgb::coin::p2p::message_block::make_raw(block, {});
            m_peer->write(rmsg);
        } else
        {
            LOG_ERROR << "No bitcoind connection when block submittal attempted!";
            throw std::runtime_error("No bitcoind connection in submit_block");
        }
    }

    // Broadcast an ALREADY-serialized won block to the connected coin daemon as
    // a `block` P2P message. The #82 won-block dispatcher hands raw block bytes
    // (the reconstructed blob), so unlike submit_block(BlockType&) this frames
    // the pre-serialized payload directly — no decode/re-encode round trip. The
    // embedded P2P-relay (PRIMARY) arm of the dual-path broadcaster binds this.
    void submit_block_p2p_raw(const std::vector<unsigned char>& raw_block)
    {
        if (!m_peer)
        {
            LOG_ERROR << "[" << m_chain_label << "] No coin-daemon connection; "
                         "cannot relay won block over embedded P2P";
            return;
        }
        auto rmsg = std::make_unique<RawMessage>("block", PackStream(raw_block));
        m_peer->write(rmsg);
        LOG_INFO << "[" << m_chain_label << "] won-block relayed over embedded P2P ("
                 << raw_block.size() << " bytes)";
    }

    /// Set callback for received addr messages (peer discovery).
    void set_addr_callback(AddrCallback cb) { m_addr_callback = std::move(cb); }
    /// Pooled use: the fetch filter for announced blocks and transactions.
    void set_fetch_filter(FetchFilter f) { m_fetch_filter = std::move(f); }
    bool pooled() const { return static_cast<bool>(m_fetch_filter); }
    /// The entry count of every headers message (pooled use).
    void set_on_headers_message(HeadersMessageCallback cb) { m_on_headers_message = std::move(cb); }
    /// Fired with each block hash the peer answers notfound for.
    void set_on_not_found(std::function<void(const uint256&)> cb) { m_on_not_found = std::move(cb); }
    /// The address this driver dials.
    const NetService& target_address() const { return m_target_addr; }
    /// Won blocks to this peer as a full block message, never compact.
    void set_full_block_relay(bool on) { m_full_block_relay = on; }
    bool full_block_relay() const { return m_full_block_relay; }

    /// Request a transaction with its witness (MSG_WITNESS_TX), as
    /// request_tx(std::vector) does.
    void request_tx(const uint256& txid)
    {
        request_tx(std::vector<uint256>{txid});
    }

    /// Request transactions with their witness in one getdata (the coin peer
    /// pool's asks: its retries and a caller's own fetches). Each is noted as
    /// a request of this connection, so its `tx` answer is taken; one the
    /// tracker refuses (kMaxTracked pending) is not asked, and is counted.
    void request_tx(const std::vector<uint256>& txids)
    {
        if (!m_peer || txids.empty())
            return;
        const auto now = std::chrono::steady_clock::now();
        std::vector<inventory_type> inv;
        inv.reserve(txids.size());
        for (const auto& id : txids) {
            if (!m_tx_requests.note(id, now)) {
                ++m_tx_requests_refused;
                continue;
            }
            inv.emplace_back(inventory_type::witness_tx, id);
        }
        if (inv.empty())
            return;
        auto msg = message_getdata::make_raw(inv);
        m_peer->write(msg);
    }
    /// Set callback for peer's reported chain height (from version message).
    void set_on_peer_height(PeerHeightCallback cb) { m_on_peer_height = std::move(cb); }
    /// Set custom raw headers parser (for DOGE AuxPoW extended headers).
    void set_raw_headers_parser(RawHeadersParser p) { m_raw_headers_parser = std::move(p); }

    /// Set custom raw block parser (for DOGE AuxPoW full blocks).
    void set_raw_block_parser(RawBlockParser p) { m_raw_block_parser = std::move(p); }

    /// Send getaddr to request peer addresses.
    void send_getaddr()
    {
        if (m_peer) {
            auto msg = message_getaddr::make_raw();
            m_peer->write(msg);
        }
    }

    /// Send inv for a block hash (merged chain relay — announcement only).
    void send_block_inv(const uint256& block_hash)
    {
        if (m_peer) {
            auto msg = message_inv::make_raw({inventory_type(inventory_type::block, block_hash)});
            m_peer->write(msg);
        }
    }

    /// Request a full block via getdata.
    /// BTC: MSG_WITNESS_BLOCK (0x40000002) — BIP 144 witness-bearing block.
    /// (LTC used MSG_MWEB_BLOCK 0x60000002 for MWEB state extraction;
    /// bitcoind doesn't recognise that inv type and would peer-disconnect.)
    void request_full_block(const uint256& block_hash)
    {
        if (m_peer) {
            auto msg = message_getdata::make_raw(
                {inventory_type(inventory_type::witness_block, block_hash)});
            m_peer->write(msg);
        }
    }

    /// Request a block via plain MSG_BLOCK (0x02) getdata.
    /// Works for any block regardless of MWEB support.
    void request_block(const uint256& block_hash)
    {
        if (m_peer) {
            auto msg = message_getdata::make_raw(
                {inventory_type(inventory_type::block, block_hash)});
            m_peer->write(msg);
        }
    }

    /// Whether this peer supports compact blocks (BIP 152).
    bool supports_compact_blocks() const { return m_peer_supports_cmpct; }
    bool peer_wtxidrelay() const { return m_peer_wtxidrelay; }
    /// Peer's service flags from version message (for NODE_BLOOM check etc.)
    uint64_t peer_services() const { return m_peer_services; }
    /// Check if peer supports NODE_BLOOM (required for BIP 35 mempool).
    bool peer_has_bloom() const { return (m_peer_services & 4) != 0; }

    /// Peer metadata accessors
    uint32_t peer_version() const { return m_peer_version; }
    const std::string& peer_subver() const { return m_peer_subver; }
    uint32_t peer_start_height() const { return m_peer_start_height; }
    int64_t peer_uptime_sec() const {
        return std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - m_connected_at).count();
    }
    const std::string& chain_label() const { return m_chain_label; }

    /// Set mempool reference for compact block reconstruction.
    void set_mempool(Mempool* mp) { m_mempool = mp; }

    /// `tx` messages dropped since start: no getdata of ours on the
    /// connection asked for them.
    uint64_t unsolicited_tx_dropped() const { return m_unsolicited_tx_dropped; }
    /// Txs requested of this connection and not yet received.
    std::size_t tx_requests_pending() const { return m_tx_requests.size(); }
    /// Txs not requested since start (announced, or asked by the pool):
    /// TxRequestTracker::kMaxTracked requests were pending.
    uint64_t tx_requests_refused() const { return m_tx_requests_refused; }

    /// Enable BIP 35 mempool request after handshake.
    /// Call after UTXO is initialized so incoming txs can have fees computed.
    void enable_mempool_request() { m_request_mempool_on_connect = true; }

    /// Relay a pre-serialized block via P2P.
    /// Uses compact block format (BIP 152 v2) for peers that support it,
    /// falling back to full block otherwise; a full block always with
    /// set_full_block_relay. True: written to the peer.
    bool submit_block_raw(const std::vector<unsigned char>& block_bytes)
    {
        if (!m_peer) return false;

        if (won_block_as_compact(m_full_block_relay, m_peer_supports_cmpct, m_peer_cmpct_version)) {
            // Deserialize the block to build a compact representation
            try {
                PackStream ps(block_bytes);
                BlockType block;
                ps >> block;
                auto cb = BuildCompactBlock(
                    static_cast<BlockHeaderType&>(block), block.m_txs);
                auto rmsg = message_cmpctblock::make_raw(cb);
                m_peer->write(rmsg);

                auto packed_hdr = pack(static_cast<BlockHeaderType&>(block));
                auto blockhash = Hash(packed_hdr.get_span());

                // Cache the full block so we can serve getblocktxn requests.
                m_sent_cmpct_block = std::move(block);
                m_sent_cmpct_hash  = blockhash;
                won_block_sent(blockhash, std::make_shared<const std::vector<unsigned char>>(block_bytes));

                LOG_INFO << "[" << m_chain_label << "] Sent compact block "
                         << blockhash.GetHex()
                         << " (" << cb.short_ids.size() << " short IDs, "
                         << cb.prefilled_txns.size() << " prefilled)";
                return true;
            } catch (const std::exception& e) {
                LOG_WARNING << "[" << m_chain_label
                            << "] Compact block build failed (block_size=" << block_bytes.size()
                            << "), sending full block: " << e.what();
            }
        } else {
            LOG_DEBUG_COIND << "[" << m_chain_label << "] Peer does not support compact blocks"
                     << " (cmpct=" << m_peer_supports_cmpct
                     << " ver=" << m_peer_cmpct_version
                     << "), sending full block (" << block_bytes.size() << " bytes)";
        }

        // Fallback: send full block
        submit_block_full(block_bytes);
        return true;
    }

    /// Send a full block message (legacy relay).
    void submit_block_full(const std::vector<unsigned char>& block_bytes)
    {
        if (!m_peer) return;
        PackStream ps(block_bytes);
        auto rmsg = std::make_unique<RawMessage>("block", std::move(ps));
        m_peer->write(rmsg);
        if (block_bytes.size() >= 80)
            won_block_sent(Hash(std::span<const unsigned char>(block_bytes.data(), 80)),
                           std::make_shared<const std::vector<unsigned char>>(block_bytes));
        LOG_INFO << "[" << m_chain_label << "] Sent full block message ("
                 << block_bytes.size() << " bytes) to " << m_target_addr.to_string();
    }

    /// The last won block sent here still waits for the peer's answer to the
    /// ping after it.
    bool won_block_waiting() const { return m_won_delivery.waiting(); }

    /// While it waits: the line that names the block and the peer.
    std::string won_block_wait_text() const
    {
        if (!m_won_delivery.waiting())
            return {};
        return "won block " + m_won_delivery.block().GetHex() + ": peer " + m_target_addr.to_string()
             + " has not answered the ping after it";
    }

    /// Tests: the last won block's delivery state.
    core::coin::WonBlockDelivery::State won_block_state() const { return m_won_delivery.state(); }

    //[x][x][x] void handle_message_version(std::shared_ptr<coind::messages::message_version> msg, CoindProtocol* protocol); //
    //[x][x][x] void handle_message_verack(std::shared_ptr<coind::messages::message_verack> msg, CoindProtocol* protocol); //
    //[x][x][x] void handle_message_ping(std::shared_ptr<coind::messages::message_ping> msg, CoindProtocol* protocol); //
    //[x][x][x] void handle_message_pong(std::shared_ptr<coind::messages::message_pong> msg, CoindProtocol* protocol); //
    //[x][x][x] void handle_message_alert(std::shared_ptr<coind::messages::message_alert> msg, CoindProtocol* protocol); // 
    //[x][x][x] void handle_message_inv(std::shared_ptr<coind::messages::message_inv> msg, CoindProtocol* protocol); //
    //[x][x][x] void handle_message_tx(std::shared_ptr<coind::messages::message_tx> msg, CoindProtocol* protocol); //
    //[x][x][x] void handle_message_block(std::shared_ptr<coind::messages::message_block> msg, CoindProtocol* protocol); //
    //[x][x][x] void handle_message_headers(std::shared_ptr<coind::messages::message_headers> msg, CoindProtocol* protocol); //

private:
    void ensure_timeout_timer()
    {
        if (!m_timeout_timer)
            m_timeout_timer = std::make_unique<core::Timer>(m_context, false);
    }

    void ensure_ping_timer()
    {
        if (!m_ping_timer)
            m_ping_timer = std::make_unique<core::Timer>(m_context, true);
    }

    bool wants_fetch(const uint256& hash, bool is_block) const
    {
        return !m_fetch_filter || m_fetch_filter(hash, is_block);
    }

    void start_dial()
    {
        ++m_dials_in_flight;
        m_dial_started = m_now();
        core::Factory<core::Client>::connect(m_target_addr);
    }

    void dial_ended()
    {
        if (m_dials_in_flight > 0)
            --m_dials_in_flight;
    }

    void stop_timeout_timer()
    {
        if (m_timeout_timer)
            m_timeout_timer->stop();
    }

    void stop_ping_timer()
    {
        if (m_ping_timer)
            m_ping_timer->stop();
    }

    void on_activity()
    {
        if (!m_peer)
            return;

        ensure_timeout_timer();
        auto timeout = m_handshake_complete ? IDLE_TIMEOUT_SEC : CONNECT_TIMEOUT_SEC;
        m_timeout_timer->restart(timeout);
    }

    void timeout(const char* reason)
    {
        auto endpoint = m_peer ? m_peer->get_addr() : m_target_addr;
        error(std::string("peer timeout: ") + reason, endpoint);
    }

    // A won block went out: the ping after it, with a nonce of its own.
    void won_block_sent(const uint256& block, std::shared_ptr<const std::vector<unsigned char>> bytes)
    {
        if (!m_peer)
            return;
        m_won_block_bytes = std::move(bytes);
        m_won_block_served = false;
        if (block == m_sent_cmpct_hash)
            m_sent_cmpct_txs_served = false;
        const uint64_t nonce = core::random::random_nonce();
        m_won_delivery.sent(block, nonce);
        auto msg = message_ping::make_raw(nonce);
        m_peer->write(msg);
    }

    // We answered a request for the won block's parts: a new ping, whose pong
    // alone ends the wait.
    void won_block_answered(const uint256& block)
    {
        if (!m_peer)
            return;
        const uint64_t nonce = core::random::random_nonce();
        if (!m_won_delivery.answered(block, nonce))
            return;
        auto msg = message_ping::make_raw(nonce);
        m_peer->write(msg);
    }

    // The connection ends (before m_peer is reset). Its won block is not
    // served on a later connection.
    template <typename Reason>
    void won_block_lost(const Reason& why)
    {
        if (m_won_delivery.lost())
            LOG_ERROR << "[" << m_chain_label << "] won block " << m_won_delivery.block().GetHex()
                      << " not delivered to " << m_target_addr.to_string()
                      << ": the connection ended before the ping after it was answered (" << why << ")";
        m_won_block_bytes.reset();
    }

    void send_ping()
    {
        if (!m_peer || !m_handshake_complete)
            return;

        auto msg_ping = message_ping::make_raw(core::random::random_nonce());
        m_peer->write(msg_ping);
    }

    ADD_P2P_HANDLER(version)
    {
        m_peer_services = msg->m_services;
        m_peer_version = msg->m_version;
        m_peer_subver = msg->m_subversion;
        m_peer_start_height = msg->m_start_height;
        LOG_INFO << "[" << m_chain_label << "] version: " << msg->m_command
                 << " start_height=" << msg->m_start_height
                 << " services=0x" << std::hex << msg->m_services << std::dec
                 << " subver=" << core::log_text(msg->m_subversion);
        // Notify header chain of peer's tip height for fast-sync scrypt skip.
        if (m_on_peer_height && msg->m_start_height > 0)
            m_on_peer_height(msg->m_start_height);
        auto verack_msg = message_verack::make_raw();
        m_peer->write(verack_msg);
    }

    ADD_P2P_HANDLER(verack)
    {
        m_peer->init_requests(
            [&](uint256 hash)
            {
                auto getdata_msg = message_getdata::make_raw({inventory_type(inventory_type::block, hash)});
                m_peer->write(getdata_msg);
            },
            [&](uint256 hash)
            {
                auto getheaders_msg = message_getheaders::make_raw(1, {}, hash);
                m_peer->write(getheaders_msg);
            }
        );

        m_handshake_complete = true;
        ensure_timeout_timer();
        m_timeout_timer->restart(IDLE_TIMEOUT_SEC);

        ensure_ping_timer();
        m_ping_timer->start(PING_INTERVAL_SEC, [this]() {
            send_ping();
        });

        bool is_doge = (m_chain_label == "DOGE" || m_chain_label == "doge");

        // BIP 130: request header-first block announcements
        // DOGE Core may not fully support BIP 130 — skip to avoid misbehaving score
        if (!is_doge) {
            auto msg_sendheaders = message_sendheaders::make_raw();
            m_peer->write(msg_sendheaders);
        }
        // BIP 152: compact blocks — DOGE doesn't support segwit compact blocks (v2)
        if (!is_doge) {
            auto msg_cmpct = message_sendcmpct::make_raw(false, 2);
            m_peer->write(msg_cmpct);
        }

        // BIP 133: advertise minimum feerate (0 = accept all transactions)
        // DOGE Core may not support BIP 133 — skip to avoid disconnection
        if (!is_doge) {
            send_feefilter(0);
        }

        // BIP 35: Request mempool contents from peer.
        // CRITICAL: Peers without NODE_BLOOM (0x04) will DISCONNECT us if we
        // send the mempool message (litecoind net_processing.cpp:3918-3926).
        // Only send if peer advertises NODE_BLOOM in their version services.
        // Normal inv relay delivers NEW txs without BIP 35.
        static constexpr uint64_t SVC_NODE_BLOOM = 4;
        if (m_request_mempool_on_connect) {
            if (m_peer_services & SVC_NODE_BLOOM) {
                send_mempool();
                LOG_INFO << "[" << m_chain_label << "] Sent BIP 35 mempool request"
                         << " (peer has NODE_BLOOM)";
            } else {
                LOG_INFO << "[" << m_chain_label << "] Skipped BIP 35 mempool request"
                         << " — peer lacks NODE_BLOOM (0x" << std::hex << m_peer_services
                         << std::dec << "), would cause disconnect";
            }
        }
    }

    ADD_P2P_HANDLER(ping)
    {
        auto msg_pong = message_pong::make_raw(msg->m_nonce);
        m_peer->write(msg_pong);
    }
    
    ADD_P2P_HANDLER(pong)
    {
        // A keepalive pong carries another nonce and changes nothing here.
        if (m_won_delivery.pong(msg->m_nonce))
            LOG_INFO << "[" << m_chain_label << "] won block " << m_won_delivery.block().GetHex()
                     << " processed by " << m_target_addr.to_string() << " (the ping after it answered)";
    }

    ADD_P2P_HANDLER(alert)
    {
        LOG_WARNING << "Handled message_alert signature: " << core::log_text(msg->m_signature);
    }

    ADD_P2P_HANDLER(inv)
    {
        std::vector<inventory_type> vinv;
        // Each tx requested is noted against this connection (its `tx`
        // answer is taken only then); none when no getdata can go out.
        const auto now = std::chrono::steady_clock::now();
        const auto request_tx = [&](const uint256& hash) {
            if (!m_peer)
                return false;
            if (!m_tx_requests.note(hash, now)) {
                ++m_tx_requests_refused;
                return false;
            }
            return true;
        };

        for (auto& inv : msg->m_invs)
        {
            auto btype = inv.base_type();
            // BIP 339: MSG_WTX (type 5) uses wtxid instead of txid.
            // Request via MSG_WITNESS_TX (0x40000001) since getdata doesn't accept MSG_WTX.
            // Reference: Bitcoin Core protocol.h line 447, net_processing.cpp line 3036
            if (inv.m_type == inventory_type::wtx) {
                if (wants_fetch(inv.m_hash, false) && request_tx(inv.m_hash))
                    vinv.push_back(inventory_type(inventory_type::witness_tx, inv.m_hash));
                continue;
            }

            switch (btype)
            {
            case inventory_type::tx:
                // Always request with witness (MSG_WITNESS_TX) so segwit
                // transactions arrive with their witness data intact.
                // Without this, P2WPKH/P2WSH spends arrive stripped and
                // fail CheckQueue when included in blocks.
                if (wants_fetch(inv.m_hash, false) && request_tx(inv.m_hash))
                    vinv.push_back(inventory_type(inventory_type::witness_tx, inv.m_hash));
                break;
            case inventory_type::block:
                m_coin->new_block.happened(inv.m_hash);
                // Pooled: the pool asks the announcer for headers.
                if (m_on_block_inv && !pooled())
                    m_on_block_inv();
                // BTC advertises NODE_WITNESS — getdata for blocks must use
                // MSG_WITNESS_BLOCK (0x40000002) per BIP 144, otherwise the
                // peer drops witness data on the wire.
                if (wants_fetch(inv.m_hash, true))
                    vinv.push_back(inventory_type(
                        inventory_type::witness_block, inv.m_hash));
                break;
            case inventory_type::filtered_block:
            case inventory_type::cmpct_block:
                // Recognized but not requested — ignore
                break;
            default:
                LOG_WARNING << "[" << m_chain_label << "] Unknown inv type 0x" << std::hex
                            << static_cast<uint32_t>(inv.m_type) << std::dec;
                break;
            }
        }

        if (!vinv.empty() && m_peer)
        {
            auto msg_getdata = message_getdata::make_raw(vinv);
            m_peer->write(msg_getdata);
        }
    }

    ADD_P2P_HANDLER(tx)
    {
        // Taken only as the answer to a getdata of ours on this connection
        // (by its txid, or its wtxid for MSG_WTX); any other `tx` is dropped
        // and counted. Pooled, the coin peer pool hands each sender's key on
        // (on_tx_from) for the announce quorum.
        const uint256 txid = compute_txid(msg->m_tx);
        uint256 wtxid = txid;
        if (msg->m_tx.HasWitness()) {
            auto packed = pack(TX_WITH_WITNESS(msg->m_tx));
            wtxid = Hash(packed.get_span());
        }
        if (!m_tx_requests.take(txid, wtxid, std::chrono::steady_clock::now())) {
            ++m_unsolicited_tx_dropped;
            if (m_unsolicited_tx_dropped == 1 || m_unsolicited_tx_dropped % 1000 == 0)
                LOG_WARNING << "[" << m_chain_label << "] tx " << txid.GetHex().substr(0, 16) << "... from "
                            << m_msg_from.to_string() << " was not requested: dropped ("
                            << m_unsolicited_tx_dropped << " dropped since start)";
            return;
        }
        m_coin->new_tx.happened(Transaction(msg->m_tx));
    }

    ADD_P2P_HANDLER(block)
    {
        // When a raw block parser is set (DOGE AuxPoW), re-parse the block from
        // raw P2P bytes.  The standard BlockType deserialization misinterprets
        // AuxPoW data as transactions, producing garbage.
        BlockType block;
        if (m_raw_block_parser && !msg->m_raw_payload.empty()) {
            try {
                block = m_raw_block_parser(msg->m_raw_payload.data(),
                                           msg->m_raw_payload.size());
            } catch (const std::exception& e) {
                LOG_WARNING << "[" << m_chain_label << "] AuxPoW block parser failed: " << e.what()
                            << " — falling back to standard parse";
                block = msg->m_block;
            }
        } else {
            block = msg->m_block;
        }

        auto header = static_cast<BlockHeaderType>(block);
        auto packed_header = pack(header);
        auto blockhash = Hash(packed_header.get_span());
        // ReplyMatcher may throw if nobody registered a pending request for
        // this block (e.g., unsolicited block or getdata-triggered response).
        // Catch to ensure full_block event always fires.
        try { m_peer->get_block(blockhash, block); } catch (...) {}
        try { m_peer->get_header(blockhash, header); } catch (...) {}
        LOG_INFO << "[" << m_chain_label << "] Full block received: "
                 << blockhash.GetHex().substr(0, 16) << "..."
                 << " txs=" << block.m_txs.size();
        m_coin->full_block.happened(block);
    }

    ADD_P2P_HANDLER(headers)
    {
        std::vector<BlockHeaderType> vheaders;

        // When a raw parser is set (DOGE AuxPoW), always prefer it over the
        // standard parser.  The standard parser misinterprets AuxPoW data as
        // block transactions, producing a small number of garbage entries
        // instead of the full 2000-header batch.
        if (m_raw_headers_parser && !msg->m_raw_payload.empty()) {
            try {
                vheaders = m_raw_headers_parser(
                    msg->m_raw_payload.data(), msg->m_raw_payload.size());
                LOG_INFO << "[" << m_chain_label << "] AuxPoW parser: "
                         << vheaders.size() << " headers from "
                         << msg->m_raw_payload.size() << " bytes";
            } catch (const std::exception& e) {
                LOG_WARNING << "[" << m_chain_label << "] AuxPoW headers parser failed: " << e.what();
            }
        }

        if (vheaders.empty() && !msg->m_headers.empty()) {
            // Standard path: headers parsed as 80-byte BlockType (LTC, BTC)
            for (auto block : msg->m_headers)
            {
                auto header = (BlockHeaderType)block;
                auto packed_header = pack(header);
                auto blockhash = Hash(packed_header.get_span());
                try {
                    m_peer->get_header(blockhash, header);
                } catch (const std::invalid_argument&) {}
                vheaders.push_back(header);
            }
        }

        if (m_on_headers_message)
            m_on_headers_message(vheaders.size());

        if (!vheaders.empty() && pooled()) {
            // Pooled: the pool asks for headers and bodies. Only an
            // announcement (at most 3 headers) asks this peer for its blocks,
            // where the fetch filter wants them (BIP 130).
            m_coin->new_headers.happened(vheaders);
            if (vheaders.size() <= 3 && m_peer) {
                for (auto& hdr : vheaders) {
                    auto packed = pack(hdr);
                    const uint256 bhash = Hash(packed.get_span());
                    if (wants_fetch(bhash, true))
                        request_full_block(bhash);
                }
            }
            return;
        }

        if (!vheaders.empty()) {
            m_coin->new_headers.happened(vheaders);

            // BIP 130: when receiving a small headers batch (new block
            // announcement), request the full block via getdata.
            // BTC: MSG_WITNESS_BLOCK (0x40000002) — BIP 144 witness-bearing.
            // LTC's MSG_MWEB_BLOCK (0x60000002) would be rejected by bitcoind.
            if (vheaders.size() <= 3 && m_peer) {
                for (auto& hdr : vheaders) {
                    auto packed = pack(hdr);
                    auto bhash = Hash(packed.get_span());
                    auto getdata_msg = message_getdata::make_raw(
                        {inventory_type(inventory_type::witness_block, bhash)});
                    m_peer->write(getdata_msg);
                    LOG_INFO << "[" << m_chain_label << "] Requesting full block "
                             << bhash.GetHex().substr(0, 16) << "...";
                }
            }
            // Walk-forward sync: a full (non-announcement) batch means the
            // peer likely has more headers past our new tip. Re-issue
            // getheaders anchored on the last header received so initial sync
            // advances past the 2000-header-per-message cap until the peer
            // returns a short batch (caught up -> empty -> loop terminates).
            // Producer-transport only, non-consensus.
            else if (vheaders.size() > 3 && m_peer) {
                auto packed_tip = pack(vheaders.back());
                auto tip_hash = Hash(packed_tip.get_span());
                // The header chain's locator when bound: after a batch that
                // connected its tip IS the batch's last header; after one that
                // did not, the coin node is asked from the fork point.
                std::vector<uint256> loc = m_locator_fn ? m_locator_fn() : std::vector<uint256>{};
                if (loc.empty())
                    loc.push_back(tip_hash);
                auto getheaders_msg = message_getheaders::make_raw(
                    1, loc, uint256());
                m_peer->write(getheaders_msg);
                LOG_INFO << "[" << m_chain_label << "] Walk-forward getheaders from "
                         << tip_hash.GetHex().substr(0, 16) << "..."
                         << " (batch=" << vheaders.size() << ")";
            }
        }
    }

    ADD_P2P_HANDLER(getaddr)
    {
        // We don't serve addresses — ignore
    }

    ADD_P2P_HANDLER(addr)
    {
        if (m_addr_callback && !msg->m_addrs.empty()) {
            std::vector<NetService> addrs;
            addrs.reserve(msg->m_addrs.size());
            for (auto& rec : msg->m_addrs) {
                addrs.push_back(rec.m_endpoint);
            }
            m_addr_callback(addrs);
        }
    }

    ADD_P2P_HANDLER(reject)
    {
        LOG_WARNING << "Peer rejected " << core::log_text(msg->m_message)
                    << " (code=" << static_cast<int>(msg->m_ccode)
                    << "): " << core::log_text(msg->m_reason)
                    << " hash=" << msg->m_data.GetHex();
    }

    ADD_P2P_HANDLER(sendheaders)
    {
        // Peer prefers header announcements — acknowledged
        LOG_DEBUG_COIND << "Peer supports sendheaders (BIP 130)";
    }

    ADD_P2P_HANDLER(notfound)
    {
        for (auto& inv : msg->m_invs)
        {
            switch (inv.base_type())
            {
            case inventory_type::block:
                // Complete the ReplyMatcher with a default (empty) response
                // so we don't wait for the 15s timeout.
                try {
                    m_peer->get_block(inv.m_hash, BlockType{});
                } catch (...) {}
                try {
                    m_peer->get_header(inv.m_hash, BlockHeaderType{});
                } catch (...) {}
                if (m_on_not_found)
                    m_on_not_found(inv.m_hash);
                break;
            default:
                break;
            }
            LOG_DEBUG_COIND << "Peer does not have inv 0x" << std::hex
                            << static_cast<uint32_t>(inv.m_type) << std::dec
                            << " " << inv.m_hash.GetHex();
        }
    }

    ADD_P2P_HANDLER(feefilter)
    {
        LOG_DEBUG_COIND << "Peer feefilter: " << msg->m_feerate << " sat/kB";
    }

    ADD_P2P_HANDLER(mempool)
    {
        // We don't serve mempool — ignore incoming request
    }

    ADD_P2P_HANDLER(sendcmpct)
    {
        // BIP 152: Compact block negotiation — record peer capability
        m_peer_supports_cmpct = true;
        m_peer_cmpct_version = msg->m_version;
        m_peer_wants_cmpct_announce = msg->m_announce;
        LOG_INFO << "[" << m_chain_label << "] Peer supports compact blocks v"
                 << msg->m_version << " (announce=" << msg->m_announce << ")";
    }

    ADD_P2P_HANDLER(cmpctblock)
    {
        auto& cb = msg->m_compact_block;
        auto packed_hdr = pack(cb.header);
        auto blockhash = Hash(packed_hdr.get_span());

        LOG_INFO << "[" << m_chain_label << "] Received compact block "
                 << blockhash.GetHex()
                 << " (" << cb.short_ids.size() << " short IDs, "
                 << cb.prefilled_txns.size() << " prefilled)";

        // Always announce the new block to the node (header-based)
        m_coin->new_block.happened(blockhash);

        // Attempt reconstruction from mempool + known_txs
        // BIP 152 v2: short IDs are keyed by wtxid (witness txid).
        std::map<uint256, MutableTransaction> known;

        // Gather from node's known_txs (re-key by wtxid)
        for (const auto& [txid, tx] : m_coin->known_txs) {
            MutableTransaction mtx(tx);
            auto packed = pack(TX_WITH_WITNESS(mtx));
            uint256 wtxid = Hash(packed.get_span());
            known[wtxid] = std::move(mtx);
        }

        // Gather from mempool (wtxid-keyed)
        if (m_mempool) {
            auto mp_txs = m_mempool->all_txs_map_wtxid();
            known.merge(mp_txs);
        }

        auto result = ReconstructBlock(cb, known);

        if (result.complete) {
            LOG_INFO << "[" << m_chain_label << "] Compact block reconstructed: "
                     << blockhash.GetHex()
                     << " txs=" << result.block.m_txs.size();
            // Deliver as a full block
            m_peer->get_block(blockhash, result.block);
            auto header = static_cast<BlockHeaderType>(result.block);
            m_peer->get_header(blockhash, header);
            m_coin->full_block.happened(result.block);
        } else if (result.merkle_mismatch) {
            // #976: every slot filled but the reconstructed txs fail the header
            // Merkle root -> a short-ID collision substituted a wrong tx. Discard and
            // pull the authoritative full block; never deliver the mismatched one.
            LOG_WARNING << "[" << m_chain_label << "] Compact block " << blockhash.GetHex()
                        << " reconstructed but FAILED header Merkle check — discarding, "
                        << "requesting full block via getdata";
            auto getdata_msg = message_getdata::make_raw({inventory_type(inventory_type::block, blockhash)});
            m_peer->write(getdata_msg);
        } else {
            LOG_INFO << "[" << m_chain_label << "] Compact block incomplete, "
                     << result.missing_indexes.size() << " txs missing — requesting via getblocktxn";
            // Save pending state and request missing transactions
            m_pending_cmpct = std::make_unique<CompactBlock>(cb);
            m_pending_missing_indexes = result.missing_indexes;

            BlockTransactionsRequest req;
            req.blockhash = blockhash;
            req.indexes = result.missing_indexes;
            auto req_msg = message_getblocktxn::make_raw(req);
            m_peer->write(req_msg);
        }
    }

    ADD_P2P_HANDLER(getblocktxn)
    {
        auto& req = msg->m_request;

        // Only serve our most recently sent compact block
        if (req.blockhash != m_sent_cmpct_hash || m_sent_cmpct_block.m_txs.empty()) {
            LOG_DEBUG_COIND << "[" << m_chain_label << "] getblocktxn for unknown block "
                            << req.blockhash.GetHex() << " — ignoring";
            return;
        }
        if (m_sent_cmpct_txs_served) {
            LOG_DEBUG_COIND << "[" << m_chain_label << "] getblocktxn for " << req.blockhash.GetHex()
                            << ": answered already since the block was relayed";
            return;
        }

        BlockTransactionsResponse resp;
        resp.blockhash = req.blockhash;
        resp.txs.reserve(req.indexes.size());

        for (uint32_t idx : req.indexes) {
            if (idx >= m_sent_cmpct_block.m_txs.size()) {
                LOG_WARNING << "[" << m_chain_label << "] getblocktxn: index " << idx
                            << " out of range (block has " << m_sent_cmpct_block.m_txs.size() << " txs)";
                return;  // malformed request — drop
            }
            resp.txs.push_back(m_sent_cmpct_block.m_txs[idx]);
        }

        m_sent_cmpct_txs_served = true;
        auto rmsg = message_blocktxn::make_raw(resp);
        m_peer->write(rmsg);
        LOG_INFO << "[" << m_chain_label << "] Served " << resp.txs.size()
                 << " txs via blocktxn for " << req.blockhash.GetHex();
        won_block_answered(req.blockhash);
    }

    ADD_P2P_HANDLER(blocktxn)
    {
        auto& resp = msg->m_response;

        if (!m_pending_cmpct || m_pending_missing_indexes.empty()) {
            LOG_WARNING << "[" << m_chain_label << "] Received blocktxn without pending compact block";
            return;
        }

        if (resp.txs.size() != m_pending_missing_indexes.size()) {
            LOG_WARNING << "[" << m_chain_label << "] blocktxn size mismatch: got "
                        << resp.txs.size() << ", expected " << m_pending_missing_indexes.size();
            m_pending_cmpct.reset();
            m_pending_missing_indexes.clear();
            return;
        }

        // Reconstruct the full block with the missing transactions
        auto& cb = *m_pending_cmpct;
        size_t total_txs = cb.short_ids.size() + cb.prefilled_txns.size();
        std::vector<MutableTransaction> txs(total_txs);
        std::vector<bool> filled(total_txs, false);

        // Place prefilled transactions
        for (const auto& pt : cb.prefilled_txns) {
            if (pt.index < total_txs) {
                txs[pt.index] = pt.tx;
                filled[pt.index] = true;
            }
        }

        // Re-match from mempool (same as cmpctblock handler)
        std::map<uint256, MutableTransaction> known;
        for (const auto& [txid, tx] : m_coin->known_txs)
            known[txid] = MutableTransaction(tx);
        if (m_mempool) {
            auto mp_txs = m_mempool->all_txs_map();
            known.merge(mp_txs);
        }

        uint64_t k0, k1;
        cb.GetSipHashKeys(k0, k1);
        std::map<uint64_t, const MutableTransaction*> sid_map;
        for (const auto& [txid, tx] : known) {
            ShortTxID sid = CompactBlock::GetShortID(k0, k1, txid);
            sid_map[sid.to_uint64()] = &tx;
        }

        size_t sid_idx = 0;
        for (size_t i = 0; i < total_txs; ++i) {
            if (filled[i]) continue;
            if (sid_idx < cb.short_ids.size()) {
                auto it = sid_map.find(cb.short_ids[sid_idx].to_uint64());
                if (it != sid_map.end() && it->second)
                    txs[i] = *(it->second);
                // else: will be filled from blocktxn response below
            }
            ++sid_idx;
        }

        // Fill in the missing transactions from blocktxn response
        for (size_t i = 0; i < m_pending_missing_indexes.size(); ++i) {
            uint32_t idx = m_pending_missing_indexes[i];
            if (idx < total_txs)
                txs[idx] = resp.txs[i];
        }

        // Build and deliver the full block
        auto packed_hdr = pack(cb.header);
        auto blockhash = Hash(packed_hdr.get_span());

        BlockType block;
        static_cast<BlockHeaderType&>(block) = cb.header;
        block.m_txs = std::move(txs);

        m_peer->get_block(blockhash, block);
        auto header = static_cast<BlockHeaderType>(block);
        m_peer->get_header(blockhash, header);

        LOG_INFO << "[" << m_chain_label << "] Compact block completed via blocktxn: "
                 << blockhash.GetHex();

        m_pending_cmpct.reset();
        m_pending_missing_indexes.clear();
    }

    ADD_P2P_HANDLER(wtxidrelay)
    {
        // BIP 339: Peer wants wtxid-based tx relay
        m_peer_wtxidrelay = true;
        LOG_DEBUG_COIND << "[" << m_chain_label << "] Peer supports wtxidrelay (BIP 339)";
    }

    ADD_P2P_HANDLER(sendaddrv2)
    {
        // BIP 155: Peer wants addrv2 messages — acknowledged
        LOG_DEBUG_COIND << "Peer supports sendaddrv2 (BIP 155)";
    }

    ADD_P2P_HANDLER(getdata)
    {
        // The body of the last won block sent here, from the bytes already
        // sent, once per connection, for a peer that could not rebuild it from
        // the compact block. Those bytes are the witness serialization
        // (BlockType: TX_WITH_WITNESS), so only MSG_WITNESS_BLOCK is answered,
        // the type a NODE_WITNESS peer asks with; nothing else is served.
        size_t served = 0;
        for (const auto& req : msg->m_requests) {
            if (req.m_type != inventory_type::witness_block || !m_won_block_bytes || !m_peer
                || m_won_block_served || req.m_hash != m_won_delivery.block())
                continue;
            m_won_block_served = true;
            PackStream ps(*m_won_block_bytes);
            auto rmsg = std::make_unique<RawMessage>("block", std::move(ps));
            m_peer->write(rmsg);
            ++served;
            LOG_INFO << "[" << m_chain_label << "] Served won block " << req.m_hash.GetHex()
                     << " via getdata (" << m_won_block_bytes->size() << " bytes)";
            won_block_answered(req.m_hash);
        }
        if (served == 0)
            LOG_DEBUG_COIND << "Peer getdata with " << msg->m_requests.size() << " items (ignored)";
    }

    ADD_P2P_HANDLER(getblocks)
    {
        // Peer requesting block locator — we don't serve blocks
    }

    ADD_P2P_HANDLER(getheaders)
    {
        // Peer requesting headers — we don't serve headers
        LOG_DEBUG_COIND << "Peer getheaders (ignored, we don't serve headers)";
    }

    #undef ADD_P2P_HANDLER
};

} // namespace p2p

} // namespace node

} // namespace dgb