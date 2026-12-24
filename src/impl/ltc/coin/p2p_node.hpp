// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "p2p_messages.hpp"
#include "p2p_connection.hpp"
#include "node_interface.hpp"
#include "compact_blocks.hpp"
#include "mempool.hpp"
#include "requested_txs.hpp"

#include <chrono>
#include <atomic>
#include <mutex>
#include <memory>

#include <boost/asio.hpp>

#include <core/config.hpp>
#include <core/log_text.hpp>
#include <core/log.hpp>
#include <core/random.hpp>
#include <core/factory.hpp>
#include <core/reply_matcher.hpp>
#include <core/timer.hpp>
#include <core/coin/won_block_drain.hpp>

namespace io = boost::asio;

#define ADD_P2P_HANDLER(name)\
    void handle(std::unique_ptr<ltc::coin::p2p::message_##name> msg)
namespace ltc
{
namespace coin
{

namespace p2p
{

std::string parse_net_error(const boost::system::error_code& ec);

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

    ltc::interfaces::Node* m_coin;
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
    // of the older dial does not count as the end of the newer one.
    static constexpr std::chrono::seconds DIAL_IN_FLIGHT_MAX{180};
    std::chrono::seconds m_dial_in_flight_max{DIAL_IN_FLIGHT_MAX};   // tests shorten it
    int m_dials_in_flight = 0;
    std::chrono::steady_clock::time_point m_dial_started{};
    // stop(): the owner dropped this driver; no dial starts, a dial that still
    // completes is closed.
    bool m_stopped = false;
    int m_reconnect_interval_sec = 30;
    std::atomic<bool> m_handshake_complete{false};   // read off ioc (the broadcaster's relay)
    bool m_version_received = false;                 // this connection's peer sent version
    RequestedTxs m_requested_txs;                    // getdata'd tx hashes (the tx handler)
    bool m_takes_unrequested_txs = false;            // set_takes_unrequested_txs
    std::atomic<uint64_t> m_unsolicited_tx_dropped{0};
    std::string m_chain_label = "CoinP2P";
    // BIP 152 compact block state
    bool m_peer_supports_cmpct{false};
    uint64_t m_peer_cmpct_version{0};      // last sendcmpct version received
    uint64_t m_peer_cmpct_version_max{0};  // highest this connection (MWEB peers)
    bool m_peer_wants_cmpct_announce{false};
    // BIP 339 wtxidrelay state
    bool m_peer_wtxidrelay{false};
    // Peer metadata from version message
    uint64_t m_peer_services{0};
    uint32_t m_peer_version{0};          // protocol version (e.g. 70017)
    std::string m_peer_subver;           // user agent (e.g. "/LitecoinCore:0.21.4/")
    uint32_t m_peer_start_height{0};     // chain height at connect time
    std::chrono::steady_clock::time_point m_connected_at{std::chrono::steady_clock::now()};
    // BIP 35: request full mempool inventory after handshake
    bool m_request_mempool_on_connect{false};
    // Compact block reconstruction state: pending compact block awaiting blocktxn
    std::unique_ptr<CompactBlock> m_pending_cmpct;
    uint256 m_pending_cmpct_hash;
    CompactBlockReconstructionResult m_pending_partial;  // incomplete ReconstructBlock result
    // What we announce in sendcmpct after verack (see cmpct_announcements):
    // version 2 = (false,2) only; version 3 = (hb,3) then (false,2).
    uint64_t m_cmpct_announce_version{2};
    bool m_cmpct_announce_hb{false};
    // Coin-side decision for a received compact block (chain lookups, MWEB
    // gate, cross-peer dedup). Unset = always reconstruct.
    using CmpctBlockCallback = std::function<CmpctAction(const CompactBlock&)>;
    CmpctBlockCallback m_on_cmpct_block;
    using CmpctOutcomeCallback = std::function<void(const uint256&, CmpctOutcome)>;
    CmpctOutcomeCallback m_on_cmpct_outcome;
    // How the block passed to the last full_block event arrived.
    BlockSource m_last_block_source{BlockSource::Block};
    // BIP 130: getdata the body of every small headers announcement. The LTC
    // embedded node turns this off and fetches the tip's block once
    // (mweb_fetch_retry) instead of once per announcing peer. On DOGE it also
    // gates the inv announcement's body getdata (the embedded DOGE node turns
    // it off: its tip handler asks the announcer once, its UTXO lane fills a
    // gap).
    bool m_fetch_announced_blocks{true};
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
    // A won block is sent at once on the thread that has it (the block
    // relay's thread, an HTTP thread, or ioc), not queued behind ioc's work.
    // That send, and every change on ioc to what it reads or writes, holds
    // this lock: m_peer set or reset, the peer's services and compact-block
    // versions, the last compact block sent, the won block's bytes and
    // delivery. Order: the merged CoinBroadcaster's m_mutex, then this, then
    // core::Socket's write lock. Other sends on ioc only read m_peer, which
    // changes on ioc alone.
    // - Socket's write lock is a leaf: held only around its queue and flag;
    //   its write handler calls error() after leaving it (core/socket.cpp).
    // - Nothing under this lock reaches error(), disconnect() or another taker
    //   at once: Socket::write and ~Connection's cancel and close start or
    //   cancel asio work, whose handlers run later on ioc; a write that
    //   throws is logged (Connection::write); ~Connection's request timers
    //   are only cancelled.
    // - A send off ioc starts its asio write on its own thread while ioc reads
    //   the same socket. The block relays' thread did so before this lock.
    mutable std::mutex m_relay_mutex;
    // External mempool for compact block tx matching
    Mempool* m_mempool{nullptr};

    // Callbacks for broadcaster integration
    using AddrCallback = std::function<void(const std::vector<NetService>&)>;
    AddrCallback m_addr_callback;
    using PeerHeightCallback = std::function<void(uint32_t)>;
    PeerHeightCallback m_on_peer_height;
    // Raw headers parser: if set, called with raw payload data instead of
    // the standard 80+1 byte parser.  Used for DOGE AuxPoW extended headers.
    using RawHeadersParser = std::function<std::vector<BlockHeaderType>(const uint8_t*, size_t)>;
    RawHeadersParser m_raw_headers_parser;
    // A raw parse that stopped before the message's count (an entry it could
    // not read): the headers before it and the count go here instead of to
    // new_headers, when set (the DOGE hash schedule: a strike, not a cut).
    using HeadersTruncatedFn = std::function<void(const std::vector<BlockHeaderType>&, uint64_t count)>;
    HeadersTruncatedFn m_on_headers_truncated;
    // Raw headers SINK: if set, receives the raw 'headers' payload bytes and
    // short-circuits the standard handler entirely (both the 80+1 parse and the
    // BIP130 body getdata). Additive and OPTIONAL — only the NMC lane sets it, so
    // it is provably dead for DOGE/DGB/LTC/BTC. Unlike m_raw_headers_parser (which
    // still yields ltc BlockHeaderType and drops any AuxPoW), the sink carries the
    // raw bytes onward so an NMC-local parser can recover the AuxPoW proof.
    using RawHeadersSink = std::function<void(const uint8_t*, size_t)>;
    RawHeadersSink m_raw_headers_sink;
    // Raw block parser: if set, re-parses DOGE AuxPoW full blocks from raw P2P bytes.
    using RawBlockParser = std::function<BlockType(const uint8_t*, size_t)>;
    RawBlockParser m_raw_block_parser;
    // A block whose arrival is logged at DEBUG instead of INFO (the DOGE full
    // set's IBD: millions of historical bodies).
    std::function<bool(const uint256&)> m_block_log_quiet;

public:
    NodeP2P(io::io_context* context, ltc::interfaces::Node* coin, config_t* config,
            const std::string& chain_label = "CoinP2P")
        : core::Factory<core::Client>(context, this, chain_label)
        , m_context(context), m_coin(coin), m_config(config)
        , m_chain_label(chain_label)
    {
    }

    /// Connect with automatic reconnection on failure/disconnect (every
    /// m_reconnect_interval_sec, 30 s). A tick dials only when no dial is in
    /// flight.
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

    bool dial_in_flight() const
    {
        return m_dials_in_flight > 0
            && std::chrono::steady_clock::now() - m_dial_started < m_dial_in_flight_max;
    }

    /// Tests: the reconnect tick (default 30 s). Before connect().
    void set_reconnect_interval(int sec) { m_reconnect_interval_sec = sec; }
    /// Tests: DIAL_IN_FLIGHT_MAX (default 180 s).
    void set_dial_in_flight_max(std::chrono::seconds s) { m_dial_in_flight_max = s; }
    bool stopped() const { return m_stopped; }

    // INetwork
    void connected(std::shared_ptr<core::Socket> socket) override
    {
        dial_ended();
        if (m_stopped) {   // dialed before the owner dropped this driver
            socket->close();
            return;
        }
        {
            std::lock_guard<std::mutex> lock(m_relay_mutex);
            m_peer = std::make_unique<Connection>(m_context, socket);
            m_handshake_complete = false;
            m_version_received = false;
            // The highest-version fold is per connection.
            m_peer_cmpct_version_max = 0;
        }
        LOG_INFO << "" << "[" << m_chain_label << "] Connected to " << m_target_addr.to_string();

        // Require version/verack progress soon after connect.
        ensure_timeout_timer();
        m_timeout_timer->start(CONNECT_TIMEOUT_SEC, [this]() {
            timeout("handshake timeout");
        });

        // Service flags depend on chain type:
        // LTC: NODE_NETWORK | NODE_WITNESS | NODE_MWEB
        // DOGE: NODE_NETWORK only (no segwit, no MWEB)
        static constexpr uint64_t NODE_NETWORK = 1;
        static constexpr uint64_t NODE_WITNESS = (1 << 3);
        static constexpr uint64_t NODE_MWEB    = (1ULL << 24);
        bool is_doge = (m_chain_label == "DOGE" || m_chain_label == "doge");
        uint64_t our_services = NODE_NETWORK;
        if (!is_doge) our_services |= NODE_WITNESS | NODE_MWEB;
        uint32_t protocol_version = is_doge ? 70015 : 70017;

        auto msg_version = message_version::make_raw(
            protocol_version,
            our_services,
            core::timestamp(),
            addr_t{our_services, m_peer->get_addr()},
            addr_t{our_services, NetService{"192.168.0.1", 12024}},
            core::random::random_nonce(),
            "c2pool",
            0
        );

        m_peer->write(msg_version);
    }

    // A dial that did not connect (refused, unreachable, resolve failed): it
    // is no longer in flight, so the next tick dials again. This driver has
    // no dial-failure hook for its owner (bip110's reports one before this).
    void connect_failed(const NetService& /*addr*/) override
    {
        dial_ended();
    }

    void disconnect() override
    {
        stop_ping_timer();
        stop_timeout_timer();
        std::lock_guard<std::mutex> lock(m_relay_mutex);
        m_handshake_complete = false;
        m_version_received = false;
        won_block_lost("disconnected");
        m_peer.reset();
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
    /// `tx` messages dropped: nobody asked for them (no getdata).
    uint64_t unsolicited_tx_dropped() const { return m_unsolicited_tx_dropped.load(); }
    /// Take this peer's `tx` messages without a matching request: the
    /// node's own local daemon, whose BIP35 `mempool` answer can outrun the
    /// request set's bound and expiry. Set before connect().
    void set_takes_unrequested_txs(bool on) { m_takes_unrequested_txs = on; }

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
        {
            std::lock_guard<std::mutex> lock(m_relay_mutex);
            if (m_peer)
            {
                won_block_lost(err);
                m_peer.reset();
            }
            // else: already disconnected (double-fire race) — safe to ignore
        }

        stop_ping_timer();
        stop_timeout_timer();
        m_handshake_complete = false;
        m_version_received = false;
    }

    void error(const boost::system::error_code& ec, const NetService& service, const std::source_location where = std::source_location::current()) override
    {
        error(parse_net_error(ec), service, where);
    }

    void handle(std::unique_ptr<RawMessage> rmsg, const NetService& service) override
    {
        on_activity();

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
            LOG_ERROR << "NodeP2P: " << core::log_text(ec.what(), 512);
            return;
        }

        std::visit([&](auto& msg){ handle(std::move(msg)); }, result);
    }

    const std::vector<std::byte>& get_prefix() const override
    {
        return m_config->coin()->m_p2p.prefix;
    }

    void submit_block(BlockType& block)
    {
        std::lock_guard<std::mutex> lock(m_relay_mutex);
        if (m_peer)
        {
            auto rmsg = ltc::coin::p2p::message_block::make_raw(block, {});
            m_peer->write(rmsg);
        } else
        {
            LOG_ERROR << "No bitcoind connection when block submittal attempted!";
            throw std::runtime_error("No bitcoind connection in submit_block");
        }
    }

    /// Set callback for received addr messages (peer discovery).
    void set_addr_callback(AddrCallback cb) { m_addr_callback = std::move(cb); }
    /// Set callback for peer's reported chain height (from version message).
    void set_on_peer_height(PeerHeightCallback cb) { m_on_peer_height = std::move(cb); }
    /// Set custom raw headers parser (for DOGE AuxPoW extended headers).
    void set_raw_headers_parser(RawHeadersParser p) { m_raw_headers_parser = std::move(p); }

    /// A 'headers' message the raw parser did not read to its end: its clean
    /// prefix and the message's count, instead of new_headers.
    void set_on_headers_truncated(HeadersTruncatedFn f) { m_on_headers_truncated = std::move(f); }
    /// Set a raw headers SINK (for NMC AuxPoW header-feed). When set, the 'headers'
    /// handler forwards the raw payload bytes and returns immediately — the standard
    /// 80+1 parse and BIP130 body getdata are skipped. Additive; unset for every
    /// other chain, so their handler flow is byte-identical.
    void set_raw_headers_sink(RawHeadersSink s) { m_raw_headers_sink = std::move(s); }

    /// Set custom raw block parser (for DOGE AuxPoW full blocks).
    void set_raw_block_parser(RawBlockParser p) { m_raw_block_parser = std::move(p); }
    void set_block_log_quiet(std::function<bool(const uint256&)> f) { m_block_log_quiet = std::move(f); }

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
    /// LTC: MSG_MWEB_BLOCK (0x60000002) for MWEB state extraction.
    /// DOGE: MSG_BLOCK (0x02) — no segwit/MWEB support.
    void request_full_block(const uint256& block_hash)
    {
        if (m_peer) {
            bool is_doge = (m_chain_label == "DOGE" || m_chain_label == "doge");
            auto inv = is_doge
                ? inventory_type::block  // MSG_BLOCK for DOGE
                : static_cast<inventory_type::inv_type>(0x60000002);  // MSG_MWEB_BLOCK for LTC
            auto msg = message_getdata::make_raw(
                {inventory_type(inv, block_hash)});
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

    /// What to announce in sendcmpct after verack (takes effect on the next
    /// handshake). version 3 asks an MWEB peer for v3 compact blocks; hb asks
    /// it to push them unsolicited (BIP 152 high-bandwidth).
    void set_cmpct_announce(uint64_t version, bool high_bandwidth) {
        m_cmpct_announce_version = version;
        m_cmpct_announce_hb = high_bandwidth;
    }
    bool cmpct_announce_hb() const { return m_cmpct_announce_version >= 3 && m_cmpct_announce_hb; }
    /// Coin-side decision hook for received compact blocks.
    void set_on_cmpct_block(CmpctBlockCallback cb) { m_on_cmpct_block = std::move(cb); }
    /// Reconstruction outcome notifications (metrics, in-flight bookkeeping).
    void set_on_cmpct_outcome(CmpctOutcomeCallback cb) { m_on_cmpct_outcome = std::move(cb); }
    /// How the block of the current/last full_block event arrived.
    BlockSource last_block_source() const { return m_last_block_source; }
    /// BIP 130 body getdata for small headers announcements (default on); on
    /// DOGE also the inv announcement's body getdata.
    void set_fetch_announced_blocks(bool on) { m_fetch_announced_blocks = on; }

    /// getdata type for a block body from this peer: MSG_MWEB_BLOCK for an
    /// MWEB peer (the plain MSG_BLOCK answer is served with SERIALIZE_NO_MWEB:
    /// no witness, no mweb tail), MSG_BLOCK otherwise.
    inventory_type::inv_type block_body_inv_type() const {
        return (m_peer_services & NODE_MWEB_SERVICE)
            ? inventory_type::mweb_block
            : inventory_type::block;
    }

    /// Enable BIP 35 mempool request after handshake.
    /// Call after UTXO is initialized so incoming txs can have fees computed.
    void enable_mempool_request() { m_request_mempool_on_connect = true; }

    /// Relay a pre-serialized block via P2P.
    /// Uses compact block format (BIP 152 v2) for v2 peers when the block has
    /// no HogEx (see relay_mode_for), falling back to full block otherwise.
    /// False when there is no connection to write to. Any thread.
    bool submit_block_raw(const std::vector<unsigned char>& block_bytes)
    {
        std::lock_guard<std::mutex> lock(m_relay_mutex);
        if (!m_peer) return false;

        const uint64_t cmpct_version = relay_cmpct_version(
            m_peer_services, m_peer_cmpct_version, m_peer_cmpct_version_max);
        // An AuxPoW block (version bit 0x100: NMC, DOGE): its header is longer
        // than the 80 bytes a compact block carries, and BlockType reads the
        // proof as transactions. It goes out whole.
        const bool auxpow = block_bytes.size() >= 80 && (block_bytes[1] & 0x01) != 0;
        if (m_peer_supports_cmpct && cmpct_version == 2 && !auxpow) {
            // Deserialize the block to pick the relay mode and, for a compact
            // relay, build the compact representation.
            try {
                PackStream ps(block_bytes);
                BlockType block;
                ps >> block;
                if (relay_mode_for(cmpct_version, block) == RelayMode::Full) {
                    // A v2 compact block cannot carry the MWEB extension data;
                    // the full block bytes already include "01" + mweb.
                    LOG_INFO << "[" << m_chain_label << "] HogEx block: sending full block ("
                             << block_bytes.size() << " bytes) instead of a v2 compact block";
                    return send_full_block(block_bytes);
                }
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
            LOG_DEBUG_COIND << "[" << m_chain_label << "] No v2 compact relay to this peer"
                     << " (cmpct=" << m_peer_supports_cmpct
                     << " ver=" << cmpct_version
                     << " auxpow=" << auxpow
                     << "), sending full block (" << block_bytes.size() << " bytes)";
        }

        // Fallback: send full block
        return send_full_block(block_bytes);
    }

    /// Send a full block message (legacy relay). False with no connection.
    /// Any thread.
    bool submit_block_full(const std::vector<unsigned char>& block_bytes)
    {
        std::lock_guard<std::mutex> lock(m_relay_mutex);
        return send_full_block(block_bytes);
    }

    /// The last won block sent here still waits for the peer's answer to the
    /// ping after it.
    bool won_block_waiting() const
    {
        std::lock_guard<std::mutex> lock(m_relay_mutex);
        return m_won_delivery.waiting();
    }

    /// While it waits: the line that names the block and the peer.
    std::string won_block_wait_text() const
    {
        std::lock_guard<std::mutex> lock(m_relay_mutex);
        if (!m_won_delivery.waiting())
            return {};
        return "won block " + m_won_delivery.block().GetHex() + ": peer " + m_target_addr.to_string()
             + " has not answered the ping after it";
    }

    /// Tests: the last won block's delivery state.
    core::coin::WonBlockDelivery::State won_block_state() const
    {
        std::lock_guard<std::mutex> lock(m_relay_mutex);
        return m_won_delivery.state();
    }

    /// Tests: hold the lock a won block's send takes.
    std::unique_lock<std::mutex> relay_lock_for_test() const { return std::unique_lock<std::mutex>(m_relay_mutex); }

private:
    // m_relay_mutex held.
    bool send_full_block(const std::vector<unsigned char>& block_bytes)
    {
        if (!m_peer) return false;
        PackStream ps(block_bytes);
        auto rmsg = std::make_unique<RawMessage>("block", std::move(ps));
        m_peer->write(rmsg);
        if (block_bytes.size() >= 80)
            won_block_sent(Hash(std::span<const unsigned char>(block_bytes.data(), 80)),
                           std::make_shared<const std::vector<unsigned char>>(block_bytes));
        LOG_INFO << "[" << m_chain_label << "] Sent full block message ("
                 << block_bytes.size() << " bytes) to " << m_target_addr.to_string();
        return true;
    }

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

    void start_dial()
    {
        ++m_dials_in_flight;
        m_dial_started = std::chrono::steady_clock::now();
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

    // m_relay_mutex held by the callers of the four below.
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

    // The getdata type whose answer is the bytes we sent, from the services
    // the peer announced, as its fetch flags are (Litecoin Core
    // net_processing.cpp:2136-2146 @ec1b6489): litecoind (NODE_MWEB) asks
    // MSG_MWEB_BLOCK and gets the block with its MWEB part, namecoind
    // (NODE_WITNESS) MSG_WITNESS_BLOCK, dogecoind and the chains without
    // witness MSG_BLOCK. m_relay_mutex held.
    inventory_type::inv_type won_block_inv_type() const
    {
        static constexpr uint64_t NODE_WITNESS = (1 << 3);
        if (m_peer_services & NODE_MWEB_SERVICE)
            return inventory_type::mweb_block;
        if (m_peer_services & NODE_WITNESS)
            return inventory_type::witness_block;
        return inventory_type::block;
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
        m_version_received = true;
        {
            std::lock_guard<std::mutex> lock(m_relay_mutex);
            m_peer_services = msg->m_services;
        }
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
        // The handshake completes with the peer's version, then its verack.
        if (!m_version_received) {
            LOG_WARNING << "[" << m_chain_label << "] verack before version: ignored";
            return;
        }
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
        // BIP 152: compact blocks — DOGE doesn't support segwit compact blocks (v2).
        // The order is load-bearing: litecoind locks the version on the first
        // sendcmpct it accepts (see cmpct_announcements).
        if (!is_doge) {
            for (const auto& a : cmpct_announcements(m_cmpct_announce_version, m_cmpct_announce_hb)) {
                auto msg_cmpct = message_sendcmpct::make_raw(a.high_bandwidth, a.version);
                m_peer->write(msg_cmpct);
            }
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
        std::lock_guard<std::mutex> lock(m_relay_mutex);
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

        for (auto& inv : msg->m_invs)
        {
            auto btype = inv.base_type();
            // BIP 339: MSG_WTX (type 5) uses wtxid instead of txid.
            // Request via MSG_WITNESS_TX (0x40000001) since getdata doesn't accept MSG_WTX.
            // Reference: Bitcoin Core protocol.h line 447, net_processing.cpp line 3036
            if (inv.m_type == inventory_type::wtx) {
                vinv.push_back(inventory_type(inventory_type::witness_tx, inv.m_hash));
                m_requested_txs.add(inv.m_hash);
                continue;
            }

            switch (btype)
            {
            case inventory_type::tx:
                // Always request with witness (MSG_WITNESS_TX) so segwit
                // transactions arrive with their witness data intact.
                // Without this, P2WPKH/P2WSH spends arrive stripped and
                // fail CheckQueue when included in blocks.
                vinv.push_back(inventory_type(inventory_type::witness_tx, inv.m_hash));
                m_requested_txs.add(inv.m_hash);
                break;
            case inventory_type::block:
                m_coin->new_block.happened(inv.m_hash);
                // DOGE: like the BIP 130 getdata, only while
                // fetch_announced_blocks (every announcer sent the body:
                // 18-22 copies of each tip).
                if (!m_fetch_announced_blocks && (m_chain_label == "DOGE" || m_chain_label == "doge"))
                    break;
                // Request the full block for MWEB state extraction. An MWEB
                // peer answers MSG_BLOCK without the mweb tail, so ask it
                // for MSG_MWEB_BLOCK.
                vinv.push_back(inventory_type(block_body_inv_type(), inv.m_hash));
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
        // Only a tx this driver asked for (getdata, by txid or wtxid); one
        // nobody asked for is dropped and counted, unless this peer is the
        // local daemon (set_takes_unrequested_txs).
        MutableTransaction mtx(msg->m_tx);
        const bool asked = m_requested_txs.take(compute_txid(mtx))
                        || m_requested_txs.take(compute_wtxid(mtx));
        if (!asked && !m_takes_unrequested_txs) {
            ++m_unsolicited_tx_dropped;
            return;
        }
        m_coin->new_tx.happened(Transaction(msg->m_tx));
    }

    ADD_P2P_HANDLER(block)
    {
        // When a raw block parser is set (DOGE AuxPoW), re-parse the block from
        // raw P2P bytes.  The standard BlockType deserialization misinterprets
        // AuxPoW data as transactions, producing garbage, so a body the raw
        // parser cannot read is dropped, never handed on from that parse.
        BlockType block;
        if (m_raw_block_parser && !msg->m_raw_payload.empty()) {
            try {
                block = m_raw_block_parser(msg->m_raw_payload.data(),
                                           msg->m_raw_payload.size());
            } catch (const std::exception& e) {
                LOG_WARNING << "[" << m_chain_label << "] AuxPoW block parser failed on a "
                            << msg->m_raw_payload.size() << "-byte block from "
                            << m_target_addr.to_string() << ": " << e.what() << " — dropped";
                return;
            }
        } else {
            block = msg->m_block;
        }

        auto header = static_cast<BlockHeaderType>(block);
        auto packed_header = pack(header);
        auto blockhash = Hash(packed_header.get_span());

        // The transactions must be the ones the header commits to before
        // anything (UTXO, mempool cleanup, MWEB state) trusts them. A
        // reconstructed compact block is checked the same way. Standard
        // 80-byte-header chains only: AuxPoW chains (DOGE re-parse, NMC
        // header sink) are left as they were.
        if (standard_header_chain() && !block_merkle_ok(block)) {
            LOG_WARNING << "[" << m_chain_label << "] Full block "
                        << blockhash.GetHex().substr(0, 16) << "..."
                        << " FAILED the header Merkle check (txs=" << block.m_txs.size()
                        << ") from " << m_target_addr.to_string() << " — discarded";
            return;
        }

        // ReplyMatcher may throw if nobody registered a pending request for
        // this block (e.g., unsolicited block or getdata-triggered response).
        // Catch to ensure full_block event always fires for MWEB extraction.
        try { m_peer->get_block(blockhash, block); } catch (...) {}
        try { m_peer->get_header(blockhash, header); } catch (...) {}
        if (m_block_log_quiet && m_block_log_quiet(blockhash)) {
            LOG_DEBUG_COIND << "[" << m_chain_label << "] Full block received: "
                            << blockhash.GetHex().substr(0, 16) << "..."
                            << " txs=" << block.m_txs.size();
        } else {
            LOG_INFO << "[" << m_chain_label << "] Full block received: "
                     << blockhash.GetHex().substr(0, 16) << "..."
                     << " txs=" << block.m_txs.size()
                     << " mweb_raw=" << block.m_mweb_raw.size() << " bytes";
        }
        // Fire full block event (carries MWEB data for state extraction)
        deliver_full_block(block, BlockSource::Block);
    }

    ADD_P2P_HANDLER(headers)
    {
        // NMC AuxPoW header-feed sink: consume the raw 'headers' payload and
        // short-circuit. m_raw_payload is saved in core/message.hpp before the
        // standard parse (even on parse success), so both bulk-sync batches AND
        // post-sendheaders single-header announces flow through here. The early
        // return is deliberate — NMC SPV wants neither the AuxPoW-garbaging 80-byte
        // parse nor the BIP130 body getdata. Dead for every chain that never calls
        // set_raw_headers_sink (DOGE/DGB/LTC/BTC).
        if (m_raw_headers_sink && !msg->m_raw_payload.empty()) {
            m_raw_headers_sink(msg->m_raw_payload.data(), msg->m_raw_payload.size());
            return;
        }

        std::vector<BlockHeaderType> vheaders;

        // When a raw parser is set (DOGE AuxPoW), its result is the batch: the
        // standard parser misinterprets AuxPoW data as block transactions,
        // producing a small number of garbage entries instead of the full
        // 2000-header batch, so it is never a fallback for an AuxPoW chain
        // (the raw parser returns the entries that parsed; none is none).
        const bool raw_parsed = m_raw_headers_parser && !msg->m_raw_payload.empty();
        bool truncated = false;
        uint64_t declared = 0;
        if (raw_parsed) {
            try {
                vheaders = m_raw_headers_parser(
                    msg->m_raw_payload.data(), msg->m_raw_payload.size());
                LOG_INFO << "[" << m_chain_label << "] AuxPoW parser: "
                         << vheaders.size() << " headers from "
                         << msg->m_raw_payload.size() << " bytes";
            } catch (const std::exception& e) {
                LOG_WARNING << "[" << m_chain_label << "] AuxPoW headers parser failed: " << e.what();
            }
            // The raw parser returns the entries that parsed, in order: fewer
            // than the message's count means it stopped at one it could not read.
            if (m_on_headers_truncated) {
                try {
                    PackStream cs(std::span<const std::byte>(
                        reinterpret_cast<const std::byte*>(msg->m_raw_payload.data()),
                        std::min<size_t>(msg->m_raw_payload.size(), 9)));
                    declared = ReadCompactSize(cs);
                } catch (const std::exception&) {
                    declared = 0;
                }
                truncated = vheaders.size() < declared;
            }
        }

        if (!raw_parsed && !msg->m_headers.empty()) {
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

        if (truncated)
            m_on_headers_truncated(vheaders, declared);
        if (!vheaders.empty()) {
            if (!truncated)
                m_coin->new_headers.happened(vheaders);

            // BIP 130: when receiving a small headers batch (new block announcement),
            // request the full block via getdata.
            // LTC: MSG_MWEB_BLOCK (0x60000002) for MWEB state extraction
            // DOGE: MSG_BLOCK (0x02) — no segwit/MWEB
            bool is_doge_chain = (m_chain_label == "DOGE" || m_chain_label == "doge");
            // Off for the LTC embedded node (set_fetch_announced_blocks): the
            // tip change fetches the block once instead of every announcing
            // peer sending it in full.
            if (vheaders.size() <= 3 && m_peer && m_fetch_announced_blocks) {
                for (auto& hdr : vheaders) {
                    auto packed = pack(hdr);
                    auto bhash = Hash(packed.get_span());
                    auto inv_type = is_doge_chain
                        ? inventory_type::block  // MSG_BLOCK for DOGE
                        : static_cast<inventory_type::inv_type>(0x60000002);  // MSG_MWEB_BLOCK
                    auto getdata_msg = message_getdata::make_raw(
                        {inventory_type(inv_type, bhash)});
                    m_peer->write(getdata_msg);
                    LOG_INFO << "[" << m_chain_label << "] Requesting full block "
                             << bhash.GetHex().substr(0, 16) << "...";
                }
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
        {
            std::lock_guard<std::mutex> lock(m_relay_mutex);
            m_peer_supports_cmpct = true;
            m_peer_cmpct_version = msg->m_version;
            m_peer_cmpct_version_max = fold_cmpct_version(m_peer_cmpct_version_max, msg->m_version);
            m_peer_wants_cmpct_announce = msg->m_announce;
        }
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
                 << cb.prefilled_txns.size() << " prefilled)"
                 << " v" << static_cast<int>(cb.cmpct_version)
                 << " mweb=" << cb.mweb_raw.size() << "B";

        // Always announce the new block to the node (header-based)
        m_coin->new_block.happened(blockhash);

        // Header first: a high-bandwidth peer pushes the cmpctblock INSTEAD
        // of a headers message, so this is how the header chain learns the
        // new tip (PoW, difficulty and connection are checked there).
        // Standard 80-byte header chains only.
        if (standard_header_chain())
            m_coin->new_headers.happened(std::vector<BlockHeaderType>{cb.header});
        // An AuxPoW chain's header carries its proof, which a compact block's
        // 80-byte header does not: the block is fetched whole, so its header
        // goes through the chain's block parser (which reads and checks the
        // proof). Nothing is reconstructed or delivered from the compact one.
        else {
            request_block_body(blockhash);
            return;
        }

        // Coin-side decision: duplicate, unknown parent, or a compact block
        // that cannot carry the MWEB state (fetch the full block instead).
        if (m_on_cmpct_block) {
            switch (m_on_cmpct_block(cb)) {
            case CmpctAction::Drop:
                return;
            case CmpctAction::FetchFull:
                request_block_body(blockhash);
                return;
            case CmpctAction::Reconstruct:
                break;
            }
        }

        // Attempt reconstruction from mempool + known_txs
        // BIP 152 v2: short IDs are keyed by wtxid (witness txid).
        auto result = ReconstructBlock(cb, gather_known_txs());

        if (result.complete) {
            LOG_INFO << "[" << m_chain_label << "] Compact block reconstructed: "
                     << blockhash.GetHex()
                     << " txs=" << result.block.m_txs.size()
                     << " mweb_raw=" << result.block.m_mweb_raw.size() << " bytes";
            // Deliver as a full block
            try { m_peer->get_block(blockhash, result.block); } catch (...) {}
            auto header = static_cast<BlockHeaderType>(result.block);
            try { m_peer->get_header(blockhash, header); } catch (...) {}
            notify_cmpct_outcome(blockhash, CmpctOutcome::Reconstructed);
            // Fire full block event (carries MWEB data for state extraction)
            deliver_full_block(result.block, BlockSource::CmpctReconstructed);
        } else if (result.merkle_mismatch || result.invalid) {
            // Defect 1: every slot filled but the reconstructed txs fail the header
            // Merkle root -> a short-ID collision substituted a wrong tx. Discard and
            // pull the authoritative full block; never deliver the mismatched one.
            LOG_WARNING << "[" << m_chain_label << "] Compact block " << blockhash.GetHex()
                        << (result.invalid ? " is malformed" : " reconstructed but FAILED header Merkle check")
                        << " — discarding, requesting full block via getdata";
            notify_cmpct_outcome(blockhash, result.invalid ? CmpctOutcome::Invalid
                                                           : CmpctOutcome::MerkleMismatch);
            request_block_body(blockhash);
        } else {
            LOG_INFO << "[" << m_chain_label << "] Compact block incomplete, "
                     << result.missing_indexes.size() << " txs missing — requesting via getblocktxn";
            // Save pending state and request missing transactions
            BlockTransactionsRequest req;
            req.blockhash = blockhash;
            req.indexes = result.missing_indexes;
            m_pending_cmpct = std::make_unique<CompactBlock>(cb);
            m_pending_cmpct_hash = blockhash;
            m_pending_partial = std::move(result);

            auto req_msg = message_getblocktxn::make_raw(req);
            m_peer->write(req_msg);
            notify_cmpct_outcome(blockhash, CmpctOutcome::AwaitingBlocktxn);
        }
    }

    ADD_P2P_HANDLER(getblocktxn)
    {
        std::lock_guard<std::mutex> lock(m_relay_mutex);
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

        if (!m_pending_cmpct || m_pending_partial.missing_indexes.empty()) {
            LOG_WARNING << "[" << m_chain_label << "] Received blocktxn without pending compact block";
            return;
        }
        if (resp.blockhash != m_pending_cmpct_hash) {
            LOG_WARNING << "[" << m_chain_label << "] blocktxn for "
                        << resp.blockhash.GetHex().substr(0, 16)
                        << "... does not match the pending compact block "
                        << m_pending_cmpct_hash.GetHex().substr(0, 16) << "... — ignored";
            return;
        }

        // Fill exactly the slots the first pass left empty (litecoind
        // PartiallyDownloadedBlock::FillBlock), then verify the header Merkle
        // root (Defect 1 backstop: a collision or a malicious blocktxn answer
        // never reaches the UTXO cache) and carry the v3 MWEB field.
        const CompactBlock cb = std::move(*m_pending_cmpct);
        const uint256 blockhash = m_pending_cmpct_hash;
        if (!standard_header_chain()) {
            // Never pending on an AuxPoW chain (cmpctblock fetches the block
            // whole); a stale one is dropped the same way.
            m_pending_cmpct.reset();
            m_pending_partial = CompactBlockReconstructionResult{};
            request_block_body(blockhash);
            return;
        }
        auto result = FillBlockFromBlocktxn(cb, m_pending_partial, resp.txs);
        m_pending_cmpct.reset();
        m_pending_partial = CompactBlockReconstructionResult{};

        if (!result.complete) {
            LOG_WARNING << "[" << m_chain_label << "] blocktxn-completed block "
                        << blockhash.GetHex()
                        << (result.invalid ? " is malformed (got " + std::to_string(resp.txs.size()) + " txs)"
                                           : std::string(" FAILED header Merkle check"))
                        << " — discarding, requesting full block via getdata";
            notify_cmpct_outcome(blockhash, result.invalid ? CmpctOutcome::Invalid
                                                           : CmpctOutcome::MerkleMismatch);
            request_block_body(blockhash);
            return;
        }

        try { m_peer->get_block(blockhash, result.block); } catch (...) {}
        auto header = static_cast<BlockHeaderType>(result.block);
        try { m_peer->get_header(blockhash, header); } catch (...) {}

        LOG_INFO << "[" << m_chain_label << "] Compact block completed via blocktxn: "
                 << blockhash.GetHex()
                 << " txs=" << result.block.m_txs.size()
                 << " mweb_raw=" << result.block.m_mweb_raw.size() << " bytes";
        notify_cmpct_outcome(blockhash, CmpctOutcome::BlocktxnCompleted);
        // The completed block is a full block like any other: UTXO, mempool
        // cleanup and MWEB state all hang off the full_block event.
        deliver_full_block(result.block, BlockSource::CmpctBlocktxn);
    }

    /// Plain 80-byte headers and standard blocks (LTC): no AuxPoW parser or
    /// header sink installed.
    bool standard_header_chain() const
    {
        return !m_raw_block_parser && !m_raw_headers_parser && !m_raw_headers_sink;
    }

    /// Fire the full_block event, tagging how the block arrived.
    void deliver_full_block(BlockType& block, BlockSource source)
    {
        m_last_block_source = source;
        m_coin->full_block.happened(block);
        m_last_block_source = BlockSource::Block;
    }

    /// getdata for one block body from this peer (MSG_MWEB_BLOCK for an MWEB peer).
    void request_block_body(const uint256& blockhash)
    {
        if (!m_peer) return;
        auto getdata_msg = message_getdata::make_raw({inventory_type(block_body_inv_type(), blockhash)});
        m_peer->write(getdata_msg);
    }

    void notify_cmpct_outcome(const uint256& blockhash, CmpctOutcome outcome)
    {
        if (m_on_cmpct_outcome)
            m_on_cmpct_outcome(blockhash, outcome);
    }

    /// Transactions a compact block can be reconstructed from, keyed by wtxid
    /// (BIP 152 v2/v3 short ids): the node's known txs and the mempool.
    std::map<uint256, MutableTransaction> gather_known_txs() const
    {
        std::map<uint256, MutableTransaction> known;
        for (const auto& [txid, tx] : m_coin->known_txs) {
            MutableTransaction mtx(tx);
            auto packed = pack(TX_WITH_WITNESS(mtx));
            uint256 wtxid = Hash(packed.get_span());
            known[wtxid] = std::move(mtx);
        }
        if (m_mempool) {
            auto mp_txs = m_mempool->all_txs_map_wtxid();
            known.merge(mp_txs);
        }
        return known;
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
        // the compact block; nothing else is served.
        std::lock_guard<std::mutex> lock(m_relay_mutex);
        size_t served = 0;
        for (const auto& req : msg->m_requests) {
            if (req.m_type != won_block_inv_type() || !m_won_block_bytes || !m_peer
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

} // namespace ltc