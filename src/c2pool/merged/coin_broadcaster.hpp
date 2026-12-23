// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Multi-peer P2P broadcaster for any Bitcoin-derived coin daemon.
/// Manages a pool of P2P connections with peer discovery (getpeerinfo
/// bootstrap + addr crawl), scoring, exponential backoff, and capacity
/// gating. Follows Python p2pool broadcaster design (chain-agnostic).
///
/// Used for both parent chain (sends full block) and merged chain
/// (sends inv announcement) block relay.

#include "coin_peer_manager.hpp"

#include <impl/ltc/coin/p2p_node.hpp>
#include <impl/ltc/coin/node_interface.hpp>

#include <algorithm>
#include <chrono>
#include <deque>
#include <map>
#include <set>
#include <memory>
#include <cassert>
#include <functional>
#include <string>
#include <vector>

namespace c2pool {
namespace merged {

/// Minimal config adapter that satisfies NodeP2P<Config>'s coin()->m_p2p
/// requirements without pulling in the full ltc::Config template.
class BroadcasterConfig
{
public:
    struct CoinPart {
        ltc::config::P2PData m_p2p;
        ltc::config::RPCData m_rpc;  // unused, but keeps interface uniform
    };

    BroadcasterConfig(const std::vector<std::byte>& prefix, const NetService& addr)
    {
        m_coin.m_p2p.prefix = prefix;
        m_coin.m_p2p.address = addr;
    }

    CoinPart* coin() { return &m_coin; }
    const CoinPart* coin() const { return &m_coin; }

private:
    CoinPart m_coin;
};

/// One P2P connection slot: config + node + NodeP2P instance.
struct BroadcastPeer
{
    std::string                                     key;        // "host:port"
    BroadcasterConfig                               config;
    ltc::interfaces::Node                           coin_node;  // event sink
    ltc::coin::p2p::NodeP2P<BroadcasterConfig>      node_p2p;
    bool                                            connected{false};
    bool                                            handshake_done{false};

    BroadcastPeer(boost::asio::io_context* ioc,
                  const std::string& peer_key,
                  const std::vector<std::byte>& prefix,
                  const NetService& addr,
                  const std::string& chain_label = "CoinP2P")
        : key(peer_key)
        , config(prefix, addr)
        , node_p2p(ioc, &coin_node, &config, chain_label)
    {
    }
};

/// Multi-peer P2P broadcaster for one coin chain.
/// Manages discovery, connection lifecycle, and parallel block broadcast.
class CoinBroadcaster
{
public:
    /// Primary constructor. Takes an optional validated PeerEndpoint for the
    /// local daemon. If nullopt, runs in seed-only mode (peer discovery only).
    /// The type system enforces that an invalid/empty address can never be
    /// stored — std::optional<PeerEndpoint> is either valid or absent.
    CoinBroadcaster(boost::asio::io_context& ioc,
                    const std::string& symbol,
                    const std::vector<std::byte>& prefix,
                    std::optional<PeerEndpoint> local_daemon,
                    const std::string& data_dir,
                    const PeerManagerConfig& pm_config)
        : m_ioc(ioc)
        , m_symbol(symbol)
        , m_prefix(prefix)
        , m_local_daemon(std::move(local_daemon))
        , m_peer_manager(ioc, symbol, data_dir, pm_config)
        , m_maintenance_timer(ioc)
    {
    }

    /// Convenience constructor: validates a raw NetService via PeerEndpoint::from().
    /// If validation fails, silently falls back to seed-only mode.
    CoinBroadcaster(boost::asio::io_context& ioc,
                    const std::string& symbol,
                    const std::vector<std::byte>& prefix,
                    const NetService& local_daemon_addr,
                    const std::string& data_dir,
                    const PeerManagerConfig& pm_config)
        : CoinBroadcaster(ioc, symbol, prefix,
                          PeerEndpoint::from(local_daemon_addr),
                          data_dir, pm_config)
    {
        // Log if validation rejected the address
        if (!m_local_daemon && local_daemon_addr.port() > 0) {
            LOG_WARNING << "[" << symbol << "] Local daemon address rejected by validation: "
                       << local_daemon_addr.to_string()
                       << " — running in seed-only mode";
        }
    }

    /// Seed-only constructor (no local daemon).
    CoinBroadcaster(boost::asio::io_context& ioc,
                    const std::string& symbol,
                    const std::vector<std::byte>& prefix,
                    const std::string& data_dir,
                    const PeerManagerConfig& pm_config)
        : CoinBroadcaster(ioc, symbol, prefix,
                          std::optional<PeerEndpoint>{std::nullopt},
                          data_dir, pm_config)
    {
    }

    /// Convenience constructor with defaults (backward compatible).
    CoinBroadcaster(boost::asio::io_context& ioc,
                    const std::string& symbol,
                    const std::vector<std::byte>& prefix,
                    const NetService& addr)
        : CoinBroadcaster(ioc, symbol, prefix, addr, ".", PeerManagerConfig{})
    {
    }

    ~CoinBroadcaster() { stop(); }

    /// Set the function to query daemon for peers via RPC getpeerinfo.
    void set_getpeerinfo_fn(CoinPeerManager::GetPeerInfoFn fn)
    {
        m_peer_manager.set_getpeerinfo_fn(std::move(fn));
    }

    // Event callbacks — wired to every peer's coin_node events.
    // Initially just logging; later phases feed into HeaderChain / Mempool.
    using BlockCallback   = std::function<void(const std::string& peer, const uint256&)>;
    using TxCallback      = std::function<void(const std::string& peer, const ltc::coin::Transaction&)>;
    using HeadersCallback = std::function<void(const std::string& peer, const std::vector<ltc::coin::BlockHeaderType>&)>;

    using FullBlockCallback = std::function<void(const std::string& peer, const ltc::coin::BlockType&)>;

    void set_on_new_block(BlockCallback cb)     { m_on_new_block = std::move(cb); }
    void set_on_new_tx(TxCallback cb)           { m_on_new_tx = std::move(cb); }
    void set_on_new_headers(HeadersCallback cb)  { m_on_new_headers = std::move(cb); }

    /// A 'headers' message the raw headers parser did not read to its end
    /// (AuxPoW chains): the headers before the entry it stopped at (they
    /// link) and the message's count. When set (before peers connect), such
    /// a batch comes here instead of on_new_headers.
    using TruncatedHeadersCallback = std::function<void(const std::string& peer,
                                                        const std::vector<ltc::coin::BlockHeaderType>&,
                                                        uint64_t count)>;
    void set_on_headers_truncated(TruncatedHeadersCallback cb) { m_on_headers_truncated = std::move(cb); }
    void set_on_full_block(FullBlockCallback cb) { m_on_full_block = std::move(cb); }

    /// Full block plus how it arrived (block message, reconstructed compact
    /// block, compact block completed via blocktxn). Takes precedence over
    /// set_on_full_block when both are set.
    using FullBlockSourceCallback = std::function<void(const std::string& peer,
                                                       const ltc::coin::BlockType&,
                                                       ltc::coin::BlockSource)>;
    void set_on_full_block_with_source(FullBlockSourceCallback cb) { m_on_full_block_src = std::move(cb); }

    /// Coin-side decision for every received compact block (applied to every
    /// peer connection): duplicate / unknown parent -> Drop, cannot carry the
    /// MWEB state -> FetchFull, else Reconstruct.
    using CmpctBlockCallback = std::function<ltc::coin::CmpctAction(const std::string& peer,
                                                                    const ltc::coin::CompactBlock&)>;
    void set_on_cmpct_block(CmpctBlockCallback cb) { m_on_cmpct_block = std::move(cb); }
    using CmpctOutcomeCallback = std::function<void(const std::string& peer, const uint256&,
                                                    ltc::coin::CmpctOutcome)>;
    void set_on_cmpct_outcome(CmpctOutcomeCallback cb) { m_on_cmpct_outcome = std::move(cb); }

    /// Mempool for compact block reconstruction, applied to every current and
    /// future peer connection (BIP 152 short ids are matched against it).
    void set_mempool(ltc::coin::Mempool* mp)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_mempool = mp;
        for (auto& [key, peer] : m_peers)
            if (peer) peer->node_p2p.set_mempool(mp);
    }

    /// sendcmpct announcement for future connections: version 3 asks MWEB
    /// peers for v3 compact blocks; hb_peers bounds how many connections ask
    /// for high-bandwidth (unsolicited) pushes, 0 = all of them.
    void set_cmpct_announce(uint64_t version, uint32_t hb_peers)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_cmpct_announce_version = version;
        m_cmpct_hb_peers = hb_peers;
    }

    /// BIP 130 body getdata on small headers announcements, for future
    /// connections (default on). Off when the node fetches the tip's block
    /// itself (one fetch per block instead of one per announcing peer).
    void set_fetch_announced_blocks(bool on)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_fetch_announced_blocks = on;
        for (auto& [key, peer] : m_peers)
            if (peer) peer->node_p2p.set_fetch_announced_blocks(on);
    }

    using PeerHeightCallback = std::function<void(uint32_t)>;
    void set_on_peer_height(PeerHeightCallback cb) { m_on_peer_height = std::move(cb); }

    // Set custom raw headers parser for AuxPoW chains (DOGE).
    // Applied to every new peer connection.
    using RawHeadersParser = std::function<std::vector<ltc::coin::BlockHeaderType>(const uint8_t*, size_t)>;
    void set_raw_headers_parser(RawHeadersParser p) { m_raw_headers_parser = std::move(p); }

    // Set a raw headers SINK for AuxPoW header-feed chains (NMC). Applied to every
    // peer connection. When set, each peer's 'headers' handler forwards the raw
    // payload (tagged with the peer key) instead of running the standard parse.
    // Additive and OPTIONAL — only NMC sets it, so DOGE/DGB/LTC/BTC connect_peer
    // wiring below is provably skipped for them.
    using RawHeadersSink = std::function<void(const std::string& peer, const uint8_t*, size_t)>;
    void set_raw_headers_sink(RawHeadersSink s) { m_raw_headers_sink = std::move(s); }

    // Set custom raw block parser for AuxPoW chains (DOGE).
    // Applied to every new peer connection.
    using RawBlockParser = std::function<ltc::coin::BlockType(const uint8_t*, size_t)>;
    void set_raw_block_parser(RawBlockParser p) { m_raw_block_parser = std::move(p); }

    /// Bodies whose arrival is logged at DEBUG (applied to every current and
    /// future peer connection).
    using BlockLogQuiet = std::function<bool(const uint256&)>;
    void set_block_log_quiet(BlockLogQuiet f)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_block_log_quiet = std::move(f);
        for (auto& [key, peer] : m_peers)
            if (peer) peer->node_p2p.set_block_log_quiet(m_block_log_quiet);
    }

    /// The peers with a completed handshake whose version message advertised
    /// every bit of `services` (e.g. NODE_NETWORK: not pruned).
    std::vector<std::string> ready_peers(uint64_t services) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<std::string> out;
        for (const auto& [key, peer] : m_peers)
            if (peer && peer->node_p2p.is_handshake_complete()
                && (peer->node_p2p.peer_services() & services) == services)
                out.push_back(key);
        return out;
    }

    /// Enable BIP 35 mempool request for all current and future peer connections.
    /// Call after UTXO is initialized so incoming txs can have fees computed.
    void enable_mempool_request() {
        m_request_mempool = true;
        // Enable on all existing connected peers — but ONLY send mempool
        // to peers that advertise NODE_BLOOM. Peers without NODE_BLOOM
        // DISCONNECT us on mempool request (litecoind net_processing.cpp:3918).
        for (auto& [key, peer] : m_peers) {
            if (peer && peer->node_p2p.is_handshake_complete()) {
                peer->node_p2p.enable_mempool_request();
                if (peer->node_p2p.peer_has_bloom()) {
                    peer->node_p2p.send_mempool();
                    LOG_INFO << "[" << m_symbol << "] Sent BIP 35 mempool request to " << key;
                } else {
                    LOG_INFO << "[" << m_symbol << "] Skipped BIP 35 for " << key
                             << " — no NODE_BLOOM (svc=0x" << std::hex
                             << peer->node_p2p.peer_services() << std::dec << ")";
                }
            }
        }
    }

    /// Start: register local node (if any), start peer manager, begin connection loop.
    void start()
    {
        if (m_local_daemon) {
            LOG_INFO << "[" << m_symbol << "] CoinBroadcaster::start() — prefix="
                     << m_prefix.size() << " bytes, local_daemon=" << m_local_daemon->to_string()
                     << " (class=" << static_cast<int>(m_local_daemon->addr_class()) << ")"
                     << " discovery=" << m_peer_manager.discovery_enabled();
            // Protected local daemon node — always connected, never dropped.
            // set_local_node validates via PeerEndpoint internally.
            m_peer_manager.set_local_node(m_local_daemon->to_net_service());
        } else {
            LOG_INFO << "[" << m_symbol << "] CoinBroadcaster::start() — prefix="
                     << m_prefix.size() << " bytes, seed-only mode (no local daemon)"
                     << " discovery=" << m_peer_manager.discovery_enabled();
        }

        m_peer_manager.start();

        // Connect to local daemon immediately (if validated)
        if (m_local_daemon)
            connect_peer(*m_local_daemon);
        // Connect-only: the given peers at once (the maintenance tick dials
        // a lost one again).
        for (const auto& ep : m_peer_manager.connect_only() ? m_peer_manager.get_peers_to_connect({})
                                                            : std::vector<PeerEndpoint>{})
            connect_peer(ep);

        schedule_maintenance();
        if (m_local_daemon) {
            LOG_INFO << "[" << m_symbol << "] Multi-peer broadcaster started, local="
                     << m_local_daemon->to_string();
        } else {
            LOG_INFO << "[" << m_symbol << "] Multi-peer broadcaster started (seed-only, "
                     << m_peer_manager.peer_count() << " seed peers)";
        }
    }

    /// Tests only: called on each new slot's driver before it dials (the dial
    /// interval, a handle to the driver). It runs under m_mutex (connect_peer),
    /// so it must not call back into the broadcaster.
    using SlotConfigurator = std::function<void(ltc::coin::p2p::NodeP2P<BroadcasterConfig>&)>;
    void set_slot_configurator(SlotConfigurator f) { m_slot_configurator = std::move(f); }

    void stop()
    {
        m_running = false;
        m_maintenance_timer.cancel();
        m_peer_manager.stop();
        std::lock_guard<std::mutex> lock(m_mutex);
        // A slot still dialing is kept alive by its pending connect (slot_life):
        // stop its driver, so it never dials again. stop() runs on the
        // io_context's thread or after its loop has returned (each main runs
        // the ioc on its main thread and stops or destroys the broadcaster
        // after the loop), so the drivers' timers are touched without a post.
        for (auto& [key, peer] : m_peers)
            if (peer) peer->node_p2p.stop();
        m_peers.clear();
    }

    /// Broadcast full block to ALL handshaked peers in parallel (parent
    /// chain). A slot without a completed handshake (a dial in flight, or a
    /// peer that has not answered version/verack) is skipped and not
    /// counted: the block never reaches it.
    void submit_block(ltc::coin::BlockType& block)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        int sent = 0, failed = 0;
        for (auto& [key, peer] : m_peers) {
            if (!peer->node_p2p.is_handshake_complete())
                continue;
            try {
                peer->node_p2p.submit_block(block);
                m_peer_manager.record_broadcast_success(key);
                ++sent;
            } catch (const std::exception& e) {
                m_peer_manager.record_broadcast_failure(key);
                ++failed;
                LOG_DEBUG_COIND << "[" << m_symbol << "] Broadcast to "
                     << key << " failed: " << e.what();
            }
        }
        LOG_INFO << "[" << m_symbol << "] Block broadcast to "
                 << sent << "/" << (sent + failed) << " peers";
    }

    /// Broadcast raw block bytes to ALL handshaked peers (parent chain).
    /// Relay a raw block to every peer with a completed handshake: a slot
    /// without one (a dial in flight, or a peer that has not answered
    /// version/verack) is skipped and not counted. Returns the number of
    /// peers the block was successfully sent to (0 => NOT broadcast).
    /// Embedded aux backends rely on this count to honour the
    /// never-silent-drop invariant (#162): a found block that reached 0
    /// peers must surface as a failure.
    size_t submit_block_raw(const std::vector<unsigned char>& block_bytes)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        int sent = 0, failed = 0, no_handshake = 0;
        for (auto& [key, peer] : m_peers) {
            if (!peer->node_p2p.is_handshake_complete()) {
                ++no_handshake;
                continue;
            }
            try {
                peer->node_p2p.submit_block_raw(block_bytes);
                m_peer_manager.record_broadcast_success(key);
                ++sent;
            } catch (const std::exception& e) {
                m_peer_manager.record_broadcast_failure(key);
                ++failed;
                LOG_WARNING << "[" << m_symbol << "] Raw block relay to " << key
                            << " FAILED: " << e.what();
            }
        }
        if (sent + failed == 0) {
            LOG_WARNING << "[" << m_symbol << "] Raw block broadcast: NO PEERS to relay to ("
                        << m_peers.size() << " slot(s), " << no_handshake
                        << " without a handshake). Block (" << block_bytes.size()
                        << " bytes) NOT relayed.";
        } else {
            LOG_INFO << "[" << m_symbol << "] Raw block broadcast to "
                     << sent << "/" << (sent + failed) << " peers ("
                     << block_bytes.size() << " bytes)";
        }
        return static_cast<size_t>(sent);
    }

    /// Send inv announcement to ALL handshaked peers (merged chain relay).
    /// A slot without a completed handshake is skipped and not counted
    /// (the rule of the block sends above).
    void send_block_inv(const uint256& block_hash)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        int sent = 0;
        for (auto& [key, peer] : m_peers) {
            if (!peer->node_p2p.is_handshake_complete())
                continue;
            try {
                peer->node_p2p.send_block_inv(block_hash);
                m_peer_manager.record_broadcast_success(key);
                ++sent;
            } catch (...) {
                m_peer_manager.record_broadcast_failure(key);
            }
        }
        if (sent > 0) {
            LOG_INFO << "[" << m_symbol << "] Block inv sent to " << sent << " peers";
        }
    }

    /// How long a dropped peer's address is not dialed (Core discourages a
    /// peer it punished), and how many such addresses are kept (the oldest
    /// goes first).
    static constexpr std::chrono::hours DISCOURAGE_FOR{24};
    static constexpr size_t MAX_DISCOURAGED = 1000;

    /// Drop the peer `key`: it sent a tx whose scripts fail under the
    /// mandatory flags (Core MaybePunishNodeForTx). Its address is not dialed
    /// for DISCOURAGE_FOR (every dial goes through connect_peer), and it is
    /// disconnected if connected. Dropped again, an address goes to the back
    /// of the eviction order. Never the local daemon's slot; a peer the
    /// operator named (connect-only) is neither discouraged nor disconnected,
    /// only logged: Litecoin Core 0.21.4 MaybeDiscourageAndDisconnect
    /// (net_processing.cpp:4162-4166, a manual peer), Dogecoin Core 1.14.9
    /// SendRejectsAndCheckIfBanned (net_processing.cpp:2811-2814, an addnode
    /// peer). Call on the broadcaster's io_context.
    void drop_peer(const std::string& key)
    {
        if (m_local_daemon && m_local_daemon->to_string() == key)
            return;
        bool connected = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (manual_peer(key)) {
                LOG_WARNING << "[" << m_symbol << "] Not dropping manually connected peer " << key
                            << " (a tx it sent fails under the mandatory script flags)";
                return;
            }
            auto [it, fresh] = m_discouraged.insert_or_assign(key, std::chrono::steady_clock::now() + DISCOURAGE_FOR);
            if (!fresh)
                m_discouraged_order.erase(std::find(m_discouraged_order.begin(), m_discouraged_order.end(), key));
            m_discouraged_order.push_back(key);
            while (m_discouraged_order.size() > MAX_DISCOURAGED) {
                m_discouraged.erase(m_discouraged_order.front());
                m_discouraged_order.pop_front();
            }
            connected = m_peers.count(key) != 0;
        }
        if (connected)
            disconnect_peer(key);
    }

    /// Whether `key` is not dialed now (drop_peer, within DISCOURAGE_FOR).
    bool is_discouraged(const std::string& key) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return discouraged_locked(key);
    }

    /// The local daemon's slot key ("host:port") while that slot has
    /// completed a handshake (a daemon of this chain answered); nullopt with
    /// no local daemon configured, or before (or after) its handshake.
    std::optional<std::string> live_local_daemon_key() const
    {
        if (!m_local_daemon)
            return std::nullopt;
        const std::string key = m_local_daemon->to_string();
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_peers.find(key);
        if (it != m_peers.end() && it->second && it->second->node_p2p.is_handshake_complete())
            return key;
        return std::nullopt;
    }

    /// The coin peers this broadcaster uses (/api/coin_peers in-use sets):
    /// "connected", every slot now (the broadcaster makes outbound
    /// connections only); "pinned", the local daemon and the connect-only
    /// peers, connected or not.
    nlohmann::json peers_in_use() const
    {
        nlohmann::json connected = nlohmann::json::array();
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto& [key, peer] : m_peers)
                connected.push_back(key);
        }
        nlohmann::json pinned = nlohmann::json::array();
        if (m_local_daemon)
            pinned.push_back(m_local_daemon->to_string());
        for (const auto& addr : m_peer_manager.config().connect_only)
            pinned.push_back(addr.to_string());
        return nlohmann::json{{"connected", std::move(connected)}, {"pinned", std::move(pinned)}};
    }

    int connected_count() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return static_cast<int>(m_peers.size());
    }

    /// No slot still waits for its peer's answer to the ping after a won
    /// block (core/coin/won_block_drain.hpp). IO thread.
    bool won_blocks_settled() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const auto& [key, peer] : m_peers)
            if (peer && peer->node_p2p.won_block_waiting())
                return false;
        return true;
    }

    /// One line per slot that still waits, naming the block and the peer.
    /// IO thread.
    std::vector<std::string> won_block_wait_texts() const
    {
        std::vector<std::string> out;
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const auto& [key, peer] : m_peers)
            if (peer && peer->node_p2p.won_block_waiting())
                out.push_back(peer->node_p2p.won_block_wait_text());
        return out;
    }

    /// Return per-peer info JSON array (daemon-style getpeerinfo), each row
    /// with the peer manager's reputation fields (peer_reputation_json():
    /// protected, score, source, sent, success_pct) when it knows the peer.
    /// This broadcaster records every block/tx send into the peer manager,
    /// so sent / success_pct are measured, not defaults.
    nlohmann::json get_peer_info() const
    {
        // Taken before m_mutex: no lock is held across the two.
        const auto reputation = m_peer_manager.reputation_snapshot();
        std::lock_guard<std::mutex> lock(m_mutex);
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& [key, peer] : m_peers) {
            nlohmann::json row = {
                {"addr", key},
                {"version", peer->node_p2p.peer_version()},
                {"subver", peer->node_p2p.peer_subver()},
                {"services", peer->node_p2p.peer_services()},
                {"startingheight", peer->node_p2p.peer_start_height()},
                {"conntime", peer->node_p2p.peer_uptime_sec()},
                {"inbound", false},  // broadcaster only makes outbound connections
                {"connected", peer->node_p2p.peer_version() > 0}
            };
            if (auto it = reputation.find(key); it != reputation.end())
                row.update(it->second);
            arr.push_back(std::move(row));
        }
        return arr;
    }

    const std::string& symbol() const { return m_symbol; }

    /// D0.4 per-coin StatsProvider seam. Each coin's init wires this hook so
    /// the dashboard /api/node_topology can surface the embedded daemon's REAL
    /// synced flag + tip height for THAT coin -- read from the same handles
    /// debug.log uses. Unset = unknown: callers omit synced/tip rather than
    /// fabricate them. Generalizes the prior LTC/DOGE-only special-case so the
    /// per-coin stewards (BTC/DGB/DASH/BCH) light up their own coin by
    /// implementing this hook, not by editing the web wiring. Returns a JSON
    /// object {synced:bool, height:int} (either key optional), or null.
    using SyncStateFn = std::function<nlohmann::json()>;
    void set_sync_state_fn(SyncStateFn fn) { m_sync_state_fn = std::move(fn); }
    nlohmann::json sync_state() const
    {
        return m_sync_state_fn ? m_sync_state_fn() : nlohmann::json(nullptr);
    }

    /// Request a full block (MSG_MWEB_BLOCK) from all peers via getdata.
    /// Used after a chain reorg to re-fetch MWEB state for the new tip.
    void request_full_block(const uint256& block_hash)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        int sent = 0;
        for (auto& [key, peer] : m_peers) {
            try {
                peer->node_p2p.request_full_block(block_hash);
                ++sent;
            } catch (...) {}
        }
        if (sent > 0) {
            LOG_INFO << "[" << m_symbol << "] Full block requested from "
                     << sent << " peer(s): " << block_hash.GetHex().substr(0, 16) << "...";
        }
    }

    /// Request a full block from every peer with a completed handshake that
    /// advertises every bit of `services` (0: every peer), e.g. NODE_NETWORK
    /// for a block a pruned peer would drop us for asking.
    void request_full_block_peers(const uint256& block_hash, uint64_t services)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        int sent = 0;
        for (auto& [key, peer] : m_peers) {
            if (!peer || !peer->node_p2p.is_handshake_complete()
                || (peer->node_p2p.peer_services() & services) != services)
                continue;
            try {
                peer->node_p2p.request_full_block(block_hash);
                ++sent;
            } catch (...) {}
        }
        if (sent > 0) {
            LOG_INFO << "[" << m_symbol << "] Full block requested from "
                     << sent << " peer(s)" << (services ? " (NODE_NETWORK)" : "") << ": "
                     << block_hash.GetHex().substr(0, 16) << "...";
        } else if (services != 0) {
            // Nobody advertises the services: nothing was sent (the one-peer
            // paths fall back to any peer; this one must not). Once a minute.
            const auto now = std::chrono::steady_clock::now();
            if (m_no_service_peer_logged == std::chrono::steady_clock::time_point{}
                || now - m_no_service_peer_logged >= std::chrono::minutes(1)) {
                m_no_service_peer_logged = now;
                LOG_WARNING << "[" << m_symbol << "] No peer advertising services 0x" << std::hex
                            << services << std::dec << " to ask for block "
                            << block_hash.GetHex().substr(0, 16) << "... (" << m_peers.size()
                            << " peers): not requested";
            }
        }
    }

    /// Request a full block from ONE specific peer (for bootstrap pipeline).
    /// Uses round-robin index: peer_idx % (peers with a completed handshake)
    /// selects the target, so a slot that is still dialing never eats the
    /// request. Returns true if the request was sent, false if no peers available.
    bool request_full_block_targeted(const uint256& block_hash, size_t peer_idx)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<BroadcastPeer*> ready;
        ready.reserve(m_peers.size());
        for (auto& [key, peer] : m_peers)
            if (peer && peer->node_p2p.is_handshake_complete())
                ready.push_back(peer.get());
        if (ready.empty()) return false;
        try {
            ready[peer_idx % ready.size()]->node_p2p.request_full_block(block_hash);
            return true;
        } catch (...) {
            return false;
        }
    }

    /// Request a full block from the peer `peer_key` ("host:port", as the
    /// event callbacks name it). Returns false when that peer is gone or has
    /// not finished its handshake (the caller asks someone else).
    bool request_full_block_from(const std::string& peer_key, const uint256& block_hash)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_peers.find(peer_key);
        if (it == m_peers.end() || !it->second || !it->second->node_p2p.is_handshake_complete())
            return false;
        try {
            it->second->node_p2p.request_full_block(block_hash);
            return true;
        } catch (...) {
            return false;
        }
    }

    /// Number of connected peers (for bootstrap round-robin).
    size_t peer_count() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_peers.size();
    }

    /// Request a block via plain MSG_BLOCK (0x02) from all peers.
    /// Works for any block in the chain regardless of MWEB/witness support.
    void request_block_plain(const uint256& block_hash)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        int sent = 0;
        for (auto& [key, peer] : m_peers) {
            try {
                peer->node_p2p.request_block(block_hash);
                ++sent;
            } catch (...) {}
        }
        if (sent > 0) {
            LOG_INFO << "[" << m_symbol << "] Block (MSG_BLOCK) requested from "
                     << sent << " peer(s): " << block_hash.GetHex().substr(0, 16) << "...";
        }
    }

    /// Send getheaders to all connected peers using the supplied block locator.
    /// Used by the embedded node to request initial header sync after seeding genesis.
    void request_headers(const std::vector<uint256>& locator, const uint256& stop_hash)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        int sent = 0;
        for (auto& [key, peer] : m_peers) {
            try {
                // DOGE uses protocol 70015, LTC uses 70017
                uint32_t proto = (m_symbol == "DOGE" || m_symbol == "doge") ? 70015 : 70017;
                peer->node_p2p.send_getheaders(proto, locator, stop_hash);
                ++sent;
            } catch (const std::exception& e) {
                LOG_WARNING << "[" << m_symbol << "] getheaders to "
                            << key << " failed: " << e.what();
            }
        }
        LOG_INFO << "[" << m_symbol << "] getheaders sent to " << sent << " peer(s)"
                 << " locator_size=" << locator.size()
                 << (locator.empty() ? "" : " tip=" + locator.front().GetHex().substr(0, 16) + "...");
    }

    /// getheaders to ONE peer: the round-robin pick among peers with a
    /// completed handshake (peer_idx % count), or `peer_key` when it is one
    /// of them. Returns the peer asked ("" = none). For a long header sync
    /// whose answers would otherwise come from every peer.
    std::string request_headers_targeted(const std::vector<uint256>& locator, const uint256& stop_hash,
                                         size_t peer_idx, const std::string& peer_key = std::string())
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<std::pair<std::string, BroadcastPeer*>> ready;
        for (auto& [key, peer] : m_peers)
            if (peer && peer->node_p2p.is_handshake_complete())
                ready.emplace_back(key, peer.get());
        if (ready.empty())
            return {};
        size_t pick = peer_idx % ready.size();
        for (size_t i = 0; i < ready.size(); ++i)
            if (!peer_key.empty() && ready[i].first == peer_key)
                pick = i;
        try {
            const uint32_t proto = (m_symbol == "DOGE" || m_symbol == "doge") ? 70015 : 70017;
            ready[pick].second->node_p2p.send_getheaders(proto, locator, stop_hash);
            return ready[pick].first;
        } catch (const std::exception& e) {
            LOG_WARNING << "[" << m_symbol << "] getheaders to " << ready[pick].first
                        << " failed: " << e.what();
            return {};
        }
    }

    CoinPeerManager& peer_manager() { return m_peer_manager; }

private:
    /// Connect to a validated peer endpoint. The PeerEndpoint type guarantees
    /// the address is non-empty, parseable, and has a valid port — no runtime
    /// checks needed. Wire protocol still uses NetService internally.
    void connect_peer(const PeerEndpoint& endpoint)
    {
        auto key = endpoint.to_string();
        auto addr = endpoint.to_net_service();
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (discouraged_locked(key)) {
                LOG_DEBUG_COIND << "[" << m_symbol << "] connect_peer: " << key << " is discouraged (drop_peer)";
                return;
            }
            if (m_peers.count(key)) {
                LOG_DEBUG_COIND << "[" << m_symbol << "] connect_peer: already connected to " << key;
                return;
            }

            LOG_INFO << "[" << m_symbol << "] Connecting to P2P peer: " << key;
            // shared_ptr-owned so the fan-out slot's node_p2p (a by-value
            // core::INetwork subobject) can register an ALIASING strong ref via
            // set_lifetime BEFORE connect (see below). A unique_ptr slot leaves the
            // core dial guard a no-op -> a resolve/connect completion queued on the
            // ioc can run make_socket()'s dynamic_cast on a freed peer when this
            // slot is erased mid-dial (the #759-class dial-teardown UAF).
            auto peer = std::make_shared<BroadcastPeer>(
                &m_ioc, key, m_prefix, addr, m_symbol);

            // Arm the dial-lifetime guard on the fan-out slot's NodeP2P. node_p2p
            // is a value subobject of BroadcastPeer, so build an ALIASING shared_ptr
            // that shares `peer`'s control block but points at the node subobject:
            // locking it (as core::Client's async handler does) pins the WHOLE
            // BroadcastPeer alive, so an erase of this slot during a pending dial
            // drops only the owner -- the in-flight completion keeps it live until
            // make_socket runs on a valid vtable, then frees cleanly.
            std::shared_ptr<core::INetwork> slot_life(peer, &peer->node_p2p);
            peer->node_p2p.set_lifetime(slot_life);
            assert(peer->node_p2p.lifetime_armed()
                   && "merged coin-P2P fan-out slot dial lifetime failed to arm");

            // Wire addr callback for peer discovery (disabled on isolated networks)
            bool should_discover = m_peer_manager.discovery_enabled();
            if (should_discover) {
                peer->node_p2p.set_addr_callback(
                    [this](const std::vector<NetService>& addrs) {
                        if (!m_peer_manager.discovery_enabled()) return;
                        for (auto& a : addrs) {
                            m_peer_manager.add_discovered_peer(a);
                        }
                    });
            }

            // Wire coin_node events so received P2P data feeds upward
            auto peer_key = key;
            peer->coin_node.new_block.subscribe(
                [this, peer_key](const uint256& hash) {
                    LOG_DEBUG_COIND << "[" << m_symbol << "] Peer " << peer_key
                                   << " announced block " << hash.GetHex();
                    if (m_on_new_block)
                        m_on_new_block(peer_key, hash);
                });
            peer->coin_node.new_tx.subscribe(
                [this, peer_key](const ltc::coin::Transaction& tx) {
                    if (m_on_new_tx)
                        m_on_new_tx(peer_key, tx);
                });
            peer->coin_node.new_headers.subscribe(
                [this, peer_key](const std::vector<ltc::coin::BlockHeaderType>& hdrs) {
                    LOG_DEBUG_COIND << "[" << m_symbol << "] Peer " << peer_key
                                   << " sent " << hdrs.size() << " headers";
                    if (m_on_new_headers)
                        m_on_new_headers(peer_key, hdrs);
                });
            // The subscription lives in peer->coin_node, a member of *peer, so
            // the raw pointer is valid whenever the event fires.
            peer->coin_node.full_block.subscribe(
                [this, peer_key, p = peer.get()](const ltc::coin::BlockType& block) {
                    if (m_on_full_block_src)
                        m_on_full_block_src(peer_key, block, p->node_p2p.last_block_source());
                    else if (m_on_full_block)
                        m_on_full_block(peer_key, block);
                });

            // BIP 152: mempool for reconstruction, sendcmpct announcement,
            // the coin-side compact block hooks, headers-announcement fetch.
            peer->node_p2p.set_mempool(m_mempool);
            {
                size_t hb_now = 0;
                for (auto& [k, other] : m_peers)
                    if (other && other->node_p2p.cmpct_announce_hb()) ++hb_now;
                const bool hb = m_cmpct_hb_peers == 0 || hb_now < m_cmpct_hb_peers;
                peer->node_p2p.set_cmpct_announce(m_cmpct_announce_version, hb);
            }
            peer->node_p2p.set_fetch_announced_blocks(m_fetch_announced_blocks);
            // Read at call time, so hooks installed after start() still apply.
            peer->node_p2p.set_on_cmpct_block(
                [this, peer_key](const ltc::coin::CompactBlock& cb) {
                    return m_on_cmpct_block ? m_on_cmpct_block(peer_key, cb)
                                            : ltc::coin::CmpctAction::Reconstruct;
                });
            peer->node_p2p.set_on_cmpct_outcome(
                [this, peer_key](const uint256& hash, ltc::coin::CmpctOutcome outcome) {
                    if (m_on_cmpct_outcome)
                        m_on_cmpct_outcome(peer_key, hash, outcome);
                });

            // Wire peer height callback (for fast-sync scrypt skip)
            if (m_on_peer_height) {
                peer->node_p2p.set_on_peer_height(
                    [this](uint32_t h) { m_on_peer_height(h); });
            }

            // Wire AuxPoW raw headers parser (DOGE)
            if (m_raw_headers_parser) {
                peer->node_p2p.set_raw_headers_parser(m_raw_headers_parser);
                if (m_on_headers_truncated) {
                    peer->node_p2p.set_on_headers_truncated(
                        [this, peer_key](const std::vector<ltc::coin::BlockHeaderType>& hdrs, uint64_t count) {
                            m_on_headers_truncated(peer_key, hdrs, count);
                        });
                }
            }
            // Wire AuxPoW raw headers SINK (NMC) — carries the raw 'headers' bytes
            // (tagged with the peer key) so the AuxPoW proof survives to the chain.
            if (m_raw_headers_sink) {
                peer->node_p2p.set_raw_headers_sink(
                    [this, pk = key](const uint8_t* d, size_t n) {
                        m_raw_headers_sink(pk, d, n);
                    });
            }
            // Wire AuxPoW raw block parser (DOGE)
            if (m_block_log_quiet) {
                peer->node_p2p.set_block_log_quiet(m_block_log_quiet);
            }
            if (m_raw_block_parser) {
                peer->node_p2p.set_raw_block_parser(m_raw_block_parser);
            }

            // BIP 35: enable mempool request if UTXO is ready
            if (m_request_mempool) {
                peer->node_p2p.enable_mempool_request();
            }
            // The local daemon's txs are taken without a matching request
            // (its BIP35 answer can outrun the request set).
            if (m_local_daemon && *m_local_daemon == endpoint)
                peer->node_p2p.set_takes_unrequested_txs(true);

            if (m_slot_configurator)
                m_slot_configurator(peer->node_p2p);
            peer->node_p2p.connect(addr);

            // Send getaddr after connection for peer discovery
            if (should_discover) {
                // getaddr will be sent after verack in maintenance
            }

            m_peers[key] = std::move(peer);
        }
        m_peer_manager.notify_connected(key);
    }

    void disconnect_peer(const std::string& key)
    {
        LOG_INFO << "[" << m_symbol << "] Disconnecting P2P peer: " << key;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (auto it = m_peers.find(key); it != m_peers.end()) {
                // A pending connect keeps the slot alive (slot_life): its
                // driver is stopped so it never dials again.
                if (it->second) it->second->node_p2p.stop();
                m_peers.erase(it);
            }
        }
        m_peer_manager.notify_disconnected(key);
    }

    void schedule_maintenance()
    {
        m_maintenance_timer.expires_after(std::chrono::seconds(5));
        m_maintenance_timer.async_wait([this](const boost::system::error_code& ec) {
            if (ec || !m_running) return;
            schedule_maintenance();
            try {
                do_maintenance();
            } catch (const std::exception& e) {
                LOG_WARNING << "[" << m_symbol << "] Broadcaster maintenance error: " << e.what();
            }
        });
    }

    void do_maintenance()
    {
        // Isolated networks: skip all discovery/connection logic
        if (m_peer_manager.config().disable_discovery) return;

        // 1. Get set of currently connected keys
        std::set<std::string> connected;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto& [k, _] : m_peers) {
                connected.insert(k);
            }
        }

        // 2. Ask peer manager for more peers to connect
        auto to_connect = m_peer_manager.get_peers_to_connect(connected);

        for (auto& addr : to_connect) {
            connect_peer(addr);
        }

        // 3. Prune dead peers
        m_peer_manager.prune_dead_peers();

        // 4. Emergency refresh if below min
        if (m_peer_manager.needs_emergency_refresh(
                static_cast<int>(connected.size()))) {
            LOG_WARNING << "[" << m_symbol << "] Emergency peer refresh triggered, connected=" << connected.size();
            m_peer_manager.arm_emergency_fallbacks();
        } else {
            m_peer_manager.clear_emergency_state();
        }

        // Periodic status log (every 12 maintenance cycles = 60s)
        static int s_maint_count = 0;
        if (++s_maint_count % 12 == 0) {
            LOG_INFO << "[" << m_symbol << "] Broadcaster status: connected=" << connected.size()
                     << " to_connect=" << to_connect.size();
        }
    }

    boost::asio::io_context& m_ioc;
    std::string m_symbol;
    SyncStateFn m_sync_state_fn;  // D0.4 per-coin stats seam (optional)
    std::vector<std::byte> m_prefix;
    std::optional<PeerEndpoint> m_local_daemon;  // nullopt = seed-only mode
    CoinPeerManager m_peer_manager;
    boost::asio::steady_timer m_maintenance_timer;

    mutable std::mutex m_mutex;
    std::map<std::string, std::shared_ptr<BroadcastPeer>> m_peers;
    bool m_running{true};
    // Addresses not dialed until their time (drop_peer; m_mutex), oldest first.
    std::map<std::string, std::chrono::steady_clock::time_point> m_discouraged;
    std::deque<std::string> m_discouraged_order;

    // A peer the operator named (PeerManagerConfig::connect_only).
    bool manual_peer(const std::string& key) const
    {
        for (const auto& addr : m_peer_manager.config().connect_only)
            if (auto ep = PeerEndpoint::from(addr); ep && ep->to_string() == key)
                return true;
        return false;
    }

    bool discouraged_locked(const std::string& key) const
    {
        auto it = m_discouraged.find(key);
        return it != m_discouraged.end() && std::chrono::steady_clock::now() < it->second;
    }

    BlockCallback        m_on_new_block;
    TxCallback           m_on_new_tx;
    HeadersCallback      m_on_new_headers;
    TruncatedHeadersCallback m_on_headers_truncated;
    FullBlockCallback    m_on_full_block;
    FullBlockSourceCallback m_on_full_block_src;
    CmpctBlockCallback   m_on_cmpct_block;
    CmpctOutcomeCallback m_on_cmpct_outcome;
    ltc::coin::Mempool*  m_mempool{nullptr};       // compact block reconstruction
    uint64_t             m_cmpct_announce_version{2};
    uint32_t             m_cmpct_hb_peers{0};      // 0 = every connection asks for HB
    bool                 m_fetch_announced_blocks{true};
    std::chrono::steady_clock::time_point m_no_service_peer_logged{};  // request_full_block_peers, under m_mutex
    PeerHeightCallback   m_on_peer_height;
    RawHeadersParser     m_raw_headers_parser;
    RawHeadersSink       m_raw_headers_sink;        // NMC AuxPoW header-feed (optional)
    RawBlockParser       m_raw_block_parser;
    SlotConfigurator     m_slot_configurator;
    BlockLogQuiet        m_block_log_quiet;
    bool                 m_request_mempool{false};  // BIP 35 mempool sync
};

} // namespace merged
} // namespace c2pool