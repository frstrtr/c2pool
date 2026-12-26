// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// coin_peer_pool_p2p.hpp -- one pooled DGB coin peer (the shared
// btc::coin::BasicNodeP2PPoolPeer over dgb::coin::p2p::NodeP2P, which is pooled
// once the pool's fetch filter is set: the pool asks for headers and bodies),
// and CoinPool, the pool main_dgb runs: its host over the DGB header chain,
// its pins (the --coin-daemon digibyted, a hostname resolved on the
// io_context), its 3 s poll, and what the rest of the node asks of the coin
// side (the won-block relay, a handshaked peer, the dashboard rows).
//
// Threads: everything but live_count(), is_handshake_complete(), rows(),
// caught_up() and tip_height() runs on the io_context thread (stop() also
// after it stopped); those five run on any thread: live_count() and rows()
// under the pool's lock, so stop() never frees the pool under them, the
// others on values the io thread stores.

#include "coin_peer_manager.hpp"
#include "coin_peer_pool.hpp"
#include "header_chain.hpp"
#include "header_ingest.hpp"
#include "node_interface.hpp"
#include "p2p_node.hpp"

#include <impl/btc/coin/basic_coin_peer_pool_p2p.hpp>

#include <core/log.hpp>
#include <core/netaddress.hpp>
#include <core/timer.hpp>

#include <boost/asio.hpp>

#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace dgb::coin {

/// One pooled DGB coin peer: the shared NodeP2P adapter over the DGB driver.
template <typename ConfigT>
using DgbPoolPeer = btc::coin::BasicNodeP2PPoolPeer<DgbPoolCoin, ConfigT, p2p::NodeP2P,
                                                    dgb::interfaces::Node>;

/// What CoinPool is built from.
template <typename ConfigT>
struct CoinPoolWiring {
    boost::asio::io_context* ioc = nullptr;
    ConfigT* config = nullptr;
    c2pool::dgb::HeaderChain* chain = nullptr;
    uint256 genesis;                                 // block 0 (not stored by the chain)
    std::shared_ptr<c2pool::dgb::ForkBuffer> fork;   // the ingest's kept fork branch
    // The coin node's events: headers (header ingest), transactions (mempool
    // ingest), block bodies (the UTXO accrual), announcements.
    dgb::interfaces::Node* node = nullptr;
    // Pins: dialed whenever they hold no slot, outside the target, never
    // rotated out. An address is used as given; a hostname is resolved on
    // the io_context (pin_to_resolve).
    std::vector<NetService> pins;
    std::optional<NetService> pin_to_resolve;
    bool pins_only = false;                          // no candidates from the manager
    DgbCoinPeerManager* manager = nullptr;           // optional
    size_t target = btc::coin::kCoinPoolTargetPeers;
    std::string tag = "[DGB]";
    // A slot left the pool (its header score goes with it).
    std::function<void(const std::string& key)> on_peer_gone;
    // Tests: the dial, the candidates (in the manager's place) and the clock.
    std::function<std::unique_ptr<PoolPeer>(const NetService&, PoolPeerHooks)> dial;
    std::function<std::vector<PeerEndpoint>(const std::set<std::string>&)> candidates;
    std::function<CoinPeerPoolHost::Clock::time_point()> now;
};

template <typename ConfigT>
class CoinPool {
public:
    /// A hostname pin: resolved again every kPinRetrySec until it resolves,
    /// then every kPinRefreshSec.
    static constexpr int kPinRetrySec = 30;
    static constexpr int kPinRefreshSec = 600;

    explicit CoinPool(CoinPoolWiring<ConfigT> w)
        : m_w(std::move(w)), m_pins(std::make_shared<std::vector<NetService>>(m_w.pins))
    {
    }

    CoinPool(const CoinPool&) = delete;
    CoinPool& operator=(const CoinPool&) = delete;
    ~CoinPool() { stop(); }

    /// Build the pool, dial now, poll every kCoinPoolPollSec (io thread).
    void start()
    {
        {
            auto pool = std::make_unique<CoinPeerPool>(make_host(), m_w.target, m_w.tag);
            std::lock_guard<std::mutex> lock(m_read_mu);
            m_pool = std::move(pool);
        }
        if (m_w.pin_to_resolve && m_w.ioc)
            start_pin_resolution(*m_w.pin_to_resolve);
        m_pool->tick();
        observe_pins();
        observe_tip();
        if (m_w.ioc) {
            m_poll_timer = std::make_unique<core::Timer>(m_w.ioc, /*repeat=*/true);
            m_poll_timer->start(btc::coin::kCoinPoolPollSec, [this]() { poll(); });
        }
    }

    /// The 3 s poll (io thread; the timer's, and tests').
    void poll()
    {
        if (!m_pool)
            return;
        m_pool->poll();
        observe_pins();
        observe_tip();
    }

    /// Every slot dropped, no further dial (io thread, or after the
    /// io_context stopped). The adapter stops each driver, so a connect
    /// still pending is closed unused.
    void stop()
    {
        *m_alive = false;
        if (m_poll_timer)
            m_poll_timer->stop();
        if (m_pin_timer)
            m_pin_timer->stop();
        std::unique_ptr<CoinPeerPool> gone;
        {
            std::lock_guard<std::mutex> lock(m_read_mu);
            gone = std::move(m_pool);
        }
        gone.reset();   // no reader holds it: they read it under the lock
    }

    /// The won-block relay (make_io_relay, io thread): the block to every
    /// handshaked pooled peer. Returns the number of peers it was written to.
    size_t submit_block_p2p_raw(const std::vector<unsigned char>& block_bytes)
    {
        if (!m_pool)
            return 0;
        size_t n = 0;
        try {
            n = m_pool->broadcast_block(block_bytes);
        } catch (const std::exception& e) {
            LOG_ERROR << m_w.tag << " won block: coin peer pool relay threw: " << e.what();
        }
        if (n == 0)
            LOG_ERROR << m_w.tag << " won block reached NO pooled coin peer (" << block_bytes.size()
                      << " bytes); only the submitblock leg carries it";
        return n;
    }

    /// No pooled peer still owes the answer to the ping after a won block
    /// (io thread; core/coin/won_block_drain.hpp). True once stop() dropped
    /// the pool.
    bool won_blocks_settled() const { return !m_pool || m_pool->won_blocks_settled(); }
    /// One line per pooled peer that still owes it, naming the block and the
    /// peer (io thread).
    std::vector<std::string> won_block_wait_texts() const
    {
        return m_pool ? m_pool->won_block_wait_texts() : std::vector<std::string>{};
    }

    /// Pooled peers with a completed handshake at the last tick (any thread).
    size_t live_count() const
    {
        std::lock_guard<std::mutex> lock(m_read_mu);
        return m_pool ? m_pool->live_count() : 0;
    }
    /// The coin side's handshake (the work gate, the forced-won readiness;
    /// any thread, as of the last tick): with a pin, a pin's (the operator's
    /// digibyted: losing it holds work, as before the pool, while public
    /// peers keep the header chain); without one, any pooled peer's.
    bool is_handshake_complete() const
    {
        return m_has_pin ? m_pin_live.load(std::memory_order_relaxed) : live_count() > 0;
    }
    /// A pin had a completed handshake at the last tick (any thread).
    bool pin_handshaked() const { return m_pin_live.load(std::memory_order_relaxed); }
    /// The pins as resolved (io thread; tests).
    std::vector<NetService> pins() const { return *m_pins; }
    /// The dashboard rows at the last tick (any thread).
    std::vector<btc::coin::CoinPeerRow> rows() const
    {
        std::lock_guard<std::mutex> lock(m_read_mu);
        return m_pool ? m_pool->rows() : std::vector<btc::coin::CoinPeerRow>{};
    }

    /// The peer whose headers the ingest reads now (HeaderIngestOptions::peer;
    /// io thread, inside the pool's headers delivery).
    const std::string& current_peer() const { return m_current_peer; }

    /// A pinned peer (the operator's digibyted): kept when it misbehaves.
    bool is_pin(const std::string& key) const
    {
        for (const auto& ep : pinned_endpoints(*m_pins))
            if (ep.to_string() == key)
                return true;
        return false;
    }

    /// Drop the slot `key` (a peer that misbehaved; io thread).
    bool drop_peer(const std::string& key, const char* why) { return m_pool && m_pool->drop_peer(key, why); }

    /// Header sync caught up: a peer at our height had no headers after our
    /// tip, or the last batch the pool passed on was not a full one (any
    /// thread).
    bool caught_up() const { return m_caught_up.load(std::memory_order_relaxed); }

    /// The header chain's tip height at the last tick or headers batch (any
    /// thread: the chain itself is the io thread's); none while it is empty.
    std::optional<uint32_t> tip_height() const
    {
        const int64_t h = m_tip_height.load(std::memory_order_relaxed);
        if (h < 0)
            return std::nullopt;
        return static_cast<uint32_t>(h);
    }

    /// The pool (tests, diagnostics).
    CoinPeerPool* pool() { return m_pool.get(); }

private:
    /// A pin among the handshaked peers of the last tick (io thread).
    void observe_pins()
    {
        bool live = false;
        for (const auto& r : rows())
            live = live || is_pin(r.addr);
        m_pin_live.store(live, std::memory_order_relaxed);
    }

    /// The header tip for the any-thread readers (io thread).
    void observe_tip()
    {
        const auto t = m_w.chain ? m_w.chain->tip_height() : std::nullopt;
        m_tip_height.store(t ? static_cast<int64_t>(*t) : -1, std::memory_order_relaxed);
    }

    CoinPeerPoolHost make_host()
    {
        CoinPeerPoolHost h;
        auto* ioc = m_w.ioc;
        auto* config = m_w.config;
        auto* manager = m_w.manager;
        auto pins = m_pins;
        const std::string tag = m_w.tag;
        h.dial = m_w.dial ? m_w.dial
                          : [ioc, config, manager, pins](const NetService& addr, PoolPeerHooks hooks)
                                -> std::unique_ptr<PoolPeer> {
            const bool pin = [&] {
                for (const auto& p : *pins)
                    if (p.to_string() == addr.to_string())
                        return true;
                return false;
            }();
            auto configure = [manager, pin](p2p::NodeP2P<ConfigT>& d) {
                // BIP 35 only to the operator's own digibyted (a public peer
                // drops a mempool request it did not grant); a won block to
                // it in full (the driver answers a compact block's getdata
                // once per connection only).
                if (pin) {
                    d.enable_mempool_request();
                    d.set_full_block_relay(true);
                }
                if (manager)
                    d.set_addr_callback([manager, drv = &d](const std::vector<NetService>& addrs) {
                        const std::string source = drv->target_address().address();
                        for (const auto& a : addrs)
                            manager->add_discovered_peer(a, source);
                    });
            };
            return std::make_unique<DgbPoolPeer<ConfigT>>(ioc, config, addr, std::move(hooks),
                                                          "DGB-CoinP2P " + addr.to_string(), configure);
        };
        h.pinned_peers = [pins]() { return pinned_endpoints(*pins); };
        // The manager's peers (or the test's), none in pins-only mode; deep
        // enough for the pool's one slot per network group.
        std::function<std::vector<PeerEndpoint>(const std::set<std::string>&)> source = m_w.candidates;
        if (!source && manager)
            source = [manager](const std::set<std::string>& ex) {
                return manager->get_peers_to_connect(ex, btc::coin::kCoinPoolCandidateDepth);
            };
        h.candidates = [pins_only = m_w.pins_only, source](const std::set<std::string>& exclude) {
            return pool_candidates(exclude, pins_only, source);
        };
        auto gone = m_w.on_peer_gone;
        if (manager) {
            h.connected = [manager](const std::string& k) { manager->notify_connected(k); };
            h.disconnected = [manager, gone](const std::string& k) {
                manager->notify_disconnected(k);
                if (gone)
                    gone(k);
            };
            h.dial_failed = [manager, gone](const std::string& k) {
                manager->notify_dial_failed(k);
                if (gone)
                    gone(k);
            };
        } else if (gone) {
            h.disconnected = gone;
            h.dial_failed = gone;
        }
        auto* chain = m_w.chain;
        auto fork = m_w.fork;
        const uint256 genesis = m_w.genesis;
        h.has_header = [chain, fork, genesis](const uint256& hash) {
            return pool_has_header(*chain, fork.get(), genesis, hash);
        };
        h.locator = [chain, fork, genesis]() {
            return c2pool::dgb::getheaders_locator(*chain, genesis, fork.get());
        };
        h.height = [chain]() { return chain->tip_height().value_or(0); };
        h.header_height = [chain](const uint256& hash) { return pool_header_height(*chain, hash); };
        h.tip = [chain]() {
            const auto t = chain->tip_hash();
            return t ? c2pool::dgb::wire_hash(*t) : uint256();
        };
        h.caught_up = [this]() { return caught_up(); };
        h.on_empty_headers = [this, tag]() {
            if (!caught_up())
                LOG_INFO << tag << " coin header sync caught up (a coin peer has no headers after our tip)";
            m_caught_up.store(true, std::memory_order_relaxed);
        };
        h.body_valid = [](const BlockType& b) { return block_body_matches_header(b); };
        auto* node = m_w.node;
        // The sender is set for the ingest (current_peer) while it reads the
        // batch: a misbehaving peer is scored, and dropped, on its own.
        h.on_headers_from = [this, node](const std::string& key, const std::vector<BlockHeaderType>& hs) {
            m_caught_up.store(hs.size() < btc::coin::kCoinPoolFullHeadersBatch, std::memory_order_relaxed);
            m_current_peer = key;
            node->new_headers.happened(hs);
            m_current_peer.clear();
            observe_tip();
        };
        h.on_block_announced = [node](const uint256& hash) { node->new_block.happened(hash); };
        h.on_tx = [node](const Transaction& tx) { node->new_tx.happened(tx); };
        h.on_full_block = [node](const BlockType& b) { node->full_block.happened(b); };
        if (m_w.now)
            h.now = m_w.now;
        return h;
    }

    void start_pin_resolution(const NetService& peer)
    {
        resolve_pin(peer);
        m_pin_timer = std::make_unique<core::Timer>(m_w.ioc, /*repeat=*/true);
        m_pin_timer->start(kPinRetrySec, [this, peer]() {
            const auto t = std::chrono::steady_clock::now();
            if (m_pins->empty() || t - m_pin_resolved_at >= std::chrono::seconds(kPinRefreshSec))
                resolve_pin(peer);
        });
    }

    /// The pin's address: the first it resolves to, IPv4 first (one
    /// digibyted, one slot); kept as it was when it does not resolve.
    void resolve_pin(const NetService& peer)
    {
        auto resolver = std::make_shared<boost::asio::ip::tcp::resolver>(*m_w.ioc);
        std::weak_ptr<bool> alive = m_alive;
        resolver->async_resolve(peer.address(), std::to_string(peer.port()),
            [this, alive, resolver, peer](const boost::system::error_code& ec,
                                          boost::asio::ip::tcp::resolver::results_type results) {
                const auto a = alive.lock();
                if (!a || !*a)
                    return;
                std::vector<NetService> v4, v6;
                if (!ec)
                    for (const auto& e : results) {
                        const auto ad = e.endpoint().address();
                        NetService ns(ad.to_string(), peer.port());
                        if (!PeerEndpoint::from(ns))
                            continue;
                        auto& out = ad.is_v4() ? v4 : v6;
                        bool dup = false;
                        for (const auto& x : out)
                            dup = dup || x.to_string() == ns.to_string();
                        if (!dup)
                            out.push_back(ns);
                    }
                v4.insert(v4.end(), v6.begin(), v6.end());
                if (v4.empty()) {
                    LOG_WARNING << m_w.tag << " coin peer pool: pin " << peer.to_string() << " did not resolve"
                                << (ec ? " (" + ec.message() + ")" : std::string());
                    return;
                }
                if (m_pins->empty() || m_pins->front().to_string() != v4.front().to_string())
                    LOG_INFO << m_w.tag << " coin peer pool: pin " << peer.to_string() << " is "
                             << v4.front().to_string();
                *m_pins = {v4.front()};
                if (m_w.manager)
                    m_w.manager->set_local_node(v4.front());   // protected: never penalised
                m_pin_resolved_at = std::chrono::steady_clock::now();
            });
    }

    CoinPoolWiring<ConfigT> m_w;
    std::shared_ptr<std::vector<NetService>> m_pins;
    // Set and cleared under m_read_mu (the any-thread readers take it); the
    // io thread uses it without.
    mutable std::mutex m_read_mu;
    std::unique_ptr<CoinPeerPool> m_pool;
    std::unique_ptr<core::Timer> m_poll_timer;
    std::unique_ptr<core::Timer> m_pin_timer;
    std::chrono::steady_clock::time_point m_pin_resolved_at{};
    std::shared_ptr<bool> m_alive = std::make_shared<bool>(true);
    std::string m_current_peer;
    std::atomic<bool> m_caught_up{false};
    std::atomic<int64_t> m_tip_height{-1};   // observe_tip(); -1: no header
    const bool m_has_pin = !m_w.pins.empty() || m_w.pin_to_resolve.has_value();
    std::atomic<bool> m_pin_live{false};
};

/// The DGB lane's /api/coin_peers in-use sets (any thread):
///   "connected": the pool's rows (CoinPool::rows(), its slots at the last
///   tick);
///   "pinned": `pin`, the --coin-daemon text as given, and every protected
///   local node of `manager` (DgbCoinPeerManager::protected_peer_keys()):
///   the pin by IP, a host-name pin as each IP CoinPool::resolve_pin()
///   registered, and a protected pin loaded from the peer file.
/// The feed is the manager's tried set, so the manager's view of the pin is
/// the one that matches its entries.
inline nlohmann::json coin_peers_in_use(const std::vector<btc::coin::CoinPeerRow>& rows,
                                        const DgbCoinPeerManager* manager, const std::string& pin)
{
    nlohmann::json connected = nlohmann::json::array();
    for (const auto& row : rows)
        connected.push_back(row.addr);
    nlohmann::json pinned = nlohmann::json::array();
    if (!pin.empty())
        pinned.push_back(pin);
    if (manager)
        for (const auto& key : manager->protected_peer_keys())
            pinned.push_back(key);
    return nlohmann::json{{"dgb", {{"connected", std::move(connected)}, {"pinned", std::move(pinned)}}}};
}

} // namespace dgb::coin
