// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Multi-peer manager for coin daemon P2P connections.
/// Handles peer discovery (getpeerinfo bootstrap + addr crawl),
/// scoring, exponential backoff, capacity gating, and protected local node.
/// Follows Python p2pool broadcaster design (chain-agnostic).

#include <core/http_get_bounded.hpp>
#include <string>
#include <map>
#include <set>
#include <vector>
#include <mutex>
#include <chrono>
#include <functional>
#include <fstream>
#include <cmath>
#include <random>
#include <algorithm>
#include <cctype>
#include <array>
#include <sstream>

#include <thread>

#include <boost/asio.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <nlohmann/json.hpp>
#include <core/log.hpp>
#include <core/filesystem.hpp>
#include <core/netaddress.hpp>
#include <core/dns_seeder.hpp>
#include <core/coin_addrman.hpp>

namespace c2pool {
namespace merged {

// ─── Network group for Sybil resistance ─────────────────────────────────────
// IPv4: /16 prefix (first two octets, e.g. "192.168")
// IPv6: /32 prefix (first 4 bytes hex)
// Unresolvable: the full IP string as its own group
inline std::string get_network_group(const std::string& ip)
{
    // Try IPv4: "a.b.c.d" → "a.b"
    boost::system::error_code ec;
    auto addr = boost::asio::ip::make_address(ip, ec);
    if (!ec) {
        if (addr.is_v4()) {
            auto bytes = addr.to_v4().to_bytes();
            return std::to_string(bytes[0]) + "." + std::to_string(bytes[1]);
        }
        if (addr.is_v6()) {
            auto v6 = addr.to_v6();
            if (v6.is_v4_mapped()) {
                auto v4 = boost::asio::ip::make_address_v4(
                    boost::asio::ip::v4_mapped, v6).to_bytes();
                return std::to_string(v4[0]) + "." + std::to_string(v4[1]);
            }
            // /32 prefix: first 4 bytes
            auto bytes = v6.to_bytes();
            char buf[12];
            std::snprintf(buf, sizeof(buf), "%02x%02x:%02x%02x",
                          bytes[0], bytes[1], bytes[2], bytes[3]);
            return std::string(buf);
        }
    }
    return ip; // fallback: treat entire IP as unique group
}

// ─── Peer info tracked per endpoint ──────────────────────────────────────────
struct PeerInfo
{
    enum class Source { coind, addr_crawl, manual, dns_seed, fixed_seed };

    NetService          address;
    AddrClass           addr_class{AddrClass::invalid}; // cached classification (Bitcoin Core style)
    int                 score{0};
    Source              source{Source::coind};
    bool                is_protected{false};    // local daemon node — never drop
    bool                in_tried{false};        // successfully connected at least once
    std::string         network_group;          // /16 IPv4 or /32 IPv6 group

    // Timing
    std::chrono::steady_clock::time_point first_seen;
    std::chrono::steady_clock::time_point last_seen;
    std::chrono::steady_clock::time_point last_attempt;

    // Backoff state
    int                 backoff_sec{30};
    int                 attempt_count{0};
    int                 max_attempts{10};

    // Stats
    int                 broadcast_successes{0};
    int                 broadcast_failures{0};
    int                 connection_successes{0};
    int                 blocks_relayed{0};

    std::string key() const { return address.to_string(); }

    void record_success()
    {
        ++broadcast_successes;
        ++blocks_relayed;
        score += 10;
    }

    void record_failure()
    {
        ++broadcast_failures;
        score -= 5;
    }

    void record_connected()
    {
        ++connection_successes;
        backoff_sec = 30; // reset backoff
        attempt_count = 0;
        score += 10;
        in_tried = true;
        last_seen = std::chrono::steady_clock::now();
    }

    void record_disconnected()
    {
        ++attempt_count;
        backoff_sec = std::min(backoff_sec * 2, is_protected ? 600 : 3600);
    }

    bool can_retry() const
    {
        if (is_protected) return true;
        if (attempt_count >= max_attempts) return false;
        auto elapsed = std::chrono::steady_clock::now() - last_attempt;
        return elapsed >= std::chrono::seconds(backoff_sec);
    }

    int compute_score() const
    {
        if (is_protected) return 999999;

        int s = score;

        // Source bonus
        if (source == Source::addr_crawl) s += 50;
        else if (source == Source::coind) s -= 20;

        // Broadcast success rate
        int total = broadcast_successes + broadcast_failures;
        if (total > 0) {
            s += static_cast<int>(100.0 * broadcast_successes / total);
        }

        // Age modifiers
        auto age = std::chrono::steady_clock::now() - first_seen;
        auto hours = std::chrono::duration_cast<std::chrono::hours>(age).count();
        if (hours < 1) s += 50;
        else if (hours > 24) s -= 50;
        else if (hours > 6) s -= 20;

        // Block relay activity
        if (blocks_relayed > 10) s += 30;
        else if (blocks_relayed > 5) s += 20;
        else if (blocks_relayed > 0) s += 10;

        // Connection stability
        if (connection_successes > 0) {
            auto uptime = std::chrono::steady_clock::now() - last_seen;
            if (std::chrono::duration_cast<std::chrono::hours>(uptime).count() < 1)
                s += 20;
        }

        return s;
    }
};

// ─── Broadcaster reputation for the dashboard (#2602) ────────────────────────
inline const char* peer_source_name(PeerInfo::Source s)
{
    switch (s) {
    case PeerInfo::Source::coind:      return "coind";
    case PeerInfo::Source::addr_crawl: return "addr_crawl";
    case PeerInfo::Source::manual:     return "manual";
    case PeerInfo::Source::dns_seed:   return "dns_seed";
    case PeerInfo::Source::fixed_seed: return "fixed_seed";
    }
    return "unknown";
}

/// The reputation fields of one coin peer row on /broadcaster_status and
/// /merged_broadcaster_status. Display only; nothing here feeds peer
/// selection. "protected": the configured local daemon; such a peer has no
/// "score" (compute_score() returns a 999999 sentinel for it). "sent":
/// block/tx sends recorded for the peer (successes + failures, kept in the
/// peer db, so it survives a restart). "success_pct": successes / sent, one
/// decimal, only when sent > 0. No field carries an address.
inline nlohmann::json peer_reputation_json(const PeerInfo& p)
{
    nlohmann::json r = nlohmann::json::object();
    r["protected"] = p.is_protected;
    if (!p.is_protected)
        r["score"] = p.compute_score();
    r["source"] = peer_source_name(p.source);
    const int sent = p.broadcast_successes + p.broadcast_failures;
    r["sent"] = sent;
    if (sent > 0)
        r["success_pct"] = std::round(1000.0 * p.broadcast_successes / sent) / 10.0;
    return r;
}

// ─── Peer manager configuration ──────────────────────────────────────────────
struct PeerManagerConfig
{
    int         max_peers{20};
    int         min_peers{5};
    int         max_concurrent_connections{3};
    int         max_connections_per_cycle{5};
    int         base_backoff_sec{30};
    int         max_backoff_sec{3600};
    int         max_connection_attempts{10};
    int         refresh_interval_sec{1800};     // 30 min for parent, 300 for merged
    int         peer_db_save_interval_sec{300};
    int         maintenance_interval_sec{5};
    bool        is_merged{false};               // merged chain uses inv instead of full block
    bool        disable_discovery{false};       // isolated network — only connect to specified peers
    std::set<uint16_t> valid_ports;             // only connect to peers on known ports
    /// Core's -connect: dial these peers and no other. No peer DB, no
    /// anchors, no DNS / fixed / HTTP seeds, no getpeerinfo, no addr gossip,
    /// no emergency re-arm; a lost peer is dialed again (with backoff).
    /// Empty: the normal peer manager.
    std::vector<NetService> connect_only;

    // Hardening: network group limits (Sybil resistance)
    int         max_peers_per_group{4};         // max peers from same /16 (IPv4) or /32 (IPv6)
    int         max_new_peers_per_group{3};     // stricter limit for unverified (new) peers
    int         anchor_count{2};                // number of anchor connections to persist
};

// ─── CoinPeerManager ─────────────────────────────────────────────────────────
class CoinPeerManager
{
public:
    using GetPeerInfoFn = std::function<std::vector<NetService>()>;

    CoinPeerManager(boost::asio::io_context& ioc,
                    const std::string& symbol,
                    const std::string& data_dir,
                    const PeerManagerConfig& config)
        : m_ioc(ioc)
        , m_symbol(symbol)
        , m_data_dir(data_dir)
        , m_config(config)
        , m_refresh_timer(ioc)
        , m_save_timer(ioc)
        , m_maintenance_timer(ioc)
        , m_fixed_seed_timer(ioc)
        , m_http_seed_timer(ioc)
        , m_emergency_timer(ioc)
        , m_dns_resolver(ioc)
    {
    }

    ~CoinPeerManager() { stop(); }

    /// Set callback to get peers from daemon via RPC getpeerinfo.
    void set_getpeerinfo_fn(GetPeerInfoFn fn) { m_getpeerinfo_fn = std::move(fn); }

    /// Register the protected local daemon node. Score=999999, never dropped.
    /// Returns true if the address is valid and was registered, false if rejected.
    /// Allows local/private addresses (the daemon IS local), but rejects
    /// empty/unparseable hosts via PeerEndpoint validation.
    bool set_local_node(const NetService& addr)
    {
        auto ep = PeerEndpoint::from(addr);
        if (!ep) {
            LOG_WARNING << "[" << m_symbol
                       << "] Rejected invalid local node address: " << addr.to_string();
            return false;
        }

        std::lock_guard<std::mutex> lock(m_mutex);
        auto key = ep->to_string();
        auto& peer = m_peers[key];
        peer.address = ep->to_net_service();
        peer.addr_class = ep->addr_class();
        peer.score = 999999;
        peer.is_protected = true;
        peer.source = PeerInfo::Source::manual;
        peer.first_seen = std::chrono::steady_clock::now();
        peer.last_seen = std::chrono::steady_clock::now();
        peer.max_attempts = 999999; // never give up
        m_local_node_key = key;
        LOG_INFO << "[" << m_symbol << "] Protected local node: " << key
                 << " (class=" << static_cast<int>(ep->addr_class()) << ")";
        return true;
    }

    /// Set DNS seeds for this chain. Call before start().
    void set_dns_seeds(std::vector<c2pool::dns::DnsSeed> seeds)
    {
        m_dns_seeds = std::move(seeds);
    }

    /// Set hardcoded fixed seeds (fallback if DNS fails). Call before start().
    void set_fixed_seeds(std::vector<NetService> seeds)
    {
        m_fixed_seeds = std::move(seeds);
    }

    /// Set c2pool seed node URLs for HTTP peer discovery fallback.
    /// When DNS seeds return 0 peers, these nodes are queried via
    /// GET /api/coin_peers to bootstrap peer addresses.
    /// Format: {"host:port", ...} (HTTP, no path needed)
    void set_http_peer_seeds(std::vector<std::pair<std::string, uint16_t>> seeds)
    {
        m_http_peer_seeds = std::move(seeds);
    }

    /// PeerManagerConfig::connect_only is set.
    bool connect_only() const { return !m_config.connect_only.empty(); }

    /// Start peer management (bootstrap + periodic refresh + maintenance).
    void start()
    {
        if (connect_only()) {
            // Nothing from the peer DB, the seeds or the daemon: the peers
            // given, each protected (never dropped, dialed again when lost).
            {
                // The protected local daemon (set_local_node) stays.
                std::lock_guard<std::mutex> lock(m_mutex);
                for (auto it = m_peers.begin(); it != m_peers.end();)
                    it = it->first == m_local_node_key ? std::next(it) : m_peers.erase(it);
                m_anchors.clear();
            }
            std::string list;
            for (const auto& addr : m_config.connect_only) {
                auto ep = PeerEndpoint::from(addr);
                if (!ep) {
                    LOG_WARNING << "[" << m_symbol << "] connect-only: rejected invalid address "
                                << addr.to_string();
                    continue;
                }
                std::lock_guard<std::mutex> lock(m_mutex);
                auto key = ep->to_string();
                auto& peer = m_peers[key];
                peer.address = ep->to_net_service();
                peer.addr_class = ep->addr_class();
                peer.score = 999999;
                peer.is_protected = true;
                peer.source = PeerInfo::Source::manual;
                peer.first_seen = peer.last_seen = std::chrono::steady_clock::now();
                peer.max_attempts = 999999;
                list += (list.empty() ? "" : " ") + key;
            }
            m_running = true;
            LOG_INFO << "[" << m_symbol << "] PeerManager started connect-only: " << list
                     << " (no peer DB, seeds, getpeerinfo or addr gossip)";
            return;
        }
        load_peers();
        boost_anchor_scores();
        bootstrap_from_getpeerinfo();
        bootstrap_from_dns_seeds();
        schedule_refresh();
        schedule_save();
        schedule_maintenance();
        schedule_fixed_seed_fallback();
        schedule_http_peer_fallback();
        m_running = true;

        auto stats = peer_stats();
        LOG_INFO << "[" << m_symbol << "] PeerManager started: "
                 << stats.total << " peers (tried=" << stats.tried
                 << " new=" << stats.new_peers
                 << " groups=" << stats.unique_groups
                 << " anchors=" << stats.anchor_count << ")"
                 << " dns_seeds=" << m_dns_seeds.size()
                 << " fixed_seeds=" << m_fixed_seeds.size();
    }

    void stop()
    {
        m_running = false;
        m_refresh_timer.cancel();
        m_save_timer.cancel();
        m_maintenance_timer.cancel();
        m_fixed_seed_timer.cancel();
        m_http_seed_timer.cancel();
        m_emergency_timer.cancel();
        m_emergency_active = false;  // the cancelled wait leaves it to us
        m_dns_resolver.cancel();
        if (!connect_only())  // the peer DB keeps the peers of a normal run
            save_peers();
    }

    /// Add a peer discovered via P2P addr message.
    /// Validates via PeerEndpoint: rejects empty, unparseable, and non-routable addresses.
    /// source_host: the peer that gossiped this address (bucket-keys the
    /// banked entry, bounding how far one source can spray the new table;
    /// empty = self-announced). Existing call sites need no change.
    void add_discovered_peer(const NetService& addr,
                             const std::string& source_host = std::string())
    {
        if (connect_only())
            return;
        std::lock_guard<std::mutex> lock(m_mutex);
        try_add_peer_locked(addr, PeerInfo::Source::addr_crawl, /*require_routable=*/true,
                            source_host);
    }

    /// Get list of peers that should be connected right now.
    /// Returns up to max_connections_per_cycle validated PeerEndpoints sorted
    /// by score, excluding already-connected, backed-off, and invalid peers.
    /// Enforces network group diversity: max 2 connections per /16 group.
    std::vector<PeerEndpoint> get_peers_to_connect(
        const std::set<std::string>& connected_keys) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (connect_only()) {
            // The given peers (and the local daemon) only, each when not
            // connected and not backing off.
            std::vector<PeerEndpoint> result;
            for (const auto& [key, peer] : m_peers) {
                if (connected_keys.count(key) || !peer.can_retry())
                    continue;
                if (auto ep = PeerEndpoint::from(peer.address))
                    result.push_back(*ep);
            }
            return result;
        }
        int pending = static_cast<int>(connected_keys.size());
        if (pending >= m_config.max_peers) return {};

        // Count how many more we can connect
        int budget = std::min(
            m_config.max_connections_per_cycle,
            std::min(m_config.max_concurrent_connections,
                     m_config.max_peers - pending));
        if (budget <= 0) return {};

        // Build group count of already-connected peers
        std::map<std::string, int> connected_groups;
        for (auto& [key, peer] : m_peers) {
            if (connected_keys.count(key)) {
                auto grp = peer.network_group.empty()
                    ? get_network_group(peer.address.address()) : peer.network_group;
                connected_groups[grp]++;
            }
        }

        // Score-sorted candidates, preferring tried peers (50% bonus).
        // Each candidate is a validated PeerEndpoint — invalid addresses are
        // rejected here even if they slipped into the peer table somehow.
        struct Candidate { int score; PeerEndpoint endpoint; std::string group; };
        std::vector<Candidate> candidates;
        for (auto& [key, peer] : m_peers) {
            if (connected_keys.count(key)) continue;
            if (!peer.can_retry()) continue;
            auto ep = PeerEndpoint::from(peer.address);
            if (!ep) continue; // invalid address — skip silently
            int s = peer.compute_score();
            if (peer.in_tried) s += 50; // prefer verified peers
            auto grp = peer.network_group.empty()
                ? get_network_group(ep->host()) : peer.network_group;
            candidates.push_back({s, *ep, grp});
        }

        std::sort(candidates.begin(), candidates.end(),
                  [](const auto& a, const auto& b) { return a.score > b.score; });

        // Select with group diversity: max 2 outbound connections per /16
        static constexpr int MAX_OUTBOUND_PER_GROUP = 2;
        std::vector<PeerEndpoint> result;
        for (auto& c : candidates) {
            if (static_cast<int>(result.size()) >= budget) break;
            int grp_total = connected_groups[c.group];
            if (grp_total >= MAX_OUTBOUND_PER_GROUP && !c.group.empty()) continue;
            result.push_back(c.endpoint);
            connected_groups[c.group]++;
        }

        // ── Addrman top-up (dashd CAddrMan port) ──
        // The score-sorted working set above covers pinned/anchor/known
        // peers; any remaining budget is drawn from the bucketed DB with
        // dashd's stochastic quality-biased Select(), so dial plans explore
        // the whole banked address space instead of re-hammering the same
        // hand-picked few. One tried-collision incumbent is drawn first
        // (the feeler leg): re-dialing it gives resolve_collisions() real
        // evidence to keep or evict it. Group diversity and per-peer
        // backoff (can_retry) gate the draws exactly like the legacy path.
        if (static_cast<int>(result.size()) < budget) {
            std::vector<NetService> draws;
            if (auto incumbent = m_addrman.select_tried_collision())
                draws.push_back(*incumbent);
            const int deficit = budget - static_cast<int>(result.size());
            for (int i = 0; i < deficit * 4
                 && static_cast<int>(draws.size()) < deficit + 1; ++i) {
                auto pick = m_addrman.select();
                if (!pick) break;
                draws.push_back(*pick);
            }
            for (auto& ns : draws) {
                if (static_cast<int>(result.size()) >= budget) break;
                auto ep = PeerEndpoint::from(ns);
                if (!ep) continue;
                const auto key = ep->to_string();
                if (connected_keys.count(key)) continue;
                bool dup = false;
                for (auto& r : result)
                    if (r.to_string() == key) { dup = true; break; }
                if (dup) continue;
                auto known = m_peers.find(key);
                if (known != m_peers.end() && !known->second.can_retry())
                    continue;
                auto grp = get_network_group(ep->host());
                if (connected_groups[grp] >= MAX_OUTBOUND_PER_GROUP
                    && !grp.empty()) continue;
                result.push_back(*ep);
                connected_groups[grp]++;
            }
        }
        return result;
    }

    /// Notify that connection to a peer succeeded.
    void notify_connected(const std::string& key)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto* peer = ensure_working_entry_locked(key);
        if (peer) {
            peer->record_connected();
            // Track as anchor candidate (most recent successful connections)
            update_anchors(key);
            // Promote in the bucketed DB: Good() moves the entry into the
            // tried table (or parks a tried-collision for the feeler leg).
            m_addrman.good(peer->address);
        }
        if (!m_bootstrapped) m_bootstrapped = true;
    }

    /// Notify that connection to a peer was lost.
    void notify_disconnected(const std::string& key)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_peers.find(key);
        if (it != m_peers.end()) {
            it->second.record_disconnected();
            // It completed a handshake earlier, so it WAS alive: refresh
            // the bucketed DB's believed-alive stamp (dashd Connected()).
            m_addrman.connected(it->second.address);
        }
    }

    /// Record broadcast success for a peer.
    void record_broadcast_success(const std::string& key)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_peers.find(key);
        if (it != m_peers.end()) {
            it->second.record_success();
        }
    }

    /// Record broadcast failure for a peer.
    void record_broadcast_failure(const std::string& key)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_peers.find(key);
        if (it != m_peers.end()) {
            it->second.record_failure();
        }
    }

    /// Check if we're below min_peers — triggers emergency refresh.
    bool needs_emergency_refresh(int connected_count) const
    {
        if (m_config.disable_discovery || connect_only()) return false;
        return connected_count < m_config.min_peers;
    }

    /// Saturating exponential backoff for emergency re-arm attempt n (0-based).
    /// delay(n) = min(base << n, cap). Shift is loop-guarded — never overflows.
    /// See docs/coin-peer-manager-rearm.md sec 2.1.
    static int emergency_backoff_delay(int n, int base_sec, int max_sec)
    {
        if (base_sec < 1) base_sec = 1;
        long d = base_sec;
        for (int i = 0; i < n && d < max_sec; ++i) d <<= 1;
        if (d > max_sec) d = max_sec;
        return static_cast<int>(d);
    }

    /// Emergency re-arm. Called by the maintenance loop when connected < min_peers.
    /// Idempotent under m_emergency_active (re-entry guard: no timer storm). On
    /// fire: re-resolve DNS + re-load fixed seeds + re-fetch HTTP peers. Backoff
    /// escalates per attempt, saturating at max_backoff_sec; never permanently
    /// gives up while starved+running. See docs/coin-peer-manager-rearm.md.
    void arm_emergency_fallbacks()
    {
        if (m_config.disable_discovery || connect_only() || !m_running) return;
        if (m_emergency_active) return;                 // re-entry guard
        m_emergency_active = true;

        // Floor at 60s so we never re-arm faster than the original one-shot tiers.
        int base = std::max(m_config.base_backoff_sec, 60);
        int delay = emergency_backoff_delay(m_emergency_attempts, base,
                                            m_config.max_backoff_sec);
        ++m_emergency_attempts;

        LOG_WARNING << "[" << m_symbol << "] Emergency peer re-arm scheduled in "
                    << delay << "s (attempt " << m_emergency_attempts << ")";

        m_emergency_timer.expires_after(std::chrono::seconds(delay));
        m_emergency_timer.async_wait([this](const boost::system::error_code& ec) {
            // A cancelled wait (stop(), or the timer destroyed with the
            // manager) touches no member: stop() releases the guard itself.
            if (ec) return;
            m_emergency_active = false;                 // release guard once we act
            if (!m_running) return;
            try { bootstrap_from_dns_seeds(); }
            catch (const std::exception& e) {
                LOG_WARNING << "[" << m_symbol
                    << "] Emergency DNS re-resolve error: " << e.what(); }
            try { load_fixed_seeds(); }
            catch (const std::exception& e) {
                LOG_WARNING << "[" << m_symbol
                    << "] Emergency fixed-seed load error: " << e.what(); }
            do_http_peer_fetch(/*force=*/true);
        });
    }

    /// Recovery (connected >= min_peers): reset the backoff attempt counter so
    /// the next starvation re-arms from base. Idempotent; safe every tick.
    void clear_emergency_state()
    {
        if (m_emergency_attempts == 0) return;
        LOG_INFO << "[" << m_symbol
                 << "] Peer count recovered; resetting emergency re-arm backoff";
        m_emergency_attempts = 0;
        // An in-flight emergency timer (if any) no-ops on fire via the guard;
        // we do not cancel here to avoid racing the handler thread.
    }

    /// Test accessor: consecutive emergency re-arm attempts since last recovery.
    int emergency_attempts() const { return m_emergency_attempts; }

    /// Discovery off (disable_discovery, e.g. --offline, or connect-only):
    /// no DNS, fixed or HTTP seed and no getpeerinfo bootstrap, whatever
    /// seeds were set. Each seed path checks this itself.
    bool seed_paths_closed() const { return m_config.disable_discovery || connect_only(); }

    /// Test accessor: seed paths that ran past seed_paths_closed() (a DNS
    /// round started, the fixed or HTTP fallback armed or fetched, a
    /// getpeerinfo bootstrap called).
    int seed_paths_run() const { return m_seed_paths_run; }

    /// Test seam: force the running flag without a full start()/network path.
    void test_set_running(bool r) { m_running = r; }

    const PeerManagerConfig& config() const { return m_config; }

    /// Whether discovery (getaddr) should be enabled.
    bool discovery_enabled() const
    {
        if (m_config.disable_discovery || connect_only()) return false;
        // The bucketed DB is the getaddr sink now: keep harvesting until
        // it is of table order (~82k slots) — in practice always, exactly
        // like dashd keeps banking addr gossip. The old working-set gate
        // (m_peers.size() < max_peers) stopped discovery at a handful of
        // peers and starved daemonless block download of dial candidates.
        return m_addrman.size() < core::CoinAddrMan::soft_capacity();
    }

    /// Remove peers that are exhausted (max attempts reached, not protected).
    void prune_dead_peers()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto it = m_peers.begin(); it != m_peers.end(); ) {
            if (!it->second.is_protected &&
                it->second.attempt_count >= it->second.max_attempts)
            {
                LOG_DEBUG_COIND << "[" << m_symbol << "] Pruning dead peer: " << it->first;
                it = m_peers.erase(it);
            } else {
                ++it;
            }
        }
    }

    size_t peer_count() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_peers.size();
    }

    /// Counts of tried vs new peers, and unique network groups.
    struct PeerStats {
        int total{0};
        int tried{0};
        int new_peers{0};
        int unique_groups{0};
        int anchor_count{0};
    };

    PeerStats peer_stats() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        PeerStats s;
        s.total = static_cast<int>(m_peers.size());
        s.anchor_count = static_cast<int>(m_anchors.size());
        std::set<std::string> groups;
        for (auto& [k, p] : m_peers) {
            if (p.in_tried) ++s.tried; else ++s.new_peers;
            auto grp = p.network_group.empty()
                ? get_network_group(p.address.address()) : p.network_group;
            groups.insert(grp);
        }
        s.unique_groups = static_cast<int>(groups.size());
        return s;
    }

    /// peer_reputation_json() of every known peer, by peer key. Read from the
    /// HTTP thread: it never waits on m_mutex. When m_mutex is busy (a save,
    /// a maintenance pass) it returns the last snapshot it took, which is
    /// empty before the first one.
    std::map<std::string, nlohmann::json> reputation_snapshot() const
    {
        std::unique_lock<std::mutex> lock(m_mutex, std::try_to_lock);
        if (!lock.owns_lock()) {
            std::lock_guard<std::mutex> cache_lock(m_reputation_cache_mutex);
            return m_reputation_cache;
        }
        std::map<std::string, nlohmann::json> out;
        for (const auto& [key, peer] : m_peers)
            out.emplace(key, peer_reputation_json(peer));
        lock.unlock();
        std::lock_guard<std::mutex> cache_lock(m_reputation_cache_mutex);
        m_reputation_cache = out;
        return out;
    }

    const std::string& symbol() const { return m_symbol; }

    /// Return a random subset of verified (tried) peers for sharing via API.
    /// Only includes peers we've successfully connected to AND that are globally
    /// routable — prevents serving unverified, private, or loopback addresses.
    /// Uses PeerEndpoint::is_routable() (Bitcoin Core classification) instead
    /// of ad-hoc string prefix matching.
    /// max_count: cap on returned peers (default 25).
    std::vector<PeerEndpoint> get_tried_peers(int max_count = 25) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<PeerEndpoint> result;
        for (auto& [k, p] : m_peers) {
            if (!p.in_tried) continue;
            auto ep = PeerEndpoint::from(p.address);
            if (!ep || !ep->is_routable()) continue;
            result.push_back(*ep);
        }
        // Top up from the bucketed DB's tried sample so a node serves
        // more than its small working set once the DB has grown (dashd
        // GetAddr; tried-only + routable keeps the unverified out).
        for (auto& ns : m_addrman.get_addr(
                 /*max_pct=*/100,
                 /*max_count=*/static_cast<size_t>(max_count) * 2,
                 /*tried_only=*/true)) {
            auto ep = PeerEndpoint::from(ns);
            if (!ep || !ep->is_routable()) continue;
            bool dup = false;
            for (auto& r : result)
                if (r.to_string() == ep->to_string()) { dup = true; break; }
            if (dup) continue;
            result.push_back(*ep);
        }
        // Shuffle for privacy (don't reveal connection order/topology)
        if (result.size() > 1) {
            thread_local std::mt19937 rng(std::random_device{}());
            std::shuffle(result.begin(), result.end(), rng);
        }
        if (static_cast<int>(result.size()) > max_count)
            result.erase(result.begin() + max_count, result.end());
        return result;
    }

    /// Bucketed address DB (dashd CAddrMan port) — diagnostics/KATs.
    core::CoinAddrMan& addrman() { return m_addrman; }
    const core::CoinAddrMan& addrman() const { return m_addrman; }

private:
    /// Unified peer validation and insertion (caller must hold m_mutex).
    /// Validates the address via PeerEndpoint::from(), applies port filtering,
    /// capacity gating, dedup, and network group limits.
    ///
    /// @param require_routable  If true, rejects private/loopback/link-local
    ///                          addresses. Use for externally-sourced peers
    ///                          (addr crawl, DNS, HTTP). Set false for daemon
    ///                          peers (getpeerinfo) which may be LAN hosts.
    /// @return true if the peer was added, false if rejected.
    bool try_add_peer_locked(const NetService& addr, PeerInfo::Source source,
                             bool require_routable,
                             const std::string& source_host = std::string())
    {
        // ── Validate via PeerEndpoint (type-safe, Bitcoin Core classification) ──
        auto ep = PeerEndpoint::from(addr);
        if (!ep) {
            LOG_DEBUG_COIND << "[" << m_symbol << "] Rejected invalid peer address: "
                           << addr.to_string();
            return false;
        }
        if (require_routable && !ep->is_routable()) {
            LOG_DEBUG_COIND << "[" << m_symbol << "] Rejected non-routable peer: "
                           << ep->to_string() << " (class="
                           << static_cast<int>(ep->addr_class()) << ")";
            return false;
        }

        // ── Port filter ──
        if (!is_valid_port(ep->port())) return false;

        // ── Bank in the bucketed address DB (dashd CAddrMan port) ──
        // Every validated non-daemon candidate is banked BEFORE the
        // working-set gates below: the capacity/dedup/group caps bound the
        // small ACTIVE dial set, while the bank is the large archival
        // history the dial planner draws from (repeat gossip refreshes
        // freshness there instead of being dropped on the floor).
        // Daemon-learned peers are deliberately NOT banked — the bank must
        // stay an INDEPENDENT view of the network.
        if (source != PeerInfo::Source::coind
            && !m_coind_peers.count(ep->to_string()))
            m_addrman.add(ep->to_net_service(), source_host);

        // ── Capacity gating ──
        if (static_cast<int>(m_peers.size()) >= m_config.max_peers) return false;

        // ── Dedup ──
        auto key = ep->to_string();
        if (m_peers.count(key)) return false;
        if (source != PeerInfo::Source::coind && m_coind_peers.count(key)) return false;

        // ── Network group limits (Sybil resistance) ──
        auto group = get_network_group(ep->host());
        bool is_untried_source = (source == PeerInfo::Source::addr_crawl
                                || source == PeerInfo::Source::dns_seed
                                || source == PeerInfo::Source::fixed_seed);
        if (is_untried_source
            && group_count(group, false) >= m_config.max_new_peers_per_group) return false;
        if (group_count(group, true) >= m_config.max_peers_per_group) return false;

        // ── Insert ──
        auto& peer = m_peers[key];
        peer.address = ep->to_net_service();
        peer.addr_class = ep->addr_class();
        peer.source = source;
        peer.network_group = group;
        peer.first_seen = std::chrono::steady_clock::now();
        peer.last_seen = std::chrono::steady_clock::now();
        peer.max_attempts = m_config.max_connection_attempts;
        return true;
    }

    /// Materialize a working-set entry for an addrman-drawn dial target
    /// (or any endpoint the transport reports on) so the notify_*
    /// feedback — including the #940 dial-failure leg — always lands on
    /// a scored entry. Returns nullptr for an unparseable key.
    PeerInfo* ensure_working_entry_locked(const std::string& key)
    {
        auto it = m_peers.find(key);
        if (it != m_peers.end()) return &it->second;
        const auto colon = key.rfind(':');
        if (colon == std::string::npos) return nullptr;
        uint16_t port = 0;
        try {
            const unsigned long v = std::stoul(key.substr(colon + 1));
            if (v == 0 || v > 65535) return nullptr;
            port = static_cast<uint16_t>(v);
        } catch (const std::exception&) {
            return nullptr;
        }
        auto ep = PeerEndpoint::from(key.substr(0, colon), port);
        if (!ep) return nullptr;
        auto& peer = m_peers[key];
        peer.address = ep->to_net_service();
        peer.addr_class = ep->addr_class();
        peer.source = PeerInfo::Source::addr_crawl;
        peer.network_group = get_network_group(ep->host());
        peer.first_seen = std::chrono::steady_clock::now();
        peer.last_seen = std::chrono::steady_clock::now();
        peer.max_attempts = m_config.max_connection_attempts;
        return &peer;
    }

    bool is_valid_port(uint16_t port) const
    {
        if (m_config.valid_ports.empty()) return true;
        return m_config.valid_ports.count(port) > 0;
    }

    /// Count peers in a given network group. If include_tried=true, count all;
    /// if false, count only new (untried) peers.
    int group_count(const std::string& group, bool include_tried) const
    {
        int count = 0;
        for (auto& [k, p] : m_peers) {
            auto grp = p.network_group.empty()
                ? get_network_group(p.address.address()) : p.network_group;
            if (grp == group) {
                if (include_tried || !p.in_tried) ++count;
            }
        }
        return count;
    }

    /// Update anchor list: keep the N most recent successfully connected peers.
    void update_anchors(const std::string& key)
    {
        // Remove if already present (will re-add at front)
        m_anchors.erase(
            std::remove(m_anchors.begin(), m_anchors.end(), key),
            m_anchors.end());
        m_anchors.insert(m_anchors.begin(), key);
        while (static_cast<int>(m_anchors.size()) > m_config.anchor_count) {
            m_anchors.pop_back();
        }
    }

    /// On startup, boost anchor peer scores so they're connected first.
    /// This provides partition resistance — we reconnect to known-good peers
    /// before trying any new ones.
    void boost_anchor_scores()
    {
        for (auto& anchor_key : m_anchors) {
            auto it = m_peers.find(anchor_key);
            if (it != m_peers.end()) {
                it->second.score += 200;  // strong preference
                it->second.backoff_sec = 0; // immediate retry
                it->second.attempt_count = 0;
                LOG_INFO << "[" << m_symbol << "] Anchor peer boosted: " << anchor_key;
            }
        }
    }

    void bootstrap_from_getpeerinfo()
    {
        if (!m_getpeerinfo_fn || seed_paths_closed()) return;
        ++m_seed_paths_run;
        try {
            auto peers = m_getpeerinfo_fn();
            std::lock_guard<std::mutex> lock(m_mutex);
            m_coind_peers.clear();
            int added = 0;
            for (auto& addr : peers) {
                // Track daemon's own peers for overlap filtering
                auto ep = PeerEndpoint::from(addr);
                if (ep) m_coind_peers.insert(ep->to_string());
                // Daemon peers may be LAN — don't require routable
                if (try_add_peer_locked(addr, PeerInfo::Source::coind,
                                        /*require_routable=*/false))
                    ++added;
            }
            LOG_INFO << "[" << m_symbol << "] Bootstrap: " << peers.size()
                     << " peers from getpeerinfo, " << added << " new, "
                     << m_peers.size() << " total";
        } catch (const std::exception& e) {
            LOG_WARNING << "[" << m_symbol << "] getpeerinfo failed: " << e.what();
        }
    }

    void schedule_refresh()
    {
        m_refresh_timer.expires_after(
            std::chrono::seconds(m_config.refresh_interval_sec));
        m_refresh_timer.async_wait([this](const boost::system::error_code& ec) {
            if (ec || !m_running) return;
            schedule_refresh();
            try {
                bootstrap_from_getpeerinfo();
                prune_dead_peers();
            } catch (const std::exception& e) {
                LOG_WARNING << "[" << m_symbol << "] Peer refresh error: " << e.what();
            }
        });
    }

    void schedule_save()
    {
        m_save_timer.expires_after(
            std::chrono::seconds(m_config.peer_db_save_interval_sec));
        m_save_timer.async_wait([this](const boost::system::error_code& ec) {
            if (ec || !m_running) return;
            schedule_save();
            try {
                save_peers();
            } catch (const std::exception& e) {
                LOG_WARNING << "[" << m_symbol << "] Peer save error: " << e.what();
            }
        });
    }

    void schedule_maintenance()
    {
        m_maintenance_timer.expires_after(
            std::chrono::seconds(m_config.maintenance_interval_sec));
        m_maintenance_timer.async_wait([this](const boost::system::error_code& ec) {
            if (ec || !m_running) return;
            schedule_maintenance();

            // Tried-collision resolution for the bucketed DB (dashd
            // ResolveCollisions cadence rides the maintenance tick).
            m_addrman.resolve_collisions();
        });
    }

    // ─── JSON persistence ────────────────────────────────────────────────

    std::string db_path() const
    {
        std::filesystem::path dir;
        if (m_data_dir.empty() || m_data_dir == ".")
            dir = ::core::filesystem::config_path() / "broadcaster";
        else
            dir = m_data_dir;
        std::filesystem::create_directories(dir);
        // Defense-in-depth (CodeQL cpp/path-injection): m_symbol is a hardcoded
        // ticker literal at every production ctor site, but never let it become a
        // path component. Reject anything non-alphanumeric so no '/','\\','.' or
        // NUL can survive into the filename.
        std::string sym = m_symbol;
        const bool clean = !sym.empty() && sym.size() <= 16 &&
            std::all_of(sym.begin(), sym.end(),
                        [](unsigned char c) { return std::isalnum(c) != 0; });
        if (!clean) {
            LOG_WARNING << "[PeerManager] non-alphanumeric coin symbol '"
                        << m_symbol << "' -> using peers_unknown.json";
            sym = "unknown";
        }
        return (dir / ("peers_" + sym + ".json")).string();
    }

    /// Bucketed-DB file (peers.dat equivalent), beside the working-set
    /// JSON in the same per-coin directory.
    std::string addrman_db_path() const
    {
        const std::filesystem::path p = db_path();
        const std::string stem = p.stem().string();   // "peers_<SYM>"
        const std::string prefix = "peers_";
        const std::string sym = stem.rfind(prefix, 0) == 0
            ? stem.substr(prefix.size()) : stem;
        return (p.parent_path() / ("addrman_" + sym + ".json")).string();
    }

    void save_peers()
    {
        try {
            std::lock_guard<std::mutex> lock(m_mutex);
            nlohmann::json j;
            j["bootstrapped"] = m_bootstrapped;
            j["saved_at"] = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();

            nlohmann::json peers_j = nlohmann::json::object();
            for (auto& [key, peer] : m_peers) {
                nlohmann::json pj;
                pj["score"] = peer.score;
                pj["source"] = static_cast<int>(peer.source);
                pj["protected"] = peer.is_protected;
                pj["in_tried"] = peer.in_tried;
                pj["network_group"] = peer.network_group;
                pj["attempt_count"] = peer.attempt_count;
                pj["backoff_sec"] = peer.backoff_sec;
                pj["broadcast_successes"] = peer.broadcast_successes;
                pj["broadcast_failures"] = peer.broadcast_failures;
                pj["blocks_relayed"] = peer.blocks_relayed;
                peers_j[key] = pj;
            }
            j["peers"] = peers_j;

            // Persist anchor connections
            j["anchors"] = nlohmann::json::array();
            for (auto& a : m_anchors) {
                j["anchors"].push_back(a);
            }

            // Atomic write: .tmp → rename
            std::string tmp_path = db_path() + ".tmp";
            {
                std::ofstream ofs(tmp_path);
                ofs << j.dump(2);
            }
            std::rename(tmp_path.c_str(), db_path().c_str());
            // Bucketed DB persists beside the working-set JSON (peers.dat
            // equivalent; addrman does its own atomic tmp+rename).
            m_addrman.save(addrman_db_path());
            LOG_DEBUG_COIND << "[" << m_symbol << "] Saved " << m_peers.size() << " peers";
        } catch (const std::exception& e) {
            LOG_WARNING << "[" << m_symbol << "] Failed to save peers: " << e.what();
        }
    }

    void load_peers()
    {
        // Bucketed DB (peers.dat equivalent). FAIL-SAFE: a corrupt or
        // absent file loads EMPTY (load() never throws) and the seed
        // ladder then bootstraps exactly as on first run.
        if (m_addrman.load(addrman_db_path())) {
            LOG_INFO << "[" << m_symbol << "] AddrMan loaded: "
                     << m_addrman.size() << " known ("
                     << m_addrman.tried_count() << " tried) from "
                     << addrman_db_path();
        }
        try {
            std::ifstream ifs(db_path());
            if (!ifs.is_open()) return;

            auto j = nlohmann::json::parse(ifs);
            m_bootstrapped = j.value("bootstrapped", false);

            if (j.contains("peers") && j["peers"].is_object()) {
                std::lock_guard<std::mutex> lock(m_mutex);
                int loaded = 0, rejected = 0;
                for (auto& [key, pj] : j["peers"].items()) {
                    // Parse "host:port" back into NetService
                    auto colon = key.rfind(':');
                    if (colon == std::string::npos) continue;
                    std::string host = key.substr(0, colon);
                    uint16_t port = static_cast<uint16_t>(
                        std::stoul(key.substr(colon + 1)));

                    // Validate via PeerEndpoint — reject stale invalid entries
                    auto ep = PeerEndpoint::from(host, port);
                    if (!ep) {
                        ++rejected;
                        continue;
                    }

                    auto validated_key = ep->to_string();
                    auto& peer = m_peers[validated_key];
                    peer.address = ep->to_net_service();
                    peer.addr_class = ep->addr_class();
                    peer.score = pj.value("score", 0);
                    peer.source = static_cast<PeerInfo::Source>(
                        pj.value("source", 0));
                    peer.is_protected = pj.value("protected", false);
                    peer.in_tried = pj.value("in_tried", false);
                    peer.network_group = pj.value("network_group", "");
                    if (peer.network_group.empty()) {
                        peer.network_group = get_network_group(ep->host());
                    }
                    peer.attempt_count = pj.value("attempt_count", 0);
                    peer.backoff_sec = pj.value("backoff_sec", 30);
                    peer.broadcast_successes = pj.value("broadcast_successes", 0);
                    peer.broadcast_failures = pj.value("broadcast_failures", 0);
                    peer.blocks_relayed = pj.value("blocks_relayed", 0);
                    peer.first_seen = std::chrono::steady_clock::now();
                    peer.last_seen = std::chrono::steady_clock::now();
                    peer.max_attempts = peer.is_protected ? 999999
                        : m_config.max_connection_attempts;
                    ++loaded;
                }
                if (rejected > 0) {
                    LOG_WARNING << "[" << m_symbol << "] Rejected " << rejected
                               << " invalid peers from saved database";
                }

                // Restore anchor connections
                if (j.contains("anchors") && j["anchors"].is_array()) {
                    for (auto& a : j["anchors"]) {
                        auto anchor_key = a.get<std::string>();
                        if (m_peers.count(anchor_key)) {
                            m_anchors.push_back(anchor_key);
                        }
                    }
                }

                LOG_INFO << "[" << m_symbol << "] Loaded " << m_peers.size()
                         << " peers from " << db_path()
                         << " (anchors=" << m_anchors.size() << ")";
            }
        } catch (const std::exception& e) {
            LOG_DEBUG_COIND << "[" << m_symbol << "] No saved peers: " << e.what();
        }
    }

    // ─── DNS seed bootstrap ─────────────────────────────────────────────

    /// Resolve the DNS seeds off this thread, in parallel, each bounded by
    /// ParallelSeedResolver's timeout. From an io_context handler (the
    /// emergency re-arm) this returns at once and the peers are added on the
    /// io thread when the round completes: getaddrinfo() never runs on the
    /// event loop. At start-up, before the loop runs, it waits for the round.
    void bootstrap_from_dns_seeds()
    {
        if (m_dns_seeds.empty() || seed_paths_closed()) return;
        ++m_seed_paths_run;

        LOG_INFO << "[" << m_symbol << "] Resolving " << m_dns_seeds.size() << " DNS seeds...";
        if (!m_dns_resolver.resolve(m_dns_seeds,
                [this](std::vector<NetService> peers) { add_dns_seed_peers(peers); })
            && m_dns_resolver.busy())   // else no thread could start: the resolver logged it
            LOG_INFO << "[" << m_symbol << "] DNS seed round already in flight, not starting another";
    }

    void add_dns_seed_peers(const std::vector<NetService>& peers)
    {
        if (peers.empty()) {
            LOG_WARNING << "[" << m_symbol << "] DNS seeds returned 0 peers";
            return;
        }

        std::lock_guard<std::mutex> lock(m_mutex);
        int added = 0;
        for (auto& addr : peers) {
            // DNS seeds should only return routable public IPs
            if (try_add_peer_locked(addr, PeerInfo::Source::dns_seed,
                                    /*require_routable=*/true))
                ++added;
        }
        LOG_INFO << "[" << m_symbol << "] DNS seeds: " << peers.size()
                 << " resolved, " << added << " new peers added, "
                 << m_peers.size() << " total";
    }

    void load_fixed_seeds()
    {
        if (m_fixed_seeds.empty() || seed_paths_closed()) return;
        ++m_seed_paths_run;

        std::lock_guard<std::mutex> lock(m_mutex);
        // Only load fixed seeds if we still have very few peers
        int non_protected = 0;
        for (auto& [k, p] : m_peers) {
            if (!p.is_protected) ++non_protected;
        }
        if (non_protected >= m_config.min_peers) {
            LOG_DEBUG_COIND << "[" << m_symbol << "] Skipping fixed seeds: "
                            << non_protected << " peers already known";
            return;
        }

        int added = 0;
        for (auto& addr : m_fixed_seeds) {
            // Fixed seeds are curated public IPs — require routable
            if (try_add_peer_locked(addr, PeerInfo::Source::fixed_seed,
                                    /*require_routable=*/true))
                ++added;
        }
        if (added > 0) {
            LOG_INFO << "[" << m_symbol << "] Loaded " << added
                     << " fixed seed peers (fallback), " << m_peers.size() << " total";
        }
    }

    void schedule_fixed_seed_fallback()
    {
        if (m_fixed_seeds.empty() || seed_paths_closed()) return;
        ++m_seed_paths_run;

        // Load fixed seeds after 60s if we still have few peers
        m_fixed_seed_timer.expires_after(std::chrono::seconds(60));
        m_fixed_seed_timer.async_wait([this](const boost::system::error_code& ec) {
            if (ec || !m_running) return;
            try {
                load_fixed_seeds();
            } catch (const std::exception& e) {
                LOG_WARNING << "[" << m_symbol << "] Fixed seed load error: " << e.what();
            }
        });
    }

    /// HTTP peer discovery: fetch peers from c2pool seed nodes via
    /// GET /api/coin_peers. Runs on a detached thread to avoid blocking
    /// io_context. Results posted back for thread-safe addition.
    /// Fires 90s after start (after DNS + fixed seeds have been tried).
    void schedule_http_peer_fallback()
    {
        if (m_http_peer_seeds.empty() || seed_paths_closed()) return;
        ++m_seed_paths_run;

        m_http_seed_timer.expires_after(std::chrono::seconds(90));
        m_http_seed_timer.async_wait([this](const boost::system::error_code& ec) {
            if (ec || !m_running) return;
            do_http_peer_fetch(/*force=*/false);
        });
    }

    /// Shared HTTP peer-fetch body — used by the initial 90s fallback and by
    /// the emergency re-arm cycle. force=false skips when tried peers >= min.
    void do_http_peer_fetch(bool force)
    {
        if (m_http_peer_seeds.empty() || seed_paths_closed()) return;
        ++m_seed_paths_run;

        if (!force) {
            // Only fetch if we still have very few tried peers
            int tried = 0;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                for (auto& [k, p] : m_peers)
                    if (p.in_tried && !p.is_protected) ++tried;
            }
            if (tried >= m_config.min_peers) {
                LOG_DEBUG_COIND << "[" << m_symbol
                    << "] Skipping HTTP peer fetch: " << tried << " tried peers";
                return;
            }
        }

            LOG_INFO << "[" << m_symbol << "] Fetching peers from "
                     << m_http_peer_seeds.size() << " c2pool seed nodes...";

            // Detached thread: blocking HTTP fetch, results posted to ioc
            auto seeds = m_http_peer_seeds; // copy for thread
            auto symbol = m_symbol;
            auto* self = this;
            std::thread([seeds, symbol, self]() {
                std::vector<NetService> result;
                // Determine JSON key: "ltc" or "doge"
                std::string key = "ltc";
                if (symbol == "DOGE" || symbol == "doge") key = "doge";

                for (auto& [host, port] : seeds) {
                    try {
                        result = http_fetch_coin_peers(host, port, key);
                        if (!result.empty()) {
                            LOG_INFO << "[" << symbol << "] HTTP seed " << host
                                     << ":" << port << " returned "
                                     << result.size() << " peers";
                            break; // got peers from one seed, done
                        }
                    } catch (const std::exception& e) {
                        LOG_WARNING << "[" << symbol << "] HTTP seed "
                            << host << ":" << port << " failed: " << e.what();
                    }
                }

                if (!result.empty()) {
                    boost::asio::post(self->m_ioc, [self, result]() {
                        self->add_http_peers(result);
                    });
                }
            }).detach();
    }

    /// Parse HTTP response and add peers from /api/coin_peers.
    void add_http_peers(const std::vector<NetService>& peers)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        int added = 0;
        for (auto& addr : peers) {
            // HTTP seeds are external — require routable
            if (try_add_peer_locked(addr, PeerInfo::Source::addr_crawl,
                                    /*require_routable=*/true))
                ++added;
        }
        if (added > 0)
            LOG_INFO << "[" << m_symbol << "] Added " << added
                     << " peers from HTTP seed, " << m_peers.size() << " total";
    }

    /// Lightweight blocking HTTP GET — fetches /api/coin_peers from a
    /// c2pool seed node. Uses raw TCP sockets (no boost::beast dependency).
    /// Returns parsed peers for the given chain key ("ltc" or "doge").
    static std::vector<NetService> http_fetch_coin_peers(
        const std::string& host, uint16_t port, const std::string& chain_key)
    {
        std::vector<NetService> result;
        try {
            std::string request =
                "GET /api/coin_peers HTTP/1.0\r\n"
                "Host: " + host + "\r\n"
                "User-Agent: c2pool/0.1\r\n"
                "Connection: close\r\n\r\n";
            // Bounded: a response over core::kHttpGetMaxBytes or not complete by
            // core::kHttpGetDeadline is dropped.
            const auto fetched = core::http_get_bounded(host, port, request);
            if (!fetched.ok)
                return result;
            const std::string& response = fetched.response;

            // Parse: skip HTTP headers, find JSON body
            auto body_pos = response.find("\r\n\r\n");
            if (body_pos == std::string::npos) return result;
            std::string body = response.substr(body_pos + 4);

            auto j = nlohmann::json::parse(body);
            if (!j.contains(chain_key) || !j[chain_key].is_array())
                return result;

            for (auto& peer_str : j[chain_key]) {
                std::string s = peer_str.get<std::string>();
                // Parse "ip:port"
                auto colon = s.rfind(':');
                if (colon == std::string::npos) continue;
                std::string ip = s.substr(0, colon);
                uint16_t p = static_cast<uint16_t>(
                    std::stoi(s.substr(colon + 1)));
                if (!ip.empty() && p > 0)
                    result.emplace_back(ip, p);
            }
        } catch (...) {
            // Connection failed, DNS failed, parse failed — return empty
        }
        return result;
    }

    // ─── Members ─────────────────────────────────────────────────────────

    boost::asio::io_context& m_ioc;
    std::string m_symbol;
    std::string m_data_dir;
    PeerManagerConfig m_config;

    boost::asio::steady_timer m_refresh_timer;
    boost::asio::steady_timer m_save_timer;
    boost::asio::steady_timer m_maintenance_timer;
    boost::asio::steady_timer m_fixed_seed_timer;

    GetPeerInfoFn m_getpeerinfo_fn;

    // DNS + fixed + HTTP seeds
    std::vector<c2pool::dns::DnsSeed> m_dns_seeds;
    std::vector<NetService> m_fixed_seeds;
    std::vector<std::pair<std::string, uint16_t>> m_http_peer_seeds;
    boost::asio::steady_timer m_http_seed_timer;
    boost::asio::steady_timer m_emergency_timer;
    bool m_emergency_active{false};
    int  m_emergency_attempts{0};
    int  m_seed_paths_run{0};        // seed_paths_run() (test accessor)

    mutable std::mutex m_mutex;
    /// Last reputation_snapshot() taken; returned when m_mutex is busy.
    mutable std::mutex m_reputation_cache_mutex;
    mutable std::map<std::string, nlohmann::json> m_reputation_cache;
    /// Bucketed new/tried address DB (dashd CAddrMan port). mutable:
    /// draws and samples only permute internal iteration state, and the
    /// DB carries its own lock (always taken AFTER m_mutex, never the
    /// reverse — CoinAddrMan calls nothing back).
    mutable core::CoinAddrMan m_addrman;
    std::map<std::string, PeerInfo> m_peers;        // key = "host:port"
    std::set<std::string> m_coind_peers;            // daemon's own peers (overlap filter)
    std::string m_local_node_key;
    std::vector<std::string> m_anchors;             // last N successfully connected (partition resistance)
    bool m_bootstrapped{false};
    bool m_running{false};
    /// Last member: destroyed first, so no seed round outlives the rest.
    c2pool::dns::ParallelSeedResolver m_dns_resolver;
};

} // namespace merged
} // namespace c2pool