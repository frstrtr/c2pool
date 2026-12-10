// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// DASH-ISOLATED multi-peer manager for the embedded coin-daemon P2P arm.
///
/// This is the network-standalone gate for a fully daemonless c2pool-dash:
/// it lets the embedded CoinClient (coin/p2p_client.hpp) reach the Dash
/// network on its OWN scored, group-diverse peer set — independent of the
/// local dashd — so the embedded arm becomes a genuinely independent network
/// witness (its own mempool/relay/tip view), which is the oracle-shadow's
/// network-standalone graduation gate and the precondition for disabling the
/// external dashd entirely.
///
/// Behaviour follows the Python p2pool broadcaster design (chain-agnostic
/// source-scoring): daemon-learned peers are penalised (-20), addr-crawl
/// peers are preferred (+50), the daemon's own peer set is tracked for an
/// overlap filter, /16 (IPv4) and /32 (IPv6) network-group caps give Sybil
/// resistance, anchor peers give partition resistance across restarts, and
/// DNS/fixed seeds bootstrap discovery.
///
/// ISOLATION FENCE (deliberate duplication): this is a SELF-CONTAINED copy of
/// src/c2pool/merged/coin_peer_manager.hpp, NOT a reuse of the shared merged
/// tree. The merged manager was DELIBERATELY NOT ported onto DASH to preserve
/// the single-coin isolation fence (DASH lives entirely under src/impl/dash,
/// no coupling to the LTC/DOGE merged-mining tree). Honouring that fence here
/// means an isolated copy. The duplication against the merged manager is a
/// KNOWN #759-class consolidation follow-up (unify the two behind a shared
/// core/ peer-manager once the fence can be lifted safely) — tracked, not
/// resolved here, because breaking the fence now is out of scope.
///
/// Depends only on shared CORE primitives (NetService / PeerEndpoint /
/// AddrClass / DnsSeeder) — those are core/, not the merged tree, so reusing
/// them does not cross the fence.
///
/// Header-only to match the sibling dash coin leaves (coin/*.hpp).

#include <string>
#include <map>
#include <optional>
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
#include <impl/dash/coin/arrival_timing.hpp>   // PR-0: per-peer per-datum-class delivery-latency EWMA (instrumentation only)
#include <impl/dash/coin/asn_diversity.hpp>    // PR-4: ASN/geo diversity buckets + race-set diversity objective (flag-gated)

namespace dash {
namespace coin {

// ─── Network group for Sybil resistance ─────────────────────────────────────
// IPv4: /16 prefix (first two octets, e.g. "192.168")
// IPv6: /32 prefix (first 4 bytes hex)
// Unresolvable: the full IP string as its own group
inline std::string peer_network_group(const std::string& ip)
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
// PR-1 LATENCY-AWARE PEER SCORING (default-OFF flag).
// When OFF, DashPeerInfo::latency_score_term() returns exactly 0, so
// compute_score() is byte-identical to master. A process-wide relaxed
// atomic set once at startup from --embedded-peer-latency-score and read on
// the peer-selection thread. Arming it only reorders preference WITHIN the
// already-eligible peer set (eligibility is decided by can_retry / group
// caps / is_protected, never by this term); it can never add or remove an
// eligible peer, fetch anything, or change what is derived.
inline std::atomic<bool>& peer_latency_score_flag()
{
    static std::atomic<bool> g{false};
    return g;
}
inline bool peer_latency_score_enabled()
{
    return peer_latency_score_flag().load(std::memory_order_relaxed);
}
inline void set_peer_latency_score_enabled(bool on)
{
    peer_latency_score_flag().store(on, std::memory_order_relaxed);
}

struct DashPeerInfo
{
    enum class Source { coind, addr_crawl, manual, dns_seed, fixed_seed };

    NetService          address;
    AddrClass           addr_class{AddrClass::invalid}; // cached classification (Bitcoin Core style)
    int                 score{0};
    Source              source{Source::coind};
    bool                is_protected{false};    // local dashd node — never drop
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

    // PR-0 ARRIVAL INSTRUMENTATION (record-only): per-datum-class delivery
    // latency EWMA (tip_body / mnlistdiff / qrinfo) for THIS peer. A later
    // coin-P2P PR's scorer would consult record_delivery()'s smoothed value to
    // prefer the carrier that actually answers fastest; in THIS PR it is pure
    // telemetry — compute_score() does NOT read it, so selection is unchanged.
    PeerDeliveryLatency delivery_latency;

    // Feed one observed request->reply latency (monotonic ms) for a datum class.
    // Pure EWMA update; never touches score/backoff/eligibility.
    void record_delivery(DatumClass cls, int64_t latency_ms)
    {
        delivery_latency.observe(cls, latency_ms);
    }

    // PR-1 LATENCY-AWARE SCORING. A second latency source: the PeerLiveness
    // ping/pong round-trip time (PeerLiveness measures it per peer). It is a
    // datum-class-agnostic responsiveness signal used as the FALLBACK when the
    // peer has not yet answered a real fetch (tip_body / mnlistdiff / qrinfo).
    // Pure EWMA record, same class as delivery_latency; never gates anything.
    DeliveryLatencyEwma ping_rtt;

    // Feed one observed ping->pong RTT (monotonic ms) for THIS peer.
    void record_ping_rtt(int64_t rtt_ms)
    {
        ping_rtt.observe(rtt_ms);
    }

    // Read accessors (telemetry / scoring input). -1 before any sample.
    int64_t delivery_ewma_ms(DatumClass cls) const { return delivery_latency.ewma_ms(cls); }
    int64_t ping_rtt_ewma_ms() const { return ping_rtt.ewma_ms(); }

    // The single latency figure the scorer consults, in ms, or -1 if this peer
    // has produced NO latency sample at all (=> neutral term). Preference:
    //   1. tip_body delivery EWMA  — the live-serve datum peer selection is
    //      ultimately optimizing the delivery of;
    //   2. else the fastest other measured delivery class (mnlistdiff/qrinfo);
    //   3. else the PeerLiveness ping RTT.
    int64_t representative_latency_ms() const
    {
        const int64_t tip = delivery_latency.ewma_ms(DatumClass::TipBody);
        if (tip >= 0) return tip;
        int64_t best = -1;
        for (size_t i = 0; i < static_cast<size_t>(DatumClass::Count); ++i) {
            const int64_t e = delivery_latency.get(static_cast<DatumClass>(i)).ewma_ms();
            if (e >= 0 && (best < 0 || e < best)) best = e;
        }
        if (best >= 0) return best;
        return ping_rtt.ewma_ms();
    }

    // Bounds for the latency tie-breaker. Deliberately SMALLER in magnitude
    // than the structural score signals (source +/-50, in_tried +50, age
    // +/-50) so latency reorders peers WITHIN a preference tier rather than
    // promoting a daemon-learned peer over an addr-crawl one on speed alone.
    static constexpr int     kLatencyScoreMax = 25;   // clamp magnitude (points)
    static constexpr int64_t kLatencyRefMs    = 200;  // term == 0 at this latency

    // Bounded, clamped latency tie-breaker (points added to compute_score()).
    //   OFF, or no latency sample      => 0  (byte-identical to master)
    //   faster than kLatencyRefMs      => positive, up to +kLatencyScoreMax
    //   slower than kLatencyRefMs      => negative, down to -kLatencyScoreMax
    // Monotonically DECREASING in latency, so the faster deliverer ranks up.
    // Integer arithmetic only (deterministic; the KAT locks the exact values).
    int latency_score_term() const
    {
        if (!peer_latency_score_enabled()) return 0;
        const int64_t lat = representative_latency_ms();
        if (lat < 0) return 0;
        int64_t term = (kLatencyRefMs - lat) * kLatencyScoreMax / kLatencyRefMs;
        if (term >  kLatencyScoreMax) term =  kLatencyScoreMax;
        if (term < -kLatencyScoreMax) term = -kLatencyScoreMax;
        return static_cast<int>(term);
    }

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
        last_attempt = std::chrono::steady_clock::now();
        backoff_sec = std::min(backoff_sec * 2, is_protected ? 600 : 3600);
    }

    // #940: an outbound dial that never completed the socket (ECONNREFUSED /
    // ETIMEDOUT / DNS-resolve error). Weighted MORE heavily than a post-
    // handshake disconnect: a peer that never answered is worse evidence than
    // one that answered and dropped. So on top of the shared attempt++/backoff
    // this also drops the raw score directly (record_disconnected leaves score
    // untouched), pushing the dead target down the ranking as well as gating it.
    // Stamping last_attempt makes can_retry()'s backoff branch actually gate the
    // next attempt — without a stamp it stays at the epoch and backoff is inert.
    void record_dial_failed()
    {
        ++attempt_count;
        last_attempt = std::chrono::steady_clock::now();
        score -= 15;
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

        // Source bonus: prefer addr-crawl peers, penalise daemon-learned peers.
        // This is what pulls the embedded arm OFF the local dashd's peer view
        // onto an independent one.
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

        // PR-1 LATENCY-AWARE SCORING (default-OFF): bounded, clamped
        // tie-breaker that prefers the peer answering our requests fastest.
        // OFF => term is exactly 0 => byte-identical to master. It only
        // reorders preference within the already-eligible set; it never
        // gates eligibility (is_protected returned 999999 above, untouched).
        s += latency_score_term();

        return s;
    }
};

// ─── Peer manager configuration ──────────────────────────────────────────────
struct DashPeerManagerConfig
{
    int         max_peers{20};
    int         min_peers{5};
    int         max_concurrent_connections{3};
    int         max_connections_per_cycle{5};
    int         base_backoff_sec{30};
    int         max_backoff_sec{3600};
    int         max_connection_attempts{10};
    int         refresh_interval_sec{1800};     // 30 min getpeerinfo re-bootstrap
    int         peer_db_save_interval_sec{300};
    int         maintenance_interval_sec{5};
    bool        disable_discovery{false};       // isolated network — only connect to specified peers
    std::set<uint16_t> valid_ports;             // only connect to peers on known ports (DASH: 9999/19999)

    // Hardening: network group limits (Sybil resistance)
    int         max_peers_per_group{4};         // max peers from same /16 (IPv4) or /32 (IPv6)
    int         max_new_peers_per_group{3};     // stricter limit for unverified (new) peers
    int         anchor_count{2};                // number of anchor connections to persist

    // PR-4 ASN/GEO DIVERSITY (--embedded-asn-diversity). DEFAULT OFF => the dial
    // plan is byte-identical to master. When on, get_peers_to_connect() applies
    // enforce_asn_diversity() so the head of the returned candidate list (the
    // fast path + its backup) spans >= min_race_asns INDEPENDENT ASN buckets
    // when the candidate pool allows it. Pure reordering of already-scored,
    // already /16-group-diverse candidates; never changes WHAT is fetched.
    bool        asn_diversity{false};           // OFF => no behavioural change
    int         asn_race_slots{2};              // head slots required to be ASN-diverse
    int         min_race_asns{2};               // >= this many distinct ASNs across the head
};

// ─── DashCoinPeerManager ─────────────────────────────────────────────────────
class DashCoinPeerManager
{
public:
    using GetPeerInfoFn = std::function<std::vector<NetService>()>;

    DashCoinPeerManager(boost::asio::io_context& ioc,
                        const std::string& symbol,
                        const std::string& data_dir,
                        const DashPeerManagerConfig& config)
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

    ~DashCoinPeerManager() { stop(); }

    /// Set callback to get peers from dashd via RPC getpeerinfo (optional).
    void set_getpeerinfo_fn(GetPeerInfoFn fn) { m_getpeerinfo_fn = std::move(fn); }

    /// Register the protected/pinned local dashd node. Score=999999, never
    /// dropped, and it becomes the always-preferred dial target that carries
    /// the redundant block-broadcast leg — coexisting with the discovered
    /// diverse peer set. Returns true if the address is valid and registered.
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
        peer.source = DashPeerInfo::Source::manual;
        peer.first_seen = std::chrono::steady_clock::now();
        peer.last_seen = std::chrono::steady_clock::now();
        peer.max_attempts = 999999; // never give up
        m_local_node_key = key;
        LOG_INFO << "[" << m_symbol << "] Protected local dashd node (pinned): " << key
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
    /// When DNS + fixed seeds are exhausted, these nodes are queried via
    /// GET /api/coin_peers to bootstrap peer addresses.
    /// Format: {"host", port} (HTTP, no path needed)
    void set_http_peer_seeds(std::vector<std::pair<std::string, uint16_t>> seeds)
    {
        m_http_peer_seeds = std::move(seeds);
    }

    /// Start peer management (bootstrap + periodic refresh + maintenance).
    void start()
    {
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
        LOG_INFO << "[" << m_symbol << "] DashCoinPeerManager started: "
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
        m_dns_resolver.cancel();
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
        std::lock_guard<std::mutex> lock(m_mutex);
        try_add_peer_locked(addr, DashPeerInfo::Source::addr_crawl, /*require_routable=*/true,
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
                    ? peer_network_group(peer.address.address()) : peer.network_group;
                connected_groups[grp]++;
            }
        }

        // Score-sorted candidates, preferring tried peers (50% bonus).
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
                ? peer_network_group(ep->host()) : peer.network_group;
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
                auto grp = peer_network_group(ep->host());
                if (connected_groups[grp] >= MAX_OUTBOUND_PER_GROUP
                    && !grp.empty()) continue;
                result.push_back(*ep);
                connected_groups[grp]++;
            }
        }

        // PR-4 (--embedded-asn-diversity, default OFF): reorder the already
        // score-sorted, /16-group-diverse result so the head (fast path + its
        // backup) spans >= min_race_asns INDEPENDENT ASN buckets when the pool
        // allows it. Pure reordering of THIS node's own dial candidates; it
        // never adds, drops, or alters a target, and every fetched reply still
        // flows through the identical self-checks. OFF => untouched order.
        if (m_config.asn_diversity && result.size() > 1) {
            result = enforce_asn_diversity(
                result,
                [](const PeerEndpoint& ep) { return peer_asn_group(ep.host()); },
                static_cast<std::size_t>(m_config.asn_race_slots),
                m_config.min_race_asns);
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
        m_connected_keys.insert(key);           // live connected count (emergency drive)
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
        m_connected_keys.erase(key);            // live connected count (emergency drive)
    }

    /// #940: Notify that an OUTBOUND DIAL to a peer failed before the socket
    /// came up (connect/DNS-resolve error — never reached the handshake, so
    /// notify_connected/notify_disconnected never fire for it). Applies the
    /// heavier dial-failure penalty (attempt++/backoff + score drop) so dead
    /// top-scored seeds stop being re-selected on every 60s dial-plan refresh.
    /// The key must match the manager's stored key (PeerEndpoint::to_string() ==
    /// the dialed NetService::to_string()); an unknown key is a silent no-op.
    void notify_dial_failed(const std::string& key)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto* peer = ensure_working_entry_locked(key);
        if (peer) {
            peer->record_dial_failed();
            // #940 feedback also reaches the bucketed DB: a counted
            // failed attempt lowers GetChance() so Select() stops
            // re-drawing the dead target (mirrors dashd Attempt()).
            m_addrman.attempt(peer->address);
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
        if (m_config.disable_discovery) return false;
        return connected_count < m_config.min_peers;
    }

    // ─── Emergency seed re-arm (never-re-arm defect fix) ─────────────────────
    //
    // The initial fixed-seed (60s) and HTTP (90s) fallbacks each fire exactly
    // ONCE and DNS is resolved once at start; nothing re-triggers them if the
    // peer count later falls below min_peers (churn / seed flap / boot-time DNS
    // failure). Drives a self-backing-off re-arm cycle off the maintenance tick,
    // guarded against timer storms, with an explicit recovery reset. All state
    // is touched only on the io_context thread (maintenance + timer handlers),
    // so the latch/counter need no lock; peer-map reads keep m_mutex.

    /// Saturating binary exponential backoff: min(base << n, cap), overflow-safe.
    /// Never a bare `base << n` — early-saturates at the cap so the shift cannot
    /// overflow for large n (mirrors the emergency-decay overflow precedent).
    static int saturating_backoff_delay(int base, int n, int cap)
    {
        if (base < 0) base = 0;
        long long delay = base;
        for (int i = 0; i < n && delay < cap; ++i)
            delay <<= 1;
        return delay > cap ? cap : static_cast<int>(delay);
    }

    /// Re-arm delay for the n-th consecutive attempt (0-based). base is floored
    /// at 60s so the emergency path never re-arms faster than the original
    /// 60s/90s one-shot tiers; escalation saturates at max_backoff_sec (~1h).
    int emergency_delay_sec(int n) const
    {
        const int base = std::max(m_config.base_backoff_sec, 60);
        return saturating_backoff_delay(base, n, m_config.max_backoff_sec);
    }

    int  emergency_attempt_count() const { return m_emergency_attempt; }
    bool emergency_active() const        { return m_emergency_active; }

    /// Arm ONE emergency re-arm cycle. Idempotent under the latch: while a cycle
    /// is pending, subsequent maintenance ticks no-op (no timer storm). The
    /// dedicated m_emergency_timer is independent of the initial one-shot
    /// m_fixed_seed_timer / m_http_seed_timer (never stomps their first window).
    void arm_emergency_fallbacks()
    {
        if (!m_running) return;
        if (m_emergency_active) return;          // re-entry guard: cycle pending

        m_emergency_active = true;
        const int delay = emergency_delay_sec(m_emergency_attempt);
        ++m_emergency_attempt;                   // increments per SCHEDULED re-arm

        LOG_WARNING << "[" << m_symbol << "] Emergency peer re-arm #"
                    << m_emergency_attempt << " scheduled in " << delay
                    << "s (starved below min_peers=" << m_config.min_peers << ")";

        m_emergency_timer.expires_after(std::chrono::seconds(delay));
        m_emergency_timer.async_wait(
            [this](const boost::system::error_code& ec) {
                handle_emergency_timer(ec);
            });
    }

    /// Emergency re-arm timer handler (factored so the KAT can drive a firing
    /// without real time). Releases the latch at the TOP so the next starved
    /// tick can arm the following (longer) delay; early-returns on cancel/
    /// shutdown; otherwise re-runs all three fallback tiers.
    void handle_emergency_timer(const boost::system::error_code& ec)
    {
        m_emergency_active = false;              // release latch at TOP
        if (ec || !m_running) return;            // cancel (stop) / shutdown
        run_emergency_refresh();
    }

    /// Reset the emergency backoff on recovery (connected >= min_peers). The
    /// next drop starts a fresh cycle from base. Logs once per recovery.
    void clear_emergency_state()
    {
        if (m_emergency_attempt != 0 || m_emergency_active) {
            LOG_INFO << "[" << m_symbol << "] Peer recovery: connected >= min_peers, "
                     << "emergency backoff reset (was attempt #"
                     << m_emergency_attempt << ")";
        }
        m_emergency_attempt = 0;
        m_emergency_active = false;
        m_emergency_timer.cancel();
    }

    /// Re-run all three fallback tiers (DNS re-resolve, fixed re-load, HTTP
    /// re-fetch), each isolated so a throwing tier cannot kill the io_context or
    /// abort the cycle. Shared by the emergency path.
    void run_emergency_refresh()
    {
        LOG_WARNING << "[" << m_symbol
                    << "] Emergency peer refresh: re-resolving DNS + fixed + HTTP seeds";
        try { bootstrap_from_dns_seeds(); }
        catch (const std::exception& e) {
            LOG_WARNING << "[" << m_symbol << "] Emergency DNS re-resolve error: " << e.what();
        }
        try { load_fixed_seeds(); }
        catch (const std::exception& e) {
            LOG_WARNING << "[" << m_symbol << "] Emergency fixed-seed reload error: " << e.what();
        }
        try { do_http_peer_fetch(); }
        catch (const std::exception& e) {
            LOG_WARNING << "[" << m_symbol << "] Emergency HTTP re-fetch error: " << e.what();
        }
    }

    const DashPeerManagerConfig& config() const { return m_config; }

    /// Whether discovery (getaddr) should be enabled.
    bool discovery_enabled() const
    {
        if (m_config.disable_discovery) return false;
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
                ? peer_network_group(p.address.address()) : p.network_group;
            groups.insert(grp);
        }
        s.unique_groups = static_cast<int>(groups.size());
        return s;
    }

    /// The selection score of a known peer (DashPeerInfo::compute_score(), the
    /// value get_peers_to_connect() ranks by), or nullopt for an unknown key.
    std::optional<int> peer_score(const std::string& key) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_peers.find(key);
        if (it == m_peers.end()) return std::nullopt;
        return it->second.compute_score();
    }

    const std::string& symbol() const { return m_symbol; }

    /// Return a random subset of verified (tried) peers for sharing via API.
    /// Only includes peers we've successfully connected to AND that are globally
    /// routable — prevents serving unverified, private, or loopback addresses.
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
    /// capacity gating, dedup, the daemon-peer overlap filter, and network
    /// group limits.
    ///
    /// @param require_routable  If true, rejects private/loopback/link-local
    ///                          addresses. Use for externally-sourced peers
    ///                          (addr crawl, DNS, HTTP). Set false for daemon
    ///                          peers (getpeerinfo) which may be LAN hosts.
    /// @return true if the peer was added, false if rejected.
    bool try_add_peer_locked(const NetService& addr, DashPeerInfo::Source source,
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
        if (source != DashPeerInfo::Source::coind
            && !m_coind_peers.count(ep->to_string()))
            m_addrman.add(ep->to_net_service(), source_host);

        // ── Capacity gating ──
        if (static_cast<int>(m_peers.size()) >= m_config.max_peers) return false;

        // ── Dedup + daemon-peer overlap filter ──
        // A non-daemon source whose address matches one the daemon already
        // knows is REJECTED: the whole point is an INDEPENDENT peer set, so we
        // don't re-add the dashd's own peers under a preferred source.
        auto key = ep->to_string();
        if (m_peers.count(key)) return false;
        if (source != DashPeerInfo::Source::coind && m_coind_peers.count(key)) return false;

        // ── Network group limits (Sybil resistance) ──
        auto group = peer_network_group(ep->host());
        bool is_untried_source = (source == DashPeerInfo::Source::addr_crawl
                                || source == DashPeerInfo::Source::dns_seed
                                || source == DashPeerInfo::Source::fixed_seed);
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
    DashPeerInfo* ensure_working_entry_locked(const std::string& key)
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
        peer.source = DashPeerInfo::Source::addr_crawl;
        peer.network_group = peer_network_group(ep->host());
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
                ? peer_network_group(p.address.address()) : p.network_group;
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
    /// Partition resistance: we reconnect to known-good peers before any new ones.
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
        if (!m_getpeerinfo_fn) return;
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
                if (try_add_peer_locked(addr, DashPeerInfo::Source::coind,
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

            // Emergency seed re-arm drive (never-re-arm defect fix): observe the
            // live connected-peer count and, while starved below min_peers, run a
            // self-backing-off fallback cycle guarded by the re-entry latch;
            // reset the backoff on recovery.
            int connected;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                connected = static_cast<int>(m_connected_keys.size());
            }
            if (needs_emergency_refresh(connected))
                arm_emergency_fallbacks();
            else
                clear_emergency_state();
        });
    }

    // ─── JSON persistence ────────────────────────────────────────────────

    std::string db_path() const
    {
        std::filesystem::path dir;
        if (m_data_dir.empty() || m_data_dir == ".")
            dir = ::core::filesystem::config_path() / "dash_embedded_peers";
        else
            dir = m_data_dir;
        std::filesystem::create_directories(dir);
        // Defense-in-depth (CodeQL cpp/path-injection): m_symbol is a hardcoded
        // ticker literal at every production ctor site, but never let it become a
        // path component. Reject anything non-alphanumeric.
        std::string sym = m_symbol;
        const bool clean = !sym.empty() && sym.size() <= 16 &&
            std::all_of(sym.begin(), sym.end(),
                        [](unsigned char c) { return std::isalnum(c) != 0; });
        if (!clean) {
            LOG_WARNING << "[DashPeerManager] non-alphanumeric coin symbol '"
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
                    peer.source = static_cast<DashPeerInfo::Source>(
                        pj.value("source", 0));
                    peer.is_protected = pj.value("protected", false);
                    peer.in_tried = pj.value("in_tried", false);
                    peer.network_group = pj.value("network_group", "");
                    if (peer.network_group.empty()) {
                        peer.network_group = peer_network_group(ep->host());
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
        if (m_dns_seeds.empty()) return;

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
            if (try_add_peer_locked(addr, DashPeerInfo::Source::dns_seed,
                                    /*require_routable=*/true))
                ++added;
        }
        LOG_INFO << "[" << m_symbol << "] DNS seeds: " << peers.size()
                 << " resolved, " << added << " new peers added, "
                 << m_peers.size() << " total";
    }

    void load_fixed_seeds()
    {
        if (m_fixed_seeds.empty()) return;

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
            if (try_add_peer_locked(addr, DashPeerInfo::Source::fixed_seed,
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
        if (m_fixed_seeds.empty()) return;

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
    /// io_context. Fires 90s after start (after DNS + fixed seeds tried).
    void schedule_http_peer_fallback()
    {
        if (m_http_peer_seeds.empty()) return;

        m_http_seed_timer.expires_after(std::chrono::seconds(90));
        m_http_seed_timer.async_wait([this](const boost::system::error_code& ec) {
            if (ec || !m_running) return;
            do_http_peer_fetch();
        });
    }

    /// HTTP peer-fetch body, shared by the initial 90s one-shot and the
    /// emergency re-arm path. Skips when we already have >= min_peers tried
    /// peers; otherwise runs the blocking fetch on a detached thread and posts
    /// results back to the io_context.
    void do_http_peer_fetch()
    {
        if (m_http_peer_seeds.empty()) return;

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

        LOG_INFO << "[" << m_symbol << "] Fetching peers from "
                 << m_http_peer_seeds.size() << " c2pool seed nodes...";

        // Detached thread: blocking HTTP fetch, results posted to ioc
        auto seeds = m_http_peer_seeds; // copy for thread
        auto symbol = m_symbol;
        auto* self = this;
        std::thread([seeds, symbol, self]() {
            std::vector<NetService> result;
            // JSON key for the DASH chain feed.
            std::string key = "dash";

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

    /// Add peers from an HTTP /api/coin_peers fetch.
    void add_http_peers(const std::vector<NetService>& peers)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        int added = 0;
        for (auto& addr : peers) {
            // HTTP seeds are external — require routable
            if (try_add_peer_locked(addr, DashPeerInfo::Source::addr_crawl,
                                    /*require_routable=*/true))
                ++added;
        }
        if (added > 0)
            LOG_INFO << "[" << m_symbol << "] Added " << added
                     << " peers from HTTP seed, " << m_peers.size() << " total";
    }

    /// Lightweight blocking HTTP GET — fetches /api/coin_peers from a
    /// c2pool seed node. Uses raw TCP sockets (no boost::beast dependency).
    static std::vector<NetService> http_fetch_coin_peers(
        const std::string& host, uint16_t port, const std::string& chain_key)
    {
        std::vector<NetService> result;
        try {
            boost::asio::io_context tmp_ioc;
            boost::asio::ip::tcp::resolver resolver(tmp_ioc);
            auto endpoints = resolver.resolve(host, std::to_string(port));

            boost::asio::ip::tcp::socket sock(tmp_ioc);
            boost::asio::connect(sock, endpoints);

            // Send HTTP GET
            std::string request =
                "GET /api/coin_peers HTTP/1.0\r\n"
                "Host: " + host + "\r\n"
                "User-Agent: c2pool/0.1\r\n"
                "Connection: close\r\n\r\n";
            boost::asio::write(sock, boost::asio::buffer(request));

            // Read response
            std::string response;
            boost::system::error_code ec;
            char buf[4096];
            while (true) {
                size_t n = sock.read_some(boost::asio::buffer(buf), ec);
                if (n > 0) response.append(buf, n);
                if (ec) break;
            }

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
    DashPeerManagerConfig m_config;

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
    boost::asio::steady_timer m_emergency_timer;    // never-re-arm defect fix

    // Emergency re-arm state — io_context-thread only (no lock needed; see 2.2)
    bool m_emergency_active{false};                 // re-entry latch (one cycle pending)
    int  m_emergency_attempt{0};                    // consecutive-attempt counter n

    mutable std::mutex m_mutex;
    /// Bucketed new/tried address DB (dashd CAddrMan port). mutable:
    /// draws and samples only permute internal iteration state, and the
    /// DB carries its own lock (always taken AFTER m_mutex, never the
    /// reverse — CoinAddrMan calls nothing back).
    mutable core::CoinAddrMan m_addrman;
    std::map<std::string, DashPeerInfo> m_peers;    // key = "host:port"
    std::set<std::string> m_coind_peers;            // daemon's own peers (overlap filter)
    std::set<std::string> m_connected_keys;         // live-connected keys (emergency drive; under m_mutex)
    std::string m_local_node_key;
    std::vector<std::string> m_anchors;             // last N successfully connected (partition resistance)
    bool m_bootstrapped{false};
    bool m_running{false};
    /// Last member: destroyed first, so no seed round outlives the rest.
    c2pool::dns::ParallelSeedResolver m_dns_resolver;
};

} // namespace coin
} // namespace dash
