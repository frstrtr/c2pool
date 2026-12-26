// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "config_pool.hpp"
#include "store_rules_epoch.hpp"   // reverify_store_if_rules_changed
#include "config_coin.hpp"

#include <core/config.hpp>
#include <core/filesystem.hpp>
#include <core/tx_advertiser.hpp>
#include "params.hpp"
#include "share.hpp"
#include "share_tracker.hpp"
#include "whale_departure.hpp"
#include "pool_monitor.hpp"
#include "peer.hpp"
#include "messages.hpp"

#include <core/coin_params.hpp>
#include <pool/node.hpp>
#include <pool/sharechain_node.hpp>
#include <pool/protocol.hpp>
#include <core/message.hpp>
#include <core/reply_matcher.hpp>
#include <core/known_txs_eviction.hpp>
#include <sharechain/prepared_list.hpp>
#include <c2pool/storage/sharechain_storage.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <random>
#include <thread>

namespace dgb
{

// DGB config aggregator. LTC defines this in config.hpp; the DGB tree splits
// config into config_pool.hpp + config_coin.hpp with no aggregator header, so
// the alias lives here (the sole consumer is the node template below).
using Config = core::Config<PoolConfig, CoinConfig>;

struct HandleSharesData;

/// The heap object a ShareType variant points at. The ingest path ties a
/// share's received bytes (and, below, its ownership) to this POINTER, never
/// to the hash: a duplicate carries the same hash as the share the chain
/// already holds but is another allocation.
inline const void* share_ptr_id(const ShareType& s)
{
    return s.invoke_const([](auto* p) { return static_cast<const void*>(p); });
}

/// Give up ownership of the pointee WITHOUT freeing it, once the sharechain
/// holds it. Keeps the variant's alternative, nulls the pointer.
inline void share_release(ShareType& s)
{
    s.invoke([&s](auto* p) {
        using share_t = std::remove_pointer_t<decltype(p)>;
        s = static_cast<share_t*>(nullptr);
    });
}

/// Count of share objects freed because no owner took them. Read only by the
/// ownership tests (the sanitizer CI leg runs with leak detection off).
inline std::atomic<std::uint64_t>& orphan_share_destroy_counter()
{
    static std::atomic<std::uint64_t> n{0};
    return n;
}

/// Test probe: when set, called with the identity of each orphan share just
/// before it is freed. Null in production.
inline std::atomic<void (*)(const void*)>& orphan_share_destroy_probe()
{
    static std::atomic<void (*)(const void*)> probe{nullptr};
    return probe;
}

/// Free a share this container still owns (the sharechain never took it).
/// A released slot holds nullptr and is skipped.
inline void destroy_orphan_share(ShareType& s)
{
    const void* id = share_ptr_id(s);
    if (id == nullptr) return;
    if (auto* probe = orphan_share_destroy_probe().load(std::memory_order_relaxed))
        probe(id);
    s.destroy();
    orphan_share_destroy_counter().fetch_add(1, std::memory_order_relaxed);
}

/// The shares of one sharereply, OWNED: ShareType holds a raw pointer
/// (sharechain/share.hpp: `new` on load, freed only by destroy()), and the
/// only other container that frees one is the sharechain. Whatever is still
/// here at destruction is freed: a reply that came after its request timed
/// out or was cancelled, or one nobody moved into a batch.
struct OwnedShares
{
    std::vector<ShareType> m_items;
    std::vector<chain::RawShare> m_raw_items;

    OwnedShares() = default;
    // Held through a shared_ptr only.
    OwnedShares(const OwnedShares&) = delete;
    OwnedShares& operator=(const OwnedShares&) = delete;
    OwnedShares(OwnedShares&&) = delete;
    OwnedShares& operator=(OwnedShares&&) = delete;
    ~OwnedShares() { for (auto& s : m_items) destroy_orphan_share(s); }
};

/// The share getter's response type. The payload sits behind a shared_ptr:
/// core/reply_matcher.hpp copies the response on its way to the callback, so
/// an owning value type would free twice. A null m_owned is the empty
/// response the matcher makes on timeout or cancel.
struct ShareReplyData
{
    std::shared_ptr<OwnedShares> m_owned;

    OwnedShares& owned()
    {
        if (!m_owned) m_owned = std::make_shared<OwnedShares>();
        return *m_owned;
    }
    std::size_t size() const { return m_owned ? m_owned->m_items.size() : 0; }
    bool empty() const { return size() == 0; }
};

class NodeImpl : public pool::SharechainNode<dgb::Config, dgb::ShareChain, dgb::Peer>
{

    using base_t = pool::SharechainNode<dgb::Config, dgb::ShareChain, dgb::Peer>;
    // Async share downloader:
    // ID = uint256 (matches sharereq id to sharereply id)
    // RESPONSE = parsed shares plus their original raw payloads
    // REQUEST args: req_id, peer, hashes, parents, stops
    using share_getter_t = ReplyMatcher::ID<uint256>
        ::RESPONSE<dgb::ShareReplyData>
        ::REQUEST<uint256, peer_ptr, std::vector<uint256>, uint64_t, std::vector<uint256>>;

protected:
    core::CoinParams m_coin_params;
    dgb::Handler m_handler;
    share_getter_t m_share_getter;
    ShareTracker m_tracker;
    // Phase 1c non-consensus local heuristic; compiled into the real node TU.
    // Driven from run_think() under the exclusive tracker lock; the result is
    // published into m_whale_departure_active for the IO/work threads to read.
    WhaleDepartureDetector m_whale_departure;
    // Lock-free publication of the detector verdict (see local_desired_target).
    std::atomic<bool> m_whale_departure_active{false};

    // Runtime P2P accept-floor, ratcheted 1400 -> 3500 by the desired-version
    // tally (oracle net.MINIMUM_PROTOCOL_VERSION, mutated at main.py:216). Seeded
    // from the cold config floor (PoolConfig::MINIMUM_PROTOCOL_VERSION) and lifted
    // by apply_min_protocol_ratchet() on the compute thread under m_tracker_mutex;
    // read lock-free by handle_version() on the IO thread. Latching (never lowers).
    std::atomic<uint32_t> m_runtime_min_protocol_version{
        PoolConfig::MINIMUM_PROTOCOL_VERSION};

    // Runtime sibling of the 60% version-switch gate (share_check step 2): on each
    // best-share advance, lift m_runtime_min_protocol_version once >=95% of the
    // window work behind the best share's parent desires the best share's VERSION.
    // Mirrors oracle main.py:213-216 + data.py:857. MUST be called under the
    // exclusive m_tracker_mutex (reads tracker chain + desired-version weights).
    void apply_min_protocol_ratchet();
    // Phase 3L non-consensus log-based pool monitor (attack/anomaly detection).
    // Driven from run_think() under the exclusive tracker lock on a ~30s cadence;
    // emits [MONITOR-*] log lines only — no consensus / sharechain effect.
    PoolMonitor m_pool_monitor;
    uint32_t m_last_monitor_ts{0};
    static constexpr uint32_t MONITOR_INTERVAL_S = 30;
    std::unique_ptr<c2pool::storage::SharechainStorage> m_storage;
    // False when the store's verified flags could not be cleared after a share
    // rules change (store_rules_epoch.hpp): every loaded share verifies again.
    bool m_trust_stored_verified = true;

    // Global pool of known transactions, populated by remember_tx and coin daemon.
    // Protocol handlers look up tx hashes here when processing shares.
    std::map<uint256, coin::Transaction> m_known_txs;
    // Insertion-order recency sidecar for m_known_txs. Recorded at each NEW
    // remember_tx insert; consumed by evict_known_txs_io_phase (once per
    // clean_tracker cycle, io thread) to evict OLDEST-first down to
    // m_max_known_txs instead of the old wholesale clear() (which dropped every
    // forwardable tx byte at once -> canonical "referenced unknown transaction"
    // disconnect). Tx-forwarding only; no consensus/mint state. See
    // core::evict_known_txs_to_cap (core/known_txs_eviction.hpp).
    std::deque<uint256> m_known_txs_order;

    // Thread pool for parallel share_init_verify (scrypt CPU work).
    // Keeps expensive crypto off the io_context thread.
    boost::asio::thread_pool m_verify_pool{4};

    // ── Async compute pipeline ──────────────────────────────────────────
    // think() runs on m_think_pool (1 thread) holding m_tracker_mutex exclusively.
    // The IO thread NEVER calls lock() — only try_to_lock(). If the mutex is
    // held by the compute thread, the IO thread defers the operation and continues
    // processing network I/O, keepalive timers, and stratum. This eliminates the
    // event loop freeze that previously caused all peers to timeout simultaneously.
    //
    // Synchronization contract:
    //   Compute thread: unique_lock(m_tracker_mutex)     — exclusive, blocking
    //   IO thread reads: shared_lock(try_to_lock)        — non-blocking, skip if busy
    //   IO thread writes: unique_lock(try_to_lock)       — non-blocking, queue if busy
    boost::asio::thread_pool m_think_pool{1};
    std::atomic<bool> m_think_running{false};
    std::atomic<bool> m_clean_running{false};
    std::optional<bool> m_torn_down;   // stop_for_teardown()'s result (owner thread only)
    mutable std::shared_mutex m_tracker_mutex;

    // ── Lock-free stats snapshot ─────────────────────────────────────────
    // Published by think() on the compute thread under m_tracker_mutex.
    // Read by ALL consumers (sync_status, loading page, global_stats,
    // graph data, etc.) WITHOUT needing the tracker lock.
    //
    // This is the c2pool equivalent of p2pool's reactor-thread stats
    // variables: updated atomically each think() cycle, always available.
    // Eliminates the systemic "0/empty" data problem where 20+ callbacks
    // returned stale data whenever think() held the exclusive lock.
    struct TrackerSnapshot {
        int chain_count{0};
        int verified_count{0};
        int head_count{0};
        int orphan_shares{0};
        int dead_shares{0};
        int fork_count{0};
        double pool_hashrate{0};
    };
    void publish_snapshot() {
        TrackerSnapshot s;
        s.chain_count = static_cast<int>(m_tracker.chain.size());
        s.verified_count = static_cast<int>(m_tracker.verified.size());
        s.head_count = static_cast<int>(m_tracker.chain.get_heads().size());
        s.fork_count = s.head_count;
        std::lock_guard<std::mutex> lock(m_snapshot_mutex);
        m_snapshot = s;
    }
    mutable std::mutex m_snapshot_mutex;
    TrackerSnapshot m_snapshot;

    // ── Lock-free peer-info snapshot (display-only) ──────────────────────
    // m_peers / m_outbound_addrs are IO-thread-owned with NO lock; the
    // dashboard peer panel (set_peer_info_fn -> /peer_list, /peer_versions, …)
    // is served from the WebServer. Iterating those std::maps off the IO
    // thread while handle_version inserts / error()+close_connection erase
    // rebalances the tree under the reader's iterator -> freed-memory GP-fault
    // (back-port of the DASH #828 fix). So the JSON is BUILT on the IO thread
    // (publish_peer_info_snapshot, at every peer add/remove + the think
    // IO-phase for uptime freshness) and get_peer_info_json returns this copy
    // lock-free — it NEVER touches the live maps. Guarded by the existing
    // m_snapshot_mutex (held only for the swap; never nested with the tracker).
    nlohmann::json m_peer_info_snapshot = nlohmann::json::array();

    // Identity of the compute thread (m_think_pool's single thread).
    // Used by TrackerReadGuard to skip shared_lock when the caller is
    // already on the compute thread (which holds exclusive lock).
    std::atomic<std::thread::id> m_compute_thread_id{};

    // Pending share batches queued while think() holds the mutex.
    // Drained on the IO thread after think() releases the lock.
    // Uses unique_ptr because HandleSharesData is forward-declared here.
    struct PendingShareBatch {
        std::unique_ptr<HandleSharesData> data;
        NetService addr;
    };
    std::vector<PendingShareBatch> m_pending_adds;
    // Cap on m_pending_adds (the LTC/BTC value). The queue is drained only by
    // a cycle's IO phase, so a slow or stuck think() used to let it grow with
    // every batch a peer sent, each holding its deserialised shares. At the
    // cap the OLDEST queued batch is dropped for the incoming one (as LTC):
    // the newest batches extend the current tip. A dropped share is asked for
    // again by the next run_think() whose think() wants it (a child's missing
    // parent): only run_think's IO phase downloads, and it runs on the next
    // arriving batch or best-share advert; clean_tracker's inline think()
    // discards what it wants. Under heavy inbound traffic the recovery is
    // delayed, not stalled.
    // The cap bounds the queue in BATCHES, not memory: one sharereply can
    // carry about 1000 shares, and LTC's shares/bytes admission budget
    // (ltc/ingest_budget.hpp) is not ported.
    static constexpr size_t MAX_PENDING_ADDS = 256;
    // Batches dropped at the cap (0 on a healthy node). IO thread.
    uint64_t m_pending_adds_dropped = 0;

    // Top-5 scored heads from last think() — used by clean_tracker()
    // to protect the best chains from head pruning (p2pool node.py:363).
    std::vector<uint256> m_last_top5_heads;

    // Buffer of newly verified share hashes, flushed to LevelDB periodically
    std::vector<uint256> m_verified_flush_buf;

    // Buffer of pruned share hashes, batch-deleted from LevelDB after clean_tracker()
    std::vector<uint256> m_removal_flush_buf;

public:
    NodeImpl()
        : m_coin_params(dgb::make_coin_params(false)),
          m_share_getter(nullptr,
            [](uint256, peer_ptr, std::vector<uint256>, uint64_t, std::vector<uint256>){})
    {
        m_tracker.m_params = &m_coin_params;
        wire_chain_hooks();
    }

    NodeImpl(boost::asio::io_context* ctx, config_t* config)
        : m_coin_params(dgb::make_coin_params(config->m_testnet)),
          base_t(ctx, config),
          m_share_getter(ctx,
            [](uint256 req_id, peer_ptr to_peer,
               std::vector<uint256> hashes, uint64_t parents,
               std::vector<uint256> stops)
            {
                auto rmsg = dgb::message_sharereq::make_raw(req_id, hashes, parents, stops);
                to_peer->write(std::move(rmsg));
            },
            15)  // p2pool p2p.py:80: timeout=15 for share requests
    {
        m_tracker.m_params = &m_coin_params;

        // Seed addr store with hardcoded bootstrap peers
        m_addrs.load(config->pool()->m_bootstrap_addrs);
        m_link_records.pin(config->pool()->m_bootstrap_addrs);   // backoff cap 120 s
        m_link_records.cap_operator_peers([this](const NetService& a) { return is_whitelisted(a); });
        // Randomise our nonce so we detect self-connections
        std::mt19937_64 rng(std::random_device{}());
        m_nonce = rng();
        // Route m_chain (used by BaseNode) to the tracker's main chain
        m_chain = &m_tracker.chain;

        // Open LevelDB storage and load any persisted shares. The net_name keys the
        // per-coin LevelDB directory (SharechainStorage -> config_path/<net_name>), so
        // it MUST be DGB-specific: an LTC-mirror "litecoin" here would collide the DGB
        // sharechain DB with c2pool-ltc on a shared host. Bucket-1 isolation primitive.
        std::string net_name = config->m_testnet ? "digibyte_testnet" : "digibyte";
        m_storage = std::make_unique<c2pool::storage::SharechainStorage>(net_name);
        // A store written under older DGB share rules has its verified flags
        // cleared once first (store_rules_epoch.hpp): the shares are kept and
        // verified again; on a failure no stored flag is trusted this run.
        if (m_storage && m_storage->is_available())
            m_trust_stored_verified = reverify_store_if_rules_changed(
                *m_storage, core::filesystem::config_path() / net_name / "dgb_share_rules_epoch");
        load_persisted_shares();

        wire_chain_hooks();
    }

private:
    /// The tracker and chain hooks, wired by BOTH constructors so the
    /// default-constructed node of the unit tests runs the same rules. Each
    /// runs where the tracker is changed: under the exclusive tracker lock
    /// (think() and clean_tracker() on the compute thread, phase 2 and the
    /// local-share verify on the IO thread), and every reader of the two
    /// raw-byte maps below holds that lock too.
    ///
    /// The received bytes of a share live in m_raw_share_pending from the
    /// moment the chain adopts it, and move to m_raw_share_cache, the bytes
    /// send_shares relays, only once attempt_verify() accepts the share: that
    /// is where the required share target is checked (share_check.hpp), so
    /// a share that misses it never has relay bytes. Both maps are relay
    /// bytes only: send_shares and the LevelDB persist fall back to
    /// pack(share) on a miss.
    void wire_chain_hooks()
    {
        // (a) Verified: promote the share's received bytes to the relay
        // cache, then persist the flag (p2pool known_verified). Promotion
        // comes first so it never depends on the LevelDB flush.
        m_tracker.m_on_share_verified = [this](const uint256& hash) {
            auto it = m_raw_share_pending.find(hash);
            if (it != m_raw_share_pending.end())
            {
                m_raw_share_cache[hash] = std::move(it->second);
                m_raw_share_pending.erase(it);
            }
            m_verified_flush_buf.push_back(hash);
            if (m_verified_flush_buf.size() >= 50)
                flush_verified_to_leveldb();
        };

        // (b) Refused by attempt_verify(): its bytes are dropped. A later
        // pass that accepts it relays pack(share).
        m_tracker.m_on_share_verify_failed = [this](const uint256& hash) {
            m_raw_share_pending.erase(hash);
        };

        // (c) Removed from the chain (pruned, a bad share, a dropped tail):
        // buffer the LevelDB delete that clean_tracker() flushes after
        // drop-tails (p2pool main.py:269-270; unflushed shares are pruned at
        // the next startup by load_persisted_shares()), and drop the share's
        // bytes from both maps, so neither outlives chain membership.
        m_tracker.chain.on_removed([this](const uint256& hash) {
            m_removal_flush_buf.push_back(hash);
            m_raw_share_pending.erase(hash);
            m_raw_share_cache.erase(hash);
        });
    }

public:

    // INetwork: Pool node does not initiate disconnect — peer connections
    // manage their own lifecycle via close_connection()/error() below.
    void disconnect() override { }
    void connected(std::shared_ptr<core::Socket> socket) override;

    // ICommunicator (override BaseNode to track outbound lifecycle):
    void error(const message_error_type& err, const NetService& service, const std::source_location where = std::source_location::current()) override;
    void close_connection(const NetService& service) override;
    // INetwork: a dial that ended without a socket (refused, timed out, no
    // route). The Factory calls this from its connect handler through the
    // node's lifetime handle.
    void connect_failed(const NetService& addr) override;

    // BaseNode:
    void send_ping(peer_ptr peer) override;
    std::optional<pool::PeerConnectionType> handle_version(std::unique_ptr<RawMessage> rmsg, peer_ptr peer) override;

    // ltc
    void send_version(peer_ptr peer);

    /// Ban the host behind a self-connection, as canonical does (#1716 part B).
    void ban_self_connection(const NetService& addr);
    /// One hourly pass over m_banscores (p2pool-dgb-scrypt p2p.py:715).
    void forgive_transgressions();
    /// Apply every forgiveness pass due by `now` since the node started.
    void run_forgiveness(std::chrono::steady_clock::time_point now);
    void processing_shares(HandleSharesData& data, NetService addr);
    void processing_shares_phase2(HandleSharesData& data, NetService addr);
    /// Direct tracker access — compute-thread-only (already holds exclusive lock)
    /// or startup code (before compute thread exists).
    /// IO-thread code MUST use read_tracker() instead.
    ShareTracker& tracker() { return m_tracker; }
    const core::CoinParams& coin_params() const { return m_coin_params; }

    /// RAII guard for IO-thread tracker reads.
    /// - IO thread: acquires shared_lock(try_to_lock). Returns falsy if busy.
    /// - Compute thread: skips locking (exclusive already held). Always truthy.
    /// Guard lifetime = lock lifetime. No way to hold a dangling reference.
    class TrackerReadGuard {
        std::shared_lock<std::shared_mutex> lock_;
        ShareTracker& tracker_;
        bool ok_;
    public:
        TrackerReadGuard(std::shared_mutex& mtx, ShareTracker& t, bool on_compute)
            : lock_(mtx, std::defer_lock), tracker_(t)
        {
            if (on_compute) {
                ok_ = true;   // exclusive lock already held by caller
            } else {
                ok_ = lock_.try_lock();
            }
        }
        TrackerReadGuard(TrackerReadGuard&&) = default;
        TrackerReadGuard(const TrackerReadGuard&) = delete;
        TrackerReadGuard& operator=(const TrackerReadGuard&) = delete;
        TrackerReadGuard& operator=(TrackerReadGuard&&) = default;

        explicit operator bool() const { return ok_; }
        /// Held (or on the compute thread) and over `t`.
        bool guards(const ShareTracker& t) const { return ok_ && &tracker_ == &t; }
        ShareTracker& operator*()  { return tracker_; }
        ShareTracker* operator->() { return &tracker_; }
    };

    /// True if the calling thread is the compute thread (m_think_pool).
    /// Compute thread already holds exclusive lock — shared_lock must be skipped.
    bool is_compute_thread() const {
        return std::this_thread::get_id() == m_compute_thread_id.load(std::memory_order_relaxed);
    }

    /// Preferred tracker accessor for IO-thread callbacks.
    /// Returns a guard that:
    ///   - On IO thread: acquires shared_lock(try_to_lock). Check `if (!guard)` before use.
    ///   - On compute thread: skips locking (exclusive lock already held). Always valid.
    TrackerReadGuard read_tracker() {
        return TrackerReadGuard(m_tracker_mutex, m_tracker, is_compute_thread());
    }

    /// Acquire shared (reader) lock on the tracker mutex — BLOCKING.
    /// Only for consensus-critical paths (share creation) where skipping is not acceptable.
    /// IO-thread callers: prefer read_tracker() (non-blocking) unless you MUST have the lock.
    std::shared_lock<std::shared_mutex> tracker_shared_lock() {
        return std::shared_lock<std::shared_mutex>(m_tracker_mutex);
    }

    // Async share download — response delivered to callback when sharereply arrives
    void request_shares(uint256 id, peer_ptr peer,
                        std::vector<uint256> hashes, uint64_t parents,
                        std::vector<uint256> stops,
                        std::function<void(dgb::ShareReplyData)> callback)
    {
        m_share_getter.request(id, callback, id, peer, hashes, parents, stops);
    }

    // Called from HANDLER(sharereply) to complete a pending async request
    void got_share_reply(uint256 id, dgb::ShareReplyData shares)
    {
        try { m_share_getter.got_response(id, shares); }
        catch (const std::invalid_argument&) { /* request already timed out */ }
    }

    std::vector<dgb::ShareType> handle_get_share(std::vector<uint256> hashes, uint64_t parents, std::vector<uint256> stops, NetService peer_addr);

    /// Broadcast a new best-block notification to all connected P2P peers.
    void broadcast_bestblock(const coin::BlockHeaderType& header) {
        for (auto& [nonce, peer] : m_peers)
            peer->write(message_bestblock::make_raw(header));
    }

    /// Rebuild the lock-free peer-info snapshot. IO-THREAD ONLY (reads the
    /// IO-owned m_peers / m_outbound_addrs). Called at every peer add/remove
    /// and on the think IO-phase. Publishes under m_snapshot_mutex so the
    /// dashboard reader (get_peer_info_json) never touches the live maps.
    void publish_peer_info_snapshot() {
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& [nonce, peer] : m_peers) {
            if (!peer) continue;
            auto addr = peer->addr();
            bool incoming = (m_outbound_addrs.find(addr) == m_outbound_addrs.end());
            auto uptime_sec = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::steady_clock::now() - peer->m_connected_at).count();
            arr.push_back({
                {"address", addr.to_string()},
                {"version", peer->m_other_subversion},
                {"incoming", incoming},
                {"uptime", uptime_sec},
                {"downtime", 0},
                {"web_port", 0},
                // /peer_txpool_sizes (#2601): the bytes of txs this peer told
                // us to remember (100 + packed size each), the canonical
                // web.py peer_txpool_sizes = remembered_txs_size. IO thread,
                // where remember_tx / forget_tx change it.
                {"txpool_size", peer->m_remembered_txs_size}
            });
        }
        std::lock_guard<std::mutex> lock(m_snapshot_mutex);
        m_peer_info_snapshot = std::move(arr);
    }

    /// Return a JSON array of connected peer info for the /peer_list endpoint.
    /// Returns the IO-thread-published snapshot lock-free — it must NEVER
    /// iterate the live m_peers map (that races the IO thread's insert/erase
    /// -> freed-memory GP-fault; back-port of DASH #828).
    nlohmann::json get_peer_info_json() const {
        std::lock_guard<std::mutex> lock(m_snapshot_mutex);
        return m_peer_info_snapshot;
    }

    /// Register a callback invoked whenever a bestblock message is received
    /// from any peer (after relaying). Use this to trigger work refresh.
    void set_on_bestblock(std::function<void(const uint256&)> fn) { m_on_bestblock = std::move(fn); }

    /// Set the software version string announced to peers in P2P version messages.
    void set_software_version(std::string ver) { m_software_version = std::move(ver); }

    /// Send a set of shares (with any needed txs) to a single peer, and return
    /// the subset actually written (F2). Shares dropped by the tx-completeness
    /// gate are reported as NOT sent, so the caller leaves them un-marked and
    /// retries them on the next broadcast.
    ///
    /// Runs under its caller's tracker lock: `held` is the caller's shared
    /// lock on m_tracker_mutex (broadcast_share, readvertise_best_share). A
    /// thread must not lock a std::shared_mutex twice, so send_shares takes
    /// no lock of its own. A lock not owned, or on another mutex: nothing is
    /// sent (a rate-limited warning).
    std::vector<uint256> send_shares(peer_ptr peer,
                                     const std::vector<uint256>& share_hashes,
                                     const std::shared_lock<std::shared_mutex>& held);

    /// Broadcast a locally-generated (or newly-received) share to all peers.
    void broadcast_share(const uint256& share_hash);
    // LevelDB: the row of a share, and a locally created share stored like a
    // received one (caller holds the tracker lock). False: not stored.
    static c2pool::storage::SharechainStorage::ShareBatchEntry share_db_entry(ShareType& share,
                                                                               const chain::RawShare* raw);
    bool persist_local_share(const uint256& hash);

    /// Start downloading shares from a peer, beginning at `target_hash`.
    /// Recursively fetches parents until the chain is connected or CHAIN_LENGTH reached.
    /// Returns false only when the request was abandoned because the tracker
    /// was busy (no stops could be built); true otherwise. A target the chain
    /// already holds is not requested.
    bool download_shares(peer_ptr peer, const uint256& target_hash);

    /// The best share a peer names in its version message: downloaded when
    /// the chain does not have it, otherwise think() runs again. The chain is
    /// read only under the tracker guard, released before either call. While
    /// the tracker is busy the check is parked (defer_tracker_busy) and run
    /// again in the next IO phase of think() or clean_tracker(). IO thread.
    void check_version_best_share(std::weak_ptr<peer_t> peer, const uint256& best);

    /// Asks for `hash` (download_shares); when its stops build finds the
    /// tracker busy, parks it for the next IO phase instead, with `seq`
    /// passed on to defer_tracker_busy. IO thread; call it with no tracker
    /// guard held.
    void request_or_park(std::weak_ptr<peer_t> peer, const uint256& hash, uint64_t seq = 0);

    /// Parks `hash`, named by `peer`, after the tracker lock was busy, and
    /// counts it (m_download_busy_deferrals). One entry per hash. A peer
    /// naming a parked hash again takes the entry over only when the peer it
    /// waited on has gone, so a later namer leaving does not end a check an
    /// earlier, still connected namer is waiting on. Age: seq 0 is a new
    /// naming, which makes the entry the newest (a hash named again stays
    /// young); a re-park from the drain passes the entry's seq and keeps its
    /// age. At kDownloadRetryPendingCap entries room comes first from entries
    /// whose peer has gone (counted in m_download_retry_peer_gone), and only
    /// then from the oldest live entry (counted in m_download_retry_dropped).
    /// IO thread.
    void defer_tracker_busy(const uint256& hash, std::weak_ptr<peer_t> peer, uint64_t seq = 0);

    /// The IO phase of think() and clean_tracker(): runs the parked checks
    /// again. An entry whose peer has gone is dropped and counted
    /// (m_download_retry_peer_gone). With no peers the queue is kept. One
    /// shared try-lock reads the chain for all entries and is released before
    /// any request; busy: counted, every entry kept. Free: a hash the chain
    /// holds is done; any other is asked for again (request_or_park), and a
    /// busy stops build parks it again with the age it had. While parked, a
    /// check leaves the queue only when its peer leaves or the cap drops it,
    /// both counted; once asked for, it ends (download_shares' own outcome:
    /// sent, already in flight, or a hash given up after MAX_EMPTY_RETRIES
    /// empty replies). IO thread.
    void run_download_retries();

    /// Return the hash of our tallest chain head, or uint256::ZERO if empty.
    uint256 best_share_hash();

    /// The node's best for a caller that holds `held` (any thread): think()'s
    /// best when it is verified, else the best verified head by work, else
    /// ZERO. It reads only state written under the exclusive tracker lock (not
    /// the peer set). A guard that is not held, or is not over this node's
    /// tracker, gives ZERO.
    uint256 best_share_hash(const TrackerReadGuard& held);

    /// Phase 1c: whale-departure recovery state, published by run_think()'s
    /// detect() call under the tracker lock. Non-consensus -- only affects what
    /// THIS node mines, never share verification.
    bool whale_departure_active() const {
        return m_whale_departure_active.load(std::memory_order_relaxed);
    }

    /// Local mining target after whale-departure override: when recovery is
    /// active the desired share target is eased to pre_target3 (== MAX_TARGET,
    /// the easiest consensus-allowed difficulty); otherwise the caller's normal
    /// desired target passes through unchanged. Consumed by the local work path.
    uint256 local_desired_target(const uint256& normal_desired) const {
        return m_whale_departure_active.load(std::memory_order_relaxed)
            ? PoolConfig::max_target() : normal_desired;
    }

    /// Peer-facing advertisement of our head (version handshake + timer
    /// re-announce ONLY — never work creation).  Returns the verified head
    /// when we have one, otherwise the tallest RAW head so a fresh peer can
    /// begin download_shares() before our verified chain exists.  ROOT-2: on a
    /// --genesis node whose verified chain is still empty at handshake,
    /// best_share_hash() advertises NULL and the peer never downloads;
    /// advertising the raw head breaks that deadlock.
    uint256 advertised_best_share();

    /// Re-push our advertised head to every connected peer, bypassing the
    /// broadcast_share() de-dup set.  Fired on best-change and once on a timer
    /// after the verified chain first becomes non-empty, so a peer that
    /// handshook during the empty window can still ingest our chain.
    void readvertise_best_share();

    /// Load persisted shares from LevelDB storage into the tracker.
    void load_persisted_shares();
    void flush_verified_to_leveldb();

    /// Graceful shutdown: flush pending verified/removal buffers to LevelDB.
    void shutdown();

    /// Teardown before main destroys what the node calls into (the coin peer
    /// pool behind the won-block relay, the found-block report, the
    /// dashboard). Call once the run loop has ended, before main resets
    /// anything. The think and verify pools are stopped (queued work dropped)
    /// and joined within `deadline`; then the callbacks into main's objects
    /// are cleared. False when a running cycle outlived the deadline: nothing
    /// is cleared, and the caller must exit without destroying what the cycle
    /// uses. A second call returns the first call's result. The flush
    /// (shutdown()) is the caller's next step, once the stores may close. The
    /// node's owners do not matter here: a pending accept or dial keeps it
    /// alive until ~io_context.
    bool stop_for_teardown(std::chrono::milliseconds deadline);

    /// Start dialing outbound peers from AddrStore / bootstrap list.
    /// Maintains target outbound peer count active outbound connections.
    void start_outbound_connections();

    // ── have_tx / losing_tx advertisement (SEND side) ─────────────────────
    // c2pool was RECEIVE-ONLY for the p2pool tx-pool advertisement: the
    // protocol handlers ingest a peer's have_tx/losing_tx into
    // Peer::m_remote_txs, but we never advertised our OWN known-tx set. Every
    // canonical p2pool dashboard therefore rendered this node with txpool = 0
    // (real p2pool peers report 12k-16k), and peers could not tell which txs we
    // already hold, so remember_tx forwarded whole tx bodies needlessly.
    //
    // Canonical (p2pool python, p2pool/p2p.py): ONE full have_tx immediately
    // after the version handshake (p2p.py:276), then pure deltas off the
    // known_txs_var change events — added -> send_have_tx (p2p.py:243-248),
    // removed -> send_losing_tx (p2p.py:250-259), transitioned -> both in that
    // order (p2p.py:261-274). c2pool has no reactive variable, so
    // Peer::m_tx_advert reconstructs the per-peer view and each sweep emits the
    // diff; the sweep cadence mirrors node.py:298's 10s forget_old_txs loop.
    // See core/tx_advertiser.hpp for the full derivation and the wire bound.
    //
    // Header-inline to match the DASH lane (whose handle_version vtable body
    // must stay link-free for the rig-free KAT targets); this touches only
    // header-only message types plus peer->write.
    //
    // REWARD-SAFETY: tx hashes only. No consensus, share validation, subsidy,
    // coinbase, payee or won-block state is read or written here.
    void advertise_known_txs(peer_ptr only_peer = nullptr)
    {
        // Every live m_known_txs mutator (remember_tx inserts, and the cap
        // eviction in evict_known_txs_io_phase) runs on the IO thread, as does
        // this sweep. The NON-BLOCKING shared lock is kept as the established
        // #828 discipline for IO-thread readers; skip if the compute thread is
        // mid-cycle — the next sweep carries the identical delta 10s later.
        std::set<uint256> current;
        {
            std::shared_lock<std::shared_mutex> lk(m_tracker_mutex, std::try_to_lock);
            if (!lk.owns_lock())
                return;
            for (const auto& entry : m_known_txs)
                current.insert(entry.first);
        }

        // One clock reading for the whole sweep: run_tx_advert uses it both to
        // apply the per-peer min-emit interval (never two writes in flight on
        // one socket) and to stamp the peer after a send. IO-thread-local, so
        // Peer::m_tx_advert needs no locking.
        const auto now = std::chrono::steady_clock::now();

        auto advertise_one = [&current, now](const peer_ptr& p)
        {
            if (!p)
                return;
            core::run_tx_advert(
                p->m_tx_advert, current,
                [&p](const std::vector<uint256>& hashes)
                { p->write(dgb::message_have_tx::make_raw(hashes)); },
                [&p](const std::vector<uint256>& hashes)
                { p->write(dgb::message_losing_tx::make_raw(hashes)); },
                core::TX_ADVERT_MAX_HASHES_PER_MESSAGE, now);
        };

        if (only_peer)
        {
            advertise_one(only_peer);
            return;
        }
        // m_peers is IO-thread-owned and mutated only on this thread
        // (handle_version insert / error() erase), so plain iteration is safe.
        for (auto& entry : m_peers)
            advertise_one(entry.second);
    }


    /// Set desired number of outbound peers maintained by connection loop.
    /// A value of 0 disables outbound dialing.
    void set_target_outbound_peers(size_t count) { m_target_outbound_peers = count; }
    /// --offline: outbound sharechain dials go only to these (the
    /// --sharechain-addnode peers), never to addresses learned or stored.
    void set_outbound_named_only(std::vector<NetService> named)
    {
        m_outbound_named_only = true;
        m_outbound_named = std::move(named);
    }

    /// Set max total P2P peers (inbound + outbound).
    void set_max_peers(size_t count) { m_max_peers = count; }

    /// Set P2P ban duration (seconds).

    /// Set cache size limits for memory control.
    void set_cache_limits(size_t max_shared, size_t max_known_txs, size_t max_raw) {
        m_max_shared_hashes = max_shared;
        m_max_known_txs = max_known_txs;
        m_max_raw_shares = max_raw;
    }

    /// Set RSS memory limit in MB (abort if exceeded). Static because checked in process_shares.
    static void set_rss_limit_mb(long mb);

    /// Expose tracker mutex for IO-thread callbacks that access the tracker.
    /// Callers MUST use shared_lock(try_to_lock) — NEVER blocking lock().
    std::shared_mutex& tracker_mutex() { return m_tracker_mutex; }

    /// Unified share retention: single-pass prune of chain + verified + LevelDB.
    /// Replaces multi-pass trim with work-based dead head detection and
    /// deferred destruction for verified cascade safety.
    /// Called from run_think() on the ioc thread.
    void prune_shares(const uint256& best_share);

    /// Run the share tracker think() cycle: verifies chains, scores heads,
    /// identifies bad peers, and requests needed shares.
    /// Should be called periodically (e.g. after processing_shares or on a timer).
    void run_think();

    /// Fast-path: update best share after creating a local share.
    /// Bypasses run_think() scoring — just sets the new tip and triggers
    /// work refresh so miners immediately build on the new share.
    /// p2pool equivalent: set_best_share() → work_event.happened().
    void notify_local_share(const uint256& share_hash);

    /// Periodic maintenance: eat stale heads, drop tails, then run_think().
    /// Matches p2pool's clean_tracker() (node.py:355-402).
    void clean_tracker();

    /// Enforce m_max_known_txs on the m_known_txs tx-forward cache and publish
    /// the /p2p_stats known_txs gauges. IO-THREAD ONLY: remember_tx inserts
    /// into m_known_txs lock-free on the io thread. Called once per
    /// clean_tracker() cycle from its IO-phase post.
    void evict_known_txs_io_phase();

    /// Drain share batches queued while think() held the tracker mutex.
    /// Called on the IO thread after think() releases the lock.
    void drain_pending_adds();

    /// p2pool-style heartbeat: chain height, local/pool hashrate, orphan/DOA stats.
    /// Runs on a separate 30s timer — diagnostic only, not consensus-critical.
    void heartbeat_log();

    /// Set the block_rel_height function used by run_think() for chain scoring.
    /// fn(block_hash) should return confirmations from the coin daemon:
    ///   >= 0 : block is in main chain (0 = tip, higher = deeper)
    ///   <  0 : block is NOT in main chain (orphaned/stale)
    using block_rel_height_fn_t = std::function<int32_t(uint256)>;
    void set_block_rel_height_fn(block_rel_height_fn_t fn) { m_block_rel_height_fn = std::move(fn); }

    /// Lock-free stats snapshot — published by think(), never fails, never needs tracker lock.
    /// Inline definition must precede callers in the same header.
    TrackerSnapshot get_tracker_snapshot() const;
    int get_chain_count() const;
    int get_verified_count() const;

    /// Called when best_share changes (p2pool: new_work_event)
    /// Triggers immediate work update for all stratum miners.
    void set_on_best_share_changed(std::function<void()> fn) { m_on_best_share_changed = std::move(fn); }

    /// Called in the IO phase of every clean pass (IO thread, no tracker lock
    /// held), with whether that pass dropped tails. Single slot.
    void set_on_clean_pass(std::function<void(bool)> fn) { m_on_clean_pass = std::move(fn); }

    /// Callback to get local hashrate from stratum server (H/s)
    void set_local_hashrate_fn(std::function<double()> fn) { m_local_hashrate_fn = std::move(fn); }

    /// Local mining stats from RateMonitor (for p2pool-style status lines)
    struct LocalRateStats {
        double hashrate = 0;       // H/s (total local)
        double effective_dt = 0;   // seconds of data in window
        int total_datums = 0;      // pseudoshares in window
        int dead_datums = 0;       // dead (DOA) pseudoshares in window
    };
    void set_local_rate_stats_fn(std::function<LocalRateStats()> fn) { m_local_rate_stats_fn = std::move(fn); }

    /// Current PPLNS outputs {script_hex, satoshis} for payout display
    void set_current_pplns_fn(std::function<std::vector<std::pair<std::string, uint64_t>>()> fn) {
        m_current_pplns_fn = std::move(fn);
    }

    /// Node operator's payout script hex (for matching in PPLNS outputs)
    void set_node_payout_script_hex(const std::string& hex) { m_node_payout_script_hex = hex; }
    const std::string& get_node_payout_script_hex() const { return m_node_payout_script_hex; }

    /// Local miner scripts (from stratum sessions' pubkey_hashes → all script forms)
    void set_local_miner_scripts_fn(std::function<std::vector<std::string>()> fn) {
        m_local_miner_scripts_fn = std::move(fn);
    }

    /// Check whether a peer address is currently banned.

    /// ── Runtime admin API (pool peer bans + whitelist) ─────────────────
    /// All methods assumed to run on the io_context thread — callers
    /// (web_server HTTP handlers) dispatch via thread_safe_wrap().
    ///
    /// Returned JSON uses the shape:
    ///   {"ok": true|false, "error"?: "...", "bans": [...], "whitelist": [...]}
    nlohmann::json admin_whitelist_add(const std::string& host, uint16_t port);
    nlohmann::json admin_list_peers() const;
    nlohmann::json admin_drop_peer(const std::string& ip);
    nlohmann::json admin_dial_peer(const std::string& host, uint16_t port);

    /// Path to persisted whitelist file (~/.c2pool/pool_whitelist.json).
    /// Set by c2pool_refactored.cpp before start(); empty = no persistence.

    /// True if addr's IP matches a whitelist entry (IP or host:port).

protected:
    std::string m_software_version = "/c2pool:0.1/";  // overridden by set_software_version()
    // Per-host self-connection offence count (canonical Node.banscores). In
    // memory only, as canonical. Touched on the IO thread only.
    std::map<std::string, int> m_banscores;
    // Hourly forgiveness clock (canonical forgiveness_task, p2p.py:712-713).
    static constexpr std::chrono::seconds FORGIVENESS_INTERVAL{3600};
    std::chrono::steady_clock::time_point m_forgiveness_epoch = std::chrono::steady_clock::now();
    uint64_t m_forgiveness_passes = 0;
    std::function<void(const uint256&)> m_on_bestblock;
    std::function<void()> m_on_best_share_changed;
    std::function<void(bool)> m_on_clean_pass;
    std::function<double()> m_local_hashrate_fn;
    std::function<LocalRateStats()> m_local_rate_stats_fn;
    std::function<std::vector<std::pair<std::string, uint64_t>>()> m_current_pplns_fn;
    std::function<std::vector<std::string>()> m_local_miner_scripts_fn;
    std::string m_node_payout_script_hex;
    std::set<uint256> m_shared_share_hashes;  // de-dup set for broadcast_share
    std::set<uint256> m_rejected_share_hashes; // shares rejected by peers — never re-broadcast
    std::set<uint256> m_downloading_shares;   // hashes currently being fetched

    // Track share hashes that peers couldn't provide (empty reply).
    // After MAX_EMPTY_RETRIES failures, stop requesting — the share is
    // pruned from the network. p2pool avoids this via reactive desired_var
    // + sleep(1) backoff. We use explicit failure counting.
    static constexpr int MAX_EMPTY_RETRIES = 3;
    std::unordered_map<uint256, int, ShareHasher> m_download_fail_count;

    // Track req_id → peer addr for selective cancellation on disconnect.
    // p2pool has per-peer get_shares (GenericDeferrer), so connectionLost calls
    // respond_all() on just that peer's deferrer. c2pool has a shared m_share_getter,
    // so we track which req_ids belong to which peer for cancel-on-disconnect.
    std::map<uint256, NetService> m_pending_share_reqs;  // req_id → peer addr

    // Download requests abandoned because the tracker was busy when their
    // stops were built (download_shares).
    std::atomic<uint64_t> m_stops_lock_busy{0};
    // Download requests not sent because the chain already held the target
    // when the stops were built (download_shares).
    std::atomic<uint64_t> m_download_target_held{0};

    // Version-message best shares whose check found the tracker lock busy,
    // keyed by hash, each with the peer it waits on; run again in the next
    // IO phase of think() / clean_tracker() (run_download_retries). At most
    // kDownloadRetryPendingCap entries; IO thread only.
    struct ParkedCheck {
        std::weak_ptr<peer_t> peer;
        uint64_t seq = 0;   // age: the lowest is the oldest (see defer_tracker_busy)
    };
    std::map<uint256, ParkedCheck> m_download_retry_pending;
    uint64_t m_download_retry_seq = 0;
    static constexpr std::size_t kDownloadRetryPendingCap = 256;
    // Parks (each one counts, a peer naming a parked hash again included) and
    // drains that found the tracker busy.
    std::atomic<uint64_t> m_download_busy_deferrals{0};
    // Entries the cap dropped (the oldest), and entries whose peer had gone.
    std::atomic<uint64_t> m_download_retry_dropped{0};
    std::atomic<uint64_t> m_download_retry_peer_gone{0};

    // The head advertised_best_share() last read under the tracker lock; what
    // it advertises while the tracker is busy.
    std::mutex m_last_advertised_mtx;
    uint256 m_last_advertised;

    // Track recently-broadcast share hashes + timestamp so we can detect
    // rapid disconnections (peer rejected our share → PoW invalid loop).
    struct BroadcastRecord {
        std::vector<uint256> hashes;
        std::chrono::steady_clock::time_point when;
    };
    std::map<NetService, BroadcastRecord> m_last_broadcast_to; // per-peer

    // Connection maintenance
    static constexpr size_t DEFAULT_TARGET_OUTBOUND_PEERS = 8;
    size_t m_max_peers = 30;
    size_t m_target_outbound_peers = DEFAULT_TARGET_OUTBOUND_PEERS;
    bool m_outbound_named_only = false;
    std::vector<NetService> m_outbound_named;
    std::unique_ptr<core::Timer> m_connect_timer;
    // Periodic have_tx/losing_tx delta sweep (core/tx_advertiser.hpp). Cadence
    // mirrors the canonical known-tx removal loop, node.py:298 t.start(10).
    std::unique_ptr<core::Timer> m_tx_advert_timer;
    std::unique_ptr<core::Timer> m_readvert_timer; // one-shot ROOT-2 re-advert
    std::set<NetService> m_pending_outbound;   // addresses currently being dialed
    std::set<NetService> m_outbound_addrs;     // successfully connected outbound peers
    ::pool::link::LinkRecords m_link_records;   // one link per peer node: dial records

    // Peer banning: maps address → ban expiry time

    // IP-only manual bans (admin endpoint). Keyed by IP string so the
    // operator can ban/unban without knowing the peer's source port.

    // Whitelist: IPs that bypass is_banned() and host:port entries kept as
    // permanent dial targets. Persists across restart via m_whitelist_path.


    // Rate-limiting no longer needed: think() runs on a dedicated compute
    // thread (m_think_pool), serialized by m_think_running atomic flag.
    // The IO thread never blocks. p2pool's reactor.callLater equivalent.

    // Cache limits (configurable)
    size_t m_max_shared_hashes = 50000;
    size_t m_max_known_txs     = 10000;
    size_t m_max_raw_shares    = 50000;

    // Block depth function for chain scoring (set via set_block_rel_height_fn)
    block_rel_height_fn_t m_block_rel_height_fn;

    // Cached best share hash from the most recent think() cycle
    uint256 m_best_share_hash;
    // The verified head with the most work, or ZERO (no verified chain).
    // Caller holds the tracker guard.
    uint256 best_verified_head_by_work();

    // ── Restart-reorg supersede hint (see share_tracker.hpp SupersedeHint) ──
    // From the last think()/clean cycle; used by clean_tracker() to exempt the
    // converging challenger segment from GC. Inactive on a healthy node.
    dgb::SupersedeHint m_supersede_hint;
    // Supersede-convergence liveness: detect zero forward progress over
    // SUPERSEDE_STALL_LIMIT cycles and denylist an unconvergeable challenger
    // segment for SUPERSEDE_DENYLIST_TTL (breaks the elevated-verify treadmill).
    struct SupersedeProgress { int32_t last_acc_height{-1}; int stall_cycles{0}; };
    std::map<uint256, SupersedeProgress> m_supersede_progress;
    std::map<uint256, std::chrono::steady_clock::time_point> m_supersede_denylist;
    static constexpr int SUPERSEDE_STALL_LIMIT = 20;
    static constexpr std::chrono::minutes SUPERSEDE_DENYLIST_TTL{60};
    dgb::SupersedeHint gate_supersede_convergence(dgb::SupersedeHint hint);

    // ROOT-2: fire exactly one delayed re-advert when the verified chain first
    // transitions from empty to non-empty (peers that handshook during the
    // empty window otherwise never see a best-change event).
    bool m_verified_was_empty = true;

    // Original raw serialized bytes keyed by share hash, relayed by
    // send_shares so we send the exact bytes we received. Holds only shares
    // the chain holds and attempt_verify() accepted (wire_chain_hooks()).
    std::unordered_map<uint256, chain::RawShare, ShareHasher> m_raw_share_cache;
    // The received bytes of shares the chain adopted and attempt_verify() has
    // not accepted yet. Filled by phase 2 for the adopted object only; left
    // by promotion, a refusal or the share's removal (wire_chain_hooks()).
    std::unordered_map<uint256, chain::RawShare, ShareHasher> m_raw_share_pending;
};

/// OWNING batch on the ingest path: protocol handler -> verify pool (phase 1)
/// -> m_pending_adds -> phase 2. Like OwnedShares it frees every ShareType it
/// still holds at destruction. Phase 2 releases (share_release) each object
/// the sharechain ADOPTED, so the shares no owner took (phase-1 failures,
/// duplicates, anything the topological build left out, a batch never
/// drained) are freed here instead of being lost.
///
/// Move-only. The moves are written out so a moved-from batch holds no
/// share: its destructor must not free what the target now owns.
struct HandleSharesData
{
    std::vector<ShareType> m_items;
    std::vector<chain::RawShare> m_raw_items; // original raw bytes, parallel with m_items
    std::map<uint256, std::vector<coin::MutableTransaction>> m_txs;

    HandleSharesData() = default;
    HandleSharesData(const HandleSharesData&) = delete;
    HandleSharesData& operator=(const HandleSharesData&) = delete;

    HandleSharesData(HandleSharesData&& o) noexcept
        : m_items(std::move(o.m_items)),
          m_raw_items(std::move(o.m_raw_items)),
          m_txs(std::move(o.m_txs))
    {
        o.m_items.clear();
    }

    HandleSharesData& operator=(HandleSharesData&& o) noexcept
    {
        if (this != &o)
        {
            free_owned();
            m_items     = std::move(o.m_items);
            m_raw_items = std::move(o.m_raw_items);
            m_txs       = std::move(o.m_txs);
            o.m_items.clear();
        }
        return *this;
    }

    ~HandleSharesData() { free_owned(); }

    void add(const ShareType& share, std::vector<coin::MutableTransaction> txs)
    {
        m_items.push_back(share);
        m_raw_items.emplace_back(); // no cached raw bytes
        m_txs[share.hash()] = std::move(txs);
    }

    void add(const ShareType& share, std::vector<coin::MutableTransaction> txs,
             const chain::RawShare& raw)
    {
        m_items.push_back(share);
        m_raw_items.push_back(raw);
        m_txs[share.hash()] = std::move(txs);
    }

private:
    void free_owned()
    {
        for (auto& s : m_items) destroy_orphan_share(s);
        m_items.clear();
    }
};


/*
    void handle_message_addrs(std::shared_ptr<pool::messages::message_addrs> msg, PoolProtocol* protocol);
    void handle_message_addrme(std::shared_ptr<pool::messages::message_addrme> msg, PoolProtocol* protocol);
    void handle_message_ping(std::shared_ptr<pool::messages::message_ping> msg, PoolProtocol* protocol);
    void handle_message_getaddrs(std::shared_ptr<pool::messages::message_getaddrs> msg, PoolProtocol* protocol);
    void handle_message_shares(std::shared_ptr<pool::messages::message_shares> msg, PoolProtocol* protocol);
    void handle_message_sharereq(std::shared_ptr<pool::messages::message_sharereq> msg, PoolProtocol* protocol);
    void handle_message_sharereply(std::shared_ptr<pool::messages::message_sharereply> msg, PoolProtocol* protocol);
    void handle_message_bestblock(std::shared_ptr<pool::messages::message_bestblock> msg, PoolProtocol* protocol);
    void handle_message_have_tx(std::shared_ptr<pool::messages::message_have_tx> msg, PoolProtocol* protocol);
    void handle_message_losing_tx(std::shared_ptr<pool::messages::message_losing_tx> msg, PoolProtocol* protocol);
    void handle_message_remember_tx(std::shared_ptr<pool::messages::message_remember_tx> msg, PoolProtocol* protocol);
    void handle_message_forget_tx(std::shared_ptr<pool::messages::message_forget_tx> msg, PoolProtocol* protocol);
*/

class Legacy : public pool::Protocol<NodeImpl>
{
public:
    void handle_message(std::unique_ptr<RawMessage> rmsg, NodeImpl::peer_ptr peer) override;

    ADD_HANDLER(addrs, dgb::message_addrs);
    ADD_HANDLER(addrme, dgb::message_addrme);
    ADD_HANDLER(ping, dgb::message_ping);
    ADD_HANDLER(getaddrs, dgb::message_getaddrs);
    ADD_HANDLER(shares, dgb::message_shares);
    ADD_HANDLER(sharereq, dgb::message_sharereq);
    ADD_HANDLER(sharereply, dgb::message_sharereply);
    ADD_HANDLER(bestblock, dgb::message_bestblock);
    ADD_HANDLER(have_tx, dgb::message_have_tx);
    ADD_HANDLER(losing_tx, dgb::message_losing_tx);
    ADD_HANDLER(remember_tx, dgb::message_remember_tx);
    ADD_HANDLER(forget_tx, dgb::message_forget_tx);
};

class Actual : public pool::Protocol<NodeImpl>
{
public:
    void handle_message(std::unique_ptr<RawMessage> rmsg, NodeImpl::peer_ptr peer) override;

    ADD_HANDLER(addrs, dgb::message_addrs);
    ADD_HANDLER(addrme, dgb::message_addrme);
    ADD_HANDLER(ping, dgb::message_ping);
    ADD_HANDLER(getaddrs, dgb::message_getaddrs);
    ADD_HANDLER(shares, dgb::message_shares);
    ADD_HANDLER(sharereq, dgb::message_sharereq);
    ADD_HANDLER(sharereply, dgb::message_sharereply);
    ADD_HANDLER(bestblock, dgb::message_bestblock);
    ADD_HANDLER(have_tx, dgb::message_have_tx);
    ADD_HANDLER(losing_tx, dgb::message_losing_tx);
    ADD_HANDLER(remember_tx, dgb::message_remember_tx);
    ADD_HANDLER(forget_tx, dgb::message_forget_tx);
};

using Node = pool::NodeBridge<NodeImpl, Legacy, Actual>;

} // namespace dgb