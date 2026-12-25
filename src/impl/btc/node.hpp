// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "config.hpp"
#include "share.hpp"
#include "share_tracker.hpp"
#include "peer.hpp"
#include "messages.hpp"
#include "coin/seed_bootstrapper.hpp"
#include "coin/chain_seeds.hpp"

#include <pool/node.hpp>
#include <pool/sharechain_node.hpp>
#include <pool/protocol.hpp>
#include <pool/share_download.hpp>     // shared downloader helpers (build_stops)
#include <pool/share_gate_wiring.hpp>  // the share gate's record and open requests
#include <core/message.hpp>
#include <core/tx_advertiser.hpp>
#include <core/reply_matcher.hpp>
#include <core/known_txs_eviction.hpp>
#include <sharechain/prepared_list.hpp>
#include <c2pool/storage/sharechain_storage.hpp>

#include <boost/asio/steady_timer.hpp>

#include <atomic>
#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <random>
#include <thread>
#include <set>
#include <nlohmann/json.hpp>

namespace btc
{
struct HandleSharesData;

/// Identity of the heap object a ShareType points at. Ownership on the
/// inbound path is tracked by POINTER, never by hash: a duplicate share carries
/// the same hash as the copy the sharechain already owns but is a different
/// allocation, and freeing by hash would free the chain's object.
inline const void* share_ptr_id(const ShareType& s)
{
    return s.invoke_const([](auto* p) { return static_cast<const void*>(p); });
}

/// Give up ownership of the pointee WITHOUT freeing it: used once the
/// sharechain has adopted the object, so the batch destructor leaves it alone.
/// Keeps the share type, only nulls the pointer (destroy() on a null pointer
/// is a no-op).
inline void share_release(ShareType& s)
{
    s.invoke([&s](auto* p) {
        using share_t = std::remove_pointer_t<decltype(p)>;
        s = static_cast<share_t*>(nullptr);
    });
}

/// Count of share objects freed because no owner adopted them (a duplicate, a
/// share that failed phase-1 verification, a dropped batch, a reply whose
/// request had already ended). Observe-only: /p2p_stats and the tests read it.
inline std::atomic<std::uint64_t>& orphan_share_destroy_counter()
{
    static std::atomic<std::uint64_t> n{0};
    return n;
}

/// Count of inbound share objects the sharechain adopted. Observe-only.
inline std::atomic<std::uint64_t>& adopted_share_counter()
{
    static std::atomic<std::uint64_t> n{0};
    return n;
}

/// Free a share this container still owns (the sharechain never took it). A
/// share_release()d slot holds nullptr and is skipped.
inline void destroy_orphan_share(ShareType& s)
{
    if (share_ptr_id(s) == nullptr) return;
    s.destroy();
    orphan_share_destroy_counter().fetch_add(1, std::memory_order_relaxed);
}

/// OWNING payload of one inbound sharereply.
///
/// btc::ShareType holds a raw pointer with manual lifetime
/// (sharechain/share.hpp: load_share news the object, only destroy() frees
/// it), and the sharechain is the only container that frees a share. Whoever
/// takes an item out of here must move it into a container that owns it, or
/// share_release() it after the sharechain adopted it.
struct OwnedShares
{
    std::vector<ShareType> m_items;
    std::vector<chain::RawShare> m_raw_items;

    OwnedShares() = default;
    // Always held through a shared_ptr; never copied, never moved.
    OwnedShares(const OwnedShares&) = delete;
    OwnedShares& operator=(const OwnedShares&) = delete;
    OwnedShares(OwnedShares&&) = delete;
    OwnedShares& operator=(OwnedShares&&) = delete;
    ~OwnedShares() { for (auto& s : m_items) destroy_orphan_share(s); }
};

/// ReplyMatcher response type for a sharereply.
///
/// The payload is held by shared_ptr, not by value: core/reply_matcher.hpp
/// copies the response on its way to the callback (got_response and the
/// response wrapper both take it by value), so a value type that freed its
/// shares would free them more than once. A null m_owned is the empty response
/// the matcher hands the callback on a timeout or a cancel.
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

class NodeImpl : public pool::SharechainNode<btc::Config, btc::ShareChain, btc::Peer>
{

    using base_t = pool::SharechainNode<btc::Config, btc::ShareChain, btc::Peer>;
    // Async share downloader:
    // ID = uint256 (matches sharereq id to sharereply id)
    // RESPONSE = parsed shares plus their original raw payloads
    // REQUEST args: req_id, peer, hashes, parents, stops
    using share_getter_t = ReplyMatcher::ID<uint256>
        ::RESPONSE<btc::ShareReplyData>
        ::REQUEST<uint256, peer_ptr, std::vector<uint256>, uint64_t, std::vector<uint256>>;

protected:
    btc::Handler m_handler;
    share_getter_t m_share_getter;
    ShareTracker m_tracker;
    std::unique_ptr<c2pool::storage::SharechainStorage> m_storage;

    // Global pool of known transactions, populated by remember_tx and coin daemon.
    // Protocol handlers look up tx hashes here when processing shares.
    std::map<uint256, coin::Transaction> m_known_txs;
    // Insertion-order recency sidecar for m_known_txs. Recorded at each NEW
    // remember_tx insert; consumed by evict_known_txs_io_phase (once per
    // clean_tracker cycle, IO thread) to evict OLDEST-first down to
    // m_max_known_txs instead of the old wholesale clear() (which dropped every
    // forwardable tx byte at once -> canonical "referenced unknown transaction"
    // disconnect). Tx-forwarding only; no consensus/mint state. See
    // btc::enforce_known_txs_cap (impl/btc/known_txs_retention.hpp).
    std::deque<uint256> m_known_txs_order;

    // F3 template-tx retention window (btc::retain_template_txs). Rolling
    // history of the last kTemplateRetainCap DISTINCT locally-minted templates'
    // tx-hash SETS; register_template_txs feeds each freshly-minted share's
    // template txs here so their bytes live in m_known_txs and every referenced
    // new-tx stays forwardable (the F3 backable invariant). On the IO thread,
    // like m_known_txs. Template txs are lifecycle-owned by this
    // window (erased only when they fall out of every retained set) and are
    // deliberately NOT enrolled in m_known_txs_order, so the global cap eviction
    // and this window never fight over the same entries. Tx-forwarding only.
    std::deque<std::set<uint256>> m_template_recent_sets;
    static constexpr std::size_t kTemplateRetainCap = 8;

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
    // One compute thread: m_compute_thread_id / is_compute_thread() name THE
    // thread that holds the exclusive lock. The think slot keeps one cycle in
    // flight whatever the pool size; with one thread a freed slot would also
    // gain nothing (a cycle queued behind a wedged one cannot start).
    static constexpr std::size_t THINK_POOL_THREADS = 1;
    static_assert(THINK_POOL_THREADS == 1,
                  "m_think_pool must have exactly one thread: m_compute_thread_id / "
                  "is_compute_thread() identify a single compute thread");
    boost::asio::thread_pool m_think_pool{THINK_POOL_THREADS};
    std::atomic<bool> m_think_running{false};
    // A run_think() skipped because a cycle held m_think_running: the cycle's
    // epilogue posts one run_think() for it (think_gate.hpp).
    std::atomic<bool> m_rethink_pending{false};
    std::atomic<uint64_t> m_think_kicks_posted{0};   // kick_think() posts (see the accessor)
    std::function<void()> m_deferred_mint_drain;     // set_deferred_mint_drain(); IO thread
    // A clean_tracker() skipped because a think cycle held m_think_running:
    // that cycle's epilogue runs one clean when it releases (think_gate.hpp).
    std::atomic<bool> m_clean_owed{false};
    // run_think() compute phases finished (the lock released, the IO phase
    // posted but not necessarily run).
    std::atomic<uint64_t> m_think_computed{0};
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

        // Pool hashrate estimate (H/s) over TARGET_LOOKBEHIND at the tallest
        // head — the same p2pool get_pool_attempts_per_second the LTC family
        // publishes. Without this, set_pool_hashrate_fn / the graph / local_stats
        // read the never-populated snapshot field and reported 0 forever while
        // the node was mining. Runs on the compute thread under the exclusive
        // tracker lock (via run_think), so the chain read is safe.
        try {
            uint256 best; int32_t best_h = -1;
            for (const auto& [head_hash, tail_hash] : m_tracker.chain.get_heads()) {
                auto h = m_tracker.chain.get_height(head_hash);
                if (h > best_h) { best = head_hash; best_h = h; }
            }
            if (!best.IsNull() && best_h >= 2) {
                auto lookback = std::min(best_h,
                    static_cast<int32_t>(btc::PoolConfig::TARGET_LOOKBEHIND));
                uint288 aps = m_tracker.get_pool_attempts_per_second(
                    best, lookback, /*min_work=*/false);
                double hr = 0;
                for (int i = uint288::WIDTH - 1; i >= 0; --i)
                    hr = hr * 4294967296.0 + aps.pn[i];
                s.pool_hashrate = hr;
            }
        } catch (...) { /* display-only; leave 0 on any transient */ }

        {
            std::lock_guard<std::mutex> lock(m_snapshot_mutex);
            m_snapshot = s;
        }
        publish_best_decision();
    }
    /// Compute thread, exclusive tracker lock held, right after
    /// m_best_share_hash is set (publish_snapshot, and clean_tracker's Step 1
    /// before its long prune under the same lock): best_share_hash()'s busy
    /// fallback moves to the new decision, so a reader during the prune does
    /// not get the previous best share.
    void publish_best_decision()
    {
        (void)best_share_hash_and_publish();
        on_locked_best_decision();
    }
    /// Right after each published best-share decision, with the exclusive
    /// tracker lock held: run_think's election, clean_tracker's Step 1 and
    /// Step 4, a mint's inline verify. No-op; a test subclass holds a cycle
    /// here to land a mint between the decision and the cycle's epilogue.
    virtual void on_locked_best_decision() {}
    /// The constructor, right after load_persisted_shares(): publish the
    /// loaded chain's elected best share (its best verified head) before any
    /// reader runs. While the first think holds the tracker lock, a job built
    /// meanwhile gets it from best_share_hash()'s busy fallback, not ZERO.
    void publish_loaded_best()
    {
        std::shared_lock<std::shared_mutex> lock(m_tracker_mutex);
        publish_best_decision();
    }
    mutable std::mutex m_snapshot_mutex;
    TrackerSnapshot m_snapshot;
    // The last VERIFIED best share best_share_hash() computed under the
    // tracker lock (the compute thread at each best-share decision,
    // publish_best_decision, or a reader under the shared lock); null when
    // the last answer was not a verified head. What best_share_hash()
    // returns while the lock is busy. Guarded by m_snapshot_mutex.
    uint256 m_published_best;
    // m_peers is IO-thread-owned and not under the tracker lock; this mirror
    // lets best_share_hash() (any thread) ask "any peers?" without touching
    // the map. Stored by publish_peer_info_snapshot(), which runs at every
    // peer add and remove.
    std::atomic<size_t> m_peer_count{0};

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
    // m_snapshot_mutex (held only for the swap; a leaf: it may be taken under
    // the tracker lock, never the other way round).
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

    // ── think()/clean watchdog + backpressure ─────────────────────────────
    // Reports a think()/clean cycle that holds the exclusive tracker lock for
    // longer than m_think_watchdog_timeout: an atomic ns-deadline polled by
    // an IO-thread steady_timer that NEVER touches m_tracker_mutex (it would
    // block on the stuck compute thread).
    //
    // LOG-ONLY. On expiry it logs (with a backtrace on the first report of a
    // cycle), counts the fire, and re-arms: a cycle that stays overdue is
    // reported again every m_think_watchdog_timeout, with its time in flight.
    // It never releases m_think_running. The slot is released by the cycle
    // that owns it and by nothing else, and that alone keeps one cycle in
    // flight: a slot freed under its owner has two owners, the returning
    // cycle's release clears the newer cycle's slot, and its IO phase runs
    // while the newer cycle holds the exclusive lock.
    // THINK_POOL_THREADS == 1 is why freeing the slot would gain nothing (the
    // newer cycle queues behind the wedged one); it is not what keeps the
    // cycles apart.
    // Requests made while a cycle is overdue are recorded (m_rethink_pending,
    // m_clean_owed) and served when it releases.
    static constexpr int THINK_WATCHDOG_SECONDS = 30;
    // MAX_PENDING_ADDS caps the deferred queue so a stuck/slow think() cannot
    // grow memory without bound — over the cap new batches are dropped with a
    // LOG_WARNING backpressure message.
    static constexpr size_t MAX_PENDING_ADDS = 256;
    // Steady-clock time-point (ns since epoch) by which the in-flight cycle
    // must complete, or be reported again. 0 == no cycle armed. Set on
    // dispatch, cleared on completion; read by the watchdog timer on the IO
    // thread.
    std::atomic<int64_t> m_think_deadline_ns{0};
    // Counts arms: bumped once per arm_think_watchdog() (a dispatched
    // think()/clean cycle, or one whose dispatch threw after the arm). The
    // watchdog timer carries the value it was armed with, so a late fire
    // never reports a newer cycle.
    std::atomic<uint64_t> m_think_generation{0};
    // The overdue mark. A member so a test can shorten it; production keeps
    // THINK_WATCHDOG_SECONDS.
    std::chrono::milliseconds m_think_watchdog_timeout{
        std::chrono::seconds(THINK_WATCHDOG_SECONDS)};
    // How many overdue reports the watchdog made (one per timeout period of
    // every overdue cycle).
    std::atomic<uint64_t> m_think_watchdog_fired{0};
    // IO-thread timer that polls the deadline.
    std::unique_ptr<boost::asio::steady_timer> m_watchdog_timer;
    void arm_think_watchdog();
    void disarm_think_watchdog();
    // One timer wait for cycle `gen`, dispatched at `started`; `report` is
    // the number of overdue reports already made for it.
    void wait_think_watchdog(uint64_t gen, std::chrono::steady_clock::time_point started,
                             unsigned report);

    // ── cycle dispatch ────────────────────────────────────────────────────
    // Owns a taken think slot (and m_clean_running for a clean) from the
    // acquire until the cycle is posted to m_think_pool. A dispatch that
    // throws in between (the watchdog arm, a std::function copy, the post)
    // gives the flags back: nothing else releases them.
    struct CycleDispatchGuard {
        NodeImpl& node;
        bool clean;
        bool posted = false;
        ~CycleDispatchGuard() { if (!posted) node.abandon_cycle_dispatch(clean); }
    };
    void abandon_cycle_dispatch(bool clean) noexcept;
    // After a release, on the io thread: runs the clean that lost the slot
    // (inline, so it takes the slot ahead of every queued run_think()), then
    // posts a run_think() when `rethink`. A throw from the clean's dispatch
    // does not cancel the think.
    void serve_owed_cycles(bool rethink);
    // Called on the io thread just before a cycle is posted to m_think_pool.
    // A test subclass overrides it to make a dispatch throw.
    virtual void before_cycle_dispatch(bool /*clean*/) {}

    // Top-5 scored heads from last think() — used by clean_tracker()
    // to protect the best chains from head pruning (p2pool node.py:363).
    std::vector<uint256> m_last_top5_heads;

    // Buffer of newly verified share hashes, flushed to LevelDB periodically
    std::vector<uint256> m_verified_flush_buf;

    // Buffer of pruned share hashes, batch-deleted from LevelDB after clean_tracker()
    std::vector<uint256> m_removal_flush_buf;

public:
    NodeImpl()
        : m_share_getter(nullptr,
            [](uint256, peer_ptr, std::vector<uint256>, uint64_t, std::vector<uint256>){})
    {
        wire_chain_hooks();
    }

    NodeImpl(boost::asio::io_context* ctx, config_t* config)
        : base_t(ctx, config),
          m_share_getter(ctx,
            [](uint256 req_id, peer_ptr to_peer,
               std::vector<uint256> hashes, uint64_t parents,
               std::vector<uint256> stops)
            {
                auto rmsg = btc::message_sharereq::make_raw(req_id, hashes, parents, stops);
                to_peer->write(std::move(rmsg));
            },
            ::pool::download::SHARE_REQUEST_TIMEOUT_SEC)
    {
        // Seed addr store with hardcoded bootstrap peers
        m_addrs.load(config->pool()->m_bootstrap_addrs);
        m_link_records.pin(config->pool()->m_bootstrap_addrs);   // backoff cap 120 s
        m_link_records.cap_operator_peers([this](const NetService& a) { return is_whitelisted(a); });
        // Randomise our nonce so we detect self-connections
        std::mt19937_64 rng(std::random_device{}());
        m_nonce = rng();
        // Route m_chain (used by BaseNode) to the tracker's main chain
        m_chain = &m_tracker.chain;

        // Open LevelDB storage and load any persisted shares
        // Sharechain LevelDB + listen namespace must isolate by net so a
        // regtest standup never shares a dir/namespace with mainnet shares.
        // (regtest checked FIRST: under --regtest CoinConfig::m_testnet is
        // reset to false in main_btc, so a testnet-only switch would resolve
        // to "bitcoin" = MAINNET and silently join the prod sharechain.)
        // Isolation invariant extracted to a pure helper (locked by
        // regtest_sharechain_isolation_test.cpp); regtest checked first.
        std::string net_name = sharechain_net_name(config->m_regtest, config->m_testnet);
        m_storage = std::make_unique<c2pool::storage::SharechainStorage>(net_name);
        load_persisted_shares();
        publish_loaded_best();

        wire_chain_hooks();
    }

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

    /// Ban the host behind a self-connection, as canonical does (#1716 part B).
    void ban_self_connection(const NetService& addr);

    // ltc
    void send_version(peer_ptr peer);
    void processing_shares(HandleSharesData& data, NetService addr);
    void processing_shares_phase2(HandleSharesData& data, NetService addr);
    /// Direct tracker access — compute-thread-only (already holds exclusive lock)
    /// or startup code (before compute thread exists).
    /// IO-thread code MUST use read_tracker() instead.
    ShareTracker& tracker() { return m_tracker; }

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
                        std::function<void(btc::ShareReplyData)> callback)
    {
        m_share_getter.request(id, callback, id, peer, hashes, parents, stops);
    }

    // Called from HANDLER(sharereply) to complete a pending async request
    void got_share_reply(uint256 id, btc::ShareReplyData shares)
    {
        try { m_share_getter.got_response(id, shares); }
        catch (const std::invalid_argument&) { /* request already timed out */ }
    }

    std::vector<btc::ShareType> handle_get_share(std::vector<uint256> hashes, uint64_t parents, std::vector<uint256> stops, NetService peer_addr);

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
        m_peer_count.store(m_peers.size(), std::memory_order_relaxed);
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
    /// gate, or the whole batch when the tracker lock is unavailable, are
    /// reported as NOT sent, so the caller leaves them un-marked and retries
    /// them on the next broadcast.
    std::vector<uint256> send_shares(peer_ptr peer,
                                     const std::vector<uint256>& share_hashes);

    /// F3: retain a freshly-minted share's TEMPLATE tx set so every referenced
    /// new-tx is forwardable (remember_tx) and the share is backable. Called
    /// from the stratum work source's create-share callback, on the IO thread
    /// (main_btc's io_context); it hands us the template tx
    /// set (GBT transactions[] json) and NOTHING else — ownership of m_known_txs
    /// stays here, and this takes m_tracker_mutex internally (the heavy hex
    /// decode happens BEFORE the lock). See DASH #828: unlocked cross-thread
    /// reads of node-owned structures racing think() are a live crash class.
    void register_template_txs(const uint256& share_hash,
                               const nlohmann::json& template_txs);

    /// Broadcast a locally-generated (or newly-received) share to all peers.
    void broadcast_share(const uint256& share_hash);
    // LevelDB: the row of a share, and a locally created share stored like a
    // received one (caller holds the tracker lock). False: not stored.
    static c2pool::storage::SharechainStorage::ShareBatchEntry share_db_entry(ShareType& share,
                                                                               const chain::RawShare* raw);
    bool persist_local_share(const uint256& hash);

    // Broadcast lock-discipline instrumentation (mirrors the ltc SSOT). A
    // share minted while the caller holds m_tracker_mutex EXCLUSIVELY on this
    // thread can never take the shared try-lock in broadcast_share, so it
    // defers forever and the whole send path -- F3 tx-completeness gate,
    // per-peer send, mark-only-what-was-sent bookkeeping -- is unreachable
    // dead code. These counters let broadcast_lock_discipline_test pin that
    // the production caller (btc::mint::mint_solve_once drops the exclusive
    // lock with lk.unlock() BEFORE calling broadcast_share) actually REACHES
    // the send loop, and that an exclusive-lock caller would not.
    uint64_t broadcast_deferred_count() const { return m_broadcast_deferred.load(); }
    uint64_t broadcast_acquired_count() const { return m_broadcast_acquired.load(); }
    uint64_t broadcast_reached_send_count() const { return m_broadcast_reached_send.load(); }

    /// Re-announce our current advertised head (advertised_best_share()) to all
    /// connected peers.  Invoked when think()/clean updates the best share so a
    /// peer that completed the version handshake before we had any shares (when
    /// our advert was ZERO) still learns our head and pulls via download_shares.
    /// Walks the head WITHOUT consulting the m_shared_share_hashes de-dup set
    /// (ltc/dgb pattern), so a head share already accepted by another peer is
    /// still re-pushed to a freshly-handshook one (ROOT-2, issue #885).
    void readvertise_best_share();

    /// Start downloading shares from a peer, beginning at `target_hash`.
    /// Recursively fetches parents until the chain is connected or CHAIN_LENGTH reached.
    /// Returns false only when the request was abandoned because the tracker
    /// was busy (no stops could be built); true otherwise. A target the chain
    /// already holds is not requested.
    /// `named_by`: ask this peer (the share gate asks the peer that named a
    /// best share for it); none: a random one. Every request is one of
    /// m_share_gate's (pool::ShareAsk) until its answer has been through the
    /// store.
    bool download_shares(peer_ptr peer, const uint256& target_hash, peer_ptr named_by = nullptr);

    // ── The share gate (core/share_gate.hpp) ─────────────────────────────
    const ::pool::ShareGateFeed& share_gate() const { return m_share_gate; }

    /// The gate's inputs. The best share is best_share_hash()'s: a verified
    /// one while a peer is connected. Any thread.
    core::share_gate::Inputs share_gate_inputs();
    /// The same for the mint, which holds the tracker lock (`held`)
    /// exclusively.
    core::share_gate::Inputs share_gate_inputs(const std::unique_lock<std::shared_mutex>& held);

    /// Request again every share the gate still waits for, except one whose
    /// request is in flight or whose answer is on its way to the store: a
    /// named best share from the peer that named it, a missing parent from
    /// any peer. IO thread, about once a second while the gate holds.
    void ask_waited_shares();
    /// The gate's look from inside the running io_context (the clock of the
    /// start hold). IO thread.
    void share_gate_running() { m_share_gate.running(); }

    /// The best share a peer names in its version message: downloaded when
    /// the chain does not have it, otherwise think() runs again. The chain is
    /// read only under the tracker try-lock (io_chain_contains), released
    /// before either call. While the tracker is busy the check is parked
    /// (defer_tracker_busy) and run again in the next IO phase of think() or
    /// clean_tracker(). IO thread.
    void check_version_best_share(std::weak_ptr<peer_t> peer, const uint256& best);

    /// Asks for `hash` (download_shares); when its stops build finds the
    /// tracker busy, parks it for the next IO phase instead, with `seq`
    /// passed on to defer_tracker_busy. IO thread; call it with no tracker
    /// lock held.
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

    /// Share-chain membership as an IO-thread handler may read it: under the
    /// tracker lock taken with try_to_lock, never blocking. nullopt while the
    /// compute thread holds the lock, counted in m_io_chain_busy (logged every
    /// 100th). The compute thread, which holds the lock, reads directly.
    std::optional<bool> io_chain_contains(const uint256& hash);
    /// A share reply asks for the oldest share's parent: only when the chain
    /// can be read and lacks it. A busy tracker asks for no parent this cycle.
    bool reply_should_ask_parent(const uint256& oldest_parent);

    /// The best share to build work on: think()'s best when it is verified,
    /// else the best verified head by work, else ZERO (peers connected, no
    /// verified chain yet: work never builds on a MAX_TARGET head) or the
    /// tallest raw head (genesis, no peers).  NOT for the wire advert — use
    /// advertised_best_share() there.
    /// It reads the tracker, so it keeps the reader discipline of
    /// m_tracker_mutex: on the compute thread directly (the exclusive lock is
    /// held), elsewhere under a shared try-lock; while the lock is busy, the
    /// last verified best share published under the lock (ZERO if none). It
    /// used to read the tracker with no lock from the IO thread (every
    /// stratum job build), racing think()'s verified.add and its
    /// m_best_share_hash (the LTC fix, #2150).
    uint256 best_share_hash();
    /// The same for a caller that already holds the tracker lock through
    /// `held` (a std::shared_mutex must not be locked twice by one thread);
    /// a failed guard gets the published value.
    uint256 best_share_hash(const TrackerReadGuard& held);

    /// Head advertised to peers (version handshake + re-advertisement ONLY).
    /// Returns our tallest RAW chain head so a connecting peer always learns we
    /// have a chain and pulls it; unlike best_share_hash() it does not collapse
    /// to ZERO once peers exist.  Root-2 genesis-null-advert fix.  Reads the
    /// tracker under the same discipline; while the lock is busy, the
    /// published verified best share (the re-advert timer and the next
    /// best-share change push the head once the lock is free).
    uint256 advertised_best_share();

    /// Load persisted shares from LevelDB storage into the tracker.
    void load_persisted_shares();
    void flush_verified_to_leveldb();

    /// Graceful shutdown: flush pending verified/removal buffers to LevelDB.
    void shutdown();

    /// Teardown before main destroys what the node calls into (the coin node
    /// behind the won-block relay, the work refresh, the dashboard). Call once
    /// the run loop has ended, before main resets anything. The think and
    /// verify pools are stopped (queued work dropped) and joined within
    /// `deadline`; then the callbacks into main's objects are cleared. False
    /// when a running cycle outlived the deadline: nothing is cleared, and the
    /// caller must exit without destroying what the cycle uses. A second call
    /// returns the first call's result. The flush (shutdown()) is the
    /// caller's next step, once the stores may close. The node's owners do not
    /// matter here: a pending accept or dial keeps it alive until ~io_context.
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
        // m_known_txs is written by register_template_txs (under the exclusive
        // tracker lock), remember_tx and the cap pass
        // (evict_known_txs_io_phase), all on the IO thread, as is this sweep.
        // Take the NON-BLOCKING shared lock the other IO-thread readers use
        // (the #828 freed-memory GP-fault class) and skip if it is held — the
        // next sweep carries the identical delta 10s later.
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
                { p->write(btc::message_have_tx::make_raw(hashes)); },
                [&p](const std::vector<uint256>& hashes)
                { p->write(btc::message_losing_tx::make_raw(hashes)); },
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

    /// Enable/disable the coin-seed escalation bootstrapper (default: enabled).
    /// The escalation tier injects PUBLIC Bitcoin COIN seeds (port 8333) into
    /// the POOL addr store whenever the outbound deficit persists. On a
    /// custom/federation sharechain (custom --network-id/--prefix) that deficit
    /// is permanent, so a federation would perpetually dial the open coin
    /// network. main_btc disables this on custom nets / explicit-peer configs.
    /// Must be called before start_outbound_connections().
    void set_seed_escalation_enabled(bool enabled) { m_seed_escalation_enabled = enabled; }

    /// --offline: outbound sharechain dials go only to these (the
    /// --sharechain-addnode / --p2pool peers), never to addresses learned or
    /// stored (btc/network_plan.hpp). Call before start_outbound_connections().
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
    /// No caller at present; the m_known_txs cap is evict_known_txs_io_phase.
    void prune_shares(const uint256& best_share);

    /// Enforce m_max_known_txs on the m_known_txs tx-forward cache and publish
    /// the /p2p_stats known_txs gauges. IO thread only; called once per
    /// clean_tracker() cycle from its IO-phase post.
    void evict_known_txs_io_phase();

    /// Run the share tracker think() cycle: verifies chains, scores heads,
    /// identifies bad peers, and requests needed shares.
    /// Should be called periodically (e.g. after processing_shares or on a timer).
    void run_think();

    /// After creating a local share: verifies the minted share inline (tracker
    /// try-lock) and kicks a think() cycle on the io thread (kick_think), which
    /// elects it and refreshes the miners' work.
    /// p2pool equivalent: set_best_share() → work_event.happened().
    /// `think` false: the caller kicks one cycle for several shares.
    void notify_local_share(const uint256& share_hash, bool think = true);

    /// Start a think() cycle from any thread. run_think() runs on the io
    /// thread: inline when already there, posted otherwise (a submit path on
    /// another thread). Without an io_context (unit-test construction) it runs
    /// inline. run_think() reads io-owned state (m_peers, m_pending_adds) and
    /// re-arms the io-thread watchdog timer.
    void kick_think();
    /// How many kick_think() calls were posted to the io thread rather than run inline.
    uint64_t think_kicks_posted_count() const { return m_think_kicks_posted.load(); }

    /// Periodic maintenance: eat stale heads, drop tails, then run_think().
    /// Matches p2pool's clean_tracker() (node.py:355-402).
    void clean_tracker();

    /// Drain share batches queued while think() held the tracker mutex.
    /// Called on the IO thread after think() releases the lock.
    void drain_pending_adds();

    /// Run in the IO phase of every think and clean, once the lock is free and
    /// the miners have their new work, before the peers' queued batches: the
    /// solves that waited for the lock (core/share_mints.hpp). Null: none.
    /// IO thread.
    void set_deferred_mint_drain(std::function<void()> fn) { m_deferred_mint_drain = std::move(fn); }
    void run_deferred_mint_drain();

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

    /// Called on the IO thread, no lock held, after the share chain's depth
    /// at the best may have changed: the best share changed (think, or a
    /// clean pass), or a clean pass dropped tails with the best unchanged.
    /// main_btc samples the share-version ratchet here (RatchetEntry::tick),
    /// so a node that builds no jobs still counts the best's heights, and a
    /// pruned chain's lowered depth is seen before the next share raises it.
    void set_on_share_chain_sample(std::function<void()> fn) { m_on_share_chain_sample = std::move(fn); }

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
    std::function<void(const uint256&)> m_on_bestblock;
    std::function<void()> m_on_best_share_changed;
    std::function<void()> m_on_share_chain_sample;
    std::function<double()> m_local_hashrate_fn;
    std::function<LocalRateStats()> m_local_rate_stats_fn;
    std::function<std::vector<std::pair<std::string, uint64_t>>()> m_current_pplns_fn;
    std::function<std::vector<std::string>()> m_local_miner_scripts_fn;
    std::string m_node_payout_script_hex;
    std::set<uint256> m_shared_share_hashes;  // de-dup set for broadcast_share
    std::atomic<uint64_t> m_broadcast_deferred{0};
    std::atomic<uint64_t> m_broadcast_acquired{0};
    std::atomic<uint64_t> m_broadcast_reached_send{0};
    std::set<uint256> m_rejected_share_hashes; // shares rejected by peers — never re-broadcast
    std::set<uint256> m_downloading_shares;   // hashes currently being fetched
    // Busy tracker counts (try_to_lock misses on the IO thread), so the cost
    // shows as a number on a live node: a download abandoned because think()
    // held the lock while its stops were built, and a share-chain read
    // deferred (io_chain_contains).
    std::atomic<uint64_t> m_stops_lock_busy{0};
    std::atomic<uint64_t> m_io_chain_busy{0};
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

    // Serve requested ancestor shares from the persistent LevelDB store instead
    // of the hot in-memory tracker. Used by handle_get_share on the two paths
    // the in-memory serve cannot cover: (1) the try_to_lock MISS (compute thread
    // holds the exclusive lock during a long think()/fold self-check), and (2) a
    // requested hash that has been pruned out of the hot tracker but still lives
    // in LevelDB (never pruned). Historical shares are IMMUTABLE once in the
    // chain, so this reads storage WITHOUT m_tracker_mutex — no lock contention
    // and no reintroduction of the 2026-04 IO-thread freeze class. Returns OWNED
    // ShareTypes (freshly deserialized), which the sharereq handler destroy()s.
    std::vector<btc::ShareType> serve_shares_from_storage(
        const std::vector<uint256>& hashes, uint64_t parents,
        const std::vector<uint256>& stops, NetService peer_addr);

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

    // The share gate: what this node still asks peers for while it has no
    // best share. Fed by the version handler, the share requests, the store,
    // think() and the end of a connection.
    ::pool::ShareGateFeed m_share_gate;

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
    bool m_outbound_named_only = false;        // set_outbound_named_only
    std::vector<NetService> m_outbound_named;
    std::unique_ptr<core::Timer> m_connect_timer;
    // Tick-driven, rate-limited seed-candidate refill hung off the 30s dial
    // loop (see coin/seed_bootstrapper.hpp). Constructed lazily in
    // start_outbound_connections(); seeds only ADD candidates via got_addr,
    // never connect. m_seed_candidates_exhausted carries the dial layer
    // per-tick "could not fill the outbound deficit from our own good peers"
    // signal into the pull-based Snapshot the bootstrapper reads each tick.
    std::unique_ptr<btc::coin::SeedBootstrapper> m_seed_bootstrapper;
    bool m_seed_candidates_exhausted = false;
    // When false, start_outbound_connections() never constructs the
    // SeedBootstrapper — set by main_btc on custom/federation nets so the
    // escalation tier can't inject public COIN seeds (port 8333) into the pool
    // addr store. Default true preserves public-net behavior byte-for-byte.
    bool m_seed_escalation_enabled = true;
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

    // Cached best share hash from the most recent think() cycle (written by
    // the compute thread under the exclusive tracker lock)
    uint256 m_best_share_hash;
    // best_share_hash()'s election; the tracker lock is held (either mode).
    // `verified`: the answer is a verified head.
    uint256 best_share_hash_locked(bool& verified);
    // best_share_hash_locked(), publishing a verified answer (or clearing the
    // published value) for the busy fallback; the tracker lock is held.
    uint256 best_share_hash_and_publish();
    uint256 published_best_share() const
    {
        std::lock_guard<std::mutex> lock(m_snapshot_mutex);
        return m_published_best;
    }

    // ── Restart-reorg supersede hint (see share_tracker.hpp SupersedeHint) ──
    // From the last think()/clean cycle. When active it names a genuine
    // higher-work fork the node is converging onto after a warm restart; used
    // by clean_tracker() to exempt the converging challenger segment from
    // stale-head eating and tail-dropping so its verification is not thrown away
    // and restarted every clean (which would re-create the stuck-on-persisted-
    // head latch). Inactive on a healthy node.
    btc::SupersedeHint m_supersede_hint;

    // ── Supersede-convergence liveness (tip-freeze livelock fix) ──────────
    // Detect zero forward progress over SUPERSEDE_STALL_LIMIT cycles and denylist
    // an unconvergeable challenger segment (missing parent unobtainable) for
    // SUPERSEDE_DENYLIST_TTL, deactivating the hint and re-enabling GC. A later-
    // obtainable parent retries after TTL.
    struct SupersedeProgress { int32_t last_acc_height{-1}; int stall_cycles{0}; };
    std::map<uint256, SupersedeProgress> m_supersede_progress;
    std::map<uint256, std::chrono::steady_clock::time_point> m_supersede_denylist;
    static constexpr int SUPERSEDE_STALL_LIMIT = 20;
    static constexpr std::chrono::minutes SUPERSEDE_DENYLIST_TTL{60};
    // Deactivate the hint if the challenger segment is proven unconvergeable.
    // Compute-thread only, called under the exclusive tracker lock.
    btc::SupersedeHint gate_supersede_convergence(btc::SupersedeHint hint);

    // ROOT-2: fire exactly one delayed re-advert when the verified chain
    // first transitions from empty to non-empty (peers that handshook
    // during the empty window otherwise never see a best-change event).
    bool m_verified_was_empty = true;

    // The original wire bytes of a peer share, keyed by share hash, so relay
    // and the LevelDB store use the exact bytes received. Both maps follow
    // chain membership:
    //   m_raw_share_pending: shares the sharechain adopted that are not
    //     verified yet (attempt_verify, with the share-difficulty check, has
    //     not passed);
    //   m_raw_share_cache:   verified shares only. A pending entry moves here
    //     when its share verifies.
    // A pending entry is dropped when its share fails verification, and an
    // entry in either map when the chain drops the share (wire_chain_hooks).
    // A duplicate, a share that failed phase 1 and a share the chain did not
    // adopt get no entry at all. enforce_raw_share_caps() caps both maps.
    // Touched under m_tracker_mutex only: phase 2 (IO thread, exclusive),
    // send_shares (shared), the hooks (compute thread or the IO thread's
    // exclusive try-lock in notify_local_share).
    // Relay bytes only: send_shares and the store fall back to pack(share).
    std::unordered_map<uint256, chain::RawShare, ShareHasher> m_raw_share_pending;
    std::unordered_map<uint256, chain::RawShare, ShareHasher> m_raw_share_cache;

    /// The wire bytes held for `hash` (verified cache first, then pending), or
    /// nullptr. Caller holds m_tracker_mutex.
    const chain::RawShare* find_raw_share(const uint256& hash) const
    {
        if (auto it = m_raw_share_cache.find(hash); it != m_raw_share_cache.end())
            return &it->second;
        if (auto it = m_raw_share_pending.find(hash); it != m_raw_share_pending.end())
            return &it->second;
        return nullptr;
    }

    /// Hooks that tie the raw-byte maps to the sharechain, set by both
    /// constructors:
    ///   chain.on_removed      -> the LevelDB removal buffer, and the share's
    ///                            bytes leave both maps;
    ///   m_on_share_verified   -> the LevelDB verified buffer, and a pending
    ///                            entry moves to the cache;
    ///   m_on_share_verify_failed -> the pending entry is dropped.
    /// They run where the tracker changes: the compute thread under the
    /// exclusive tracker lock, or the IO thread holding it exclusively.
    void wire_chain_hooks();

    /// Size ceiling for both raw-byte maps (m_max_raw_shares each), with a
    /// log line when one is cleared, then the /p2p_stats ingest gauges.
    /// Compute thread, exclusive tracker lock (clean_tracker Step 5b). The
    /// per-share erases in the hooks are the bound; this is the ceiling.
    void enforce_raw_share_caps();
};

/// OWNING batch on the ingest path: protocol handler -> verify pool (phase 1)
/// -> m_pending_adds -> phase 2.
///
/// Like OwnedShares, it frees every ShareType still held at destruction. Phase 2
/// share_release()s each item the sharechain ADOPTED, so exactly the shares
/// that found no owner are destroyed here: phase-1 verify failures,
/// duplicates, anything the topological build left out, and every share of a
/// batch the pending_adds cap dropped.
///
/// Move-only. The moved-from batch is left empty, so it frees nothing.
struct HandleSharesData
{
    std::vector<ShareType> m_items;
    std::vector<chain::RawShare> m_raw_items; // original raw bytes, parallel with m_items
    std::map<uint256, std::vector<coin::MutableTransaction>> m_txs;
    // The request this batch answers; null for shares nobody asked for.
    ::pool::ShareAskPtr m_ask;

    HandleSharesData() = default;
    HandleSharesData(const HandleSharesData&) = delete;
    HandleSharesData& operator=(const HandleSharesData&) = delete;

    HandleSharesData(HandleSharesData&& o) noexcept
        : m_items(std::move(o.m_items)),
          m_raw_items(std::move(o.m_raw_items)),
          m_txs(std::move(o.m_txs)),
          m_ask(std::move(o.m_ask))
    {
        o.m_items.clear();
        o.m_raw_items.clear();
        o.m_txs.clear();
    }

    HandleSharesData& operator=(HandleSharesData&& o) noexcept
    {
        if (this != &o)
        {
            free_owned();
            m_items     = std::move(o.m_items);
            m_raw_items = std::move(o.m_raw_items);
            m_txs       = std::move(o.m_txs);
            m_ask       = std::move(o.m_ask);
            o.m_items.clear();
            o.m_raw_items.clear();
            o.m_txs.clear();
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

    ADD_HANDLER(addrs, btc::message_addrs);
    ADD_HANDLER(addrme, btc::message_addrme);
    ADD_HANDLER(ping, btc::message_ping);
    ADD_HANDLER(getaddrs, btc::message_getaddrs);
    ADD_HANDLER(shares, btc::message_shares);
    ADD_HANDLER(sharereq, btc::message_sharereq);
    ADD_HANDLER(sharereply, btc::message_sharereply);
    ADD_HANDLER(bestblock, btc::message_bestblock);
    ADD_HANDLER(have_tx, btc::message_have_tx);
    ADD_HANDLER(losing_tx, btc::message_losing_tx);
    ADD_HANDLER(remember_tx, btc::message_remember_tx);
    ADD_HANDLER(forget_tx, btc::message_forget_tx);
};

class Actual : public pool::Protocol<NodeImpl>
{
public:
    void handle_message(std::unique_ptr<RawMessage> rmsg, NodeImpl::peer_ptr peer) override;

    ADD_HANDLER(addrs, btc::message_addrs);
    ADD_HANDLER(addrme, btc::message_addrme);
    ADD_HANDLER(ping, btc::message_ping);
    ADD_HANDLER(getaddrs, btc::message_getaddrs);
    ADD_HANDLER(shares, btc::message_shares);
    ADD_HANDLER(sharereq, btc::message_sharereq);
    ADD_HANDLER(sharereply, btc::message_sharereply);
    ADD_HANDLER(bestblock, btc::message_bestblock);
    ADD_HANDLER(have_tx, btc::message_have_tx);
    ADD_HANDLER(losing_tx, btc::message_losing_tx);
    ADD_HANDLER(remember_tx, btc::message_remember_tx);
    ADD_HANDLER(forget_tx, btc::message_forget_tx);
};

using Node = pool::NodeBridge<NodeImpl, Legacy, Actual>;

} // namespace btc