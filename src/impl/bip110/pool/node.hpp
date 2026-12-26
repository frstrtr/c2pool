// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "config.hpp"
#include "share.hpp"
#include "share_tracker.hpp"
#include "peer.hpp"
#include "messages.hpp"
#include "../coin/seed_bootstrapper.hpp"
#include "../coin/chain_seeds.hpp"

#include <pool/node.hpp>
#include <pool/sharechain_node.hpp>
#include <pool/protocol.hpp>
#include <pool/share_download.hpp>
#include <pool/share_gate_wiring.hpp>  // the share gate's record and open requests
#include <core/message.hpp>
#include <core/log_text.hpp>
#include <core/tx_advertiser.hpp>
#include <core/reply_matcher.hpp>
#include <sharechain/prepared_list.hpp>
#include <c2pool/storage/sharechain_storage.hpp>

#include <boost/asio/steady_timer.hpp>

#include <atomic>
#include <chrono>
#include <map>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <random>
#include <thread>
#include <set>
#include <cstdint>
#include <memory>
#include <nlohmann/json.hpp>

namespace bip110::pool
{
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
/// ownership KAT (the sanitizer CI leg runs with leak detection off).
inline std::atomic<std::uint64_t>& orphan_share_destroy_counter()
{
    static std::atomic<std::uint64_t> n{0};
    return n;
}

/// Free a share this container still owns (the sharechain never took it).
/// A released slot holds nullptr and is skipped.
inline void destroy_orphan_share(ShareType& s)
{
    if (share_ptr_id(s) == nullptr) return;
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

class NodeImpl : public ::pool::SharechainNode<bip110::pool::Config, bip110::pool::ShareChain, bip110::pool::Peer>
{

    using base_t = ::pool::SharechainNode<bip110::pool::Config, bip110::pool::ShareChain, bip110::pool::Peer>;
    // Async share downloader:
    // ID = uint256 (matches sharereq id to sharereply id)
    // RESPONSE = parsed shares plus their original raw payloads
    // REQUEST args: req_id, peer, hashes, parents, stops
    using share_getter_t = ReplyMatcher::ID<uint256>
        ::RESPONSE<bip110::pool::ShareReplyData>
        ::REQUEST<uint256, peer_ptr, std::vector<uint256>, uint64_t, std::vector<uint256>>;

protected:
    bip110::pool::Handler m_handler;
    share_getter_t m_share_getter;
    ShareTracker m_tracker;
    std::unique_ptr<c2pool::storage::SharechainStorage> m_storage;

    // m_known_txs, m_known_txs_order and m_template_recent_sets belong to the
    // IO thread (the thread running m_context) and take no lock. main_bip110
    // builds this node and the StratumServer on one io_context run by one
    // thread, so every access is on it: the protocol handlers (store_known_tx,
    // find_known_tx), the mint's register_template_txs and broadcast_share
    // (send_shares), advertise_known_txs and evict_known_txs_io_phase.
    // register_template_txs posts its change to m_context when called from
    // any other thread. m_verify_pool and m_think_pool never touch them.

    // Global pool of known transactions, populated by remember_tx and coin daemon.
    // Protocol handlers look up tx hashes here when processing shares.
    std::map<uint256, coin::Transaction> m_known_txs;
    // Insertion-order recency sidecar for m_known_txs. Recorded at each NEW
    // remember_tx insert; consumed by evict_known_txs_io_phase (once per
    // clean_tracker cycle, IO thread) to evict OLDEST-first down to
    // m_max_known_txs instead of the old wholesale clear() (which dropped every
    // forwardable tx byte at once -> canonical "referenced unknown transaction"
    // disconnect). Tx-forwarding only; no consensus/mint state. See
    // bip110::pool::enforce_known_txs_cap (pool/known_txs_retention.hpp).
    std::deque<uint256> m_known_txs_order;

    // F3 template-tx retention window (bip110::pool::retain_template_txs). Rolling
    // history of the last kTemplateRetainCap DISTINCT locally-minted templates'
    // tx-hash SETS; register_template_txs feeds each freshly-minted share's
    // template txs here so their bytes live in m_known_txs and every referenced
    // new-tx stays forwardable (the F3 backable invariant). IO thread only,
    // like m_known_txs. Template txs are lifecycle-owned by this
    // window (erased only when they fall out of every retained set) and are
    // NOT enrolled in m_known_txs_order; the cap eviction skips every tx the
    // window holds, a peer-learned one included. Tx-forwarding only.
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
    // The think slot: taken when a think()/clean cycle is dispatched, released
    // by that cycle's IO-phase epilogue and by nothing else (think_gate.hpp).
    std::atomic<bool> m_think_running{false};
    std::atomic<bool> m_clean_running{false};
    // A run_think() skipped because a cycle held m_think_running: the cycle's
    // epilogue posts one run_think() for it (think_gate.hpp).
    std::atomic<bool> m_rethink_pending{false};
    // A clean_tracker() skipped because a think cycle held m_think_running:
    // that cycle's epilogue runs one clean when it releases (think_gate.hpp).
    std::atomic<bool> m_clean_owed{false};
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
        // Lock-free best-share tip for the dashboard (set_best_share_hash_fn).
        // Published under the exclusive tracker lock, read off-lock by the web
        // thread — reading a plain uint256 is a benign torn-read at worst (no
        // pointer deref). best_share_hash()/advertised_best_share() read the
        // tracker itself, so they follow its reader discipline: the compute
        // thread directly, any other thread under a shared try-lock, and the
        // published best share while the lock is busy.
        uint256 best_share;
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
            // Best-share tip for the dashboard: prefer think()'s current best
            // (verified head); fall back to the tallest RAW head so a fresh
            // node that has minted shares reports has_best_share=true instead of
            // the all-zero sentinel. Computed here under the exclusive lock.
            s.best_share = !m_best_share_hash.IsNull() ? m_best_share_hash : best;
            if (!best.IsNull() && best_h >= 2) {
                auto lookback = std::min(best_h,
                    static_cast<int32_t>(bip110::pool::PoolConfig::TARGET_LOOKBEHIND));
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
        // Still under the exclusive tracker lock, after the best-share
        // decision: publish it for best_share_hash()'s busy fallback.
        (void)best_share_hash_and_publish();
    }
    /// Elect the best share; the caller holds m_tracker_mutex (either mode).
    /// `is_verified` says whether it is a verified head.
    uint256 best_share_hash_locked(bool& is_verified);
    /// Elect and publish (m_published_best); the caller holds the lock.
    uint256 best_share_hash_and_publish();
    mutable std::mutex m_snapshot_mutex;
    TrackerSnapshot m_snapshot;
    // The last VERIFIED best share best_share_hash() elected under the tracker
    // lock (the compute thread at each best-share decision, or a reader under
    // the shared lock); null when the last answer was not a verified head.
    // Guarded by m_snapshot_mutex.
    uint256 m_published_best;
    // m_peers is the IO thread's and not under the tracker lock; this mirror
    // lets best_share_hash() on the compute thread ask "any peers?" without
    // touching the map. Stored after every m_peers insert/erase (node.cpp),
    // refuse_duplicate's erase (pool/peer_link_rule.hpp) included.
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
    // m_snapshot_mutex (held only for the swap). It is a leaf: it may be taken
    // under the tracker lock, and the tracker lock is never taken under it.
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

    // ── think()/clean watchdog + backpressure ────────────────────────────
    // Reports a think()/clean cycle that holds the exclusive tracker lock for
    // longer than m_think_watchdog_timeout. The io_context stays responsive
    // while the compute thread spins under the lock (the IO thread only ever
    // try_to_locks), so this keys on a compute-thread deadline: an atomic
    // ns-deadline polled by an IO-thread steady_timer that NEVER touches
    // m_tracker_mutex (it would block on the stuck compute thread).
    //
    // LOG-ONLY. On expiry it logs (with a backtrace on the first report of a
    // cycle), counts the fire, and re-arms: a cycle that stays overdue is
    // reported again every m_think_watchdog_timeout, with its time in flight.
    // It never releases m_think_running. The slot is released by the cycle
    // that owns it and by nothing else, and that alone keeps one cycle in
    // flight: a slot freed under its owner has two owners, the returning
    // cycle's release clears the newer cycle's slot, and its IO phase reads
    // the tracker while the newer cycle writes it under the exclusive lock.
    // THINK_POOL_THREADS == 1 is why freeing the slot would gain nothing (the
    // newer cycle queues behind the wedged one); it is not what keeps the
    // cycles apart.
    // Requests made while a cycle is overdue are recorded (m_rethink_pending,
    // m_clean_owed) and served when it releases.
    //
    // MAX_PENDING_ADDS caps the deferred queue so a stuck/slow think() cannot
    // grow memory without bound — over the cap new batches are dropped with a
    // LOG_WARNING backpressure message.
    static constexpr int THINK_WATCHDOG_SECONDS = 30;
    static constexpr size_t MAX_PENDING_ADDS = 256;
    // Steady-clock time-point (ns since epoch) by which the in-flight cycle
    // is overdue. 0 == no cycle armed. Set on dispatch (and moved one period
    // on at every report), cleared on completion; read by the watchdog timer
    // on the IO thread.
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
    // IO-thread timer that polls the deadline. Armed on run_think() and
    // clean_tracker() dispatch.
    std::unique_ptr<boost::asio::steady_timer> m_watchdog_timer;
    // Arm/disarm helpers (defined in node.cpp).
    void arm_think_watchdog();
    void disarm_think_watchdog();
    // One timer wait of `wait` for cycle `gen`, dispatched at `started`;
    // `report` is the number of overdue reports already made for it.
    void wait_think_watchdog(uint64_t gen, std::chrono::steady_clock::time_point started,
                             unsigned report, std::chrono::steady_clock::duration wait);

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
    // Called on the compute thread, exclusive tracker lock held, right after
    // a cycle's best-share decision (run_think; clean_tracker Step 1 and
    // Step 4). A test subclass overrides it to hold a cycle under the lock.
    virtual void after_best_decision() {}

    // Top-5 scored heads from last think() — used by clean_tracker()
    // to protect the best chains from head pruning (p2pool node.py:363).
    std::vector<uint256> m_last_top5_heads;

    // Buffer of newly verified share hashes, flushed to LevelDB periodically
    std::vector<uint256> m_verified_flush_buf;

    // Buffer of pruned share hashes, batch-deleted from LevelDB after clean_tracker()
    std::vector<uint256> m_removal_flush_buf;

    // FINDING C: standalone periodic flush timer. The verified callback only
    // flushes at the >=50 fast-path, and run_think() only fires on share events,
    // so an idle / low-share-rate node could hold recent verified shares in RAM
    // indefinitely. This timer flushes m_verified_flush_buf on a fixed cadence,
    // independent of think() and the 50-share gate. Armed on the flag-ON path.
    std::unique_ptr<boost::asio::steady_timer> m_flush_timer;
    static constexpr int FLUSH_TIMER_SECONDS = 20;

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
                auto rmsg = bip110::pool::message_sharereq::make_raw(req_id, hashes, parents, stops);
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
        // The loaded chain's best share is the busy fallback until the first
        // think() decides: a job built while that think holds the lock
        // builds on it, not on zero.
        (void)best_share_hash_and_publish();

        wire_chain_hooks();
    }

private:
    /// The tracker and chain hooks, wired by BOTH constructors so the
    /// default-constructed node of the KATs runs the same rules. Each runs
    /// where the tracker is changed: under the exclusive tracker lock
    /// (think() and clean_tracker() on the compute thread, phase 2 and the
    /// local-share verify on the IO thread). The one reader of the two
    /// raw-byte maps outside these, send_shares, holds the shared lock.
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
    std::optional<::pool::PeerConnectionType> handle_version(std::unique_ptr<RawMessage> rmsg, peer_ptr peer) override;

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
                        std::function<void(bip110::pool::ShareReplyData)> callback)
    {
        m_share_getter.request(id, callback, id, peer, hashes, parents, stops);
    }

    // Called from HANDLER(sharereply) to complete a pending async request
    void got_share_reply(uint256 id, bip110::pool::ShareReplyData shares)
    {
        try { m_share_getter.got_response(id, shares); }
        catch (const std::invalid_argument&) { /* request already timed out */ }
    }

    std::vector<bip110::pool::ShareType> handle_get_share(std::vector<uint256> hashes, uint64_t parents, std::vector<uint256> stops, NetService peer_addr);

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
    /// sent, with a rate-limited warning.
    std::vector<uint256> send_shares(peer_ptr peer,
                                     const std::vector<uint256>& share_hashes,
                                     const std::shared_lock<std::shared_mutex>& held);

    /// F3: retain a freshly-minted share's TEMPLATE tx set so every referenced
    /// new-tx is forwardable (remember_tx) and the share is backable. Called
    /// from create_share_fn (the stratum submit, on the IO thread) with the
    /// template tx set (GBT transactions[] json) and NOTHING else. The hex
    /// decode runs in the caller's thread; the change to m_known_txs runs on
    /// the IO thread (inline there, else posted to m_context).
    void register_template_txs(const uint256& share_hash,
                               const nlohmann::json& template_txs);

    /// Broadcast a locally-generated (or newly-received) share to all peers.
    void broadcast_share(const uint256& share_hash);

    // Broadcast lock-discipline instrumentation (mirrors the ltc SSOT). A
    // share minted while the caller holds m_tracker_mutex EXCLUSIVELY on this
    // thread can never take the shared try-lock in broadcast_share, so it
    // defers forever and the whole send path -- F3 tx-completeness gate,
    // per-peer send, mark-only-what-was-sent bookkeeping -- is unreachable
    // dead code. These counters let broadcast_lock_discipline_test pin that
    // the production caller (main_btc create_share_fn drops the exclusive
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
    /// `named_by`: ask this peer (the share gate asks the peer that named a
    /// best share for it); none: a random one. Every request is one of
    /// m_share_gate's (pool::ShareAsk) until its answer has been through the
    /// store.
    void download_shares(peer_ptr peer, const uint256& target_hash, peer_ptr named_by = nullptr);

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

    /// p2pool-parity retry-on-empty (node.py:127-140 `sleep(1); continue`).
    /// download_shares() only chained the next request on a NON-empty reply, so a
    /// timed-out / empty round-trip ended the parent-share walk until the next
    /// periodic tick (minutes on a quiet chain — the bip110 30-min cold-attach
    /// gap). schedule_download_retry() queues target_hash and arms a single 1s
    /// IO-thread timer; run_download_retries() drains the deduped pending set and
    /// re-issues download_shares() for each still-missing hash against a fresh
    /// random peer. arm_download_retry_timer() is the shared (re)arm helper.
    void schedule_download_retry(const uint256& target_hash);
    void run_download_retries();
    void arm_download_retry_timer();

    /// Whether the share chain holds `hash`, read under the tracker's reader
    /// discipline: the compute thread directly, any other thread under a
    /// shared try-lock (never a wait). nullopt while the lock is busy. The
    /// caller must not hold m_tracker_mutex unless it is the compute thread.
    std::optional<bool> chain_contains(const uint256& hash);

    /// The tracker lock was busy for `hash`: count it, and queue the hash for
    /// the 1 s retry timer through queue_download_retry(). IO thread.
    void defer_tracker_busy(const uint256& hash);

    /// Queue `hash` for the 1 s retry timer and arm it; both insert paths
    /// (defer_tracker_busy, schedule_download_retry) come here. The retry set
    /// holds at most kDownloadRetryPendingCap hashes in age order. A hash
    /// already queued stays one entry and becomes the newest. At the cap a
    /// new hash evicts the OLDEST entry, which is counted as dropped and asked
    /// for again by think/clean's next desired list: a new hash is never
    /// turned away, so a set full of stale hashes cannot keep out the tip a
    /// peer names now. IO thread.
    void queue_download_retry(const uint256& hash);

    /// IO-thread counters (read on the IO thread): downloader steps deferred
    /// because the tracker lock was busy, and the oldest hashes the full retry
    /// set evicted to make room for a new one.
    uint64_t download_busy_deferrals() const { return m_download_busy_deferrals; }
    uint64_t download_retry_dropped() const { return m_download_retry_dropped; }

    /// Return the best VERIFIED share head for work/template selection, or
    /// uint256::ZERO when no verified chain exists yet and peers are connected
    /// (so work never builds on a MAX_TARGET head).  NOT for the wire advert —
    /// use advertised_best_share() there.
    uint256 best_share_hash();
    /// The same under the caller's own read guard (a failed guard gets the
    /// published best share, never a tracker read).
    uint256 best_share_hash(const TrackerReadGuard& held);
    /// The last VERIFIED best share elected under the tracker lock (null when
    /// none): what best_share_hash() returns while the lock is busy.
    uint256 published_best_share() const
    {
        std::lock_guard<std::mutex> lock(m_snapshot_mutex);
        return m_published_best;
    }

    /// Head advertised to peers (version handshake + re-advertisement ONLY).
    /// Returns our tallest RAW chain head so a connecting peer always learns we
    /// have a chain and pulls it; unlike best_share_hash() it does not collapse
    /// to ZERO once peers exist.  Root-2 genesis-null-advert fix.
    /// Takes the tracker's shared lock without waiting (the caller must not
    /// hold m_tracker_mutex unless it is the compute thread); while the lock
    /// is busy it returns published_best_share().
    uint256 advertised_best_share();

    /// Load persisted shares from LevelDB storage into the tracker.
    void load_persisted_shares();
    void flush_verified_to_leveldb();

    /// FINDING A/#941 + persistence: mark a LOCALLY-MINTED share verified AND
    /// persist its body to LevelDB, so it counts in chain_size/verified_size,
    /// sets has_shares/has_best_share, and survives a restart. A node's own
    /// share is trivially valid (create_local_share cross-checked its gentx), so
    /// this marks it verified DIRECTLY (tracker.mark_own_share_verified) instead
    /// of the crash-prone peer attempt_verify path. The _locked variant assumes
    /// the caller already holds the tracker's EXCLUSIVE lock (the mint path
    /// does — main_bip110); the public variant takes the lock itself.
    void verify_and_persist_local_share(const uint256& share_hash);
    void verify_and_persist_local_share_locked(const uint256& share_hash);

    /// FINDING C: arm the standalone periodic verified-flush timer (see
    /// m_flush_timer). Non-blocking: uses try_to_lock and reschedules itself.
    void arm_flush_timer();

    /// Graceful shutdown: flush pending verified/removal buffers to LevelDB.
    void shutdown();

    /// Teardown before main destroys what the node calls into (the won-block
    /// relay, the work refresh, the dashboard). Call once the run loop has
    /// ended, before main resets anything. The think and verify pools are
    /// stopped (queued work dropped) and joined within `deadline`; then the
    /// flush timer and the think watchdog are cancelled and the callbacks into
    /// main's objects are cleared (the found-block hook comes off with its
    /// relay: stratum::unbind_found_block_relay). False when a running cycle
    /// outlived the deadline: nothing is cleared, and the caller must exit
    /// without destroying what the cycle uses. A second call returns the first
    /// call's result. The flush (shutdown()) is the caller's next step, once
    /// the stores may close.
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
        // IO thread (its timer and the handshake): m_known_txs is this
        // thread's, no lock.
        std::set<uint256> current;
        {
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
                { p->write(bip110::pool::message_have_tx::make_raw(hashes)); },
                [&p](const std::vector<uint256>& hashes)
                { p->write(bip110::pool::message_losing_tx::make_raw(hashes)); },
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
    /// --sharechain-addnode peers), never to addresses learned or stored
    /// (coin/network_plan.hpp). Call before start_outbound_connections().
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

    /// Enforce m_max_known_txs on the m_known_txs tx-forward cache and publish
    /// the /p2p_stats known_txs gauges. IO thread only; called once per
    /// clean_tracker() cycle from its IO-phase post.
    void evict_known_txs_io_phase();

    /// Store a tx the node did not know (the remember_tx handler, IO thread),
    /// recorded for oldest-first eviction. Returns false when it was known.
    bool store_known_tx(const uint256& tx_hash, coin::Transaction tx);

    /// A known tx's bytes, or nullptr. IO thread; valid until the next change
    /// of m_known_txs.
    const coin::Transaction* find_known_tx(const uint256& tx_hash) const;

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
    std::function<void(const uint256&)> m_on_bestblock;
    std::function<void()> m_on_best_share_changed;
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

    // Track share hashes that peers couldn't provide (empty reply).
    // After MAX_EMPTY_RETRIES failures, stop requesting — the share is
    // pruned from the network. p2pool avoids this via reactive desired_var
    // + sleep(1) backoff. We use explicit failure counting.
    static constexpr int MAX_EMPTY_RETRIES = 3;
    std::unordered_map<uint256, int, ShareHasher> m_download_fail_count;

    // p2pool-parity retry-on-empty state (download_retry.hpp). A single IO-thread
    // 1s timer drains a deduped set of hashes that returned an empty/timed-out
    // reply but are still below MAX_EMPTY_RETRIES, re-issuing download_shares
    // against a fresh random peer — the c2pool spelling of node.py's
    // `sleep(1); continue`. All of these are touched only on the IO thread (the
    // download_shares reply callback and the timer handler both run there), so
    // no additional locking is needed. m_download_retry_armed guards against
    // arming the single timer more than once while a wait is already pending.
    //
    // The retry set in age order: m_download_retry_pending maps each queued
    // hash to its sequence number, m_download_retry_age maps the number back
    // to the hash (begin() is the oldest entry). queue_download_retry() keeps
    // the two in step; a hash named again takes a new number.
    std::map<uint256, uint64_t> m_download_retry_pending;   // hash -> seq
    std::map<uint64_t, uint256> m_download_retry_age;       // seq -> hash, oldest first
    uint64_t m_download_retry_seq = 0;
    std::unique_ptr<boost::asio::steady_timer> m_download_retry_timer;
    bool m_download_retry_armed = false;
    // The retry set holds at most this many hashes; at the cap a new hash
    // evicts the oldest entry (counted in m_download_retry_dropped).
    static constexpr std::size_t kDownloadRetryPendingCap = 256;
    uint64_t m_download_busy_deferrals = 0;   // IO thread
    uint64_t m_download_retry_dropped = 0;    // IO thread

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
    time_t m_connect_interval = 30;   // seconds between dial-maintenance ticks
    // Tick-driven, rate-limited seed-candidate refill hung off the 30s dial
    // loop (see coin/seed_bootstrapper.hpp). Constructed lazily in
    // start_outbound_connections(); seeds only ADD candidates via got_addr,
    // never connect. m_seed_candidates_exhausted carries the dial layer
    // per-tick "could not fill the outbound deficit from our own good peers"
    // signal into the pull-based Snapshot the bootstrapper reads each tick.
    std::unique_ptr<bip110::coin::SeedBootstrapper> m_seed_bootstrapper;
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
    // Called for each dial try_connect_peers makes (a KAT counts them).
    virtual void on_dial_attempt(const NetService& /*addr*/) {}
    uint64_t m_self_connections = 0;           // version handshakes that carried our own nonce
    // Addresses we dialed that led back to this node (as configured and as
    // resolved): never dialed again.
    std::set<NetService> m_self_addrs;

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

    // ROOT-2: fire exactly one delayed re-advert when the verified chain
    // first transitions from empty to non-empty (peers that handshook
    // during the empty window otherwise never see a best-change event).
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
/// duplicates, anything the topological build left out, a batch dropped at
/// the m_pending_adds limit, a batch never drained) are freed here instead
/// of being lost.
///
/// Move-only. The moves are written out so a moved-from batch holds no
/// share: its destructor must not free what the target now owns.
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
    void handle_message_addrs(std::shared_ptr<::pool::messages::message_addrs> msg, PoolProtocol* protocol);
    void handle_message_addrme(std::shared_ptr<::pool::messages::message_addrme> msg, PoolProtocol* protocol);
    void handle_message_ping(std::shared_ptr<::pool::messages::message_ping> msg, PoolProtocol* protocol);
    void handle_message_getaddrs(std::shared_ptr<::pool::messages::message_getaddrs> msg, PoolProtocol* protocol);
    void handle_message_shares(std::shared_ptr<::pool::messages::message_shares> msg, PoolProtocol* protocol);
    void handle_message_sharereq(std::shared_ptr<::pool::messages::message_sharereq> msg, PoolProtocol* protocol);
    void handle_message_sharereply(std::shared_ptr<::pool::messages::message_sharereply> msg, PoolProtocol* protocol);
    void handle_message_bestblock(std::shared_ptr<::pool::messages::message_bestblock> msg, PoolProtocol* protocol);
    void handle_message_have_tx(std::shared_ptr<::pool::messages::message_have_tx> msg, PoolProtocol* protocol);
    void handle_message_losing_tx(std::shared_ptr<::pool::messages::message_losing_tx> msg, PoolProtocol* protocol);
    void handle_message_remember_tx(std::shared_ptr<::pool::messages::message_remember_tx> msg, PoolProtocol* protocol);
    void handle_message_forget_tx(std::shared_ptr<::pool::messages::message_forget_tx> msg, PoolProtocol* protocol);
*/

// v36-GENESIS SINGLE-PROTOCOL COLLAPSE (decision card #1).
//
// The BTC lane carries ::pool::NodeBridge<NodeImpl, Legacy, Actual> — two protocol
// bases (Legacy = live jtoomim/SPB p2pool v35 interop, Actual = c2pool) with a
// switch(peer->type()) dispatch. bip110 is a v36-GENESIS chain: no legacy version
// ever exists on this wire, so there is exactly ONE protocol. `using Legacy =
// Actual` in NodeBridge is uncompilable (the same class as two direct bases is
// ill-formed [class.mi]), so instead of NodeBridge we drop Legacy entirely, keep a
// single `Actual`, and provide a local single-protocol bridge whose handle() is
// ::pool::NodeBridge::handle() (src/pool/node.hpp) with the legacy switch branch
// removed. ShareVariants<Formatter, MergedMiningShare> ONLY / share_versions={36} /
// SUCCESSOR=None is already satisfied by share.hpp.
class Actual : public ::pool::Protocol<NodeImpl>
{
public:
    void handle_message(std::unique_ptr<RawMessage> rmsg, NodeImpl::peer_ptr peer) override;

    ADD_HANDLER(addrs, bip110::pool::message_addrs);
    ADD_HANDLER(addrme, bip110::pool::message_addrme);
    ADD_HANDLER(ping, bip110::pool::message_ping);
    ADD_HANDLER(getaddrs, bip110::pool::message_getaddrs);
    ADD_HANDLER(shares, bip110::pool::message_shares);
    ADD_HANDLER(sharereq, bip110::pool::message_sharereq);
    ADD_HANDLER(sharereply, bip110::pool::message_sharereply);
    ADD_HANDLER(bestblock, bip110::pool::message_bestblock);
    ADD_HANDLER(have_tx, bip110::pool::message_have_tx);
    ADD_HANDLER(losing_tx, bip110::pool::message_losing_tx);
    ADD_HANDLER(remember_tx, bip110::pool::message_remember_tx);
    ADD_HANDLER(forget_tx, bip110::pool::message_forget_tx);
};

// Single-protocol bridge — the v36-genesis analog of ::pool::NodeBridge. virtual
// NodeImpl so the single NodeImpl subobject is shared with Actual (which is
// ::pool::Protocol<NodeImpl> => public virtual NodeImpl); mirror NodeBridge's
// virtual Base exactly.
class Node : public virtual NodeImpl, public Actual
{
public:
    template <typename... Args>
    Node(boost::asio::io_context* ctx, NodeImpl::config_t* config, Args... args)
        : NodeImpl(ctx, config, args...) {}

    void handle(std::unique_ptr<RawMessage> rmsg, const NetService& service) override
    {
        // RECEIVE choke point — verbatim from ::pool::NodeBridge::handle() minus the
        // switch(peer->type()) legacy branch (there is no legacy protocol on a
        // v36-genesis wire). Inbound counter BEFORE the connection guard, same as
        // the shared bridge.
        if (rmsg)
        {
            auto& stats = core::obs::p2p_stats();
            stats.count_in(rmsg->m_command);
            if (stats.trace_enabled.load(std::memory_order_relaxed))
                LOG_DEBUG_POOL << "[p2p-msg] in "
                               << core::log_text(core::obs::trim_command(rmsg->m_command))
                               << " <- " << service.to_string();
        }

        // Guard: peer may have been removed by a prior error/timeout while an
        // async_read callback was still in-flight for the same socket.
        if (!NodeImpl::m_connections.contains(service))
            return;
        auto peer = NodeImpl::m_connections[service];
        peer->m_timeout->restart();

        if (peer->type() == ::pool::PeerConnectionType::unknown)
        {
            if (rmsg->m_command.compare(0, 7, "version") != 0)
                return NodeImpl::error("message wanna for be version", service);

            std::optional<::pool::PeerConnectionType> peer_type;
            try
            {
                peer_type = NodeImpl::handle_version(std::move(rmsg), peer);
            } catch (const std::exception& ex)
            {
                NodeImpl::error(ex.what(), service);
                return;
            }
            if (!peer_type.has_value())
            {
                // Graceful disconnect (duplicate or self-connection)
                NodeImpl::close_connection(service);
                return;
            }
            peer->stable(*peer_type, NodeImpl::PEER_TIMEOUT_TIME);
            return;
        }

        // v36-genesis: ONE protocol on the wire — always route to Actual.
        static_cast<Actual*>(this)->handle_message(std::move(rmsg), peer);
    }
};

} // namespace bip110::pool