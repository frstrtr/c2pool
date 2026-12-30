// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// BCH share/pool p2p node (NodeImpl / pool::BaseNode declaration).
//
// Mirror of btc::NodeImpl with the namespace swapped to bch. The c2pool
// pool-layer node logic is coin-independent: it drives the p2pool p2p
// protocol (version handshake, share download/relay, tx remember/forget,
// bestblock relay) over the share chain and tracker. Only the chain-specific
// touches differ on BCH:
//
//   * NO SegWit / witness — coin::Transaction and coin::MutableTransaction
//     serialize plainly (see coin/transaction.hpp + messages.hpp slice A).
//     The header references plain coin::Transaction; there is no witness/
//     marker/flag handling here to drop.
//   * NO merged-mining / AuxPoW — BCH is a SHA256d standalone-parent chain.
//     The header carries no aux paths; nothing BTC-specific to omit.
//   * verify_pool runs SHA256d share PoW verification (NOT scrypt).
//   * LevelDB storage net name: "bitcoincash" / "bitcoincash_testnet" / "bitcoincash_testnet4".
//
// This is a header-only slice (declarations only); node.cpp body lands later.

#include "config.hpp"
#include "share.hpp"
#include "share_tracker.hpp"
#include "pool_hashrate.hpp"
#include "peer.hpp"
#include "messages.hpp"
#include <core/version_gate.hpp>   // SSOT: core::version_gate::is_v36_active
// Won-block assembly SSOT + the pre-broadcast self-check that refuses to relay
// a body whose recomputed transaction root disagrees with the solved header.
#include "coin/reconstruct_won_block.hpp"
#include "dashboard_found_block.hpp"   // the /recent_blocks row of a pool block

#include <pool/node.hpp>
#include <pool/sharechain_node.hpp>
#include <pool/share_download.hpp>   // build_stops (shared downloader helper)
#include <pool/share_gate_wiring.hpp>  // the share gate's record and open requests
#include <pool/protocol.hpp>
#include <core/message.hpp>
#include <core/tx_advertiser.hpp>
#include <core/reply_matcher.hpp>
#include <core/known_txs_eviction.hpp>
#include <sharechain/prepared_list.hpp>
#include <c2pool/storage/sharechain_storage.hpp>

#include <boost/asio/steady_timer.hpp>

#include <atomic>
#include <chrono>
#include <deque>
#include <algorithm>
#include <map>
#include <set>
#include <vector>
#include <mutex>
#include <shared_mutex>
#include <random>
#include <thread>
#include <optional>
#include <atomic>
#include <cstdint>
#include <memory>
#include <type_traits>

namespace bch
{
struct HandleSharesData;

/// Identity of the heap object a ShareType variant points at. Ownership on the
/// ingest path is tracked by POINTER, never by hash: a duplicate share carries
/// the hash of the copy the sharechain already owns but is a DIFFERENT
/// allocation, and freeing by hash would free the chain's object.
inline const void* share_ptr_id(const ShareType& s)
{
    return s.invoke_const([](auto* p) { return static_cast<const void*>(p); });
}

/// Give up ownership of the pointee WITHOUT freeing it, after the sharechain
/// adopted the object. Keeps the variant's alternative, nulls the pointer
/// (destroy() on a null pointer is a no-op).
inline void share_release(ShareType& s)
{
    s.invoke([&s](auto* p) {
        using share_t = std::remove_pointer_t<decltype(p)>;
        s = static_cast<share_t*>(nullptr);
    });
}

/// Count of share objects freed because no owner adopted them. Production code
/// only logs it (heartbeat); it is the oracle of the ownership KATs, since the
/// sanitizer CI job runs with detect_leaks=0.
inline std::atomic<std::uint64_t>& orphan_share_destroy_counter()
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
/// bch::ShareType is a variant of RAW POINTERS (sharechain/share.hpp: `new
/// Args()` in load, freed only by an explicit destroy()); the sharechain frees
/// what it holds (ShareChain::remove / ~ShareChain) and nothing else freed the
/// rest. Whoever takes an item out MUST move it into a container that owns it
/// (HandleSharesData) and clear it here.
struct OwnedShares
{
    std::vector<ShareType> m_items;
    std::vector<chain::RawShare> m_raw_items;

    OwnedShares() = default;
    // Always held through a shared_ptr: never copied, never moved.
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
/// wrapper both take it by value), so a value type that frees in its
/// destructor would free twice. A null m_owned is the empty response the
/// matcher makes on timeout or cancel. A reply whose request is gone
/// (got_share_reply's catch) frees its shares when the last copy goes.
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

class NodeImpl : public pool::SharechainNode<bch::Config, bch::ShareChain, bch::Peer>
{

    using base_t = pool::SharechainNode<bch::Config, bch::ShareChain, bch::Peer>;
    // Async share downloader:
    // ID = uint256 (matches sharereq id to sharereply id)
    // RESPONSE = parsed shares plus their original raw payloads
    // REQUEST args: req_id, peer, hashes, parents, stops
    using share_getter_t = ReplyMatcher::ID<uint256>
        ::RESPONSE<bch::ShareReplyData>
        ::REQUEST<uint256, peer_ptr, std::vector<uint256>, uint64_t, std::vector<uint256>>;

protected:
    bch::Handler m_handler;
    share_getter_t m_share_getter;
    ShareTracker m_tracker;
    std::unique_ptr<c2pool::storage::SharechainStorage> m_storage;

    // Global pool of known transactions, populated by remember_tx and coin daemon.
    // Protocol handlers look up tx hashes here when processing shares.
    std::map<uint256, coin::Transaction> m_known_txs;
    // Insertion-order recency sidecar for m_known_txs. Recorded at each NEW
    // remember_tx insert. NOTE: its only consumer was the now-removed dead
    // prune_shares() (via core::evict_known_txs_to_cap), so the m_known_txs cap
    // is NOT currently enforced on BCH -- the sidecar accumulates write-only.
    // Re-wiring eviction into the live clean_tracker() compute-thread path is a
    // tracked follow-up (pre-existing: prune_shares was already unreachable).
    // Tx-forwarding only; no consensus/mint state. See core/known_txs_eviction.hpp.
    std::deque<uint256> m_known_txs_order;
    // Guards m_known_txs and m_known_txs_order across threads. The remember_tx
    // handlers insert on the IO thread; reconstruct_won_block reads on the
    // compute thread (think() -> attempt_verify -> m_on_block_found); the cap
    // eviction runs on the compute thread (clean_tracker). Taken by:
    //   - every write: the remember_tx inserts and the cap eviction;
    //   - reconstruct_won_block's lookup, which copies the bodies before it
    //     lets go;
    //   - the IO-thread lookups that hold no tracker lock: HANDLER(shares) and
    //     remember_tx's hash-only path (they race the eviction otherwise).
    // send_shares and advertise_known_txs read under the shared tracker lock,
    // which already orders them against the eviction (exclusive tracker lock)
    // and the inserts run on their own thread. Lock order: m_tracker_mutex
    // first, this second; never take the tracker lock while holding this.
    std::mutex m_known_txs_mutex;

    // -- Won-block broadcaster sink (broadcaster-gate A+B in-operation fire) --
    // The pool node stays coin-daemon-agnostic: the binary entrypoint wires this
    // to bch::coin::EmbeddedDaemon::broadcast_won_block (dual path: embedded P2P
    // PRIMARY + external BCHN submitblock FALLBACK). m_on_block_found fires it
    // the instant a verified share meets the BCH block target -- the live sink
    // the dispatcher (90a35536) was waiting on. No p2pool-v36 surface (block
    // dispatch, not share/PPLNS/coinbase bytes).
    using BlockBroadcastFn =
        std::function<void(const std::vector<unsigned char>& /*block_bytes*/,
                           const std::string& /*block_hex*/)>;
    BlockBroadcastFn m_block_broadcaster;

    // Found-block recorder: the /recent_blocks row of every verified share
    // that meets the BCH block target, whichever node's miner found it (the
    // entrypoint records it; set_found_block_recorder). It runs inside
    // m_on_block_found with the tracker lock held, so it must only hand the
    // row on (pool_entrypoint.hpp posts it to the io_context). A row made
    // while no recorder is set (a share verified before the entrypoint sets
    // it) is held, at most kHeldFoundBlockRows, and handed over when it is.
    using FoundBlockRecordFn = std::function<void(const bch::dashboard::FoundBlockRow&)>;
    static constexpr std::size_t kHeldFoundBlockRows = 64;
    mutable std::mutex m_found_block_mutex;
    FoundBlockRecordFn m_found_block_recorder;                          // m_found_block_mutex
    std::deque<bch::dashboard::FoundBlockRow> m_held_found_block_rows;  // m_found_block_mutex
    bool m_found_block_testnet{false};                                  // set in the ctor

    // Thread pool for parallel share_init_verify (SHA256d CPU work).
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
    std::atomic<bool> m_clean_running{false};
    // A run_think() skipped because a cycle held m_think_running: the cycle's
    // IO-phase epilogue posts one run_think() for it (think_gate.hpp).
    std::atomic<bool> m_rethink_pending{false};
    // A clean_tracker() skipped because a think cycle held m_think_running:
    // that cycle's epilogue runs one clean when it releases (think_gate.hpp).
    std::atomic<bool> m_clean_owed{false};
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
        // The best-share decision is published first: best_share_hash()'s
        // busy fallback (m_published_best).
        (void)best_share_hash_and_publish();
        TrackerSnapshot s;
        s.chain_count = static_cast<int>(m_tracker.chain.size());
        s.verified_count = static_cast<int>(m_tracker.verified.size());
        s.head_count = static_cast<int>(m_tracker.chain.get_heads().size());
        s.fork_count = s.head_count;
        s.pool_hashrate = pool_hashrate_estimate();
        std::lock_guard<std::mutex> lock(m_snapshot_mutex);
        m_snapshot = s;
    }
    // Pool hashrate (H/s) for the dashboard: this field was never filled, so
    // /global_stats pool_hash_rate, the hashrate graph and local_stats read 0
    // forever with a full sharechain. See pool_hashrate.hpp. Called from
    // publish_snapshot() under the exclusive tracker lock (run_think).
    double pool_hashrate_estimate() { return pool_hashrate_hps(m_tracker, m_best_share_hash); }
    mutable std::mutex m_snapshot_mutex;
    TrackerSnapshot m_snapshot;
    // The last VERIFIED best share best_share_hash() elected under the
    // tracker lock (the compute thread at each best-share decision, or a
    // reader under the shared lock); null when the last answer was not a
    // verified head. What best_share_hash() returns while the lock is busy.
    // Guarded by m_snapshot_mutex.
    uint256 m_published_best;
    // m_peers is IO-thread-owned and not under the tracker lock; this mirror
    // lets best_share_hash() (any thread) ask "any peers?" without touching
    // the map. Stored after every m_peers insert/erase (node.cpp).
    std::atomic<size_t> m_peer_count{0};
    void store_peer_count() { m_peer_count.store(m_peers.size(), std::memory_order_relaxed); }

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
    // is overdue. 0 == no cycle armed. Set on dispatch (and moved on at each
    // report), cleared on completion; read by the watchdog timer on the IO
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
    // Arm/disarm helpers (defined in node.cpp).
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
    // Called on the compute thread right after a cycle took the exclusive
    // tracker lock. A test subclass overrides it to hold a cycle under the
    // lock or to see which thread runs it.
    virtual void on_cycle_locked(bool /*clean*/) {}

    // Top-5 scored heads from last think() — used by clean_tracker()
    // to protect the best chains from head pruning (p2pool node.py:363).
    std::vector<uint256> m_last_top5_heads;

    // Buffer of newly verified share hashes, flushed to LevelDB periodically
    std::vector<uint256> m_verified_flush_buf;

    // Buffer of pruned share hashes, batch-deleted from LevelDB after clean_tracker()
    std::vector<uint256> m_removal_flush_buf;

    /// The tracker hooks. Called from BOTH constructors, so the
    /// default-constructed node used by the KATs has the same hooks.
    ///
    /// Raw share bytes (relay convenience: send_shares and the LevelDB persist
    /// path fall back to pack(share) on a miss) live in two maps:
    ///   m_raw_share_pending  a share the chain adopted in phase 2, not yet
    ///                        verified. Filled only in phase 2, after the dup
    ///                        test and m_tracker.add().
    ///   m_raw_share_cache    a share that passed verify_share() (the required
    ///                        target, the gentx, the PoW). Filled only here,
    ///                        by moving the pending bytes on verification.
    /// Both are erased when the chain drops the share (on_removed: think's
    /// bad-share removal, clean_tracker's stale heads and drop-tails), and the
    /// pending bytes also when verify_share() refuses it. clean_tracker step 5b
    /// caps each map. All of this runs under the exclusive tracker lock
    /// (phase 2; think and clean_tracker on the compute thread;
    /// notify_local_share); send_shares reads the cache under the shared lock.
    ///
    /// (p2pool main.py:269-270) on_removed also buffers the LevelDB delete
    /// batch that clean_tracker() flushes after drop-tails. Safe on crash:
    /// unflushed shares get pruned at next startup by load_persisted_shares().
    void wire_chain_hooks()
    {
        // Verified-hash persistence (p2pool known_verified pattern).
        m_tracker.m_on_share_verified = [this](const uint256& hash) {
            if (auto raw = m_raw_share_pending.find(hash); raw != m_raw_share_pending.end())
            {
                m_raw_share_cache[hash] = std::move(raw->second);
                m_raw_share_pending.erase(raw);
            }
            m_verified_flush_buf.push_back(hash);
            if (m_verified_flush_buf.size() >= 50)
                flush_verified_to_leveldb();
        };
        m_tracker.m_on_share_verify_failed = [this](const uint256& hash) {
            m_raw_share_pending.erase(hash);
        };
        m_tracker.chain.on_removed([this](const uint256& hash) {
            m_removal_flush_buf.push_back(hash);
            m_raw_share_pending.erase(hash);
            m_raw_share_cache.erase(hash);
        });
    }

public:
    NodeImpl()
        : m_share_getter(nullptr,
            [](uint256, peer_ptr, std::vector<uint256>, uint64_t, std::vector<uint256>){})
    {
        wire_chain_hooks();
        wire_block_found_hook();
    }

    // Reconstruct the full BCH block (header + [coinbase] + other_txs) for
    // a won share -- p2pool data.py as_block(tracker, known_txs). Declared
    // before the ctor so the m_on_block_found lambda can call it. Gathers
    // other_txs from m_known_txs via the share transaction_hash_refs over
    // parent shares (data.py get_other_tx_hashes / _get_other_txs); returns
    // nullopt when not all parent txs are present (== as_block None).
    // Coinbase (gentx) full-body reconstruction is IMPLEMENTED below via
    // generate_share_transaction (the same fn the verify path uses), so this
    // emits a COMPLETE wire block on success. nullopt is returned ONLY when not
    // all parent txs are present (== as_block None) or the gentx/header build
    // fails -- never a partial/invalid block. The other_tx gather seam is here.
    std::optional<std::pair<std::vector<unsigned char>, std::string>>
        reconstruct_won_block(const uint256& share_hash)
    {
        // p2pool data.py Share.as_block(tracker, known_txs): a won block =
        // header + [gentx] + other_txs, where other_txs resolve from known_txs
        // and gentx (coinbase) is the reconstructed GenerateShareTransaction.
        auto& chain = m_tracker.chain;
        if (!chain.contains(share_hash)) {
            LOG_WARNING << "[BCH-POOL] reconstruct: won share "
                        << share_hash.GetHex().substr(0, 16)
                        << " absent from sharechain -- cannot build block";
            return std::nullopt;
        }

        // --- other_txs (p2pool data.py get_other_tx_hashes / _get_other_txs) ---
        // The won block's "other txs" are the FULL ordered list named by this
        // share's transaction_hash_refs: each (share_count, tx_count) indexes
        // new_transaction_hashes[tx_count] of the ancestor share_count steps back
        // (0 == this share). We resolve every ref to a tx hash, then every hash to
        // a full tx in m_known_txs. If ANY ancestor share or tx body is absent we
        // return nullopt (== as_block None) and NEVER relay a partial block.
        // Strict equality vs the oracle ref-chain walk -- no best-effort assembly.
        std::vector<bch::TxHashRefs> refs;
        chain.get_share(share_hash).invoke([&](auto* s) {
            if constexpr (requires { s->m_tx_info; })
                refs = s->m_tx_info.m_transaction_hash_refs;
        });

        // Walk the ancestor chain (via index->tail) to the deepest referenced
        // share_count. contains() guards every hop so get_index() never throws.
        uint64_t max_back = 0;
        for (const auto& r : refs)
            max_back = std::max<uint64_t>(max_back, r.m_share_count);
        std::vector<uint256> chain_hashes;
        chain_hashes.reserve(max_back + 1);
        {
            uint256 cur = share_hash;
            for (uint64_t i = 0; i <= max_back; ++i) {
                if (cur.IsNull() || !chain.contains(cur)) break;
                chain_hashes.push_back(cur);
                auto* idx = chain.get_index(cur);
                cur = idx ? idx->tail : uint256();
            }
        }
        if (chain_hashes.size() <= max_back) {
            LOG_INFO << "[BCH-POOL] reconstruct: share "
                     << share_hash.GetHex().substr(0, 16)
                     << " ancestor depth " << chain_hashes.size() << "/"
                     << (max_back + 1)
                     << " not present -> as_block None (nullopt)";
            return std::nullopt;
        }

        // Resolve each ref -> tx hash -> full tx body.
        std::vector<const coin::Transaction*> other_txs;
        other_txs.reserve(refs.size());
        std::vector<uint256> other_tx_hashes;
        other_tx_hashes.reserve(refs.size());
        for (const auto& r : refs) {
            uint256 th;
            bool got = false;
            chain.get_share(chain_hashes[r.m_share_count]).invoke([&](auto* s) {
                if constexpr (requires { s->m_tx_info; }) {
                    const auto& nh = s->m_tx_info.m_new_transaction_hashes;
                    if (r.m_tx_count < nh.size()) { th = nh[r.m_tx_count]; got = true; }
                }
            });
            if (!got) {
                LOG_WARNING << "[BCH-POOL] reconstruct: tx_hash_ref ("
                            << r.m_share_count << "," << r.m_tx_count
                            << ") out of range -> nullopt";
                return std::nullopt;
            }
            other_tx_hashes.push_back(th);
        }
        // This runs on the compute thread, while the IO thread's remember_tx
        // inserts into m_known_txs: look the bodies up under m_known_txs_mutex
        // and copy them, so nothing here points into the map once it is
        // released.
        std::vector<coin::Transaction> other_tx_bodies;
        other_tx_bodies.reserve(other_tx_hashes.size());
        const uint256* missing = nullptr;
        {
            std::lock_guard<std::mutex> known_lk(m_known_txs_mutex);
            for (const auto& th : other_tx_hashes) {
                auto it = m_known_txs.find(th);
                if (it == m_known_txs.end()) {
                    missing = &th;
                    break;
                }
                other_tx_bodies.push_back(it->second);
            }
        }
        if (missing) {
            LOG_INFO << "[BCH-POOL] reconstruct: other tx "
                     << missing->GetHex().substr(0, 16)
                     << " not yet known -> as_block None (nullopt)";
            return std::nullopt;
        }
        for (const auto& tx : other_tx_bodies)
            other_txs.push_back(&tx);

        // --- coinbase (gentx) body + 80-byte header ---
        // Reuse the EXACT serialized coinbase buffer the txid was hashed from
        // (out_gentx_bytes), so the relayed coinbase is byte-identical to what
        // consensus + the sharechain validated -- no second derivation path, no
        // divergence risk. merkle_root via check_merkle_link (BCH has no segwit,
        // so always the coinbase txid merkle link). Header layout mirrors
        // share_check.hpp:695-705 exactly.
        std::vector<unsigned char> gentx_bytes;
        PackStream header_stream;
        bool built = false;
        chain.get_share(share_hash).invoke([&](auto* s) {
            using ST = std::remove_pointer_t<decltype(s)>;
            constexpr int64_t ver = ST::version;
            const bool v36_active = core::version_gate::is_v36_active(ver);
            const uint256 gentx_hash =
                generate_share_transaction(*s, m_tracker, false, v36_active, &gentx_bytes);
            const uint256 merkle_root =
                check_merkle_link(gentx_hash, s->m_merkle_link);
            uint32_t hdr_version = static_cast<uint32_t>(s->m_min_header.m_version);
            header_stream << hdr_version;
            header_stream << s->m_min_header.m_previous_block;
            header_stream << merkle_root;
            header_stream << s->m_min_header.m_timestamp;
            header_stream << s->m_min_header.m_bits;
            header_stream << s->m_min_header.m_nonce;
            built = true;
        });
        if (!built || gentx_bytes.empty() || header_stream.size() != 80) {
            LOG_WARNING << "[BCH-POOL] reconstruct: gentx/header build failed (built="
                        << built << " gentx=" << gentx_bytes.size()
                        << " hdr=" << header_stream.size() << ") -> nullopt";
            return std::nullopt;
        }

        // --- frame + SELF-CHECK, then (only then) hand back for broadcast ---
        // Framing goes through the coin::reconstruct_won_block_from_parts SSOT
        // (header || CompactSize(1 + other_txs) || coinbase || other txs), which
        // re-deserializes its own output and recomputes the transaction root
        // against the header the miner solved before returning anything.
        //
        // This is the gate the G2 zero-blocks failure lacked: every won block
        // was relayed as a 155-byte body whose generation transaction carried
        // ZERO outputs (extranonce spliced after the empty output vector), and
        // the node rejected all ~774k of them with bad-txnmrklroot. Now such a
        // body is REFUSED here, by name, and never reaches either sink.
        auto hdr_span = header_stream.get_span();
        std::vector<unsigned char> header80(
            reinterpret_cast<const unsigned char*>(hdr_span.data()),
            reinterpret_cast<const unsigned char*>(hdr_span.data()) + hdr_span.size());

        coin::BlockSelfCheck check;
        auto assembled = coin::reconstruct_won_block_from_parts(
            std::span<const unsigned char>(header80.data(), header80.size()),
            std::span<const unsigned char>(gentx_bytes.data(), gentx_bytes.size()),
            other_txs, &check);

        if (!assembled) {
            LOG_ERROR << "[BCH-POOL] reconstruct: share "
                      << share_hash.GetHex().substr(0, 16)
                      << " REFUSED pre-broadcast self-check -- " << check.reason
                      << " (txs=" << check.tx_count
                      << " gentx_outputs=" << check.gentx_outputs
                      << " header_root=" << check.header_merkle_root.GetHex().substr(0, 16)
                      << " computed_root=" << check.computed_merkle_root.GetHex().substr(0, 16)
                      << ") -- block NOT relayed down either path";
            return std::nullopt;
        }

        LOG_INFO << "[BCH-POOL] reconstruct: share "
                 << share_hash.GetHex().substr(0, 16)
                 << " -> full block " << assembled->bytes.size() << " bytes, "
                 << check.tx_count << " txs (1 coinbase with "
                 << check.gentx_outputs << " outputs + "
                 << other_txs.size() << " other); self-check PASSED (root "
                 << check.computed_merkle_root.GetHex().substr(0, 16) << ")";
        return std::make_pair(std::move(assembled->bytes), std::move(assembled->hex));
    }

    NodeImpl(boost::asio::io_context* ctx, config_t* config)
        : base_t(ctx, config),
          m_share_getter(ctx,
            [](uint256 req_id, peer_ptr to_peer,
               std::vector<uint256> hashes, uint64_t parents,
               std::vector<uint256> stops)
            {
                auto rmsg = bch::message_sharereq::make_raw(req_id, hashes, parents, stops);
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
        // testnet4 gets its OWN LevelDB namespace so its sharechain never collides
        // with testnet3 under the shared m_testnet flag (main_bch.cpp sets m_testnet
        // true for testnet3|testnet4|regtest). Isolation-primitive: keep per-net.
        std::string net_name = config->m_testnet4 ? "bitcoincash_testnet4"
                             : config->m_testnet  ? "bitcoincash_testnet"
                                                  : "bitcoincash";
        m_storage = std::make_unique<c2pool::storage::SharechainStorage>(net_name);
        m_found_block_testnet = config->m_testnet || config->m_testnet4;
        load_persisted_shares();
        // Seed best_share_hash()'s busy fallback from the restored verified
        // chain (single-threaded here, no lock needed): otherwise a job built
        // while the first think holds the lock would get ZERO.
        (void)best_share_hash_and_publish();

        // Verified-hash persistence, share removal, and the raw share bytes.
        wire_chain_hooks();
        wire_block_found_hook();
    }

    // Wire the in-operation won-block fire path (broadcaster-gate A+B), from
    // both constructors as wire_chain_hooks().
    // A verified share that meets the BCH block target -> reconstruct the
    // full block -> fire BOTH broadcast paths via the entrypoint-supplied
    // sink. Mirrors the m_on_share_verified wiring above; the sink itself
    // is set by the binary entrypoint via set_block_broadcaster().
    void wire_block_found_hook()
    {
        m_tracker.m_on_block_found = [this](const uint256& share_hash) {
            // The pool found a block: it goes out first, and its row follows
            // in every case (no sink, a block not rebuildable, a throw in the
            // relay, which then leaves the hook as before). Display only:
            // record_found_block_row lets nothing out.
            try {
                relay_won_block(share_hash);
            } catch (...) {
                record_found_block_row(share_hash);
                throw;
            }
            record_found_block_row(share_hash);
        };
    }

protected:
    // The won block's relay: the full block rebuilt and fired down both
    // paths through the entrypoint's sink. Virtual so that a test node can
    // make it throw.
    virtual void relay_won_block(const uint256& share_hash)
    {
        if (!m_block_broadcaster) {
            LOG_WARNING << "[BCH-POOL] won block on share "
                        << share_hash.GetHex().substr(0, 16)
                        << " but NO broadcaster sink wired -- block NOT relayed";
            return;
        }
        auto blk = reconstruct_won_block(share_hash);
        if (!blk) {
            LOG_WARNING << "[BCH-POOL] won block on share "
                        << share_hash.GetHex().substr(0, 16)
                        << " not yet broadcastable (full block not reconstructable)";
            return;
        }
        LOG_INFO << "[BCH-POOL] won block on share "
                 << share_hash.GetHex().substr(0, 16)
                 << " -- firing dual-path broadcast (" << blk->first.size() << " bytes)";
        m_block_broadcaster(blk->first, blk->second);
    }

public:

    // INetwork: Pool node does not initiate disconnect — peer connections
    // manage their own lifecycle via close_connection()/error() below.
    void disconnect() override { }
    void connected(std::shared_ptr<core::Socket> socket) override;

    // ICommunicator (override BaseNode to track outbound lifecycle):
    void error(const message_error_type& err, const NetService& service, const std::source_location where = std::source_location::current()) override;
    void close_connection(const NetService& service) override;

    // ── Socket-less dial failure (ported from the DASH node, #1835) ─────
    // core::Factory::Client reports a dial that never produced a socket
    // (ECONNREFUSED / ETIMEDOUT / resolve error) here, not through error() or
    // close_connection(), which both need a socket. Without this override the
    // address stayed in m_pending_outbound for the life of the process and
    // try_connect_peers() skipped it on every later pass: a peer that was down
    // at the first dial was never dialed again. The Factory calls this only
    // through a live shared_ptr to the node (enable_shared_from_this or
    // set_lifetime), so standup_pool_run creates the node with make_shared.
    //
    // IO thread, same discipline as error(). m_outbound_addrs is cleared only
    // when no connection to the address is live. A pinned peer
    // (--sharechain-addnode) gets its next redial scheduled with back-off.
    // INLINE for the same vtable reason as the DASH node.
    void connect_failed(const NetService& addr) override
    {
        // The dial loop's address backs off as an early end does (pool/peer_link_rule.hpp).
        m_share_gate.dial_ended(addr);
        m_link_records.early_end(addr, std::time(nullptr));
        const bool was_pending = m_pending_outbound.erase(addr) > 0;
        const bool was_outbound =
            !m_connections.contains(addr) && m_outbound_addrs.erase(addr) > 0;
        if (was_outbound)
            publish_peer_info_snapshot();
        if (is_pinned(addr))
            schedule_pin_redial(addr, std::chrono::steady_clock::now());
        if (was_pending)
            log_failed_dial(addr, std::chrono::steady_clock::now());
    }

    // ── Pinned sharechain peers (--sharechain-addnode) ──────────────────
    // python p2pool's --p2pool-node: one ReconnectingClientFactory per address
    // (p2p.py SingleClientFactory), outside the random outgoing set and not
    // subject to bans. It redials after every failed dial and every drop, the
    // delay starting at 1 s and growing by e (2.718...) up to 3600 s, and goes
    // back to 1 s once a connection completes its version handshake.
    static constexpr double PIN_INITIAL_DELAY_S = 1.0;
    static constexpr double PIN_DELAY_FACTOR = 2.7182818284590451;
    static constexpr double PIN_MAX_DELAY_S = 3600.0;
    static constexpr std::chrono::seconds FAILED_DIAL_LOG_INTERVAL{600};

    void add_pinned_peer(const NetService& addr)
    {
        m_pinned_peers.try_emplace(addr);
    }
    bool is_pinned(const NetService& addr) const { return m_pinned_peers.contains(addr); }

    /// Seconds until the pin's next redial is due (0 when due now), or -1 for
    /// an address that is not pinned. For tests and the peer view.
    double pin_seconds_until_redial(const NetService& addr, std::chrono::steady_clock::time_point now) const
    {
        auto it = m_pinned_peers.find(addr);
        if (it == m_pinned_peers.end())
            return -1.0;
        if (it->second.next_dial <= now)
            return 0.0;
        return std::chrono::duration<double>(it->second.next_dial - now).count();
    }

    /// One pass over the pins: dial every pin that is neither connected nor
    /// already being dialed, whose back-off has run out and which is not held
    /// (pin_held). Returns how many dials were started. Driven by a 1 s timer
    /// from start_outbound_connections().
    size_t maintain_pinned_peers(std::chrono::steady_clock::time_point now)
    {
        size_t dialed = 0;
        for (auto& [addr, pin] : m_pinned_peers)
        {
            if (pin_connected(addr) || m_pending_outbound.contains(addr))
                continue;
            if (pin.next_dial > now || pin_held(addr, pin, now))
                continue;
            pin.held_since.reset();
            LOG_INFO << "[Pool] Dialing pinned sharechain peer " << addr.to_string();
            begin_outbound_dial(addr);
            ++dialed;
        }
        return dialed;
    }

    // BaseNode:
    void send_ping(peer_ptr peer) override;
    std::optional<pool::PeerConnectionType> handle_version(std::unique_ptr<RawMessage> rmsg, peer_ptr peer) override;

    // ltc
    void send_version(peer_ptr peer);
    void processing_shares(HandleSharesData& data, NetService addr);
    void processing_shares_phase2(HandleSharesData& data, NetService addr);
    /// Direct tracker access — compute-thread-only (already holds exclusive lock)
    /// or startup code (before compute thread exists).
    /// IO-thread code MUST use read_tracker() instead.
    ShareTracker& tracker() { return m_tracker; }

    /// Wire the won-block broadcaster sink (binary entrypoint ->
    /// EmbeddedDaemon::broadcast_won_block). Call once at startup before
    /// run(); idempotent replace. Pool-entrypoint leg of broadcaster-gate
    /// criterion C: gives tracker().m_on_block_found a live sink so an
    /// in-operation win emits down both paths (P2P + external submitblock).
    void set_block_broadcaster(BlockBroadcastFn fn) { m_block_broadcaster = std::move(fn); }

    /// True once a won-block sink is wired (set_block_broadcaster called). Lets
    /// the binary entrypoint assert the broadcaster-gate criterion-C sink is
    /// LIVE at standup before the run-loop, and is the structural half of the
    /// dual-path evidence (the live VM300 e2e is the behavioural half).
    bool has_block_broadcaster() const { return static_cast<bool>(m_block_broadcaster); }

    /// Wire the found-block recorder (the entrypoint -> record_found_block as
    /// a sharechain peer's block). Rows held while none was set go to it now,
    /// oldest first. Call once at startup before run(); idempotent replace.
    void set_found_block_recorder(FoundBlockRecordFn fn)
    {
        std::lock_guard<std::mutex> lk(m_found_block_mutex);
        m_found_block_recorder = std::move(fn);
        while (m_found_block_recorder && !m_held_found_block_rows.empty()) {
            const auto row = std::move(m_held_found_block_rows.front());
            m_held_found_block_rows.pop_front();
            hand_found_block_row(row);
        }
    }

    /// True while a found-block recorder is wired (cleared at teardown).
    bool has_found_block_recorder() const
    {
        std::lock_guard<std::mutex> lk(m_found_block_mutex);
        return static_cast<bool>(m_found_block_recorder);
    }

    /// Rows waiting for a recorder.
    std::size_t held_found_block_rows() const
    {
        std::lock_guard<std::mutex> lk(m_found_block_mutex);
        return m_held_found_block_rows.size();
    }

    /// Hand the row of the block share `share_hash` to the recorder, or hold
    /// it until one is set. Called by m_on_block_found, whose caller holds
    /// the tracker lock; reads the share in place, copies plain data out.
    /// Nothing leaves it: the row is display only, and the won block's relay
    /// comes after it in the same hook.
    void record_found_block_row(const uint256& share_hash)
    {
        try {
            if (!m_tracker.chain.contains(share_hash))
                return;
            std::optional<bch::dashboard::FoundBlockRow> row;
            m_tracker.chain.get_share(share_hash).invoke([&](auto* s) {
                if (s)
                    row = bch::dashboard::row_from_share(share_hash, *s, m_found_block_testnet);
            });
            if (!row)
                return;
            std::lock_guard<std::mutex> lk(m_found_block_mutex);
            if (m_found_block_recorder) {
                hand_found_block_row(*row);
                return;
            }
            if (m_held_found_block_rows.size() >= kHeldFoundBlockRows)
                m_held_found_block_rows.pop_front();
            m_held_found_block_rows.push_back(std::move(*row));
        } catch (const std::exception& e) {
            LOG_WARNING << "[BCH-POOL] block share " << share_hash.GetHex().substr(0, 16)
                        << ": its row is not recorded: " << e.what();
        } catch (...) {
            LOG_WARNING << "[BCH-POOL] block share " << share_hash.GetHex().substr(0, 16)
                        << ": its row is not recorded";
        }
    }

    /// The recorder call, m_found_block_mutex held; a throw is logged.
    void hand_found_block_row(const bch::dashboard::FoundBlockRow& row)
    {
        try {
            m_found_block_recorder(row);
        } catch (const std::exception& e) {
            LOG_WARNING << "[BCH-POOL] block " << row.share_hash.substr(0, 16)
                        << ": its row is not recorded: " << e.what();
        } catch (...) {
            LOG_WARNING << "[BCH-POOL] block " << row.share_hash.substr(0, 16)
                        << ": its row is not recorded";
        }
    }

    /// Drop the recorder and every held row (teardown).
    void clear_found_block_recorder()
    {
        std::lock_guard<std::mutex> lk(m_found_block_mutex);
        m_found_block_recorder = nullptr;
        m_held_found_block_rows.clear();
    }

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
                        std::function<void(bch::ShareReplyData)> callback)
    {
        m_share_getter.request(id, callback, id, peer, hashes, parents, stops);
    }

    // Called from HANDLER(sharereply) to complete a pending async request
    // A reply whose request is gone (timed out, or cancelled on disconnect)
    // is dropped here; its shares are freed with the last ShareReplyData copy.
    void got_share_reply(uint256 id, bch::ShareReplyData shares)
    {
        try { m_share_getter.got_response(id, shares); }
        catch (const std::invalid_argument&) { /* request already timed out */ }
    }

    std::vector<bch::ShareType> handle_get_share(std::vector<uint256> hashes, uint64_t parents, std::vector<uint256> stops, NetService peer_addr);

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
    /// gate, or the whole batch when the tracker lock is unavailable, are
    /// reported as NOT sent, so the caller leaves them un-marked and retries
    /// them on the next broadcast.
    std::vector<uint256> send_shares(peer_ptr peer,
                                     const std::vector<uint256>& share_hashes);

    /// Broadcast a locally-generated (or newly-received) share to all peers.
    void broadcast_share(const uint256& share_hash);
    // LevelDB: the row of a share, and a locally created share stored like a
    // received one (caller holds the tracker lock). False: not stored.
    static c2pool::storage::SharechainStorage::ShareBatchEntry share_db_entry(ShareType& share,
                                                                               const chain::RawShare* raw);
    bool persist_local_share(const uint256& hash);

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

    /// IO thread: is `hash` in the raw share chain? Read under a shared
    /// try-lock of m_tracker_mutex; nullopt while it is busy (think() or
    /// clean_tracker hold it exclusively). Never blocks.
    std::optional<bool> chain_contains_try(const uint256& hash);

    /// The tracker lock was busy for `hash`: count it, and queue the hash
    /// for the next IO phase of think() or clean_tracker(). The queue keeps
    /// the order hashes were first parked; a hash parked again keeps its
    /// slot. At most kDownloadRetryPendingCap queued: at the cap the OLDEST
    /// queued hash is dropped and counted, and the new one kept (the next
    /// think's desired list asks for a dropped one again). IO thread.
    void defer_tracker_busy(const uint256& hash);

    /// IO phase of think() and clean_tracker(): ask again for the queued
    /// hashes not in the chain. One shared try-lock for the in-chain test,
    /// released before download_shares (which takes its own). Busy or no
    /// peers: counted (busy) and the queue kept. IO thread.
    void run_download_retries();

    /// IO-thread counters: downloader steps deferred because the tracker lock
    /// was busy, and hashes the full retry queue dropped.
    uint64_t download_busy_deferrals() const { return m_download_busy_deferrals; }
    uint64_t download_retry_dropped() const { return m_download_retry_dropped; }
    std::size_t download_retry_pending() const { return m_download_retry_order.size(); }
    /// The queued hashes, oldest first. IO thread.
    std::vector<uint256> download_retry_queue() const
    {
        return {m_download_retry_order.begin(), m_download_retry_order.end()};
    }

    /// Return the best VERIFIED share head for work/template selection, or
    /// uint256::ZERO when no verified chain exists yet and peers are connected
    /// (so work never builds on a MAX_TARGET head).  NOT for the wire advert —
    /// use advertised_best_share() there.
    /// It reads the tracker, so it keeps the reader discipline of
    /// m_tracker_mutex: on the compute thread directly (the exclusive lock is
    /// held), elsewhere under a shared try-lock; while the lock is busy, the
    /// last verified best share published under the lock (ZERO if none). Its
    /// callers are the stratum job builds, the work source's version and PPLNS
    /// hooks and the web hooks (all on the IO thread, which holds no tracker
    /// lock between tasks).
    uint256 best_share_hash();
    /// The same for a caller that already holds the tracker lock through
    /// `held` (a std::shared_mutex must not be locked twice by one thread).
    /// A failed guard gets the published value.
    uint256 best_share_hash(const TrackerReadGuard& held);
    /// The same for a caller holding the tracker lock in a blocking
    /// std::shared_lock (share creation's PPLNS walk). Not owned, or not
    /// m_tracker_mutex: the published value.
    uint256 best_share_hash(const std::shared_lock<std::shared_mutex>& held);

    /// Head advertised to peers (version handshake + re-advertisement ONLY).
    /// Returns our tallest RAW chain head so a connecting peer always learns we
    /// have a chain and pulls it; unlike best_share_hash() it does not collapse
    /// to ZERO once peers exist.  Root-2 genesis-null-advert fix.
    /// Reads the tracker under the same discipline as best_share_hash()
    /// (compute thread direct, else a shared try-lock); while the lock is
    /// busy, the published verified best share (ZERO if none).
    uint256 advertised_best_share();

    /// Load persisted shares from LevelDB storage into the tracker.
    void load_persisted_shares();
    void flush_verified_to_leveldb();

    /// Graceful shutdown: flush pending verified/removal buffers to LevelDB.
    void shutdown();

    /// Teardown before the entrypoint destroys what the node calls into (the
    /// embedded daemon): stop and join the think/verify pools, then clear the
    /// won-block and best-share callbacks, then flush (shutdown()). After this
    /// no node code calls an entrypoint object. Call once ioc.run() returned.
    void stop_for_teardown();
    bool torn_down() const { return m_torn_down; }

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
        // m_known_txs is mutated by the COMPUTE thread inside prune_shares()
        // (core::evict_known_txs_to_cap) under the exclusive tracker lock. This
        // runs on the IO thread, so take the same NON-BLOCKING shared lock the
        // other IO-thread readers use (the #828 freed-memory GP-fault class)
        // and simply skip if the compute thread is mid-cycle — the next sweep
        // carries the identical delta 10s later.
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
                { p->write(bch::message_have_tx::make_raw(hashes)); },
                [&p](const std::vector<uint256>& hashes)
                { p->write(bch::message_losing_tx::make_raw(hashes)); },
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
    /// clean_tracker step 5b: the raw-share size backstop. Each map that holds
    /// more than m_max_raw_shares entries is cleared on its own. The caller
    /// holds m_tracker_mutex exclusively.
    void cap_raw_share_maps();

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

    /// Called when best_share changes (p2pool: new_work_event), on the IO
    /// thread with no tracker lock held; cleared by stop_for_teardown(). One
    /// slot: standup_pool_run fills it once with bch::BestShareHooks
    /// (best_share_hooks.hpp), which pushes clean work to every stratum
    /// connection and refreshes the dashboard caches.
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
    /// Ban the host behind a self-connection, as canonical does (#1716 part B).
    void ban_self_connection(const NetService& addr);
    /// One canonical hourly pass over m_banscores (p2poolBCH p2p.py:715).
    void forgive_transgressions();
    /// Apply every forgiveness pass due by `now` since the node started.
    void run_forgiveness(std::chrono::steady_clock::time_point now);

    // Per-host self-connection offence count (canonical Node.banscores). In
    // memory only, as canonical. Touched on the IO thread only.
    std::map<std::string, int> m_banscores;
    // Hourly forgiveness clock (canonical forgiveness_task, p2p.py:712-713).
    static constexpr std::chrono::seconds FORGIVENESS_INTERVAL{3600};
    std::chrono::steady_clock::time_point m_forgiveness_epoch = std::chrono::steady_clock::now();
    uint64_t m_forgiveness_passes = 0;

    std::string m_software_version = "/c2pool:0.1/";  // overridden by set_software_version()
    std::function<void(const uint256&)> m_on_bestblock;
    std::function<void()> m_on_best_share_changed;
    bool m_torn_down = false;   // stop_for_teardown() ran (IO/owner thread only)
    std::function<double()> m_local_hashrate_fn;
    std::function<LocalRateStats()> m_local_rate_stats_fn;
    std::function<std::vector<std::pair<std::string, uint64_t>>()> m_current_pplns_fn;
    std::function<std::vector<std::string>()> m_local_miner_scripts_fn;
    std::string m_node_payout_script_hex;
    std::set<uint256> m_shared_share_hashes;  // de-dup set for broadcast_share
    std::set<uint256> m_rejected_share_hashes; // shares rejected by peers — never re-broadcast
    std::set<uint256> m_downloading_shares;   // hashes currently being fetched
    // Hashes whose download step found the tracker lock busy, asked again in
    // the next IO phase of think() / clean_tracker(), oldest first (the order
    // they were first parked; the set dedupes). At most
    // kDownloadRetryPendingCap; at the cap the oldest is dropped. IO thread only.
    std::deque<uint256> m_download_retry_order;
    std::set<uint256> m_download_retry_pending;
    static constexpr std::size_t kDownloadRetryPendingCap = 256;
    uint64_t m_download_busy_deferrals = 0;   // IO thread
    uint64_t m_download_retry_dropped = 0;    // IO thread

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
    std::unique_ptr<core::Timer> m_connect_timer;
    // Periodic have_tx/losing_tx delta sweep (core/tx_advertiser.hpp). Cadence
    // mirrors the canonical known-tx removal loop, node.py:298 t.start(10).
    std::unique_ptr<core::Timer> m_tx_advert_timer;
    std::unique_ptr<core::Timer> m_readvert_timer; // one-shot ROOT-2 re-advert
    std::set<NetService> m_pending_outbound;   // addresses currently being dialed
    std::set<NetService> m_outbound_addrs;     // successfully connected outbound peers
    ::pool::link::LinkRecords m_link_records;   // one link per peer node: dial records

    // Pinned sharechain peers (--sharechain-addnode) and their redial state:
    // twisted ReconnectingClientFactory's delay (seconds) and when the next
    // dial is due. A default next_dial (the epoch) means "due now".
    struct PinState
    {
        double delay_s = PIN_INITIAL_DELAY_S;
        std::chrono::steady_clock::time_point next_dial{};
        std::optional<std::chrono::steady_clock::time_point> held_since;   // pin_held
    };
    std::map<NetService, PinState> m_pinned_peers;
    std::unique_ptr<core::Timer> m_pin_timer;

    // Failed-dial INFO lines, at most one per address per FAILED_DIAL_LOG_INTERVAL.
    struct FailedDialLog
    {
        std::chrono::steady_clock::time_point last{};
        uint64_t suppressed = 0;
        bool logged = false;
    };
    std::map<NetService, FailedDialLog> m_failed_dial_log;

    // Starts an outbound dial and marks the address pending until connected(),
    // error() or connect_failed() resolves it. Virtual so the dialer KAT can
    // observe the dials of a rig-free node.
    virtual void begin_outbound_dial(const NetService& addr)
    {
        m_pending_outbound.insert(addr);
        core::Client::connect(addr);
    }

    // Live connections serving pins: the endpoint -> each pin it serves. The
    // pin its own dial was made for (a HOST:PORT pin may land on any of its
    // addresses; filled in connected() from the socket's dial target), and any
    // pin of the same node whose dial was refused for it, whose link closed
    // for it, or whose dial landed on it. One link serves every pin of its
    // node. Cleared on the drop.
    std::multimap<NetService, NetService> m_pin_live;

    void map_pin(const NetService& live, const NetService& pin)
    {
        auto [b, e] = m_pin_live.equal_range(live);
        for (auto it = b; it != e; ++it)
            if (it->second == pin)
                return;
        m_pin_live.emplace(live, pin);
    }

    // The pins a live connection serves, and the address itself when that is
    // a pin.
    std::vector<NetService> pins_for(const NetService& live) const
    {
        std::vector<NetService> pins;
        auto [b, e] = m_pin_live.equal_range(live);
        for (auto it = b; it != e; ++it)
            pins.push_back(it->second);
        if (m_pinned_peers.contains(live) && std::find(pins.begin(), pins.end(), live) == pins.end())
            pins.push_back(live);
        return pins;
    }

public:
    /// A live connection made for this pin (under whatever address it landed on).
    bool pin_connected(const NetService& pin) const
    {
        if (m_connections.contains(pin))
            return true;
        for (const auto& [live, p] : m_pin_live)
            if (p == pin && m_connections.contains(live))
                return true;
        return false;
    }

protected:

    // twisted ReconnectingClientFactory.retry(), without the jitter: after a
    // failed dial or a drop, delay = min(delay * e, 3600) and redial then.
    void schedule_pin_redial(const NetService& pin, std::chrono::steady_clock::time_point now)
    {
        auto it = m_pinned_peers.find(pin);
        if (it == m_pinned_peers.end())
            return;
        it->second.delay_s = std::min(it->second.delay_s * PIN_DELAY_FACTOR, PIN_MAX_DELAY_S);
        it->second.next_dial = now + std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                                         std::chrono::duration<double>(it->second.delay_s));
    }

    // The pin is served by the live link at `live`, another link of the pin's
    // node: its dial was refused for that link, or its link closed for it. The
    // pin is connected while that link lives, alongside any other pin the link
    // serves; resetDelay, as on a handshake.
    void serve_pin(const NetService& pin, const NetService& live)
    {
        map_pin(live, pin);
        if (auto it = m_pinned_peers.find(pin); it != m_pinned_peers.end())
            it->second.delay_s = PIN_INITIAL_DELAY_S;
    }

    // The pin's address is recorded against a node that has a live link, or is
    // held after a p2pool link (pool/peer_link_rule.hpp): dialing it would make
    // a duplicate. A record can name the wrong node (two nodes behind one IP),
    // so a held pin is still dialed once per PIN_MAX_DELAY_S. The early-end
    // backoff does not apply: a pin has its own redial clock.
    bool pin_held(const NetService& addr, PinState& pin, std::chrono::steady_clock::time_point now) const
    {
        if (!m_link_records.held(addr, std::time(nullptr), [this](uint64_t n) { return m_peers.contains(n); }))
        {
            pin.held_since.reset();
            return false;
        }
        if (!pin.held_since)
        {
            pin.held_since = now;
            LOG_INFO << "[Pool] Pinned sharechain peer " << addr.to_string()
                     << " is not dialed: a link with its node is live or just ended";
        }
        return now - *pin.held_since < std::chrono::duration<double>(PIN_MAX_DELAY_S);
    }

    // A live link other than `ending` serves the pin.
    bool pin_served_by_other(const NetService& pin, const NetService& ending) const
    {
        if (pin != ending && m_connections.contains(pin))
            return true;
        for (const auto& [live, p] : m_pin_live)
            if (p == pin && live != ending && m_connections.contains(live))
                return true;
        return false;
    }

    // resetDelay(), called from proto_connected (version handshake done).
    void note_pin_handshake(const NetService& live)
    {
        for (const auto& pin : pins_for(live))
            if (auto it = m_pinned_peers.find(pin); it != m_pinned_peers.end())
                it->second.delay_s = PIN_INITIAL_DELAY_S;
    }

    void log_failed_dial(const NetService& addr, std::chrono::steady_clock::time_point now)
    {
        if (m_failed_dial_log.size() > 1024)
            m_failed_dial_log.clear();
        auto& e = m_failed_dial_log[addr];
        if (e.logged && now - e.last < FAILED_DIAL_LOG_INTERVAL)
        {
            ++e.suppressed;
            return;
        }
        std::string more;
        if (e.suppressed)
            more = " (" + std::to_string(e.suppressed) + " more failures since the last report)";
        std::string next = "; dialed again once its backoff runs out";
        if (is_pinned(addr))
        {
            const double s = pin_seconds_until_redial(addr, now);
            next = "; pinned peer, redial in " + std::to_string(static_cast<long long>(s + 0.5)) + "s";
        }
        LOG_INFO << "[Pool] Outbound dial to " << addr.to_string() << " failed" << more << next;
        e.logged = true;
        e.last = now;
        e.suppressed = 0;
    }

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
    // From the last think()/clean cycle; used by clean_tracker() to exempt the
    // converging challenger segment from GC. Inactive on a healthy node.
    bch::SupersedeHint m_supersede_hint;
    // Supersede-convergence liveness: detect zero forward progress over
    // SUPERSEDE_STALL_LIMIT cycles and denylist an unconvergeable challenger
    // segment for SUPERSEDE_DENYLIST_TTL (breaks the elevated-verify treadmill).
    struct SupersedeProgress { int32_t last_acc_height{-1}; int stall_cycles{0}; };
    std::map<uint256, SupersedeProgress> m_supersede_progress;
    std::map<uint256, std::chrono::steady_clock::time_point> m_supersede_denylist;
    static constexpr int SUPERSEDE_STALL_LIMIT = 20;
    static constexpr std::chrono::minutes SUPERSEDE_DENYLIST_TTL{60};
    bch::SupersedeHint gate_supersede_convergence(bch::SupersedeHint hint);

    // ROOT-2: fire exactly one delayed re-advert when the verified chain
    // first transitions from empty to non-empty (peers that handshook
    // during the empty window otherwise never see a best-change event).
    bool m_verified_was_empty = true;

    // Cache of original raw serialized bytes keyed by share hash.
    // Used for relay so we send the exact bytes we received, avoiding
    // any round-trip serialization differences.
    std::unordered_map<uint256, chain::RawShare, ShareHasher> m_raw_share_cache;
    // Raw bytes of adopted shares not yet verified (see wire_chain_hooks()).
    std::unordered_map<uint256, chain::RawShare, ShareHasher> m_raw_share_pending;
};

/// One batch of inbound shares on its way through phase 1 (verify pool),
/// m_pending_adds and phase 2.
///
/// It OWNS every ShareType it holds and frees, at destruction, each one still
/// held. Phase 2 share_release()s the slots the sharechain ADOPTED, so the
/// destructor frees exactly the shares no owner took: phase-1 failures,
/// duplicates, a same-hash copy the topological build dropped, and every share
/// of a batch the pending_adds cap dropped.
///
/// Move-only: a moved-from batch holds no shares, so only one destructor frees
/// them.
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

    // The share is taken first (m_items.push_back): once that returns, this
    // batch owns it, whatever the rest of add() does.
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

    ADD_HANDLER(addrs, bch::message_addrs);
    ADD_HANDLER(addrme, bch::message_addrme);
    ADD_HANDLER(ping, bch::message_ping);
    ADD_HANDLER(getaddrs, bch::message_getaddrs);
    ADD_HANDLER(shares, bch::message_shares);
    ADD_HANDLER(sharereq, bch::message_sharereq);
    ADD_HANDLER(sharereply, bch::message_sharereply);
    ADD_HANDLER(bestblock, bch::message_bestblock);
    ADD_HANDLER(have_tx, bch::message_have_tx);
    ADD_HANDLER(losing_tx, bch::message_losing_tx);
    ADD_HANDLER(remember_tx, bch::message_remember_tx);
    ADD_HANDLER(forget_tx, bch::message_forget_tx);
};

class Actual : public pool::Protocol<NodeImpl>
{
public:
    void handle_message(std::unique_ptr<RawMessage> rmsg, NodeImpl::peer_ptr peer) override;

    ADD_HANDLER(addrs, bch::message_addrs);
    ADD_HANDLER(addrme, bch::message_addrme);
    ADD_HANDLER(ping, bch::message_ping);
    ADD_HANDLER(getaddrs, bch::message_getaddrs);
    ADD_HANDLER(shares, bch::message_shares);
    ADD_HANDLER(sharereq, bch::message_sharereq);
    ADD_HANDLER(sharereply, bch::message_sharereply);
    ADD_HANDLER(bestblock, bch::message_bestblock);
    ADD_HANDLER(have_tx, bch::message_have_tx);
    ADD_HANDLER(losing_tx, bch::message_losing_tx);
    ADD_HANDLER(remember_tx, bch::message_remember_tx);
    ADD_HANDLER(forget_tx, bch::message_forget_tx);
};

using Node = pool::NodeBridge<NodeImpl, Legacy, Actual>;

} // namespace bch