// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Dash p2pool sharechain pool-node — S8 pool-node leaf 5 (FINAL), slice A.
//
// SLICE A SCOPE: class skeleton + accessors + KAT ONLY. This is one slice of a
// 4-slice plan (A=skeleton+accessors+KAT, B=reception, C=broadcast/persist,
// D=think-loop). Reception (message handlers / Legacy / Actual / NodeBridge),
// broadcast/persist, and the think() compute-loop bodies are DEFERRED to the
// later slices and are intentionally NOT declared here.
//
// Namespace-ported from the btc::NodeImpl prod reference (src/impl/btc/node.hpp),
// reconciled against DASH's actual headers (dash::Config, dash::ShareChain,
// dash::ShareTracker, dash::Peer, dash::coin::Transaction). DASH is X11 but the
// pool-node layer is consensus-agnostic; the slice-A surface (lifecycle fields,
// async-compute pipeline scaffold, lock-free snapshot, tracker accessors) is
// byte-for-byte the same shape as btc/dgb.

#include "config.hpp"
#include "share.hpp"
#include "share_chain.hpp"
#include "share_tracker.hpp"
#include "share_precheck.hpp"        // #1828 per-message caps on incoming shares
#include "unadopted_shares.hpp"      // frees received shares dropped before adoption
#include "peer_misbehaviour.hpp"     // #1829 graded misbehaviour score + IP ban
#include "peer.hpp"
#include "min_protocol_gate.hpp"
#include "tracker_acquire.hpp"       // #889: bounded acquisition — BLOCK-WINNING mint path only
#include "auto_ratchet.hpp"          // dash::apply_min_protocol_ratchet_decision (v36 accept-floor ratchet)
#include "version_negotiation.hpp"   // dash::version_negotiation::get_desired_version_weights (ratchet window)
#include "messages.hpp"
#include "alert_service.hpp"      // D-MINER.7 miner-offline alert relay (non-consensus)
#include "alert_wire.hpp"
#include "coin/transaction.hpp"
#include "coin/node_coin_state.hpp"       // dash::coin::NodeCoinState (node-held embedded bundle)
#include "coin/coin_state_maintainer.hpp" // dash::coin::CoinStateMaintainer (reception/think driver)

#include <pool/node.hpp>
#include <pool/protocol.hpp>
#include <pool/share_download.hpp>  // shared downloader helpers (#754)
#include <pool/share_gate_wiring.hpp> // the share gate's record and open requests
#include <core/p2p_message_stats.hpp>
#include <core/reply_matcher.hpp>
#include <core/tx_advertiser.hpp>
#include <c2pool/storage/sharechain_storage.hpp>

#include <boost/asio/thread_pool.hpp>
#include <boost/asio/steady_timer.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <functional>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <set>
#include <shared_mutex>
#include <string>
#include <thread>
#include <vector>

namespace dash
{

// Batch of received shares (+ their raw bytes and needed txs) awaiting tracker
// insertion. Slice A defines the complete shell so m_pending_adds's
// unique_ptr<HandleSharesData> has a complete type at destruction; the reception
// slice (B) drives add()/drain. Mirrors btc::HandleSharesData.
struct HandleSharesData
{
    std::vector<ShareType> m_items;
    std::vector<chain::RawShare> m_raw_items; // original raw bytes, parallel with m_items
    std::map<uint256, std::vector<coin::MutableTransaction>> m_txs;
    // The request this batch answers; null for shares nobody asked for.
    pool::ShareAskPtr m_ask;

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
};

// Response payload delivered to a pending async share request when a sharereply
// arrives. Parsed shares plus their original raw payloads (so relay re-sends the
// exact bytes received). Wired into the reply_matcher typedef below.
struct ShareReplyData
{
    std::vector<ShareType> m_items;
    std::vector<chain::RawShare> m_raw_items;
};

class NodeImpl : public pool::BaseNode<dash::Config, dash::ShareChain, dash::Peer>
{
    // Async share downloader:
    //   ID       = uint256 (matches sharereq id to sharereply id)
    //   RESPONSE = parsed shares plus their original raw payloads
    //   REQUEST  = req_id, peer, hashes, parents, stops
    using share_getter_t = ReplyMatcher::ID<uint256>
        ::RESPONSE<dash::ShareReplyData>
        ::REQUEST<uint256, peer_ptr, std::vector<uint256>, uint64_t, std::vector<uint256>>;

protected:
    share_getter_t m_share_getter;
    ShareTracker m_tracker;
    std::unique_ptr<c2pool::storage::SharechainStorage> m_storage;

    // The share gate (core/share_gate.hpp): what this node still asks peers for
    // while it has no best share. Fed by the version handler, the share
    // requests, the store, think() and the end of a connection.
    pool::ShareGateFeed m_share_gate;

    // Global pool of known transactions, populated by remember_tx and the coin
    // daemon. Reception-slice protocol handlers look up tx hashes here.
    std::map<uint256, coin::Transaction> m_known_txs;

    // The m_known_txs entries learned from peers' remember_tx bodies, oldest
    // first, kept within MAX_PEER_KNOWN_TXS_BYTES (remembered_txs.hpp): past
    // it the oldest are dropped unless a peer still remembers one or a
    // retained template lists it. IO-thread only, like m_known_txs.
    dash::PeerKnownTxs m_peer_known_txs;
    static constexpr std::size_t MAX_PEER_KNOWN_TXS_BYTES = 16 * dash::MAX_REMEMBERED_TXS_BYTES;
    // Store a tx a peer sent in a remember_tx body, charged `charge` bytes.
    void learn_peer_tx(const uint256& hash, const coin::Transaction& tx, std::size_t charge);
    // True while a connected peer remembers `hash` or a retained template lists it.
    bool tx_held_by_peer_or_template(const uint256& hash) const
    {
        for (const auto& set : m_recent_template_tx_sets)
            if (set.count(hash))
                return true;
        for (const auto& [addr, p] : m_connections)
            if (p && p->m_remembered_txs.count(hash))
                return true;
        return false;
    }
    // Bring m_peer_known_txs back within MAX_PEER_KNOWN_TXS_BYTES: drop the
    // oldest peer-learned entries that no connected peer remembers and no
    // retained template lists (#1948). IO thread only. Runs on every
    // learn_peer_tx, in the clean cycle's IO phase, and after every peer
    // removal (error / close_connection), so entries a departed peer held
    // leave without waiting for the next remember_tx. INLINE: the error() and
    // close_connection() overrides call it and must stay link-free.
    void shrink_peer_known_txs()
    {
        m_peer_known_txs.evict_to_cap(m_known_txs, MAX_PEER_KNOWN_TXS_BYTES,
                                      [this](const uint256& h) { return tx_held_by_peer_or_template(h); });
    }

    // Embedded coin-state (S8 embedded_gbt live-wire capstone). The node-held
    // bundle build_embedded_workdata() consumes (MN list + mempool + tip
    // params) plus the maintainer that keeps it current off the async
    // reception/think update path. Until the maintainer publishes (both a
    // non-empty MN list AND a tip have arrived), populated() stays false and
    // select_work() routes to the RETAINED dashd getblocktemplate fallback --
    // the always-reachable safety path + [GBT-XCHECK] cross-check, never
    // removed. Declaration order matters: the maintainer holds a reference to
    // m_coin_state, so the bundle must be declared first.
    coin::NodeCoinState       m_coin_state;
    coin::CoinStateMaintainer m_coin_state_maintainer{m_coin_state};

    // Wire-message parser used by the Legacy/Actual dispatch protocols to turn
    // a RawMessage into a typed message variant. Mirrors dgb::NodeImpl::m_handler.
    dash::Handler m_handler;

    // Callback fired when a bestblock message is received from a pool peer.
    //
    // NOT WIRED ON THE DASH LANE (audited 2026-08-04) — and that is the norm,
    // not a DASH regression: btc/dgb/bch declare the identical seam and leave
    // it unset too; src/c2pool/main_ltc.cpp is the ONLY set_on_bestblock call
    // site in the tree. Inbound bestblock on DASH is therefore observability
    // only (the "[Pool] New best block from peer" line in
    // dash/protocol_actual.cpp + protocol_legacy.cpp). The SEND side IS wired
    // on both arms of main_dash, through broadcast_bestblock(): the dashd arm
    // (rpc) from its tip-notify path, and the coin-p2p arm on each header tip
    // change (coin/bestblock_announce.hpp).
    //
    // DASH does not need it as a tip source. Both arms already have a
    // first-party coin-tip signal that the refresh trio (invalidate template
    // cache + bump work generation + notify_all) hangs off:
    //   * embedded arm  -> header_chain->set_on_tip_changed (coin-P2P headers),
    //   * fallback arm  -> --coin-zmq-hashblock (instant) with a 3 s
    //                      getbestblockhash poll backstop, behind one shared
    //                      last-seen-tip dedup.
    // LTC wires it because pool-P2P is its PRIMARY block source; DASH's is not.
    //
    // IF IT IS EVER WIRED, the hazard to solve first: the argument is a
    // PEER-ASSERTED header hash, not our own tip. Feeding it straight into the
    // fallback arm's fire_refresh would (a) let an unbounded stream of distinct
    // bogus hashes drive a template-rebuild storm (LTC's leading-edge dedup is
    // per-hash, so it does not bound that), and (b) POISON the shared tip_dedup
    // with a hash dashd has not connected yet — the re-source returns the OLD
    // template and the real tip-change refresh is then suppressed as
    // "not a new tip", i.e. exactly the stale-work outcome the hook exists to
    // prevent. Any wiring must confirm the hash against our own tip source
    // before it is allowed to touch the dedup.
    std::function<void(const uint256&)> m_on_bestblock;

    // Thread pool for parallel share_init_verify (X11 CPU work). Keeps the
    // expensive crypto off the io_context thread.
    boost::asio::thread_pool m_verify_pool{4};

    // ── Async compute pipeline ──────────────────────────────────────────
    // think() (slice D) runs on m_think_pool (1 thread) holding m_tracker_mutex
    // exclusively. The IO thread NEVER calls lock() — only try_to_lock(). If the
    // mutex is held by the compute thread, the IO thread defers the operation and
    // continues processing network I/O. Synchronization contract:
    //   Compute thread:   unique_lock(m_tracker_mutex)  — exclusive, blocking
    //   IO thread reads:  shared_lock(try_to_lock)      — non-blocking, skip if busy
    //   IO thread writes: unique_lock(try_to_lock)      — non-blocking, queue if busy
    boost::asio::thread_pool m_think_pool{1};
    std::atomic<bool> m_think_running{false};
    std::atomic<bool> m_clean_running{false};
    // #854: a run_think() request that arrives while a cycle is already in
    // flight used to be DROPPED. It is reachable on the hot path — a local
    // mint (add_local_share) or a peer best-advert drain landing during a
    // think/clean IO-phase, when the tracker lock is already released but
    // m_think_running is still true — and the dropped election is the tip
    // change that never reaches the rigs. Set by dash::think::
    // acquire_think_slot() when the slot is busy, consumed by
    // dash::think::release_think_slot() at the end of the running cycle,
    // which then re-posts run_think(). Both flags are IO-thread-only (single
    // ioc.run() thread in main_dash); the compute thread never touches them.
    // Protocol + rationale: src/impl/dash/think_gate.hpp.
    std::atomic<bool> m_rethink_pending{false};
    mutable std::shared_mutex m_tracker_mutex;

    // ── Lock-free stats snapshot ─────────────────────────────────────────
    // Published by think() on the compute thread under m_tracker_mutex. Read by
    // ALL consumers (sync_status, loading page, global_stats, graph data, …)
    // WITHOUT needing the tracker lock — the c2pool equivalent of p2pool's
    // reactor-thread stats variables.
    struct TrackerSnapshot {
        int chain_count{0};
        int verified_count{0};
        int head_count{0};
        int orphan_shares{0};
        int dead_shares{0};
        int fork_count{0};
        double pool_hashrate{0};
        // Last published best-share election (m_best_share_hash at publish
        // time). The lock-free fallback for best_share_hash() /
        // advertised_best_share() when the compute thread holds the
        // exclusive lock — see snapshot_best_share().
        uint256 best_share;
        // The best VERIFIED share at publish time, null when no share is
        // verified: the fallback of best_share_hash() while a peer is
        // connected (published_work_share).
        uint256 verified_best;
    };
    /// The best verified share, or null: elect_best_share with a peer
    /// connected. Tracker lock held. Body in node.cpp.
    uint256 verified_best_locked();
    void publish_snapshot() {
        TrackerSnapshot s;
        s.chain_count = static_cast<int>(m_tracker.chain.size());
        s.verified_count = static_cast<int>(m_tracker.verified.size());
        s.head_count = static_cast<int>(m_tracker.chain.get_heads().size());
        s.fork_count = s.head_count;
        s.best_share = m_best_share_hash;
        s.verified_best = verified_best_locked();
        publish_timestamp_diagnostics();
        {
            std::lock_guard<std::mutex> lock(m_snapshot_mutex);
            m_snapshot = s;
        }
    }

    // ── /p2p_stats: embedded-timestamp health of the sharechain tip ─────────
    //
    // OBSERVE-ONLY. Publishes the two fields the aggregate gauges cannot give
    // us honestly:
    //   (a) tip_lag_seconds — wall-clock now MINUS the tip's EMBEDDED
    //       share timestamp;
    //   (b) ts_saturation_fraction — over the last 100 shares, the share of
    //       embedded deltas pinned to the clip upper bound (2*SHARE_PERIOD-1,
    //       = 39 s on DASH).
    //
    // Upstream p2pool clips every embedded share timestamp to
    // [prev+1, prev+2*SHARE_PERIOD-1] (data.py:239-242). Once real cadence
    // outruns that bound the embedded clock saturates, the retarget (which
    // reads embedded timestamps) goes blind to hashrate, and the floor decays.
    // pool_hash_rate / min_difficulty are computed FROM that saturated history,
    // so they measure floor decay, not the pool — which is exactly why these
    // two raw fields exist as the deploy criterion instead.
    //
    // THREADING: reads m_tracker.chain, so it MUST run under the tracker lock.
    // Called only from publish_snapshot(), whose three call sites are the two
    // run_think()/clean-cycle compute phases (exclusive m_tracker_mutex held)
    // and the single-threaded LevelDB load before the compute thread starts.
    //
    // COST: bounded at 101 chain lookups per think cycle, no allocation beyond
    // one 101-entry vector. Nothing here feeds validation, minting or payout.
    void publish_timestamp_diagnostics()
    {
        static constexpr std::size_t SAMPLE_SHARES = 100;

        std::vector<std::uint32_t> ts;
        ts.reserve(SAMPLE_SHARES + 1);

        uint256 cursor = m_best_share_hash;
        while (ts.size() <= SAMPLE_SHARES && !cursor.IsNull()
               && m_tracker.chain.contains(cursor))
        {
            std::uint32_t stamp = 0;
            uint256 prev;
            m_tracker.chain.get_share(cursor).invoke([&](auto* obj) {
                stamp = obj->m_timestamp;
                prev  = obj->m_prev_hash;
            });
            ts.push_back(stamp);
            cursor = prev;
        }

        const std::uint32_t clip =
            SharechainConfig::share_period() * 2 - 1;   // 39 s on DASH
        const auto sat = core::obs::compute_timestamp_saturation(ts, clip);
        const std::uint32_t tip_ts = ts.empty() ? 0u : ts.front();

        auto& stats = core::obs::p2p_stats();
        stats.tip_embedded_timestamp.store(tip_ts, std::memory_order_relaxed);
        stats.tip_lag_seconds.store(
            core::obs::compute_tip_lag_seconds(
                static_cast<std::int64_t>(core::timestamp()), tip_ts),
            std::memory_order_relaxed);
        stats.ts_delta_samples.store(sat.samples, std::memory_order_relaxed);
        stats.ts_delta_saturated.store(sat.saturated, std::memory_order_relaxed);
        stats.ts_clip_upper_bound.store(clip, std::memory_order_relaxed);
        stats.sharechain_updated_at.store(
            static_cast<std::int64_t>(core::timestamp()), std::memory_order_relaxed);

        // DELIBERATELY NOT published here: m_known_txs.size(). This body runs
        // on the COMPUTE thread, and in the DASH lane every m_known_txs mutator
        // is IO-thread-confined WITHOUT taking the tracker lock (see the
        // invariant note on advertise_known_txs) — so reading the map from here
        // would be an unsynchronised cross-thread read of a container being
        // mutated, the exact #828 discipline this file exists to keep. The
        // 10 s advert sweep publishes that gauge from the IO thread instead.
    }
    mutable std::mutex m_snapshot_mutex;
    TrackerSnapshot m_snapshot;

    // ── Lock-free peer-info snapshot (display-only) ──────────────────────
    // m_peers / m_outbound_addrs are IO-thread-owned and have NO lock; the
    // dashboard node-status card polls the peer panel from the WebServer HTTP
    // thread. Iterating those std::maps on the HTTP thread while handle_version
    // inserts / error()/close_connection erase on the IO thread rebalances the
    // tree under the reader's iterator → the SAME freed-memory GP-fault this
    // file's tracker fix closes (TSAN-captured). So the JSON is BUILT on the IO
    // thread (publish_peer_info_snapshot, at every peer add/remove + the 2s
    // advert-timer tick for uptime freshness) and the HTTP fn reads this copy
    // lock-free — mirrors TrackerSnapshot. Guarded by m_snapshot_mutex (a
    // std::mutex briefly held for the swap, never contended with the tracker).
    nlohmann::json m_peer_info_snapshot = nlohmann::json::array();

    // Identity of the compute thread (m_think_pool's single thread). Used by
    // TrackerReadGuard to skip shared_lock when the caller is already on the
    // compute thread (which holds the exclusive lock).
    std::atomic<std::thread::id> m_compute_thread_id{};

    // Pending share batches queued while think() holds the mutex; drained on the
    // IO thread after think() releases the lock. unique_ptr because
    // HandleSharesData is forward-declared here (defined in the reception slice).
    struct PendingShareBatch {
        std::unique_ptr<HandleSharesData> data;
        NetService addr;
    };
    std::vector<PendingShareBatch> m_pending_adds;
    // Received shares freed without adoption on the two drop paths: a batch
    // dropped at the MAX_PENDING_ADDS cap and a sharereply with no pending
    // request (unadopted_shares.hpp).
    std::atomic<uint64_t> m_unadopted_shares_freed{0};
    // Deferred mint drain hook (set_deferred_mint_drain). IO-thread-only.
    std::function<void()> m_deferred_mint_drain;

    // ── think() watchdog + backpressure (livelock defense-in-depth) ──
    // If a think() cycle exceeds THINK_WATCHDOG_SECONDS the watchdog (slice D)
    // logs compute-thread state, flags the cycle, and resets m_think_running so
    // the pipeline recovers instead of wedging. The watchdog NEVER touches
    // m_tracker_mutex. MAX_PENDING_ADDS caps the deferred queue.
    static constexpr int THINK_WATCHDOG_SECONDS = 30;
    static constexpr size_t MAX_PENDING_ADDS = 256;
    std::atomic<int64_t> m_think_deadline_ns{0};
    std::atomic<uint64_t> m_think_generation{0};
    std::unique_ptr<boost::asio::steady_timer> m_watchdog_timer;

    // Top-5 scored heads from last think() — used by clean_tracker() (slice D)
    // to protect the best chains from head pruning.
    std::vector<uint256> m_last_top5_heads;

    // Buffer of newly verified share hashes, flushed to LevelDB periodically.
    std::vector<uint256> m_verified_flush_buf;
    // Buffer of pruned share hashes, batch-deleted from LevelDB after clean.
    std::vector<uint256> m_removal_flush_buf;

    // ── Run-loop mint slice (3/3) state ─────────────────────────────────
    // Best-share election result — published by run_think() on the compute
    // thread under m_tracker_mutex (mirrors btc::NodeImpl::m_best_share_hash).
    uint256 m_best_share_hash;

    // ── Restart-reorg supersede hint (see share_tracker.hpp SupersedeHint) ──
    // From the last think()/clean cycle. When active it names a genuine
    // higher-work fork the node is converging onto after a warm restart; used
    // by clean_tracker() to exempt the converging challenger segment from
    // stale-head eating and tail-dropping so its verification is not thrown
    // away and restarted every clean (which would re-create the original
    // stuck-on-persisted-head latch). Inactive on a healthy node.
    dash::SupersedeHint m_supersede_hint;

    // ── Supersede-convergence liveness (tip-freeze livelock fix) ──────────
    // The restart-reorg elevated verify budget assumes the challenger segment
    // will eventually verify to CHAIN_LENGTH and the Phase-3 argmax will flip.
    // That assumption fails when the challenger's missing parent is UNOBTAINABLE
    // — no connected peer still retains it. Then the challenger's verified
    // height never advances, compute_supersede_hint re-arms it every cycle, and
    // think() draws the elevated verify budget on the same never-winning shares
    // forever: a treadmill that holds the exclusive tracker lock. We detect zero
    // forward progress over SUPERSEDE_STALL_LIMIT consecutive cycles and denylist
    // the segment (keyed by its stable target_segment_last) for
    // SUPERSEDE_DENYLIST_TTL, which deactivates the hint and re-enables GC of the
    // zombie segment. A later-obtainable parent retries after TTL.
    struct SupersedeProgress { int32_t last_acc_height{-1}; int stall_cycles{0}; };
    std::map<uint256, SupersedeProgress> m_supersede_progress;
    std::map<uint256, std::chrono::steady_clock::time_point> m_supersede_denylist;
    static constexpr int SUPERSEDE_STALL_LIMIT = 20;
    static constexpr std::chrono::minutes SUPERSEDE_DENYLIST_TTL{60};
    // Deactivate the hint if the challenger segment is proven unconvergeable
    // (already denylisted, or freshly stalled this call). Compute-thread only,
    // called under the exclusive tracker lock. Returns the (possibly cleared) hint.
    dash::SupersedeHint gate_supersede_convergence(dash::SupersedeHint hint);

    // #889: block-winning mints forfeited because the BOUNDED wait on the
    // exclusive tracker lock expired. Written from the stratum IO thread only,
    // read from anywhere (dashboard/KAT) — atomic, relaxed; it is a diagnostic
    // gauge, not a synchronisation point.
    std::atomic<uint64_t> m_block_share_lock_forfeits{0};

    // #1828: incoming 'shares' / 'sharereply' messages dropped whole by the
    // per-message caps, and shares dropped by them (whole-message drops plus
    // per-share oversize drops). IO thread writes, anyone reads; diagnostic
    // gauges, relaxed. Node-global: per-peer attribution is #1829.
    std::atomic<uint64_t> m_precheck_dropped_messages{0};
    std::atomic<uint64_t> m_precheck_dropped_shares{0};

    // #1829: offences charged per kind (after the network filter and the
    // whitelist exemption) and IP bans issued by the scorer. IO thread
    // writes, anyone reads; diagnostic gauges, relaxed.
    std::array<std::atomic<uint64_t>, misbehaviour::OFFENCE_COUNT> m_misbehaviour_notes{};
    std::atomic<uint64_t> m_misbehaviour_bans{0};

    // ── v36 min-protocol accept-floor ratchet (#643/#646, mirrors dgb) ──────────
    // Runtime P2P accept-floor, seeded from the per-network share profile
    // (SharechainConfig::share_profile().ratchet_floor_protocol_version):
    //   * public network: the COLD config floor MINIMUM_PROTOCOL_VERSION (1700,
    //     accept-all) — the same initial value as before the profile existed.
    //     apply_min_protocol_ratchet() lifts it to NEW_MINIMUM_PROTOCOL_VERSION
    //     (3600) only on a best share of share type >= 36;
    //   * private/isolated DASH v36 sharechain: ISOLATED_V36_PROTOCOL_VERSION
    //     (3601) from the start — the chain is v36 from genesis, so a pre-v36
    //     peer (1700) AND a build without v36 isolated support (advert 3600,
    //     cannot parse a type-36 share) are refused at the handshake, and the
    //     ratchet is a latched no-op there (3601 >= the 3600 target).
    // The profile is read when the node is CONSTRUCTED, so the identity must be set
    // first (main_dash.cpp sets it before constructing dash::Node). Mutated ONLY on
    // the compute thread under the exclusive m_tracker_mutex (same sites as
    // m_best_share_hash); handle_version composes it with the operator knob
    // (m_min_protocol_gate) by max(), so a --min-protocol below 3601 cannot lower
    // the isolated floor.
    std::atomic<uint32_t> m_runtime_min_protocol_version{
        SharechainConfig::share_profile().ratchet_floor_protocol_version};
    // #920: true while the 95% weight gate would lift but the YES-votes trace to a
    // single origin, so the blocked-by=single-origin line logs once per episode.
    // Cleared on every apply_min_protocol_ratchet pass that ends without that block,
    // early returns included. Compute thread only, under the exclusive m_tracker_mutex.
    bool m_ratchet_origin_blocked_logged{false};

    // De-dup set for broadcast_share (hashes already relayed to peers).
    std::set<uint256> m_shared_share_hashes;
    // Rolling history of recent templates' tx-hash sets (register_template_txs).
    // A locally minted share references its job's template txs; the miner may
    // solve a job whose template has since rotated (especially at high hashrate),
    // and ROOT-2 re-announce re-broadcasts a share after several rotations. If we
    // evict a tx the moment its template rotates (the old single-template bound),
    // send_shares can no longer forward its bytes via remember_tx, and the
    // canonical peer drops us with "referenced unknown transaction" (p2p.py:404).
    // Keep the last RETAINED_TEMPLATE_TX_SETS template tx-sets so a share minted
    // on any recent job stays fully backable; a tx leaves m_known_txs only once it
    // has fallen out of EVERY retained set (peer-remembered txs are separate).
    static constexpr size_t RETAINED_TEMPLATE_TX_SETS = 8;
    // #950: canonical p2pool-dash's max_remembered_txs_size (p2p.py:30). A peer
    // disconnects once an inbound remember_tx brings its remembered_txs_size
    // to this (p2p.py:488, `>=`), so the standing set and the send_shares
    // bracket together stay strictly under it. Our own receivers apply the
    // same rule (remembered_txs.hpp).
    static constexpr std::size_t MAX_REMEMBERED_TXS_SIZE = dash::MAX_REMEMBERED_TXS_BYTES;
    // #950 F1: room the standing set always leaves under that cap for the
    // send_shares bracket. A standing arrival is admitted only while the
    // peer's count stays strictly below MAX_STANDING_REMEMBERED_SIZE, so any
    // bracket of up to STANDING_BRACKET_HEADROOM bytes still fits on top of a
    // full standing set (count + bracket < MAX_REMEMBERED_TXS_SIZE). Without
    // it a template that fills the standing set to just under the cap refuses
    // every bracket to that peer until the template changes.
    static constexpr std::size_t STANDING_BRACKET_HEADROOM = 100000;
    static constexpr std::size_t MAX_STANDING_REMEMBERED_SIZE =
        MAX_REMEMBERED_TXS_SIZE - STANDING_BRACKET_HEADROOM;
    static_assert(STANDING_BRACKET_HEADROOM < MAX_REMEMBERED_TXS_SIZE);
    std::deque<std::set<uint256>> m_recent_template_tx_sets;
    // #950 F1: the CURRENT template's txs in template order (canonical
    // mining_txs_var) and its tx-hash set (the template's identity). Every
    // peer's standing remembered set tracks this. register_template_txs
    // replaces it only when the SET changes: an identical re-registration (one
    // per payout script, main_dash.cpp producer-job cache) is a no-op, as
    // Variable.set is on an equal value (util/variable.py:73-75).
    // IO-thread-confined, same discipline as m_known_txs.
    std::vector<std::pair<uint256, coin::Transaction>> m_current_template;
    std::set<uint256> m_current_template_set;
    // Fired on the IO thread when run_think() elects a new best share
    // (p2pool: new_work_event) — main_dash binds the stratum work refresh.
    std::function<void()> m_on_best_share_changed;
    // Chain-relative block height for think() scoring; unbound -> zero fn.
    std::function<int32_t(uint256)> m_block_rel_height_fn;

    // #157 M2: peer tx-injection sink (submit_inject, injected by main_dash next
    // to the arm) + node-level decided-txid set. Both IO-thread-confined (same
    // discipline as m_known_txs). Null sink / empty set ⇒ feature dormant. The
    // full std::function type is spelled out here (the tx_inject_sink_t alias is
    // declared with the public setter further down, after this member).
    std::function<coin::NodeCoinState::InjectSubmitResult(
        const coin::MutableTransaction&, uint32_t, int32_t)> m_tx_inject_sink;
    dash::NodeInjectSeen m_inject_seen;

    // D-MINER.7: miner-offline alert relay runtime, installed by main_dash only
    // when an --alert-relay-* role is armed. Null ⇒ inbound alert/alertack are
    // ignored and nothing is ever sent (wire byte-identical to master).
    // IO-thread-confined like m_inject_seen.
    std::shared_ptr<dash::alert::AlertRelayService> m_alert_relay;

    // ── Share-download leg (#754) state — IO-thread only ────────────────
    // De-dup + per-cycle retry gate for in-flight sharereq targets (shared
    // pool/share_download.hpp; ltc m_downloading_shares/m_download_fail_count).
    pool::download::DownloadGate m_download_gate;
    // req_id → peer addr for selective cancellation on disconnect. p2pool has
    // per-peer get_shares deferrers (connectionLost → respond_all on just that
    // peer); c2pool's m_share_getter is shared, so the ownership is tracked
    // here (ltc node.hpp:511 parity).
    std::map<uint256, NetService> m_pending_share_reqs;
    // Best-share adverts learned in handle_version, awaiting download. The
    // inline (vtable) handle_version body must stay link-free for the
    // rig-free KAT targets (they build NodeImpl WITHOUT the node.cpp TU), so
    // it QUEUES here; run_think()'s IO phase + the advert timer started by
    // start_outbound_connections() (both node.cpp) drain the queue into
    // download_shares — the oracle p2p.py handle_version →
    // node.handle_share_hashes join trigger, one hop later.
    //
    // Keyed by share hash: any number of peers naming one share make one
    // entry. Each entry holds the peer it waits on and an age (seq; the lowest
    // is the oldest). The queue also holds the checks parked because the
    // tracker was busy: a backfill step whose chain read found it busy, and a
    // request whose stops build found it busy (park_best_advert,
    // request_or_park). At most kPeerBestAdvertCap entries. IO thread only.
    struct ParkedAdvert {
        std::weak_ptr<peer_t> peer;
        uint64_t seq = 0;
    };
    std::map<uint256, ParkedAdvert> m_peer_best_adverts;
    uint64_t m_peer_best_advert_seq = 0;
    static constexpr std::size_t kPeerBestAdvertCap = 256;
    // Checks parked because the tracker was busy, and drains that found it
    // busy (each counts); entries the cap dropped (the oldest live one); and
    // entries dropped because their peer had gone.
    uint64_t m_advert_busy_deferrals = 0;
    uint64_t m_advert_cap_dropped = 0;
    uint64_t m_advert_peer_gone = 0;

    /// Parks `hash`, named by `peer`, for the next drain. One entry per hash.
    /// A peer naming a parked hash again takes the entry over only when the
    /// peer it waited on has gone, so a later namer leaving does not end a
    /// check that an earlier, still connected namer is waiting on. Age: seq 0
    /// is a new naming, which makes the entry the newest (a share that peers
    /// keep naming stays young); a re-park from the drain passes the entry's
    /// seq and keeps its age. At kPeerBestAdvertCap entries, room comes first
    /// from entries whose peer has gone (m_advert_peer_gone), and only then
    /// from the oldest live entry (m_advert_cap_dropped); the new share is
    /// never the one turned away. Inline: handle_version calls it and must
    /// stay link-free. IO thread.
    void park_best_advert(const uint256& hash, std::weak_ptr<peer_t> peer, uint64_t seq = 0)
    {
        auto it = m_peer_best_adverts.find(hash);
        if (it == m_peer_best_adverts.end()) {
            const bool full = m_peer_best_adverts.size() >= kPeerBestAdvertCap;
            if (full) {
                for (auto e = m_peer_best_adverts.begin(); e != m_peer_best_adverts.end(); ) {
                    if (e->second.peer.expired()) {
                        e = m_peer_best_adverts.erase(e);
                        ++m_advert_peer_gone;
                    } else {
                        ++e;
                    }
                }
            }
            if (full && m_peer_best_adverts.size() >= kPeerBestAdvertCap) {
                auto oldest = m_peer_best_adverts.begin();
                for (auto e = std::next(oldest); e != m_peer_best_adverts.end(); ++e)
                    if (e->second.seq < oldest->second.seq)
                        oldest = e;
                m_peer_best_adverts.erase(oldest);
                if (++m_advert_cap_dropped % 100 == 1)
                    LOG_WARNING << "[Pool] best-share check dropped at the cap of "
                                << kPeerBestAdvertCap << " (oldest first): dropped="
                                << m_advert_cap_dropped;
            }
            it = m_peer_best_adverts.emplace(hash, ParkedAdvert{}).first;
            it->second.peer = std::move(peer);
        } else if (it->second.peer.expired()) {
            it->second.peer = std::move(peer);
        }
        it->second.seq = seq ? seq : ++m_peer_best_advert_seq;
    }

    // ── Peer-count mirror ───────────────────────────────────────────────
    // m_peers (pool/node.hpp base) is IO-thread-owned and has no lock; the
    // best-share election needs only "any peers?" and is reachable from the
    // WebServer HTTP thread + the compute thread (via best_share_hash), so
    // it reads this atomic mirror instead of touching the map. Updated at
    // the two mutation sites (handle_version insert, erase_peer_nonce_entries
    // from error() and close_connection()).
    std::atomic<size_t> m_peer_count{0};

    // ── Outbound dialing (btc/ltc start_outbound_connections port) ──────
    static constexpr size_t DEFAULT_TARGET_OUTBOUND_PEERS = 8;
    size_t m_max_peers = 30;
    size_t m_target_outbound_peers = DEFAULT_TARGET_OUTBOUND_PEERS;
    /// set_connect_only: when non-empty, the ONLY addresses try_connect_peers dials.
    std::set<NetService> m_connect_only;
    std::unique_ptr<core::Timer> m_connect_timer;   // 30s dial maintenance
    // Periodic have_tx/losing_tx delta sweep (core/tx_advertiser.hpp). Cadence
    // mirrors the canonical known-tx removal loop, node.py:298 t.start(10).
    std::unique_ptr<core::Timer> m_tx_advert_timer;
    // Canonical addr-discovery sweep timer (p2p.py:794-799). Flat 20 s, the
    // mean of canonical's random.expovariate(1/20) re-arm.
    std::unique_ptr<core::Timer> m_getaddrs_timer;
    // Canonical p2p.py:759 preferred_storage default: stop asking for more
    // addresses once the store holds this many. Keeps the AddrStore bounded
    // well under the pool/node.hpp got_addr() hard cap of 10000.
    static constexpr size_t PREFERRED_ADDR_STORAGE = 1000;
    std::unique_ptr<core::Timer> m_advert_timer;    // 2s best-advert drain
    std::set<NetService> m_pending_outbound;  // addresses currently being dialed
    std::set<NetService> m_outbound_addrs;    // established outbound peers

    // ── P2P ban list (btc node.hpp:533-545 port) ────────────────────────
    // Peers that fed unverifiable shares (think()'s bad_peer_addresses) are
    // banned for m_ban_duration; expired entries are swept each think cycle.
    std::map<NetService, std::chrono::steady_clock::time_point> m_ban_list;
    std::chrono::seconds m_ban_duration{300};   // 5 minutes (configurable)
    std::map<std::string, std::chrono::steady_clock::time_point> m_ip_ban_list;
    // Whitelist: permanent dial targets (--addnode/--connect bootstrap seeds)
    // are immune to bans — banning the only seed of a small mesh would lock
    // the node out of its own pool (btc is_banned whitelist-bypass parity;
    // populated from the config bootstrap list in the ctor).
    std::set<std::string> m_whitelist_ips;
    std::set<NetService> m_whitelist_hosts;

    // #1829 graded misbehaviour score (peer_misbehaviour.hpp), keyed by source
    // IP so a redial from a new port keeps its score. IO thread only, like
    // m_ban_list. Crossing the threshold writes m_ip_ban_list (the IP-only ban
    // that connected() and the dialer already honour) and closes every
    // connection from that IP. Not persisted; pruned each think cycle.
    misbehaviour::PeerMisbehaviourScorer<std::string> m_misbehaviour;
    // Monotonic seconds for the score decay. A seam for the decay KATs; the
    // ban expiry itself stays on steady_clock like every other ban.
    std::function<double()> m_misbehaviour_now = [] {
        return std::chrono::duration<double>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
    };

    // #1716 part B: self-nonce attempts per non-loopback host, canonical
    // Node.self_nonce_attempts (p2pool-dash p2p.py:740). Not persisted, as
    // canonical. IO thread only, like m_ip_ban_list.
    struct SelfNonceAttempts
    {
        int count;
        std::chrono::steady_clock::time_point first;
    };
    std::map<std::string, SelfNonceAttempts> m_self_nonce_attempts;
    static constexpr int SELF_NONCE_TOLERATED = 3;                  // p2p.py:195
    static constexpr std::chrono::seconds SELF_NONCE_WINDOW{600};   // p2p.py:188
    static constexpr std::chrono::seconds SELF_NONCE_BAN{300};      // p2p.py:197
    // Clock for the 600 s window. A seam for the window KATs; the ban expiry
    // stays on steady_clock like every other ban.
    std::function<std::chrono::steady_clock::time_point()> m_self_nonce_now = [] {
        return std::chrono::steady_clock::now();
    };

public:
    // DISPLAY-ONLY read of the live P2P accept-floor (v36 ratchet output). Read
    // atomically off any thread; the dashboard's /version_signaling surfaces this
    // as the "min-protocol floor" gauge (1700 on the public network; 3600 after
    // the ratchet on a v36-type chain; 3601 from the start on the
    // private/isolated v36 sharechain).
    // Consensus-neutral: a plain atomic load, no side effects.
    uint32_t runtime_min_protocol_version() const {
        return m_runtime_min_protocol_version.load(std::memory_order_relaxed);
    }

    // Default (rig-free) construction for tests/standalone: no io_context, the
    // share-getter requester is a no-op (there are no peers to write a
    // sharereq to; the ctx ctor below wires the real writer). Routes m_chain
    // at the tracker's main chain so any BaseNode path that reads m_chain is
    // valid.
    NodeImpl()
        : m_share_getter(nullptr,
            [](uint256, peer_ptr, std::vector<uint256>, uint64_t, std::vector<uint256>){})
    {
        m_chain = &m_tracker.chain;
        std::mt19937_64 rng(std::random_device{}());
        m_nonce = rng();
    }

    NodeImpl(boost::asio::io_context* ctx, config_t* config)
        : base_t(ctx, config),
          // #754 share-download leg: the REAL sharereq writer (ltc
          // node.hpp:162-170 parity) — packs the request through the
          // message_sharereq wire codec and writes it to the chosen peer.
          m_share_getter(ctx,
            [](uint256 req_id, peer_ptr to_peer,
               std::vector<uint256> hashes, uint64_t parents,
               std::vector<uint256> stops)
            {
                auto rmsg = dash::message_sharereq::make_raw(
                    req_id, hashes, parents, stops);
                to_peer->write(std::move(rmsg));
            },
            ::pool::download::SHARE_REQUEST_TIMEOUT_SEC)
    {
        // Seed addr store with hardcoded bootstrap peers.
        m_addrs.load(config->pool()->m_bootstrap_addrs);
        // Bootstrap seeds are whitelisted: permanent dial targets are immune
        // to bans (btc is_banned whitelist-bypass parity).
        for (const auto& seed : config->pool()->m_bootstrap_addrs) {
            m_whitelist_ips.insert(seed.address());
            m_whitelist_hosts.insert(seed);
        }
        // Randomise our nonce so we detect self-connections.
        std::mt19937_64 rng(std::random_device{}());
        m_nonce = rng();
        // Route m_chain (used by BaseNode) at the tracker's main chain.
        m_chain = &m_tracker.chain;
    }

    // ── Shutdown: drain the compute pools FIRST, before anything they touch ──
    // (#1133 teardown-order fix.) m_verify_pool (X11 share_init_verify) and
    // m_think_pool (the run_think/clean election, holding m_tracker_mutex
    // EXCLUSIVELY) run tasks that lock m_tracker_mutex and read/write the
    // m_think_running / m_clean_running / m_rethink_pending atomics + the
    // tracker, snapshot and download/peer state. Every one of those members is
    // declared AFTER the two pools, so under reverse-order member destruction it
    // would be torn down while a pool thread still holds/reads it — destroying a
    // std::shared_mutex another thread may lock is UB. Joining the pools here,
    // and again from the destructor BODY (which runs before ANY member is
    // destroyed), makes the hazard unreachable regardless of declaration order.
    //
    // Idempotent: stop()+join() on an already-joined pool is a no-op, so the
    // main_dash explicit call (fault 2: join right after ioc.run() returns, so
    // ~Node does not run after web_server/oracle_shadow/stratum_server unwind)
    // and the ~NodeImpl belt-and-suspenders below can both run safely. Mirrors
    // the main_dash rpc_pool stop()+join() shutdown idiom.
    void join_compute_pools()
    {
        m_verify_pool.stop();
        m_think_pool.stop();
        m_verify_pool.join();
        m_think_pool.join();
    }

    // Deterministic teardown order (#1133 fault 1): the destructor body runs
    // before the members are destroyed, so joining the pools here guarantees no
    // pool task is in flight when m_tracker_mutex / the think atomics / the
    // tracker are destroyed — independent of where the pools are declared.
    ~NodeImpl() override
    {
        join_compute_pools();
    }

    // INetwork: a pool node does not initiate disconnect; the reception slice
    // overrides connected(). Slice A only needs disconnect() to satisfy the
    // pure-virtual INetwork contract.
    void disconnect() override { }

    // ICommunicator: the message-dispatch entry point. Slice B wires the real
    // version-handshake routing so handle_version() (and its live #646 gate) is
    // actually reachable -- mirrors the pool::NodeBridge unknown-peer branch
    // (src/pool/node.hpp). Full Legacy/Actual established-peer message dispatch
    // (shares, txs, getaddrs) rides a later slice; until then, post-handshake
    // messages are dropped. The handshake + min-protocol discrimination is live.
    void handle(std::unique_ptr<RawMessage> rmsg, const NetService& service) override
    {
        // Guard: the peer may have been removed by a prior error/timeout while an
        // async_read callback was still in-flight for the same socket.
        if (!m_connections.contains(service))
            return;
        auto peer = m_connections[service];
        peer->m_timeout->restart();

        if (peer->type() == pool::PeerConnectionType::unknown)
        {
            // The first message from an unknown peer MUST be `version`.
            if (rmsg->m_command.compare(0, 7, "version") != 0)
                return error("expected version message", service);

            std::optional<pool::PeerConnectionType> peer_type;
            try {
                peer_type = handle_version(std::move(rmsg), peer);
            } catch (const std::exception& ex) {
                error(ex.what(), service);
                return;
            }
            if (!peer_type.has_value()) {
                // self- or duplicate-connection: graceful close.
                close_connection(service);
                return;
            }
            peer->stable(*peer_type, PEER_TIMEOUT_TIME);
            return;
        }

        // Established peer: full Legacy/Actual message dispatch rides a later
        // slice; post-handshake messages are dropped for now.
    }

    // Keep-alive ping (reception's ping handler is live; the sender keeps the
    // peer's timeout timer from firing on the remote side).
    void send_ping(peer_ptr peer) override
    {
        auto rmsg = dash::message_ping::make_raw();
        peer->write(std::move(rmsg));
    }

    // Run-loop mint slice (3/3): SEND our version on every new connection —
    // without it a p2pool-dash peer times out waiting for our handshake and
    // drops the link (reception alone cannot hold a session). Advertises
    // advertised_best_share() so peers pull our chain (btc ROOT-2 parity).
    // INLINE (not node.cpp): connected() is virtual, so its body must be
    // visible to every TU that emits the NodeImpl vtable — the link-deferred
    // KAT targets instantiate NodeImpl without the node.cpp TU.
    // ── P2P ban check (btc node.cpp:2183-2196 port, inline for the vtable-
    // complete KAT targets). Whitelisted permanent dial targets bypass bans.
    bool is_whitelisted(const NetService& addr) const
    {
        return m_whitelist_ips.contains(addr.address())
            || m_whitelist_hosts.contains(addr);
    }
    bool is_banned(const NetService& addr) const
    {
        if (is_whitelisted(addr)) return false;
        const auto now = std::chrono::steady_clock::now();
        auto it = m_ban_list.find(addr);
        if (it != m_ban_list.end() && it->second > now) return true;
        auto ip_it = m_ip_ban_list.find(addr.address());
        if (ip_it != m_ip_ban_list.end() && ip_it->second > now) return true;
        return false;
    }
    void set_ban_duration(int seconds) { m_ban_duration = std::chrono::seconds(seconds); }

    // ── Self-connection rate limit (#1716 part B) ───────────────────────
    // Port of the DASH canonical, frstrtr/p2pool-dash @81bf1618
    // p2pool/p2p.py:168-206. A version carrying our own nonce is a self-dial
    // (a second ISP, or our own address handed back by a peer) or a peer
    // spoofing our nonce, and every attempt is dropped. A loopback attempt
    // (127.0.0.0/8 or ::1, is_loopback :20-28) is only dropped. It is never
    // counted or banned (:179-183): a 127.0.0.1 ban RSTs every co-located
    // reconnect (p2pool-dash #757). Any other host is counted (:192-201). Its
    // count resets once its first attempt is more than 600 s old (:186-189).
    // The attempt that finds 3 already counted, i.e. the 4th inside the
    // window, bans the host for a flat 300 s (:195-199). Before this the
    // attempt was dropped uncounted and the self endpoint was redialled on
    // every maintenance pass.
    //
    // This is the DASH canonical, not the sibling lanes' shape: no
    // 3600*banscore^2 and no hourly forgiveness. The ban is host-keyed
    // (m_ip_ban_list), so connected() and the dialer refuse the host on any
    // port through is_banned(), as canonical buildProtocol (:560) and _think
    // (:692) do. Like every other ban here it does not bind a whitelisted seed.
    //
    // INLINE: handle_version is inline for the link-deferred KAT targets.
    // IO thread only, like m_ip_ban_list.
    void note_self_nonce(const NetService& addr)
    {
        const std::string host = addr.address();
        if (::classify_address(host) == ::AddrClass::loopback)
        {
            LOG_DEBUG_P2P << "[Pool] Loopback self-connection (our nonce) from "
                          << addr.to_string() << ", disconnecting (no ban)";
            return;
        }
        const auto now = m_self_nonce_now();
        auto it = m_self_nonce_attempts.find(host);
        if (it != m_self_nonce_attempts.end() && now - it->second.first > SELF_NONCE_WINDOW)
        {
            m_self_nonce_attempts.erase(it);
            it = m_self_nonce_attempts.end();
        }
        if (it == m_self_nonce_attempts.end())
        {
            m_self_nonce_attempts.emplace(host, SelfNonceAttempts{1, now});
            LOG_DEBUG_P2P << "[Pool] Self-connection (our nonce) from "
                          << addr.to_string() << ", disconnecting";
            return;
        }
        const int seen = it->second.count++;
        if (seen < SELF_NONCE_TOLERATED)
        {
            LOG_DEBUG_P2P << "[Pool] Self-connection (our nonce) from "
                          << addr.to_string() << ", disconnecting";
            return;
        }
        LOG_WARNING << "[Pool] Peer " << addr.to_string() << " sent our nonce "
                    << (seen + 1) << " times - possible attack, banning host "
                    << host << " for " << SELF_NONCE_BAN.count() << "s";
        m_ip_ban_list[host] = std::chrono::steady_clock::now() + SELF_NONCE_BAN;
    }

    // Drop counts whose window has passed. Canonical drops one only when its
    // host comes back (p2p.py:186-189) and never otherwise, so its map grows
    // without bound. Dropping it early gives every later attempt the same
    // result and keeps the map bounded. Run from the think-cycle ban sweep.
    void prune_self_nonce_attempts()
    {
        const auto now = m_self_nonce_now();
        for (auto it = m_self_nonce_attempts.begin(); it != m_self_nonce_attempts.end(); )
        {
            if (now - it->second.first > SELF_NONCE_WINDOW) it = m_self_nonce_attempts.erase(it);
            else ++it;
        }
    }

    void connected(std::shared_ptr<core::Socket> socket) override
    {
        // The dial this link came from; its own address for an inbound one.
        const NetService dialled = socket->dial_target().value_or(socket->get_addr());

        // Reject banned peers (btc node.cpp:133-139).
        if (is_banned(socket->get_addr()))
        {
            m_share_gate.dial_ended(dialled);
            LOG_INFO << "[Pool] Rejecting connection from banned peer "
                     << socket->get_addr().to_string();
            socket->close();
            return;
        }

        // Outbound lifecycle tracking (#754, ltc node.cpp:128-149): a dial we
        // initiated graduates from pending to established.
        const bool is_outbound = m_pending_outbound.erase(socket->get_addr()) > 0;

        // BaseNode creates the peer + timeout timer; then OPEN the handshake.
        // p2pool sends version from both sides on connectionMade — a silent
        // side gets dropped by the remote's handshake timeout.
        base_t::connected(socket);
        auto it = m_connections.find(socket->get_addr());
        if (it != m_connections.end())
        {
            if (is_outbound)
                m_outbound_addrs.insert(socket->get_addr());
            m_share_gate.linked(dialled, socket->get_addr());
            send_version(it->second);
        }
    }

    // ── Disconnect cleanup (#754, ltc node.cpp:151-241 reduced) ─────────
    // Cancel this peer's pending share requests (invokes their callbacks with
    // an empty reply so the download gate releases the hashes immediately
    // instead of waiting out the 15s ReplyMatcher timeout — p2pool p2p.py:595
    // get_shares.respond_all on connectionLost), drop its stale nonce entry
    // from m_peers (without this, reconnects are rejected as false
    // duplicates), and clear the outbound tracking. INLINE (vtable bodies must
    // stay link-free for the rig-free KAT targets).
    //
    // Both peer-removal paths run it: error() and close_connection() (the
    // remembered-tx cap, a duplicate or self connection). The base BaseNode
    // keeps m_peers in neither, so a link closed
    // without this keeps its nonce and every later connection of that peer
    // is refused as a duplicate (handle_version) until a restart. Same rule
    // as the ltc/btc/bch/dgb/bip110 close_connection.
    void erase_peer_nonce_entries(const NetService& service)
    {
        // Keyed by the endpoint, not by the nonce: closing a second link that
        // presents a nonce another link already holds leaves the holder's entry.
        for (auto it = m_peers.begin(); it != m_peers.end(); )
        {
            if (it->second && it->second->addr() == service)
                it = m_peers.erase(it);
            else
                ++it;
        }
        m_peer_count.store(m_peers.size(), std::memory_order_relaxed);
    }

    using base_t::error;   // keep the error_code overload visible
    void error(const message_error_type& err, const NetService& service,
               const std::source_location where =
                   std::source_location::current()) override
    {
        cancel_peer_share_requests(service);
        m_share_gate.left(service);
        erase_peer_nonce_entries(service);
        m_pending_outbound.erase(service);
        m_outbound_addrs.erase(service);
        publish_peer_info_snapshot();   // IO thread: refresh the display snapshot
        base_t::error(err, service, where);
        shrink_peer_known_txs();        // #1948: what only this peer held may go now
    }

    void close_connection(const NetService& service) override
    {
        cancel_peer_share_requests(service);
        m_share_gate.left(service);
        erase_peer_nonce_entries(service);
        m_pending_outbound.erase(service);
        m_outbound_addrs.erase(service);
        base_t::close_connection(service);
        publish_peer_info_snapshot();   // IO thread: refresh after the close
        shrink_peer_known_txs();        // #1948: what only this peer held may go now
    }

    // ── Socket-less dial failure (#1835) ────────────────────────────────
    // core::Factory::Client reports a dial that never produced a socket
    // (ECONNREFUSED / ETIMEDOUT / resolve error) here instead of through
    // error() or close_connection(), which both need a socket. Without this
    // override the address stayed in m_pending_outbound for the rest of the
    // process and try_connect_peers() skipped it on every later pass, so a
    // --connect/--addnode peer that was down at the first dial was never
    // dialed again. Clearing the mark makes the next 30 s pass redial it.
    //
    // IO thread, same discipline as error(): the Factory calls this from its
    // async resolve/connect handler, and only through a strong ref it holds
    // for the dial (the UAF fix in factory.hpp), so this node is live for the
    // whole call. Touch only this node's own IO-owned sets; defer nothing.
    //
    // m_outbound_addrs is cleared only when no connection to the address is
    // live: a failed dial says nothing about a session that is already up.
    // The display snapshot is refreshed only if that changed the outbound
    // set; a failed dial never adds to m_peers, so nothing else it shows
    // moves. INLINE for the same vtable reason as connected()/error().
    void connect_failed(const NetService& addr) override
    {
        m_share_gate.dial_ended(addr);
        const bool was_pending = m_pending_outbound.erase(addr) > 0;
        const bool was_outbound =
            !m_connections.contains(addr) && m_outbound_addrs.erase(addr) > 0;
        if (was_outbound)
            publish_peer_info_snapshot();
        if (was_pending)
            LOG_INFO << "[Pool] Outbound dial to " << addr.to_string()
                     << " failed; will retry on the next maintenance pass";
    }

    void cancel_peer_share_requests(const NetService& service)
    {
        std::vector<uint256> to_cancel;
        for (const auto& [req_id, peer_addr] : m_pending_share_reqs)
        {
            if (peer_addr == service)
                to_cancel.push_back(req_id);
        }
        for (const auto& req_id : to_cancel)
        {
            m_pending_share_reqs.erase(req_id);
            m_share_getter.cancel(req_id);  // fires callback with empty reply
        }
    }

    /// A peer-supplied subversion made safe for one log line: printable ASCII
    /// only (anything else, and '"', becomes '?'), at most 64 characters.
    static std::string printable_subversion(const std::string& s)
    {
        const std::size_t n = std::min<std::size_t>(s.size(), 64);
        std::string out;
        out.reserve(n + 3);
        for (std::size_t i = 0; i < n; ++i)
        {
            const auto c = static_cast<unsigned char>(s[i]);
            out.push_back((c >= 0x20 && c < 0x7f && c != '"') ? static_cast<char>(c) : '?');
        }
        if (s.size() > n)
            out += "...";
        return out;
    }

    void send_version(peer_ptr peer)
    {
        auto rmsg = dash::message_version::make_raw(
            // The active profile's advert: public 3600 (v36 capability, >= the
            // ratchet target so ratcheted peers accept us; legacy peers, floor
            // 1700, accept any >= 1700, so backward-compatible), private/isolated
            // v36 sharechain 3601 (== its accept floor).
            SharechainConfig::share_profile().advertised_protocol_version,
            1,                                           // services
            addr_t{1, peer->addr()},                     // addr_to (the remote)
            addr_t{1, NetService{"0.0.0.0", SharechainConfig::p2p_port()}},  // addr_from
            m_nonce,
            std::string("c2pool"),
            1,                                           // mode (always 1, legacy compat)
            advertised_best_share());                    // head advert (raw pre-sync)
        peer->write(std::move(rmsg));
    }

    /// Head advertised to peers: think()'s best when known, else the tallest
    /// RAW chain head (btc ROOT-2: a pre-sync/genesis node must still let a
    /// connecting peer learn it HAS a chain and pull it). Inline — reachable
    /// from send_version() above.
    uint256 advertised_best_share()
    {
        // Reader discipline (m_tracker_mutex contract above; ltc node.cpp
        // readvertise_best_share parity): the heads/height walk below reads
        // the chain containers, which the compute thread's think() mutates
        // (verified.add / chain.remove → rehash) under the exclusive lock.
        // Walking them unlocked is the join-burst GP-fault class. try_to_lock:
        // the IO thread never blocks — busy ⇒ advertise the last published
        // election (lock-free snapshot; null pre-sync, which a peer treats as
        // "no advert" and later learns our head via broadcast/re-advert).
        std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);
        if (!lock.owns_lock())
            return snapshot_best_share();
        if (!m_best_share_hash.IsNull())
            return m_best_share_hash;
        uint256 best;
        int32_t best_height = -1;
        for (const auto& [head_hash, tail_hash] : m_tracker.chain.get_heads()) {
            const auto h = static_cast<int32_t>(m_tracker.chain.get_height(head_hash));
            if (h > best_height) {
                best = head_hash;
                best_height = h;
            }
        }
        return best;
    }

    // #646 min-protocol ratchet gate -- LIVE per-instance floor. Default-
    // constructed it holds the oracle accept-all floor (1700), so at the default
    // this gate is a no-op; the operator lifts min_version at G2-migration time
    // and this reception then rejects any peer advertising a sub-floor protocol.
    dash::MinProtocolGate m_min_protocol_gate;

    // Slice B: real version-handshake reception. Mirrors the ltc::NodeImpl
    // reference (src/impl/ltc/node.cpp:265) reconciled to DASH's header-only
    // node and message set. Parses message_version, guards self- and duplicate
    // connections, fires the #646 min-protocol discrimination, registers the
    // peer, and returns the negotiated connection type. The share-download /
    // getaddrs machinery LTC drives here is not yet present on the DASH node and
    // rides a later slice; this reception is what flips G2 dual-pool from a
    // dormant seam to a live cross-peer.
    std::optional<pool::PeerConnectionType>
    handle_version(std::unique_ptr<RawMessage> rmsg, peer_ptr peer) override
    {
        auto msg = dash::message_version::make(rmsg->m_data);

        if (peer->m_other_version.has_value())
            throw std::runtime_error("more than one version message");

        peer->m_other_version = msg->m_version;
        peer->m_other_subversion = msg->m_subversion;

        // Self-connection guard: we dialled our own advertised nonce. Every
        // attempt is dropped; a non-loopback host's 4th inside 600 s also
        // bans it (#1716 part B, note_self_nonce).
        if (m_nonce == msg->m_nonce)
        {
            note_self_nonce(peer->addr());
            return std::nullopt;
        }

        // Duplicate-connection guard: already peered with this nonce.
        if (m_peers.contains(msg->m_nonce))
            return std::nullopt;

        // #646 min-protocol ratchet -- LIVE discrimination. Throwing here makes
        // the NodeBridge close the connection (pool/node.hpp handle()). The
        // effective floor is the MAX of the operator knob (m_min_protocol_gate,
        // IO-thread-owned) and the auto-ratchet floor (m_runtime_min_protocol_version,
        // lifted 1700 -> 3600 on the compute thread by apply_min_protocol_ratchet
        // on a best share of share type >= 36;
        // seeded at 3601 on the private/isolated v36 sharechain).
        // Reading the atomic here is race-free; at the cold default (both 1700) every
        // real DASH peer is admitted (accept-all). A refusal is a disconnect, never a
        // ban: an old build is not misbehaving.
        const uint32_t effective_floor = std::max(
            m_min_protocol_gate.min_version,
            m_runtime_min_protocol_version.load(std::memory_order_relaxed));
        if (msg->m_version < effective_floor)
        {
            // The generic text is kept verbatim (public network, operator knob);
            // on the private/isolated v36 sharechain it is extended so the
            // operator sees WHY: the peer build cannot follow a v36 chain.
            std::string why = "peer protocol below min-protocol floor";
            if (SharechainConfig::v36_network())
            {
                why += ": peer build lacks v36 isolated support — upgrade (peer advertises protocol "
                     + std::to_string(msg->m_version) + " \""
                     + printable_subversion(msg->m_subversion)
                     + "\", the DASH v36 network requires >= "
                     + std::to_string(effective_floor) + ")";
            }
            throw std::runtime_error(why);
        }

        peer->m_nonce = msg->m_nonce;
        m_peers[peer->m_nonce] = peer;
        m_peer_count.store(m_peers.size(), std::memory_order_relaxed);
        publish_peer_info_snapshot();   // IO thread: refresh the display snapshot

        // Ask the freshly-handshaked peer for addresses. Straight port of the
        // LTC reference (src/impl/ltc/node.cpp:309, also dgb node.cpp:318 /
        // bch node.cpp:316 / btc node.cpp:316); count=8 is exactly canonical
        // (p2p.py:797 send_getaddrs(count=8)). DASH never sent this, so its
        // AddrStore only ever held the configured --addnode/--connect seeds and
        // the node had ZERO organic peer discovery. The reply lands in the
        // existing HANDLER(addrs) -> got_addr() path, which is already bounded
        // (pool/node.hpp got_addr caps the store at 10000). Discovery only; no
        // consensus/mint state touched.
        peer->write(dash::message_getaddrs::make_raw(8));

        // #882 — ORIGINATE addrme. Canonical p2p.py:109-134 sendAdvertisement():
        // a listening node with no configured external IP asks the peer to
        // advertise back what IT believes our address to be, carrying our listen
        // port as the only thing the peer cannot observe for itself. Port of the
        // ltc reference (src/impl/ltc/node.cpp:343-348; btc node.cpp:344-348,
        // bch node.cpp:342-346, dgb node.cpp:349-353). DASH registered the
        // handler on both generations (node.hpp:1272 Legacy / 1291 Actual) but
        // nothing in the lane ever WROTE one, so a DASH peer could only ever
        // learn our listen port second-hand from someone else's addrs gossip.
        // Discovery only; no consensus/mint state touched.
        //
        // GUARDED, unlike the ltc/btc port. Canonical gates the whole
        // advertisement on `if self.node.serverfactory.listen_port is not None`
        // (p2p.py:110), and DASH has a real non-listening mode: `--connect`
        // without `--listen` suppresses the inbound listener
        // (src/c2pool/main_dash.cpp:566). core::Server::listen_port() reads
        // m_acceptor->local_endpoint() unconditionally, which throws on an
        // acceptor that was never opened — and a throw out of handle_version
        // makes the bridge drop the connection, so an unguarded read would break
        // --connect mode outright. listen_port_or_none() is canonical's
        // `is not None` test; when we are not listening we advertise nothing,
        // exactly as canonical does.
        if (auto our_listen_port = core::Server::listen_port_or_none())
            peer->write(dash::message_addrme::make_raw(*our_listen_port));

        // Canonical p2p.py:276 — one FULL have_tx as soon as the handshake
        // completes, so the peer's view of our tx pool starts correct (and its
        // dashboard stops showing us as txpool = 0). Subsequent sweeps send
        // deltas only. Advert-only; no consensus/mint state touched.
        //
        // ORDERING IS LOAD-BEARING: this is the LARGEST write the handshake
        // issues (up to TX_ADVERT_MAX_HASHES_PER_MESSAGE hashes, ~32 KB) and it
        // goes LAST. core::Socket::write starts a composed async_write with no
        // outbound queue (core/socket.cpp:110-137), so initiating another write
        // while one is still draining interleaves bytes mid-message and gets us
        // dropped on a bad checksum. Going last means NOTHING follows it in this
        // handler; the ~32 KB advert may well take several write_some rounds,
        // which is harmless precisely because nothing else is queued behind it,
        // and the per-peer min-emit interval keeps the next timer sweep from
        // landing on top of it. See core/tx_advertiser.hpp.
        advertise_known_txs(peer);

        // #950: seed this freshly-connected peer's STANDING remembered set
        // (canonical p2p.py:269). A peer's "txpool" for us (web.py:673
        // remembered_txs_size) is fed ONLY by remember_tx bodies; c2pool
        // emitted none outside the transient sendShares bracket, so every
        // peer showed txpool == 0 (#950). Post-#863 the socket write queue
        // drains composed writes in strict submission order
        // (core/socket.cpp:110-145), so this no longer risks the mid-message
        // interleave the comment above warns of — it is safely queued after
        // the have_tx advert. Bounded by MAX_REMEMBERED_TXS_SIZE so a
        // canonical peer never disconnects us on overflow (p2p.py:488).
        // #950 F1: the seed is the CURRENT template only (p2p.py:267-269);
        // register_template_txs keeps it current from here on (p2p.py:254-264).
        send_standing_remember(peer);

        // #754 join trigger (oracle p2p.py handle_version → node.py
        // handle_share_hashes): a peer advertising a best share we don't have
        // is THE download entry point for an empty node joining an
        // established chain. QUEUED, not called directly — download_shares
        // lives in node.cpp and this inline vtable body must stay link-free
        // for the rig-free KAT targets; run_think()'s IO phase and the
        // 2s advert timer (start_outbound_connections) drain the queue.
        if (!msg->m_best_share.IsNull())
        {
            // contains() reads the chain map — take the shared lock
            // (try_to_lock, IO thread never blocks; the check is log-only,
            // the advert is queued either way and the drain re-checks under
            // its own lock).
            bool known = false;
            {
                std::shared_lock<std::shared_mutex> lk(m_tracker_mutex,
                                                       std::try_to_lock);
                known = lk.owns_lock() && m_chain->contains(msg->m_best_share);
            }
            LOG_INFO << "[Pool] Peer " << peer->addr().to_string()
                     << " advertises best share "
                     << msg->m_best_share.ToString().substr(0, 16)
                     << (known ? " (known)" : " (unknown — queued for download)");
            if (!known)
                m_share_gate.named(peer->addr(), msg->m_best_share);
            park_best_advert(msg->m_best_share, peer);
        }
        m_share_gate.handshake();   // after named(): its claim holds on from here

        // Legacy/actual split for the G2 dual-pool: only once the operator has
        // ratcheted the floor above the oracle baseline do at-or-above-floor
        // peers negotiate the actual (v36) protocol; otherwise legacy (parity
        // with the ltc reference, which returns legacy unconditionally).
        const bool ratcheted =
            effective_floor > SharechainConfig::MINIMUM_PROTOCOL_VERSION;
        return (ratcheted && msg->m_version >= effective_floor)
                   ? pool::PeerConnectionType::actual
                   : pool::PeerConnectionType::legacy;
    }

    // ── Reception-slice (B) dispatch surface ───────────────────
    // Declarations consumed by the Legacy/Actual protocol handlers
    // (protocol_legacy.cpp / protocol_actual.cpp). The bodies of
    // processing_shares() and handle_get_share() live in the node.cpp
    // translation unit (slice .4) and are intentionally link-deferred here;
    // the dispatch layer object-compiles against these declarations.
    void processing_shares(HandleSharesData& data, NetService addr);

    /// #1828: the per-message caps (share_precheck.hpp precheck_raw_shares,
    /// numbers from the live SharechainConfig::share_profile()) applied to an
    /// incoming 'shares' / 'sharereply' before any share is parsed or hashed.
    /// Erases oversize items in place; returns false when the whole message
    /// is dropped. Counts, logs (rate-limited) and, on the DASH v36 network,
    /// charges the sender one precheck_drop offence (#1829).
    /// IO thread. Body in node.cpp.
    bool precheck_raw_shares(std::vector<chain::RawShare>& shares,
                             precheck::Kind kind, const NetService& addr);

    /// #1829: charge one offence to the peer at `addr` (peer_misbehaviour.hpp).
    /// No-op for a whitelisted peer, for a db-load pseudo-peer (port 0) and for
    /// an offence the active network does not grade. When the decayed score of
    /// the peer's IP reaches the threshold: IP ban for m_ban_duration, and
    /// every connection from that IP is closed. IO thread. Body in node.cpp.
    void note_misbehaviour(const NetService& addr, misbehaviour::Offence offence);

    /// #1829: drop decayed scorer entries (run_think IO phase). Body in node.cpp.
    void prune_misbehaviour();

    /// #1829: close every connection (and pending dial) whose address is `ip`.
    /// Body in node.cpp.
    void disconnect_ip(const std::string& ip);

    std::vector<dash::ShareType> handle_get_share(std::vector<uint256> hashes,
        uint64_t parents, std::vector<uint256> stops, NetService peer_addr);

    // Slice .4 helper: io_context-thread tracker insertion for a phase-1-
    // verified batch (non-blocking lock; defers to m_pending_adds if the
    // compute thread holds the exclusive lock). Body in node.cpp.
    void add_verified_shares(HandleSharesData& data, NetService addr);

    // ── Run-loop mint slice (3/3) surface — bodies in node.cpp ──────────
    // Ports of the btc::NodeImpl prod reference (src/impl/btc/node.cpp),
    // reconciled to the DASH pool-node. These make --run actually MINT:
    // stratum ShareAccept -> add_local_share -> broadcast_share, with think()
    // electing the best share the next job builds on.

    /// Open the LevelDB sharechain store for `net_name`, wire the verified-
    /// hash persistence + removal hooks, and load persisted shares into the
    /// tracker. Call ONCE from the run-loop before serving work.
    void init_storage(const std::string& net_name);
    void load_persisted_shares();
    /// Serialize one share into a LevelDB batch entry ([8B ver][contents]).
    void collect_share_batch_entry(ShareType& share,
        std::vector<c2pool::storage::SharechainStorage::ShareBatchEntry>& out);
    void flush_verified_to_leveldb();
    /// Flush pending persistence buffers (call at shutdown).
    void shutdown_persistence();

    /// Async best-chain selection: post tracker.think() to the compute
    /// thread (exclusive lock), publish m_best_share_hash + snapshot, then
    /// IO-phase: drain deferred share batches, fire on_best_share_changed,
    /// re-broadcast the new head. Serialized via m_think_running.
    void run_think();
    void drain_pending_adds();

    /// v36 accept-floor AutoRatchet — runtime wiring of the pure decision in
    /// auto_ratchet.hpp (mirrors dgb::NodeImpl::apply_min_protocol_ratchet, the
    /// three best-share-advance call sites in src/impl/dgb/node.cpp). Runs only
    /// on a best share of share type >= 36; on a best share of type < 36 the
    /// floor is not changed. Then, over the
    /// [CHAIN_LENGTH*9/10 .. CHAIN_LENGTH] window behind the best share's parent,
    /// lift the P2P accept floor 1700 -> 3600 once >= 95% of the work-weighted
    /// desired-version tally desires v36, keyed on the best share's
    /// m_desired_version. Latched (never lowers), full-window-guarded (never lifts
    /// on a partial window). MUST be called under the exclusive m_tracker_mutex.
    /// Body in node.cpp.
    void apply_min_protocol_ratchet();

    /// Periodic maintenance (btc node.cpp:1878-2173 / p2pool node.py:355-402
    /// clean_tracker port): think + eat stale heads + drop tails beyond
    /// 2*CHAIN_LENGTH+10 + LevelDB prune flush, all on the compute thread
    /// under the exclusive lock. Body in node.cpp; scheduled by the run
    /// loop's periodic tick. Without it the raw chain grows unbounded.
    void clean_tracker();

    /// Verified-work-first best share (mint_runloop.hpp elect_best_share
    /// policy — btc parity). ZERO with peers but no verified chain (an
    /// unverified head is not built on; a job on ZERO is the share gate's
    /// question, share_gate_inputs()); the tallest raw head with no peer.
    /// (advertised_best_share — the peer-facing raw-head variant — is inline
    /// above, next to send_version.)
    uint256 best_share_hash();

    /// Rebuild the lock-free peer-info snapshot. IO-THREAD ONLY (reads the
    /// IO-owned m_peers / m_outbound_addrs). Called at every peer add/remove
    /// and on the 2s advert-timer tick. Publishes under m_snapshot_mutex so
    /// the HTTP reader (get_peer_info_json) never touches the live maps.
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
                {"txpool_size", peer->m_remembered_ledger.total}
            });
        }
        std::lock_guard<std::mutex> lock(m_snapshot_mutex);
        m_peer_info_snapshot = std::move(arr);
    }

    /// Pool-peer info for the dashboard node-status card (ltc node.hpp:302
    /// parity). Display only — MiningInterface::set_peer_info_fn feeds
    /// /local_stats {peers:{incoming,outgoing}} and the peer table. Reachable
    /// from the WebServer HTTP thread, so it returns the IO-thread-published
    /// snapshot lock-free — it must NEVER iterate the live m_peers map (that
    /// races the IO thread's insert/erase → freed-memory GP-fault).
    nlohmann::json get_peer_info_json() const {
        std::lock_guard<std::mutex> lock(m_snapshot_mutex);
        return m_peer_info_snapshot;
    }

    /// Relay a share (and up to 4 un-broadcast ancestors) to all peers via
    /// the message_shares wire codec (+ remember_tx/forget_tx for txs the
    /// peer lacks). try_to_lock; deferred if the compute thread is busy.
    void broadcast_share(const uint256& share_hash);
    /// Returns the hashes actually SENT to `peer` (those passing the tx-
    /// completeness gate); broadcast_share marks only these as shared (F2).
    std::vector<uint256> send_shares(peer_ptr peer,
                                     const std::vector<uint256>& share_hashes);

    /// Insert a locally-minted, ALREADY self-verified share into the tracker
    /// (+ LevelDB persist + attempt_verify), then broadcast + run_think.
    /// Returns the share hash, or ZERO when the tracker lock is busy or the
    /// share is a duplicate (fail-closed: caller declines the mint).
    ///
    /// #889 `block_winning`: true ONLY when this solve already cleared the COIN
    /// BLOCK target. That share is unrepeatable — there is no next solve — and a
    /// share that is never minted is also a block no p2pool peer can ever see
    /// (they detect pool blocks through the sharechain, not through a block
    /// announcement). It therefore takes a BOUNDED WAIT on the exclusive lock
    /// instead of the single try. false (the default) is the ordinary share
    /// path: byte-for-byte today's `try_to_lock` decline, deliberately unchanged.
    ///
    /// CALLER CONTRACT (#878/#881): a `block_winning` caller MUST hold no
    /// tracker lock. The block-arm caller (main_dash.cpp's mint lambda, reached
    /// from the stratum handler) holds zero locks; the compute thread is guarded
    /// against explicitly inside.
    uint256 add_local_share(ShareType share, bool block_winning = false);

    /// Deferred mint (core/deferred_mint.hpp): add_local_share with the REASON
    /// it did not insert, so a caller can tell a busy tracker (retry later)
    /// from a share that can never be inserted (drop). `think_after` false
    /// skips the trailing run_think(): a caller minting a BATCH runs one think
    /// for all of it (a think per item would take the lock between items and
    /// make the next one busy). add_local_share() == add_local_share_ex(share,
    /// block_winning, true) plus the old busy warning.
    enum class LocalAddStatus { added, busy, duplicate, not_backable, null_hash };
    struct LocalAddResult {
        uint256        hash;      ///< set only when status == added
        LocalAddStatus status{LocalAddStatus::null_hash};
    };
    LocalAddResult add_local_share_ex(ShareType share, bool block_winning, bool think_after);
    /// #889: a block-winning share was finally NOT minted because of the lock.
    /// Either the exclusive add stayed busy past the bounded wait (deferred
    /// mint off), or the share went to the deferred-mint queue and was finally
    /// lost there for any reason but duplicate (`queue_reason` set). Counts it
    /// in block_share_lock_forfeits() and logs [MINT-BLOCK] FORFEIT at ERROR.
    void record_block_share_forfeit(const uint256& hash, const char* queue_reason = nullptr);

    /// Deferred mint: the coin binding's drain (main_dash.cpp). Called on the
    /// IO thread in both IO-phase epilogues, while the think slot is still
    /// held (a drained mint's run_think() is queued as the pending re-think and
    /// served once for the whole batch), and on the 2 s advert tick as a
    /// backstop. Set before the io_context runs; empty = no drain.
    void set_deferred_mint_drain(std::function<void()> fn) { m_deferred_mint_drain = std::move(fn); }
    /// Runs the drain hook and never throws (an exception is logged): it sits
    /// in front of drain_pending_adds() and inside the advert timer.
    void run_deferred_mint_drain();

    /// #889 observability: block-winning mints lost because the bounded wait on
    /// the tracker expired. MUST stay 0 in production — every increment is one
    /// won block that is invisible to the whole p2pool network. Each one also
    /// emits a LOG_ERROR; this counter is what makes it aggregatable instead of
    /// a line someone has to notice.
    uint64_t block_share_lock_forfeits() const {
        return m_block_share_lock_forfeits.load(std::memory_order_relaxed);
    }

    /// #1828 observability: incoming share messages dropped whole by the
    /// per-message caps, and shares dropped by them.
    uint64_t precheck_dropped_messages() const {
        return m_precheck_dropped_messages.load(std::memory_order_relaxed);
    }
    uint64_t precheck_dropped_shares() const {
        return m_precheck_dropped_shares.load(std::memory_order_relaxed);
    }

    /// #1829 observability: the decayed misbehaviour score of `addr`'s IP,
    /// offences charged of one kind, and IP bans issued by the scorer.
    /// The score read is IO-thread only (the scorer map is not locked).
    double misbehaviour_score(const NetService& addr) const {
        return m_misbehaviour.score(addr.address(), m_misbehaviour_now());
    }
    uint64_t misbehaviour_notes(misbehaviour::Offence o) const {
        return m_misbehaviour_notes[static_cast<std::size_t>(o)].load(std::memory_order_relaxed);
    }
    uint64_t misbehaviour_bans() const {
        return m_misbehaviour_bans.load(std::memory_order_relaxed);
    }

    /// Register the current template's txs in m_known_txs so send_shares can
    /// serve remember_tx for a minted share's new_transaction_hashes. The
    /// previous template's leftovers are dropped (bounded by one template).
    void register_template_txs(const std::vector<coin::Transaction>& txs,
                               const std::vector<uint256>& hashes);

    void set_on_best_share_changed(std::function<void()> fn) { m_on_best_share_changed = std::move(fn); }
    void set_block_rel_height_fn(std::function<int32_t(uint256)> fn) { m_block_rel_height_fn = std::move(fn); }

    // ── #157 M2: peer tx-injection SINK seam ─────────────────────────────
    // The tx_inject handler routes a peer's tx through the SAME M1 gate the
    // --embedded-tx-inject-hex loader uses (NodeCoinState::submit_inject). But
    // NodeImpl::m_coin_state is NOT the object main_dash arms — main_dash owns a
    // standalone `dash::coin::NodeCoinState node_coin_state` and calls
    // set_tx_inject_enabled() on THAT one (main_dash.cpp). A handler that called
    // m_coin_state.submit_inject() would fail-closed forever ("inject-disabled")
    // — a silent dead transport. So the sink is injected from main_dash next to
    // the arm, exactly like set_on_best_share_changed / set_block_rel_height_fn.
    //
    // Flag OFF ⇒ main_dash installs a NULL sink ⇒ the handler ignores every
    // tx_inject (belt); submit_inject would also refuse (suspenders). The sink
    // signature mirrors submit_inject(tx, flags, expiry_height).
    using tx_inject_sink_t = std::function<
        coin::NodeCoinState::InjectSubmitResult(
            const coin::MutableTransaction&, uint32_t, int32_t)>;
    void set_tx_inject_sink(tx_inject_sink_t fn) { m_tx_inject_sink = std::move(fn); }
    bool has_tx_inject_sink() const { return static_cast<bool>(m_tx_inject_sink); }

    // Route ONE inbound peer tx_inject through the relay policy + the M1 gate,
    // then first-see fan it out. IO-THREAD ONLY (reads IO-owned m_peers, mutates
    // IO-confined m_inject_seen + the peer guard — same discipline as m_known_txs
    // / advertise_known_txs). Reward-safe: transport + a txid + submit_inject; no
    // coinbase / subsidy / PPLNS / payee / won-block state is touched.
    void handle_peer_tx_inject(const message_tx_inject& msg, const peer_ptr& from)
    {
        // Belt: no sink ⇒ feature not armed on this node ⇒ ignore + forward
        // nothing. Never disconnect the peer (wire-compat: an old/new peer that
        // sends tx_inject to a non-participating node is not misbehaving).
        if (!m_tx_inject_sink)
        {
            LOG_DEBUG_POOL << "[tx-inject] ignoring peer tx_inject (feature off)";
            return;
        }

        const uint256 txid = dash::coin::dash_txid(msg.m_tx);
        const uint32_t byte_size =
            static_cast<uint32_t>(::pack(coin::TX_WITH_WITNESS(msg.m_tx)).get_span().size());

        auto verdict = dash::ingest_peer_inject(
            /*enabled=*/true, m_inject_seen, from->m_inject_guard, txid, byte_size,
            core::timestamp(),
            [&]() -> dash::InjectSubmitOutcome {
                auto r = m_tx_inject_sink(msg.m_tx, msg.m_flags, msg.m_expiry_height);
                return dash::InjectSubmitOutcome{ r.ok, r.cause };
            });

        using Kind = dash::InjectRelayVerdict::Kind;
        switch (verdict.kind)
        {
        case Kind::Accepted:
            LOG_INFO << "[tx-inject] accepted " << txid.ToString()
                     << " from " << from->addr().to_string() << " — fanning out";
            break;
        case Kind::Rejected:
            LOG_WARNING << "[tx-inject] rejected " << txid.ToString()
                        << " from " << from->addr().to_string()
                        << " (" << verdict.cause << ")";
            break;
        case Kind::RateLimited:
            LOG_WARNING << "[tx-inject] rate-limited peer "
                        << from->addr().to_string() << " on " << txid.ToString();
            break;
        case Kind::Duplicate:
            LOG_DEBUG_POOL << "[tx-inject] duplicate " << txid.ToString()
                           << " (" << verdict.cause << ")";
            break;
        case Kind::Disabled:
            break; // unreachable with a non-null sink
        }

        if (verdict.forward)
            relay_tx_inject(msg, from);
    }

    // First-see fan-out: forward the tx_inject frame VERBATIM (no re-derivation)
    // to every connected pool peer except the one it came from. IO-THREAD ONLY.
    void relay_tx_inject(const message_tx_inject& msg, const peer_ptr& from)
    {
        for (auto& entry : m_peers)
        {
            auto& p = entry.second;
            if (p && p != from)
                p->write(dash::message_tx_inject::make_raw(
                    msg.m_version, msg.m_flags, msg.m_expiry_height, msg.m_tx));
        }
    }

    // ── D-MINER.7: miner-offline alert relay seam ────────────────────────
    // main_dash installs the service next to the flag parse; unset (default)
    // keeps both handlers inert. IO-THREAD ONLY (m_peers is IO-owned).
    void set_alert_relay(std::shared_ptr<dash::alert::AlertRelayService> svc) { m_alert_relay = std::move(svc); }
    bool has_alert_relay() const { return static_cast<bool>(m_alert_relay); }

    void handle_peer_alert(const message_alert& msg, const peer_ptr& from)
    {
        // Belt: feature not armed on this node ⇒ ignore, never disconnect (an
        // old/new peer that sends alert to a non-participating node is not
        // misbehaving).
        if (!m_alert_relay)
        {
            LOG_DEBUG_POOL << "[alert-relay] ignoring peer alert (feature off)";
            return;
        }
        auto v = m_alert_relay->on_alert(dash::alert::to_frame(msg), from->m_nonce,
                                         from->m_alert_guard, core::timestamp());
        LOG_DEBUG_POOL << "[alert-relay] alert from " << from->addr().to_string()
                       << ": " << dash::alert::verdict_name(v);
    }

    void handle_peer_alertack(const message_alertack& msg, const peer_ptr& from)
    {
        if (!m_alert_relay)
        {
            LOG_DEBUG_POOL << "[alert-relay] ignoring peer alertack (feature off)";
            return;
        }
        auto v = m_alert_relay->on_ack(dash::alert::to_frame(msg), from->m_nonce,
                                       from->m_alert_guard, core::timestamp());
        LOG_DEBUG_POOL << "[alert-relay] alertack from " << from->addr().to_string()
                       << ": " << dash::alert::verdict_name(v);
    }

    // Transport used by the alert service (installed via make_alert_transport).
    // Unicast to one connected pool peer by its handshake nonce; false when that
    // peer is no longer connected.
    bool write_to_peer_nonce(uint64_t peer_nonce, std::unique_ptr<RawMessage> raw)
    {
        auto it = m_peers.find(peer_nonce);
        if (it == m_peers.end() || !it->second) return false;
        it->second->write(std::move(raw));
        return true;
    }

    // Fan-out to every connected pool peer except `except_nonce` (0 = none).
    // `make` builds a fresh RawMessage per peer (a RawMessage is consumed by
    // the write). Returns the number of peers written.
    template <typename MakeFn>
    std::size_t write_to_all_peers_except(uint64_t except_nonce, MakeFn&& make)
    {
        std::size_t n = 0;
        for (auto& entry : m_peers)
        {
            auto& p = entry.second;
            if (!p || entry.first == except_nonce) continue;
            p->write(make());
            ++n;
        }
        return n;
    }

    dash::alert::Transport make_alert_transport()
    {
        dash::alert::Transport t;
        t.send_alert = [this](uint64_t peer, const dash::alert::AlertFrame& f) {
            return write_to_peer_nonce(peer, dash::alert::make_raw(f));
        };
        t.broadcast_alert = [this](uint64_t except, const dash::alert::AlertFrame& f) {
            return write_to_all_peers_except(except, [&] { return dash::alert::make_raw(f); });
        };
        t.send_ack = [this](uint64_t peer, const dash::alert::AckFrame& a) {
            return write_to_peer_nonce(peer, dash::alert::make_raw(a));
        };
        t.broadcast_ack = [this](uint64_t except, const dash::alert::AckFrame& a) {
            return write_to_all_peers_except(except, [&] { return dash::alert::make_raw(a); });
        };
        return t;
    }

    // ── #754 share-download leg surface ─────────────────────────────────

    /// Async share download: register the reply callback + dispatch the
    /// sharereq through the ctor's writer (ltc node.hpp:275-281 parity).
    void request_shares(uint256 id, peer_ptr peer,
                        std::vector<uint256> hashes, uint64_t parents,
                        std::vector<uint256> stops,
                        std::function<void(dash::ShareReplyData)> callback)
    {
        m_share_getter.request(id, callback, id, peer, hashes, parents, stops);
    }

    /// Request `target_hash` (+ a random 0..499-parent chunk, stops-bounded)
    /// from a peer; on reply, feed the shares into processing_shares and
    /// continue backfilling from the oldest parent. Body in node.cpp (ltc
    /// node.cpp:968-1105 port). Returns false only when its stops build found
    /// the tracker busy and nothing was sent; true otherwise (sent, already in
    /// flight, failed out this think() cycle, or no peer to ask).
    /// Every request is one of m_share_gate's (pool::ShareAsk) until its
    /// answer has been through the store.
    bool download_shares(peer_ptr peer, const uint256& target_hash);

    // ── The share gate (core/share_gate.hpp) ─────────────────────────────
    const pool::ShareGateFeed& share_gate() const { return m_share_gate; }

    /// The gate's inputs. The best share is best_share_hash()'s: a verified
    /// one while a peer is connected. Any thread. Body in node.cpp.
    core::share_gate::Inputs share_gate_inputs();

    /// Request again every share the gate still waits for, except one whose
    /// request is in flight or whose answer is on its way to the store: a
    /// named best share from the peer that named it, a missing parent from
    /// any peer. IO thread, about once a second while the gate holds. Body in
    /// node.cpp.
    void ask_waited_shares();
    /// The gate's look from inside the running io_context (the clock of the
    /// start hold). IO thread.
    void share_gate_running() { m_share_gate.running(); }

    /// Asks for `hash` (download_shares); when its stops build finds the
    /// tracker busy, parks it for the next drain instead, with `seq` passed
    /// on to park_best_advert. An entry whose peer has gone is dropped and
    /// counted. IO thread; call it with no tracker lock held. Body in node.cpp.
    void request_or_park(std::weak_ptr<peer_t> peer, const uint256& hash, uint64_t seq = 0);

    /// Counts a best-share check parked, or a drain kept, because the tracker
    /// was busy (m_advert_busy_deferrals); logs the first and every 100th.
    /// Body in node.cpp.
    void note_advert_busy();

    /// Drains the best-share queue: run from the IO phase of think() and from
    /// the 2 s advert timer. An entry whose peer has gone is dropped and
    /// counted; with no peers the queue is kept. One shared try-lock reads the
    /// chain for every entry and is released before any request or think();
    /// busy: counted, every entry kept. Free: a share the chain holds is done
    /// (think() runs again); any other is asked for (request_or_park), and a
    /// busy stops build parks it again with the age it had. While parked, a
    /// check leaves the queue only when its peer leaves or the cap drops it,
    /// both counted. Body in node.cpp.
    void drain_peer_best_adverts();

    /// Dial outbound peers from the AddrStore (--addnode/--connect seeds) and
    /// start the 30s dial-maintenance + 2s advert-drain timers. Call once
    /// from the run loop after listen(). Body in node.cpp (ltc
    /// node.cpp:1289-1327 port).
    void start_outbound_connections();

    /// One outbound dial-maintenance pass: dial get_good_peers() candidates
    /// that are not connected, not already being dialed and not banned, until
    /// the outbound target is met. IO thread. Called once by
    /// start_outbound_connections() and then on every 30 s m_connect_timer
    /// tick. Body in node.cpp.
    void try_connect_peers();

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
    // Header-inline on purpose: the DASH handle_version vtable body must stay
    // link-free for the rig-free KAT targets, and this touches only
    // header-only message types plus peer->write.
    //
    // REWARD-SAFETY: tx hashes only. No consensus, share validation, subsidy,
    // coinbase, payee or won-block state is read or written here.
    void advertise_known_txs(peer_ptr only_peer = nullptr)
    {
        // THREAD-CONFINEMENT INVARIANT: every m_known_txs mutator in the DASH
        // lane runs on the IO thread — the two remember_tx ingests
        // (protocol_actual.cpp:263, protocol_legacy.cpp:299) and
        // register_template_txs() -> dash::retain_template_txs(). Unlike the
        // LTC/DGB/BCH/BTC lanes there is NO compute-thread evictor here:
        // prune_shares() / core::evict_known_txs_to_cap do not exist in this
        // lane. This sweep is also IO-thread, so the map is same-thread-safe.
        //
        // The shared try-lock below is therefore DEFENSIVE, not load-bearing for
        // m_known_txs: it keeps this reader inside the established #828
        // discipline for anything tracker-adjacent, and it is what a future
        // compute-thread evictor would need. Do NOT read it as evidence that one
        // exists — if you add one, this lock becomes required, not optional.
        // try_to_lock, never block: if the compute thread is mid-cycle we skip
        // and the next sweep carries the identical delta 10 s later.
        std::set<uint256> current;
        {
            std::shared_lock<std::shared_mutex> lk(m_tracker_mutex, std::try_to_lock);
            if (!lk.owns_lock())
                return;
            for (const auto& entry : m_known_txs)
                current.insert(entry.first);
        }

        // /p2p_stats gauge: the SEND-side truth behind a peer dashboard showing
        // TXPOOL=0 for us. If this reads 0 our pool really is empty; if it
        // reads non-zero while peers still show 0, the advert is the problem,
        // not the pool. (DASH has no m_known_txs_order recency deque — the
        // sidecar stays at its -1 "not present in this lane" sentinel.)
        core::obs::p2p_stats().known_txs_size.store(
            current.size(), std::memory_order_relaxed);
        core::obs::p2p_stats().known_txs_updated_at.store(
            static_cast<std::int64_t>(core::timestamp()), std::memory_order_relaxed);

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
                {
                    // /p2p_stats: size of the LAST have_tx advert actually put
                    // on the wire, plus how many we have emitted. A pool with
                    // known_txs_size > 0 but have_tx_adverts_sent == 0 is a
                    // suppressed advert; both zero is a genuinely empty pool.
                    auto& stats = core::obs::p2p_stats();
                    stats.last_have_tx_advert_size.store(hashes.size(), std::memory_order_relaxed);
                    stats.have_tx_adverts_sent.fetch_add(1, std::memory_order_relaxed);
                    p->write(dash::message_have_tx::make_raw(hashes));
                },
                [&p](const std::vector<uint256>& hashes)
                {
                    core::obs::p2p_stats().last_losing_tx_advert_size.store(
                        hashes.size(), std::memory_order_relaxed);
                    p->write(dash::message_losing_tx::make_raw(hashes));
                },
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

    /// #950: seed a freshly-connected peer's STANDING remembered set with the
    /// CURRENT template, all as bodies (canonical p2p.py:267-269), each entry
    /// admitted only while the peer's count stays below
    /// MAX_STANDING_REMEMBERED_SIZE, the cap (p2p.py:30/:488) minus the bracket
    /// headroom. IO-THREAD ONLY (handle_version handler). Defined in
    /// node.cpp because it serializes tx bytes (pack / TX_WITH_WITNESS) to
    /// size the per-peer cap.
    void send_standing_remember(const peer_ptr& peer);

    /// #950 F1: bring one peer's standing set to the current template —
    /// forget_tx the hashes that left, then remember_tx the arrivals (by hash
    /// when the peer advertised the tx and !bodies_only, else as a body),
    /// skipping any arrival that would take the peer's count to or past
    /// MAX_STANDING_REMEMBERED_SIZE (canonical p2p.py:254-264; it asserts the
    /// full cap at :262 where we skip). A skipped tx stays out of the standing
    /// set, so it is never forgotten, and is retried at the next transition.
    /// IO-THREAD ONLY.
    void sync_standing_remembered(const peer_ptr& peer, bool bodies_only);

    /// Broadcast a new best-block notification to every connected pool peer.
    /// Straight port of the LTC reference (src/impl/ltc/node.hpp:316-320; same
    /// body in dgb node.hpp:339 / btc node.hpp:320 / bch node.hpp:562), which
    /// DASH lacked entirely. Canonical trigger is node.py:137-140
    /// (`best_block_header.changed` -> `peer.send_bestblock(header=header)` for
    /// every peer), i.e. one message per NEW COIN TIP — on DASH that is ~1 per
    /// 2.5 min. main_dash.cpp calls it from one arm per node:
    ///   * dashd arm (rpc): only through the already-deduped tip-notify path,
    ///     so a poll+ZMQ double-observation of the same block cannot
    ///     double-send;
    ///   * coin-p2p arm: on each header tip change while the header chain is
    ///     synced (coin/bestblock_announce.hpp).
    ///
    /// The peer-side HANDLER(bestblock) deliberately does NOT relay
    /// (protocol_actual.cpp:197), so this cannot amplify across the network.
    ///
    /// IO-THREAD ONLY (reads the IO-owned m_peers). Advert-only: no consensus,
    /// share validation, subsidy, coinbase, payee or won-block state.
    void broadcast_bestblock(const coin::BlockHeaderType& header)
    {
        for (auto& entry : m_peers)
            if (entry.second)
                entry.second->write(dash::message_bestblock::make_raw(header));
    }

    /// Periodic address-discovery sweep. Canonical p2p.py:794-799 (Node._think,
    /// driven by deferral.run_repeatedly): when the addr store is below
    /// `preferred_storage` (p2p.py:759 default 1000) and we have any peers, ask
    /// ONE randomly chosen peer for 8 addresses. Canonical re-arms with
    /// random.expovariate(1/20) (mean 20 s); core::Timer has no exponential
    /// jitter, so we use a flat 20 s — same mean, strictly bounded tail.
    ///
    /// This is the only piece here with no existing c2pool precedent (LTC/DGB/
    /// BCH/BTC send getaddrs on handshake only), so it is deliberately the most
    /// conservative shape possible: one 4-byte request per 20 s to one peer,
    /// and it stops entirely once the store reaches 1000 entries. Discovery
    /// only; no consensus/mint state.
    void getaddrs_sweep()
    {
        if (m_peers.empty())
            return;
        if (m_addrs.len() >= PREFERRED_ADDR_STORAGE)
            return; // canonical `len(self.addr_store) < self.preferred_storage`
        auto it = m_peers.begin();
        std::advance(it, core::random::random_int(0, static_cast<int>(m_peers.size())));
        if (it != m_peers.end() && it->second)
            it->second->write(dash::message_getaddrs::make_raw(8));
    }

    void set_target_outbound_peers(size_t count) { m_target_outbound_peers = count; }

    /// --connect (bitcoind -connect semantics): outbound dials go ONLY to the
    /// explicitly configured peers (`addrs` = the --connect set plus any
    /// --addnode). Addr gossip may still fill the AddrStore, but no maintenance
    /// pass dials an address learned that way. The outbound target becomes the
    /// size of the set. Empty (the default) keeps normal discovery.
    void set_connect_only(const std::vector<NetService>& addrs)
    {
        m_connect_only.clear();
        m_connect_only.insert(addrs.begin(), addrs.end());
        if (!m_connect_only.empty())
            m_target_outbound_peers = m_connect_only.size();
    }
    bool connect_only() const { return !m_connect_only.empty(); }
    void set_max_peers(size_t count) { m_max_peers = count; }

    // Completes a pending async share request when a sharereply arrives.
    // Inline (mirrors dgb) so the reply-matcher plumbing needs no node.cpp.
    // A reply whose request already ended (timed out or cancelled) reaches no
    // handler: its parsed shares are freed here.
    void got_share_reply(uint256 id, dash::ShareReplyData shares)
    {
        m_unadopted_shares_freed.fetch_add(
            deliver_share_reply(m_share_getter, id, std::move(shares)),
            std::memory_order_relaxed);
    }

    /// Received shares freed without adoption (cap-dropped batches and
    /// sharereplies with no pending request).
    uint64_t unadopted_shares_freed() const
    {
        return m_unadopted_shares_freed.load(std::memory_order_relaxed);
    }

    // Register a callback fired when a bestblock message is received from a
    // pool peer. Currently UNCALLED on the DASH lane by design — see the
    // m_on_bestblock declaration for why, and for the dedup-poisoning hazard
    // that must be handled before anything is wired here.
    void set_on_bestblock(std::function<void(const uint256&)> fn) { m_on_bestblock = std::move(fn); }

    // ── Tracker accessors ───────────────────────────────────────────────

    /// Direct tracker access — compute-thread-only (already holds the exclusive
    /// lock) or startup code (before the compute thread exists). IO-thread code
    /// MUST use read_tracker() instead.
    ShareTracker& tracker() { return m_tracker; }

    /// RAII guard for IO-thread tracker reads.
    /// - IO thread:      acquires shared_lock(try_to_lock); falsy if busy.
    /// - Compute thread: skips locking (exclusive already held); always truthy.
    ///
    /// #889: an optional `urgency` selects a BOUNDED WAIT instead of the single
    /// try. It defaults to Opportunistic, so every existing call site keeps
    /// today's exact non-blocking behaviour; only the block-winning mint (which
    /// has no "next solve" to fall back on) passes BlockWinning.
    class TrackerReadGuard {
        std::shared_lock<std::shared_mutex> lock_;
        ShareTracker& tracker_;
        bool ok_;
    public:
        TrackerReadGuard(std::shared_mutex& mtx, ShareTracker& t, bool on_compute,
                         tracker_acquire::Urgency urgency =
                             tracker_acquire::Urgency::Opportunistic)
            : lock_(mtx, std::defer_lock), tracker_(t)
        {
            if (on_compute) {
                ok_ = true;                      // exclusive lock already held
            } else if (urgency == tracker_acquire::Urgency::Opportunistic) {
                ok_ = lock_.try_lock();          // unchanged: single try, skip if busy
            } else {
                lock_ = tracker_acquire::shared(mtx, urgency, /*on_compute=*/false);
                ok_ = lock_.owns_lock();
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
    bool is_compute_thread() const {
        return std::this_thread::get_id() == m_compute_thread_id.load(std::memory_order_relaxed);
    }

    /// True if the calling thread is running m_context (the IO thread). A node
    /// built without an io_context (the rig-free ctor) has no IO thread, so
    /// there every caller counts as it.
    bool is_io_thread() const {
        return !m_context || m_context->get_executor().running_in_this_thread();
    }

    /// Preferred tracker accessor for IO-thread callbacks. On the IO thread it
    /// acquires shared_lock(try_to_lock) (check `if (!guard)`); on the compute
    /// thread it skips locking (exclusive already held).
    ///
    /// #889: pass tracker_acquire::Urgency::BlockWinning ONLY from a solve that
    /// already cleared the BLOCK target, and ONLY from a caller holding zero
    /// locks (#878/#881). Everything else keeps the default, i.e. no change.
    TrackerReadGuard read_tracker(tracker_acquire::Urgency urgency =
                                      tracker_acquire::Urgency::Opportunistic) {
        return TrackerReadGuard(m_tracker_mutex, m_tracker, is_compute_thread(),
                                urgency);
    }

    /// best_share_hash() for a caller that holds `held`, a read_tracker()
    /// guard: the same election, read through that guard, with no lock taken
    /// here (best_share_hash() locks the tracker itself, and a thread must not
    /// lock a std::shared_mutex it already holds). A guard that is not held
    /// gives the last published election. The overload is for IO-side
    /// guards: callers pass this node's own read_tracker() guard. The compute
    /// thread holds the exclusive lock and reads the tracker directly (its
    /// read_tracker() is truthy and takes no lock), so it never calls this
    /// (asserted). Body in node.cpp.
    uint256 best_share_hash(const TrackerReadGuard& held);

    /// share_gate_inputs() for a caller that holds `held`: the best share is
    /// best_share_hash(held)'s. Body in node.cpp.
    core::share_gate::Inputs share_gate_inputs(const TrackerReadGuard& held);

    /// Acquire shared (reader) lock on the tracker mutex — BLOCKING. Only for
    /// consensus-critical paths (share creation) where skipping is unacceptable.
    std::shared_lock<std::shared_mutex> tracker_shared_lock() {
        return std::shared_lock<std::shared_mutex>(m_tracker_mutex);
    }

    /// Expose the tracker mutex for IO-thread callbacks. Callers MUST use
    /// shared_lock(try_to_lock) — NEVER a blocking lock().
    std::shared_mutex& tracker_mutex() { return m_tracker_mutex; }

    // Embedded coin-state accessors (S8 embedded_gbt live-wire).
    /// The node-held embedded coin-state bundle (MN list + mempool + tip).
    coin::NodeCoinState&       coin_state()       { return m_coin_state; }
    const coin::NodeCoinState& coin_state() const { return m_coin_state; }

    /// The maintainer the reception/think slices drive as their updates land
    /// (on_mn_list_update / on_mempool_tx / on_new_tip / on_block_connected /
    /// on_invalidate). It republishes m_coin_state only once both a tip and a
    /// non-empty MN list are present.
    coin::CoinStateMaintainer& coin_state_maintainer() { return m_coin_state_maintainer; }

    /// Live get_work entry point: prefer the locally-assembled embedded
    /// template when the node-held bundle is populated, else the supplied
    /// dashd getblocktemplate fallback (REQUIRED -- always-reachable safety
    /// path + [GBT-XCHECK] cross-check). One-liner over NodeCoinState so the
    /// node call site (main_dash run path) is select_work(fallback).
    coin::WorkSelection select_work(
        const std::function<coin::DashWorkData()>& dashd_fallback)
    {
        return m_coin_state.select_work(dashd_fallback);
    }

    // ── Lock-free snapshot getters ──────────────────────────────────────
    // Inline (defined in this header) since slice A has no node.cpp. Never
    // fail, never need the tracker lock.
    TrackerSnapshot get_tracker_snapshot() const {
        std::lock_guard<std::mutex> lock(m_snapshot_mutex);
        return m_snapshot;
    }
    int get_chain_count() const {
        std::lock_guard<std::mutex> lock(m_snapshot_mutex);
        return m_snapshot.chain_count;
    }
    int get_verified_count() const {
        std::lock_guard<std::mutex> lock(m_snapshot_mutex);
        return m_snapshot.verified_count;
    }
    /// Last published best-share election (compute thread publishes under the
    /// exclusive tracker lock). The busy-fallback for best_share_hash() /
    /// advertised_best_share() — a torn/unlocked m_best_share_hash read is
    /// never taken.
    uint256 snapshot_best_share() const {
        std::lock_guard<std::mutex> lock(m_snapshot_mutex);
        return m_snapshot.best_share;
    }
    /// What best_share_hash() answers while the tracker is busy: the last
    /// published election. With a peer connected only a verified share is a
    /// best share, so then the published verified one, or null.
    uint256 published_work_share(bool has_peers) const {
        std::lock_guard<std::mutex> lock(m_snapshot_mutex);
        return has_peers ? m_snapshot.verified_best : m_snapshot.best_share;
    }
};

// ── Sharechain-p2p dispatch layer (slice S8-p2p.2) ──────────────────
// Namespace-only port of the dgb reference (src/impl/dgb/node.hpp:647). The
// version-handshake reception rides NodeImpl::handle_version above; the two
// established-peer protocols below dispatch the 12 post-handshake messages.
// Both Legacy and Actual register the identical handler set; the divergence
// between them lives in the handler BODIES (protocol_legacy.cpp vs
// protocol_actual.cpp), byte-parity with dgb. handle_message() bodies + the
// 12 HANDLER() bodies are defined in those two .cpp translation units.

class Legacy : public pool::Protocol<NodeImpl>
{
public:
    void handle_message(std::unique_ptr<RawMessage> rmsg, NodeImpl::peer_ptr peer) override;

    ADD_HANDLER(addrs, dash::message_addrs);
    ADD_HANDLER(addrme, dash::message_addrme);
    ADD_HANDLER(ping, dash::message_ping);
    ADD_HANDLER(getaddrs, dash::message_getaddrs);
    ADD_HANDLER(shares, dash::message_shares);
    ADD_HANDLER(sharereq, dash::message_sharereq);
    ADD_HANDLER(sharereply, dash::message_sharereply);
    ADD_HANDLER(bestblock, dash::message_bestblock);
    ADD_HANDLER(have_tx, dash::message_have_tx);
    ADD_HANDLER(losing_tx, dash::message_losing_tx);
    ADD_HANDLER(remember_tx, dash::message_remember_tx);
    ADD_HANDLER(forget_tx, dash::message_forget_tx);
    ADD_HANDLER(tx_inject, dash::message_tx_inject);   // #157 M2 miner/user tx-injection
    ADD_HANDLER(alert, dash::message_alert);           // D-MINER.7 alert relay (non-consensus)
    ADD_HANDLER(alertack, dash::message_alertack);     // D-MINER.7 alert relay ack
};

class Actual : public pool::Protocol<NodeImpl>
{
public:
    void handle_message(std::unique_ptr<RawMessage> rmsg, NodeImpl::peer_ptr peer) override;

    ADD_HANDLER(addrs, dash::message_addrs);
    ADD_HANDLER(addrme, dash::message_addrme);
    ADD_HANDLER(ping, dash::message_ping);
    ADD_HANDLER(getaddrs, dash::message_getaddrs);
    ADD_HANDLER(shares, dash::message_shares);
    ADD_HANDLER(sharereq, dash::message_sharereq);
    ADD_HANDLER(sharereply, dash::message_sharereply);
    ADD_HANDLER(bestblock, dash::message_bestblock);
    ADD_HANDLER(have_tx, dash::message_have_tx);
    ADD_HANDLER(losing_tx, dash::message_losing_tx);
    ADD_HANDLER(remember_tx, dash::message_remember_tx);
    ADD_HANDLER(forget_tx, dash::message_forget_tx);
    ADD_HANDLER(tx_inject, dash::message_tx_inject);   // #157 M2 miner/user tx-injection
    ADD_HANDLER(alert, dash::message_alert);           // D-MINER.7 alert relay (non-consensus)
    ADD_HANDLER(alertack, dash::message_alertack);     // D-MINER.7 alert relay ack
};

using Node = pool::NodeBridge<NodeImpl, Legacy, Actual>;

} // namespace dash