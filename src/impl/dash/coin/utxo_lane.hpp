// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Phase U capstone (E2b, #738): the LIVE Dash UTXO/fee lane.
///
/// utxo_adapter.hpp shipped the type-compatibility shim (DASH_LIMITS /
/// DASH_MIN_BLOCKS_TO_KEEP / DASH_MINING_GATE_DEPTH / dash_txid) with the
/// explicit note "no live UTXOViewCache instance is constructed yet". That
/// gap is the root cause of the #738 differential's fee_known=false ->
/// empty-template defect: Mempool::set_utxo had ZERO callers in the dash
/// arm, so m_utxo stayed nullptr, every entry stayed fee_known=false, and
/// the conservative selection guard (unknown-fee txs EXCLUDED so
/// coinbasevalue can never overstate vs dashd's GBT) correctly returned an
/// empty selection forever.
///
/// This header is a TRANSLITERATION of the PROVEN, LIVE Litecoin wiring in
/// src/c2pool/main_ltc.cpp:
///   - UTXOViewDB + UTXOViewCache construction with open-retry
///     (main_ltc.cpp ~1750-1780) -> UtxoLane::open()
///   - pool->set_utxo(cache)              (~1770)  -> UtxoLane::attach()
///   - coinbase-maturity mining gate      (~1785-1801) -> mining_utxo_ready()
///   - block-connect leg: connect_block + put_block_undo + flush +
///     prune_undo + mempool remove_for_block + recompute_unknown_fees
///     (~2385-2433) -> on_block_connected() / connect_accrual()
///   - cold-start ordered-download pipeline over the N-block window
///     (core/coin/block_bootstrapper.hpp, main_ltc.cpp ~2160-2379)
///     -> the BlockBootstrapState<BlockType> branch, window = 288
///        (DASH_MIN_BLOCKS_TO_KEEP, dashcore validation.h MIN_BLOCKS_TO_KEEP)
///
/// Differences from the LTC reference (each deliberate, none behavioral):
///   - Dash's block_connected seam (node_interface.hpp BlockConnected)
///     already pairs (block, height), so the header-chain height lookup the
///     LTC handler performs is unnecessary; the block hash is recomputed
///     here (X11(header) = Dash block identity, header_chain.hpp).
///   - No MWEB tracker / HogEx handling (Dash has no MWEB; the shared
///     connect_block template sees MutableTransaction::m_hogEx == false).
///   - The LIVE block feed + full-block request plumbing is E1/E2a's leg
///     (the coin P2P transport). This lane exposes exactly two seams for
///     it: on_block_connected() (subscribe to Node::block_connected) and
///     set_request_block_fn() (bootstrap window refill / stall re-request,
///     the analog of broadcaster->request_full_block by height). Until E2a
///     connects them the lane is dormant and byte-inert.
///
/// FULL MODE (DESIGN S2 4.3, the DASH full UTXO set from a pinned snapshot).
/// open_full() takes <net>/utxo_full_leveldb, opened under the S2-2 rule by
/// utxo_snapshot_import.hpp. The set holds every coin of the chain up to its
/// best block, so the lane never jumps (no height-288 restart) and connects
/// strictly:
///   - verify_base(): the assumed base must be the header chain's block at its
///     height before the set connects or prices anything at the tip;
///   - every block is the header chain's block at its height and links to the
///     set's best; a fork body is dropped (bad_bodies), never connected;
///   - best+1 .. the header tip is filled in order (FULL_WINDOW requests in
///     flight, one per height, stall re-ask as in the bootstrap), from the
///     first block_connected or from on_header_tip();
///   - connect = BIP30 (an output whose outpoint is already a coin refuses),
///     then UTXOViewCache::connect_block(strict): every input a coin of the set or
///     of an earlier tx of the block, each spent once. Special txs need no
///     rule of their own: QcTx/MnHfTx have no inputs and no outputs, an
///     AssetUnlock has no inputs and adds its outputs, an AssetLock's
///     OP_RETURN is unspendable and skipped, a CbTx is the coinbase. An
///     output with value 0 and an empty script is a coin, as in dashd
///     (coins.cpp AddCoin skips only IsUnspendable): stored, spendable, and
///     restored by a rewind (disconnect_from_undo every_coin_known);
///   - a refusal asks the body again once; a second refusal at the same
///     height means the SET is wrong: the lane WITHHOLDS (stops advancing,
///     utxo_current_at() false so templates carry no mempool tx, an alert, a
///     named reason in the status), and never heals by jumping or wiping;
///   - a best block that left the header chain's best is disconnected from
///     its undo record (rewind), back to the base at most; deeper withholds.
///     An inject the rewound blocks had confirmed is put back into the inject
///     set (Mempool::readmit_disconnected_injects, the normal admission gate);
///   - every entry point that can change the mempool (on_block_connected,
///     on_header_tip) fires the mempool-changed hook once when it returns,
///     after every remove_for_block / remember_confirmed_injects /
///     put_back_injects it ran, so the inject ledger releases a confirmed or
///     evicted inject and re-tracks a put-back one on the same io-thread call
///     (set_mempool_changed_fn; NodeCoinState::reconcile_inject_pool);
///   - a flush that fails drops the unflushed changes (discard_pending) and
///     withholds, so nothing prices from coins the DB does not have.
///
/// ACCRUAL MODE (no full set): a PARTIAL set, every coin the chain made since
/// its first height (SyncState::anchor_height) and has not spent. It holds that
/// only while no block is missing, so it connects as strictly as the full set:
///   - a block connects as best+1 only, on top of best, and only if it is the
///     header chain's block at its height;
///   - a gap of any size is filled in order from the header chain. The blocks a
///     running replay is about to bring are asked for only if they stay away
///     for the stall time of the fill;
///   - an empty set begins with the replay, if that has at least 288 blocks
///     before it, else 288 blocks below the first block that arrives;
///   - a best block that left the header chain's best is taken back from its
///     undo record;
///   - the set starts over at the tip (every row dropped, 288 blocks read) only
///     when there is no way on: no usable undo record for a block that left the
///     chain, a next block that does not stand on best though the header chain
///     cannot place best, or no header for the next block for HEADERLESS_WAIT_SEC;
///   - a set without SyncState::ordered was not built by these rules alone. It is
///     checked once, beside the normal work: the blocks since its lowest coin are
///     read again, and every coin they spent, or that none of them made, is
///     dropped. Blocks below the header chain's index are read downwards, each by
///     the hash its child names. No other part of the node sees these blocks. The
///     set serves meanwhile. The memory this takes does not grow with the set;
///   - rows that cannot be dropped or written: the set withholds, as in full mode.
///
/// THREADS. Every lane entry point runs on the node io thread. The HTTP thread
/// (/local_stats) reads full_status(), the copy the io thread publishes when
/// an entry point returns (the AlertRelayService status_json pattern); the
/// mode and the base-verified / withheld latches are atomics, read by the
/// template path.
///
/// FENCED: src/impl/dash only. Constructed exclusively by the opt-in
/// embedded path in main_dash.cpp; the dashd-RPC fallback (production
/// prod) never touches this file.

#include "block.hpp"
#include "block_producer.hpp"   // block_body_binds_to_header
#include "mempool.hpp"
#include "utxo_adapter.hpp"

#include <impl/dash/crypto/hash_x11.hpp>

#include <core/coin/block_bootstrapper.hpp>
#include <core/coin/utxo_assumed.hpp>
#include <core/leveldb_store.hpp>
#include <core/log.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace dash {
namespace coin {

class UtxoLane {
public:
    /// Bootstrap window-refill / stall re-request seam. E1/E2a wires this to
    /// the coin P2P transport's request-full-block-by-height path (the analog
    /// of the LTC broadcaster->request_full_block(header_by_height(h).hash)).
    ///
    /// Returns the truth of the wire, the MnCheckpointLane #138 contract:
    /// FALSE when the request died locally (the header for h is not held
    /// yet, or no peer route exists), so the lane keeps the height on its
    /// dead-send list and re-asks it, instead of treating it as in flight.
    using RequestBlockFn = std::function<bool(uint32_t height)>;
    using Clock = std::chrono::steady_clock;
    using BootstrapState = ::core::coin::BlockBootstrapState<BlockType>;

    enum class Mode : uint8_t { Accrual, Full };
    /// The header chain's block hash at a height (nullopt = not held).
    using HashAtFn = std::function<std::optional<uint256>(uint32_t height)>;
    /// A withhold, for the alert relay: (event, detail).
    using AlertFn = std::function<void(const std::string& event, const std::string& detail)>;
    /// The mempool may have changed (a block connected, a rewind put injects
    /// back). Fired once when an entry point returns, on the io thread.
    using MempoolChangedFn = std::function<void()>;

    /// Requests in flight while a full set fills best+1 .. tip (the DOGE
    /// branch's ordered-fill window, DESIGN 4.3).
    static constexpr size_t FULL_WINDOW = 64;
    /// Accrual mode: how long the next block of a fill may have no header before
    /// the set starts over at the tip. A version with a later start checkpoint
    /// holds no header between the set's best and that checkpoint. Ten stall
    /// times, so that headers still on their way are not missed.
    static constexpr int HEADERLESS_WAIT_SEC = 10 * BootstrapState::STALL_TIMEOUT_SEC;
    /// The next block the masternode replay will bring (nothing: none runs).
    using ReplayNextFn = std::function<std::optional<uint32_t>()>;
    /// Ask a peer for a block by its hash. False: the request died locally.
    using RequestHashFn = std::function<bool(const uint256& hash)>;
    /// The parent a held header names (nothing: that header is not held).
    using ParentOfFn = std::function<std::optional<uint256>(const uint256& hash)>;

    /// What a full set is doing, for /local_stats and [EMBED-STATUS].
    struct FullStatus {
        bool        full{false};
        std::string state;           // verifying-base | catching-up | serving | withheld
        uint32_t    best_height{0};
        uint256     best_block;
        uint64_t    coins{0};
        uint32_t    base_height{0};
        uint256     base_hash;
        uint256     muhash;
        bool        base_verified{false};
        bool        validated{false};
        uint64_t    connected{0};
        uint64_t    strict_refusals{0};
        uint64_t    bad_bodies{0};
        uint64_t    rewinds{0};
        uint32_t    fill_next{0};
        uint32_t    fill_end{0};
        std::string withheld_reason;
    };

    UtxoLane() = default;
    UtxoLane(const UtxoLane&) = delete;
    UtxoLane& operator=(const UtxoLane&) = delete;

    /// Open the LevelDB-backed UTXO store and build the write-back cache.
    /// Mirrors main_ltc.cpp ~1750-1780: 32 MB block cache / 8 MB write
    /// buffer, 5 open attempts 2 s apart. Returns live() on success.
    ///
    /// An EMPTY db_path builds an ephemeral cache-only view (no LevelDB
    /// base) — the synthetic-block KAT mode; persistence calls are skipped.
    bool open(const std::string& db_path)
    {
        if (db_path.empty()) {
            m_cache = std::make_unique<UtxoViewCache>(nullptr);
            LOG_INFO << "[EMB-DASH] UTXO lane: ephemeral (no LevelDB base)";
            return true;
        }
        ::core::LevelDBOptions utxo_opts;
        utxo_opts.block_cache_size  = 32 * 1024 * 1024;  // 32 MB cache
        utxo_opts.write_buffer_size =  8 * 1024 * 1024;  // 8 MB
        bool utxo_ok = false;
        for (int attempt = 1; attempt <= 5; ++attempt) {
            m_db = std::make_unique<UtxoViewDB>(db_path, utxo_opts);
            if (m_db->open()) { utxo_ok = true; break; }
            LOG_WARNING << "[EMB-DASH] UTXO DB open failed (attempt "
                        << attempt << "/5) — retrying in 2s...";
            std::this_thread::sleep_for(std::chrono::seconds(2));
        }
        if (!utxo_ok) {
            LOG_WARNING << "[EMB-DASH] UTXO DB failed to open after 5 attempts"
                           " — fees will be unknown";
            m_db.reset();
            return false;
        }
        m_cache = std::make_unique<UtxoViewCache>(m_db.get());
        LOG_INFO << "[EMB-DASH] UTXO set opened: best_height="
                 << m_db->get_best_height() << " best_block="
                 << m_db->get_best_block().GetHex().substr(0, 16);
        const auto sync = m_db->get_sync_state();
        if (sync.tracked() && sync.ordered)
            m_first_height = sync.anchor_height;
        else if (m_db->get_best_height() != 0) {
            m_unnamed_undo = m_db->get_best_height();
            begin_check();
        }
        else if (!m_cache->reanchor())
            withhold("utxo-reset-failed", "the rows of the partial set could not be dropped");
        return true;
    }

    /// Full mode: take the full set opened by open_dash_full_utxo_set (the
    /// S2-2 rule already held). Nothing is connected or priced at the tip
    /// until verify_base() places the assumed base on the header chain.
    bool open_full(std::unique_ptr<UtxoViewDB> db, const ::core::coin::AssumedBase& assumed,
                   uint32_t min_base_height)
    {
        if (!db) return false;
        m_db = std::move(db);
        m_cache = std::make_unique<UtxoViewCache>(m_db.get());
        m_mode = Mode::Full;
        m_assumed = assumed;
        m_min_base_height = min_base_height;
        m_bs.window = FULL_WINDOW;
        m_bs.phase = "Catch-up";
        LOG_INFO << "[EMB-DASH] UTXO set: FULL, best=" << m_db->get_best_height()
                 << " best_block=" << m_db->get_best_block().GetHex().substr(0, 16)
                 << " assumed_base=" << assumed.base_height
                 << " validated=" << int(assumed.validated)
                 << " coins=" << m_db->get_sync_state().coins;
        publish_status();
        return true;
    }

    bool live() const { return static_cast<bool>(m_cache); }
    UtxoViewCache* cache() { return m_cache.get(); }
    UtxoViewDB*    db()    { return m_db.get(); }

    Mode mode() const { return m_mode; }
    bool full() const { return m_mode == Mode::Full; }
    bool withheld() const { return m_withheld; }
    bool base_verified() const { return m_base_verified; }
    void set_hash_at_fn(HashAtFn fn) { m_hash_at = std::move(fn); }
    /// A withhold from before the alert was connected is told at once.
    void set_alert_fn(AlertFn fn)
    {
        m_alert = std::move(fn);
        if (m_alert && m_withheld) m_alert(m_withheld_event, m_withheld_detail);
    }
    void set_replay_next_fn(ReplayNextFn fn) { m_replay_next = std::move(fn); }
    void set_request_hash_fn(RequestHashFn fn) { m_request_hash = std::move(fn); }
    void set_parent_of_fn(ParentOfFn fn) { m_parent_of = std::move(fn); }
    uint64_t start_overs() const { return m_start_overs; }
    /// The check of a set without a sync record (see ACCRUAL MODE).
    /// Any thread: blocks it still has to read (0: no check runs).
    uint32_t check_left() const { return m_check_left; }
    /// Any thread: the set starts over, and rows of the old one are left.
    bool dropping() const { return m_cache && m_cache->wiping(); }
    /// Any thread, accrual mode.
    const char* partial_state() const
    {
        return m_withheld ? "withheld" : dropping() ? "starting-over"
             : m_filling ? "catching-up" : m_check_left ? "checking" : "serving";
    }
    uint64_t check_dropped() const { return m_check.dropped; }
    /// The check gives up above this many transactions to remember (Check::txs).
    static constexpr size_t CHECK_TXS_MAX = 500'000;   // about 50 MB
    void set_check_txs_max(size_t n) { m_check_txs_max = n; }
    uint32_t first_height() const { return m_first_height; }
    /// #2121: main_dash wires NodeCoinState::reconcile_inject_pool here, so
    /// the inject ledger follows every mempool change the lane makes.
    void set_mempool_changed_fn(MempoolChangedFn fn) { m_mempool_changed = std::move(fn); }

    /// Any thread: the status the io thread last published (VERIFY-S2 S-1).
    FullStatus full_status() const
    {
        std::lock_guard<std::mutex> lk(m_status_mutex);
        return m_status;
    }

    /// Full mode: the header tip moved. Places the base, rewinds a best block
    /// that left the best chain, and asks for best+1 .. tip without waiting
    /// for a block to be announced.
    /// Accrual mode: a missing block is asked for when the next one arrives, and
    /// after a rewind.
    void on_header_tip(uint32_t tip_height)
    {
        if (!m_cache) return;
        if (m_mode != Mode::Full) {
            const MempoolChangedOnReturn mempool_changed{*this};
            m_header_tip = tip_height;
            if (m_withheld || !old_rows_gone()) return;
            const uint64_t before = m_rewinds;
            if (!rewind_to_best_chain()) return;
            if (m_bs.active && m_bs.end_height > tip_height) {
                // The tip moved down: nothing above it is waited for.
                m_bs.end_height = std::max(tip_height, next_height() - 1);
                m_bs.next_request = m_bs.next_height;   // what was asked may be the other branch's
                m_bs.buffer.erase(m_bs.buffer.upper_bound(m_bs.end_height), m_bs.buffer.end());
                fill_step();
            }
            if (m_reopen) reopen_at_tip();
            else if (m_rewinds != before) fill_up_to(tip_height);
            ask_for_check();
            return;
        }
        const PublishOnReturn publish{*this};
        if (m_withheld) return;
        if (!verify_base() || !rewind_to_best_chain()) return;
        const uint32_t best_h = m_cache->get_best_height();
        if (tip_height <= best_h && !m_bs.active) return;
        start_fill(best_h);
        if (tip_height > m_bs.end_height) m_bs.end_height = tip_height;
        fill_step();
    }

private:
    /// io thread: the status from the live members.
    FullStatus compute_status() const
    {
        FullStatus st;
        st.full = m_mode == Mode::Full;
        if (!st.full || !m_cache) return st;
        st.best_height = m_cache->get_best_height();
        st.best_block = m_cache->get_best_block();
        st.coins = m_cache->sync_state().coins;
        st.base_height = m_assumed.base_height;
        st.base_hash = m_assumed.base_hash;
        st.muhash = m_assumed.muhash;
        st.base_verified = m_base_verified;
        st.validated = m_assumed.validated != 0;
        st.connected = m_full_connected;
        st.strict_refusals = m_strict_refusals;
        st.bad_bodies = m_bad_bodies;
        st.rewinds = m_rewinds;
        st.fill_next = m_bs.active ? m_bs.next_height : 0;
        st.fill_end = m_bs.active ? m_bs.end_height : 0;
        st.withheld_reason = m_withheld_reason;
        if (m_withheld)            st.state = "withheld";
        else if (!m_base_verified) st.state = "verifying-base";
        else if (m_bs.active)      st.state = "catching-up";
        else                       st.state = "serving";
        return st;
    }

    /// io thread: publish compute_status() for full_status().
    void publish_status()
    {
        FullStatus st = compute_status();
        std::lock_guard<std::mutex> lk(m_status_mutex);
        m_status = std::move(st);
    }

    /// io thread: tell the inject ledger the mempool may have changed.
    void notify_mempool_changed()
    {
        if (m_mempool_changed) m_mempool_changed();
    }

    /// Publishes the status when an io-thread entry point returns, then fires
    /// the mempool-changed hook (after every mempool mutation the entry point
    /// ran).
    struct PublishOnReturn {
        UtxoLane& lane;
        ~PublishOnReturn() { lane.publish_status(); lane.notify_mempool_changed(); }
    };

    /// Accrual mode's entry point: the mempool-changed hook only.
    struct MempoolChangedOnReturn {
        UtxoLane& lane;
        ~MempoolChangedOnReturn()
        {
            lane.m_filling = lane.m_bs.active;
            lane.notify_mempool_changed();
        }
    };

public:
    /// The set_utxo call the dash arm never made (main_ltc.cpp:1770).
    /// After this, Mempool::add_tx prices via UTXO+CPFP and
    /// recompute_unknown_fees can resolve backlog entries.
    void attach(Mempool& pool)
    {
        m_pool = &pool;
        if (m_cache) pool.set_utxo(m_cache.get());
    }

    void set_request_block_fn(RequestBlockFn fn) { m_request_fn = std::move(fn); }

    /// Test seam: the bootstrap stall clock. Defaults to steady_clock.
    void set_clock_fn(std::function<Clock::time_point()> fn) { m_now_fn = std::move(fn); }

    /// Arm the bootstrap watchdog timer (the main_ltc.cpp:2444 /
    /// main_ltc.cpp:6031 start_stall_timer analog the DASH arm never had).
    /// The timer runs only while a bootstrap is active: it starts when the
    /// bootstrap triggers and stops when it completes. Each tick runs
    /// service_bootstrap(), so recovery no longer waits for the next live
    /// block. Must be the io_context thread that delivers block_connected.
    void arm_stall_timer(boost::asio::io_context& ioc,
                         std::chrono::milliseconds interval =
                             std::chrono::seconds(BootstrapState::STALL_CHECK_SEC))
    {
        m_stall_timer = std::make_unique<boost::asio::steady_timer>(ioc);
        m_stall_interval = interval;
        schedule_stall_tick();
    }

    /// Bootstrap watchdog, run from every block_connected event and every
    /// stall-timer tick:
    ///   1. re-ask every DEAD SEND (a request the seam reported as not put
    ///      on the wire). On a fresh node the bootstrap fires on the first
    ///      bridge block, before the pre-anchor header backfill installs, so
    ///      the whole first window dies on the missing header lookup.
    ///   2. on a STALL_TIMEOUT_SEC stall, re-ask the WHOLE outstanding window
    ///      (every unbuffered height in [next_height, next_request)), not
    ///      only next_height. Re-asking one height per stall recovered a
    ///      16-block dead window one live block at a time (~55 min).
    void service_bootstrap()
    {
        if (!m_bs.active) return;

        retry_dead_sends();

        const auto now = now_();
        const auto stall = std::chrono::duration_cast<std::chrono::seconds>(
            now - m_bs.last_drain_time).count();
        if (stall >= m_bs.STALL_TIMEOUT_SEC) {
            int reasked = 0;
            for (uint32_t h = m_bs.next_height; h < m_bs.next_request; ++h)
                if (!m_bs.buffer.count(h) && request_block(h)) ++reasked;
            LOG_WARNING << "[EMB-DASH] Bootstrap stall h=" << m_bs.next_height
                        << " (" << stall << "s) — re-requested " << reasked
                        << " outstanding window block(s)";
            m_bs.last_drain_time = now;
        }
    }

    /// Heights whose request died locally and are waiting to be re-asked.
    size_t dead_sends() const { return m_dead_sends.size(); }

    /// Coinbase-maturity mining gate (main_ltc.cpp ~1785-1801): embedded
    /// templates must not INCLUDE MEMPOOL TXS until the UTXO view is at least
    /// coinbase_maturity + reorg-buffer deep, or they may spend immature
    /// coinbase outputs / misprice a fee. DASH_MINING_GATE_DEPTH = 100 + 6 = 106
    /// (utxo_adapter.hpp; dashcore consensus.h COINBASE_MATURITY).
    ///
    /// This predicate reports only the DEPTH. What the arm does while it is
    /// false is NodeCoinState::set_utxo_immature_policy's decision: the DEFAULT
    /// refuses the whole window (p2pool semantics -- an unsynced node does not
    /// serve templates; the dashd fallback serves full ones where armed), and
    /// the pure-daemonless opt-in serves a coinbase-only template instead
    /// (consensus requires no mempool tx; with zero txs the fee term is exactly
    /// 0, so nothing can be overstated).
    bool mining_utxo_ready() const
    {
        if (!m_cache) return false;
        // A full set holds every coin up to its best: the depth gate is moot.
        // Ready once its base is on the header chain; whether a template may
        // carry mempool txs is utxo_current_at()'s answer (best == tip, not
        // withheld).
        if (m_mode == Mode::Full) return m_base_verified;
        const auto connected = m_first_height != 0 && best_height() >= m_first_height
            ? best_height() - m_first_height + 1 : m_cache->blocks_connected();
        const bool ready = connected >= DASH_MINING_GATE_DEPTH;
        if (!ready) {
            static int s_log_ctr = 0;
            if (s_log_ctr++ % 20 == 0)
                LOG_INFO << "[EMB-DASH] UTXO maturity gate: blocks_connected="
                         << connected << " need>=" << DASH_MINING_GATE_DEPTH;
        }
        return ready;
    }

    /// WINDOW-2 currency predicate (intra-node eviction lag).
    ///
    /// Reports whether the embedded UTXO view has ALREADY connected the block
    /// identified by `tip_hash` -- i.e. its spends are applied and (because
    /// the connect calls Mempool::remove_for_block on the same block, same io
    /// thread, before returning) that block's txs + newly-conflicting mempool
    /// txs are evicted. `get_best_block()` is set atomically by the per-block
    /// flush() inside the connect, so equality is exact.
    ///
    /// The serve tip can be promoted to a height H by a DIFFERENT, earlier
    /// event than the UTXO connect: the diff-driven promotion in
    /// CoinStateMaintainer (mnlistdiff-at-tip / cbTx credit-pool re-anchor)
    /// advances the serve tip with no UTXO/mempool axis among its promotion
    /// conjuncts. In that window the view is still at H-1, H's spent outpoints
    /// still resolve as unspent, and H's txs would pass the selection guard
    /// into an H+1 template -> bad-txns-inputs-missingorspent on a winning
    /// share = a thrown-away found block. dashd cannot expose this window
    /// because CTxMemPool::removeForBlock runs synchronously inside
    /// ConnectBlock BEFORE SetTip. The serve path consults this predicate and
    /// serves coinbase-only (fees=0, exact) until the view catches up -- the
    /// fail-closed equivalent of dashd's atomicity across two async events
    /// (header arrival vs body arrival) that c2pool cannot hold one lock over.
    bool utxo_current_at(const uint256& tip_hash) const
    {
        if (m_withheld || (m_mode == Mode::Full && !m_base_verified)) return false;
        return m_cache && m_cache->get_best_block() == tip_hash;
    }

    /// The E2a seam — subscribe to dash::interfaces::Node::block_connected
    /// (the leg-3 event of block_connect_ingest.hpp; it pairs block+height,
    /// so no header-chain lookup is needed here). Transliterates the LTC
    /// full-block handler (main_ltc.cpp ~2199-2433): bootstrap trigger ->
    /// ordered drain -> window refill, else normal single-block connect;
    /// mempool cleanup + fee recompute in both modes.
    void on_block_connected(const BlockType& block, uint32_t height)
    {
        if (!m_cache) return;

        // Dash block identity = X11(header) (header_chain.hpp).
        auto packed_hdr = ::pack(
            static_cast<const ::dash::coin::BlockHeaderType&>(block));
        const uint256 block_hash =
            ::dash::crypto::hash_x11(packed_hdr.get_span());

        if (m_mode == Mode::Full) {
            const PublishOnReturn publish{*this};
            on_block_full(block, height, block_hash);
            return;
        }
        // Accrual mode removes confirmed txs too (the connect, the raced
        // branch below): the inject ledger hears of it when this returns.
        const MempoolChangedOnReturn mempool_changed{*this};

        on_block_accrual(block, height, block_hash);
    }

    /// Every block body a peer sends, before any other part of the node sees it.
    /// True: the check asked for it, and nobody else needs it. A running replay may.
    bool on_body(const uint256& hash, const BlockType& block)
    {
        if (!m_check.active || m_withheld) return false;
        const auto it = m_check.asked.find(hash);
        if (it == m_check.asked.end()) return false;
        if (!block_body_binds_to_header(block)) return true;   // asked for again
        const MempoolChangedOnReturn mempool_changed{*this};
        const uint32_t height = it->second.height;
        m_check.asked.erase(it);
        const auto hh = m_hash_at ? m_hash_at(height) : std::nullopt;
        if (hh && *hh != hash) m_check.next_ask = std::min(m_check.next_ask, height);
        else                   check_block(block, height);
        ask_for_check();
        return !(m_replay_next && m_replay_next());
    }

private:
    // ═══ ACCRUAL MODE ════════════════════════════════════════════════════

    static constexpr uint32_t KEEP = DASH_MIN_BLOCKS_TO_KEEP;   // 288
    const char* set_name() const { return m_mode == Mode::Full ? "full" : "partial"; }
    enum class FullConnect : uint8_t { Connected, Dropped, Refused, Rewound };

    /// The set's best height. An ephemeral set has no store to keep it.
    uint32_t best_height() const { return m_db ? m_cache->get_best_height() : m_mem_best; }

    void on_block_accrual(const BlockType& block, uint32_t height, const uint256& block_hash)
    {
        if (m_withheld || !old_rows_gone()) {
            if (m_pool) m_pool->remove_for_block(block);
            return;
        }
        if (m_hash_at) {
            const auto hh = m_hash_at(height);
            if (!hh) return;   // not placed (yet)
            if (*hh != block_hash) {
                ++m_bad_bodies;
                LOG_WARNING << "[EMB-DASH] UTXO: h=" << height << " body "
                            << block_hash.GetHex().substr(0, 16)
                            << " is not the header chain's block there; dropped";
                return;
            }
        }
        if (!rewind_to_best_chain()) return;

        if (m_first_height == 0) begin_window(first_for(height));
        if (height < next_height()) {
            // Seen already: the check may still want it, and the mempool.
            check_block(block, height);
            if (m_pool) m_pool->remove_for_block(block);
            recompute_fees();
        } else {
            // The body waits in the buffer if its turn comes soon. Else it is
            // asked for again when it does.
            if (height <= next_height() + KEEP) {
                start_fill(next_height() - 1);
                if (height >= m_bs.next_height)
                    m_bs.buffer.try_emplace(height, std::make_pair(block, block_hash));
            } else if (m_pool) {
                m_pool->remove_for_block(block);
            }
            fill_up_to(height);
        }
        ask_for_check();
    }

    /// Fill in order up to `height`.
    void fill_up_to(uint32_t height)
    {
        if (height < next_height()) return;
        start_fill(next_height() - 1);
        if (height > m_bs.end_height) m_bs.end_height = height;
        fill_step();
        service_headerless();
    }

    /// Where an empty set begins when the block at `height` arrives.
    uint32_t first_for(uint32_t height) const
    {
        const auto n = m_replay_next ? m_replay_next() : std::nullopt;
        if (n && *n != 0 && *n <= height && m_header_tip >= *n + KEEP) return *n;
        return height > KEEP ? height - KEEP : 1;
    }

    /// The header tip is the first block a set that starts over can go by.
    void reopen_at_tip()
    {
        if (m_header_tip == 0 || dropping()) return;
        begin_window(m_header_tip > KEEP ? m_header_tip - KEEP : 1);
        fill_up_to(m_header_tip);
    }

    /// The next block the set connects.
    uint32_t next_height() const
    {
        return best_height() != 0 ? best_height() + 1 : m_first_height;
    }

    /// The first block of a window has nothing below it in the set.
    bool on_top_of_best(const BlockType& block) const
    {
        const uint256 best = m_cache->get_best_block();
        return best.IsNull() || block.m_previous_block == best;
    }

    /// A running replay is about to bring the block at `height`: it stands
    /// there, or no more than its own body buffer below.
    bool replay_brings(uint32_t height) const
    {
        const auto n = m_replay_next ? m_replay_next() : std::nullopt;
        return n && *n <= height && height - *n <= KEEP;
    }

    /// The set begins at `first`: from there on no block may be missing.
    void begin_window(uint32_t first)
    {
        m_first_height = first;
        m_reopen = false;
        if (!m_db) return;
        ::core::coin::SyncState st;
        st.anchor_height = first;
        st.ordered = 1;
        if (!m_db->put_sync_state(st))
            LOG_WARNING << "[EMB-DASH] UTXO: could not record that the set begins at h=" << first
                        << "; it is checked at the next start";
    }

    /// The set ends here, and its rows go, STRETCH at a time beside the normal
    /// work. Then it begins again at the header tip, or with the next block,
    /// whichever comes first. False = withheld.
    bool start_over(const std::string& why)
    {
        LOG_WARNING << "[EMB-DASH] UTXO: the partial set (best h=" << best_height()
                    << ") starts over: " << why;
        m_bs.active = false;
        m_bs.buffer.clear();
        m_dead_sends.clear();
        m_headerless_since.reset();
        m_check = Check{};
        m_check_left = 0;
        if (!m_cache->begin_reanchor()) {
            withhold("utxo-reset-failed", "the rows of the partial set could not be dropped");
            return false;
        }
        m_first_height = 0;
        m_mem_best = 0;
        m_reopen = true;
        ++m_start_overs;
        return drop_old_rows();
    }

    static constexpr std::chrono::milliseconds STRETCH{50}, PAUSE{50};   // of long work beside the normal

    /// One stretch of dropping the rows of a set that has ended. False = withheld.
    bool drop_old_rows()
    {
        const auto begin = now_();
        if (!m_cache->wipe([&] { return now_() - begin >= STRETCH; })) {
            withhold("utxo-reset-failed", "the rows of the partial set could not be dropped");
            return false;
        }
        schedule_stall_tick();
        return true;
    }

    /// No block is taken before the rows of the old set are gone.
    bool old_rows_gone()
    {
        if (!dropping()) return true;
        if (!drop_old_rows() || dropping()) return false;
        LOG_INFO << "[EMB-DASH] UTXO: the rows of the old partial set are gone";
        reopen_at_tip();
        return true;
    }

    // ── The one check of a set without a sync record ─────────────────────

    struct Check {
        bool     active{false};
        uint32_t first{0}, last{0};        // heights to read: lowest coin .. best at the opening
        uint32_t next_ask{0};
        struct Ask { uint32_t height; Clock::time_point at; };
        std::map<uint256, Ask> asked;      // by hash: asked, not here yet
        std::vector<bool>  read;           // by height - first
        // The coins are not listed, only counted: a mainnet set has tens of
        // millions. `rows` is the set at the opening, whatever changes since.
        ::core::LevelDBStore::Snapshot rows;
        std::vector<uint32_t> not_made;    // by height - first: rows that name this height and that no
                                           // block read so far made. Last: every height above `last`
        std::map<uint256, uint32_t> txs;   // number of outputs, of the transactions a row of a height
                                           // that does not come to zero can have
        bool     sifting{false};           // every block is read, see sift()
        std::string next_row;              // where that goes on
        bool     again{false};             // a block it has read left the chain
        uint64_t dropped{0};
        static constexpr size_t WINDOW = 8;
        // The next peer is asked then: one that does not answer holds up no more
        // than its own share.
        static constexpr std::chrono::seconds ASK_AGAIN{10};
        uint32_t& rows_of(uint32_t h) { return not_made[std::min(h, last + 1) - first]; }
        bool is_read(uint32_t h) const { return read[h - first]; }
        bool is_asked(uint32_t h) const
        {
            return std::any_of(asked.begin(), asked.end(), [h](const auto& a) { return a.second.height == h; });
        }
    };

    void begin_check()
    {
        end_check();
        m_check.rows = m_db->snapshot();
        const uint32_t best_h = m_db->get_best_height();
        std::vector<uint32_t> count(best_h + 2);
        uint64_t coins = 0;
        const bool read = each_row({}, {}, [&](std::string_view, const Outpoint&, const Coin& row) {
            ++count[std::min(row.height, best_h + 1)];
            ++coins;
            return true;
        });
        const auto lowest = std::find_if(count.begin(), count.end(), [](uint32_t n) { return n != 0; });
        const uint32_t first = static_cast<uint32_t>(lowest - count.begin());
        if (!read || first == 0 || first > best_h) {
            start_over("it has no sync record and its coins cannot be read");
            return;
        }
        m_check.active = true;
        m_check.first  = m_check.next_ask = first;
        m_check.last   = best_h;
        m_check_left   = best_h - first + 1;
        m_check.read.assign(m_check_left, false);
        m_check.not_made.assign(lowest, count.end());
        m_first_height = first;
        LOG_INFO << "[EMB-DASH] UTXO: the partial set has no sync record; the blocks h=" << first
                 << ".." << best_h << " are read once more beside the normal work ("
                 << coins << " coins to check)";
    }

    void ask_check(const uint256& hash, uint32_t height)
    {
        m_check.asked[hash] = {height, now_()};
        if (m_request_hash) m_request_hash(hash);
    }

    /// Ask for the next blocks of the check, once the set is at rest.
    void ask_for_check()
    {
        if (!m_check.active || m_withheld) return;
        if (m_check.sifting) return sift();
        if (m_bs.active || !m_hash_at) return;
        if (m_replay_next && m_replay_next()) return;   // its blocks count as well
        if (!m_hash_at(m_check.last)) return;           // the headers are not there yet
        const auto now = now_();
        for (auto it = m_check.asked.begin(); it != m_check.asked.end();) {
            auto& [hash, ask] = *it;
            if (now - ask.at >= Check::ASK_AGAIN) {
                const auto hh = m_hash_at(ask.height);
                if (hh && *hh != hash) {   // no longer the chain's block there
                    m_check.next_ask = std::min(m_check.next_ask, ask.height);
                    it = m_check.asked.erase(it);
                    continue;
                }
                ask.at = now;
                if (m_request_hash) m_request_hash(hash);
            }
            ++it;
        }
        while (m_check.asked.size() < Check::WINDOW && m_check.next_ask <= m_check.last) {
            const uint32_t h = m_check.next_ask++;
            const auto hh = m_check.is_read(h) || m_check.is_asked(h) ? std::nullopt : m_hash_at(h);
            if (hh) ask_check(*hh, h);
        }
        schedule_stall_tick();
    }

    /// The chain's block at `height`, at or below the set's best: drop what it
    /// spent, and note what it made.
    void check_block(const BlockType& block, uint32_t height)
    {
        if (!m_check.active || height < m_check.first || height > m_check.last
            || m_check.is_read(height)) return;
        uint64_t n = 0;
        for (size_t t = 1; t < block.m_txs.size(); ++t)
            for (const auto& vin : block.m_txs[t].vin)
                if (m_cache->spend_coin(Outpoint(vin.prevout.hash, vin.prevout.index))) ++n;
        if (!write_check(n, height) || !count_made(block, height)) return;
        m_check.read[height - m_check.first] = true;
        // A block below that was passed over, since the header chain did not
        // place it: this one names it.
        if (height > m_check.first && !m_check.is_read(height - 1)
            && height - 1 < m_check.next_ask && !m_check.is_asked(height - 1))
            ask_check(block.m_previous_block, height - 1);
        if (m_check_left > 1) { --m_check_left; return; }
        m_check.sifting = true;
        uint64_t rows = 0, heights = 0;
        for (const uint32_t n : m_check.not_made) rows += n, heights += n != 0;
        LOG_INFO << "[EMB-DASH] UTXO: the blocks of the partial set are read; " << rows << " coin(s) at "
                 << heights << " height(s) are of none of them (" << m_check.txs.size()
                 << " transaction(s) remembered)";
        sift();
    }

    /// No check runs any more. The snapshot of the store goes with it.
    void end_check()
    {
        const uint64_t dropped = m_check.dropped;
        m_check = Check{};
        m_check.dropped = dropped;
        m_check_left = 0;
    }

    /// The rows under `prefix` at the opening, from the key `from` on. The count
    /// and every later look at the rows come here, to one snapshot. `fn` returns
    /// false to stop. False: they cannot be read.
    bool each_row(const std::string& prefix, const std::string& from,
                  const std::function<bool(std::string_view key, const Outpoint&, const Coin&)>& fn)
    {
        bool good = true;
        const bool read = m_db->for_each_record_at(
            m_check.rows, 'C' + prefix, [&](std::string_view key, std::string_view value) {
                Outpoint op;
                Coin coin;
                const auto* v = reinterpret_cast<const uint8_t*>(value.data());
                size_t pos = 0;
                uint64_t code = 0, amount = 0, script = 0;
                good = key.size() == 1 + sizeof(uint256) + 4
                       && ::core::coin::read_varint_checked(v, value.size(), pos, code)
                       && ::core::coin::read_varint_checked(v, value.size(), pos, amount)
                       && ::core::coin::read_varint_checked(v, value.size(), pos, script)
                       && script == value.size() - pos
                       && ::core::coin::deserialize_coin(v, value.size(), coin);
                if (!good) return false;
                std::memcpy(op.txid.data(), key.data() + 1, sizeof(uint256));
                for (size_t b = 4; b-- > 0;)
                    op.index = op.index << 8 | static_cast<uint8_t>(key[1 + sizeof(uint256) + b]);
                return fn(key, op, coin);
            }, from);
        return read && good;
    }

    /// The rows this block made. Every row is counted out once at most: one chain
    /// holds a transaction once (see rewind_steps for the change of chains). A
    /// count that would go below zero says otherwise, and the set starts over.
    bool count_made(const BlockType& block, uint32_t height)
    {
        std::map<uint256, uint32_t> outputs;
        bool twice = false;
        for (const auto& tx : block.m_txs) {
            const uint256 txid = dash_txid(tx);
            const uint32_t n = outputs[txid] = static_cast<uint32_t>(tx.vout.size());
            const bool read = each_row(
                std::string(reinterpret_cast<const char*>(txid.data()), sizeof(uint256)), {},
                [&](std::string_view, const Outpoint& op, const Coin& row) {
                    if (op.index >= n) return true;
                    twice = m_check.rows_of(row.height) == 0;
                    if (twice) return false;
                    --m_check.rows_of(row.height);
                    if (row.height != height) m_check.txs.emplace(txid, n);
                    return true;
                });
            if (!read || twice) {
                if (start_over(twice ? "its blocks made a coin twice" : "its rows cannot be read"))
                    reopen_at_tip();
                return false;
            }
        }
        if (m_check.rows_of(height) != 0) m_check.txs.merge(outputs);
        if (m_check.txs.size() > m_check_txs_max) {
            if (start_over("too many of its rows are not of the block they name")) reopen_at_tip();
            return false;
        }
        return true;
    }

    /// Every block is read. A row that none of them made comes from a block that
    /// is not on the chain. It names a height that did not come to zero; if there
    /// is one, the rows are read once more, STRETCH at a time beside the normal
    /// work. All parts read the snapshot of the opening, the one the counts are of.
    /// A coin that a new block made meanwhile has a new row in the set, which names
    /// that block's height.
    void sift()
    {
        const auto& left = m_check.not_made;
        bool more = false;
        uint64_t n = 0, seen = 0;
        if (std::any_of(left.begin(), left.end(), [](uint32_t rows) { return rows != 0; })) {
            const auto begin = now_();
            const bool read = each_row({}, m_check.next_row, [&](std::string_view key, const Outpoint& op,
                                                                 const Coin& row) {
                if (seen++ != 0 && now_() - begin >= STRETCH) {
                    m_check.next_row = std::string(key);
                    more = true;
                    return false;
                }
                if (m_check.rows_of(row.height) == 0) return true;
                const auto tx = m_check.txs.find(op.txid);
                if (tx != m_check.txs.end() && op.index < tx->second) return true;
                Coin now;
                if (m_cache->get_coin(op, now) && now.height == row.height && m_cache->spend_coin(op)) ++n;
                return true;
            });
            if (!read) {
                if (start_over("its rows cannot be read")) reopen_at_tip();
                return;
            }
        }
        if (!write_check(n, m_check.last)) return;
        if (more) return schedule_stall_tick();
        LOG_INFO << "[EMB-DASH] UTXO: the partial set is checked from h=" << m_check.first
                 << " to h=" << m_check.last << ": " << m_check.dropped << " coin(s) dropped";
        begin_window(m_check.first);
        end_check();
    }

    bool write_check(uint64_t dropped, uint32_t height)
    {
        m_check.dropped += dropped;
        if (dropped == 0 || m_cache->flush(m_cache->get_best_block(), m_cache->get_best_height()))
            return true;
        m_cache->discard_pending();
        withhold("utxo-flush-failed", "check h=" + std::to_string(height));
        return false;
    }

    /// A fill whose next block has no header can't go on (a fill never reaches
    /// above the header tip, see on_header_tip). That passes while headers are on
    /// their way; if it does not, the set starts over.
    void service_headerless()
    {
        if (m_mode == Mode::Full || m_withheld) return;
        if (!m_bs.active || !m_hash_at || m_hash_at(m_bs.next_height)) {
            m_headerless_since.reset();
            return;
        }
        const auto now = now_();
        if (!m_headerless_since) m_headerless_since = now;
        if (now - *m_headerless_since < std::chrono::seconds(HEADERLESS_WAIT_SEC)) return;
        if (start_over("no header for its next block h=" + std::to_string(m_bs.next_height)))
            reopen_at_tip();
    }

    /// Single-block connect of a partial set: UTXO spend/add + undo persist +
    /// flush + prune + mempool confirm-eviction. Mirrors the per-block body of
    /// both the LTC drain loop (~2303-2311) and normal leg (~2387-2391).
    FullConnect connect_accrual(const BlockType& block, uint32_t height, const uint256& block_hash)
    {
        if (m_hash_at) {
            const auto hh = m_hash_at(height);
            if (!hh || *hh != block_hash) {
                ++m_bad_bodies;
                return FullConnect::Dropped;
            }
            if (!on_top_of_best(block)) {
                if (!rewind_to_best_chain()) return FullConnect::Refused;
                if (next_height() != height) return FullConnect::Rewound;
                // The chain's block does not stand on best, and the header chain
                // cannot tell where best left it: its index begins above best.
                if (!on_top_of_best(block))
                    return start_over("the chain's block h=" + std::to_string(height)
                                      + " does not stand on its best block")
                        ? FullConnect::Rewound : FullConnect::Refused;
            }
        }
        auto undo = m_cache->connect_block(
            block, height, [](const MutableTransaction& tx) { return dash_txid(tx); }, block_hash);
        if (m_db) {
            if (!m_db->put_block_undo(height, undo) || !m_cache->flush(block_hash, height)) {
                m_cache->discard_pending();
                withhold("utxo-flush-failed", "h=" + std::to_string(height));
                return FullConnect::Refused;
            }
        }
        m_mem_best = height;
        m_cache->prune_undo(height, DASH_MIN_BLOCKS_TO_KEEP);
        if (m_pool) m_pool->remove_for_block(block);
        return FullConnect::Connected;
    }

    // ═══ FULL MODE ═══════════════════════════════════════════════════════

    void on_block_full(const BlockType& block, uint32_t height, const uint256& block_hash)
    {
        if (m_withheld || !verify_base() || !rewind_to_best_chain()) {
            if (m_pool) m_pool->remove_for_block(block);
            return;
        }
        const uint32_t best_h = m_cache->get_best_height();
        if (height <= best_h) {
            if (m_pool) m_pool->remove_for_block(block);
            return;
        }
        if (m_hash_at) {
            const auto hh = m_hash_at(height);
            if (hh && *hh != block_hash) {
                ++m_bad_bodies;
                LOG_WARNING << "[EMB-DASH] UTXO full: h=" << height << " body "
                            << block_hash.GetHex().substr(0, 16)
                            << " is not the header chain's block there; dropped";
                return;
            }
        }
        start_fill(best_h);
        if (height > m_bs.end_height) m_bs.end_height = height;
        m_bs.buffer.try_emplace(height, std::make_pair(block, block_hash));
        fill_step();
    }

    /// The assumed base is the header chain's block at its height. Waits
    /// (false) while the header chain is below it; withholds on a mismatch.
    bool verify_base()
    {
        if (m_base_verified) return true;
        if (m_withheld) return false;
        if (m_assumed.base_height < m_min_base_height) {
            withhold("utxo-full-base-below-checkpoint",
                     "base " + std::to_string(m_assumed.base_height) + " < checkpoint " +
                         std::to_string(m_min_base_height));
            return false;
        }
        if (!m_hash_at) return false;
        const auto hh = m_hash_at(m_assumed.base_height);
        if (!hh) return false;
        if (*hh != m_assumed.base_hash) {
            withhold("utxo-full-base-not-in-header-chain",
                     "header at " + std::to_string(m_assumed.base_height) + " is " + hh->GetHex() +
                         ", the set's base is " + m_assumed.base_hash.GetHex());
            return false;
        }
        m_base_verified = true;
        LOG_INFO << "[EMB-DASH] UTXO full set: base h=" << m_assumed.base_height << " "
                 << m_assumed.base_hash.GetHex().substr(0, 16)
                 << " is the header chain's block there; best=" << m_cache->get_best_height();
        return true;
    }

    /// Disconnect, from the undo records, every best block that is no longer
    /// the header chain's block at its height. False = withheld. The injects
    /// the disconnected blocks had confirmed go back into the inject set once
    /// the rewind is done (parents before children, VERIFY-S2 S-2).
    bool rewind_to_best_chain()
    {
        if (!m_hash_at || best_height() == 0) return true;
        uint32_t lowest = 0;   // the lowest height disconnected (0: none)
        const bool ok = rewind_steps(lowest);
        if (lowest != 0) put_back_injects(lowest);
        if (ok && m_check.again) begin_check();
        return ok && !m_withheld;
    }

    /// A best block that left the chain can't be taken back: the full set waits
    /// for the operator, a partial one starts over.
    bool no_way_back(const std::string& why)
    {
        if (m_mode != Mode::Full) return start_over(why);
        withhold("utxo-reorg-beyond-undo", why);
        return false;
    }

    bool rewind_steps(uint32_t& lowest)
    {
        while (true) {
            const uint32_t bh = m_cache->get_best_height();
            const uint256 best = m_cache->get_best_block();
            const auto hh = m_hash_at(bh);
            if (!hh || *hh == best) return true;
            if (m_mode == Mode::Full && bh <= m_assumed.base_height) {
                withhold("utxo-reorg-below-snapshot-base",
                         "best h=" + std::to_string(bh) + " " + best.GetHex() + " left the best chain");
                return false;
            }
            if (m_mode != Mode::Full && bh <= m_first_height)
                return start_over("its first block left the best chain");
            BlockUndo u;
            const bool found = m_db && m_db->get_block_undo(bh, u);
            // A record is written with the connect that makes its block the best.
            // An earlier version of the partial set wrote no name into it: then
            // only the record at the best height of the opening is known to be the
            // best block's. The ones below may be another branch's.
            const bool unnamed = m_mode != Mode::Full && u.block_hash.IsNull() && bh == m_unnamed_undo;
            if (!found || (u.block_hash != best && !unnamed) || !u.restorable()) {
                return no_way_back("no restorable undo record for h=" + std::to_string(bh));
            }
            uint256 prev;
            if (bh - 1 == m_assumed.base_height) {
                prev = m_assumed.base_hash;
            } else {
                BlockUndo pu;
                const bool got = m_db->get_block_undo(bh - 1, pu);
                if (m_mode != Mode::Full && pu.block_hash.IsNull() && m_parent_of)
                    if (const auto up = m_parent_of(best)) pu.block_hash = *up;
                if ((!got && m_mode == Mode::Full) || pu.block_hash.IsNull()) {
                    return no_way_back("no undo record for h=" + std::to_string(bh - 1));
                }
                prev = pu.block_hash;
            }
            // A strict record holds no unknown coin: restore every one, a
            // (value 0, empty script) coin too (VERIFY-S2b section 3). A
            // partial set's record may name coins it never held.
            if (!m_cache->disconnect_from_undo(u, /*every_coin_known=*/m_mode == Mode::Full) ||
                !m_cache->flush(prev, bh - 1)) {
                m_cache->discard_pending();   // the view is the DB's again (S-4)
                withhold("utxo-rewind-failed", "h=" + std::to_string(bh));
                return false;
            }
            m_db->remove_block_undo(bh);
            m_mem_best = bh - 1;
            // Its transactions are counted, and the next blocks may hold them too.
            if (m_check.active && bh <= m_check.last && m_check.is_read(bh)) m_check.again = true;
            ++m_rewinds;
            lowest = bh;
            LOG_WARNING << "[EMB-DASH] UTXO rewind: h=" << bh << " " << best.GetHex().substr(0, 16)
                        << " left the header chain's best; best is now h=" << (bh - 1) << "; its "
                        << u.tx_undos.size() << " non-coinbase tx(s) left the chain (relayed txs are"
                        << " not put back; injects are)";
            if (m_bs.active) restart_fill();
        }
    }

    /// The injects confirmed at `from_height` and above, back into the inject
    /// set through the normal admission gate; each verdict is logged.
    void put_back_injects(uint32_t from_height)
    {
        if (!m_pool) return;
        const auto r = m_pool->readmit_disconnected_injects(from_height);
        if (r.readmitted.empty() && r.refused.empty() && r.not_wanted.empty()) return;
        LOG_WARNING << "[EMB-DASH] UTXO rewind from h=" << from_height << ": " << r.readmitted.size()
                    << " inject(s) the rewound block(s) confirmed are back in the inject set, "
                    << r.refused.size() << " refused, " << r.not_wanted.size()
                    << " left out (not wanted by the inject ledger: expired or pool full)";
        for (const auto& [txid, gate] : r.refused)
            LOG_WARNING << "[EMB-DASH] UTXO rewind: inject " << txid.GetHex().substr(0, 16)
                        << " not re-admitted (" << Mempool::inject_gate_name(gate)
                        << "); resubmit it if it is still wanted";
    }

    void start_fill(uint32_t best_h)
    {
        if (m_bs.active) return;
        m_bs.active = true;
        m_bs.next_height = best_h + 1;
        m_bs.next_request = best_h + 1;
        m_bs.end_height = best_h;
        m_bs.processed = 0;
        m_bs.total = 0;
        m_bs.last_drain_time = now_();
        schedule_stall_tick();
    }

    /// The best moved back (rewind): fill again from best+1, keeping only
    /// bodies above it (each is re-checked against the header chain).
    void restart_fill()
    {
        const uint32_t best_h = m_mode == Mode::Full ? best_height() : next_height() - 1;
        m_bs.next_height = best_h + 1;
        m_bs.next_request = best_h + 1;
        for (auto it = m_bs.buffer.begin(); it != m_bs.buffer.end();)
            it = (it->first <= best_h) ? m_bs.buffer.erase(it) : std::next(it);
        m_dead_sends.clear();
    }

    void fill_step()
    {
        if (!m_bs.active) return;
        service_bootstrap();
        bool drained_any = false;
        while (!m_withheld && m_bs.buffer.count(m_bs.next_height)) {
            auto node = m_bs.buffer.extract(m_bs.next_height);
            auto& [b, bh] = node.mapped();
            const FullConnect res = m_mode == Mode::Full ? connect_full(b, m_bs.next_height, bh)
                                                        : connect_accrual(b, m_bs.next_height, bh);
            if (res == FullConnect::Connected) {
                drained_any = true;
                ++m_bs.next_height;
                ++m_bs.processed;
                m_bs.last_drain_time = now_();
                continue;
            }
            if (res == FullConnect::Dropped) reask(m_bs.next_height);
            break;
        }
        if (m_withheld) {
            m_bs.active = false;
            m_bs.buffer.clear();
            if (m_stall_timer) m_stall_timer->cancel();
            return;
        }
        if (!m_bs.active) {   // the connect made the partial set start over
            reopen_at_tip();
            return;
        }
        if (m_bs.next_request < m_bs.next_height) m_bs.next_request = m_bs.next_height;
        while (m_bs.next_request <= m_bs.end_height
               && (m_bs.next_request - m_bs.next_height) < m_bs.window) {
            // A block the replay brings counts as asked: if it does not come,
            // the stall re-ask fetches it.
            if (!m_bs.buffer.count(m_bs.next_request)
                && (m_mode == Mode::Full || !replay_brings(m_bs.next_height)))
                request_block(m_bs.next_request);
            ++m_bs.next_request;
        }
        static int fill_log = 0;
        if (drained_any && (++fill_log % 50 == 0 || m_bs.next_height > m_bs.end_height)) {
            LOG_INFO << "[EMB-DASH] UTXO " << set_name() << " catch-up: best=" << best_height()
                     << " target=" << m_bs.end_height << " buf=" << m_bs.buffer.size()
                     << " dead=" << m_dead_sends.size();
        }
        if (m_bs.next_height > m_bs.end_height) {
            m_bs.active = false;
            m_dead_sends.clear();
            if (m_stall_timer) m_stall_timer->cancel();
            if (m_mode == Mode::Full || m_bs.processed > 1 || best_height() % 10 == 0)
                LOG_INFO << "[EMB-DASH] UTXO " << set_name() << " set at the tip: best="
                         << best_height() << " " << m_cache->get_best_block().GetHex().substr(0, 16)
                         << " (" << m_bs.processed << " blocks connected this fill)";
        }
        if (drained_any) recompute_fees();
    }

    FullConnect connect_full(const BlockType& block, uint32_t height, const uint256& block_hash)
    {
        if (m_hash_at) {
            const auto hh = m_hash_at(height);
            if (hh && *hh != block_hash) {
                ++m_bad_bodies;
                return FullConnect::Dropped;
            }
        }
        if (block.m_previous_block != m_cache->get_best_block()) {
            if (!rewind_to_best_chain()) return FullConnect::Refused;
            if (m_cache->get_best_height() + 1 != height) return FullConnect::Rewound;
            if (block.m_previous_block != m_cache->get_best_block()) {
                ++m_bad_bodies;
                return FullConnect::Dropped;
            }
        }
        // BIP30, before anything is touched.
        for (size_t t = 0; t < block.m_txs.size(); ++t) {
            const auto& tx = block.m_txs[t];
            const uint256 txid = dash_txid(tx);
            for (uint32_t i = 0; i < static_cast<uint32_t>(tx.vout.size()); ++i) {
                const auto& out = tx.vout[i];
                if (::core::coin::is_unspendable(out.scriptPubKey)) continue;
                if (m_cache->have_coin(Outpoint(txid, i)))
                    return refuse_strict(height, "bad-txns-BIP30",
                                         "txid=" + txid.GetHex() + " vout=" + std::to_string(i) +
                                             " is already a coin");
            }
        }
        UtxoViewCache::StrictRefusal why;
        auto undo = m_cache->connect_block(
            block, height, [](const MutableTransaction& tx) { return dash_txid(tx); },
            block_hash, /*strict=*/true, &why);
        if (!undo)
            return refuse_strict(height, "bad-txns-inputs-missingorspent",
                                 "txid=" + why.txid.GetHex() + " tx=" + std::to_string(why.tx_index) +
                                     " missing=" + why.missing.txid.GetHex() + ":" +
                                     std::to_string(why.missing.index));
        if (m_db) m_db->put_block_undo(height, *undo);
        if (!m_cache->flush(block_hash, height)) {
            m_cache->discard_pending();   // the view is the DB's again (S-4)
            withhold("utxo-flush-failed", "h=" + std::to_string(height));
            return FullConnect::Refused;
        }
        m_cache->prune_undo(height, DASH_MIN_BLOCKS_TO_KEEP);
        if (m_pool) {
            m_pool->remember_confirmed_injects(block, height);   // for a rewind (S-2)
            m_pool->remove_for_block(block);
        }
        ++m_full_connected;
        return FullConnect::Connected;
    }

    /// First refusal at a height: the body is asked again. A second one means
    /// the set is wrong: withhold.
    FullConnect refuse_strict(uint32_t height, const std::string& name, const std::string& detail)
    {
        ++m_strict_refusals;
        LOG_ERROR << "[EMB-DASH] STRICT REFUSAL h=" << height << " " << name << " " << detail;
        if (m_refused_heights.insert(height).second) {
            reask(height);
            return FullConnect::Refused;
        }
        withhold("utxo-strict-refusal", name + " h=" + std::to_string(height) + " " + detail);
        return FullConnect::Refused;
    }

    /// Ask a height of the fill again; it counts as requested, so the refill
    /// does not ask it a second time.
    void reask(uint32_t height)
    {
        request_block(height);
        if (m_bs.active && m_bs.next_request <= height) m_bs.next_request = height + 1;
    }

    void withhold(const std::string& event, const std::string& detail)
    {
        if (m_withheld) return;
        m_withheld = true;
        if (m_mode != Mode::Full) {   // nothing is waited for any more
            m_bs.active = false;
            m_bs.buffer.clear();
            end_check();
            if (m_stall_timer) m_stall_timer->cancel();
        }
        m_withheld_event = event;
        m_withheld_detail = detail;
        m_withheld_reason = event + ": " + detail;
        LOG_ERROR << "[EMB-DASH] UTXO " << set_name() << " set WITHHELD (" << m_withheld_reason
                  << "): the set stops advancing; templates carry no mempool tx until the operator acts";
        if (m_alert) m_alert(event, detail);
    }

    /// Post-connect fee revalidation (main_ltc.cpp:2428): the block's
    /// outputs are now in UTXO and may resolve previously-unknown inputs,
    /// flipping entries fee_known and into the feerate-sorted selection.
    void recompute_fees()
    {
        if (m_pool && m_cache)
            m_pool->recompute_unknown_fees(m_cache.get());
    }

    /// Returns whether the request reached the wire. A dead send is kept on
    /// m_dead_sends for retry_dead_sends(); a live one clears it.
    bool request_block(uint32_t height)
    {
        if (m_request_fn) {
            const bool sent = m_request_fn(height);
            if (sent) m_dead_sends.erase(height);
            else      m_dead_sends.insert(height);
            return sent;
        }
        static bool warned = false;
        if (!warned) {
            warned = true;
            LOG_WARNING << "[EMB-DASH] UTXO bootstrap wants block h=" << height
                        << " but no request seam is wired"
                           " (set_request_block_fn — the E1/E2a live-feed leg);"
                           " relying on inbound delivery only";
        }
        return false;
    }

    /// Re-ask every dead send still inside the outstanding window; drop the
    /// ones already drained or buffered.
    void retry_dead_sends()
    {
        if (m_dead_sends.empty()) return;
        const std::vector<uint32_t> pending(m_dead_sends.begin(),
                                            m_dead_sends.end());
        int recovered = 0;
        for (uint32_t h : pending) {
            if (h < m_bs.next_height || m_bs.buffer.count(h)) {
                m_dead_sends.erase(h);
                continue;
            }
            if (request_block(h)) ++recovered;
        }
        if (recovered > 0)
            LOG_INFO << "[EMB-DASH] Bootstrap: re-sent " << recovered
                     << " request(s) that had died locally, "
                     << m_dead_sends.size() << " still dead";
    }

    /// Long work in stretches is under way.
    bool in_stretches() const { return m_check.sifting || dropping(); }
    bool waits() const { return m_bs.active || ((m_check.active || dropping()) && !m_withheld); }

    void schedule_stall_tick()
    {
        if (!m_stall_timer || !waits()) return;
        m_stall_timer->expires_after(in_stretches() ? PAUSE : m_stall_interval);
        m_stall_timer->async_wait([this](const boost::system::error_code& ec) {
            if (ec || !waits()) return;
            service_bootstrap();
            if (m_mode != Mode::Full) {
                const MempoolChangedOnReturn mempool_changed{*this};
                if (old_rows_gone()) {
                    service_headerless();
                    ask_for_check();
                }
            }
            schedule_stall_tick();
        });
    }

    Clock::time_point now_() const { return m_now_fn ? m_now_fn() : Clock::now(); }

    std::unique_ptr<UtxoViewDB>    m_db;
    std::unique_ptr<UtxoViewCache> m_cache;
    Mempool*                       m_pool{nullptr};
    RequestBlockFn                 m_request_fn;
    BootstrapState                 m_bs;
    // Accrual mode.
    uint32_t                       m_first_height{0};   // the set misses nothing from here on
    uint32_t                       m_mem_best{0};       // best height of an ephemeral set
    uint32_t                       m_header_tip{0};
    bool                           m_reopen{false};     // start over at the next header tip or block
    std::optional<Clock::time_point> m_headerless_since;
    std::atomic<uint32_t>          m_check_left{0};
    uint32_t                       m_unnamed_undo{0};   // see rewind_steps
    std::atomic<bool>              m_filling{false};
    uint64_t                       m_start_overs{0};
    Check                          m_check;
    size_t                         m_check_txs_max{CHECK_TXS_MAX};
    std::set<uint32_t>             m_dead_sends;
    std::function<Clock::time_point()> m_now_fn;
    std::unique_ptr<boost::asio::steady_timer> m_stall_timer;
    std::chrono::milliseconds      m_stall_interval{
        std::chrono::seconds(BootstrapState::STALL_CHECK_SEC)};

    // Full mode.
    std::atomic<Mode>              m_mode{Mode::Accrual};
    ::core::coin::AssumedBase      m_assumed;
    uint32_t                       m_min_base_height{0};
    HashAtFn                       m_hash_at;
    ReplayNextFn                   m_replay_next;
    RequestHashFn                  m_request_hash;
    ParentOfFn                     m_parent_of;
    AlertFn                        m_alert;
    MempoolChangedFn               m_mempool_changed;
    std::atomic<bool>              m_base_verified{false};
    std::atomic<bool>              m_withheld{false};
    std::string                    m_withheld_event, m_withheld_detail;
    std::string                    m_withheld_reason;
    std::set<uint32_t>             m_refused_heights;
    uint64_t                       m_full_connected{0};
    uint64_t                       m_strict_refusals{0};
    uint64_t                       m_bad_bodies{0};
    uint64_t                       m_rewinds{0};
    // The status full_status() hands to any thread (S-1).
    mutable std::mutex             m_status_mutex;
    FullStatus                     m_status;
};

} // namespace coin
} // namespace dash
