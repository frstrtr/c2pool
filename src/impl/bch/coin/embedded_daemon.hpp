// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// bch::coin::EmbeddedDaemon<Config> -- M5: the embedded-daemon ENTRYPOINT
// assembly. After AblaRuntime (9f5050f2) closed the size loop, four front-ends
// existed but nothing OWNED them as one running daemon instance:
//   HeaderChain        -- SPV header store + tip (M3); height source
//   Mempool            -- tx acceptance pool (M4); template input
//   EmbeddedCoinNode   -- in-process getwork() work source (template builder)
//   coin::Node<Config> -- P2P + external-RPC front-end; the full_block source
//                         (derives bch::interfaces::Node) AND the retained
//                         external BCHN-RPC fallback path (init_rpc / m_rpc)
//   AblaRuntime        -- owns AblaTracker + AblaBlockFeed; wires full_block
//                         --> feed --> tracker --> EmbeddedCoinNode budget
//
// This object is that owner: one daemon = one EmbeddedDaemon. It constructs the
// members in the lifetime order the wiring demands, runs the node, and closes
// the ABLA loop via AblaRuntime::wire(). It is the site coin::Node<Config>
// instantiates concretely (config binds here, per node.hpp's deferral note).
//
// EMBEDDED-PRIMARY, EXTERNAL-FALLBACK (v36-master-plan, REQUIRED for every coin)
//   The embedded work source (EmbeddedCoinNode::getwork) is the DEFAULT. The
//   external BCHN-RPC path stays alongside it -- coin::Node::init_rpc() is NOT
//   removed; m_node keeps its NodeRPC. The CoinNode seam (node_iface.hpp) is
//   built embedded-primary with the RPC as the live fallback. Removing the
//   external path would violate the per-coin external_fallback invariant.
//
// COLD START = FLOOR ANCHOR (VM300 pin is the NEXT, operator-gated step).
//   Absent a BCHN-pinned {height,State} captured from VM300 bchn-bch, the ABLA
//   runtime anchors at the activation/floor State -- folding live block sizes
//   forward can only RAISE the budget, never undercut the 32 MB floor. The
//   BCHN pin is a later reanchor() passthrough (AblaRuntime::reanchor), NOT a
//   reconstruction; capturing it touches VM300 read-only and is surfaced to the
//   operator as a [decision-needed] before any read. This assembly is complete
//   and correct WITHOUT the pin; the pin only sharpens the cold-start budget.
//
// LIFETIME (members declared in this exact order so refs bind to live objects):
//   m_chain  before m_embedded (EmbeddedCoinNode HeaderChain&) and m_abla
//            (AblaBlockFeed HeaderChain&) -- both bind to a constructed chain.
//   m_pool   before m_embedded (EmbeddedCoinNode Mempool&).
//   m_embedded, m_node before wire() hands their addresses to m_abla; m_abla's
//            AblaTracker outlives the EmbeddedCoinNode raw pointer it sinks into
//            (the daemon owns all of them for its whole run).
//
// p2pool-merged-v36 SURFACE: NONE. Pure local daemon assembly -- no PoW hash,
// share format, coinbase commitment, AuxPoW, or PPLNS math is touched; getwork
// emits the same coin-agnostic WorkData the sweep already pinned conformant.
// PER-COIN ISOLATION: src/impl/bch/coin/ only; every type is bch-owned.
// Build-INERT / source-only: header-only, no impl_bch CMake registration
// (bch stays skip-green; don't race ci-steward).
// ---------------------------------------------------------------------------

#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <limits>       // std::numeric_limits (found-block RPC-fallback sentinel)
#include <string>
#include <vector>

#include "header_chain.hpp"     // HeaderChain
#include "mempool.hpp"          // Mempool
#include "block_connector.hpp" // BlockConnector (full-block UTXO/mempool reorg path)
#include "template_builder.hpp" // EmbeddedCoinNode
#include "node.hpp"             // coin::Node<Config> (interfaces::Node source)
#include "coin_node.hpp"        // CoinNode (core::coin::ICoinNode seam)
#include "block_broadcast_guard.hpp" // guarded_dual_broadcast + BlockBroadcast
#include "abla_runtime.hpp"     // AblaRuntime (owns tracker + feed)
#include "bchn_anchor_record.hpp" // BchnAnchorRecord (cold-start anchor)
#include "anchored_params.hpp"  // anchored_mainnet_params (mainnet header root)
#include "seed_tier.hpp"        // SeedTier (Option-A embedded peer discovery ladder)
#include "chain_seeds.hpp"      // bch_dns_seeds / bch_fixed_seeds (tier 1 + 2 data)
#include "coin_peer_manager.hpp" // BchCoinPeerManager (--coin-p2p-discover: scored/diverse CoinAddrMan bank)
#include "coin_peer_pool_p2p.hpp" // the coin peer pool (enable_coin_pool)
#include "tx_admission_queue.hpp" // relayed txs wait here for the admission worker
#include "abla_backfill.hpp"    // AblaBackfill (rate-limited anchor -> tip body catch-up)
#include "header_ibd.hpp"       // headers_caught_up (header IBD over)
#include <core/coin/won_block_drain.hpp>    // WonBlockPosts: pool legs still queued at the stop
#include <impl/btc/coin/won_block_hash.hpp>  // the won block's name in those lines

#include <core/log.hpp>
#include <core/timer.hpp>    // core::Timer (dedicated emergency re-arm timer)
#include <core/events.hpp>   // EventDisposable (new_headers subscription handle)
#include <core/uint256.hpp> // uint256S (near-tip checkpoint seed)   // EventDisposable (new_headers subscription handle)
#include <core/pack.hpp>    // pack() (backfill body size)

#include <nlohmann/json.hpp> // ABLA cursor file

#include <algorithm>
#include <array>
#include <condition_variable>
#include <future>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <thread>
#include <tuple>

namespace bch {
namespace coin {

/// Owns and wires one embedded BCH daemon instance. Single-threaded
/// construction from the binary entrypoint; run() then drives the node.
template <typename ConfigType>
class EmbeddedDaemon {
public:
    using config_t = ConfigType;
    /// Service bit of a peer that serves the whole chain (BCHN NODE_NETWORK).
    static constexpr uint64_t NODE_NETWORK = 1;

    /// Cold-start ctor: floor-anchored ABLA at `anchor_height` (safe default
    /// when no VM300 BCHN pin is available yet). `context`/`config` outlive the
    /// daemon (owned by the binary entrypoint, same contract as coin::Node).
    ///
    /// `state_dir` (pool mode) is this network's state directory: the header
    /// chain is stored in <state_dir>/embedded_headers (LevelDB) and the ABLA
    /// cursor in <state_dir>/abla_cursor.json, so a restart resumes where it
    /// stopped. Empty (the default: harness, tests) keeps both in memory.
    EmbeddedDaemon(auto* context, config_t* config, uint32_t anchor_height,
                   bool is_regtest = false, const std::string& state_dir = "")
        : EmbeddedDaemon(context, config, anchor_height, is_regtest,
                         chain_params_for(config, is_regtest), state_dir) {}

    /// Header-chain params of the network: mainnet roots at the BCHN anchor
    /// record (anchored_mainnet_params); testnet3 / testnet4 / regtest at their
    /// genesis.
    static BCHChainParams chain_params_for(const config_t* config, bool is_regtest) {
        if (is_regtest)          return BCHChainParams::regtest();
        if (config->m_testnet4)  return BCHChainParams::testnet4();
        if (config->m_testnet)   return BCHChainParams::testnet();
        return coin::anchored_mainnet_params();
    }

    /// TEST-ONLY: header-chain params a test supplies (e.g. an anchored root
    /// with minable difficulty). Production code never constructs this; the
    /// only production constructor above takes the network's real params.
    struct TestChainParams { BCHChainParams params; };
    EmbeddedDaemon(auto* context, config_t* config, uint32_t anchor_height,
                   const TestChainParams& test, const std::string& state_dir = "")
        : EmbeddedDaemon(context, config, anchor_height, /*is_regtest=*/false,
                         test.params, state_dir) {}

    EmbeddedDaemon(const EmbeddedDaemon&) = delete;
    EmbeddedDaemon& operator=(const EmbeddedDaemon&) = delete;

private:
    EmbeddedDaemon(auto* context, config_t* config, uint32_t anchor_height,
                   bool is_regtest, const BCHChainParams& params,
                   const std::string& state_dir)
        : m_context(context),
          m_config(config),
          m_state_dir(state_dir),
          m_chain(params,
                  state_dir.empty() ? std::string()
                                    : (std::filesystem::path(state_dir) / "embedded_headers").string()),
          m_pool(),
          m_embedded(m_chain, m_pool, config->m_testnet),
          m_node(context, config),
          m_abla(config->m_testnet, anchor_height, m_chain),
          m_connector(m_chain, m_pool) {
        m_regtest = is_regtest;
        m_anchored = params.root_height() != 0;
    }

public:

    /// SHUTDOWN (re-arm spec 2.3): the daemon is a stack object owned by the
    /// binary entrypoint, so teardown IS destruction. Clear the running flag and
    /// cancel the emergency re-arm timer so a pending backed-off ladder
    /// re-resolve cannot fire against a half-destroyed daemon. Without this the
    /// m_running guards in arm_emergency_fallbacks() / the timer handler are
    /// dead code -- the flag would never become false.
    ~EmbeddedDaemon() { stop(); }

    /// Idempotent shutdown: stop arming new emergency re-arms and cancel any
    /// pending one. Safe to call more than once and safe to call before run().
    void stop() {
        m_running = false;
        std::vector<std::future<void>> submits;
        {
            std::lock_guard<std::mutex> lock(m_rpc_submits_mu);
            submits.swap(m_rpc_submits);
        }
        for (auto& f : submits)   // the submitblock workers end first
            if (f.valid())
                f.wait();
        if (m_pool_timer)
            m_pool_timer->stop();
        if (m_pin_timer)
            m_pin_timer->stop();
        m_coin_pool.reset();   // every slot dropped
        stop_admission_worker();   // no delivery is queued after the pool is gone
        if (m_emergency_timer)
            m_emergency_timer->stop();
        if (m_backfill_timer)
            m_backfill_timer->stop();
        if (m_backfill_sub) {
            m_backfill_sub->dispose();
            m_backfill_sub.reset();
        }
        save_abla_cursor(/*force=*/true);
    }

    /// Arm the CoinAddrMan-backed --coin-p2p-discover network-standalone peer
    /// discovery arm. MUST be called BEFORE run()/arm_p2p_no_rpc(): the manager
    /// is constructed + start()ed inside configure_seed_tier(). Default (unset)
    /// keeps the explicit-peer and the additive SeedTier-ladder paths bit-for-bit
    /// unchanged, and the manager is never constructed. Reward-safe: peer
    /// discovery + usage only, no coinbase/PPLNS/payee surface.
    void enable_coin_p2p_discover() { m_coin_p2p_discover = true; }

    /// Coin-network peer pool (call before run()): up to kCoinPoolTargetPeers
    /// outbound coin peers instead of one. The configured --peer is a pin,
    /// dialed first and kept; the peer manager (DNS/fixed/HTTP seeds, and
    /// BCHN getpeerinfo when an RPC is configured) supplies the rest. With
    /// `exclusive` only the pin is dialed.
    /// Pool size: POOL_TARGET_PEERS by default (the found-block broadcast set),
    /// never below POOL_MIN_PEERS.
    static constexpr size_t POOL_TARGET_PEERS = 20;
    static constexpr size_t POOL_MIN_PEERS = 5;
    void set_coin_pool_target(size_t n) { m_pool_target = std::max(n, POOL_MIN_PEERS); }
    void enable_coin_pool(bool exclusive = false) {
        m_pool_mode = true;
        m_pool_exclusive = exclusive;
        if (!exclusive)
            m_coin_p2p_discover = true;
    }
    bool coin_pool_enabled() const { return m_pool_mode; }
    /// The peer manager (discovery) is built at run().
    bool coin_p2p_discover_armed() const { return m_coin_p2p_discover; }
    CoinPeerPool* coin_pool() { return m_coin_pool.get(); }
    /// Tests: the pool's dial and candidates (before the pool starts).
    void set_coin_pool_dial(std::function<std::unique_ptr<PoolPeer>(const NetService&, PoolPeerHooks)> f) {
        m_pool_dial_override = std::move(f);
    }
    void set_coin_pool_candidates(std::function<std::vector<PeerEndpoint>(const std::set<std::string>&)> f) {
        m_pool_candidates_override = std::move(f);
    }
    /// Tests: the pool poll's peer-height step, now.
    void publish_coin_pool_peer_tip() {
        if (m_coin_pool)
            publish_pool_peer_tip();
    }

    /// The scored/diverse CoinAddrMan peer manager, or null when
    /// --coin-p2p-discover was not armed. Surfaced so the pool entrypoint can
    /// feed /api/coin_peers (get_tried_peers) — good-citizen, default-ON.
    BchCoinPeerManager* peer_manager() { return m_peer_mgr.get(); }

    /// Bring the daemon up: start the node front-end (external RPC fallback +
    /// P2P relay) and close the ABLA size loop. After this, full_block events
    /// flow node --> feed --> tracker --> EmbeddedCoinNode dynamic budget, and
    /// EmbeddedCoinNode::getwork() is the live in-process work source.
    void run() {
        init_chain();                 // stored chain, else the network's root (mainnet: the BCHN anchor)
        m_node.run(/*embedded_primary=*/true); // init_rpc(): eager external GBT non-fatal (embedded-primary); RPC fallback retained
        pin_cold_start_anchor();      // operator-APPROVED VM300 anchor (decisions@ 2026-06-18); floor-equivalent
        restore_abla_cursor();        // resume ABLA where the last run stopped (pool mode)
        assemble();                   // network-free seam + ABLA wiring (see below)
        wire_chain_ingest();          // new_headers --> HeaderChain (advances synced height)
        configure_seed_tier();        // populate the tier-1/2/3 seed ladder BEFORE maybe_start_p2p consults it (no network here -- data only)
        const bool p2p_up = maybe_start_p2p(); // arm won-block P2P relay leg + connector re-request sink (gated on configured peer)
        sync_mempool_from_rpc();      // RPC-fallback: BCHN loose-mempool txs never reach embedded P2P -> fill m_pool so populated templates (nTx>1) are built
        LOG_INFO << "[EMB-BCH] embedded daemon up: embedded-primary work source,"
                 << " external BCHN-RPC fallback retained, ABLA loop closed"
                 << " (cold-start anchor pinned @" << BchnAnchorRecord::height << "),"
                 << " P2P relay leg " << (p2p_up ? "LIVE" : "OFF (no peer configured -> RPC-only)") << ".";
    }

    /// Populate the embedded mempool from the external BCHN GBT (RPC-fallback
    /// path). On regtest -- and any RPC-primary deploy -- loose transactions
    /// live in BCHN's mempool and never reach the embedded P2P relay, so the
    /// template builder selects from an empty m_pool and every won block is
    /// coinbase-only (nTx=1). BCHN GBT already returns the CTOR-ordered,
    /// fee-annotated, consensus-valid tx set -- the SAME set NodeRPC::getwork()
    /// consumes for the external-RPC work path -- so we hand those to m_pool and
    /// build_template selects them unchanged. No-op when no external RPC is bound
    /// (a pure embedded-P2P deploy keeps its own relayed mempool).
    /// KNOWN LIMITATION: one-shot at run()-startup; per-tip/periodic refresh is a
    /// tracked production-standup follow-up (fenced, non-blocking for G3a).
    /// p2pool-merged-v36 surface: NONE -- local mempool population only.
    std::size_t sync_mempool_from_rpc() {
        auto* r = m_node.rpc();
        if (!r || !r->configured()) return 0;   // no --rpc-conf -> no RPC fill
        std::size_t added = 0;
        try {
            auto wd = r->getwork();   // GBT-derived; m_txs unpacked, witness-free
            const auto& jtx = (wd.m_data.is_object() && wd.m_data.contains("transactions")
                               && wd.m_data["transactions"].is_array())
                                  ? wd.m_data["transactions"]
                                  : nlohmann::json::array();
            for (std::size_t i = 0; i < wd.m_txs.size(); ++i) {
                MutableTransaction mtx(wd.m_txs[i]);
                // BCHN sent it: noted under the protected key, so the relay
                // quorum (pool mode) counts it eligible.
                if (m_relay_protected)
                    m_pool.note_relay(compute_txid(mtx), *m_relay_protected);
                bool ok = false;
                if (i < jtx.size() && jtx[i].is_object()
                        && jtx[i].contains("fee") && jtx[i]["fee"].is_number()) {
                    // Authoritative per-tx fee from BCHN GBT -> fee_known=true so
                    // get_sorted_txs_with_fees() selects it into the template.
                    ok = m_pool.add_tx_with_known_fee(
                             mtx, static_cast<uint64_t>(jtx[i]["fee"].template get<int64_t>()));
                } else {
                    ok = m_pool.add_tx(mtx);  // no fee field -> UTXO/feeless fallback
                }
                if (ok) ++added;
            }
            LOG_INFO << "[EMB-BCH] mempool RPC-sync: +" << added
                     << " txs from BCHN GBT (m_pool size=" << m_pool.size() << ")";
        } catch (const std::exception& e) {
            LOG_WARNING << "[EMB-BCH] mempool RPC-sync skipped (RPC fallback): "
                        << e.what();
        }
        return added;
    }

    /// READ-ONLY IBD evidence harness entry (drives the --ibd run-loop in
    /// main_bch.cpp). Brings up ONLY the network-free chain + the P2P front-end
    /// pointed at a single BCHN peer (VM300 bchn-bch .110:8333), with the
    /// headers-first ingest subscription (wire_chain_ingest) live, so a REAL
    /// sync advances m_chain past its init() checkpoint and the block-download
    /// window accrues the in_flight / reissue / false_evict counters the harness
    /// reports. Deliberately does NOT call init_rpc(): this is a read-only
    /// header/block pull for evidence, NOT the production daemon -- run() still
    /// owns the external BCHN-RPC fallback (external_fallback invariant intact).
    /// A P2P peer connection issues NO qm/control op, so VM300 stays read-only.
    /// p2pool-merged-v36 surface: NONE (local SPV header state only).
    void start_ibd(const NetService& peer) {
        init_chain();                 // genesis/checkpoint origin; throws when it cannot open
        assemble();                   // ABLA loop + CoinNode seam (network-free)
        wire_chain_ingest();          // new_headers --> HeaderChain (height advance)
        pin_cold_start_anchor();      // operator-approved floor-equivalent anchor
        m_node.start_p2p(peer);       // read-only P2P connect to the BCHN peer
        bind_locator_provider();      // ContinueSync uses HeaderChain back-off locator
    }

    /// NEAR-TIP variant of the read-only IBD harness (UID 1375 follow-up). The
    /// plain --ibd cold-start CANNOT exercise AblaBlockFeed advancement: by
    /// construction the ABLA cursor only moves when full blocks arrive
    /// CONTIGUOUSLY from the anchor (height == cursor+1), and the anchor sits at
    /// BchnAnchorRecord::height (955700) -- only ~100+ blocks below the live
    /// VM300 tip. A genesis-origin sync reaches at most a few ten-thousand
    /// headers in a harness window, all far below the anchor, so every
    /// downloaded block is height <= cursor -> idempotently ignored -> the
    /// cursor never moves (exactly the pre-tip state UID 1375 confirmed).
    ///
    /// This variant seeds the header chain's dynamic checkpoint AT the
    /// operator-approved anchor {height,hash} BEFORE connecting, so the locator
    /// anchors at 955700 and the peer streams ONLY the last handful of headers
    /// to its tip. Their block bodies backfill through the download window and
    /// fold into AblaTracker as REAL serialized sizes -- advancing the cursor
    /// 955700 -> tip, the proof that full_block --> AblaBlockFeed --> AblaTracker
    /// is live on live-network data (UID 1369 acceptance (a): real, not
    /// synthetic). Still strictly read-only: a seeded checkpoint + P2P
    /// header/block pull issues NO qm/control op, VM300 stays read-only. NO
    /// init_rpc() -- the external BCHN-RPC fallback path is run()'s, untouched.
    /// The anchor hash is the SAME static record run() pins (no new VM read).
    /// p2pool-merged-v36 surface: NONE (local SPV + ABLA budget only).
    void start_ibd_near_tip(const NetService& peer) {
        init_chain();                 // genesis/checkpoint origin; throws when it cannot open
        // Seed the header origin at the operator-approved BCHN anchor so the
        // sync covers only anchor -> tip (a handful of blocks), letting the ABLA
        // feed actually fold real block sizes within one harness run.
        m_chain.set_dynamic_checkpoint(
            BchnAnchorRecord::height,
            uint256S(std::string(BchnAnchorRecord::hash)));
        assemble();                   // ABLA loop + CoinNode seam (network-free)
        wire_chain_ingest();          // new_headers --> HeaderChain (height advance)
        pin_cold_start_anchor();      // ABLA anchor @ the SAME height as the seed
        m_node.start_p2p(peer);       // read-only P2P connect to the BCHN peer
        bind_locator_provider();      // ContinueSync uses HeaderChain back-off locator
    }

    /// Open the header chain: the stored one under <state_dir> when given, else
    /// the in-memory genesis/checkpoint origin. A store held by another open is
    /// retried 5 x 2 s, then refused (like LTC's); any other failure (a read
    /// error, a store that cannot be set aside) is refused at once.
    void init_chain() {
        for (int attempt = 1;; ++attempt) {
            if (m_chain.init()) {
                const auto& cp = m_chain.params().fast_start_checkpoint;
                LOG_INFO << "[EMB-BCH] header chain root: height=" << (cp ? cp->height : 0)
                         << (m_anchored ? " (anchor)" : " (genesis)")
                         << ", tip height=" << m_chain.height();
                return;
            }
            if (!m_chain.init_lock_held()) {
                const std::string why = m_chain.stored_chain_verdict();
                throw std::runtime_error("bch::EmbeddedDaemon: the header store under '"
                                         + m_state_dir + "' cannot be used ("
                                         + (why.empty() ? std::string("it cannot be opened or set aside")
                                                        : why)
                                         + ")");
            }
            if (attempt >= 5)
                throw std::runtime_error("bch::EmbeddedDaemon: the header store under '"
                                         + m_state_dir + "' is held by another open: "
                                         + core::LevelDBStore::held_advice());
            LOG_WARNING << "[EMB-BCH] header store held by another open (attempt " << attempt
                        << "/5) -- retrying in 2 s";
            std::this_thread::sleep_for(std::chrono::seconds(2));
        }
    }

    /// Backfill byte cap in KiB/s (--abla-backfill-kbps); 0 turns it off.
    /// Call before run().
    void set_abla_backfill_kbps(uint32_t kbps) { m_backfill.set_rate_kbps(kbps); }
    AblaBackfill& backfill() { return m_backfill; }

    /// Pool-mode body policy, bound on every new P2P transport: the headers
    /// handler queues only wants_tip_body() bodies (front of the window), and
    /// the backfill timer fetches the rest between the ABLA cursor and the tip.
    void bind_body_policy() {
        auto* p2p = m_node.p2p();
        if (!p2p && !m_coin_pool)
            return;
        if (p2p)
            p2p->set_body_filter([this](const uint256& h) { return wants_tip_body(h); });
        m_backfill.reset();   // a new transport: earlier requests died with the old window
        m_pool_backfill_asked.clear();
        if (!m_backfill_sub) {
            std::weak_ptr<char> alive = m_alive;
            m_backfill_sub = m_node.full_block.subscribe([this, alive](const BlockType& b) {
                const uint256 h = block_hash(static_cast<const BlockHeaderType&>(b));
                m_pool_backfill_asked.erase(h);
                if (!m_backfill.is_outstanding(h))
                    return;   // not a backfill body (tip-follow, inv, reorg re-request)
                m_backfill.on_body(h, static_cast<uint64_t>(pack(b).size()));
                // Re-plan after every full_block subscriber (the ABLA feed) ran.
                if (m_context)
                    boost::asio::post(*m_context, [this, alive]() {
                        if (alive.lock() && m_running)
                            backfill_tick();
                    });
            });
        }
        if (!m_backfill_timer && m_context) {
            m_backfill_timer = std::make_unique<core::Timer>(m_context, /*repeat=*/true);
            m_backfill_timer->start(1, [this]() { backfill_tick(); });
        }
    }

    /// Tip-follow policy for a header just learned: its body is wanted when the
    /// header chain is synced (tip time), the header is the best chain's block
    /// at its height, it is within MAX_HEADERS_BEHIND of this node's own header
    /// tip, and it is above the ABLA cursor (after a reorg repair). No
    /// peer-reported height is read. Never a body at or below the cursor, so
    /// never one at or below the anchor; older bodies are the backfill's.
    bool wants_tip_body(const uint256& hash) {
        m_abla.feed().reconcile();
        const auto e = m_chain.get_header(hash);
        if (!e)
            return false;
        const auto best = m_chain.get_header_by_height(e->height);
        if (!best || best->block_hash != hash)
            return false;
        if (!m_chain.is_synced())
            return false;
        const uint32_t tip = m_chain.height();
        if (e->height + AblaBackfill::MAX_HEADERS_BEHIND < tip)
            return false;
        return e->height > m_abla.tracker().cursor_height();
    }

    /// Header IBD is over (coin::headers_caught_up over this chain, now).
    bool headers_caught_up() const {
        return coin::headers_caught_up(m_chain, static_cast<int64_t>(std::time(nullptr)));
    }

    /// The backfill heights due now (see AblaBackfill::plan).
    std::vector<uint32_t> backfill_plan(uint64_t now, bool caught_up) {
        auto* p2p = m_node.p2p();
        return m_backfill.plan(now, caught_up, m_chain.height(),
                               m_abla.tracker().cursor_height(),
                               [this](uint32_t h) { return m_abla.feed().has_pending(h); },
                               [this, p2p](const uint256& h) {
                                   if (m_coin_pool)
                                       return m_pool_backfill_asked.count(h) > 0;
                                   return p2p && p2p->is_block_pending(h);
                               });
    }

    /// The top heights (within MAX_HEADERS_BEHIND of the tip) above the cursor
    /// that are not held: their bodies go on the tip-follow lane.
    std::vector<uint256> tip_sweep() {
        std::vector<uint256> out;
        const uint32_t tip = m_chain.height();
        const uint32_t cursor = m_abla.tracker().cursor_height();
        const uint32_t lo = tip > AblaBackfill::MAX_HEADERS_BEHIND
                                ? tip - AblaBackfill::MAX_HEADERS_BEHIND + 1 : 1;
        for (uint32_t h = std::max(lo, cursor + 1); h <= tip && h > cursor; ++h) {
            if (m_abla.feed().has_pending(h))
                continue;
            if (const auto e = m_chain.get_header_by_height(h))
                out.push_back(e->block_hash);
        }
        return out;
    }

    /// One backfill round (1 s timer, and after each backfill body): repair the
    /// ABLA cursor after a reorg, floor-pin ABLA on a network without an anchor
    /// record once header IBD is over, hand the next backfill bodies to the
    /// download window, and save the cursor.
    void backfill_tick() {
        auto* p2p = m_node.p2p();
        m_abla.feed().reconcile();
        const uint64_t now = now_ms();
        const bool caught_up = headers_caught_up();
        if (!m_anchored && !m_regtest && !m_abla_floor_pinned && caught_up) {
            if (const auto t = m_chain.tip()) {
                const abla::Config cfg = m_config->m_testnet ? abla::testnet_config()
                                                             : abla::mainnet_config();
                m_abla.pin_base_anchor(t->height, t->block_hash, abla::State(cfg, 0));
                m_abla_floor_pinned = true;
                LOG_INFO << "[EMB-BCH] ABLA floor-pinned at the caught-up tip height="
                         << t->height << " (no anchor record for this network).";
            }
        }
        if (m_coin_pool)
            pool_backfill_round(now, caught_up);
        else if (p2p && p2p->is_handshake_complete())
            backfill_round(now, caught_up, p2p->peer_services());
        log_backfill_progress(now);
        save_abla_cursor(/*force=*/false);
    }

    /// One request round on the current P2P transport (backfill_tick's body
    /// once the handshake is done): the top heights on the tip-follow lane once
    /// header IBD is over, then the next backfill bodies, only from a peer that
    /// serves the whole chain (NODE_NETWORK in `peer_services`).
    void backfill_round(uint64_t now, bool caught_up, uint64_t peer_services) {
        auto* p2p = m_node.p2p();
        if (!p2p)
            return;
        if (caught_up && m_chain.is_synced())
            p2p->request_tip_bodies(tip_sweep());   // tip-follow lane, deduped
        if ((peer_services & NODE_NETWORK) == 0)
            return;
        std::vector<uint256> hashes;
        for (uint32_t h : backfill_plan(now, caught_up)) {
            const auto e = m_chain.get_header_by_height(h);
            if (!e)
                continue;
            hashes.push_back(e->block_hash);
            m_backfill.on_requested(h, e->block_hash);
        }
        p2p->request_backfill_bodies(hashes);
    }

    /// A NODE_NETWORK_LIMITED peer serves the last 288 blocks (BIP159). A
    /// body deeper than that below the header tip is asked only of a peer
    /// that serves the whole chain (NODE_NETWORK); the others of any peer.
    static constexpr uint32_t LIMITED_PEER_BLOCKS = 288;
    void pool_fetch_bodies(const std::vector<uint256>& hashes) {
        if (!m_coin_pool || hashes.empty())
            return;
        const auto tip = m_chain.tip();
        const uint32_t tip_height = tip ? tip->height : 0;
        std::vector<uint256> recent, deep;
        for (const auto& h : hashes) {
            const auto e = m_chain.get_header(h);
            (e && e->height + LIMITED_PEER_BLOCKS < tip_height ? deep : recent).push_back(h);
        }
        if (!recent.empty())
            m_coin_pool->fetch_bodies(recent);
        if (!deep.empty())
            m_coin_pool->fetch_bodies(deep, [](const btc::coin::PoolPeer& p) {
                return (p.services() & NODE_NETWORK) != 0;
            });
    }

    /// Pool mode: the top bodies not yet held, then the next backfill bodies,
    /// are asked through the pool (fetch_bodies: tracked, re-asked of another
    /// peer, delivered through full_block). A backfill body counts as in
    /// flight for POOL_BACKFILL_ASK_MS after its ask.
    static constexpr uint64_t POOL_BACKFILL_ASK_MS = 90000;
    void pool_backfill_round(uint64_t now, bool caught_up) {
        if (!m_coin_pool || m_coin_pool->live_count() == 0)
            return;
        if (caught_up && m_chain.is_synced())
            pool_fetch_bodies(tip_sweep());
        for (auto it = m_pool_backfill_asked.begin(); it != m_pool_backfill_asked.end();)
            it = now - it->second >= POOL_BACKFILL_ASK_MS ? m_pool_backfill_asked.erase(it)
                                                          : std::next(it);
        std::vector<uint256> hashes;
        for (uint32_t h : backfill_plan(now, caught_up)) {
            const auto e = m_chain.get_header_by_height(h);
            if (!e)
                continue;
            hashes.push_back(e->block_hash);
            m_backfill.on_requested(h, e->block_hash);
            m_pool_backfill_asked[e->block_hash] = now;
        }
        pool_fetch_bodies(hashes);
    }

    /// Unix-epoch-independent monotonic milliseconds (the backfill bucket clock).
    static uint64_t monotonic_ms() { return now_ms(); }

    /// <state_dir>/abla_cursor.json, or empty when the daemon keeps no state.
    std::string abla_cursor_path() const {
        if (m_state_dir.empty())
            return {};
        return (std::filesystem::path(m_state_dir) / "abla_cursor.json").string();
    }

    /// Resume ABLA at the cursor the last run saved, when that block is still
    /// the stored best chain's block at its height (and, on mainnet, not below
    /// the anchor). Returns false (the record pin stays) otherwise.
    bool restore_abla_cursor() {
        const std::string path = abla_cursor_path();
        if (path.empty())
            return false;
        std::ifstream f(path);
        if (!f)
            return false;
        try {
            const nlohmann::json j = nlohmann::json::parse(f);
            const uint32_t h = j.at("height").get<uint32_t>();
            uint256 hash;
            hash.SetHex(j.at("hash").get<std::string>());
            const abla::State st = abla::State::FromTuple(std::make_tuple(
                j.at("block_size").get<uint64_t>(),
                j.at("control_block_size").get<uint64_t>(),
                j.at("elastic_buffer_size").get<uint64_t>()));
            const auto best = m_chain.get_header_by_height(h);
            if (hash.IsNull() || !best || best->block_hash != hash
                    || (m_anchored && h < m_chain.params().root_height())) {
                LOG_INFO << "[EMB-BCH] ABLA cursor file " << path << " (height=" << h
                         << ") is not on the stored best chain -- ignored.";
                return false;
            }
            if (!abla_state_in_bounds(st)) {
                LOG_WARNING << "[EMB-BCH] ABLA cursor file " << path << " (height=" << h
                            << ") holds a State outside the ABLA bounds -- ignored.";
                return false;
            }
            if (m_anchored) {
                m_abla.tracker().reanchor(h, hash, st);   // the base stays the record
            } else {
                m_abla.pin_base_anchor(h, hash, st);
                m_abla_floor_pinned = true;
            }
            m_saved_height = h;
            m_saved_hash = hash;
            LOG_INFO << "[EMB-BCH] ABLA cursor restored at height=" << h
                     << " budget=" << m_abla.tracker().budget_for_tip(h) << ".";
            return true;
        } catch (const std::exception& e) {
            LOG_WARNING << "[EMB-BCH] ABLA cursor file " << path << " unreadable ("
                        << e.what() << ") -- ignored.";
            return false;
        }
    }

    /// A State is in bounds when control and elastic sizes lie within the
    /// network's ABLA Config [epsilon0, epsilonMax] and [beta0, betaMax].
    bool abla_state_in_bounds(const abla::State& st) const {
        const abla::Config cfg = m_config->m_testnet ? abla::testnet_config()
                                                     : abla::mainnet_config();
        const uint64_t c = st.GetControlBlockSize();
        const uint64_t e = st.GetElasticBufferSize();
        return c >= cfg.epsilon0 && c <= cfg.epsilonMax && e >= cfg.beta0 && e <= cfg.betaMax;
    }

    /// Write the ABLA cursor (at most every 10 s unless `force`), atomically.
    void save_abla_cursor(bool force) {
        const std::string path = abla_cursor_path();
        if (path.empty())
            return;
        const AblaTracker& t = m_abla.tracker();
        if (t.is_stale() || t.cursor_hash().IsNull())
            return;
        if (t.cursor_height() == m_saved_height && t.cursor_hash() == m_saved_hash)
            return;
        const uint64_t now = now_ms();
        if (!force && now < m_last_save_ms + 10000)
            return;
        const auto [bs, cs, es] = t.cursor_state().ToTuple();
        const nlohmann::json j = {
            {"height", t.cursor_height()},
            {"hash", t.cursor_hash().GetHex()},
            {"block_size", bs},
            {"control_block_size", cs},
            {"elastic_buffer_size", es},
        };
        const std::string tmp = path + ".tmp";
        {
            std::ofstream o(tmp, std::ios::trunc);
            o << j.dump();
            if (!o) {
                LOG_WARNING << "[EMB-BCH] ABLA cursor: cannot write " << tmp;
                return;
            }
        }
        std::error_code ec;
        std::filesystem::rename(tmp, path, ec);
        if (ec) {
            LOG_WARNING << "[EMB-BCH] ABLA cursor: cannot replace " << path << ": " << ec.message();
            return;
        }
        m_saved_height = t.cursor_height();
        m_saved_hash = t.cursor_hash();
        m_last_save_ms = now;
    }

    /// True once the BCHN peer handshake (version/verack) has completed, so the
    /// first locator-anchored getheaders can be issued.
    bool ibd_handshake_ready() {
        return m_node.has_p2p() && m_node.p2p()->is_handshake_complete();
    }

    /// Kick the first headers-first getheaders from our current locator
    /// (genesis/checkpoint). The peer streams its chain forward and the
    /// p2p_node ContinueSync follow-up self-drives the rest of IBD; block
    /// bodies backfill through the bounded download window. Caller issues this
    /// once, after ibd_handshake_ready() turns true.
    void ibd_kick_sync() {
        m_node.send_getheaders(70016, m_chain.get_locator(), uint256::ZERO);
    }

    /// Arm the handshake-gated header-sync self-start on the harness P2P node
    /// (the same enable as the production maybe_start_p2p path). With this set,
    /// the verack handler self-issues the initial getheaders -- the --ibd
    /// harness needs NO ibd_kick_sync() poll. Call after start_ibd*/start_p2p.
    void arm_auto_getheaders() {
        if (auto* p2p = m_node.p2p())
            p2p->enable_auto_getheaders();
    }

    /// NETWORK-FREE assembly of the in-process daemon graph: close the ABLA
    /// size loop (full_block --> feed --> tracker --> EmbeddedCoinNode budget)
    /// and build the CoinNode seam (core::coin::ICoinNode) embedded-primary.
    /// Split out of run() so the embedded cluster can be assembled and verified
    /// against the REAL EmbeddedCoinNode without bringing up the external
    /// BCHN-RPC / P2P front-end (run() = m_node.run() THEN assemble()).
    ///
    /// The seam binds &m_embedded (always-live, primary) + m_node.rpc() (the
    /// external FALLBACK sink). When assemble() runs BEFORE run(), m_node.rpc()
    /// is still null -> the seam is embedded-primary with the fallback absent,
    /// which is the correct offline contract; run() calls assemble() AFTER
    /// init_rpc() so production binds the live RPC fallback. Idempotent: guarded
    /// on m_coin_node so a second call (e.g. assemble()-then-run()) is a no-op.
    /// p2pool-merged-v36 surface: NONE -- pure local wiring, no PoW/share/
    /// coinbase/PPLNS/WorkData-shape change.
    void assemble() {
        if (m_coin_node)
            return;                   // already assembled; idempotent no-op
        m_coin_node = std::make_unique<CoinNode>(&m_embedded, m_node.rpc());

        // Drive the full-block UTXO/mempool reorg-reconciliation path and wire its
        // deep-reorg re-request sink to the P2P block-download window: a reorg
        // deeper than the connector's remembered-block ring re-getdata's the
        // missing new-branch bodies through the bounded/deduping IBD window
        // instead of stranding the UTXO view at the fork. m_node.p2p() is null
        // until start_p2p(), so the sink no-ops safely when assemble() runs
        // network-free. attach() subscribes the connector to full_block (the
        // m_coin_node guard above makes this run exactly once).
        m_connector.set_block_requester(
            [this](const std::vector<uint256>& hashes) {
                if (m_coin_pool) {
                    // Called from inside a full_block delivery: the pool is
                    // asked after that delivery returns.
                    if (!m_context) {
                        pool_fetch_bodies(hashes);
                        return;
                    }
                    std::weak_ptr<char> alive = m_alive;
                    boost::asio::post(*m_context, [this, alive, hashes]() {
                        if (alive.lock() && m_coin_pool)
                            pool_fetch_bodies(hashes);
                    });
                } else if (auto* p2p = m_node.p2p())
                    p2p->request_block_downloads(hashes);
            });
        m_connector.attach(m_node);
        // The ABLA feed subscribes AFTER the connector: full_block slots run in
        // subscription order, and the connector indexes a body's header
        // (add_header) when the body arrived before it (inv / unsolicited), so
        // the feed can fold that body instead of the backfill fetching it again.
        m_abla.wire(m_node, m_embedded);
    }

    /// Wire NodeP2P's IBD getheaders continuation to the authoritative
    /// HeaderChain locator (exponential back-off from the tip). Without this the
    /// ContinueSync follow-up falls back to a single-hash locator anchored at
    /// the last learned header, which a peer cannot anchor if that header is on
    /// a minority fork -- IBD then stalls silently. m_chain has already ingested
    /// each batch (wire_chain_ingest) before ContinueSync fires, so get_locator()
    /// reflects the just-learned tip. Call AFTER start_p2p (the p2p object must
    /// exist). p2pool-merged-v36 surface: NONE (local SPV wire-sync only).
    void bind_locator_provider() {
        if (auto* p2p = m_node.p2p())
            p2p->set_locator_provider([this]{ return m_chain.get_locator(); });
    }

    /// Bring up the embedded BCH P2P transport against the configured peer
    /// (coin()->m_p2p.address) when one is set, then bind the HeaderChain
    /// locator provider so any IBD continuation anchors at the learned tip.
    /// Returns true if the transport was started, false when no peer is
    /// configured (port == 0) -- in which case the daemon stays strictly
    /// RPC-only (offline/no-peer contract preserved).
    ///
    /// Closes the won-block P2P-leg gap: broadcast_won_block submit_block_p2p*
    /// calls no-op while m_node.p2p() is null, so EVERY won block degraded to
    /// the RPC-only submitblock leg; likewise the BlockConnector
    /// request_block_downloads re-request sink (wired in assemble) stayed
    /// dormant with no download window to issue getdata on. Both go live the
    /// instant the transport exists. The external BCHN-RPC fallback (init_rpc,
    /// already brought up by run) is untouched -- this only ADDS the P2P leg.
    /// A P2P connect issues no qm/control op, so VM300 bchn-bch stays read-only.
    /// p2pool-merged-v36 surface: NONE (transport wiring only -- no PoW/share/
    /// coinbase/PPLNS/WorkData-shape change).
    bool maybe_start_p2p() {
        if (m_pool_mode)
            return start_coin_pool();
        const auto& peer = m_config->coin()->m_p2p.address;
        if (peer.port() == 0) {
            // --coin-p2p-discover (BCH FIX-2): the scored/group-diverse
            // CoinAddrMan network-standalone arm takes precedence over the
            // additive SeedTier ladder when armed. It dials from the manager's
            // scored working set, harvests addr into the persistent bank, and
            // scores dial-failure vs post-handshake-drop (#940). The manager is
            // null unless enable_coin_p2p_discover() ran before run(), so the
            // SeedTier / RPC-only defaults below are bit-for-bit unchanged.
            if (m_peer_mgr)
                return start_managed_discovery();
            // No EXPLICIT peer configured. ADDITIVE Option-A discovery: consult
            // the SeedTier ladder (DNS tier-1 -> fixed tier-2 -> HTTP-peer
            // tier-3) ONLY under should_run_ladder() -- i.e. only when no
            // explicit peer is set AND at least one tier is populated (run()
            // populates them via configure_seed_tier(); an offline caller that
            // never configured seeds keeps has_seeds()==false, so this stays the
            // exact no-op RPC-only path it was before). The explicit-peer arm
            // below ALWAYS bypasses this gate, so the reward-safe configured-peer
            // default is bit-for-bit unchanged.
            if (!SeedTier::should_run_ladder(peer.port(), m_seed_tier.has_seeds()))
                return false;             // no seeds -> RPC-only, exactly as before
            if (!m_context)
                return false;             // no io_context to resolve on -> RPC-only
            m_seed_tier.resolve_candidates(*m_context,
                [this](std::vector<NetService> candidates) {
                    if (candidates.empty()) {
                        LOG_WARNING << "[EMB-BCH] SeedTier ladder resolved 0 "
                                       "candidates -> staying RPC-only.";
                        return;
                    }
                    // resolve_candidates() already ran build_ladder() to order +
                    // dedup the tiers ([dns-or-fixed] then http). Seed the walk
                    // cursor with the ORDERED list, dial the front, then install
                    // the tail-walk provider so peer loss advances to the next
                    // candidate (and re-arms when the ladder is exhausted) instead
                    // of re-dialing the dead front forever.
                    m_walk.rearm(candidates);
                    bool wrapped = false;
                    const NetService dial = m_walk.next(wrapped);
                    start_discovered_p2p(dial);
                    if (auto* p2p = m_node.p2p()) {
                        p2p->set_next_target_provider(
                            [this]() { return next_discovery_target(); });
                        // Recovery signal (spec 2.3): a connected peer resets the
                        // emergency backoff so the next drop escalates from base.
                        p2p->set_peer_connected_callback(
                            [this]() { clear_emergency_state(); });
                    }
                    LOG_INFO << "[EMB-BCH] SeedTier ladder dial -> "
                             << dial.to_string() << " (" << candidates.size()
                             << " candidate(s), tail-walk + emergency re-arm armed)";
                });
            return true;                  // ladder armed (async dial on resolution)
        }
        m_node.start_p2p(peer);           // embedded BCHN P2P relay/IBD transport (EXPLICIT peer -- unchanged)
        bind_locator_provider();          // HeaderChain back-off locator for ContinueSync
        bind_body_policy();               // tip-follow + rate-limited ABLA backfill
        if (auto* p2p = m_node.p2p())     // self-start IBD: kick getheaders at handshake
            p2p->enable_auto_getheaders();
        return true;
    }

    /// PRODUCTION-FIDELITY read-only arming for the --with-peer-verify harness.
    /// Runs run()'s EXACT bring-up sequence MINUS m_node.run() (init_rpc): the
    /// external BCHN-RPC fallback is deliberately NOT brought up so the harness
    /// exercises ONLY the embedded P2P leg #231 wired, and drives the REAL
    /// maybe_start_p2p() through its configured-peer gate -- the method under
    /// test. Returns what maybe_start_p2p() returned (true => the won-block P2P
    /// relay leg + the BlockConnector deep-reorg re-request sink are both LIVE).
    /// After this returns true broadcast_route() reports "p2p": the won-block
    /// dispatcher now takes the embedded P2P relay, not the RPC-only
    /// degradation #231 closed. Strictly read-only vs VM300 (start_p2p connects
    /// + getheaders; no qm/control op, no init_rpc). The caller must have set
    /// the configured peer (config->coin()->m_p2p.address) BEFORE calling, just
    /// as a YAML load would for the production run(). p2pool-merged-v36 surface:
    /// NONE (transport wiring only -- no PoW/share/coinbase/PPLNS change).
    bool arm_p2p_no_rpc() {
        init_chain();                 // stored chain, else the network's root (network-free)
        pin_cold_start_anchor();      // operator-approved floor-equivalent anchor
        restore_abla_cursor();        // same resume as run()
        assemble();                   // ABLA loop + CoinNode seam + connector sink
        wire_chain_ingest();          // new_headers --> HeaderChain (height advance)
        return maybe_start_p2p();     // the #231 method under test (configured-peer gate)
    }

    /// Drive the authoritative HeaderChain from the live P2P header stream.
    /// The P2P front-end (NodeP2P) parses `headers` messages and fires
    /// new_headers; until this subscription existed NOTHING advanced m_chain
    /// during a sync (the handler only queued block-body downloads), so the
    /// synced height stayed pinned at the init() checkpoint. Here we feed every
    /// received batch into m_chain.add_headers() -- headers-first IBD: the tip
    /// tracks the peer as batches stream, block bodies backfill via the
    /// block-download window. The peer's advertised tip is propagated first
    /// (display / sync progress only). Idempotent (guarded).
    /// p2pool-merged-v36 surface: NONE -- local SPV header state only (no
    /// PoW/share/coinbase/PPLNS/WorkData-shape change).
    void wire_chain_ingest() {
        if (m_headers_sub)
            return;                   // already wired; idempotent no-op
        m_headers_sub = m_node.new_headers.subscribe(
            [this](const std::vector<BlockHeaderType>& headers) {
                if (auto* p2p = m_node.p2p()) {
                    const uint32_t peer_tip = p2p->peer_start_height();
                    if (peer_tip > 0)
                        m_chain.set_peer_tip_height(peer_tip);
                }
                m_chain.add_headers(headers);
            });
    }

    // Read-only IBD evidence for the --ibd run-loop: synced height vs the peer's
    // advertised tip, plus the block-download window stall counters. All derived
    // from live members; valid once run()/start_p2p() has connected a peer.
    uint32_t ibd_synced_height() { return m_chain.height(); }
    uint32_t ibd_peer_tip() {
        return m_node.has_p2p() ? m_node.p2p()->peer_start_height() : 0;
    }
    std::size_t ibd_reissue_count() {
        return m_node.has_p2p() ? m_node.p2p()->ibd_reissue_count() : 0;
    }
    std::size_t ibd_false_evict_count() {
        return m_node.has_p2p() ? m_node.p2p()->ibd_false_evict_count() : 0;
    }
    std::size_t ibd_in_flight() {
        return m_node.has_p2p() ? m_node.p2p()->ibd_in_flight() : 0;
    }

    /// Live ABLA size-feed evidence for the --ibd harness: the dynamic block-size
    /// budget the feed has folded from the REAL blocks streamed off the peer
    /// (VM300 bchn-bch), anchored at the cursor the feed has advanced to. The
    /// budget sits at the 32 MB safe floor until the feed has folded blocks
    /// CONTIGUOUSLY from the cursor; the cursor trails ibd_synced_height by design
    /// (headers-first: headers race ahead, block bodies backfill through the
    /// download window, and ONLY a folded full block advances this cursor). A
    /// moving cursor here is the proof that full_block --> AblaBlockFeed -->
    /// AblaTracker is live on real network data, not merely the cold-start anchor.
    /// Read-only; no p2pool-merged-v36 surface (local ABLA budget only).
    uint64_t ibd_abla_budget() {
        return m_abla.tracker().budget_for_tip(m_abla.tracker().cursor_height());
    }
    uint32_t ibd_abla_cursor() { return m_abla.tracker().cursor_height(); }

    /// Apply a BCHN-pinned {height, State} captured from VM300 bchn-bch. This
    /// is the operator-gated reanchor step -- call ONLY after the read is
    /// approved; until then the floor anchor is correct and never-undercut.
    void apply_bchn_anchor(uint32_t height, abla::State state) {
        m_abla.reanchor(height, state);
    }

    /// Pin the operator-APPROVED VM300 BCHN cold-start anchor. decisions@
    /// 2026-06-18 flipped this dry-run -> live (floor-equivalent): the recorded
    /// control state @955700 is still at the 32 MB floor, so pinning changes NO
    /// ABLA budget vs the cold-start floor -- it only fixes the height/chainwork
    /// origin so a future SPV cold-start can trust the recorded header instead
    /// of climbing from genesis. The moment a future capture is ABOVE floor this
    /// path RAISES the budget to the real recorded limit (never undercuts). The
    /// static record is read here; VM300 stays read-only (no qm op). Zero
    /// p2pool-merged-v36 surface (ABLA is BCH embedded-internal).
    void pin_cold_start_anchor() {
        using Rec = BchnAnchorRecord;
        if (m_regtest) {
            // Regtest has no mainnet/testnet BCHN anchor; the @955700 record is
            // meaningless here. ABLA stays at its floor anchor; the chain syncs
            // from the regtest genesis. Skipping the pin keeps regtest correct.
            LOG_INFO << "[EMB-BCH] cold-start anchor SKIPPED (regtest: floor ABLA, genesis-rooted chain).";
            return;
        }
        if (!m_anchored) {
            // testnet/testnet4 have no record: ABLA stays at the floor (always
            // consensus-safe) and is pinned, floor-equivalent, at the first
            // caught-up header tip (see backfill_tick).
            LOG_INFO << "[EMB-BCH] cold-start anchor SKIPPED (no record for this network:"
                     << " floor ABLA, pinned at the first caught-up tip).";
            return;
        }
        // The ABLA anchor is the header chain's root: the record's State when
        // the root is the record, else the floor State.
        const auto& cp = *m_chain.params().fast_start_checkpoint;
        const bool is_record = cp.height == Rec::height
                            && cp.hash == uint256S(std::string(Rec::hash));
        const abla::Config cfg = m_config->m_testnet ? abla::testnet_config()
                                                     : abla::mainnet_config();
        m_abla.pin_base_anchor(cp.height, cp.hash,
                               is_record ? Rec::state(false) : abla::State(cfg, 0));
        const uint64_t pinned = m_abla.tracker().budget_for_tip(cp.height);
        if (Rec::is_floor())
            LOG_INFO << "[EMB-BCH] cold-start anchor PINNED (operator-approved):"
                     << " height=" << cp.height << " budget=" << pinned
                     << " (32 MB floor-equivalent; provenance hash=" << Rec::hash << ").";
        else
            LOG_WARNING << "[EMB-BCH] cold-start anchor PINNED above floor:"
                        << " height=" << cp.height << " budget=" << pinned << ".";
    }

    /// DRY RUN of the cold-start reanchor: read the STATIC VM300 anchor record
    /// (BchnAnchorRecord -- captured once, read-only; the live VM is never
    /// touched here) and LOG exactly what apply_bchn_anchor() WOULD pin, with
    /// no mutation of the running ABLA state. This is the cold-start path
    /// wiring: origin is the recorded {height,hash,chainwork,time} anchor, NOT
    /// genesis; the AblaRuntime replay stays pinned to the 32 MB safe floor
    /// whenever the recorded control state is still at floor (the 955700
    /// capture is). The real reanchor stays operator-gated -- this only proves
    /// the wiring and surfaces a non-floor budget the moment a capture shows one.
    void dry_run_bchn_anchor() const {
        using Rec = BchnAnchorRecord;
        const abla::State rec_state = Rec::state(m_config->m_testnet);
        const uint64_t rec_limit = rec_state.GetBlockSizeLimit();
        LOG_INFO << "[EMB-BCH] cold-start anchor DRY RUN (record-only, VM300 untouched):"
                 << " height=" << Rec::height
                 << " hash=" << Rec::hash
                 << " chainwork=" << Rec::chainwork
                 << " time=" << Rec::time
                 << " -> ABLA limit=" << rec_limit
                 << " (control=" << rec_state.GetControlBlockSize()
                 << " elastic=" << rec_state.GetElasticBufferSize() << ").";
        if (Rec::is_floor()) {
            LOG_INFO << "[EMB-BCH] recorded ABLA control state == 32 MB floor;"
                     << " pinning is a no-op vs cold-start floor (provenance only)."
                     << " apply_bchn_anchor() remains operator-gated.";
        } else {
            LOG_WARNING << "[EMB-BCH] recorded ABLA control state is ABOVE floor"
                        << " (limit=" << rec_limit << "); apply_bchn_anchor("
                        << Rec::height << ", state) would RAISE the cold-start"
                        << " budget. Operator gate required before pinning.";
        }
    }

    // Accessors for the CoinNode seam cluster (embedded-primary + RPC fallback)
    // and for tests; the daemon retains ownership.
    EmbeddedCoinNode&   embedded()       { return m_embedded; }
    Node<config_t>&     node()           { return m_node; }
    /// The CoinNode seam handed to the pool/web_server (core::coin::ICoinNode).
    /// Valid only after run() has built it. Embedded-primary + external-RPC
    /// fallback; the daemon owns it for its whole run.
    CoinNode&           coin_node()      { return *m_coin_node; }
    bool                seam_ready() const { return m_coin_node != nullptr; }
    AblaRuntime&        abla()           { return m_abla; }
    BlockConnector&     connector()      { return m_connector; }
    HeaderChain&        chain()          { return m_chain; }
    Mempool&            mempool()        { return m_pool; }
    bool                is_wired() const { return m_abla.is_wired(); }

    /// Found-block confirmation depth via the external BCHN-RPC fallback
    /// (getblockheader "confirmations"). Returns INT_MIN when no external RPC is
    /// live (embedded-only arm) so the caller falls through to the header-chain
    /// verdict. TELEMETRY ONLY -- the dashboard found-block verifier's fallback
    /// arm (#995 BCH arm); never a consensus or broadcast gate. Read-only vs
    /// VM300 (a getblockheader query issues no qm/control op).
    int rpc_block_confirmations(const uint256& block_hash)
    {
        NodeRPC* r = m_node.rpc();
        if (!r) return std::numeric_limits<int>::min();
        try {
            nlohmann::json j = r->getblockheader(block_hash, /*verbose=*/true);
            if (j.contains("confirmations") && j["confirmations"].is_number())
                return j["confirmations"].get<int>();
        } catch (...) { /* unreachable / unknown -> pending */ }
        return std::numeric_limits<int>::min();
    }

    // BlockBroadcast result type + the guarded dual-path dispatch live in
    // block_broadcast_guard.hpp (shared single source of guard truth; the
    // throw-injection KATs exercise the same helper).

    /// Fire a won block down BOTH broadcast paths. `block_bytes` is the
    /// pre-serialized (header || tx_count || coinbase || tx_data) blob the
    /// embedded P2P broadcaster relays; `block_hex` is the same block hex for
    /// the external submitblock fallback. BCH is SHA256d standalone parent --
    /// no merged-coinbase leg. Read-only vs VM300 (a block relay/submit issues
    /// no qm/control op). Zero p2pool-merged-v36 surface (block dispatch, not
    /// share/PPLNS/coinbase bytes). This is the sink the pool node wires its
    /// tracker().m_on_block_found to so an in-operation win emits immediately.
    BlockBroadcast broadcast_won_block(const std::vector<unsigned char>& block_bytes,
                                       const std::string& block_hex)
    {
        if (m_coin_pool)
            return broadcast_won_block_pool(block_bytes, block_hex);
        // Each leg is independently guarded via guarded_dual_broadcast so a
        // throwing embedded-P2P relay can never propagate out and skip the
        // always-fire submitblock fallback (silent won-block drop + runtime
        // removal of the external-daemon fallback). A throwing RPC submit =
        // no-ack that never masks a P2P win. Same contract as NMC #468.
        // The single peer's part in the relay is counted for
        // /broadcaster_status (its score and the dial plan stay as they are).
        // Setting the count up never stops the relay: if it throws, this block
        // is not counted and both legs run as before.
        std::function<void(bool)> p2p_outcome;
        try {
            if (m_peer_mgr) {
                if (const auto peer = connected_peer())
                    p2p_outcome = [this, key = peer->to_string()](bool written) {
                        m_peer_mgr->record_block_relay(key, written);
                    };
            }
        } catch (...) {
            p2p_outcome = {};
            LOG_WARNING << "[EMB-BCH] won-block relay count not set up -- this block is not counted.";
        }
        BlockBroadcast r = guarded_dual_broadcast(
            m_node.has_p2p(),
            [&] {
                m_node.submit_block_p2p_raw(block_bytes);
                LOG_INFO << "[EMB-BCH] won-block P2P relay issued (" << block_bytes.size()
                         << " bytes) -- primary path.";
            },
            (m_coin_node && m_coin_node->has_rpc()),
            [&] {
                bool ok = m_coin_node->submit_block_hex(block_hex, /*ignore_failure=*/true);
                if (ok) {
                    LOG_INFO << "[EMB-BCH] won-block submitblock RPC fallback ok/duplicate.";
                } else {
                    // A wired fallback channel that does not acknowledge a WON
                    // BLOCK is a potential lost subsidy, not routine noise. It
                    // is an error even though the P2P primary may have carried
                    // the block -- the whole point of the dual path is that we
                    // never have to assume that.
                    LOG_ERROR << "[EMB-BCH] won-block submitblock RPC fallback NO-ACK -- the "
                                 "external daemon did not confirm the block down this path.";
                }
                return ok;
            },
            p2p_outcome);

        if (m_node.has_p2p() && !r.p2p_sent)
            LOG_WARNING << "[EMB-BCH] won-block: P2P leg present but did not send (threw) -- "
                           "relied on RPC fallback.";
        else if (!m_node.has_p2p())
            LOG_WARNING << "[EMB-BCH] won-block: no embedded P2P sink; relying on RPC fallback.";
        if (!(m_coin_node && m_coin_node->has_rpc()))
            LOG_WARNING << "[EMB-BCH] won-block: no external BCHN-RPC fallback sink wired.";

        if (!r.any())
            LOG_ERROR << "[EMB-BCH] won-block had NEITHER broadcast sink (or both threw) -- block NOT relayed!";
        else
            LOG_INFO << "[EMB-BCH] won-block broadcast: p2p=" << (r.p2p_sent ? "sent" : "off")
                     << " rpc=" << (r.rpc_ok ? "ok" : "off")
                     << " landed_first=" << r.landed_first << ".";
        return r;
    }

    /// Pool mode: BCHN submitblock starts on its own worker, then the block is
    /// written to every handshaked pool peer; neither leg waits on the other.
    /// The pool is used on the io_context thread only: called from another
    /// thread (the share tracker's think pool), the pool leg is posted there
    /// and the result reports the live peers it was handed to. The submitblock
    /// ack is logged when it returns.
    /// The pool legs posted from the think thread whose handler has not run:
    /// the stop runs the IO context again until none is left, and until
    /// every pool peer a won block went to has answered the ping after it.
    const core::coin::WonBlockPosts& won_block_posts() const { return m_won_block_posts; }

    /// No pool peer still owes the answer to the ping after a won block
    /// (IO thread).
    bool won_blocks_settled() const { return !m_coin_pool || m_coin_pool->won_blocks_settled(); }
    /// One line per pool peer that still owes it (IO thread).
    std::vector<std::string> won_block_wait_texts() const
    {
        return m_coin_pool ? m_coin_pool->won_block_wait_texts() : std::vector<std::string>{};
    }

    BlockBroadcast broadcast_won_block_pool(const std::vector<unsigned char>& block_bytes,
                                            const std::string& block_hex)
    {
        BlockBroadcast r;
        const bool have_rpc = static_cast<bool>(m_won_block_rpc_submit)
                              || (m_coin_node && m_coin_node->has_rpc());
        // The pool leg first: written now on the io thread, or posted there.
        if (!m_context || m_context->get_executor().running_in_this_thread()) {
            r.p2p_peers = relay_won_block(block_bytes);
        } else {
            std::weak_ptr<char> alive = m_alive;
            boost::asio::post(*m_context, [this, alive, bytes = block_bytes,
                                           held = m_won_block_posts.hold(
                                               btc::coin::won_block_hash_hex(block_bytes))]() {
                held->ran();
                if (alive.lock())
                    relay_won_block(bytes);
            });
            r.p2p_peers = m_coin_pool->live_count();
        }
        // Then the submitblock leg on its own thread; a launch that fails is
        // logged and counted, the pool leg already went.
        if (have_rpc)
            r.rpc_dispatched = submit_block_async(block_hex);
        r.p2p_sent = r.p2p_peers > 0;
        r.landed_first = r.p2p_sent ? "p2p" : (have_rpc ? "rpc" : "none");
        if (!have_rpc && !r.p2p_sent)
            LOG_ERROR << "[EMB-BCH] won-block had NEITHER a pool peer nor a BCHN-RPC -- block NOT relayed!";
        return r;
    }

    /// The pool leg (io_context thread): the block to every handshaked peer.
    size_t relay_won_block(const std::vector<unsigned char>& block_bytes)
    {
        if (!m_coin_pool)
            return 0;
        size_t n = 0;
        try {
            n = m_coin_pool->broadcast_block(block_bytes);
        } catch (const std::exception& e) {
            LOG_ERROR << "[EMB-BCH] won-block pool broadcast threw: " << e.what();
        }
        if (n == 0)
            LOG_ERROR << "[EMB-BCH] won-block " << btc::coin::won_block_hash_hex(block_bytes)
                      << " reached NO pool peer (" << block_bytes.size()
                      << " bytes); only the submitblock leg carries it.";
        else
            LOG_INFO << "[EMB-BCH] won-block written to " << n << " pool peer(s).";
        return n;
    }

    /// Tests: the submitblock leg (instead of the coin node's BCHN-RPC).
    void set_won_block_rpc_submit(std::function<bool(const std::string&)> fn) {
        m_won_block_rpc_submit = std::move(fn);
    }

    /// Tests: how the submitblock thread is started (default std::async).
    using RpcLauncher = std::function<std::future<void>(std::function<void()>)>;
    void set_rpc_launcher(RpcLauncher f) { m_rpc_launcher = std::move(f); }
    /// submitblock threads that could not be started.
    uint64_t rpc_launch_failures() const { return m_rpc_launch_failures.load(); }

    /// submitblock on its own worker thread (joined by stop()). Any thread.
    /// False: the thread could not be started (logged, counted).
    bool submit_block_async(const std::string& block_hex) {
        std::lock_guard<std::mutex> lock(m_rpc_submits_mu);
        m_rpc_submits.erase(std::remove_if(m_rpc_submits.begin(), m_rpc_submits.end(),
                                           [](std::future<void>& f) {
                                               return f.wait_for(std::chrono::seconds(0))
                                                      == std::future_status::ready;
                                           }),
                            m_rpc_submits.end());
        std::function<void()> job = [this, block_hex]() {
            try {
                const bool ok = m_won_block_rpc_submit
                                    ? m_won_block_rpc_submit(block_hex)
                                    : m_coin_node->submit_block_hex(block_hex, /*ignore_failure=*/true);
                if (ok)
                    LOG_INFO << "[EMB-BCH] won-block submitblock ok/duplicate.";
                else
                    LOG_ERROR << "[EMB-BCH] won-block submitblock NO-ACK -- the external daemon "
                                 "did not confirm the block down this path.";
            } catch (const std::exception& e) {
                LOG_ERROR << "[EMB-BCH] won-block submitblock threw: " << e.what();
            }
        };
        try {
            m_rpc_submits.push_back(m_rpc_launcher ? m_rpc_launcher(std::move(job))
                                                   : std::async(std::launch::async, std::move(job)));
            return true;
        } catch (const std::exception& e) {
            ++m_rpc_launch_failures;
            LOG_ERROR << "[EMB-BCH] won-block submitblock thread not started: " << e.what()
                      << " (the pool leg carries the block)";
            return false;
        }
    }

    /// Read-only routing decision mirroring broadcast_won_block's sink-selection
    /// guards WITHOUT transmitting: reports which leg a won block WOULD take
    /// given the currently-armed sinks -- "p2p" once the embedded P2P transport
    /// is live (maybe_start_p2p armed it), "rpc" if only the external BCHN-RPC
    /// fallback is up, "none" offline. Lets the --with-peer-verify harness
    /// assert the P2P leg is SELECTED post-arm WITHOUT relaying a block onto the
    /// live network, so VM300 stays strictly read-only. Selection order matches
    /// broadcast_won_block exactly: embedded P2P is PRIMARY (checked first), the
    /// external BCHN-RPC submitblock is the FALLBACK.
    const char* broadcast_route() {
        if (m_coin_pool && m_coin_pool->live_count() > 0) return "p2p";
        if (m_node.has_p2p()) return "p2p";
        if (m_coin_node && m_coin_node->has_rpc()) return "rpc";
        return "none";
    }

    /// D-BCH dashboard feed: per-coin embedded-daemon topology surfaced at
    /// core::WebServer /api/node_topology (MiningInterface::set_node_topology_fn).
    /// Display-only -- reads live daemon state, mutates no serving/consensus
    /// path. Each datum is named TRUTHFULLY: BCH embedded transport is
    /// SINGLE-PEER (one explicit BCHN peer or the RPC fallback, no
    /// coin_peer_mgr), so `embedded_peers` is 0-or-1 alongside `broadcast_route`,
    /// NOT a multi-peer getpeerinfo table (acceptance #2: name the datum the
    /// lane cannot supply rather than render a placeholder). p2pool-merged-v36
    /// surface: NONE (dashboard reporting, not share/PPLNS/coinbase bytes).
    /// The coin peer the embedded transport is connected to (handshake
    /// complete), or nullopt while dialing / disconnected / RPC-only.
    std::optional<NetService> connected_peer() {
        if (m_coin_pool) {
            const auto rows = m_coin_pool->rows();
            if (rows.empty())
                return std::nullopt;
            return parse_host_port(rows.front().addr, coin_p2p_port());
        }
        auto* p2p = m_node.p2p();
        if (!p2p || !p2p->is_handshake_complete())
            return std::nullopt;
        return p2p->target_address();
    }

    /// Every coin peer the node is connected to now: in pool mode each row of
    /// the pool (CoinPeerPool::rows(), any thread), otherwise the single
    /// transport's peer (connected_peer()).
    std::vector<NetService> connected_peers() {
        std::vector<NetService> out;
        if (m_coin_pool) {
            for (const auto& row : m_coin_pool->rows())
                if (auto peer = parse_host_port(row.addr, coin_p2p_port()))
                    out.push_back(*peer);
            return out;
        }
        if (auto peer = connected_peer())
            out.push_back(*peer);
        return out;
    }

    /// The addresses the pool dials as pins: an IP --peer as given, a
    /// host-name --peer as each address it last resolved to (any thread).
    std::vector<NetService> resolved_pins() const {
        std::lock_guard<std::mutex> lock(m_pin_snapshot_mutex);
        return m_pin_snapshot;
    }

    /// The /api/coin_peers in-use sets of the BCH lane (any thread). The route
    /// never lists them to a viewer that is not direct local
    /// (MiningInterface::rest_coin_peers):
    ///   "connected": every coin peer connected now (connected_peers());
    ///   "pinned": the --peer target as given, and each address it resolved
    ///   to (resolved_pins()). The pool reports its pins to the peer manager
    ///   like any other peer, so they reach its tried set, the lane's feed.
    nlohmann::json coin_peers_in_use() {
        nlohmann::json connected = nlohmann::json::array();
        for (const auto& peer : connected_peers())
            connected.push_back(peer.to_string());
        nlohmann::json pinned = nlohmann::json::array();
        const auto& target = m_config->coin()->m_p2p.address;
        if (target.port() != 0)
            pinned.push_back(target.to_string());
        for (const auto& pin : resolved_pins()) {
            const auto key = pin.to_string();
            if (std::find(pinned.begin(), pinned.end(), nlohmann::json(key)) == pinned.end())
                pinned.push_back(key);
        }
        return nlohmann::json{{"bch", {{"connected", std::move(connected)},
                                       {"pinned", std::move(pinned)}}}};
    }

    nlohmann::json dashboard_topology() {
        const bool     emb_p2p  = m_node.has_p2p();
        const bool     ext_rpc  = (m_coin_node && m_coin_node->has_rpc());
        const uint32_t synced   = ibd_synced_height();
        const uint32_t peer_tip = m_chain.peer_tip_height();
        return nlohmann::json{
            {"coin", "BCH"},
            {"embedded", true},
            {"has_rpc", ext_rpc},
            {"synced_height", synced},
            {"peer_tip_height", peer_tip},
            {"sync_pct", (peer_tip > 0 ? 100.0 * synced / peer_tip : 0.0)},
            // single-peer embedded transport: 1 only once its handshake is
            // complete (a transport object that is still dialing is 0)
            {"embedded_peers", m_coin_pool ? m_coin_pool->live_count() : (connected_peer() ? 1u : 0u)},
            {"broadcast_route", broadcast_route()},
        };
    }

    /// Embedded coin header-sync snapshot for the core::WebServer
    /// /broadcaster_status merge (MiningInterface::set_coin_sync_status_fn).
    /// Display-only, same read set as dashboard_topology(): header_height =
    /// the embedded BCH HeaderChain tip (never the sharechain height),
    /// target_height = the peer-advertised tip raised by the single embedded
    /// peer's startingheight, peers = that peer's version metadata (BCH's
    /// embedded transport is single-peer -- 0-or-1 rows, never a fabricated
    /// getpeerinfo table). With the peer manager (--coin-p2p-discover) each
    /// connected row also carries its reputation fields
    /// (bch_peer_reputation_json), read without waiting on the manager.
    nlohmann::json sync_status() {
        const uint32_t hh = ibd_synced_height();
        uint32_t th = m_chain.peer_tip_height();
        nlohmann::json peers = nlohmann::json::array();
        if (m_coin_pool) {
            const auto live = m_coin_pool->rows();
            auto rows = btc::coin::coin_peer_rows(live, {});
            if (m_peer_mgr) {
                std::vector<std::string> keys;
                keys.reserve(live.size());
                for (const auto& r : live)
                    keys.push_back(r.addr);
                add_peer_reputation(rows.peers, keys, m_peer_mgr->reputation_snapshot());
            }
            th = std::max(th, rows.max_start_height);
            nlohmann::json s = nlohmann::json::object();
            s["header_height"] = hh;
            s["target_height"] = th;
            s["peers"] = std::move(rows.peers);
            return s;
        }
        auto* p2p = m_node.p2p();
        if (p2p != nullptr && p2p->peer_version() > 0) {
            const uint32_t sh = p2p->peer_start_height();
            if (sh > th) th = sh;
            peers.push_back({
                {"subver", p2p->peer_subver()},
                {"startingheight", sh},
                {"conntime", p2p->peer_uptime_sec()},
                {"connected", true},
            });
            if (m_peer_mgr) {
                if (const auto peer = connected_peer())
                    add_peer_reputation(peers, {peer->to_string()}, m_peer_mgr->reputation_snapshot());
            }
        }
        nlohmann::json s = nlohmann::json::object();
        s["header_height"] = hh;
        s["target_height"] = th;
        s["peers"] = std::move(peers);
        return s;
    }

private:
    static uint64_t now_ms() {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now().time_since_epoch()).count()) + 1;
    }

    void log_backfill_progress(uint64_t now) {
        if (now < m_last_progress_ms + 60000)
            return;
        const uint32_t cursor = m_abla.tracker().cursor_height();
        const uint32_t tip = m_chain.height();
        if (m_backfill.outstanding() == 0 && cursor >= tip)
            return;
        m_last_progress_ms = now;
        LOG_INFO << "[EMB-BCH] ABLA backfill: cursor=" << cursor << " tip=" << tip
                 << " held=" << m_abla.feed().pending_count()
                 << " bodies=" << m_backfill.received()
                 << " bytes=" << m_backfill.bytes_received()
                 << " cap=" << m_backfill.rate_kbps() << " KiB/s"
                 << (m_backfill.enabled() ? "" : " (off)");
    }

    /// Populate the three converged seed tiers (idempotent). Mirrors the DGB
    /// tier-3 wire (main_dgb.cpp): DNS (tier 1) + fixed (tier 2) from
    /// chain_seeds.hpp, then the c2pool HTTP seed aggregator as the last-resort
    /// tier 3. No network here -- pure data population; the ladder is only
    /// walked (and only when no explicit peer is set) inside maybe_start_p2p().
    void configure_seed_tier() {
        if (!m_seed_tier.has_seeds()) {    // populate once (idempotent)
            m_seed_tier.set_dns_seeds(bch_dns_seeds(seed_net()));     // tier 1: DNS
            m_seed_tier.set_fixed_seeds(bch_fixed_seeds(seed_net())); // tier 2: fixed
            // Tier 3 (last-resort) bootstrap: the c2pool HTTP seed aggregator.
            // Fires only when the DNS + fixed tiers both resolve nothing, so a BCH
            // lane that loses its DNS and fixed seeds still has a recovery path.
            // Coin selection is by the "bch" JSON key inside http_fetch_coin_peers,
            // not the host, so the shared aggregator serves BCH peers without a
            // BCH-specific endpoint. Shaped after the DGB tier-3 wire. No-op if the
            // list is empty.
            m_seed_tier.set_http_peer_seeds({{"voidbind.com", 8080}});
        }
        maybe_start_peer_manager();
    }

    /// The network whose DNS and fixed seed lists this node uses: regtest,
    /// testnet4, testnet3 or mainnet, as coin_p2p_port() below.
    BchSeedNet seed_net() const {
        return bch_seed_net(m_regtest, m_config->m_testnet4, m_config->m_testnet);
    }

    /// The coin-network P2P port for this chain (valid_ports gate + the port a
    /// port-less discovered/seed address is dialed on). Mirrors the network
    /// table in main_bch.cpp: regtest 18444, testnet4 28333, testnet3 18333,
    /// mainnet 8333.
    uint16_t coin_p2p_port() const {
        if (m_regtest)             return 18444;
        if (m_config->m_testnet4)  return 28333;
        if (m_config->m_testnet)   return 18333;
        return 8333;
    }

    /// Construct + start the CoinAddrMan-backed peer manager when
    /// --coin-p2p-discover armed it (idempotent). Populated with the SAME
    /// DNS/fixed/HTTP seed data the SeedTier ladder uses so a fresh bank
    /// bootstraps from tier 1/2/3. No-op default: the manager is never built
    /// unless enable_coin_p2p_discover() was called before run(). Reward-safe:
    /// peer discovery + usage only.
    void maybe_start_peer_manager() {
        if (!m_coin_p2p_discover || m_peer_mgr || !m_context)
            return;
        BchPeerManagerConfig cfg;
        cfg.valid_ports = { coin_p2p_port() };
        m_peer_mgr = std::make_unique<BchCoinPeerManager>(
            *m_context, /*symbol=*/"BCH", /*data_dir=*/std::string(), cfg);
        m_peer_mgr->set_dns_seeds(bch_dns_seeds(seed_net()));
        m_peer_mgr->set_fixed_seeds(bch_fixed_seeds(seed_net()));
        m_peer_mgr->set_http_peer_seeds({{"voidbind.com", 8080}});
        if (m_node.rpc()) {
            // BCHN's own peers (getpeerinfo over the configured RPC).
            m_peer_mgr->set_getpeerinfo_fn([this]() {
                std::vector<NetService> out;
                auto* r = m_node.rpc();
                if (!r || !r->configured())
                    return out;   // no --rpc-conf: nothing to ask
                const auto peers = r->getpeerinfo();
                if (!peers.is_array())
                    return out;
                for (const auto& p : peers) {
                    if (!p.is_object() || !p.contains("addr") || !p["addr"].is_string())
                        continue;
                    if (p.value("inbound", false))
                        continue;
                    if (auto ns = parse_host_port(p.value("addr", std::string()), coin_p2p_port()))
                        out.push_back(*ns);
                }
                return out;
            });
        }
        m_peer_mgr->start();
        LOG_INFO << "[EMB-BCH] --coin-p2p-discover ARMED: CoinAddrMan peer manager"
                 << " started (port=" << coin_p2p_port() << ", "
                 << m_peer_mgr->peer_count() << " peers known).";
    }

    /// The coin peer pool (enable_coin_pool): headers, block bodies and
    /// transactions from every pooled peer through the coin node's existing
    /// events (new_headers -> HeaderChain, full_block -> ABLA feed and block
    /// connector, new_block, new_tx), a 3 s poll on the io_context.
    bool start_coin_pool() {
        if (!m_context)
            return false;
        BchPoolWiring<config_t> w;
        w.ioc = m_context;
        w.config = m_config;
        w.chain = &m_chain;
        const auto& peer = m_config->coin()->m_p2p.address;
        m_pool_pins = std::make_shared<std::vector<NetService>>();
        bool pin_resolves = false;
        if (peer.port() != 0) {
            if (PeerEndpoint::from(peer))
                m_pool_pins->push_back(peer);
            else
                pin_resolves = true;   // a hostname: resolved below, then dialed
        }
        publish_pin_snapshot(*m_pool_pins);
        w.pin_source = [pins = m_pool_pins]() { return *pins; };
        w.exclusive = m_pool_exclusive;
        if (m_peer_mgr) {
            w.manager = [this](const std::set<std::string>& exclude) {
                return m_peer_mgr->get_peers_to_connect(exclude);
            };
            w.dialing = [this](const std::string& k) { m_peer_mgr->notify_dialing(k); };
            w.connected = [this](const std::string& k) { m_peer_mgr->notify_connected(k); };
            w.disconnected = [this](const std::string& k) { m_peer_mgr->notify_disconnected(k); };
            w.dial_failed = [this](const std::string& k) { m_peer_mgr->notify_dial_failed(k); };
            w.block_relayed = [this](const std::string& k, bool written) {
                m_peer_mgr->record_block_relay(k, written);
            };
        }
        w.on_headers = [this](const std::vector<BlockHeaderType>& hs) { m_node.new_headers.happened(hs); };
        w.on_block_announced = [this](const uint256& h) { m_node.new_block.happened(h); };
        w.on_tx = [this](const Transaction& tx) { m_node.new_tx.happened(tx); };
        // Relayed transactions: every announcement and every delivery is
        // noted in the mempool's relay quorum under the peer's quorum key
        // (relay_quorum_key: every non-routable peer one key); a delivery
        // waits in the admission queue under the peer's key until the
        // admission worker takes it (add_relayed_tx). A txid in the pool or
        // in the refusal cache is not asked for.
        m_relay_protected = relay_protected_key(peer);
        m_pool.set_relay_protected(m_relay_protected);
        m_pool.enable_relay_quorum(true);
        w.on_tx_announced = [this](const uint256& id, const std::string& key) {
            m_pool.note_relay(id, btc::coin::relay_quorum_key(key, m_relay_protected));
        };
        w.on_tx_from = [this](const std::string& key, const Transaction& tx) { queue_relayed_tx(key, tx); };
        w.tx_wanted = [this](const uint256& id) { return m_pool.tx_wanted(id); };
        start_admission_worker();
        // Every delivered body (a body asked for again included) feeds the
        // coin node's full_block: ABLA feed, block connector, mempool cleanup.
        w.on_body_in_order = [this](const BlockType& b) { m_node.full_block.happened(b); };
        if (m_peer_mgr) {
            w.configure = [this](p2p::NodeP2P<config_t>& d) {
                d.enable_getaddr_on_handshake();
                // The announcing peer is the addresses' source.
                d.set_addr_callback([this, drv = &d](const std::vector<NetService>& addrs) {
                    bank_gossip(*m_peer_mgr, addrs, drv->target_address());
                });
            };
        }
        auto host = make_pool_host(std::move(w));
        if (m_pool_dial_override)
            host.dial = m_pool_dial_override;
        if (m_pool_candidates_override)
            host.candidates = m_pool_candidates_override;
        m_coin_pool = std::make_unique<CoinPeerPool>(std::move(host), m_pool_target, "[BCH]");
        if (pin_resolves)
            start_pin_resolution(peer);
        m_coin_pool->tick();   // the first dials now
        m_pool_timer = std::make_unique<core::Timer>(m_context, /*repeat=*/true);
        m_pool_timer->start(btc::coin::kCoinPoolPollSec, [this]() {
            if (m_running && m_coin_pool) {
                m_coin_pool->poll();
                publish_pool_peer_tip();
            }
        });
        bind_body_policy();
        LOG_INFO << "[EMB-BCH] coin peer pool: target " << m_pool_target
                 << " peers" << (m_pool_exclusive ? " (exclusive: pins only)" : "")
                 << ", " << (peer.port() != 0 ? "pin " + peer.to_string() : std::string("no pin"))
                 << (pin_resolves ? " (resolving)" : "");
        return true;
    }

    /// The relay quorum's protected key: the configured --peer when it is an
    /// address (the operator's own daemon, as the pool keys it); else
    /// kRpcRelayKey, the key BCHN's RPC transactions are noted under.
    static constexpr const char* kRpcRelayKey = "bchn-rpc";
    static std::optional<std::string> relay_protected_key(const NetService& peer) {
        if (peer.port() != 0)
            if (auto ep = PeerEndpoint::from(peer))
                return ep->to_string();
        return std::string(kRpcRelayKey);
    }

    /// A delivered transaction joins the admission queue under its peer's key
    /// (io thread); one the queue cannot keep is dropped and counted.
    void queue_relayed_tx(const std::string& peer_key, const Transaction& tx) {
        MutableTransaction mtx(tx);
        const size_t bytes = pack(mtx).size();
        if (!m_admit_queue.push(peer_key, std::move(mtx), bytes))
            return;
        { std::lock_guard<std::mutex> lk(m_admit_mu); }   // the worker is waiting or sees the item
        m_admit_cv.notify_one();
    }

    /// The admission worker: takes queued transactions round-robin over the
    /// peers, notes each under its sender's quorum key, and admits it
    /// (Mempool::add_relayed_tx). No UTXO view on this path: a relayed tx is
    /// unpriced until recompute_unknown_fees prices it.
    void start_admission_worker() {
        if (m_admit_thread.joinable())
            return;
        {
            std::lock_guard<std::mutex> lk(m_admit_mu);
            m_admit_stop = false;
        }
        m_admit_thread = std::thread([this]() {
            for (;;) {
                {
                    std::unique_lock<std::mutex> lk(m_admit_mu);
                    m_admit_cv.wait(lk, [this]() { return m_admit_stop || m_admit_queue.size() > 0; });
                    if (m_admit_stop)
                        return;
                }
                while (auto item = m_admit_queue.pop()) {
                    admit_relayed(*item);
                    std::lock_guard<std::mutex> lk(m_admit_mu);
                    if (m_admit_stop)
                        return;
                }
            }
        });
    }
    void stop_admission_worker() {
        {
            std::lock_guard<std::mutex> lk(m_admit_mu);
            m_admit_stop = true;
        }
        m_admit_cv.notify_all();
        if (m_admit_thread.joinable())
            m_admit_thread.join();
        m_admit_queue.clear();
    }
    void admit_relayed(const TxAdmissionQueue::Item& item) {
        m_pool.note_relay(compute_txid(item.tx), btc::coin::relay_quorum_key(item.peer, m_relay_protected));
        const char* why = nullptr;
        const RelayAdmit r = m_pool.add_relayed_tx(item.tx, nullptr, &why);
        m_admit_count[static_cast<size_t>(r)].fetch_add(1, std::memory_order_relaxed);
        if (r == RelayAdmit::refused)
            LOG_DEBUG_COIND << "[EMB-BCH] relayed tx from " << item.peer << " refused: " << (why ? why : "?");
    }

public:
    /// Relayed transactions by add_relayed_tx outcome; the admission queue's
    /// depth and drops.
    uint64_t relay_admit_count(RelayAdmit r) const {
        return m_admit_count[static_cast<size_t>(r)].load(std::memory_order_relaxed);
    }
    size_t relay_queue_depth() const { return m_admit_queue.size(); }
    uint64_t relay_queue_dropped() const { return m_admit_queue.dropped(); }
private:

    /// A hostname --peer: resolved on the io_context (IPv4 first), retried
    /// every PIN_RETRY_SEC until it resolves, refreshed every
    /// PIN_REFRESH_SEC. The pool dials the resolved addresses as pins.
    static constexpr int PIN_RETRY_SEC = 30;
    static constexpr int PIN_REFRESH_SEC = 600;
    void start_pin_resolution(const NetService& peer) {
        resolve_pin(peer);
        m_pin_timer = std::make_unique<core::Timer>(m_context, /*repeat=*/true);
        m_pin_timer->start(PIN_RETRY_SEC, [this, peer]() {
            const auto t = std::chrono::steady_clock::now();
            if (m_pool_pins->empty() || t - m_pin_resolved_at >= std::chrono::seconds(PIN_REFRESH_SEC))
                resolve_pin(peer);
        });
    }

    /// The pins as the pool dials them, copied for other threads
    /// (resolved_pins()).
    void publish_pin_snapshot(const std::vector<NetService>& pins) {
        std::lock_guard<std::mutex> lock(m_pin_snapshot_mutex);
        m_pin_snapshot = pins;
    }

    void resolve_pin(const NetService& peer) {
        auto resolver = std::make_shared<boost::asio::ip::tcp::resolver>(*m_context);
        std::weak_ptr<char> alive = m_alive;
        resolver->async_resolve(peer.address(), std::to_string(peer.port()),
            [this, alive, resolver, peer](const boost::system::error_code& ec,
                                          boost::asio::ip::tcp::resolver::results_type results) {
                if (!alive.lock() || !m_pool_pins)
                    return;
                std::vector<NetService> v4, v6;
                if (!ec)
                    for (const auto& e : results) {
                        const auto a = e.endpoint().address();
                        NetService ns(a.to_string(), peer.port());
                        if (!PeerEndpoint::from(ns))
                            continue;
                        auto& out = a.is_v4() ? v4 : v6;
                        if (std::find_if(out.begin(), out.end(), [&](const NetService& x) {
                                return x.to_string() == ns.to_string();
                            }) == out.end())
                            out.push_back(ns);
                    }
                v4.insert(v4.end(), v6.begin(), v6.end());
                if (v4.empty()) {
                    LOG_WARNING << "[EMB-BCH] coin peer pool: pin " << peer.to_string()
                                << " did not resolve" << (ec ? " (" + ec.message() + ")" : std::string())
                                << "; retry in " << PIN_RETRY_SEC << " s";
                    return;
                }
                m_pin_resolved_at = std::chrono::steady_clock::now();
                std::string list;
                for (const auto& ns : v4)
                    list += (list.empty() ? "" : ", ") + ns.to_string();
                if (list != m_pin_list) {   // logged when it changes
                    LOG_INFO << "[EMB-BCH] coin peer pool: pin " << peer.to_string() << " -> " << list;
                    m_pin_list = list;
                }
                publish_pin_snapshot(v4);
                *m_pool_pins = std::move(v4);
            });
    }

    /// The median version height of the pooled peers feeds the header chain's
    /// peer height (display and the bounded caught-up rule).
    void publish_pool_peer_tip() {
        std::vector<uint32_t> heights;
        for (const auto& r : m_coin_pool->rows())
            if (r.start_height > 0)
                heights.push_back(r.start_height);
        if (heights.empty())
            return;
        // The median: one peer's claim alone does not move it.
        std::sort(heights.begin(), heights.end());
        m_chain.set_peer_tip_height(heights[(heights.size() - 1) / 2]);
    }

    /// Dial a discovery-resolved candidate through the SAME transport arm the
    /// explicit-peer path uses (start_p2p + locator provider + auto-getheaders),
    /// so a ladder-discovered peer and an explicitly-configured one bring the
    /// won-block P2P relay leg + IBD self-start up identically.
    void start_discovered_p2p(const NetService& dial) {
        m_node.start_p2p(dial);
        bind_locator_provider();
        bind_body_policy();
        if (auto* p2p = m_node.p2p())
            p2p->enable_auto_getheaders();
    }

    /// --coin-p2p-discover arm: draw the FIRST dial from the CoinAddrMan scored
    /// working set, dial it, and install the manager-backed transport callbacks
    /// (scored rotation, addr harvest, connect/loss scoring). Returns true when
    /// a dial was issued (sync) or is pending (async first-tick ladder seed).
    /// Falls back to a one-shot SeedTier ladder resolve when the manager's bank
    /// is still empty on the first tick (DNS bootstrap raced), then dials the
    /// re-drawn front; stays RPC-only only if that too yields nothing.
    bool start_managed_discovery() {
        std::set<std::string> none;   // nothing connected yet
        auto plan = m_peer_mgr->get_peers_to_connect(none);
        if (!plan.empty()) {
            dial_managed(plan.front().to_net_service());
            return true;
        }
        // First-tick bank empty (start()'s DNS bootstrap may not have resolved
        // yet). Seed the manager once from the SeedTier ladder, then re-draw.
        if (!m_context)
            return false;
        m_seed_tier.resolve_candidates(*m_context,
            [this](std::vector<NetService> candidates) {
                for (auto& c : candidates)
                    m_peer_mgr->add_discovered_peer(c, /*source_host=*/std::string());
                std::set<std::string> none2;
                auto plan2 = m_peer_mgr->get_peers_to_connect(none2);
                if (plan2.empty()) {
                    LOG_WARNING << "[EMB-BCH] --coin-p2p-discover: manager bank + "
                                   "SeedTier ladder both resolved 0 candidates -> "
                                   "staying RPC-only.";
                    return;
                }
                dial_managed(plan2.front().to_net_service());
            });
        return true;                  // async dial pending on resolution
    }

    /// Dial a manager-drawn candidate through the SAME transport arm the
    /// explicit-peer path uses (start_discovered_p2p), then install the
    /// CoinAddrMan-backed callbacks: scored next-target rotation (excluding the
    /// current key), a peer-connected recovery + notify_connected, addr harvest
    /// into the bank, and the dial-failure-vs-post-handshake-drop peer-lost
    /// scorer. getaddr-on-handshake is armed so the bank grows from every peer.
    void dial_managed(const NetService& dial) {
        m_current_dial = dial;
        m_peer_mgr->notify_dialing(dial.to_string());
        start_discovered_p2p(dial);   // start_p2p + locator provider + auto-getheaders
        if (auto* p2p = m_node.p2p()) {
            p2p->enable_getaddr_on_handshake();
            p2p->set_next_target_provider(
                [this]() { return next_managed_target(); });
            p2p->set_peer_connected_callback([this]() {
                clear_emergency_state();   // spec 2.3 recovery: reset backoff
            });
            // Success is a completed handshake, not a TCP connect.
            p2p->set_on_handshake([this]() {
                m_peer_mgr->notify_connected(m_current_dial.to_string());
            });
            p2p->set_addr_callback([this](const std::vector<NetService>& addrs) {
                for (auto& a : addrs)
                    m_peer_mgr->add_discovered_peer(a, /*source_host=*/m_current_dial.address());
            });
            p2p->set_peer_lost_callback(
                [this](const NetService& target, bool was_handshaked) {
                    const std::string key = target.to_string();
                    if (was_handshaked)
                        m_peer_mgr->notify_disconnected(key);   // real peer dropped
                    else
                        m_peer_mgr->notify_dial_failed(key);    // dead dial (#940)
                });
        }
        LOG_INFO << "[EMB-BCH] --coin-p2p-discover dial -> " << dial.to_string()
                 << " (CoinAddrMan-backed: getaddr+addr harvest, scored rotation,"
                 << " dial/drop scoring armed).";
    }

    /// Manager-backed next-target provider (replaces the SeedTier CandidateWalk
    /// on the --coin-p2p-discover path). On peer loss, draw the highest-scored
    /// candidate EXCLUDING the current (dead) key; empty draw escalates to the
    /// emergency re-arm (ladder re-resolve re-seeds the bank) and leaves the
    /// transport on its current target meanwhile.
    std::optional<NetService> next_managed_target() {
        std::set<std::string> exclude;
        if (m_current_dial.port() != 0)
            exclude.insert(m_current_dial.to_string());
        auto plan = m_peer_mgr->get_peers_to_connect(exclude);
        if (plan.empty()) {
            arm_emergency_fallbacks();
            return std::nullopt;
        }
        m_current_dial = plan.front().to_net_service();
        m_peer_mgr->notify_dialing(m_current_dial.to_string());
        return m_current_dial;
    }

    /// Discovery tail-walk provider body: hand the transport the NEXT resolved
    /// candidate on peer loss. On the tick that wraps past the last candidate the
    /// ladder is exhausted -> kick an async re-resolve (re-entry-guarded) to
    /// rebuild it; the wrapped candidate is returned meanwhile so the transport
    /// keeps trying. Returns nullopt only when the walk is empty (nothing to
    /// rotate to -> transport keeps its current target).
    std::optional<NetService> next_discovery_target() {
        if (m_walk.empty())
            return std::nullopt;
        bool wrapped = false;
        NetService nxt = m_walk.next(wrapped);
        // A wrap past the last candidate == starvation observed on this reconnect
        // tick (the whole resolved ladder was walked with no live peer). Feed it
        // to the emergency re-arm state machine; the latch there collapses many
        // wraps into ONE backed-off re-resolve. The wrapped candidate is still
        // returned so the transport keeps trying while the re-resolve is pending.
        if (wrapped)
            arm_emergency_fallbacks();
        return nxt;
    }

    /// Emergency re-arm entry point (spec section 2.4), BCH single-peer locus: the
    /// re-arm CYCLE is the ladder RE-RESOLVE (resolve_candidates rebuilds DNS +
    /// fixed + HTTP tiers in one call -- BCH has no separate per-tier timers).
    /// Idempotent under the latch (2.2): a starved tick while a re-arm is pending
    /// is a no-op, so N starved reconnect ticks schedule EXACTLY ONE re-resolve.
    /// Backoff (2.1): the dedicated one-shot timer fires after delay(n) =
    /// min(60<<n, 3600)s, the saturating exponential; n increments per arm.
    void arm_emergency_fallbacks() {
        if (!m_context || !m_running)
            return;
        auto delay = m_emergency.on_starved_tick();   // 2.2 re-entry guard
        if (!delay)
            return;                                    // latched -> no timer storm
        if (!m_emergency_timer)
            m_emergency_timer = std::make_unique<core::Timer>(m_context, /*repeat=*/false);
        LOG_INFO << "[EMB-BCH] emergency ladder re-resolve armed in " << *delay
                 << "s (attempt " << m_emergency.attempt << ")";
        m_emergency_timer->start(static_cast<time_t>(*delay), [this]() {
            m_emergency.on_timer_fire();               // 2.2 release latch at TOP
            if (!m_running)                            // 2.3 SHUTDOWN early-return
                return;
            // Re-arm cycle: rebuild the ladder (DNS re-resolve + fixed + HTTP
            // tier). Tier throws are caught inside resolve_candidates' detached
            // HTTP thread, so a bad tier cannot kill the io_context or the cycle.
            m_seed_tier.resolve_candidates(*m_context,
                [this](std::vector<NetService> fresh) {
                    if (fresh.empty())
                        return;
                    // --coin-p2p-discover path: re-seed the CoinAddrMan bank so
                    // the next next_managed_target() draw has fresh candidates.
                    // The SeedTier CandidateWalk is not used on that path.
                    if (m_peer_mgr) {
                        for (auto& c : fresh)
                            m_peer_mgr->add_discovered_peer(c, /*source_host=*/std::string());
                    } else {
                        m_walk.rearm(std::move(fresh));
                    }
                });
        });
    }

    /// Recovery reset (spec section 2.3): a connected peer clears the backoff so
    /// the NEXT drop starts a fresh escalation from base, not the ceiling. Cancels
    /// any pending re-arm. Wired to NodeP2P's peer-connected callback on the
    /// discovered path (the explicit-peer / RPC-only default never installs it).
    void clear_emergency_state() {
        bool was_armed = m_emergency.active || m_emergency.attempt != 0;
        m_emergency.clear();
        if (m_emergency_timer)
            m_emergency_timer->stop();
        if (was_armed)
            LOG_INFO << "[EMB-BCH] peer recovered -> emergency re-arm state reset";
    }

    boost::asio::io_context* m_context; // not owned (binary entrypoint owns it); SeedTier async resolve target
    bool             m_regtest = false; // regtest 3rd-net: skip mainnet/testnet anchor + drive RPC mempool sync
    bool             m_anchored = false; // the header chain roots at an anchor (mainnet: the BCHN record)
    config_t*        m_config;   // not owned (binary entrypoint owns it)
    std::string      m_state_dir; // pool mode: header store + ABLA cursor file; empty = in memory
    HeaderChain      m_chain;    // before m_embedded + m_abla: their refs bind here
    Mempool          m_pool;     // before m_embedded
    EmbeddedCoinNode m_embedded; // in-process work source
    Node<config_t>   m_node;     // P2P + external-RPC fallback; full_block source
    AblaRuntime      m_abla;     // owns tracker + feed; wired in run()
    // full_block -> header connect -> best-chain-gated UTXO/mempool reconcile;
    // attached in assemble(). Declared after m_node so its full_block
    // subscription tears down (dtor detach) before the event source m_node dies.
    BlockConnector   m_connector;
    // new_headers -> m_chain.add_headers() subscription (headers-first IBD).
    std::shared_ptr<EventDisposable> m_headers_sub;
    // Built in run() once m_node.rpc() is live; binds raw ptrs to m_embedded
    // (primary) + m_node's NodeRPC (fallback), both outlive it (daemon-owned).
    std::unique_ptr<CoinNode> m_coin_node;
    // Pool-mode submitblock workers (destroyed, i.e. joined, before m_coin_node).
    std::function<bool(const std::string&)> m_won_block_rpc_submit;   // tests
    std::mutex                              m_rpc_submits_mu;   // the think and io threads
    RpcLauncher                             m_rpc_launcher;     // tests
    std::atomic<uint64_t>                   m_rpc_launch_failures{0};
    std::vector<std::future<void>>          m_rpc_submits;
    // Option-A embedded peer-discovery ladder (DNS -> fixed -> HTTP tier-3).
    // Populated by configure_seed_tier() in run(); consulted by maybe_start_p2p()
    // ONLY when no explicit peer is configured (should_run_ladder gate).
    SeedTier         m_seed_tier;
    // Ordered discovery candidate cursor (SSOT for the peer-loss tail walk).
    // Drives the Option-A discovered path only; the explicit-peer / RPC-only
    // default never touches it.
    SeedTier::CandidateWalk m_walk;
    // Emergency re-arm state machine (backoff counter + re-entry latch) per the
    // fleet-canonical never-re-arm spec (the/docs/coin-peer-manager-rearm.md
    // sections 2.1-2.4), BCH single-peer locus = the ladder re-resolve. Pure /
    // network-free (KAT-pinned). The dedicated one-shot timer owns the backed-off
    // re-resolve, independent of the reconnect tick; cancelled on recovery and
    // torn down on destruction (the core::Timer dtor cancels a pending wait).
    SeedTier::EmergencyReArm     m_emergency;
    std::unique_ptr<core::Timer> m_emergency_timer;
    bool             m_running = true;   // cleared by stop()/~EmbeddedDaemon: timer handlers early-return
    // --coin-p2p-discover (BCH FIX-2): scored/group-diverse CoinAddrMan peer
    // manager -- the network-standalone discovery arm. Constructed + start()ed
    // in configure_seed_tier() ONLY when enable_coin_p2p_discover() armed it
    // before run(); null otherwise so the explicit-peer / SeedTier-ladder /
    // RPC-only defaults are bit-for-bit unchanged. Declared AFTER m_context (its
    // ctor takes *m_context) and reward-safe (peer discovery + usage only).
    bool                                m_coin_p2p_discover = false;
    std::unique_ptr<BchCoinPeerManager> m_peer_mgr;
    // Coin peer pool (enable_coin_pool): declared after m_peer_mgr (its host
    // calls into the manager) and before m_backfill (stop() resets it first).
    bool                                m_pool_mode = false;
    bool                                m_pool_exclusive = false;
    size_t                              m_pool_target = POOL_TARGET_PEERS;
    std::unique_ptr<CoinPeerPool>       m_coin_pool;
    // Relayed transactions (start_coin_pool): the queue the pool's io thread
    // fills and the admission worker drains into m_pool; stop() joins the
    // worker before m_pool goes.
    std::optional<std::string>          m_relay_protected;
    TxAdmissionQueue                    m_admit_queue;
    std::mutex                          m_admit_mu;
    std::condition_variable             m_admit_cv;
    bool                                m_admit_stop = false;
    std::thread                         m_admit_thread;
    std::array<std::atomic<uint64_t>, 5> m_admit_count{};
    std::unique_ptr<core::Timer>        m_pool_timer;
    std::shared_ptr<std::vector<NetService>> m_pool_pins;   // the pins the pool dials (io thread)
    std::unique_ptr<core::Timer>        m_pin_timer;          // hostname pin resolution
    std::chrono::steady_clock::time_point m_pin_resolved_at{};
    std::string                         m_pin_list;           // the resolved pins, as logged
    mutable std::mutex                  m_pin_snapshot_mutex;
    std::vector<NetService>             m_pin_snapshot;       // *m_pool_pins, for any thread
    std::map<uint256, uint64_t>         m_pool_backfill_asked;   // backfill body -> asked at (ms)
    std::function<std::unique_ptr<PoolPeer>(const NetService&, PoolPeerHooks)> m_pool_dial_override;
    std::function<std::vector<PeerEndpoint>(const std::set<std::string>&)> m_pool_candidates_override;
    // Last target dialed on the managed-discovery arm: the SSOT the connect /
    // addr / peer-lost callbacks key notify_connected/add_discovered_peer against
    // (kept in lock-step with NodeP2P::m_target_addr via next_managed_target()).
    NetService                          m_current_dial;
    // Pool-mode body policy: rate-limited ABLA backfill (cursor -> tip) driven
    // by a 1 s timer and by each backfill body's arrival; the subscription is
    // declared after m_node so it is torn down first (stop() disposes it).
    AblaBackfill                        m_backfill;
    std::unique_ptr<core::Timer>        m_backfill_timer;
    std::shared_ptr<EventDisposable>    m_backfill_sub;
    std::shared_ptr<char>               m_alive = std::make_shared<char>(0); // posted-tick guard
    core::coin::WonBlockPosts            m_won_block_posts; // pool legs posted from the think thread
    bool                                m_abla_floor_pinned = false; // non-mainnet floor pin done
    uint32_t                            m_saved_height = 0;  // ABLA cursor last written
    uint256                             m_saved_hash;
    uint64_t                            m_last_save_ms = 0;
    uint64_t                            m_last_progress_ms = 0;
};

} // namespace coin
} // namespace bch