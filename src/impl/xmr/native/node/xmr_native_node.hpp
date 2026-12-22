// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ---------------------------------------------------------------------------
// src/impl/xmr/native/node/xmr_native_node.hpp
//
// M0: THE NODE. The thirteen wave-0/wave-1 components, constructed, wired and
// given the threads they were written against.
//
//   C1b LevinLink ─┐
//   C1c XmrPeerPool ──(io thread)──> VerifyInbound ──(verify thread)──>
//         │                              ChainBoot ──> C2c ChainIndex
//         │                                               │ RandomX (C2c PowGate
//         │                                               │  -> LightVerifier)
//         │                              TxSinkLoop ──(pool thread)──> C3 RelayedTxPool
//         │                                                               │
//         ├── IChainServing  <── C2c (the state_normal obligation)         │
//         ├── IChainFetcher  <── SyncDriver (verify thread) ───────────────┘
//         └── IBroadcastPort ──> C5 LevinBlockRelay
//                                    ▲
//   C4 NativeMinerDataSource (C2c IChainView + C3 ITxpoolSnapshot/ITxBlobSource)
//   C4 MonerodMinerDataSource (RPC, parity/backup arm only)
//        └── C4 ArmResolver ──> C6 ParityOracle (native tip vs monerod tip)
//
// WHAT THIS FILE ADDS THAT NO COMPONENT DID. Four things, and each of them is a
// gap that only shows up when the parts are put together:
//
//   1. THE THREADS. Three component banners demand threads none of them
//      creates; xmr_worker_loops.hpp builds them and this file hands them out.
//      The io thread does sockets and codec, the verify thread does consensus
//      and RandomX, the pool thread does transaction decode and range proofs.
//   2. THE FIRST QUESTION. Nothing in the tree sends NOTIFY_REQUEST_CHAIN
//      (xmr_sync_driver.hpp), and nothing seeds row zero (xmr_chain_boot.hpp).
//   3. THE TWO NETS. A Monero node needs two answers to "which network": the
//      WIRE identity (network id, genesis id, default port -- levin::XmrNet) and
//      the CONSENSUS rules (the hard-fork table -- native::XmrNet). They are
//      separate enums because they are separate facts, and regtest is the case
//      that proves it: monerod's fakechain carries the MAINNET network id and
//      the MAINNET genesis block while running a hard-fork table that starts at
//      v16 from height 1. `resolve_nets()` below is the one place that mapping
//      lives.
//   4. THE ADMISSIONS. The status line reports what a component would otherwise
//      only know internally -- the RandomX witness, the queue depths, the peers
//      that are handshaked but silent, the RPC call count next to the block
//      count -- because the X9 bring-up's lesson was that "connected and
//      receiving nothing" must be answerable without a debugger.
//
// WHAT M3 CONNECTED. C5's relay was CONSTRUCTED and its 2009 responder armed
// from M0 on, but nothing called relay(): a found block comes from the
// stratum/settlement path, which is the consumer's. M3 gave that path two
// seams here -- block_relay(), so the found block can go out over levin, and
// drain_mainchain_events(), so the tip this node verified for itself can drive
// the pool's settlement finality. With both bound and --arm-order p2p-first,
// the find path makes no monerod call at all. C4's arms became the template
// source in M2.
//
// The txpool IS now driven: M1 added the P-POOL seam (txpool_parity_sample()),
// the harness injection port (inject_relayed()), and publish_tx_gate_() -- the
// C2 -> C3 sync gate M0 left unwired, without which the pool refused every
// transaction that ever reached it. Each remaining item is wired to its seam
// and left unexercised ON PURPOSE, so that the milestone that owns it has
// something to prove rather than something to discover.
//
// SCOPE FENCE (standing XMR-lane rule): everything under src/impl/xmr/. This
// tree is a WORK SOURCE for the pool, not part of the v37 share-chain record;
// nothing here activates v37 consensus and src/sharechain/v37 is not touched.
//
// Header-only. STL plus boost::asio; RandomX only when
// XMR_NATIVE_NODE_HAVE_RANDOMX is defined (the CMake option XMR_BUILD_RANDOMX).
// ---------------------------------------------------------------------------
#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <exception>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <boost/asio.hpp>

#include "impl/xmr/native/chain/xmr_chain_index.hpp"
#include "impl/xmr/native/chain/xmr_output_set.hpp"
#include "impl/xmr/native/chain/xmr_pow_gate.hpp"
#include "impl/xmr/native/anchor/xmr_anchor_pinned.hpp"
#include "impl/xmr/native/node/xmr_anchor_confirm.hpp"
#include "impl/xmr/native/node/xmr_chain_boot.hpp"
#include "impl/xmr/native/node/xmr_chain_snapshot_store.hpp"
#include "impl/xmr/native/node/xmr_genesis_blob.hpp"
#include "impl/xmr/native/node/xmr_monerod_http.hpp"
#include "impl/xmr/native/node/xmr_output_parts.hpp"
#include "impl/xmr/native/node/xmr_sync_driver.hpp"
#include "impl/xmr/native/node/xmr_sync_telemetry.hpp"
#include "impl/xmr/native/node/xmr_tx_relay_gate.hpp"
#include "impl/xmr/native/node/xmr_worker_loops.hpp"
#include "impl/xmr/native/p2p/chain_seeds.hpp"
#include "impl/xmr/native/p2p/xmr_peer_pool.hpp"
#include "impl/xmr/native/parity/xmr_parity_oracle.hpp"
#include "impl/xmr/native/parity/xmr_parity_report.hpp"
#include "impl/xmr/native/parity/xmr_soak_driver.hpp"
#include "impl/xmr/native/parity/xmr_txpool_parity.hpp"
#include "impl/xmr/native/relay/xmr_block_relay.hpp"
#include "impl/xmr/native/template/xmr_monerod_miner_data.hpp"
#include "impl/xmr/native/template/xmr_native_miner_data.hpp"
#include "impl/xmr/native/template/xmr_template_arm.hpp"
#include "impl/xmr/native/txpool/xmr_relayed_txpool.hpp"
#include "impl/xmr/native/txpool/xmr_tx_decode.hpp"           // decode_relayed_tx, DecodedTx
#include "impl/xmr/native/inject/xmr_operator_inject_pool.hpp"  // OperatorInjectPool (M-inject)
#include "impl/xmr/native/inject/xmr_inject_rate_limiter.hpp"   // InjectRateLimiter
#include "impl/xmr/native/inject/xmr_inject_sandbox.hpp"        // InjectSandbox

#if defined(XMR_NATIVE_NODE_HAVE_RANDOMX)
#include "impl/xmr/pow/randomx_verify.hpp"
#endif

namespace c2pool::xmr::native::rt {

namespace levinns = ::c2pool::xmr::native::levin;

// ---------------------------------------------------------------------------
// Which network, twice.
//
// FAKECHAIN (monerod --regtest) is the case that makes the two enums necessary
// rather than redundant: cryptonote::get_config(FAKECHAIN) returns the MAINNET
// config, so a regtest daemon speaks the mainnet network id, listens with the
// mainnet genesis block at height 0, and would drop a peer whose locator
// terminated in anything else -- while its hard-fork table is
// { v16 @ height 1 }, which is neither mainnet's nor any other network's.
// Verified against a live monerod 0.18.5.1 fakechain: get_block(0).hash ==
// 418015bb…32e3 (the mainnet genesis id) and hard_fork_info reports version 16
// at earliest_height 1.
// ---------------------------------------------------------------------------
enum class NativeNet : std::uint8_t { Mainnet = 0, Testnet = 1, Stagenet = 2, Regtest = 3 };

inline const char* to_string(NativeNet n) noexcept {
    switch (n) {
        case NativeNet::Mainnet:  return "mainnet";
        case NativeNet::Testnet:  return "testnet";
        case NativeNet::Stagenet: return "stagenet";
        case NativeNet::Regtest:  return "regtest";
    }
    return "?";
}

inline bool parse_native_net(const std::string& s, NativeNet& out) noexcept {
    if (s == "mainnet")  { out = NativeNet::Mainnet;  return true; }
    if (s == "testnet")  { out = NativeNet::Testnet;  return true; }
    if (s == "stagenet") { out = NativeNet::Stagenet; return true; }
    if (s == "regtest" || s == "fakechain") { out = NativeNet::Regtest; return true; }
    return false;
}

struct NetPair {
    levinns::XmrNet wire;        // network id + genesis id + default p2p port
    XmrNet          consensus;   // hard-fork table
};

inline NetPair resolve_nets(NativeNet n) noexcept {
    switch (n) {
        case NativeNet::Testnet:  return {levinns::XmrNet::Testnet,  XmrNet::Testnet};
        case NativeNet::Stagenet: return {levinns::XmrNet::Stagenet, XmrNet::Stagenet};
        case NativeNet::Regtest:  return {levinns::XmrNet::Mainnet,  XmrNet::Regtest};
        case NativeNet::Mainnet:  break;
    }
    return {levinns::XmrNet::Mainnet, XmrNet::Mainnet};
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------
struct NativeNodeConfig {
    NativeNet                net = NativeNet::Stagenet;
    std::vector<std::string> connect;              // operator-pinned "ip:port" peers
    // Source address for outbound levin connections; see XmrPeerPool::Config.
    // On the loopback regtest rig this is what keeps monerod's one-connection-
    // per-remote-IP rule from refusing us before the handshake.
    std::string              p2p_bind_ip;
    bool                     use_seeds = false;    // M0 runs against pinned peers
    std::uint64_t            peer_id   = 0;        // 0 => random, never 0 on the wire

    BootMode                 boot = BootMode::Genesis;
    std::string              anchor_path;          // BootMode::Anchor; "" = embedded
    // Format-2 O-backfill: a ChainOutputSet::serialize() snapshot re-derived to
    // the anchor's committed output/spent roots. When set (and the anchor is a
    // format-2 bundle) the node seeds the historical set so pre-anchor rings
    // resolve; empty leaves pre-anchor rings RingUnresolved (today's behaviour).
    std::string              output_set_path;

    // GATE 4's bound. An anchor is confirmed against the live network before
    // this node serves anything, and that confirm is not allowed to be
    // unbounded: at most `peers` distinct handshaked peers are asked, each gets
    // `per_peer_ms`, and the whole gate expires after `timeout_ms` -- as a
    // REFUSAL, never as a shrug. Defaults are in the struct; the node tool and
    // the pool consumer expose them so an operator on a slow link can widen the
    // window without being able to turn the gate off.
    AnchorConfirmConfig      anchor_confirm{};

    // ── RESUME WITHOUT RE-IBD ────────────────────────────────────────────────
    // Where the chain index's snapshot lives. Empty (the default, and what
    // every run before this shipped) means no persistence: a restart re-walks
    // the chain from the anchor, which is minutes on a fresh bundle and hours
    // of somebody else's bandwidth on a pool that has been up for a month.
    //
    // When set, the file is READ after gate 4 has confirmed the anchor and
    // WRITTEN on a clean stop and every `snapshot_every_s`. It is not a second
    // trust root: node/xmr_chain_snapshot_store.hpp binds the image to the
    // anchor identity the network just vouched for, and any failure -- absent,
    // corrupt, foreign network, different anchor -- falls back to the anchor
    // boot rather than to a weaker check. See that header for why the binding
    // is an envelope rather than a flag.
    std::string              snapshot_path;
    // Periodic save cadence in seconds. 0 = only on a clean stop, which loses
    // the session's progress to a kill -9; 300 is the shipped compromise.
    std::uint64_t            snapshot_every_s = 300;
    // COLD-BOOT-2: ChainIndexOptions::consumer_window (the catch-up download is
    // paced by the settlement's booked frontier). 0 = off.
    std::uint64_t            consumer_window = 0;
    // COLD-BOOT-3: the mainchain-event queue the pool daemon drains
    // (drain_mainchain_events). `chain_event_cap` is its hard bound; with
    // `chain_event_backpressure` (set by a consumer that drains it: the p2p-first
    // pool daemon) the bulk download waits while the queue holds cap / 2 or more
    // undrained events, so a catch-up burst cannot reach the cap. If it is
    // reached anyway (pushes, reorgs), the overflow is an ALARM, counted, and the
    // dropped heights are re-driven from the index's rows on the next drain.
    std::size_t              chain_event_cap = 8192;
    bool                     chain_event_backpressure = false;

    // A build without librandomx cannot check proof of work: the gate answers
    // Skipped, and the index connects blocks it never verified. That is a
    // legitimate thing to want (a build leg that cannot link RandomX, a
    // topology test) and an illegitimate thing to do by accident, so it is
    // opt-in and the status line says so. With RandomX compiled in this flag
    // does nothing: the verifier is always used.
    bool                     allow_unverified_pow = false;

    // The parity / backup arm. Empty host = no daemon at all, which C6 scores as
    // VOID samples rather than as agreement.
    std::string              monerod_rpc_host;
    std::uint16_t            monerod_rpc_port = 0;
    bool                     parity           = true;
    std::string              parity_ledger_path;
    std::string              c2pool_commit;        // one of the four graduation keys

    // M4's NEGATIVE CONTROL, disarmed unless a field is named.
    //
    // A harness that has never been seen to refuse is not a gate, so the M4
    // soak can perturb one required EQUALITY field of the NATIVE tip
    // observation by one unit (or withhold it) and watch the real comparator
    // fail the sample, the real streak reset, and graduation be refused. It
    // wraps the native tip observer only while armed; see
    // parity::PerturbingTipObserver. One consequence is deliberate and is
    // stated here rather than left to be discovered: while wrapped, the
    // oracle's dynamic_cast to ChainViewTipObserver no longer resolves, so the
    // PenaltyZone height class is not claimed during an injection run. An
    // injection run is a refusal experiment, not a coverage one.
    parity::TipFaultInjection tip_fault{};

    // THE BACKLOG REBUILD TRIGGER, in seconds. Non-zero (the default now, 3 s)
    // means the served template is rebuilt when the native POOL moves, not only
    // when the parent tip moves, at most once per this many seconds. 0 is the
    // legacy TIP-ONLY posture (what M0 through M2 shipped).
    //
    // Tip-only is byte-stable for miners already grinding a job, but it is also
    // why a native arm collects almost no fees, and it violates the good-citizen
    // hard rule: a block CONSUMES the pool, so at the instant of the tip move the
    // pool is empty; everything that arrives during the block interval would wait
    // for the NEXT tip move, by which time somebody else has mined it. The
    // template served for the whole interval would be the empty one built at its
    // start. The good-citizen rule requires that txs arriving mid-interval enter
    // the served template, so the default is on.
    //
    // A non-zero value admits the pool's backlog_version as a second rebuild
    // trigger, RATE-LIMITED to at most one admission per this many seconds --
    // which is the same bargain monerod's own get_block_template callers strike.
    // The cost is a rebuild that restamps the header timestamp under miners
    // mid-grind and shortens the retained job ring; the retained-epoch ring
    // absorbs it (in-flight jobs keep resolving from older generations).
    std::uint64_t            backlog_refresh_s = 3;

    TemplateArm              serve_arm = TemplateArm::Native;
    // Serve from the OTHER arm when the configured one is not ready. ON is the
    // production posture (a pool that stops serving templates stops paying its
    // miners). OFF is what makes a native-only claim falsifiable: with no
    // second answer available, "the template path made no daemon call" cannot
    // be satisfied by a quiet fallback.
    bool                     template_fallback = true;
    // R-ARMORDER, ruled SWITCHABLE: DaemonFirst stays the default (monerod
    // validates the block for free before our P2P identity is behind it, which
    // is what a daemon-assisted bring-up wants); the consumer sets P2pOnly for
    // --arm-order p2p-first, where the daemon is not consulted at all.
    ArmOrder                 relay_order = ArmOrder::DaemonFirst;

    // D-14, c2pool#1551: what the fork choice does at EQUAL cumulative
    // difficulty at the same height. PreferOwn adopts our own block (the
    // default, and the "what we build on" lever of the prefer-own rule);
    // FirstSeen is monerod's rule and is what a parity run compares against.
    // The consumer drives this from the SAME --same-height-tiebreak flag the
    // settlement accounting reads, so the two can never disagree.
    TieBreak                 fork_tie = TieBreak::PreferOwn;

    // The own-fork liveness guard (ChainIndexOptions::own_fork_bound_ms): how
    // long an own-mined tip may go unadopted by every peer before the node
    // abandons it and follows the peers' chain. 0 disables.
    std::uint64_t            own_fork_bound_ms = 240'000;
    // FORK-FUSE-2: the unknown-fork watch's stall period
    // (ChainIndexOptions::unknown_fork_stall_ms). 0 = the 30 min default.
    std::uint64_t            unknown_fork_stall_ms = 0;
    // The alt store's block count (ChainIndexOptions::alt_max_blocks). 0 = its default (k_alt).
    std::size_t              alt_max_blocks = 0;

    // The rows floor until its consumer's first report (ChainIndexOptions::rows_floor). nullopt: nobody reports one.
    // In force before the snapshot is read and before the walk begins: a row let go there does not come back.
    std::optional<std::uint64_t> rows_floor;
    // The rows the index keeps by count (ChainIndexOptions::row_retention). 0 = its default. As many final blocks of the
    // output set make one part (xmr_output_parts.hpp); a set of files with parts of another number loads all the same,
    // an image with more rows than this and no floor that explains them does not.
    std::size_t              row_retention = 0;

    // READ-ONLY PROBE against somebody else's daemon: handshake, TIMED_SYNC,
    // one NOTIFY_REQUEST_CHAIN, and not one block requested. See
    // SyncDriverConfig::probe_only.
    //
    // ONE EXCEPTION, added with gate 4 and named here rather than discovered:
    // on `boot == Anchor` a probe DOES request exactly one block -- the anchor
    // itself -- because the network confirm is not optional. Making the probe
    // the one mode that skips gate 4 would put a "trust this anchor without
    // asking" switch on the command line, which is the hole the gate exists to
    // close. It is still read-only in the sense the probe means: one 2003 out,
    // one 2004 in, nothing relayed, nothing served.
    bool                     probe_only = false;

    std::uint64_t            driver_tick_ms = 500;
    // TXPOOL-RESUME: after the relay gate opens, templates wait until the tx
    // pool is warm -- the first txpool-complement (2010) answer was admitted --
    // or this many ms passed, whichever comes first. 0 = no warm gate.
    std::uint64_t            txpool_warm_timeout_ms = 30'000;
    // A row sink on the chain index (ChainIndex::subscribe_rows), registered
    // before the boot so the seeded and restored rows reach it too. Empty: none.
    ChainIndex::RowSink      row_sink;
    // Called before a snapshot is written: what its blocks need on the disk
    // beside it (the follower rows) goes there first. It runs on the snapshot's
    // own loop, after the capture, with the node's index; what it throws is said
    // and the snapshot is written all the same. Not called for an image without
    // its overlay: that one resumes nothing. Empty: none.
    std::function<void(const ChainIndex&)> before_snapshot;
    std::size_t              verify_queue   = 4096;
    std::size_t              txpool_queue   = 2048;

    // OR-C2-8: on a private chain with one pinned peer the cohort test cannot
    // distinguish "at the tip" from "alone", so the publication gate is set
    // rather than inferred -- and the status line says it was forced.
    bool                     force_synced = false;

    // OPERATOR TX-INJECTION (2026-09-19 ruling), default OFF -- arming mirrors
    // Dash's --embedded-tx-inject. When on, submit_operator_inject() admits an
    // operator's ALREADY-SIGNED tx into the C3 pool AND records it in the
    // OperatorInjectPool, so the served template places it FIRST at highest
    // priority (mined even at 0 fee) with first claim on the block-weight cap,
    // and the good-citizen take-all tail fills the rest up to the cap. OFF makes
    // the served template byte-identical to the plain good-citizen path.
    bool                     operator_inject = false;
    // Default TTL (in blocks) applied to an inject submitted with expiry_height
    // == 0, so a pinned 0-fee inject cannot outlive the operator's intent: it is
    // dropped (and unpinned) once the tip passes tip_at_submit + this many
    // blocks. A finite default is required precisely because a pinned inject
    // bypasses C3's age eviction.
    std::uint64_t            operator_inject_ttl_blocks = 720;
    // #1680 lever. Cap on outstanding solicited-reply DoS credits (DosConfig::
    // max_solicited_credits). Default 8 = fix #1 armed: a 2008 answering our own
    // 2009 spends a credit instead of a block token. Set to 0 to DISABLE fix #1
    // (the pre-#1680 behaviour) while leaving fix #2 -- the GET_OBJECTS fallback
    // for a stranded park -- in place, which is exactly what the live fix-2 leg
    // needs to show a dropped missing-tx reply self-heals on its own.
    std::uint32_t            dos_solicited_credits = 8;
};

// One line per tip the node adopted: the M0 evidence record.
struct TipRecord {
    std::uint64_t height = 0;
    Hash          id{};
    Hash          prev_id{};
    U128          difficulty{};
    U128          cumulative_difficulty{};
    std::uint64_t timestamp = 0;
    std::uint64_t reward    = 0;
    std::uint64_t weight    = 0;
    bool          reorg     = false;
    std::uint64_t reorg_depth = 0;
};

struct NodeStatus {
    SyncState                    sync{};
    p2p::PoolTelemetry           pool{};
    SyncDriver::Stats            driver{};
    VerifyInbound::Stats         inbound{};
    TxSinkLoop::Stats            txsink{};
    WorkerLoop::Stats            verify_queue{};
    WorkerLoop::Stats            pool_queue{};
    ThreadWitnessPowSource::Witness randomx{};
    RandomXMode                  randomx_mode = RandomXMode::Disabled;
    ChainBoot::Stats             boot{};
    TxpoolStats                  txpool{};
    // C3's relay gate, as last published by publish_tx_gate_(). A pool that
    // holds nothing because the gate is shut and a pool that holds nothing
    // because the chain is quiet are the same picture without this flag.
    bool                         txpool_gate_open = false;
    // TXPOOL-RESUME: the pool's chain context, the warm latch and the back-fill.
    bool                         txpool_tip_known  = false;
    bool                         txpool_warm       = false;
    std::string                  txpool_warm_why;          // "complement" / "timeout" / ""
    std::uint64_t                txpool_warm_after_ms = 0; // gate open -> warm
    // Whether the output set resolves rings: off on a format-1 anchor, and from the moment it
    // could not follow the chain (output_set_left_behind_).
    bool                         rings_resolve     = false;
    // Of the output set's parts, how many are damaged: no ring with a member in one is resolved.
    std::size_t                  damaged_parts     = 0;
    std::uint64_t                complement_rounds = 0;    // answers admitted
    std::uint64_t                complement_txs    = 0;    // txs in those answers
    std::uint64_t                rpc_calls = 0;
    // Failed round trips on that same transport. A parity arm that is silently
    // failing every call still reports rpc_calls climbing, so the count alone
    // cannot distinguish "the judge is answering" from "the judge is gone".
    std::uint64_t                rpc_failures = 0;
    std::string                  template_arm;
    std::string                  io_threads;
    std::string                  verify_thread;
    // GOOD-CITIZEN sensors from the native miner-data source: the backlog the
    // selector was offered, what it chose (== what the served template carries),
    // and the invariant tripwire (a non-empty pool that yielded an empty
    // selection -- must stay 0).
    std::size_t                  citizen_pool_n = 0;
    std::size_t                  citizen_chosen_n = 0;
    std::uint64_t                good_citizen_violations = 0;
    // Template dup-tx hygiene: selectable txs the template left out because
    // the chain it extends already mined them (the race, caught); own blocks
    // the index refused as invalid (a tx already mined / key image spent /
    // duplicate); own forks the liveness guard abandoned; txs the pool refused
    // at admission because the chain already carries them.
    std::uint64_t                tmpl_dropped_mined = 0;
    std::uint64_t                own_invalid_refused = 0;
    std::uint64_t                own_forks_abandoned = 0;
    std::uint64_t                pool_already_mined = 0;
    // FORK-FUSE-2: the unknown-fork watch. state = normal / suspect / tripped;
    // blocks = above-version blocks refused (never charged); peers = distinct
    // peer groups that sent one since the tip last extended; alarms = SUSPECT
    // alarms raised; trips / clears; ids = above-version ids held back from the
    // want list, held = how often the want list held one back; not_understood
    // = relayed txs of a format above the implemented one.
    UnknownForkState             uf_state = UnknownForkState::Normal;
    std::uint64_t                uf_blocks = 0;
    std::size_t                  uf_peers = 0;
    std::uint64_t                uf_alarms = 0;
    std::uint64_t                uf_trips = 0;
    std::uint64_t                uf_clears = 0;
    std::uint64_t                uf_stalled_s = 0;
    std::uint64_t                uf_stall_s = 0;
    std::size_t                  uf_ids = 0;
    std::uint64_t                uf_held = 0;
    std::uint64_t                uf_not_understood = 0;
};

// ---------------------------------------------------------------------------
// NativeNode
// ---------------------------------------------------------------------------
class NativeNode {
public:
    explicit NativeNode(NativeNodeConfig cfg)
        : cfg_(std::move(cfg)),
          nets_(resolve_nets(cfg_.net)),
          verify_loop_("verify", cfg_.verify_queue),
          pool_loop_("txpool", cfg_.txpool_queue),
          index_(make_index_options_(), pow_witness_or_null_()),
          boot_(index_, cfg_.boot, p2p::genesis_id(nets_.wire), nets_.consensus),
          inbound_(verify_loop_, boot_),
          outputs_(/*first_output_index=*/0),
          txpool_(make_txpool_config_()),
          tx_sink_(pool_loop_, txpool_),
          native_src_(index_, txpool_, make_template_policy_(), &txpool_),
          tick_(io_) {
        if (cfg_.row_sink) index_.subscribe_rows(cfg_.row_sink);
    }

    NativeNode(const NativeNode&)            = delete;
    NativeNode& operator=(const NativeNode&) = delete;
    ~NativeNode() { stop(); }

    // -----------------------------------------------------------------------
    bool start(std::string& why) {
        why.clear();

        // --- RandomX ---------------------------------------------------------
        if (!init_pow_(why)) return false;

        // --- the trust root, when it does not come off the wire ---------------
        // The SOLO trust root: assembled here, checked by the same gate the
        // levin path uses. A node with no peers cannot ask for the genesis
        // blob, and without row 0 the index has no tip, no difficulty window
        // and therefore no template -- so this is the one thing that has to
        // happen before a peerless node can do anything at all.
        if (cfg_.boot == BootMode::LocalGenesis) {
            if (!boot_.boot_from_local_genesis(local_genesis_blob(nets_.wire), why))
                return false;
        }
        if (cfg_.boot == BootMode::Anchor) {
            // The 60 timestamps are not in the bundle by its own contract; the
            // state treats a short window as "no median", which is why an empty
            // vector is a degraded-but-honest boot rather than a wrong one.
            if (!boot_.boot_from_anchor(cfg_.anchor_path, nets_.consensus, {}, why))
                return false;
            // Gates 1..3 passed. Gate 4 -- the network confirm -- is now ARMED
            // and is settled further down, after the peer pool has peers to ask.
            // Until it settles, ChainBoot forwards nothing and serves nothing,
            // and this function does not return true.
            note_(std::string("[GATE-4] ") + anchor_boot_duty());
            note_(boot_.anchor_confirm().log_line());
            // THE PINNED SNAPSHOT (no --native-anchor): the compiled-in bundle
            // must be the one this release pins -- same file sha256, height and
            // block id -- and the boot log names it and the snapshot it expects.
            if (cfg_.anchor_path.empty()) {
                const PinnedSnapshot* pin = pinned_snapshot(nets_.consensus);
                const AnchorBundle* ab = boot_.anchor();
                if (pin == nullptr || ab == nullptr) {
                    why = std::string("no pinned snapshot is compiled in for network '")
                        + to_string(nets_.consensus) + "'; pass --native-anchor";
                    return false;
                }
                std::string pin_why;
                if (!pinned_anchor_matches(*pin, *ab, pin_why)) {
                    why = "pinned anchor refused: " + pin_why;
                    return false;
                }
                const std::string line = pinned_boot_line(*pin);
                note_(line);
                std::fprintf(stderr, "%s\n", line.c_str());
            }
        }

        index_.set_clock([] { return unix_seconds_(); });
        if (cfg_.force_synced) index_.force_synced(true);

        // Every tip the index adopts is recorded here and handed to the parity
        // oracle. This runs ON THE VERIFY THREAD (the index flushes its events
        // after releasing its own lock), which is what makes the native
        // observation the oracle takes later safe to read.
        index_.subscribe([this](const node::MainchainEvent& ev) { on_mainchain_(ev); });
        // COLD-BOOT-3: backpressure from the consumer's event queue onto the bulk
        // download (never onto the verify thread: nothing blocks, the index just
        // hands out no more chain-entry blocks until the queue drains).
        if (cfg_.chain_event_backpressure)
            index_.set_download_hold([this] { return chain_events_backpressured(); });

        // The txpool's INPUT-consensus step resolves rings and rejects on-chain
        // double-spends against `outputs_`. Wire it before the block stream can
        // feed anything, so the very first connected block's key images land in
        // the spent set the pool consults. On a genesis / regtest chain the set
        // numbers from 0 and is complete. On a FORMAT-2 anchor boot it numbers
        // from the anchor's real rct_output_count and the honest below-anchor gap
        // applies (a ring reaching below the anchor is RingUnresolved, never
        // mis-admitted). On a FORMAT-1 anchor boot the bundle carries no
        // rct_output_count, so the real base is unknown and resolution is disabled
        // below (all rings RingUnresolved) rather than mis-numbered from 0.
        //
        // Seed the numbering base from whatever boot resolved before any block
        // feeds the set (a no-op reseat on the empty set): 0 on genesis /
        // local-genesis, the anchor's rct_output_count on an anchor boot (the
        // chain view carries it through seed_from_anchor). Leaf 0 must be
        // numbered from the right base or every post-anchor ring is misnumbered.
        outputs_.reset_base(index_.view().rct_output_count());

        // Format-2 O-backfill (ruling R1): when the operator supplies an
        // output-set snapshot AND the node anchor-booted from a format-2 bundle,
        // seed the historical amount-0 output set and the spent-key-image set so
        // a ring reaching BELOW the anchor's numbering base resolves + CLSAG
        // runs, and a below-base double-spend is caught. The snapshot is trusted
        // only insofar as it re-derives to the roots the anchor committed
        // (ChainOutputSet::seed_from_snapshot fails closed otherwise). Wired
        // BEFORE the block stream, exactly like reset_base above.
        {
            const AnchorBundle* ab = boot_.anchor();
            if (!cfg_.output_set_path.empty()) {
                if (!ab || !ab->has_output_set()) {
                    why = "--native-output-set was given but the node did not boot from a "
                          "format-2 anchor (nothing to verify the snapshot against)";
                    return false;
                }
                {
                    std::ifstream f(cfg_.output_set_path, std::ios::binary);
                    if (!f) {
                        why = "cannot open output-set snapshot '" + cfg_.output_set_path + "'";
                        return false;
                    }
                }
                // PINNED: against the compiled-in anchor the file must be the
                // pinned snapshot byte for byte (size, then sha256), because the
                // root check below binds the per-block leaves, not the rows.
                const PinnedSnapshot* pin =
                    cfg_.anchor_path.empty() ? pinned_snapshot(nets_.consensus) : nullptr;
                if (pin != nullptr) {
                    const auto t0 = std::chrono::steady_clock::now();
                    std::string pin_why, got;
                    const PinnedSetCheck pc =
                        check_output_set_against_pin(cfg_.output_set_path, *pin, pin_why, &got);
                    if (pc != PinnedSetCheck::Ok) {
                        why = pin_why;
                        return false;
                    }
                    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                        std::chrono::steady_clock::now() - t0).count();
                    const std::string line = "[pinned] output-set snapshot sha256 " + got
                        + " matches the pin (" + std::to_string(pin->output_set_bytes)
                        + " bytes, hashed in " + std::to_string(ms) + " ms)";
                    note_(line);
                    std::fprintf(stderr, "%s\n", line.c_str());
                }
                // Mapped read-only and served in place (no heap copy of the
                // anchor snapshot); only post-anchor state lives in the heap.
                std::string seed_why;
                if (!outputs_.seed_from_snapshot_file(cfg_.output_set_path, *ab, seed_why)) {
                    why = "output-set snapshot rejected: " + seed_why;
                    return false;
                }
                const std::string line =
                    "[output-set] seeded from format-2 anchor snapshot: base="
                    + std::to_string(outputs_.first_output_index()) + " frontier="
                    + std::to_string(outputs_.frontier()) + " outputs="
                    + std::to_string(outputs_.output_count()) + " spent="
                    + std::to_string(outputs_.spent_count())
                    + " -- pre-anchor rings now RESOLVE";
                note_(line);
                std::fprintf(stderr, "%s\n", line.c_str());
            } else if (ab && ab->has_output_set()) {
                const std::string line =
                    "[output-set] format-2 anchor loaded WITHOUT --native-output-set: "
                    "pre-anchor rings remain RingUnresolved until O-backfill";
                note_(line);
                std::fprintf(stderr, "%s\n", line.c_str());
            } else if (cfg_.boot == BootMode::Anchor) {
                // FORMAT-1 anchor (no committed set, so no rct_output_count): the
                // real output numbering base is UNKNOWN. Numbering post-anchor
                // outputs from base=0 would misnumber an honest ring reaching
                // below the real base -- it would resolve to the WRONG post-anchor
                // output and be scored a forged ring (RingSigFail, a drop offence
                // against an honest peer). Fail closed: disable ring resolution so
                // every ring is RingUnresolved and no honest peer is mis-scored.
                // (The spent-key-image view still advances from connected blocks.)
                outputs_.disable_resolution();
                const std::string line =
                    "[output-set] format-1 anchor (no committed set): ring resolution "
                    "DISABLED -- all rings RingUnresolved (fail-closed) until O-backfill";
                note_(line);
                std::fprintf(stderr, "%s\n", line.c_str());
            }
        }

        txpool_.set_input_consensus_sources(&outputs_, &outputs_);
        // The chain's mined oracle: no path (a reorg re-admit racing the new
        // branch, a late relay) can put a tx the best chain already carries
        // back into the pool.
        txpool_.set_mined_oracle(&index_);

        index_.subscribe_txs([this](const BlockTxEvent& ev) {
            // C2 -> C3, SYNCHRONOUSLY, on the thread that moved the tip and
            // before the index returns to it. Evicting mined ids / spent key
            // images on the pool thread LATER let the template refresh race
            // it: a template built on the new tip in that window still carried
            // a tx the new tip had mined, and a share on it was a block every
            // monerod refused ("transaction already in blockchain") -- the
            // publish-arm verify, 8b2efacf at h=513. The template path also
            // filters against the chain itself (NativeMinerDataSource), so this
            // is the pool keeping itself honest, not the only guard.
            //
            // The output set is fed FIRST: the spent-key-image set must reflect
            // this block before the pool judges (or re-admits) anything against
            // it. on_block_connected also carries the block's RCT outputs when
            // the producer captured them (below-anchor history excepted); with
            // none captured it still advances key images. Both are set updates
            // under their own mutexes, and flush_events_ holds no index lock.
            //
            // The set's answer is read: a block it does not take, or cannot give
            // back, leaves it behind the chain, and its numbering is wrong from
            // there on.
            if (ev.kind == BlockTxEvent::Kind::Connected) {
                if (!outputs_.on_block_connected(ev))
                    output_set_left_behind_("did not take the block at height " + std::to_string(ev.height));
                txpool_.on_block_connected(ev);
            } else {
                if (!outputs_.on_block_disconnected(ev))
                    output_set_left_behind_("cannot give back the block at height " + std::to_string(ev.height)
                                            + ", which left the chain");
                txpool_.note_block_disconnected(ev);
            }
            // TXPOOL-RESUME-2: the output set now holds the index tip, so rings
            // judged from here on resolve against the whole chain: the relay
            // gate may open (and the back-fill be asked) right now, on the
            // block that closed the sync. See xmr_tx_relay_gate.hpp.
            if (ev.kind == BlockTxEvent::Kind::Connected) {
                const auto t = index_.view().tip();
                if (t && t->id == ev.block_id) {
                    {
                        std::lock_guard<std::mutex> lk(gate_mu_);
                        gate_latch_.note_outset_at_tip();
                    }
                    publish_tx_gate_();
                }
            }
            // Only the re-admission of a rolled-back block's bodies (a full
            // decode + verify each) and the inject upkeep go to the pool thread.
            pool_loop_.post([this, ev] {
                if (ev.kind == BlockTxEvent::Kind::Disconnected)
                    txpool_.readmit_disconnected(ev);
                // OPERATOR INJECT upkeep on a connected block: an inject that was
                // mined leaves C3 (so it would silently stop being offered), but
                // its ledger entry and pin must go too. Forget the mined ids,
                // reap anything the new tip aged out, and refresh the C3 pin to
                // the surviving set (pin() replaces, so this also unpins).
                if (cfg_.operator_inject && ev.kind == BlockTxEvent::Kind::Connected) {
                    for (const Hash& h : ev.tx_hashes) op_injects_.forget(h);
                    op_injects_.reap_expired(ev.height);
                    txpool_.pin(operator_pin_key_(), op_injects_.live_ids());
                }
            });
        });

        // OPERATOR INJECT: hand the served template the inject ledger/order
        // source (nullptr keeps the served template byte-identical to the plain
        // good-citizen path). Wired ONCE here, before any template is served.
        native_src_.set_operator_injects(cfg_.operator_inject ? &op_injects_ : nullptr);
        // TXPOOL-RESUME: no template until the pool is warm (see update_pool_warm_).
        native_src_.set_warm_gate(cfg_.txpool_warm_timeout_ms ? &pool_warm_ : nullptr);

        verify_loop_.start();
        pool_loop_.start();

        // --- the daemon arm (parity / backup only) ---------------------------
        if (!cfg_.monerod_rpc_host.empty() && cfg_.monerod_rpc_port != 0) {
            rpc_    = std::make_unique<MonerodHttp>(cfg_.monerod_rpc_host, cfg_.monerod_rpc_port);
            // Same good-citizen backlog-refresh policy as the native arm, so a
            // fallback onto the daemon arm does not fall back onto tip-only
            // (coinbase-only-with-a-full-pool) templates.
            tmpl::MonerodArmConfig mon_cfg;
            mon_cfg.backlog_refresh_s = cfg_.backlog_refresh_s;
            mon_src_ = std::make_unique<tmpl::MonerodMinerDataSource>(*rpc_, mon_cfg);
            mon_tip_ = std::make_unique<parity::MonerodTipObserver>(*rpc_);
            // M1's P-POOL arm. Constructed whenever a daemon endpoint is, so
            // that "the probe was never armed" is impossible to confuse with
            // "the probe found nothing": without an arm txpool_parity_sample()
            // returns an UNJUDGED report that says so.
            mon_pool_ = std::make_unique<parity::MonerodTxpoolObserver>(*rpc_);
        }

        tmpl::TemplateArmConfig arm_cfg;
        arm_cfg.serve    = cfg_.serve_arm;
        arm_cfg.fallback = cfg_.template_fallback;
        arm_cfg.shadow = (cfg_.serve_arm == TemplateArm::Native)
                             ? (mon_src_ ? std::optional<TemplateArm>(TemplateArm::Monerod)
                                         : std::nullopt)
                             : std::optional<TemplateArm>(TemplateArm::Native);
        arms_ = std::make_unique<tmpl::ArmResolver>(mon_src_.get(), &native_src_, arm_cfg);

        // --- the peer pool ---------------------------------------------------
        p2p::XmrPeerPool::Config pc;
        pc.net                    = nets_.wire;
        pc.link.handshake.net     = nets_.wire;
        pc.link.handshake.our_peer_id = cfg_.peer_id ? cfg_.peer_id : random_peer_id_();
        pc.manual_peers           = cfg_.connect;
        pc.bind_ip                = cfg_.p2p_bind_ip;
        pc.dos.max_solicited_credits = cfg_.dos_solicited_credits;   // #1680 lever
        pc.use_seeds              = cfg_.use_seeds;
        if (cfg_.probe_only) {
            // A READ-ONLY probe dials exactly what it was told to dial. The
            // pool learns addresses from the handshake peerlist and the plan
            // refills toward its target, so a probe left on the default would
            // quietly open connections to strangers on the public network --
            // observed once against stagenet, where the probe dialed a peer it
            // had just learned from the daemon it was probing.
            //
            // "What it was told to dial" is the PINNED peers plus, when the
            // operator asked for --seeds, the network's own seed set: a probe
            // is exactly how an operator checks that a mainnet bootstrap will
            // reach anybody at all, and sizing the budget by connect.size()
            // alone made `--seeds` with no --connect a silent no-op -- zero
            // dials, zero handshakes, and a verdict that read as "mainnet is
            // unreachable" rather than "this probe never dialled". The seed
            // allowance is small and fixed so the plan still cannot wander off
            // into peerlist strangers.
            //
            // The `use_seeds` assignment above is deliberately BEFORE this
            // block: it used to be after, which silently overwrote the probe's
            // own `pc.use_seeds = false` and made that line dead.
            const std::size_t budget =
                cfg_.connect.size() + (cfg_.use_seeds ? kProbeSeedDialBudget : 0);
            pc.dial.target_outbound      = budget;
            pc.dial.max_outbound         = budget;
            pc.dial.max_concurrent_dials = budget;
        }

        p2p::XmrPeerPool::Deps pd;
        pd.serving = &boot_;       // io-thread reads; the state_normal obligation
                                   // (pre-boot it answers for the genesis itself)
        pd.index   = &inbound_;    // enqueue-and-return onto the verify thread
        pd.txpool  = &tx_sink_;    // enqueue-and-return onto the pool thread
        pool_ = p2p::XmrPeerPool::create(io_, pc, pd);

        index_.set_fetcher(pool_.get());
        tx_sink_.set_faults([this](const PeerRef& p, PeerFault f, const std::string& w) {
            if (pool_) pool_->penalize(p, f, w);
        });

        // --- C5, constructed and armed, not driven in M0 ---------------------
        relay::RelayConfig rcfg;
        rcfg.policy.order = cfg_.relay_order;
        block_relay_ = std::make_unique<relay::LevinBlockRelay>(
            *pool_, relay::DaemonSubmitSink{}, &native_src_, &index_, rcfg);

        // --- C6 --------------------------------------------------------------
        if (cfg_.parity) {
            native_tip_ = std::make_unique<parity::ChainViewTipObserver>(index_.view());
            parity::ITipObserver* native_tip_seam = native_tip_.get();
            if (cfg_.tip_fault.armed()) {
                tip_fault_ = std::make_unique<parity::PerturbingTipObserver>(
                    *native_tip_, cfg_.tip_fault);
                native_tip_seam = tip_fault_.get();
                note_("[M4-INJECT] ARMED on the native tip field '" + cfg_.tip_fault.field
                    + (cfg_.tip_fault.absent ? "' (withhold)" : "' (perturb by one unit)")
                    + " after " + std::to_string(cfg_.tip_fault.after_samples)
                    + " observation(s): this run is a REFUSAL EXPERIMENT and its samples "
                      "are not honest parity evidence");
            }
            parity::ParityOracle::Deps od;
            od.native_tip  = native_tip_seam;
            od.monerod_tip = mon_tip_.get();
            od.served_arm  = arms_->arm(cfg_.serve_arm);
            od.shadow_arm  = arms_->shadow();
            GraduationKey key;
            key.c2pool_commit   = cfg_.c2pool_commit;
            key.monerod_version = "unknown";
            key.net             = to_string(cfg_.net);
            parity::ParityOracleConfig oc;
            oc.ledger_path = cfg_.parity_ledger_path;
            oracle_ = std::make_unique<parity::ParityOracle>(
                od, key, parity::GraduationPolicy::regtest_fast(), oc,
                [] { return unix_seconds_(); },
                [this](const std::string& line) { note_(line); });
        }

        // --- the sync driver -------------------------------------------------
        SyncDriverConfig dcfg;
        dcfg.probe_only = cfg_.probe_only;
        // telemetry: the own-fork bound (two target block times); its default when the guard is off
        dcfg.stall_report_ms = cfg_.own_fork_bound_ms != 0 ? cfg_.own_fork_bound_ms : ChainIndexOptions{}.own_fork_bound_ms;
        driver_ = std::make_unique<SyncDriver>(
            *pool_, boot_, index_, p2p::genesis_id(nets_.wire),
            [this] { return boot_.booted(); },
            [this] { return index_.refetch_wanted(); },
            [this] { return index_.bodies_wanted(); },   // #1680: stranded fluffy parks
            dcfg,
            // FORK-FUSE-3: a peer that sent an above-version block is backed
            // off for chain requests and gets no want-list batch.
            [this](const PeerRef& p) { return index_.unknown_fork_peer_flagged(p); });

        // --- threads ----------------------------------------------------------
        running_ = true;
        guard_   = std::make_unique<boost::asio::executor_work_guard<
            boost::asio::io_context::executor_type>>(io_.get_executor());
        io_thread_ = std::thread([this] { io_.run(); });
        {
            // The witness has to know which thread must never hash. It is
            // registered from INSIDE the io thread rather than guessed, so it
            // names the thread that actually runs the sockets.
            std::promise<void> ready;
            auto fut = ready.get_future();
            boost::asio::post(io_, [this, &ready] {
                if (witness_) witness_->forbid(std::this_thread::get_id());
                io_thread_id_ = std::this_thread::get_id();
                ready.set_value();
            });
            fut.wait();
        }

        pool_->start();
        for (const std::string& key : cfg_.connect) pool_->dial_now(key);

        // --- the cold-start address set --------------------------------------
        // p2p/xmr_peer_store.hpp's seed_from_tables() plants the compiled-in IP
        // seeds on the dial plan's own schedule, and that is all `--seeds` has
        // ever done: p2p::dns_seeds() existed, was pinned by the locator KAT,
        // and was called by nothing. On MAINNET that is the difference between
        // six fixed addresses -- shared by every c2pool node on earth, and the
        // obvious set to block -- and the live A-records monerod itself
        // bootstraps from. Resolved HERE, before gate 4, because the gate needs
        // handshaked peers to ask and a mainnet node with no --native-connect
        // has none until this runs.
        if (cfg_.use_seeds) seed_from_dns_();

        // --- GATE 4: the anchor, confirmed by the network, before we serve ----
        //
        // It runs HERE and not earlier because it needs handshaked peers, and
        // HERE and not later because the sync driver (armed on the next line)
        // is the thing that would start building on an unconfirmed root. It is
        // the last gate between a loaded bundle and a running node, and it is
        // fail-closed in both directions: a mismatch refuses, and so does an
        // exhausted peer set or an expired deadline.
        if (cfg_.boot == BootMode::Anchor && !run_anchor_confirm_(why)) {
            stop();
            return false;
        }

        // --- RESUME, strictly downstream of gate 4 ----------------------------
        // The snapshot is loaded HERE and nowhere earlier: on an anchor boot the
        // line above has just had the anchor confirmed by live peers, and the
        // envelope this reads is keyed to THAT anchor's height and id. A
        // snapshot can therefore only fast-forward the node along a chain whose
        // root the network vouched for moments ago; it can never stand in for
        // the confirm. If gate 4 refused, the return above means this line is
        // not reached and `snap_armed_` stays false, so the refused session
        // also cannot WRITE a snapshot over a good one.
        //
        // On a GENESIS boot the same line is what discharges the boot: the image
        // IS the trust root, so load_snapshot_() goes through ChainBoot and the
        // node never reaches the line below owed a genesis seed it would later
        // pay by resetting the very index it just resumed.
        //
        // Every failure below is the same failure -- carry on from the anchor,
        // or from the genesis seed -- which is why none of them returns false.
        if (!cfg_.snapshot_path.empty()) {
            try {
                load_snapshot_();
            } catch (const std::exception& e) {
                load_threw_(e.what());
            }
            keep_pair_();
            // The final blocks the set took in with its overlay go into parts here, and not in the first save: an
            // overlay of a build that made none holds every block since the anchor. This thread is the one writer
            // of these files until the loop below runs, and no miner is served yet.
            write_parts_("start");
            snap_loop_.start();
            snap_armed_ = true;
            snap_next_ms_ = now_ms_() + cfg_.snapshot_every_s * 1000;
        }

        arm_tick_();
        return true;
    }

    void stop() {
        if (!running_.exchange(false)) return;
        // A CLEAN stop is the one moment the on-disk image can be made exactly
        // current, so it is taken before anything is torn down. Armed only
        // after gate 4 settled (see start()), so a refused start never writes.
        // It runs on the snapshot's own loop, after the saves already asked for
        // there, and is waited for here: the verify loop it calls into is
        // stopped below, not before it.
        if (snap_armed_ && !save_snapshot_now("clean stop"))
            snap_log_(false, "[snapshot] not written (clean stop): the snapshot loop does not run");
        snap_loop_.stop();
        tick_.cancel();
        if (pool_) pool_->stop();
        if (guard_) guard_->reset();
        io_.stop();
        if (io_thread_.joinable()) io_thread_.join();
        verify_loop_.stop();
        pool_loop_.stop();
    }

    // -----------------------------------------------------------------------
    // Observation
    // -----------------------------------------------------------------------
    NodeStatus status() {
        NodeStatus s;
        s.sync    = index_.sync_state();
        s.pool    = pool_ ? pool_->telemetry() : p2p::PoolTelemetry{};
        s.inbound = inbound_.stats();
        s.txsink  = tx_sink_.stats();
        s.verify_queue = verify_loop_.stats();
        s.pool_queue   = pool_loop_.stats();
        s.boot         = boot_.stats();
        s.txpool       = txpool_.stats();
        s.txpool_gate_open = tx_gate_.load();
        s.txpool_tip_known  = txpool_.tip_known();
        s.txpool_warm       = pool_warm_.load();
        s.rings_resolve     = outputs_.resolution_enabled();
        s.damaged_parts     = outputs_.damaged_parts();
        s.complement_rounds = tx_sink_.complement_rounds();
        s.complement_txs    = tx_sink_.complement_txs();
        {
            std::lock_guard<std::mutex> lk(rec_mu_);
            s.txpool_warm_why      = warm_why_;
            s.txpool_warm_after_ms = warm_after_ms_;
        }
        s.rpc_calls    = rpc_ ? rpc_->calls() : 0;
        s.rpc_failures = rpc_ ? rpc_->failures() : 0;
        if (witness_) s.randomx = witness_->witness();
        s.randomx_mode = index_.pow_gate().mode();
        if (arms_)    s.template_arm = arms_->describe();
        // The driver's counters are only ever written on the verify thread, so
        // they are read there too rather than racing them.
        verify_loop_.call([this, &s] { if (driver_) s.driver = driver_->stats(); });
        s.io_threads   = thread_id_string_(io_thread_id_);
        s.verify_thread = thread_id_string_(verify_loop_.thread_id());
        s.citizen_pool_n          = native_src_.last_pool_n();
        s.citizen_chosen_n        = native_src_.last_chosen_n();
        s.good_citizen_violations = native_src_.good_citizen_violations();
        s.tmpl_dropped_mined      = native_src_.dropped_mined();
        s.own_invalid_refused     = index_.own_blocks_refused_invalid();
        s.own_forks_abandoned     = index_.own_forks_abandoned();
        s.pool_already_mined      = s.txpool.rejected_already_mined;
        {
            const UnknownForkWatch w = index_.unknown_fork_watch();
            s.uf_state          = w.state();
            s.uf_blocks         = index_.unknown_fork_blocks();
            s.uf_peers          = w.distinct_peers();
            s.uf_alarms         = w.suspect_alarms();
            s.uf_trips          = w.trips();
            s.uf_clears         = w.clears();
            s.uf_stalled_s      = w.stalled_ms() / 1000;
            s.uf_stall_s        = w.stall_ms() / 1000;
            s.uf_ids            = index_.unknown_fork_ids();
            s.uf_held           = index_.unknown_fork_refetch_held();
            s.uf_not_understood = s.txpool.rejected_not_understood;
        }
        return s;
    }

    // The pair on the disk is still the one this start could not take: the walk behind this index is in no snapshot, and
    // what the owner saves beside one, the weights of its rows, is not to take the place of that pair's either. Until a
    // save has put a pair of the walk there. From any thread.
    bool keeps_a_snapshot() const noexcept { return snap_keeps_.load(); }

    // How many transactions the relayed pool let go because a damaged part of the output set had passed them
    // (drop_spent_). A template made before the last of them may list one: who gives out jobs makes it anew when this
    // number moves. From any thread.
    std::uint64_t spent_dropped() const noexcept { return spent_dropped_.load(); }

    std::vector<TipRecord> tips() const {
        std::lock_guard<std::mutex> lk(rec_mu_);
        return tips_;
    }

    std::vector<std::string> take_log() {
        std::lock_guard<std::mutex> lk(rec_mu_);
        std::vector<std::string> out;
        out.swap(log_);
        return out;
    }

    // The C6 seam, run in the order the oracle's threading contract requires:
    // the daemon round trip on the CALLER's thread, the comparison on the
    // verify thread (a native observation reads the chain state view, which the
    // verify thread owns).
    std::vector<parity::SeamResult> parity_sample() {
        std::vector<parity::SeamResult> out;
        if (!oracle_) return out;
        if (mon_tip_) (void)mon_tip_->poll();
        verify_loop_.call([this, &out] { out = oracle_->drain(); });
        return out;
    }

    // -----------------------------------------------------------------------
    // M1: the P-POOL seam.
    //
    // ONE SAMPLE IS A COHERENT CAPTURE OR IT IS NOTHING. Three things have to be
    // true of it or the comparison is between two different questions:
    //
    //   * the native index must not have adopted a tip between the two reads --
    //     a connected block drops mined transactions from BOTH pools, but not at
    //     the same instant, so a sample that straddles one manufactures a set
    //     difference out of nothing;
    //   * the daemon must be at the same tip we are, for the same reason;
    //   * both arms must actually have answered.
    //
    // Any of those failing yields an UNJUDGED report with a reason, which the
    // tally counts as unjudged and never as agreement.
    //
    // The daemon round trip happens on the CALLER's thread and the native reads
    // happen where their owners live: the tip on the verify thread, the pool
    // facts under the pool's own mutex. Nothing here touches the io thread.
    parity::TxpoolParityReport txpool_parity_sample() {
        parity::TxpoolParityReport rep;
        if (!mon_pool_) {
            rep.why = "no monerod arm configured (--monerod-rpc)";
            pool_tally_.add(rep);
            return rep;
        }

        auto tip_key = [this](std::uint64_t& h, Hash& prev, Hash& id, bool& synced) {
            verify_loop_.call([&] {
                const ChainRow* t = index_.view().state().tip();
                synced = index_.view().sync_state().synced;
                if (t == nullptr) { h = 0; prev = Hash{}; id = Hash{}; synced = false; return; }
                h = t->height; prev = t->prev_id; id = t->id;
            });
        };

        std::uint64_t h0 = 0, h1 = 0;
        Hash prev0{}, prev1{}, id0{}, id1{};
        bool synced0 = false, synced1 = false;
        tip_key(h0, prev0, id0, synced0);
        if (!synced0) {
            rep.why = "native index has no synced tip yet";
            pool_tally_.add(rep);
            return rep;
        }

        // The daemon's answer carries its own `why` when it could not answer, so
        // the return value is not consulted: an unanswered arm must reach the
        // comparator as an unanswered arm, not as an early return that loses the
        // reason.
        (void)mon_pool_->poll();
        const std::vector<TxpoolFact> ours = txpool_.facts();

        tip_key(h1, prev1, id1, synced1);
        if (h0 != h1 || id0 != id1) {
            rep.height = h1;
            rep.why    = "incoherent capture: the native tip moved from height "
                       + std::to_string(h0) + " to " + std::to_string(h1)
                       + " while the two pools were being read";
            pool_tally_.add(rep);
            return rep;
        }

        if (mon_tip_) {
            // Poll the daemon's tip HERE rather than reading the cache the
            // P-TIP path filled. That cache is refreshed only when a new tip
            // arrives, so between blocks it can be seconds old -- and a stale
            // "the daemon is at our height" standing next to a LIVE read of the
            // daemon's pool is exactly the incoherent capture this guard exists
            // to refuse. Two extra RPCs per sample is what coherence costs.
            (void)mon_tip_->poll();
            const parity::ArmObservation& t = mon_tip_->observe();
            if (!t.have || t.height != h1) {
                rep.height = h1;
                rep.why = t.have
                    ? ("arms are at different tips: native " + std::to_string(h1)
                       + ", monerod " + std::to_string(t.height))
                    : ("monerod tip unknown: " + t.why);
                pool_tally_.add(rep);
                return rep;
            }
        }

        parity::PoolSnapshot native;
        native.arm  = "native";
        native.have = true;
        native.txs.reserve(ours.size());
        for (const TxpoolFact& f : ours) {
            parity::PoolTxObs o;
            o.id        = f.id;
            o.weight    = parity::Obs::u64(f.weight);
            o.fee       = parity::Obs::u64(f.fee);
            o.blob_size = parity::Obs::u64(f.blob_size);
            o.peers     = parity::Obs::u64(f.peers);
            o.evidence  = parity::Obs::u64(static_cast<std::uint64_t>(f.evidence));
            native.txs.push_back(std::move(o));
        }

        const parity::PoolSnapshot& theirs = mon_pool_->observe();

        parity::ClassifierInputs cls;
        cls.height = h1;
        rep = parity::compare_txpools(native, theirs, h1, prev1, cls);
        pool_tally_.add(rep);
        return rep;
    }

    const parity::TxpoolParityTally& txpool_tally() const noexcept { return pool_tally_; }
    bool has_monerod_pool_arm() const noexcept { return mon_pool_ != nullptr; }

    // -----------------------------------------------------------------------
    // HARNESS SEAM (M1). Feed a transaction blob to C3 as if a peer had relayed
    // it, and hand back the verdict.
    //
    // This is not a back door around the levin path: it is the SAME
    // IRelayedTxSink entry point C1 calls, run on the SAME pool thread, with a
    // PeerRef that says where it came from. It exists because two of M1's
    // proofs are about what the pool does with a transaction the daemon will
    // never relay to us -- the key-image twin, and the blob a wallet built with
    // do_not_relay so that the daemon and the native pool can be made to hold
    // DIFFERENT members of one double spend on purpose. There is no way to ask
    // a real peer for that.
    //
    // Nothing in the node calls it; only the harness does.
    TxRelayVerdict inject_relayed(std::vector<std::uint8_t> blob, std::uint64_t peer_id,
                                  bool fluff = true) {
        TxRelayVerdict out;
        PeerRef from;
        from.peer_id = peer_id;
        from.addr    = "harness-injected";
        std::vector<std::vector<std::uint8_t>> batch;
        batch.push_back(std::move(blob));
        pool_loop_.call([&] {
            std::vector<TxRelayVerdict> v = txpool_.on_relayed(from, std::move(batch), fluff);
            if (!v.empty()) out = v[0];
        });
        return out;
    }

    // -----------------------------------------------------------------------
    // OPERATOR TX-INJECTION -- the production gate (mirrors Dash submit_inject).
    //
    // Unlike inject_relayed (a raw harness feed straight into C3), this is the
    // full operator path: it arms behind --native-inject, throttles, sandboxes,
    // and -- the point of the whole subsystem -- records the accepted inject in
    // the OperatorInjectPool AND PINS it in C3, so the served template offers it
    // FIRST at highest priority (mined even at 0 fee) with first claim on the
    // block-weight cap. It never signs, never mutates the blob, and touches no
    // coinbase / settlement state (reward-neutral by construction).
    //
    // ORDER (the Dash contract, ported): enabled? -> oversize refused
    // charged-free (before the limiter) -> rate limiter by origin (charged on
    // attempt) -> decode + sandbox (bounded work, before the heavy BP+ verify)
    // -> reconcile expiry vs tip -> would_admit (cheap ledger gate) -> C3
    // on_relayed -> map the verdict -> admit into the ledger -> pin in C3. A
    // Duplicate from C3 (the network already relayed it) is ACCEPTED with cause
    // ok-already-in-pool, because for XMR priority lives in SELECTION, not in a
    // mempool fee-delta -- there is nothing to refuse. NotSynced refuses, as
    // monerod ignores relayed txs off the tip.
    enum class InjectOrigin : std::uint8_t { Local, Peers };
    struct InjectSubmitResult {
        bool        ok    = false;
        std::string cause = "ok";   // named verdict (Dash DEF3 discipline)
        Hash        id{};
    };

    InjectSubmitResult submit_operator_inject(std::vector<std::uint8_t> blob,
                                              std::uint32_t flags = InjectFlags::PriorityRequest,
                                              std::uint64_t expiry_height = 0,
                                              InjectOrigin  origin = InjectOrigin::Local) {
        std::lock_guard<std::mutex> gate(inject_gate_mu_);
        InjectSubmitResult r;

        // 1) enabled?
        if (!cfg_.operator_inject) { r.cause = "inject-disabled"; return r; }

        // 2) oversize refused charged-free, BEFORE the limiter is charged.
        const std::uint64_t blob_size = blob.size();
        if (blob_size == 0) { r.cause = "inject-empty"; return r; }
        if (blob_size > OperatorInjectPool::kMaxInjectTxBytes) {
            r.cause = "inject-pool-oversize"; return r;
        }

        // 3) rate limiter by origin, charged on the ATTEMPT (DoS placement).
        const std::time_t now = static_cast<std::time_t>(unix_seconds_());
        InjectRateLimiter& lim =
            (origin == InjectOrigin::Peers) ? inject_lim_peers_ : inject_lim_local_;
        auto rl = lim.try_consume(blob_size, now);
        if (!rl.ok()) { r.cause = rl.name(); return r; }

        // 4) decode + sandbox (bounded work before the heavy BP+ verify in C3).
        DecodedTx d;
        if (decode_relayed_tx(blob, d) != TxDecodeStatus::Ok) {
            r.cause = "inject-decode-failed"; return r;
        }
        auto sb = InjectSandbox::vet(d.w);
        if (!sb.ok()) { r.cause = sb.name(); return r; }
        r.id = d.id;

        // 4b) DAEMON-FIRST NAMED-REFUSAL. Under the daemon-first arm the found
        //     block is submitted to monerod, which rejects a 0-fee/un-relayable
        //     tx ("Block not accepted"); refuse it HERE, by name, before it can
        //     pin. The p2p-first arm is the supported home for a 0-fee inject:
        //     its native submit always mines it (proven).
        if (const char* dfr = OperatorInjectPool::daemon_first_refusal(
                /*daemon_first_arm  */ cfg_.relay_order != ArmOrder::P2pOnly,
                /*monerod_configured*/ !cfg_.monerod_rpc_host.empty() && cfg_.monerod_rpc_port != 0,
                /*fee               */ d.w.fee);
            dfr[0] != '\0') {
            r.cause = dfr;
            note_(std::string("[INJECT] refused: ") + dfr
                + " -- a 0-fee operator inject is un-relayable under --arm-order "
                  "daemon-first; run --arm-order p2p-first, where the native submit "
                  "always mines it");
            return r;
        }

        // 5) reconcile: reap injects the tip has aged out, then default a FINITE
        //    expiry so a pinned 0-fee inject cannot live forever.
        std::uint64_t tip = 0;
        if (auto t = index_.tip()) tip = t->height;
        op_injects_.reap_expired(tip);
        if (expiry_height == 0) expiry_height = tip + cfg_.operator_inject_ttl_blocks;

        // 6) would_admit (cheap ledger gate). A Duplicate in the ledger is fine
        //    -- re-submitting an already-tracked inject is a no-op accept.
        auto wa = op_injects_.would_admit(d.id, blob_size);
        if (wa != OperatorInjectPool::Admit::Ok &&
            wa != OperatorInjectPool::Admit::Duplicate) {
            r.cause = OperatorInjectPool::admit_name(wa); return r;
        }

        // 7) into C3 (the body/includability + key-image-conflict authority).
        TxRelayVerdict v = inject_relayed(std::move(blob), OPERATOR_PEER_ID, /*fluff*/true);
        using Reason = TxRelayVerdict::Reason;
        if (v.reason == Reason::NotSynced) { r.cause = "inject-c3-NotSynced"; return r; }
        if (v.reason != Reason::Accepted && v.reason != Reason::Duplicate) {
            r.cause = std::string("inject-c3-") + to_string(v.reason); return r;
        }

        // 8) record in the inject ledger (idempotent on a ledger Duplicate).
        op_injects_.admit(d.id, flags, expiry_height, blob_size, d.w.weight, d.w.fee,
                          static_cast<std::uint64_t>(now));

        // 9) PIN the whole live inject set in C3 under a reserved key, so a
        //    0-fee inject survives cap/age eviction between submit and snapshot.
        //    pin() replaces the set, so re-pinning live_ids() also unpins any id
        //    reap dropped in step 5.
        txpool_.pin(operator_pin_key_(), op_injects_.live_ids());

        r.ok    = true;
        r.cause = (v.reason == Reason::Duplicate) ? "ok-already-in-pool" : "ok";
        return r;
    }

    // Read-only inject sensors for the status line / tests.
    std::size_t inject_pool_size()      const { return op_injects_.size(); }
    std::size_t inject_last_placed()    const { return native_src_.last_inject_n(); }
    std::size_t inject_last_dropped()   const { return native_src_.last_inject_dropped(); }

    // -----------------------------------------------------------------------
    // M4: DRIVING THE P-TPL SEAM.
    //
    // Nothing in M0..M3 called IParityOracle::on_serve. The tip probe fires by
    // itself because the index publishes an event at every height; the template
    // probe only fires when somebody SERVES a template, and in this harness
    // nobody did -- so a soak run on the existing code would have accumulated a
    // long P-TIP streak and never once compared a template, which is half of
    // what the M4 criterion actually asks for.
    //
    // This is that caller. Three things about it are deliberate:
    //
    //   * THE POSTURE IS STRICT. It resolves arm(serve_arm) directly rather
    //     than through ArmResolver::serving(), because serving() falls back to
    //     the other arm when the configured one is not ready. That fallback is
    //     right in production and fatal to a parity claim: a leg that quietly
    //     served monerod for an hour is not evidence about the native arm. An
    //     unready arm therefore yields no sample and says why.
    //
    //   * THE ARTEFACT IS CARRIED. on_serve takes the MinerData that would have
    //     gone out, not an epoch to re-read later, which is what keeps
    //     SERVED-MISMATCH provable (contracts/parity.hpp says why).
    //
    //   * THREADING follows parity_sample(): the daemon round trip happens on
    //     the CALLER's thread, and the native arm's snapshot -- which reads the
    //     chain state view the verify thread owns -- happens on the verify
    //     thread. The oracle's on_serve is enqueue-and-return either way.
    struct ServeProbe {
        bool          served = false;
        std::string   arm;
        std::uint64_t height = 0;
        std::size_t   backlog = 0;
        std::string   why;          // when !served
    };

    ServeProbe m4_serve_probe() {
        ServeProbe p;
        if (!oracle_ || !arms_) { p.why = "no parity oracle on this node"; return p; }
        if (mon_src_) (void)mon_src_->poll();      // the RPC, on the caller's thread
        IMinerDataSource* src = arms_->arm(cfg_.serve_arm);
        if (src == nullptr) {
            p.why = std::string("configured serving arm '") + to_string(cfg_.serve_arm)
                  + "' is not present on this node";
            return p;
        }
        p.arm = src->name();
        verify_loop_.call([&] {
            const MinerDataReadiness rd = src->readiness();
            if (!rd.ok()) { p.why = rd.why.empty() ? std::string("arm not ready") : rd.why; return; }
            std::string why;
            const std::optional<node::MinerData> md = src->snapshot(&why);
            if (!md) { p.why = why.empty() ? std::string("arm produced no snapshot") : why; return; }
            p.height  = md->height;
            p.backlog = md->tx_backlog.size();
            p.served  = true;
            oracle_->on_serve(src->epoch(), *md, src->name());
        });
        return p;
    }

    // The daemon version and nettype, straight from get_info. The M4 ledger's
    // key names the daemon it was judged against, and "unknown" is not a name.
    parity::MonerodTipObserver* monerod_tip() noexcept { return mon_tip_.get(); }
    // Non-null only while the M4 fault injector is armed.
    parity::PerturbingTipObserver* tip_fault() noexcept { return tip_fault_.get(); }

    parity::ParityOracle* oracle() noexcept { return oracle_.get(); }
    ChainIndex&           index()  noexcept { return index_; }
    RelayedTxPool&        txpool() noexcept { return txpool_; }
    tmpl::ArmResolver*    arms()   noexcept { return arms_.get(); }
    // The daemon arm as its CONCRETE type: a consumer that resolves to it owes
    // it the get_miner_data round trip, and poll() is not on the interface.
    // Null when no daemon endpoint was configured.
    tmpl::MonerodMinerDataSource* monerod_source() noexcept { return mon_src_.get(); }
    const NativeNodeConfig& config() const noexcept { return cfg_; }
    const NetPair&          nets()   const noexcept { return nets_; }

    // -----------------------------------------------------------------------
    // M3: THE DAEMONLESS TIP FEED.
    //
    // M0 proved the node follows a live tip; nothing consumed that stream. The
    // pool's settlement finality did -- but from the OTHER index, the
    // monerod-mirroring one the X2 adapter fills from get_miner_data. This is
    // the seam that lets the pool's finalize driver be driven by the chain this
    // node verified itself.
    //
    // WHY A QUEUE AND NOT A CALLBACK. The index flushes its events on the
    // VERIFY thread, and everything downstream of the finalize driver -- the
    // W6 settlement store, the OWED ledger, the V37 engine submission -- is
    // main-thread-owned in this daemon. Handing the verify thread a callback
    // into that would put consensus bookkeeping behind a lock it has never
    // taken. So the events are queued here and the main loop drains them, in
    // arrival order, at exactly the point where it used to call pump_poll().
    //
    // The C5 relay's PREFER-OWN submit_to_own_index feeds this same queue for
    // our OWN found block: we do not wait to hear our block back from a peer.
    std::vector<node::MainchainEvent> drain_mainchain_events() {
        std::vector<node::MainchainEvent> out;
        std::uint64_t lo = 0, hi = 0;
        bool redrive = false;
        {
            std::lock_guard<std::mutex> lk(rec_mu_);
            out.swap(chain_events_);
            chain_events_n_.store(0, std::memory_order_relaxed);
            if (ev_overflow_pending_) {
                redrive = true; lo = ev_overflow_lo_; hi = ev_overflow_hi_;
                ev_overflow_pending_ = false; ev_overflow_lo_ = ev_overflow_hi_ = 0;
            }
        }
        if (!redrive) return out;
        // COLD-BOOT-3: the queue overflowed since the last drain. The dropped
        // events' heights are re-driven from the index's CURRENT best chain (the
        // index lock only; rec_mu_ is not held), as Extend events ahead of the
        // retained ones, in ascending height. A height the index no longer
        // retains cannot be re-driven: it is counted and alarmed (the consumer's
        // tri-state canonical test then HOLDS it as Unknown -- never a drop).
        std::vector<node::MainchainEvent> re;
        std::uint64_t lost = 0;
        for (std::uint64_t h = lo; h <= hi; ++h) {
            const auto b = index_.by_height(h);
            if (!b) { ++lost; continue; }
            node::MainchainEvent ev;
            ev.kind  = node::MainchainEventKind::Extend;
            ev.block = *b;
            re.push_back(ev);
        }
        {
            std::lock_guard<std::mutex> lk(rec_mu_);
            ev_redriven_ += re.size();
            ev_unrecoverable_ += lost;
        }
        std::fprintf(stderr, "[native] ALARM chain-event queue overflow: heights [%llu, %llu] re-driven from the index "
                             "(%zu events, %llu no longer retained -> HELD by the consumer as Unknown)\n",
                     (unsigned long long)lo, (unsigned long long)hi, re.size(), (unsigned long long)lost);
        std::fflush(stderr);
        re.insert(re.end(), std::make_move_iterator(out.begin()), std::make_move_iterator(out.end()));
        return re;
    }

    // COLD-BOOT-3: the event queue's overflow evidence. `dropped` events left the
    // queue at the hard cap (each one ALARMED, never silent); `redriven` of their
    // heights were delivered again from the index, `unrecoverable` were not.
    struct ChainEventQueueStats {
        std::uint64_t dropped = 0, redriven = 0, unrecoverable = 0, backpressure_engaged = 0;
        std::size_t   high_water = 0;
    };
    ChainEventQueueStats chain_event_queue_stats() const {
        std::lock_guard<std::mutex> lk(rec_mu_);
        return ChainEventQueueStats{ev_dropped_, ev_redriven_, ev_unrecoverable_, ev_bp_engaged_, ev_high_water_};
    }
    // True while the queue holds cap / 2 or more undrained events.
    bool chain_events_backpressured() const noexcept {
        const std::size_t cap = cfg_.chain_event_cap ? cfg_.chain_event_cap : 8192;
        return chain_events_n_.load(std::memory_order_relaxed) >= cap / 2;
    }

    // How many events the feed has produced since start, whether or not anyone
    // drained them. A tip driver that produced nothing and a consumer that
    // dropped everything look identical without this.
    // COLD-BOOT-2 (D4a): snapshot saves written / failed since start (+ the last failure). `off_loop`: the saves that
    // ran on another thread than the snapshot's own loop; 0 says that no two saves can have met.
    struct SnapshotStats { std::uint64_t ok = 0, failed = 0; std::string last_failure; std::uint64_t off_loop = 0; };
    SnapshotStats snapshot_stats() const {
        std::lock_guard<std::mutex> lk(rec_mu_);
        return SnapshotStats{snap_ok_, snap_failed_, snap_last_fail_, snap_off_loop_};
    }

    // Asks for a snapshot save and waits for its end. It runs on the snapshot's own loop, after the saves asked for
    // before it. false: that loop does not run (no snapshot path, before start() is through, after stop()) and nothing
    // was asked for. Not from the snapshot's loop or the verify loop.
    bool save_snapshot_now(const char* occasion) {
        return snap_loop_.call([this, occasion] { save_on_loop_(occasion); });
    }

    std::uint64_t mainchain_events_seen() const {
        std::lock_guard<std::mutex> lk(rec_mu_);
        return chain_events_seen_;
    }

    // COLD-BOOT-3: what this process booted from, for the operator's cold-boot
    // line. `boot_anchor_height` is the anchor bundle gate 4 confirmed (0 on a
    // genesis boot) -- NOT index().anchor_height(), which after a snapshot
    // resume is the snapshot's base row. `resumed` is set when a snapshot was
    // installed; `base` / `tip` are the resumed index's base row and tip.
    struct BootOrigin { std::uint64_t boot_anchor_height = 0; bool resumed = false; std::uint64_t base = 0, tip = 0; };
    BootOrigin boot_origin() const {
        BootOrigin o;
        o.boot_anchor_height = cfg_.boot == BootMode::Anchor ? snapshot_key_().anchor_height : 0;
        std::lock_guard<std::mutex> lk(rec_mu_);
        o.resumed = resumed_; o.base = resumed_base_; o.tip = resumed_tip_;
        return o;
    }

    // -----------------------------------------------------------------------
    // A START'S ASK for one block (xmr_chain_boot.hpp, BlockAsker): does a
    // block with this id exist at this height, asked from the Monero peers by
    // its id. For a pool node whose pool began below the rows this node holds,
    // or above its walk. The bound is gate 4's (cfg_.anchor_confirm); gate 4,
    // the index and the snapshot key are not touched by it.
    //
    // begin_block_ask starts a new ask, poll_block_ask goes on with it and says
    // what has come: a poll and not a wait, so a start that also has its own
    // walk to follow keeps following it, and a stop signal ends the ask. Both
    // run on the verify thread, where request_objects belongs and where the
    // answers arrive (as run_anchor_confirm_). No ask begun, or a node that is
    // stopping: NoAnswer. end_block_ask ends an ask that is still open.
    // -----------------------------------------------------------------------
    void begin_block_ask(std::uint64_t height, const Hash& id) {
        verify_loop_.call([&] {
            if (!pool_) return;   // not started
            asker_ = std::make_unique<BlockAsker>(boot_, *pool_, cfg_.anchor_confirm,
                                                  [this] { return now_ms_(); }, height, id);
        });
        note_("[start] asking the Monero peers for block " + anchor_codec::to_hex(id) + " at height "
              + std::to_string(height) + ": up to " + std::to_string(cfg_.anchor_confirm.peers) + " peer(s), "
              + std::to_string(cfg_.anchor_confirm.per_peer_ms) + " ms each, "
              + std::to_string(cfg_.anchor_confirm.timeout_ms) + " ms in total");
    }
    BlockAsk poll_block_ask() {
        BlockAsk a;
        a.state = BlockAskState::NoAnswer;
        verify_loop_.call([&] {
            if (asker_) a = asker_->poll();
        });
        return a;
    }
    void end_block_ask() {
        verify_loop_.call([&] {
            asker_.reset();
            boot_.end_block_ask();
        });
    }

    // C5, for the consumer that actually found a block. Null before start().
    relay::LevinBlockRelay* block_relay() noexcept { return block_relay_.get(); }

    // Force the publication gate after the fact (the regtest / single-peer case).
    void force_synced(bool v) { index_.force_synced(v); }

private:
    // --- construction helpers (called from the member initialiser list) -----
    ChainIndexOptions make_index_options_() const {
        ChainIndexOptions o;
        o.net = nets_.consensus;
        o.tie = cfg_.fork_tie;          // D-14, driven by --same-height-tiebreak
        o.own_fork_bound_ms = cfg_.own_fork_bound_ms;
        o.consumer_window = cfg_.consumer_window;   // COLD-BOOT-2
        if (cfg_.unknown_fork_stall_ms) o.unknown_fork_stall_ms = cfg_.unknown_fork_stall_ms;
        if (cfg_.alt_max_blocks) o.alt_max_blocks = cfg_.alt_max_blocks;
        o.rows_floor = cfg_.rows_floor;
        if (cfg_.row_retention) o.row_retention = cfg_.row_retention;
        return o;
    }

    TxpoolConfig make_txpool_config_() const {
        TxpoolConfig c;
        return c;
    }

    tmpl::NativeTemplatePolicy make_template_policy_() const {
        tmpl::NativeTemplatePolicy p;
        // On a private chain one pinned peer is the correct configuration, so
        // the peer floor is off; it is a flag rather than a refusal anyway.
        p.min_peers = 0;
        p.backlog_refresh_s = cfg_.backlog_refresh_s;
        // GOOD-CITIZEN: the served arm always builds from the good-citizen
        // selection over the admitted backlog (operator hard rule). The default
        // is on; nothing on the node config turns it off (that is a KAT/shadow
        // knob), so the live path always honours the rule.
        p.good_citizen = true;
        return p;
    }

    // The index takes an IPowSource by reference in its constructor, before
    // start() can decide whether RandomX is available. So the witness is
    // constructed first over a placeholder source and re-pointed at the real
    // verifier in init_pow_() through PowGate::set_source() -- which is exactly
    // why that setter exists.
    IPowSource& pow_witness_or_null_() {
        if (!witness_) witness_ = std::make_unique<ThreadWitnessPowSource>(null_pow_);
        return *witness_;
    }

    bool init_pow_(std::string& why) {
#if defined(XMR_NATIVE_NODE_HAVE_RANDOMX)
        verifier_ = std::make_unique<::c2pool::xmr::LightVerifier>();
        if (!verifier_->init()) {
            why = "RandomX LightVerifier init failed (two 256 MiB caches + a light VM)";
            return false;
        }
        rx_source_ = std::make_unique<LightVerifierPowSource<::c2pool::xmr::LightVerifier>>(
            *verifier_, RandomXMode::LightJit);
        // Re-point the witness at the real verifier IN PLACE. The witness object
        // keeps its address on purpose: the index cached the IPowSource* it was
        // constructed with, so replacing the object here would dangle it.
        witness_->set_inner(*rx_source_);
        return true;
#else
        if (!cfg_.allow_unverified_pow) {
            why = "this build has no librandomx, so proof of work cannot be checked: "
                  "every block would connect unverified. Pass --allow-unverified-pow "
                  "to run anyway, or build with -DXMR_BUILD_RANDOMX=ON";
            return false;
        }
        return true;
#endif
    }

    static std::uint64_t random_peer_id_() {
        std::random_device rd;
        std::mt19937_64 gen(rd());
        std::uint64_t v = 0;
        while (v == 0) v = gen();   // a zero peer id is a handshake refusal
        return v;
    }

    static std::string thread_id_string_(const std::thread::id& id) {
        std::ostringstream os;
        os << id;
        return os.str();
    }

    static std::uint64_t unix_seconds_() {
        using namespace std::chrono;
        return static_cast<std::uint64_t>(
            duration_cast<seconds>(system_clock::now().time_since_epoch()).count());
    }

    // A synthetic peer id for operator-injected txs, in the same 0xC200_00xx
    // block the harness inject uses, so the C3 relay attributes them distinctly.
    static constexpr std::uint64_t OPERATOR_PEER_ID = 0xC2000002ull;
    // The reserved C3 pin key under which the whole live operator-inject set is
    // pinned (distinct from the per-generation template pins the miner-data
    // source uses; those key on a template id, this one is a fixed sentinel).
    static Hash operator_pin_key_() { Hash k{}; k.fill(0xC2); return k; }

    void arm_tick_() {
        if (!running_) return;
        tick_.expires_after(std::chrono::milliseconds(cfg_.driver_tick_ms));
        tick_.async_wait([this](const boost::system::error_code& ec) {
            if (ec || !running_) return;
            const std::uint64_t now = now_ms_();
            verify_loop_.post([this, now] {
                                  if (driver_) {
                                      driver_->tick(now);
                                      sync_edges_();
                                  }
                                  // Own-fork liveness guard: an own-mined
                                  // tip no peer adopts past the bound is
                                  // abandoned (ChainIndex::check_own_fork).
                                  {
                                      std::string ofw;
                                      if (index_.check_own_fork(now, &ofw)) {
                                          const std::string line =
                                              "[own-fork] LIVENESS GUARD: " + ofw
                                              + " -- following the peers' chain";
                                          note_(line);
                                          std::fprintf(stderr, "%s\n", line.c_str());
                                      }
                                  }
                                  // FORK-FUSE-2: the unknown-fork watch
                                  // trips on quorum + stall and clears on a
                                  // 2-block v16 extension; it prints its own
                                  // loud line. The tx gate below follows it.
                                  {
                                      const auto ufe = index_.check_unknown_fork(now);
                                      if (ufe == UnknownForkWatch::Event::Tripped)
                                          note_("[HF-FUSE] unknown-fork TRIPPED: templates and tx admission withdrawn");
                                      else if (ufe == UnknownForkWatch::Event::Cleared)
                                          note_("[HF-FUSE] unknown-fork CLEARED: templates and tx admission resumed");
                                  }
                                  // TXPOOL-RESUME-2: a tick runs on the
                                  // verify thread between flushes, so every
                                  // block the index connected has been fed to
                                  // the output set by now.
                                  {
                                      std::lock_guard<std::mutex> lk(gate_mu_);
                                      gate_latch_.note_outset_at_tip();
                                  }
                                  publish_tx_gate_();
                                  update_pool_warm_(now);
                                  // GOOD-CITIZEN: feed the wall clock (unix
                                  // seconds) to the miner-data source so the
                                  // backlog-refresh rate limit is actually
                                  // honoured on the live node -- without a
                                  // set_now caller the "at most once per
                                  // backlog_refresh_s" clause is inert and the
                                  // cadence collapses to the provider poll.
                                  native_src_.set_now(unix_seconds_());
                              },
                              /*control=*/true);
            // The periodic save. Posted to its OWN loop, never run here: the
            // serialization takes the index lock and the write touches a disk,
            // and neither belongs on the io thread that is servicing sockets or
            // on the verify thread that is connecting blocks.
            if (snap_armed_ && cfg_.snapshot_every_s != 0 && now >= snap_next_ms_) {
                snap_next_ms_ = now + cfg_.snapshot_every_s * 1000;
                snap_loop_.post([this] { save_on_loop_("periodic"); });
            }
            arm_tick_();
        });
    }

    std::uint64_t now_ms_() const {
        using namespace std::chrono;
        return static_cast<std::uint64_t>(
            duration_cast<milliseconds>(steady_clock::now() - epoch_).count());
    }

    // -----------------------------------------------------------------------
    // GATE 4, driven.
    //
    // load_anchor()'s three gates judged the bundle against itself; this one
    // asks the network. The driver issues NOTIFY_REQUEST_GET_OBJECTS for
    // bundle.id to one handshaked peer at a time, ChainBoot::on_objects hands
    // the answering blob to AnchorNetworkConfirm, and the confirm recomputes
    // the id from those bytes (never taking the peer's word) and reads the
    // block's own height out of its coinbase.
    //
    // WHICH THREAD. IChainFetcher's contract puts request_objects on the C2
    // verify thread, and ChainBoot::on_objects already runs there, so the whole
    // gate is driven from that thread via verify_loop_.call() -- while THIS
    // function blocks on the consumer's thread, which is exactly what "refuse
    // to start" has to mean: start() has not returned, so nothing above the
    // node has a running node to serve from.
    //
    // The wait is bounded by AnchorConfirmDriver itself (peers, per-peer turn,
    // wall deadline), so this loop cannot outlive cfg_.anchor_confirm.timeout_ms
    // even if every peer is silent, and every exit sets `why`.
    // -----------------------------------------------------------------------
    bool run_anchor_confirm_(std::string& why) {
        AnchorConfirmDriver drv(*pool_, boot_.anchor_confirm(), cfg_.anchor_confirm,
                                [this] { return now_ms_(); });
        note_("[GATE-4] confirming the anchor against the network: up to "
              + std::to_string(cfg_.anchor_confirm.peers) + " peer(s), "
              + std::to_string(cfg_.anchor_confirm.per_peer_ms) + " ms each, "
              + std::to_string(cfg_.anchor_confirm.timeout_ms) + " ms in total");

        for (;;) {
            AnchorConfirmState st = AnchorConfirmState::Pending;
            verify_loop_.call([&] { st = drv.poll(); });
            if (st == AnchorConfirmState::Confirmed) {
                note_(boot_.anchor_confirm().log_line());
                return true;
            }
            if (st == AnchorConfirmState::Refused) {
                const AnchorNetworkConfirm::Stats s = boot_.anchor_confirm().stats();
                why = "anchor REFUSED by the network confirm (gate 4): " + s.why;
                note_(boot_.anchor_confirm().log_line());
                note_("[GATE-4] REFUSING TO START. " + why);
                return false;
            }
            if (st == AnchorConfirmState::Disarmed) {
                // Unreachable on this path (boot == Anchor armed it), and a
                // silent true here would be the one way this gate could be
                // skipped, so it is a refusal rather than a pass.
                why = "the anchor confirm was never armed; refusing to start";
                note_("[GATE-4] REFUSING TO START. " + why);
                return false;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }

    // ON THE VERIFY THREAD.
    //
    // C3's RELAY GATE. The txpool refuses every transaction with NotSynced
    // until somebody tells it the index reached the tip -- monerod's
    // is_synchronized() rule, and fail-closed by construction so that a node
    // catching up never builds a template on a pool it could not have
    // populated correctly.
    //
    // M0 wired C2 -> C3 for BLOCK events and left this one seam open: nothing
    // in the tree called RelayedTxPool::set_synced(), so the gate was shut for
    // the life of the process and the pool refused every transaction that ever
    // arrived over levin. It is invisible from every angle M0 looked from --
    // the tip follows, the peer is healthy, levin `txs=` counts the frames
    // coming IN -- and the only symptom is a pool that stays empty, which on a
    // quiet chain is also what success looks like. M1 is where the pool is
    // finally asked what it holds, which is why M1 is where this surfaced.
    //
    // Published from the verify thread (which owns the sync state) onto the
    // pool thread (which owns the gate), only on a CHANGE, so the steady state
    // costs one atomic compare per driver tick.
    //
    // TXPOOL-RESUME. The gate's predicate is the TEMPLATE predicate: the view's
    // sync_state().synced is `synced && allows(Template)`, exactly what
    // template_inputs() demands before any template is served, so the node
    // never serves a template on a pool that is refusing admissions for sync.
    // What the gate did NOT carry was the pool's chain context: a snapshot
    // resume installs the index at its saved tip without connecting a block,
    // so the pool's tip stayed 0 and every relayed tx was refused
    // RingMemberLocked (members "younger than 10 blocks" against height 1)
    // until the next block connected -- the dry-run-2 restart finding (0 tx in
    // every template for a whole block while the network pool held ~200). The
    // tip is therefore seated HERE, on the verify thread that owns the index,
    // synchronously and before the gate opens; seat_tip() is a no-op once any
    // block event has set it. Opening the gate also arms the complement
    // back-fill (2010): the backlog the network relayed before this process
    // listened is never pushed again.
    //
    // TXPOOL-RESUME-2: the gate OPENS only once the output set has been fed up
    // to the index tip (TxRelayGateLatch): opened on the first MainchainEvent of
    // the catch-up batch, it admitted the fresh-boot back-fill against an output
    // set ~180 blocks short, leaving 76 of 77 rings unresolved. Every opening
    // (boot, and each regain after a sync loss) starts a new complement round.
    void publish_tx_gate_() {
        const bool synced = index_.view().sync_state().synced;
        TxRelayGateLatch::Step st;
        std::uint64_t held_before = 0, opens = 0;
        {
            std::lock_guard<std::mutex> lk(gate_mu_);
            st = gate_latch_.evaluate(synced);
            held_before = gate_latch_.held_before_last_open();
            opens = gate_latch_.opens();
        }
        if (!st.changed) return;
        tx_gate_.store(st.open);
        std::string seated;
        if (st.open) {
            if (const auto t = index_.view().tip())
                if (txpool_.seat_tip(t->height))
                    seated = ", pool tip seated at " + std::to_string(t->height);
        }
        pool_loop_.post([this, open = st.open] { txpool_.set_synced(open); });
        if (st.open) {
            // Admission is posted to the same pool loop AFTER set_synced, so
            // the back-fill answer can never race ahead of the open gate.
            if (gate_open_ms_ == 0) gate_open_ms_ = now_ms_();
            if (pool_ && st.arm_complement) pool_->arm_txpool_complement();
        }
        std::string line = std::string("[txpool] relay gate ") + (st.open ? "OPEN" : "CLOSED")
              + " (index synced=" + (synced ? "1" : "0") + seated;
        if (st.open)
            line += ", output set at the index tip (frontier " + std::to_string(outputs_.frontier())
                  + ", held " + std::to_string(held_before) + " evaluation(s) for it), complement round "
                  + std::to_string(opens);
        line += ")";
        note_(line);
        std::fprintf(stderr, "[native] %s\n", line.c_str());
    }

    // TXPOOL-RESUME (verify thread): the warm latch the template readiness
    // rule reads. Warm once the relay gate is open AND either the first
    // complement answer has been admitted or txpool_warm_timeout_ms passed
    // since the gate opened (bounded: a peer that never answers costs at most
    // the timeout). Latched for the life of the process.
    void update_pool_warm_(std::uint64_t /*tick_now*/) {
        if (pool_warm_.load(std::memory_order_relaxed) || !tx_gate_.load() || gate_open_ms_ == 0) return;
        // TXPOOL-RESUME-2: read the clock HERE. The tick's `now` was taken when
        // the tick was armed, before this task queued behind a flush on the
        // verify thread, so it could predate gate_open_ms_ and every delay
        // read "WARM after 0 ms" however long the answer took.
        const std::uint64_t now = now_ms_();
        const std::uint64_t rounds = tx_sink_.complement_rounds();
        const std::uint64_t waited = now > gate_open_ms_ ? now - gate_open_ms_ : 0;
        const bool timed_out = waited >= cfg_.txpool_warm_timeout_ms;
        if (rounds == 0 && !timed_out) return;
        {
            std::lock_guard<std::mutex> lk(rec_mu_);
            warm_why_      = rounds ? "complement" : "timeout";
            warm_after_ms_ = waited;
        }
        pool_warm_.store(true, std::memory_order_release);
        const std::string line = "[txpool] WARM after " + std::to_string(waited) + " ms ("
            + (rounds ? "complement answer admitted: " + std::to_string(tx_sink_.complement_txs()) + " tx"
                      : std::string("timeout, no complement answer"))
            + ", pool=" + std::to_string(txpool_.size())
            + ", unresolved=" + std::to_string(txpool_.stats().unresolved_ring)
            + ", output-set frontier=" + std::to_string(outputs_.frontier()) + "); templates may now be served";
        note_(line);
        std::fprintf(stderr, "[native] %s\n", line.c_str());
    }

    void on_mainchain_(const node::MainchainEvent& ev) {
        // M3: the daemonless tip feed. EVERY event is queued, Orphan included,
        // because the consumer's settlement driver has a disposition for an
        // orphan that it has for nothing else -- and it is queued HERE, above
        // the Orphan early-return, which is exactly why it is not folded into
        // the tip record below.
        {
            std::lock_guard<std::mutex> lk(rec_mu_);
            ++chain_events_seen_;
            chain_events_.push_back(ev);
            const std::size_t cap = cfg_.chain_event_cap ? cfg_.chain_event_cap : 8192;
            if (chain_events_.size() == cap / 2) ++ev_bp_engaged_;
            // Bounded like tips_. A consumer that stopped draining is a bug, and
            // dropping the OLDEST is the right failure: the newest events are
            // the ones a finalize cursor still needs.
            // COLD-BOOT-3: but never SILENTLY. Each drop is counted and alarmed,
            // and its height is re-driven from the index on the next drain.
            if (chain_events_.size() > cap) {
                const node::MainchainEvent& old = chain_events_.front();
                const std::uint64_t h = old.block.height;
                if (!ev_overflow_pending_) { ev_overflow_pending_ = true; ev_overflow_lo_ = ev_overflow_hi_ = h; }
                else { if (h < ev_overflow_lo_) ev_overflow_lo_ = h; if (h > ev_overflow_hi_) ev_overflow_hi_ = h; }
                if (ev_dropped_++ % 1024 == 0) {
                    std::fprintf(stderr, "[native] ALARM chain-event queue full (%zu undrained): the oldest event (h=%llu) "
                                         "leaves the queue -- dropped so far %llu; its height is re-driven from the index "
                                         "on the next drain\n",
                                 chain_events_.size(), (unsigned long long)h, (unsigned long long)ev_dropped_);
                    std::fflush(stderr);
                }
                chain_events_.erase(chain_events_.begin());
            }
            if (chain_events_.size() > ev_high_water_) ev_high_water_ = chain_events_.size();
            chain_events_n_.store(chain_events_.size(), std::memory_order_relaxed);
        }
        if (ev.kind == node::MainchainEventKind::Orphan) return;
        TipRecord r;
        r.height      = ev.block.height;
        r.id          = ev.block.id;
        r.prev_id     = ev.block.prev_id;
        r.difficulty  = ev.block.difficulty;
        r.timestamp   = ev.block.timestamp;
        r.reward      = ev.block.reward;
        r.reorg       = (ev.kind == node::MainchainEventKind::Reorg);
        r.reorg_depth = ev.depth;
        // The event carries the consumer-facing ChainMainBlock, which has no
        // cumulative difficulty and no weight; both live on the index's own row.
        // The row is found BY ID rather than by reading the tip: a backfill
        // connects many blocks and flushes their events afterwards, so by the
        // time this runs the tip is usually several blocks past the one the
        // event is about -- and comparing against the tip silently recorded
        // zeros for every block but the last.
        for (auto it = index_.view().state().rows().rbegin();
             it != index_.view().state().rows().rend(); ++it) {
            if (it->id != ev.block.id) continue;
            r.cumulative_difficulty = it->cumulative_difficulty;
            r.weight                = it->block_weight;
            break;
        }
        {
            std::lock_guard<std::mutex> lk(rec_mu_);
            tips_.push_back(r);
            if (tips_.size() > 8192) tips_.erase(tips_.begin());
        }
        if (oracle_) oracle_->on_tip(ev, "native");
        // TXPOOL-RESUME-2: this flush delivers its BlockTxEvents -- the output
        // set's feed -- only AFTER every MainchainEvent, so the gate may not
        // open on this event; it opens from the tx sink once the index tip's
        // outputs are in (xmr_tx_relay_gate.hpp). A gate already open stays
        // open; a sync loss still closes it here.
        {
            std::lock_guard<std::mutex> lk(gate_mu_);
            gate_latch_.note_chain_events_pending();
        }
        publish_tx_gate_();
    }

    // -----------------------------------------------------------------------
    // The DNS seed round, bounded.
    //
    // monerod's net_node.h lists four A-record hosts and guards them with
    // `if (m_nettype == MAINNET)`; p2p::dns_seeds() reproduces that guard, so
    // the two test networks correctly answer with nothing here and keep their
    // compiled-in IP seeds. Only IPv4 results are taken because the levin peer
    // key everywhere in C1c is a dotted quad, and an IPv6 literal would be
    // parsed as a hostname by split_peer_key and silently never dialed.
    //
    // The wait is bounded. A resolver handler that lands after the deadline is
    // harmless (it writes to shared state the handler owns a reference to) and
    // its addresses are simply not used this round; the cancel is hygiene, not
    // correctness. A cold start must not be able to hang on a broken resolver.
    // -----------------------------------------------------------------------
    static constexpr std::size_t   kProbeSeedDialBudget = 4;
    static constexpr std::uint64_t kDnsSeedResolveMs   = 8000;
    static constexpr std::size_t   kDnsSeedMaxPerHost  = 32;

    void seed_from_dns_() {
        const std::vector<p2p::DnsSeed> seeds = p2p::dns_seeds(nets_.wire);
        if (seeds.empty()) {
            note_("[seeds] this network has no DNS seeds (monerod lists them for MAINNET "
                  "only); the compiled-in IP seeds are the cold-start set");
            return;
        }

        struct Round {
            std::mutex               mu;
            std::vector<std::string> keys;
            std::size_t              outstanding = 0;
            bool                     signalled   = false;
            std::promise<void>       done;
        };
        auto round = std::make_shared<Round>();
        round->outstanding = seeds.size();
        auto fut = round->done.get_future();
        auto res = std::make_shared<boost::asio::ip::tcp::resolver>(io_);

        for (const p2p::DnsSeed& s : seeds) {
            res->async_resolve(
                s.host, std::to_string(s.port),
                [round, res, port = s.port](const boost::system::error_code& ec,
                                            boost::asio::ip::tcp::resolver::results_type r) {
                    std::lock_guard<std::mutex> lk(round->mu);
                    if (!ec) {
                        std::size_t taken = 0;
                        for (const auto& e : r) {
                            if (taken >= kDnsSeedMaxPerHost) break;
                            const auto a = e.endpoint().address();
                            if (!a.is_v4()) continue;
                            round->keys.push_back(
                                p2p::make_peer_key(a.to_v4().to_string(), port));
                            ++taken;
                        }
                    }
                    if (round->outstanding > 0) --round->outstanding;
                    if (round->outstanding == 0 && !round->signalled) {
                        round->signalled = true;
                        round->done.set_value();
                    }
                });
        }

        (void)fut.wait_for(std::chrono::milliseconds(kDnsSeedResolveMs));
        boost::asio::post(io_, [res] { boost::system::error_code ig; res->cancel(); (void)ig; });

        std::vector<std::string> keys;
        {
            std::lock_guard<std::mutex> lk(round->mu);
            keys = round->keys;
        }
        std::sort(keys.begin(), keys.end());
        keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
        if (keys.empty()) {
            note_("[seeds] " + std::to_string(seeds.size())
                + " DNS seed host(s) resolved to no usable IPv4 address in "
                + std::to_string(kDnsSeedResolveMs) + " ms; falling back to the IP seeds");
            return;
        }

        // The store is the io thread's, so the addresses are planted there. The
        // dial plan picks them up on its own next round rather than being
        // forced: its netgroup caps and rotation are the eclipse guard, and a
        // seed round is exactly when they matter most.
        boost::asio::post(io_, [this, keys] {
            if (!pool_) return;
            const auto now = pool_->now_ms();
            for (const std::string& k : keys)
                (void)pool_->store().add(k, p2p::PeerSource::DnsSeed, now);
        });
        note_("[seeds] " + std::to_string(keys.size()) + " address(es) from "
            + std::to_string(seeds.size()) + " mainnet DNS seed host(s), planted as DnsSeed");
    }

    // -----------------------------------------------------------------------
    // The resume file. Both halves key the envelope on the SAME identity: on an
    // anchor boot, the height and id gate 4 just confirmed against live peers;
    // on a genesis boot, height 0 and this network's genesis id. A node can
    // therefore never read an image written by a node on another network, or
    // one pinned to a different anchor bundle.
    // -----------------------------------------------------------------------
    SnapshotKey snapshot_key_() const {
        SnapshotKey k;
        k.net = static_cast<std::uint64_t>(nets_.consensus);
        if (cfg_.boot == BootMode::Anchor) {
            const AnchorNetworkConfirm::Stats s = boot_.anchor_confirm().stats();
            k.anchor_height = s.height;
            k.anchor_id     = s.id;
        } else {
            k.anchor_height = 0;
            k.anchor_id     = p2p::genesis_id(nets_.wire);
        }
        return k;
    }

    // The post-anchor output-set overlay lives NEXT TO the chain snapshot, in
    // its own file: the anchor snapshot (--output-set) is a read-only, pinned
    // input and is never written, and the index envelope keeps its format.
    std::string overlay_path_() const { return snapshot_overlay_path(cfg_.snapshot_path); }

    // Where the overlay of the image on the disk is (both loads ask here): under its own name, or under the name its
    // save gave it before the switch, when that save was cut before its last step. That step is made first; when it
    // cannot be made, this start takes the overlay where it is and the next save makes it. An image that has no
    // overlay: the own name, and the load says what is wrong there.
    std::string overlay_of_image_(const Hash& digest) {
        const SnapshotOverlay at = snapshot_overlay_of(cfg_.snapshot_path, digest);
        snap_unread_ = at == SnapshotOverlay::Unread;
        if (at != SnapshotOverlay::Waiting) return overlay_path_();
        const std::string next = snapshot_overlay_next_path(cfg_.snapshot_path);
        SyncedFileSys sys;
        std::string why, unsynced;
        const bool finished = finish_snapshot_pair(cfg_.snapshot_path, why, unsynced, sys);
        note_unsynced_(unsynced);
        if (finished) {
            note_("[snapshot] finished the last step of an earlier save: " + next + " is now " + overlay_path_());
            return overlay_path_();
        }
        note_("[snapshot] " + why + "; this start takes the overlay where it is, the next save makes that step");
        return next;
    }

    // A directory that cannot be synced: the log says it once. On the start's thread before snap_loop_ runs, then there.
    void note_unsynced_(const std::string& unsynced) {
        const std::string line = snap_unsynced_.once(unsynced);
        if (!line.empty()) note_(line);
    }

    // The two files of a pair, each read whole on the start's thread. A file that cannot be opened or read now leaves
    // its word in snap_not_now_ (keep_pair_).
    //
    // The image at the snapshot path, decoded. false: `why`; `refused` tells a file that is there and is not taken from
    // one that is not there.
    bool read_image_(std::vector<std::uint8_t>& image, std::string& why, bool& refused) {
        refused = false;
        std::vector<std::uint8_t> file;
        if (!read_snapshot_file(cfg_.snapshot_path, file, why)) {
            snap_unread_ = snapshot_image_unread(cfg_.snapshot_path);
            if (snap_unread_) snap_not_now_ = why;
            return false;
        }
        refused = !decode_snapshot_envelope(file, snapshot_key_(), image, why);
        return !refused;
    }
    // The overlay's file at `from`. false with an empty `why`: there is none to open.
    bool read_overlay_(const std::string& from, std::vector<std::uint8_t>& out, std::string& why) {
        why.clear();
        std::ifstream f(from, std::ios::binary);
        if (!f) {
            std::error_code ec;
            if (std::filesystem::exists(from, ec) || ec) snap_not_now_ = why = "cannot open " + from;
            return false;
        }
        out.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
        return true;
    }
    // The overlay in `ofile`, behind its binding, laid on the bare set with the parts it lists: each part's file is
    // read against its digest and mapped on this thread, before the set is asked for anything. false: `why`, and the
    // set is bare.
    bool lay_overlay_(const std::vector<std::uint8_t>& ofile, std::string& why) {
        const std::uint8_t* d = ofile.data() + 32;
        const std::size_t   n = ofile.size() - 32;
        std::vector<ChainOutputSet::PartRef> listed;
        if (!ChainOutputSet::overlay_parts(d, n, listed, why)) return false;
        std::vector<ChainOutputSet::ReadyPart> parts(listed.size());
        for (std::size_t i = 0; i < listed.size(); ++i) {
            bool not_now = false;
            if (open_output_part(cfg_.snapshot_path, listed[i], parts[i], why, &not_now)) continue;
            if (not_now) snap_not_now_ = why;
            return false;
        }
        ChainOutputSet::LoadNote note;
        note.digest_checked = true;
        bool ok = false;
        verify_loop_.call([&] { ok = outputs_.load_overlay(d, n, parts, why, &note); });
        if (note.no_memory) snap_not_now_ = why;
        return ok;
    }
    // What the load of a start throws on the start's own thread: an allocation or a read that failed. The index is as
    // it was, for its image is installed on the verify loop, after all of this; or it has resumed, and only a line of
    // the log is missing.
    void load_threw_(const std::string& what) {
        const auto t = index_.tip();
        if (t && outputs_.overlay_block_count() != 0 && t->id == outputs_.tip_id()) return;
        outputs_.drop_overlay();
        snap_not_now_ = "cannot take in the snapshot at " + cfg_.snapshot_path + ": " + what;
        note_("[snapshot] REFUSED: " + snap_not_now_ + "; starting from the "
            + (cfg_.boot == BootMode::Anchor ? "confirmed anchor" : "genesis") + " (re-walk)");
    }

    // After the load of a start: A PAIR THAT COULD NOT BE TAKEN NOW (xmr_chain_snapshot_store.hpp).
    void keep_pair_() {
        const std::string sign = snapshot_kept_path(cfg_.snapshot_path);
        SyncedFileSys     sys;
        std::error_code   ec;
        snap_sign_ = std::filesystem::exists(sign, ec);
        if (snap_not_now_.empty()) {   // taken, or its bytes are wrong, or there is none
            drop_kept_sign_();
            return;
        }
        snap_keeps_ = true;
        if (snap_sign_) {
            say_("[snapshot] " + snap_not_now_ + "; the start before this one could not take the snapshot either: the next "
                 "save takes its place");
            return;
        }
        snap_kept_    = true;
        snap_kept_at_ = kept_height_();
        const std::string word = "A start of this node could not take the snapshot beside this file: " + snap_not_now_
            + ".\nThe next start looks at it once more. The node removes this file itself.\n";
        std::string why;
        snap_sign_ = write_snapshot_file(sign, std::vector<std::uint8_t>(word.begin(), word.end()), why, sys);
        say_("[snapshot] KEPT: " + snap_not_now_ + "; the snapshot stays on the disk with its parts: no save takes its place "
             "until this walk stands " + kept_until_() + ", and the next start looks at it once more");
    }
    void drop_kept_sign_() {
        if (!snap_sign_) return;
        SyncedFileSys sys;
        sys.remove(snapshot_kept_path(cfg_.snapshot_path));
        snap_sign_ = false;
    }
    // The height the kept image stands at; nullopt: it cannot be read off it now.
    std::optional<std::uint64_t> kept_height_() const {
        return ChainIndex::image_tip_height(snapshot_image_head(cfg_.snapshot_path, ChainIndex::IMAGE_HEAD));
    }
    // What the walk has to reach before a save takes the kept pair's place.
    std::string kept_until_() const {
        return snap_kept_at_ ? "as high as it, at " + std::to_string(*snap_kept_at_)
                             : std::string("at the network's tip, or its image opens and says how high it stands");
    }
    // A save asks: true, and it writes the parts of the walk and no pair, while the kept one may stand higher. An image
    // that did not open is looked at again by each save; as long as it tells no height, a walk the index calls synced
    // stands as high as any, for nothing may keep a node that works from its saves for good.
    bool pair_is_kept_(const char* occasion) {
        if (!snap_kept_) return false;
        if (!snap_kept_at_) snap_kept_at_ = kept_height_();
        const auto          t  = index_.tip();
        const std::uint64_t at = t ? t->height : 0;
        if (t && (snap_kept_at_ ? at >= *snap_kept_at_ : index_.sync_state().synced)) {
            snap_kept_ = false;
            say_("[snapshot] the walk stands at height " + std::to_string(at)
                 + (snap_kept_at_ ? ", as high as the snapshot that was kept: it is replaced"
                                  : ", at the network's tip, and the snapshot that was kept tells no height: it is replaced"));
            return false;
        }
        write_parts_(occasion);
        say_("[snapshot] not written (" + std::string(occasion) + "): one is kept for the next start until this walk stands "
            + kept_until_() + "; it stands at height " + std::to_string(at));
        return true;
    }

    // "N <what>[, M parts of them on the disk]": the blocks the output set holds.
    std::string blocks_held_(const char* what) const {
        const std::size_t parts = outputs_.parts().size();
        return std::to_string(outputs_.overlay_block_count()) + what
            + (parts == 0 ? std::string() : ", " + std::to_string(parts) + " parts of them on the disk");
    }

    void load_snapshot_() {
        std::string why;
        // When an output-set was seeded (--native-output-set), that set is
        // numbered from the anchor's base and cannot be re-seated to a resumed
        // (higher) tip. The chain image alone therefore cannot resume it: the
        // post-anchor OVERLAY (outputs, key images, per-block leaves and undo
        // frames the chain added since the anchor) is persisted beside it and
        // replayed onto the seeded snapshot, bound to the same image and
        // verified against its recorded roots. Anything that does not match
        // falls back to the from-anchor re-walk, exactly as before.
        if (outputs_.output_count() > 0) {
            load_snapshot_with_output_set_();
            return;
        }
        std::vector<std::uint8_t> image;
        bool refused = false;
        if (!read_image_(image, why, refused)) {
            note_((refused ? "[snapshot] REFUSED: " + why : "[snapshot] no resume (" + why + ")") + "; starting from the "
                + (cfg_.boot == BootMode::Anchor ? "confirmed anchor" : "genesis"));
            return;
        }
        // Every boot writes the output set it built beside the image (the boot overlay); with it the resume keeps
        // ring resolution. Without a usable one (an image of a build that wrote none, an overlay of another image, a
        // torn file) the image is not resumed: the boot starts from its root and re-walks, so the set is built again
        // and the next save writes the image with its overlay.
        if (resume_with_boot_overlay_(image)) return;
        note_("[snapshot] no resume: no output-set overlay usable with " + cfg_.snapshot_path + "; starting from the "
            + (cfg_.boot == BootMode::Anchor ? "confirmed anchor" : "genesis")
            + " (re-walk; the next save writes the image with its output-set overlay)");
    }

    // ONE WRITER: every save runs through here, on snap_loop_ (the periodic one, the clean stop's, one asked for by
    // save_snapshot_now), so no two of them meet on one file name. What a save throws ends that save, not the process:
    // the pair on the disk is whole at every point of it.
    void save_on_loop_(const char* occasion) {
        if (std::this_thread::get_id() != snap_loop_.thread_id()) {
            std::lock_guard<std::mutex> lk(rec_mu_);
            ++snap_off_loop_;
        }
        try {
            save_snapshot_(occasion);
        } catch (const std::exception& e) {
            snap_log_(false, std::string("[snapshot] not written (") + occasion + "): " + e.what());
        }
        try {
            read_parts_again(cfg_.snapshot_path, outputs_, looked_at_, [this](const std::string& line) { say_(line); });
            drop_spent_();
        } catch (const std::exception&) {   // the next save looks again
        }
    }

    // A part was found damaged since the last look: before that, a transaction that spends once more what a key image
    // of this part had spent was let in, and a block with it is one every Monero node refuses. So the pool asks once
    // more about all it holds; what goes is never mined here, whatever job a block was found on; and the owner of the
    // jobs makes fresh ones (spent_dropped).
    void drop_spent_() {
        const std::size_t damaged = outputs_.damaged_parts();
        if (damaged == damaged_seen_) return;
        const std::vector<Hash> gone = txpool_.drop_spent();
        index_.never_mine(gone);
        spent_dropped_ += gone.size();
        damaged_seen_ = damaged;
        say_("[output-set] the transactions held were asked about once more: " + std::to_string(gone.size())
             + " spend what is spent and are dropped"
             + (gone.empty() ? "" : "; a fresh template and fresh jobs follow, and a block found on an older job with one is not sent"));
    }

    // The first step of a save and the last of a start's load (step 1 of xmr_output_parts.hpp): the final blocks the
    // output set still holds in memory go into files, as many of them in one as the index keeps rows. A part costs the
    // loop that connects blocks two short turns; its leaves, its digest and its file are made on this thread.
    void write_parts_(const char* occasion) {
        const std::size_t            blocks = index_.row_retention();
        SyncedFileSys                sys;
        const OutputPartsMade gone = write_gone_parts(cfg_.snapshot_path, outputs_.served_parts(), sys);
        note_unsynced_(gone.unsynced);
        if (gone.parts != 0)
            say_("[snapshot] " + std::to_string(gone.parts) + (gone.parts == 1 ? " part" : " parts")
                + " of the output set had lost the file beside " + cfg_.snapshot_path + ": written again (" + occasion + ")");
        if (!gone.why.empty())
            say_("[snapshot] ALARM: a part of the output set has lost its file and it was not written again (" + std::string(occasion)
                + "): " + gone.why + "; the next start will walk again");
        const OutputPartsMade made = write_due_parts(
            cfg_.snapshot_path,
            [&] { return index_.final_height(); },
            [&](std::uint64_t height, ChainOutputSet::PartDraft& draft, std::string& why) {
                bool due = false;
                verify_loop_.call([&] {
                    try {
                        // A set at the index's tip holds the chain's own blocks, and what was final before this look is
                        // final. A set left behind is never there.
                        const auto t = index_.tip();
                        due = t && t->id == outputs_.tip_id() && outputs_.copy_part(height, blocks, draft);
                    } catch (const std::exception& e) {
                        why = e.what();
                        due = false;
                    }
                });
                return due;
            },
            [&](ChainOutputSet::ReadyPart& part, std::string& why) {
                bool taken = false;
                verify_loop_.call([&] {
                    try {
                        taken = outputs_.take_part(part, why);
                    } catch (const std::exception& e) {
                        why = e.what();
                    }
                });
                return taken;
            },
            [&]() -> std::uint64_t {
                // the new image stands beside the old one, and is about as large
                std::error_code ec;
                const std::uintmax_t image = std::filesystem::file_size(cfg_.snapshot_path, ec);
                return outputs_.overlay_room() + (ec ? 0 : static_cast<std::uint64_t>(image));
            },
            sys);
        note_unsynced_(made.unsynced);
        if (made.parts != 0)
            say_("[snapshot] " + std::to_string(made.parts) + (made.parts == 1 ? " part" : " parts") + " of "
                + std::to_string(blocks) + " final output-set blocks each written beside " + cfg_.snapshot_path + " ("
                + std::to_string(made.bytes) + " bytes, up to height " + std::to_string(outputs_.parts_end_height())
                + "; " + occasion + ")");
        if (!made.why.empty())
            say_("[snapshot] a part of final output-set blocks was not written (" + std::string(occasion) + "): " + made.why
                + "; its blocks stay in the overlay, the next save tries again");
    }

    // save_snapshot() takes the index's own lock, so it needs no hop.
    void save_snapshot_(const char* occasion) {
        if (pair_is_kept_(occasion)) return;
        drop_kept_sign_();
        std::vector<std::uint8_t> image;
        std::string why;
        // First the last step of an earlier save, if a cut left it open: while it cannot be made nothing is written.
        {
            SyncedFileSys sys;
            bool finished = false;
            std::string unsynced;
            const bool settled = settle_snapshot_pair(cfg_.snapshot_path, snapshot_key_(), finished, snap_unread_, why,
                                                      unsynced, sys);
            note_unsynced_(unsynced);
            if (!settled) {
                snap_log_(false, std::string("[snapshot] not written (") + occasion + "): " + why
                    + "; what is on the disk is kept");
                return;
            }
            if (finished)
                note_("[snapshot] finished the last step of an earlier save: its overlay is now " + overlay_path_());
        }
        std::string unpaired;
        if (outputs_.has_anchor_snapshot()) {
            save_snapshot_with_output_set_(occasion, unpaired);
            return;
        }
        // every other boot: the image and the output set it built since the boot (the boot overlay), together
        if (save_snapshot_with_output_set_(occasion, unpaired)) return;
        if (!index_.save_snapshot(image, why)) {
            snap_log_(false, std::string("[snapshot] not written (") + occasion + "): " + why);
            return;
        }
        // An image without its overlay resumes nothing: it never takes the place of a pair.
        if (snapshot_pair_on_disk(cfg_.snapshot_path, snapshot_key_())) {
            snap_log_(false, std::string("[snapshot] not written (") + occasion + "): " + unpaired
                + "; the image alone resumes nothing, the pair on the disk is kept");
            return;
        }
        const std::vector<std::uint8_t> file =
            encode_snapshot_envelope(snapshot_key_(), image);
        SyncedFileSys sys;
        std::string unsynced;
        const bool in_place = write_snapshot_file(cfg_.snapshot_path, file, why, sys, &unsynced);
        note_unsynced_(unsynced);
        if (!in_place) {
            snap_log_(false, std::string("[snapshot] WRITE FAILED (") + occasion + "): " + why);
            return;
        }
        snap_keeps_ = false;
        snap_log_(true, std::string("[snapshot] wrote ") + std::to_string(file.size()) + " bytes to "
            + cfg_.snapshot_path + " (" + occasion + ")");
    }

    // The output-set flavour of save_snapshot_(). The chain image and the
    // overlay are captured TOGETHER on the verify thread -- the thread that
    // connects blocks and feeds outputs_ synchronously -- so both describe the
    // same tip; the save is refused (the previous pair kept) if they do not.
    // The overlay file carries sha256(image) and is written FIRST, beside the
    // old one; the image's rename is the switch (THE PAIR,
    // xmr_chain_snapshot_store.hpp): a cut at any point leaves the old pair or
    // the new one. false: no pair could be taken, and `why` says why not.
    // Before it the parts that are due, behind it the files no overlay lists any
    // more: the capture is of the blocks above the parts, whatever the chain's age.
    bool save_snapshot_with_output_set_(const char* occasion, std::string& why) {
        write_parts_(occasion);
        std::vector<std::uint8_t> image, ovl;
        std::vector<ChainOutputSet::PartRef> named;
        bool ok = false;
        std::uint64_t idx_h = 0, set_h = 0;
        // The capture is the save's largest allocation and runs on the loop that connects blocks: what it throws is
        // caught there and ends this save.
        verify_loop_.call([&] {
            try {
                const auto t = index_.tip();
                if (!t) { why = "the index has no tip"; return; }
                idx_h = t->height;
                set_h = outputs_.tip_height();
                if (!index_.save_snapshot(image, why)) return;
                if (t->height != set_h || t->id != outputs_.tip_id()) {
                    why = "output-set overlay tip does not match the index tip";
                    return;
                }
                ok = outputs_.capture_overlay(ovl, why);
                if (ok) named = outputs_.parts();
            } catch (const std::exception& e) {
                ok  = false;
                why = e.what();
            }
        });
        if (!ok) {
            if (outputs_.has_anchor_snapshot())
                snap_log_(false, std::string("[snapshot] not written (") + occasion + "): " + why
                    + " (index tip " + std::to_string(idx_h) + ", output-set tip "
                    + std::to_string(set_h) + ")");
            return false;
        }
        ChainOutputSet::seal_overlay(ovl);   // its digest: no block waits for it
        const Hash bind = snapshot_image_digest(image);
        std::vector<std::uint8_t> ofile;
        ofile.reserve(ovl.size() + 32);
        ofile.insert(ofile.end(), bind.begin(), bind.end());
        ofile.insert(ofile.end(), ovl.begin(), ovl.end());
        const std::vector<std::uint8_t> file =
            encode_snapshot_envelope(snapshot_key_(), image);
        // The capture has given its loop back: no block waits for this, nor for the files below.
        std::string before;
        if (cfg_.before_snapshot) {
            try {
                cfg_.before_snapshot(index_);
            } catch (const std::exception& e) {
                before = std::string("; what goes to the disk before it FAILED: ") + e.what();
            }
        }
        SyncedFileSys sys;
        std::string unsynced;
        const SnapshotPairSave saved = write_snapshot_pair(cfg_.snapshot_path, snapshot_key_(), ofile, file, why, unsynced,
                                                           sys);
        note_unsynced_(unsynced);
        if (saved == SnapshotPairSave::Failed) {
            snap_log_(false, std::string("[snapshot] WRITE FAILED (") + occasion + "): " + why + before);
            return true;
        }
        snap_keeps_ = false;
        std::size_t gone = 0;
        try {
            gone = sweep_output_parts(cfg_.snapshot_path, named, saved, unsynced, sys);
        } catch (const std::exception&) {   // they go with the next save
        }
        snap_log_(true, std::string("[snapshot] wrote ") + std::to_string(file.size()) + " bytes to "
            + cfg_.snapshot_path + " + " + std::to_string(ofile.size())
            + " bytes output-set overlay ("
            + blocks_held_(outputs_.has_anchor_snapshot() ? " post-anchor blocks" : " blocks since the boot")
            + ", tip " + std::to_string(set_h) + ") (" + occasion + ")"
            + (saved == SnapshotPairSave::LastStepOpen ? "; its last step is the next save's: " + why : std::string())
            + (gone != 0 ? "; " + std::to_string(gone) + " files of parts it does not list are removed" : std::string())
            + before);
        return true;
    }

    // In the turn that resumed the index, before a block can connect: at one tip the index takes the set's output count
    // (its image carries none), and what lies in a part stays final for it, however many rows this build keeps.
    void resumed_with_set_(bool one_tip) {
        if (!one_tip) { outputs_.disable_resolution(); return; }
        index_.reseat_rct_output_count(outputs_.frontier());
        index_.hold_final_height(outputs_.parts_end_height());
    }

    // A boot with no seeded output set: the image resumes together with the boot overlay written beside it (bound
    // to the image by digest), so the set is the one the node built and ring resolution stays on. False: no usable
    // overlay (absent, bound to another image, refused); the set is left empty and the caller re-walks from the
    // boot's root. True: handled (resumed, or the image refused).
    bool resume_with_boot_overlay_(const std::vector<std::uint8_t>& image) {
        const Hash bind = snapshot_image_digest(image);
        const std::string from = overlay_of_image_(bind);
        std::vector<std::uint8_t> ofile;
        std::string load_why;
        if (!read_overlay_(from, ofile, load_why)) {
            if (!load_why.empty()) note_("[snapshot] output-set overlay refused: " + load_why);
            return false;
        }
        if (ofile.size() < 32 || !std::equal(bind.begin(), bind.end(), ofile.begin())) {
            note_("[snapshot] output-set overlay at " + from
                + " is not bound to this image");
            return false;
        }
        bool ok = lay_overlay_(ofile, load_why);
        if (!ok) {
            note_("[snapshot] output-set overlay refused: " + load_why);
            return false;
        }
        bool tip_ok = false;
        std::uint64_t idx_h = 0, set_h = 0;
        verify_loop_.call([&] {
            ok = boot_.resume_from_snapshot(image, load_why);
            if (!ok) { outputs_.drop_overlay(); return; }
            const auto t = index_.tip();
            idx_h  = t ? t->height : 0;
            set_h  = outputs_.tip_height();
            tip_ok = t && t->height == set_h && t->id == outputs_.tip_id();
            resumed_with_set_(tip_ok);
        });
        if (!ok) {
            note_("[snapshot] REFUSED: " + load_why + "; image sha256 " + anchor_codec::to_hex(bind)
                + "; starting from the " + (cfg_.boot == BootMode::Anchor ? "confirmed anchor" : "genesis"));
            return true;
        }
        if (!tip_ok) {
            note_("[snapshot] ALARM: resumed index tip " + std::to_string(idx_h)
                + " != output-set overlay tip " + std::to_string(set_h)
                + "; ring resolution DISABLED (fail-closed)");
            return true;
        }
        const SyncState st = index_.sync_state();
        note_resumed_(st.header_frontier);   // COLD-BOOT-3
        note_("[snapshot] RESUMED at height " + std::to_string(st.header_frontier)
            + " from " + cfg_.snapshot_path + " (" + std::to_string(image.size())
            + " bytes) + output-set overlay (" + blocks_held_(" blocks since the boot")
            + ", frontier " + std::to_string(outputs_.frontier())
            + ", spent " + std::to_string(outputs_.spent_count())
            + "); no re-IBD -- ring resolution "
            + (outputs_.resolution_enabled() ? "intact" : "disabled (the boot's own posture)"));
        return true;
    }

    // The output-set flavour of load_snapshot_(). Fail-closed at every step:
    // any refusal leaves outputs_ at the bare anchor snapshot and the index at
    // the confirmed anchor, and the node re-walks from the anchor as before.
    void load_snapshot_with_output_set_() {
        const std::string fallback = "; booting from the confirmed anchor (re-walk)";
        std::vector<std::uint8_t> image;
        std::string why;
        bool refused = false;
        if (!read_image_(image, why, refused)) {
            note_((refused ? "[snapshot] REFUSED: " + why : "[snapshot] no resume (" + why + ")") + fallback);
            return;
        }
        const Hash bind = snapshot_image_digest(image);
        const std::string from = overlay_of_image_(bind);
        std::vector<std::uint8_t> ofile;
        std::string load_why;
        if (!read_overlay_(from, ofile, load_why)) {
            if (load_why.empty())
                note_("[snapshot] resume REFUSED: no output-set overlay at " + from
                    + " (an output-set was seeded; the chain image alone cannot resume it)"
                    + fallback);
            else
                note_("[snapshot] resume REFUSED: " + load_why + fallback);
            return;
        }
        if (ofile.size() < 32) {
            note_("[snapshot] resume REFUSED: output-set overlay is truncated" + fallback);
            return;
        }
        if (!std::equal(bind.begin(), bind.end(), ofile.begin())) {
            note_("[snapshot] resume REFUSED: output-set overlay is bound to a different chain "
                  "image (a stale or foreign overlay)" + fallback);
            return;
        }
        bool ok = lay_overlay_(ofile, load_why);
        if (!ok) {
            note_("[snapshot] resume REFUSED: output-set overlay does not verify: " + load_why
                + fallback);
            return;
        }
        // Then the chain image, through the boot, on the verify thread (see the
        // plain load_snapshot_() path for why both) -- and, in the SAME hop so
        // no block can connect in between, the tip check and the re-seat of the
        // index's output counter. The index image does not carry that counter
        // (seed_direct restarts it from 0 plus the replayed tail); without the
        // re-seat the next block's first_output_index would not be the set's
        // frontier and the set would refuse every new block with outputs.
        bool tip_ok = false;
        std::uint64_t idx_h = 0, set_h = 0;
        verify_loop_.call([&] {
            ok = boot_.resume_from_snapshot(image, load_why);
            if (!ok) { outputs_.drop_overlay(); return; }
            const auto t = index_.tip();
            idx_h  = t ? t->height : 0;
            set_h  = outputs_.tip_height();
            tip_ok = t && t->height == set_h && t->id == outputs_.tip_id();
            resumed_with_set_(tip_ok);
        });
        if (!ok) {
            note_("[snapshot] REFUSED: " + load_why + "; image sha256 " + anchor_codec::to_hex(bind) + fallback);
            return;
        }
        // The pair was captured at one tip and bound by digest, so the resumed
        // index tip must be the overlay's. If it somehow is not, the index can
        // no longer be un-resumed: ring resolution was disabled above (every
        // ring RingUnresolved) rather than resolve against a set at another
        // height.
        if (!tip_ok) {
            note_("[snapshot] ALARM: resumed index tip " + std::to_string(idx_h)
                + " != output-set overlay tip " + std::to_string(set_h)
                + "; ring resolution DISABLED (fail-closed)");
            return;
        }
        const SyncState st = index_.sync_state();
        note_resumed_(st.header_frontier);   // COLD-BOOT-3
        note_("[snapshot] RESUMED at height " + std::to_string(st.header_frontier)
            + " from " + cfg_.snapshot_path + " (" + std::to_string(image.size())
            + " bytes) + output-set overlay (" + blocks_held_(" post-anchor blocks")
            + ", frontier " + std::to_string(outputs_.frontier())
            + ", spent " + std::to_string(outputs_.spent_count())
            + "); no re-walk from the anchor -- ring resolution intact");
    }

    // The sync telemetry's edge lines (verify thread): a no-progress raise or
    // clear, and a chain answer that names blocks we hold or a detached block
    // when its content changed (a plain catch-up answer names none).
    void sync_edges_() {
        const SyncDriver::Stats& ds = driver_->stats();
        if (ds.stall_edges + ds.stall_clears != sync_edges_seen_) {
            sync_edges_seen_ = ds.stall_edges + ds.stall_clears;
            note_(format_native_sync_stall(ds, index_.sync_telemetry()));
        }
        const ChainIndex::ChainAnswer a = index_.last_chain_answer();
        if (a.seq != 0 && (a.held > 0 || a.detached > 0) && !a.same_content(last_answer_noted_)) {
            last_answer_noted_ = a;
            note_(format_native_sync_answer(a));
        }
    }

public:
    // The native-sync status line (any thread; the driver's stats are read on
    // the verify thread).
    std::string native_sync_line() {
        SyncDriver::Stats ds{};
        verify_loop_.call([this, &ds] { if (driver_) ds = driver_->stats(); });
        return format_native_sync(ds, index_.sync_telemetry(), now_ms_());
    }

private:
    void note_(const std::string& line) {
        std::lock_guard<std::mutex> lk(rec_mu_);
        log_.push_back(line);
        if (log_.size() > 4096) log_.erase(log_.begin());
    }

    // A line the owner reads while the node runs, too: the pool daemon drains log_ only at its start.
    void say_(const std::string& line) {
        note_(line);
        std::printf("[native] %s\n", line.c_str());
        std::fflush(nullptr);
    }

    // The output set is not the chain's any more. No ring is resolved against it from here on (a ring
    // resolved wrong would be held against the peer that sent it), no snapshot pairs with it (its tip is not
    // the index's), and the next start loads or walks a whole one. Said once.
    void output_set_left_behind_(const std::string& what) {
        outputs_.disable_resolution();
        if (outset_behind_.exchange(true)) return;
        say_("[output-set] ALARM: the output set " + what
             + "; ring checks are OFF until the next start, and no snapshot is taken with it");
    }

    void note_resumed_(std::uint64_t tip) {
        const std::uint64_t base = index_.anchor_height();   // the resumed view's base row
        std::lock_guard<std::mutex> lk(rec_mu_);
        resumed_ = true; resumed_base_ = base; resumed_tip_ = tip;
    }

    // COLD-BOOT-2 (D4a): a snapshot save is reported where the operator reads,
    // not only into log_ (which the pool daemon drains only at boot, so every
    // save -- and every FAILED save -- after start-up was silent). A failure is
    // an ALARM line on stderr and is counted (snapshot_stats()).
    void snap_log_(bool ok, const std::string& line) {
        note_(line);
        {
            std::lock_guard<std::mutex> lk(rec_mu_);
            if (ok) ++snap_ok_; else { ++snap_failed_; snap_last_fail_ = line; }
        }
        if (ok) std::fprintf(stderr, "[native] %s\n", line.c_str());
        else    std::fprintf(stderr, "[native] ALARM snapshot save FAILED: %s\n", line.c_str());
        std::fflush(stderr);
    }

    // --- state --------------------------------------------------------------
    NativeNodeConfig cfg_;
    NetPair          nets_;

    NoPowSource                              null_pow_;
    std::unique_ptr<ThreadWitnessPowSource>  witness_;
#if defined(XMR_NATIVE_NODE_HAVE_RANDOMX)
    std::unique_ptr<::c2pool::xmr::LightVerifier> verifier_;
    std::unique_ptr<LightVerifierPowSource<::c2pool::xmr::LightVerifier>> rx_source_;
#endif

    WorkerLoop     verify_loop_;
    WorkerLoop     pool_loop_;
    // Started only when a snapshot path is configured. A third loop rather than
    // a hop onto one of the two above: a save serializes the index and writes a
    // file, and neither the socket thread nor the block-application thread
    // should ever wait on a disk. Every save runs on it, the clean stop's too.
    WorkerLoop     snap_loop_{"snapshot", 8};
    ChainIndex     index_;
    ChainBoot      boot_;
    VerifyInbound  inbound_;
    // The global output set / on-chain spent-key-image view the txpool's
    // input-consensus step resolves rings and double-spends against. Fed from
    // the same connected-block stream as the pool. Declared BEFORE txpool_ so
    // it outlives it (the pool borrows a pointer to it). See start().
    ChainOutputSet outputs_;
    std::atomic<bool> outset_behind_{false};   // it refused a block of the chain (output_set_left_behind_)
    RelayedTxPool  txpool_;
    TxSinkLoop     tx_sink_;
    tmpl::NativeMinerDataSource native_src_;

    // OPERATOR TX-INJECTION state (default-constructed; wired in start() only
    // when cfg_.operator_inject). op_injects_ is the DoS/expiry/order ledger
    // (its own mutex); the two rate limiters keep the operator's Local budget
    // separate from a Peers budget (reserved -- no XMR sharechain inject
    // transport exists yet); inject_gate_mu_ serialises the multi-step gate.
    OperatorInjectPool op_injects_;
    InjectRateLimiter  inject_lim_local_{InjectRateLimiter::Scope::Local};
    InjectRateLimiter  inject_lim_peers_{InjectRateLimiter::Scope::Peers};
    std::mutex         inject_gate_mu_;

    boost::asio::io_context    io_;
    boost::asio::steady_timer  tick_;
    std::thread                io_thread_;
    std::thread::id            io_thread_id_{};
    std::unique_ptr<boost::asio::executor_work_guard<
        boost::asio::io_context::executor_type>> guard_;

    std::shared_ptr<p2p::XmrPeerPool>                pool_;
    std::unique_ptr<MonerodHttp>                     rpc_;
    std::unique_ptr<tmpl::MonerodMinerDataSource>    mon_src_;
    std::unique_ptr<parity::MonerodTipObserver>      mon_tip_;
    std::unique_ptr<parity::MonerodTxpoolObserver>   mon_pool_;
    parity::TxpoolParityTally                        pool_tally_;
    std::unique_ptr<parity::ChainViewTipObserver>    native_tip_;
    // M4 negative control; constructed only when cfg_.tip_fault is armed.
    std::unique_ptr<parity::PerturbingTipObserver>   tip_fault_;
    std::unique_ptr<tmpl::ArmResolver>               arms_;
    std::unique_ptr<relay::LevinBlockRelay>          block_relay_;
    std::unique_ptr<parity::ParityOracle>            oracle_;
    std::unique_ptr<SyncDriver>                      driver_;
    std::unique_ptr<BlockAsker>                      asker_;   // a start's ask (verify thread)
    std::uint64_t                                    sync_edges_seen_ = 0;   // verify thread
    ChainIndex::ChainAnswer                          last_answer_noted_{};   // verify thread

    std::atomic<bool>                     running_{false};
    // Set only once gate 4 has settled Confirmed (or the genesis boot needed no
    // gate). Until then no snapshot is read and, more importantly, none is
    // WRITTEN: a start that gate 4 refused must not overwrite a good image.
    std::atomic<bool>                     snap_armed_{false};
    std::atomic<std::uint64_t>            snap_next_ms_{0};
    // The last value published to C3's relay gate; see publish_tx_gate_().
    std::atomic<bool>                     tx_gate_{false};
    // TXPOOL-RESUME-2: the gate decision (output set at the index tip; one
    // complement round per opening). Verify thread; the mutex is belt and braces.
    std::mutex                            gate_mu_;
    TxRelayGateLatch                      gate_latch_;
    // TXPOOL-RESUME: the warm latch (read by the native miner-data source),
    // when the gate first opened (verify thread only), and why it warmed.
    std::atomic<bool>                     pool_warm_{false};
    std::uint64_t                         gate_open_ms_ = 0;
    std::string                           warm_why_;        // rec_mu_
    std::uint64_t                         warm_after_ms_ = 0;   // rec_mu_
    std::chrono::steady_clock::time_point epoch_ = std::chrono::steady_clock::now();

    mutable std::mutex        rec_mu_;
    std::vector<TipRecord>    tips_;
    std::vector<std::string>  log_;
    // M3 tip feed (see drain_mainchain_events). Same mutex as tips_/log_: these
    // are all written from the verify thread and read from the consumer's.
    std::vector<node::MainchainEvent> chain_events_;
    std::uint64_t                     chain_events_seen_ = 0;
    std::uint64_t                     snap_ok_ = 0, snap_failed_ = 0;   // COLD-BOOT-2: snapshot saves (rec_mu_)
    std::uint64_t                     snap_off_loop_ = 0;               // saves run off the snapshot's loop (rec_mu_)
    bool                              snap_unread_ = false;             // the last look at the pair could not read it
    SnapshotUnsyncedLine              snap_unsynced_;                   // (both: the start, then the snapshot's loop)
    std::string                       snap_not_now_;                    // why this start could not take the pair now
    bool                              snap_kept_ = false;               // no save takes its place yet
    std::optional<std::uint64_t>      snap_kept_at_;                    // nor before this height, once its image told it
    bool                              snap_sign_ = false;               // its sign is on the disk (all four as above)
    std::atomic<bool>                 snap_keeps_{false};               // it is still there (keeps_a_snapshot)
    std::size_t                       looked_at_ = 0;                   // parts read again so far (the snapshot's loop)
    std::size_t                       damaged_seen_ = 0;                // damaged parts the pool was asked for (the same loop)
    std::atomic<std::uint64_t>        spent_dropped_{0};                // what it let go for them (spent_dropped)
    // COLD-BOOT-3: event-queue overflow / backpressure evidence (rec_mu_; the
    // atomic mirrors the queue size for the index's download hold).
    std::atomic<std::size_t>          chain_events_n_{0};
    bool                              resumed_ = false;                 // COLD-BOOT-3: boot origin (rec_mu_)
    std::uint64_t                     resumed_base_ = 0, resumed_tip_ = 0;
    std::uint64_t                     ev_dropped_ = 0, ev_redriven_ = 0, ev_unrecoverable_ = 0, ev_bp_engaged_ = 0;
    std::size_t                       ev_high_water_ = 0;
    bool                              ev_overflow_pending_ = false;
    std::uint64_t                     ev_overflow_lo_ = 0, ev_overflow_hi_ = 0;
    std::string                       snap_last_fail_;
};

} // namespace c2pool::xmr::native::rt
