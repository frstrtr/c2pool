// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ===========================================================================
// src/c2pool/v37/test/v37_xmr_coldboot_follow_kat.cpp   (COLD-BOOT-3)
//
// The catch-up download of a p2p-first anchor boot is paced at the CONSUMER's
// frontier + --native-catchup-window (256). Under Path B the consumer is the
// follower rows table: each serve-loop pass reports as the consumer frontier
// the height of the last row whose RowWeights record is written
// (PathbFollowerRows::frontier). Pinned with the REAL ChainIndex at the
// SHIPPED bounds (2048 rows, 1024 bodies, window 256):
//
//   C1     a fresh anchor boot 1400 rows behind the cohort: paced until synced
//          (each pass downloads at most the window above the reported
//          frontier), then the index follows the network tip, is synced, the
//          pacing is lifted by the synced latch, and the frontier is the
//          network tip with a RowWeights record for every main-chain row it
//          holds.
//   W1     a start of the pool node whose starting block lies far above its
//          boot row, on the whole NATIVE NODE with its own event queue and the
//          queue's hold on the download armed: start_when_ready pumps the
//          follower while it waits, so the walk goes on past the queue's cap
//          with no event lost, and the start passes on the row it reaches. The
//          Monero peers' answer about the block is judged by the native node's
//          own judge on the chain's own block.
//   W2     the same walk with nobody draining the queue: the download stops at
//          the queue's hold, far below the starting block, and the start is
//          still waiting when it is stopped: what W1 holds on to.
//   O1-O8  starts on an old pool: the index walked 3,000 blocks at the shipped
//          2,048 rows, the starting block near the first of them and long
//          trimmed. A node with its own store starts at once and asks nobody
//          (also one that resumed its index from a snapshot); a newcomer asks
//          a Monero peer and starts on its answer; a wrong height and a wrong
//          hash are refused; another headline is another pool that starts, as
//          it does while the row is held; a raw identity starts with its store
//          only; a pool one day old starts on the row and asks nobody.
//   O9     whose miners' port opens later: each of these whose row was gone at
//          its first look; not those whose row was held.
//   L1-L3  what "synced" is to the launch order: level with the connected
//          Monero peers, and the newest block no older than Monero's own clock
//          tolerance. Beside a peer that is itself still syncing at the launch
//          day the order counts for the two hours after that day's block and
//          no longer, so not at the network's time (L1); with one more peer at
//          the network's tip the view is not synced (L2); when the walk is done
//          the day is over (L3). The guide says what is left: the monerod a node
//          connects to must be synced.
//   T1-T7  how long a start waits for its Monero chain (xmr_load_wait.hpp), on a
//          clock of the test's own: the limit is --native-ready-timeout's
//          default (120 s), a part is 5/6 of it (100 s), so two parts are
//          longer than the limit. A step nearer to the told height begins the
//          clock anew (T1), and no other look does (T2, T3); a start with own
//          shares waiting ends at the limit (T4); the loop goes on while the
//          distance falls, says where it stands, and ends at the limit or at a
//          stop (T5); the second wait keeps to its own limit (T6); the words
//          (T7).
//   N1-N8  the same wait of the backend over a whole NATIVE NODE with a limit of
//          1 s, the shortest one there is. The peer is the test's own, and one
//          block comes at each look, so how fast the machine is does not
//          matter: 5 looks (LOOKS) with a rest after each take longer than two
//          limits. It goes on to a ready arm, or it ends and says what became
//          of the blocks once its node has stopped.
//
// Network-free, RandomX-free. Nonzero exit on any failure.
// ===========================================================================
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "impl/xmr/native/chain/xmr_chain_index.hpp"
#include "impl/xmr/native/consensus/xmr_reward.hpp"
#include "c2pool/v37/xmr/pathb/pathb_follower_rows.hpp"
#include "c2pool/v37/xmr/pathb/pathb_startup.hpp"
#include "c2pool/v37/xmr/pathb/pathb_waiting_shares.hpp"
#include "c2pool/v37/xmr/xmr_native_chain_source.hpp"
#include "c2pool/v37/xmr/xmr_load_wait.hpp"

namespace nat = c2pool::xmr::native;
namespace pb  = c2pool::xmr::pathb;
using nat::BlockEntry;
using nat::ChainIndex;
using nat::ChainIndexOptions;
using nat::Hash;

namespace {

int g_fail = 0;
void check(const char* name, bool ok, const std::string& detail = {}) {
    std::printf("  [%s] %s%s%s\n", ok ? "PASS" : "FAIL", name, detail.empty() ? "" : "  -- ", detail.c_str());
    if (!ok) ++g_fail;
}

// ---- blocks (the refetch KAT's shape) ------------------------------------------
Hash tag_id(std::uint64_t tag) {
    Hash h{};
    for (std::size_t i = 0; i < 8; ++i) h[i] = static_cast<std::uint8_t>((tag >> (8 * i)) & 0xff);
    h[31] = 0x5a;
    return h;
}
BlockEntry make_block(std::uint8_t major, std::uint64_t timestamp, const Hash& prev, std::uint32_t nonce,
                      std::uint64_t height, std::uint64_t reward) {
    std::vector<std::uint8_t> b;
    auto v = [&](std::uint64_t x) { nat::blob_write_varint(b, x); };
    v(major); v(major); v(timestamp);
    b.insert(b.end(), prev.begin(), prev.end());
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<std::uint8_t>((nonce >> (8 * i)) & 0xff));
    v(2); v(height + 60); v(1); b.push_back(0xFF); v(height); v(1); v(reward);
    b.push_back(0x03);
    for (int i = 0; i < 32; ++i) b.push_back(static_cast<std::uint8_t>(0x10 + ((i + height) & 0x3f)));
    b.push_back(static_cast<std::uint8_t>(height & 0xff));
    v(33); b.push_back(0x01);
    for (int i = 0; i < 32; ++i) b.push_back(static_cast<std::uint8_t>(0x40 + i));
    b.push_back(0x00);
    v(0);
    BlockEntry e;
    e.block_blob = std::move(b);
    return e;
}
Hash id_of(const BlockEntry& e) {
    nat::EvaluatedBlock ev; std::string why;
    if (nat::evaluate_block(e, ev, why) != nat::EvalStatus::Ok) return Hash{};
    return ev.input.identity.id;
}
constexpr std::uint8_t  REG_MAJOR  = nat::MAX_IMPLEMENTED_HF_VERSION;
constexpr std::uint64_t GENESIS_TS = 1'700'000'000ull;
nat::U128 u128_of(std::uint64_t lo) { nat::U128 d; d.lo = lo; d.hi = 0; return d; }
nat::ChainRow genesis_row() {
    nat::ChainRow row;
    row.height = 0; row.id = tag_id(0); row.prev_id = Hash{}; row.timestamp = GENESIS_TS;
    row.major_version = 1; row.minor_version = 0; row.block_weight = 80; row.long_term_weight = 80;
    row.difficulty = u128_of(1); row.cumulative_difficulty = u128_of(1); row.already_generated_coins = 0;
    row.pow_verified = true;
    return row;
}
std::uint64_t base_at(std::uint64_t agc) {
    std::uint64_t base = 0;
    (void)nat::get_block_reward(300'000, 300, agc, nat::hf_rules_version(REG_MAJOR), base);
    return base;
}
class ModelVerifier {
public:
    enum class VerifyStatus { Accept, BelowTarget, SeedNotResident, NotInitialized };
    bool prefetch_epoch(const Hash&, const std::optional<Hash>&) { return true; }
    bool seed_resident(const Hash&) const { return true; }
    VerifyStatus verify(const std::uint8_t*, std::size_t, const Hash&, std::uint64_t, std::uint64_t, std::uint8_t out[32]) {
        for (int i = 0; i < 32; ++i) out[i] = static_cast<std::uint8_t>(i);
        return VerifyStatus::Accept;
    }
};

constexpr std::uint64_t GAP    = 3000;   // post-anchor gap: longer than the 2048-row retention
constexpr std::uint64_t WINDOW = 256;    // the shipped --native-catchup-window

struct Chain {
    std::vector<BlockEntry> blocks;
    std::vector<Hash>       ids;
    std::map<Hash, std::size_t> by_id;
    Chain() : Chain(genesis_row().id, 0, GAP) {}
    // `n` blocks on the block `root` at height 0, `agc` coins generated up to it.
    Chain(const Hash& root, std::uint64_t agc, std::uint64_t n) {
        blocks.resize(n + 1); ids.resize(n + 1);
        ids[0] = root;
        for (std::uint64_t h = 1; h <= n; ++h) {
            blocks[h] = make_block(REG_MAJOR, GENESIS_TS + 120 * h, ids[h - 1], static_cast<std::uint32_t>(h * 31), h, base_at(agc));
            agc = nat::accumulate_generated_coins(agc, base_at(agc));
            ids[h] = id_of(blocks[h]);
            by_id[ids[h]] = h;
        }
    }
};

std::string hex(const Hash& h) {
    static const char* k = "0123456789abcdef";
    std::string s; s.reserve(64);
    for (std::uint8_t b : h) { s.push_back(k[b >> 4]); s.push_back(k[b & 0xf]); }
    return s;
}
bool id_of_hex(const std::string& x, Hash& out) {
    if (x.size() != 64) return false;
    auto nib = [](char c) -> int { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
    for (std::size_t i = 0; i < 32; ++i) {
        const int hi = nib(x[2 * i]), lo = nib(x[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return true;
}

// One round of a simulated sync driver over an index: a chain entry from its tip, then the blocks it asks for (its
// want list, its bodies), never more. Returns the blocks offered.
std::size_t drive(ChainIndex& idx, const Chain& c, std::uint64_t net_tip) {
    std::size_t n = 0;
    const auto tip = idx.tip();
    const std::uint64_t t = tip ? tip->height : 0;
    if (t < net_tip) {
        nat::ChainEntry e;
        e.start_height = t; e.total_height = net_tip + 1;
        for (std::uint64_t h = t; h <= net_tip && e.ids.size() < 2000; ++h) e.ids.push_back(c.ids[h]);
        nat::PeerRef p; p.peer_id = 7; p.addr = "127.0.0.1:1";
        idx.on_chain_entry(p, std::move(e));
    }
    for (const Hash& id : idx.refetch_wanted()) {
        auto it = c.by_id.find(id);
        if (it == c.by_id.end() || it->second > net_tip) continue;
        (void)idx.offer_block(nullptr, c.blocks[it->second], false);
        ++n;
    }
    std::size_t b = 0;
    for (const Hash& id : idx.bodies_wanted()) {   // the part-1 booking refetch (re-ask by id)
        auto it = c.by_id.find(id);
        if (it == c.by_id.end()) continue;
        (void)idx.offer_block(nullptr, c.blocks[it->second], false);
        if (++b >= 64) break;
    }
    return n + b;
}

// A REAL index behind a simulated sync driver: it is fed exactly what the index
// asks for (a chain entry from our tip, then GET_OBJECTS for refetch_wanted()
// and bodies_wanted()), never more.
struct Index {
    ModelVerifier mv;
    nat::LightVerifierPowSource<ModelVerifier> src{mv};
    ChainIndexOptions opts;
    std::unique_ptr<ChainIndex> idx;
    std::vector<c2pool::xmr::node::MainchainEvent> queue;   // the native node's event queue
    const Chain& c;
    std::uint64_t net_tip;
    Index(const Chain& ch, std::uint64_t network_tip, std::size_t rows, std::size_t cache, std::uint64_t window)
        : c(ch), net_tip(network_tip) {
        opts.net = nat::XmrNet::Regtest;
        opts.require_pow = false;
        opts.row_retention = rows;
        opts.entry_cache = cache;
        opts.consumer_window = window;
        idx = std::make_unique<ChainIndex>(opts, src);
        idx->subscribe([this](const c2pool::xmr::node::MainchainEvent& ev) { queue.push_back(ev); });
        const nat::ChainRow g = genesis_row();
        idx->seed_direct(g, {nat::DifficultyRow{g.timestamp, g.cumulative_difficulty}},
                         {g.block_weight}, {g.long_term_weight}, {g.timestamp}, {{0, g.id}});
    }
    std::uint64_t tip() const { const auto t = idx->tip(); return t ? t->height : 0; }
    // One driver round. Returns the number of blocks offered.
    std::size_t sync_round() { return drive(*idx, c, net_tip); }
    std::vector<c2pool::xmr::node::MainchainEvent> drain() { std::vector<c2pool::xmr::node::MainchainEvent> o; o.swap(queue); return o; }
};

// The Path B consumer: the follower rows table over the index, and main's
// serve-loop pass (report the frontier, drain the events).
struct Consumer {
    pb::PathbFollowerRows rows;
    explicit Consumer(const std::string& table_path) : rows(table_path) {}
    void bind(Index& ix) {
        ix.idx->subscribe_rows([this](const nat::ConsensusState& st, const nat::ChainRow& row, bool seeded) {
            rows.on_row(st, row, seeded);
        });
        rows.bind(ix.idx.get());
    }
    std::optional<std::uint64_t> pass(Index& ix) {
        const std::optional<std::uint64_t> f = rows.frontier();
        if (f) ix.idx->set_consumer_frontier(*f);
        (void)ix.drain();
        return f;
    }
};

void peer_sync(Index& ix) {
    nat::PeerRef p; p.peer_id = 7; p.addr = "127.0.0.1:1";
    nat::PeerSyncData d; d.current_height = ix.net_tip + 1; d.top_id = ix.c.ids[ix.net_tip]; d.top_version = 0;
    ix.idx->on_peer_sync_data(p, d);
}
bool synced(const Index& ix) { return ix.idx->sync_state().synced; }

struct Follow {
    std::uint64_t tip = 0, net = 0, frontier = 0, ceiling_end = 0, max_step = 0, rows_missing = 0, passes = 0;
    bool synced_end = false, held_end = false;
    std::string lifted;
};

void print_follow(const char* tag, const Follow& f) {
    std::printf("  %-10s index_tip=%llu network_tip=%llu synced=%d consumer_held=%d ceiling=%llu frontier=%llu "
                "max_step=%llu rows_without_weights=%llu passes=%llu lifted=\"%s\"\n",
                tag, (unsigned long long)f.tip, (unsigned long long)f.net, f.synced_end ? 1 : 0, f.held_end ? 1 : 0,
                (unsigned long long)f.ceiling_end, (unsigned long long)f.frontier, (unsigned long long)f.max_step,
                (unsigned long long)f.rows_missing, (unsigned long long)f.passes, f.lifted.c_str());
}

// A fresh anchor boot NT rows behind the cohort, the Path B consumer reporting
// its frontier each pass.
Follow fresh_follow(const Chain& c, const std::filesystem::path& dir) {
    Follow f;
    constexpr std::uint64_t NT = 1400;
    Index ix(c, NT, 2048, 1024, WINDOW);
    Consumer k((dir / "row_weights").string());
    k.bind(ix);
    peer_sync(ix);
    std::uint64_t reported = 0;   // the frontier the download is paced at (the anchor until the first report)
    for (int i = 0; i < 2500; ++i) {
        (void)ix.sync_round(); peer_sync(ix);
        const std::uint64_t after = ix.tip();
        if (!synced(ix) && after > reported && after - reported > f.max_step) f.max_step = after - reported;
        if (const auto fr = k.pass(ix)) reported = *fr;
        ++f.passes;
        if (ix.tip() == NT && synced(ix)) break;
    }
    for (int i = 0; i < 5; ++i) (void)k.pass(ix);
    f.tip = ix.tip(); f.net = NT; f.synced_end = synced(ix); f.held_end = ix.idx->consumer_held();
    f.ceiling_end = ix.idx->consumer_ceiling(); f.lifted = ix.idx->consumer_pacing_lifted_why();
    if (const auto fr = k.rows.frontier()) f.frontier = *fr;
    for (std::uint64_t h = 1; h <= f.tip; ++h) {
        const auto b = ix.idx->by_height(h);
        if (b && !k.rows.weights(b->id)) ++f.rows_missing;
    }
    return f;
}

// ---- the start of a pool node over the rows ------------------------------------
// The start-up checks of a derived identity on `chain`'s block at `height`, over an index and its follower rows, as the
// daemon makes them: the hard fork and the weights of the tip at each check.
struct StartChecks {
    pb::StartupInputs in;
    const ChainIndex* idx = nullptr;
    const pb::PathbFollowerRows* rows = nullptr;
    StartChecks(const ChainIndex& i, const pb::PathbFollowerRows& r, const std::string& genesis_from) : idx(&i), rows(&r) {
        in.net = pb::LaneNet::Regtest;
        in.journal_depth = pb::journal_j0(in.p, pb::kSealDepth);
        in.T.compiled.push_back(pb::CompiledEpoch{0, pb::genesis_rules_digest(in.net), pb::epoch0_lane_rules(in.net)});
        in.genesis_from = genesis_from;
        in.hash_at = [this](std::uint64_t h) -> std::optional<pb::Hash32> {
            const auto b = idx->by_height(h);
            if (!b) return std::nullopt;
            return b->id;
        };
        in.oldest_row = [this]() -> std::optional<std::uint64_t> {
            const auto r = idx->oldest_row();
            if (!r) return std::nullopt;
            return r->height;
        };
    }
    StartChecks(const StartChecks&) = delete;
    StartChecks& operator=(const StartChecks&) = delete;
    std::optional<pb::StartupResult> operator()(bool confirmed) {
        const auto t = idx->tip();
        if (!t) return std::nullopt;
        const std::optional<pb::RowWeights> w = rows->weights(t->id);
        if (!w) return std::nullopt;
        in.hf = w->hf_child;
        in.z_lt_view = w->ltem_child;
        const std::optional<pb::RelayBuffers> buffers = pb::relay_buffers_default(in.hf, in.z_lt_view, in.p.r_max);
        if (!buffers) return std::nullopt;
        in.buffers = *buffers;
        in.monero_tip = t->height;
        in.monero_synced = idx->sync_state().synced;
        in.block_confirmed = confirmed;
        return pb::startup_checks(in);
    }
};
std::string genesis_from(const Chain& c, std::uint64_t height) {
    return std::to_string(height) + ":" + hex(c.ids[height]) + ":a headline";
}

// A Monero peer that holds `c`'s blocks and answers an ask by id at once, through the native node's own judge.
struct BlockPeer {
    const Chain& c;
    nat::rt::AnchorNetworkConfirm judge;
    std::size_t asks = 0;
    explicit BlockPeer(const Chain& ch) : c(ch) {}
    pb::StartAsk operator()(const pb::GenesisSpec& g, bool begin) {
        if (begin) {
            ++asks;
            judge.arm(g.height, g.block_hash);
            judge.note_asked("127.0.0.1:1");
            const auto it = c.by_id.find(g.block_hash);
            if (it != c.by_id.end()) (void)judge.offer_blob(c.blocks[it->second].block_blob);
            else judge.refuse_exhausted(1);
        }
        return pb::start_ask_of(nat::rt::block_ask_of(judge.stats()));
    }
};

struct NodeWalk {
    pb::StartOutcome out;
    bool started = false;
    std::string why, say;
    std::uint64_t tip = 0, events = 0, passes = 0;
    std::size_t asks = 0, ask_lines = 0;
    nat::rt::NativeNode::ChainEventQueueStats queue{};
    Hash at_h{};
};
constexpr std::uint64_t WALK_NT = 1400;                           // C1's network tip
constexpr std::size_t   WALK_CAP = 1024;                          // the queue's cap here: below the walk's events
constexpr std::uint64_t WALK_H = WALK_NT - pb::kGenesisMinDepth;  // deep enough at the end of the walk

// The pool node's start over a whole native node: a boot row at height 0, no peers and no sockets, the shipped catch-up
// window, the event queue's cap at WALK_CAP with its hold on the download. `drains`: the queue is drained as the daemon
// drains it; else only the frontier is reported.
NodeWalk node_walk(const std::filesystem::path& dir, bool drains) {
    NodeWalk r;
    std::filesystem::create_directories(dir);
    pb::PathbFollowerRows rows((dir / "row_weights").string());
    nat::rt::NativeNodeConfig c;
    c.net = nat::rt::NativeNet::Regtest;
    c.boot = nat::rt::BootMode::LocalGenesis;
    c.parity = false;
    c.allow_unverified_pow = true;     // no RandomX here
    c.consumer_window = WINDOW;
    c.chain_event_cap = WALK_CAP;
    c.chain_event_backpressure = true;
    c.driver_tick_ms = 900'000;        // this target's ctest limit: the walk below is the only driver
    c.row_sink = [&rows](const nat::ConsensusState& st, const nat::ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); };
    nat::rt::NativeNode node(std::move(c));
    r.started = node.start(r.why);
    if (!r.started) return r;
    rows.bind(&node.index());
    const auto root = node.index().tip();
    if (!root) return r;
    const Chain chain(root->id, node.index().view().state().rows().front().already_generated_coins, WALK_NT);

    c2pool::v37n::xmr::o2::NativeChainSource source;
    if (drains) source.drain = [&node] { return node.drain_mainchain_events(); };
    source.set_booking_frontier = [&node](std::uint64_t h) { node.index().set_consumer_frontier(h); };
    StartChecks checks(node.index(), rows, genesis_from(chain, WALK_H));
    BlockPeer peer(chain);
    r.out = pb::start_when_ready(pb::StartIo{
            [&] { pb::follower_pump(source, rows); },
            [&](bool confirmed) { return checks(confirmed); },
            [&](const pb::GenesisSpec& g, bool begin) { return peer(g, begin); },
            [&] {
                (void)drive(node.index(), chain, WALK_NT);
                return ++r.passes < 2500;
            },
            [](const pb::StartupResult*, bool) {},
            [&](const std::string& l) {
                ++r.ask_lines;
                r.say += l;
            }});
    if (const auto t = node.index().tip()) r.tip = t->height;
    if (const auto b = node.index().by_height(WALK_H)) r.at_h = b->id;
    r.events = node.mainchain_events_seen();
    r.queue = node.chain_event_queue_stats();
    r.asks = peer.asks;
    node.stop();
    return r;
}
std::string walk_detail(const NodeWalk& w) {
    return "tip=" + std::to_string(w.tip) + " events=" + std::to_string(w.events) + " high_water=" +
           std::to_string(w.queue.high_water) + " dropped=" + std::to_string(w.queue.dropped) + " passes=" +
           std::to_string(w.passes) + " asks=" + std::to_string(w.asks) + (w.why.empty() ? "" : " why=" + w.why) +
           (w.out.result.why.empty() ? "" : " refused=" + w.out.result.why);
}

// ---- the start on an old pool ---------------------------------------------------
// An index walked to `ix`'s network tip with its follower rows.
void walk_up(Index& ix, Consumer& k) {
    for (int i = 0; i < 2500 && ix.tip() < ix.net_tip; ++i) {
        (void)ix.sync_round(); peer_sync(ix);
        (void)k.pass(ix);
    }
}
// A start over those checks to its end, with one Monero peer that holds the chain; at most `passes` pauses.
struct StartRun {
    pb::StartOutcome out;
    std::size_t asks = 0, pauses = 0;
    std::string say;
};
StartRun run_start(const Chain& c, StartChecks& checks) {
    StartRun r;
    BlockPeer peer(c);
    r.out = pb::start_when_ready(pb::StartIo{
            [] {},
            [&](bool confirmed) { return checks(confirmed); },
            [&](const pb::GenesisSpec& g, bool begin) { return peer(g, begin); },
            [&] { return ++r.pauses < 5; },
            [](const pb::StartupResult*, bool) {},
            [&](const std::string& l) { r.say += l; }});
    r.asks = peer.asks;
    return r;
}
// The node's own store of the pool given, at a chain that began at `height`.
void with_store(StartChecks& checks, std::uint64_t height) {
    checks.in.store_head = [height](const pb::PoolIdentity& id) {
        pb::StoreHead h;
        h.identity = id;
        h.genesis_id = id.pool_id;
        h.h0 = height + 1;
        h.best_pos = 1;
        return std::optional<pb::StoreHead>(h);
    };
}
void make_raw(StartChecks& checks, std::uint64_t height) {
    checks.in.genesis_from.reset();
    checks.in.raw.pool_genesis_height = std::to_string(height);
}
std::string start_detail(const StartRun& r) {
    return "ok=" + std::to_string(r.out.result.ok()) + " stopped=" + std::to_string(r.out.stopped) + " asks=" +
           std::to_string(r.asks) + " pauses=" + std::to_string(r.pauses) + (r.say.empty() ? "" : " \"" + r.say + "\"") +
           (r.out.result.why.empty() ? "" : " refused: " + r.out.result.why);
}
bool refused_with(const StartRun& r, const std::string& text) {
    return r.out.result.refused == pb::StartupStep::GenesisChain && r.out.result.why.find(text) != std::string::npos;
}

// What the launch order says at the time `now` of a launch node at the first position over this index, whose pool began at
// `height`.
pb::LaunchReason launch_at(const Index& ix, std::uint64_t height, std::uint64_t now) {
    const auto tip = ix.idx->tip();
    pb::LaunchInputs in;
    in.given = in.first_position = in.derived = true;
    in.synced = synced(ix);
    in.tip_recent = tip && pb::launch_tip_recent(tip->timestamp, now);
    in.depth = pb::starting_block_depth(tip ? tip->height : 0, height);
    return pb::launch_order(in);
}

// ---- how long a start waits for its Monero chain ----------------------------------
namespace o2 = c2pool::v37n::xmr::o2;
constexpr std::uint64_t SEC = 1000;   // ms
const std::uint32_t WAIT_S = c2pool::v37n::xmr::XmrNodeConfig{}.native_ready_timeout_s;
const std::uint64_t PART = std::uint64_t{WAIT_S} * 5 / 6;

struct At {
    std::uint64_t s, height, told;   // one look, `s` seconds after the wait began
};
// The second at which the clock is over, when it is asked each second and nothing comes after these looks.
std::uint64_t over_at(bool anew, const std::vector<At>& looks) {
    o2::LoadWait clock(0, WAIT_S * SEC, anew);
    const std::uint64_t end = looks.back().s + WAIT_S + 1;
    std::size_t i = 0;
    for (std::uint64_t s = 0; s <= end; ++s) {
        for (; i < looks.size() && looks[i].s == s; ++i) clock.at(looks[i].height, looks[i].told, s * SEC);
        if (clock.over(s * SEC)) return s;
    }
    return end + 1;
}
std::vector<At> each_second(std::uint64_t from, std::uint64_t to, const std::function<At(std::uint64_t)>& at) {
    std::vector<At> v;
    for (std::uint64_t s = from; s <= to; ++s) v.push_back(at(s));
    return v;
}
std::string at_second(std::uint64_t s) { return "over at " + std::to_string(s) + " s"; }

// The wait's own loop. Its time moves by its rests alone.
struct FedWait {
    o2::LoadEnd end = o2::LoadEnd::GoOn;
    o2::LoadLook last;
    std::uint64_t ms = 0;
    std::vector<std::pair<std::uint64_t, std::string>> places;   // the lines of progress, each with its time
    std::size_t reasons = 0;                                     // the other lines
};
using LookAt = std::function<o2::LoadLook(std::uint64_t s)>;
FedWait fed_wait(const LookAt& look, bool weights = false, std::optional<std::uint64_t> stop_s = {}) {
    FedWait r;
    o2::LoadIo io;
    io.look = [&] { return look(r.ms / SEC); };
    io.stopped = [&] { return stop_s && r.ms >= *stop_s * SEC; };
    io.now_ms = [&] { return r.ms; };
    io.rest = [&] { r.ms += o2::kLoadRestMs; };
    io.say = [&](const std::string& l) {
        if (l.rfind("at Monero ", 0) == 0) r.places.emplace_back(r.ms, l);
        else ++r.reasons;
    };
    r.end = weights ? o2::wait_for_weights(io, WAIT_S) : o2::wait_while_loading(io, WAIT_S, true, r.last);
    return r;
}
o2::LoadLook look_of(std::uint64_t height, std::uint64_t told) {
    o2::LoadLook l;
    l.why = "loading";
    l.height = height;
    l.told = told;
    return l;
}
std::string fed_detail(const FedWait& r) {
    return "end=" + std::to_string(static_cast<int>(r.end)) + " after " + std::to_string(r.ms / SEC) + " s at " +
           o2::height_words(r.last) + ", lines " + std::to_string(r.places.size()) + "+" + std::to_string(r.reasons) +
           (r.places.empty() ? "" : ", the first \"" + r.places.front().second + "\"");
}

void waits_on_a_clock(const std::filesystem::path& dir) {
    const std::uint64_t LONG = 3 * std::uint64_t{WAIT_S};   // a walk of a block each second, three limits long
    const std::uint64_t TOLD = 4 * std::uint64_t{WAIT_S};   // the height told above it: the walk does not reach it
    std::uint64_t s = over_at(true, {{0, 0, GAP + 1}, {PART, WINDOW, GAP + 1}, {2 * PART, 2 * WINDOW, GAP + 1}});
    check("T1 three looks, each nearer to the told height and within the limit of the one before: the limit runs from the last",
          s == 2 * PART + WAIT_S, at_second(s));
    s = over_at(true, each_second(0, WAIT_S, [](std::uint64_t t) { return At{t, t, GAP + 1 + t}; }));
    check("T2a a block each second while the told height rises as fast: no step nearer, the wait ends at the limit",
          s == WAIT_S, at_second(s));
    s = over_at(true, {{0, 0, GAP + 1}, {PART, 0, 2 * GAP + 1}, {PART + 1, 0, GAP + 1}});
    check("T2b the told height jumps up and falls back to where it was: no step nearer", s == WAIT_S, at_second(s));
    s = over_at(true, each_second(0, WAIT_S, [&](std::uint64_t t) { return At{t, 0, TOLD - t}; }));
    check("T2c the told height falls each second and no block comes: no step nearer, the wait ends at the limit", s == WAIT_S,
          at_second(s));
    std::vector<At> behind = each_second(0, PART - 1, [](std::uint64_t t) { return At{t, 0, 1}; });
    for (const At& a : each_second(PART, PART + LONG, [&](std::uint64_t t) { return At{t, t - PART, TOLD}; })) behind.push_back(a);
    s = over_at(true, behind);
    check("T3a first a peer that is behind us, then one that is ahead: each block after that is a step nearer",
          s == PART + LONG + WAIT_S, at_second(s));
    s = over_at(true, each_second(0, WAIT_S, [](std::uint64_t t) { return At{t, t, t + 1}; }));
    check("T3b blocks come, and no peer tells a height above our own next one: the wait ends at the limit", s == WAIT_S,
          at_second(s));

    std::filesystem::create_directories(dir);
    const std::string file = pb::waiting_shares_path((dir / "store").string());
    const std::vector<std::uint8_t> none = pb::encode_waiting(0, {});
    const auto waits_with = [&](const std::vector<std::uint8_t>& bytes) {
        std::ofstream(file, std::ios::binary | std::ios::trunc)
            .write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        return o2::own_shares_wait(file, none.size());
    };
    const bool absent = o2::own_shares_wait(file, none.size()), blank = waits_with({}), listed_none = waits_with(none);
    check("T4a no file of waiting shares, an empty one, and one that lists no share: no own share waits",
          !absent && !blank && !listed_none,
          std::to_string(absent) + std::to_string(blank) + std::to_string(listed_none));
    check("T4b a file that lists a share: own shares wait for this start", waits_with(pb::encode_waiting(0, {pb::WaitingShare{}})));
    s = over_at(false, each_second(0, LONG, [&](std::uint64_t t) { return At{t, t, TOLD}; }));
    check("T4c with own shares waiting, a block nearer each second does not lengthen the wait: it ends at the limit", s == WAIT_S,
          at_second(s));

    const FedWait up = fed_wait([&](std::uint64_t t) {
        o2::LoadLook l = look_of(t, TOLD);
        l.ready = t >= LONG;
        return l;
    });
    check("T5a the loop goes on for three limits while each second brings a block, and ends when the arm is ready",
          up.end == o2::LoadEnd::GoOn && up.ms == LONG * SEC, fed_detail(up));
    bool spaced = true;
    for (std::size_t i = 0; i < up.places.size(); ++i)
        spaced = spaced && up.places[i].first - (i ? up.places[i - 1].first : 0) >= o2::kLoadLineEveryMs;
    const std::uint64_t first_s = o2::kLoadLineEveryMs / SEC;
    check("T5b a line of progress at the most every 10 s, with the height and the told one; the reason is said once",
          spaced && up.places.size() == LONG / first_s - 1 && up.reasons == 1 &&
              up.places.front().second ==
                  "at Monero height " + std::to_string(first_s) + " of about " + std::to_string(TOLD),
          fed_detail(up));
    const FedWait half = fed_wait([&](std::uint64_t t) { return look_of(std::min(t, PART), TOLD); });
    check("T5c the blocks end half-way: the loop ends one limit after the last of them",
          half.end == o2::LoadEnd::Over && half.ms == (PART + WAIT_S) * SEC && half.last.height == PART &&
              half.last.told == TOLD,
          fed_detail(half));
    const FedWait late = fed_wait([&](std::uint64_t t) {
        o2::LoadLook l = look_of(0, TOLD);
        if (t >= WAIT_S) l.go_on = "held";
        return l;
    });
    check("T5d what only the serve loop can bring on is seen at the very look that ends the wait: the start goes on",
          late.end == o2::LoadEnd::GoOn && late.ms == WAIT_S * SEC, fed_detail(late));
    const FedWait halt = fed_wait([&](std::uint64_t) { return look_of(0, TOLD); }, false, PART);
    check("T5e a stop ends the loop at the look that finds it", halt.end == o2::LoadEnd::Stopped && halt.ms == PART * SEC,
          fed_detail(halt));
    const FedWait alone = fed_wait([&](std::uint64_t t) { return look_of(t, t + 1); });
    check("T5f a told height that is not above our own next one is left out of the line",
          alone.end == o2::LoadEnd::Over && !alone.places.empty() &&
              alone.places.front().second == "at Monero height " + std::to_string(first_s),
          fed_detail(alone));

    const FedWait second = fed_wait([&](std::uint64_t t) { return look_of(t, TOLD); }, true);
    check("T6 the second wait, for the weights of the tip's block, ends at its own limit though blocks go on coming",
          second.end == o2::LoadEnd::Over && second.ms == WAIT_S * SEC, fed_detail(second));

    check("T7a what became of the blocks: kept, no snapshot set, the save failed, failed after an earlier save, an earlier "
          "run's snapshot in the way",
          o2::loaded_words("P", true, false, false) == "What was loaded is kept in P." &&
              o2::loaded_words("", false, false, false) == "What was loaded is not kept (no snapshot is set)." &&
              o2::loaded_words("P", false, false, false) == "What was loaded is not kept (the save failed)." &&
              o2::loaded_words("P", false, true, false) ==
                  "What was loaded since the last save is not kept (the save failed)." &&
              o2::loaded_words("P", false, false, true) == "What was loaded is not kept (an earlier snapshot stays at P).");
    const std::string last_words = o2::load_over_words(half.last, WAIT_S, true, "K.");
    check("T7b the last words name the limit, the height, the told one, what is missing and what to do",
          last_words == "the node came no nearer to Monero's newest block in " + std::to_string(WAIT_S) + " s (at height " +
                            std::to_string(PART) + " of about " + std::to_string(TOLD) +
                            "; loading). K. Look at the peers and the line, or give a longer --native-ready-timeout.",
          last_words);
}

constexpr std::uint32_t NODE_WAIT_S = 1;
constexpr std::uint64_t LOOKS = 2 * NODE_WAIT_S * SEC / o2::kLoadRestMs + 1;

struct NodeWait {
    o2::StartEnd end = o2::StartEnd::Refused;
    bool began = false, gone = false;   // the node ran; it is gone at the end
    std::string why, log;
    std::uint64_t looks = 0, tip = 0;
};
// Before the first look.
using BeforeWait = std::function<void(nat::rt::NativeNode&, const Chain&)>;
// After each look of the wait: true stops the program.
using EachLook = std::function<bool(nat::rt::NativeNode&, const Chain&, std::uint64_t look)>;
// The backend's start and wait over a whole native node that begins at a local genesis, without peers or sockets: one peer
// of the test's own tells that its tip stands at `net_tip`, and the blocks come from `before` and `each`.
NodeWait node_wait(o2::NativeTemplateConfig c, std::uint64_t net_tip, bool own_shares, const EachLook& each,
                   const BeforeWait& before = {}) {
    NodeWait r;
    c.net = nat::rt::NativeNet::Regtest;
    c.boot = nat::rt::BootMode::LocalGenesis;
    c.parity = false;
    c.allow_unverified_pow = true;   // no RandomX here
    c.txpool_warm_timeout_ms = 0;    // no peer fills a tx pool here
    c.ready_timeout_s = NODE_WAIT_S;
    o2::NativeTemplateBackend b(std::move(c));
    std::optional<Chain> chain;
    o2::StartAsks asks;
    asks.own_shares = own_shares;
    asks.started = [&] {
        ChainIndex& idx = b.node()->index();
        const auto root = idx.tip();
        if (!root) return;
        chain.emplace(root->id, idx.view().state().rows().front().already_generated_coins, net_tip);
        nat::PeerRef p; p.peer_id = 7; p.addr = "127.0.0.1:1";
        nat::PeerSyncData d; d.current_height = net_tip + 1; d.top_id = chain->ids[net_tip]; d.top_version = 0;
        idx.on_peer_sync_data(p, d);
        r.began = true;
        if (before) before(*b.node(), *chain);
    };
    asks.stopped = [&] {
        if (!chain) return true;
        const bool stop = each(*b.node(), *chain, ++r.looks);
        if (const auto t = b.node()->index().tip()) r.tip = t->height;
        return stop;
    };
    r.end = b.start_and_wait(r.why, asks);
    r.gone = b.node() == nullptr;
    for (const std::string& l : b.start_log()) r.log += l + "\n";
    return r;
}
// One block on the node's tip.
void one_block(nat::rt::NativeNode& n, const Chain& c) {
    const auto t = n.index().tip();
    if (t && t->height + 1 < c.ids.size()) (void)drive(n.index(), c, t->height + 1);
}
std::string wait_detail(const NodeWait& w) {
    return "end=" + std::to_string(static_cast<int>(w.end)) + " looks=" + std::to_string(w.looks) + " tip=" +
           std::to_string(w.tip) + " \"" + w.why + "\"";
}
bool has(const std::string& s, const std::string& part) { return s.find(part) != std::string::npos; }

void waits_of_a_node(const std::filesystem::path& dir) {
    std::filesystem::create_directories(dir);
    constexpr std::uint64_t NET = 2 * LOOKS;   // the peer's tip: above every block that comes
    const std::string place = "height " + std::to_string(LOOKS) + " of about " + std::to_string(NET + 1);
    const std::string over = "came no nearer to Monero's newest block in " + std::to_string(NODE_WAIT_S) + " s (at " + place + "; ";
    // LOOKS blocks, one at each look; then nothing.
    const EachLook some = [](nat::rt::NativeNode& n, const Chain& c, std::uint64_t look) {
        if (look <= LOOKS) one_block(n, c);
        return false;
    };
    const EachLook nothing = [](nat::rt::NativeNode&, const Chain&, std::uint64_t) { return false; };

    const NodeWait up = node_wait({}, NET, false, [](nat::rt::NativeNode& n, const Chain& c, std::uint64_t look) {
        if (look <= LOOKS) one_block(n, c);
        else n.force_synced(true);
        return false;
    });
    check("N1 one block nearer at each look for longer than two limits, then the arm is ready: the node is up",
          up.began && up.end == o2::StartEnd::Up && up.why.empty() && up.tip == LOOKS && !up.gone, wait_detail(up));

    o2::NativeTemplateConfig kept;
    kept.snapshot_path = (dir / "kept").string();
    const NodeWait end = node_wait(kept, NET, false, some);
    check("N2 the blocks end: the wait ends, the snapshot is written, and the last words name both heights and the file",
          end.began && end.end == o2::StartEnd::Refused && has(end.why, over) &&
              has(end.why, "What was loaded is kept in " + kept.snapshot_path + ".") && end.gone &&
              std::filesystem::exists(kept.snapshot_path) && has(end.log, "[snapshot] wrote "),
          wait_detail(end));
    const NodeWait bare = node_wait({}, NET, false, some);
    check("N3 the same without a snapshot path: the words say that nothing is kept and why",
          bare.began && bare.end == o2::StartEnd::Refused && has(bare.why, over) &&
              has(bare.why, "What was loaded is not kept (no snapshot is set)."),
          wait_detail(bare));
    o2::NativeTemplateConfig failed;
    failed.snapshot_path = (dir / "failed").string();
    const NodeWait lost = node_wait(failed, NET, false, some, [&](nat::rt::NativeNode&, const Chain&) {
        // a directory stands where the save writes first
        std::filesystem::create_directory(nat::rt::snapshot_overlay_next_path(failed.snapshot_path) + ".tmp");
    });
    check("N4 the same with a save that fails: the words say so",
          lost.began && lost.end == o2::StartEnd::Refused && has(lost.why, over) &&
              has(lost.why, "What was loaded is not kept (the save failed).") &&
              !std::filesystem::exists(failed.snapshot_path),
          wait_detail(lost));
    o2::NativeTemplateConfig stopped;
    stopped.snapshot_path = (dir / "stopped").string();
    const NodeWait halt = node_wait(stopped, NET, false, [&](nat::rt::NativeNode& n, const Chain& c, std::uint64_t look) {
        (void)some(n, c, look);
        return look > LOOKS;
    });
    check("N5 a stop during the wait ends it at that look, and the snapshot is written",
          halt.began && halt.end == o2::StartEnd::Stopped && halt.looks == LOOKS + 1 && has(halt.why, "at " + place + ". ") &&
              has(halt.why, "What was loaded is kept in " + stopped.snapshot_path + ".") && halt.gone &&
              std::filesystem::exists(stopped.snapshot_path),
          wait_detail(halt));

    o2::NativeTemplateConfig window;
    window.consumer_window = WINDOW;
    const NodeWait held = node_wait(window, WALK_NT, false, nothing, [](nat::rt::NativeNode& n, const Chain& c) {
        for (int i = 0; i < 2500 && !n.index().consumer_held(); ++i) (void)drive(n.index(), c, WALK_NT);
    });
    check("N6 the download stands at the window above the follower's records: the start goes on at the first look",
          held.began && held.end == o2::StartEnd::Up && held.looks == 1 && held.tip >= WINDOW && !held.gone &&
              held.why.rfind("catch-up held at the settlement ceiling h=", 0) == 0,
          wait_detail(held));
    const std::uint64_t HALF = nat::rt::NativeNodeConfig{}.chain_event_cap / 2;   // the queue holds the download from here
    o2::NativeTemplateConfig queue;
    queue.chain_event_backpressure = true;
    const NodeWait full = node_wait(queue, HALF + WINDOW, false, nothing, [](nat::rt::NativeNode& n, const Chain& c) {
        for (int i = 0; i < 2500 && !n.chain_events_backpressured(); ++i) (void)drive(n.index(), c, c.ids.size() - 1);
    });
    check("N7 the queue of chain events holds the download: the start goes on at the first look",
          full.began && full.end == o2::StartEnd::Up && full.looks == 1 && full.tip >= HALF && !full.gone &&
              full.why.rfind("catch-up waiting for the serve loop to drain the chain-event queue", 0) == 0,
          wait_detail(full));

    // a start that went on past its limit would meet the stop
    const NodeWait own = node_wait({}, 3 * LOOKS, true, [](nat::rt::NativeNode& n, const Chain& c, std::uint64_t look) {
        one_block(n, c);
        return look > 2 * LOOKS;
    });
    check("N8 own shares wait for this start: it ends at the limit though each look brings a block",
          own.began && own.end == o2::StartEnd::Refused &&
              has(own.why, "the node was not ready in " + std::to_string(NODE_WAIT_S) +
                               " s, and a start whose own shares wait goes on no longer (at "),
          wait_detail(own));
}

} // namespace

int main() {
    std::error_code ec;
    const std::filesystem::path base = std::filesystem::is_directory("/dev/shm", ec) && ::access("/dev/shm", W_OK) == 0
                                           ? std::filesystem::path("/dev/shm") : std::filesystem::temp_directory_path();
    std::filesystem::path tmp = base / ("v37-xmr-coldboot3-" + std::to_string(::getpid()));
    std::filesystem::remove_all(tmp);
    std::filesystem::create_directories(tmp);
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    std::printf("== v37_xmr_coldboot_follow_kat ==\n");
    const Chain c;

    std::printf("-- C: a fresh p2p-first anchor boot 1400 rows behind, paced at the Path B consumer frontier --\n");
    const Follow C = fresh_follow(c, tmp / "fresh");
    print_follow("fresh", C);
    check("C1 anchor boot > window behind: paced until synced (each pass at most window + 1 above the reported frontier), then the index follows the network tip, is synced, the pacing lifted by the synced latch, the frontier is the network tip and every held main-chain row has its RowWeights record",
          C.max_step <= WINDOW + 1 && C.tip == C.net && C.synced_end && !C.held_end && C.lifted.rfind("synced", 0) == 0 &&
              C.frontier == C.net && C.rows_missing == 0,
          "max_step=" + std::to_string(C.max_step) + " index_tip=" + std::to_string(C.tip) + " synced=" + std::to_string(C.synced_end) +
          " frontier=" + std::to_string(C.frontier) + " rows_without_weights=" + std::to_string(C.rows_missing) +
          " lifted=\"" + C.lifted + "\"");

    std::printf("-- W: a pool node's start that waits for its own walk, on the native node's own event queue --\n");
    const NodeWalk W1 = node_walk(tmp / "walk", true);
    check("W1a the start waits for the walk and passes at its end: the starting block 60 deep, its row's id carried on",
          W1.started && !W1.out.stopped && W1.out.result.ok() && W1.out.without_row && W1.tip == WALK_NT &&
              W1.out.result.genesis_prev == W1.at_h && W1.at_h != Hash{},
          walk_detail(W1));
    check("W1b the walk made more chain events than the queue holds, and none was lost: the wait drains it",
          W1.events == WALK_NT && W1.events > WALK_CAP && W1.queue.dropped == 0 && W1.queue.high_water < WALK_CAP / 2,
          walk_detail(W1));
    check("W1c a Monero peer was asked for the starting block once, when the wait began, and confirmed it",
          W1.asks == 1 && W1.ask_lines == 1 && W1.say.find("it is at H=" + std::to_string(WALK_H)) != std::string::npos,
          walk_detail(W1));
    const NodeWalk W2 = node_walk(tmp / "undrained", false);
    check("W2 with nobody draining the queue the download stops at the queue's hold and the start is still waiting",
          W2.started && W2.out.stopped && W2.out.result.waits() && W2.tip < WALK_H && W2.queue.high_water >= WALK_CAP / 2 &&
              W2.queue.dropped == 0,
          walk_detail(W2));

    std::printf("-- O: starts on an old pool, its starting block long out of the rows --\n");
    {
        constexpr std::uint64_t OLD = pb::kGenesisMinDepth;        // near the first rows, deep enough ever since
        constexpr std::uint64_t DAY = GAP - pb::kGenesisMinDepth;  // a pool whose starting block is still among the rows
        Index ix(c, GAP, 2048, 1024, WINDOW);
        Consumer k((tmp / "old_rows").string());
        k.bind(ix);
        peer_sync(ix);
        walk_up(ix, k);
        const auto oldest = ix.idx->oldest_row();
        check("O1 the index walked 3,000 blocks and keeps 2,048 rows: the starting block's row is gone",
              ix.tip() == GAP && oldest && oldest->height == GAP + 1 - 2048 && oldest->height > OLD && !ix.idx->by_height(OLD));
        StartChecks own(*ix.idx, k.rows, genesis_from(c, OLD));
        with_store(own, OLD);
        const StartRun O2 = run_start(c, own);
        check("O2 a restart with the node's own store: it starts at once, on the block the identity names, and asks nobody",
              O2.out.result.ok() && O2.asks == 0 && O2.pauses == 0 && O2.out.result.genesis_prev == c.ids[OLD],
              start_detail(O2));
        std::vector<std::uint8_t> image;
        std::string why;
        const bool saved = ix.idx->save_snapshot(image, why);
        Index re(c, GAP, 2048, 1024, WINDOW);
        Consumer kr((tmp / "resumed_rows").string());
        kr.bind(re);
        const bool resumed = saved && re.idx->load_snapshot(image, why);
        StartChecks back(*re.idx, kr.rows, genesis_from(c, OLD));
        with_store(back, OLD);
        const StartRun O3 = run_start(c, back);
        check("O3 the same on an index resumed from a snapshot, before any new row",
              resumed && O3.out.result.ok() && O3.asks == 0 && O3.pauses == 0 && !re.idx->by_height(OLD),
              start_detail(O3) + " " + why);
        StartChecks fresh(*ix.idx, k.rows, genesis_from(c, OLD));
        const StartRun O4 = run_start(c, fresh);
        check("O4 a newcomer: a Monero peer is asked for the block once, its bytes and height are judged, the node starts",
              O4.out.result.ok() && O4.asks == 1 && O4.out.result.genesis_prev == c.ids[OLD] &&
                  O4.say.find("confirmed") != std::string::npos,
              start_detail(O4));
        StartChecks low(*ix.idx, k.rows, std::to_string(OLD + 1) + ":" + hex(c.ids[OLD]) + ":a headline");
        const StartRun O5a = run_start(c, low);
        StartChecks foreign(*ix.idx, k.rows, std::to_string(OLD) + ":" + hex(tag_id(OLD)) + ":a headline");
        const StartRun O5b = run_start(c, foreign);
        check("O5 a newcomer's wrong height, or a hash nobody has: refused, and nothing starts",
              refused_with(O5a, "is at height " + std::to_string(OLD) + ",") && refused_with(O5b, "none served it"),
              start_detail(O5a) + "; " + start_detail(O5b));
        StartChecks title(*ix.idx, k.rows, std::to_string(OLD) + ":" + hex(c.ids[OLD]) + ":another headline");
        const StartRun O6 = run_start(c, title);
        StartChecks held(*ix.idx, k.rows, std::to_string(DAY) + ":" + hex(c.ids[DAY]) + ":another headline");
        const StartRun O6h = run_start(c, held);
        check("O6 another headline is another pool on the same block: it starts, below the rows as with the row held",
              O6.out.result.ok() && O6h.out.result.ok() &&
                  O6.out.result.identity.pool_id != O4.out.result.identity.pool_id,
              start_detail(O6) + "; " + start_detail(O6h));
        StartChecks raw(*ix.idx, k.rows, {});
        make_raw(raw, OLD);
        const StartRun O7a = run_start(c, raw);
        with_store(raw, OLD);
        const StartRun O7b = run_start(c, raw);
        check("O7 a raw identity: a newcomer is refused in words, a node with its store starts; neither asks",
              refused_with(O7a, "names no block") && O7b.out.result.ok() && O7a.asks == 0 && O7b.asks == 0,
              start_detail(O7a) + "; " + start_detail(O7b));
        StartChecks day(*ix.idx, k.rows, genesis_from(c, DAY));
        const StartRun O8 = run_start(c, day);
        check("O8 a pool whose starting block is among the rows: any node starts on the row and asks nobody",
              O8.out.result.ok() && O8.asks == 0 && O8.pauses == 0 && O8.out.result.genesis_prev == c.ids[DAY],
              start_detail(O8));
        const auto later = [](const StartRun& r) { return pb::MinersPort(r.out).later(); };
        check("O9 the miners' port opens later where the row was gone at the first look, at once where it was held",
              later(O2) && later(O3) && later(O4) && later(O7b) && !later(O6h) && !later(O8),
              "O2=" + std::to_string(later(O2)) + " O3=" + std::to_string(later(O3)) + " O4=" + std::to_string(later(O4)) +
                  " O7=" + std::to_string(later(O7b)) + " O6=" + std::to_string(later(O6h)) + " O8=" + std::to_string(later(O8)));
    }

    std::printf("-- L: what \"synced\" means to the launch order --\n");
    {
        constexpr std::uint64_t H = pb::kGenesisMinDepth;
        constexpr std::uint64_t DAY = H + pb::kLaunchDepthFirst;         // the peer's tip: the launch day
        constexpr std::uint64_t DAY_TIME = GENESIS_TS + 120 * DAY;       // that block's timestamp (Chain)
        constexpr std::uint64_t NOW = GENESIS_TS + 120 * GAP;            // the network's time: its tip is at GAP
        constexpr std::uint64_t LIMIT = nat::CRYPTONOTE_BLOCK_FUTURE_TIME_LIMIT;
        Index ix(c, DAY, 2048, 1024, WINDOW);
        Consumer k((tmp / "launch_rows").string());
        k.bind(ix);
        peer_sync(ix);
        walk_up(ix, k);
        const bool level = synced(ix) && ix.tip() == DAY;
        const bool counts = launch_at(ix, H, DAY_TIME) == pb::LaunchReason::Counts &&
                            launch_at(ix, H, DAY_TIME + LIMIT) == pb::LaunchReason::Counts;
        const bool ends = launch_at(ix, H, DAY_TIME + LIMIT + 1) == pb::LaunchReason::TipOld &&
                          launch_at(ix, H, NOW) == pb::LaunchReason::TipOld;
        check("L1 beside a Monero peer that is itself still syncing at the launch day the order counts for two hours after "
              "that day's block, and no longer",
              level && counts && ends,
              "level=" + std::to_string(level) + " counts=" + std::to_string(counts) + " ends=" + std::to_string(ends));
        nat::PeerRef p; p.peer_id = 8; p.addr = "127.0.0.1:2";
        nat::PeerSyncData d; d.current_height = GAP + 1; d.top_id = c.ids[GAP]; d.top_version = 0;
        ix.idx->on_peer_sync_data(p, d);
        check("L2 with one more peer at the network's tip the view is not synced and the order waits",
              !synced(ix) && launch_at(ix, H, DAY_TIME) == pb::LaunchReason::NotSynced);
        ix.net_tip = GAP;
        peer_sync(ix);
        walk_up(ix, k);
        check("L3 the walk done, the newest block is recent and the launch day is over: too late",
              synced(ix) && launch_at(ix, H, NOW) == pb::LaunchReason::TooLate, "tip=" + std::to_string(ix.tip()));
    }

    std::printf("-- T: how long a start waits for its Monero chain, on a clock --\n");
    waits_on_a_clock(tmp / "own_shares");
    std::printf("-- N: the same wait over a whole native node --\n");
    waits_of_a_node(tmp / "waits");

    std::filesystem::remove_all(tmp);
    std::printf("== %s (%d failure(s)) ==\n", g_fail ? "FAIL" : "PASS", g_fail);
    return g_fail ? 1 : 0;
}
