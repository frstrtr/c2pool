// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ---------------------------------------------------------------------------
// src/impl/xmr/native/test/xmr_reorg_follow_kat.cpp
//
// REORG-FOLLOW: the node adopts a heavier branch that forked BELOW its tip,
// while it is running, without being restarted.
//
// WHY THIS FILE EXISTS NEXT TO xmr_chain_index_kat.cpp, WHICH ALREADY TESTS
// REORGS. That file's fixture seeds a full 735-row difficulty window before it
// connects anything, because it is replaying stagenet from an anchor. Every
// reorg in it therefore reaches a fork point the window already covers, and it
// passes -- 1717 checks, 0 failures -- while a from-genesis node could not
// reorganise at all. The gate was `RowStore::difficulty_window_ending_at`,
// which refused any window whose span reached below height 0, so
// `branch_difficulty_locked_` could not price a single block that attached
// anywhere but the tip until the chain was 735 blocks long. That is every
// regtest rig, always, and the first day of any from-genesis sync. The offer
// path then made it invisible: it answered ParkedOrphan and returned WITHOUT
// storing the block, so the fork-point child of a rival branch was destroyed on
// every delivery, the alt pool never held a candidate, and the fork choice
// never ran. A node that lost a same-height race sat on its own tip forever and
// only a restart -- which re-syncs through the TIP path, where the window is
// whatever the consensus state holds -- appeared to "fix" it.
//
// So this file boots the way a regtest node boots: ONE seeded row at height 0,
// one difficulty row, nothing below. Everything it asserts was impossible
// before the fix, and none of it is reachable from an anchored fixture.
//
//   A  ROWS      -- the young-chain window at RowStore level: granted only when
//                   the store holds the chain from height 0, refused when it
//                   merely starts high, and the "do not invent a window past
//                   the pre-window" refusal survives the relaxation.
//   B  FOLLOW    -- a genesis-booted index at height 8 is handed the rival
//                   branch of a same-height race and then its extension: it
//                   holds, judges, and ADOPTS, in one live object, with no
//                   re-seed and no snapshot reload between the two offers.
//   C  WALK      -- delivery bottom-up, with a hole. A block whose parent is a
//                   parked UNRESOLVED alt used to be dropped by the same
//                   return; now it is held, the missing parent is named in
//                   refetch_wanted(), and filling the hole resolves the whole
//                   branch and switches. Also: refetch_wanted() stops naming
//                   ids we are already holding the bytes for, which is what
//                   made the driver re-ask forever.
//   E  ALT ROWS  -- the losing block of a same-height race, held as an alt
//                   block, is reported to the row sinks with the state on ITS
//                   own branch; the Path B follower rows then resolve it (held
//                   and weighted), and the weights equal those reported when
//                   the block connects after a reorg.
//   F  ALT ROWS OUT OF ORDER -- an alternative branch handed child first:
//                   the child, resolved when its parent lands, is reported
//                   the same way.
//   G  ALT ROWS ACROSS A RESTART -- an alt row's RowWeights are saved, loaded
//                   by the restarted node, kept while it does not hold the
//                   block, used when it holds it again; dropped below k_alt.
//   H  RESUME REORG -- a young chain's snapshot replays the blocks above its
//                   base: the resumed index adopts a heavier branch forking
//                   below its resume point.
//   I  KEPT CAP -- the kept file's rows bounded by (k_alt + 1) +
//                   alt_max_blocks: at the cap it loads, one above is refused.
//   L  ROWS SAVER -- the rows' periodic save on its own thread: who asks does
//                   not wait, no two saves meet, what comes while one runs is in
//                   the next, a failed one is said and tried again, the stop's
//                   holds every row.
//   M  RESUMED ROWS -- the native snapshot is newer than the rows' file: its
//                   blocks above the file's last row have their RowWeights
//                   after the load, the ones they had when they connected.
//   N  NO INDEX YET -- a rows' save before there is an index to read them from
//                   writes nothing and says so: the files stay as they were.
//   O  BEFORE A SNAPSHOT -- the save a native snapshot waits for: with the
//                   node's index, before the rows are bound to it; nothing new
//                   recorded, no file touched; of two that ask at once one
//                   saves; a save that failed, or could not be synced, does
//                   not count, and a failed one is said.
//   P  MISSING   -- what a start says when it resumed a snapshot without the
//                   rows below its base: how many, from which height to which,
//                   as far down as a share may read; nothing when they are
//                   there.
//   Q  THE POOL'S ROWS -- an alt row at or above the floor a pool names is
//                   served, saved and loaded however far below the tip, one
//                   below it is not; with one row more than the kept file has
//                   room for the Monero parent of the pool's newest share and
//                   the row under it stay, the lowest of the others goes, from
//                   memory too; with room for one block it is that parent's.
//                   Before the pool has named that parent the main-chain row
//                   goes, which a walk brings back.
//   R  HORIZON   -- a peer's block whose parent lies deeper than
//                   max_reorg_depth is not judged and not asked for again; one
//                   that comes without a peer is. A held block that passed the
//                   gate is not hashed again. On the default row count the
//                   deepest judged parent needs no key beyond the two held.
//   S  THE MEDIAN WITH THE SEED -- the walk that finds a Monero parent's seed
//                   gives the median of the 60 times ending at it, the one the
//                   branch view computes from the same rows: on the main chain,
//                   on a branch, over kept rows; none below height 59. The memo
//                   keeps it when a row under that parent has left the index.
//   T  A NEW BLOCK IS TOLD -- the sink that ends the serve loop's rest: a
//                   block that extends the tip, a batch and a switch once, for
//                   the last block, whichever thread connects it; after the
//                   chain's events and the sinks put there before. Not: a
//                   block beside the chain, one taken back, a tip that goes
//                   back, a block of a follower that is not synced; of a
//                   catch-up only its last.
//   U  A SIDE ROW BEFORE A SAVE -- a block beside the chain that leaves the
//                   index after its row was recorded and before any save: the
//                   rows still give it, so the seed walk and the window of the
//                   block above it are complete; the next save drops what is
//                   further below the tip than the rows are kept.
//   D  BOUNDS    -- the relaxation buys no new powers. Deeper than
//                   max_reorg_depth is refused and journaled (a branch that
//                   came without a peer, so that it was judged); equal work
//                   against our own block is KEPT (D-14) and the rival is held
//                   so the accounting can see the race; a lighter branch never
//                   switches.
//
// No sockets, no RandomX, no daemon: a model verifier stands in for the PoW
// source exactly as the C2c KAT's does. Registered in BOTH build.yml --target
// lists -- a registered-but-unbuilt target reads as "***Not Run" and fails
// ctest with exit 8 (the #1539 lesson).
// ---------------------------------------------------------------------------

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdarg>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <unistd.h>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "impl/xmr/native/chain/xmr_chain_index.hpp"
#include "impl/xmr/native/chain/xmr_fork_choice.hpp"
#include "impl/xmr/native/chain/xmr_pow_gate.hpp"
#include "impl/xmr/native/chain/xmr_row_store.hpp"
#include "impl/xmr/native/consensus/xmr_reward.hpp"
#include "impl/xmr/native/contracts/fakes/fake_chain.hpp"
#include "impl/xmr/native/contracts/fakes/fake_fetcher.hpp"
#include "c2pool/v37/xmr/pathb/pathb_follower_rows.hpp"
#include "c2pool/v37/xmr/pathb/pathb_node_rx.hpp"
#include "c2pool/v37/xmr/pathb/pathb_serve_wake.hpp"

using namespace c2pool::xmr::native;

static int g_checks = 0;
static int g_fail   = 0;

static void checkf(bool cond, const char* fmt, ...) {
    ++g_checks;
    if (!cond) {
        ++g_fail;
        if (g_fail <= 25) {
            va_list ap;
            va_start(ap, fmt);
            std::vfprintf(stderr, fmt, ap);
            va_end(ap);
            std::fputc('\n', stderr);
        }
    }
}

static U128 u128_of(std::uint64_t lo, std::uint64_t hi) { U128 d; d.lo = lo; d.hi = hi; return d; }
static bool u128_eq(const U128& a, const U128& b) { return a.lo == b.lo && a.hi == b.hi; }

static Hash tag_id(std::uint64_t tag) {
    Hash h{};
    for (std::size_t i = 0; i < 8; ++i) h[i] = static_cast<std::uint8_t>((tag >> (8 * i)) & 0xff);
    h[31] = 0x5a;
    return h;
}

static PeerRef peer(std::uint64_t id) {
    PeerRef p;
    p.peer_id = id;
    p.addr    = "10.9.0." + std::to_string(id) + ":18080";
    return p;
}

// =============================================================================
// building a block (the C2c KAT's shape: a structurally real Monero block with
// one coinbase output and no transactions)
// =============================================================================
static void put_varint(std::vector<std::uint8_t>& o, std::uint64_t v) { blob_write_varint(o, v); }

static BlockEntry make_block(std::uint8_t major, std::uint8_t minor, std::uint64_t timestamp,
                             const Hash& prev, std::uint32_t nonce, std::uint64_t height,
                             std::uint64_t reward, std::uint8_t salt = 0) {
    std::vector<std::uint8_t> b;
    put_varint(b, major);
    put_varint(b, minor);
    put_varint(b, timestamp);
    b.insert(b.end(), prev.begin(), prev.end());
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<std::uint8_t>((nonce >> (8 * i)) & 0xff));

    put_varint(b, 2);                       // miner_tx version
    put_varint(b, height + 60);             // unlock_time
    put_varint(b, 1);                       // one input
    b.push_back(0xFF);                      // TX_IN_GEN
    put_varint(b, height);
    put_varint(b, 1);                       // one output
    put_varint(b, reward);
    b.push_back(0x03);                      // TX_OUT_TO_TAGGED_KEY
    for (int i = 0; i < 32; ++i) b.push_back(static_cast<std::uint8_t>(0x10 + i));
    b.push_back(salt);                      // view tag doubles as the sibling salt
    put_varint(b, 33);                      // tx_extra length
    b.push_back(0x01);                      // TX_EXTRA_TAG_PUBKEY
    for (int i = 0; i < 32; ++i) b.push_back(static_cast<std::uint8_t>(0x40 + i));
    b.push_back(0x00);                      // rct type NULL

    put_varint(b, 0);                       // no transaction hashes

    BlockEntry e;
    e.block_blob = std::move(b);
    return e;
}

static Hash id_of(const BlockEntry& e) {
    EvaluatedBlock ev;
    std::string    why;
    if (evaluate_block(e, ev, why) != EvalStatus::Ok) return Hash{};
    return ev.input.identity.id;
}

// =============================================================================
// a model RandomX verifier, shaped exactly like c2pool::xmr::LightVerifier
// =============================================================================
class ModelVerifier {
public:
    enum class VerifyStatus { Accept, BelowTarget, SeedNotResident, NotInitialized };

    bool prefetch_epoch(const Hash& current, const std::optional<Hash>& next) {
        ++rekeys;
        cur_ = current;
        nxt_ = next;
        return true;
    }

    bool seed_resident(const Hash& s) const {
        if (cur_ && *cur_ == s) return true;
        return nxt_ && *nxt_ == s;
    }

    VerifyStatus verify(const std::uint8_t*, std::size_t, const Hash& seed,
                        std::uint64_t, std::uint64_t, std::uint8_t out[32]) {
        if (!seed_resident(seed)) return VerifyStatus::SeedNotResident;
        ++hashes;
        for (int i = 0; i < 32; ++i) out[i] = static_cast<std::uint8_t>(i);
        return VerifyStatus::Accept;
    }

    std::uint64_t rekeys = 0;
    std::uint64_t hashes = 0;

private:
    std::optional<Hash> cur_, nxt_;
};

struct EventLog {
    std::vector<node::MainchainEvent> events;
    void attach(ChainIndex& idx) {
        idx.subscribe([this](const node::MainchainEvent& e) { events.push_back(e); });
    }
    std::size_t count(node::MainchainEventKind k) const {
        std::size_t n = 0;
        for (const auto& e : events) if (e.kind == k) ++n;
        return n;
    }
    void clear() { events.clear(); }
};

// =============================================================================
// the regtest boot: ONE row at height 0, ONE difficulty row, nothing below
// =============================================================================
// This is xmr_chain_boot.hpp's try_seed_() reproduced with a synthetic genesis:
// a private chain starts at the newest implemented fork version from height 1
// (REGTEST_HARD_FORKS), so every block below carries that major version, and the
// index is left with base_height() == 0 -- the state the whole fix is about.
static constexpr std::uint8_t  REG_MAJOR = MAX_IMPLEMENTED_HF_VERSION;
static constexpr std::uint64_t GENESIS_TS = 1'700'000'000ull;

static ChainRow genesis_row() {
    ChainRow row;
    row.height                  = 0;
    row.id                      = tag_id(0);
    row.prev_id                 = Hash{};
    row.timestamp               = GENESIS_TS;
    row.major_version           = 1;
    row.minor_version           = 0;
    row.block_weight            = 80;
    row.long_term_weight        = 80;
    row.difficulty              = u128_of(1, 0);
    row.cumulative_difficulty   = u128_of(1, 0);
    row.already_generated_coins = 0;
    row.pow_verified            = true;
    return row;
}

static void seed_genesis(ChainIndex& idx) {
    const ChainRow g = genesis_row();
    idx.seed_direct(g,
                    /*difficulty_window=*/{DifficultyRow{g.timestamp, g.cumulative_difficulty}},
                    /*short_term_weights=*/{g.block_weight},
                    /*long_term_weights=*/{g.long_term_weight},
                    /*timestamps_60=*/{g.timestamp},
                    /*seed_ids=*/{{0, g.id}});
}

// The un-penalised base reward for a block of negligible weight at a given
// already_generated_coins, straight out of the consensus reward code. Needed
// because a young chain is NOT in tail emission: the reward changes every block,
// so a branch's coinbase has to be priced at the branch's own emission, which is
// the main chain's up to the fork point and its own above it.
static std::uint64_t base_at(std::uint64_t agc) {
    std::uint64_t base = 0;
    (void)get_block_reward(/*penalty_median=*/300'000, /*block_weight=*/300, agc,
                           hf_rules_version(REG_MAJOR), base);
    return base;
}

// The consensus row at a height. The IChainView reads hand back a
// ChainMainBlock, which deliberately carries no cumulative difficulty and no
// emission; both of those live on the state's own row.
static const ChainRow* row_at(const ChainIndex& idx, std::uint64_t height) {
    for (const ChainRow& r : idx.view().state().rows())
        if (r.height == height) return &r;
    return nullptr;
}

// The already_generated_coins standing at a height on the best chain.
static std::uint64_t agc_at(const ChainIndex& idx, std::uint64_t height) {
    const ChainRow* r = row_at(idx, height);
    return r ? r->already_generated_coins : 0;
}

// A from-genesis index driven to `n` blocks, every one of them ours.
struct Rig {
    ModelVerifier                         mv;
    LightVerifierPowSource<ModelVerifier> src{mv};
    ChainIndexOptions                     opts;
    ChainIndex*                           idx = nullptr;
    EventLog                              log;
    fakes::FakeFetcher                    fetcher;
    std::vector<Hash>                     main_ids;   // index 0 == height 1
    PeerRef                               them = peer(3);

    explicit Rig(std::uint64_t n_main = 8, std::uint64_t max_reorg = 720) {
        opts.net             = XmrNet::Regtest;
        opts.max_reorg_depth = max_reorg;
        opts.require_pow     = true;
        opts.tie             = TieBreak::PreferOwn;
        idx = new ChainIndex(opts, src);
        seed_genesis(*idx);
        idx->set_fetcher(&fetcher);
        log.attach(*idx);

        Hash prev = genesis_row().id;
        for (std::uint64_t h = 1; h <= n_main; ++h) {
            BlockEntry e = block_for(prev, h, agc_at(*idx, h - 1), /*salt=*/0, /*ts_shift=*/0);
            const OfferResult r = idx->offer_block(nullptr, e, /*own_mined=*/true);
            checkf(r.outcome == OfferOutcome::Connected,
                   "rig: main block %llu became %s (%s)",
                   static_cast<unsigned long long>(h), to_string(r.outcome), r.why.c_str());
            prev = r.id;
            main_ids.push_back(prev);
        }
        log.clear();
    }

    ~Rig() { delete idx; }

    // A block at `height` on top of `prev`, priced at the emission standing at
    // `agc` (the branch's own), with `salt` separating siblings.
    static BlockEntry block_for(const Hash& prev, std::uint64_t height, std::uint64_t agc,
                                std::uint8_t salt, std::int64_t ts_shift) {
        const std::uint64_t ts =
            static_cast<std::uint64_t>(static_cast<std::int64_t>(GENESIS_TS + 120 * height)
                                       + ts_shift);
        return make_block(REG_MAJOR, REG_MAJOR, ts, prev,
                          static_cast<std::uint32_t>(height * 31 + salt), height, base_at(agc),
                          salt);
    }

    Hash tip_id() const {
        const auto t = idx->tip();
        return t ? t->id : Hash{};
    }
    std::uint64_t tip_height() const {
        const auto t = idx->tip();
        return t ? t->height : 0;
    }
};

// A branch of `count` blocks hanging off `fork_id` at `fork_height`, priced at
// the emission standing at the fork point and rolled forward on its own.
// Returned newest-last; NOT offered.
static std::vector<BlockEntry> build_branch(const ChainIndex& idx, const Hash& fork_id,
                                            std::uint64_t fork_height, std::size_t count,
                                            std::uint8_t salt_base, std::int64_t ts_shift = 0) {
    std::vector<BlockEntry> out;
    Hash          prev = fork_id;
    std::uint64_t agc  = agc_at(idx, fork_height);
    for (std::size_t i = 0; i < count; ++i) {
        const std::uint64_t h = fork_height + 1 + i;
        BlockEntry e = Rig::block_for(prev, h, agc,
                                      static_cast<std::uint8_t>(salt_base + i), ts_shift);
        agc  = accumulate_generated_coins(agc, base_at(agc));
        prev = id_of(e);
        out.push_back(std::move(e));
    }
    return out;
}

// The chain request's answer: a chain entry from `p` naming `ids` after the splice `from` (ours, at height `h`).
static void want(ChainIndex& idx, const PeerRef& p, const Hash& from, std::uint64_t h, const std::vector<Hash>& ids) {
    ChainEntry e;
    e.ids.push_back(from);
    for (const Hash& x : ids) e.ids.push_back(x);
    e.start_height = h;
    e.total_height = h + e.ids.size();
    idx.on_chain_entry(p, std::move(e));
}

// =============================================================================
// A. the young-chain window, at RowStore level
// =============================================================================
static void push_row(RowStore& s, std::uint64_t h, std::uint64_t ts, std::uint64_t cd) {
    ChainRow r;
    r.height                = h;
    r.id                    = tag_id(h);
    r.timestamp             = ts;
    r.cumulative_difficulty = u128_of(cd, 0);
    s.push(r, false, Hash{});
}

static void test_young_window() {
    // A store that holds the chain from its first block.
    RowStore young;
    for (std::uint64_t h = 0; h <= 20; ++h) push_row(young, h, 5000 + 60 * h, 1 + h);

    checkf(young.base_height() == 0, "rows: a from-genesis store reports base_height %llu",
           static_cast<unsigned long long>(young.base_height()));

    std::vector<DifficultyRow> out;
    checkf(!young.difficulty_window_ending_at(20, DIFFICULTY_BLOCKS_COUNT, out),
           "rows: the young-chain window was granted WITHOUT the opt-in");
    checkf(out.empty(), "rows: a refused window left rows behind");

    checkf(young.difficulty_window_ending_at(20, DIFFICULTY_BLOCKS_COUNT, out,
                                             /*allow_young_chain=*/true),
           "rows: the young-chain window was refused to a store holding height 0");
    checkf(out.size() == 21, "rows: young window has %zu rows, expected 21", out.size());
    checkf(!out.empty() && out.front().timestamp == 5000,
           "rows: young window does not start at height 0");
    checkf(!out.empty() && out.back().timestamp == 5000 + 60 * 20,
           "rows: young window does not end at the height asked for");

    // A store that merely STARTS high: the chain may be long, we just cannot see
    // it, and that refusal has to stay a refusal.
    RowStore high;
    for (std::uint64_t h = 1000; h <= 1010; ++h) push_row(high, h, 9000 + h, 10'000 + h);
    checkf(high.base_height() == 1000, "rows: a trimmed store reports base_height %llu",
           static_cast<unsigned long long>(high.base_height()));
    checkf(!high.difficulty_window_ending_at(1005, DIFFICULTY_BLOCKS_COUNT, out, true),
           "rows: a window was invented for a store that starts above height 0");

    // The pre-windowed (anchored) store: the relaxation must not reach it, and
    // the "do not invent a window past the pre-window" refusal must survive.
    RowStore anchored;
    std::vector<DifficultyRow> pre;
    for (std::uint64_t i = 0; i < DIFFICULTY_BLOCKS_COUNT; ++i)
        pre.push_back(DifficultyRow{5000 + i, u128_of(i, 0)});
    anchored.seed_pre_window(1000, pre);                 // heights 266..1000
    for (std::uint64_t h = 1001; h <= 1010; ++h) push_row(anchored, h, 9000 + h, 10'000 + h);
    checkf(anchored.base_height() == 1000 + 1 - DIFFICULTY_BLOCKS_COUNT,
           "rows: an anchored store reports base_height %llu",
           static_cast<unsigned long long>(anchored.base_height()));
    checkf(anchored.difficulty_window_ending_at(1005, DIFFICULTY_BLOCKS_COUNT, out, true),
           "rows: the anchored window spanning the pre-window was not assembled");
    checkf(out.size() == DIFFICULTY_BLOCKS_COUNT, "rows: anchored window is the wrong length");
    checkf(!anchored.difficulty_window_ending_at(1005, DIFFICULTY_BLOCKS_COUNT + 400, out, true),
           "rows: a window reaching past the pre-window was invented under the opt-in");
}

// =============================================================================
// B. a genesis-booted index follows a heavier branch below its tip
// =============================================================================
static void test_follow_after_race_loss() {
    Rig f(8);
    ChainIndex& idx = *f.idx;

    const std::uint64_t fork_height = 7;
    const Hash          fork_id     = f.main_ids[6];         // height 7
    const Hash          our_tip     = f.main_ids[7];         // height 8, ours

    checkf(f.tip_height() == 8, "follow: the rig did not reach height 8 (at %llu)",
           static_cast<unsigned long long>(f.tip_height()));

    // The rival at the SAME height, from a peer. ts_shift keeps it a distinct
    // block; the difficulty window below the fork is identical, so the work is
    // equal and D-14 keeps ours.
    std::vector<BlockEntry> rival = build_branch(idx, fork_id, fork_height, 2, /*salt_base=*/11);

    const OfferResult r8 = idx.offer_block(&f.them, rival[0], /*own_mined=*/false);
    checkf(r8.outcome == OfferOutcome::StoredAsAlt,
           "follow: the rival at the contested height became %s (%s) -- before the fix this "
           "path DROPPED it and answered ParkedOrphan",
           to_string(r8.outcome), r8.why.c_str());
    checkf(idx.have_block(id_of(rival[0])),
           "follow: the index does not hold the rival it said it stored");
    checkf(idx.alt_size() == 1, "follow: alt pool holds %zu candidates, expected 1",
           idx.alt_size());

    // It was JUDGED, not merely kept: a young chain used to make this
    // impossible, and an unresolved candidate can never win a fork choice.
    const std::vector<ChainIndex::AltTip> tips = idx.alt_tips();
    checkf(tips.size() == 1 && tips[0].resolved,
           "follow: the rival is parked UNRESOLVED -- its branch difficulty was not computable");

    // The relay answers a context request for a HELD rival from the index
    // (block_blob_of, no monerod get_block), and never hands the rival's
    // bytes out for another id.
    {
        std::vector<std::uint8_t> blob;
        checkf(idx.block_blob_of(id_of(rival[0]), blob) && blob == rival[0].block_blob,
               "follow: block_blob_of did not return the held rival's blob");
        blob.clear();
        checkf(!idx.block_blob_of(our_tip, blob) || blob != rival[0].block_blob,
               "follow: block_blob_of answered the rival's blob for our own tip");
    }

    // Equal work: we keep our own block (D-14), and we are still at our tip.
    checkf(f.tip_id() == our_tip, "follow: equal work did not keep our own block");
    checkf(f.log.count(node::MainchainEventKind::Reorg) == 0,
           "follow: an equal-work rival caused a reorg");

    // Monero buries the rival branch: it gets the next block. Now it is
    // strictly heavier, and the node must follow it WITHOUT being restarted --
    // same object, same seeded state, no reload between these two offers.
    const OfferResult r9 = idx.offer_block(&f.them, rival[1], /*own_mined=*/false);
    checkf(r9.outcome == OfferOutcome::Reorged,
           "follow: the heavier branch became %s (%s), expected Reorged",
           to_string(r9.outcome), r9.why.c_str());

    checkf(f.tip_height() == 9, "follow: tip is at %llu after the switch, expected 9",
           static_cast<unsigned long long>(f.tip_height()));
    checkf(f.tip_id() == id_of(rival[1]), "follow: the adopted tip is not the rival branch tip");
    checkf(idx.is_on_best_chain(id_of(rival[0])),
           "follow: the fork-point child of the adopted branch is not on the best chain");

    // Exactly one Reorg, of depth 1, and the block it displaced is Orphaned --
    // which is what the settlement clock reads to refuse crediting it.
    checkf(f.log.count(node::MainchainEventKind::Reorg) == 1,
           "follow: %zu Reorg events, expected 1", f.log.count(node::MainchainEventKind::Reorg));
    for (const auto& e : f.log.events)
        if (e.kind == node::MainchainEventKind::Reorg)
            checkf(e.depth == 1, "follow: Reorg reported depth %llu, expected 1",
                   static_cast<unsigned long long>(e.depth));
    checkf(f.log.count(node::MainchainEventKind::Orphan) == 1,
           "follow: %zu Orphan events, expected 1", f.log.count(node::MainchainEventKind::Orphan));

    checkf(!idx.is_on_best_chain(our_tip), "follow: our displaced block is still best-chain");
    const Burial b = idx.burial_of(our_tip);
    checkf(b.status == BurialStatus::Orphaned,
           "follow: our displaced block reads as %s, expected Orphaned", to_string(b.status));

    // The journal says what happened, once, and it committed.
    checkf(idx.journal().committed() == 1, "follow: the journal committed %llu reorgs, expected 1",
           static_cast<unsigned long long>(idx.journal().committed()));

    // The chain is still a chain: heights 1..9 contiguous, every parent linking.
    for (std::uint64_t h = 2; h <= 9; ++h) {
        const auto cur  = idx.by_height(h);
        const auto prev = idx.by_height(h - 1);
        checkf(cur && prev && cur->prev_id == prev->id,
               "follow: height %llu does not link to its parent after the switch",
               static_cast<unsigned long long>(h));
    }
}

// =============================================================================
// C. bottom-up delivery with a hole -- the walk to the fork point
// =============================================================================
static void test_walk_to_fork() {
    Rig f(8);
    ChainIndex& idx = *f.idx;

    const std::uint64_t fork_height = 5;
    const Hash          fork_id     = f.main_ids[4];    // height 5
    const Hash          our_tip     = f.main_ids[7];    // height 8, ours

    // A branch of five off height 5: heights 6..10, two blocks longer than the
    // three above the fork point, so strictly more work.
    std::vector<BlockEntry> br = build_branch(idx, fork_id, fork_height, 5, /*salt_base=*/21);

    // Pushed unasked, the branch tip is refused: no strike, nothing held, no parent asked for. The chain request
    // fetches it (a chain entry names the branch).
    const OfferResult unasked = idx.offer_block(&f.them, br[4], /*own_mined=*/false);
    checkf(unasked.outcome == OfferOutcome::Rejected && !unasked.peer_fault && !idx.have_block(id_of(br[4]))
                   && f.fetcher.penalties.empty() && idx.refetch_wanted().empty(),
           "walk: the unasked branch tip became %s (held %d, %zu strikes, %zu asked), expected refused",
           to_string(unasked.outcome), idx.have_block(id_of(br[4])) ? 1 : 0, f.fetcher.penalties.size(),
           idx.refetch_wanted().size());
    {
        std::vector<Hash> ids;
        for (const BlockEntry& e : br) ids.push_back(id_of(e));
        want(idx, f.them, fork_id, fork_height, ids);
    }

    // Deliver it TOP DOWN, which is what a push followed by refetches does: the
    // tip first, then its parent, then its parent...
    const OfferResult top = idx.offer_block(&f.them, br[4], /*own_mined=*/false);
    checkf(top.outcome == OfferOutcome::ParkedOrphan,
           "walk: the pushed branch tip became %s, expected ParkedOrphan", to_string(top.outcome));
    checkf(idx.have_block(id_of(br[4])), "walk: the parked branch tip was not kept");

    // From here the walk runs on the refetch list alone: another peer's chain entry replaces the want list (it names a
    // block of its own), so each block below is asked for only because its child parked.
    {
        const std::vector<BlockEntry> other = build_branch(idx, f.main_ids[6], 7, 1, /*salt_base=*/29);
        want(idx, peer(4), f.main_ids[6], 7, {id_of(other[0])});
    }

    // Its parent is named for the fetcher.
    std::vector<Hash> want = idx.refetch_wanted();
    bool names_parent = false;
    for (const Hash& h : want) if (h == id_of(br[3])) names_parent = true;
    checkf(names_parent, "walk: the parked tip's parent is not in refetch_wanted()");

    // And the id we ALREADY hold is not asked for again. This is the loop that
    // made a stuck node look like a slow peer: the want list is standing, so
    // without the filter the driver re-asked for a block sitting in its own alt
    // pool every refetch_reask_ms, forever.
    for (const Hash& h : want)
        checkf(!(h == id_of(br[4])), "walk: refetch_wanted() names a block we are holding");

    // The next one down. Its parent is the block we just parked, which is
    // UNRESOLVED -- "branch difficulty is unknown until the parent resolves".
    // That is the exact return that used to destroy the block: it answered
    // ParkedOrphan and stored nothing.
    const OfferResult mid = idx.offer_block(&f.them, br[3], /*own_mined=*/false);
    checkf(mid.outcome == OfferOutcome::ParkedOrphan,
           "walk: a block above an unresolved parent became %s", to_string(mid.outcome));
    checkf(idx.have_block(id_of(br[3])),
           "walk: a block above an unresolved parent was DROPPED, not parked");

    for (std::size_t i = 3; i-- > 1; ) {
        const std::vector<Hash> asked = idx.refetch_wanted();
        checkf(std::find(asked.begin(), asked.end(), id_of(br[i])) != asked.end(),
               "walk: branch block %zu is not on the refetch list before it arrives", i);
        const OfferResult r = idx.offer_block(&f.them, br[i], /*own_mined=*/false);
        checkf(r.outcome == OfferOutcome::ParkedOrphan,
               "walk: branch block %zu became %s (%s)", i, to_string(r.outcome), r.why.c_str());
        checkf(idx.have_block(id_of(br[i])), "walk: branch block %zu was dropped", i);
    }
    checkf(idx.alt_size() == 4, "walk: alt pool holds %zu of the 4 parked blocks", idx.alt_size());
    checkf(f.tip_id() == our_tip, "walk: the tip moved while the branch was still unjudgeable");

    // Now the fork-point child lands. Its parent IS on the best chain, so it is
    // judgeable; resolving it cascades up the branch and the switch follows in
    // the same call -- no restart, no second delivery of anything.
    const OfferResult bottom = idx.offer_block(&f.them, br[0], /*own_mined=*/false);
    checkf(bottom.outcome == OfferOutcome::Reorged,
           "walk: the fork-point child became %s (%s), expected Reorged",
           to_string(bottom.outcome), bottom.why.c_str());

    checkf(f.tip_height() == 10, "walk: tip is at %llu after the switch, expected 10",
           static_cast<unsigned long long>(f.tip_height()));
    checkf(f.tip_id() == id_of(br[4]), "walk: the adopted tip is not the branch tip");
    for (std::size_t i = 0; i < br.size(); ++i)
        checkf(idx.is_on_best_chain(id_of(br[i])),
               "walk: branch block %zu is not on the best chain after the switch", i);

    checkf(f.log.count(node::MainchainEventKind::Reorg) == 1,
           "walk: %zu Reorg events, expected 1", f.log.count(node::MainchainEventKind::Reorg));
    checkf(f.log.count(node::MainchainEventKind::Orphan) == 3,
           "walk: %zu Orphan events, expected 3 (heights 6,7,8)",
           f.log.count(node::MainchainEventKind::Orphan));
    for (const auto& e : f.log.events)
        if (e.kind == node::MainchainEventKind::Reorg)
            checkf(e.depth == 3, "walk: Reorg reported depth %llu, expected 3",
                   static_cast<unsigned long long>(e.depth));

    // Nothing we now hold on the best chain is still being asked for.
    want = idx.refetch_wanted();
    for (const Hash& h : want)
        for (std::size_t i = 0; i < br.size(); ++i)
            checkf(!(h == id_of(br[i])),
                   "walk: refetch_wanted() still names adopted branch block %zu", i);
}

// =============================================================================
// D. the bounds the relaxation must not move
// =============================================================================
static void test_bounds() {
    // --- deeper than the horizon: refused and journaled. The branch comes
    //     without a peer; from a peer it is not judged (section J) --------------
    {
        Rig f(8, /*max_reorg=*/2);
        ChainIndex& idx = *f.idx;
        const std::uint64_t fork_height = 4;
        const Hash          fork_id     = f.main_ids[3];
        const Hash          our_tip     = f.main_ids[7];

        std::vector<BlockEntry> br = build_branch(idx, fork_id, fork_height, 6, /*salt_base=*/31);
        for (std::size_t i = 0; i < br.size(); ++i)
            (void)idx.offer_block(nullptr, br[i], /*own_mined=*/false);

        checkf(f.tip_id() == our_tip,
               "bounds: a branch 4 below the tip was adopted with max_reorg_depth 2");
        checkf(f.log.count(node::MainchainEventKind::Reorg) == 0,
               "bounds: a too-deep branch produced a Reorg event");
        checkf(idx.journal().committed() == 0, "bounds: a too-deep branch committed a reorg");
        checkf(idx.journal().refused() > 0,
               "bounds: a too-deep branch was refused SILENTLY -- nothing in the journal");
    }

    // --- equal work against our own block: kept, and the rival is HELD -------
    {
        Rig f(8);
        ChainIndex& idx = *f.idx;
        const Hash our_tip = f.main_ids[7];
        std::vector<BlockEntry> rival =
            build_branch(idx, f.main_ids[6], 7, 1, /*salt_base=*/41, /*ts_shift=*/0);

        const OfferResult r = idx.offer_block(&f.them, rival[0], /*own_mined=*/false);
        checkf(r.outcome == OfferOutcome::StoredAsAlt,
               "bounds: the equal-work rival became %s", to_string(r.outcome));
        checkf(f.tip_id() == our_tip, "bounds: equal work did not keep our own block (D-14)");
        // Held, so the accounting layer can see the race at all: in this branch
        // the rival never becomes a mainchain event.
        const std::vector<ChainIndex::AltTip> tips = idx.alt_tips();
        checkf(tips.size() == 1 && tips[0].height == 8 && !tips[0].own_mined,
               "bounds: the equal-work rival is not visible as an alt tip");
        checkf(f.log.count(node::MainchainEventKind::Reorg) == 0,
               "bounds: equal work produced a reorg");
    }

    // --- a lighter branch never switches -------------------------------------
    {
        Rig f(8);
        ChainIndex& idx = *f.idx;
        const Hash our_tip = f.main_ids[7];
        // Two blocks off height 4: heights 5 and 6, four blocks short of our
        // tip, so strictly less work.
        std::vector<BlockEntry> br = build_branch(idx, f.main_ids[3], 4, 2, /*salt_base=*/51);
        for (std::size_t i = 0; i < br.size(); ++i) {
            const OfferResult r = idx.offer_block(&f.them, br[i], /*own_mined=*/false);
            checkf(r.outcome == OfferOutcome::StoredAsAlt,
                   "bounds: a lighter branch block became %s (%s)",
                   to_string(r.outcome), r.why.c_str());
        }
        checkf(f.tip_id() == our_tip, "bounds: a lighter branch was adopted");
        checkf(f.log.count(node::MainchainEventKind::Reorg) == 0,
               "bounds: a lighter branch produced a reorg");
    }
}

// =============================================================================
// F. a monerod checkpoint fences only what is at or below the chain height
// =============================================================================
// monerod's checkpoints::is_alternative_block_allowed(blockchain_height,
// block_height) takes the highest checkpoint <= blockchain_height (block count,
// tip + 1) and allows the alternative iff that checkpoint < block_height. The
// index used to test fork_height against EVERY checkpoint, so one sitting above
// the tip -- which an anchor bundle carries by construction
// (checkpoints_at_or_above) -- refused every reorg, a one-block sibling race
// included.
static std::size_t count_refusals(const ChainIndex& idx, ReorgRefusal code) {
    std::size_t n = 0;
    for (const ReorgRecord& r : idx.journal().records())
        if (r.phase == ReorgPhase::Refused && r.refusal == code) ++n;
    return n;
}

static void test_checkpoint_above_tip() {
    Hash cp_id{};
    cp_id.fill(0xcc);

    // --- a checkpoint ABOVE the chain: a heavier branch off 7 is adopted ------
    {
        Rig f(8);
        ChainIndex& idx = *f.idx;
        idx.set_monerod_checkpoints({{12, cp_id}});
        std::vector<BlockEntry> br = build_branch(idx, f.main_ids[6], 7, 2, /*salt_base=*/71);
        for (std::size_t i = 0; i < br.size(); ++i)
            (void)idx.offer_block(&f.them, br[i], /*own_mined=*/false);
        checkf(count_refusals(idx, ReorgRefusal::BelowCheckpoint) == 0,
               "cp-above: a checkpoint at 12 above tip 8 refused a fork at 7 (%zu BelowCheckpoint)",
               count_refusals(idx, ReorgRefusal::BelowCheckpoint));
        checkf(f.tip_height() == 9 && f.tip_id() == id_of(br.back()),
               "cp-above: the heavier branch was not adopted (tip %llu)",
               static_cast<unsigned long long>(f.tip_height()));
        checkf(f.log.count(node::MainchainEventKind::Reorg) == 1,
               "cp-above: %zu Reorg events, expected 1",
               f.log.count(node::MainchainEventKind::Reorg));
    }

    // --- a checkpoint AT OR BELOW the chain still fences: fork 4 < cp 5 --------
    {
        Rig f(8);
        ChainIndex& idx = *f.idx;
        const Hash our_tip = f.main_ids[7];
        idx.set_monerod_checkpoints({{5, cp_id}, {12, cp_id}});
        std::vector<BlockEntry> br = build_branch(idx, f.main_ids[3], 4, 6, /*salt_base=*/81);
        for (std::size_t i = 0; i < br.size(); ++i)
            (void)idx.offer_block(&f.them, br[i], /*own_mined=*/false);
        checkf(f.tip_id() == our_tip, "cp-below: a branch forking under checkpoint 5 was adopted");
        checkf(count_refusals(idx, ReorgRefusal::BelowCheckpoint) > 0,
               "cp-below: the refusal is not journaled as BelowCheckpoint");
    }

    // --- a fork AT the reached checkpoint is allowed (cp 5 < first block 6) ---
    {
        Rig f(8);
        ChainIndex& idx = *f.idx;
        idx.set_monerod_checkpoints({{5, cp_id}});
        std::vector<BlockEntry> br = build_branch(idx, f.main_ids[4], 5, 5, /*salt_base=*/91);
        for (std::size_t i = 0; i < br.size(); ++i)
            (void)idx.offer_block(&f.them, br[i], /*own_mined=*/false);
        checkf(count_refusals(idx, ReorgRefusal::BelowCheckpoint) == 0,
               "cp-at: a fork AT checkpoint 5 was refused");
        checkf(f.tip_height() == 10, "cp-at: the heavier branch off 5 was not adopted (tip %llu)",
               static_cast<unsigned long long>(f.tip_height()));
    }
}

// =============================================================================
// E. the young-chain relaxation does not change what the chain COMPUTES
// =============================================================================
// The branch walk and the apply path must arrive at the same difficulty for the
// same block, or the switch refuses itself ("branch difficulty disagreed with
// the connected difficulty"). On a young chain those two are the relaxed
// RowStore window and the consensus state's own rolling window, so this is the
// check that they hold the same rows.
static void test_branch_and_apply_agree() {
    Rig f(8);
    ChainIndex& idx = *f.idx;

    const ChainRow* before = row_at(idx, 8);
    checkf(before != nullptr, "agree: no row at the tip before the branch arrives");
    const U128 our_tip_cd = before ? before->cumulative_difficulty : U128{};

    std::vector<BlockEntry> br = build_branch(idx, f.main_ids[5], 6, 3, /*salt_base=*/61);
    for (std::size_t i = 0; i < br.size(); ++i)
        (void)idx.offer_block(&f.them, br[i], /*own_mined=*/false);

    checkf(f.tip_height() == 9, "agree: the heavier branch did not become the tip");
    // Had the two windows disagreed, the switch would have rolled itself back
    // and the journal would say ValidationFailed instead of committing.
    checkf(idx.journal().committed() == 1,
           "agree: the branch difficulty disagreed with the connected difficulty");

    const ChainRow* adopted = row_at(idx, 9);
    checkf(adopted != nullptr, "agree: no row at the adopted tip height");
    checkf(adopted && u128_greater(adopted->cumulative_difficulty, our_tip_cd),
           "agree: the adopted tip does not carry strictly more work than the one it replaced");

    // Every row the switch re-applied carries a difficulty the state computed,
    // and the chain's cumulative difficulty is still the running sum of them.
    U128 sum = genesis_row().cumulative_difficulty;
    for (std::uint64_t h = 1; h <= 9; ++h) {
        const ChainRow* row = row_at(idx, h);
        if (!row) { checkf(false, "agree: height %llu missing", (unsigned long long)h); break; }
        sum = u128_add(sum, row->difficulty);
        checkf(u128_eq(sum, row->cumulative_difficulty),
               "agree: cumulative difficulty at height %llu is not the running sum",
               static_cast<unsigned long long>(h));
    }
}

// =============================================================================
// =============================================================================
// E. an alt block's row: reported on its own branch, equal to its row after a reorg
// =============================================================================
struct RowSeen {
    Hash          id{};
    std::uint64_t height = 0;
    std::uint64_t agc = 0;
    std::uint64_t z = 0;
    std::uint64_t ltem = 0;
    std::uint8_t  hf = 0;
    bool          main = false;   // the best chain's tip was this row
};

static void test_alt_rows() {
    Rig f(8);
    ChainIndex& idx = *f.idx;
    std::vector<RowSeen> seen;
    c2pool::xmr::pathb::PathbFollowerRows rows("/nonexistent/row_weights");
    rows.bind(&idx);
    idx.subscribe_rows([&seen, &idx](const ConsensusState& st, const ChainRow& row, bool) {
        RowSeen r;
        r.id = row.id;
        r.height = row.height;
        r.agc = st.already_generated_coins();
        r.z = st.effective_median_weight();
        r.ltem = st.long_term_effective_median();
        r.hf = st.next_major_version();
        r.main = &st == &idx.view().state();
        seen.push_back(r);
    });
    idx.subscribe_rows([&rows](const ConsensusState& st, const ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); });

    const std::uint64_t fork_height = 7;
    const Hash fork_id = f.main_ids[6];
    const Hash our_tip = f.main_ids[7];
    std::vector<BlockEntry> rival = build_branch(idx, fork_id, fork_height, 2, /*salt_base=*/21);
    const Hash p = id_of(rival[0]);

    seen.clear();
    const OfferResult r8 = idx.offer_block(&f.them, rival[0], /*own_mined=*/false);
    checkf(r8.outcome == OfferOutcome::StoredAsAlt && f.tip_id() == our_tip,
           "altrows: the rival at height 8 became %s (%s), expected StoredAsAlt", to_string(r8.outcome), r8.why.c_str());
    const RowSeen* alt = nullptr;
    for (const RowSeen& r : seen)
        if (r.id == p) alt = &r;
    checkf(alt != nullptr && !alt->main && alt->height == 8,
           "altrows: the alt block at height 8 was not reported to the row sinks on its own branch");
    // the best chain's state is untouched by it
    checkf(idx.view().state().tip() != nullptr && idx.view().state().tip()->id == our_tip,
           "altrows: reporting the alt row changed the best chain's state");
    // Path B: the alt P_r resolves (held as an alt row, with RowWeights)
    const std::optional<c2pool::xmr::pathb::BranchBlock> pb = rows.block(p);
    const std::optional<c2pool::xmr::pathb::RowWeights> pw = rows.weights(p);
    checkf(pb.has_value() && pw.has_value() && pb->height == 8,
           "altrows: the follower rows do not resolve the alt block (block %d, weights %d)", pb ? 1 : 0, pw ? 1 : 0);
    const RowSeen before = alt ? *alt : RowSeen{};

    // the rival branch wins: rival[0] connects in the reorg and is reported again, from the best chain's state
    seen.clear();
    const OfferResult r9 = idx.offer_block(&f.them, rival[1], /*own_mined=*/false);
    checkf(r9.outcome == OfferOutcome::Reorged, "altrows: the heavier branch became %s, expected Reorged",
           to_string(r9.outcome));
    const RowSeen* after = nullptr;
    for (const RowSeen& r : seen)
        if (r.id == p && r.main) after = &r;
    checkf(after != nullptr && after->agc == before.agc && after->z == before.z && after->ltem == before.ltem
                   && after->hf == before.hf,
           "altrows: the alt row's weights differ from the row's after the reorg (agc %llu / %llu, z %llu / %llu)",
           static_cast<unsigned long long>(before.agc), static_cast<unsigned long long>(after ? after->agc : 0),
           static_cast<unsigned long long>(before.z), static_cast<unsigned long long>(after ? after->z : 0));
    const std::optional<c2pool::xmr::pathb::RowWeights> pw2 = rows.weights(p);
    checkf(pw && pw2 && *pw == *pw2, "altrows: the follower rows' weights of P changed when P connected");
}

// F. ALT ROWS OUT OF ORDER: a two-block alternative branch handed child first (parked, its parent unknown), then the
// parent: the child resolves with it and is reported to the row sinks on its own branch; the follower rows resolve
// both (block + weights).
static void test_alt_rows_out_of_order() {
    Rig f(8);
    ChainIndex& idx = *f.idx;
    std::vector<RowSeen> seen;
    c2pool::xmr::pathb::PathbFollowerRows rows("/nonexistent/row_weights");
    rows.bind(&idx);
    idx.subscribe_rows([&seen, &idx](const ConsensusState& st, const ChainRow& row, bool) {
        RowSeen r;
        r.id = row.id;
        r.height = row.height;
        r.main = &st == &idx.view().state();
        seen.push_back(r);
    });
    idx.subscribe_rows([&rows](const ConsensusState& st, const ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); });

    const Hash our_tip = f.main_ids[7];
    std::vector<BlockEntry> rival = build_branch(idx, f.main_ids[4], 5, 2, /*salt_base=*/41);
    const Hash c0 = id_of(rival[0]), c1 = id_of(rival[1]);
    want(idx, f.them, f.main_ids[4], 5, {c0, c1});  // the chain request named the branch
    const OfferResult o1 = idx.offer_block(&f.them, rival[1], /*own_mined=*/false);
    checkf(o1.outcome == OfferOutcome::ParkedOrphan, "altooo: the child first became %s (%s), expected ParkedOrphan",
           to_string(o1.outcome), o1.why.c_str());
    seen.clear();
    const OfferResult o0 = idx.offer_block(&f.them, rival[0], /*own_mined=*/false);
    checkf(o0.outcome == OfferOutcome::StoredAsAlt && f.tip_id() == our_tip,
           "altooo: the parent became %s (%s), expected StoredAsAlt", to_string(o0.outcome), o0.why.c_str());
    bool child_seen = false;
    for (const RowSeen& r : seen)
        if (r.id == c1 && !r.main && r.height == 7) child_seen = true;
    checkf(child_seen, "altooo: the resolved child at height 7 was not reported to the row sinks on its own branch");
    const std::optional<c2pool::xmr::pathb::RowWeights> w0 = rows.weights(c0);
    const std::optional<c2pool::xmr::pathb::RowWeights> w1 = rows.weights(c1);
    const std::optional<c2pool::xmr::pathb::BranchBlock> b1 = rows.block(c1);
    checkf(w0 && w1 && b1 && b1->height == 7,
           "altooo: the follower rows do not resolve the branch (parent weights %d, child weights %d, child block %d)",
           w0 ? 1 : 0, w1 ? 1 : 0, b1 ? 1 : 0);
}

// G. ROWS ACROSS A RESTART: the losing block P of a race at h is held as an alt block with its RowWeights; the
// table is saved and the node restarted (a new index without P, a new table loaded from the files): P's row and
// RowWeights are there (P resolves before the index holds it again), survive a save by the restarted node that does
// not hold P, and stay what resolves P once the restarted index holds it again (after a restart from the native
// snapshot they cannot be computed again); a row more than k_alt below the tip is dropped.
static void test_alt_rows_restart() {
    namespace fs = std::filesystem;
    const fs::path dir = fs::temp_directory_path() / ("xmr_reorg_follow_kat_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    const std::string table = (dir / "row_weights").string();
    Hash p{};
    BlockEntry pe;
    std::optional<c2pool::xmr::pathb::RowWeights> w_before;
    std::vector<std::uint8_t> snap;
    ChainIndexOptions sopts;
    Hash m9{}, m80{};
    {
        Rig f(8);
        sopts = f.opts;
        c2pool::xmr::pathb::PathbFollowerRows rows(table);
        rows.bind(f.idx);
        f.idx->subscribe_rows([&rows](const ConsensusState& st, const ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); });
        std::vector<BlockEntry> rival = build_branch(*f.idx, f.main_ids[6], 7, 1, /*salt_base=*/51);
        pe = rival[0];
        p = id_of(pe);
        const OfferResult r = f.idx->offer_block(&f.them, pe, /*own_mined=*/false);
        checkf(r.outcome == OfferOutcome::StoredAsAlt, "altrestart: P became %s, expected StoredAsAlt", to_string(r.outcome));
        w_before = rows.weights(p);
        // the main chain grows to 9 (recorded as a main-chain row)
        const OfferResult r9 = f.idx->offer_block(nullptr, Rig::block_for(f.main_ids[7], 9, agc_at(*f.idx, 8), 0, 0), true);
        m9 = r9.id;
        std::string why;
        checkf(r9.outcome == OfferOutcome::Connected && rows.weights(m9).has_value(), "altrestart: the main block at 9 recorded");
        // and on to 80, so the native snapshot's base (64 below the tip) lies above P's fork point
        Hash prev = m9;
        for (std::uint64_t h = 10; h <= 80; ++h) {
            const OfferResult rh = f.idx->offer_block(nullptr, Rig::block_for(prev, h, agc_at(*f.idx, h - 1), 0, 0), true);
            checkf(rh.outcome == OfferOutcome::Connected, "altrestart: main block %llu", static_cast<unsigned long long>(h));
            prev = rh.id;
        }
        m80 = prev;
        checkf(w_before.has_value() && rows.save(why), "altrestart: P weighted and the table saved (%s)", why.c_str());
        checkf(f.idx->save_snapshot(snap, why), "altrestart: the native snapshot saved (%s)", why.c_str());
    }
    {
        // the restart from the native snapshot (its base 64 below the tip at 80, above P's fork at 7): P comes back
        // (a join's FB_GETCTX) and is held, its RowWeights cannot be computed again; they are the saved ones
        ModelVerifier mv;
        LightVerifierPowSource<ModelVerifier> src{mv};
        ChainIndex restored(sopts, src);
        std::string why;
        checkf(restored.load_snapshot(snap, why), "altrestart: the native snapshot loads (%s)", why.c_str());
        c2pool::xmr::pathb::PathbFollowerRows rows(table);
        rows.bind(&restored);
        restored.subscribe_rows([&rows](const ConsensusState& st, const ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); });
        c2pool::xmr::pathb::PathbFollowerRows bare((dir / "row_weights_main_only").string());  // the main table only
        fs::copy_file(table, (dir / "row_weights_main_only").string());
        bare.bind(&restored);
        restored.subscribe_rows([&bare](const ConsensusState& st, const ChainRow& row, bool seeded) { bare.on_row(st, row, seeded); });
        checkf(rows.load(why) && bare.load(why), "altrestart: both tables load (%s)", why.c_str());
        const auto before = rows.block(p);
        checkf(before.has_value() && before->height == 8 && rows.weights(p) == w_before && !bare.block(p).has_value(),
               "altrestart: before P comes back it resolves from the kept row and RowWeights (control: not)");
        const OfferResult r = restored.offer_block(nullptr, pe, /*own_mined=*/false);
        const auto b = rows.block(p);
        checkf(r.outcome == OfferOutcome::StoredAsAlt && b.has_value() && rows.weights(p) == w_before,
               "altrestart: after a restart from the native snapshot P resolves (block + the saved RowWeights)");
        checkf(!bare.weights(p).has_value(),
               "altrestart: control: without the saved alt rows P's RowWeights are not computed again (no rollback)");
    }
    {
        // a restart that finds a main-chain row of before off its chain (the restarted index ends at 8): the row at
        // 9 is still served, as kept, with its RowWeights
        Rig g8(8);
        c2pool::xmr::pathb::PathbFollowerRows rows(table);
        rows.bind(g8.idx);
        std::string why;
        const bool ok = rows.load(why);
        const auto kb = rows.block(m9);
        checkf(ok && !g8.idx->held_row(m9).has_value() && kb.has_value() && kb->height == 9 && kb->prev_id == g8.main_ids[7]
                       && rows.weights(m9).has_value(),
               "altrestart: a main-chain row the restarted index does not hold is served as kept (%s)", why.c_str());
    }
    {
        // the seed walk under one hold of the index (with_held_rows) through the kept rows (kept_row): the restarted
        // index ends at 8; from 80 the walk reads 80 .. 9 as kept rows, then the main row at 8, and returns the
        // index's row at the seed height 0; then the same while another thread connects the rows 9 .. 40 (each row
        // sink: the index mutex, then the table's)
        Rig g8(8);
        c2pool::xmr::pathb::PathbFollowerRows rows(table);
        rows.bind(g8.idx);
        g8.idx->subscribe_rows([&rows](const ConsensusState& st, const ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); });
        std::string why;
        const bool ok = rows.load(why);
        const Hash g0 = genesis_row().id;
        c2pool::xmr::pathb::SeedMemo memo;
        const c2pool::xmr::pathb::SeedRowsHold hold = c2pool::xmr::pathb::index_seed_rows(*g8.idx, rows);
        const auto seed80 = [&] {
            std::optional<c2pool::xmr::pathb::SeedAnswer> s;
            hold([&](const c2pool::xmr::pathb::ISeedRows& r) { s = memo.seed_of(r, m80); });
            return s;
        };
        const std::optional<c2pool::xmr::pathb::SeedAnswer> s = seed80();
        checkf(ok && !g8.idx->held_row(m80).has_value() && s && s->id == g0 && memo.seeds() == 0,
               "seedwalk: from a kept row at 80 through the kept rows to the main row at 8: the seed at 0 (%s)", why.c_str());
        // 72 rows are left on the way, more than the 60 the median takes: 21 .. 80, 120 s apart, its middle between 50 and 51
        const std::uint64_t own80 = GENESIS_TS + 120 * 80 - 60 * (BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW - 1);
        const c2pool::xmr::pathb::FollowerBranchView view80(rows);
        std::optional<std::uint64_t> read80;
        const bool read_ok = c2pool::xmr::pathb::timestamp_median_for_child(view80, m80, read80).selected();
        checkf(read_ok && read80 == std::optional<std::uint64_t>(own80) && s && s->median60 == read80,
               "seedwalk: from a kept row at 80: the median of the kept rows' times 21 .. 80 comes with the seed, as the "
               "branch view reads it");
        const auto answered = [&](const std::optional<c2pool::xmr::pathb::SeedAnswer>& a) {
            return a && a->id == g0 && a->median60 == std::optional<std::uint64_t>(own80);
        };
        std::atomic<bool> done{false};
        std::uint64_t connected = 0;
        std::thread t([&] {
            Hash prev = g8.main_ids[7];
            for (std::uint64_t h = 9; h <= 40; ++h) {
                const OfferResult r = g8.idx->offer_block(nullptr, Rig::block_for(prev, h, agc_at(*g8.idx, h - 1), 0, 0), true);
                if (r.outcome != OfferOutcome::Connected) break;
                prev = r.id;
                ++connected;
            }
            done = true;
        });
        std::uint64_t calls = 0, found = 0;
        while (!done.load()) {
            ++calls;
            found += answered(seed80()) ? 1 : 0;
        }
        t.join();
        checkf(connected == 32 && calls > 0 && found == calls && answered(seed80()),
               "seedwalk: beside a thread connecting 9 .. 40 (%llu): %llu walks, each the seed at 0 and the same median",
               static_cast<unsigned long long>(connected), static_cast<unsigned long long>(calls));
        // the factory's seed_of over the index's rows from two threads, beside the keying thread (start, two requests,
        // wait_idle, stop; its adoption callback on its own thread)
        struct Eng final : c2pool::xmr::pathb::INodeRxEngine {
            mutable std::mutex mu;
            std::set<Hash> keyed;
            bool ready() const override { return true; }
            std::string mode_name() const override { return "kat"; }
            bool resident(const Hash& s) const override {
                std::lock_guard<std::mutex> lk(mu);
                return keyed.count(s) != 0;
            }
            c2pool::xmr::pathb::RxHash hash(const std::vector<std::uint8_t>&, const Hash& s, Hash& pow) override {
                std::lock_guard<std::mutex> lk(mu);
                if (keyed.count(s) == 0) return c2pool::xmr::pathb::RxHash::NotKeyed;
                pow = s;
                return c2pool::xmr::pathb::RxHash::Hashed;
            }
            bool key(const Hash& s) override {
                std::lock_guard<std::mutex> lk(mu);
                keyed.insert(s);
                return true;
            }
            void set_pins(const std::vector<std::pair<std::uint64_t, Hash>>&) override {}
        } eng;
        c2pool::xmr::pathb::NodeRxWiring wr;
        wr.engine = &eng;
        wr.rows = hold;
        wr.manual = false;
        const c2pool::xmr::pathb::NodeRxIo io = c2pool::xmr::pathb::make_node_rx_io(std::move(wr));
        std::atomic<std::uint64_t> adopted{0}, wrong{0}, asked{0};
        io.keyer->set_on_adopted([&adopted](const Hash&) { ++adopted; });
        io.keyer->start();
        (void)io.keyer->request(g0);
        std::vector<Hash> prs(g8.main_ids.begin(), g8.main_ids.end());
        prs.push_back(m80);
        const auto worker = [&] {
            for (int i = 0; i < 200; ++i)
                for (const Hash& pr : prs) {
                    ++asked;
                    const std::optional<c2pool::xmr::pathb::SeedAnswer> a = io.seed_of(pr);
                    // the eight main blocks are below height 59: a seed without a median
                    if (pr == m80 ? !answered(a) : !(a && a->id == g0 && !a->median60)) ++wrong;
                }
        };
        std::thread ta(worker), tb(worker);
        (void)io.keyer->request(m9);
        ta.join();
        tb.join();
        const std::uint64_t failed = io.keyer->wait_idle();
        io.keyer->stop();
        checkf(wrong.load() == 0 && asked.load() == 2 * 200 * prs.size() && failed == 0 && adopted.load() == 2
                       && io.memo->seeds() == g8.main_ids.size(),
               "seedwalk: two threads x %llu seed_of calls over the index's rows beside the keying thread: each the seed "
               "at 0; 2 keyed, 0 failed; the held P_r memoised (%zu)",
               static_cast<unsigned long long>(asked.load() / 2), io.memo->seeds());
    }
    {
        Rig g(8);  // the restarted node: the same main chain, P not held
        c2pool::xmr::pathb::PathbFollowerRows rows(table);
        rows.bind(g.idx);
        g.idx->subscribe_rows([&rows](const ConsensusState& st, const ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); });
        std::string why;
        const bool ok = rows.load(why);
        const auto kb = rows.block(p);
        checkf(ok && rows.weights(p) == w_before && kb.has_value() && kb->height == 8 && kb->prev_id == g.main_ids[6],
               "altrestart: after the restart P's row and RowWeights are loaded (the index does not hold P) (%s)", why.c_str());
        checkf(rows.save(why), "altrestart: the restarted node saves (%s)", why.c_str());
    }
    {
        Rig g(8);
        c2pool::xmr::pathb::PathbFollowerRows rows(table);
        rows.bind(g.idx);
        g.idx->subscribe_rows([&rows](const ConsensusState& st, const ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); });
        std::string why;
        checkf(rows.load(why) && rows.weights(p) == w_before,
               "altrestart: P's RowWeights survive a save by a node that does not hold P");
        const OfferResult r = g.idx->offer_block(&g.them, pe, /*own_mined=*/false);
        const auto b = rows.block(p);
        checkf(r.outcome == OfferOutcome::StoredAsAlt && b.has_value() && b->height == 8 && rows.weights(p) == w_before,
               "altrestart: P held again (as a join's context): it resolves, block + the same RowWeights");
    }
    {
        // a kept file that does not decode: the main rows still load, the message says so; a forged count is refused
        // before the rows are read
        const std::string bad = (dir / "bad_rows").string();
        fs::copy_file(table, bad);
        {
            std::ofstream f(bad + "_kept", std::ios::binary | std::ios::trunc);
            const unsigned char forged[] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x01};
            f.write(reinterpret_cast<const char*>(forged), sizeof forged);
        }
        Rig g(8);
        c2pool::xmr::pathb::PathbFollowerRows rows(bad);
        rows.bind(g.idx);
        std::string why;
        const bool ok = rows.load(why);
        checkf(ok && !why.empty() && !rows.weights(p).has_value(),
               "altrestart: kept rows with a forged count: refused before their rows are read; the load goes on with the "
               "main rows and says so (%s)", why.c_str());
    }
    {
        Rig g(12);  // the tip at 12: P (8) is more than k_alt = 3 below it
        c2pool::xmr::pathb::PathbFollowerRows rows(table);
        rows.bind(g.idx);
        rows.set_alt_keep(3);
        std::string why;
        checkf(rows.load(why) && rows.weights(p).has_value() && !rows.block(p).has_value(),
               "altrestart: loaded at a tip of 12: P (8, more than k_alt below) not served before any save");
        checkf(rows.save(why), "altrestart: saved (%s)", why.c_str());
        c2pool::xmr::pathb::PathbFollowerRows again(table);
        again.bind(g.idx);
        checkf(again.load(why) && !again.weights(p).has_value(), "altrestart: a row more than k_alt below the tip is dropped");
    }
    {
        // the three files are the ones they were after a save that cannot write one of them (a directory stands under its
        // temporary's name), the save says which, and a save that can write them leaves no temporary
        const auto bytes_of = [](const std::string& f) {
            std::ifstream in(f, std::ios::binary);
            return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        };
        Rig g(12);
        c2pool::xmr::pathb::PathbFollowerRows rows(table);
        rows.bind(g.idx);
        g.idx->subscribe_rows([&rows](const ConsensusState& st, const ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); });
        std::string why;
        checkf(rows.load(why), "rowsfiles: the tables load (%s)", why.c_str());
        const std::vector<std::string> files = {rows.blobs_path(), table, rows.kept_path()};
        std::vector<std::string> before;
        for (const std::string& f : files) before.push_back(bytes_of(f));
        checkf(!before[0].empty() && !before[1].empty() && !before[2].empty(), "rowsfiles: the three files are there");
        // one main row more: what a save would write now is not what the files hold
        const OfferResult r13 = g.idx->offer_block(nullptr, Rig::block_for(g.main_ids[11], 13, agc_at(*g.idx, 12), 0, 0), true);
        checkf(r13.outcome == OfferOutcome::Connected, "rowsfiles: the main block at 13 connected");
        for (const std::string& f : files) {
            fs::create_directory(f + ".tmp");
            why.clear();
            const bool saved = rows.save(why);
            checkf(!saved && why == "cannot write " + f + ".tmp" && bytes_of(f) == before[&f - files.data()],
                   "rowsfiles: a file that cannot be written stays as it was and the save says which (%s)", why.c_str());
            fs::remove(f + ".tmp");
        }
        why.clear();
        bool left = false;
        const bool saved = rows.save(why);
        for (const std::string& f : files) left = left || fs::exists(f + ".tmp");
        checkf(saved && !left && bytes_of(table) != before[1],
               "rowsfiles: the next save writes the three files, no temporary is left (%s)", why.c_str());
        // a directory that can be written and not read cannot be synced: the files are in their places and the save says
        // what is missing. A user who reads every directory syncs this one: then there is nothing to say.
        std::error_code ec, shut;
        const OfferResult r14 = g.idx->offer_block(nullptr, Rig::block_for(r13.id, 14, agc_at(*g.idx, 13), 0, 0), true);
        before[1] = bytes_of(table);
        fs::permissions(dir, fs::perms::owner_write | fs::perms::owner_exec, ec);
        const fs::directory_iterator look(dir, shut);
        const bool placed = rows.save(why);
        fs::permissions(dir, fs::perms::owner_all, ec);
        checkf(r14.outcome == OfferOutcome::Connected && placed && bytes_of(table) != before[1] &&
                       (shut ? why.find("cannot sync the directory of ") == 0 : why.empty()),
               "rowsfiles: a save whose directory cannot be synced is in its place and says what is missing (%s; %s)",
               why.c_str(), shut ? "shut" : "this user reads every directory");
    }
    fs::remove_all(dir);
}

// J. THE KEPT BLOBS: a node holds P (an alternative, its row kept) and saves: the blob file carries P's block; a
// restarted node that does not hold P loads it and serves it (kept_blob), keeps it across its own save, and keeps a
// blob only under its own id and only for a kept row. A file that does not decode (garbage, a count over the cap, a
// len over the byte cap, truncated) is moved aside to <file>.corrupt-<unix s>; the load goes on, with no kept blobs.
static void test_kept_blobs() {
    namespace fs = std::filesystem;
    namespace pbn = c2pool::xmr::pathb;
    const fs::path dir = fs::temp_directory_path() / ("xmr_reorg_follow_kat_blobs_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    const std::string table = (dir / "row_weights").string();
    Hash p{}, m9{};
    BlockEntry pe;
    {
        Rig f(8);
        pbn::PathbFollowerRows rows(table);
        rows.bind(f.idx);
        f.idx->subscribe_rows([&rows](const ConsensusState& st, const ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); });
        std::vector<BlockEntry> rival = build_branch(*f.idx, f.main_ids[6], 7, 1, /*salt_base=*/61);
        pe = rival[0];
        p = id_of(pe);
        const OfferResult r = f.idx->offer_block(&f.them, pe, /*own_mined=*/false);
        const OfferResult r9 = f.idx->offer_block(nullptr, Rig::block_for(f.main_ids[7], 9, agc_at(*f.idx, 8), 0, 0), true);
        m9 = r9.id;
        std::string why;
        checkf(r.outcome == OfferOutcome::StoredAsAlt && r9.outcome == OfferOutcome::Connected && rows.save(why),
               "keptblobs: P held as an alternative, the main chain at 9, saved (%s)", why.c_str());
        checkf(fs::exists(rows.blobs_path()), "keptblobs: the save writes %s", rows.blobs_path().c_str());
    }
    std::vector<std::uint8_t> blob;
    {
        Rig g(8);  // restarted: P not held
        pbn::PathbFollowerRows rows(table);
        rows.bind(g.idx);
        std::string why;
        const bool ok = rows.load(why);
        std::vector<std::uint8_t> b9;
        checkf(ok && rows.kept_blobs_loaded() == 1 && rows.kept_blob(p, blob) && blob == pe.block_blob && !rows.kept_blob(m9, b9),
               "keptblobs: after the restart P's block is loaded and served (%zu kept blobs); the main block at 9 is not "
               "among them (%s)", rows.kept_blobs_loaded(), why.c_str());
        fs::remove(rows.blobs_path());
        checkf(rows.save(why) && fs::exists(rows.blobs_path()),
               "keptblobs: the restarted node (P not held) saves P's loaded block again (%s)", why.c_str());
    }
    {
        Rig g(8);
        pbn::PathbFollowerRows rows(table);
        rows.bind(g.idx);
        std::string why;
        std::vector<std::uint8_t> b;
        checkf(rows.load(why) && rows.kept_blob(p, b) && b == pe.block_blob,
               "keptblobs: P's block survives a save by a node that does not hold P");
    }
    const auto write_blobs = [&](const std::string& path, const std::vector<std::uint8_t>& bytes) {
        std::ofstream(path, std::ios::binary | std::ios::trunc)
                .write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    };
    {
        // P's block filed under another kept row's id (the main block at 9), and a block whose id has no kept row: none
        // of them kept
        const std::string t2 = (dir / "ids").string();
        fs::copy_file(table, t2);
        fs::copy_file(table + "_kept", t2 + "_kept");
        std::map<pbn::Hash32, std::vector<std::uint8_t>> m;
        pbn::Hash32 k9{};
        std::copy(m9.begin(), m9.end(), k9.begin());
        m.emplace(k9, pe.block_blob);
        BlockEntry other = Rig::block_for(p, 9, 1, 0, 7);
        const Hash oid = id_of(other);
        pbn::Hash32 ko{};
        std::copy(oid.begin(), oid.end(), ko.begin());
        m.emplace(ko, other.block_blob);
        write_blobs(t2 + "_kept_blobs", pbn::encode_kept_blobs(m));
        Rig g(8);
        pbn::PathbFollowerRows rows(t2);
        rows.bind(g.idx);
        std::string why;
        std::vector<std::uint8_t> b;
        checkf(rows.load(why) && rows.kept_blobs_loaded() == 0 && !rows.kept_blob(m9, b) && !rows.kept_blob(oid, b) && !why.empty(),
               "keptblobs: a block filed under an id not its own, and one with no kept row: not kept (%s)", why.c_str());
    }
    {
        // files that do not decode: each moved aside, the load goes on (the rows load), no kept blobs
        pbn::Hash32 kp{};
        std::copy(p.begin(), p.end(), kp.begin());
        std::vector<std::uint8_t> good = pbn::encode_kept_blobs({{kp, pe.block_blob}});
        std::vector<std::uint8_t> over_n = good;
        over_n[0] = 0xff;
        over_n[1] = 0xff;  // n = 65,535 > alt_max_blocks
        std::vector<std::uint8_t> over_len = good;
        for (std::size_t i = 0; i < 4; ++i) over_len[4 + 32 + i] = 0xff;  // len over the byte cap
        std::vector<std::uint8_t> trunc(good.begin(), good.end() - 3);
        const std::vector<std::uint8_t> garbage = {0x01, 0x00, 0x00, 0x00, 0x13, 0x37};
        int k = 0;
        for (const auto& bad : {over_n, over_len, trunc, garbage}) {
            const std::string t3 = (dir / ("bad" + std::to_string(++k))).string();
            fs::copy_file(table, t3);
            fs::copy_file(table + "_kept", t3 + "_kept");
            write_blobs(t3 + "_kept_blobs", bad);
            Rig g(8);
            pbn::PathbFollowerRows rows(t3);
            rows.bind(g.idx);
            std::string why;
            const bool ok = rows.load(why);
            bool aside = false;
            for (const auto& e : fs::directory_iterator(dir))
                aside = aside || e.path().filename().string().rfind("bad" + std::to_string(k) + "_kept_blobs.corrupt-", 0) == 0;
            std::vector<std::uint8_t> b;
            checkf(ok && rows.block(p).has_value() && rows.kept_blobs() == 0 && !rows.kept_blob(p, b) && aside
                           && !fs::exists(t3 + "_kept_blobs") && why.find("moved aside") != std::string::npos,
                   "keptblobs: a blob file that does not decode (case %d) is moved aside; the rows load, no kept blobs (%s)", k,
                   why.c_str());
        }
    }
    fs::remove_all(dir);
}

// K. THE ALT STORE'S TWO BYTE CLASSES: resolved, PoW-verified alternatives (the ones served and saved) count against
// the verified cap; blocks without proven work (orphans whose parent is unknown) are held only when asked for, and never
// count against it. An unasked orphan flood is refused with no strike; the same orphans asked for fill only their class:
// every verified alternative stays held and served, its bytes untouched; the verified class holds up to its cap (the
// lightest goes over it).
static void test_alt_classes() {
    Rig f(8);
    ChainIndex& idx = *f.idx;
    std::vector<Hash> ver;
    for (std::uint8_t k = 0; k < 6; ++k) {  // 1-block siblings of the main block at 8: resolved, PoW-checked, not heavier
        std::vector<BlockEntry> b = build_branch(idx, f.main_ids[6], 7, 1, static_cast<std::uint8_t>(90 + k));
        const OfferResult r = idx.offer_block(&f.them, b[0], /*own_mined=*/false);
        if (r.outcome == OfferOutcome::StoredAsAlt) ver.push_back(r.id);
        if (ver.size() == 3) break;
    }
    const auto v0 = idx.alt_class_bytes();
    checkf(ver.size() == 3 && v0.first > 0 && v0.second == 0, "altclass: three verified alternatives held (%llu B, unproven %llu B)",
           static_cast<unsigned long long>(v0.first), static_cast<unsigned long long>(v0.second));
    const std::uint64_t per = v0.first / 3;
    idx.set_alt_verified_max_bytes(4 * per + per / 2);  // room for four
    // the flood: 40 orphans (an unknown parent each) near the tip, pushed unasked: refused, nobody struck, none held
    std::vector<BlockEntry> flood;
    std::vector<Hash> flood_ids;
    for (std::uint64_t k = 0; k < 40; ++k) {
        flood.push_back(Rig::block_for(tag_id(0x5000 + k), 9, 1, static_cast<std::uint8_t>(k), 3));
        flood_ids.push_back(id_of(flood.back()));
    }
    std::size_t refused = 0;
    for (const BlockEntry& e : flood) {
        const OfferResult r = idx.offer_block(&f.them, e, /*own_mined=*/false);
        refused += r.outcome == OfferOutcome::Rejected && !r.peer_fault ? 1 : 0;
    }
    checkf(refused == 40 && idx.alt_class_bytes().second == 0 && f.fetcher.penalties.empty() && idx.unsolicited_dropped() == 40,
           "altclass: 40 unasked orphans are refused with no strike and none held (%zu refused, %llu B held, %zu strikes)",
           refused, static_cast<unsigned long long>(idx.alt_class_bytes().second), f.fetcher.penalties.size());
    // the same 40 asked for (a chain entry names them): parked, in their own class
    want(idx, f.them, f.main_ids[7], 8, flood_ids);
    std::size_t parked = 0;
    for (const BlockEntry& e : flood) {
        const OfferResult r = idx.offer_block(&f.them, e, /*own_mined=*/false);
        parked += r.outcome == OfferOutcome::ParkedOrphan ? 1 : 0;
    }
    const auto v1 = idx.alt_class_bytes();
    bool served = true;
    for (const Hash& id : ver) {
        std::vector<std::uint8_t> blob;
        served = served && idx.block_blob_of(id, blob) && !blob.empty();
    }
    checkf(parked == 40 && v1.second > 4 * per + per / 2 && v1.first == v0.first && served,
           "altclass: %zu asked-for orphans parked fill only their class (%llu B, above the verified cap %llu B); the "
           "verified alternatives stay held and served (%llu B)", parked, static_cast<unsigned long long>(v1.second),
           static_cast<unsigned long long>(4 * per + per / 2), static_cast<unsigned long long>(v1.first));
    // the verified class up to its cap: three more verified alternatives, room for four
    std::size_t more = 0;
    for (std::uint8_t k = 0; k < 12 && more < 3; ++k) {
        std::vector<BlockEntry> b = build_branch(idx, f.main_ids[6], 7, 1, static_cast<std::uint8_t>(120 + k));
        const OfferResult r = idx.offer_block(&f.them, b[0], /*own_mined=*/false);
        more += r.outcome == OfferOutcome::StoredAsAlt ? 1 : 0;
    }
    const auto v2 = idx.alt_class_bytes();
    const auto pk = idx.alt_class_bytes_peak();
    checkf(more == 3 && v2.first <= 4 * per + per / 2 && v2.first >= 4 * per && v2.second == v1.second
                   && pk.first <= 4 * per + per / 2 && pk.second == v1.second,
           "altclass: the verified class holds up to its cap (%llu B of %llu B; peaks %llu / %llu); the orphans' bytes "
           "unchanged (%llu B)", static_cast<unsigned long long>(v2.first),
           static_cast<unsigned long long>(4 * per + per / 2), static_cast<unsigned long long>(pk.first),
           static_cast<unsigned long long>(pk.second), static_cast<unsigned long long>(v2.second));
}

// L. --alt-max-bytes ONLY LOWERS: the derived verified cap is alt_max_blocks x the context block cap (432,036,720 B at
// 720 and hf 16; 900,060,480 B at hf 17, the most at load); a value above it leaves it, a value below it is taken.
static void test_alt_bytes_lower_only() {
    namespace pbn = c2pool::xmr::pathb;
    const std::uint64_t d = pbn::alt_verified_bytes_cap(720, std::nullopt);
    const std::uint64_t m = pbn::alt_verified_bytes_cap_max(720);
    checkf(d == 432036720ull && pbn::alt_verified_bytes_cap(720, std::nullopt, d + 1) == d
                   && pbn::alt_verified_bytes_cap(720, std::nullopt, 3 * d) == d
                   && pbn::alt_verified_bytes_cap(720, std::nullopt, 1000) == 1000,
           "altlower: the derived cap %llu; --alt-max-bytes above it leaves it, below it lowers it",
           static_cast<unsigned long long>(d));
    checkf(m == 900060480ull && pbn::alt_verified_bytes_cap_max(720, 2 * m) == m
                   && pbn::alt_verified_bytes_cap_max(720, 4096) == 4096,
           "altlower: the load bound %llu; --alt-max-bytes above it leaves it, below it lowers it",
           static_cast<unsigned long long>(m));
}

// H. A RESUME CAN REORG BELOW ITS RESUME POINT (a young chain): an index from genesis at 100 is snapshotted (base 36),
// resumed and snapshotted again, and a fresh index loads the second snapshot; a heavier branch forking at 98 (two blocks
// below the resume point) is adopted -- each snapshot took its base snapshot_depth (64) below the tip from the rows it
// holds back to genesis, and replayed the rest.
static void test_resume_reorg_below() {
    std::vector<std::uint8_t> snap;
    ChainIndexOptions sopts;
    std::vector<Hash> ids;
    std::vector<BlockEntry> branch;
    {
        Rig f(100);
        sopts = f.opts;
        ids = f.main_ids;
        std::string why;
        checkf(f.idx->save_snapshot(snap, why), "resumereorg: the snapshot saved (%s)", why.c_str());
        branch = build_branch(*f.idx, f.main_ids[97], 98, 3, /*salt_base=*/61);
    }
    ModelVerifier mv0;
    LightVerifierPowSource<ModelVerifier> src0{mv0};
    std::vector<std::uint8_t> snap2;
    {
        // a first resume, then its own snapshot (no block in between): the second resume keeps the rollback too
        ChainIndex first(sopts, src0);
        std::string why0;
        checkf(first.load_snapshot(snap, why0) && first.save_snapshot(snap2, why0), "resumereorg: resumed once and "
               "snapshotted again (%s)", why0.c_str());
    }
    ModelVerifier mv;
    LightVerifierPowSource<ModelVerifier> src{mv};
    ChainIndex restored(sopts, src);
    std::string why;
    checkf(restored.load_snapshot(snap2, why) && restored.tip() && restored.tip()->id == ids[99],
           "resumereorg: the second snapshot loads at 100 (%s)", why.c_str());
    OfferOutcome last = OfferOutcome::Rejected;
    for (const BlockEntry& e : branch) last = restored.offer_block(nullptr, e, /*own_mined=*/false).outcome;
    checkf(last == OfferOutcome::Reorged && restored.tip() && restored.tip()->height == 101
                   && restored.tip()->id == id_of(branch.back()),
           "resumereorg: a branch forking 2 below the resume point is adopted (last offer %s, tip %llu)",
           to_string(last), static_cast<unsigned long long>(restored.tip() ? restored.tip()->height : 0));
}

// I. THE KEPT FILE'S CAP: (k_alt + 1) + alt_max_blocks rows, alt_max_blocks = k_alt by default (721 + 720 = 1,441 at
// the code's values). A well-formed kept file of 1,441 rows loads; one of 1,442 is refused before its rows are read (the
// main rows load, the message says so). With --alt-max-blocks 10 the bound follows: 731.
static void test_kept_cap() {
    namespace fs = std::filesystem;
    namespace pbn = c2pool::xmr::pathb;
    const std::uint64_t cap = pbn::kept_rows_cap();
    checkf(ChainIndexOptions{}.alt_max_blocks == ChainIndexOptions{}.max_reorg_depth
                   && ChainIndexOptions{}.alt_max_blocks == pbn::kAltDepth && cap == (pbn::kAltDepth + 1) + pbn::kAltDepth
                   && cap == 1441,
           "keptcap: alt_max_blocks = k_alt = 720; the cap is 721 + 720 = 1,441 (%llu)", static_cast<unsigned long long>(cap));
    checkf(pbn::kept_rows_cap(10) == 731, "keptcap: with --alt-max-blocks 10 the cap is 731 (%llu)",
           static_cast<unsigned long long>(pbn::kept_rows_cap(10)));
    const fs::path dir = fs::temp_directory_path() / ("xmr_reorg_follow_kat_cap_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    const auto write = [&](const std::string& path, std::uint64_t n) {
        std::map<pbn::Hash32, pbn::KeptRow> t;
        for (std::uint64_t k = 0; k < n; ++k) {
            pbn::KeptRow r;
            r.row.id[0] = static_cast<std::uint8_t>(k >> 8);
            r.row.id[1] = static_cast<std::uint8_t>(k);
            r.row.id[31] = 0x5c;
            r.row.height = 1000 + k;
            r.w = pbn::RowWeights{1, 300000, 300000, 300000, 16};
            t.emplace(r.row.id, r);
        }
        const std::vector<std::uint8_t> main = pbn::encode_row_weights_table({});
        const std::vector<std::uint8_t> kept = pbn::encode_kept_rows(t);
        std::ofstream(path, std::ios::binary).write(reinterpret_cast<const char*>(main.data()), static_cast<std::streamsize>(main.size()));
        std::ofstream(path + "_kept", std::ios::binary).write(reinterpret_cast<const char*>(kept.data()), static_cast<std::streamsize>(kept.size()));
    };
    const std::string at = (dir / "at_cap").string(), over = (dir / "over_cap").string();
    write(at, cap);
    write(over, cap + 1);
    pbn::PathbFollowerRows a(at), b(over);
    std::string wa, wb;
    const bool la = a.load(wa), lb = b.load(wb);
    checkf(la && wa.empty() && a.loaded() == cap, "keptcap: a kept file of %llu rows loads (%zu loaded; %s)",
           static_cast<unsigned long long>(cap), a.loaded(), wa.c_str());
    checkf(lb && !wb.empty() && b.loaded() == 0, "keptcap: a kept file of %llu rows is refused, the main rows load (%s)",
           static_cast<unsigned long long>(cap + 1), wb.c_str());
    fs::remove_all(dir);
}

// M. A NATIVE SNAPSHOT NEWER THAN THE ROWS' FILE. Blocks connect after the rows were saved and before the snapshot is
// taken (a stop saves the rows first; a kill may come between the two periodic saves). The load reports the snapshot's
// base and connects each block above it again, so the row sink gets all of them, the live ones' way.
static void test_resumed_rows() {
    namespace fs = std::filesystem;
    namespace pbn = c2pool::xmr::pathb;
    const fs::path dir = fs::temp_directory_path() / ("xmr_reorg_follow_kat_resumed_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    const std::string table = (dir / "row_weights").string();
    std::vector<std::uint8_t> snap;
    ChainIndexOptions sopts;
    std::vector<Hash> ids;                              // the main blocks above the rig's own, in order
    std::vector<std::optional<pbn::RowWeights>> live;   // what each had when it connected
    const std::uint64_t saved_at = 70, tip_at = 80;     // the heights of the leg on a restart: the base is 64 below 80
    {
        Rig f(8);
        sopts = f.opts;
        pbn::PathbFollowerRows rows(table);
        rows.bind(f.idx);
        f.idx->subscribe_rows([&rows](const ConsensusState& st, const ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); });
        std::string why;
        Hash prev = f.main_ids.back();
        bool connected = true, saved = false;
        for (std::uint64_t h = f.main_ids.size() + 1; h <= tip_at; ++h) {
            const OfferResult r = f.idx->offer_block(nullptr, Rig::block_for(prev, h, agc_at(*f.idx, h - 1), 0, 0), true);
            connected = connected && r.outcome == OfferOutcome::Connected;
            prev = r.id;
            ids.push_back(r.id);
            live.push_back(rows.weights(r.id));
            if (h == saved_at) saved = rows.save(why);
        }
        checkf(connected && saved && live.back().has_value() && f.idx->save_snapshot(snap, why),
               "resumedrows: the rows saved at %llu, the native snapshot at %llu (%s)",
               static_cast<unsigned long long>(saved_at), static_cast<unsigned long long>(tip_at), why.c_str());
    }
    ModelVerifier mv;
    LightVerifierPowSource<ModelVerifier> src{mv};
    ChainIndex restored(sopts, src);
    pbn::PathbFollowerRows rows(table);
    rows.bind(&restored);
    std::string why;
    const bool file = rows.load(why) && !rows.weights(ids.back()).has_value();   // the file ends below the tip
    restored.subscribe_rows([&rows](const ConsensusState& st, const ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); });
    const bool loaded = restored.load_snapshot(snap, why);
    std::size_t same = 0;
    for (std::size_t i = 0; i < ids.size(); ++i)
        if (live[i].has_value() && rows.weights(ids[i]) == live[i]) ++same;
    checkf(file && loaded && rows.main_tip() == ids.back() && same == ids.size(),
           "resumedrows: every block of the snapshot has its RowWeights, the ones it had when it connected (%zu of %zu; %s)",
           same, ids.size(), why.c_str());
    fs::remove_all(dir);
}

// The whole of a file; empty when there is none.
static std::string file_bytes(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

// N. A ROWS' SAVE BEFORE THERE IS AN INDEX. The rows are loaded before the native node is made. Until they have its index
// nothing tells which of them are on the main chain, so a save has nothing to write; the files on the disk are good.
static void test_rows_save_without_an_index() {
    namespace fs = std::filesystem;
    namespace pbn = c2pool::xmr::pathb;
    const fs::path dir = fs::temp_directory_path() / ("xmr_reorg_follow_kat_noindex_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    const std::string table = (dir / "row_weights").string();
    Rig g(8);
    pbn::PathbFollowerRows rows(table);
    rows.bind(g.idx);
    g.idx->subscribe_rows([&rows](const ConsensusState& st, const ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); });
    const OfferResult r9 = g.idx->offer_block(nullptr, Rig::block_for(g.main_ids.back(), 9, agc_at(*g.idx, 8), 0, 0), true);
    std::string why;
    const bool laid = r9.outcome == OfferOutcome::Connected && rows.save(why);
    const std::vector<std::string> files = {rows.blobs_path(), table, rows.kept_path()};
    std::vector<std::string> before;
    for (const std::string& f : files) before.push_back(file_bytes(f));
    pbn::PathbFollowerRows early(table);   // the next start, before its node
    const bool loaded = early.load(why) && early.weights(r9.id).has_value();
    why.clear();
    const bool saved = early.save(why);
    bool same = true;
    for (std::size_t i = 0; i < files.size(); ++i) same = same && !before[i].empty() && file_bytes(files[i]) == before[i];
    checkf(laid && loaded && !saved && why == "no index to read the rows from yet: nothing is written" && same,
           "noindex: a save without an index writes nothing and says so, the three files are the ones they were (%s)",
           why.c_str());
    fs::remove_all(dir);
}

// O. THE ROWS' SAVE A NATIVE SNAPSHOT WAITS FOR (rows_before_snapshot). The node calls it between a snapshot's capture
// and its files, with its own index: here, at first, the rows are not bound to it, as in a start that is long or refused.
static void test_rows_before_a_snapshot() {
    namespace fs = std::filesystem;
    namespace pbn = c2pool::xmr::pathb;
    const fs::path dir = fs::temp_directory_path() / ("xmr_reorg_follow_kat_presnap_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    const std::string table = (dir / "row_weights").string();
    Rig g(8);
    pbn::PathbFollowerRows rows(table);
    g.idx->subscribe_rows([&rows](const ConsensusState& st, const ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); });
    const std::vector<std::string> files = {rows.blobs_path(), table, rows.kept_path()};
    const auto connect = [&]() -> Hash {   // one main block more: its row is recorded
        const std::uint64_t h = g.main_ids.size() + 1;
        const OfferResult r = g.idx->offer_block(nullptr, Rig::block_for(g.main_ids.back(), h, agc_at(*g.idx, h - 1), 0, 0), true);
        checkf(r.outcome == OfferOutcome::Connected && rows.weights(r.id).has_value(),
               "presnap: the main block at %llu connected, its row recorded", static_cast<unsigned long long>(h));
        g.main_ids.push_back(r.id);
        return r.id;
    };
    const auto on_disk = [&](const Hash& id) {
        pbn::PathbFollowerRows r(table);
        std::string w;
        return r.load(w) && r.weights(id).has_value();
    };
    // no save writes this: where it still stands, no save was made
    const std::string as_left = "as it was left";
    const auto mark = [&] {
        for (const std::string& f : files) std::ofstream(f, std::ios::binary | std::ios::trunc) << as_left;
    };
    const auto marked = [&] {
        bool all = true;
        for (const std::string& f : files) all = all && file_bytes(f) == as_left;
        return all;
    };
    std::vector<std::string> said;
    const std::function<void(const ChainIndex&)> before =
            pbn::rows_before_snapshot(rows, [&said](const std::string& w) { said.push_back(w); });

    const Hash b9 = connect();
    before(*g.idx);
    checkf(said.empty() && on_disk(b9), "presnap: rows that are not bound yet are saved with the node's own index (%s)",
           said.empty() ? "" : said[0].c_str());
    mark();
    before(*g.idx);
    checkf(said.empty() && marked(), "presnap: nothing was recorded since the last save: no file is touched");
    {   // the serving loop's save is not bound by that rule, and it counts for it
        rows.bind(g.idx);
        std::string why;
        const bool loop = rows.save(why) && on_disk(b9);
        mark();
        before(*g.idx);
        checkf(loop && said.empty() && marked(), "presnap: the serving loop's save is made each time, and after it there is nothing "
               "to save for a snapshot (%s)", why.c_str());
    }
    {
        const Hash b10 = connect();
        const std::string shut = rows.blobs_path() + ".tmp";   // a directory there: the file cannot be written
        fs::create_directory(shut);
        before(*g.idx);
        const bool left = marked();
        fs::remove(shut);
        checkf(left && said.size() == 1 && said[0] == "save before a snapshot FAILED: cannot write " + shut,
               "presnap: a save that fails is said (%s)", said.empty() ? "nothing was said" : said[0].c_str());
        before(*g.idx);
        checkf(said.size() == 1 && on_disk(b10), "presnap: and does not count: the next snapshot's save is made");
    }
    {   // the files are in their places, their directory could not be synced: a power cut may bring the old ones back. A
        // user who reads every directory syncs this one: that save counts.
        const Hash b11 = connect();
        std::error_code ec, shut;
        std::string why;
        fs::permissions(dir, fs::perms::owner_write | fs::perms::owner_exec, ec);
        const fs::directory_iterator look(dir, shut);
        const bool placed = rows.save_for_snapshot(*g.idx, why);
        fs::permissions(dir, fs::perms::owner_all, ec);
        mark();
        before(*g.idx);
        checkf(placed && (shut ? !why.empty() && on_disk(b11) : why.empty() && marked()),
               "presnap: a save that could not be synced does not count either (%s; %s)", why.c_str(),
               shut ? "shut" : "this user reads every directory");
    }
    const std::size_t rounds = g.main_ids.size();
    {   // two that ask at once. Each takes the table away when its call returns: a second save would leave a second table.
        std::atomic<int> failed{0}, taken{0};
        for (std::size_t i = 0; i < rounds; ++i) {
            connect();
            const auto ask = [&](const char* mine) {
                std::string w;
                if (!rows.save_for_snapshot(*g.idx, w)) ++failed;
                std::error_code ec;
                fs::rename(table, dir / mine, ec);
                if (!ec) ++taken;
            };
            std::thread a(ask, "first"), b(ask, "second");
            a.join();
            b.join();
        }
        checkf(failed == 0 && taken == static_cast<int>(rounds),
               "presnap: two that ask at once get one save, whole for both (%d tables in %zu rounds, %d failed)", taken.load(),
               rounds, failed.load());
    }
    {   // a block that connects while a save runs is not in it: the next save must not take it for saved
        int missing = 0;
        for (std::size_t i = 0; i < rounds; ++i) {
            connect();
            std::atomic<bool> begun{false};
            std::thread t([&] {
                std::string w;
                begun.store(true);
                (void)rows.save_for_snapshot(*g.idx, w);
            });
            while (!begun.load()) std::this_thread::yield();
            const Hash late = connect();
            t.join();
            before(*g.idx);
            if (!on_disk(late)) ++missing;
        }
        checkf(missing == 0 && said.size() == 1, "presnap: a row recorded while a save runs is the next save's (%d of %zu missing)",
               missing, rounds);
    }
    fs::remove_all(dir);
}

// P. WHAT A START SAYS WITHOUT THE ROWS OF ITS SNAPSHOT (missing). One chain, one snapshot, three rows' files beside it: 0
// and 2 saved before the snapshot's base, 1 saved at its tip; 2 with a k_alt so small that a share reads no block below
// the second of those that have no row.
static void test_rows_missing() {
    namespace fs = std::filesystem;
    namespace pbn = c2pool::xmr::pathb;
    const fs::path dir = fs::temp_directory_path() / ("xmr_reorg_follow_kat_missing_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    Rig f(8);
    const std::uint64_t first = f.main_ids.size();   // the rig's own blocks connected before any rows were there
    const std::uint64_t early = first + 2, tip_at = 80;   // the tip of the leg on resumed rows
    const std::uint64_t base = tip_at - f.opts.snapshot_depth, second = early + 2;
    const std::vector<std::uint64_t> keep = {pbn::kAltDepth, pbn::kAltDepth,
                                             tip_at - pbn::CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW - second};
    const auto three = [&](ChainIndex& idx) {
        std::vector<std::unique_ptr<pbn::PathbFollowerRows>> v;
        for (std::size_t i = 0; i < keep.size(); ++i) {
            v.push_back(std::make_unique<pbn::PathbFollowerRows>((dir / ("row_weights" + std::to_string(i))).string()));
            v.back()->set_alt_keep(keep[i]);
            v.back()->bind(&idx);
            idx.subscribe_rows([r = v.back().get()](const ConsensusState& st, const ChainRow& row, bool seeded) {
                r->on_row(st, row, seeded);
            });
        }
        return v;
    };
    std::string why;
    std::vector<std::uint8_t> snap;
    {
        const auto live = three(*f.idx);
        bool connected = true, saved = false;
        for (std::uint64_t h = first + 1; h <= tip_at; ++h) {
            const OfferResult r = f.idx->offer_block(nullptr, Rig::block_for(f.main_ids.back(), h, agc_at(*f.idx, h - 1), 0, 0), true);
            connected = connected && r.outcome == OfferOutcome::Connected;
            f.main_ids.push_back(r.id);
            if (h == early) saved = live[0]->save(why) && live[2]->save(why);
        }
        saved = live[1]->save(why) && saved;
        checkf(connected && saved && f.idx->save_snapshot(snap, why),
               "missing: rows saved at %llu and at %llu, the snapshot taken there (%s)",
               static_cast<unsigned long long>(early), static_cast<unsigned long long>(tip_at), why.c_str());
    }
    ModelVerifier mv;
    LightVerifierPowSource<ModelVerifier> src{mv};
    ChainIndex restored(f.opts, src);
    const auto rows = three(restored);
    bool loaded = true;
    for (const auto& r : rows) loaded = r->load(why) && loaded;
    loaded = restored.load_snapshot(snap, why) && loaded;
    checkf(loaded && restored.anchor_height() == base && early + 1 < second && second < base,
           "missing: the snapshot loads, its base at %llu (%s)", static_cast<unsigned long long>(base), why.c_str());
    const auto line = [](std::uint64_t n, std::uint64_t lo, std::uint64_t hi) {
        return std::to_string(n) + " missing, heights " + std::to_string(lo) + " to " + std::to_string(hi) +
               ": neither the rows' files nor the resumed snapshot has them; a share or a template that needs one waits";
    };
    const std::string m0 = rows[0]->missing(first), m1 = rows[1]->missing(first), m2 = rows[2]->missing(first);
    checkf(m0 == line(base - early - 1, early + 1, base - 1),
           "missing: rows older than the snapshot's base: how many and from which height to which (%s)", m0.c_str());
    checkf(m1.empty(), "missing: rows as new as the snapshot: nothing to say (%s)", m1.c_str());
    checkf(m2 == line(base - second, second, base - 1), "missing: what no share can read is not counted (%s)", m2.c_str());
    fs::remove_all(dir);
}

// Until `done` holds, looked at 300 times 10 ms apart at the most (the bound of the stratum KAT's waits); its last answer.
template <class Done>
static bool comes_true(Done done) {
    for (int i = 0; i < 300; ++i) {
        if (done()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return done();
}

// L. THE ROWS' SAVE OFF THE SERVING PASS (RowsSaver). The rig's save is the rows' own; the first one is then held, as by
// a disk, until `go`. No leg can hang when its rule is broken: a save made on the asking thread is never held, and every
// wait ends by itself.
static void test_rows_saver() {
    namespace fs = std::filesystem;
    namespace pbn = c2pool::xmr::pathb;
    const fs::path dir = fs::temp_directory_path() / ("xmr_reorg_follow_kat_saver_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    const std::string table = (dir / "row_weights").string();
    const auto on_disk = [&](const Hash& id) {
        pbn::PathbFollowerRows r(table);
        std::string why;
        return r.load(why) && r.weights(id).has_value();
    };
    Rig g(12);
    pbn::PathbFollowerRows rows(table);
    rows.bind(g.idx);
    g.idx->subscribe_rows([&rows](const ConsensusState& st, const ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); });
    const auto connect = [&](std::uint64_t h) -> Hash {   // one main block more: its row is recorded
        const OfferResult r = g.idx->offer_block(nullptr, Rig::block_for(g.main_ids.back(), h, agc_at(*g.idx, h - 1), 0, 0), true);
        checkf(r.outcome == OfferOutcome::Connected && rows.weights(r.id).has_value(),
               "saver: the main block at %llu connected, its row recorded", static_cast<unsigned long long>(h));
        g.main_ids.push_back(r.id);
        return r.id;
    };

    const std::thread::id asker = std::this_thread::get_id();
    std::mutex m;
    std::condition_variable cv;
    bool go = false;
    std::atomic<int> begun{0}, written{0}, done{0}, inside{0}, met{0}, on_asker{0};
    std::vector<std::string> said;   // under m
    const pbn::RowsSaver::Save save = [&](std::string& why) {
        const int n = ++begun;
        if (++inside > 1) ++met;
        const bool here = std::this_thread::get_id() == asker;
        if (here) ++on_asker;
        const bool ok = rows.save(why);
        ++written;
        if (n == 1 && !here) {
            std::unique_lock<std::mutex> lk(m);
            cv.wait(lk, [&] { return go; });
        }
        --inside;
        ++done;
        return ok;
    };
    const pbn::RowsSaver::Say say = [&](const std::string& w) {
        std::lock_guard<std::mutex> lk(m);
        said.push_back(w);
    };
    const auto let_go = [&](bool to) {
        {
            std::lock_guard<std::mutex> lk(m);
            go = to;
        }
        cv.notify_all();
    };
    const auto again = [&] {   // the counts from zero, the next first save held
        begun = written = done = inside = met = on_asker = 0;
        let_go(false);
    };

    {   // one save held: the asks return, the row recorded meanwhile is in the one save made after it
        const Hash r13 = connect(13);
        pbn::RowsSaver saver(save, say);
        saver.ask();
        const bool runs = comes_true([&] { return written.load() == 1; });
        const Hash r14 = connect(14);
        for (int i = 0; i < 3; ++i) saver.ask();
        checkf(runs && begun == 1 && done == 0 && on_asker == 0,
               "saver: who asks does not wait for a save (begun %d, done %d, on the asking thread %d)", begun.load(),
               done.load(), on_asker.load());
        checkf(on_disk(r13) && !on_disk(r14), "saver: the running save holds the rows recorded before it began");
        let_go(true);
        const bool second = comes_true([&] { return done.load() >= 2; });
        checkf(second && on_disk(r14), "saver: a row recorded while a save runs is in the next one (%d saves)", done.load());
        const Hash r15 = connect(15);
        saver.last();
        checkf(begun == 3 && on_asker == 1 && on_disk(r15),
               "saver: three asks during a save make one more, and the stop's last save holds every row (%d saves)", begun.load());
        saver.ask();
        checkf(begun == 3 && met == 0 && said.empty(), "saver: after the last save an ask makes none (%d saves, %d met)",
               begun.load(), met.load());
    }
    {   // the stop while a save runs and another one waits: its save comes after the running one, the waiting one falls away
        again();
        pbn::RowsSaver saver(save, say);
        saver.ask();
        const bool runs = comes_true([&] { return written.load() == 1; });
        const Hash r16 = connect(16);
        saver.ask();
        std::thread stop([&] { saver.last(); });
        const bool early = comes_true([&] { return begun.load() > 1; });
        let_go(true);
        stop.join();
        checkf(runs && !early && begun == 2 && met == 0 && on_disk(r16),
               "saver: the stop waits for the running save and makes the last one, every row in it (%d saves, %d met)",
               begun.load(), met.load());
    }
    {   // the end of the object with a save running and one that waits: it waits for the first and makes none
        again();
        std::thread release;
        {
            pbn::RowsSaver saver(save, say);
            saver.ask();
            (void)comes_true([&] { return written.load() == 1; });
            saver.ask();
            release = std::thread([&] {   // not before the end has begun: one that makes a save at once is seen too
                (void)comes_true([&] { return begun.load() > 1; });
                let_go(true);
            });
        }
        checkf(begun == 1 && done == 1, "saver: its end waits for the running save and makes none (begun %d, done %d)",
               begun.load(), done.load());
        release.join();
    }
    {   // a save that fails, by its result or by what it throws, is said each time, and the next ask tries again
        std::atomic<int> n{0};
        const auto said_now = [&] {
            std::lock_guard<std::mutex> lk(m);
            return said.size();
        };
        pbn::RowsSaver saver(
                [&](std::string& why) -> bool {
                    const int k = ++n;
                    if (k == 1) why = "refused";
                    if (k == 2) throw std::runtime_error("thrown");
                    return k > 2;
                },
                say);
        saver.ask();
        (void)comes_true([&] { return said_now() >= 1; });
        saver.ask();
        (void)comes_true([&] { return said_now() >= 2; });
        saver.ask();
        const bool third = comes_true([&] { return n.load() >= 3; });
        saver.last();
        checkf(third && n == 4 && said.size() == 2 && said[0] == "save FAILED: refused" && said[1] == "save FAILED: thrown",
               "saver: a failed save is said and tried again at the next ask (%d saves, %zu said)", n.load(), said.size());
    }
    {   // a save in its place whose directory could not be synced: no failure, and said once
        std::atomic<int> n{0};
        {
            std::lock_guard<std::mutex> lk(m);
            said.clear();
        }
        pbn::RowsSaver saver(
                [&](std::string& why) -> bool {
                    why = "unsynced";
                    ++n;
                    return true;
                },
                say);
        saver.ask();
        const bool first = comes_true([&] { return n.load() >= 1; });
        saver.ask();
        const bool second = comes_true([&] { return n.load() >= 2; });
        saver.last();
        checkf(first && second && n == 3 && said.size() == 1 && said[0].find("saved; unsynced") == 0,
               "saver: a save whose directory cannot be synced is no failure and is said once (%d saves, %zu said)", n.load(),
               said.size());
    }
    {   // two threads that call the rows' own save at once, one save each per main block: they run one after the other
        std::atomic<int> failed{0};
        const std::size_t each = g.main_ids.size();
        const auto worker = [&] {
            for (std::size_t i = 0; i < each; ++i) {
                std::string why;
                if (!rows.save(why)) ++failed;
            }
        };
        std::thread a(worker), b(worker);
        a.join();
        b.join();
        bool left = false;
        for (const std::string& f : {rows.blobs_path(), table, rows.kept_path()}) left = left || fs::exists(f + ".tmp");
        checkf(failed == 0 && !left && on_disk(g.main_ids.back()),
               "saver: no two saves meet on a file, whoever calls (%d failed)", failed.load());
    }
    {   // rows_save_beside: a node that keeps a snapshot it could not take keeps its rows as well
        bool keeps = true;
        const pbn::RowsSaver::Save beside = pbn::rows_save_beside(rows, [&keeps] { return keeps; });
        const Hash  id = connect(g.idx->tip()->height + 1);
        std::string why;
        const bool  held = beside(why) && why.empty() && !on_disk(id);
        keeps = false;
        const bool  goes = beside(why) && on_disk(id);
        checkf(held && goes, "saver: nothing is written while the node keeps a snapshot it could not take, and the rows are behind it "
               "(%d, %d)", held ? 1 : 0, goes ? 1 : 0);
    }
    fs::remove_all(dir);
}

// Q. THE POOL'S ROWS OFF THE MAIN CHAIN (keep_for_pool). A pool's newest share can stand on a Monero block that lost its
// race. No walk brings that row back, so a restarted node has it from the kept file or not at all, and the pool may need
// it for longer than k_alt.
static void test_pool_rows() {
    namespace fs = std::filesystem;
    namespace pbn = c2pool::xmr::pathb;
    const fs::path dir = fs::temp_directory_path() / ("xmr_reorg_follow_kat_pool_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    const std::string table = (dir / "row_weights").string();
    Hash p{};
    BlockEntry pe;
    {
        Rig f(8);
        pbn::PathbFollowerRows rows(table);
        rows.bind(f.idx);
        f.idx->subscribe_rows([&rows](const ConsensusState& st, const ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); });
        pe = build_branch(*f.idx, f.main_ids[6], 7, 1, /*salt_base=*/71)[0];
        p = id_of(pe);
        const OfferResult r = f.idx->offer_block(&f.them, pe, /*own_mined=*/false);
        const OfferResult r9 = f.idx->offer_block(nullptr, Rig::block_for(f.main_ids[7], 9, agc_at(*f.idx, 8), 0, 0), true);
        std::string why;
        const bool saved = rows.save(why);
        checkf(r.outcome == OfferOutcome::StoredAsAlt && r9.outcome == OfferOutcome::Connected && saved,
               "poolrows: P held as an alternative at 8, the main chain at 9, saved (%s)", why.c_str());
    }
    {
        Rig g(12);  // restarted, P not held; P and the main-chain row at 9 more than k_alt = 2 below the tip
        pbn::PathbFollowerRows rows(table);
        rows.bind(g.idx);
        rows.set_alt_keep(2);
        rows.keep_for_pool(8, p);
        std::string why;
        const bool ok = rows.load(why) && rows.save(why);
        std::vector<std::uint8_t> blob;
        const bool served = rows.block(p).has_value() && rows.kept_row(p, 12).has_value() && rows.kept_blob(p, blob)
                            && blob == pe.block_blob;
        const std::uintmax_t file = fs::file_size(table + "_kept");
        pbn::PathbFollowerRows again(table);
        again.bind(g.idx);
        again.set_alt_keep(2);
        again.keep_for_pool(8, p);
        const bool kept = again.load(why) && again.block(p).has_value() && again.weights(p).has_value();
        checkf(ok && served && kept,
               "poolrows: at the pool's floor P is served %d, and kept across a save %d (%s)", served ? 1 : 0, kept ? 1 : 0,
               why.c_str());
        checkf(file == 4 + pbn::kKeptRowBytes,
               "poolrows: the floor is for the rows off the main chain: the kept file holds %llu B, expected P's row alone",
               static_cast<unsigned long long>(file));
        rows.keep_for_pool(9, p);
        const bool gone = !rows.block(p).has_value() && !rows.kept_row(p, 12).has_value() && !rows.kept_blob(p, blob);
        const bool resaved = rows.save(why);
        pbn::PathbFollowerRows after(table);
        after.bind(g.idx);
        after.set_alt_keep(2);
        after.keep_for_pool(8, p);
        const bool dropped = after.load(why) && !after.weights(p).has_value();
        checkf(gone && resaved && dropped, "poolrows: below the pool's floor P is served no more %d, and dropped by a save %d (%s)",
               gone ? 1 : 0, dropped ? 1 : 0, why.c_str());
    }
    {
        // the very bound, at --alt-max-blocks 10 (test_kept_cap: 731 rows): a full file of alternatives, the pool's parent
        // at 3 on another one at 2, every other alone; then one row more
        const std::string full = (dir / "full").string();
        const std::size_t alts = 10;
        const std::uint64_t cap = pbn::kept_rows_cap(alts);
        const auto id_at = [](std::uint64_t h) {
            pbn::Hash32 id{};
            id[0]  = static_cast<std::uint8_t>(h >> 8);
            id[1]  = static_cast<std::uint8_t>(h);
            id[31] = 0x5c;
            return id;
        };
        {
            std::map<pbn::Hash32, pbn::KeptRow> t;
            for (std::uint64_t h = 2; h < 2 + cap; ++h) {
                pbn::KeptRow r;
                r.row.id = id_at(h);
                r.row.height = h;
                if (h == 3) r.row.prev_id = id_at(2);
                r.w = pbn::RowWeights{1, 300000, 300000, 300000, 16};
                t.emplace(r.row.id, r);
            }
            const std::vector<std::uint8_t> main = pbn::encode_row_weights_table({});
            const std::vector<std::uint8_t> kept = pbn::encode_kept_rows(t);
            std::ofstream(full, std::ios::binary).write(reinterpret_cast<const char*>(main.data()), static_cast<std::streamsize>(main.size()));
            std::ofstream(full + "_kept", std::ios::binary).write(reinterpret_cast<const char*>(kept.data()), static_cast<std::streamsize>(kept.size()));
        }
        const std::string early = (dir / "early").string();  // the same files, for a start before the pool's first word
        fs::copy_file(full, early);
        fs::copy_file(full + "_kept", early + "_kept");
        Rig g(12);
        pbn::PathbFollowerRows rows(full);
        rows.bind(g.idx);
        rows.set_alt_max_blocks(alts);
        rows.set_alt_keep(3);
        rows.keep_for_pool(0, id_at(3));
        g.idx->subscribe_rows([&rows](const ConsensusState& st, const ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); });
        std::string why;
        const bool loaded = rows.load(why);
        const OfferResult one = g.idx->offer_block(nullptr, Rig::block_for(g.main_ids[11], 13, agc_at(*g.idx, 12), 0, 0), true);
        const bool saved = loaded && one.outcome == OfferOutcome::Connected && rows.save(why);
        pbn::PathbFollowerRows again(full);
        again.bind(g.idx);
        again.set_alt_max_blocks(alts);
        again.keep_for_pool(0, id_at(3));
        const bool back = saved && again.load(why);
        checkf(back && again.loaded() == cap && again.block(id_at(3)).has_value() && again.block(id_at(2)).has_value()
                       && !again.weights(id_at(4)).has_value() && again.weights(id_at(5)).has_value(),
               "poolrows: a full kept file and one row more: %zu rows kept of room for %llu; the pool's parent at 3: %d, the row "
               "under it: %d, the lowest other one (4): %d (%s)", again.loaded(), static_cast<unsigned long long>(cap),
               again.block(id_at(3)) ? 1 : 0, again.block(id_at(2)) ? 1 : 0, again.weights(id_at(4)) ? 1 : 0, why.c_str());
        checkf(back && !rows.weights(id_at(4)).has_value() && rows.weights(id_at(3)).has_value(),
               "poolrows: the row the file has no room for is older than k_alt and still in memory");

        Rig e(12);
        pbn::PathbFollowerRows start(early);
        start.bind(e.idx);
        start.set_alt_max_blocks(alts);
        start.keep_for_pool(0, std::nullopt);
        e.idx->subscribe_rows([&start](const ConsensusState& st, const ChainRow& row, bool seeded) { start.on_row(st, row, seeded); });
        const bool read = start.load(why);
        const OfferResult two = e.idx->offer_block(nullptr, Rig::block_for(e.main_ids[11], 13, agc_at(*e.idx, 12), 0, 0), true);
        const bool wrote = read && two.outcome == OfferOutcome::Connected && start.save(why);
        pbn::PathbFollowerRows next(early);
        next.bind(e.idx);
        next.set_alt_max_blocks(alts);
        next.keep_for_pool(0, std::nullopt);
        const bool whole = wrote && next.load(why);
        checkf(whole && next.loaded() == cap + 1 && next.weights(id_at(2)).has_value(),
               "poolrows: before the pool's first word a full kept file lets the main-chain row go: %zu rows after the start, "
               "expected its %llu and one main row (%s)", next.loaded(), static_cast<unsigned long long>(cap), why.c_str());
    }
    {
        // room for one block: P's, and not that of Q one above it
        const std::string t2 = (dir / "one_blob").string();
        Hash q{};
        std::string why;
        bool ok = false;
        {
            Rig f(8);
            pbn::PathbFollowerRows rows(t2);
            rows.bind(f.idx);
            f.idx->subscribe_rows([&rows](const ConsensusState& st, const ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); });
            const BlockEntry qe = build_branch(*f.idx, f.main_ids[7], 8, 1, /*salt_base=*/75)[0];
            q = id_of(qe);
            const OfferResult r = f.idx->offer_block(&f.them, pe, /*own_mined=*/false);
            const OfferResult r9 = f.idx->offer_block(nullptr, Rig::block_for(f.main_ids[7], 9, agc_at(*f.idx, 8), 0, 0), true);
            const OfferResult rq = f.idx->offer_block(&f.them, qe, /*own_mined=*/false);
            rows.set_alt_max_blocks(1);
            rows.keep_for_pool(8, p);
            ok = r.outcome == OfferOutcome::StoredAsAlt && r9.outcome == OfferOutcome::Connected
                 && rq.outcome == OfferOutcome::StoredAsAlt && rows.save(why);
        }
        Rig g(8);
        pbn::PathbFollowerRows rows(t2);
        rows.bind(g.idx);
        rows.set_alt_max_blocks(1);
        const bool back = ok && rows.load(why);
        std::vector<std::uint8_t> b;
        checkf(back && rows.kept_blob(p, b) && !rows.kept_blob(q, b) && rows.block(q).has_value(),
               "poolrows: with room for one kept block it is not that of the pool's parent (%zu loaded; %s)", rows.kept_blobs_loaded(),
               why.c_str());
    }
    fs::remove_all(dir);
}

// =============================================================================
// R. the reorganisation horizon, and a held block that arrives again
// =============================================================================
static std::size_t too_deep_records(const ChainIndex& idx) {
    std::size_t n = 0;
    for (const ReorgRecord& r : idx.journal().records())
        if (r.refusal == ReorgRefusal::TooDeep) ++n;
    return n;
}

// heldnotjudged. The rival of the tip, held, arrives three times more: no hash, no key. Its child takes the tip; the
// block that lost arrives again: no hash either.
static void test_held_not_judged() {
    Rig f(8);
    ChainIndex& idx = *f.idx;
    const Hash lost = f.main_ids[7];
    const std::vector<BlockEntry> br = build_branch(idx, f.main_ids[6], 7, 2, /*salt_base=*/61);
    const OfferResult first = idx.offer_block(&f.them, br[0], false);
    const std::uint64_t h1 = f.mv.hashes, k1 = f.mv.rekeys;
    OfferResult again;
    for (int i = 0; i < 3; ++i) again = idx.offer_block(&f.them, br[0], false);
    checkf(first.outcome == OfferOutcome::StoredAsAlt && again.outcome == OfferOutcome::StoredAsAlt
               && again.pow == PowVerdict::Accept && idx.holds_verified(id_of(br[0])) && f.mv.hashes == h1
               && f.mv.rekeys == k1,
           "heldnotjudged: a held block three times more: %s, %llu hashes and %llu keys (0 and 0)",
           to_string(again.outcome), static_cast<unsigned long long>(f.mv.hashes - h1),
           static_cast<unsigned long long>(f.mv.rekeys - k1));
    const OfferResult won = idx.offer_block(&f.them, br[1], false);
    const std::uint64_t h2 = f.mv.hashes;
    const std::optional<BlockEntry> old = idx.get_block_entry(lost, false);
    const OfferResult back = old ? idx.offer_block(&f.them, *old, false) : OfferResult{};
    checkf(won.outcome == OfferOutcome::Reorged && h2 == h1 + 1 && old && back.outcome == OfferOutcome::StoredAsAlt
               && f.mv.hashes == h2 && f.tip_id() == id_of(br[1]),
           "heldnotjudged: its child took the tip (%s, %llu hash (1)); the block that lost again: %s, %llu hashes (0)",
           to_string(won.outcome), static_cast<unsigned long long>(h2 - h1), to_string(back.outcome),
           static_cast<unsigned long long>(f.mv.hashes - h2));
}

// deepunjudged, ctxdeepjudged. A horizon of 2 under a tip at 8. A peer's block on the block at 6 is judged and held.
// One on the block at 5 is not: no hash, no key, no strike, not held, counted, and nothing in the journal, for nobody
// asked for it. The same block without a peer is judged and held.
static void test_deep_unjudged() {
    Rig f(8, /*max_reorg=*/2);
    ChainIndex& idx = *f.idx;
    const BlockEntry at2 = build_branch(idx, f.main_ids[5], 6, 1, /*salt_base=*/71)[0];
    const BlockEntry at3 = build_branch(idx, f.main_ids[4], 5, 1, /*salt_base=*/72)[0];
    const std::uint64_t h0 = f.mv.hashes, k0 = f.mv.rekeys;
    const OfferResult r2 = idx.offer_block(&f.them, at2, false);
    const std::uint64_t h1 = f.mv.hashes;
    const OfferResult r3 = idx.offer_block(&f.them, at3, false);
    checkf(r2.outcome == OfferOutcome::StoredAsAlt && h1 == h0 + 1,
           "deepunjudged: a block whose parent is 2 below the tip, horizon 2: %s, %llu hash (1)", to_string(r2.outcome),
           static_cast<unsigned long long>(h1 - h0));
    checkf(r3.outcome == OfferOutcome::Rejected && !r3.peer_fault && f.fetcher.penalties.empty()
               && !idx.have_block(id_of(at3)) && f.mv.hashes == h1 && f.mv.rekeys == k0 && idx.deep_refused() == 1
               && idx.sync_telemetry().deep_refused == 1 && idx.journal().refused() == 0 && idx.journal().alarms() == 0,
           "deepunjudged: one whose parent is 3 below: %s (%s), %zu strikes, %llu hashes (0), %llu counted (1), %llu "
           "journal records (0)", to_string(r3.outcome), r3.why.c_str(), f.fetcher.penalties.size(),
           static_cast<unsigned long long>(f.mv.hashes - h1), static_cast<unsigned long long>(idx.deep_refused()),
           static_cast<unsigned long long>(idx.journal().refused()));
    const OfferResult rc = idx.offer_block(nullptr, at3, false);
    checkf(rc.outcome == OfferOutcome::StoredAsAlt && f.mv.hashes == h1 + 1 && idx.holds_verified(id_of(at3)),
           "ctxdeepjudged: the same block without a peer: %s, %llu hash (1)", to_string(rc.outcome),
           static_cast<unsigned long long>(f.mv.hashes - h1));
}

// deepwantends. What this node asked for and the horizon turns away is asked for no more, and the owner can read it.
// (a) A chain answer that leaves our chain at 4 under a tip at 8, horizon 2: nothing of it is asked for; one TooDeep
// record with its fork and depth, no alarm; the same answer again, and one that leaves at 5: counted, no second record.
// (b) An answer that leaves at 6 is asked for; our tip moves to 9; its first block arrives: turned away, and it and the
// two after it leave the want list. (c) The same with its child parked first. The refetch list's part is in the chain
// index test (N3): a block that comes without its transactions.
static void test_deep_want_ends() {
    {
        Rig f(8, /*max_reorg=*/2);
        ChainIndex& idx = *f.idx;
        const std::vector<BlockEntry> br = build_branch(idx, f.main_ids[3], 4, 3, /*salt_base=*/81);
        const std::vector<Hash> ids{id_of(br[0]), id_of(br[1]), id_of(br[2])};
        want(idx, f.them, f.main_ids[3], 4, ids);
        const std::size_t asked1 = idx.refetch_wanted().size();
        const ChainIndex::ChainAnswer a = idx.last_chain_answer();
        want(idx, f.them, f.main_ids[3], 4, ids);
        want(idx, f.them, f.main_ids[4], 5, {id_of(build_branch(idx, f.main_ids[4], 5, 1, /*salt_base=*/88)[0])});
        bool words = false;
        for (const ReorgRecord& r : idx.journal().records())
            words = words || (r.refusal == ReorgRefusal::TooDeep && r.fork_height == 4 && r.depth == 4
                              && r.new_tip == ids[2] && r.new_height == 7);
        checkf(asked1 == 0 && idx.refetch_wanted().empty() && a.deep == 3 && a.wanted == 0 && a.fork == 4
                   && a.below == 4,
               "deepwantends: an answer that leaves our chain 4 below the tip, horizon 2: %zu asked for (0), %zu not "
               "asked for (3), fork %llu (4)", asked1, a.deep, static_cast<unsigned long long>(a.fork));
        checkf(words && too_deep_records(idx) == 1 && idx.journal().alarms() == 0 && idx.deep_answers() == 3
                   && idx.sync_telemetry().deep_answers == 3,
               "deepwantends: three such answers: %zu TooDeep records (1), %llu alarms (0), %llu answers counted (3)",
               too_deep_records(idx), static_cast<unsigned long long>(idx.journal().alarms()),
               static_cast<unsigned long long>(idx.deep_answers()));
    }
    for (const bool child_first : {false, true}) {
        Rig f(8, /*max_reorg=*/2);
        ChainIndex& idx = *f.idx;
        const std::vector<BlockEntry> br = build_branch(idx, f.main_ids[5], 6, 3, /*salt_base=*/84);
        const std::vector<Hash> ids{id_of(br[0]), id_of(br[1]), id_of(br[2])};
        want(idx, f.them, f.main_ids[5], 6, ids);
        const std::size_t asked = idx.refetch_wanted().size();
        if (child_first) (void)idx.offer_block(&f.them, br[1], false);   // parked
        (void)idx.offer_block(nullptr, Rig::block_for(f.tip_id(), 9, agc_at(idx, 8), 0, 0), /*own_mined=*/true);
        const std::uint64_t h1 = f.mv.hashes;
        const OfferResult r = idx.offer_block(&f.them, br[0], false);
        const std::size_t left = idx.refetch_wanted().size();
        checkf(asked == 3 && f.tip_height() == 9 && r.outcome == OfferOutcome::Rejected && !r.peer_fault
                   && f.mv.hashes == h1 && left == 0 && idx.sync_telemetry().refetch_list == 0,
               "deepwantends: %s, our tip at 9: the first block of a chain that leaves at 6 is %s; %zu still asked (0)",
               child_first ? "its child parked first" : "nothing parked", to_string(r.outcome), left);
        checkf(too_deep_records(idx) == 1 && idx.journal().alarms() == 0 && idx.deep_refused() == 1,
               "deepwantends: %s: %zu TooDeep records (1), %llu alarms (0)",
               child_first ? "its child parked first" : "nothing parked", too_deep_records(idx),
               static_cast<unsigned long long>(idx.journal().alarms()));
    }
}

// nextbestonly, at the index. The tip stands ten blocks inside the lag window, the verifier holds no key. A branch of
// two that ends level with the tip, its second block first: both judged, their own key alone. A rival of the tip: no
// other key. Our block on the tip: the next epoch's key after it.
static void test_next_key_for_the_best_tip() {
    const std::uint64_t tip = SEEDHASH_EPOCH_BLOCKS + 10;
    Rig f(tip);
    ChainIndex& idx = *f.idx;
    ModelVerifier fresh;
    LightVerifierPowSource<ModelVerifier> src(fresh);
    idx.pow_gate().set_source(src);
    const Hash own = genesis_row().id, next = f.main_ids[SEEDHASH_EPOCH_BLOCKS - 1];
    const Hash two_below = f.main_ids[static_cast<std::size_t>(tip) - 3];
    const std::vector<BlockEntry> br = build_branch(idx, two_below, tip - 2, 2, /*salt_base=*/97);
    want(idx, f.them, two_below, tip - 2, {id_of(br[0]), id_of(br[1])});
    const OfferResult child = idx.offer_block(&f.them, br[1], false);
    const OfferResult root = idx.offer_block(&f.them, br[0], false);
    checkf(child.outcome == OfferOutcome::ParkedOrphan && root.outcome == OfferOutcome::StoredAsAlt
               && idx.holds_verified(id_of(br[1])) && fresh.hashes == 2 && fresh.rekeys == 1
               && !fresh.seed_resident(next),
           "nextbestonly: a parked child of an alternative, then its parent: %llu hashes (2), %llu keys built (1), the "
           "next epoch's %d (0)", static_cast<unsigned long long>(fresh.hashes),
           static_cast<unsigned long long>(fresh.rekeys), fresh.seed_resident(next) ? 1 : 0);
    const Hash below_tip = f.main_ids[static_cast<std::size_t>(tip) - 2];
    const BlockEntry rival = build_branch(idx, below_tip, tip - 1, 1, /*salt_base=*/95)[0];
    const OfferResult alt = idx.offer_block(&f.them, rival, false);
    const std::uint64_t k1 = fresh.rekeys;
    const bool held1 = fresh.seed_resident(next);
    (void)idx.offer_block(nullptr, Rig::block_for(f.tip_id(), tip + 1, agc_at(idx, tip), 0, 0), /*own_mined=*/true);
    checkf(alt.outcome == OfferOutcome::StoredAsAlt && k1 == 1 && !held1 && f.tip_height() == tip + 1
               && fresh.rekeys == 2 && fresh.seed_resident(own) && fresh.seed_resident(next),
           "nextbestonly: a rival of the tip %s: %llu keys built (1), the next epoch's %d (0); a block on the tip: "
           "%llu (2)", to_string(alt.outcome), static_cast<unsigned long long>(k1), held1 ? 1 : 0,
           static_cast<unsigned long long>(fresh.rekeys));
}

// fencemasterrows. What the horizon changes on the default row count (2,048 rows): no key. A chain of 2,800 blocks has
// had two built, for the epochs of 0 and 2,048, and holds both. Blocks without a peer are judged as deep as their
// difficulty can be computed: 1,313 below the tip (735 rows under it) and no deeper; the deepest one names one of the
// two keys. From a peer the block 720 below is judged, the one 721 below is not.
static void test_fence_on_default_rows() {
    const std::uint64_t tip = 2800;
    Rig f(tip);
    ChainIndex& idx = *f.idx;
    const std::uint64_t keys0 = f.mv.rekeys;
    const std::uint64_t reach = ChainIndexOptions{}.row_retention - DIFFICULTY_BLOCKS_COUNT;
    const auto on = [&](std::uint64_t below, std::uint8_t salt) {
        const std::uint64_t h = tip - below;
        return build_branch(idx, f.main_ids[static_cast<std::size_t>(h - 1)], h, 1, salt)[0];
    };
    const std::uint64_t h0 = f.mv.hashes;
    const OfferResult c720 = idx.offer_block(nullptr, on(720, 91), false);
    const OfferResult c721 = idx.offer_block(nullptr, on(721, 91), false);
    const OfferResult deepest = idx.offer_block(nullptr, on(reach, 91), false);
    const std::uint64_t h1 = f.mv.hashes;
    const OfferResult deeper = idx.offer_block(nullptr, on(reach + 1, 91), false);
    checkf(keys0 == 2 && c720.outcome == OfferOutcome::StoredAsAlt && c721.outcome == OfferOutcome::StoredAsAlt
               && deepest.outcome == OfferOutcome::StoredAsAlt && h1 == h0 + 3 && f.mv.rekeys == keys0,
           "fencemasterrows: judged without a peer 720, 721 and %llu below the tip: %llu hashes (3), %llu keys (2)",
           static_cast<unsigned long long>(reach), static_cast<unsigned long long>(h1 - h0),
           static_cast<unsigned long long>(f.mv.rekeys));
    checkf(reach == 1313 && deeper.outcome == OfferOutcome::Rejected && f.mv.hashes == h1,
           "fencemasterrows: one deeper, %llu below: %s (%s)", static_cast<unsigned long long>(reach + 1),
           to_string(deeper.outcome), deeper.why.c_str());
    const OfferResult p720 = idx.offer_block(&f.them, on(720, 92), false);
    const std::uint64_t h2 = f.mv.hashes;
    const OfferResult p721 = idx.offer_block(&f.them, on(721, 92), false);
    checkf(p720.outcome == OfferOutcome::StoredAsAlt && h2 == h1 + 1 && p721.outcome == OfferOutcome::Rejected
               && f.mv.hashes == h2 && f.mv.rekeys == keys0 && idx.deep_refused() == 1,
           "fencemasterrows: from a peer 720 below %s, 721 below %s; %llu keys (2)", to_string(p720.outcome),
           to_string(p721.outcome), static_cast<unsigned long long>(f.mv.rekeys));
}

// S. THE MEDIAN WITH THE SEED: the memo over the index's rows answers, with the seed of a Monero parent P_r, the median of
// the 60 times ending at P_r: the number the branch view computes from the same rows.
// The numbers: 70 main blocks, so that a P_r below height 59 (no rule), at 59 (its 60th block is the genesis row) and above are
// all there. The blocks are 120 s apart: the median at height p is the middle of p - 30 and p - 29, GENESIS_TS + 120 p - 60 * 59.
// The branch of two stands on 66 with its times 3600 s back, which puts its first block at the time of height 37, just above the
// median its parent asks for (36.5): so its own times move the median of a P_r on it. Its work stays under the main chain's at 70.
static void test_median_with_seed() {
    namespace pbn = c2pool::xmr::pathb;
    constexpr std::uint64_t kWin = BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW, kTop = 70, kFork = 66;
    Rig g(kTop);
    ChainIndex& idx = *g.idx;
    pbn::PathbFollowerRows rows("/nonexistent/row_weights");  // told of no row: it keeps none, only the index's are read
    rows.bind(&idx);
    const pbn::FollowerBranchView view(rows);
    pbn::SeedMemo memo;
    const pbn::SeedRowsHold hold = pbn::index_seed_rows(idx, rows);
    const auto ask = [&](const Hash& p) {
        std::optional<pbn::SeedAnswer> a;
        hold([&](const pbn::ISeedRows& r) { a = memo.seed_of(r, p); });
        return a;
    };
    const auto reads = [&](const Hash& p, std::optional<std::uint64_t> m) {  // the branch view answers, and answers m
        std::optional<std::uint64_t> out;
        return pbn::timestamp_median_for_child(view, p, out).selected() && out == m;
    };
    // the median of the given times (a branch's) and of the main chain's under them, 60 in all
    const auto own = [&](std::vector<std::uint64_t> t, std::uint64_t from) {
        for (std::uint64_t h = from; t.size() < kWin; --h) t.push_back(GENESIS_TS + 120 * h);
        return std::optional<std::uint64_t>(median_of(std::move(t)));
    };
    const Hash g0 = genesis_row().id;
    std::size_t same = 0, with = 0;
    for (std::uint64_t h = 50; h <= kTop; ++h) {
        const Hash& p = g.main_ids[h - 1];
        const std::optional<std::uint64_t> due = h + 1 < kWin ? std::nullopt : own({}, h);
        const std::optional<pbn::SeedAnswer> a = ask(p);
        same += a && a->id == g0 && a->median60 == due && reads(p, due) ? 1 : 0;
        with += a && a->median60 ? 1 : 0;
    }
    // a parent that no median is due for is not counted as a seed without one
    checkf(same == kTop - 49 && with == kTop + 2 - kWin && memo.stats().no_median == 0,
           "medianwalk: main parents 50 .. 70: the median with the seed is the branch view's, none below 59 (%zu the same, "
           "%zu with one)", same, with);

    const std::vector<BlockEntry> side = build_branch(idx, g.main_ids[kFork - 1], kFork, 2, /*salt_base=*/61, /*ts_shift=*/-3600);
    const OfferResult o1 = idx.offer_block(&g.them, side[0], /*own_mined=*/false);
    const OfferResult o2 = idx.offer_block(&g.them, side[1], /*own_mined=*/false);
    const Hash b1 = id_of(side[0]), b2 = id_of(side[1]);
    const std::uint64_t t1 = GENESIS_TS + 120 * (kFork + 1) - 3600, t2 = t1 + 120;
    const std::optional<std::uint64_t> m1 = own({t1}, kFork), m2 = own({t2, t1}, kFork);
    const std::optional<pbn::SeedAnswer> a1 = ask(b1), a2 = ask(b2);
    checkf(o1.outcome == OfferOutcome::StoredAsAlt && o2.outcome == OfferOutcome::StoredAsAlt
                   && g.tip_id() == g.main_ids[kTop - 1] && m1 != m2 && m2 != own({}, kFork + 2) && reads(b1, m1) && reads(b2, m2),
           "medianwalk: set-up: a lighter branch of two on 66 is held (%s, %s), its medians its own", to_string(o1.outcome),
           to_string(o2.outcome));
    checkf(a1 && a2 && a1->id == g0 && a2->id == g0 && a1->median60 == m1 && a2->median60 == m2,
           "medianwalk: on a branch of two on 66: the median takes the branch's own times, then the main chain's from 66 down");

    // the branch's first block, the lighter one, leaves the alternative store: the branch view cannot read P_r's 60 times
    // any more, the memo answers what it read
    const pbn::SeedMemo::Stats s0 = memo.stats();
    idx.set_alt_verified_max_bytes(idx.alt_class_bytes().first - 1);  // one byte less than the two
    std::optional<std::uint64_t> none;
    const bool gone = !idx.held_row(b1) && idx.held_row(b2) && !pbn::timestamp_median_for_child(view, b2, none).selected();
    const std::optional<pbn::SeedAnswer> after = ask(b2), main68 = ask(g.main_ids[kFork + 1]);
    checkf(gone && after && after->id == g0 && after->median60 == m2 && memo.stats().hits == s0.hits + 2
                   && memo.stats().walks == s0.walks,
           "medianwalk: the row under P_r left the index: the branch view has no median, the memo answers the same one");
    checkf(main68 && main68->median60 == own({}, kFork + 2),
           "medianwalk: the memo keeps each P_r's own median: the main block at the same height has the main chain's");
}

// =============================================================================
// T. a new block is told (pathb_serve_wake.hpp, tell_new_blocks)
// =============================================================================
// The rig is section B's: Rig(8), eight blocks of its own from genesis, and a rival branch of two from height 7. Every
// block has the same work, so the branch wins with its second block. One peer: `synced` is our tip + 1 at or above the
// height the peer tells, which is one past its tip. The batch and the catch-up have three blocks each, the fewest with more
// than one before the last. The heights in the calls follow from these.
static void test_new_block_told() {
    namespace pbn = c2pool::xmr::pathb;
    using ull = unsigned long long;
    pbn::ServeWake wake;  // above the rig, so the index goes before it, as in the daemon
    std::uint64_t counted = 0;
    const auto told = [&] {  // since it was asked last
        const std::uint64_t n = wake.seen() - counted;
        counted += n;
        return n;
    };
    std::uint64_t told_before_own = 0;  // told when the sink put there before the wake's ran last
    std::size_t events_before_own = 0;  // and the chain events out by then

    Rig f(8);
    ChainIndex& idx = *f.idx;
    idx.subscribe_txs([&](const BlockTxEvent&) {
        told_before_own = wake.seen();
        events_before_own = f.log.events.size();
    });
    pbn::tell_new_blocks(idx, wake);
    const auto peer_at = [&](std::uint64_t tip, const Hash& id) {
        PeerSyncData d;
        d.current_height = tip + 1;
        d.top_id = id;
        d.top_version = REG_MAJOR;
        idx.on_peer_sync_data(f.them, d);
    };
    peer_at(8, f.main_ids[7]);
    checkf(idx.sync_state().synced && told() == 0, "told: set-up: synced with a peer at our tip, and nothing told yet");

    const std::vector<BlockEntry> rival = build_branch(idx, f.main_ids[6], 7, 2, /*salt_base=*/11);
    const OfferResult beside = idx.offer_block(&f.them, rival[0], /*own_mined=*/false);
    const std::uint64_t n_beside = told();
    checkf(beside.outcome == OfferOutcome::StoredAsAlt && n_beside == 0,
           "told: a block beside the chain is not told (%s, told %llu)", to_string(beside.outcome), static_cast<ull>(n_beside));
    const OfferResult over = idx.offer_block(&f.them, rival[1], /*own_mined=*/false);
    const std::uint64_t n_over = told();
    checkf(over.outcome == OfferOutcome::Reorged && n_over == 1,
           "told: a switch to a branch of two is told once, for its last block (%s, told %llu)", to_string(over.outcome),
           static_cast<ull>(n_over));
    checkf(told_before_own == 0 && events_before_own > 0,
           "told: after the chain's events and after the sinks put there before (told by then %llu, events out %zu)",
           static_cast<ull>(told_before_own), events_before_own);

    const std::vector<BlockEntry> batch = build_branch(idx, f.tip_id(), 9, 3, /*salt_base=*/21);
    idx.on_objects(f.them, std::vector<BlockEntry>(batch), {}, 13);
    const std::uint64_t n_batch = told();
    checkf(f.tip_height() == 12 && n_batch == 1,
           "told: three blocks in one answer are told once, for the last of them (tip %llu, told %llu)", static_cast<ull>(f.tip_height()),
           static_cast<ull>(n_batch));

    // the threads that connect a block beside the verify thread's
    const std::vector<BlockEntry> two = build_branch(idx, f.tip_id(), 12, 2, /*salt_base=*/31);
    OfferOutcome ctx = OfferOutcome::Rejected;
    std::thread([&] { ctx = idx.offer_block(nullptr, two[0], /*own_mined=*/false).outcome; }).join();
    const std::uint64_t n_ctx = told();
    checkf(ctx == OfferOutcome::Connected && n_ctx == 1,
           "told: a block that came with a pool peer's share, on that peer's thread, is told (%s, told %llu)", to_string(ctx),
           static_cast<ull>(n_ctx));
    bool own_ok = false;
    std::string why;
    std::thread([&] { own_ok = idx.submit_own_block(two[1], why); }).join();
    const std::uint64_t n_own = told();
    checkf(own_ok && n_own == 1, "told: a block of our own, on the thread that hands it in, is told (told %llu) %s",
           static_cast<ull>(n_own), why.c_str());

    // the peer stays on the block under our own one for the index's own bound: our fork is given up
    peer_at(13, id_of(two[0]));
    (void)idx.check_own_fork(0);
    const bool given_up = idx.check_own_fork(f.opts.own_fork_bound_ms);
    const std::uint64_t n_back = told();
    checkf(given_up && f.tip_height() == 13 && n_back == 0,
           "told: a tip that goes back, with no new block, is not told (given up %d, tip %llu, told %llu)", given_up ? 1 : 0,
           static_cast<ull>(f.tip_height()), static_cast<ull>(n_back));

    // three blocks behind the peer, and one after the other
    const std::vector<BlockEntry> late = build_branch(idx, f.tip_id(), 13, 3, /*salt_base=*/41);
    peer_at(16, id_of(late[2]));
    const bool behind = !idx.sync_state().synced;
    std::vector<std::uint64_t> n_late;
    for (const BlockEntry& e : late) {
        idx.on_new_block(f.them, BlockEntry(e), 17, /*fluffy=*/false);
        n_late.push_back(told());
    }
    checkf(behind && n_late[0] == 0 && n_late[1] == 0,
           "told: no block of a follower that catches up is told (behind %d; told %llu, %llu)", behind ? 1 : 0,
           static_cast<ull>(n_late[0]), static_cast<ull>(n_late[1]));
    checkf(idx.sync_state().synced && f.tip_height() == 16 && n_late[2] == 1,
           "told: the block that ends the catch-up is told (tip %llu, told %llu)", static_cast<ull>(f.tip_height()),
           static_cast<ull>(n_late[2]));

    // the conditions one by one, on the contracts' fake: an index gives some of these events only when two threads hand it
    // blocks at once. Its tip is a block at height 8; the older one is at 7
    pbn::ServeWake w;
    fakes::FakeChain c;
    node::ChainMainBlock row;
    row.height = 8;
    row.id = tag_id(8);
    c.rows.push_back(row);
    c.state.synced = true;
    pbn::tell_new_blocks(c, w);
    const auto raise = [&](BlockTxEvent::Kind kind, std::uint64_t height) {
        BlockTxEvent e;
        e.kind = kind;
        e.height = height;
        e.block_id = tag_id(height);
        const std::uint64_t before = w.seen();
        c.emit_tx(e);
        return w.seen() - before;
    };
    const std::uint64_t tip = raise(BlockTxEvent::Kind::Connected, 8), taken = raise(BlockTxEvent::Kind::Disconnected, 8),
                        older = raise(BlockTxEvent::Kind::Connected, 7);
    c.state.synced = false;
    const std::uint64_t unsynced = raise(BlockTxEvent::Kind::Connected, 8);
    c.state.synced = true;
    c.rows.clear();
    const std::uint64_t bare = raise(BlockTxEvent::Kind::Connected, 8);
    checkf(tip == 1, "told: a connected block that is the tip of a synced follower is told (%llu)", static_cast<ull>(tip));
    checkf(taken == 0, "told: a block taken back is not told, though it is the tip again by then (%llu)",
           static_cast<ull>(taken));
    checkf(older == 0 && bare == 0,
           "told: a block that is not the tip by then is not told, nor one where there is no tip (%llu, %llu)", static_cast<ull>(older),
           static_cast<ull>(bare));
    checkf(unsynced == 0, "told: the tip of a follower that is not synced is not told (%llu)", static_cast<ull>(unsynced));
}

// =============================================================================
// U. A SIDE ROW BEFORE A SAVE: a branch of two beside the chain is recorded, its first block leaves the index, and no save
// ran in between. The rows give that block as a kept one, so the seed walk and the window of the block above it are whole.
// The numbers: the window of a Monero parent reads the weights of the block CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW below it.
// The rig makes its blocks 1 .. 8 before it can have a sink, so 9 is the lowest row told, and the parent asked for, the
// branch's second block, stands at 9 + 60. The fork two blocks below it, the main chain's end two blocks above it and the
// branch's times, 3600 s back, are section S's: the branch has a part in its own median, and less work than the main chain.
// The rows are kept from the parent's height to the tip in the save's part, which leaves the branch's first block below.
// =============================================================================
static void test_side_row_before_a_save() {
    namespace fs = std::filesystem;
    namespace pbn = c2pool::xmr::pathb;
    const fs::path dir = fs::temp_directory_path() / ("xmr_reorg_follow_kat_side_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    Rig g(8);
    ChainIndex& idx = *g.idx;
    const std::uint64_t first = g.main_ids.size() + 1, upper = first + pbn::CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW,
                        fork = upper - 2, top = upper + 2;
    pbn::PathbFollowerRows rows((dir / "row_weights").string());
    rows.bind(&idx);
    idx.subscribe_rows([&rows](const ConsensusState& st, const ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); });
    bool grown = true;
    for (std::uint64_t h = first; h <= top; ++h) {
        const OfferResult r =
            idx.offer_block(nullptr, Rig::block_for(g.main_ids.back(), h, agc_at(idx, h - 1), 0, 0), /*own_mined=*/true);
        grown = grown && r.outcome == OfferOutcome::Connected;
        g.main_ids.push_back(r.id);
    }
    const std::vector<BlockEntry> side = build_branch(idx, g.main_ids[fork - 1], fork, 2, /*salt_base=*/61, /*ts_shift=*/-3600);
    const Hash b1 = id_of(side[0]), b2 = id_of(side[1]);
    const OfferResult o1 = idx.offer_block(&g.them, side[0], /*own_mined=*/false);
    const OfferResult o2 = idx.offer_block(&g.them, side[1], /*own_mined=*/false);
    const bool told = rows.weights(b1).has_value() && rows.weights(b2).has_value();
    idx.set_alt_verified_max_bytes(idx.alt_class_bytes().first - 1);  // one byte less than the two: the lighter one goes
    checkf(grown && g.tip_height() == top && o1.outcome == OfferOutcome::StoredAsAlt && o2.outcome == OfferOutcome::StoredAsAlt
                   && told && !idx.held_row(b1) && idx.held_row(b2),
           "siderow: set-up: a branch of two beside the chain is held and recorded (%s, %s; %d), then its first block leaves the "
           "index", to_string(o1.outcome), to_string(o2.outcome), told ? 1 : 0);

    const std::optional<pbn::BranchBlock> row = rows.block(b1);
    checkf(row && row->height == fork + 1 && row->prev_id == g.main_ids[fork - 1],
           "siderow: a recorded block that has left the index before any save is given as a kept row (%d)", row ? 1 : 0);

    const std::uint64_t t1 = GENESIS_TS + 120 * (fork + 1) - 3600;
    std::vector<std::uint64_t> times{t1 + 120, t1};  // the branch's own, then the main chain's from the fork down
    for (std::uint64_t h = fork; times.size() < BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW; --h) times.push_back(GENESIS_TS + 120 * h);
    const std::uint64_t due = median_of(std::move(times));
    pbn::SeedMemo memo;  // a new one: it has read nothing while the branch was held
    std::optional<pbn::SeedAnswer> seed;
    pbn::index_seed_rows(idx, rows)([&](const pbn::ISeedRows& r) { seed = memo.seed_of(r, b2); });
    checkf(seed && seed->id == genesis_row().id && seed->median60 == due,
           "siderow: the seed walk of the block above it goes through it, to the seed and the median of the branch (%d)", seed ? 1 : 0);

    const pbn::FollowerBranchView view(rows);
    pbn::WindowInputs in;
    std::optional<std::uint64_t> median;
    const bool window = view.window_inputs(b2, REG_MAJOR, in).selected();
    const bool timed = pbn::timestamp_median_for_child(view, b2, median).selected();
    checkf(window && in.a_t == g.main_ids[first - 1] && in.tip_height == upper + 1 && timed && median == due,
           "siderow: the window of the block above it is read through it, down to the weights at %llu (window %d, times %d)",
           static_cast<unsigned long long>(first), window ? 1 : 0, timed ? 1 : 0);

    // the save's part: what is kept from its record on goes by the same bound as what a save keeps
    const auto kept = [&](std::uint64_t from, std::uint64_t to) {  // main-chain rows, each asked for at its own height
        std::size_t n = 0;
        for (std::uint64_t h = from; h <= to; ++h) n += rows.kept_row(g.main_ids[h - 1], h) ? 1 : 0;
        return n;
    };
    const std::size_t before = kept(first, top);
    rows.set_alt_keep(top - upper);
    std::string why;
    const bool saved = rows.save(why);
    const std::size_t low = kept(first, upper - 1), high = kept(upper, top);
    checkf(saved && before == top - first + 1 && low == 0 && high == top - upper + 1 && !rows.kept_row(b1, fork + 1)
                   && !rows.weights(b1) && rows.kept_row(b2, upper),
           "siderow: a save drops the rows further below the tip than it keeps and leaves the others (before %zu; then %zu below, "
           "%zu above; %s)", before, low, high, why.c_str());
    fs::remove_all(dir);
}

int main() {
    test_young_window();
    test_follow_after_race_loss();
    test_resumed_rows();
    test_walk_to_fork();
    test_bounds();
    test_branch_and_apply_agree();
    test_checkpoint_above_tip();
    test_alt_rows();
    test_alt_rows_out_of_order();
    test_alt_rows_restart();
    test_resume_reorg_below();
    test_kept_cap();
    test_pool_rows();
    test_kept_blobs();
    test_alt_classes();
    test_alt_bytes_lower_only();
    test_rows_saver();
    test_rows_save_without_an_index();
    test_rows_before_a_snapshot();
    test_rows_missing();
    test_held_not_judged();
    test_deep_unjudged();
    test_deep_want_ends();
    test_next_key_for_the_best_tip();
    test_fence_on_default_rows();
    test_median_with_seed();
    test_new_block_told();
    test_side_row_before_a_save();

    std::printf("xmr_native_reorg_follow_kat: %d checks, %d failures\n", g_checks, g_fail);
    return g_fail == 0 ? 0 : 1;
}
