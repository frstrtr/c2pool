// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ---------------------------------------------------------------------------
// src/impl/xmr/native/test/xmr_chain_index_kat.cpp
//
// The C2c chain index: fork choice, bounded journaled reorgs, the proof-of-work
// gate, burial for the v37 section 3 clock, the serving reads, and snapshot
// resume -- pinned where it can be pinned against a real chain, and pushed into
// the corners real chain data never reaches.
//
//   A. WIRE (K9)      -- RESPONSE_CHAIN_ENTRY validation mirrors monerod's own
//                        drop conditions, and every hint field in the wire types
//                        is provably ignored by the fork choice.
//   B. ROWS           -- the height index: contiguity, retention, the id map, the
//                        seed anchors that outlive their rows, and the window
//                        reconstruction a fork point needs.
//   C. POW GATE       -- the seam and its adapter, driven by a model verifier:
//                        Accept / BelowTarget / SeedMissing / VerifierDown, one
//                        re-key per epoch, and a branch-local seed at an edge;
//                        the block's own key alone before its hash, the next
//                        epoch's after an accepted block on the best tip.
//   D. FORK CHOICE    -- the decision table: strictly-greater switches, equal
//                        keeps first-seen, equal with our own block switches
//                        (D-14 PREFER-OWN), less never switches.
//   E. CHAIN (stagenet) -- 600 consecutive stagenet heights driven THROUGH the
//                        index: every block's difficulty and cumulative
//                        difficulty equal monerod's for that height, and the
//                        emission lands on monerod's get_coinbase_tx_sum total.
//                        This is the fork-choice input pinned to the daemon.
//   F. REORG (K5)     -- a heavier branch is adopted; the events are Orphan per
//                        dropped block then ONE Reorg; the five windows return to
//                        the values they had; a branch that fails consensus
//                        half-way restores the exact chain we were on; below the
//                        anchor, below a checkpoint and beyond the horizon are
//                        refused, journaled, and alarmed.
//   G. BURIAL         -- the section 3 clock's five answers, including the two
//                        that a bare depth would flatten: below the anchor is
//                        pinned-buried, an orphan is not "depth 0".
//   H. SNAPSHOT       -- save/restore round trip, resume without re-verifying
//                        proof of work, a tampered snapshot refused, and a reorg
//                        still possible after the resume.
//   I. SERVING        -- our_sync_data, locator, find_supplement, have_block.
//   J. MIRROR         -- the long-term weight mirror equals the consensus
//                        state's own window at every height (what makes a
//                        snapshot below the tip exact).
//   K. NEAR-TIP       -- a bodiless push resolved when its parent connects is
//                        listed for a bodies fetch and is not peeled by a failed
//                        switch; a held parent keeps its children's edges; a
//                        block that waits for its bodies is hashed once; a held
//                        block is judged again while its proof of work is
//                        unchecked, beyond the horizon and when its parent
//                        comes again; a parent asked for again that the horizon
//                        turns away is asked for no more.
//   L. ROWS FLOOR     -- the rows a consumer still needs stay over the count,
//                        in the store, in the index and across a snapshot; the
//                        floor goes up only; an image with more rows than its
//                        floor explains is refused; an index without such a
//                        consumer keeps the count.
//   M. FINAL HEIGHT   -- the oldest row the count alone would hold, whatever a
//                        floor keeps under it: it does not sink with the tip; a
//                        switch and an own fork given up reach down to it and
//                        not below it.
//
// The blocks are built here, byte by byte, in monerod's block format: that is
// what lets the test drive REAL stagenet header values (timestamps, versions,
// difficulties) through the real parse, identity, weight and reward code rather
// than around it. Block WEIGHTS are the synthetic blocks' own -- the long-term
// weight recursion against monerod's weights is C2a's KAT, and duplicating it
// here would pin nothing new.
// ---------------------------------------------------------------------------

#include <algorithm>
#include <array>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

#include "impl/xmr/native/chain/xmr_chain_index.hpp"
#include "impl/xmr/native/chain/xmr_fork_choice.hpp"
#include "impl/xmr/native/chain/xmr_pow_gate.hpp"
#include "impl/xmr/native/chain/xmr_row_store.hpp"
#include "impl/xmr/native/contracts/fakes/fake_fetcher.hpp"
#include "xmr_c2a_golden.hpp"

using namespace c2pool::xmr::native;
namespace G = c2pool::xmr::native::golden_c2a;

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

// A deterministic stand-in id for a height whose real id the goldens do not
// carry. Only used for blocks BELOW the replay (the seeded tip and the seed
// anchors); every block the test connects gets its real computed id.
static Hash fake_id(std::uint64_t tag) {
    Hash h{};
    for (std::size_t i = 0; i < 8; ++i) h[i] = static_cast<std::uint8_t>((tag >> (8 * i)) & 0xff);
    h[31] = 0xa5;
    return h;
}

// =============================================================================
// building a block
// =============================================================================
static void put_varint(std::vector<std::uint8_t>& o, std::uint64_t v) {
    blob_write_varint(o, v);
}

// A structurally real Monero block with one coinbase output and no
// transactions: version 2 miner_tx, txin_gen carrying the height, a tagged-key
// output, tx_extra, and the RCT null byte. `salt` differentiates siblings at the
// same height without touching any consensus field.
static BlockEntry make_block(std::uint8_t major, std::uint8_t minor, std::uint64_t timestamp,
                             const Hash& prev, std::uint32_t nonce, std::uint64_t height,
                             std::uint64_t reward, std::uint8_t salt = 0) {
    std::vector<std::uint8_t> b;
    put_varint(b, major);
    put_varint(b, minor);
    put_varint(b, timestamp);
    b.insert(b.end(), prev.begin(), prev.end());
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<std::uint8_t>((nonce >> (8 * i)) & 0xff));

    // miner_tx
    put_varint(b, 2);                       // version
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

static std::vector<std::uint8_t> hashing_blob_of(const BlockEntry& e) {
    EvaluatedBlock ev;
    std::string    why;
    if (evaluate_block(e, ev, why) != EvalStatus::Ok) return {};
    return ev.input.identity.hashing_blob;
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
// a model RandomX verifier, shaped exactly like c2pool::xmr::LightVerifier
// =============================================================================
class ModelVerifier {
public:
    enum class VerifyStatus { Accept, BelowTarget, SeedNotResident, NotInitialized };

    bool prefetch_epoch(const Hash& current, const std::optional<Hash>& next) {
        if (down_) return false;
        if (refuse_new_next && next && !seed_resident(*next)) return false;
        ++rekeys;
        cur_ = current;
        nxt_ = next;
        return true;
    }

    bool seed_resident(const Hash& s) const {
        if (cur_ && *cur_ == s) return true;
        return nxt_ && *nxt_ == s;
    }

    VerifyStatus verify(const std::uint8_t* blob, std::size_t len, const Hash& seed,
                        std::uint64_t, std::uint64_t, std::uint8_t out[32]) {
        if (down_) return VerifyStatus::NotInitialized;
        if (!seed_resident(seed)) return VerifyStatus::SeedNotResident;
        ++hashes;
        for (int i = 0; i < 32; ++i) out[i] = static_cast<std::uint8_t>(i);
        seeds_used.push_back(seed);
        for (const std::vector<std::uint8_t>& b : below)
            if (b.size() == len && std::equal(b.begin(), b.end(), blob)) return VerifyStatus::BelowTarget;
        return fail_next_ ? VerifyStatus::BelowTarget : VerifyStatus::Accept;
    }

    std::vector<std::vector<std::uint8_t>> below;   // hashing blobs whose proof of work is below target
    bool refuse_new_next = false;                   // the build of a next key that is not held fails

    void fail_next(bool v) { fail_next_ = v; }
    void set_down(bool v)  { down_ = v; }

    std::uint64_t     rekeys = 0;
    std::uint64_t     hashes = 0;
    std::vector<Hash> seeds_used;

private:
    std::optional<Hash> cur_, nxt_;
    bool fail_next_ = false;
    bool down_      = false;
};

// A source under direct test control, for the paths a model verifier reaches
// only awkwardly.
class ScriptedPowSource final : public IPowSource {
public:
    bool prefetch(const Hash&, const std::optional<Hash>&) override {
        ++prefetches;
        return !prefetch_fails;
    }
    bool seed_resident(const Hash&) const override { return resident; }
    PowVerdict verify(const std::uint8_t*, std::size_t, const Hash&, const U128&,
                      Hash&) override {
        ++verifies;
        return verdict;
    }
    RandomXMode mode() const override { return RandomXMode::LightInterpreter; }

    PowVerdict    verdict        = PowVerdict::Accept;
    bool          resident       = true;
    bool          prefetch_fails = false;
    std::uint64_t prefetches     = 0;
    std::uint64_t verifies       = 0;
};

// =============================================================================
// stagenet goldens -> seeds
// =============================================================================
static const G::GoldenHeader& header_at(std::uint64_t h) {
    const std::size_t i = static_cast<std::size_t>(h - G::HEADERS_FIRST_HEIGHT);
    return G::HEADERS[i];
}

static std::vector<std::uint64_t> long_term_seed() {
    std::vector<std::uint64_t> v;
    v.reserve(static_cast<std::size_t>(G::LT_WINDOW_SIZE));
    for (std::size_t i = 0; i < G::LT_SEED_HEAD_COUNT; ++i) v.push_back(G::LT_SEED_HEAD[i]);
    for (std::size_t i = 0; i < G::LT_SEED_TAIL_RUNS_COUNT; ++i)
        for (std::uint64_t k = 0; k < G::LT_SEED_TAIL_RUNS[i].count; ++k)
            v.push_back(G::LT_SEED_TAIL_RUNS[i].value);
    return v;
}

static std::vector<std::uint64_t> short_term_seed() {
    std::vector<std::uint64_t> v;
    for (std::uint64_t h = G::TEST_FIRST - CRYPTONOTE_REWARD_BLOCKS_WINDOW; h < G::TEST_FIRST; ++h)
        v.push_back(header_at(h).block_weight);
    return v;
}

static std::vector<std::uint64_t> timestamp_seed() {
    std::vector<std::uint64_t> v;
    for (std::uint64_t h = G::TEST_FIRST - BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW; h < G::TEST_FIRST; ++h)
        v.push_back(header_at(h).timestamp);
    return v;
}

static std::vector<DifficultyRow> difficulty_seed() {
    std::vector<DifficultyRow> v;
    for (std::uint64_t h = G::TEST_FIRST - DIFFICULTY_BLOCKS_COUNT; h < G::TEST_FIRST; ++h) {
        const G::GoldenHeader& r = header_at(h);
        v.push_back(DifficultyRow{r.timestamp,
                                  u128_of(r.cumulative_difficulty_lo, r.cumulative_difficulty_hi)});
    }
    return v;
}

static ChainRow stagenet_seed_row() {
    const G::GoldenHeader& p = header_at(G::TEST_FIRST - 1);
    ChainRow row;
    row.height                = p.height;
    row.id                    = fake_id(p.height);
    row.prev_id               = fake_id(p.height - 1);
    row.timestamp             = p.timestamp;
    row.major_version         = p.major_version;
    row.minor_version         = p.minor_version;
    row.block_weight          = p.block_weight;
    row.long_term_weight      = p.long_term_weight;
    row.difficulty            = u128_of(p.difficulty_lo, p.difficulty_hi);
    row.cumulative_difficulty = u128_of(p.cumulative_difficulty_lo, p.cumulative_difficulty_hi);
    row.already_generated_coins = G::AGC_BEFORE_FIRST;
    row.pow_verified          = true;
    return row;
}

// The two RandomX epoch heights the replay reaches back to. The lower one is
// below the replay and is supplied the way an anchor bundle supplies it; the
// upper one is INSIDE the replay, so the index learns it from the block itself
// and the rollover is a real one.
static std::vector<std::pair<std::uint64_t, Hash>> stagenet_seed_ids() {
    std::vector<std::pair<std::uint64_t, Hash>> v;
    const std::uint64_t e0 = rx_seedheight(G::TEST_FIRST);
    v.push_back({e0, fake_id(e0)});
    return v;
}

static void seed_stagenet(ChainIndex& idx) {
    idx.seed_direct(stagenet_seed_row(), difficulty_seed(), short_term_seed(),
                    long_term_seed(), timestamp_seed(), stagenet_seed_ids());
}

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

static PeerRef peer(std::uint64_t id) {
    PeerRef p;
    p.peer_id = id;
    p.addr    = "10.0.0." + std::to_string(id) + ":38080";
    return p;
}

// =============================================================================
// A. wire validation (K9)
// =============================================================================
static void test_wire_validation() {
    ScriptedPowSource pow;
    ChainIndexOptions o;
    o.net = XmrNet::Stagenet;
    ChainIndex idx(o, pow);
    seed_stagenet(idx);

    fakes::FakeFetcher fetcher;
    idx.set_fetcher(&fetcher);

    const Hash known = stagenet_seed_row().id;
    const PeerRef p  = peer(1);

    auto entry_with = [&](std::vector<Hash> ids, std::uint64_t start, std::uint64_t total,
                          std::vector<std::uint64_t> weights) {
        ChainEntry e;
        e.ids                  = std::move(ids);
        e.start_height         = start;
        e.total_height         = total;
        e.weights_claimed_hint = std::move(weights);
        return e;
    };

    // 1. Empty id list: monerod drops the peer.
    idx.on_chain_entry(p, entry_with({}, 100, 200, {}));
    checkf(idx.chain_entries_refused() == 1, "wire: empty chain entry was not refused");
    checkf(!fetcher.penalties.empty()
           && fetcher.penalties.back().fault == PeerFault::BadChainEntry,
           "wire: empty chain entry did not fault the peer");

    // 2. More ids than monerod ever sends.
    std::vector<Hash> huge(MAX_CHAIN_ENTRY_IDS + 1, known);
    idx.on_chain_entry(p, entry_with(huge, 0, MAX_CHAIN_ENTRY_IDS + 10, {}));
    checkf(idx.chain_entries_refused() == 2, "wire: oversized chain entry was not refused");

    // 3. start/total that cannot hold the ids (handle_response_chain_entry's
    //    arithmetic check, which is what stops a peer from claiming a span past
    //    the end of its own chain).
    idx.on_chain_entry(p, entry_with({known, fake_id(9), fake_id(10)},
                                     /*start=*/G::TEST_FIRST - 1, /*total=*/2, {}));
    checkf(idx.chain_entries_refused() == 3, "wire: impossible start/total was not refused");

    // 4. A weights array of the wrong length.
    idx.on_chain_entry(p, entry_with({known, fake_id(9)}, G::TEST_FIRST - 1,
                                     G::TEST_FIRST + 10, {1, 2, 3}));
    checkf(idx.chain_entries_refused() == 4, "wire: mismatched weight hints were not refused");

    // 5. A splice point we do not know: monerod's find_blockchain_supplement
    //    guarantees ids[0] is ours, so a peer that breaks it is not talking
    //    about our chain.
    idx.on_chain_entry(p, entry_with({fake_id(777), fake_id(778)}, 10, 1000, {}));
    checkf(idx.chain_entries_refused() == 5, "wire: unknown splice point was not refused");

    // 6. A well-formed entry is accepted, and what we do not have becomes the
    //    want list the sync driver fetches from (refetch_wanted()). The index
    //    itself puts nothing on the wire: a whole entry sent as one span was
    //    the mainnet catch-up livelock (nothing connects until all ~21 chunks
    //    of a 2048-id span are in, and a peer drop loses all of it).
    std::vector<Hash> ids{known};
    for (std::uint64_t i = 0; i < 250; ++i) ids.push_back(fake_id(1000 + i));
    idx.on_chain_entry(p, entry_with(ids, G::TEST_FIRST - 1, G::TEST_FIRST + 400, {}));
    checkf(idx.chain_entries_accepted() == 1, "wire: a well-formed chain entry was refused");
    checkf(idx.refetch_wanted().size() == 250,
           "wire: expected 250 wanted ids, got %zu", idx.refetch_wanted().size());
    checkf(fetcher.object_requests.empty(),
           "wire: the index put %zu objects requests on the wire itself",
           fetcher.object_requests.size());
    checkf(idx.sync_state().chain_entries == 1, "wire: SyncState does not count the entry");

    // 7. THE FETCH WINDOW: of a 2000-id entry only the part within half the alt
    //    pool above our tip is handed out, in order -- fetching further ahead
    //    than the pool can hold only feeds its eviction.
    std::vector<Hash> big{known};
    for (std::uint64_t i = 0; i < 2000; ++i) big.push_back(fake_id(5000 + i));
    idx.on_chain_entry(p, entry_with(big, G::TEST_FIRST - 1, G::TEST_FIRST + 4000, {}));
    const std::vector<Hash> win = idx.refetch_wanted();
    checkf(win.size() == o.alt_max_blocks / 2,
           "wire: a 2000-id entry hands out %zu ids, expected the %zu-id window",
           win.size(), o.alt_max_blocks / 2);
    checkf(!win.empty() && win.front() == big[1], "wire: the window does not start at the tip");
}

// =============================================================================
// B. the height index
// =============================================================================
static void test_row_store() {
    RowStore rs;
    rs.set_retention(8);

    ChainRow r;
    r.height = 100;
    r.id     = fake_id(100);
    checkf(rs.push(r, false, Hash{}), "rows: first push refused");

    ChainRow bad = r;
    bad.height = 102;
    bad.id     = fake_id(102);
    checkf(!rs.push(bad, false, Hash{}), "rows: a hole in the heights was accepted");

    for (std::uint64_t h = 101; h <= 120; ++h) {
        ChainRow n;
        n.height = h;
        n.id     = fake_id(h);
        n.timestamp = 1000 + h;
        n.cumulative_difficulty = u128_of(h * 10, 0);
        rs.push(n, false, Hash{});
    }
    checkf(rs.size() == 8, "rows: retention not honoured (%zu)", rs.size());
    checkf(rs.tip_height() == 120 && rs.oldest_height() == 113, "rows: wrong retained span");
    checkf(!rs.contains(fake_id(112)), "rows: a trimmed id is still in the map");
    checkf(rs.contains(fake_id(113)), "rows: a retained id is missing from the map");
    checkf(rs.by_height(120) && rs.by_height(120)->row.id == fake_id(120), "rows: by_height wrong");
    checkf(rs.height_of(fake_id(115)).value_or(0) == 115, "rows: height_of wrong");

    RowRecord popped;
    checkf(rs.pop(popped) && popped.row.height == 120, "rows: pop did not return the tip");
    checkf(!rs.contains(fake_id(120)), "rows: a popped id is still in the map");

    // Seed anchors outlive their rows; a rollback removes them.
    RowStore ep;
    ep.set_retention(4);
    for (std::uint64_t h = SEEDHASH_EPOCH_BLOCKS - 1; h <= SEEDHASH_EPOCH_BLOCKS + 6; ++h) {
        ChainRow n;
        n.height = h;
        n.id     = fake_id(h);
        ep.push(n, false, Hash{});
    }
    checkf(ep.id_at_epoch_height(SEEDHASH_EPOCH_BLOCKS).has_value(),
           "rows: the epoch id did not survive its row being trimmed");
    checkf(!ep.remember_seed_anchor(SEEDHASH_EPOCH_BLOCKS + 1, fake_id(1)),
           "rows: a non-epoch height was accepted as a seed anchor");

    // The window a fork point needs, spanning the pre-window and the rows.
    RowStore w;
    w.set_retention(64);
    std::vector<DifficultyRow> pre;
    for (std::uint64_t i = 0; i < DIFFICULTY_BLOCKS_COUNT; ++i)
        pre.push_back(DifficultyRow{5000 + i, u128_of(i, 0)});
    w.seed_pre_window(1000, pre);          // heights 266..1000
    for (std::uint64_t h = 1001; h <= 1010; ++h) {
        ChainRow n;
        n.height = h;
        n.id     = fake_id(h);
        n.timestamp = 9000 + h;
        n.cumulative_difficulty = u128_of(10000 + h, 0);
        w.push(n, false, Hash{});
    }
    std::vector<DifficultyRow> out;
    checkf(w.difficulty_window_ending_at(1005, DIFFICULTY_BLOCKS_COUNT, out),
           "rows: the window spanning the pre-window was not assembled");
    checkf(out.size() == DIFFICULTY_BLOCKS_COUNT, "rows: assembled window is the wrong length");
    checkf(out.back().timestamp == 9000 + 1005, "rows: assembled window ends at the wrong height");
    checkf(!w.difficulty_window_ending_at(1005, DIFFICULTY_BLOCKS_COUNT + 400, out),
           "rows: a window reaching past the pre-window was invented");
}

// =============================================================================
// C. the proof-of-work gate
// =============================================================================
static void test_pow_gate() {
    // The adapter over a LightVerifier-shaped verifier, exercised through the
    // very code the RandomX component will instantiate.
    ModelVerifier mv;
    LightVerifierPowSource<ModelVerifier> src(mv);

    std::map<std::uint64_t, Hash> seeds;
    seeds[0]                        = fake_id(0);
    seeds[SEEDHASH_EPOCH_BLOCKS]    = fake_id(SEEDHASH_EPOCH_BLOCKS);
    seeds[SEEDHASH_EPOCH_BLOCKS * 2] = fake_id(SEEDHASH_EPOCH_BLOCKS * 2);

    PowGate gate(src, [&](std::uint64_t h, const Hash&) -> std::optional<Hash> {
        const auto it = seeds.find(h);
        if (it == seeds.end()) return std::nullopt;
        return it->second;
    });

    const std::vector<std::uint8_t> blob(76, 0x11);
    const U128 d = u128_of(1000, 0);

    PowGate::Result r = gate.check(1, fake_id(1), blob, d);
    checkf(r.verdict == PowVerdict::Accept, "pow: first check did not accept (%s)",
           to_string(r.verdict));
    checkf(r.rekeyed, "pow: the first check should have paid for a key");
    checkf(mv.rekeys == 1, "pow: unexpected re-key count %llu",
           static_cast<unsigned long long>(mv.rekeys));

    // Every height inside the epoch reuses the resident cache.
    for (std::uint64_t h = 2; h < SEEDHASH_EPOCH_BLOCKS; ++h)
        gate.check(h, fake_id(h), blob, d);
    checkf(mv.rekeys == 1, "pow: re-keyed inside an epoch (%llu)",
           static_cast<unsigned long long>(mv.rekeys));

    // Crossing into the next epoch costs exactly one more.
    const std::uint64_t past_edge = SEEDHASH_EPOCH_BLOCKS + SEEDHASH_EPOCH_LAG + 2;
    r = gate.check(past_edge, fake_id(past_edge), blob, d);
    checkf(r.verdict == PowVerdict::Accept, "pow: rollover check failed");
    checkf(mv.rekeys == 2, "pow: a rollover cost %llu re-keys, expected 2",
           static_cast<unsigned long long>(mv.rekeys));
    checkf(r.seed == fake_id(SEEDHASH_EPOCH_BLOCKS),
           "pow: the wrong epoch key was used after the rollover");

    // A seed we cannot resolve is a retry, not a rejection and not a ban.
    const std::uint64_t far = SEEDHASH_EPOCH_BLOCKS * 9;
    r = gate.check(far, fake_id(far), blob, d);
    checkf(r.verdict == PowVerdict::SeedMissing, "pow: an unresolvable seed was not SeedMissing");
    checkf(!pow_verdict_is_peer_fault(r.verdict), "pow: SeedMissing must not be a peer fault");
    checkf(!pow_verdict_is_verified(r.verdict), "pow: SeedMissing must not count as verified");

    // A hash that misses the target is the one fault worth a ban.
    mv.fail_next(true);
    r = gate.check(3, fake_id(3), blob, d);
    checkf(r.verdict == PowVerdict::BelowTarget, "pow: a failing hash was not BelowTarget");
    checkf(pow_verdict_is_peer_fault(r.verdict), "pow: BelowTarget must be a peer fault");
    mv.fail_next(false);

    // A verifier that cannot run says so instead of pretending.
    mv.set_down(true);
    r = gate.check(SEEDHASH_EPOCH_BLOCKS * 3 + 100, fake_id(1), blob, d);
    checkf(r.verdict == PowVerdict::VerifierDown || r.verdict == PowVerdict::SeedMissing,
           "pow: a dead verifier produced %s", to_string(r.verdict));
    mv.set_down(false);

    // The explicitly-off source never claims a check it did not do.
    NoPowSource none;
    Hash out{};
    checkf(none.verify(blob.data(), blob.size(), fake_id(1), d, out) == PowVerdict::Skipped,
           "pow: the disabled source did not report Skipped");
    checkf(!pow_verdict_is_verified(PowVerdict::Skipped),
           "pow: Skipped must never count as verified");
    checkf(std::string(to_string(VerificationLevel::L4PrunedAuthenticated))
               == "L4-pruned-authenticated",
           "pow: the pinned level is not L4");
}

// Which key the gate builds, and when. A height inside the lag window (the next epoch's key block is on the chain), two
// seeds: S0 of the running epoch, S1 of the next. (1) nextafteraccept: a block below its target has its own key built,
// not the next one; an accepted block has the next one built after it, once. (2) nextbestonly: an accepted block that
// does not stand on the best tip has no next key built; the next one on the tip has. (3) nextfails: the next key's
// build fails: the block stays accepted, and the build is asked again. (4) nextkeykept: both keys held, a branch with a
// seed of its own: its key is built and the next epoch's stays.
static void test_gate_keys() {
    const Hash S0 = fake_id(0), S1 = fake_id(SEEDHASH_EPOCH_BLOCKS), own = fake_id(990), branch = fake_id(77);
    const PowGate::SeedLookup lookup = [&](std::uint64_t h, const Hash& parent) -> std::optional<Hash> {
        if (h == 0) return parent == branch ? own : S0;
        return h == SEEDHASH_EPOCH_BLOCKS ? std::optional<Hash>(S1) : std::nullopt;
    };
    const std::uint64_t h = SEEDHASH_EPOCH_BLOCKS + 10;
    const std::vector<std::uint8_t> blob(76, 0x11);
    const U128 d = u128_of(1000, 0);
    const Hash on = fake_id(5);
    {
        ModelVerifier mv;
        LightVerifierPowSource<ModelVerifier> src(mv);
        PowGate gate(src, lookup);
        mv.fail_next(true);
        const PowGate::Result bad = gate.check(h, on, blob, d);
        checkf(bad.verdict == PowVerdict::BelowTarget && mv.rekeys == 1 && mv.seed_resident(S0)
                   && !mv.seed_resident(S1),
               "nextafteraccept: a block below its target: %s, %llu keys built (1, its own), the next epoch's %d (0)",
               to_string(bad.verdict), static_cast<unsigned long long>(mv.rekeys), mv.seed_resident(S1) ? 1 : 0);
        mv.fail_next(false);
        const PowGate::Result good = gate.check(h, on, blob, d);
        const PowGate::Result more = gate.check(h, on, blob, d);
        checkf(good.verdict == PowVerdict::Accept && good.rekeyed && !more.rekeyed && mv.rekeys == 2
                   && gate.rekeys() == 2 && mv.seed_resident(S0) && mv.seed_resident(S1),
               "nextafteraccept: an accepted block, then another: %llu keys built (2), the next epoch's %d (1)",
               static_cast<unsigned long long>(mv.rekeys), mv.seed_resident(S1) ? 1 : 0);

        const PowGate::Result br = gate.check(h, branch, blob, d, /*extends_best=*/false);
        checkf(br.verdict == PowVerdict::Accept && mv.rekeys == 3 && mv.seed_resident(own) && mv.seed_resident(S1),
               "nextkeykept: a branch with a seed of its own: %llu keys built (3), the next epoch's still held %d (1)",
               static_cast<unsigned long long>(mv.rekeys), mv.seed_resident(S1) ? 1 : 0);
    }
    {
        ModelVerifier mv;
        LightVerifierPowSource<ModelVerifier> src(mv);
        PowGate gate(src, lookup);
        const PowGate::Result alt = gate.check(h, on, blob, d, /*extends_best=*/false);
        const std::uint64_t after_alt = mv.rekeys;
        const PowGate::Result tip = gate.check(h, on, blob, d, /*extends_best=*/true);
        checkf(alt.verdict == PowVerdict::Accept && tip.verdict == PowVerdict::Accept && after_alt == 1
                   && mv.rekeys == 2 && mv.seed_resident(S1),
               "nextbestonly: keys built after an accepted alternative %llu (1), after a block on the tip %llu (2)",
               static_cast<unsigned long long>(after_alt), static_cast<unsigned long long>(mv.rekeys));
    }
    {
        ModelVerifier mv;
        LightVerifierPowSource<ModelVerifier> src(mv);
        PowGate gate(src, lookup);
        mv.refuse_new_next = true;
        const PowGate::Result r1 = gate.check(h, on, blob, d);
        const bool held1 = mv.seed_resident(S1);
        const std::uint64_t counted1 = gate.rekeys();
        mv.refuse_new_next = false;
        const PowGate::Result r2 = gate.check(h, on, blob, d);
        checkf(r1.verdict == PowVerdict::Accept && !held1 && counted1 == 1,
               "nextfails: the next key's build failed: the block is %s (Accept), %llu re-keys counted (1)",
               to_string(r1.verdict), static_cast<unsigned long long>(counted1));
        checkf(r2.verdict == PowVerdict::Accept && mv.seed_resident(S1) && gate.rekeys() == 2,
               "nextfails: the next block asked for it again: held %d (1), %llu re-keys counted (2)",
               mv.seed_resident(S1) ? 1 : 0, static_cast<unsigned long long>(gate.rekeys()));
    }
}

// =============================================================================
// D. the fork-choice decision table
// =============================================================================
static void test_fork_choice_table() {
    BranchTip best;
    best.cumulative_difficulty = u128_of(1000, 0);
    best.height = 10;
    best.first_seen_seq = 1;

    BranchTip more = best;
    more.cumulative_difficulty = u128_of(1001, 0);
    more.first_seen_seq = 2;
    checkf(fork_choice(best, more).action == ForkAction::Switch,
           "fork: strictly more work did not switch");

    BranchTip less = best;
    less.cumulative_difficulty = u128_of(999, 0);
    checkf(fork_choice(best, less).action == ForkAction::Keep,
           "fork: less work switched");

    BranchTip equal = best;
    equal.first_seen_seq = 5;
    checkf(fork_choice(best, equal).action == ForkAction::Keep,
           "fork: equal work switched away from first-seen");

    BranchTip equal_own = equal;
    equal_own.own_mined = true;
    checkf(fork_choice(best, equal_own).action == ForkAction::Switch,
           "fork: D-14 prefer-own did not switch at equal work");
    checkf(fork_choice(best, equal_own, TieBreak::FirstSeen).action == ForkAction::Keep,
           "fork: first-seen mode still preferred our own block");

    // Prefer-own never overrides work: a heavier stranger beats our own block.
    BranchTip ours = best;
    ours.own_mined = true;
    BranchTip heavier_stranger = best;
    heavier_stranger.cumulative_difficulty = u128_of(1002, 0);
    checkf(fork_choice(ours, heavier_stranger).action == ForkAction::Switch,
           "fork: prefer-own outweighed real work");

    // The 128-bit boundary: a carry into the high word must compare as more.
    BranchTip low;
    low.cumulative_difficulty  = u128_of(0xffffffffffffffffull, 0);
    BranchTip high;
    high.cumulative_difficulty = u128_of(0, 1);
    checkf(fork_choice(low, high).action == ForkAction::Switch,
           "fork: the 128-bit comparison lost a carry");
}

// =============================================================================
// E. 600 stagenet heights through the index
// =============================================================================
struct ReplayResult {
    Hash          tip_id{};
    std::uint64_t tip_height = 0;
    std::vector<Hash> ids;    // index i == height TEST_FIRST + i
};

static ReplayResult replay_stagenet(ChainIndex& idx, std::uint64_t count) {
    ReplayResult out;
    Hash prev = stagenet_seed_row().id;
    const PeerRef p = peer(7);

    for (std::uint64_t i = 0; i < count; ++i) {
        const std::uint64_t h = G::TEST_FIRST + i;
        const G::GoldenHeader& hdr = header_at(h);
        const std::uint64_t reward = idx.view().state().expected_base_reward();
        BlockEntry e = make_block(hdr.major_version, hdr.minor_version, hdr.timestamp,
                                  prev, static_cast<std::uint32_t>(i), h, reward);
        const OfferResult r = idx.offer_block(&p, e, /*own_mined=*/false);
        if (r.outcome != OfferOutcome::Connected) {
            checkf(false, "replay: height %llu did not connect (%s: %s)",
                   static_cast<unsigned long long>(h), to_string(r.outcome), r.why.c_str());
            break;
        }
        prev = r.id;
        out.ids.push_back(r.id);

        const auto row = idx.by_height(h);
        if (!row) { checkf(false, "replay: height %llu is not in the index", (unsigned long long)h); break; }
        checkf(u128_eq(row->difficulty, u128_of(hdr.difficulty_lo, hdr.difficulty_hi)),
               "replay: height %llu difficulty %llu != monerod %llu",
               static_cast<unsigned long long>(h),
               static_cast<unsigned long long>(row->difficulty.lo),
               static_cast<unsigned long long>(hdr.difficulty_lo));
    }
    out.tip_id     = prev;
    out.tip_height = G::TEST_FIRST + count - 1;
    return out;
}

static void test_stagenet_replay() {
    ModelVerifier mv;
    LightVerifierPowSource<ModelVerifier> src(mv);
    ChainIndexOptions o;
    o.net           = XmrNet::Stagenet;
    o.require_pow   = true;
    ChainIndex idx(o, src);
    seed_stagenet(idx);

    EventLog log;
    log.attach(idx);

    const ReplayResult rr = replay_stagenet(idx, G::TEST_COUNT);

    // The tip, and monerod's own cumulative difficulty at it.
    const auto tip = idx.tip();
    checkf(tip.has_value() && tip->height == G::TEST_LAST,
           "replay: tip is %llu, expected %llu",
           static_cast<unsigned long long>(tip ? tip->height : 0),
           static_cast<unsigned long long>(G::TEST_LAST));
    const G::GoldenHeader& last = header_at(G::TEST_LAST);
    const auto last_row = idx.by_height(G::TEST_LAST);
    checkf(last_row.has_value(), "replay: the last height is missing");

    // Cumulative difficulty is THE fork-choice input, so it is checked at every
    // height, not only at the end.
    for (std::uint64_t h = G::TEST_FIRST; h <= G::TEST_LAST; ++h) {
        const auto row = idx.by_height(h);
        if (!row) { checkf(false, "replay: height %llu missing", (unsigned long long)h); break; }
    }
    const auto state_tip = idx.view().state().tip();
    checkf(state_tip
           && u128_eq(state_tip->cumulative_difficulty,
                      u128_of(last.cumulative_difficulty_lo, last.cumulative_difficulty_hi)),
           "replay: final cumulative difficulty does not match monerod");

    // The emission walked exactly from one get_coinbase_tx_sum value to the
    // other: 600 tail-emission blocks, no fees, nothing lost or invented.
    checkf(idx.view().state().already_generated_coins() == G::AGC_AFTER_LAST,
           "replay: already_generated_coins %llu != monerod %llu",
           static_cast<unsigned long long>(idx.view().state().already_generated_coins()),
           static_cast<unsigned long long>(G::AGC_AFTER_LAST));

    // Every block was verified, so the settlement frontier is the tip.
    checkf(idx.verified_frontier() == G::TEST_LAST,
           "replay: verified frontier %llu != tip",
           static_cast<unsigned long long>(idx.verified_frontier()));
    checkf(idx.pow_gate().verified() == G::TEST_COUNT,
           "replay: %llu proofs verified, expected %llu",
           static_cast<unsigned long long>(idx.pow_gate().verified()),
           static_cast<unsigned long long>(G::TEST_COUNT));

    // One re-key at the start and one at the epoch rollover inside the range.
    const std::uint64_t edges =
        (rx_seedheight(G::TEST_LAST) != rx_seedheight(G::TEST_FIRST)) ? 1 : 0;
    checkf(idx.pow_gate().rekeys() == 1 + edges,
           "replay: %llu re-keys over 600 blocks with %llu epoch edge(s)",
           static_cast<unsigned long long>(idx.pow_gate().rekeys()),
           static_cast<unsigned long long>(edges));

    // One Extend per block, no reorgs.
    checkf(log.count(node::MainchainEventKind::Extend) == G::TEST_COUNT,
           "replay: %zu Extend events for %llu blocks",
           log.count(node::MainchainEventKind::Extend),
           static_cast<unsigned long long>(G::TEST_COUNT));
    checkf(log.count(node::MainchainEventKind::Reorg) == 0, "replay: an unexpected reorg");

    // The mirror that makes a snapshot below the tip exact.
    checkf(idx.long_window_mirror() == idx.view().state().weights().long_window().values(),
           "replay: the long-term weight mirror drifted from the consensus window");

    // The seed anchor inside the range was learned from the block itself.
    const std::uint64_t inner_epoch = rx_seedheight(G::TEST_LAST);
    if (inner_epoch >= G::TEST_FIRST && inner_epoch <= G::TEST_LAST) {
        const auto seed = idx.seed_hash_for_height(G::TEST_LAST);
        const auto row  = idx.by_height(inner_epoch);
        checkf(seed && row && *seed == row->id,
               "replay: the seed for the tip is not the id of its epoch block");
    }

    (void)rr;
}

// =============================================================================
// F. reorg
// =============================================================================
// Drives a fresh index to a short chain, then offers a competing branch.
struct Fixture {
    ModelVerifier mv;
    LightVerifierPowSource<ModelVerifier> src{mv};
    ChainIndexOptions opts;
    ChainIndex*  idx = nullptr;
    EventLog     log;
    fakes::FakeFetcher fetcher;
    std::vector<Hash> main_ids;
    std::vector<std::uint64_t> main_ts;
    Hash seed_tip{};

    explicit Fixture(std::uint64_t n_main = 6, std::uint64_t max_reorg = 720, std::size_t alt_max_blocks = 0,
                     std::size_t row_retention = 0, std::optional<std::uint64_t> rows_floor = std::nullopt) {
        opts.net             = XmrNet::Stagenet;
        opts.max_reorg_depth = max_reorg;
        if (alt_max_blocks) opts.alt_max_blocks = alt_max_blocks;
        if (row_retention) opts.row_retention = row_retention;
        opts.rows_floor = rows_floor;
        idx = new ChainIndex(opts, src);
        seed_stagenet(*idx);
        idx->set_fetcher(&fetcher);
        log.attach(*idx);
        seed_tip = stagenet_seed_row().id;
        Hash prev = seed_tip;
        for (std::uint64_t i = 0; i < n_main; ++i) {
            const std::uint64_t h = G::TEST_FIRST + i;
            const G::GoldenHeader& hdr = header_at(h);
            const std::uint64_t reward = idx->view().state().expected_base_reward();
            BlockEntry e = make_block(hdr.major_version, hdr.minor_version, hdr.timestamp, prev,
                                      static_cast<std::uint32_t>(i), h, reward, /*salt=*/0);
            const OfferResult r = idx->offer_block(&peer_, e, false);
            checkf(r.outcome == OfferOutcome::Connected, "fixture: main block %llu: %s",
                   static_cast<unsigned long long>(h), r.why.c_str());
            prev = r.id;
            main_ids.push_back(r.id);
            main_ts.push_back(hdr.timestamp);
        }
        log.clear();
    }

    ~Fixture() { delete idx; }

    PeerRef peer_ = peer(3);

    // A competing block on top of `prev` at `height`, with a timestamp taken
    // from the real chain so the 60-block median rule is satisfied the same way
    // the main chain satisfies it.
    BlockEntry sibling(const Hash& prev, std::uint64_t height, std::uint8_t salt,
                       std::uint64_t reward, std::int64_t ts_shift = 0) {
        const G::GoldenHeader& hdr = header_at(height);
        return make_block(hdr.major_version, hdr.minor_version,
                          static_cast<std::uint64_t>(static_cast<std::int64_t>(hdr.timestamp)
                                                     + ts_shift),
                          prev, static_cast<std::uint32_t>(height * 7 + salt), height, reward, salt);
    }
};

static void test_reorg_switch() {
    Fixture f(6);
    ChainIndex& idx = *f.idx;

    const std::uint64_t fork_height = G::TEST_FIRST + 2;      // fork off the row BELOW this
    const Hash fork_parent = f.main_ids[1];                   // height TEST_FIRST+1

    // Build a branch of four blocks off TEST_FIRST+1, i.e. two blocks longer
    // than the four that sit above the fork point on the main chain. More
    // blocks at a comparable difficulty means strictly more cumulative work.
    Hash prev = fork_parent;
    std::vector<Hash> alt_ids;
    for (std::uint64_t i = 0; i < 6; ++i) {
        const std::uint64_t h = fork_height + i;
        // The reward the branch must pay is the reward AT THAT POINT ON THE
        // BRANCH; on this chain the tail emission makes it constant, which is
        // what lets the branch be built without rolling the state back first.
        const std::uint64_t reward = idx.view().state().expected_base_reward();
        BlockEntry e = f.sibling(prev, h, static_cast<std::uint8_t>(1 + i), reward);
        const OfferResult r = idx.offer_block(&f.peer_, e, false);
        prev = id_of(e);
        alt_ids.push_back(prev);
        if (i < 3) {
            checkf(r.outcome == OfferOutcome::StoredAsAlt,
                   "reorg: branch block %llu became %s, expected StoredAsAlt",
                   static_cast<unsigned long long>(h), to_string(r.outcome));
        }
    }

    const auto tip = idx.tip();
    checkf(tip && tip->id == alt_ids.back(),
           "reorg: the heavier branch was not adopted (tip height %llu)",
           static_cast<unsigned long long>(tip ? tip->height : 0));
    checkf(tip && tip->height == fork_height + 5, "reorg: adopted tip is at the wrong height");

    // Events: one Orphan per dropped block, exactly one Reorg, and no Extend
    // for the blocks that were merely re-applied.
    checkf(f.log.count(node::MainchainEventKind::Orphan) == 4,
           "reorg: %zu Orphan events, expected 4",
           f.log.count(node::MainchainEventKind::Orphan));
    checkf(f.log.count(node::MainchainEventKind::Reorg) == 1,
           "reorg: %zu Reorg events, expected 1", f.log.count(node::MainchainEventKind::Reorg));
    for (const auto& e : f.log.events)
        if (e.kind == node::MainchainEventKind::Reorg)
            checkf(e.depth == 4, "reorg: Reorg reported depth %llu, expected 4",
                   static_cast<unsigned long long>(e.depth));

    // The dropped blocks are no longer on the best chain, and the index says so
    // in the way the settlement clock reads it.
    for (std::size_t i = 2; i < f.main_ids.size(); ++i) {
        checkf(!idx.is_on_best_chain(f.main_ids[i]), "reorg: a dropped block is still best-chain");
        const Burial b = idx.burial_of(f.main_ids[i]);
        checkf(b.status == BurialStatus::Orphaned,
               "reorg: a dropped block reports %s, expected Orphaned", to_string(b.status));
    }

    // The journal recorded the switch, closed.
    checkf(idx.journal().committed() == 1, "reorg: the journal did not commit one switch");
    checkf(idx.journal().deepest() == 4, "reorg: the journal recorded the wrong depth");
    checkf(idx.journal().open_records().empty(), "reorg: a journal record was left open");
    const ReorgRecord& jr = idx.journal().records().back();
    checkf(jr.phase == ReorgPhase::Committed, "reorg: journal phase is %s", to_string(jr.phase));
    // The switch fires the moment the branch is heavier -- at its fifth block --
    // so the journal records five blocks in, and the sixth simply extended the
    // new tip afterwards through the ordinary fast path.
    checkf(jr.disconnected.size() == 4 && jr.connected.size() == 5,
           "reorg: the journal recorded %zu out and %zu in", jr.disconnected.size(),
           jr.connected.size());

    // And the windows really moved: the template the index would serve is the
    // one the NEW branch implies.
    const auto ti = idx.template_inputs();
    if (ti) checkf(ti->prev_id == alt_ids.back(), "reorg: the template still points at the old tip");
}

static void test_reorg_equal_work_and_prefer_own() {
    // Equal work keeps what we have.
    {
        Fixture f(3);
        ChainIndex& idx = *f.idx;
        const std::uint64_t h = G::TEST_FIRST + 2;
        const std::uint64_t reward = idx.view().state().expected_base_reward();
        BlockEntry rival = f.sibling(f.main_ids[1], h, 9, reward);
        const OfferResult r = idx.offer_block(&f.peer_, rival, /*own_mined=*/false);
        checkf(r.outcome == OfferOutcome::StoredAsAlt,
               "tie: an equal-work rival was %s", to_string(r.outcome));
        checkf(idx.tip() && idx.tip()->id == f.main_ids.back(),
               "tie: an equal-work rival displaced the first-seen tip");
        checkf(idx.journal().committed() == 0, "tie: an equal-work rival caused a switch");
    }
    // Equal work, but the rival is ours: D-14 prefers it.
    {
        Fixture f(3);
        ChainIndex& idx = *f.idx;
        const std::uint64_t h = G::TEST_FIRST + 2;
        const std::uint64_t reward = idx.view().state().expected_base_reward();
        BlockEntry ours = f.sibling(f.main_ids[1], h, 11, reward);
        const Hash ours_id = id_of(ours);
        std::string why;
        const bool ok = idx.submit_own_block(ours, why);
        checkf(ok, "prefer-own: our own block was refused: %s", why.c_str());
        checkf(idx.tip() && idx.tip()->id == ours_id,
               "prefer-own: our own equal-work block was not adopted");
        checkf(idx.journal().committed() == 1, "prefer-own: no switch was journaled");
    }
}

static void test_reorg_refusals() {
    // Below the anchor: the anchor is the seeded tip, so a branch that forks
    // beneath it is history we will not reopen.
    {
        Fixture f(3);
        ChainIndex& idx = *f.idx;
        const std::uint64_t reward = idx.view().state().expected_base_reward();
        // A block whose parent is the anchor's own parent: not in the index at
        // all, and nobody asked for it, so it is refused with no strike rather
        // than judged -- the correct refusal for something we cannot even place.
        BlockEntry e = f.sibling(stagenet_seed_row().prev_id, G::TEST_FIRST - 1, 5, reward);
        const OfferResult r = idx.offer_block(&f.peer_, e, false);
        checkf(r.outcome == OfferOutcome::Rejected && !r.peer_fault && !idx.have_block(id_of(e)),
               "refusal: a pre-anchor block was %s", to_string(r.outcome));
        checkf(idx.tip()->height == G::TEST_FIRST + 2, "refusal: the tip moved");
    }
    // Beyond the bounded horizon: a branch that came without a peer (the relay proved its blocks) is judged and reaches
    // the switch, which refuses it, journals it and alarms.
    {
        Fixture f(6, /*max_reorg=*/2);
        ChainIndex& idx = *f.idx;
        Hash prev = f.main_ids[1];
        for (std::uint64_t i = 0; i < 6; ++i) {
            const std::uint64_t h = G::TEST_FIRST + 2 + i;
            const std::uint64_t reward = idx.view().state().expected_base_reward();
            BlockEntry e = f.sibling(prev, h, static_cast<std::uint8_t>(20 + i), reward);
            idx.offer_block(nullptr, e, false);
            prev = id_of(e);
        }
        checkf(idx.tip() && idx.tip()->id == f.main_ids.back(),
               "horizon: a reorg deeper than the horizon was performed");
        bool alarmed = false;
        for (const ReorgRecord& r : idx.journal().records())
            if (r.refusal == ReorgRefusal::TooDeep) alarmed = true;
        checkf(alarmed, "horizon: no TooDeep refusal was journaled");
        checkf(idx.journal().alarms() > 0, "horizon: a refused deep reorg did not alarm");
        checkf(reorg_refusal_is_alarm(ReorgRefusal::TooDeep),
               "horizon: TooDeep is not classified as an alarm");
    }
}

static void test_reorg_rollback_is_exact() {
    Fixture f(4);
    ChainIndex& idx = *f.idx;

    // Record everything about the chain we are on.
    const auto before_tip   = idx.tip();
    const auto before_tpl   = idx.view().state().template_inputs_partial();
    const std::uint64_t before_agc = idx.view().state().already_generated_coins();
    const auto before_lt    = idx.view().state().weights().long_window().values();
    const std::uint64_t before_frontier = idx.verified_frontier();

    // A branch of three blocks off TEST_FIRST+0, heavy enough to win, whose LAST
    // block pays a coinbase the reward rule refuses. It passes the pool's
    // admission (structure, identity, work) and fails only when the switch tries
    // to connect it -- exactly the case that must leave no trace.
    //
    // The branch is OFFERED YOUNGEST FIRST (named by a chain entry first), so
    // every block but the first parks as an orphan and the whole branch
    // resolves at once when its root lands.
    // That is what makes the switch attempt the full five blocks in one go --
    // including the invalid one -- instead of adopting the valid prefix first
    // and then merely refusing to extend it.
    Hash prev = f.main_ids[0];
    std::vector<BlockEntry> alt_entries;
    for (std::uint64_t i = 0; i < 5; ++i) {
        const std::uint64_t h = G::TEST_FIRST + 1 + i;
        std::uint64_t reward = idx.view().state().expected_base_reward();
        if (i == 4) reward += 1;    // one piconero too many
        BlockEntry e = f.sibling(prev, h, static_cast<std::uint8_t>(40 + i), reward);
        prev = id_of(e);
        alt_entries.push_back(std::move(e));
    }
    {   // the chain request named the branch: its blocks may wait without proven work
        std::vector<Hash> ids;
        for (const BlockEntry& e : alt_entries) ids.push_back(id_of(e));
        want(idx, f.peer_, f.main_ids[0], G::TEST_FIRST, ids);
    }
    for (std::size_t i = alt_entries.size(); i-- > 0; )
        idx.offer_block(&f.peer_, alt_entries[i], false);

    const auto after_tip = idx.tip();
    checkf(after_tip && before_tip && after_tip->id == before_tip->id,
           "rollback: the failed switch changed the tip");
    checkf(idx.view().state().already_generated_coins() == before_agc,
           "rollback: emission was not restored");
    checkf(idx.view().state().weights().long_window().values() == before_lt,
           "rollback: the long-term weight window was not restored");
    checkf(idx.verified_frontier() == before_frontier,
           "rollback: the verified frontier was not restored");
    const auto after_tpl = idx.view().state().template_inputs_partial();
    checkf(u128_eq(after_tpl.difficulty, before_tpl.difficulty)
               && after_tpl.median_weight == before_tpl.median_weight
               && after_tpl.median_timestamp == before_tpl.median_timestamp
               && after_tpl.already_generated_coins == before_tpl.already_generated_coins,
           "rollback: the template inputs did not return to their values");
    checkf(idx.long_window_mirror() == idx.view().state().weights().long_window().values(),
           "rollback: the long-term mirror drifted from the state");

    // Nothing was announced: a reorg that did not happen must not be reported.
    checkf(f.log.count(node::MainchainEventKind::Reorg) == 0,
           "rollback: a Reorg event escaped from a failed switch");
    checkf(f.log.count(node::MainchainEventKind::Orphan) == 0,
           "rollback: an Orphan event escaped from a failed switch");

    // It was journaled as rolled back, with the reason.
    checkf(idx.journal().rolled_back() == 1,
           "rollback: %llu rolled-back records, expected 1",
           static_cast<unsigned long long>(idx.journal().rolled_back()));
    checkf(idx.journal().open_records().empty(), "rollback: a journal record was left open");

    // And the offending branch was charged to the peer that proposed it.
    bool faulted = false;
    for (const auto& p : f.fetcher.penalties)
        if (p.fault == PeerFault::BadData) faulted = true;
    checkf(faulted, "rollback: the peer that proposed an invalid branch was not faulted");
}

// context_target's seed around an epoch height, on real rows. The best chain
// ends three rows above the epoch height inside the recorded range, so every
// branch built below stays an alternative. Each case asks for the block 65
// above that epoch height, whose seed height it is, with the recorded headers
// above its anchor as the steps.
static void test_context_target_seed() {
    const std::uint64_t e1     = rx_seedheight(G::TEST_LAST);     // the epoch height inside the range
    const std::uint64_t judged = e1 + SEEDHASH_EPOCH_LAG + 1;      // the judged height
    Fixture f(e1 - G::TEST_FIRST + 4);                             // rows up to e1 + 3
    ChainIndex& idx = *f.idx;
    const auto row_at = [&](std::uint64_t h) { return f.main_ids[static_cast<std::size_t>(h - G::TEST_FIRST)]; };
    checkf(e1 > G::TEST_FIRST + 2 && rx_seedheight(judged) == e1 && idx.tip() && idx.tip()->height == e1 + 3
               && idx.tip()->id == row_at(e1 + 3),
           "ctx seed: fixture: the best chain does not end three rows above the epoch height");

    // An alternative block at `h` on `prev`, held verified.
    const std::uint64_t reward = idx.view().state().expected_base_reward();
    const auto alt_on = [&](const Hash& prev, std::uint64_t h, std::uint8_t salt) {
        const BlockEntry e = f.sibling(prev, h, salt, reward);
        const Hash id = id_of(e);
        const OfferResult r = idx.offer_block(&f.peer_, e, false);
        checkf(r.outcome == OfferOutcome::StoredAsAlt && idx.holds_verified(id) && !idx.is_on_best_chain(id),
               "ctx seed: fixture: the branch block at %llu was %s",
               static_cast<unsigned long long>(h), to_string(r.outcome));
        return id;
    };

    // context_target at `anchor` (height `a`); the steps are the recorded
    // headers from a + 1 up to the judged block's parent.
    struct Answer {
        bool          ok     = false;
        std::size_t   steps  = 0;
        std::uint64_t height = 0;
        Hash          seed{};
        std::string   why;
    };
    const auto ask = [&](const Hash& anchor, std::uint64_t a) {
        std::vector<std::pair<std::uint64_t, U128>> steps;
        for (std::uint64_t h = a + 1; h < judged; ++h) {
            const G::GoldenHeader& r = header_at(h);
            steps.push_back({r.timestamp, u128_of(r.difficulty_lo, r.difficulty_hi)});
        }
        Answer out;
        U128   d{};
        out.steps = steps.size();
        out.ok = idx.context_target(anchor, steps, header_at(judged).major_version, d, out.seed, out.height,
                                    out.why);
        return out;
    };
    const std::string above = "the RandomX seed height is above the anchor block";

    {   // a best-chain anchor below the tip, one below the epoch height; the row at the epoch height is above it
        const Answer a = ask(row_at(e1 - 1), e1 - 1);
        checkf(a.steps == 65 && !a.ok && a.why == above,
               "ctx seed: a best-chain anchor one below the epoch height answered %d \"%s\" (%zu steps)",
               a.ok ? 1 : 0, a.why.c_str(), a.steps);
    }
    {   // an alternative anchor one below the epoch height, on the row two below it
        const Hash b = alt_on(row_at(e1 - 2), e1 - 1, 61);
        const Answer a = ask(b, e1 - 1);
        checkf(a.steps == 65 && !a.ok && a.why == above,
               "ctx seed: an alternative anchor one below the epoch height answered %d \"%s\" (%zu steps)",
               a.ok ? 1 : 0, a.why.c_str(), a.steps);
    }
    {   // an alternative branch with its own block at the epoch height (on the row one below it); the anchor its top
        const Hash b0 = alt_on(row_at(e1 - 1), e1, 62);
        const Hash b1 = alt_on(b0, e1 + 1, 63);
        const Answer a = ask(b1, e1 + 1);
        checkf(a.steps == 63 && a.ok && a.height == judged && a.seed == b0 && a.seed != row_at(e1),
               "ctx seed: an alternative branch with its own block at the epoch height did not answer that block "
               "(%d \"%s\", %zu steps)",
               a.ok ? 1 : 0, a.why.c_str(), a.steps);
    }
    {   // an alternative anchor above the epoch height, on the row one above it
        const Hash b = alt_on(row_at(e1 + 1), e1 + 2, 64);
        const Answer a = ask(b, e1 + 2);
        checkf(a.steps == 62 && a.ok && a.height == judged && a.seed == row_at(e1),
               "ctx seed: an alternative anchor above the epoch height did not answer the best chain's row at it "
               "(%d \"%s\", %zu steps)",
               a.ok ? 1 : 0, a.why.c_str(), a.steps);
    }
}

// The two RandomX seed tables: the state view's (its seed ids, then its rows) and the row store's (its seed anchors,
// then its rows). After a boot, after connects across an epoch height, after a reorg across it and after a snapshot
// restore they answer alike for a height whose seed height it is, and the template inputs carry that answer where
// they answer; with the rows across the epoch height gone and none connected again (an own fork abandoned), both
// answer none. A boot whose seed list holds, at the tip's own epoch height, an id that is not the tip's leaves the two
// DIFFERENT there: the view keeps the tip's id, the row store the list's (the index's own end past the anchor loader).
static void test_seed_tables() {
    const std::uint64_t e1     = rx_seedheight(G::TEST_LAST);     // the epoch height inside the range
    const std::uint64_t judged = e1 + SEEDHASH_EPOCH_LAG + 1;      // a height whose seed height is e1
    const std::uint64_t e0     = rx_seedheight(G::TEST_FIRST);    // the boot's seed list's epoch height
    const auto agree = [](const ChainIndex& idx, std::uint64_t h) {
        return idx.view().seed_hash_for_height(h) == idx.seed_hash_for_height(h);
    };
    const auto template_carries = [](const ChainIndex& idx) {
        const auto ti = idx.template_inputs();
        if (!ti) return true;
        const std::optional<Hash> s = idx.seed_hash_for_height(ti->height);
        return s.has_value() && ti->seed_hash == *s;
    };

    {   // after the boot
        Fixture f0(0);
        checkf(agree(*f0.idx, G::TEST_FIRST) && f0.idx->seed_hash_for_height(G::TEST_FIRST).has_value()
                   && agree(*f0.idx, judged) && template_carries(*f0.idx),
               "seed tables: after the boot the view's by-height seed and the row store's differ");
    }
    {   // connects across the epoch height, a reorg across it, a snapshot restore
        Fixture f(e1 - G::TEST_FIRST + 4);                             // rows up to e1 + 3
        ChainIndex& idx = *f.idx;
        const auto row_at = [&](std::uint64_t h) { return f.main_ids[static_cast<std::size_t>(h - G::TEST_FIRST)]; };
        checkf(e1 > G::TEST_FIRST + 2 && rx_seedheight(judged) == e1 && idx.tip() && idx.tip()->height == e1 + 3,
               "seed tables: fixture: the best chain does not end three rows above the epoch height");
        checkf(agree(idx, judged) && idx.seed_hash_for_height(judged) == std::optional<Hash>(row_at(e1))
                   && template_carries(idx),
               "seed tables: after connects across the epoch height the view's by-height seed and the row store's "
               "differ");

        // a heavier branch from the row below the epoch height: six blocks over the best chain's four
        Hash prev = row_at(e1 - 1);
        std::vector<Hash> alt;
        for (std::uint64_t i = 0; i < 6; ++i) {
            const std::uint64_t reward = idx.view().state().expected_base_reward();
            const BlockEntry e = f.sibling(prev, e1 + i, static_cast<std::uint8_t>(1 + i), reward);
            (void)idx.offer_block(&f.peer_, e, false);
            prev = id_of(e);
            alt.push_back(prev);
        }
        checkf(idx.tip() && idx.tip()->id == alt.back(),
               "seed tables: the heavier branch across the epoch height was not adopted");
        checkf(agree(idx, judged) && idx.seed_hash_for_height(judged) == std::optional<Hash>(alt.front())
                   && template_carries(idx),
               "seed tables: after a reorg across the epoch height the view's by-height seed and the row store's "
               "differ");

        // a snapshot of that chain, restored into a fresh index
        std::vector<std::uint8_t> snap;
        std::string why;
        checkf(idx.save_snapshot(snap, why), "seed tables: snapshot save failed: %s", why.c_str());
        ModelVerifier mv2;
        LightVerifierPowSource<ModelVerifier> src2(mv2);
        ChainIndex restored(f.opts, src2);
        checkf(restored.load_snapshot(snap, why), "seed tables: snapshot load failed: %s", why.c_str());
        checkf(agree(restored, judged) && restored.seed_hash_for_height(judged) == std::optional<Hash>(alt.front())
                   && template_carries(restored),
               "seed tables: after a snapshot restore the view's by-height seed and the row store's differ");
    }
    {   // own blocks across the epoch height, then the own fork abandoned with nothing connected in its place
        Fixture g(e1 - G::TEST_FIRST);                                 // rows up to e1 - 1
        ChainIndex& idx = *g.idx;
        Hash prev = g.main_ids.back();
        bool own_ok = true;
        for (std::uint64_t h = e1; h <= e1 + 1; ++h) {
            const G::GoldenHeader& hdr = header_at(h);
            const std::uint64_t reward = idx.view().state().expected_base_reward();
            const BlockEntry e = make_block(hdr.major_version, hdr.minor_version, hdr.timestamp, prev,
                                            static_cast<std::uint32_t>(h - G::TEST_FIRST), h, reward, /*salt=*/0);
            std::string why;
            own_ok = own_ok && idx.submit_own_block(e, why);
            prev = id_of(e);
        }
        checkf(own_ok && idx.tip() && idx.tip()->height == e1 + 1 && agree(idx, judged)
                   && idx.seed_hash_for_height(judged).has_value() && template_carries(idx),
               "seed tables: after own blocks across the epoch height the view's by-height seed and the row store's "
               "differ");
        idx.on_peer_gone(g.peer_);                      // a peer left: the own-fork guard may act
        (void)idx.check_own_fork(0);                    // the guard starts timing the own fork
        const bool abandoned = idx.check_own_fork(g.opts.own_fork_bound_ms);
        checkf(abandoned && idx.tip() && idx.tip()->height == e1 - 1 && !idx.view().seed_hash_for_height(judged)
                   && !idx.seed_hash_for_height(judged) && template_carries(idx),
               "seed tables: with the rows across the epoch height gone and none connected again, a by-height seed "
               "still answers");
    }
    {   // a boot whose seed list holds, at the tip's own epoch height, an id that is not the tip's: the seed row moved
        // to the epoch height the list names, with IK's own boot windows and list
        ChainRow tip = stagenet_seed_row();
        tip.height = e0;
        const std::vector<std::pair<std::uint64_t, Hash>> seeds = stagenet_seed_ids();
        const auto differ = [&](const ChainIndex& idx) {
            const std::optional<Hash> v = idx.view().seed_hash_for_height(G::TEST_FIRST);
            const std::optional<Hash> r = idx.seed_hash_for_height(G::TEST_FIRST);
            return v && r && *v == tip.id && *r == fake_id(e0) && *v != *r;
        };
        ChainIndexOptions o;
        o.net = XmrNet::Stagenet;
        ModelVerifier mv1;
        LightVerifierPowSource<ModelVerifier> src1(mv1);
        ChainIndex direct(o, src1);
        direct.seed_direct(tip, difficulty_seed(), short_term_seed(), long_term_seed(), timestamp_seed(), seeds);
        checkf(tip.id != fake_id(e0) && differ(direct),
               "seed tables: a seed_direct boot with another id at the tip's epoch height: the view does not keep the "
               "tip's id there while the row store keeps the list's");
        AnchorBundle b;
        b.network                 = to_string(XmrNet::Stagenet);
        b.height                  = tip.height;
        b.id                      = tip.id;
        b.prev_id                 = tip.prev_id;
        b.timestamp               = tip.timestamp;
        b.major_version           = tip.major_version;
        b.cumulative_difficulty   = tip.cumulative_difficulty;
        b.already_generated_coins = tip.already_generated_coins;
        b.seed_ids                = seeds;
        for (const DifficultyRow& d : difficulty_seed())
            b.difficulty_window.push_back({d.timestamp, d.cumulative_difficulty});
        b.short_term_weights      = short_term_seed();
        b.long_term_weights       = long_term_seed();
        ModelVerifier mv2;
        LightVerifierPowSource<ModelVerifier> src2(mv2);
        ChainIndex anchored(o, src2);
        std::string why;
        const bool booted = anchored.boot_from_anchor(b, timestamp_seed(), why);
        checkf(booted && differ(anchored),
               "seed tables: a boot_from_anchor with another id at the tip's epoch height: the view does not keep the "
               "tip's id there while the row store keeps the list's (%s)",
               why.c_str());
    }
}

static void test_bad_pow_is_banned() {
    ScriptedPowSource pow;
    ChainIndexOptions o;
    o.net = XmrNet::Stagenet;
    ChainIndex idx(o, pow);
    seed_stagenet(idx);
    fakes::FakeFetcher fetcher;
    idx.set_fetcher(&fetcher);

    pow.verdict = PowVerdict::BelowTarget;
    const PeerRef p4 = peer(4);
    const std::uint64_t reward = idx.view().state().expected_base_reward();
    const G::GoldenHeader& hdr = header_at(G::TEST_FIRST);
    BlockEntry e = make_block(hdr.major_version, hdr.minor_version, hdr.timestamp,
                              stagenet_seed_row().id, 1, G::TEST_FIRST, reward);
    const OfferResult r = idx.offer_block(&p4, e, false);
    checkf(r.outcome == OfferOutcome::Rejected && r.fault == PeerFault::BadPow,
           "badpow: a block below target was %s", to_string(r.outcome));
    checkf(idx.bans() == 1, "badpow: the peer was not banned");
    checkf(idx.tip()->height == G::TEST_FIRST - 1, "badpow: the tip moved on a bad proof");

    // Fail-closed: a proof we could not check does not join the chain either
    // (held: a block we asked for).
    pow.verdict  = PowVerdict::SeedMissing;
    pow.resident = true;
    want(idx, p4, stagenet_seed_row().id, G::TEST_FIRST - 1, {id_of(e)});
    const OfferResult r2 = idx.offer_block(&p4, e, false);
    checkf(r2.outcome == OfferOutcome::StoredAsAlt,
           "failclosed: an uncheckable block was %s, expected StoredAsAlt",
           to_string(r2.outcome));
    checkf(idx.tip()->height == G::TEST_FIRST - 1,
           "failclosed: an uncheckable block extended the chain");
}

// =============================================================================
// G. burial, for the section 3 clock
// =============================================================================
static void test_burial() {
    ModelVerifier mv;
    LightVerifierPowSource<ModelVerifier> src(mv);
    ChainIndexOptions o;
    o.net          = XmrNet::Stagenet;
    o.burial_depth = 60;
    ChainIndex idx(o, src);
    seed_stagenet(idx);

    const ReplayResult rr = replay_stagenet(idx, 200);
    const std::uint64_t tip_h = idx.tip()->height;

    // A block exactly at the burial depth is buried; one block shallower is not.
    const std::uint64_t buried_h  = tip_h - 59;    // depth 60, tip inclusive
    const std::uint64_t shallow_h = tip_h - 58;    // depth 59
    const Burial deep    = idx.burial_of(rr.ids[static_cast<std::size_t>(buried_h - G::TEST_FIRST)]);
    const Burial shallow = idx.burial_of(rr.ids[static_cast<std::size_t>(shallow_h - G::TEST_FIRST)]);
    checkf(deep.status == BurialStatus::Buried && deep.depth == 60,
           "burial: depth-60 block reports %s depth %llu", to_string(deep.status),
           static_cast<unsigned long long>(deep.depth));
    checkf(shallow.status == BurialStatus::NotYet,
           "burial: depth-59 block reports %s", to_string(shallow.status));
    checkf(burial_status_accounts(deep.status) && !burial_status_accounts(shallow.status),
           "burial: the accounting predicate disagrees with the statuses");

    // The anchor and everything below it is pinned, not "not yet".
    const Burial pinned = idx.burial_of(stagenet_seed_row().id);
    checkf(pinned.status == BurialStatus::PinnedBuried,
           "burial: the anchor reports %s", to_string(pinned.status));
    checkf(burial_status_accounts(pinned.status), "burial: pinned history must account");

    // A block we have never seen is Unknown -- which must never read as "no".
    const Burial unknown = idx.burial_of(fake_id(424242));
    checkf(unknown.status == BurialStatus::Unknown,
           "burial: an unknown id reports %s", to_string(unknown.status));

    // The frontier the clock may account up to.
    checkf(idx.buried_frontier(60) == tip_h - 59,
           "burial: buried frontier is %llu, expected %llu",
           static_cast<unsigned long long>(idx.buried_frontier(60)),
           static_cast<unsigned long long>(tip_h - 59));

    // An unverified tip holds the frontier back even when the depth is there:
    // the clock must not finalize past work we did not check.
    ChainIndexOptions o2 = o;
    o2.require_pow = false;
    NoPowSource none;
    ChainIndex idx2(o2, none);
    seed_stagenet(idx2);
    replay_stagenet(idx2, 100);
    checkf(idx2.verified_frontier() == G::TEST_FIRST - 1,
           "burial: unverified blocks advanced the frontier");
    const Burial u = idx2.burial_of(idx2.by_height(G::TEST_FIRST + 10)->id);
    checkf(u.status == BurialStatus::NotYet,
           "burial: an unverified but deep block reports %s", to_string(u.status));
    checkf(idx2.buried_frontier(60) == G::TEST_FIRST - 1,
           "burial: the frontier ignored the verification limit");
}

// =============================================================================
// H. snapshot and resume
// =============================================================================
static void test_snapshot() {
    ModelVerifier mv;
    LightVerifierPowSource<ModelVerifier> src(mv);
    ChainIndexOptions o;
    o.net            = XmrNet::Stagenet;
    o.snapshot_depth = 8;
    ChainIndex idx(o, src);
    seed_stagenet(idx);
    replay_stagenet(idx, 800 > G::TEST_COUNT ? G::TEST_COUNT : 800);

    std::vector<std::uint8_t> snap;
    std::string why;
    checkf(idx.save_snapshot(snap, why), "snapshot: save failed: %s", why.c_str());
    checkf(!snap.empty(), "snapshot: an empty snapshot was produced");

    const auto tip_before      = idx.tip();
    const std::uint64_t front  = idx.verified_frontier();
    const auto tpl_before      = idx.view().state().template_inputs_partial();
    const auto lt_before       = idx.view().state().weights().long_window().values();

    ModelVerifier mv2;
    LightVerifierPowSource<ModelVerifier> src2(mv2);
    ChainIndex restored(o, src2);
    checkf(restored.load_snapshot(snap, why), "snapshot: load failed: %s", why.c_str());

    const auto tip_after = restored.tip();
    checkf(tip_after && tip_before && tip_after->id == tip_before->id
               && tip_after->height == tip_before->height,
           "snapshot: the restored tip differs");
    checkf(restored.verified_frontier() == front,
           "snapshot: the restored frontier is %llu, expected %llu",
           static_cast<unsigned long long>(restored.verified_frontier()),
           static_cast<unsigned long long>(front));
    const auto tpl_after = restored.view().state().template_inputs_partial();
    checkf(u128_eq(tpl_after.difficulty, tpl_before.difficulty)
               && tpl_after.median_weight == tpl_before.median_weight
               && tpl_after.median_timestamp == tpl_before.median_timestamp
               && tpl_after.already_generated_coins == tpl_before.already_generated_coins
               && tpl_after.block_weight_limit == tpl_before.block_weight_limit,
           "snapshot: the restored template inputs differ");
    checkf(restored.view().state().weights().long_window().values() == lt_before,
           "snapshot: the restored long-term window differs");

    // Resume did not re-run proof of work: the rows carry the verdicts the
    // snapshot recorded.
    checkf(mv2.hashes == 0, "snapshot: resume re-ran %llu proofs of work",
           static_cast<unsigned long long>(mv2.hashes));

    // The rows below the base came back too, so burial and serving still work.
    checkf(restored.by_height(G::TEST_FIRST + 5).has_value(),
           "snapshot: a row below the snapshot base was lost");
    // Below the resume's own base the answer is PinnedBuried rather than
    // Buried: that history sits under the restored trust floor, exactly as
    // pre-anchor history does. Both account, which is what the clock asks.
    const Burial resumed = restored.burial_of(restored.by_height(G::TEST_FIRST + 5)->id);
    checkf(burial_status_accounts(resumed.status),
           "snapshot: burial after a resume reports %s", to_string(resumed.status));

    // A tampered snapshot is refused, not partially applied.
    std::vector<std::uint8_t> bad = snap;
    bad[bad.size() / 2] ^= 0x40;
    ChainIndex broken(o, src2);
    checkf(!broken.load_snapshot(bad, why), "snapshot: a tampered snapshot was accepted");
    checkf(why.find("digest") != std::string::npos,
           "snapshot: the refusal did not name the digest (%s)", why.c_str());

    // A snapshot from another network is refused.
    ChainIndexOptions o3 = o;
    o3.net = XmrNet::Mainnet;
    ChainIndex wrong_net(o3, src2);
    checkf(!wrong_net.load_snapshot(snap, why), "snapshot: a foreign-network snapshot was accepted");

    // And the restored index can still reorg, up to the depth the snapshot was
    // taken at: a resume must not freeze history at the tip.
    checkf(restored.anchor_height() <= tip_before->height - 1,
           "snapshot: the resumed index anchored at its own tip and cannot reorg");
}

// =============================================================================
// L. the rows floor
// =============================================================================
// `snap` with the rows floor it states -- the last eight bytes before its digest -- replaced, and the digest made right.
static std::vector<std::uint8_t> with_floor(std::vector<std::uint8_t> snap, std::uint64_t floor) {
    const std::size_t body = snap.size() - 32;
    for (std::size_t i = 0; i < 8; ++i) snap[body - 8 + i] = static_cast<std::uint8_t>(floor >> (8 * i));
    anchor_hash::Sha256 h;
    h.update(snap.data(), body);
    const std::array<std::uint8_t, 32> digest = h.finish();
    std::copy(digest.begin(), digest.end(), snap.begin() + static_cast<std::ptrdiff_t>(body));
    return snap;
}

static void test_rows_floor() {
    // the row store alone, at the count of eight that test_row_store has
    RowStore rs;
    rs.set_retention(8);
    const auto push_to = [&rs](std::uint64_t last) {
        for (std::uint64_t h = rs.empty() ? 100 : rs.tip_height() + 1; h <= last; ++h) {
            ChainRow n;
            n.height = h;
            n.id     = fake_id(h);
            rs.push(n, false, Hash{});
        }
    };
    rs.raise_floor(100);
    rs.clear();
    push_to(120);
    checkf(rs.size() == 21 && rs.oldest_height() == 100 && rs.contains(fake_id(100)),
           "floor: with the floor at 100 a store of the count 8 holds %zu rows from %llu, expected 21 from 100",
           rs.size(), static_cast<unsigned long long>(rs.oldest_height()));
    rs.raise_floor(110);
    const std::uint64_t risen = rs.oldest_height();
    rs.raise_floor(105);
    push_to(130);
    checkf(risen == 110 && rs.oldest_height() == 110 && !rs.contains(fake_id(109))
               && rs.floor() == std::optional<std::uint64_t>(110),
           "floor: raised to 110 and then named lower: the rows begin at %llu, then at %llu, and the floor is %llu",
           static_cast<unsigned long long>(risen), static_cast<unsigned long long>(rs.oldest_height()),
           static_cast<unsigned long long>(rs.floor().value_or(0)));
    rs.raise_floor(129);
    checkf(rs.size() == 8 && rs.oldest_height() == 123,
           "floor: with fewer rows than the count above the floor the store holds %zu rows from %llu, expected 8 from 123",
           rs.size(), static_cast<unsigned long long>(rs.oldest_height()));

    // an index of the count 64 whose consumer needs every row of the replay
    constexpr std::uint64_t FIRST = G::TEST_FIRST;
    const auto options = [](std::optional<std::uint64_t> floor) {
        ChainIndexOptions o;
        o.net            = XmrNet::Stagenet;
        o.snapshot_depth = 8;
        o.row_retention  = 64;
        o.rows_floor     = floor;
        return o;
    };
    const auto oldest = [](const ChainIndex& i) {
        const auto r = i.oldest_row();
        return static_cast<unsigned long long>(r ? r->height : 0);
    };
    const auto count = [](const ChainIndex& i) { return static_cast<unsigned long long>(i.sync_state().rows); };
    ModelVerifier mv;
    LightVerifierPowSource<ModelVerifier> src(mv);
    ChainIndex idx(options(FIRST), src);
    seed_stagenet(idx);
    replay_stagenet(idx, G::TEST_COUNT);
    checkf(oldest(idx) == FIRST && count(idx) == G::TEST_COUNT && idx.view().state().rows().size() == 64,
           "floor: the index holds %llu rows from %llu and its consensus state %zu, expected 600 from the floor and 64",
           count(idx), oldest(idx), idx.view().state().rows().size());

    std::vector<std::uint8_t> snap;
    std::string why;
    const bool wrote = idx.save_snapshot(snap, why);
    checkf(wrote, "floor: snapshot save failed: %s", why.c_str());
    {   // resumed where the consumer's first floor lies above the oldest row of the image: whole until the first report
        ChainIndex back(options(FIRST + 100), src);
        const bool ok = back.load_snapshot(snap, why);
        checkf(ok && oldest(back) == FIRST && count(back) == G::TEST_COUNT && back.by_height(FIRST)
                   && back.by_height(FIRST)->id == idx.by_height(FIRST)->id,
               "floor: the resumed index holds %llu rows from %llu, expected 600 from the image's oldest (%s)",
               count(back), oldest(back), why.c_str());
        back.set_rows_floor(FIRST + 200);
        back.set_rows_floor(FIRST + 150);
        checkf(oldest(back) == FIRST + 200 && back.rows_floor() == std::optional<std::uint64_t>(FIRST + 200),
               "floor: after a report and a lower one the rows begin at %llu, expected the higher", oldest(back));
    }
    {   // an index that declares no consumer of its rows: the count, whatever the image or a caller says
        ChainIndex plain(options(std::nullopt), src);
        const bool ok = plain.load_snapshot(snap, why);
        plain.set_rows_floor(FIRST);
        checkf(ok && count(plain) == 64 && !plain.rows_floor(),
               "floor: an index without a consumer holds %llu rows after the resume, expected 64 (%s)", count(plain), why.c_str());
        std::vector<std::uint8_t> bare;
        ChainIndex again(options(FIRST), src);
        const bool loads = plain.save_snapshot(bare, why) && again.load_snapshot(bare, why);
        checkf(loads && count(again) == 64,
               "floor: an image that states no floor does not load as before (%s)", why.c_str());
    }
    {   // one row more than the floor it states explains
        ChainIndex one(options(FIRST), src), two(options(FIRST), src);
        const bool over = one.load_snapshot(with_floor(snap, FIRST + 1), why);
        const std::string said = why;
        const bool twin = two.load_snapshot(with_floor(snap, FIRST), why);
        checkf(!over && said.find("oversized") != std::string::npos && !one.tip() && twin,
               "floor: an image with one row more than its floor explains was not refused (%s), or its twin was (%s)",
               said.c_str(), why.c_str());
    }
}

// =============================================================================
// M. the final height
// =============================================================================
static void test_final_height() {
    using u = unsigned long long;
    {   // the row store alone, at the count of eight that test_row_store has
        RowStore rs;
        rs.set_retention(8);
        const auto push_to = [&rs](std::uint64_t last) {
            for (std::uint64_t h = rs.empty() ? 100 : rs.tip_height() + 1; h <= last; ++h) {
                ChainRow n;
                n.height = h;
                n.id     = fake_id(h);
                rs.push(n, false, Hash{});
            }
        };
        push_to(105);
        checkf(rs.final_height() == 100, "final: fewer rows than the count: the oldest, 100 (%llu)", static_cast<u>(rs.final_height()));
        push_to(120);
        checkf(rs.final_height() == 113 && rs.oldest_height() == 113, "final: the oldest row of the count, 113 (%llu)",
               static_cast<u>(rs.final_height()));
        RowRecord gone;
        for (int i = 0; i < 5; ++i) rs.pop(gone);
        checkf(rs.tip_height() == 115 && rs.final_height() == 113, "final: it does not sink with the tip (%llu)",
               static_cast<u>(rs.final_height()));
        rs.clear();
        checkf(rs.final_height() == 0, "final: a store that starts over has none (%llu)", static_cast<u>(rs.final_height()));
        rs.raise_floor(100);
        push_to(120);
        checkf(rs.oldest_height() == 100 && rs.final_height() == 113,
               "final: rows kept for a consumer are final all the same: rows from %llu, final %llu, expected 100 and 113",
               static_cast<u>(rs.oldest_height()), static_cast<u>(rs.final_height()));
        for (int i = 0; i < 5; ++i) rs.pop(gone);
        checkf(rs.tip_height() == 115 && rs.final_height() == 113, "final: nor does it sink with the tip where such rows are kept (%llu)",
               static_cast<u>(rs.final_height()));
        rs.hold_final(116);
        rs.hold_final(110);
        checkf(rs.final_height() == 116, "final: what a resume names holds, and only upwards (%llu)", static_cast<u>(rs.final_height()));
    }

    // an index of the count four whose consumer needs every row: eight blocks, the final height at the fifth of them
    constexpr std::uint64_t FIRST = G::TEST_FIRST;
    constexpr std::size_t   ROWS  = 4;
    constexpr std::uint64_t MAIN  = 8;
    const auto refused_as_old = [](const ChainIndex& idx) {
        for (const ReorgRecord& r : idx.journal().records())
            if (r.refusal == ReorgRefusal::OutOfWindow) return true;
        return false;
    };
    for (const bool below : {false, true}) {   // a heavier branch that leaves the chain at the final height, or one below
        Fixture f(MAIN, 720, 0, ROWS, FIRST - 1);
        ChainIndex& idx = *f.idx;
        const std::uint64_t final_h = FIRST + MAIN - ROWS;
        const auto oldest = idx.oldest_row();
        checkf(idx.final_height() == final_h && idx.row_retention() == ROWS && oldest && oldest->height == FIRST - 1,
               "final: with the rows from %llu held for a consumer the final height is %llu, expected %llu",
               static_cast<u>(oldest ? oldest->height : 0), static_cast<u>(idx.final_height()), static_cast<u>(final_h));
        const std::uint64_t at = below ? final_h - 1 : final_h;
        Hash prev = f.main_ids[static_cast<std::size_t>(at - FIRST)];
        for (std::uint64_t h = at + 1; h <= FIRST + MAIN; ++h) {   // one block longer than the chain it would replace
            const std::uint64_t reward = idx.view().state().expected_base_reward();
            const BlockEntry e = f.sibling(prev, h, static_cast<std::uint8_t>(40 + h - at), reward);
            (void)idx.offer_block(&f.peer_, e, false);
            prev = id_of(e);
        }
        if (below)
            checkf(idx.journal().committed() == 0 && refused_as_old(idx) && idx.tip() && idx.tip()->id == f.main_ids.back(),
                   "final: a branch from below the final height is refused although its row is held (%llu switches)",
                   static_cast<u>(idx.journal().committed()));
        else
            checkf(idx.journal().committed() == 1 && idx.tip() && idx.tip()->id == prev,
                   "final: the deepest switch, to a branch from the final height, is made (%llu switches)",
                   static_cast<u>(idx.journal().committed()));
    }
    for (const bool below : {false, true}) {   // an own fork over the final height, or over the block below it
        const std::uint64_t own = below ? ROWS : ROWS - 1;
        Fixture f(MAIN - own, 720, 0, ROWS, FIRST - 1);
        ChainIndex& idx = *f.idx;
        Hash prev = f.main_ids.back();
        bool own_ok = true;
        for (std::uint64_t h = FIRST + MAIN - own; h < FIRST + MAIN; ++h) {
            const BlockEntry e = f.sibling(prev, h, /*salt=*/0, idx.view().state().expected_base_reward());
            std::string why;
            own_ok = idx.submit_own_block(e, why) && own_ok;
            prev = id_of(e);
        }
        idx.on_peer_gone(f.peer_);                      // a peer left: the own-fork guard may act
        (void)idx.check_own_fork(0);                    // the guard starts timing the own fork
        const bool given_up = idx.check_own_fork(f.opts.own_fork_bound_ms);
        const std::uint64_t tip = idx.tip() ? idx.tip()->height : 0;
        checkf(own_ok && given_up == !below && tip == (below ? FIRST + MAIN - 1 : idx.final_height()),
               "final: an own fork of %llu blocks over height %llu is %s: the tip is %llu",
               static_cast<u>(own), static_cast<u>(FIRST + MAIN - own - 1),
               below ? "not given up, its parent is below the final height" : "given up down to the final height",
               static_cast<u>(tip));
    }
}

// =============================================================================
// I. serving
// =============================================================================
static void test_serving() {
    ModelVerifier mv;
    LightVerifierPowSource<ModelVerifier> src(mv);
    ChainIndexOptions o;
    o.net = XmrNet::Stagenet;
    ChainIndex idx(o, src);
    seed_stagenet(idx);
    const ReplayResult rr = replay_stagenet(idx, 40);

    const PeerSyncData sd = idx.our_sync_data();
    checkf(sd.current_height == idx.tip()->height + 1,
           "serving: current_height is not tip + 1");
    checkf(sd.top_id == idx.tip()->id, "serving: top_id is not the tip");
    checkf(sd.pruning_seed == 0, "serving: we advertised a pruning stripe");
    checkf((sd.support_flags & 1u) != 0, "serving: fluffy blocks are not advertised");

    checkf(idx.have_block(rr.ids.back()), "serving: have_block missed a block we hold");
    checkf(!idx.have_block(fake_id(999999)), "serving: have_block claimed a block we do not hold");

    const std::vector<Hash> loc = idx.locator();
    checkf(!loc.empty() && loc.front() == idx.tip()->id, "serving: the locator does not start at the tip");
    checkf(loc.back() == stagenet_seed_row().id,
           "serving: the locator does not end at the deepest id we retain");

    // A supplement from a peer that shares our chain.
    const auto sup = idx.find_supplement({rr.ids[10], fake_id(1)});
    checkf(sup.has_value(), "serving: no supplement for a peer that shares our chain");
    if (sup) {
        checkf(sup->ids.front() == rr.ids[10], "serving: the supplement does not start at the splice");
        checkf(sup->ids.back() == idx.tip()->id, "serving: the supplement does not reach our tip");
        checkf(sup->total_height == idx.tip()->height + 1, "serving: wrong total_height");
        checkf(sup->weights_claimed_hint.size() == sup->ids.size(),
               "serving: the weight array does not match the id array");
    }
    // A peer with nothing in common gets nothing, rather than a misleading span.
    checkf(!idx.find_supplement({fake_id(4242)}).has_value(),
           "serving: a supplement was offered to a peer with no common block");

    // A block we connected is servable from the retained bodies.
    checkf(idx.get_block_entry(rr.ids.back(), true).has_value(),
           "serving: a recently connected block is not servable");
}

// =============================================================================
// J. hints are never consensus
// =============================================================================
static void test_hints_are_ignored() {
    ModelVerifier mv;
    LightVerifierPowSource<ModelVerifier> src(mv);
    ChainIndexOptions o;
    o.net = XmrNet::Stagenet;
    ChainIndex idx(o, src);
    seed_stagenet(idx);

    const G::GoldenHeader& hdr = header_at(G::TEST_FIRST);
    const std::uint64_t reward = idx.view().state().expected_base_reward();
    BlockEntry e = make_block(hdr.major_version, hdr.minor_version, hdr.timestamp,
                              stagenet_seed_row().id, 1, G::TEST_FIRST, reward);
    // A peer claiming a wildly wrong weight for the block it is sending.
    e.block_weight_claimed_hint = 1234567;

    const PeerRef p2 = peer(2);
    const OfferResult r = idx.offer_block(&p2, e, false);
    checkf(r.outcome == OfferOutcome::Connected, "hints: the block did not connect");
    const auto row = idx.view().state().tip();
    checkf(row && row->block_weight != 1234567,
           "hints: the peer's weight claim reached the consensus row");
    EvaluatedBlock ev;
    std::string    ev_why;
    evaluate_block(e, ev, ev_why);
    checkf(row && row->block_weight == ev.input.parsed.miner_tx.blob_size,
           "hints: the recomputed weight is not the coinbase transaction's own size");
    checkf(u128_eq(row->difficulty, u128_of(hdr.difficulty_lo, hdr.difficulty_hi)),
           "hints: the difficulty is not the one we computed");
}

// =============================================================================
// K. near-tip stall (mainnet format-2 dry run, h=3768570): the unit-level pins.
//    The end-to-end reproduction (format-2 anchor boot, output set seeded, gap
//    wider than the row window, real bodies) is xmr_neartip_stall_kat.
// =============================================================================
// Like make_block, but the block COMMITS to `ntx` transaction ids while the
// entry carries no bodies: exactly what a NOTIFY_NEW_FLUFFY_BLOCK push looks
// like to the index (evaluate_block reports bodies_complete == false).
static BlockEntry make_bodiless_block(std::uint8_t major, std::uint8_t minor,
                                      std::uint64_t timestamp, const Hash& prev,
                                      std::uint32_t nonce, std::uint64_t height,
                                      std::uint64_t reward, std::uint8_t salt,
                                      std::size_t ntx) {
    BlockEntry e = make_block(major, minor, timestamp, prev, nonce, height, reward, salt);
    e.block_blob.pop_back();                 // make_block ends with the n_tx varint 0
    put_varint(e.block_blob, ntx);
    for (std::size_t t = 0; t < ntx; ++t)
        for (int i = 0; i < 32; ++i)
            e.block_blob.push_back(static_cast<std::uint8_t>(0x80 + i + 7 * t + salt));
    return e;
}

static bool has_id(const std::vector<Hash>& v, const Hash& id) {
    for (const Hash& x : v) if (x == id) return true;
    return false;
}

// K1. A bodiless push parked before its parent connects is resolved when the
// parent lands. It must then be listed by bodies_wanted() (on master it was
// not, and nothing else re-asks for it), a further push onto it must be kept
// rather than peeled off by a failed switch, and nobody is charged for bytes
// WE do not have.
static void test_k1_bodiless_park_after_parent_connects() {
    Fixture f(6);
    const PeerRef pr = peer(9);
    const std::uint64_t h      = G::TEST_FIRST + 6;
    const Hash          tip    = f.main_ids.back();
    const std::uint64_t reward = f.idx->view().state().expected_base_reward();

    BlockEntry A = f.sibling(tip, h, /*salt=*/1, reward);
    const Hash a_id = id_of(A);
    const G::GoldenHeader& hb = header_at(h + 1);
    BlockEntry B = make_bodiless_block(hb.major_version, hb.minor_version, hb.timestamp,
                                       a_id, 77, h + 1, reward, /*salt=*/2, /*ntx=*/1);
    const Hash b_id = id_of(B);
    const G::GoldenHeader& hc = header_at(h + 2);
    BlockEntry C = make_bodiless_block(hc.major_version, hc.minor_version, hc.timestamp,
                                       b_id, 78, h + 2, reward, /*salt=*/3, /*ntx=*/1);
    const Hash c_id = id_of(C);
    want(*f.idx, pr, tip, h - 1, {a_id, b_id, c_id});   // the chain request named them

    OfferResult r = f.idx->offer_block(&pr, B, false);
    checkf(r.outcome == OfferOutcome::ParkedOrphan, "k1: push B was %s", to_string(r.outcome));
    checkf(!has_id(f.idx->bodies_wanted(), b_id),
           "k1: an orphan whose parent is unknown is not listed (no fetches for unverified pushes)");
    r = f.idx->offer_block(&pr, C, false);
    checkf(r.outcome == OfferOutcome::ParkedOrphan, "k1: push C was %s", to_string(r.outcome));

    r = f.idx->offer_block(&pr, A, false);
    checkf(r.outcome == OfferOutcome::Connected, "k1: parent was %s (%s)",
           to_string(r.outcome), r.why.c_str());
    checkf(f.idx->tip()->height == h, "k1: tip is %llu, expected %llu",
           (unsigned long long)f.idx->tip()->height, (unsigned long long)h);
    const std::vector<Hash> bw = f.idx->bodies_wanted();
    checkf(has_id(bw, b_id), "k1: bodies_wanted() omits the resolved bodiless park B");
    checkf(has_id(bw, c_id), "k1: bodies_wanted() omits the resolved bodiless park C");
    checkf(f.idx->have_block(b_id) && f.idx->have_block(c_id),
           "k1: after the parent connected B held=%d C held=%d (expected 1/1)",
           f.idx->have_block(b_id) ? 1 : 0, f.idx->have_block(c_id) ? 1 : 0);

    // C is pushed again: kept, not peeled; the tip does not move through a
    // bodiless branch; and the pusher is not charged.
    r = f.idx->offer_block(&pr, C, false);
    checkf(f.idx->have_block(b_id) && f.idx->have_block(c_id),
           "k1: a re-push peeled the bodiless branch (B=%d C=%d)",
           f.idx->have_block(b_id) ? 1 : 0, f.idx->have_block(c_id) ? 1 : 0);
    checkf(f.idx->tip()->height == h, "k1: tip moved to %llu through a bodiless branch",
           (unsigned long long)f.idx->tip()->height);
    checkf(f.fetcher.penalties.empty(), "k1: %zu peer penalties for our missing bodies",
           f.fetcher.penalties.size());
}

// K2. A parent that sat in the pool before it connected (held: the verifier
// was down) must not take its parked children's edges with it when it leaves
// the pool on connect: the child is drained onto the new tip.
static void test_k2_held_parent_keeps_children_edges() {
    Fixture f(6);
    const PeerRef pr = peer(9);
    const std::uint64_t h      = G::TEST_FIRST + 6;
    const Hash          tip    = f.main_ids.back();
    const std::uint64_t reward = f.idx->view().state().expected_base_reward();

    BlockEntry A = f.sibling(tip, h, /*salt=*/1, reward);
    const Hash a_id = id_of(A);
    BlockEntry B = f.sibling(a_id, h + 1, /*salt=*/2, reward);
    const Hash b_id = id_of(B);
    want(*f.idx, pr, tip, h - 1, {a_id, b_id});   // the chain request named them

    OfferResult r = f.idx->offer_block(&pr, B, false);
    checkf(r.outcome == OfferOutcome::ParkedOrphan, "k2: B was %s", to_string(r.outcome));
    f.mv.set_down(true);
    r = f.idx->offer_block(&pr, A, false);
    checkf(r.outcome == OfferOutcome::StoredAsAlt, "k2: held parent was %s (%s)",
           to_string(r.outcome), r.why.c_str());
    f.mv.set_down(false);
    r = f.idx->offer_block(&pr, A, false);
    checkf(r.outcome == OfferOutcome::Connected, "k2: parent retry was %s (%s)",
           to_string(r.outcome), r.why.c_str());
    checkf(f.idx->tip()->height == h + 1 && f.idx->tip()->id == b_id,
           "k2: tip is %llu, expected %llu: the parked child was not drained",
           (unsigned long long)f.idx->tip()->height, (unsigned long long)(h + 1));
}

// L1. ONLY A BLOCK WE ASKED FOR WAITS WITHOUT PROVEN WORK. An orphan pushed unasked is refused: no strike, nothing
// held, no parent asked for. The chain request names it; the same block, an answer now, parks; its parent lands and
// both connect.
static void test_l1_unasked_orphan_refused() {
    Fixture f(6);
    ChainIndex& idx = *f.idx;
    const PeerRef p5 = peer(5);
    const std::uint64_t h      = G::TEST_FIRST + 6;
    const Hash          tip    = f.main_ids.back();
    const std::uint64_t reward = idx.view().state().expected_base_reward();
    const BlockEntry A = f.sibling(tip, h, /*salt=*/1, reward);
    const BlockEntry B = f.sibling(id_of(A), h + 1, /*salt=*/2, reward);

    const OfferResult r = idx.offer_block(&p5, B, false);
    checkf(r.outcome == OfferOutcome::Rejected && !r.peer_fault && !idx.have_block(id_of(B))
                   && f.fetcher.penalties.empty() && idx.unsolicited_dropped() == 1 && idx.refetch_wanted().empty(),
           "l1: an unasked orphan push was %s (held %d, %zu strikes, %zu asked): expected refused, no strike, nothing "
           "asked", to_string(r.outcome), idx.have_block(id_of(B)) ? 1 : 0, f.fetcher.penalties.size(),
           idx.refetch_wanted().size());

    want(idx, p5, tip, h - 1, {id_of(A), id_of(B)});
    idx.on_objects(p5, std::vector<BlockEntry>{B}, {}, h + 2);
    checkf(idx.have_block(id_of(B)) && idx.tip()->height == h - 1,
           "l1: the same block, asked for, does not park (held %d, tip %llu)", idx.have_block(id_of(B)) ? 1 : 0,
           static_cast<unsigned long long>(idx.tip()->height));
    idx.on_objects(p5, std::vector<BlockEntry>{A}, {}, h + 2);
    checkf(idx.tip() && idx.tip()->id == id_of(B) && f.fetcher.penalties.empty(),
           "l1: its parent landed and the tip is %llu, expected %llu (%zu strikes)",
           static_cast<unsigned long long>(idx.tip()->height), static_cast<unsigned long long>(h + 1),
           f.fetcher.penalties.size());
}

// L2. A SOURCE'S BLOCKS WITHOUT PROVEN WORK GO WITH ITS BAD WORK. Peer X serves B and C (a branch above A) and D (an
// orphan elsewhere), all asked for; peer Y serves E (an orphan) and then A. A connects; B, the earliest block X served,
// resolves and fails its proof of work: B's branch goes, and with it every block without proven work X served (D);
// X is struck once; Y's E stays. L3: the same when X's failing block is judged on arrival (its parent is ours).
static std::size_t strikes_of(const fakes::FakeFetcher& f, const PeerRef& p) {
    std::size_t n = 0;
    for (const auto& x : f.penalties) n += x.peer.addr == p.addr && x.fault == PeerFault::BadPow ? 1 : 0;
    return n;
}

static void test_l2_source_drop_on_resolve() {
    Fixture f(6);
    ChainIndex& idx = *f.idx;
    const PeerRef x = peer(6), y = peer(7);
    const std::uint64_t h      = G::TEST_FIRST + 6;
    const Hash          tip    = f.main_ids.back();
    const std::uint64_t reward = idx.view().state().expected_base_reward();
    const BlockEntry A = f.sibling(tip, h, /*salt=*/11, reward);
    const BlockEntry B = f.sibling(id_of(A), h + 1, /*salt=*/12, reward);
    const BlockEntry C = f.sibling(id_of(B), h + 2, /*salt=*/13, reward);
    const BlockEntry D = f.sibling(fake_id(901), h + 1, /*salt=*/14, reward);
    const BlockEntry E = f.sibling(fake_id(902), h + 1, /*salt=*/15, reward);
    want(idx, x, tip, h - 1, {id_of(A), id_of(B), id_of(C), id_of(D), id_of(E)});
    for (const BlockEntry* e : {&B, &C, &D}) idx.offer_block(&x, *e, false);
    idx.offer_block(&y, E, false);
    checkf(idx.have_block(id_of(B)) && idx.have_block(id_of(C)) && idx.have_block(id_of(D)) && idx.have_block(id_of(E)),
           "l2: the four asked-for orphans are parked");

    f.mv.below.push_back(hashing_blob_of(B));
    const OfferResult r = idx.offer_block(&y, A, false);
    checkf(r.outcome == OfferOutcome::Connected && idx.tip()->id == id_of(A), "l2: A became %s (%s)",
           to_string(r.outcome), r.why.c_str());
    checkf(!idx.have_block(id_of(B)) && !idx.have_block(id_of(C)) && !idx.have_block(id_of(D)) && idx.have_block(id_of(E)),
           "l2: after X's B failed its proof of work: B %d C %d D %d (expected gone) E %d (expected held)",
           idx.have_block(id_of(B)) ? 1 : 0, idx.have_block(id_of(C)) ? 1 : 0, idx.have_block(id_of(D)) ? 1 : 0,
           idx.have_block(id_of(E)) ? 1 : 0);
    checkf(strikes_of(f.fetcher, x) == 1 && strikes_of(f.fetcher, y) == 0 && idx.source_dropped() == 1,
           "l2: X struck %zu (expected 1), Y struck %zu (expected 0), dropped with the source %llu (expected 1)",
           strikes_of(f.fetcher, x), strikes_of(f.fetcher, y), static_cast<unsigned long long>(idx.source_dropped()));
}

static void test_l3_source_drop_on_arrival() {
    Fixture f(6);
    ChainIndex& idx = *f.idx;
    const PeerRef x = peer(6), y = peer(7);
    const std::uint64_t h      = G::TEST_FIRST + 6;
    const Hash          tip    = f.main_ids.back();
    const std::uint64_t reward = idx.view().state().expected_base_reward();
    const BlockEntry A = f.sibling(tip, h, /*salt=*/21, reward);
    const BlockEntry D = f.sibling(fake_id(911), h + 1, /*salt=*/24, reward);
    const BlockEntry E = f.sibling(fake_id(912), h + 1, /*salt=*/25, reward);
    want(idx, x, tip, h - 1, {id_of(A), id_of(D), id_of(E)});
    idx.offer_block(&x, D, false);
    idx.offer_block(&y, E, false);
    f.mv.below.push_back(hashing_blob_of(A));
    const OfferResult r = idx.offer_block(&x, A, false);
    checkf(r.outcome == OfferOutcome::Rejected && r.fault == PeerFault::BadPow && !idx.have_block(id_of(D))
                   && idx.have_block(id_of(E)) && strikes_of(f.fetcher, x) == 1 && strikes_of(f.fetcher, y) == 0,
           "l3: X's A was %s; D %d (expected gone), E %d (expected held), X struck %zu, Y struck %zu",
           to_string(r.outcome), idx.have_block(id_of(D)) ? 1 : 0, idx.have_block(id_of(E)) ? 1 : 0,
           strikes_of(f.fetcher, x), strikes_of(f.fetcher, y));
}

// L4. ONLY THE PART OF THE WANT LIST HANDED OUT. With an alt store of 4 the fetch window is 2: a chain entry names A,
// B, C, D (heights h .. h + 3 above the tip at h - 1). D, beyond the window, pushed: refused with no strike; B, within
// it, parks. A lands: A and B connect, the window moves up to h + 3, and D, pushed again, parks; C lands and the tip
// is D.
static void test_l4_wanted_beyond_window() {
    Fixture f(6, 720, /*alt_max_blocks=*/4);
    ChainIndex& idx = *f.idx;
    const PeerRef p5 = peer(5);
    const std::uint64_t h      = G::TEST_FIRST + 6;
    const Hash          tip    = f.main_ids.back();
    const std::uint64_t reward = idx.view().state().expected_base_reward();
    const BlockEntry A = f.sibling(tip, h, /*salt=*/31, reward);
    const BlockEntry B = f.sibling(id_of(A), h + 1, /*salt=*/32, reward);
    const BlockEntry C = f.sibling(id_of(B), h + 2, /*salt=*/33, reward);
    const BlockEntry D = f.sibling(id_of(C), h + 3, /*salt=*/34, reward);
    want(idx, p5, tip, h - 1, {id_of(A), id_of(B), id_of(C), id_of(D)});
    const OfferResult rd = idx.offer_block(&p5, D, false);
    const OfferResult rb = idx.offer_block(&p5, B, false);
    checkf(rd.outcome == OfferOutcome::Rejected && !rd.peer_fault && !idx.have_block(id_of(D))
                   && rb.outcome == OfferOutcome::ParkedOrphan && f.fetcher.penalties.empty()
                   && idx.unsolicited_dropped() == 1,
           "l4: a wanted id beyond the fetch window was %s (held %d), one within it %s (%zu strikes): expected refused "
           "with no strike, and parked", to_string(rd.outcome), idx.have_block(id_of(D)) ? 1 : 0, to_string(rb.outcome),
           f.fetcher.penalties.size());
    idx.offer_block(&p5, A, false);
    const std::uint64_t t1 = idx.tip()->height;
    const OfferResult rd2 = idx.offer_block(&p5, D, false);
    idx.offer_block(&p5, C, false);
    checkf(t1 == h + 1 && rd2.outcome == OfferOutcome::ParkedOrphan && idx.tip()->id == id_of(D)
                   && f.fetcher.penalties.empty(),
           "l4: after A landed (tip %llu, expected %llu) D within the moved window was %s, the tip is %llu (expected "
           "%llu)", static_cast<unsigned long long>(t1), static_cast<unsigned long long>(h + 1), to_string(rd2.outcome),
           static_cast<unsigned long long>(idx.tip()->height), static_cast<unsigned long long>(h + 3));
}

// L5. A PARENT ASKED FOR AGAIN IS STILL ASKED FOR WHEN IT LANDS. A chain entry names A, B, C; C arrives first and
// parks, its parent B goes on the refetch list; another peer's chain entry replaces the want list. B arrives with its
// bodies (its parent A unknown): it parks, a block we asked for; A lands and the tip is C.
static void test_l5_refetched_parent_parks() {
    Fixture f(6);
    ChainIndex& idx = *f.idx;
    const PeerRef p5 = peer(5), p6 = peer(6);
    const std::uint64_t h      = G::TEST_FIRST + 6;
    const Hash          tip    = f.main_ids.back();
    const std::uint64_t reward = idx.view().state().expected_base_reward();
    const BlockEntry A = f.sibling(tip, h, /*salt=*/51, reward);
    const BlockEntry B = f.sibling(id_of(A), h + 1, /*salt=*/52, reward);
    const BlockEntry C = f.sibling(id_of(B), h + 2, /*salt=*/53, reward);
    const BlockEntry X = f.sibling(tip, h, /*salt=*/59, reward);
    want(idx, p5, tip, h - 1, {id_of(A), id_of(B), id_of(C)});
    const OfferResult rc = idx.offer_block(&p5, C, false);
    want(idx, p6, tip, h - 1, {id_of(X)});   // another peer's chain entry replaces the want list
    const std::vector<Hash> rf = idx.refetch_wanted();
    const bool b_asked = std::find(rf.begin(), rf.end(), id_of(B)) != rf.end();
    const OfferResult rb = idx.offer_block(&p5, B, false);
    checkf(rc.outcome == OfferOutcome::ParkedOrphan && b_asked && rb.outcome == OfferOutcome::ParkedOrphan
                   && idx.have_block(id_of(B)) && idx.unsolicited_dropped() == 0,
           "l5: C %s; B on the refetch list %d; B, asked for again, landed as %s (%s), held %d, refused %llu",
           to_string(rc.outcome), b_asked ? 1 : 0, to_string(rb.outcome), rb.why.c_str(), idx.have_block(id_of(B)) ? 1 : 0,
           static_cast<unsigned long long>(idx.unsolicited_dropped()));
    idx.offer_block(&p5, A, false);
    checkf(idx.tip() && idx.tip()->id == id_of(C) && f.fetcher.penalties.empty(),
           "l5: A landed and the tip is %llu, expected %llu (C)", static_cast<unsigned long long>(idx.tip()->height),
           static_cast<unsigned long long>(h + 2));
}

// L6. A RE-SEND KEEPS THE HELD BLOCK'S FIRST SOURCE. X from H is held fail-closed (its proof of work not checkable yet);
// M sends X again, then a block of its own that fails its proof of work: M is struck and its unproven blocks go, but X
// stays held (its source is H), and H is not struck.
static void test_l6_resend_keeps_source() {
    ScriptedPowSource pow;
    ChainIndexOptions o;
    o.net = XmrNet::Stagenet;
    ChainIndex idx(o, pow);
    seed_stagenet(idx);
    fakes::FakeFetcher fetcher;
    idx.set_fetcher(&fetcher);
    const PeerRef H = peer(4), M = peer(9);
    const std::uint64_t reward = idx.view().state().expected_base_reward();
    const G::GoldenHeader& hdr = header_at(G::TEST_FIRST);
    const BlockEntry X = make_block(hdr.major_version, hdr.minor_version, hdr.timestamp, stagenet_seed_row().id, 1,
                                    G::TEST_FIRST, reward);
    const BlockEntry Y = make_block(hdr.major_version, hdr.minor_version, hdr.timestamp, stagenet_seed_row().id, 2,
                                    G::TEST_FIRST, reward);
    pow.verdict  = PowVerdict::SeedMissing;
    pow.resident = true;
    want(idx, H, stagenet_seed_row().id, G::TEST_FIRST - 1, {id_of(X)});
    const OfferResult r1 = idx.offer_block(&H, X, false);
    const OfferResult r2 = idx.offer_block(&M, X, false);
    pow.verdict = PowVerdict::BelowTarget;
    const OfferResult r3 = idx.offer_block(&M, Y, false);
    std::size_t sh = 0, sm = 0;
    for (const auto& x : fetcher.penalties) {
        sh += x.peer.addr == H.addr ? 1 : 0;
        sm += x.peer.addr == M.addr ? 1 : 0;
    }
    checkf(r1.outcome == OfferOutcome::StoredAsAlt && r2.outcome == OfferOutcome::StoredAsAlt
                   && r3.fault == PeerFault::BadPow && idx.have_block(id_of(X)) && idx.source_dropped() == 0 && sh == 0
                   && sm == 1,
           "l6: X from H %s, again from M %s, M's bad block %s: X held %d (expected 1), dropped with the source %llu "
           "(expected 0), H struck %zu, M struck %zu", to_string(r1.outcome), to_string(r2.outcome), to_string(r3.outcome),
           idx.have_block(id_of(X)) ? 1 : 0, static_cast<unsigned long long>(idx.source_dropped()), sh, sm);
}

// L7. UNASKED ON THE OTHER TWO PATHS. (a) A block whose parent is held but unresolved (its difficulty not computable
// yet), not asked for: refused, no strike, not held. (b) A block whose proof of work is not checkable yet, not asked
// for: refused, no strike, not held; asked for, it is held.
static void test_l7_unasked_other_paths() {
    {
        Fixture f(6);
        ChainIndex& idx = *f.idx;
        const PeerRef p5 = peer(5);
        const std::uint64_t h      = G::TEST_FIRST + 6;
        const Hash          tip    = f.main_ids.back();
        const std::uint64_t reward = idx.view().state().expected_base_reward();
        const BlockEntry A = f.sibling(tip, h, /*salt=*/71, reward);
        const BlockEntry B = f.sibling(id_of(A), h + 1, /*salt=*/72, reward);
        const BlockEntry C = f.sibling(id_of(B), h + 2, /*salt=*/73, reward);
        want(idx, p5, tip, h - 1, {id_of(A), id_of(B)});
        const OfferResult rb = idx.offer_block(&p5, B, false);
        const OfferResult rc = idx.offer_block(&p5, C, false);
        checkf(rb.outcome == OfferOutcome::ParkedOrphan && rc.outcome == OfferOutcome::Rejected && !rc.peer_fault
                       && !idx.have_block(id_of(C)) && f.fetcher.penalties.empty() && idx.unsolicited_dropped() == 1,
               "l7a: over an unresolved parent, an unasked block was %s (%s), held %d, %zu strikes", to_string(rc.outcome),
               rc.why.c_str(), idx.have_block(id_of(C)) ? 1 : 0, f.fetcher.penalties.size());
    }
    {
        ScriptedPowSource pow;
        ChainIndexOptions o;
        o.net = XmrNet::Stagenet;
        ChainIndex idx(o, pow);
        seed_stagenet(idx);
        fakes::FakeFetcher fetcher;
        idx.set_fetcher(&fetcher);
        const PeerRef p4 = peer(4);
        const std::uint64_t reward = idx.view().state().expected_base_reward();
        const G::GoldenHeader& hdr = header_at(G::TEST_FIRST);
        const BlockEntry X = make_block(hdr.major_version, hdr.minor_version, hdr.timestamp, stagenet_seed_row().id, 3,
                                        G::TEST_FIRST, reward);
        pow.verdict  = PowVerdict::SeedMissing;
        pow.resident = true;
        const OfferResult r1 = idx.offer_block(&p4, X, false);
        const bool held1 = idx.have_block(id_of(X));
        want(idx, p4, stagenet_seed_row().id, G::TEST_FIRST - 1, {id_of(X)});
        const OfferResult r2 = idx.offer_block(&p4, X, false);
        checkf(r1.outcome == OfferOutcome::Rejected && !r1.peer_fault && !held1 && fetcher.penalties.empty()
                       && r2.outcome == OfferOutcome::StoredAsAlt && idx.have_block(id_of(X)),
               "l7b: a block whose proof of work is not checkable yet: unasked %s (held %d, %zu strikes), asked %s",
               to_string(r1.outcome), held1 ? 1 : 0, fetcher.penalties.size(), to_string(r2.outcome));
    }
}

// L8. THE SOURCE DROP TAKES ONLY BLOCKS WITHOUT PROVEN WORK, AND MATCHES THE PEER BY ITS ADDRESS. X holds a verified
// alternative V and an unproven orphan U; Z (the same levin peer_id as X, another address) holds an unproven orphan W.
// X's block fails its proof of work on arrival: U goes, V and W stay; X is struck once.
static void test_l8_source_drop_scope() {
    Fixture f(6);
    ChainIndex& idx = *f.idx;
    const PeerRef x = peer(6);
    PeerRef z = x;
    z.addr = "10.0.0.66:38080";
    const std::uint64_t h      = G::TEST_FIRST + 6;
    const Hash          tip    = f.main_ids.back();
    const std::uint64_t reward = idx.view().state().expected_base_reward();
    const BlockEntry V = f.sibling(f.main_ids[4], h - 1, /*salt=*/61, reward);   // a sibling of the tip: verified
    const BlockEntry U = f.sibling(fake_id(931), h + 1, /*salt=*/62, reward);
    const BlockEntry W = f.sibling(fake_id(932), h + 1, /*salt=*/63, reward);
    const BlockEntry Y = f.sibling(tip, h, /*salt=*/64, reward);
    const OfferResult rv = idx.offer_block(&x, V, false);
    want(idx, x, tip, h - 1, {id_of(U), id_of(W)});
    idx.offer_block(&x, U, false);
    idx.offer_block(&z, W, false);
    const auto c0 = idx.alt_class_bytes();
    f.mv.below.push_back(hashing_blob_of(Y));
    const OfferResult ry = idx.offer_block(&x, Y, false);
    checkf(rv.outcome == OfferOutcome::StoredAsAlt && c0.first > 0 && ry.fault == PeerFault::BadPow
                   && !idx.have_block(id_of(U)) && idx.have_block(id_of(V)) && idx.have_block(id_of(W))
                   && strikes_of(f.fetcher, x) == 1 && strikes_of(f.fetcher, z) == 0 && idx.source_dropped() == 1,
           "l8: V %s; after X's bad block: U %d (expected gone), V %d and W %d (expected held), X struck %zu, Z struck "
           "%zu, dropped %llu", to_string(rv.outcome), idx.have_block(id_of(U)) ? 1 : 0, idx.have_block(id_of(V)) ? 1 : 0,
           idx.have_block(id_of(W)) ? 1 : 0, strikes_of(f.fetcher, x), strikes_of(f.fetcher, z),
           static_cast<unsigned long long>(idx.source_dropped()));
}

// L9. A BLOCK WAITING FOR ITS BODIES, ITS PROOF OF WORK PASSED, COUNTS AS PROVEN WORK. A bodiless block on the tip
// (one transaction missing): NeedsBodies; its bytes are in the verified class, none in the class without proven work.
static void test_l9_bodies_missing_class() {
    Fixture f(6);
    ChainIndex& idx = *f.idx;
    const PeerRef p5 = peer(5);
    const std::uint64_t h      = G::TEST_FIRST + 6;
    const Hash          tip    = f.main_ids.back();
    const std::uint64_t reward = idx.view().state().expected_base_reward();
    const G::GoldenHeader& hb = header_at(h);
    const BlockEntry A = make_bodiless_block(hb.major_version, hb.minor_version, hb.timestamp, tip, 81, h, reward,
                                             /*salt=*/8, /*ntx=*/1);
    const OfferResult r = idx.offer_block(&p5, A, false);
    const auto c = idx.alt_class_bytes();
    checkf(r.outcome == OfferOutcome::NeedsBodies && c.first > 0 && c.second == 0,
           "l9: a bodiless block on the tip was %s; verified bytes %llu, without proven work %llu",
           to_string(r.outcome), static_cast<unsigned long long>(c.first), static_cast<unsigned long long>(c.second));
}

// N1. A BLOCK THAT WAITS FOR ITS BODIES IS HASHED ONCE. A, bodiless, stands on the tip T: NeedsBodies, one hash. A
// second peer pushes it: no hash, still waiting. A branch of three from T's parent then takes the tip (its second block
// has only the work of T and A), and T arrives again: T and A, both proven, are not hashed again.
static void test_n1_bodiless_hashed_once() {
    Fixture f(6);
    ChainIndex& idx = *f.idx;
    const PeerRef p5 = peer(5), p6 = peer(6);
    const std::uint64_t h      = G::TEST_FIRST + 6;
    const Hash          tip    = f.main_ids.back();
    const std::uint64_t reward = idx.view().state().expected_base_reward();
    const G::GoldenHeader& hb  = header_at(h);
    const BlockEntry A = make_bodiless_block(hb.major_version, hb.minor_version, hb.timestamp, tip, 91, h, reward,
                                             /*salt=*/9, /*ntx=*/1);
    const std::uint64_t h0 = f.mv.hashes;
    const OfferResult r1 = idx.offer_block(&p5, A, false);
    const std::uint64_t h1 = f.mv.hashes;
    const OfferResult r2 = idx.offer_block(&p6, A, false);
    checkf(r1.outcome == OfferOutcome::NeedsBodies && h1 == h0 + 1 && r2.outcome == OfferOutcome::NeedsBodies
               && r2.pow == PowVerdict::Accept && f.mv.hashes == h1 && has_id(idx.bodies_wanted(), id_of(A)),
           "n1: a bodiless block twice: %s and %s, %llu hashes (1), still asked for %d", to_string(r1.outcome),
           to_string(r2.outcome), static_cast<unsigned long long>(f.mv.hashes - h0),
           has_id(idx.bodies_wanted(), id_of(A)) ? 1 : 0);
    const BlockEntry R1 = f.sibling(f.main_ids[4], h - 1, /*salt=*/92, reward);
    const BlockEntry R2 = f.sibling(id_of(R1), h, /*salt=*/93, reward);
    const BlockEntry R3 = f.sibling(id_of(R2), h + 1, /*salt=*/94, reward);
    idx.offer_block(&p5, R1, false);
    idx.offer_block(&p5, R2, false);
    const OfferResult rr = idx.offer_block(&p5, R3, false);
    const std::optional<BlockEntry> T = idx.get_block_entry(tip, false);
    const std::uint64_t h2 = f.mv.hashes;
    const OfferResult rt = T ? idx.offer_block(&p6, *T, false) : OfferResult{};
    checkf(rr.outcome == OfferOutcome::Reorged && T && rt.outcome == OfferOutcome::StoredAsAlt && f.mv.hashes == h2
               && idx.have_block(id_of(A)) && idx.holds_verified(tip),
           "n1: the tip that lost arrives again: %s after %s, %llu hashes (0), its bodiless child held %d",
           to_string(rt.outcome), to_string(rr.outcome), static_cast<unsigned long long>(f.mv.hashes - h2),
           idx.have_block(id_of(A)) ? 1 : 0);
}

// N2. deepheld: A HELD BLOCK WHOSE PROOF OF WORK WAS NOT CHECKABLE IS JUDGED WHEN IT ARRIVES AGAIN, HOWEVER DEEP. With
// a horizon of 1, X stands on the seeded tip and is held unchecked; the best chain grows by three, so X's parent lies
// beyond the horizon. X again, now checkable: judged and passed. A sibling that is not held is not judged.
static void test_n2_deep_held_judged() {
    ScriptedPowSource pow;
    ChainIndexOptions o;
    o.net             = XmrNet::Stagenet;
    o.max_reorg_depth = 1;
    ChainIndex idx(o, pow);
    seed_stagenet(idx);
    fakes::FakeFetcher fetcher;
    idx.set_fetcher(&fetcher);
    const PeerRef p4 = peer(4);
    const Hash base = stagenet_seed_row().id;
    const auto block = [&](const Hash& prev, std::uint64_t height, std::uint32_t nonce) {
        const G::GoldenHeader& hdr = header_at(height);
        return make_block(hdr.major_version, hdr.minor_version, hdr.timestamp, prev, nonce, height,
                          idx.view().state().expected_base_reward());
    };
    const BlockEntry X = block(base, G::TEST_FIRST, 7), Y = block(base, G::TEST_FIRST, 8);
    pow.verdict  = PowVerdict::SeedMissing;
    pow.resident = true;
    want(idx, p4, base, G::TEST_FIRST - 1, {id_of(X)});
    const OfferResult r1 = idx.offer_block(&p4, X, false);
    const bool unchecked = !idx.holds_verified(id_of(X));
    pow.verdict = PowVerdict::Accept;
    Hash prev = base;
    for (std::uint64_t i = 0; i < 3; ++i) {
        const BlockEntry e = block(prev, G::TEST_FIRST + i, static_cast<std::uint32_t>(20 + i));
        idx.offer_block(&p4, e, false);
        prev = id_of(e);
    }
    const std::uint64_t v0 = pow.verifies;
    const OfferResult r2 = idx.offer_block(&p4, X, false);
    const std::uint64_t v1 = pow.verifies;
    const OfferResult r3 = idx.offer_block(&p4, Y, false);
    checkf(r1.outcome == OfferOutcome::StoredAsAlt && unchecked && idx.tip()->height == G::TEST_FIRST + 2
               && r2.outcome == OfferOutcome::StoredAsAlt && v1 == v0 + 1 && idx.holds_verified(id_of(X)),
           "deepheld: a held, unchecked block 3 below the tip, horizon 1: %s, then %s (%s), %llu hashes (1)",
           to_string(r1.outcome), to_string(r2.outcome), r2.why.c_str(), static_cast<unsigned long long>(v1 - v0));
    checkf(r3.outcome == OfferOutcome::Rejected && !r3.peer_fault && !idx.have_block(id_of(Y))
               && idx.deep_refused() == 1,
           "deepheld: its sibling, not held: %s, %llu not judged (1)", to_string(r3.outcome),
           static_cast<unsigned long long>(idx.deep_refused()));
}

// N2b. childheld: A HELD CHILD KEEPS ITS VERDICT ONLY IF ITS WORK PASSED. On the seeded tip the best chain has two
// blocks; R stands on the first, proven; X on R was asked for and is held, its proof of work not checkable. R arrives
// again: no hash for R, one for X. It passes: X's branch, the heavier one, takes the tip. It fails: X goes and its
// sender is struck.
static void test_n2b_held_child_judged() {
    for (const PowVerdict v : {PowVerdict::Accept, PowVerdict::BelowTarget}) {
        ScriptedPowSource pow;
        ChainIndexOptions o;
        o.net = XmrNet::Stagenet;
        ChainIndex idx(o, pow);
        seed_stagenet(idx);
        fakes::FakeFetcher fetcher;
        idx.set_fetcher(&fetcher);
        const PeerRef p4 = peer(4), p5 = peer(5);
        const auto block = [&](const Hash& prev, std::uint64_t height, std::uint32_t nonce) {
            const G::GoldenHeader& hdr = header_at(height);
            return make_block(hdr.major_version, hdr.minor_version, hdr.timestamp, prev, nonce, height,
                              idx.view().state().expected_base_reward());
        };
        const std::uint64_t h = G::TEST_FIRST;
        const BlockEntry E0 = block(stagenet_seed_row().id, h, 31), E1 = block(id_of(E0), h + 1, 32);
        const BlockEntry R = block(id_of(E0), h + 1, 33), X = block(id_of(R), h + 2, 34);
        idx.offer_block(&p5, E0, false);
        idx.offer_block(&p5, E1, false);
        const OfferResult r1 = idx.offer_block(&p5, R, false);
        pow.verdict = PowVerdict::SeedMissing;
        want(idx, p4, id_of(R), h + 1, {id_of(X)});
        const OfferResult rx = idx.offer_block(&p4, X, false);
        const bool held = idx.have_block(id_of(X)) && !idx.holds_verified(id_of(X)) && idx.tip()->id == id_of(E1);
        pow.verdict = v;
        const std::uint64_t v0 = pow.verifies;
        idx.offer_block(&p5, R, false);
        const std::uint64_t n = pow.verifies - v0;
        const bool passed = v == PowVerdict::Accept;
        const std::size_t struck = strikes_of(fetcher, p4);
        checkf(r1.outcome == OfferOutcome::StoredAsAlt && rx.outcome == OfferOutcome::StoredAsAlt && held && n == 1
                   && (passed ? idx.tip()->id == id_of(X) && struck == 0 : !idx.have_block(id_of(X)) && struck == 1),
               "childheld: a held child of a proven block, unchecked, its parent again: %llu hashes (1); %s: held %d, on "
               "the best chain %d, its sender struck %zu", static_cast<unsigned long long>(n), to_string(v),
               idx.have_block(id_of(X)) ? 1 : 0, idx.tip()->id == id_of(X) ? 1 : 0, struck);
    }
}

// N3. deepwantends, the refetch list: A PARENT ASKED FOR AGAIN THAT THE HORIZON TURNS AWAY IS ASKED FOR NO MORE. With a
// horizon of 2, C, asked for, is parked and names its parent P, which stands two below the tip; the best chain grows by
// one; P is pushed without its transactions. It is not judged, and it is on no list any more.
static void test_n3_deep_parent_leaves_the_refetch_list() {
    Fixture f(6, /*max_reorg=*/2);
    ChainIndex& idx = *f.idx;
    const PeerRef p4 = peer(4);
    const std::uint64_t h      = G::TEST_FIRST + 4;
    const std::uint64_t reward = idx.view().state().expected_base_reward();
    const G::GoldenHeader& hp  = header_at(h);
    const BlockEntry P = make_bodiless_block(hp.major_version, hp.minor_version, hp.timestamp, f.main_ids[3], 95, h,
                                             reward, /*salt=*/95, /*ntx=*/1);
    const BlockEntry C = f.sibling(id_of(P), h + 1, /*salt=*/96, reward);
    want(idx, p4, f.main_ids[3], h - 1, {id_of(P), id_of(C)});
    const OfferResult rc = idx.offer_block(&p4, C, false);
    const std::size_t listed = idx.sync_telemetry().refetch_list;
    const OfferResult rn = idx.offer_block(nullptr, f.sibling(f.main_ids.back(), h + 2, /*salt=*/97, reward), false);
    const std::uint64_t h1 = f.mv.hashes;
    const OfferResult rp = idx.offer_block(&p4, P, false);
    checkf(rc.outcome == OfferOutcome::ParkedOrphan && listed == 1 && rn.outcome == OfferOutcome::Connected
               && rp.outcome == OfferOutcome::Rejected && !rp.peer_fault && f.mv.hashes == h1,
           "deepwantends: a parked block's parent, asked for again (%zu listed (1)), arrives 3 below the tip: %s (%s)",
           listed, to_string(rp.outcome), rp.why.c_str());
    checkf(idx.sync_telemetry().refetch_list == 0 && idx.refetch_wanted().empty()
               && !has_id(idx.bodies_wanted(), id_of(P)),
           "deepwantends: the parent: %zu on the refetch list (0), %zu asked for (0)",
           idx.sync_telemetry().refetch_list, idx.refetch_wanted().size());
}

// =============================================================================
int main() {
    test_n1_bodiless_hashed_once();
    test_n2_deep_held_judged();
    test_n2b_held_child_judged();
    test_n3_deep_parent_leaves_the_refetch_list();
    test_l1_unasked_orphan_refused();
    test_l4_wanted_beyond_window();
    test_l5_refetched_parent_parks();
    test_l6_resend_keeps_source();
    test_l7_unasked_other_paths();
    test_l8_source_drop_scope();
    test_l9_bodies_missing_class();
    test_l2_source_drop_on_resolve();
    test_l3_source_drop_on_arrival();
    test_k1_bodiless_park_after_parent_connects();
    test_k2_held_parent_keeps_children_edges();
    test_wire_validation();
    test_row_store();
    test_pow_gate();
    test_gate_keys();
    test_fork_choice_table();
    test_stagenet_replay();
    test_reorg_switch();
    test_reorg_equal_work_and_prefer_own();
    test_reorg_refusals();
    test_reorg_rollback_is_exact();
    test_context_target_seed();
    test_seed_tables();
    test_bad_pow_is_banned();
    test_burial();
    test_snapshot();
    test_rows_floor();
    test_final_height();
    test_serving();
    test_hints_are_ignored();

    std::printf("xmr_native_chain_index_kat: %d checks, %d failures\n", g_checks, g_fail);
    return g_fail == 0 ? 0 : 1;
}
