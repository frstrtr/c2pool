// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ===========================================================================
// src/c2pool/v37/test/v37_xmr_pathb_behind_kat.cpp
//
// A pool that falls behind Monero goes on. Each share stands on Monero blocks
// near the share before it, at most two above it (the pool's first share alone
// climbs up to 95), and its window reads the 735
// rows under that share's parent. A pool falls behind in two ways: it makes no
// share for a while, or its shares come so slowly that Monero makes more than
// two blocks between them. A node that kept its newest 2,048 rows and no more
// could then neither build the next share nor judge it once the newest one
// stood 1,314 blocks deep, and the pool's chain ended there with the work not
// yet paid.
//
// REAL ChainIndex at the shipped 2,048 rows, REAL follower rows and view, REAL
// PathbNodes and stores, over 3,000 scripted Monero blocks on a boot row; a
// model proof of work. The rows' floor travels as in the daemon: the first one
// from the pool's identity (first_rows_floor), then the node's own at each pass
// (pool_rows_pass).
//
//   F  THE FALL     nine Monero blocks between two shares, so the pool falls
//                   back by seven a share, to 1,472 blocks. At every step the
//                   builder builds, the share is placed, a second node judges
//                   and places it, and the index holds exactly the rows from
//                   the floor up. A third node whose index knows the count
//                   alone places them up to 1,313 blocks and defers the first
//                   one past that: what the others hold on to.
//                   Then Monero stands and the pool climbs back, two blocks a
//                   share, to a share on the Monero tip.
//   M  MORE ROWS    that third node's store beside an index with the rows: the
//                   frames it deferred are placed, in order, to the same lane
//                   state. Rows turn a deferral into a judgement, never into a
//                   strike on what an honest node sent.
//   P  THE PAUSE    no share for two days of Monero blocks: the next share is
//                   built, placed and judged. Then the builder stops and starts
//                   again 500 blocks later, its index walked on before its
//                   store is opened: from its chain image, and without one, from
//                   the boot row, with neither image nor row weights.
//   R  THE RISE     a journal of 64 and 118 shares: the first share 95 blocks
//                   above the start, a climb to the Monero tip, two days of
//                   pause, a climb of 98 shares. The rows go as deep
//                   as the pool blocks held, and none here is let go: the floor
//                   comes up to the window of position 0, and the index lets the
//                   rows under it go. That window has its last row and no row
//                   more; and a heavier branch that forks on the oldest parent
//                   still judged, whose first carrier carries a receipt made on a
//                   tip 97 blocks under it, is judged, placed and adopted. A store
//                   that is cut, and its rows, are v37_xmr_pathb_node_kat's.
//   O  THE ORPHAN   the newest share stands on a Monero block that lost its
//                   race, then two days without a share and a restart: no walk
//                   brings that block back, the kept rows do. The next share is
//                   built and placed, and the row is there after one more save
//                   and start; with k_alt alone (720 blocks) the pool would
//                   have ended there. The same without the chain image, after a
//                   walk from the boot row. A lost block below the pool's floor
//                   leaves with the save.
//   N  THE MEDIAN   the walk to the seed of a share's Monero parent gives the
//                   median of the 60 times ending there: over held rows, over the
//                   seeded rows under the boot row, the same number as the branch
//                   view's, here and at every seed the legs above ask for. An
//                   index that keeps its rows by count alone gives the seed
//                   without a median near its oldest row; one that keeps the
//                   pool's rows gives it for the pool's own parent.
//
// Network-free, RandomX-free. Nonzero exit on any failure.
// ===========================================================================
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "c2pool/v37/xmr/pathb/pathb_follower_rows.hpp"
#include "c2pool/v37/xmr/pathb/pathb_node.hpp"
#include "c2pool/v37/xmr/pathb/pathb_node_rx.hpp"
#include "c2pool/v37/xmr/pathb/pathb_startup.hpp"
#include "impl/xmr/native/chain/xmr_chain_index.hpp"
#include "impl/xmr/native/consensus/xmr_reward.hpp"
#include "impl/xmr/pathb/test/pathb_kat_node.hpp"

namespace nat = c2pool::xmr::native;
namespace pb  = c2pool::xmr::pathb;
using nat::BlockEntry;
using nat::ChainIndex;
using nat::ChainIndexOptions;
using nat::Hash;
using pathb_kat::check;

namespace {

// ---- the Monero chain: blocks on one boot row, in tail emission ----------------
constexpr std::uint8_t  MAJOR  = nat::MAX_IMPLEMENTED_HF_VERSION;
constexpr std::uint64_t ROOT   = 10000;                    // the boot row's height
constexpr std::uint64_t GAP    = 3000;                     // blocks above it: more than the rows an index keeps by count
constexpr std::uint64_t POOL_H = ROOT + 1000;              // the pool's starting block
constexpr std::uint64_t DIFF   = pathb_kat::kMonDiff;      // every block's difficulty: one block in 120 s
constexpr std::uint64_t COUNT  = 2048;                     // the shipped row_retention
constexpr std::uint64_t LAST   = COUNT - pb::DIFFICULTY_BLOCKS_COUNT;  // 1,313: the deepest parent with its window in them
constexpr std::uint64_t PAUSE  = 1440;                     // two days of Monero blocks
constexpr std::uint64_t DOWN   = 500;                      // blocks while the builder is off

std::uint64_t ts_at(std::uint64_t h) { return pathb_kat::kTs0 + 120 * h; }
nat::U128 u128_of(std::uint64_t lo) { nat::U128 d; d.lo = lo; d.hi = 0; return d; }
Hash tag_id(std::uint64_t tag) {
    Hash h{};
    for (std::size_t i = 0; i < 8; ++i) h[i] = static_cast<std::uint8_t>((tag >> (8 * i)) & 0xff);
    h[31] = 0x5a;
    return h;
}
std::uint64_t base_at(std::uint64_t agc) {
    std::uint64_t base = 0;
    (void)nat::get_block_reward(300'000, 300, agc, nat::hf_rules_version(MAJOR), base);
    return base;
}
// The cold-boot KAT's block: one coinbase output, no transactions.
BlockEntry make_block(std::uint64_t timestamp, const Hash& prev, std::uint32_t nonce, std::uint64_t height,
                      std::uint64_t reward) {
    std::vector<std::uint8_t> b;
    const auto v = [&](std::uint64_t x) { nat::blob_write_varint(b, x); };
    v(MAJOR); v(MAJOR); v(timestamp);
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
    nat::EvaluatedBlock ev;
    std::string why;
    if (nat::evaluate_block(e, ev, why) != nat::EvalStatus::Ok) return Hash{};
    return ev.input.identity.id;
}
nat::ChainRow root_row() {
    nat::ChainRow row;
    row.height = ROOT; row.id = tag_id(ROOT); row.prev_id = tag_id(ROOT - 1); row.timestamp = ts_at(ROOT);
    row.major_version = MAJOR; row.minor_version = MAJOR; row.block_weight = 80; row.long_term_weight = 80;
    row.difficulty = u128_of(DIFF); row.cumulative_difficulty = u128_of(DIFF * ROOT);
    row.already_generated_coins = pathb_kat::kTailAgc;
    row.pow_verified = true;
    return row;
}
struct Chain {
    std::vector<BlockEntry> blocks;  // [k] at ROOT + k, k >= 1
    std::vector<Hash> ids;           // [k] at ROOT + k
    Chain() : blocks(GAP + 1), ids(GAP + 1) {
        ids[0] = root_row().id;
        std::uint64_t agc = pathb_kat::kTailAgc;
        for (std::uint64_t k = 1; k <= GAP; ++k) {
            const std::uint64_t h = ROOT + k;
            blocks[k] = make_block(ts_at(h), ids[k - 1], static_cast<std::uint32_t>(h * 31), h, base_at(agc));
            agc = nat::accumulate_generated_coins(agc, base_at(agc));
            ids[k] = id_of(blocks[k]);
        }
    }
};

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

// The medians read with a seed that are not the branch view's, over the whole test; the ones compared.
std::uint64_t g_medians_other = 0, g_medians_same = 0;

// ---- one node's Monero side, as the daemon builds it ----------------------------
// `floor`: the first rows floor, or none: an index that keeps the count and hears no report.
struct Monero {
    ModelVerifier mv;
    nat::LightVerifierPowSource<ModelVerifier> src{mv};
    ChainIndex idx;
    pb::PathbFollowerRows rows;
    pb::FollowerBranchView view{rows};
    pb::SeedMemo seeds;
    pb::SeedRowsHold hold;

    static ChainIndexOptions options(std::optional<std::uint64_t> floor) {
        ChainIndexOptions o;
        o.net = nat::XmrNet::Regtest;
        o.require_pow = false;
        o.rows_floor = floor;
        return o;
    }
    Monero(const std::filesystem::path& table, std::optional<std::uint64_t> floor)
        : idx(options(floor), src), rows(table.string()) {
        idx.subscribe_rows([this](const nat::ConsensusState& st, const nat::ChainRow& row, bool seeded) {
            rows.on_row(st, row, seeded);
        });
        rows.bind(&idx);
        hold = pb::index_seed_rows(idx, rows);
        if (floor) rows.keep_for_pool(0, std::nullopt);  // as a pool node before its first report
    }
    Monero(const Monero&) = delete;
    Monero& operator=(const Monero&) = delete;

    void boot() {
        std::vector<nat::DifficultyRow> window;
        std::vector<std::uint64_t> stamps;
        for (std::uint64_t h = ROOT + 1 - nat::DIFFICULTY_BLOCKS_COUNT; h <= ROOT; ++h) {
            window.push_back(nat::DifficultyRow{ts_at(h), u128_of(DIFF * h)});
            if (h + nat::BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW > ROOT) stamps.push_back(ts_at(h));
        }
        const std::vector<std::uint64_t> weights(nat::CRYPTONOTE_REWARD_BLOCKS_WINDOW, root_row().block_weight);
        const std::uint64_t seed = nat::rx_seedheight(ROOT + 1);
        idx.seed_direct(root_row(), window, weights, weights, stamps, {{seed, tag_id(seed)}});
    }
    std::uint64_t tip() const {
        const auto t = idx.tip();
        return t ? t->height : 0;
    }
    std::uint64_t oldest() const {
        const auto r = idx.oldest_row();
        return r ? r->height : 0;
    }
    // Monero makes the blocks up to `to`.
    bool walk(const Chain& c, std::uint64_t to) {
        for (std::uint64_t h = tip() + 1; h <= to; ++h)
            if (idx.offer_block(nullptr, c.blocks[h - ROOT], false).outcome != nat::OfferOutcome::Connected) return false;
        return tip() == to;
    }
    std::optional<pb::SeedAnswer> seed_of(const pb::Hash32& p_r) {
        std::optional<pb::SeedAnswer> out;
        hold([&](const pb::ISeedRows& r) { out = seeds.seed_of(r, p_r); });
        std::optional<std::uint64_t> m;
        if (out && out->median60 && pb::timestamp_median_for_child(view, p_r, m).selected())
            ++(m == out->median60 ? g_medians_same : g_medians_other);
        return out;
    }
    pb::PathbNodeIo io() {
        pb::PathbNodeIo o;
        o.monero = &view;
        o.resolve_pr = [this](const pb::Hash32& p_r) {
            return pb::resolve_pr_on_branch(view, rows, p_r,
                                            [this](const pb::Hash32& id) { return idx.verified_child_version(id); });
        };
        o.seed_of = [this](const pb::Hash32& p_r) { return seed_of(p_r); };
        o.verify = [](const pb::HashingBlob&, std::uint64_t, const pb::Hash32&) { return true; };
        o.monero_tip = [this]() -> std::optional<std::uint64_t> { return tip(); };
        o.monero_block_at = [this](std::uint64_t h) -> std::optional<pb::Hash32> {
            const auto b = idx.by_height(h);
            if (!b) return std::nullopt;
            return b->id;
        };
        o.tx_source = []() { return std::vector<pb::TemplateTx>{}; };
        return o;
    }
};

// ---- the pool --------------------------------------------------------------------
// The first rows floor of a start with this pool's identity, raw as the scripted net's.
std::uint64_t first_floor() {
    return pb::first_rows_floor(pb::kRuledLaneParams, pb::LaneNet::Regtest, 0, std::nullopt,
                                pb::RawStartInputs{std::nullopt, std::to_string(POOL_H)});
}
// The rows' part of a pass of the serve loop.
void rows_pass(Monero& m, const pb::PathbNode& n) {
    pb::pool_rows_pass(m.idx, m.rows, n.monero_rows_floor(), n.best_monero_parent());
}
pb::PathbNodeConfig config(const pathb_kat::KatNet& net, const Chain& c, bool launch) {
    pb::PathbNodeConfig n = pathb_kat::Harness(net).config(pathb_kat::kat_table(net), launch);
    n.identity.height = POOL_H;
    n.genesis_prev = c.ids[POOL_H - ROOT];
    return n;
}
// How far the pool's newest share stands behind the Monero tip.
std::uint64_t behind(const Monero& m, const pb::PathbNode& n) { return m.tip() + 1 - n.tree().best().h; }
// The floor by its words, not by the function under test. No store of this test is ever cut, so the lowest pool block
// held is position 0's, and its window reads the 735 rows under its record. The first floor lies 97 rows lower, as for the
// receipts of the bins open at a tip on that record; it comes up as the newest share leaves those bins behind.
std::uint64_t floor_due(const pb::PathbNode& n) {
    const pb::LaneView v = n.store().view_at(n.store().best_tip());
    const std::uint64_t open = v.record(v.pos()) - (pb::kOpenBins + pb::kFreshMax - 1);
    return std::min(v.record(0), open) - pb::DIFFICULTY_BLOCKS_COUNT;
}
// The oldest row an index holds at the tip `m` under that floor: the boot row until the count lets rows go.
std::uint64_t oldest_due(std::uint64_t m, std::uint64_t floor) {
    if (m - ROOT + 1 <= COUNT) return ROOT;
    return std::max(ROOT, std::min(m + 1 - COUNT, floor));
}

// One share of a node on its newest one, as the serve loop and a miner make it.
struct Share {
    pb::TemplateStatus status = pb::TemplateStatus::Defer;
    pb::NodeAction action = pb::NodeAction::None;
    std::uint64_t h = 0;
    std::vector<std::uint8_t> frame;
    bool placed() const { return status == pb::TemplateStatus::Ok && action == pb::NodeAction::Placed && !frame.empty(); }
};
// The job of a template for one of two payees, its share's nonce given.
std::optional<pb::PathbJob> job_of(pb::PathbNode& n, Monero& m, const pathb_kat::KatNet& net, const pb::PathbTemplate& t,
                                   std::uint32_t nonce) {
    if (t.status != pb::TemplateStatus::Ok) return std::nullopt;
    pb::PathbSession session;
    session.payee = net.refs[nonce % 2];
    for (int i = 0; i < 4; ++i) session.extra_nonce[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(nonce >> (8 * i));
    return pathb_kat::job_seeded(n.make_job(t, session), [&m](const pb::Hash32& p_r) { return m.seed_of(p_r); });
}
Share make_share(pb::PathbNode& n, Monero& m, const pathb_kat::KatNet& net, std::uint32_t nonce) {
    Share s;
    const pb::PathbTemplate t = pathb_kat::listed(n, n.make_template(0));
    s.status = t.status;
    s.h = t.h;
    const std::optional<pb::PathbJob> job = job_of(n, m, net, t, nonce);
    if (!job) return s;
    s.action = n.on_own_share(*job, nonce, pb::Hash32{}).action;
    if (s.action != pb::NodeAction::Placed) return s;
    if (const pb::CarrierBodyV3* b = n.bodies().get(n.tree().best().id))
        s.frame = pb::encode_fc_carrier(0, *b, pb::kRMax).value_or(std::vector<std::uint8_t>{});
    return s;
}
// A share on a node's newest one that is given to nobody yet: its receipt, as another node would send it.
std::vector<std::uint8_t> late_receipt(pb::PathbNode& n, Monero& m, const pathb_kat::KatNet& net, std::uint32_t nonce) {
    const std::optional<pb::PathbJob> job = job_of(n, m, net, pathb_kat::listed(n, n.make_template(0)), nonce);
    if (!job) return {};
    pb::ReceiptBodyV3 r = job->body;
    r.blob.nonce = nonce;
    return pb::encode_fb_receipts(0, std::vector<pb::ReceiptBodyV3>{r}, pb::kRuledLaneParams).value_or(std::vector<std::uint8_t>{});
}
// `count` shares while Monero stands, each placed by both.
bool even_shares(pb::PathbNode& a, pb::PathbNode& b, Monero& m, const pathb_kat::KatNet& net, std::uint32_t count,
                 std::vector<std::vector<std::uint8_t>>* frames = nullptr) {
    for (std::uint32_t i = 0; i < count; ++i) {
        const Share s = make_share(a, m, net, i);
        if (!s.placed() || b.on_carrier(0, s.frame).action != pb::NodeAction::Placed) return false;
        if (frames) frames->push_back(s.frame);
    }
    return true;
}
// A node from its store, as after a stop: none of its windows is in memory.
std::unique_ptr<pb::PathbNode> reopened(const pathb_kat::MemoryKv& kept, const pathb_kat::KatNet& net, const Chain& c, Monero& m,
                                        std::uint64_t depth = pb::journal_j0(pb::kRuledLaneParams, pb::kSealDepth)) {
    pathb_kat::MemoryKv kv = kept;
    pb::LoadInputs in;
    in.T = pathb_kat::kat_table(net);
    in.journal_depth = depth;
    pb::LoadResult lr = pb::pathb_load(kv, net.pool_id, net.rules_g, in);
    if (lr.fault != pb::StoreFault::None || !lr.state) return nullptr;
    pb::PathbNodeConfig n = config(net, c, true);
    n.journal_depth = depth;
    return std::make_unique<pb::PathbNode>(n, m.io(), std::move(*lr.state), nullptr);
}
std::string at(std::uint64_t lag) { return std::to_string(lag) + " blocks behind"; }

// ---- F, M: shares that come too slowly ------------------------------------------
void fall(const Chain& c, const pathb_kat::KatNet& net, const std::filesystem::path& dir) {
    constexpr std::uint64_t STEP = 9;    // Monero blocks between two shares
    constexpr std::uint64_t STEPS = 210;
    constexpr std::uint32_t EVEN = 20;
    Monero one(dir / "fall_rows", first_floor()), two(dir / "fall_count", std::nullopt);
    one.boot();
    two.boot();
    pathb_kat::MemoryKv store_c;
    pb::PathbNode a(config(net, c, true), one.io(), nullptr), b(config(net, c, false), one.io(), nullptr),
            count(config(net, c, false), two.io(), &store_c);
    std::vector<std::vector<std::uint8_t>> frames;
    bool ok = one.walk(c, POOL_H + 2) && two.walk(c, POOL_H + 2) && even_shares(a, b, one, net, EVEN, &frames);
    for (const auto& f : frames) ok = ok && count.on_carrier(0, f).action == pb::NodeAction::Placed;
    check(ok && behind(one, a) == 0, "fall: twenty shares on the Monero tip, placed by all three nodes");
    if (!ok) return;

    std::uint64_t lag = 0, went = 0, rows_bad = 0, count_last = 0, count_stop = 0;
    pb::NodeEventResult stop;
    std::vector<std::vector<std::uint8_t>> late;  // from the first one the count's node defers
    for (std::uint64_t k = 1; k <= STEPS; ++k) {
        if (!one.walk(c, one.tip() + STEP) || !two.walk(c, two.tip() + STEP)) break;
        rows_pass(one, a);
        rows_pass(two, count);  // an index that declares no pool
        lag = behind(one, a);
        if (rows_bad == 0 && one.oldest() != oldest_due(one.tip(), floor_due(a))) rows_bad = lag;
        const Share s = make_share(a, one, net, static_cast<std::uint32_t>(1000 + k));
        if (!s.placed() || b.on_carrier(0, s.frame).action != pb::NodeAction::Placed) break;
        went = lag;
        if (count_stop == 0) {
            const pb::NodeEventResult r = count.on_carrier(0, s.frame);
            if (r.action == pb::NodeAction::Placed) {
                count_last = lag;
            } else {
                count_stop = lag;
                stop = r;
            }
        }
        if (count_stop != 0) late.push_back(s.frame);
    }
    std::printf("  fall: %llu steps of %llu blocks; %llu behind at the last share; the oldest row %llu of a boot row %llu; "
                "the count alone: placed to %llu, not at %llu\n",
                static_cast<unsigned long long>(STEPS), static_cast<unsigned long long>(STEP), static_cast<unsigned long long>(went),
                static_cast<unsigned long long>(one.oldest()), static_cast<unsigned long long>(ROOT),
                static_cast<unsigned long long>(count_last), static_cast<unsigned long long>(count_stop));
    check(went == 7 * STEPS + 2 && went > LAST,
          "fall: nine Monero blocks a share: the pool goes on past the lag where the count alone ends, each share built, "
          "placed and judged (stopped at " + at(lag) + ", the last share " + at(went) + ")");
    check(rows_bad == 0 && one.oldest() > ROOT && one.oldest() + COUNT < one.tip() + 1,
          "fall: at every step the index holds the rows from the pool's floor up and no older one (the first wrong step " +
                  at(rows_bad) + ", now from " + std::to_string(one.oldest()) + ")");
    check(count_last <= LAST && count_last + STEP > LAST && count_stop > LAST && stop.action == pb::NodeAction::Parked &&
                  stop.admit.missing == pb::Missing::MissingBlock,
          "fall: the control: with the count alone a node places the shares to " + at(count_last) + " and defers the one at " +
                  std::to_string(count_stop) + " for a missing row");

    // M: that node's store beside the rows
    const std::unique_ptr<pb::PathbNode> again = reopened(store_c, net, c, one);
    std::size_t placed = 0;
    if (again)
        for (const auto& f : late) {
            if (again->on_carrier(0, f).action != pb::NodeAction::Placed) break;
            ++placed;
        }
    check(again && !late.empty() && placed == late.size() && again->lane_digest() == b.lane_digest(),
          "more: the frames deferred without the rows are placed with them, in order, none struck, to the same lane state (" +
                  std::to_string(placed) + " of " + std::to_string(late.size()) + ")");

    // F: the climb back
    std::uint64_t climbed = 0;
    bool level = false;
    while (went == 7 * STEPS + 2 && !level && climbed < went) {
        const Share s = make_share(a, one, net, static_cast<std::uint32_t>(5000 + climbed));
        if (!s.placed() || b.on_carrier(0, s.frame).action != pb::NodeAction::Placed) break;
        ++climbed;
        level = s.h == one.tip() + 1;
    }
    check(level && climbed == (went - pb::kFreshMax) / pb::kFreshMax,
          "fall: Monero stands and the pool climbs back two blocks a share, to a share on the tip (" + std::to_string(climbed) +
                  " shares, level " + std::to_string(level ? 1 : 0) + ")");
}

// ---- P: no share at all ----------------------------------------------------------
void pause(const Chain& c, const pathb_kat::KatNet& net, const std::filesystem::path& dir) {
    const std::filesystem::path table = dir / "pause_rows";
    Monero m(table, first_floor());
    m.boot();
    pathb_kat::MemoryKv store;
    pb::PathbNode a(config(net, c, true), m.io(), &store), b(config(net, c, false), m.io(), nullptr);
    bool ok = m.walk(c, POOL_H + 2) && even_shares(a, b, m, net, 20);
    check(ok && behind(m, a) == 0, "pause: twenty shares on the Monero tip, placed by both nodes");
    if (!ok) return;
    ok = m.walk(c, m.tip() + PAUSE);
    rows_pass(m, a);
    const std::uint64_t lag = behind(m, a);
    const std::uint64_t oldest = m.oldest(), due = oldest_due(m.tip(), floor_due(a));
    const Share s = make_share(a, m, net, 1000);
    const bool judged = s.placed() && b.on_carrier(0, s.frame).action == pb::NodeAction::Placed;
    check(ok && lag == PAUSE && lag > LAST && judged && oldest == due,
          "pause: after two days without a share the next one is built, placed and judged (" + at(lag) + ", rows from " +
                  std::to_string(oldest) + ")");
    if (!judged) return;

    // the builder stops: its rows' weights, its chain image, its store
    std::vector<std::uint8_t> image;
    std::string why;
    const bool kept = m.rows.save(why) && m.idx.save_snapshot(image, why);
    check(kept, "pause: the row weights and the chain image are written: " + why);
    const std::uint64_t up = m.tip() + DOWN;

    // it starts again when Monero is further on; its index walks before its store is opened
    {
        Monero r(table, first_floor());
        const bool rows = r.rows.load(why) && r.idx.load_snapshot(image, why);
        const std::string said = why;
        const bool walked = rows && r.walk(c, up);
        const std::unique_ptr<pb::PathbNode> n = walked ? reopened(store, net, c, r) : nullptr;
        if (n) rows_pass(r, *n);
        const std::uint64_t want = n ? oldest_due(up, floor_due(*n)) : 0;
        const Share x = n ? make_share(*n, r, net, 2000) : Share{};
        check(walked && x.placed() && behind(r, *n) == PAUSE + DOWN - 2 * pb::kFreshMax && r.oldest() == want,
              "pause: the builder started again from its chain image goes on where it stopped (image " + std::to_string(rows ? 1 : 0) +
                      (said.empty() ? "" : " " + said) + ", status " + std::to_string(static_cast<int>(x.status)) + ", rows from " +
                      std::to_string(r.oldest()) + ")");
    }
    // the image and the weights lost: the walk from the boot row brings both back
    {
        Monero r(dir / "pause_rows_lost", first_floor());
        r.boot();
        const bool walked = r.walk(c, up);
        const std::unique_ptr<pb::PathbNode> n = walked ? reopened(store, net, c, r) : nullptr;
        if (n) rows_pass(r, *n);
        const std::uint64_t want = n ? oldest_due(up, floor_due(*n)) : 0;
        const Share x = n ? make_share(*n, r, net, 2000) : Share{};
        check(walked && x.placed() && r.oldest() == want,
              "pause: started again without image and weights it walks from the boot row and goes on (status " +
                      std::to_string(static_cast<int>(x.status)) + ", rows from " + std::to_string(r.oldest()) + ")");
    }
}

// ---- R: the floor comes up to the lowest pool block held ---------------------------
void rise(const Chain& c, const pathb_kat::KatNet& net, const std::filesystem::path& dir) {
    constexpr std::uint64_t DEEP = 64;                                  // the journal of node a
    constexpr std::uint64_t UNDER = pb::kOpenBins + pb::kFreshMax - 1;  // 97: a carried receipt's tip under its carrier's parent
    constexpr std::uint32_t LEVEL = 20;                                 // the share that reaches the Monero tip
    constexpr std::uint32_t TOP = LEVEL + 98;                           // the last share, 118
    constexpr std::uint32_t PARENT = TOP - 64;                          // the oldest parent a may judge then: L - J, 54
    constexpr std::uint32_t LATE = 5;                                   // the share 97 blocks under it
    constexpr std::uint32_t KEEP = 72;                                  // a's own shares above PARENT are 64: a heavier branch
    // a's index hears a's floor; b's keeps every row from the first floor up. b is Monero blocks ahead, so its shares climb.
    Monero one(dir / "rise_rows", first_floor()), two(dir / "rise_all", first_floor());
    one.boot();
    two.boot();
    pb::PathbNodeConfig ca = config(net, c, true);
    ca.journal_depth = DEEP;
    pathb_kat::MemoryKv store_a;
    pb::PathbNode a(ca, one.io(), &store_a), b(config(net, c, false), two.io(), nullptr);

    // The pool climbs from its first share, at H + 96, to block H + 133, on the Monero tip, pauses for two days and climbs
    // again: the record of the share 54 is H + 201, that of the share 5 H + 104.
    std::vector<pb::Hash32> ids{a.tree().genesis().id};
    std::vector<std::uint8_t> late;
    std::uint64_t rows_bad = 0;
    bool ok = one.walk(c, POOL_H + 132) && two.walk(c, POOL_H + 132 + PAUSE);
    for (std::uint32_t x = 1; ok && x <= TOP; ++x) {
        if (x == LEVEL + 1) ok = one.walk(c, one.tip() + PAUSE);
        rows_pass(one, a);
        if (rows_bad == 0 && one.oldest() != oldest_due(one.tip(), floor_due(a))) rows_bad = x;
        const Share s = make_share(a, one, net, x);
        ok = ok && s.placed();
        if (!ok) break;
        ids.push_back(a.tree().best().id);
        if (x <= PARENT) ok = b.on_carrier(0, s.frame).action == pb::NodeAction::Placed;
        if (x == 1) b.note_caught_up();
        if (x == LATE) late = late_receipt(b, two, net, 9000);
    }
    rows_pass(one, a);
    const pb::LaneView v = a.store().view_at(a.store().best_tip());
    const bool as_meant = ok && v.pos() == TOP && one.tip() == two.tip() && a.store().base_pos() == PARENT &&
                          v.record(LATE) + UNDER == v.record(PARENT);
    check(as_meant, "rise: 118 shares are built and placed: a climb to the Monero tip, two days of pause, a climb (" +
                            std::to_string(ids.size() - 1) + " placed)");
    if (!as_meant) return;
    check(rows_bad == 0 && one.oldest() == floor_due(a) && one.oldest() > first_floor(),
          "rise: at every share the index holds exactly the rows from the floor up, and the floor has risen with the shares (the "
          "first wrong share " + std::to_string(rows_bad) + ", now from " + std::to_string(one.oldest()) + ")");

    // the lowest tip whose window a may still read, position 0 on the pool's starting block, and one block lower
    const auto rows_of = [&](std::uint64_t height) {
        pb::WindowInputs in;
        return one.view.window_inputs(c.ids[height - ROOT], MAJOR, in).selected();
    };
    const bool low = rows_of(POOL_H), under = rows_of(POOL_H - 1);
    check(low && !under, "rise: the window of the lowest pool block held, position 0, has its rows (" +
                                 std::to_string(low ? 1 : 0) + "), and there is no row more: one block lower the last one is "
                                 "gone (" + std::to_string(under ? 1 : 0) + ")");

    // b stands on PARENT: it carries the late receipt, and goes on alone for longer than a did
    const std::vector<pb::NodeEventResult> took = late.empty() ? std::vector<pb::NodeEventResult>{} : b.on_receipts(0, late);
    const bool in_hand = took.size() == 1 && took[0].action == pb::NodeAction::Pending;
    std::vector<std::vector<std::uint8_t>> branch;
    std::size_t carried = 0;
    for (std::uint32_t i = 0; in_hand && i < KEEP; ++i) {
        const Share s = make_share(b, two, net, 10000 + i);
        if (!s.placed()) break;
        if (i == 0)
            if (const pb::CarrierBodyV3* body = b.bodies().get(b.tree().best().id)) carried = body->carried.size();
        branch.push_back(s.frame);
    }
    // a, started again over the same rows: a window it judged before is not in memory, each is read from the rows
    const std::unique_ptr<pb::PathbNode> again = reopened(store_a, net, c, one, DEEP);
    const bool ready = again && branch.size() == KEEP && again->tree().best().id == ids.back() && again->store().base_pos() == PARENT;
    const pb::NodeAction first = ready ? again->on_carrier(0, branch.front()).action : pb::NodeAction::None;
    check(ready && carried == 1 && first == pb::NodeAction::SideBranch,
          "rise: a carrier on the oldest parent still judged, with a receipt made 97 blocks under it, is judged and placed "
          "(receipt in hand " + std::to_string(in_hand ? 1 : 0) + ", carried " + std::to_string(carried) + ", branch " +
                  std::to_string(branch.size()) + ", ready " + std::to_string(ready ? 1 : 0) + ", action " +
                  std::to_string(static_cast<int>(first)) + ")");
    for (std::size_t i = 1; ready && i < branch.size(); ++i) (void)again->on_carrier(0, branch[i]);
    check(ready && again->tree().best().id == b.tree().best().id && again->lane_digest() == b.lane_digest(),
          "rise: that branch is the heavier one and is adopted, to the same lane state (the best share at " +
                  std::to_string(again ? again->tree().best().pos : 0) + ")");
}

// ---- O: the newest share on a Monero block that lost its race ---------------------
void orphan(const Chain& c, const pathb_kat::KatNet& net, const std::filesystem::path& dir) {
    const std::filesystem::path table = dir / "orphan_rows";
    constexpr std::uint64_t RACE = POOL_H + 3;  // the height two blocks race for
    const BlockEntry rival = make_block(ts_at(RACE) + 1, c.ids[RACE - 1 - ROOT], 7, RACE, base_at(pathb_kat::kTailAgc));
    const Hash lost = id_of(rival);
    constexpr std::uint64_t EARLY = ROOT + 20;  // a race before the pool, below every row it needs
    const BlockEntry early = make_block(ts_at(EARLY) + 1, c.ids[EARLY - 1 - ROOT], 7, EARLY, base_at(pathb_kat::kTailAgc));
    const Hash old = id_of(early);
    std::vector<std::uint8_t> image;
    pathb_kat::MemoryKv store;
    std::string why;
    {
        Monero m(table, first_floor());
        m.boot();
        pb::PathbNode a(config(net, c, true), m.io(), &store);
        const bool raced = m.walk(c, EARLY) && m.idx.offer_block(nullptr, early, false).outcome == nat::OfferOutcome::StoredAsAlt &&
                           m.rows.weights(old).has_value();
        bool ok = m.walk(c, RACE - 1);
        for (std::uint32_t i = 0; i < 3; ++i) ok = ok && make_share(a, m, net, i).placed();
        // the pool sees the rival first, and its newest share is made on it
        ok = ok && m.idx.offer_block(nullptr, rival, false).outcome == nat::OfferOutcome::Connected && make_share(a, m, net, 3).placed();
        const bool stands = ok && a.best_monero_parent() == std::optional<pb::Hash32>(lost);
        // Monero goes on from the other block; the pool stops for two days
        const bool turned = stands && m.idx.offer_block(nullptr, c.blocks[RACE - ROOT], false).outcome == nat::OfferOutcome::StoredAsAlt &&
                            m.idx.offer_block(nullptr, c.blocks[RACE + 1 - ROOT], false).outcome == nat::OfferOutcome::Reorged &&
                            m.walk(c, RACE + PAUSE);
        rows_pass(m, a);
        const bool kept = turned && m.rows.save(why) && m.idx.save_snapshot(image, why);
        check(stands && turned && kept,
              "orphan: the newest share stands on a Monero block that then lost its race, two days pass, the node stops (" + why + ")");
        check(raced && kept && !m.rows.weights(old).has_value() && m.rows.weights(lost).has_value(),
              "orphan: the save drops a lost block below the pool's floor and keeps the one its newest share stands on");
        if (!kept) return;
    }
    {
        Monero r(table, first_floor());
        const bool walked = r.rows.load(why) && r.idx.load_snapshot(image, why) && r.walk(c, RACE + PAUSE + DOWN);
        const std::unique_ptr<pb::PathbNode> n = walked ? reopened(store, net, c, r) : nullptr;
        if (n) rows_pass(r, *n);
        const bool only_kept = walked && !r.idx.held_row(lost).has_value() && r.rows.block(lost).has_value();
        const bool saved = n && r.rows.save(why);  // the pass's save, by a node whose index does not hold the block
        const Share x = n ? make_share(*n, r, net, 2000) : Share{};
        check(only_kept && saved && x.placed() && behind(r, *n) == PAUSE + DOWN - pb::kFreshMax,
              "orphan: started again, no index holds that block and its kept row does: the next share is built and placed (row " +
                      std::to_string(only_kept ? 1 : 0) + ", status " + std::to_string(static_cast<int>(x.status)) + ", " + why + ")");
    }
    {
        Monero r(table, first_floor());
        const bool loaded = r.rows.load(why) && r.idx.load_snapshot(image, why);
        check(loaded && r.rows.block(lost).has_value(), "orphan: the row is there after that node's save and one more start (" + why + ")");
    }
    {   // the chain image lost: the walk from the boot row brings every main-chain row, and that block's kept row is all there is
        Monero r(table, first_floor());
        const bool loaded = r.rows.load(why);
        r.boot();
        const bool walked = loaded && r.walk(c, RACE + PAUSE + DOWN);
        const std::unique_ptr<pb::PathbNode> n = walked ? reopened(store, net, c, r) : nullptr;
        if (n) rows_pass(r, *n);
        const bool only_kept = walked && !r.idx.held_row(lost).has_value() && r.rows.block(lost).has_value();
        const Share x = n ? make_share(*n, r, net, 2001) : Share{};
        check(only_kept && x.placed() && behind(r, *n) == PAUSE + DOWN - pb::kFreshMax,
              "orphan: started again without the image, after a walk from the boot row, the next share is built and placed (row " +
                      std::to_string(only_kept ? 1 : 0) + ", status " + std::to_string(static_cast<int>(x.status)) + ", " + why + ")");
    }
}

// ---- N: the median with the seed ---------------------------------------------------
// Monero's blocks are 120 s apart here, so the median at a height is the middle of the 30th and the 31st block down from it.
void median(const Chain& c, const std::filesystem::path& dir) {
    constexpr std::uint64_t WIN = nat::BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW;
    const auto due = [](std::uint64_t h) { return std::optional<std::uint64_t>(ts_at(h) - 60 * (WIN - 1)); };
    Monero pool(dir / "median_pool", first_floor()), count(dir / "median_count", std::nullopt);
    pool.boot();
    count.boot();
    // the rows held at the boot row, 10 above it and one window above it: 1, 11 and 60 of the 60, the others seeded ones
    bool ok = pool.walk(c, ROOT + WIN - 1);
    std::size_t right = 0;
    for (const std::uint64_t k : {std::uint64_t{0}, std::uint64_t{10}, WIN - 1}) {
        std::optional<std::uint64_t> m;
        const bool read = pb::timestamp_median_for_child(pool.view, c.ids[k], m).selected();
        const std::optional<pb::SeedAnswer> a = pool.seed_of(c.ids[k]);
        right += read && a && m == due(ROOT + k) && a->median60 == m ? 1 : 0;
    }
    check(ok && right == 3,
          "median: parents at the boot row, 10 and 59 above it: with the seed the branch view's median, over held and seeded "
          "rows (" + std::to_string(right) + " of 3)");

    ok = pool.walk(c, ROOT + GAP) && count.walk(c, ROOT + GAP);
    // the lowest parent a share of this pool can have, its starting block; and a parent 10 above the oldest row that an index
    // without the pool's floor holds: its seed's height is far below, its 60 times are not all there
    const std::uint64_t low = count.oldest() + 10;
    const Hash low_seed = c.ids[nat::rx_seedheight(low + 1) - ROOT];
    const std::optional<pb::SeedAnswer> own = pool.seed_of(c.ids[POOL_H - ROOT]);
    check(ok && own && own->median60 == due(POOL_H) && pool.seeds.stats().no_median == 0,
          "median: with the pool's rows kept, the pool's own starting block 2,000 deep has its median; no seed came without one");
    std::optional<std::uint64_t> m;
    const std::optional<pb::SeedAnswer> gone = count.seed_of(c.ids[low - ROOT]);
    check(ok && count.oldest() > ROOT && gone && gone->id == low_seed && !gone->median60 &&
                  !pb::timestamp_median_for_child(count.view, c.ids[low - ROOT], m).selected(),
          "median: with the count alone, a parent 10 above the oldest row: the seed is known, the median is not");
    check(count.seeds.stats().no_median == 1 && count.seed_of(c.ids[low - ROOT]) && count.seeds.stats().no_median == 2,
          "median: each seed given without a median is counted, from the walk and from the memo");
    // the first parent with all its 60 rows, and the last one without
    const std::uint64_t whole = count.oldest() + WIN - 1;
    const std::optional<pb::SeedAnswer> all = count.seed_of(c.ids[whole - ROOT]), short1 = count.seed_of(c.ids[whole - 1 - ROOT]);
    check(ok && all && all->median60 == due(whole) && short1 && !short1->median60,
          "median: a parent 59 above the oldest row has all 60 times, one 58 above has 59 and no median");
    check(g_medians_other == 0 && g_medians_same > 0,
          "median: every median read with a seed in this test is the branch view's (" + std::to_string(g_medians_same) + " same, " +
                  std::to_string(g_medians_other) + " other)");
}

}  // namespace

int main() {
    std::printf("v37_xmr_pathb_behind_kat\n");
    const std::filesystem::path dir =
            std::filesystem::temp_directory_path() / ("v37-xmr-behind-" + std::to_string(::getpid()));
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const Chain c;
    const pathb_kat::KatNet net;
    check(COUNT == ChainIndexOptions{}.row_retention && LAST == 1313,
          "the count of this test is the shipped one: 2,048 rows hold the window of a parent up to 1,313 blocks deep");
    fall(c, net, dir);
    pause(c, net, dir);
    rise(c, net, dir);
    orphan(c, net, dir);
    median(c, dir);
    std::filesystem::remove_all(dir);
    return pathb_kat::finish("v37_xmr_pathb_behind_kat");
}
