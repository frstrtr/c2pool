// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ---------------------------------------------------------------------------
// src/c2pool/v37/test/v37_xmr_pathb_pass_measure.cpp
//
// How long one pass of the serve loop holds the node's lock, part by part, by
// the number of Monero rows the node keeps: while it is held no frame and no
// share is judged. The loop makes a pass at every new best tip, so this is
// what each share of the pool costs a node. A pool that fell behind Monero
// keeps one row a Monero block; the rows given are held by a real chain index
// and follower table, under a real node whose pool has a full journal of
// shares and climbs, two blocks a share, until it is level with Monero.
//
//   view      the node's state read for the pass (run_pathb's node_view); it
//             walks the pending receipts, and once here the open bins, as the
//             daemon does once a status period
//   template  make_template at a new best tip: that tip's window read from the
//             735 rows under it
//   list      the receipts the next carrier carries (carried_step), the keys of
//             the template's window given to the node before it
//   flag      unverified_claims
//   share     beside the pass: one own share judged and placed
//   prune     once a minute, not at every pass
// The relay's with_node holds the lock for exactly one of these calls. Each is
// timed with no pending receipt and with as many of the other nodes' as a node
// keeps; with --own also beside so many of the node's own miners', which it
// keeps all: each cost it a hash and leaves with its bin. Beside those also a
// PEER's carrier that has room and carries none of them: the node looks at every
// waiting receipt to say what it left out. Then the template once more while
// another thread writes the chain image, which holds the index's lock; and the
// row weights' save, which the loop's thread makes once a minute without the
// node's lock.
// Then the job of one miner (make_job), which the listener makes for each of its
// connections at every template, from the template alone, without the node's lock:
// with two payees in the window and with as many as the test net has, with an
// empty block and with a full one. The keys of the template's outputs are derived
// once before its jobs, without the lock too.
// Then the same for a window of the largest size, as many payees as a block at the
// pool's Monero height has outputs for (N; 3,747 at a zone median of 300,000):
// what make_template copies for the jobs under the lock, the derivation of the
// keys without it, the keys given to a cache, the copy when the node has the keys
// already, one miner's job. Its payees are pairs of public points the net has: no
// key is made for them. The leg puts that window into a template: no share made it.
//
// NOT DRIVEN: the wait for the lock behind the relay's threads; the Monero
// source and its transactions (the templates of the passes are empty; those of
// the jobs' full block are ids and weights alone); RandomX (the model answers at
// once); the jobs' way to the miners; the seed memo's event at a new Monero tip;
// the web view and the log.
//
// A program to run by hand, on the machine in question. It judges nothing: its
// numbers are the machine's, so it is no test, it is not registered with ctest
// and no CI list builds it.
//
//   cmake --build <dir> --target v37_xmr_pathb_pass_measure
//   <dir>/src/c2pool/v37/test/v37_xmr_pathb_pass_measure [rows ...] [--own receipts ...]
//
// The rows given, or 2048 22432 263632, ascending; about 1 kB of memory a row.
// The own receipts given, ascending, or none: the most a node can have is what
// it hashes in the time of 96 Monero blocks. Each is held as a whole body, with
// its places in the node's indexes: give large counts the memory for it.
// ---------------------------------------------------------------------------

#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <thread>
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
using nat::Hash;

namespace c2pool::xmr::pathb {
struct PathbNodeTestAccess {
    static void hold_ref(PathbNode& n, const XmrKeyRef& r) { (*n.refs_)[key_ref_identity(r)] = r; }
};
}  // namespace c2pool::xmr::pathb

namespace {

// v37_xmr_pathb_behind_kat's Monero: blocks on one boot row, in tail emission, and its pool
constexpr std::uint8_t  MAJOR  = nat::MAX_IMPLEMENTED_HF_VERSION;
constexpr std::uint64_t ROOT   = 10000;
constexpr std::uint64_t POOL_H = ROOT + 1000;
constexpr std::uint64_t DIFF   = pathb_kat::kMonDiff;
constexpr int           PASSES = 20;  // a size, with and without receipts: the bins of the receipts stay open all the while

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
BlockEntry make_block(std::uint64_t timestamp, const Hash& prev, std::uint64_t height, std::uint64_t reward) {
    std::vector<std::uint8_t> b;
    const auto v = [&](std::uint64_t x) { nat::blob_write_varint(b, x); };
    v(MAJOR); v(MAJOR); v(timestamp);
    b.insert(b.end(), prev.begin(), prev.end());
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<std::uint8_t>((height >> (8 * i)) & 0xff));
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

std::uint64_t first_floor() {
    return pb::first_rows_floor(pb::kRuledLaneParams, pb::LaneNet::Regtest, 0, std::nullopt,
                                pb::RawStartInputs{std::nullopt, std::to_string(POOL_H)});
}
nat::ChainIndexOptions index_options() {
    nat::ChainIndexOptions o;
    o.net = nat::XmrNet::Regtest;
    o.require_pow = false;
    o.rows_floor = first_floor();
    return o;
}

// One node's Monero side, its blocks made as it walks.
struct Monero {
    ModelVerifier mv;
    nat::LightVerifierPowSource<ModelVerifier> src{mv};
    nat::ChainIndex idx{index_options(), src};
    pb::PathbFollowerRows rows;
    pb::FollowerBranchView view{rows};
    pb::SeedMemo seeds;
    pb::SeedRowsHold hold;
    Hash prev{};
    Hash pool_block{};  // at POOL_H
    std::uint64_t height = ROOT;
    std::uint64_t agc = pathb_kat::kTailAgc;
    std::vector<pb::TemplateTx> txs;  // the source's transactions

    explicit Monero(const std::string& table) : rows(table) {
        idx.subscribe_rows([this](const nat::ConsensusState& st, const nat::ChainRow& row, bool seeded) { rows.on_row(st, row, seeded); });
        rows.bind(&idx);
        hold = pb::index_seed_rows(idx, rows);
        nat::ChainRow root;
        root.height = ROOT; root.id = tag_id(ROOT); root.prev_id = tag_id(ROOT - 1); root.timestamp = ts_at(ROOT);
        root.major_version = MAJOR; root.minor_version = MAJOR; root.block_weight = 80; root.long_term_weight = 80;
        root.difficulty = u128_of(DIFF); root.cumulative_difficulty = u128_of(DIFF * ROOT);
        root.already_generated_coins = agc;
        root.pow_verified = true;
        std::vector<nat::DifficultyRow> window;
        std::vector<std::uint64_t> stamps;
        for (std::uint64_t h = ROOT + 1 - nat::DIFFICULTY_BLOCKS_COUNT; h <= ROOT; ++h) {
            window.push_back(nat::DifficultyRow{ts_at(h), u128_of(DIFF * h)});
            if (h + nat::BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW > ROOT) stamps.push_back(ts_at(h));
        }
        const std::vector<std::uint64_t> weights(nat::CRYPTONOTE_REWARD_BLOCKS_WINDOW, root.block_weight);
        const std::uint64_t seed = nat::rx_seedheight(ROOT + 1);
        idx.seed_direct(root, window, weights, weights, stamps, {{seed, tag_id(seed)}});
        prev = root.id;
    }
    Monero(const Monero&) = delete;
    Monero& operator=(const Monero&) = delete;

    std::uint64_t held() const { return idx.sync_state().rows; }
    bool step() {
        ++height;
        const std::uint64_t reward = base_at(agc);
        const nat::OfferResult r = idx.offer_block(nullptr, make_block(ts_at(height), prev, height, reward), false);
        if (r.outcome != nat::OfferOutcome::Connected) {
            std::printf("block %llu did not connect: %s\n", static_cast<unsigned long long>(height), r.why.c_str());
            return false;
        }
        agc = nat::accumulate_generated_coins(agc, reward);
        prev = r.id;
        if (height == POOL_H) pool_block = r.id;
        return true;
    }
    std::optional<pb::SeedAnswer> seed_of(const pb::Hash32& p_r) {
        std::optional<pb::SeedAnswer> out;
        hold([&](const pb::ISeedRows& r) { out = seeds.seed_of(r, p_r); });
        return out;
    }
    pb::PathbNodeIo io() {
        pb::PathbNodeIo o;
        o.monero = &view;
        o.resolve_pr = [this](const pb::Hash32& p_r) {
            return pb::resolve_pr_on_branch(view, rows, p_r, [this](const pb::Hash32& id) { return idx.verified_child_version(id); });
        };
        o.seed_of = [this](const pb::Hash32& p_r) { return seed_of(p_r); };
        o.verify = [](const pb::HashingBlob&, std::uint64_t, const pb::Hash32&) { return true; };
        o.monero_tip = [this]() -> std::optional<std::uint64_t> { return height; };
        o.monero_block_at = [this](std::uint64_t h) -> std::optional<pb::Hash32> {
            const auto b = idx.by_height(h);
            if (!b) return std::nullopt;
            return b->id;
        };
        o.tx_source = [this]() { return txs; };
        return o;
    }
};

// The times of one part.
struct Times {
    std::vector<double> ms;
    template <class F>
    auto of(F&& fn) {
        const auto t0 = std::chrono::steady_clock::now();
        auto r = fn();
        ms.push_back(std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count());
        return r;
    }
    double longest() const { return ms.empty() ? 0 : *std::max_element(ms.begin(), ms.end()); }
    double median() const {
        if (ms.empty()) return 0;
        std::vector<double> v = ms;
        std::sort(v.begin(), v.end());
        return v[v.size() / 2];
    }
    std::string text(const char* name) const {
        char b[96];
        std::snprintf(b, sizeof b, " | %s %.3f / %.3f", name, median(), longest());
        return b;
    }
};

// What run_pathb's node_view reads of the node (its log strings left out).
std::uint64_t node_view(pb::PathbNode& n, std::uint64_t now_s) {
    const pb::CarrierNode& b = n.tree().best();
    std::uint64_t x = b.pos + n.rewind_base() + n.monero_rows_floor().value_or(0) + (n.best_monero_parent() ? 1 : 0);
    x += n.hold_state().hold ? 1 : 0;
    x += static_cast<std::uint64_t>(n.launch_reason()) + n.deferred().size() + (n.rests_on_claims() ? 1 : 0);
    for (const pb::PendingReceipt* r : n.pending().all())
        for (std::size_t i = 0; i < 8; ++i) x ^= std::uint64_t{r->id[i]} << (8 * i);
    const pb::LaneView v = n.store().view_at(b.id);
    x += (v.ok() ? v.leaf_count() : 0) + n.own_carriers() + n.own_orphaned() + n.repend_watch_size() + n.demoted_watch_size();
    x += n.status_sample(now_s, 30).open.placements;
    return x;
}

struct Pool {
    const pathb_kat::KatNet& net;
    Monero& m;
    pb::PathbNodeConfig config;
    std::unique_ptr<pb::PathbNode> node;
    std::uint32_t nonce = 0;
    std::uint64_t sum = 0;  // what the views read, printed, so that no read is left out
    std::size_t payees = 2;

    std::optional<pb::PathbJob> job(const pb::PathbTemplate& t, std::uint32_t extra) {
        pb::PathbSession session;
        session.payee = net.refs[extra % payees];
        for (int i = 0; i < 4; ++i) session.extra_nonce[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(extra >> (8 * i));
        return pathb_kat::job_seeded(node->make_job(t, session), [this](const pb::Hash32& p_r) { return m.seed_of(p_r); });
    }
    // One pass at a new best tip, then the share it makes possible.
    bool pass(Times& view, Times& tmpl, Times& list, Times& flag, Times& share) {
        pb::PathbNode& n = *node;
        sum += view.of([&] { return node_view(n, nonce); });
        pb::PathbTemplate t = tmpl.of([&] { return n.make_template(0); });
        if (t.status != pb::TemplateStatus::Ok) {
            std::printf("no template: status %d\n", static_cast<int>(t.status));
            return false;
        }
        if (t.work) t.work->derive();
        const pb::PathbNode::CarriedStep st = list.of([&] {
            if (t.work) n.hold_keys(*t.work);
            return n.carried_step(t.tip, t.h);
        });
        if (st.tip_is_best) t.carried = st.set;
        sum += flag.of([&] { return n.unverified_claims() ? 1 : 0; });
        const std::uint32_t x = ++nonce;
        const std::optional<pb::PathbJob> j = job(t, x);
        if (!j) return false;
        return share.of([&] { return n.on_own_share(*j, x, pb::Hash32{}).action; }) == pb::NodeAction::Placed;
    }
    // Receipts on the newest share until the node keeps no more.
    std::size_t fill(std::uint64_t cap) {
        pb::PathbNode& n = *node;
        const pb::PathbTemplate t = pathb_kat::listed(n, n.make_template(0));
        const std::optional<pb::PathbJob> j = job(t, 0x80000000u);
        for (std::uint32_t i = 0; j && n.pending().size() < cap && i < 2 * cap; ++i) {
            pb::ReceiptBodyV3 r = j->body;
            r.blob.nonce = i;
            const std::optional<std::vector<std::uint8_t>> f =
                pb::encode_fb_receipts(0, std::vector<pb::ReceiptBodyV3>{r}, pb::kRuledLaneParams);
            if (f) (void)n.on_receipts(0, *f);
        }
        return n.pending().size();
    }
    // Shares of the node's own miners on the newest share until `most` wait: each names a list of receipts that is not the
    // current one, so it goes in as a receipt.
    std::size_t fill_own(std::uint64_t most) {
        pb::PathbNode& n = *node;
        const pb::PathbTemplate t = pathb_kat::listed(n, n.make_template(0));
        std::optional<pb::PathbJob> j = job(t, 0x80000001u);
        if (j) j->carried_seq = 0;
        for (std::uint32_t i = 0; j && n.pending().own() < most && i < 2 * most; ++i)
            (void)n.on_own_share(*j, i, pb::Hash32{});
        return n.pending().own();
    }
    // A carrier of a peer on the best tip that carries no receipt: judged and placed, what it left out counted.
    bool peer_carrier(Times& peer) {
        pb::PathbNode& n = *node;
        pb::PathbTemplate t = pathb_kat::listed(n, n.make_template(0));  // its keys given to the node; its list replaced below
        if (t.status != pb::TemplateStatus::Ok) return false;
        const std::shared_ptr<pb::CarriedSet> none = std::make_shared<pb::CarriedSet>();
        none->tip = t.tip;
        none->h_c = t.h;
        none->receipts_root = n.tree().next_receipts_root(t.tip, none->ids);
        t.carried = none;
        const std::uint32_t x = ++nonce;
        const std::optional<pb::PathbJob> j = job(t, x);
        if (!j) return false;
        pb::CarrierBodyV3 c;
        c.own = j->body;
        c.own.blob.nonce = x;
        const std::optional<std::vector<std::uint8_t>> f = pb::encode_fc_carrier(0, c, pb::kRuledLaneParams.r_max);
        return f && peer.of([&] { return n.on_carrier(1, *f).action; }) == pb::NodeAction::Placed;
    }
};

// A pool from its first share, a journal long: nothing left of the pool before.
bool start_pool(Pool& p) {
    p.node = std::make_unique<pb::PathbNode>(p.config, p.m.io(), nullptr);
    for (std::uint64_t i = 0; i < pb::journal_j0(pb::kRuledLaneParams, pb::kSealDepth); ++i) {
        Times v, t, l, f, s;
        if (!p.pass(v, t, l, f, s)) return false;
    }
    return true;
}

bool measure(Pool& p, std::uint64_t rows, const std::vector<std::uint64_t>& owns) {
    while (p.m.held() < rows)
        if (!p.m.step()) return false;
    if (!start_pool(p)) return false;
    const std::uint64_t cap = pb::relay_horizons(pb::kRuledLaneParams).pending_cap;
    for (const bool full : {false, true}) {
        const std::size_t waiting = full ? p.fill(cap) : p.node->pending().size();
        Times view, tmpl, list, flag, share, beside, prune;
        for (int i = 0; i < PASSES; ++i)
            if (!p.pass(view, tmpl, list, flag, share)) return false;
        std::printf("%8llu rows, %6zu receipts waiting | ms, median / longest of %d%s%s%s%s%s", static_cast<unsigned long long>(p.m.held()),
                    waiting, PASSES, view.text("view").c_str(), tmpl.text("template").c_str(), list.text("list").c_str(),
                    flag.text("flag").c_str(), share.text("share").c_str());
        if (full) {
            std::atomic<bool> stop{false};
            std::thread writer([&] {
                std::vector<std::uint8_t> image;
                std::string why;
                while (!stop.load()) (void)p.m.idx.save_snapshot(image, why);
            });
            Times v2, l2, f2, s2;
            bool ok = true;
            for (int i = 0; i < PASSES && ok; ++i) ok = p.pass(v2, beside, l2, f2, s2);
            stop = true;
            writer.join();
            if (!ok) return false;
            prune.of([&] { return p.node->prune(p.nonce).written; });
            Times save;
            std::string why;
            save.of([&] { return p.m.rows.save(why); });
            std::printf("%s%s | without the lock:%s", beside.text("template beside an image write").c_str(), prune.text("prune").c_str(),
                        save.text("row weights' save").c_str() + 2);
        }
        std::printf("\n");
        std::fflush(nullptr);
    }
    for (const std::uint64_t most : owns) {
        const std::size_t own = p.fill_own(most), waiting = p.node->pending().size();
        Times view, tmpl, list, flag, share, peer;
        for (int i = 0; i < PASSES; ++i)
            if (!p.pass(view, tmpl, list, flag, share)) return false;
        for (int i = 0; i < PASSES; ++i)
            if (!p.peer_carrier(peer)) return false;
        std::printf("%8llu rows, %6zu receipts waiting, %zu of them own | ms, median / longest of %d%s%s%s%s%s%s\n",
                    static_cast<unsigned long long>(p.m.held()), waiting, own, PASSES, view.text("view").c_str(),
                    tmpl.text("template").c_str(), list.text("list").c_str(), flag.text("flag").c_str(),
                    share.text("share").c_str(), peer.text("a peer's carrier with room").c_str());
        std::fflush(nullptr);
    }
    return true;
}

// More than a block holds: ids and weights as v37_xmr_pathb_node_kat's full block has them.
std::vector<pb::TemplateTx> block_of_txs() {
    std::vector<pb::TemplateTx> v;
    for (std::uint64_t k = 0; k < 240; ++k) {
        pb::TemplateTx t;
        t.hash = tag_id(k);
        t.weight = 1400 + (k * 37) % 2048;
        t.fee = 30000000 + 7919 * k;
        v.push_back(t);
    }
    return v;
}

bool measure_jobs(Pool& p) {
    for (const std::size_t payees : {std::size_t{2}, p.net.refs.size()}) {
        p.payees = payees;
        p.m.txs.clear();
        if (!start_pool(p)) return false;
        for (const bool full : {false, true}) {
            if (full) p.m.txs = block_of_txs();
            Times keys, jobs;
            std::size_t outs = 0, txs = 0;
            for (int i = 0; i < PASSES; ++i) {
                Times v, t, l, f, s;
                if (!p.pass(v, t, l, f, s)) return false;  // a new best tip
                pb::PathbTemplate now = p.node->make_template(0);
                if (!now.work) return false;
                (void)keys.of([&] {
                    now.work->derive();
                    return true;
                });
                now = pathb_kat::listed(*p.node, std::move(now));
                for (int k = 0; k <= PASSES; ++k) {
                    const std::uint32_t x = 0x80000000u + static_cast<std::uint32_t>(k);
                    const std::optional<pb::PathbJob> j = jobs.of([&] { return p.job(now, x); });
                    if (!j) return false;
                    outs = j->miner_tx.outs.size();
                }
                txs = now.txs.size();
            }
            std::printf("a miner's job, %3zu outputs, %4zu transactions | ms, median / longest%s%s\n", outs, txs,
                        keys.text("a template's keys").c_str() + 2, jobs.text("each job").c_str());
            std::fflush(nullptr);
        }
    }
    return true;
}

// The keys of a window of the largest size, at the best tip of measure_jobs' last pool.
bool measure_keys(Pool& p) {
    pb::PathbNode& n = *p.node;
    pb::PathbTemplate t = pathb_kat::listed(n, n.make_template(0));
    if (t.status != pb::TemplateStatus::Ok) return false;
    const std::optional<pb::PathbJob> j = p.job(t, 0x80000000u);
    if (!j) return false;
    std::vector<pb::Hash32> points;  // public keys: the net's references, and the outputs of a job of the pool
    for (const pb::XmrKeyRef& r : p.net.refs) {
        points.push_back(r.spend);
        points.push_back(r.view);
    }
    for (const pb::MinerOut& o : j->miner_tx.outs) points.push_back(o.key);
    const std::size_t most = static_cast<std::size_t>(pb::window_params(t.window.inputs, t.window.v, pb::Hash32{}).N);
    if (most > points.size() * points.size()) return false;
    const std::shared_ptr<pb::Window> w = std::make_shared<pb::Window>();
    for (std::size_t i = 0; i < most; ++i) {
        pb::XmrKeyRef r;
        r.spend = points[i / points.size()];
        r.view = points[i % points.size()];
        pb::PathbNodeTestAccess::hold_ref(n, r);
        w->weight[pb::key_ref_identity(r)] = pb::Work(1);
    }
    w->W = pb::Work(w->weight.size());
    t.window.window = w;
    Times copy, keys, give, again, job;
    for (int i = 0; i < PASSES; ++i) {
        t.work = copy.of([&] { return n.work_of(t, n.tree().best()); });
        (void)keys.of([&] {
            t.work->derive();
            return true;
        });
        pb::KeyCache cache;
        if (!t.work->keys || !give.of([&] { return t.work->keys->into(cache); })) return false;
        if (!job.of([&] { return p.job(t, 0x80000000u + static_cast<std::uint32_t>(i)); })) return false;
    }
    n.hold_keys(*t.work);
    for (int i = 0; i < PASSES; ++i) (void)again.of([&] { return n.work_of(t, n.tree().best()); });
    std::printf("a window of %zu payees | ms, median / longest under the node's lock%s%s%s | without it%s%s\n", w->weight.size(),
                copy.text("the copy").c_str(), give.text("the keys given").c_str(), again.text("the copy, keys held").c_str(),
                keys.text("the keys derived").c_str(), job.text("a miner's job").c_str());
    std::fflush(nullptr);
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::uint64_t> sizes, owns;
    std::vector<std::uint64_t>* to = &sizes;
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--own")
            to = &owns;
        else
            to->push_back(std::strtoull(argv[i], nullptr, 10));
    }
    if (sizes.empty()) sizes = {2048, 22432, 263632};
    std::sort(sizes.begin(), sizes.end());
    std::sort(owns.begin(), owns.end());
    const std::filesystem::path dir =
            std::filesystem::temp_directory_path() / ("v37_xmr_pass_measure_" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    bool ok = true;
    {
        const pathb_kat::KatNet net;
        Monero m((dir / "row_weights").string());
        while (ok && m.height < POOL_H + 2) ok = m.step();
        pb::PathbNodeConfig c = pathb_kat::Harness(net).config(pathb_kat::kat_table(net), true);
        c.identity.height = POOL_H;
        c.genesis_prev = m.pool_block;
        Pool p{net, m, c, nullptr};
        for (const std::uint64_t n : sizes) ok = ok && measure(p, n, owns);
        ok = ok && measure_jobs(p);
        ok = ok && measure_keys(p);
        std::printf("(%llu)\n", static_cast<unsigned long long>(p.sum));
    }
    std::filesystem::remove_all(dir);
    return ok ? 0 : 1;
}
