// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ---------------------------------------------------------------------------
// src/impl/xmr/native/test/xmr_template_dup_tx_kat.cpp
//
// TEMPLATE DUP-TX: a template on a new tip must never carry a tx the chain it
// extends already mined (or a key image already spent there), our own found
// block must be checked for exactly that before PREFER-OWN adopts it, and an
// own fork that no peer adopts must not hold the node forever.
//
// THE DEFECT, as the publish-arm verify rig showed it (runs-fix-p2p): B's block
// 512 (a371d5df) mined tx 86f666b7; node A's pool learned that on its POOL
// thread, after the index had already moved the tip; A's template id=35 for
// h=513 on the NEW tip still carried 86f666b7; A found 8b2efacf on it; every
// monerod logged "attempting to add transaction already in blockchain" and
// dropped A's connection; A adopted its own invalid block (PREFER-OWN), mined
// 514..522 on it with peers=0, and never came back (a levin-only node cannot
// hear monerod's refusal, and monerod refuses to serve A's fork).
//
// Everything here runs on the REAL chain index (anchor-booted, stagenet
// numbers, real mainnet transactions in the blocks, a model RandomX verifier):
//
//   A  ORACLE    -- probe_mined() answers "mined / spent in the chain ending at
//                   this parent", and forgets on disconnect.
//   B  OWN BLOCK -- submit_own_block() refuses an own block that carries a tx
//                   already mined in its parent's chain, a key image already
//                   spent there (a tx_extra twin), or a duplicate; a clean own
//                   block still connects.
//   C  REORG     -- the Disconnected event carries the rolled-back bodies (the
//                   pool re-admits them; before: always empty), and the oracle
//                   follows the switch.
//   D  TEMPLATE  -- NativeMinerDataSource over the real index, with a pool that
//                   was NOT told about the block: the mined tx and the tx
//                   spending a mined key image are left out, the valid one is
//                   still served (good citizen).
//   E  GUARD     -- the own-fork liveness guard: adopted -> kept; unadopted
//                   with a peer on a rival -> abandoned after the bound (and
//                   not before), the rival followed; solo -> never; every peer
//                   lost -> abandoned.
//   F  OWN FORK  -- the guard against the peers' chains: our block at h is on
//                   the peer's chain, the peer's block at h+1 came first and our
//                   own sibling at h+1 won D-14; past the bound only the sibling
//                   is abandoned and the node is on the peer's branch.
//   G  ONE BLOCK  -- one_block_can_win(): can a block on this parent still be on
//                   the best chain, by the work of every chain the index knows:
//                   its own, a held branch, the peers' words. One more block at
//                   the parent's next height is a race; two are out of reach.
//
// All five are RED on 00bb77c0 (with the test surfaces stubbed in) and GREEN
// with the fix. Registered in BOTH `--target` lists in
// .github/workflows/build.yml (the #1539 lesson).
// ---------------------------------------------------------------------------

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "impl/xmr/native/anchor/xmr_anchor_codec.hpp"
#include "impl/xmr/native/chain/xmr_chain_index.hpp"
#include "impl/xmr/native/chain/xmr_pow_gate.hpp"
#include "impl/xmr/native/consensus/xmr_block_id.hpp"
#include "impl/xmr/native/consensus/xmr_block_parse.hpp"
#include "impl/xmr/native/contracts/fakes/fake_fetcher.hpp"
#include "impl/xmr/native/contracts/fakes/fake_txpool.hpp"
#include "impl/xmr/native/node/xmr_sync_driver.hpp"
#include "impl/xmr/native/node/xmr_sync_telemetry.hpp"
#include "impl/xmr/native/template/xmr_native_miner_data.hpp"
#include "impl/xmr/native/txpool/xmr_tx_decode.hpp"
#include "xmr_input_consensus_golden.hpp"
#include "xmr_p2p_kat_util.hpp"

namespace native = c2pool::xmr::native;
namespace kat    = c2pool::xmr::native::kat;
namespace T      = c2pool::xmr::native::test;

using native::BlockEntry;
using native::Hash;
using native::OfferOutcome;
using native::PeerRef;
using native::PeerSyncData;
using native::U128;

namespace {

constexpr std::uint64_t kAnchorHeight = 2204000;      // a real stagenet height, HF 16
constexpr std::uint64_t kAnchorTs     = 1788965550;
constexpr std::uint64_t kBase         = 600000000000ull;   // tail emission at these coins
constexpr std::uint64_t kBoundMs      = 10'000;

class ModelVerifier {
public:
    enum class VerifyStatus { Accept, BelowTarget, SeedNotResident, NotInitialized };
    bool prefetch_epoch(const Hash& current, const std::optional<Hash>& next) {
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
        for (int i = 0; i < 32; ++i) out[i] = static_cast<std::uint8_t>(i);
        return VerifyStatus::Accept;
    }

private:
    std::optional<Hash> cur_, nxt_;
};

void put_varint(std::vector<std::uint8_t>& o, std::uint64_t v) { native::blob_write_varint(o, v); }

Hash tag_hash(std::uint64_t seed, std::uint8_t tag) {
    Hash h{};
    for (std::size_t i = 0; i < 8; ++i) h[i] = static_cast<std::uint8_t>(seed >> (8 * i));
    for (std::size_t i = 8; i < h.size(); ++i) h[i] = static_cast<std::uint8_t>(tag + i);
    return h;
}

std::string hex8(const Hash& h) {
    char b[17];
    for (int i = 0; i < 8; ++i) std::snprintf(b + 2 * i, 3, "%02x", h[static_cast<std::size_t>(i)]);
    return std::string(b, 16);
}

// A structurally real HF-16 block: v2 coinbase paying `reward`, `txids` committed.
std::vector<std::uint8_t> build_blob(std::uint64_t height, std::uint64_t ts, const Hash* prev,
                                     std::uint32_t nonce, std::uint64_t reward,
                                     std::uint8_t flavour, const std::vector<Hash>& txids) {
    std::vector<std::uint8_t> b;
    put_varint(b, 16);
    put_varint(b, 16);
    put_varint(b, ts);
    if (prev) {
        b.insert(b.end(), prev->begin(), prev->end());
    } else {
        for (std::size_t i = 0; i < 32; ++i)
            b.push_back(static_cast<std::uint8_t>((height - 1 + i) ^ flavour));
    }
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<std::uint8_t>((nonce >> (8 * i)) & 0xff));
    put_varint(b, 2);
    put_varint(b, height + 60);
    put_varint(b, 1);
    b.push_back(native::TX_IN_GEN);
    put_varint(b, height);
    put_varint(b, 1);
    put_varint(b, reward);
    b.push_back(native::TX_OUT_TO_TAGGED_KEY);
    for (std::size_t i = 0; i < 33; ++i)
        b.push_back(static_cast<std::uint8_t>((i * 7u) ^ flavour ^ (height & 0xff)));
    {
        std::vector<std::uint8_t> extra;
        extra.push_back(0x01);
        for (std::size_t i = 0; i < 32; ++i)
            extra.push_back(static_cast<std::uint8_t>((i * 3u) + flavour));
        put_varint(b, extra.size());
        b.insert(b.end(), extra.begin(), extra.end());
    }
    b.push_back(0x00);
    put_varint(b, txids.size());
    for (const Hash& t : txids) b.insert(b.end(), t.begin(), t.end());
    return b;
}

Hash id_of_blob(const std::vector<std::uint8_t>& blob) {
    native::ParsedBlock pb;
    if (native::parse_block(blob, pb) != native::BlockParseStatus::Ok) return Hash{};
    return native::block_identity(blob.data(), pb).id;
}

// One real mainnet transaction.
struct Tx {
    Hash                      id{};
    std::vector<std::uint8_t> blob;
    std::vector<Hash>         kis;
};

Tx golden_tx(std::size_t i) {
    const auto& g = T::input_consensus_golden();
    Tx t;
    t.blob = kat::from_hex(g[i % g.size()].full_hex);
    native::DecodedTx d;
    native::decode_relayed_tx(t.blob, d);
    t.id  = d.id;
    t.kis = d.rct.key_images;
    return t;
}

// The same transaction with one tx_extra byte flipped: a different id spending
// the SAME key images (the double spend a block must never carry twice).
Tx twin_of(const Tx& src) {
    native::DecodedTx d;
    native::decode_relayed_tx(src.blob, d);
    Tx t;
    t.blob = src.blob;
    t.blob[d.prefix_size - d.w.extra_size] ^= 0x01;
    native::DecodedTx dt;
    native::decode_relayed_tx(t.blob, dt);
    t.id  = dt.id;
    t.kis = dt.rct.key_images;
    return t;
}

PeerRef peer(const char* addr, std::uint64_t id) {
    PeerRef p;
    p.addr    = addr;
    p.peer_id = id;
    return p;
}

native::AnchorBundle make_bundle(const Hash& id) {
    native::AnchorBundle b;
    b.network       = "stagenet";
    b.height        = kAnchorHeight;
    b.id            = id;
    b.prev_id       = tag_hash(kAnchorHeight - 1, 0x10);
    b.timestamp     = kAnchorTs;
    b.major_version = 16;
    b.cumulative_difficulty.hi = 0;
    b.cumulative_difficulty.lo = 0xc3772e00dbull;
    b.already_generated_coins  = 18163913490712907281ull;
    const std::uint64_t seed_h = native::rx_seedheight(b.height + 1);
    b.seed_ids.emplace_back(seed_h, tag_hash(seed_h, 0x20));
    U128 cd{};
    cd.lo = 0xc2cb6d9d38ull;
    for (std::size_t i = 0; i < native::ANCHOR_DIFFICULTY_WINDOW; ++i) {
        b.difficulty_window.emplace_back(1788876380ull + i * 37ull, cd);
        cd = native::u128_add(cd, U128{0, 3766353ull});
    }
    for (std::size_t i = 0; i < native::ANCHOR_SHORT_TERM_WEIGHTS; ++i)
        b.short_term_weights.push_back(87ull + (i % 5));
    b.long_term_weights.assign(native::ANCHOR_LONG_TERM_WEIGHTS, 176470ull);
    b.digest = native::anchor_digest(b);
    return b;
}

// The chain under test: an anchor-booted ChainIndex, synced, with a capture of
// every tx event it raises.
struct Chain {
    ModelVerifier                                 mv;
    native::LightVerifierPowSource<ModelVerifier> src{mv};
    native::ChainIndex*                           idx = nullptr;
    native::fakes::FakeFetcher                    fetcher;
    Hash                                          anchor_id{};
    std::vector<native::BlockTxEvent>             tx_events;
    PeerRef pa = peer("198.51.100.1:38080", 1001);
    PeerRef pb = peer("198.51.100.2:38080", 1002);
    bool    ok = false;

    explicit Chain(std::uint64_t bound_ms = kBoundMs,
                   std::uint64_t max_reorg = native::ChainIndexOptions{}.max_reorg_depth) {
        const std::vector<std::uint8_t> anchor_blob =
            build_blob(kAnchorHeight, kAnchorTs, nullptr, 0x0badc0de, kBase, 0x11, {});
        anchor_id = id_of_blob(anchor_blob);
        native::ChainIndexOptions o;
        o.net               = native::XmrNet::Stagenet;
        o.own_fork_bound_ms = bound_ms;
        o.max_reorg_depth   = max_reorg;
        idx = new native::ChainIndex(o, src);
        idx->set_fetcher(&fetcher);
        std::string why;
        ok = idx->boot_from_anchor(make_bundle(anchor_id), {}, why);
        kat::checkf(ok, "rig: the index boots from the anchor (%s)", why.c_str());
        idx->force_synced(true);
        idx->subscribe_txs([this](const native::BlockTxEvent& e) { tx_events.push_back(e); });
    }
    ~Chain() { delete idx; }

    std::uint64_t tip_height() const { return idx->tip() ? idx->tip()->height : 0; }
    Hash          tip_id() const { return idx->tip() ? idx->tip()->id : Hash{}; }

    // A block on `prev` at height `h` carrying `txs` (in order), its coinbase
    // priced to base + fees so it evaluates.
    BlockEntry make(const Hash& prev, std::uint64_t h, const std::vector<const Tx*>& txs,
                    std::uint8_t flavour) const {
        const std::uint64_t ts = kAnchorTs + 120 * (h - kAnchorHeight);
        std::vector<Hash>                txids;
        std::vector<native::TxBlobEntry> bodies;
        for (const Tx* t : txs) {
            txids.push_back(t->id);
            native::TxBlobEntry te;
            te.blob = t->blob;
            bodies.push_back(std::move(te));
        }
        std::uint64_t fees = 0;
        {
            BlockEntry trial;
            trial.block_blob = build_blob(h, ts, &prev, static_cast<std::uint32_t>(h), kBase,
                                          flavour, txids);
            trial.txs = bodies;
            native::EvaluatedBlock ev;
            std::string            why;
            const bool good = native::evaluate_block(trial, ev, why) == native::EvalStatus::Ok
                            && ev.input.bodies_complete;
            kat::checkf(good, "rig: block %llu evaluates with its bodies (%s)",
                        (unsigned long long)h, why.c_str());
            fees = ev.input.fees;
        }
        BlockEntry e;
        e.block_blob = build_blob(h, ts, &prev, static_cast<std::uint32_t>(h), kBase + fees,
                                  flavour, txids);
        e.txs        = std::move(bodies);
        return e;
    }

    native::OfferResult offer(const BlockEntry& e, const PeerRef& from) {
        return idx->offer_block(&from, e, /*own_mined=*/false);
    }

    void advertise(const PeerRef& p, const Hash& top, std::uint64_t top_height) {
        PeerSyncData d;
        d.current_height = top_height + 1;
        d.top_id         = top;
        d.top_version    = 16;
        d.cumulative_difficulty = U128{0, 1};
        d.support_flags  = 1;
        idx->on_peer_sync_data(p, d);
    }
};

bool has(const std::vector<Hash>& v, const Hash& id) {
    for (const Hash& x : v) if (x == id) return true;
    return false;
}

// ===========================================================================
// A. the oracle
// ===========================================================================
void test_a_oracle() {
    std::printf("== A. the mined oracle (probe_mined) ==\n");
    Chain c;
    if (!c.ok) return;
    const Tx t0 = golden_tx(0), t1 = golden_tx(1);
    const std::uint64_t h1 = kAnchorHeight + 1;
    const auto r = c.offer(c.make(c.anchor_id, h1, {&t0}, 0x22), c.pa);
    kat::checkf(r.outcome == OfferOutcome::Connected, "A: a peer block carrying t0 connects (%s)",
                r.why.c_str());
    const Hash b1 = c.tip_id();

    std::vector<Hash> kis = t0.kis;
    kis.insert(kis.end(), t1.kis.begin(), t1.kis.end());
    std::vector<Hash> mined, spent;
    const bool at_tip = c.idx->probe_mined(b1, {t0.id, t1.id}, kis, mined, spent);
    kat::check(at_tip, "A1 the oracle answers for the tip");
    kat::checkf(mined.size() == 1 && has(mined, t0.id),
                "A2 t0 is mined in the chain ending at the tip (%zu mined)", mined.size());
    kat::checkf(spent.size() == t0.kis.size() && !t0.kis.empty() && has(spent, t0.kis[0]),
                "A3 t0's %zu key image(s) are spent there, t1's are not (%zu spent)",
                t0.kis.size(), spent.size());

    const bool at_parent = c.idx->probe_mined(c.anchor_id, {t0.id}, t0.kis, mined, spent);
    kat::check(at_parent && mined.empty() && spent.empty(),
               "A4 in the chain ending at the PARENT, t0 is not mined (a block on the parent may "
               "carry it)");
    kat::check(!c.idx->probe_mined(tag_hash(7, 0x77), {t0.id}, {}, mined, spent),
               "A5 a parent not on the best chain is unanswerable");
}

// ===========================================================================
// B. our own block
// ===========================================================================
void test_b_own_block() {
    std::printf("== B. own block hygiene (submit_own_block) ==\n");
    Chain c;
    if (!c.ok) return;
    const Tx t0 = golden_tx(0), t1 = golden_tx(1), t2 = golden_tx(2);
    const Tx tw = twin_of(t2);
    kat::check(!(tw.id == t2.id) && tw.kis == t2.kis && !tw.kis.empty(),
               "B0 (fixture) the twin has a new id and the same key images");

    const std::uint64_t h1 = kAnchorHeight + 1;
    (void)c.offer(c.make(c.anchor_id, h1, {&t0, &t2}, 0x22), c.pa);
    const Hash b1 = c.tip_id();
    kat::check(c.tip_height() == h1, "B: the peer block mining t0 and t2 is the tip");

    std::string why;
    // 1) the observed failure: our template still carried t0 after it was mined.
    const bool dup_mined = c.idx->submit_own_block(c.make(b1, h1 + 1, {&t0, &t1}, 0x33), why);
    kat::checkf(!dup_mined, "B1 an own block re-mining t0 is REFUSED (%s)",
                dup_mined ? "adopted" : why.c_str());
    kat::check(c.tip_id() == b1, "B2 ...and the tip did not move onto it");

    // 2) a key image already spent in the chain (t2's twin).
    const bool dup_ki = c.idx->submit_own_block(c.make(b1, h1 + 1, {&tw}, 0x34), why);
    kat::checkf(!dup_ki, "B3 an own block spending a key image the chain already spent is REFUSED "
                "(%s)", dup_ki ? "adopted" : why.c_str());

    // 3) the same tx twice in one block.
    const bool dup_in = c.idx->submit_own_block(c.make(b1, h1 + 1, {&t1, &t1}, 0x35), why);
    kat::checkf(!dup_in, "B4 an own block carrying t1 twice is REFUSED (%s)",
                dup_in ? "adopted" : why.c_str());
    kat::check(c.tip_id() == b1, "B5 the tip is still the peer block");
    kat::checkf(c.idx->own_blocks_refused_invalid() == 3,
                "B6 three own blocks counted as refused-invalid (%llu)",
                (unsigned long long)c.idx->own_blocks_refused_invalid());

    // 4) control: a clean own block (t1 once) is adopted.
    const BlockEntry good = c.make(b1, h1 + 1, {&t1}, 0x36);
    const bool ok = c.idx->submit_own_block(good, why);
    kat::checkf(ok && c.tip_id() == id_of_blob(good.block_blob),
                "B7 a clean own block carrying t1 still connects (%s)", why.c_str());
}

// ===========================================================================
// C. the reorg returns the bodies, and the oracle follows it
// ===========================================================================
void test_c_reorg() {
    std::printf("== C. reorg: bodies back to the pool, oracle follows ==\n");
    Chain c;
    if (!c.ok) return;
    const Tx t0 = golden_tx(0), t1 = golden_tx(1);
    const std::uint64_t h1 = kAnchorHeight + 1;
    (void)c.offer(c.make(c.anchor_id, h1, {&t0}, 0x22), c.pa);
    const Hash b1 = c.tip_id();
    c.tx_events.clear();

    // A heavier branch off the anchor: two blocks, the first mining t1.
    const BlockEntry c1 = c.make(c.anchor_id, h1, {&t1}, 0x44);
    const Hash       c1_id = id_of_blob(c1.block_blob);
    (void)c.offer(c1, c.pb);
    const BlockEntry c2 = c.make(c1_id, h1 + 1, {}, 0x45);
    (void)c.offer(c2, c.pb);
    kat::checkf(c.tip_id() == id_of_blob(c2.block_blob), "C: the heavier branch was adopted "
                "(tip h=%llu)", (unsigned long long)c.tip_height());

    const native::BlockTxEvent* disc = nullptr;
    for (const auto& e : c.tx_events)
        if (e.kind == native::BlockTxEvent::Kind::Disconnected && e.block_id == b1) disc = &e;
    kat::check(disc != nullptr, "C1 the switch raised a Disconnected event for the old block");
    if (disc) {
        kat::checkf(disc->tx_blobs.size() == 1 && disc->tx_blobs[0] == t0.blob
                        && disc->tx_blobs_complete,
                    "C2 it CARRIES t0's body back to the pool (%zu blobs; before the fix: 0, so "
                    "a reorg silently dropped every fee of the losing branch)",
                    disc->tx_blobs.size());
    }
    std::vector<Hash> mined, spent;
    const bool ans = c.idx->probe_mined(c.tip_id(), {t0.id, t1.id}, {}, mined, spent);
    kat::checkf(ans && mined.size() == 1 && has(mined, t1.id),
                "C3 after the switch the oracle says t1 is mined and t0 is not (%zu mined)",
                mined.size());
}

// ===========================================================================
// D. the template, over the real index, with a pool that was never told
// ===========================================================================
void test_d_template() {
    std::printf("== D. template on the new tip (NativeMinerDataSource over the index) ==\n");
    Chain c;
    if (!c.ok) return;
    const Tx t0 = golden_tx(0), t1 = golden_tx(1), t2 = golden_tx(2);
    const Tx tw = twin_of(t2);

    native::fakes::FakeTxpool pool;
    pool.configured.min_peers = 0;
    auto add = [&](const Tx& t, std::uint64_t fee) {
        pool.add(t.id, t.blob.size(), fee, native::EVIDENCE_DAEMONLESS_DEFAULT, /*peers=*/2);
        pool.entries[native::fakes::FakeTxpool::key_of(t.id)].key_images = t.kis;
        pool.entries[native::fakes::FakeTxpool::key_of(t.id)].blob       = t.blob;
    };
    add(t0, 90000000);   // will be mined by the peer block
    add(t1, 80000000);   // stays valid
    add(tw, 70000000);   // spends t2's key images, which the peer block mines

    native::tmpl::NativeTemplatePolicy pol;
    pol.band_div = 0;   // the band is not what this suite is about
    native::tmpl::NativeMinerDataSource src(*c.idx, pool, pol, &pool);

    std::string why;
    const auto before = src.snapshot(&why);
    kat::checkf(before.has_value() && before->tx_backlog.size() == 3,
                "D0 (control) on the anchor all three pooled txs are served (%zu, %s)",
                before ? before->tx_backlog.size() : 0, why.c_str());

    // The peer block lands; the pool is NOT told (the race: its eviction runs
    // on another thread, later).
    (void)c.offer(c.make(c.anchor_id, kAnchorHeight + 1, {&t0, &t2}, 0x22), c.pa);
    const auto md = src.snapshot(&why);
    kat::checkf(md.has_value(), "D1 a template is served on the new tip (%s)", why.c_str());
    if (!md) return;
    kat::check(md->prev_id == c.tip_id(), "D2 ...built on the new tip");
    bool has_t0 = false, has_t1 = false, has_tw = false;
    for (const auto& e : md->tx_backlog) {
        has_t0 = has_t0 || e.id == t0.id;
        has_t1 = has_t1 || e.id == t1.id;
        has_tw = has_tw || e.id == tw.id;
    }
    kat::checkf(!has_t0, "D3 it does NOT carry t0, which the new tip mined (the 86f666b7 case)");
    kat::checkf(!has_tw, "D4 it does NOT carry the tx spending a key image the tip spent");
    kat::checkf(has_t1, "D5 it DOES carry t1 (good citizen: every valid tx stays in)");
    kat::checkf(src.last_dropped_mined() == 2 && src.dropped_mined() == 2,
                "D6 two entries were dropped for the chain (%zu last, %llu total)",
                src.last_dropped_mined(), (unsigned long long)src.dropped_mined());
    kat::check(src.good_citizen_violations() == 0, "D7 no good-citizen violation");
}

// ===========================================================================
// E. the own-fork liveness guard
// ===========================================================================
void test_e_guard() {
    std::printf("== E. own-fork liveness guard ==\n");
    const std::uint64_t h1 = kAnchorHeight + 1;

    // E1: adopted -- a peer advertises our block as its top. Never abandoned.
    {
        Chain c;
        if (!c.ok) return;
        std::string why;
        const BlockEntry own = c.make(c.anchor_id, h1, {}, 0x51);
        kat::check(c.idx->submit_own_block(own, why), "E1 setup: our own block connects");
        const Hash own_id = c.tip_id();
        c.advertise(c.pa, own_id, h1);
        bool ab = c.idx->check_own_fork(0);
        ab = ab || c.idx->check_own_fork(kBoundMs * 5);
        kat::check(!ab && c.tip_id() == own_id,
                   "E1 an own block a peer has ADOPTED is kept past the bound");
    }

    // E2: a peer sits on a rival at our height; nobody adopts ours.
    {
        Chain c;
        if (!c.ok) return;
        std::string why;
        const BlockEntry rival = c.make(c.anchor_id, h1, {}, 0x61);
        const Hash rival_id = id_of_blob(rival.block_blob);
        (void)c.offer(rival, c.pa);
        const BlockEntry own = c.make(c.anchor_id, h1, {}, 0x62);
        const Hash own_id = id_of_blob(own.block_blob);
        kat::check(c.idx->submit_own_block(own, why) && c.tip_id() == own_id,
                   "E2 setup: PREFER-OWN adopts our equal-work block over the rival");
        c.advertise(c.pa, rival_id, h1);
        c.advertise(c.pb, rival_id, h1);
        (void)c.idx->check_own_fork(1000);                  // tracking starts
        const bool early = c.idx->check_own_fork(1000 + kBoundMs - 1);
        kat::check(!early && c.tip_id() == own_id, "E2a below the bound our block is kept (D-14)");
        std::string gwhy;
        const bool late = c.idx->check_own_fork(1000 + kBoundMs + 1, &gwhy);
        kat::checkf(late, "E2b past the bound the unadopted own fork is ABANDONED (%s)",
                    gwhy.c_str());
        kat::checkf(c.tip_id() == rival_id,
                    "E2c ...and the node follows the peers' block %s (tip %s)",
                    hex8(rival_id).c_str(), hex8(c.tip_id()).c_str());
        kat::check(c.idx->own_forks_abandoned() == 1, "E2d one abandonment counted");
        const bool back = c.idx->submit_own_block(own, why);
        kat::checkf(!back && c.tip_id() == rival_id,
                    "E2e the abandoned own block is not re-adopted on a re-submit (%s)",
                    why.c_str());
    }

    // E3: solo -- nobody ever connected. Never abandoned.
    {
        Chain c;
        if (!c.ok) return;
        std::string why;
        kat::check(c.idx->submit_own_block(c.make(c.anchor_id, h1, {}, 0x71), why),
                   "E3 setup: our own block connects");
        const Hash own_id = c.tip_id();
        bool ab = c.idx->check_own_fork(0);
        ab = ab || c.idx->check_own_fork(kBoundMs * 100);
        kat::check(!ab && c.tip_id() == own_id,
                   "E3 a solo node (no peer ever) keeps mining on its own chain");
    }

    // E4: every peer dropped us after our block went out.
    {
        Chain c;
        if (!c.ok) return;
        std::string why;
        c.advertise(c.pa, c.anchor_id, kAnchorHeight);
        kat::check(c.idx->submit_own_block(c.make(c.anchor_id, h1, {}, 0x81), why),
                   "E4 setup: our own block connects");
        (void)c.idx->check_own_fork(0);
        c.idx->on_peer_gone(c.pa);          // the monerod dropped the link on our block
        const bool early = c.idx->check_own_fork(kBoundMs / 2);
        kat::check(!early, "E4a below the bound nothing happens");
        const bool late = c.idx->check_own_fork(kBoundMs + 1);
        kat::check(late && c.tip_id() == c.anchor_id,
                   "E4b every peer lost past the bound: the own block is abandoned, tip back on "
                   "the parent (the driver then syncs from whoever redials)");
    }
}

// ===========================================================================
// F. the own-fork guard against the peers' chains
// ===========================================================================
//   A    the anchor
//   b1   OUR block at A+1; the peer's chain carries it
//   p2   the peer's block on b1 at A+2, connected first
//   o2   OUR block on b1 at A+2: D-14 PREFER-OWN switches to it (p2 is parked)
//   p3   the peer's next block, on p2 at A+3
bool has_alt(const native::ChainIndex& idx, const Hash& id) {
    for (const auto& t : idx.alt_tips()) if (t.id == id) return true;
    return false;
}

struct OwnForkShape {
    Chain      c;
    BlockEntry b1, p2, o2, p3;
    Hash       b1_id{}, p2_id{}, o2_id{}, p3_id{};
    std::uint64_t h1 = kAnchorHeight + 1;
    OwnForkShape() {
        std::string why;
        b1 = c.make(c.anchor_id, h1, {}, 0x91);
        b1_id = id_of_blob(b1.block_blob);
        kat::check(c.idx->submit_own_block(b1, why) && c.tip_id() == b1_id, "F setup: our b1 is the tip");
        p2 = c.make(b1_id, h1 + 1, {}, 0x92);
        p2_id = id_of_blob(p2.block_blob);
        const auto r = c.offer(p2, c.pa);
        kat::checkf(r.outcome == OfferOutcome::Connected && c.tip_id() == p2_id,
                    "F setup: the peer's p2 on b1 connects (%s)", native::to_string(r.outcome));
        c.advertise(c.pa, p2_id, h1 + 1);
        o2 = c.make(b1_id, h1 + 1, {}, 0x93);
        o2_id = id_of_blob(o2.block_blob);
        kat::check(c.idx->submit_own_block(o2, why) && c.tip_id() == o2_id,
                   "F setup: our o2 at the same height, D-14 switches to it");
        kat::check(has_alt(*c.idx, p2_id), "F setup: p2 is held as an alternative");
        p3 = c.make(p2_id, h1 + 2, {}, 0x94);
        p3_id = id_of_blob(p3.block_blob);
    }
    // Past the bound, the tracking started at t0.
    bool fire(std::string* why = nullptr, std::uint64_t t0 = 1000) {
        (void)c.idx->check_own_fork(t0);
        return c.idx->check_own_fork(t0 + kBoundMs + 1, why);
    }
};

// F1: the fork base is taken above the height the peers' chains share with ours.
void test_f1_common_height() {
    std::printf("== F1. own-fork guard: the base above the peers' common height ==\n");
    {   // OF-1 (the shape), OF-2, OF-3
        OwnForkShape s;
        Chain& c = s.c;
        std::string why;
        const bool ab = s.fire(&why);
        std::printf("   guard: %s\n", why.c_str());
        char from[48];
        std::snprintf(from, sizeof from, "own fork from h=%llu ", (unsigned long long)(s.h1 + 1));
        kat::checkf(ab && why.find(from) != std::string::npos && why.find("ABANDONED 1 ") != std::string::npos,
                    "OF-1a only o2 is abandoned: the base is h=%llu, above b1, which the peer's chain carries",
                    (unsigned long long)(s.h1 + 1));
        kat::checkf(c.tip_id() == s.p2_id, "OF-1b the node is on the peer's p2 at once (tip h=%llu %s)",
                    (unsigned long long)c.tip_height(), hex8(c.tip_id()).c_str());
        kat::check(c.idx->is_on_best_chain(s.b1_id) && c.idx->is_on_best_chain(s.p2_id),
                   "OF-1c b1 and p2 are on the best chain");
        const auto r3 = c.offer(s.p3, c.pa);
        kat::checkf(r3.outcome == OfferOutcome::Connected && c.tip_id() == s.p3_id,
                    "OF-2 the peer's p3 extends the tip (%s)", native::to_string(r3.outcome));
        std::string w;
        const bool back = c.idx->submit_own_block(s.o2, w);
        kat::checkf(!back && c.tip_id() == s.p3_id, "OF-3 the abandoned o2 is not re-adopted on a re-submit (%s)",
                    w.c_str());
        kat::check(c.idx->own_forks_abandoned() == 1, "OF-1d one abandonment counted");
    }
    {   // OF-5: two peers; the greatest common height counts
        OwnForkShape s;
        Chain& c = s.c;
        const BlockEntry r1 = c.make(c.anchor_id, s.h1, {}, 0x95);   // a lighter rival on A, from pb
        const Hash r1_id = id_of_blob(r1.block_blob);
        (void)c.offer(r1, c.pb);
        kat::check(has_alt(*c.idx, r1_id), "OF-5 setup: pb's rival r1 on A is held");
        c.advertise(c.pb, r1_id, s.h1);
        std::string why;
        const bool ab = s.fire(&why);
        kat::checkf(ab && why.find("ABANDONED 1 ") != std::string::npos && c.tip_id() == s.p2_id,
                    "OF-5 pa's chain carries b1, pb's forks at A: only o2 is abandoned, the tip is p2 (tip %s)",
                    hex8(c.tip_id()).c_str());
    }
    {   // OF-11: no own block on the tip: the guard never tracks
        Chain c;
        if (!c.ok) return;
        const std::uint64_t h1 = kAnchorHeight + 1;
        const BlockEntry q1 = c.make(c.anchor_id, h1, {}, 0x96), q2 = c.make(c.anchor_id, h1, {}, 0x97);
        (void)c.offer(q1, c.pa);
        (void)c.offer(q2, c.pb);
        c.advertise(c.pa, id_of_blob(q1.block_blob), h1);
        c.advertise(c.pb, id_of_blob(q2.block_blob), h1);
        bool ab = c.idx->check_own_fork(0);
        ab = c.idx->check_own_fork(kBoundMs * 10) || ab;
        kat::check(!ab && !c.idx->own_fork_tracking() && c.idx->own_forks_abandoned() == 0,
                   "OF-11 a node with no own block on its tip never tracks or abandons");
    }
    {   // OF-15: a peer marked for a chain that leaves ours too deep (the horizon is 1; it leaves at A, two below the
        // tip) is as any other once our own block is given up and the tip is one above A
        Chain c(kBoundMs, /*max_reorg=*/1);
        if (!c.ok) return;
        const std::uint64_t h1 = kAnchorHeight + 1;
        const BlockEntry x1 = c.make(c.anchor_id, h1, {}, 0xa1);
        const Hash x1_id = id_of_blob(x1.block_blob);
        (void)c.offer(x1, c.pa);
        c.advertise(c.pa, x1_id, h1);
        std::string why;
        const bool own = c.idx->submit_own_block(c.make(x1_id, h1 + 1, {}, 0xa2), why);
        native::ChainEntry e;
        e.start_height = kAnchorHeight;
        e.total_height = h1 + 5;
        e.ids = {c.anchor_id, tag_hash(79, 0x7e)};
        c.idx->on_chain_entry(c.pb, std::move(e));
        const bool marked = c.idx->unproductive_peer(c.pb);
        (void)c.idx->check_own_fork(0);
        c.idx->on_peer_gone(c.pa);
        const bool ab = c.idx->check_own_fork(kBoundMs + 1);
        const bool still = c.idx->unproductive_peer(c.pb);
        kat::checkf(own && ab && c.tip_id() == x1_id && marked && !still,
                    "OF-15 a peer whose chain left ours too deep is backed off %d (1); our own block given up, the tip "
                    "one lower: %d (0)", marked ? 1 : 0, still ? 1 : 0);
    }
}

// F2: the abandon erases nothing held: the peer's branch above an abandoned own
// block stays (here the peer's top is unknown, so the whole own suffix goes).
void test_f2_no_erase() {
    std::printf("== F2. own-fork guard: nothing held is erased ==\n");
    OwnForkShape s;
    Chain& c = s.c;
    c.advertise(c.pa, tag_hash(77, 0x7e), s.h1 + 2);   // a top we do not hold
    std::string why;
    const bool ab = s.fire(&why);
    kat::checkf(ab && why.find("ABANDONED 2 ") != std::string::npos && c.tip_id() == c.anchor_id,
                "OF-6a with no placeable peer top the whole own suffix is abandoned, tip A (%s)", why.c_str());
    kat::check(has_alt(*c.idx, s.p2_id) && c.idx->have_block(s.p2_id),
               "OF-6b the peer's p2 (a child of the abandoned b1) is still held");
    kat::check(!has_alt(*c.idx, s.b1_id) && !has_alt(*c.idx, s.o2_id),
               "OF-6c the abandoned own blocks are not parked (no D-14 way back)");
}

// F3: after the abandon, an own block on the abandoned parent is refused (never
// parked); a Monero block is publishable only on a parent held verified that the
// guard did not abandon.
void test_f3_abandoned_parent() {
    std::printf("== F3. own-fork guard: the abandoned parent ==\n");
    OwnForkShape s;
    Chain& c = s.c;
    std::string w;
    const bool on_tip = c.idx->network_parent_publishable(s.o2_id, &w);
    const bool on_alt = c.idx->network_parent_publishable(s.p2_id, &w);
    kat::checkf(on_tip && on_alt,
                "OF-13a before the abandon: publishable on the tip o2 and on the held p2 (a lost race) (%s)", w.c_str());
    kat::check(!c.idx->network_parent_publishable(tag_hash(5, 0x55), &w) && w.find("not held") != std::string::npos,
               "OF-13b a parent the index does not hold: not publishable");
    std::string why;
    kat::check(s.fire(&why) && c.tip_id() == s.p2_id, "F3 setup: o2 abandoned, the tip is p2");
    const bool on_abandoned = c.idx->network_parent_publishable(s.o2_id, &w);
    kat::checkf(!on_abandoned && w.find("abandoned") != std::string::npos,
                "OF-13c on the abandoned o2: not publishable (%s)", w.c_str());
    kat::check(c.idx->network_parent_publishable(s.p2_id) && c.idx->abandoned_own(s.o2_id)
                   && !c.idx->abandoned_own(s.b1_id),
               "OF-13d on the new tip p2: publishable; o2 is abandoned, b1 is not");
    const BlockEntry o3 = c.make(s.o2_id, s.h1 + 2, {}, 0x98);   // found on the stale job built on o2
    const Hash o3_id = id_of_blob(o3.block_blob);
    const bool adopted = c.idx->submit_own_block(o3, w);
    kat::checkf(!adopted && w.find("abandoned") != std::string::npos && c.idx->own_on_abandoned_refused() == 1,
                "OF-4a an own block on the abandoned o2 is refused (%s)", w.c_str());
    kat::check(!has_alt(*c.idx, o3_id) && !c.idx->have_block(o3_id) && c.tip_id() == s.p2_id,
               "OF-4b it is not parked and the tip stays p2");
}

// The peer side of a resync: a chain request is answered with `ids` (from the
// splice point up), an objects request with the blocks of `served` it names.
struct PeerServes {
    std::vector<Hash>       ids;
    std::uint64_t           start = 0;
    std::vector<BlockEntry> served;
    std::size_t             chain_seen = 0, objects_seen = 0, chain_answers = 0;
    std::vector<Hash>       asked;
    void step(Chain& c, const PeerRef& p) {
        for (; chain_seen < c.fetcher.chain_requests.size(); ++chain_seen) {
            native::ChainEntry e;
            e.start_height = start;
            e.total_height = start + ids.size();
            e.ids = ids;
            c.idx->on_chain_entry(p, std::move(e));
            ++chain_answers;
        }
        for (; objects_seen < c.fetcher.object_requests.size(); ++objects_seen) {
            std::vector<BlockEntry> out;
            for (const Hash& id : c.fetcher.object_requests[objects_seen].ids) {
                asked.push_back(id);
                for (const BlockEntry& b : served)
                    if (id_of_blob(b.block_blob) == id) out.push_back(b);
            }
            c.idx->on_objects(p, std::move(out), {}, start + ids.size());
        }
    }
};

PeerSyncData claim(const Hash& top, std::uint64_t top_height) {
    PeerSyncData d;
    d.current_height = top_height + 1;
    d.top_id = top;
    d.top_version = 16;
    d.cumulative_difficulty = U128{~0ull, ~0ull >> 1};   // above any chain of this rig
    d.support_flags = 1;
    return d;
}

// F4a: a body the entry cache kept for a detached block does not count as held:
// the resync asks the peer for it, and the peer's branch connects.
void test_f4a_resync() {
    std::printf("== F4a. own-fork guard: the resync re-asks a detached block ==\n");
    {   // OF-6d, OF-7a: the peer's top unknown at the bound, then the resync
        OwnForkShape s;
        Chain& c = s.c;
        c.advertise(c.pa, tag_hash(78, 0x7e), s.h1 + 2);
        kat::check(s.fire() && c.tip_id() == c.anchor_id, "F4a setup: the whole own suffix abandoned, tip A");
        native::ChainEntry e;
        e.start_height = kAnchorHeight;
        e.total_height = s.h1 + 3;
        e.ids = {c.anchor_id, s.b1_id, s.p2_id, s.p3_id};
        c.idx->on_chain_entry(c.pa, std::move(e));
        const std::vector<Hash> want = c.idx->refetch_wanted();
        kat::checkf(has(want, s.b1_id) && has(want, s.p3_id) && !has(want, s.p2_id),
                    "OF-6d the chain entry wants b1 (its body only in the entry cache) and p3, not the held p2 "
                    "(%zu ids)", want.size());
        c.idx->on_objects(c.pa, {s.b1, s.p3}, {}, s.h1 + 3);
        kat::checkf(c.tip_id() == s.p3_id, "OF-6e b1 and p3 delivered: the node is on the peer's p3 (tip h=%llu)",
                    (unsigned long long)c.tip_height());
    }
    {   // OF-6g: a solicited block on the abandoned o2 parks and puts o2 on the refetch list; o2 (its body only in
        // the entry cache) is wanted from it
        OwnForkShape s;
        Chain& c = s.c;
        c.advertise(c.pa, tag_hash(84, 0x7e), s.h1 + 2);
        kat::check(s.fire() && c.tip_id() == c.anchor_id, "F4a setup: the whole own suffix abandoned, tip A");
        const BlockEntry q = c.make(s.o2_id, s.h1 + 2, {}, 0x9a);
        const Hash q_id = id_of_blob(q.block_blob);
        native::ChainEntry e;
        e.start_height = kAnchorHeight;
        e.total_height = kAnchorHeight + 2;
        e.ids = {c.anchor_id, q_id};
        c.idx->on_chain_entry(c.pa, std::move(e));
        c.idx->on_objects(c.pa, {q}, {}, s.h1 + 3);
        kat::check(has_alt(*c.idx, q_id), "OF-6g setup: the solicited q on o2 parks (its parent not held)");
        const std::vector<Hash> want = c.idx->refetch_wanted();
        kat::checkf(has(want, s.o2_id) && !has(want, q_id),
                    "OF-6g the refetch list wants o2 (a detached block, its body only cached), not the held q (%zu ids)",
                    want.size());
    }
    {   // OF-7a: the sync driver over the same state, the peer answering what it is asked
        OwnForkShape s;
        Chain& c = s.c;
        c.advertise(c.pa, tag_hash(79, 0x7e), s.h1 + 2);
        kat::check(s.fire() && c.tip_id() == c.anchor_id, "F4a setup: the whole own suffix abandoned, tip A");
        c.fetcher.chain_requests.clear();
        c.fetcher.object_requests.clear();
        c.fetcher.peer_table = {{c.pa, claim(s.p3_id, s.h1 + 2)}};
        PeerServes peer;
        peer.start = kAnchorHeight;
        peer.ids = {c.anchor_id, s.b1_id, s.p2_id, s.p3_id};
        peer.served = {s.b1, s.p2, s.p3};
        native::rt::SyncDriver drv(c.fetcher, *c.idx, *c.idx, c.anchor_id, [] { return true; },
                                   [&c] { return c.idx->refetch_wanted(); }, [&c] { return c.idx->bodies_wanted(); });
        std::uint64_t now = 100000;
        int ticks = 0;
        for (; ticks < 40 && c.tip_id() != s.p3_id; ++ticks, now += 500) {
            drv.tick(now);
            peer.step(c, c.pa);
        }
        kat::checkf(has(peer.asked, s.b1_id) && c.tip_id() == s.p3_id,
                    "OF-7a the driver asks the peer for b1 and the node reaches p3 in %d ticks (%zu chain requests)",
                    ticks, c.fetcher.chain_requests.size());
    }
    {   // OF-8: every peer lost, the whole suffix abandoned; the redialled peer's chain carries it
        Chain c;
        if (!c.ok) return;
        const std::uint64_t h1 = kAnchorHeight + 1;
        std::string w;
        const BlockEntry b1 = c.make(c.anchor_id, h1, {}, 0xa1);
        const Hash b1_id = id_of_blob(b1.block_blob);
        kat::check(c.idx->submit_own_block(b1, w), "OF-8 setup: our b1");
        const BlockEntry c2 = c.make(b1_id, h1 + 1, {}, 0xa2);
        const Hash c2_id = id_of_blob(c2.block_blob);
        kat::check(c.idx->submit_own_block(c2, w) && c.tip_id() == c2_id, "OF-8 setup: our c2 on b1");
        c.advertise(c.pa, c2_id, h1 + 1);                       // the peer's chain carries both
        (void)c.idx->check_own_fork(0);
        c.idx->on_peer_gone(c.pa);
        (void)c.idx->check_own_fork(1);
        kat::check(c.idx->check_own_fork(kBoundMs + 2) && c.tip_id() == c.anchor_id,
                   "OF-8a every peer lost past the bound: the whole own suffix is abandoned, tip A");
        c.advertise(c.pa, c2_id, h1 + 1);                       // the peer redials
        native::ChainEntry e;
        e.start_height = kAnchorHeight;
        e.total_height = h1 + 2;
        e.ids = {c.anchor_id, b1_id, c2_id};
        c.idx->on_chain_entry(c.pa, std::move(e));
        const std::vector<Hash> want = c.idx->refetch_wanted();
        kat::checkf(has(want, b1_id) && has(want, c2_id), "OF-8b the redialled peer's chain entry wants b1 and c2 "
                    "(%zu ids)", want.size());
        c.idx->on_objects(c.pa, {b1, c2}, {}, h1 + 2);
        kat::checkf(c.tip_id() == c2_id, "OF-8c served by the peer, b1 and c2 connect again (tip h=%llu)",
                    (unsigned long long)c.tip_height());
    }
}

// F4b: a chain answer that moves nothing (no height, nothing to fetch) is asked
// again after chain_request_timeout_ms, not on every tick; it is never dropped.
void test_f4b_quiet_ask() {
    std::printf("== F4b. sync driver: no-progress answers are re-asked per timeout ==\n");
    Chain c;
    if (!c.ok) return;
    const std::uint64_t h1 = kAnchorHeight + 1;
    const BlockEntry q1 = c.make(c.anchor_id, h1, {}, 0xb1);
    const Hash q1_id = id_of_blob(q1.block_blob);
    (void)c.offer(q1, c.pa);
    kat::check(c.tip_id() == q1_id, "F4b setup: the peer's q1 is the tip");
    c.fetcher.peer_table = {{c.pa, claim(tag_hash(80, 0x7e), h1 + 5)}};   // claims more than it serves
    PeerServes peer;
    peer.start = h1;
    peer.ids = {q1_id};
    native::rt::SyncDriverConfig cfg;
    native::rt::SyncDriver drv(c.fetcher, *c.idx, *c.idx, c.anchor_id, [] { return true; },
                               [&c] { return c.idx->refetch_wanted(); }, [&c] { return c.idx->bodies_wanted(); }, cfg);
    std::uint64_t now = 100000;
    for (int t = 0; t < 120; ++t, now += 500) {   // 60 s of 500 ms ticks
        drv.tick(now);
        peer.step(c, c.pa);
    }
    const std::size_t asked = c.fetcher.chain_requests.size();
    const std::size_t bound = static_cast<std::size_t>(60000 / cfg.chain_request_timeout_ms) + 1;
    kat::checkf(asked >= 2 && asked <= bound && peer.chain_answers == asked,
                "OF-7b over 60 s of answers that move nothing: %zu chain requests (re-asked, at most %zu)", asked,
                bound);
    kat::checkf(drv.stats().chain_quiet_waits > 0, "OF-7c the waits are counted (%llu)",
                (unsigned long long)drv.stats().chain_quiet_waits);
    // OF-7d: the height moves inside a wait: the chain is asked again on the next tick
    const std::size_t before = c.fetcher.chain_requests.size();
    const BlockEntry q2 = c.make(q1_id, h1 + 1, {}, 0xb2);
    kat::check(c.offer(q2, c.pa).outcome == OfferOutcome::Connected, "F4b setup: q2 extends the tip");
    drv.tick(now);
    kat::checkf(c.fetcher.chain_requests.size() == before + 1,
                "OF-7d the height moved: the wait ends and the chain is asked on the next tick (%zu new)",
                c.fetcher.chain_requests.size() - before);
}

// F5: the sync telemetry: the guard line names what it abandoned and where the
// node is; the no-progress edge; the status line and the chain-answer line.
void test_f5_telemetry() {
    std::printf("== F5. sync telemetry ==\n");
    {   // OF-14a the guard line
        OwnForkShape s;
        std::string why;
        (void)s.fire(&why);
        const std::string popped = "[" + std::to_string(s.h1 + 1) + ":" + native::rt::sync_hex16(s.o2_id) + "]";
        const std::string now_on = ", now on h=" + std::to_string(s.h1 + 1) + " " + native::rt::sync_hex16(s.p2_id);
        kat::checkf(why.find(popped) != std::string::npos && why.find(now_on) != std::string::npos
                        && why.find("peers_common=" + std::to_string(s.h1)) != std::string::npos,
                    "OF-14a the guard line names the common height, the abandoned o2 and the tip p2 (%s)", why.c_str());
    }
    {   // OF-14b the no-progress edge: raised past stall_report_ms with answers, cleared when the height moves
        Chain c;
        if (!c.ok) return;
        const std::uint64_t h1 = kAnchorHeight + 1;
        const BlockEntry q1 = c.make(c.anchor_id, h1, {}, 0xc1);
        const Hash q1_id = id_of_blob(q1.block_blob);
        (void)c.offer(q1, c.pa);
        c.fetcher.peer_table = {{c.pa, claim(tag_hash(81, 0x7e), h1 + 5)}};
        PeerServes peer;
        peer.start = h1;
        peer.ids = {q1_id};
        native::rt::SyncDriverConfig cfg;
        cfg.stall_report_ms = kBoundMs;
        native::rt::SyncDriver drv(c.fetcher, *c.idx, *c.idx, c.anchor_id, [] { return true; },
                                   [&c] { return c.idx->refetch_wanted(); }, [&c] { return c.idx->bodies_wanted(); },
                                   cfg);
        std::uint64_t now = 100000;
        bool early = false;
        for (int t = 0; t < 60; ++t, now += 500) {   // 30 s
            drv.tick(now);
            peer.step(c, c.pa);
            if (now - 100000 < kBoundMs && drv.stats().stalled) early = true;
        }
        const native::rt::SyncDriver::Stats st = drv.stats();
        kat::checkf(!early && st.stalled && st.stall_edges == 1 && st.stall_answers > 0,
                    "OF-14b no progress for the bound with chain answers: raised once (edges %llu, %llu answers)",
                    (unsigned long long)st.stall_edges, (unsigned long long)st.stall_answers);
        const std::string line = native::rt::format_native_sync_stall(st, c.idx->sync_telemetry());
        kat::checkf(line.find("NO PROGRESS") != std::string::npos && line.find("198.51.100.1:38080") != std::string::npos,
                    "OF-14c the edge line: %s", line.c_str());
        (void)c.offer(c.make(q1_id, h1 + 1, {}, 0xc2), c.pa);   // the height moves
        drv.tick(now);
        kat::check(!drv.stats().stalled && drv.stats().stall_clears == 1, "OF-14d the height moved: cleared once");
    }
    {   // OF-14e the status line and the chain-answer line in the resync state
        OwnForkShape s;
        Chain& c = s.c;
        c.advertise(c.pa, tag_hash(82, 0x7e), s.h1 + 2);
        (void)s.fire();
        native::ChainEntry e;
        e.start_height = kAnchorHeight;
        e.total_height = s.h1 + 3;
        e.ids = {c.anchor_id, s.b1_id, s.p2_id, s.p3_id};
        c.idx->on_chain_entry(c.pa, std::move(e));
        const native::ChainIndex::SyncTelemetry x = c.idx->sync_telemetry();
        const std::string line = native::rt::format_native_sync(native::rt::SyncDriver::Stats{}, x, 2000);
        const std::string ans = native::rt::format_native_sync_answer(x.last_answer);
        kat::checkf(line.find("native-sync: tip=" + std::to_string(kAnchorHeight) + ":") == 0
                        && line.find(" want=2 detached=1 ") != std::string::npos
                        && line.find(" abandoned=1 ") != std::string::npos
                        && line.find(" last_answer=" + std::to_string(kAnchorHeight) + "/3/1/2/1") != std::string::npos,
                    "OF-14e the status line: %s", line.c_str());
        kat::checkf(ans.find("split " + std::to_string(kAnchorHeight) + ", 3 ids: 1 held, 2 wanted (1 detached)")
                        != std::string::npos,
                    "OF-14f the chain-answer line: %s", ans.c_str());
    }
    {   // OF-14g what the owner reads of a peer's chain that leaves ours below the reorganisation horizon
        native::ChainIndex::SyncTelemetry x;
        x.tip_height = 5000;
        x.deep_refused = 3;
        x.deep_answers = 2;
        x.last_answer.peer = "198.51.100.1:38080";
        x.last_answer.ids = 900;
        x.last_answer.deep = 900;
        x.last_answer.fork = 4100;
        x.last_answer.below = 900;
        native::rt::SyncDriver::Stats st;
        st.stalled = true;
        const std::string status = native::rt::format_native_sync(st, x, 2000);
        const std::string stall = native::rt::format_native_sync_stall(st, x);
        const std::string ans = native::rt::format_native_sync_answer(x.last_answer);
        const std::string words = "that chain leaves ours at height 4100, 900 blocks below our tip: this node does not "
                                  "go back that far, 900 blocks are not asked for";
        kat::checkf(status.find(" deep=3/2 ") != std::string::npos, "OF-14g the status line: %s", status.c_str());
        kat::checkf(stall.find("NO PROGRESS") != std::string::npos && stall.find(words) != std::string::npos,
                    "OF-14g the no-progress line: %s", stall.c_str());
        kat::checkf(ans.find(words) != std::string::npos, "OF-14g the chain-answer line: %s", ans.c_str());
        x.last_answer.seq = 1;   // such an answer holds nothing of ours and is noted, once while it stays the same
        const native::ChainIndex::ChainAnswer none;
        native::ChainIndex::ChainAnswer plain;
        plain.seq = 1;
        plain.wanted = 5;
        kat::checkf(native::rt::chain_answer_noted(x.last_answer, none)
                        && !native::rt::chain_answer_noted(x.last_answer, x.last_answer)
                        && !native::rt::chain_answer_noted(plain, none),
                    "OF-14g the chain-answer line is printed for such an answer, once, and for no plain one");
        x.last_answer.deep = 0;
        kat::checkf(native::rt::format_native_sync_stall(st, x).find("leaves ours") == std::string::npos,
                    "OF-14g a chain within the horizon: nothing said of it");
    }
}

// F3b: an own block the guard abandoned that a peer's chain brings back to the
// best chain is no longer abandoned: blocks on it are publishable, and an own block
// on it is not refused.
void test_f3b_readopted() {
    std::printf("== F3b. own-fork guard: an abandoned block back on the best chain ==\n");
    OwnForkShape s;
    Chain& c = s.c;
    c.advertise(c.pa, tag_hash(83, 0x7e), s.h1 + 2);   // a top we do not hold: the whole own suffix goes
    kat::check(s.fire() && c.tip_id() == c.anchor_id, "F3b setup: b1 and o2 abandoned, tip A");
    native::ChainEntry e;
    e.start_height = kAnchorHeight;
    e.total_height = s.h1 + 3;
    e.ids = {c.anchor_id, s.b1_id, s.p2_id, s.p3_id};
    c.idx->on_chain_entry(c.pa, std::move(e));
    c.idx->on_objects(c.pa, {s.b1, s.p3}, {}, s.h1 + 3);
    kat::check(c.tip_id() == s.p3_id && c.idx->is_on_best_chain(s.b1_id),
               "F3b setup: the peer served b1; the node is on p3 with b1 on the best chain");
    std::string w;
    const bool pub = c.idx->network_parent_publishable(s.b1_id, &w);
    kat::checkf(pub && !c.idx->abandoned_own(s.b1_id),
                "OF-13e b1, back on the best chain, is not abandoned and blocks on it are publishable (%s)", w.c_str());
    const bool pub_tip = c.idx->network_parent_publishable(s.p3_id, &w);
    kat::check(pub_tip && !c.idx->network_parent_publishable(s.o2_id),
               "OF-13f on the tip p3: publishable; on o2 (abandoned, off the best chain): not");
    const BlockEntry q2 = c.make(s.b1_id, s.h1 + 1, {}, 0x99);   // our block on the re-adopted b1
    const bool kept = c.idx->submit_own_block(q2, w);
    (void)kept;
    kat::checkf(c.idx->own_on_abandoned_refused() == 0 && w.find("abandoned") == std::string::npos,
                "OF-4c an own block on the re-adopted b1 is not refused as on an abandoned parent (%s)", w.c_str());
}

// F2b: an alternative block whose branch left the pool (an own block above an
// abandoned one) never hides a candidate that reaches the best chain: the node
// switches to the peer's heavier branch at once.
void test_f2b_switch_reaches() {
    std::printf("== F2b. the switch takes the heaviest candidate that reaches the best chain ==\n");
    Chain c;
    if (!c.ok) return;
    const std::uint64_t A = kAnchorHeight;
    std::string w;
    const BlockEntry r1 = c.make(c.anchor_id, A + 1, {}, 0xd1);
    const Hash r1_id = id_of_blob(r1.block_blob);
    (void)c.offer(r1, c.pa);
    const BlockEntry r2 = c.make(r1_id, A + 2, {}, 0xd2);
    const Hash r2_id = id_of_blob(r2.block_blob);
    (void)c.offer(r2, c.pa);
    const BlockEntry b3 = c.make(r2_id, A + 3, {}, 0xd3);
    const Hash b3_id = id_of_blob(b3.block_blob);
    kat::check(c.idx->submit_own_block(b3, w), "F2b setup: our b3 on the peer's r2");
    const BlockEntry o4 = c.make(b3_id, A + 4, {}, 0xd4);
    kat::check(c.idx->submit_own_block(o4, w) && c.tip_id() == id_of_blob(o4.block_blob), "F2b setup: our o4 is the tip");
    const BlockEntry o4x = c.make(b3_id, A + 4, {}, 0xd5);   // our sibling of o4 (a stale job): held
    const Hash o4x_id = id_of_blob(o4x.block_blob);
    (void)c.idx->submit_own_block(o4x, w);
    kat::check(has_alt(*c.idx, o4x_id), "F2b setup: our sibling o4x is held as an alternative");
    const BlockEntry s2 = c.make(r1_id, A + 2, {}, 0xd6);    // the other peer's branch, forked at r1
    const Hash s2_id = id_of_blob(s2.block_blob);
    (void)c.offer(s2, c.pb);
    const BlockEntry s3 = c.make(s2_id, A + 3, {}, 0xd7);
    const Hash s3_id = id_of_blob(s3.block_blob);
    (void)c.offer(s3, c.pb);
    const BlockEntry s4 = c.make(s3_id, A + 4, {}, 0xd8);
    const Hash s4_id = id_of_blob(s4.block_blob);
    (void)c.offer(s4, c.pb);
    kat::check(has_alt(*c.idx, s4_id) && c.tip_id() == id_of_blob(o4.block_blob),
               "F2b setup: the peer's s2-s4 are held (equal work: the tip stays o4)");
    c.advertise(c.pa, r2_id, A + 2);
    c.advertise(c.pb, s4_id, A + 4);
    (void)c.idx->check_own_fork(1000);
    std::string why;
    const bool ab = c.idx->check_own_fork(1000 + kBoundMs + 1, &why);
    kat::checkf(ab && why.find("ABANDONED 2 ") != std::string::npos, "F2b the guard abandons b3 and o4 (%s)",
                why.c_str());
    kat::checkf(c.tip_id() == s4_id,
                "OF-6f our sibling o4x (its parent b3 abandoned) does not hide the peer's heavier s4: tip %s h=%llu",
                hex8(c.tip_id()).c_str(), (unsigned long long)c.tip_height());
}

// ===========================================================================
// G. can one block on this parent still win
// ===========================================================================
void test_g_one_block() {
    std::printf("== G. one block on a parent against the chains the index knows (one_block_can_win) ==\n");
    const std::uint64_t h = kAnchorHeight + 1;   // the parent's height
    // The chain p - n1 - n2 and the work of each, from an index that connects them.
    BlockEntry p, n1, n2;
    Hash p_id{}, n1_id{};
    U128 w1{}, w2{};
    {
        Chain d;
        if (!d.ok) return;
        p     = d.make(d.anchor_id, h, {}, 0xe1);
        p_id  = id_of_blob(p.block_blob);
        n1    = d.make(p_id, h + 1, {}, 0xe2);
        n1_id = id_of_blob(n1.block_blob);
        n2    = d.make(n1_id, h + 2, {}, 0xe3);
        (void)d.offer(p, d.pa);
        const bool tip = d.tip_id() == p_id && d.idx->one_block_can_win(p_id);
        (void)d.offer(n1, d.pa);
        const bool race = d.tip_id() == n1_id && d.idx->one_block_can_win(p_id) && d.idx->one_block_can_win(n1_id);
        (void)d.offer(n2, d.pa);
        const bool past = d.tip_id() == id_of_blob(n2.block_blob) && !d.idx->one_block_can_win(p_id) &&
                          d.idx->one_block_can_win(n1_id);
        kat::check(tip && race, "OB-1 a block on the tip can win, and one on the block below it: a race at equal work");
        kat::check(past, "OB-2 with two verified blocks above the parent it cannot; the parent's next one still races");
        const auto r1 = d.idx->held_row(n1_id), r2 = d.idx->held_row(d.tip_id());
        if (!r1 || !r2) { kat::check(false, "G setup: the work of the two blocks"); return; }
        w1 = r1->cumulative_difficulty;
        w2 = r2->cumulative_difficulty;
    }
    // An index whose tip is the parent, its synced flag by the peers' words only.
    const auto at_parent = [&](Chain& c) {
        (void)c.offer(p, c.pa);
        c.idx->force_synced(false);
        return c.ok && c.tip_id() == p_id;
    };
    const auto tell = [](Chain& c, const PeerRef& from, std::uint64_t top_height, const U128& work) {
        PeerSyncData d;
        d.current_height        = top_height + 1;
        d.top_id                = tag_hash(top_height, 0x66);
        d.top_version           = 16;
        d.cumulative_difficulty = work;
        d.support_flags         = 1;
        c.idx->on_peer_sync_data(from, d);
    };
    const auto synced = [](const Chain& c) { return c.idx->sync_state().synced; };
    const U128 one{1, 0};
    {
        Chain c;
        const bool ready = at_parent(c);
        const bool alone = !synced(c) && c.idx->one_block_can_win(p_id);
        kat::check(ready && alone, "OB-3 no peer has told a height yet: not synced, but no higher chain is known: it can win");
        tell(c, c.pa, h + 1, w1);
        const bool race = !synced(c) && c.idx->one_block_can_win(p_id);
        kat::check(race, "OB-4 a peer names one block above the parent: not synced, and a race that it can still win");
        tell(c, c.pa, h + 2, w2);
        kat::check(!synced(c) && !c.idx->one_block_can_win(p_id), "OB-5 the peer names two blocks above the parent: out of reach");
        tell(c, c.pa, h + 1, native::u128_add(w1, one));
        const bool heavier = !c.idx->one_block_can_win(p_id);
        tell(c, c.pa, h + 2, w1);
        const bool longer = c.idx->one_block_can_win(p_id);
        tell(c, c.pa, h + 1, U128{});
        const bool untold1 = c.idx->one_block_can_win(p_id);
        tell(c, c.pa, h + 2, U128{});
        const bool untold2 = !c.idx->one_block_can_win(p_id);
        kat::check(heavier && longer && untold1 && untold2,
                   "OB-6 by work, not by height: one heavier block is out of reach, two of no more work are not; with no work "
                   "told the height stands for it");
    }
    {
        Chain c;
        const PeerRef pc = peer("198.51.100.3:38080", 1003);
        const bool ready = at_parent(c);
        tell(c, c.pa, h, w1);          // level with us
        tell(c, c.pb, h + 1, w1);
        tell(c, pc, h + 2, w2);
        const bool minority = c.idx->one_block_can_win(p_id);
        tell(c, c.pb, h + 2, w2);
        const bool majority = !c.idx->one_block_can_win(p_id);
        kat::check(ready && minority && majority, "OB-7 the peers' words count by the synced flag's vote: one of three does not decide");
        for (const PeerRef& gone : {c.pa, c.pb, pc}) c.idx->on_peer_gone(gone);
        kat::check(!synced(c) && !c.idx->one_block_can_win(p_id),
                   "OB-10 the peers that told two blocks above in their sync data are gone: their word stays, out of reach");
    }
    {
        Chain c;
        const bool ready = at_parent(c);
        tell(c, c.pa, h + 1, w1);      // in sync data, and gone
        c.idx->on_peer_gone(c.pa);
        const bool told1 = c.idx->one_block_can_win(p_id);
        c.idx->on_objects(c.pa, {}, {}, h + 2);   // with a block message: a height is the tip's + 1
        const bool told2 = c.idx->one_block_can_win(p_id);
        c.idx->on_objects(c.pa, {}, {}, h + 3);
        const bool told3 = !c.idx->one_block_can_win(p_id);
        kat::check(ready && told1 && told2 && told3,
                   "OB-8 with no peer connected the highest height ever told stands for them: one above is a race, two are not");
    }
    {
        // A branch of proven work whose first block lacks a transaction body: held beside the tip, not adopted.
        Chain c;
        const Tx t0 = golden_tx(0);
        const bool ready = at_parent(c);
        BlockEntry x1 = c.make(p_id, h + 1, {&t0}, 0xe4);
        const Hash x1_id = id_of_blob(x1.block_blob);
        const BlockEntry x2 = c.make(x1_id, h + 2, {}, 0xe5);
        x1.txs.clear();
        const auto r1 = c.offer(x1, c.pa);
        const bool race = r1.outcome == OfferOutcome::NeedsBodies && c.idx->one_block_can_win(p_id);
        (void)c.offer(x2, c.pa);
        kat::check(ready && race && c.tip_id() == p_id && !c.idx->one_block_can_win(p_id),
                   "OB-9 a held branch of more work counts, although its bodies are missing and the tip stays");
    }
}

} // namespace

int main(int argc, char** argv) {
    std::printf("=== xmr_template_dup_tx_kat ===\n");
    const std::string only = argc > 1 ? argv[1] : "";
    const auto run = [&](const char* name, void (*fn)()) {
        if (only.empty() || only == name) fn();
    };
    run("a", test_a_oracle);
    run("b", test_b_own_block);
    run("c", test_c_reorg);
    run("d", test_d_template);
    run("e", test_e_guard);
    run("f1", test_f1_common_height);
    run("f2", test_f2_no_erase);
    run("f2b", test_f2b_switch_reaches);
    run("f3", test_f3_abandoned_parent);
    run("f3b", test_f3b_readopted);
    run("f4a", test_f4a_resync);
    run("f4b", test_f4b_quiet_ask);
    run("f5", test_f5_telemetry);
    run("g", test_g_one_block);
    return kat::report("xmr_template_dup_tx_kat");
}
