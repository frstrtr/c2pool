// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ---------------------------------------------------------------------------
// src/impl/xmr/native/test/xmr_output_set_overlay_kat.cpp
//
// RESTART COST WITH AN OUTPUT SET. A node booted with --output-set used to
// ignore its chain snapshot on restart ("resume skipped: an output-set was
// seeded ... pins outputs_ to the anchor base"): the chain image carries no
// output set, and the seeded set cannot be re-seated to a resumed tip, so every
// restart re-walked from the anchor (~950 stagenet blocks, one late_unbooked
// alarm per block in the pool, the lane suspended while it re-booked).
//
// The fix persists the POST-ANCHOR OVERLAY of ChainOutputSet (the outputs, key
// images, per-block leaves and undo frames the chain added on top of the
// read-only anchor snapshot) beside the chain snapshot and replays it onto the
// freshly seeded set on restart. This file pins the set-level half:
//
//   A  ROUND TRIP  -- a set seeded from an anchor snapshot FILE (the node's
//                     mmap path), advanced by post-anchor blocks with coinbase
//                     outputs, re-spent snapshot key images, in-block duplicates
//                     and a reorg, is saved; a fresh set seeded from the same
//                     file loads the overlay and answers EVERY question the
//                     same: roots, counts, set digest, tip, 100,000 random
//                     ring lookups, 100,000 key-image spent checks, membership
//                     proofs. It also equals a third set that re-walked the same
//                     blocks from the anchor (the fallback path).
//   B  CONTINUES   -- the resumed set keeps following the chain: new blocks
//                     connect, and a reorg that unwinds BELOW the resume point
//                     restores the roots bit-exact (the undo frames were
//                     re-derived, not dropped).
//   D  NO SNAPSHOT -- a set with no anchor snapshot (a genesis boot) saves the
//                     overlay of everything since its boot; a fresh unseeded set
//                     loads it, keeps ring resolution, follows the chain and a
//                     reorg below the resume point; corrupt or foreign: refused.
//   C  FAIL-CLOSED -- a truncated overlay, a flipped byte, a recorded tip that
//                     does not match the replay, a tampered output row (digest
//                     re-signed, so only the replay's roots can catch it), an
//                     overlay bound to a different anchor snapshot, and a load
//                     over an already-advanced set are all REFUSED, and every
//                     refusal leaves the set at the bare anchor snapshot (so the
//                     node can fall back to the from-anchor re-walk).
//   E  NO MEMORY   -- an allocation that fails while an overlay is loaded is a
//                     refusal as any other: nothing is thrown, the caller is told
//                     that the bytes may be good, the set is back where it was, and
//                     it loads the same overlay when asked again.
//   F  PARTS       -- a set whose final blocks went into parts answers every
//                     question as one that keeps each block in the heap: over an
//                     anchor snapshot and without one, while the chain goes on,
//                     down to the last block the heap can give back, and after a
//                     save and a load. Parts of two sizes load; parts that are
//                     missing, in another order or with a changed leaf do not.
//   G  ONE PART    -- none is made of rows that do not give the set's leaves. One
//                     is taken in for its own blocks only, and whole or, when
//                     memory is short, not at all; the rows that stay in the heap
//                     do not move. The heap and the overlay stop growing with the
//                     chain.
//   H  KEY IMAGES  -- one that shares its first eight bytes with a part's is called
//                     spent, and the set names that part, once: its file may be
//                     damaged. A block of the chain is judged by all thirty-two
//                     bytes. The table of the parts' key images has one chain a
//                     key at every size, finds each key under its own number, and
//                     takes a part's keys whole or not at all.
//
// RED ON THE BASE: before the fix ChainOutputSet has no overlay persistence;
// the helpers below detect that at compile time and the KAT FAILS at run time
// ("no overlay persistence: a restart with --output-set re-walks from the
// anchor") instead of not compiling.
//
// MEASUREMENT MODE (the live smoke's M2 check):
//   xmr_native_output_set_overlay_kat --compare <output_set.bin> <anchor.inc>
//                                     <overlayA> <overlayB> [n] [txdir]
// seeds two sets from the (read-only) anchor snapshot, lays each node's
// persisted overlay file (the `<snapshot>.outset` the node writes; its first 32
// bytes are the chain-image binding and are skipped; the parts it lists are read
// beside it) over one of them, and
// compares tip, roots, counts, n random ring lookups and n key-image spent
// checks (default 100,000 each). With [txdir] (real transactions as *.hex) it
// also resolves each ring from both sets and runs the txpool's CLSAG verify:
// every real tx must verify and a copy with a flipped CLSAG c1 must be
// RingSigFail. Exit 0 only on zero mismatches.
//
// Registered in BOTH `--target` lists in .github/workflows/build.yml.
// ---------------------------------------------------------------------------

#include <algorithm>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <iterator>
#include <memory>
#include <random>
#include <string>
#include <vector>

#include <unistd.h>

#include "impl/xmr/native/anchor/xmr_anchor_codec.hpp"
#include "impl/xmr/native/chain/xmr_output_set.hpp"
#include "impl/xmr/native/contracts/anchor.hpp"
#include "impl/xmr/native/contracts/types.hpp"
#include "impl/xmr/native/node/xmr_output_parts.hpp"
#include "impl/xmr/native/rct/xmr_clsag_verify.hpp"
#include "impl/xmr/native/txpool/xmr_tx_decode.hpp"

#include "xmr_failing_alloc.hpp"

#include <dirent.h>

using namespace c2pool::xmr::native;

static int g_checks = 0;
static int g_fail   = 0;

static void checkf(bool cond, const char* fmt, ...) {
    ++g_checks;
    if (!cond) {
        ++g_fail;
        if (g_fail <= 40) {
            va_list ap; va_start(ap, fmt);
            std::fprintf(stderr, "FAIL: ");
            std::vfprintf(stderr, fmt, ap); va_end(ap);
            std::fputc('\n', stderr);
        }
    }
}

// ---------------------------------------------------------------------------
// The overlay API, whichever side of the change this is built on.
// ---------------------------------------------------------------------------
static const char* kNoOverlay =
    "ChainOutputSet has no overlay persistence: a restart with --output-set cannot resume "
    "and re-walks from the anchor";

template <class S>
static bool ovl_save(const S& s, std::vector<std::uint8_t>& out, std::string& why) {
    if constexpr (requires { s.serialize_overlay(out, why); }) return s.serialize_overlay(out, why);
    else { why = kNoOverlay; return false; }
}
template <class S>
static bool ovl_load(S& s, const std::vector<std::uint8_t>& in, std::string& why) {
    if constexpr (requires { s.load_overlay(in, why); }) return s.load_overlay(in, why);
    else { why = kNoOverlay; return false; }
}
template <class S>
static std::uint64_t tip_h(const S& s) {
    if constexpr (requires { s.tip_height(); }) return s.tip_height();
    else return 0;
}
template <class S>
static Hash tip_i(const S& s) {
    if constexpr (requires { s.tip_id(); }) return s.tip_id();
    else return Hash{};
}
template <class S>
static std::size_t ovl_blocks(const S& s) {
    if constexpr (requires { s.overlay_block_count(); }) return s.overlay_block_count();
    else return 0;
}
template <class S>
static bool ovl_drop(S& s) {
    if constexpr (requires { s.drop_overlay(); }) return s.drop_overlay();
    else return false;
}

// ---------------------------------------------------------------------------
// Fixture helpers (the shapes of xmr_output_set_mmap_kat).
// ---------------------------------------------------------------------------
static bool write_file(const std::string& path, const std::string& bytes) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    return static_cast<bool>(f);
}
static bool read_file(const std::string& path, std::vector<std::uint8_t>& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    out.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    return true;
}
static bool same(const OutputRecord& a, const OutputRecord& b) {
    return a.pubkey == b.pubkey && a.commitment == b.commitment
        && a.unlock_time == b.unlock_time && a.height == b.height;
}
static Hash rnd_hash(std::mt19937_64& r) {
    Hash h{};
    for (int i = 0; i < 4; ++i) {
        const std::uint64_t v = r();
        std::memcpy(h.data() + 8 * i, &v, 8);
    }
    return h;
}
static Hash id_of(std::uint64_t h, std::uint8_t fork = 0) {
    Hash id{};
    std::memcpy(id.data(), &h, 8);
    id[30] = fork;
    id[31] = 0xb1;
    return id;
}
static AnchorBundle bundle_for(const ChainOutputSet& set, std::uint64_t height, const Hash& tip_id) {
    AnchorBundle b;
    b.network                = "regtest";
    b.height                 = height;
    b.id                     = tip_id;
    b.rct_output_count       = set.frontier();
    b.output_set_base_height = 1;
    b.output_set_leaves      = set.output_leaf_count();
    b.output_set_root        = set.output_root();
    b.spent_set_leaves       = set.spent_leaf_count();
    b.spent_set_root         = set.spent_root();
    return b;
}
static BlockTxEvent block(std::uint64_t h, std::uint64_t first, const Hash& id,
                          std::vector<OutputRecord> outs, std::vector<Hash> kis,
                          std::vector<std::pair<std::uint64_t, Hash>> cb = {}) {
    BlockTxEvent e;
    e.kind                    = BlockTxEvent::Kind::Connected;
    e.height                  = h;
    e.first_output_index      = first;
    e.block_id                = id;
    e.coinbase_amount_pubkeys = std::move(cb);
    e.coinbase_unlock_time    = h + 60;
    e.outputs                 = std::move(outs);
    e.key_images              = std::move(kis);
    return e;
}
static BlockTxEvent disc(std::uint64_t h) {
    BlockTxEvent e; e.kind = BlockTxEvent::Kind::Disconnected; e.height = h; return e;
}
static bool seed(ChainOutputSet& s, const std::string& path, const AnchorBundle& b, std::string& why) {
    (void)s.reset_base(b.rct_output_count);
    return s.seed_from_snapshot_file(path, b, why);
}

// Every question a consumer can ask, n ring lookups and n spent checks.
static std::size_t compare_sets(const ChainOutputSet& a, const ChainOutputSet& b,
                                const std::vector<Hash>& kis, std::mt19937_64& r,
                                std::size_t n, const char* stage, bool verbose = false,
                                int member_proofs = 200) {
    std::size_t mism = 0;
    auto eq = [&](bool c, const char* what) { checkf(c, "%s: %s", stage, what); if (!c) ++mism; };
    eq(a.frontier() == b.frontier(), "frontier");
    eq(a.first_output_index() == b.first_output_index(), "base");
    eq(a.output_count() == b.output_count(), "output_count");
    eq(a.spent_count() == b.spent_count(), "spent_count");
    eq(a.output_leaf_count() == b.output_leaf_count(), "output leaf count");
    eq(a.spent_leaf_count() == b.spent_leaf_count(), "spent leaf count");
    eq(a.output_root() == b.output_root(), "output root");
    eq(a.spent_root() == b.spent_root(), "spent root");
    eq(a.set_digest() == b.set_digest(), "set digest");

    const std::uint64_t base = a.first_output_index(), fr = std::max(a.frontier(), b.frontier());
    const std::uint64_t lo = base > 3 ? base - 3 : 0;
    const std::uint64_t snap_n = a.snapshot_output_count();
    const std::uint64_t post_lo = base + snap_n;   // first post-anchor index
    std::size_t ring_bad = 0, resolved = 0;
    for (std::size_t t = 0; t < n; ++t) {
        std::vector<std::uint64_t> ring;
        // Half the rings reach into the post-anchor overlay (what the resume
        // restores), half anywhere in the set (snapshot rows + overlay).
        const bool post = (t & 1) == 0 && fr > post_lo;
        const std::uint64_t from = post ? (post_lo > 3 ? post_lo - 3 : 0) : lo;
        const std::uint64_t span = fr - from + 4;
        for (int k = 0; k < 16; ++k) ring.push_back(from + r() % span);
        std::sort(ring.begin(), ring.end());
        std::vector<OutputRecord> ga, gb;
        const bool ra = a.resolve(0, ring, ga), rb = b.resolve(0, ring, gb);
        bool ok = ra == rb && ga.size() == gb.size();
        for (std::size_t k = 0; ok && k < ga.size(); ++k) ok = same(ga[k], gb[k]);
        if (!ok) ++ring_bad;
        resolved += ra;
    }
    checkf(ring_bad == 0, "%s: %zu of %zu ring lookups differ", stage, ring_bad, n);
    std::size_t ki_bad = 0, hits = 0;
    for (std::size_t t = 0; t < n; ++t) {
        Hash k;
        switch (t % 4) {
            case 0: case 1: k = kis.empty() ? rnd_hash(r) : kis[r() % kis.size()]; break;
            case 2: k = kis.empty() ? rnd_hash(r) : kis[r() % kis.size()]; k[31] ^= 0x5a; break;
            default: k = rnd_hash(r); break;
        }
        const bool sa = a.is_spent(k);
        if (sa != b.is_spent(k)) ++ki_bad;
        hits += sa;
    }
    checkf(ki_bad == 0, "%s: %zu of %zu key-image spent checks differ", stage, ki_bad, n);
    // Each membership proof re-hashes the whole leaf log (O(leaves)), so the
    // live compare (millions of leaves) asks for only a few.
    for (int t = 0; t < member_proofs && fr > base; ++t) {
        const std::uint64_t gi = base + r() % (fr - base);
        const bool va = a.verify_member(gi), vb = b.verify_member(gi);
        if (va != vb) ++mism;
        checkf(va == vb, "%s: verify_member(%llu)", stage, (unsigned long long)gi);
    }
    if (verbose)
        std::printf("[%s] rings=%zu (resolved %zu) ring_mismatch=%zu | spent_checks=%zu (spent %zu) "
                    "spent_mismatch=%zu | other_mismatch=%zu\n",
                    stage, n, resolved, ring_bad, n, hits, ki_bad, mism);
    return ring_bad + ki_bad + mism;
}

// ---------------------------------------------------------------------------
// The KAT.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// PART D -- NO ANCHOR SNAPSHOT (every other boot: genesis, or an anchor without --native-output-set). The overlay
// sits on the empty set the boot started from. A set built from its boot is saved; a fresh unseeded set loads it and
// answers every question the same, keeps ring resolution, follows the chain on, and a reorg below the resume point
// restores the roots bit-exact; a flipped byte or an overlay on another numbering base is refused, leaving the set
// empty (the node then resumes the image alone, ring resolution off).
// ---------------------------------------------------------------------------
static void part_unseeded(std::mt19937_64& r) {
    const std::uint64_t H = 60;
    ChainOutputSet live(0);
    std::vector<Hash> kis;
    for (std::uint64_t h = 1; h <= H; ++h) {
        std::vector<OutputRecord> outs(1 + r() % 12);
        for (auto& o : outs) {
            o.pubkey = rnd_hash(r); o.commitment = rnd_hash(r);
            o.unlock_time = 0; o.height = h;
        }
        std::vector<Hash> k(h > 3 ? 1 + r() % 6 : 0);
        for (auto& x : k) x = rnd_hash(r);
        std::vector<std::pair<std::uint64_t, Hash>> cb = {{600000000000ULL + h, rnd_hash(r)}};
        checkf(live.on_block_connected(block(h, live.frontier(), id_of(h), std::move(outs), k, std::move(cb))),
               "PART D fixture: connect %llu", (unsigned long long)h);
        kis.insert(kis.end(), k.begin(), k.end());
    }
    std::vector<std::uint8_t> ovl;
    std::string why;
    const bool saved = ovl_save(live, ovl, why);
    checkf(saved, "PART D: an unseeded set (a genesis boot) saves its overlay: %s", why.c_str());
    ChainOutputSet back(0);
    const bool loaded = saved && ovl_load(back, ovl, why);
    checkf(loaded, "PART D: a fresh unseeded set loads it: %s", why.c_str());
    if (!loaded) return;
    checkf(back.resolution_enabled() && tip_h(back) == H && tip_i(back) == tip_i(live) && ovl_blocks(back) == H,
           "PART D: resumed at the saved tip with ring resolution on and every block's undo frame");
    std::mt19937_64 rr(0xd0d0'0000'0000'0004ULL);
    checkf(compare_sets(live, back, kis, rr, 20000, "PART D resumed") == 0, "PART D: the resumed set equals the saved one");
    // it follows the chain: two more blocks, then a reorg of three (below the resume point)
    for (std::uint64_t h = H + 1; h <= H + 2; ++h)
        for (ChainOutputSet* s : {&live, &back}) {
            std::vector<OutputRecord> outs(2);
            for (std::size_t i = 0; i < outs.size(); ++i) { outs[i].pubkey = id_of(h * 10 + i); outs[i].commitment = id_of(h * 10 + i, 7); outs[i].height = h; }
            checkf(s->on_block_connected(block(h, s->frontier(), id_of(h), outs, {})), "PART D: block %llu connects", (unsigned long long)h);
        }
    for (ChainOutputSet* s : {&live, &back})
        for (std::uint64_t h = H + 2; h >= H - 0; --h) checkf(s->on_block_disconnected(disc(h)), "PART D: disconnect %llu", (unsigned long long)h);
    checkf(tip_h(back) == H - 1 && back.output_root() == live.output_root() && back.spent_root() == live.spent_root()
                   && back.set_digest() == live.set_digest(),
           "PART D: a reorg below the resume point restores the roots bit-exact");
    // an anchor boot without a seeded set: its first block above the anchor (here 101 over an anchor at 100)
    {
        ChainOutputSet a(5000);
        for (std::uint64_t h = 101; h <= 110; ++h) {
            std::vector<OutputRecord> outs(2);
            for (std::size_t i = 0; i < outs.size(); ++i) { outs[i].pubkey = id_of(h * 10 + i, 3); outs[i].commitment = id_of(h * 10 + i, 4); outs[i].height = h; }
            checkf(a.on_block_connected(block(h, a.frontier(), id_of(h, 5), outs, {})), "PART D anchor: connect %llu", (unsigned long long)h);
        }
        std::vector<std::uint8_t> ao;
        std::string w;
        ChainOutputSet b(5000);
        const bool ok = ovl_save(a, ao, w) && ovl_load(b, ao, w);
        checkf(ok && tip_h(b) == 110 && b.output_root() == a.output_root(),
               "PART D: an anchor boot's set (first block 101) resumes from its overlay: %s", w.c_str());
        for (std::uint64_t h = 110; h >= 101; --h) checkf(b.on_block_disconnected(disc(h)), "PART D anchor: disconnect %llu", (unsigned long long)h);
        checkf(tip_h(b) == 100 && b.output_count() == 0, "PART D: unwound to its boot tip, the anchor at 100");
    }
    // fail-closed
    {
        std::vector<std::uint8_t> bad = ovl;
        bad[bad.size() / 2] ^= 0x01;
        ChainOutputSet s(0);
        std::string w;
        checkf(!ovl_load(s, bad, w) && s.output_count() == 0 && tip_h(s) == 0, "PART D: a flipped byte is refused, the set left empty");
        ChainOutputSet other(5);
        checkf(!ovl_load(other, ovl, w) && other.output_count() == 0, "PART D: an overlay on another numbering base is refused");
    }
}

// ---------------------------------------------------------------------------
// PART E -- AN ALLOCATION THAT FAILS. The last block of the overlay carries more outputs than all blocks below it, so
// its rows are the one request of that size the load makes, with the blocks below it already taken in.
// ---------------------------------------------------------------------------
static void part_failed_allocation(std::mt19937_64& r) {
    const std::uint64_t H = 60;
    const std::size_t   MANY = 400;
    ChainOutputSet live(0);
    for (std::uint64_t h = 1; h <= H; ++h) {
        std::vector<OutputRecord> outs(h == H ? MANY : 1 + r() % 3);
        for (auto& o : outs) {
            o.pubkey = rnd_hash(r); o.commitment = rnd_hash(r);
            o.unlock_time = 0; o.height = h;
        }
        checkf(live.on_block_connected(block(h, live.frontier(), id_of(h), std::move(outs), {rnd_hash(r)})),
               "PART E fixture: connect %llu", (unsigned long long)h);
    }
    std::vector<std::uint8_t> ovl;
    std::string why;
    const bool saved = ovl_save(live, ovl, why);
    checkf(saved, "PART E: the overlay is saved: %s", why.c_str());
    ChainOutputSet back(0);
    bool loaded = false, threw = false;
    failing_alloc::arm(MANY * sizeof(OutputRecord));
    try {
        loaded = saved && ovl_load(back, ovl, why);
    } catch (const std::exception&) {
        threw = true;
    }
    const bool failed = failing_alloc::disarm();
    checkf(failed && !threw && !loaded && !why.empty() && back.output_count() == 0 && back.spent_count() == 0
               && back.output_leaf_count() == 0 && tip_h(back) == 0 && ovl_blocks(back) == 0,
           "PART E: an allocation that fails in a load is a refusal and leaves the set empty (threw %d, %zu blocks: %s)",
           threw ? 1 : 0, ovl_blocks(back), why.c_str());
    // the same with the note: an overlay with a byte changed is not one that finds no memory
    ChainOutputSet::LoadNote short_of, wrong;
    std::vector<ChainOutputSet::ReadyPart> none;
    std::vector<std::uint8_t> bad = ovl;
    if (!bad.empty()) bad[bad.size() / 2] ^= 0x01;
    failing_alloc::arm(MANY * sizeof(OutputRecord));
    try {
        (void)back.load_overlay(ovl.data(), ovl.size(), none, why, &short_of);
    } catch (const std::exception&) {
    }
    checkf(failing_alloc::disarm() && short_of.no_memory && !back.load_overlay(bad.data(), bad.size(), none, why, &wrong)
               && !wrong.no_memory, "PART E: and the caller is told that it was the memory, and not the bytes");
    loaded = false;
    try {
        loaded = saved && ovl_load(back, ovl, why);
    } catch (const std::exception&) {
    }
    checkf(loaded && back.set_digest() == live.set_digest(), "PART E: asked again, the same set loads the same overlay: %s",
           why.c_str());
}

// ---------------------------------------------------------------------------
// PART F -- FINAL BLOCKS IN PARTS. The files are the snapshot store's (its KAT writes them); here a part's bytes stay
// in the heap, listed as the overlay lists them.
// ---------------------------------------------------------------------------
struct MadePart {
    ChainOutputSet::PartRef   ref;
    std::vector<std::uint8_t> bytes;
    std::uint64_t             base = 0, outputs = 0;   // its rows, by global index
};

static bool ready_from(const MadePart& m, ChainOutputSet::ReadyPart& out, std::string& why) {
    const auto keep = std::make_shared<const std::vector<std::uint8_t>>(m.bytes);
    ChainOutputSet::FileBytes f;
    f.data = std::shared_ptr<const std::uint8_t>(keep, keep->data());
    f.size = keep->size();
    return ChainOutputSet::ready_part(m.ref, std::move(f), out, why);
}
static bool copy_to_part(const ChainOutputSet& s, std::uint64_t final_height, std::size_t blocks, MadePart& m,
                         std::string& why) {
    ChainOutputSet::PartDraft d;
    if (!s.copy_part(final_height, blocks, d) || !ChainOutputSet::part_bytes(d, m.bytes, m.ref, why)) return false;
    m.base    = d.base;
    m.outputs = d.outputs.size();
    return true;
}
// Every part of `blocks` blocks that is due at `final_height`, as a save makes them. The number made.
static std::size_t make_parts(ChainOutputSet& s, std::uint64_t final_height, std::size_t blocks,
                              std::vector<MadePart>& made, std::string& why) {
    for (std::size_t n = 0;; ++n) {
        MadePart m;
        ChainOutputSet::ReadyPart ready;
        if (!copy_to_part(s, final_height, blocks, m, why) || !ready_from(m, ready, why) || !s.take_part(ready, why))
            return n;
        made.push_back(std::move(m));
    }
}

// One chain of small blocks fed to two sets: one that keeps each block in the heap, and one the leg makes parts in.
struct TwoSets {
    ChainOutputSet&   parted;
    ChainOutputSet&   heap;
    std::mt19937_64&  r;
    std::uint64_t     tip;
    std::vector<Hash> kis;             // the key images listed so far
    std::size_t       first_own = 0;   // of them, the first that a block of this chain listed

    bool connect(std::uint8_t fork = 0) {
        const std::uint64_t h = ++tip;
        std::vector<OutputRecord> outs(h % 7 == 0 ? 0 : 1 + r() % 9);
        for (auto& o : outs) {
            o.pubkey = rnd_hash(r); o.commitment = rnd_hash(r);
            o.unlock_time = (r() & 15) == 0 ? h + 5 : 0; o.height = h;
        }
        std::vector<Hash> k(1 + r() % 6);
        for (auto& x : k) x = rnd_hash(r);
        // listed before: by the first block, which goes into the first part, or anywhere
        if (h % 3 == 0 && kis.size() > first_own) k.push_back(kis[h % 6 == 0 ? first_own : r() % kis.size()]);
        if (h % 5 == 0) k.push_back(k.front());                              // twice in one block
        std::vector<std::pair<std::uint64_t, Hash>> cb;
        if (h % 4 != 0) cb.push_back({7000000 + h, rnd_hash(r)});
        const BlockTxEvent ev = block(h, heap.frontier(), id_of(h, fork), std::move(outs), k, std::move(cb));
        kis.insert(kis.end(), k.begin(), k.end());
        const bool a = parted.on_block_connected(ev), b = heap.on_block_connected(ev);
        return a && b;
    }
    bool connect_n(int n, std::uint8_t fork = 0) {
        bool ok = true;
        for (int i = 0; i < n; ++i) ok = connect(fork) && ok;
        return ok;
    }
    bool disconnect() {
        const BlockTxEvent ev = disc(tip--);
        const bool a = parted.on_block_disconnected(ev), b = heap.on_block_disconnected(ev);
        return a && b;
    }
};

// What `a` answers otherwise than `b`, comma-separated: its counts, roots and digest, the outputs on both sides of each
// border, rings and key images; empty when nothing differs.
static std::string differs(const ChainOutputSet& a, const ChainOutputSet& b, const std::vector<MadePart>& made,
                           const std::vector<Hash>& kis, std::mt19937_64& r) {
    std::string d;
    const auto f = [&d](bool same_answer, const char* what) {
        if (!same_answer) d += (d.empty() ? "" : ", ") + std::string(what);
    };
    f(a.frontier() == b.frontier() && a.output_count() == b.output_count(), "output count");
    f(a.spent_count() == b.spent_count(), "spent count");
    f(a.output_root() == b.output_root() && a.spent_root() == b.spent_root(), "roots");
    f(a.set_digest() == b.set_digest(), "set digest");
    f(a.overlay_block_count() == b.overlay_block_count(), "block count");
    const auto ring_same = [&](const std::vector<std::uint64_t>& ring) {
        std::vector<OutputRecord> ga, gb;
        const bool ra = a.resolve(0, ring, ga), rb = b.resolve(0, ring, gb);
        bool ok = ra == rb && ga.size() == gb.size();
        for (std::size_t k = 0; ok && k < ga.size(); ++k) ok = same(ga[k], gb[k]);
        return ok;
    };
    const std::uint64_t base = a.first_output_index(), fr = std::max(a.frontier(), b.frontier());
    std::vector<std::uint64_t> borders{base, base + a.snapshot_output_count(), fr};
    for (const MadePart& m : made) {
        borders.push_back(m.base);
        borders.push_back(m.base + m.outputs);
    }
    bool ok = true;
    for (const std::uint64_t at : borders) ok = ring_same({at - 1}) && ring_same({at}) && ok;
    f(ok, "an output beside a border");
    ok = true;
    for (int t = 0; ok && t < 2000; ++t) {
        std::vector<std::uint64_t> ring;
        for (int k = 0; k < 16; ++k) ring.push_back(base + r() % (fr - base));
        std::sort(ring.begin(), ring.end());
        ok = ring_same(ring);
    }
    f(ok, "a ring");
    ok = true;
    for (const Hash& k : kis) ok = ok && a.is_spent(k) == b.is_spent(k);
    for (int t = 0; ok && t < 2000; ++t) {
        const Hash k = rnd_hash(r);
        ok = a.is_spent(k) == b.is_spent(k);
    }
    f(ok, "a key image");
    return d;
}

static std::uint64_t overlay_version(const std::vector<std::uint8_t>& ovl) {
    std::uint64_t v = 0;
    if (ovl.size() >= 16) std::memcpy(&v, ovl.data() + 8, 8);
    return v;
}

// The overlay and the parts `made`, laid on the set `s` of a boot.
static bool load_with_parts(ChainOutputSet& s, const std::vector<std::uint8_t>& ovl, const std::vector<MadePart>& made,
                            std::string& why) {
    std::vector<ChainOutputSet::ReadyPart> ready(made.size());
    for (std::size_t i = 0; i < made.size(); ++i)
        if (!ready_from(made[i], ready[i], why)) return false;
    return s.load_overlay(ovl.data(), ovl.size(), ready, why);
}

// `fresh` gives the set of a boot: seeded from the anchor snapshot, or empty; its first block is at `root` + 1.
static void parts_of_one_boot(std::mt19937_64& r, const char* boot, std::uint64_t root, const std::vector<Hash>& listed_before,
                              const std::function<std::unique_ptr<ChainOutputSet>()>& fresh) {
    constexpr std::size_t LARGE = 5, SMALL = 3;   // parts of two sizes: two of the first, then four of the second
    constexpr std::size_t FINAL = 2 * LARGE + 4 * SMALL, FED = 29;
    const auto parted = fresh(), heap = fresh();
    TwoSets two{*parted, *heap, r, root, listed_before, listed_before.size()};
    std::vector<MadePart> made;
    std::string why;
    bool fed = two.connect_n(FED);
    std::vector<std::uint8_t> plain;
    const bool as_before = ovl_save(*parted, plain, why) && overlay_version(plain) == 1;
    ChainOutputSet::PartDraft none;
    const bool early = parted->copy_part(root + LARGE - 1, LARGE, none) || parted->copy_part(two.tip, FED + 1, none);
    checkf(fed && as_before && !early,
           "PART F %s: no part is due while one of its blocks can still be taken back, or is not there", boot);
    const OutputRecord* row = parted->heap_row(parted->frontier() - 1);
    std::size_t n = make_parts(*parted, root + 2 * LARGE, LARGE, made, why);
    n += make_parts(*parted, root + FINAL + 1, SMALL, made, why);
    checkf(n == 6 && parted->parts().size() == 6 && parted->heap_block_count() == FED - FINAL
               && parted->parts_end_height() == root + FINAL,
           "PART F %s: the final blocks are in parts of two sizes, the others in the heap (%zu parts, %zu blocks: %s)", boot, n,
           parted->heap_block_count(), why.c_str());
    checkf(row != nullptr && row == parted->heap_row(parted->frontier() - 1),
           "PART F %s: the rows that stay in the heap are not moved when a part goes", boot);
    std::string d = differs(*parted, *heap, made, two.kis, r);
    checkf(d.empty(), "PART F %s: a set with parts answers as one that keeps each block in the heap (differs: %s)", boot, d.c_str());
    {   // the whole set written out and read again: the anchor's rows, the parts' and the heap's
        const auto a = ChainOutputSet::deserialize(parted->serialize()), b = ChainOutputSet::deserialize(heap->serialize());
        d = a && b ? differs(*a, *b, made, two.kis, r) : std::string("one of them does not deserialize");
        checkf(d.empty(), "PART F %s: serialize() writes the parts' rows and key images too (differs: %s)", boot, d.c_str());
    }

    // the chain goes on; the heap gives back down to the parts and not further; another branch follows
    fed = two.connect_n(8);
    while (fed && parted->heap_block_count() != 0) fed = two.disconnect();
    d = differs(*parted, *heap, made, two.kis, r);
    checkf(fed && two.tip == parted->parts_end_height() && d.empty(),
           "PART F %s: the heap gives back every block above the parts (tip %llu, differs: %s)", boot,
           (unsigned long long)two.tip, d.c_str());
    checkf(!parted->on_block_disconnected(disc(two.tip)) && parted->tip_height() == two.tip
               && parted->set_digest() == heap->set_digest(),
           "PART F %s: a block of a part is not given back, and nothing changes", boot);
    fed = two.connect_n(9, 1);
    d = differs(*parted, *heap, made, two.kis, r);
    checkf(fed && d.empty(), "PART F %s: and the set follows another branch from there (differs: %s)", boot, d.c_str());

    // a save and a start
    std::vector<std::uint8_t> ovl;
    std::vector<ChainOutputSet::PartRef> listed, listed_plain;
    const bool saved = ovl_save(*parted, ovl, why) && overlay_version(ovl) == 2
                       && ChainOutputSet::overlay_parts(ovl.data(), ovl.size(), listed, why) && listed == parted->parts()
                       && ChainOutputSet::overlay_parts(plain.data(), plain.size(), listed_plain, why) && listed_plain.empty();
    checkf(saved, "PART F %s: an overlay lists the parts of its set; without parts it is of version 1 as before: %s", boot,
           why.c_str());
    if (!saved) return;
    const auto back = fresh();
    const bool loaded = load_with_parts(*back, ovl, made, why);
    d = loaded ? differs(*back, *heap, made, two.kis, r) : why;
    checkf(loaded && d.empty(), "PART F %s: a start takes in the overlay with its parts of two sizes (differs: %s)", boot, d.c_str());
    if (loaded) {
        std::vector<std::uint8_t> again;
        checkf(ovl_save(*back, again, why) && again == ovl, "PART F %s: and would save the same bytes again: %s", boot,
               why.c_str());
        TwoSets later{*back, *heap, r, two.tip, two.kis, two.first_own};
        fed = later.connect_n(4, 2);
        while (fed && back->heap_block_count() != 0) fed = later.disconnect();
        d = differs(*back, *heap, made, later.kis, r);
        checkf(fed && later.tip == back->parts_end_height() && d.empty(),
               "PART F %s: a loaded set follows the chain and gives back down to its parts (differs: %s)", boot, d.c_str());
        const auto bare = fresh();
        checkf(back->drop_overlay() && back->parts().empty() && back->set_digest() == bare->set_digest()
                   && back->spent_count() == bare->spent_count() && load_with_parts(*back, ovl, made, why),
               "PART F %s: a dropped overlay takes its parts with it, and loads again: %s", boot, why.c_str());
    }

    // refused, and the set is bare again
    const auto refused = [&](const char* what, const std::vector<MadePart>& with) {
        const auto s = fresh(), bare = fresh();
        std::string w;
        const bool ok = load_with_parts(*s, ovl, with, w);
        checkf(!ok && s->parts().empty() && s->set_digest() == bare->set_digest() && s->spent_count() == bare->spent_count(),
               "PART F %s: %s is refused and leaves the set bare (%s)", boot, what, w.c_str());
    };
    { auto m = made; m.erase(m.begin() + 2); refused("an overlay with a part missing in the middle", m); }
    { auto m = made; m.pop_back(); refused("an overlay with its last part missing", m); }
    { auto m = made; std::swap(m[2], m[3]); refused("an overlay with two parts in the other order", m); }
    {   // one bit of the first leaf of the last part, behind its head and its rows: only the recorded roots tell
        auto m = made;
        m.back().bytes[1 + 8 + 8 + 32 + 8 + static_cast<std::size_t>(m.back().outputs) * 80 + 8] ^= 1;
        refused("a part with a leaf that is not the set's", m);
    }
    {   // the list itself with two parts exchanged and its digest made again: what they hold does not run on
        auto m = made;
        std::swap(m[2], m[3]);
        std::vector<std::uint8_t> sealed(ovl.begin(), ovl.end() - 32);
        const auto third = sealed.begin() + 280 + 8 + 2 * 48;   // behind the head, their number, and two of them
        std::swap_ranges(third, third + 48, third + 48);
        ChainOutputSet::seal_overlay(sealed);
        const auto  s = fresh();
        std::string w;
        const bool  ok = load_with_parts(*s, sealed, m, w);
        checkf(!ok && w.find("does not follow the blocks below it") != std::string::npos,
               "PART F %s: a list with two parts exchanged, sealed again, is refused for their heights (%s)", boot, w.c_str());
    }
    ChainOutputSet::ReadyPart ready;
    MadePart cut = made.back(), longer = made.back();
    cut.bytes.pop_back();
    longer.ref.blocks += 1;
    checkf(!ready_from(cut, ready, why) && !ready_from(longer, ready, why),
           "PART F %s: a part cut short, or one that lacks a block it is listed with, is not made ready", boot);
}

static void part_parts(std::mt19937_64& r, const std::string& snapshot, const AnchorBundle& bnd, const std::vector<Hash>& kis) {
    parts_of_one_boot(r, "over an anchor snapshot", bnd.height, kis, [&] {
        auto s = std::make_unique<ChainOutputSet>(0);
        std::string why;
        checkf(seed(*s, snapshot, bnd, why), "PART F: seed: %s", why.c_str());
        return s;
    });
    // an anchor boot without a seeded set: its first block above the anchor (here 101 over an anchor at 100)
    parts_of_one_boot(r, "without one", 100, {}, [] { return std::make_unique<ChainOutputSet>(5000); });
}

// ---------------------------------------------------------------------------
// PART G -- ONE PART: when it is made, and how it is taken in.
// ---------------------------------------------------------------------------
static void part_one_part(std::mt19937_64& r) {
    constexpr std::size_t N = 50;   // one key image a block at the least: more than one node of the key table holds
    ChainOutputSet parted(0), heap(0);
    TwoSets two{parted, heap, r, 0, {}};
    std::string why;
    ChainOutputSet::PartDraft d;
    checkf(two.connect_n(3 * N) && parted.copy_part(N, N, d) && !d.skipped.empty(), "PART G fixture: %zu blocks, %zu of them copied",
           3 * N, d.blocks.size());
    const auto not_made = [&](const char* what, std::uint8_t& byte) {   // a byte of the copied blocks, changed and put back
        std::vector<std::uint8_t> bytes;
        ChainOutputSet::PartRef ref;
        std::string w;
        byte ^= 1;
        const bool made = ChainOutputSet::part_bytes(d, bytes, ref, w);
        byte ^= 1;
        checkf(!made && w.find("do not give the leaves") != std::string::npos,
               "PART G: a part is not made when %s is not the one its leaf was made of (%s)", what, w.c_str());
    };
    not_made("an output", d.outputs.back().commitment[0]);
    not_made("a key image", d.key_images.back()[0]);
    not_made("a key image spent before", d.skipped.back()[0]);

    // no memory in the middle of a take-in, then the same part again, then once more
    MadePart m;
    ChainOutputSet::ReadyPart ready;
    const bool made = copy_to_part(parted, N, N, m, why) && ready_from(m, ready, why);
    bool threw = false, taken = false;
    failing_alloc::arm(100 * sizeof(std::uint32_t));   // the first further node of the key table
    try {
        taken = made && parted.take_part(ready, why);
    } catch (const std::bad_alloc&) {
        threw = true;
    }
    const bool failed = failing_alloc::disarm();
    std::string diff = differs(parted, heap, {}, two.kis, r);
    checkf(made && failed && threw && !taken && parted.parts().empty() && parted.heap_block_count() == 3 * N && diff.empty(),
           "PART G: a part for which memory is short is not taken in, and nothing changes (threw %d, %zu blocks, differs: %s)",
           threw ? 1 : 0, parted.heap_block_count(), diff.c_str());
    taken = made && parted.take_part(ready, why);
    diff = differs(parted, heap, {m}, two.kis, r);
    checkf(taken && parted.parts().size() == 1 && parted.heap_block_count() == 2 * N && diff.empty(),
           "PART G: asked again it is, whole (%zu blocks, differs: %s)", parted.heap_block_count(), diff.c_str());
    checkf(made && !parted.take_part(ready, why) && parted.parts().size() == 1 && parted.heap_block_count() == 2 * N,
           "PART G: a part whose blocks are not the oldest of the heap is refused (%s)", why.c_str());
    // The last of its blocks leaves the chain between the copy and the take-in, and one like it comes on another branch:
    // one output and one key image, so that only its id tells.
    const auto plain = [&](std::uint8_t fork) {
        OutputRecord o;
        o.pubkey = rnd_hash(r); o.commitment = rnd_hash(r); o.height = ++two.tip;
        const BlockTxEvent ev = block(two.tip, heap.frontier(), id_of(two.tip, fork), {o}, {rnd_hash(r)});
        const bool a = parted.on_block_connected(ev), b = heap.on_block_connected(ev);
        return a && b;
    };
    MadePart late;
    const bool copied = plain(0) && copy_to_part(parted, two.tip, parted.heap_block_count(), late, why)
                        && ready_from(late, ready, why);
    const bool moved  = two.disconnect() && plain(1);
    diff = copied && moved && !parted.take_part(ready, why) ? differs(parted, heap, {m}, two.kis, r) : std::string("taken");
    checkf(diff.empty(), "PART G: a part with a block that has left the chain is refused, and nothing changes (differs: %s)",
           diff.c_str());
}

// The heap and the overlay of a set that makes its parts, as the chain grows: blocks of one shape, so that their number
// gives the overlay's size.
static void part_growth(std::mt19937_64& r) {
    constexpr std::size_t ROWS = 8, OUTS = 2;   // the rows an index would keep; the blocks of a part
    constexpr std::size_t BLOCK = 8 + 32 + 8 + 8 + OUTS * 80 + 8 + 32 + 8, HEAD = 280 + 8 + 8 + 32;
    ChainOutputSet set(0);
    std::vector<MadePart> made;
    std::string why;
    bool fed = true, bound = true, size = true;
    std::size_t most = 0;
    std::uint64_t tip = 0;
    for (int round = 0; round < 40; ++round) {
        for (std::size_t i = 0; i < ROWS - 1; ++i) {
            std::vector<OutputRecord> outs(OUTS);
            for (auto& o : outs) { o.pubkey = rnd_hash(r); o.commitment = rnd_hash(r); o.height = tip + 1; }
            ++tip;
            fed = set.on_block_connected(block(tip, set.frontier(), id_of(tip), std::move(outs), {rnd_hash(r)})) && fed;
        }
        if (tip >= ROWS) (void)make_parts(set, tip + 1 - ROWS, ROWS, made, why);
        std::vector<std::uint8_t> ovl;
        fed = ovl_save(set, ovl, why) && fed;
        most  = std::max(most, set.heap_block_count());
        bound = bound && set.heap_block_count() <= 2 * (ROWS - 1);
        size  = size && (made.empty() || ovl.size() == HEAD + made.size() * 48 + set.heap_block_count() * BLOCK);
    }
    checkf(fed && bound && set.overlay_block_count() == tip && made.size() == set.parts().size() && made.size() > 30,
           "PART G: after a save the heap holds twice the rows an index keeps, less two, at the most (%zu of %llu blocks: %s)",
           most, (unsigned long long)tip, why.c_str());
    checkf(size, "PART G: an overlay is those blocks and one line a part, whatever the chain's age");
}

// ---------------------------------------------------------------------------
// PART H -- KEY IMAGES THAT ARE ALIKE, and the table that tells which row to look at.
// ---------------------------------------------------------------------------
static void part_key_images(std::mt19937_64& r) {
    ChainOutputSet set(0);
    Hash key = rnd_hash(r), eighth = key, ninth = key, last = key;
    eighth[7] ^= 1;   // the last of the eight bytes the table holds
    ninth[8] ^= 1;    // the first behind them
    last[31] ^= 1;
    std::vector<MadePart> made;
    std::string why;
    const bool fed = set.on_block_connected(block(1, 0, id_of(1), {}, {rnd_hash(r), key}))
                     && set.on_block_connected(block(2, 0, id_of(2), {}, {rnd_hash(r)}));
    const std::size_t n = make_parts(set, 1, 1, made, why), spent = set.spent_count();
    checkf(fed && n == 1 && spent == 3 && set.is_spent(key) && set.is_spent(ninth) && set.is_spent(last) && !set.is_spent(eighth),
           "PART H: a key image that shares its first eight bytes with a part's is called spent, one that shares seven is not (%s)",
           why.c_str());
    (void)set.take_doubted_part();
    const bool sure = set.is_spent(key) && !set.is_spent(rnd_hash(r)) && !set.take_doubted_part();
    (void)set.is_spent(ninth);
    const auto doubted = set.take_doubted_part();
    checkf(sure && doubted && !made.empty() && *doubted == made.front().ref && !set.take_doubted_part(),
           "PART H: the set names the part whose row began like it, once, and none for a key image it is sure of");
    // a block of the chain is judged by all thirty-two bytes: it spends what Monero says it spends
    const bool listed = set.on_block_connected(block(3, 0, id_of(3), {}, {last, key}));
    checkf(listed && set.spent_count() == spent + 1 && set.is_spent(last),
           "PART H: a block that spends one of them enters it, and not the part's own once more (%zu entered)", set.spent_count() - spent);
    checkf(set.on_block_disconnected(disc(3)) && set.spent_count() == spent && set.is_spent(key),
           "PART H: when the block leaves the chain it goes out again, and the part's own does not");

    PartKeyTable table;
    std::vector<std::uint64_t> keys;
    const auto found = [&] {   // each key by its own number, and none beside them
        bool ok = table.size() == keys.size();
        for (std::size_t i = 0; ok && i < keys.size(); ++i)
            ok = table.any(keys[i], [&](std::uint64_t number) { return number == i; });
        for (int t = 0; ok && t < 100; ++t) ok = !table.any(r(), [](std::uint64_t) { return true; });
        return ok;
    };
    bool all = !table.any(r(), [](std::uint64_t) { return true; }), chains = true;
    for (std::size_t batch = 1; batch <= 60; ++batch) {
        std::vector<std::uint64_t> more(batch);
        for (auto& k : more) k = r();
        if (batch % 10 == 0) more.back() = keys.front();   // two keys alike: both are found
        table.append(more);
        keys.insert(keys.end(), more.begin(), more.end());
        all    = found() && all;
        chains = chains && table.chains() == table.size();
    }
    checkf(all, "PART H: the table finds each of its keys under its own number, and no other key, at every size");
    checkf(chains, "PART H: the table has one chain a key at every size");
    std::vector<std::uint64_t> more(500);
    for (auto& k : more) k = r();
    bool threw = false;
    failing_alloc::arm(100 * sizeof(std::uint32_t));
    try {
        table.append(more);
    } catch (const std::bad_alloc&) {
        threw = true;
    }
    const bool failed = failing_alloc::disarm();
    bool none = true;
    for (const std::uint64_t k : more) none = none && !table.any(k, [](std::uint64_t) { return true; });
    checkf(failed && threw && none && found(), "PART H: keys for which memory is short are not in the table, not one of them");
    table.append(more);
    keys.insert(keys.end(), more.begin(), more.end());
    checkf(found(), "PART H: and asked again they all are");
}

static int run_kat() {
    std::mt19937_64 r(0x0e71'a7ee'0000'0001ULL);
    const std::uint64_t BASE = 1000, H = 400;

    // The anchor snapshot: H blocks built from genesis, then written to a file
    // exactly as the operator's --output-set is.
    ChainOutputSet built(BASE);
    std::vector<Hash> kis;
    for (std::uint64_t h = 1; h <= H; ++h) {
        std::vector<OutputRecord> outs(40);
        for (auto& o : outs) {
            o.pubkey = rnd_hash(r); o.commitment = rnd_hash(r);
            o.unlock_time = (r() & 7) == 0 ? h + 10 : 0; o.height = h;
        }
        std::vector<Hash> k(40);
        for (auto& x : k) x = rnd_hash(r);
        std::vector<std::pair<std::uint64_t, Hash>> cb = {{600000000000ULL + h, rnd_hash(r)}};
        checkf(built.on_block_connected(block(h, built.frontier(), id_of(h), std::move(outs), k, std::move(cb))),
               "fixture: connect %llu", (unsigned long long)h);
        kis.insert(kis.end(), k.begin(), k.end());
    }
    const AnchorBundle bnd = bundle_for(built, H, id_of(H));
    const char* tmpdir = std::getenv("TMPDIR");
    const std::string dir = tmpdir && *tmpdir ? tmpdir : "/tmp";
    const std::string tag = std::to_string(::getpid());
    const std::string path  = dir + "/xmr_output_set_overlay_kat." + tag + ".bin";
    const std::string path2 = dir + "/xmr_output_set_overlay_kat." + tag + ".other.bin";
    checkf(write_file(path, built.serialize()), "write anchor snapshot %s", path.c_str());

    // The post-anchor chain, as the node's live set sees it.
    ChainOutputSet live(0);
    std::string why;
    checkf(seed(live, path, bnd, why), "seed live: %s", why.c_str());
    ChainOutputSet bare(0);                               // the reference "bare anchor snapshot"
    checkf(seed(bare, path, bnd, why), "seed bare: %s", why.c_str());

    std::vector<BlockTxEvent> stream;                     // every event the live set consumed
    auto post_block = [&](std::uint64_t h, std::uint8_t fork) {
        std::vector<OutputRecord> outs(1 + r() % 30);
        for (auto& o : outs) {
            o.pubkey = rnd_hash(r); o.commitment = rnd_hash(r);
            o.unlock_time = (r() & 15) == 0 ? h + 5 : 0; o.height = h;
        }
        if (h % 7 == 0) outs.clear();                     // a block with no RCT outputs
        std::vector<Hash> k;
        for (int i = 0, n = int(r() % 25); i < n; ++i) k.push_back(rnd_hash(r));
        if (h % 3 == 0) k.push_back(kis[r() % kis.size()]);           // re-spend of a snapshot image
        if (h % 5 == 0 && !k.empty()) k.push_back(k.front());          // in-block duplicate
        if (h % 11 == 0 && kis.size() > 50) k.push_back(kis[kis.size() - 1 - r() % 20]); // earlier post image
        std::vector<std::pair<std::uint64_t, Hash>> cb;
        if (h % 4 != 0) cb.push_back({7000000 + h, rnd_hash(r)});
        BlockTxEvent ev = block(h, live.frontier(), id_of(h, fork), outs, k, cb);
        kis.insert(kis.end(), k.begin(), k.end());
        return ev;
    };
    auto feed = [&](ChainOutputSet& s, const BlockTxEvent& ev) {
        return ev.kind == BlockTxEvent::Kind::Connected ? s.on_block_connected(ev)
                                                        : s.on_block_disconnected(ev);
    };
    std::uint64_t tip = H;
    for (int i = 0; i < 60; ++i) {
        const BlockTxEvent ev = post_block(++tip, 0);
        checkf(feed(live, ev), "live: connect %llu", (unsigned long long)tip);
        stream.push_back(ev);
    }
    for (int i = 0; i < 4; ++i) {                          // a reorg before the save
        const BlockTxEvent ev = disc(tip--);
        checkf(feed(live, ev), "live: disconnect %llu", (unsigned long long)(tip + 1));
        stream.push_back(ev);
    }
    for (int i = 0; i < 6; ++i) {
        const BlockTxEvent ev = post_block(++tip, 1);
        checkf(feed(live, ev), "live: connect %llu (fork)", (unsigned long long)tip);
        stream.push_back(ev);
    }
    std::printf("live set: tip=%llu frontier=%llu outputs=%zu spent=%zu\n",
                (unsigned long long)tip, (unsigned long long)live.frontier(), live.output_count(),
                live.spent_count());

    // PART A: save, restart (fresh seed from the same file), load.
    std::vector<std::uint8_t> ovl;
    const bool saved = ovl_save(live, ovl, why);
    checkf(saved, "PART A: serialize the overlay: %s", why.c_str());
    ChainOutputSet resumed(0);
    checkf(seed(resumed, path, bnd, why), "seed resumed: %s", why.c_str());
    const bool loaded = saved && ovl_load(resumed, ovl, why);
    checkf(loaded, "PART A: load the overlay onto a freshly seeded set: %s", why.c_str());
    std::printf("PART A: overlay %zu bytes, loaded=%d\n", ovl.size(), loaded ? 1 : 0);
    compare_sets(live, resumed, kis, r, 100000, "PART A resumed vs live", true);

    // The fallback path (re-walk from the anchor) reaches the same set.
    ChainOutputSet rewalk(0);
    checkf(seed(rewalk, path, bnd, why), "seed rewalk: %s", why.c_str());
    for (const BlockTxEvent& ev : stream) checkf(feed(rewalk, ev), "rewalk: replay");
    compare_sets(rewalk, resumed, kis, r, 100000, "PART A resumed vs from-anchor re-walk", true);

    // PART B: the resumed set keeps following the chain, and a reorg below the
    // resume point unwinds bit-exact on both.
    for (int i = 0; i < 5; ++i) {
        const BlockTxEvent ev = post_block(++tip, 2);
        checkf(feed(live, ev) && feed(resumed, ev), "PART B: connect %llu", (unsigned long long)tip);
    }
    compare_sets(live, resumed, kis, r, 20000, "PART B after new blocks");
    for (int i = 0; i < 12; ++i) {
        const BlockTxEvent ev = disc(tip--);
        checkf(feed(live, ev) && feed(resumed, ev), "PART B: disconnect %llu (below the resume point)",
               (unsigned long long)(tip + 1));
    }
    compare_sets(live, resumed, kis, r, 20000, "PART B after a reorg below the resume point");
    for (int i = 0; i < 3; ++i) {
        const BlockTxEvent ev = post_block(++tip, 3);
        checkf(feed(live, ev) && feed(resumed, ev), "PART B: reconnect %llu", (unsigned long long)tip);
    }
    compare_sets(live, resumed, kis, r, 20000, "PART B after the new branch");

    // PART C: fail-closed. Every refusal leaves the set at the bare snapshot.
    auto refused = [&](const std::vector<std::uint8_t>& blob, const char* what) {
        ChainOutputSet s(0);
        std::string w;
        checkf(seed(s, path, bnd, w), "PART C seed (%s): %s", what, w.c_str());
        const bool ok = ovl_load(s, blob, w);
        checkf(!ok, "PART C: %s must be REFUSED", what);
        if (!ok) std::printf("PART C: %-44s refused: %s\n", what, w.c_str());
        checkf(s.set_digest() == bare.set_digest() && s.output_count() == bare.output_count()
                   && s.spent_count() == bare.spent_count(),
               "PART C: %s left the set at the bare anchor snapshot", what);
    };
    auto redigest = [](std::vector<std::uint8_t>& b) {
        const std::size_t n = b.size() - 32;
        const auto d = ::v37::sha256d(b.data(), n);
        std::memcpy(b.data() + n, d.data(), 32);
    };
    if (saved && ovl.size() > 400) {
        { auto b = ovl; b.resize(b.size() / 2); refused(b, "a truncated overlay"); }
        { auto b = ovl; b.resize(b.size() - 33); refused(b, "an overlay missing its last byte"); }
        { auto b = ovl; b[b.size() / 3] ^= 0x10; refused(b, "a flipped byte"); }
        {   // recorded tip id (header offset: 16 magic/ver + 16 base/n + 40 + 40 + 40 + 8 height)
            auto b = ovl; b[16 + 16 + 40 + 40 + 40 + 8] ^= 1; redigest(b);
            refused(b, "a recorded tip that does not match the replay");
        }
        {   // tip height one higher than the blocks carried
            auto b = ovl; b[16 + 16 + 40 + 40 + 40] += 1; redigest(b);
            refused(b, "a tip height past the blocks it carries");
        }
        {   // a tampered output row inside the first block that carries outputs:
            // the digest is re-signed, so only the replay's roots catch it.
            auto b = ovl;
            const std::size_t hdr = 16 + 16 + 40 + 40 + 40 + 40 + 8 + 40 + 40 + 8;
            // block 0: height(8) id(32) first(8) n_out(8) rows...
            std::uint64_t n_out = 0;
            std::memcpy(&n_out, b.data() + hdr + 48, 8);
            std::size_t at = hdr + 56 + 5;             // inside the first row's pubkey
            if (n_out == 0) at = hdr + 8 + 3;           // else the block id
            b[at] ^= 0x01; redigest(b);
            refused(b, "a tampered row / block id (re-digested)");
        }
        refused({}, "an empty overlay");
    }
    {   // an overlay bound to a DIFFERENT anchor snapshot
        ChainOutputSet other(BASE + 7);
        for (std::uint64_t h = 1; h <= 50; ++h) {
            std::vector<OutputRecord> outs(10);
            for (auto& o : outs) { o.pubkey = rnd_hash(r); o.commitment = rnd_hash(r); o.height = h; }
            (void)other.on_block_connected(block(h, other.frontier(), id_of(h, 9), outs, {rnd_hash(r)}));
        }
        const AnchorBundle ob = bundle_for(other, 50, id_of(50, 9));
        checkf(write_file(path2, other.serialize()), "write the other snapshot");
        ChainOutputSet s(0);
        std::string w;
        checkf(seed(s, path2, ob, w), "seed the other snapshot: %s", w.c_str());
        const std::uint64_t d0 = s.frontier();
        const bool ok = saved && ovl_load(s, ovl, w);
        checkf(saved && !ok, "PART C: an overlay bound to another anchor snapshot must be REFUSED");
        if (saved && !ok) std::printf("PART C: %-44s refused: %s\n", "an overlay for another snapshot", w.c_str());
        checkf(s.frontier() == d0, "PART C: the other set is untouched");
    }
    {   // a load over an already-advanced set
        ChainOutputSet s(0);
        std::string w;
        checkf(seed(s, path, bnd, w), "seed advanced: %s", w.c_str());
        (void)s.on_block_connected(stream.front());
        const std::size_t before = s.output_count();
        const bool ok = saved && ovl_load(s, ovl, w);
        checkf(saved && !ok, "PART C: a load over an advanced set must be REFUSED");
        checkf(s.output_count() == before, "PART C: the advanced set is untouched");
    }
    {   // drop_overlay returns a resumed set to the bare snapshot
        ChainOutputSet s(0);
        std::string w;
        checkf(seed(s, path, bnd, w), "seed drop: %s", w.c_str());
        const bool ok = saved && ovl_load(s, ovl, w) && ovl_drop(s);
        checkf(ok && s.set_digest() == bare.set_digest() && s.spent_count() == bare.spent_count(),
               "PART C: drop_overlay() returns to the bare anchor snapshot");
    }

    part_unseeded(r);
    part_failed_allocation(r);
    part_parts(r, path, bnd, kis);
    part_one_part(r);
    part_growth(r);
    part_key_images(r);

    std::remove(path.c_str());
    std::remove(path2.c_str());
    std::printf("\nxmr_native_output_set_overlay_kat: %d checks, %d failures\n", g_checks, g_fail);
    return g_fail == 0 ? 0 : 1;
}

// ---------------------------------------------------------------------------
// --compare: the live smoke's M2 (two nodes' persisted overlays over the same
// read-only anchor snapshot).
// ---------------------------------------------------------------------------
static bool load_anchor_file(const std::string& p, AnchorBundle& b) {
    std::ifstream f(p, std::ios::binary);
    if (!f) { std::fprintf(stderr, "cannot open anchor %s\n", p.c_str()); return false; }
    const std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    std::string why;
    if (parse_anchor_inc(text, b, why) != AnchorParse::Ok) {
        std::fprintf(stderr, "anchor parse failed: %s\n", why.c_str());
        return false;
    }
    return true;
}

static bool seed_with_overlay(ChainOutputSet& s, const std::string& snap, const AnchorBundle& b,
                              const std::string& ovl_path, std::vector<Hash>& kis_out) {
    std::string why;
    const auto t0 = std::chrono::steady_clock::now();
    if (!seed(s, snap, b, why)) { std::fprintf(stderr, "seed: %s\n", why.c_str()); return false; }
    std::vector<std::uint8_t> f;
    if (!read_file(ovl_path, f) || f.size() < 32) {
        std::fprintf(stderr, "cannot read overlay %s\n", ovl_path.c_str());
        return false;
    }
    const std::vector<std::uint8_t> ovl(f.begin() + 32, f.end());
    // The parts it lists stand beside it, under the name of its snapshot.
    const std::string snapshot = ovl_path.substr(0, ovl_path.rfind(".outset"));
    std::vector<ChainOutputSet::PartRef> listed;
    bool whole = ChainOutputSet::overlay_parts(ovl.data(), ovl.size(), listed, why);
    std::vector<ChainOutputSet::ReadyPart> parts(listed.size());
    for (std::size_t i = 0; whole && i < listed.size(); ++i) whole = rt::open_output_part(snapshot, listed[i], parts[i], why);
    if (!whole || !s.load_overlay(ovl.data(), ovl.size(), parts, why)) {
        std::printf("overlay %s: %s\n", ovl_path.c_str(), why.c_str());
        return false;
    }
    for (const auto& p : parts)
        for (std::uint64_t i = 0; i < p.t.ns; ++i) {
            Hash h{}; std::memcpy(h.data(), p.t.ki_rows + i * 32, 32); kis_out.push_back(h);
        }
    // Collect the overlay's key images (spent-check probes) by walking the file
    // format: header, the list of parts in version 2, then per block height|id|first|n_out|rows|n_ins|ins|n_skip|skip.
    const std::uint8_t* d = ovl.data();
    const std::size_t len = ovl.size() - 32;
    std::size_t o = 16 + 16 + 40 + 40 + 40 + 40 + 8 + 40 + 40;
    auto u64 = [&]() { std::uint64_t x = 0; if (o + 8 <= len) std::memcpy(&x, d + o, 8); o += 8; return x; };
    if (overlay_version(ovl) == 2) {
        const std::size_t n_parts = static_cast<std::size_t>(u64());
        o += n_parts * 48;
    }
    const std::uint64_t nb = u64();
    for (std::uint64_t k = 0; k < nb && o < len; ++k) {
        o += 8 + 32 + 8;
        const std::uint64_t no = u64(); o += no * 80;
        for (int pass = 0; pass < 2; ++pass) {
            const std::uint64_t n = u64();
            for (std::uint64_t i = 0; i < n && o + 32 <= len; ++i, o += 32) {
                Hash h{}; std::memcpy(h.data(), d + o, 32); kis_out.push_back(h);
            }
        }
    }
    std::printf("[seed+overlay] %s: tip=%llu frontier=%llu outputs=%zu spent=%zu overlay_blocks=%zu "
                "overlay_kis=%zu secs=%.1f\n", ovl_path.c_str(), (unsigned long long)tip_h(s),
                (unsigned long long)s.frontier(), s.output_count(), s.spent_count(),
                ovl_blocks(s), kis_out.size(),
                std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
    return true;
}

// Real transactions against a set: resolve every ring from the set (relative
// key offsets -> absolute, amount 0) and run the CLSAG verify the txpool's
// input-consensus step runs; then the same with c1 of the first input flipped
// (a corrupted CLSAG) -- which must fail. Returns {real_ok, corrupted_rejected}.
static std::pair<std::size_t, std::size_t> clsag_control(const ChainOutputSet& s,
                                                         const std::vector<std::vector<std::uint8_t>>& txs,
                                                         const char* tag) {
    std::size_t real_ok = 0, bad_rej = 0;
    for (const auto& blob : txs) {
        DecodedTx d;
        if (decode_relayed_tx(blob, d) != TxDecodeStatus::Ok || d.clsags.empty()
            || d.rct.bpp.empty()) { std::printf("[clsag %s] tx: decode failed / not CLSAG\n", tag); continue; }
        const rct::Key msg = rct::clsag_message(d.h_prefix, d.h_base, d.rct.bpp[0]);
        auto verify_all = [&](const std::vector<rct::Clsag>& sigs) -> int {   // 1 ok, 0 sig fail, -1 unresolved
            for (std::size_t i = 0; i < sigs.size(); ++i) {
                std::vector<std::uint64_t> abs;
                std::uint64_t acc = 0;
                for (std::uint64_t off : d.key_offsets[i]) { acc += off; abs.push_back(acc); }
                std::vector<OutputRecord> members;
                if (!s.resolve(0, abs, members)) return -1;
                std::vector<rct::CtKey> ring;
                for (const OutputRecord& m : members) ring.push_back(rct::CtKey{m.pubkey, m.commitment});
                if (rct::verify_clsag(msg, sigs[i], ring, d.rct.pseudoOuts[i]) != rct::ClsagStatus::Ok) return 0;
            }
            return 1;
        };
        const int real = verify_all(d.clsags);
        std::vector<rct::Clsag> bad = d.clsags;
        bad[0].c1[0] ^= 0x01;
        const int corrupted = verify_all(bad);
        real_ok += real == 1;
        bad_rej += corrupted == 0;
        std::printf("[clsag %s] tx %02x%02x%02x%02x inputs=%zu real=%s corrupted=%s\n", tag, d.id[0], d.id[1],
                    d.id[2], d.id[3], d.clsags.size(),
                    real == 1 ? "VERIFIES" : real == 0 ? "RingSigFail" : "unresolved",
                    corrupted == 1 ? "VERIFIES(!)" : corrupted == 0 ? "RingSigFail" : "unresolved");
    }
    return {real_ok, bad_rej};
}

static std::vector<std::vector<std::uint8_t>> read_tx_dir(const std::string& dir) {
    std::vector<std::vector<std::uint8_t>> out;
    DIR* dd = ::opendir(dir.c_str());
    if (!dd) return out;
    std::vector<std::string> names;
    for (dirent* e = ::readdir(dd); e; e = ::readdir(dd)) {
        const std::string n = e->d_name;
        if (n.size() > 4 && n.compare(n.size() - 4, 4, ".hex") == 0) names.push_back(n);
    }
    ::closedir(dd);
    std::sort(names.begin(), names.end());
    for (const std::string& n : names) {
        std::ifstream f(dir + "/" + n);
        std::string h((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        while (!h.empty() && (h.back() == '\n' || h.back() == '\r' || h.back() == ' ')) h.pop_back();
        std::vector<std::uint8_t> b;
        auto nib = [](char c) { return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10; };
        for (std::size_t i = 0; i + 1 < h.size(); i += 2) b.push_back(std::uint8_t(nib(h[i]) << 4 | nib(h[i + 1])));
        out.push_back(std::move(b));
    }
    return out;
}

static int run_compare(const std::string& snap, const std::string& anc, const std::string& oa,
                       const std::string& ob, std::size_t n, const std::string& txdir) {
    AnchorBundle b;
    if (!load_anchor_file(anc, b)) return 2;
    ChainOutputSet a(0), c(0);
    std::vector<Hash> kis;
    if (!seed_with_overlay(a, snap, b, oa, kis) || !seed_with_overlay(c, snap, b, ob, kis)) return 2;
    {
        const bool same_tip = tip_h(a) == tip_h(c) && tip_i(a) == tip_i(c) && tip_h(a) != 0;
        std::printf("[compare] tips: A=%llu B=%llu same=%d\n", (unsigned long long)tip_h(a),
                    (unsigned long long)tip_h(c), same_tip ? 1 : 0);
        checkf(same_tip, "compare: the two overlays are not at the same tip");
    }
    std::mt19937_64 r(0xc0de'0000'0000'0002ULL);
    const std::size_t mism = compare_sets(a, c, kis, r, n, "compare A vs B", true, 4);
    std::printf("[compare] roots: output=%s spent=%s | total mismatches=%zu | checks=%d failures=%d\n",
                a.output_root() == c.output_root() ? "equal" : "DIFFER",
                a.spent_root() == c.spent_root() ? "equal" : "DIFFER", mism, g_checks, g_fail);
    if (!txdir.empty()) {
        const auto txs = read_tx_dir(txdir);
        const auto ra = clsag_control(a, txs, "A");
        const auto rb = clsag_control(c, txs, "B");
        std::printf("[clsag] txs=%zu | A: real verify=%zu corrupted RingSigFail=%zu | B: real verify=%zu "
                    "corrupted RingSigFail=%zu\n", txs.size(), ra.first, ra.second, rb.first, rb.second);
        checkf(!txs.empty() && ra.first == txs.size() && rb.first == txs.size(),
               "compare: every real tx verifies over both sets");
        checkf(ra.second == txs.size() && rb.second == txs.size(),
               "compare: every corrupted-CLSAG control is RingSigFail over both sets");
    }
    return g_fail == 0 ? 0 : 1;
}

int main(int argc, char** argv) {
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    if (argc >= 6 && std::strcmp(argv[1], "--compare") == 0) {
        const std::size_t n = argc >= 7 ? std::strtoull(argv[6], nullptr, 10) : 100000;
        return run_compare(argv[2], argv[3], argv[4], argv[5], n, argc >= 8 ? argv[7] : "");
    }
    return run_kat();
}
