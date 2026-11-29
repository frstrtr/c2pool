// SPDX-License-Identifier: AGPL-3.0-or-later
// KAT: the ABLA body catch-up after a cold start (pure, network-free).
//
//   1. the header-IBD rule (coin::headers_caught_up): not synced holds; a
//      plausible peer height more than MAX_HEADERS_BEHIND above the tip holds;
//      an implausible one (beyond tip + 12 + 2 per elapsed 600 s) is ignored;
//      no peer height never holds. The backfill never runs while it holds,
//      and stops at tip - MAX_HEADERS_BEHIND;
//   2. at most MAX_OUTSTANDING backfill bodies at once, a byte bucket, the
//      download window as the source of truth for what is outstanding, and
//      the kbps clamp;
//   3. a tip-follow body never waits behind more than MAX_OUTSTANDING backfill
//      bodies (it is queued at the front of the download window);
//   4. a body that is not the best chain's block at its height is never
//      folded; bodies arriving out of order are held, not made a gap;
//   5. a reorg inside the tracker's rewind ring rewinds the cursor; a deeper
//      one, or a cursor above the best chain's tip, falls back to the base
//      (record) anchor and backfills again.
//
// Headers are synthetic and mined (test/synthetic_chain.hpp, minable params
// rooted at the BCHN anchor record's height, hash, time and median time); no
// chain data is read.

// Rides the allowlisted bch_abla_block_feed_gap_test executable (its main() calls
// run_abla_catchup_kat_checks()): a new add_executable is not in build.yml's --target
// list, so CI would never build it.

#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

#include "../coin/abla.hpp"
#include "../coin/abla_backfill.hpp"
#include "../coin/abla_block_feed.hpp"
#include "../coin/abla_tracker.hpp"
#include "../coin/bchn_anchor_record.hpp"
#include "../coin/block_download.hpp"
#include "../coin/header_chain.hpp"
#include "../coin/header_ibd.hpp"
#include "../coin/merkle.hpp"
#include "synthetic_chain.hpp"

namespace {

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " #cond " @ line " << __LINE__ << "\n"; ++failures; } } while (0)

using bch::coin::AblaBackfill;
using bch::coin::AblaBlockFeed;
using bch::coin::AblaTracker;
using bch::coin::BCHChainParams;
using bch::coin::HeaderChain;
using Rec = bch::coin::BchnAnchorRecord;
namespace bd = bch::coin::block_download;

const auto no_held = [](uint32_t) { return false; };

uint256 h_of(uint32_t n) {
    uint256 h;
    h.SetHex(std::to_string(n) + "abcd");
    return h;
}

const auto in_window_all = [](const uint256&) { return true; };

// A header chain rooted at the anchor record's values with minable PoW.
struct Chain {
    BCHChainParams params = bch::test::minable_params(
        Rec::height, uint256S(std::string(Rec::hash)), Rec::time, Rec::mediantime);
    HeaderChain chain{params};
    uint256 anchor = uint256S(std::string(Rec::hash));
    Chain() {
        CHECK(chain.init());
    }
    std::vector<bch::test::SynthBlock> extend(uint32_t parent_height, const uint256& parent_hash,
                                              uint32_t parent_time, uint32_t n, uint32_t salt) {
        auto blocks = bch::test::synth_chain(params, parent_height, parent_hash, parent_time,
                                             n, 600, salt);
        chain.add_headers(bch::test::headers_of(blocks));
        return blocks;
    }
};

void header_ibd_rule_and_backfill_gate() {
    using bch::coin::headers_caught_up;
    const int64_t now = 2000000000;
    const uint32_t fresh = static_cast<uint32_t>(now - 60);           // tip 1 min old
    const uint32_t day   = static_cast<uint32_t>(now - 20 * 3600);    // tip 20 h old
    CHECK(!headers_caught_up(false, 1000, fresh, now, 1000));          // not synced: holds
    CHECK(headers_caught_up(true, 1000, fresh, now, 0));               // no peer height: never holds
    CHECK(headers_caught_up(true, 1000, fresh, now, 1006));            // 6 ahead: caught up
    CHECK(!headers_caught_up(true, 1000, fresh, now, 1007));           // 7 ahead, plausible: holds
    CHECK(!headers_caught_up(true, 1000, fresh, now, 1014));           // tip+12+2: plausible
    CHECK(headers_caught_up(true, 1000, fresh, now, 1015));            // beyond: ignored
    CHECK(headers_caught_up(true, 1000, fresh, now, 5000000));         // far beyond the bound: ignored
    CHECK(!headers_caught_up(true, 1000, day, now, 1100));             // 20 h behind: plausible
    CHECK(headers_caught_up(true, 1000, day, now, 1000 + 12 + 2 * 120 + 1));

    AblaBackfill bf;   // default 1024 KiB/s
    CHECK(bf.enabled());
    CHECK(bf.rate_kbps() == AblaBackfill::DEFAULT_KBPS);
    CHECK(bf.plan(1000, /*caught_up=*/false, 1000, 900, no_held, in_window_all).empty());
    auto p = bf.plan(1000, true, 1000, 900, no_held, in_window_all);
    CHECK(p.size() == 2 && p[0] == 901 && p[1] == 902);
    // The backfill stops at tip - MAX_HEADERS_BEHIND; the top is tip-follow's.
    p = bf.plan(1000, true, 1000, 1000 - AblaBackfill::MAX_HEADERS_BEHIND - 1, no_held, in_window_all);
    CHECK(p.size() == 1 && p[0] == 1000 - AblaBackfill::MAX_HEADERS_BEHIND);
    CHECK(bf.plan(1000, true, 1000, 1000 - AblaBackfill::MAX_HEADERS_BEHIND, no_held, in_window_all).empty());
    CHECK(bf.plan(1000, true, 5, 0, no_held, in_window_all).empty());
    AblaBackfill off(0);
    CHECK(!off.enabled());
    CHECK(off.plan(1000, true, 1000, 900, no_held, in_window_all).empty());
    AblaBackfill big(4000000000u);                                      // clamped
    CHECK(big.rate_kbps() == AblaBackfill::MAX_KBPS);
}

void backfill_outstanding_bytes_and_window() {
    AblaBackfill bf(64);   // 64 KiB/s, bucket 64 KiB
    auto p = bf.plan(1000, true, 100, 10, no_held, in_window_all);
    CHECK(p.size() == 2 && p[0] == 11 && p[1] == 12);
    bf.on_requested(11, h_of(11));
    bf.on_requested(12, h_of(12));
    CHECK(bf.outstanding() == AblaBackfill::MAX_OUTSTANDING);
    CHECK(bf.plan(1001, true, 100, 10, no_held, in_window_all).empty());   // two out: wait
    CHECK(!bf.on_body(h_of(99), 10));                                       // not ours: not charged
    CHECK(bf.on_body(h_of(11), 1000000));                                   // 1 MB body: debt
    CHECK(bf.tokens() < 0);
    CHECK(bf.plan(1002, true, 100, 11, no_held, in_window_all).empty());   // debt: wait
    // ~15 s at 64 KiB/s repays the debt; one slot is free (12 still out).
    p = bf.plan(1002 + 16000, true, 100, 11, no_held, in_window_all);
    CHECK(p.size() == 1 && p[0] == 13);
    // A held height is skipped.
    p = bf.plan(1002 + 16000, true, 100, 11, [](uint32_t h) { return h == 13; }, in_window_all);
    CHECK(p.size() == 1 && p[0] == 14);
    // A request the window no longer holds is outstanding no more.
    p = bf.plan(1002 + 16000, true, 100, 11, no_held, [](const uint256&) { return false; });
    CHECK(bf.outstanding() == 0);
    CHECK(p.size() == 2 && p[0] == 12 && p[1] == 13);
    CHECK(bf.bytes_received() == 1000000);
    // A long gap between refills is bounded (no overflow at the top rate).
    AblaBackfill top(AblaBackfill::MAX_KBPS);
    top.plan(1, true, 100, 10, no_held, in_window_all);
    top.plan(UINT64_MAX / 2, true, 100, 10, no_held, in_window_all);
    CHECK(top.tokens() > 0);
}

void tip_follow_waits_behind_at_most_two_backfill_bodies() {
    // Worst case: a window with ONE slot. The backfill holds its cap of two.
    bd::BlockDownloadWindow w(/*max_in_flight=*/1);
    CHECK(w.enqueue_again({h_of(1), h_of(2)}) == AblaBackfill::MAX_OUTSTANDING);
    auto issued = w.next_requests(1);
    CHECK(issued.size() == 1 && issued[0] == h_of(1));              // backfill #1 in flight
    CHECK(w.enqueue_front({h_of(100)}) == 1);                       // a new tip body
    auto q = w.queued_order();
    CHECK(q.size() == 2 && q[0] == h_of(100) && q[1] == h_of(2));   // ahead of backfill #2
    CHECK(w.on_block_received(h_of(1)));
    issued = w.next_requests(2);
    CHECK(issued.size() == 1 && issued[0] == h_of(100));            // the tip goes next
    // The backfill lane asks again for a body already received; the plain
    // lane does not.
    CHECK(w.enqueue(std::vector<uint256>{h_of(1)}) == 0);
    CHECK(w.enqueue_again({h_of(1)}) == 1);
    // ...but never duplicates one queued or in flight.
    CHECK(w.enqueue_again({h_of(100), h_of(2)}) == 0);
}

void body_off_best_chain_never_folded_and_order_held() {
    Chain c;
    const auto a = c.extend(Rec::height, c.anchor, Rec::time, 3, /*salt=*/1);
    const auto side = c.extend(Rec::height, c.anchor, Rec::time, 1, /*salt=*/2);  // equal work: stays side
    CHECK(c.chain.height() == Rec::height + 3);
    CHECK(c.chain.get_header(side[0].hash).has_value());
    CHECK(c.chain.get_header_by_height(Rec::height + 1)->block_hash == a[0].hash);

    AblaTracker t(false, Rec::height, Rec::state(false));
    t.reanchor(Rec::height, c.anchor, Rec::state(false));
    AblaBlockFeed feed(t, c.chain);

    feed.on_full_block(side[0].block);                 // indexed, but not the best chain's
    CHECK(t.cursor_height() == Rec::height);
    CHECK(feed.off_best_count() == 1);
    CHECK(feed.pending_count() == 0);

    feed.on_full_block(a[1].block);                    // out of order: held, not a gap
    CHECK(!t.is_stale());
    CHECK(t.cursor_height() == Rec::height);
    CHECK(feed.has_pending(Rec::height + 2));

    feed.on_full_block(a[0].block);                    // the missing height: both fold
    CHECK(t.cursor_height() == Rec::height + 2);
    CHECK(t.cursor_hash() == a[1].hash);
    CHECK(feed.pending_count() == 0);
    CHECK(t.is_current(Rec::height + 2));
    CHECK(t.budget_for_tip(Rec::height + 2)
          == bch::coin::abla::floor_block_size_limit(false));

    feed.on_full_block(a[0].block);                    // replay: no change
    CHECK(t.cursor_height() == Rec::height + 2);
}

void reorg_rewinds_inside_ring_and_falls_back_beyond_it() {
    Chain c;
    const auto a = c.extend(Rec::height, c.anchor, Rec::time, 70, /*salt=*/1);
    AblaTracker t(false, Rec::height, Rec::state(false));
    AblaBlockFeed feed(t, c.chain);
    t.reanchor(Rec::height, c.anchor, Rec::state(false));
    feed.set_base_anchor(Rec::height, c.anchor, Rec::state(false));
    for (const auto& b : a)
        feed.on_full_block(b.block);
    CHECK(t.cursor_height() == Rec::height + 70);
    CHECK(t.rewind_depth() == AblaTracker::REWIND_DEPTH);

    // Shallow reorg: 11 blocks on top of a[59] (height +60) outweigh a's 10.
    const auto b = c.extend(a[59].height, a[59].hash, a[59].block.m_timestamp, 11, /*salt=*/3);
    CHECK(c.chain.height() == Rec::height + 71);
    feed.reconcile();
    CHECK(feed.rewind_count() == 1);
    CHECK(feed.fallback_count() == 0);
    CHECK(t.cursor_height() == Rec::height + 60);
    CHECK(t.cursor_hash() == a[59].hash);
    for (const auto& x : b)
        feed.on_full_block(x.block);
    CHECK(t.cursor_height() == Rec::height + 71);
    CHECK(t.cursor_hash() == b.back().hash);

    // Deep reorg: 73 blocks from the anchor itself; no remembered position is
    // on it -> back to the base (record) anchor, and the backfill starts over.
    const auto d = c.extend(Rec::height, c.anchor, Rec::time, 73, /*salt=*/4);
    CHECK(c.chain.height() == Rec::height + 73);
    CHECK(c.chain.get_header_by_height(Rec::height + 1)->block_hash == d[0].hash);
    feed.reconcile();
    CHECK(feed.fallback_count() == 1);
    CHECK(t.cursor_height() == Rec::height);
    CHECK(t.cursor_hash() == c.anchor);
    CHECK(!t.is_stale());
    AblaBackfill bf;
    const auto p = bf.plan(1000, true, c.chain.height(), t.cursor_height(),
                           [&](uint32_t h) { return feed.has_pending(h); }, in_window_all);
    CHECK(p.size() == 2 && p[0] == Rec::height + 1 && p[1] == Rec::height + 2);
    for (const auto& x : d)
        feed.on_full_block(x.block);
    CHECK(t.cursor_height() == Rec::height + 73);
    CHECK(t.cursor_hash() == d.back().hash);
}

void cursor_above_the_best_tip_falls_back() {
    Chain c;
    const auto a = c.extend(Rec::height, c.anchor, Rec::time, 10, /*salt=*/6);
    AblaTracker t(false, Rec::height, Rec::state(false));
    AblaBlockFeed feed(t, c.chain);
    feed.set_base_anchor(Rec::height, c.anchor, Rec::state(false));
    // A cursor above the best chain's tip (the chain is now shorter than it).
    t.reanchor(Rec::height + 20, h_of(20), Rec::state(false));
    feed.reconcile();
    CHECK(feed.fallback_count() == 1);
    CHECK(t.cursor_height() == Rec::height);
    CHECK(t.cursor_hash() == c.anchor);
    for (const auto& x : a)
        feed.on_full_block(x.block);
    CHECK(t.cursor_height() == Rec::height + 10);
}

void merkle_mutation_flag() {
    // {a, b, c, c} has the same root as {a, b, c}; the flag marks it.
    bool m = true;
    const auto r3 = bch::coin::compute_merkle_root({h_of(1), h_of(2), h_of(3)}, &m);
    CHECK(!m);
    const auto r4 = bch::coin::compute_merkle_root({h_of(1), h_of(2), h_of(3), h_of(3)}, &m);
    CHECK(m);
    CHECK(r3 == r4);
    CHECK(bch::coin::compute_merkle_root({h_of(1), h_of(2), h_of(3)}) == r3);
    bch::coin::compute_merkle_root({h_of(1), h_of(1)}, &m);
    CHECK(m);
    bch::coin::compute_merkle_root({h_of(1)}, &m);
    CHECK(!m);
}

void tracker_rewind_contract() {
    // Positions folded without a hash never match a rewind.
    AblaTracker t = AblaTracker::floor_anchored(false, 100);
    t.record_block_size(101, 1000);
    CHECK(t.cursor_height() == 101);
    CHECK(!t.rewind([](uint32_t) { return std::optional<uint256>(uint256()); }));
    // Gap semantics of the tracker itself are unchanged.
    AblaTracker g = AblaTracker::floor_anchored(false, 100);
    g.record_block_size(105, 1000);
    CHECK(g.is_stale());
    // State round-trips through its tuple (the cursor file's format).
    const auto s = Rec::state(false).NextBlockState(bch::coin::abla::mainnet_config(), 12345);
    CHECK(bch::coin::abla::State::FromTuple(s.ToTuple()).ToTuple() == s.ToTuple());
}

} // namespace

int run_abla_catchup_kat_checks() {
    failures = 0;
    header_ibd_rule_and_backfill_gate();
    backfill_outstanding_bytes_and_window();
    tip_follow_waits_behind_at_most_two_backfill_bodies();
    body_off_best_chain_never_folded_and_order_held();
    reorg_rewinds_inside_ring_and_falls_back_beyond_it();
    cursor_above_the_best_tip_falls_back();
    merkle_mutation_flag();
    tracker_rewind_contract();
    if (failures == 0)
        std::cout << "abla_catchup_kat_test: ALL PASS\n";
    else
        std::cerr << "abla_catchup_kat_test: " << failures << " FAILURE(S)\n";
    return failures;
}
