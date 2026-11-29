// SPDX-License-Identifier: AGPL-3.0-or-later
// KAT: the ABLA body catch-up after a cold start (pure, network-free).
//
//   1. the backfill never runs during header IBD (header tip more than
//      AblaBackfill::MAX_HEADERS_BEHIND behind the peer, or not synced);
//   2. at most MAX_OUTSTANDING backfill bodies at once, a byte bucket, and a
//      lost request is asked again after its timeout;
//   3. a tip-follow body never waits behind more than MAX_OUTSTANDING backfill
//      bodies (it is queued at the front of the download window);
//   4. a body that is not the best chain's block at its height is never
//      folded; bodies arriving out of order are held, not made a gap;
//   5. a reorg inside the tracker's rewind ring rewinds the cursor; a deeper
//      one falls back to the base (record) anchor and backfills again.
//
// Headers are synthetic (test/synthetic_chain.hpp) on top of the
// operator-approved BCHN anchor record; no chain data is read.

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

BCHChainParams anchored_params() {
    BCHChainParams p = BCHChainParams::mainnet();
    p.fast_start_checkpoint = BCHChainParams::Checkpoint{Rec::height, uint256S(std::string(Rec::hash))};
    return p;
}

// A mainnet header chain whose origin is the anchor record, with the peer tip
// far above (synthetic headers: linkage + ASERT bits checked, PoW not).
struct Chain {
    BCHChainParams params = anchored_params();
    HeaderChain chain{params};
    uint256 anchor = uint256S(std::string(Rec::hash));
    Chain() {
        CHECK(chain.init());
        chain.set_peer_tip_height(Rec::height + 100000);
    }
    std::vector<bch::test::SynthBlock> extend(uint32_t parent_height, const uint256& parent_hash,
                                              uint32_t parent_time, uint32_t n, uint32_t salt) {
        auto blocks = bch::test::synth_chain(params, parent_height, parent_hash, parent_time,
                                             n, 600, salt);
        chain.add_headers(bch::test::headers_of(blocks));
        return blocks;
    }
};

void backfill_never_runs_during_header_ibd() {
    AblaBackfill bf;   // default 1024 KiB/s
    CHECK(bf.enabled());
    CHECK(bf.rate_kbps() == AblaBackfill::DEFAULT_KBPS);
    CHECK(!AblaBackfill::headers_caught_up(true, 1000, 1007));   // 7 behind: header IBD
    CHECK(AblaBackfill::headers_caught_up(true, 1000, 1006));    // 6 behind: done
    CHECK(!AblaBackfill::headers_caught_up(false, 1000, 1000));  // tip time old: not synced
    CHECK(bf.plan(1000, true, 1000, 1007, 900, no_held).empty());
    CHECK(bf.plan(1000, true, 1000, 5000, 900, no_held).empty());
    CHECK(bf.plan(1000, false, 1000, 1000, 900, no_held).empty());
    const auto p = bf.plan(1000, true, 1000, 1006, 900, no_held);
    CHECK(p.size() == 2 && p[0] == 901 && p[1] == 902);
    AblaBackfill off(0);
    CHECK(!off.enabled());
    CHECK(off.plan(1000, true, 1000, 1000, 900, no_held).empty());
    // Nothing above the header tip, nothing at or below the cursor.
    CHECK(bf.plan(1000, true, 900, 900, 900, no_held).empty());
}

void backfill_outstanding_bytes_and_timeout() {
    AblaBackfill bf(64);   // 64 KiB/s, bucket 64 KiB
    auto p = bf.plan(1000, true, 100, 100, 10, no_held);
    CHECK(p.size() == 2 && p[0] == 11 && p[1] == 12);
    bf.on_requested(11, h_of(11), 1000);
    bf.on_requested(12, h_of(12), 1000);
    CHECK(bf.outstanding() == AblaBackfill::MAX_OUTSTANDING);
    CHECK(bf.plan(1001, true, 100, 100, 10, no_held).empty());     // two out: wait
    CHECK(!bf.on_body(h_of(99), 10));                               // not ours: not charged
    CHECK(bf.on_body(h_of(11), 1000000));                           // 1 MB body: bucket in debt
    CHECK(bf.tokens() < 0);
    CHECK(bf.plan(1002, true, 100, 100, 11, no_held).empty());     // debt: wait
    // ~15 s at 64 KiB/s repays the debt; one slot is free (12 still out).
    p = bf.plan(1002 + 16000, true, 100, 100, 11, no_held);
    CHECK(p.size() == 1 && p[0] == 13);
    // A held height is skipped.
    p = bf.plan(1002 + 16000, true, 100, 100, 11, [](uint32_t h) { return h == 13; });
    CHECK(p.size() == 1 && p[0] == 14);
    // A request lost for REQUEST_TIMEOUT_MS is asked again.
    p = bf.plan(1000 + AblaBackfill::REQUEST_TIMEOUT_MS + 20000, true, 100, 100, 11, no_held);
    CHECK(!p.empty() && p[0] == 12);
    CHECK(bf.outstanding() == 0);
    CHECK(bf.bytes_received() == 1000000);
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
    const auto p = bf.plan(1000, true, c.chain.height(), c.chain.height(), t.cursor_height(),
                           [&](uint32_t h) { return feed.has_pending(h); });
    CHECK(p.size() == 2 && p[0] == Rec::height + 1 && p[1] == Rec::height + 2);
    for (const auto& x : d)
        feed.on_full_block(x.block);
    CHECK(t.cursor_height() == Rec::height + 73);
    CHECK(t.cursor_hash() == d.back().hash);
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
    backfill_never_runs_during_header_ibd();
    backfill_outstanding_bytes_and_timeout();
    tip_follow_waits_behind_at_most_two_backfill_bodies();
    body_off_best_chain_never_folded_and_order_held();
    reorg_rewinds_inside_ring_and_falls_back_beyond_it();
    tracker_rewind_contract();
    if (failures == 0)
        std::cout << "abla_catchup_kat_test: ALL PASS\n";
    else
        std::cerr << "abla_catchup_kat_test: " << failures << " FAILURE(S)\n";
    return failures;
}
