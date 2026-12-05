// SPDX-License-Identifier: AGPL-3.0-or-later
/// BTC template-builder underfill guard — port of the LTC/DOGE guard
/// (src/impl/ltc/coin/template_builder.hpp / src/impl/doge/coin/
/// template_builder.hpp) to the BTC embedded template path
/// (src/impl/btc/coin/template_builder.hpp), mirroring the DASH KAT
/// (test/test_dash_underfill_guard.cpp).
///
/// What the guard defends against: the tx selector returning a near-empty
/// template (< UNDERFILL_MIN_FILL_BYTES packed) while the local mempool holds
/// a substantial fee-paying backlog (> selected + UNDERFILL_BACKLOG_SLACK
/// bytes with known fees > 0) — the "false-empty block on a non-empty
/// mempool" template-fill regression. Like LTC/DOGE it is LOG-ONLY
/// (WARNING): it never mutates the template, never blocks work.
///
/// Two axes, mirroring the LTC/DOGE guard semantics exactly:
///   (1) underfill_guard_trips() predicate KATs — the exact boolean the
///       LTC/DOGE guards evaluate, pinned at the thresholds/boundaries.
///   (2) TemplateBuilder::build_template() wiring — the guard evaluates over
///       the REAL Mempool queries (byte_size / total_fees) inside the
///       template build, observed via the SAFE-ADDITIVE trailing
///       `bool* underfill_tripped` seam (defaulted nullptr; no caller
///       changed). The trip scenario is produced through a genuine mempool
///       path: a fee-known bulk backlog whose inputs the selection-time
///       stale-input guard rejects — selection goes empty while the pool
///       still reports the fee-paying backlog. The BTC template projection
///       (height / coinbasevalue / GBT shape) is asserted UNCHANGED when the
///       guard trips (additive-only).
///
/// Chain fixture: an in-memory HeaderChain seeded from a synthetic fast-start
/// checkpoint at H (the same shape the BCH embedded_getwork_test uses). The
/// synthetic tip carries bits=0, so build_template takes its documented
/// pow_limit fallback; H+1 is not a 2016-retarget boundary, so no ancestor
/// walk is required. build_template() is called directly (not through
/// EmbeddedCoinNode::getwork()), so the is_synced() gate does not apply.

#include <gtest/gtest.h>

#include <impl/btc/coin/template_builder.hpp>
#include <impl/btc/coin/header_chain.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <impl/btc/coin/transaction.hpp>
#include <impl/btc/stratum/work_source.hpp>   // zombie-reap opt-in KAT (below)
#include <core/stratum_types.hpp>

#include <core/uint256.hpp>
#include <core/coin/utxo_view_cache.hpp>

#include <array>
#include <cstdint>
#include <cstring>
#include <memory>

using btc::coin::BTCChainParams;
using btc::coin::HeaderChain;
using btc::coin::Mempool;
using btc::coin::MutableTransaction;
using btc::coin::TemplateBuilder;
using btc::coin::TxIn;
using btc::coin::TxOut;
using btc::coin::get_block_subsidy;
using btc::coin::underfill_guard_trips;
using btc::coin::UNDERFILL_MIN_FILL_BYTES;
using btc::coin::UNDERFILL_BACKLOG_SLACK;
using ::core::coin::UTXOViewCache;
using ::core::coin::Outpoint;
using ::core::coin::Coin;

// Fast-start checkpoint height. (H + 1) % 2016 != 0 → no retarget window
// walk; synthetic seed bits=0 → documented pow_limit fallback branch.
static constexpr uint32_t H = 100'000;

// ─── helpers (mirrored from test_dash_underfill_guard.cpp) ──────────────────

static uint256 raw256(uint8_t base) {
    uint256 h;
    std::array<uint8_t, 32> p{};
    for (size_t i = 0; i < 32; ++i) p[i] = static_cast<uint8_t>(base + i);
    std::memcpy(h.data(), p.data(), 32);
    return h;
}

static MutableTransaction make_spend(const uint256& prev, uint32_t idx,
                                     int64_t out_value, uint32_t salt) {
    MutableTransaction tx;
    tx.version = 2; tx.locktime = salt;
    TxIn in; in.prevout.hash = prev; in.prevout.index = idx;
    in.sequence = 0xffffffffu;
    tx.vin.push_back(in);
    TxOut o; o.value = out_value;
    tx.vout.push_back(o);
    return tx;
}

// A deliberately BULKY spend: one funded input, n_outputs zero-value
// empty-script outputs (~9 wire bytes each). Zero-value outputs make the
// whole input a KNOWN fee, and the output fan inflates the serialized size
// past the near-empty floor without needing thousands of separate txs.
static MutableTransaction make_bulk_spend(const uint256& prev, uint32_t idx,
                                          size_t n_outputs, uint32_t salt) {
    MutableTransaction tx;
    tx.version = 2; tx.locktime = salt;
    TxIn in; in.prevout.hash = prev; in.prevout.index = idx;
    in.sequence = 0xffffffffu;
    tx.vin.push_back(in);
    tx.vout.reserve(n_outputs);
    for (size_t i = 0; i < n_outputs; ++i) {
        TxOut o; o.value = 0;       // zero-value → entire input value is fee
        tx.vout.push_back(o);
    }
    return tx;
}

/// In-memory chain seeded from a synthetic fast-start checkpoint at H
/// (HeaderChain is non-copyable → unique_ptr, like test_template_builder.cpp).
static std::unique_ptr<HeaderChain> make_checkpoint_chain() {
    BTCChainParams p = BTCChainParams::mainnet();
    p.fast_start_checkpoint = BTCChainParams::Checkpoint{H, raw256(0xC0)};
    auto chain = std::make_unique<HeaderChain>(p);
    EXPECT_TRUE(chain->init());
    return chain;
}

// ════════════════════════════════════════════════════════════════════════
// (1) Predicate KATs — the exact LTC/DOGE boolean, pinned at boundaries.
// ════════════════════════════════════════════════════════════════════════

TEST(BtcUnderfillGuard, ThresholdsMatchTheCrossCoinPins) {
    // The v36-native shared thresholds — same values LTC/DOGE/DASH pin (the
    // legacy p2pool near-empty floor, ~50 kB). A drift here breaks cross-coin
    // standardization and must be a conscious, reviewed change.
    EXPECT_EQ(UNDERFILL_MIN_FILL_BYTES, 50'000ull);
    EXPECT_EQ(UNDERFILL_BACKLOG_SLACK,  50'000ull);
}

TEST(BtcUnderfillGuard, TripsOnNearEmptyTemplateWithFeePayingBacklog) {
    // Nothing selected, 200 kB of fee-paying mempool → the regression shape.
    EXPECT_TRUE(underfill_guard_trips(/*selected=*/0,
                                      /*mempool=*/200'000,
                                      /*known_fees=*/1));
}

TEST(BtcUnderfillGuard, EmptyMempoolNeverTrips) {
    // A genuinely empty mempool → an empty template is legitimate.
    EXPECT_FALSE(underfill_guard_trips(0, 0, 0));
}

TEST(BtcUnderfillGuard, FeeUnknownBacklogNeverTrips) {
    // Bytes present but NO known fees (fee_known=false txs are excluded from
    // selection by design — they'd poison coinbasevalue). Not a regression.
    EXPECT_FALSE(underfill_guard_trips(0, 200'000, /*known_fees=*/0));
}

TEST(BtcUnderfillGuard, WellFilledTemplateNeverTrips) {
    // At/above the near-empty floor the template is healthy regardless of
    // how much backlog remains (a full block on a deep mempool is normal).
    EXPECT_FALSE(underfill_guard_trips(UNDERFILL_MIN_FILL_BYTES,
                                       10'000'000, 5'000));
    EXPECT_TRUE(underfill_guard_trips(UNDERFILL_MIN_FILL_BYTES - 1,
                                      10'000'000, 5'000));
}

TEST(BtcUnderfillGuard, SmallDrainedMempoolNeverTrips) {
    // Tiny mempool fully drained into the template: near-empty, but there is
    // no backlog beyond the slack — the guard must stay quiet.
    EXPECT_FALSE(underfill_guard_trips(/*selected=*/300,
                                       /*mempool=*/300,
                                       /*known_fees=*/100));
}

TEST(BtcUnderfillGuard, BacklogSlackBoundaryIsStrict) {
    // has_backlog requires mempool_bytes STRICTLY > selected + slack —
    // mirrors the LTC/DOGE comparison operator exactly.
    EXPECT_FALSE(underfill_guard_trips(0, UNDERFILL_BACKLOG_SLACK,     1));
    EXPECT_TRUE (underfill_guard_trips(0, UNDERFILL_BACKLOG_SLACK + 1, 1));
}

// ════════════════════════════════════════════════════════════════════════
// (2) build_template wiring — real HeaderChain + Mempool, real build.
// ════════════════════════════════════════════════════════════════════════

TEST(BtcUnderfillGuard, BuildTripsWhenSelectionGoesEmptyOnFeePayingBacklog) {
    auto chain = make_checkpoint_chain();

    // Seed two funded UTXOs so the bulk txs enter the pool with a KNOWN fee
    // (1'000'000 sat each — all outputs zero-value) and land in the feerate
    // index.
    UTXOViewCache funded(nullptr);
    const uint256 prevs[2] = {raw256(0x66), raw256(0x67)};
    for (const auto& prev : prevs)
        funded.add_coin(Outpoint(prev, 0),
                        Coin(1'000'000, {}, /*height=*/1, /*cb=*/false));
    Mempool mp;
    // ~9 wire bytes per zero-value empty-script output → 2 x 6'000 outputs
    // (~108 kB) is comfortably past floor+slack, each tx within the
    // mempool's 101,000-vbyte package limit. Assert instead of assuming.
    for (uint32_t k = 0; k < 2; ++k) {
        auto bulk = make_bulk_spend(prevs[k], 0, /*n_outputs=*/6'000, /*salt=*/k + 1);
        ASSERT_TRUE(mp.add_tx(bulk, &funded));
    }
    ASSERT_GT(mp.byte_size(), UNDERFILL_MIN_FILL_BYTES + UNDERFILL_BACKLOG_SLACK);
    ASSERT_GT(mp.total_fees(), 0u);

    // Now wire an EMPTY UTXO view: get_sorted_txs_with_fees()'s stale-input
    // guard rejects the txs (input not in UTXO, no parent in pool) → selection
    // returns NOTHING while byte_size()/total_fees() still report the
    // fee-paying backlog. This reproduces the tip-change/stale-window shape
    // of the template-fill regression.
    UTXOViewCache empty(nullptr);
    mp.set_utxo(&empty);
    ASSERT_TRUE(mp.get_sorted_txs_with_fees(4'000'000).first.empty())
        << "precondition: stale-input guard must empty the selection";

    bool tripped = false;
    auto wd = TemplateBuilder::build_template(*chain, mp,
                                              /*is_testnet=*/false, &tripped);
    ASSERT_TRUE(wd.has_value());
    EXPECT_TRUE(tripped)
        << "near-empty template on a fee-paying non-empty mempool must trip";

    // Guard is ADDITIVE (log-only): the GBT projection is intact.
    EXPECT_TRUE(wd->m_data["transactions"].empty());
    EXPECT_EQ(wd->m_data["height"].get<int>(), static_cast<int>(H + 1));
    EXPECT_EQ(wd->m_data["coinbasevalue"].get<int64_t>(),
              static_cast<int64_t>(get_block_subsidy(H + 1)));  // no fees selected
}

TEST(BtcUnderfillGuard, BuildDoesNotTripOnEmptyMempool) {
    // Empty mempool → empty template is legitimate; guard stays quiet.
    auto chain = make_checkpoint_chain();
    Mempool mp;

    bool tripped = true;   // pre-set opposite to prove the seam writes false
    auto wd = TemplateBuilder::build_template(*chain, mp,
                                              /*is_testnet=*/false, &tripped);
    ASSERT_TRUE(wd.has_value());
    EXPECT_FALSE(tripped) << "an empty mempool must never trip the guard";
    EXPECT_TRUE(wd->m_data["transactions"].empty());
}

TEST(BtcUnderfillGuard, BuildDoesNotTripWhenSmallPoolIsFullyDrained) {
    // One small fee-known tx, selected as normal: template is near-empty but
    // the pool is drained (no backlog beyond slack) → healthy, no trip.
    auto chain = make_checkpoint_chain();
    UTXOViewCache utxo(nullptr);
    uint256 prev = raw256(0x21);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, {}, 1, false));
    Mempool mp;
    ASSERT_TRUE(mp.add_tx(make_spend(prev, 0, 90'000, /*salt=*/2), &utxo));  // fee = 10'000

    bool tripped = true;
    auto wd = TemplateBuilder::build_template(*chain, mp,
                                              /*is_testnet=*/false, &tripped);
    ASSERT_TRUE(wd.has_value());
    EXPECT_FALSE(tripped) << "a fully drained small mempool must not trip";
    ASSERT_EQ(wd->m_data["transactions"].size(), 1u);   // the tx WAS selected
    EXPECT_EQ(wd->m_data["transactions"][0]["fee"].get<int64_t>(), 10'000);
}

TEST(BtcUnderfillGuard, DefaultSeamLeavesExistingCallersUnchanged) {
    // Omitting the trailing seam (every existing caller) builds the same
    // template as passing it — SAFE-ADDITIVE. curtime is wall-clock (no
    // injection seam on the BTC builder), so only time-independent fields
    // compare.
    auto chain = make_checkpoint_chain();
    UTXOViewCache utxo(nullptr);
    uint256 prev = raw256(0x31);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, {}, 1, false));
    Mempool mp;
    ASSERT_TRUE(mp.add_tx(make_spend(prev, 0, 90'000, /*salt=*/3), &utxo));

    auto legacy = TemplateBuilder::build_template(*chain, mp);
    bool tripped = true;
    auto seamed = TemplateBuilder::build_template(*chain, mp,
                                                  /*is_testnet=*/false, &tripped);
    ASSERT_TRUE(legacy.has_value());
    ASSERT_TRUE(seamed.has_value());
    EXPECT_FALSE(tripped);
    EXPECT_EQ(legacy->m_data["height"],            seamed->m_data["height"]);
    EXPECT_EQ(legacy->m_data["previousblockhash"], seamed->m_data["previousblockhash"]);
    EXPECT_EQ(legacy->m_data["bits"],              seamed->m_data["bits"]);
    EXPECT_EQ(legacy->m_data["version"],           seamed->m_data["version"]);
    EXPECT_EQ(legacy->m_data["coinbasevalue"],     seamed->m_data["coinbasevalue"]);
    EXPECT_EQ(legacy->m_data["mintime"],           seamed->m_data["mintime"]);
    EXPECT_EQ(legacy->m_data["transactions"],      seamed->m_data["transactions"]);
}

// ── Zombie-session reap opt-in KAT ───────────────────────────────────────────
// The live c2pool-btc node serves the miner socket via core::StratumServer,
// whose live-session hygiene knobs (TCP keepalive + handshake deadline + idle
// reaper + write-queue cap) all DEFAULT OFF so LTC/BTC/DGB stay byte-unchanged.
// A NAT-dropped rig's TCP session is frequently never FIN/RST'd, so
// socket_.is_open() stays true forever and the session is never reaped -- every
// failed retry mints an immortal subscribed session drawing full per-notify job
// builds (the 66-sockets-for-~23-rigs class). BTC OPTS IN in the BTCWorkSource
// ctor. These KATs pin that opt-in and the SAFE values so a refactor cannot
// silently re-expose the live node or clip a live rig by resurrecting the 600 s
// idle default. The reap MACHINERY itself lives in core::StratumServer and is
// exercised by the DASH stratum harness; this guards only the BTC config
// contract. Transport/liveness only -- consensus-neutral, zero wire-byte change.
// (Folded into this already-allowlisted target rather than a standalone binary.)

TEST(BtcZombieReapOptIn, KnobsAreOptedInWithSafeValues) {
    auto params = BTCChainParams::regtest();
    HeaderChain chain(params, /*db_path=*/"");   // in-memory; ctor does no I/O
    Mempool mempool;
    btc::stratum::BTCWorkSource::SubmitBlockFn submit =
        [](const std::vector<unsigned char>&, unsigned int) { return true; };
    btc::stratum::BTCWorkSource ws(chain, mempool, /*is_testnet=*/false, std::move(submit));

    const auto& cfg = ws.get_stratum_config();

    // (a) OS TCP keepalive is the root fix -- ON, ~90 s detect (60/10/3).
    EXPECT_TRUE(cfg.tcp_keepalive_enabled);
    EXPECT_EQ(cfg.tcp_keepalive_idle_sec, 60u);
    EXPECT_EQ(cfg.tcp_keepalive_interval_sec, 10u);
    EXPECT_EQ(cfg.tcp_keepalive_count, 3u);
    // (b) Handshake deadline drops never-authorize probes.
    EXPECT_EQ(cfg.handshake_timeout_sec, 30u);
    // (c) Idle reaper is a BACKSTOP at the SAFE 1800 s -- explicitly NOT the
    //     600 s that would clip a live high-fixed-diff rig between submits.
    EXPECT_EQ(cfg.session_idle_timeout_sec, 1800u);
    EXPECT_NE(cfg.session_idle_timeout_sec, 600u);
    // (d) Write-queue backlog cap drops a stuck-write dead peer.
    EXPECT_EQ(cfg.max_write_queue_depth, static_cast<size_t>(256));
}

TEST(BtcZombieReapOptIn, DefaultStratumConfigLeavesAllKnobsOff) {
    // The contract the opt-in relies on: the SHARED default is neutral, so any
    // coin that does NOT opt in (LTC/DGB) stays byte-unchanged.
    core::stratum::StratumConfig def{};
    EXPECT_FALSE(def.tcp_keepalive_enabled);
    EXPECT_EQ(def.handshake_timeout_sec, 0u);
    EXPECT_EQ(def.session_idle_timeout_sec, 0u);
    EXPECT_EQ(def.max_write_queue_depth, static_cast<size_t>(0));
}

// ════════════════════════════════════════════════════════════════════════
// Template block time — Core UpdateTime (nTime > MTP: the time-too-old rule).
// ════════════════════════════════════════════════════════════════════════
// Regression: the template stamped raw wall clock as curtime and reported
// mintime = tip.nTime + 1. When the chain's MedianTimePast runs ahead of
// local time (testnet3 min-diff storms, a regtest chain seeded in the
// future) every won block is rejected "time-too-old". The G3b testnet3
// block found 2026-10-25 died this way with MTP ~98 min ahead. Core stamps
// nTime = max(MTP + 1, now) and reports mintime = MTP + 1. (Folded into
// this already-allowlisted BTC template target, like the zombie-reap KAT.)

using btc::coin::BlockHeaderType;
using btc::coin::MEDIAN_TIME_SPAN;
using btc::coin::check_pow;
using btc::coin::clamp_block_time;
using btc::coin::median_time_past;
using btc::coin::restamp_curtime;
using btc::coin::scrypt_hash;

namespace {

/// Regtest chain (rooted at the genesis block with its header, nTime
/// 1296688602) extended with one mined header per entry of `times`. Regtest
/// pow_limit makes each header a couple of SHA256d tries; heights stay inside
/// the first retarget window after the checkpoint, so the difficulty check is
/// trusted.
std::unique_ptr<HeaderChain> make_timed_chain(const std::vector<uint32_t>& times) {
    auto p = BTCChainParams::regtest();
    auto chain = std::make_unique<HeaderChain>(p);
    EXPECT_TRUE(chain->init());
    uint256 prev = p.genesis_hash;
    for (uint32_t t : times) {
        BlockHeaderType h;
        h.m_version = 0x20000000;
        h.m_previous_block = prev;
        h.m_merkle_root = raw256(static_cast<uint8_t>(t));
        h.m_timestamp = t;
        h.m_bits = 0x207fffff;
        h.m_nonce = 0;
        while (!check_pow(scrypt_hash(h), h.m_bits, p.pow_limit)) ++h.m_nonce;
        EXPECT_TRUE(chain->add_header(h));
        prev = btc::coin::block_hash(h);
    }
    return chain;
}

uint32_t wall_now() { return static_cast<uint32_t>(std::time(nullptr)); }

} // namespace

TEST(BtcTemplateTime, ClampNeverGoesBelowMtpPlusOne) {
    EXPECT_EQ(clamp_block_time(1000, 500), 1000u);   // normal: wall clock wins
    EXPECT_EQ(clamp_block_time(1000, 1000), 1001u);  // now == MTP is still too old
    EXPECT_EQ(clamp_block_time(1000, 6880), 6881u);  // MTP ahead: MTP + 1
}

TEST(BtcTemplateTime, RestampHonoursTemplateMintime) {
    EXPECT_EQ(restamp_curtime(nlohmann::json::object(), 1000), 1000u);
    EXPECT_EQ(restamp_curtime({{"mintime", 999}}, 1000), 1000u);
    EXPECT_EQ(restamp_curtime({{"mintime", 6881}}, 1000), 6881u);
}

TEST(BtcTemplateTime, MedianOfFullWindowMatchesCore) {
    // 12 headers: the window is the tip + 10 ancestors (11 entries). The
    // times are chosen so a 10-, 11- or 12-entry window give different
    // medians: the 11 newest are 1..11 (sorted[5] = 6); a 12-entry window
    // would add the oldest, 9000 (sorted[6] = 7); a 10-entry one would drop
    // the 1 (sorted[5] = 7).
    auto chain = make_timed_chain({9000, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11});
    auto tip = chain->tip();
    ASSERT_TRUE(tip.has_value());
    EXPECT_EQ(MEDIAN_TIME_SPAN, 11u);
    EXPECT_EQ(median_time_past(*chain, *tip), 6u);
}

TEST(BtcTemplateTime, MedianOfShortChainUsesAvailableAncestors) {
    // 3 headers + the genesis root, read with its own nTime (1296688602):
    // {10, 30, 20, 1296688602} -> sorted[2] = 30. Without the root the
    // 3-entry window would give 20.
    auto chain = make_timed_chain({10, 30, 20});
    auto root = chain->get_header(BTCChainParams::regtest().genesis_hash);
    ASSERT_TRUE(root.has_value());
    EXPECT_EQ(root->header.m_timestamp, 1296688602u);
    auto tip = chain->tip();
    ASSERT_TRUE(tip.has_value());
    EXPECT_EQ(median_time_past(*chain, *tip), 30u);
}

TEST(BtcTemplateTime, TemplateClampsCurtimeWhenMtpIsAheadOfWallClock) {
    // The G3b shape: every header ~98 min in the future.
    const uint32_t ahead = wall_now() + 98 * 60;
    std::vector<uint32_t> times;
    for (uint32_t i = 0; i < MEDIAN_TIME_SPAN; ++i) times.push_back(ahead + i);
    auto chain = make_timed_chain(times);
    Mempool mp;
    auto wd = TemplateBuilder::build_template(*chain, mp, /*is_testnet=*/false);
    ASSERT_TRUE(wd.has_value());
    const uint32_t mtp = ahead + 5;
    EXPECT_EQ(wd->m_data["mintime"].get<int64_t>(), int64_t{mtp} + 1);
    EXPECT_GE(wd->m_data["curtime"].get<int64_t>(), int64_t{mtp} + 1)
        << "curtime must not be wall clock when MTP is ahead (time-too-old)";
    // The stratum re-stamp keeps the clamp too.
    EXPECT_GE(restamp_curtime(wd->m_data, wall_now()), mtp + 1);
}

TEST(BtcTemplateTime, TemplateUsesWallClockOnAHealthyChain) {
    const uint32_t past = wall_now() - 3600;
    std::vector<uint32_t> times;
    for (uint32_t i = 0; i < MEDIAN_TIME_SPAN; ++i) times.push_back(past + 60 * i);
    auto chain = make_timed_chain(times);
    Mempool mp;
    const uint32_t before = wall_now();
    auto wd = TemplateBuilder::build_template(*chain, mp, /*is_testnet=*/false);
    const uint32_t after = wall_now();
    ASSERT_TRUE(wd.has_value());
    EXPECT_EQ(wd->m_data["mintime"].get<int64_t>(), int64_t{past + 300} + 1);
    const auto cur = wd->m_data["curtime"].get<int64_t>();
    EXPECT_GE(cur, int64_t{before});
    EXPECT_LE(cur, int64_t{after});
}

// The share's timestamp is wall clock; only the block header's time (the
// job's ntime) is clamped. Both restamp sites of the work source on the G3b
// shape (MTP ~98 min ahead): get_current_work_template's curtime is MTP + 1
// or later, while build_connection_coinbase hands the ref and the frozen job
// the wall clock (p2pool: desired_timestamp = time.time()). A share stamped
// with the clamped time would carry m_timestamp > now + 600 and be rejected.
TEST(BtcTemplateTime, ShareTimestampIsWallClockWhileHeaderTimeIsClamped) {
    const uint32_t ahead = wall_now() + 98 * 60;
    std::vector<uint32_t> times;
    for (uint32_t i = 0; i < MEDIAN_TIME_SPAN; ++i) times.push_back(ahead + i);
    auto chain = make_timed_chain(times);
    const uint32_t mtp = ahead + 5;
    Mempool mp;
    btc::stratum::BTCWorkSource ws(*chain, mp, /*is_testnet=*/false,
        [](const std::vector<unsigned char>&, uint32_t) { return true; });
    uint32_t seen = 0;
    ws.set_ref_hash_fn([&seen](const uint256&, const std::vector<unsigned char>&,
                               const std::vector<unsigned char>&, uint64_t, uint32_t, uint32_t timestamp,
                               bool, const std::vector<uint256>&, const uint256&,
                               const std::vector<unsigned char>&,
                               const btc::stratum::BTCWorkSource::MergedScripts&) {
        seen = timestamp;
        core::stratum::RefHashResult r;
        r.ref_hash.SetHex("0101010101010101010101010101010101010101010101010101010101010101");
        return r;
    });
    // Site 1: the job's header time.
    const auto tmpl = ws.get_current_work_template();
    ASSERT_TRUE(tmpl.contains("curtime"));
    EXPECT_GE(tmpl["curtime"].get<int64_t>(), int64_t{mtp} + 1) << "the header time is clamped";
    // Site 2: the share's time.
    std::vector<unsigned char> payout{0x76, 0xa9, 0x14};
    payout.insert(payout.end(), 20, 0x5a);
    payout.push_back(0x88);
    payout.push_back(0xac);
    const uint32_t before = wall_now();
    const auto cb = ws.build_connection_coinbase(uint256(), "00000001", payout, {});
    const uint32_t after = wall_now();
    ASSERT_FALSE(cb.coinb1.empty());
    EXPECT_GE(seen, before) << "the share is stamped with wall clock";
    EXPECT_LE(seen, after);
    EXPECT_LT(seen, mtp) << "not the clamped header time";
    EXPECT_EQ(cb.snapshot.frozen_ref.timestamp, seen) << "the frozen job carries the same time";
    EXPECT_LE(cb.snapshot.frozen_ref.timestamp, after + 600) << "within the share's future limit";
}
