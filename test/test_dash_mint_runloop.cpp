// SPDX-License-Identifier: AGPL-3.0-or-later
// DASH run-loop mint KATs (mint campaign slice 3/3 — mint_runloop.hpp).
//
// Drives the FULL ShareAccept pipeline the --run wiring executes, KAT-style
// (no sockets, no io_context):
//   build_producer_job  -> coinb1/coinb2 split -> miner-side coinbase
//   reassembly (extranonce1||extranonce2 fills the nonce64 slot) -> stratum
//   merkle ascent -> 80-byte header -> REAL X11 solve (nonce search) ->
//   MintShareInputs (ref_hash recovered from the coinb1 tail, exactly as
//   mining_submit does) -> mint_from_inputs -> tracker insert -> get_shares
//   walk -> message_shares codec round-trip -> best-share election -> PPLNS
//   oracle-window pin.
//
// Coverage contract (task KATs):
//   (1) a ShareAccept mints a DashShare that PASSES the in-tree verifier
//       (build_share's mandatory self-verify) and whose m_hash IS the solved
//       header's X11 PoW;
//   (2) the minted share round-trips the message_shares payload codec
//       byte-identically;
//   (3) the minted share inserts into the tracker and appears in the
//       get_shares chain walk;
//   (4) best-share election picks the heaviest verified head (and refuses to
//       elect with peers-but-no-verified-chain);
//   (5) the PPLNS weights walk matches the ORACLE window (grandparent start,
//       data.py:181) — pinned against a hand-computed window;
//   (6) ban-safety: a solve whose PoW does not meet the share's own committed
//       target is DECLINED by mint_from_inputs (never minted / broadcast);
//   (7) the frozen-job registry declines unknown/evicted refs (fail-closed).

#include <gtest/gtest.h>

#include <impl/dash/mint_runloop.hpp>
#include <impl/dash/share_tracker.hpp>
#include <impl/dash/share_chain.hpp>
#include <impl/dash/share_check.hpp>       // pubkey_hash_to_script2
#include <impl/dash/params.hpp>
#include <impl/dash/crypto/hash_x11.hpp>
#include <impl/dash/coinbase_builder.hpp>  // merkle_branches_raw / sha256d
#include <impl/bitcoin_family/coin/base_block.hpp>

#include <core/coin_params.hpp>
#include <core/pack_types.hpp>
#include <core/target_utils.hpp>
#include <core/uint256.hpp>

#include <chrono>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

namespace {

using dash::mint::build_producer_job;
using dash::mint::mint_from_inputs;
using dash::mint::elect_best_share;
using dash::mint::pplns_weights_for;
using dash::mint::FrozenJobRegistry;
using MintShareInputs = dash::stratum::DASHWorkSource::MintShareInputs;

uint256 h256_tag(uint8_t tag)
{
    std::vector<unsigned char> v(32, 0x00);
    v[0] = tag; v[31] = 0x5a;
    return uint256(v);
}

uint160 h160_uniform(uint8_t tag)
{
    return uint160(std::vector<unsigned char>(20, tag));
}

// Easy-PoW params: identical to mainnet DASH params except max_target, so a
// nonce search finds a REAL X11 solve in a few thousand hashes. The retarget
// path (genesis: pre_target3 = max_target) then commits share bits derived
// from this target — the exact code path a fresh pool runs.
core::CoinParams easy_params()
{
    core::CoinParams p = dash::make_coin_params(false);
    p.max_target.SetHex("00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    return p;
}

dash::coin::DashWorkData make_workdata(uint8_t prev_tag = 0x77)
{
    dash::coin::DashWorkData wd;
    wd.m_version        = 536870912;
    wd.m_previous_block = h256_tag(prev_tag);
    wd.m_height         = 1000;
    wd.m_coinbase_value = 500000000;         // 5 DASH
    wd.m_bits           = 0x1b00ffffu;       // block target (much harder than shares)
    wd.m_curtime        = 1700000005;
    return wd;
}

// One merkle ascent step (LE-internal bytes), same fold as the work source.
uint256 merkle_pair(const uint256& left, const uint256& right)
{
    unsigned char buf[64];
    std::memcpy(buf,      left.data(),  32);
    std::memcpy(buf + 32, right.data(), 32);
    return dash::coinbase::sha256d(std::span<const unsigned char>(buf, 64));
}

// The full miner+mining_submit side of the pipeline for one job build:
// reassemble the coinbase, ascend the branches, serialize the header, search
// a REAL X11 solve against the job's committed share target, and produce the
// MintShareInputs exactly as mining_submit does.
struct SolvedJob
{
    MintShareInputs in;
    dash::stratum::FrozenMintJob frozen;
    bool solved{false};
};

SolvedJob solve_job(dash::ShareTracker& tracker,
                    const core::CoinParams& params,
                    const uint256& prev_share_hash,
                    const uint160& miner_pkh,
                    const dash::coin::DashWorkData& wd,
                    uint32_t share_nonce,
                    uint16_t donation = 0)
{
    SolvedJob out;
    const auto payout_script = dash::pubkey_hash_to_script2(miner_pkh);

    auto built = build_producer_job(tracker.chain, params, prev_share_hash,
                                    payout_script, wd,
                                    /*desired_timestamp=*/wd.m_curtime,
                                    share_nonce, donation, "c2pool");
    if (!built)
        return out;
    out.frozen = built->frozen;
    const auto& job = built->job;

    // coinb1/coinb2 split around the zeroed nonce64 slot (work source path).
    std::vector<unsigned char> coinb1(job.gentx_bytes.begin(),
                                      job.gentx_bytes.begin() + job.nonce64_offset);
    std::vector<unsigned char> coinb2(job.gentx_bytes.begin() + job.nonce64_offset + 8,
                                      job.gentx_bytes.end());
    const std::vector<unsigned char> en1 = {0x01, 0x02, 0x03, 0x04};
    const std::vector<unsigned char> en2 = {0x05, 0x06, 0x07, 0x08};

    // Miner-side coinbase reassembly.
    std::vector<unsigned char> coinbase;
    coinbase.insert(coinbase.end(), coinb1.begin(), coinb1.end());
    coinbase.insert(coinbase.end(), en1.begin(), en1.end());
    coinbase.insert(coinbase.end(), en2.begin(), en2.end());
    coinbase.insert(coinbase.end(), coinb2.begin(), coinb2.end());

    // Stratum merkle ascent from the coinbase txid.
    std::vector<uint256> branches;
    if (!wd.m_tx_hashes.empty()) {
        std::vector<uint256> leaves;
        leaves.push_back(uint256::ZERO);
        leaves.insert(leaves.end(), wd.m_tx_hashes.begin(), wd.m_tx_hashes.end());
        branches = dash::coinbase::merkle_branches_raw(leaves);
    }
    uint256 merkle_root = dash::coinbase::sha256d(
        std::span<const unsigned char>(coinbase.data(), coinbase.size()));
    for (const auto& b : branches)
        merkle_root = merkle_pair(merkle_root, b);

    // 80-byte header + REAL X11 nonce search against the committed share target.
    const uint256 share_target = chain::bits_to_target(job.share_bits);
    bitcoin_family::coin::BlockHeaderType hdr;
    hdr.m_version        = wd.m_version;
    hdr.m_previous_block = wd.m_previous_block;
    hdr.m_merkle_root    = merkle_root;
    hdr.m_timestamp      = wd.m_curtime;
    hdr.m_bits           = wd.m_bits;

    uint256 pow_hash;
    std::vector<unsigned char> header_bytes;
    for (uint32_t nonce = 0; nonce < 2000000; ++nonce) {
        hdr.m_nonce = nonce;
        PackStream ps;
        ps << hdr;
        header_bytes.assign(
            reinterpret_cast<const unsigned char*>(ps.data()),
            reinterpret_cast<const unsigned char*>(ps.data()) + ps.size());
        pow_hash = dash::crypto::hash_x11(header_bytes.data(), header_bytes.size());
        if (pow_hash <= share_target) {
            out.solved = true;
            break;
        }
    }
    if (!out.solved)
        return out;

    // MintShareInputs exactly as mining_submit populates them.
    out.in.header_bytes    = header_bytes;
    out.in.coinbase_bytes  = coinbase;
    out.in.subsidy         = wd.m_coinbase_value;
    out.in.prev_share_hash = prev_share_hash;
    out.in.merkle_branches = branches;
    out.in.payout_script   = payout_script;
    out.in.pow_hash        = pow_hash;
    std::memcpy(out.in.ref_hash.begin(), coinb1.data() + coinb1.size() - 32, 32);
    uint64_t n64 = 0;
    {
        unsigned char cat[8];
        std::memcpy(cat, en1.data(), 4);
        std::memcpy(cat + 4, en2.data(), 4);
        for (int i = 7; i >= 0; --i) n64 = (n64 << 8) | cat[i];
    }
    out.in.last_txout_nonce = n64;
    return out;
}

// Mint one share onto the tracker (build + insert + verified.add), returning
// its hash. Fails the calling test on any decline.
uint256 mint_onto(dash::ShareTracker& tracker, const core::CoinParams& params,
                  const uint256& prev, const uint160& miner, uint32_t share_nonce,
                  uint8_t wd_prev_tag = 0x77)
{
    auto wd = make_workdata(wd_prev_tag);
    auto solved = solve_job(tracker, params, prev, miner, wd, share_nonce);
    EXPECT_TRUE(solved.solved);
    if (!solved.solved) return uint256();
    auto built = mint_from_inputs(tracker.chain, params, solved.in, solved.frozen);
    EXPECT_TRUE(built.has_value());
    if (!built) return uint256();
    const uint256 hash = built->share.m_hash;
    dash::ShareType st;
    st = new dash::DashShare(built->share);
    tracker.add(st);
    EXPECT_TRUE(tracker.chain.contains(hash));
    // Pre-populate verified (the load-path pattern) so election is exercised
    // independently of attempt_verify's depth heuristics.
    tracker.verified.add(tracker.chain.get_share(hash));
    return hash;
}

}  // namespace

// (1) The full ShareAccept pipeline mints a self-verified share whose m_hash
//     IS the solved header's X11 PoW, and (3) it lands in the tracker +
//     get_shares chain walk.
TEST(DashMintRunloop, ShareAcceptMintsVerifiedShareIntoTracker)
{
    const auto params = easy_params();
    dash::ShareTracker tracker;
    tracker.m_coin_params = params;

    auto wd = make_workdata();
    auto solved = solve_job(tracker, params, uint256(), h160_uniform(0x22), wd, 7);
    ASSERT_TRUE(solved.solved);

    // Register the frozen job the way the run-loop does, then look it up by
    // the ref recovered from the coinb1 tail — they must agree.
    FrozenJobRegistry registry;
    // (build_producer_job committed the ref into the gentx; the recovered
    //  in.ref_hash is the registry key.)
    registry.put(solved.in.ref_hash, solved.frozen);
    auto frozen = registry.get(solved.in.ref_hash);
    ASSERT_TRUE(frozen.has_value());

    auto built = mint_from_inputs(tracker.chain, params, solved.in, *frozen);
    ASSERT_TRUE(built.has_value());

    // The share hash IS the solved header PoW (X11 identity), and the share
    // passed build_share's MANDATORY in-tree self-verify to get here.
    EXPECT_EQ(built->share.m_hash, solved.in.pow_hash);
    EXPECT_EQ(built->ref_hash, solved.in.ref_hash);
    EXPECT_EQ(built->share.m_last_txout_nonce, solved.in.last_txout_nonce);
    EXPECT_EQ(built->share.m_bits != 0, true);
    // Committed target honored (the ban-safety gate passed for the right reason).
    EXPECT_TRUE(built->share.m_hash <= chain::bits_to_target(built->share.m_bits));

    // Tracker insert + the get_shares walk (handle_get_share's exact read).
    const uint256 hash = built->share.m_hash;
    dash::ShareType st;
    st = new dash::DashShare(built->share);
    tracker.add(st);
    ASSERT_TRUE(tracker.chain.contains(hash));
    int seen = 0;
    for (auto [h, data] : tracker.chain.get_chain(hash, 1)) {
        EXPECT_EQ(h, hash);
        EXPECT_EQ(data.share.hash(), hash);
        ++seen;
    }
    EXPECT_EQ(seen, 1);
}

// (2) The minted share round-trips the message_shares payload codec
//     (vector<chain::RawShare>) byte-identically.
TEST(DashMintRunloop, MintedShareWireRoundTripByteIdentical)
{
    const auto params = easy_params();
    dash::ShareTracker tracker;
    tracker.m_coin_params = params;

    auto wd = make_workdata();
    auto solved = solve_job(tracker, params, uint256(), h160_uniform(0x33), wd, 9);
    ASSERT_TRUE(solved.solved);
    auto built = mint_from_inputs(tracker.chain, params, solved.in, solved.frozen);
    ASSERT_TRUE(built.has_value());

    dash::ShareType st;
    st = new dash::DashShare(built->share);

    // Serialize exactly as send_shares does.
    PackStream contents = pack(st);
    std::vector<unsigned char> original(
        reinterpret_cast<const unsigned char*>(contents.data()),
        reinterpret_cast<const unsigned char*>(contents.data()) + contents.size());
    chain::RawShare rshare(st.version(), PackStream(original));

    // Wire envelope: the message_shares payload is vector<RawShare>.
    PackStream wire;
    std::vector<chain::RawShare> shares_out{rshare};
    wire << shares_out;

    std::vector<chain::RawShare> shares_in;
    wire >> shares_in;
    ASSERT_EQ(shares_in.size(), 1u);
    EXPECT_EQ(shares_in[0].type, 16u);

    // Parse back through the reception loader and re-serialize: byte-identical.
    auto reloaded = dash::load_share(shares_in[0], NetService{"kat", 0});
    PackStream contents2 = pack(reloaded);
    std::vector<unsigned char> reserialized(
        reinterpret_cast<const unsigned char*>(contents2.data()),
        reinterpret_cast<const unsigned char*>(contents2.data()) + contents2.size());
    EXPECT_EQ(original, reserialized);

    // And the reloaded share re-verifies to the SAME X11 share hash through
    // the in-tree verifier (the exact check a receiving peer runs).
    uint256 reverified;
    reloaded.invoke([&](auto* obj) {
        reverified = dash::share_init_verify(*obj, params, /*check_pow=*/false);
    });
    EXPECT_EQ(reverified, built->share.m_hash);
}

// (4) Best-share election: heaviest verified head wins; peers-but-no-verified
//     chain refuses (ZERO); genesis (no peers) bootstraps from the raw head.
TEST(DashMintRunloop, BestShareElectionPicksHeaviestVerifiedHead)
{
    const auto params = easy_params();
    dash::ShareTracker tracker;
    tracker.m_coin_params = params;

    // Empty tracker: nothing to elect.
    EXPECT_TRUE(elect_best_share(tracker, uint256(), false).IsNull());
    // With peers and no verified chain: REFUSE (never mint on unverified).
    EXPECT_EQ(elect_best_share(tracker, uint256(), true), uint256::ZERO);

    // Fork A: two chained shares. Fork B: one share (different miner/nonce).
    const uint256 a1 = mint_onto(tracker, params, uint256(),      h160_uniform(0x11), 1);
    ASSERT_FALSE(a1.IsNull());
    const uint256 a2 = mint_onto(tracker, params, a1,             h160_uniform(0x11), 2);
    ASSERT_FALSE(a2.IsNull());
    const uint256 b1 = mint_onto(tracker, params, uint256(),      h160_uniform(0x44), 3);
    ASSERT_FALSE(b1.IsNull());
    ASSERT_NE(a1, b1);

    // Heaviest verified head = A2 (two shares of accumulated work vs one).
    EXPECT_EQ(elect_best_share(tracker, uint256(), true), a2);
    // A think-elected best that IS on the verified chain is authoritative.
    EXPECT_EQ(elect_best_share(tracker, b1, true), b1);
    // A think-elected best NOT on the verified chain falls back to heaviest.
    EXPECT_EQ(elect_best_share(tracker, h256_tag(0xEE), true), a2);
}

// (5) PPLNS weights walk — ORACLE window pin: the walk starts at the
//     GRANDPARENT of the share being built (data.py:181), so the direct
//     parent's own weight is EXCLUDED and earlier shares' included.
TEST(DashMintRunloop, PplnsWeightsMatchOracleWindow)
{
    const auto params = easy_params();
    dash::ShareTracker tracker;
    tracker.m_coin_params = params;

    // Chain: g1 (miner A) <- g2 (miner B) <- g3 (miner C: the tip we build on).
    const uint160 miner_a = h160_uniform(0xa1);
    const uint160 miner_b = h160_uniform(0xb2);
    const uint160 miner_c = h160_uniform(0xc3);
    const uint256 g1 = mint_onto(tracker, params, uint256(), miner_a, 11);
    ASSERT_FALSE(g1.IsNull());
    const uint256 g2 = mint_onto(tracker, params, g1, miner_b, 12);
    ASSERT_FALSE(g2.IsNull());
    const uint256 g3 = mint_onto(tracker, params, g2, miner_c, 13);
    ASSERT_FALSE(g3.IsNull());

    uint32_t block_bits = 0;
    tracker.chain.get_share(g3).invoke([&](auto* obj) {
        block_bits = obj->m_min_header.m_bits;
    });
    auto w = pplns_weights_for(tracker.chain, params, g3, block_bits);
    ASSERT_TRUE(w.has_value());

    // Oracle window: start at g3's GRANDPARENT (g2's parent walk start = g2's
    // prev == g1's child... i.e. prev(g3)=g2 -> grandparent walk starts at g2's
    // prev = g1? NO — grandparent of the share BEING BUILT (child of g3) is g2.
    // pplns_weights_for(prev=g3) starts the walk at g3's prev_hash = g2, per
    // data.py:181 (previous_share.previous_share_hash with previous_share=g3).
    const auto script_a = dash::pubkey_hash_to_script2(miner_a);
    const auto script_b = dash::pubkey_hash_to_script2(miner_b);
    const auto script_c = dash::pubkey_hash_to_script2(miner_c);

    // g3 (the tip itself) is EXCLUDED — its miner has no weight yet.
    EXPECT_EQ(w->weights.count(script_c), 0u);
    // g2 and g1 are in the window.
    ASSERT_EQ(w->weights.count(script_b), 1u);
    ASSERT_EQ(w->weights.count(script_a), 1u);

    // Hand-computed pin (donation 0): weight(share) = ata(target(bits))*65535,
    // total = sum. All three shares carry the same bits here (same retarget
    // inputs), so A and B carry EQUAL weight and total = 2 * each.
    EXPECT_EQ(w->weights[script_a], w->weights[script_b]);
    EXPECT_EQ(w->total_weight, w->weights[script_a] + w->weights[script_b]);
    EXPECT_GT(w->total_weight, 0u);
    // Fallback-path contract: no producer commitment.
    EXPECT_TRUE(w->ref_hash.IsNull());
}

// (6) Ban-safety: a structurally-consistent solve whose PoW does NOT meet the
//     share's own committed target is DECLINED (this is what keeps a stratum
//     share-bits race from minting a peer-bannable share).
TEST(DashMintRunloop, DeclinesSolveBelowCommittedTarget)
{
    // REAL mainnet params: the committed share target is astronomically hard,
    // so an arbitrary-nonce header cannot meet it — but the byte identity
    // still holds, isolating the decline to the pow<=target gate.
    const core::CoinParams params = dash::make_coin_params(false);
    dash::ShareTracker tracker;
    tracker.m_coin_params = params;

    auto wd = make_workdata();
    const uint160 miner = h160_uniform(0x55);
    const auto payout_script = dash::pubkey_hash_to_script2(miner);
    auto built_job = build_producer_job(tracker.chain, params, uint256(),
                                        payout_script, wd, wd.m_curtime,
                                        21, 0, "c2pool");
    ASSERT_TRUE(built_job.has_value());
    const auto& job = built_job->job;

    std::vector<unsigned char> coinb1(job.gentx_bytes.begin(),
                                      job.gentx_bytes.begin() + job.nonce64_offset);
    std::vector<unsigned char> coinb2(job.gentx_bytes.begin() + job.nonce64_offset + 8,
                                      job.gentx_bytes.end());
    std::vector<unsigned char> coinbase;
    coinbase.insert(coinbase.end(), coinb1.begin(), coinb1.end());
    for (unsigned char c : {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08})
        coinbase.push_back(c);
    coinbase.insert(coinbase.end(), coinb2.begin(), coinb2.end());

    bitcoin_family::coin::BlockHeaderType hdr;
    hdr.m_version        = wd.m_version;
    hdr.m_previous_block = wd.m_previous_block;
    hdr.m_merkle_root    = dash::coinbase::sha256d(
        std::span<const unsigned char>(coinbase.data(), coinbase.size()));
    hdr.m_timestamp      = wd.m_curtime;
    hdr.m_bits           = wd.m_bits;
    hdr.m_nonce          = 0x12345678u;   // arbitrary — will not meet the target

    PackStream ps;
    ps << hdr;

    MintShareInputs in;
    in.header_bytes.assign(
        reinterpret_cast<const unsigned char*>(ps.data()),
        reinterpret_cast<const unsigned char*>(ps.data()) + ps.size());
    in.coinbase_bytes  = coinbase;
    in.subsidy         = wd.m_coinbase_value;
    in.prev_share_hash = uint256();
    in.payout_script   = payout_script;
    in.pow_hash        = dash::crypto::hash_x11(in.header_bytes.data(),
                                                in.header_bytes.size());
    std::memcpy(in.ref_hash.begin(), coinb1.data() + coinb1.size() - 32, 32);
    in.last_txout_nonce = 0x0807060504030201ull;

    // Structural identity holds (the exact bytes were rebuilt), so the ONLY
    // discriminator left is the pow<=target ban-safety gate — it must decline.
    const uint256 committed_target = chain::bits_to_target(job.share_bits);
    ASSERT_TRUE(in.pow_hash > committed_target);   // astronomically certain
    EXPECT_FALSE(mint_from_inputs(tracker.chain, params, in, built_job->frozen)
                     .has_value());
}

// (7) Frozen-job registry: fail-closed on unknown refs, bounded by its count
//     backstop. Each job here is served on a new best share 50 s after the
//     previous one (past the 45 s grace), so the older ones are old-share
//     entries the backstop may take, oldest first; the newest is current.
TEST(DashMintRunloop, FrozenJobRegistryFailClosedAndBounded)
{
    auto t = std::chrono::steady_clock::time_point{} + std::chrono::hours(1);
    dash::mint::FrozenRegistryConfig cfg;
    cfg.backstop = 4;
    FrozenJobRegistry registry(cfg, [&t] { return t; });
    EXPECT_FALSE(registry.get(h256_tag(0x01)).has_value());
    EXPECT_FALSE(registry.lookup_for_mint(h256_tag(0x01)).job.has_value());
    EXPECT_EQ(registry.stats().mint_miss_unknown, 1u);

    for (uint8_t i = 1; i <= 6; ++i) {
        t += std::chrono::seconds(50);
        dash::stratum::FrozenMintJob job;
        job.share_nonce = i;
        registry.put(h256_tag(i), job, h256_tag(0xf0), h256_tag(static_cast<uint8_t>(0xa0 + i)));
    }
    EXPECT_EQ(registry.size(), 4u);
    // Oldest two evicted by the backstop; newest four present.
    EXPECT_FALSE(registry.get(h256_tag(1)).has_value());
    EXPECT_FALSE(registry.get(h256_tag(2)).has_value());
    for (uint8_t i = 3; i <= 6; ++i) {
        auto j = registry.get(h256_tag(i));
        ASSERT_TRUE(j.has_value());
        EXPECT_EQ(j->share_nonce, i);
    }
    EXPECT_EQ(registry.stats().evict_backstop, 2u);
    const auto miss = registry.lookup_for_mint(h256_tag(1));
    EXPECT_TRUE(miss.evicted);
    EXPECT_EQ(miss.cause, dash::mint::FrozenEvictCause::backstop);
}

// P2': a submit against a retained job mints; against a job the registry
// evicted it is declined LOUDLY, with the cause and that cause's counter; a
// foreign ref reads unknown. The mint seam's read is frozen_job_for_mint.
TEST(DashMintRunloop, SubmitRetainedVsEvictedJob)
{
    const auto params = easy_params();
    dash::ShareTracker tracker;
    tracker.m_coin_params = params;
    auto wd = make_workdata();
    auto kept    = solve_job(tracker, params, uint256(), h160_uniform(0x22), wd, 11);
    auto evicted = solve_job(tracker, params, uint256(), h160_uniform(0x23), wd, 12);
    ASSERT_TRUE(kept.solved);
    ASSERT_TRUE(evicted.solved);
    ASSERT_NE(kept.in.ref_hash, evicted.in.ref_hash);

    auto t = std::chrono::steady_clock::time_point{} + std::chrono::hours(1);
    FrozenJobRegistry registry(dash::mint::FrozenRegistryConfig{}, [&t] { return t; });
    const uint256 coin_tip = wd.m_previous_block;
    registry.put(evicted.in.ref_hash, evicted.frozen, coin_tip, uint256());
    t += std::chrono::seconds(300);
    registry.put(kept.in.ref_hash, kept.frozen, coin_tip, uint256());
    t += std::chrono::seconds(121);   // 421 s after the first put, 121 s after the second
    dash::stratum::FrozenMintJob other;
    registry.put(h256_tag(0x99), other, coin_tip, uint256());

    // Retained: it mints.
    std::string line;
    auto job = dash::mint::frozen_job_for_mint(registry, kept.in.ref_hash, &line);
    ASSERT_TRUE(job.has_value());
    EXPECT_TRUE(line.empty());
    auto built = mint_from_inputs(tracker.chain, params, kept.in, *job);
    ASSERT_TRUE(built.has_value());
    EXPECT_EQ(built->share.m_hash, kept.in.pow_hash);

    // Evicted by age: declined, named, counted.
    EXPECT_FALSE(dash::mint::frozen_job_for_mint(registry, evicted.in.ref_hash, &line).has_value());
    EXPECT_EQ(line.rfind("[MINT] no frozen job for ref=" + evicted.in.ref_hash.GetHex().substr(0, 16), 0), 0u)
        << line;
    EXPECT_NE(line.find(" cause=age (evicted 0 s ago, 421 s after its last put)"), std::string::npos) << line;
    EXPECT_NE(line.find("mint_miss_age=1"), std::string::npos) << line;
    auto s = registry.stats();
    EXPECT_EQ(s.mint_miss_age, 1u);
    EXPECT_EQ(s.mint_miss_unknown, 0u);
    EXPECT_EQ(s.mint_hits, 1u);

    // Foreign: unknown.
    EXPECT_FALSE(dash::mint::frozen_job_for_mint(registry, h256_tag(0x42), &line).has_value());
    EXPECT_NE(line.find(" cause=unknown "), std::string::npos) << line;
    EXPECT_NE(line.find("mint_miss_unknown=1"), std::string::npos) << line;
    s = registry.stats();
    EXPECT_EQ(s.mint_miss_unknown, 1u);
    EXPECT_EQ(s.mint_miss_age, 1u);
}

// (8) --give-author mapping: donation percentage -> the oracle u16 field
//     (math.perfect_round(65535*pct/100)).
TEST(DashMintRunloop, DonationPercentToU16Mapping)
{
    using dash::mint::donation_percent_to_u16;
    EXPECT_EQ(donation_percent_to_u16(0.0), 0);
    EXPECT_EQ(donation_percent_to_u16(0.1), 66);
    EXPECT_EQ(donation_percent_to_u16(0.5), 328);    // the default 0.5%
    EXPECT_EQ(dash::mint::MintFeePolicy{}.donation_u16, 328);
    EXPECT_EQ(dash::mint::MintFeePolicy{}.donation_u16, donation_percent_to_u16(core::kAuthorFeeDefaultPct));
    EXPECT_EQ(donation_percent_to_u16(2.5), 1638);
    EXPECT_EQ(donation_percent_to_u16(100.0), 65535);
    EXPECT_EQ(donation_percent_to_u16(250.0), 65535);  // clamped
    EXPECT_EQ(donation_percent_to_u16(-3.0), 0);       // clamped
}

// (9) --fee / --node-owner-address / --redistribute identity resolution
//     (deterministic core; the run-loop supplies the roll).
TEST(DashMintRunloop, ResolveMintIdentityFeeAndRedistribute)
{
    using dash::mint::MintFeePolicy;
    using dash::mint::resolve_mint_identity;

    const auto miner_script = dash::pubkey_hash_to_script2(h160_uniform(0x22));
    const auto owner_script = dash::pubkey_hash_to_script2(h160_uniform(0x99));
    const std::vector<unsigned char> broken_script = {0x00, 0x14};  // not P2PKH

    MintFeePolicy p;
    p.donation_u16 = 66;
    p.node_owner_fee_pct = 1.0;          // --fee 1
    p.node_owner_script = owner_script;

    // roll < fee*100 -> substituted to the owner; donation unchanged.
    auto sub = resolve_mint_identity(p, miner_script, /*roll_x100=*/99);
    ASSERT_TRUE(sub.has_value());
    EXPECT_TRUE(sub->substituted);
    EXPECT_EQ(sub->payout_script, owner_script);
    EXPECT_EQ(sub->donation_u16, 66);
    // roll >= fee*100 -> the miner keeps the share.
    auto keep = resolve_mint_identity(p, miner_script, /*roll_x100=*/100);
    ASSERT_TRUE(keep.has_value());
    EXPECT_FALSE(keep->substituted);
    EXPECT_EQ(keep->payout_script, miner_script);

    // --fee 0: never substituted regardless of roll.
    MintFeePolicy p0 = p;
    p0.node_owner_fee_pct = 0.0;
    auto never = resolve_mint_identity(p0, miner_script, 0);
    ASSERT_TRUE(never.has_value());
    EXPECT_FALSE(never->substituted);

    // Broken credentials: redistribute policy decides.
    p.redistribute = MintFeePolicy::Redistribute::FEE;
    auto rfee = resolve_mint_identity(p, broken_script, 5000);
    ASSERT_TRUE(rfee.has_value());
    EXPECT_EQ(rfee->payout_script, owner_script);
    EXPECT_EQ(rfee->donation_u16, 66);

    p.redistribute = MintFeePolicy::Redistribute::DONATE;
    auto rdon = resolve_mint_identity(p, broken_script, 5000);
    ASSERT_TRUE(rdon.has_value());
    EXPECT_EQ(rdon->payout_script, owner_script);
    EXPECT_EQ(rdon->donation_u16, 65535);   // 100% weight decays to donation

    p.redistribute = MintFeePolicy::Redistribute::PPLNS;
    EXPECT_FALSE(resolve_mint_identity(p, broken_script, 5000).has_value());

    // fee/donate without a usable owner address: fail-closed.
    MintFeePolicy no_owner = p;
    no_owner.node_owner_script.clear();
    no_owner.redistribute = MintFeePolicy::Redistribute::FEE;
    EXPECT_FALSE(resolve_mint_identity(no_owner, broken_script, 0).has_value());
}

// (10) Combined-split pin: --fee 1 --give-author 0 with the fee roll hitting.
//      The minted share carries the NODE OWNER identity (1%-of-shares fee
//      channel), donation field 0 (0% dev), and the coinbase STILL emits the
//      donation output (the always-present dust-marker semantic). Also the
//      override regression: the submit's username script is the MINER's, yet
//      the mint succeeds because FrozenMintJob.payout_script_override pins
//      the substituted identity.
TEST(DashMintRunloop, CombinedFeeSplitOwnerSubstitutionWithZeroDevFee)
{
    const auto params = easy_params();
    dash::ShareTracker tracker;
    tracker.m_coin_params = params;

    const uint160 miner_pkh = h160_uniform(0x22);
    const uint160 owner_pkh = h160_uniform(0x99);
    const auto miner_script = dash::pubkey_hash_to_script2(miner_pkh);

    dash::mint::MintFeePolicy policy;
    policy.donation_u16 = dash::mint::donation_percent_to_u16(0.0);  // --give-author 0
    policy.node_owner_fee_pct = 1.0;                                 // --fee 1
    policy.node_owner_script = dash::pubkey_hash_to_script2(owner_pkh);

    // Fee roll hits (roll 0 < 100): the job is built under the OWNER identity.
    auto identity = dash::mint::resolve_mint_identity(policy, miner_script, 0);
    ASSERT_TRUE(identity.has_value());
    ASSERT_TRUE(identity->substituted);
    EXPECT_EQ(identity->donation_u16, 0);

    auto wd = make_workdata();
    auto solved = solve_job(tracker, params, uint256(), owner_pkh, wd, 31,
                            identity->donation_u16);
    ASSERT_TRUE(solved.solved);

    // mining_submit hands the MINER's username script; the frozen override
    // must carry the substitution through the rebuild.
    solved.in.payout_script = miner_script;
    ASSERT_EQ(solved.frozen.payout_script_override,
              dash::pubkey_hash_to_script2(owner_pkh));

    auto built = mint_from_inputs(tracker.chain, params, solved.in, solved.frozen);
    ASSERT_TRUE(built.has_value());
    EXPECT_EQ(built->share.m_pubkey_hash, owner_pkh);   // 1% owner fee channel
    EXPECT_EQ(built->share.m_donation, 0);              // 0% dev fee

    // Donation output PRESENT even at --give-author 0 (dust marker): the
    // DONATION_SCRIPT bytes appear as an output of the solved coinbase.
    const std::vector<unsigned char> donation_script(
        dash::DONATION_SCRIPT.begin(), dash::DONATION_SCRIPT.end());
    auto itd = std::search(solved.in.coinbase_bytes.begin(),
                           solved.in.coinbase_bytes.end(),
                           donation_script.begin(), donation_script.end());
    EXPECT_NE(itd, solved.in.coinbase_bytes.end());
}

// (11) --give-author decays the share's PPLNS weight toward the donation
//      script by the oracle formula: weight = att*(65535-donation).
TEST(DashMintRunloop, DonationFieldDecaysPplnsWeight)
{
    const auto params = easy_params();
    dash::ShareTracker tracker;
    tracker.m_coin_params = params;

    const uint160 miner = h160_uniform(0x37);
    const uint16_t donation = 1638;   // --give-author 2.5
    auto wd = make_workdata();
    auto solved = solve_job(tracker, params, uint256(), miner, wd, 41, donation);
    ASSERT_TRUE(solved.solved);
    auto built = mint_from_inputs(tracker.chain, params, solved.in, solved.frozen);
    ASSERT_TRUE(built.has_value());
    EXPECT_EQ(built->share.m_donation, donation);

    dash::ShareType st;
    st = new dash::DashShare(built->share);
    tracker.add(st);

    const uint288 att = chain::target_to_average_attempts(
        chain::bits_to_target(built->share.m_bits));
    uint288 big;
    big.SetHex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    auto w = dash::producer::get_cumulative_weights(
        tracker.chain, built->share.m_hash, 1, big);
    const auto script = dash::pubkey_hash_to_script2(miner);
    ASSERT_EQ(w.weights.count(script), 1u);
    EXPECT_EQ(w.weights[script], att * static_cast<uint32_t>(65535 - donation));
    EXPECT_EQ(w.donation_weight, att * static_cast<uint32_t>(donation));
    EXPECT_EQ(w.total_weight, att * 65535u);
}

// (11b) --redistribute split (the default): work with no usable payout
//       address (broken credentials, or the job sent right after subscribe,
//       built before the login: an empty payout) is minted under the node
//       owner with donation core::kSplitShareDonation (32768 of 65535): PPLNS
//       gives the owner and the donation half of the share's weight each. The
//       minted share carries the identity and donation its job froze, even
//       when the share is submitted under the miner's (now authorized) login.
//       No usable owner: the pplns arm. The other modes are unchanged.
TEST(DashMintRunloop, SplitMintsTheOwnerWithHalfTheWeightToTheDonation)
{
    using dash::mint::MintFeePolicy;
    using dash::mint::resolve_mint_identity;

    // split is the default; the other spellings parse as before.
    EXPECT_EQ(MintFeePolicy{}.redistribute, MintFeePolicy::Redistribute::SPLIT);
    EXPECT_STREQ(MintFeePolicy::kDefaultRedistribute, "split");
    EXPECT_EQ(MintFeePolicy::parse_redistribute(MintFeePolicy::kDefaultRedistribute),
              MintFeePolicy::Redistribute::SPLIT);
    EXPECT_EQ(MintFeePolicy::parse_redistribute("pplns"), MintFeePolicy::Redistribute::PPLNS);
    EXPECT_EQ(MintFeePolicy::parse_redistribute("fee"), MintFeePolicy::Redistribute::FEE);
    EXPECT_EQ(MintFeePolicy::parse_redistribute("boost"), MintFeePolicy::Redistribute::BOOST);
    EXPECT_EQ(MintFeePolicy::parse_redistribute("donate"), MintFeePolicy::Redistribute::DONATE);
    EXPECT_EQ(MintFeePolicy::parse_redistribute("garbage"), MintFeePolicy::Redistribute::PPLNS);

    const auto params = easy_params();
    dash::ShareTracker tracker;
    tracker.m_coin_params = params;
    const uint160 owner_pkh = h160_uniform(0x99);
    const uint160 miner_pkh = h160_uniform(0x22);
    const auto owner_script = dash::pubkey_hash_to_script2(owner_pkh);
    const auto miner_script = dash::pubkey_hash_to_script2(miner_pkh);

    MintFeePolicy p;                     // redistribute: split (default)
    p.donation_u16 = 66;                 // --give-author 0.1%
    p.node_owner_script = owner_script;  // --node-owner-address

    // the job built before the login (empty payout) and a broken login
    for (const auto& unusable : {std::vector<unsigned char>{}, std::vector<unsigned char>{0x00, 0x14}}) {
        auto id = resolve_mint_identity(p, unusable, 5000);
        ASSERT_TRUE(id.has_value());
        EXPECT_TRUE(id->substituted);
        EXPECT_EQ(id->payout_script, owner_script);
        EXPECT_EQ(id->donation_u16, 32768) << "the split donation, not added to --give-author's";
        EXPECT_EQ(id->donation_u16, core::kSplitShareDonation);
    }
    // a usable login keeps its own share and the node's donation
    auto keep = resolve_mint_identity(p, miner_script, 0);
    ASSERT_TRUE(keep.has_value());
    EXPECT_FALSE(keep->substituted);
    EXPECT_EQ(keep->payout_script, miner_script);
    EXPECT_EQ(keep->donation_u16, 66);

    // mint the split job; it is submitted under the miner's login
    auto id = resolve_mint_identity(p, {}, 5000);
    ASSERT_TRUE(id.has_value());
    auto wd = make_workdata();
    auto solved = solve_job(tracker, params, uint256(), owner_pkh, wd, 51, id->donation_u16);
    ASSERT_TRUE(solved.solved);
    solved.in.payout_script = miner_script;
    auto built = mint_from_inputs(tracker.chain, params, solved.in, solved.frozen);
    ASSERT_TRUE(built.has_value()) << "the work is credited, not refused";
    EXPECT_EQ(built->share.m_pubkey_hash, owner_pkh);
    EXPECT_EQ(built->share.m_donation, 32768);

    // PPLNS: half of the share's weight to the owner, half to the donation
    dash::ShareType st;
    st = new dash::DashShare(built->share);
    tracker.add(st);
    const uint288 att = chain::target_to_average_attempts(chain::bits_to_target(built->share.m_bits));
    uint288 big;
    big.SetHex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    auto w = dash::producer::get_cumulative_weights(tracker.chain, built->share.m_hash, 1, big);
    ASSERT_EQ(w.weights.count(owner_script), 1u);
    EXPECT_EQ(w.weights[owner_script], att * 32767u);
    EXPECT_EQ(w.donation_weight, att * 32768u);
    EXPECT_EQ(w.total_weight, att * 65535u);

    // no usable owner: the owner half cannot be paid -> the pplns arm
    MintFeePolicy no_owner = p;
    no_owner.node_owner_script.clear();
    EXPECT_FALSE(resolve_mint_identity(no_owner, {}, 0).has_value()) << "pplns on an empty window declines";
    dash::mint::RedistributeInputs ri;
    ri.candidates = {{miner_script, 10}};
    ri.pplns_roll = 3;
    auto pick = resolve_mint_identity(no_owner, {}, 0, ri);
    ASSERT_TRUE(pick.has_value());
    EXPECT_EQ(pick->payout_script, miner_script);
    EXPECT_EQ(pick->donation_u16, 66) << "pplns: the node's donation, as before";
}

// (11c) A split job keeps the donation it froze through the registry's churn:
//       (a) the policy changes after the job was built (pplns, donate): the
//           share minted from the held job still carries the owner and 32768;
//       (b) the job cache's re-put (P2' age refresh) keeps it: the lookup past
//           the first put's age still returns 32768;
//       (c) aged out: the mint is a miss with cause=age, never a share under a
//           fresh identity (a job rebuilt under the new policy cannot mint the
//           solved header).
TEST(DashMintRunloop, SplitJobKeepsItsFrozenDonationThroughRegistryChurn)
{
    using dash::mint::MintFeePolicy;
    using dash::mint::resolve_mint_identity;
    const auto params = easy_params();
    dash::ShareTracker tracker;
    tracker.m_coin_params = params;
    const uint160 owner_pkh = h160_uniform(0x99);
    const auto owner_script = dash::pubkey_hash_to_script2(owner_pkh);
    const auto miner_script = dash::pubkey_hash_to_script2(h160_uniform(0x22));

    MintFeePolicy p;                     // split (default)
    p.donation_u16 = 66;
    p.node_owner_script = owner_script;
    auto id = resolve_mint_identity(p, {}, 5000);   // the job built before the login
    ASSERT_TRUE(id.has_value());
    ASSERT_EQ(id->donation_u16, 32768);
    auto wd = make_workdata();
    auto solved = solve_job(tracker, params, uint256(), owner_pkh, wd, 71, id->donation_u16);
    ASSERT_TRUE(solved.solved);
    ASSERT_EQ(solved.frozen.donation, 32768);
    solved.in.payout_script = miner_script;   // submitted under the miner's login

    auto t = std::chrono::steady_clock::time_point{} + std::chrono::hours(1);
    FrozenJobRegistry registry(dash::mint::FrozenRegistryConfig{}, [&t] { return t; });
    const uint256 coin_tip = wd.m_previous_block;
    registry.put(solved.in.ref_hash, solved.frozen, coin_tip, uint256());

    // (a) the policy moves on: new jobs change, the held one does not
    for (const auto mode : {MintFeePolicy::Redistribute::PPLNS, MintFeePolicy::Redistribute::DONATE}) {
        p.redistribute = mode;
        const auto fresh = resolve_mint_identity(p, {}, 5000);
        if (fresh)
            EXPECT_NE(fresh->donation_u16, 32768) << "a new job under the new policy";
        auto job = dash::mint::frozen_job_for_mint(registry, solved.in.ref_hash);
        ASSERT_TRUE(job.has_value());
        EXPECT_EQ(job->donation, 32768);
        auto built = mint_from_inputs(tracker.chain, params, solved.in, *job);
        ASSERT_TRUE(built.has_value());
        EXPECT_EQ(built->share.m_pubkey_hash, owner_pkh);
        EXPECT_EQ(built->share.m_donation, 32768);
    }

    // (b) a re-put (the job cache serving the same job) refreshes the age
    t += std::chrono::seconds(300);
    registry.put(solved.in.ref_hash, solved.frozen, coin_tip, uint256());
    t += std::chrono::seconds(300);   // 600 s after the first put, 300 s after the re-put
    dash::stratum::FrozenMintJob other;
    registry.put(h256_tag(0x71), other, coin_tip, uint256());   // runs the eviction
    {
        const auto look = registry.lookup_for_mint(solved.in.ref_hash);
        ASSERT_TRUE(look.job.has_value()) << "the re-put kept the split job";
        EXPECT_EQ(look.job->donation, 32768);
        EXPECT_EQ(look.job->payout_script_override, owner_script);
    }

    // (c) aged out: a miss named age, and no share under another identity
    t += std::chrono::seconds(421);
    registry.put(h256_tag(0x72), other, coin_tip, uint256());
    std::string line;
    EXPECT_FALSE(dash::mint::frozen_job_for_mint(registry, solved.in.ref_hash, &line).has_value());
    EXPECT_NE(line.find(" cause=age"), std::string::npos) << line;
    const auto miss = registry.lookup_for_mint(solved.in.ref_hash);
    EXPECT_FALSE(miss.job.has_value());
    EXPECT_TRUE(miss.evicted);
    EXPECT_EQ(miss.cause, dash::mint::FrozenEvictCause::age);
    p.redistribute = MintFeePolicy::Redistribute::DONATE;
    const auto donate = resolve_mint_identity(p, {}, 5000);
    ASSERT_TRUE(donate.has_value());
    auto rebuilt = solve_job(tracker, params, uint256(), owner_pkh, wd, 71, donate->donation_u16);
    EXPECT_FALSE(mint_from_inputs(tracker.chain, params, solved.in, rebuilt.frozen).has_value())
        << "a job rebuilt under another identity cannot mint the solved share";
}

// ═════════════════════════════════════════════════════════════════════════════
// (8) 1.67% pool-share cap END-TO-END through build_producer_job.
//
// The producer job's desired_target is now the ORACLE per-miner modulation
// (work.py:309-312) instead of a flat params.max_target. What lands in the
// share is clip(desired, (pre_target3//30, pre_target3)) — the band applied
// LAST by compute_share_target — so these KATs assert the JOB's committed
// share_bits, i.e. the consensus-visible field.
//
// Fixture: REAL mainnet params on an EMPTY chain -> the genesis retarget arm,
// pre_target3 = params.max_target (bdiff 1), band = [MAX//30 (bdiff 30), MAX].
// SHARE_PERIOD = 20 s.
// ═════════════════════════════════════════════════════════════════════════════

namespace {
uint32_t job_share_bits(double local_hash_rate, uint32_t* max_bits_out = nullptr)
{
    const core::CoinParams params = dash::make_coin_params(false);
    dash::ShareTracker tracker;
    tracker.m_coin_params = params;

    auto wd = make_workdata();
    const auto payout_script = dash::pubkey_hash_to_script2(h160_uniform(0x63));
    auto built = build_producer_job(tracker.chain, params, uint256(),
                                    payout_script, wd, wd.m_curtime,
                                    /*share_nonce=*/7, /*donation=*/0, "c2pool",
                                    local_hash_rate);
    if (!built) return 0;
    if (max_bits_out) *max_bits_out = built->job.share_max_bits;
    return built->job.share_bits;
}
}  // namespace

// Unknown/zero rate degrades to "no meaningful cap": desired == max_target,
// exactly the pre-cap value. Also pins the DEFAULT-ARGUMENT overload (the call
// shape every other KAT in this file uses) to the same result — the cap is
// opt-in via a measured rate, never implicit.
TEST(DashMintRunloopPoolShareCap, ZeroRateIsPreCapBehaviour)
{
    uint32_t max_bits = 0;
    EXPECT_EQ(job_share_bits(0.0, &max_bits), 0x1d00ffffu);
    EXPECT_EQ(max_bits, 0x1d00ffffu);

    const core::CoinParams params = dash::make_coin_params(false);
    dash::ShareTracker tracker;
    tracker.m_coin_params = params;
    auto wd = make_workdata();
    const auto payout_script = dash::pubkey_hash_to_script2(h160_uniform(0x63));
    auto legacy = build_producer_job(tracker.chain, params, uint256(),
                                     payout_script, wd, wd.m_curtime, 7, 0, "c2pool");
    ASSERT_TRUE(legacy.has_value());
    EXPECT_EQ(legacy->job.share_bits, 0x1d00ffffu);

    // desired_share_target itself must be bit-identical to the old constant.
    EXPECT_EQ(dash::mint::desired_share_target(params, 0.0).GetHex(),
              params.max_target.GetHex());
}

// A SMALL miner is inert: 1 MH/s -> cap bdiff 0.2788 (EASIER than pre_target3
// at bdiff 1) -> upper clip -> unchanged bits.
TEST(DashMintRunloopPoolShareCap, SmallMinerUnaffected)
{
    EXPECT_EQ(job_share_bits(1e6), 0x1d00ffffu);
}

// A MID miner lands strictly inside the band: 100 MH/s -> cap bdiff 27.8835,
// between pre_target3 (1) and the MAX//30 edge (30).
//   avg = int(1e8*20/0.0167) = 119760479041 ; target = 2**256//avg - 1
//   compact(target) = 0x1c092e50
TEST(DashMintRunloopPoolShareCap, MidMinerInsideBand)
{
    EXPECT_EQ(job_share_bits(1e8), 0x1c092e50u);
}

// A LARGE miner clamps AT the band edge, never beyond. 43 TH/s (the live node's
// measured rate) -> cap bdiff 11989898, ~4e5x past the MAX//30 edge -> the
// emitted bits are compact(MAX_TARGET//30) = 0x1c088880 (bdiff exactly 30).
// max_bits is untouched, so peers recompute the SAME band and accept.
TEST(DashMintRunloopPoolShareCap, LargeMinerClampsAtBandEdge)
{
    uint32_t max_bits = 0;
    EXPECT_EQ(job_share_bits(43e12, &max_bits), 0x1c088880u);
    EXPECT_EQ(max_bits, 0x1d00ffffu);

    // Canonical acceptance: a peer re-derives our bits by feeding OUR OWN
    // emitted target back through clip(.., (pre3//30, pre3)) +
    // from_target_upper_bound and requiring the SAME bits (p2pool Share.check()
    // regenerates share_info and compares equal). Compact encoding truncates,
    // so a naive "target >= pre3//30" check is the wrong predicate; the fixed
    // point is what wire-compat actually requires.
    const uint256 pre3    = chain::bits_to_target(max_bits);
    const uint256 emitted = chain::bits_to_target(0x1c088880u);
    EXPECT_LE(emitted, pre3);           // never EASIER than the pool target
    const uint256 band_lo = pre3 / 30;
    EXPECT_EQ(chain::target_to_bits_upper_bound(
                  dash::producer::clip(emitted, band_lo, pre3)),
              0x1c088880u);

    // An absurd rate cannot push it past the edge either -- including rates
    // whose raw cap overflows the uint64 narrowing (saturation path).
    EXPECT_EQ(job_share_bits(1e18), 0x1c088880u);
    EXPECT_EQ(job_share_bits(1e30), 0x1c088880u);
}

// The cap does NOT perturb anything else the job commits to: with the SAME
// inputs and a rate that leaves the cap inert, the gentx bytes / ref_hash /
// nonce64 offset are byte-identical to the pre-cap build.
TEST(DashMintRunloopPoolShareCap, InertCapLeavesJobBytesIdentical)
{
    const core::CoinParams params = dash::make_coin_params(false);
    dash::ShareTracker tracker;
    tracker.m_coin_params = params;
    auto wd = make_workdata();
    const auto payout_script = dash::pubkey_hash_to_script2(h160_uniform(0x63));

    auto a = build_producer_job(tracker.chain, params, uint256(), payout_script,
                                wd, wd.m_curtime, 7, 0, "c2pool");
    auto b = build_producer_job(tracker.chain, params, uint256(), payout_script,
                                wd, wd.m_curtime, 7, 0, "c2pool", /*rate=*/1e6);
    ASSERT_TRUE(a.has_value());
    ASSERT_TRUE(b.has_value());
    EXPECT_EQ(a->job.gentx_bytes, b->job.gentx_bytes);
    EXPECT_EQ(a->job.ref_hash.GetHex(), b->job.ref_hash.GetHex());
    EXPECT_EQ(a->job.nonce64_offset, b->job.nonce64_offset);
    EXPECT_EQ(a->frozen.desired_timestamp, b->frozen.desired_timestamp);
    EXPECT_EQ(a->frozen.desired_target.GetHex(), b->frozen.desired_target.GetHex());
}

// A capped job stays MINT-CONSISTENT: the frozen desired_target the registry
// stores is the modulated one, so the mint-time rebuild reproduces the same
// committed bits (the byte-parity invariant the whole producer path rests on).
TEST(DashMintRunloopPoolShareCap, FrozenDesiredTargetIsTheModulatedOne)
{
    const core::CoinParams params = dash::make_coin_params(false);
    dash::ShareTracker tracker;
    tracker.m_coin_params = params;
    auto wd = make_workdata();
    const auto payout_script = dash::pubkey_hash_to_script2(h160_uniform(0x63));

    auto built = build_producer_job(tracker.chain, params, uint256(), payout_script,
                                    wd, wd.m_curtime, 7, 0, "c2pool", 43e12);
    ASSERT_TRUE(built.has_value());
    EXPECT_EQ(built->frozen.desired_target.GetHex(),
              dash::mint::desired_share_target(params, 43e12).GetHex());
    EXPECT_EQ(built->frozen.desired_target.GetHex(),
        "000000000000016635c48b2e932ea609a3b4aa32cefaa1ba023ea945da766f85");
}

// ═════════════════════════════════════════════════════════════════════════════
// (8b) A login "/N" replaces the 1.67% cap (#865).
//
// Oracle frstrtr/p2pool-dash @7a872265 work.py:312-317: Cap 1 runs only
// `if desired_share_target is None`; get_user_details (work.py:205-207) sets it
// from a "/N" login parameter, desired_share_target = difficulty_to_target(N)
// (dash/data.py:240-243). Then generate_transaction clips it into
// [pre_target3//30, pre_target3] and from_target_upper_bound encodes the bits.
// Expected values from that oracle code, run under python3 -I on the same
// inputs (same fixture as (8): empty chain, pre_target3 = MAX_TARGET, band
// bdiff [1, 30], SHARE_PERIOD 20):
//   d2t = lambda d: min(int((0xffff0000 * 2**(256-64) + 1)/d - 1 + 0.5), 2**256-1)
//   rate 1e8, no "/N"   -> Cap 1 (bdiff 27.88)          bits 0x1c092e50
//   rate 1e8, "/4"      -> d2t(4)   (easier than Cap 1) bits 0x1c3fffc0
//   rate 1e8, "/29"     -> d2t(29)  (harder than Cap 1) bits 0x1c08d3d3
//   rate 0,   "/4"      -> d2t(4)                       bits 0x1c3fffc0
//   rate 1e8, "/1000"   -> d2t(1000), past the band     bits 0x1c088880
//   rate 43e12, "/0.5"  -> d2t(0.5), easier than pool   bits 0x1d00ffff
// With the cap applied whatever "/N" says, the last five would be 0x1c092e50,
// 0x1c092e50, 0x1d00ffff, 0x1c092e50 and 0x1c088880.
// ═════════════════════════════════════════════════════════════════════════════

namespace {
std::optional<dash::mint::ProducerJobBuild> job_with_login_diff(
    double local_hash_rate, const std::optional<double>& share_difficulty)
{
    const core::CoinParams params = dash::make_coin_params(false);
    dash::ShareTracker tracker;
    tracker.m_coin_params = params;
    auto wd = make_workdata();
    const auto payout_script = dash::pubkey_hash_to_script2(h160_uniform(0x63));
    return build_producer_job(tracker.chain, params, uint256(), payout_script, wd,
                              wd.m_curtime, /*share_nonce=*/7, /*donation=*/0, "c2pool",
                              local_hash_rate, /*message_data=*/{}, share_difficulty);
}

uint32_t login_job_bits(double local_hash_rate, const std::optional<double>& share_difficulty)
{
    const auto built = job_with_login_diff(local_hash_rate, share_difficulty);
    return built ? built->job.share_bits : 0;
}
}  // namespace

TEST(DashMintLoginShareDiff, AbsentKeepsTheCap)
{
    EXPECT_EQ(login_job_bits(1e8, std::nullopt), 0x1c092e50u);
    EXPECT_EQ(login_job_bits(1e8, std::nullopt), job_share_bits(1e8));
    EXPECT_EQ(login_job_bits(43e12, std::nullopt), 0x1c088880u);
}

TEST(DashMintLoginShareDiff, BelowTheCapIsTaken)
{
    EXPECT_EQ(login_job_bits(1e8, 4.0), 0x1c3fffc0u);
}

TEST(DashMintLoginShareDiff, AboveTheCapIsTaken)
{
    EXPECT_EQ(login_job_bits(1e8, 29.0), 0x1c08d3d3u);
}

TEST(DashMintLoginShareDiff, TakenWithoutARate)
{
    EXPECT_EQ(login_job_bits(0.0, 4.0), 0x1c3fffc0u);
}

// "/N" is a desired target like any other: the band clips it.
TEST(DashMintLoginShareDiff, BandClipsIt)
{
    uint32_t max_bits = 0;
    (void)job_share_bits(1e8, &max_bits);
    EXPECT_EQ(login_job_bits(1e8, 1000.0), 0x1c088880u) << "harder than pre_target3//30";
    EXPECT_EQ(login_job_bits(43e12, 0.5), 0x1d00ffffu) << "easier than pre_target3";
    const auto built = job_with_login_diff(43e12, 0.5);
    ASSERT_TRUE(built.has_value());
    EXPECT_EQ(built->job.share_max_bits, max_bits) << "the band itself is unchanged";
}

// The desired target a "/N" job commits to (and the mint-time rebuild reads
// from the frozen job) is difficulty_to_target(N), bit for bit with python's;
// a value python's difficulty_to_target raises on sets no target: the cap.
TEST(DashMintLoginShareDiff, DesiredTargetIsDifficultyToTarget)
{
    const core::CoinParams params = dash::make_coin_params(false);
    EXPECT_EQ(dash::mint::desired_share_target(params, 1e8, 4.0).GetHex(),
              "000000003fffc000000000000000000000000000000000000000000000000000");
    EXPECT_EQ(dash::mint::desired_share_target(params, 1e8, 29.0).GetHex(),
              "0000000008d3d3dcb08d3e000000000000000000000000000000000000000000");
    EXPECT_EQ(dash::mint::desired_share_target(params, 0.0, 1000.0).GetHex(),
              "00000000004188f5c28f5c280000000000000000000000000000000000000000");
    EXPECT_EQ(dash::mint::desired_share_target(params, 1e8, 1e-241).GetHex(),
              dash::mint::desired_share_target(params, 1e8).GetHex())
        << "python raises on d2t(1e-241): no target, Cap 1";
    EXPECT_EQ(dash::mint::desired_share_target(params, 1e8, std::nullopt).GetHex(),
              dash::mint::desired_share_target(params, 1e8).GetHex());

    const auto built = job_with_login_diff(1e8, 29.0);
    ASSERT_TRUE(built.has_value());
    EXPECT_EQ(built->frozen.desired_target.GetHex(),
              "0000000008d3d3dcb08d3e000000000000000000000000000000000000000000");
}

// [MINT-CAP] bound=: which bound set the committed bits. #865's live reading:
// pool floor difficulty 8843 (pre_target3 = d2t(8843)), a 41.2 TH/s miner;
// Cap 1 asks for bdiff 11487995, the band's hard edge is bdiff 265290. Bits
// from the oracle's clip + from_target_upper_bound (python3 -I):
//   Cap 1 at 41.2e12 -> 0x1a3f3d75 (pre_target3//30), "/100000" -> 0x1b00a7c5,
//   "/0.5" -> 0x1b076933 (pre_target3).
TEST(DashMintLoginShareDiff, MintCapBinding)
{
    const core::CoinParams params = dash::make_coin_params(false);
    const uint256 pre3 = *chain::difficulty_to_target(8843.0);
    auto bits_for = [&](const uint256& desired) {
        return dash::producer::compute_share_target_pure(
                   /*have_lookbehind=*/false, uint288(), uint256(), desired,
                   static_cast<uint32_t>(params.share_period), /*max_target=*/pre3)
            .bits;
    };
    const uint256 capped = dash::mint::desired_share_target(params, 41.2e12);
    ASSERT_EQ(bits_for(capped), 0x1a3f3d75u);
    EXPECT_STREQ(dash::mint::mint_cap_binding(capped, 0x1a3f3d75u), "band-hard");

    const uint256 login = dash::mint::desired_share_target(params, 41.2e12, 100000.0);
    ASSERT_EQ(bits_for(login), 0x1b00a7c5u);
    EXPECT_STREQ(dash::mint::mint_cap_binding(login, 0x1b00a7c5u), "desired");

    const uint256 easy = dash::mint::desired_share_target(params, 41.2e12, 0.5);
    ASSERT_EQ(bits_for(easy), 0x1b076933u);
    EXPECT_STREQ(dash::mint::mint_cap_binding(easy, 0x1b076933u), "band-easy");
}


// ── (11-13) --redistribute pplns+boost port KATs ─────────────────────────────
//
// The gap these cover: on master resolve_mint_identity's PPLNS/BOOST arms
// returned std::nullopt ("weighted redistribution engine: later port"), so a
// miner whose stratum credentials do not decode to a P2PKH script DECLINED the
// producer job — and pplns is the DEFAULT mode. These KATs assert the port:
// such a share now resolves to a VALID payout identity chosen weighted-random
// over the accrued PPLNS window (pplns) or zero-share-boosted then pplns
// (boost). Consensus-neutral: it only chooses whose PPLNS weight THIS node's
// broken-cred share carries; every peer recomputes identical coinbase outputs.

// (11) Broken-credential miner under pplns AND boost -> valid identity, not
//      decline. RED on master (nullopt); GREEN after the selector port.
TEST(DashMintRunloopRedistribute, PplnsAndBoostResolveBrokenCredToValidIdentity)
{
    const auto params = easy_params();
    dash::ShareTracker tracker;
    tracker.m_coin_params = params;

    // Chain g1(A) <- g2(B) <- g3(C tip). Oracle window on tip=g3 credits A,B.
    const uint160 miner_a = h160_uniform(0xa1);
    const uint160 miner_b = h160_uniform(0xb2);
    const uint160 miner_c = h160_uniform(0xc3);
    const uint256 g1 = mint_onto(tracker, params, uint256(), miner_a, 11);
    ASSERT_FALSE(g1.IsNull());
    const uint256 g2 = mint_onto(tracker, params, g1, miner_b, 12);
    ASSERT_FALSE(g2.IsNull());
    const uint256 g3 = mint_onto(tracker, params, g2, miner_c, 13);
    ASSERT_FALSE(g3.IsNull());

    const auto wd = make_workdata();
    auto candidates = dash::mint::gather_redistribute_candidates(
        tracker.chain, params, g3, wd.m_bits);
    ASSERT_FALSE(candidates.empty());   // the window has accrued weight

    const auto script_a = dash::pubkey_hash_to_script2(miner_a);
    const auto script_b = dash::pubkey_hash_to_script2(miner_b);
    const auto script_c = dash::pubkey_hash_to_script2(miner_c);
    const std::vector<unsigned char> broken_script = {0x00, 0x14};  // not P2PKH

    auto in_window = [&](const std::vector<unsigned char>& sc) {
        for (const auto& c : candidates) if (c.payout_script == sc) return true;
        return false;
    };
    EXPECT_TRUE(in_window(script_a));
    EXPECT_TRUE(in_window(script_b));
    EXPECT_FALSE(in_window(script_c));   // the tip carries no weight yet

    dash::mint::MintFeePolicy policy;
    policy.donation_u16 = 66;

    // PPLNS (the DEFAULT): broken cred -> a valid identity from the window.
    {
        policy.redistribute = dash::mint::MintFeePolicy::Redistribute::PPLNS;
        dash::mint::RedistributeInputs ri;
        ri.candidates = candidates;
        ri.pplns_roll = 12345;
        auto id = dash::mint::resolve_mint_identity(policy, broken_script, 5000, ri);
        ASSERT_TRUE(id.has_value());          // RED on master (was nullopt)
        EXPECT_TRUE(id->substituted);
        EXPECT_TRUE(id->payout_script == script_a || id->payout_script == script_b);
        EXPECT_EQ(id->donation_u16, 66);
    }

    // BOOST, no connected miners -> degrades to the pplns selector (ltc parity).
    {
        policy.redistribute = dash::mint::MintFeePolicy::Redistribute::BOOST;
        dash::mint::RedistributeInputs ri;
        ri.candidates = candidates;
        ri.pplns_roll = 777;
        auto id = dash::mint::resolve_mint_identity(policy, broken_script, 5000, ri);
        ASSERT_TRUE(id.has_value());          // RED on master (was nullopt)
        EXPECT_TRUE(id->payout_script == script_a || id->payout_script == script_b);
    }

    // BOOST with a connected miner carrying ZERO window weight (C) -> boosted:
    // the share is minted under C so it begins accruing.
    {
        policy.redistribute = dash::mint::MintFeePolicy::Redistribute::BOOST;
        dash::mint::RedistributeInputs ri;
        ri.candidates = candidates;
        ri.connected = { script_c };
        ri.boost_zero_roll = 0;
        auto id = dash::mint::resolve_mint_identity(policy, broken_script, 5000, ri);
        ASSERT_TRUE(id.has_value());
        EXPECT_EQ(id->payout_script, script_c);
    }

    // Cold window (no candidates) stays fail-closed under both modes.
    {
        dash::mint::RedistributeInputs empty;
        policy.redistribute = dash::mint::MintFeePolicy::Redistribute::PPLNS;
        EXPECT_FALSE(
            dash::mint::resolve_mint_identity(policy, broken_script, 0, empty).has_value());
        policy.redistribute = dash::mint::MintFeePolicy::Redistribute::BOOST;
        EXPECT_FALSE(
            dash::mint::resolve_mint_identity(policy, broken_script, 0, empty).has_value());
    }

    // A miner WITH valid credentials is never redistributed (keeps its own).
    {
        policy.redistribute = dash::mint::MintFeePolicy::Redistribute::PPLNS;
        dash::mint::RedistributeInputs ri;
        ri.candidates = candidates;
        auto id = dash::mint::resolve_mint_identity(policy, script_a, 5000, ri);
        ASSERT_TRUE(id.has_value());
        EXPECT_FALSE(id->substituted);
        EXPECT_EQ(id->payout_script, script_a);
    }
}

// (12) The pure deterministic selector core: fixed candidates + fixed roll ->
//      fixed pick (cumulative weighted-random walk, ltc pick_pplns parity).
TEST(DashMintRunloopRedistribute, SelectWeightedIsDeterministicAndProportional)
{
    using dash::mint::WeightedCandidate;
    const std::vector<unsigned char> A = {1};
    const std::vector<unsigned char> B = {2};
    std::vector<WeightedCandidate> cands = {{A, 10}, {B, 30}};   // total 40

    // roll in [0,10) -> A; [10,40) -> B (cumulative bands).
    EXPECT_EQ(*dash::mint::select_weighted(cands, 0),  A);
    EXPECT_EQ(*dash::mint::select_weighted(cands, 9),  A);
    EXPECT_EQ(*dash::mint::select_weighted(cands, 10), B);
    EXPECT_EQ(*dash::mint::select_weighted(cands, 39), B);
    // roll reduced modulo total: 40 == 0 -> A again.
    EXPECT_EQ(*dash::mint::select_weighted(cands, 40), A);

    // Empty / all-zero -> nullopt (caller fails closed).
    EXPECT_FALSE(dash::mint::select_weighted({}, 0).has_value());
    std::vector<WeightedCandidate> zeros = {{A, 0}, {B, 0}};
    EXPECT_FALSE(dash::mint::select_weighted(zeros, 5).has_value());
}

// (13) Boost zero-share selection: a connected miner absent from the pplns
//      window is boosted; when all connected miners already carry weight (or
//      none connected) it degrades to the pplns selector.
TEST(DashMintRunloopRedistribute, SelectBoostZeroSharePrefersConnectedNewcomer)
{
    using dash::mint::WeightedCandidate;
    const std::vector<unsigned char> A = {0xa};
    const std::vector<unsigned char> B = {0xb};
    const std::vector<unsigned char> C = {0xc};
    std::vector<WeightedCandidate> cands = {{A, 100}, {B, 100}};   // total 200

    // C is connected but has zero window weight -> boosted.
    auto pick = dash::mint::select_boost(cands, {C}, /*zero_roll=*/0, /*pplns_roll=*/0);
    ASSERT_TRUE(pick.has_value());
    EXPECT_EQ(*pick, C);

    // All connected miners already carry weight -> pplns fallback (A or B).
    auto fb = dash::mint::select_boost(cands, {A, B}, 0, 0);
    ASSERT_TRUE(fb.has_value());
    EXPECT_TRUE(*fb == A || *fb == B);

    // No connected list -> pure pplns fallback; roll 150 lands in B's band.
    auto pf = dash::mint::select_boost(cands, {}, 0, /*pplns_roll=*/150);
    ASSERT_TRUE(pf.has_value());
    EXPECT_EQ(*pf, B);
}
