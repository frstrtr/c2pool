// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// The two sharechain seams main_bip110 hands the stratum work source when
// --bip110-sharechain is on:
//   mint_submitted_share — the share mint on a stratum submit
//                          (Bip110WorkSource::set_create_share_fn);
//   job_ref_hash         — the coinbase ref commitment of a job
//                          (Bip110WorkSource::set_ref_hash_fn);
//   report_block_share   — a won block's round segment (#1830, display only;
//                          Bip110WorkSource::set_block_share_fn), with
//                          make_round_queue, watch_round_removals,
//                          arm_round_flush and close_round_stores.
// The bodies are main_bip110.cpp's former lambdas, moved verbatim; the one
// capture (node_raw) is now the first parameter. A KAT drives this code, the
// same code the node runs.
//
// `donation` is the share's donation field (u16 over 65535), from --give-author
// by core::donation_percent_to_u16 (default 0.5% -> 328). The ref_hash commits to
// it, so the node hands the same value to both seams. Every peer reads it off
// the share.

#include "work_source.hpp"                  // extract_coinbase_scriptsig
#include "../coin/block.hpp"                // coin::BlockHeaderType
#include "../coin/header_chain.hpp"         // coin::block_hash (a block's identity)
#include "../pool/node.hpp"                 // bip110::pool::Node, create_local_share, compute_ref_hash_for_work
#include "../pool/stale_report.hpp"         // #2250: the node's own orphan/DOA report

#include <core/log.hpp>
#include <core/pack.hpp>
#include <core/stratum_types.hpp>           // JobSnapshot, RefHashResult
#include <core/target_utils.hpp>
#include <core/uint256.hpp>
#include <btclibs/util/strencodings.h>      // ParseHex
#include <c2pool/storage/round_record_queue.hpp>     // #1830 the ordered record queue
#include <c2pool/storage/round_split_recorder.hpp>   // #1830 round segments

#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <exception>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <utility>
#include <vector>

namespace bip110::stratum {

inline uint256 mint_submitted_share(bip110::pool::Node* node_raw,
                                    const std::vector<unsigned char>& full_coinbase,
                                    const std::vector<unsigned char>& header_164b,
                                    const core::stratum::JobSnapshot&  job,
                                    const std::vector<unsigned char>& payout_script,
                                    uint16_t donation,
                                    bip110::pool::stale::LocalStaleLedger* stale_ledger = nullptr,
                                    bool solve_doa = false)
{
    if (!node_raw || header_164b.size() != 164) return uint256::ZERO;

    // Parse the 164B v2 header into a full coin::BlockHeaderType.
    bip110::coin::BlockHeaderType full_hdr;
    try {
        PackStream ps(std::vector<std::byte>(
            reinterpret_cast<const std::byte*>(header_164b.data()),
            reinterpret_cast<const std::byte*>(header_164b.data()) + 164));
        ps >> full_hdr;
    } catch (const std::exception& e) {
        LOG_WARNING << "[BIP110-CREATE-SHARE] header parse failed: " << e.what();
        return uint256::ZERO;
    }

    // Coinbase scriptSig (share.m_coinbase is the scriptSig, 2..100B).
    BaseScript coinbase_bs(
        bip110::stratum::extract_coinbase_scriptsig(full_coinbase));

    // Stratum merkle branches: hex of LE-internal bytes (ParseHex+memcpy,
    // NOT SetHex — SetHex would reverse and break the miner's root).
    std::vector<uint256> merkle_branches;
    merkle_branches.reserve(job.merkle_branches.size());
    for (const auto& bhex : job.merkle_branches) {
        uint256 b;
        auto bb = ParseHex(bhex);
        if (bb.size() == 32) std::memcpy(b.begin(), bb.data(), 32);
        merkle_branches.push_back(b);
    }

    // EXCLUSIVE tracker lock (try, non-blocking) — decline if the
    // compute thread is mid-think, exactly like btc.
    std::unique_lock<std::shared_mutex> lk(
        node_raw->tracker_mutex(), std::try_to_lock);
    if (!lk.owns_lock()) {
        LOG_INFO << "[BIP110-CREATE-SHARE] tracker busy — share deferred";
        return uint256::ZERO;
    }

    // A solve on a job that builds on no share starts a chain: only while
    // the share gate serves and the node has no best share. A block it
    // solved was submitted before the mint.
    if (!::pool::mint_makes_share("BIP110-CREATE-SHARE", job.prev_share_hash, node_raw->share_gate_inputs(lk)))
        return uint256::ZERO;
    const std::size_t unverified = node_raw->tracker().chain.size() - node_raw->tracker().verified.size();

    // (5) Caller-side mint-freshness gate — PoolConfig::STALE_SHARES
    // (=30). Refuse to extend a stale verified tip (a private low-diff
    // fork peers would reject). Genesis / unknown prev is exempt so the
    // first shares can still form. BTC C1 precedent (main_btc.cpp:2287).
    {
        auto& tk = node_raw->tracker();
        int32_t raw_h = -1;
        for (const auto& [hh, th] : tk.chain.get_heads()) {
            (void)th;
            auto h = tk.chain.get_height(hh);
            if (h > raw_h) raw_h = h;
        }
        int32_t v_h = (!job.prev_share_hash.IsNull()
                       && tk.chain.contains(job.prev_share_hash))
            ? tk.chain.get_height(job.prev_share_hash) : -1;
        if (raw_h >= 0 && v_h >= 0 &&
            (raw_h - v_h) > (int32_t)bip110::pool::PoolConfig::STALE_SHARES) {
            static int stale_log = 0;
            if (stale_log++ % 20 == 0)
                LOG_WARNING << "[BIP110-CREATE-SHARE] refused: verified tip stale"
                            << " (v_h=" << v_h << " raw_h=" << raw_h
                            << " gap=" << (raw_h - v_h) << " > "
                            << bip110::pool::PoolConfig::STALE_SHARES << ")";
            return uint256::ZERO;
        }
    }

    uint256 share_hash;
    try {
        // PR-C: build_connection_coinbase now FREEZES the sharechain ref
        // fields into JobSnapshot.frozen_ref (populated by ref_hash_fn)
        // and stamps job.prev_share_hash from best_share_hash_fn, so
        // has_frozen=TRUE — create_local_share reproduces the EXACT
        // ref_hash the coinbase committed (extend-off-real-tip), instead
        // of re-deriving from the tracker and taking the genesis branch.
        // The abswork %2^64 wrap (NIT-2) is applied inside create_local_share.
        share_hash = bip110::pool::create_local_share(
            node_raw->tracker(),
            full_hdr,
            coinbase_bs,
            /* subsidy */               job.subsidy,
            /* prev_share */            job.prev_share_hash,
            merkle_branches,
            payout_script,
            /* donation */              donation,   // the job's ref_hash committed to it
            /* merged_addrs */          {},   // no merged mining on bip110
            /* stale_info */            static_cast<bip110::pool::StaleInfo>(job.frozen_ref.stale_info),
            /* segwit_active */         job.segwit_active,
            /* witness_commitment */    job.witness_commitment_hex,
            /* message_data */          {},
            /* actual_coinbase_bytes */ full_coinbase,
            /* witness_root */          job.witness_root,
            /* override_max_bits */     job.frozen_ref.max_bits,
            /* override_bits */         job.frozen_ref.bits,
            /* frozen_absheight */      job.frozen_ref.absheight,
            /* frozen_abswork */        job.frozen_ref.abswork,
            /* frozen_far_share_hash */ job.frozen_ref.far_share_hash,
            /* frozen_timestamp */      job.frozen_ref.timestamp,
            /* frozen_merged_payout */  job.frozen_ref.merged_payout_hash,
            /* has_frozen */            true,
            /* frozen_merkle_branches*/ job.frozen_ref.frozen_merkle_branches,
            /* frozen_witness_root */   job.frozen_ref.frozen_witness_root,
            /* frozen_merged_cb_info */ job.frozen_ref.frozen_merged_coinbase_info,
            /* share_version */         36,
            /* desired_version */       36);
    } catch (const std::exception& e) {
        LOG_WARNING << "[BIP110-CREATE-SHARE] threw: " << e.what();
        return uint256::ZERO;
    }

    // FINDING A/#941 — mark the OWN minted share verified + persist
    // its body, WHILE the exclusive lock is still held (no re-lock,
    // no IO-thread stall). Without this the share only ever landed in
    // the RAW chain: verified_size / has_shares stayed 0 (the operator
    // "no bip110 shares" symptom) and the body was never written to
    // LevelDB (local mint never goes through handle_shares), so it did
    // not survive a restart. Own share is trivially valid — the gentx
    // cross-check above already passed — so we mark it verified
    // DIRECTLY, never through the crash-prone peer attempt_verify path.
    if (!share_hash.IsNull())
        node_raw->verify_and_persist_local_share_locked(share_hash);
    // The node's own mints (p2pool my_share_hashes / my_doa_share_hashes) with
    // the byte each announced (#2250).
    if (stale_ledger && !share_hash.IsNull())
        stale_ledger->record_mint(share_hash, solve_doa,
                                  static_cast<bip110::pool::StaleInfo>(job.frozen_ref.stale_info));

    // Drop the EXCLUSIVE lock BEFORE broadcast (lock-discipline
    // invariant — a held-lock broadcast is the serve-dead/deadlock
    // class; broadcast_share/notify_local_share take their own locks).
    lk.unlock();

    if (!share_hash.IsNull()) {
        ::pool::log_chain_start("BIP110-CREATE-SHARE", job.prev_share_hash, unverified);
        // (3) F3: hand the template tx set to the node BEFORE broadcast
        // so the share is backable ([{"data": <raw-tx-hex>}, ...]).
        nlohmann::json tmpl_txs = nlohmann::json::array();
        if (job.tx_data)
            for (const auto& tx_hex : *job.tx_data)
                tmpl_txs.push_back(nlohmann::json::object({{"data", tx_hex}}));
        node_raw->register_template_txs(share_hash, tmpl_txs);

        node_raw->broadcast_share(share_hash);
        node_raw->notify_local_share(share_hash);
        LOG_INFO << "[BIP110-CREATE-SHARE] OK + broadcast: hash="
                 << share_hash.GetHex().substr(0, 16);
    }
    return share_hash;
}

inline core::stratum::RefHashResult job_ref_hash(bip110::pool::Node* node_raw,
                                                 const uint256& prev_share_hash,
                                                 const std::vector<unsigned char>& scriptSig,
                                                 const std::vector<unsigned char>& payout_script,
                                                 uint64_t subsidy, uint32_t block_bits, uint32_t timestamp,
                                                 uint16_t donation,
                                                 bip110::pool::stale::LocalStaleLedger* stale_ledger = nullptr)
{
    core::stratum::RefHashResult result;
    result.share_version   = 36;
    result.desired_version = 36;
    result.timestamp       = timestamp;   // overwritten below if clipped

    bip110::pool::RefHashParams p;
    p.share_version   = 36;
    p.desired_version = 36;
    p.prev_share      = prev_share_hash;
    p.coinbase_scriptSig = scriptSig;
    p.share_nonce     = 0;                // share commitment nonce (== m_nonce)
    p.subsidy         = subsidy;          // BLOCK subsidy (== job.subsidy)
    p.donation        = donation;         // the minted share carries the same
    p.stale_info      = 0;
    p.timestamp       = timestamp;

    // Pubkey extract — MUST mirror create_local_share (share_check.hpp:
    // 2296-2316) so the payout identity the ref commits == the minted
    // share's. P2PKH(25)/P2SH(23)/P2WPKH(22).
    if (payout_script.size() >= 20) {
        if (payout_script.size() == 25 &&
            payout_script[0] == 0x76 && payout_script[1] == 0xa9 &&
            payout_script[2] == 0x14 && payout_script[23] == 0x88 &&
            payout_script[24] == 0xac) {
            std::memcpy(p.pubkey_hash.data(), payout_script.data() + 3, 20);
            p.pubkey_type = 0;
        } else if (payout_script.size() == 23 &&
                   payout_script[0] == 0xa9 && payout_script[1] == 0x14 &&
                   payout_script[22] == 0x87) {
            std::memcpy(p.pubkey_hash.data(), payout_script.data() + 2, 20);
            p.pubkey_type = 2;
        } else if (payout_script.size() == 22 &&
                   payout_script[0] == 0x00 && payout_script[1] == 0x14) {
            std::memcpy(p.pubkey_hash.data(), payout_script.data() + 2, 20);
            p.pubkey_type = 1;
        } else {
            std::memcpy(p.pubkey_hash.data(), payout_script.data(), 20);
            p.pubkey_type = 0;
        }
    }

    // Segwit (coinbase-only): match create_local_share's segwit-active
    // coinbase-only SegwitData — empty txid_merkle_link branch + the REAL
    // witness merkle root ZERO (merkle([0]), python v36 data.py:1090), NOT
    // the 0xff None-sentinel. MUST be the has_segwit=TRUE path so this
    // exact root is serialized into the ref_hash. The found-block coinbase
    // witness commitment is computed over this same ZERO root, so a won
    // block passes segwit's witness-commitment consensus check.
    p.has_segwit  = true;
    {
        bip110::pool::SegwitData sd = bip110::pool::SegwitDataDefault::get();
        sd.m_wtxid_merkle_root = uint256::ZERO;   // coinbase-only real root
        p.segwit_data = sd;
    }

    // Genesis / tracker-busy fallbacks (ref_hash won't match a live tip,
    // but that IS the right answer pre-bootstrap / when prev unknown).
    auto set_genesis = [&] {
        p.absheight = 1;
        p.far_share_hash = uint256::ZERO;
        p.abswork = uint128(chain::target_to_average_attempts(
            chain::bits_to_target(p.bits)).GetLow64());
    };
    auto set_block_bits_fallback = [&] {
        p.bits = block_bits; p.max_bits = block_bits;
        result.bits = block_bits; result.max_bits = block_bits;
    };

    if (node_raw) {
        auto guard = node_raw->read_tracker();
        if (guard) {
            auto& tracker = *guard;
            // #2250: the node's own unannounced orphan/DOA against the job's
            // previous share (p2pool get_work stale_info); committed in the
            // ref_hash, carried by the share minted from this job.
            if (stale_ledger)
                p.stale_info = static_cast<uint8_t>(
                    bip110::pool::stale::job_stale_info(*stale_ledger, tracker.chain, prev_share_hash));
            // Step 1: clip timestamp + absheight + far_share_hash off prev
            // (BEFORE compute_share_target — share_check.hpp ordering).
            if (!prev_share_hash.IsNull() && tracker.chain.contains(prev_share_hash)) {
                tracker.chain.get(prev_share_hash).share.invoke([&](auto* prev) {
                    p.absheight = prev->m_absheight + 1;
                    if (p.timestamp <= prev->m_timestamp)
                        p.timestamp = prev->m_timestamp + 1;
                });
                auto [prev_height, _last] =
                    tracker.chain.get_height_and_last(prev_share_hash);
                if (prev_height >= 99) {
                    try {
                        p.far_share_hash =
                            tracker.chain.get_nth_parent_key(prev_share_hash, 99);
                    } catch (const std::exception&) {
                        p.far_share_hash = uint256::ZERO;
                    }
                } else {
                    p.far_share_hash = uint256::ZERO;
                }
                // Step 2: share_target with the CLIPPED timestamp.
                try {
                    auto st = tracker.compute_share_target(
                        prev_share_hash, p.timestamp,
                        chain::bits_to_target(block_bits));
                    p.bits = st.bits; p.max_bits = st.max_bits;
                    result.bits = st.bits; result.max_bits = st.max_bits;
                } catch (const std::exception&) {
                    set_block_bits_fallback();
                }
                // Step 3: abswork = prev_abswork + aps(this-share-bits).
                tracker.chain.get(prev_share_hash).share.invoke([&](auto* prev) {
                    auto attempts = chain::target_to_average_attempts(
                        chain::bits_to_target(p.bits));
                    p.abswork = uint128(
                        (prev->m_abswork + uint128(attempts.GetLow64())).GetLow64());
                });
                // Step 4: merged_payout_hash — computed on THIS guard (no
                // re-lock). Verify recomputes with the BLOCK target
                // (share.m_min_header.m_bits), so use block_bits here.
                try {
                    p.merged_payout_hash = tracker.compute_merged_payout_hash(
                        prev_share_hash, chain::bits_to_target(block_bits));
                } catch (const std::exception&) {
                    p.merged_payout_hash = uint256();
                }
            } else {
                // prev unknown / genesis: derive share_target off null prev
                // (compute_share_target returns the floor), then genesis.
                try {
                    auto st = tracker.compute_share_target(
                        prev_share_hash, p.timestamp,
                        chain::bits_to_target(block_bits));
                    p.bits = st.bits; p.max_bits = st.max_bits;
                    result.bits = st.bits; result.max_bits = st.max_bits;
                } catch (const std::exception&) {
                    set_block_bits_fallback();
                }
                set_genesis();
            }
        } else {
            // Tracker busy — fallback (ref_hash won't match peers).
            set_block_bits_fallback();
            set_genesis();
        }
    } else {
        set_block_bits_fallback();
        set_genesis();
    }

    // Mirror the walked values into the result for snap.frozen_ref.
    result.absheight      = p.absheight;
    result.abswork        = p.abswork;
    result.far_share_hash = p.far_share_hash;
    result.timestamp      = p.timestamp;
    result.merged_payout_hash = p.merged_payout_hash;
    result.stale_info     = p.stale_info;

    try {
        auto [rh, nn] = bip110::pool::compute_ref_hash_for_work(p);
        result.ref_hash         = rh;
        result.last_txout_nonce = nn;
    } catch (const std::exception& e) {
        LOG_WARNING << "[BIP110-STRATUM] compute_ref_hash_for_work threw: "
                    << e.what();
        // result.ref_hash stays null -> build_connection_coinbase refuses.
    }
    return result;
}

// ── #1830 round segments ─────────────────────────────────────────────────────
// DISPLAY ONLY: nothing below reaches a share target, a PPLNS weight, a payout
// or a block. A won block's segment is the work per payout script from the
// share minted on the block back to the previous recorded finder's share
// (c2pool/storage/round_split_recorder.hpp), stored under the block's identity
// hash, the key of its found-block row.
//
// Threads: report_block_share runs on the won-block arm and only queues the
// report. The record runs on the IO context through the lane's one RoundRecordQueue
// (c2pool/storage/round_record_queue.hpp): its drain walks under the tracker's
// read guard (a try-lock) and writes after the guard is released. The flush
// runs as an IO-context task. The removal watcher runs inside chain.remove(),
// under the tracker's exclusive lock, and touches memory only. No LevelDB
// write happens under the tracker's lock.

using RoundRecorderPtr = std::shared_ptr<c2pool::storage::RoundSplitRecorder>;

/// A share's payout script, as the PPLNS walk reads it.
struct RoundShareScript {
    std::vector<unsigned char> operator()(const auto* share) const
    {
        return bip110::pool::get_share_script(share);
    }
};

/// The start of a report without one. A BIP110 report always names its
/// start share (the minted share, or the share its job was built on); a job
/// built on no share (the genesis job) has no round to walk, so its block
/// gets an empty segment. Nothing is read from the node under the guard.
struct RoundBestShare {
    uint256 operator()(bip110::pool::Node& /*node*/, auto& /*guard*/) const
    {
        return uint256();
    }
};

/// The lane's round-record queue: one per recorder.
using RoundQueue = c2pool::storage::RoundRecordQueue<bip110::pool::Node, RoundBestShare, RoundShareScript>;
using RoundQueuePtr = std::shared_ptr<RoundQueue>;

/// The queue of `recorder` over `node`'s tracker, its tasks on `ioc`. The
/// node runs it on the default timing (2 s settle, 10 s at most, 1 s retry,
/// 30 busy tries). null without a node or a recorder.
inline RoundQueuePtr make_round_queue(boost::asio::io_context& ioc, bip110::pool::Node* node,
                                      RoundRecorderPtr recorder,
                                      c2pool::storage::RoundQueueTiming timing = {})
{
    if (!node || !recorder) return nullptr;
    return RoundQueue::create(ioc, node, std::move(recorder), RoundBestShare{}, RoundShareScript{},
                              "BIP110-ROUND", timing);
}

/// The stop's close of the round stores (#1830, display only): the records
/// still pending get their segments (drain_now()), then the round
/// accumulator is saved (flush()). main_bip110 calls it on both ends of its
/// stop: after the sharechain's flush, and before std::_Exit(1) when the
/// compute pools missed their deadline. Neither step needs the compute
/// thread to have ended: drain_now() reads the tracker by try-lock only (20
/// tries 50 ms apart; a tracker still busy then gives each pending record an
/// empty segment) and the accumulator has its own mutex. A template for the
/// KAT's queue over a test node.
template <typename Queue>
inline void close_round_stores(Queue* queue, c2pool::storage::RoundSplitRecorder* split) noexcept
{
    if (queue)
        queue->drain_now();
    if (split) {
        try { split->flush(); } catch (...) {}
    }
}

/// The most shares the tracker holds below its head (node.cpp prune rule).
inline uint64_t round_held_window()
{
    return 2 * static_cast<uint64_t>(bip110::pool::PoolConfig::chain_length()) + 10;
}

/// The directory of the round-segment LevelDB: one per sharechain net, as the
/// share store is (bip110::pool::sharechain_net_name).
inline std::string round_split_db_dir(const bip110::pool::Config& cfg)
{
    return bip110::pool::sharechain_net_name(cfg.m_regtest, cfg.m_testnet);
}

/// The body of Bip110WorkSource::set_block_share_fn. Runs on the won-block
/// arm: it reads the block's identity off the header and puts the block's
/// report on `queue`'s pending list in this call (RoundRecordQueue::report:
/// the list's own mutex, then one posted arm task) -- no tracker lock, no
/// store write, no wait. The report is pending when this returns, so a
/// shutdown's drain_now() records it even if the IO context never runs
/// again. The report:
///   {id, minted ? the share minted on the block : the share its job was
///    built on, minted, 0 share tries, no walk from the best share}.
/// A block without a minted share has no finder. A block whose job was built
/// on no share (a null start share) gets an empty segment (RoundBestShare).
/// `ioc` is the queue's context; the queue posts to it itself.
inline void report_block_share(boost::asio::io_context& /*ioc*/, RoundQueuePtr queue,
                               const std::vector<unsigned char>& header_164b,
                               const core::stratum::JobSnapshot& job,
                               const uint256& share_hash)
{
    if (!queue) return;
    const bool minted = !share_hash.IsNull();
    const uint256 start = minted ? share_hash : job.prev_share_hash;
    bip110::coin::BlockHeaderType hdr;
    try {
        PackStream ps(header_164b);
        ps >> hdr;
    } catch (const std::exception&) {
        return;
    }
    const uint256 id = bip110::coin::block_hash(hdr);
    if (id == uint256::ZERO) return;
    c2pool::storage::RoundReport report;
    report.block_hash = id.GetHex();
    report.start = start;
    report.start_is_finder = minted;
    report.share_tries = 0;
    report.absent_walks_from_best = false;
    queue->report(report);   // pending now; any thread
}

/// Feed the recorder's accumulator from the chain's removed signal. Call it
/// on the IO thread, after the node is constructed (its own removal watcher
/// is registered by then) and before the IO context runs: the chain's watcher
/// map is not locked, and the compute thread starts with the first think.
inline void watch_round_removals(bip110::pool::Node* node, RoundRecorderPtr recorder)
{
    if (!node || !recorder) return;
    node->tracker().chain.on_removed([node, recorder = std::move(recorder)](const uint256& hash) {
        recorder->on_removed(node->tracker().chain, hash, RoundShareScript{});
    });
}

/// Save the recorder's accumulator every `every`, on `timer`'s IO context,
/// until the timer is cancelled. The save takes the recorder's own store
/// mutex and no tracker lock.
inline void arm_round_flush(std::shared_ptr<boost::asio::steady_timer> timer,
                            RoundRecorderPtr recorder,
                            std::chrono::milliseconds every = std::chrono::seconds(30))
{
    if (!timer || !recorder) return;
    timer->expires_after(every);
    timer->async_wait([timer, recorder = std::move(recorder), every](
                          const boost::system::error_code& ec) mutable {
        if (ec) return;
        try {
            if (!recorder->flush())
                LOG_WARNING << "[BIP110-ROUND] accumulator write failed";
        } catch (...) {
        }
        try {
            arm_round_flush(std::move(timer), std::move(recorder), every);
        } catch (...) {
            LOG_WARNING << "[BIP110-ROUND] accumulator save timer not re-armed";
        }
    });
}

/// The ledger's periodic settle (every kStaleSettlePeriod on the IO thread):
/// an idle node, building no job, still folds a share on the best chain before
/// the tracker prunes it. Re-arms itself until the io_context stops.
constexpr std::chrono::seconds kStaleSettlePeriod{60};

inline void arm_stale_settle(std::shared_ptr<boost::asio::steady_timer> timer,
                             std::shared_ptr<bip110::pool::stale::LocalStaleLedger> ledger,
                             bip110::pool::Node* node_raw)
{
    if (!timer || !ledger || !node_raw) return;
    timer->expires_after(kStaleSettlePeriod);
    timer->async_wait([timer, ledger, node_raw](const boost::system::error_code& ec) {
        if (ec) return;   // cancelled: the io_context stopped
        try {
            const uint256 best = node_raw->best_share_hash();
            auto guard = node_raw->read_tracker();
            if (guard) ledger->settle(guard->chain, best);
        } catch (const std::exception& e) {
            LOG_WARNING << "[BIP110-STALE] ledger settle: " << e.what();
        }
        arm_stale_settle(timer, ledger, node_raw);
    });
}

} // namespace bip110::stratum
