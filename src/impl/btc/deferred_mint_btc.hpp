// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// BTC's shares from miners' solves, over core::ShareMints (core/share_mints.hpp).
///
/// mining_submit() hands over every solve that meets the share target.
/// mint_solve_once() is one try. Only a busy lock is tried again:
///
///   lock taken                                -> Busy
///   the tracker holds this share              -> Dropped(duplicate)
///   job without a parent share, and
///     the share gate starts no chain          -> Dropped(gate)
///   parent share left the tracker             -> Dropped(stale_parent)
///   verified tip far behind the raw one (C1)  -> Dropped(gate)
///   above the share target, or not
///     what peers would accept                 -> Dropped(other)
///   an exception                              -> Dropped(threw)
///   in the tracker                            -> Minted(hash)
///
/// A parent that is no longer the best share is no reason to refuse: the share
/// is made, as p2pool makes it.

#include <core/author_fee.hpp>
#include <core/hash.hpp>
#include <core/log.hpp>
#include <core/share_mints.hpp>
#include <core/stratum_types.hpp>
#include <core/uint256.hpp>
#include <btclibs/util/strencodings.h>

#include <impl/btc/share_check.hpp>
#include <impl/btc/stratum/work_source.hpp>

#include <pool/share_gate_wiring.hpp>

#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <functional>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace btc::mint {

using MergedScripts = btc::stratum::BTCWorkSource::MergedScripts;

/// One solve, complete: nothing in it is read again from the job, the template
/// or the stratum session when a later try makes the share.
struct Solve {
    std::vector<unsigned char>  coinbase;         ///< the mined coinbase, without witness
    std::vector<uint8_t>        header;           ///< the 80 bytes the miner hashed
    core::stratum::JobSnapshot  job;              ///< own copy
    std::vector<unsigned char>  payout_script;    ///< the one the job's coinbase committed
    MergedScripts               merged_scripts;

    /// A BTC share's hash is its block header's double SHA-256.
    uint256 share_hash() const { return Hash(std::span<const uint8_t>(header.data(), header.size())); }
    std::string name() const
    {
        return share_hash().GetHex().substr(0, 16) + " prev " + job.prev_share_hash.GetHex().substr(0, 16);
    }
};

/// With core's limits. The longest hold of the tracker lock measured on a BTC
/// node is 0.53 s (988 timed holds in 7.5 h), on any coin 19.8 s (a lab run):
/// both are under kMintWaitLimit, 30 s. A node that finds every share of the
/// chain finds one in that time (one per SHARE_PERIOD, 30 s); kMintQueueSize
/// is 64.
using ShareMints = core::ShareMints<Solve>;

/// What a try needs besides the node.
struct MintDeps {
    std::optional<double> dev_donation;   ///< --give-author, percent; unset: by share version
    /// The merged addresses a share commits (btc::merged_addr_entries).
    std::function<std::vector<btc::MergedAddressEntry>(const std::vector<unsigned char>& payout_script,
                                                       const MergedScripts& merged_scripts)> merged_addrs;
    /// Keeps a share's template transactions for the won-block reconstructor.
    std::function<void(const uint256& share_hash, nlohmann::json txs)> keep_template_txs;
};

/// One try. Io thread; never waits for the lock.
template <typename NodeT>
core::MintOutcome mint_solve_once(NodeT& node, const MintDeps& deps, const Solve& s, const core::MintAttempt& a)
{
    using core::MintDropReason;
    using core::MintOutcome;
    using core::MintResult;
    const auto dropped = [](MintDropReason why) {
        return MintOutcome{MintResult::Dropped, why, uint256()};
    };
    const auto& job = s.job;
    uint256 share_hash;   // set once the share is in the tracker

    try {
        if (s.header.size() != 80) {
            LOG_WARNING << "[BTC-CREATE-SHARE] precondition fail: header_size=" << s.header.size();
            return dropped(MintDropReason::other);
        }

        // ── Parse 80B BTC block header ──
        auto read_le32 = [](const uint8_t* p) -> uint32_t {
            return uint32_t(p[0]) | (uint32_t(p[1]) << 8)
                 | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
        };

        btc::coin::SmallBlockHeaderType min_header;
        min_header.m_version   = read_le32(s.header.data() + 0);
        std::memcpy(min_header.m_previous_block.data(),
                    s.header.data() + 4, 32);
        // bytes 36..67 are merkle_root — not stored in min_header
        min_header.m_timestamp = read_le32(s.header.data() + 68);
        min_header.m_bits      = read_le32(s.header.data() + 72);
        min_header.m_nonce     = read_le32(s.header.data() + 76);

        // ── Wrap coinbase scriptSig + convert merkle branches ──
        // The share's m_coinbase field is the coinbase *scriptSig*
        // (share_init_verify bounds it to 2..100 bytes), NOT the full
        // coinbase transaction. Storing the whole 600+ byte gentx here
        // made attempt_verify throw "bad coinbase size" and the share got
        // zero PPLNS credit. Extract the scriptSig at the fixed offset
        // (mirrors dgb/stratum/work_source.cpp:118). actual_coinbase_bytes
        // below stays the full gentx (hash_link + OP_RETURN ref override).
        BaseScript coinbase_bs(
            btc::stratum::extract_coinbase_scriptsig(s.coinbase));

        // Wire format for stratum branches is hex of LE-internal bytes
        // (see get_stratum_merkle_branches).  Parse via ParseHex+memcpy
        // — SetHex would reverse, producing uint256s that don't match
        // the bytes the miner already used to build their merkle root.
        std::vector<uint256> merkle_branches;
        merkle_branches.reserve(job.merkle_branches.size());
        for (const auto& bhex : job.merkle_branches) {
            uint256 b;
            auto bb = ParseHex(bhex);
            if (bb.size() == 32) std::memcpy(b.begin(), bb.data(), 32);
            merkle_branches.push_back(b);
        }

        // ── Acquire EXCLUSIVE tracker lock (try, non-blocking) ──
        // create_local_share() below calls tracker.add(), a WRITE of the chain
        // the compute thread also writes.
        std::unique_lock<std::shared_mutex> lk(node.tracker_mutex(), std::try_to_lock);
        if (!lk.owns_lock())
            return MintOutcome{MintResult::Busy, MintDropReason::none, uint256()};

        // tracker.add() skips a share it holds, and the rest below would store
        // and announce it once more.
        if (node.tracker().chain.contains(s.share_hash()))
            return dropped(MintDropReason::duplicate);

        // A solve on a job that builds on no share starts a chain: only while
        // the share gate serves and the node has no best share. A block it
        // solved was submitted before the mint.
        if (!pool::mint_makes_share("BTC-CREATE-SHARE", job.prev_share_hash, node.share_gate_inputs(lk)))
            return dropped(MintDropReason::gate);
        const std::size_t unverified = node.tracker().chain.size() - node.tracker().verified.size();

        // The parent left the tracker since the job was made (pruned): the
        // share would hang on nothing.
        if (!job.prev_share_hash.IsNull() && !node.tracker().chain.contains(job.prev_share_hash))
            return dropped(MintDropReason::stale_parent);

        // ── Call into btc::create_local_share ──
        // v35 path: dispatches internally based on share_version arg.
        // No merged_addrs (BTC v35 has no merged mining).
        // Pillar 1: the share version and vote frozen on the job when it
        // was built (the ratchet's answer then, at the node's best).
        // create_local_share dispatches on it: <=35 -> V35 gentx path,
        // >=36 -> V36 path (P2SH donation + decayed PPLNS). The submit
        // does not ask the ratchet again: had it moved since the build,
        // a new answer would not match the coinbase the miner hashed, and
        // a step here would feed it the job's share, not the best.
        const int64_t  voted_ver     = job.frozen_ref.share_version;
        const uint64_t voted_desired = job.frozen_ref.desired_version;

        // ── C1: fail-closed mint-freshness gate (money) ──────────────────
        // job.prev_share_hash is our best-VERIFIED tip (best_share_hash_fn →
        // NodeImpl::best_share_hash, the verified head). On a mature foreign
        // v35 chain the verified tip can lag the tallest RAW head the network
        // handed us by thousands of shares while verification catches up.
        // Minting on that stale parent extends a PRIVATE low-difficulty fork:
        // compute_share_target has retargeted the share target down to our own
        // few-TH/s, so the minted share sits far below the network's real
        // share difficulty, the public PPLNS never credits it, and python
        // peers reject/disconnect after the broadcast. Fail-closed: refuse the
        // mint (miners keep their accepted pseudoshare work) until the verified
        // tip catches the raw head. This STRICTLY REDUCES what we broadcast and
        // can never mint a wrong share — reward-path safe. Cold start / genesis
        // (prev null) is exempt so the first shares can still form.
        {
            auto& tk = node.tracker();
            int32_t raw_h = -1;
            for (const auto& [hh, th] : tk.chain.get_heads()) {
                auto h = tk.chain.get_height(hh);
                if (h > raw_h) raw_h = h;
            }
            int32_t v_h = (!job.prev_share_hash.IsNull()
                           && tk.chain.contains(job.prev_share_hash))
                ? tk.chain.get_height(job.prev_share_hash) : -1;
            constexpr int32_t STALE_SHARES = 30;  // ~15 min at the ~30s cadence
            if (raw_h >= 0 && v_h >= 0 && (raw_h - v_h) > STALE_SHARES) {
                static int stale_log = 0;
                if (stale_log++ % 20 == 0)
                    LOG_WARNING << "[BTC-CREATE-SHARE] refused: verified tip stale"
                                << " (v_h=" << v_h << " raw_h=" << raw_h
                                << " gap=" << (raw_h - v_h) << " > " << STALE_SHARES
                                << ") — not extending a private low-diff fork";
                return dropped(MintDropReason::gate);
            }
        }

        // Merged-mining (NMC AuxPoW): one aux payout entry per --merged
        // chain, keyed by chain_id, paying the SAME deterministic effective
        // payout_script the ref lambda commits (both derive
        // merged_addr_entries over the identical script), so the minted
        // share's m_merged_addresses reproduces the frozen ref byte-for-byte.
        // The aux commitment itself + the per-share frozen aux-header blob
        // (job.frozen_ref.frozen_merged_coinbase_info) are already carried
        // through the generic freeze plumbing below — so a found BTC block
        // now yields a valid NMC AuxPoW and every share is share-consistent
        // (verify_merged_coinbase_commitment passes). Empty absent --merged
        // => v35 byte-for-byte.
        std::vector<btc::MergedAddressEntry> merged_addrs;
        if (deps.merged_addrs)
            merged_addrs = deps.merged_addrs(s.payout_script, s.merged_scripts);
        share_hash = btc::create_local_share(
            node.tracker(),
            min_header,
            coinbase_bs,
            /* subsidy */               job.subsidy,
            /* prev_share */            job.prev_share_hash,
            merkle_branches,
            s.payout_script,
            /* donation */              core::author_fee_u16(deps.dev_donation, voted_ver),  // the ref_hash's
            /* merged_addrs */          merged_addrs,
            /* stale_info */            btc::StaleInfo::none,
            /* segwit_active */         job.segwit_active,
            /* witness_commitment */    job.witness_commitment_hex,
            /* message_data */          {},
            /* actual_coinbase_bytes */ s.coinbase,
            /* witness_root */          job.witness_root,
            /* override_max_bits */     job.frozen_ref.max_bits,
            /* override_bits */         job.frozen_ref.bits,
            /* frozen_absheight */      job.frozen_ref.absheight,
            /* frozen_abswork */        job.frozen_ref.abswork,
            /* frozen_far_share_hash */ job.frozen_ref.far_share_hash,
            /* frozen_timestamp */      job.frozen_ref.timestamp,
            /* frozen_merged_payout */  job.frozen_ref.merged_payout_hash,
            // Phase 12: frozen_ref is now fully populated by
            // build_connection_coinbase from the ref_hash_fn result
            // (which walks the tracker for share_target + absheight
            // + abswork + far_share_hash + clipped timestamp). The
            // override values match what create_local_share_v35 would
            // compute itself — but using the FROZEN values avoids
            // races between template-build time and submit time
            // (best_share could move under us mid-submit otherwise).
            /* has_frozen */            true,
            /* frozen_merkle_branches*/ job.frozen_ref.frozen_merkle_branches,
            /* frozen_witness_root */   job.frozen_ref.frozen_witness_root,
            /* frozen_merged_cb_info */ job.frozen_ref.frozen_merged_coinbase_info,
            /* share_version */         voted_ver,
            /* desired_version */       voted_desired);
        if (share_hash.IsNull())
            return dropped(MintDropReason::other);  // share failed PoW or validation; don't broadcast

        // Into LevelDB like a received share, before any peer has it: a restart
        // then reloads our own shares too.
        if (!node.persist_local_share(share_hash))
            LOG_WARNING << "[BTC-CREATE-SHARE] share " << share_hash.GetHex().substr(0, 16)
                        << " not stored (no LevelDB): only peers can give it back after a restart";

        // Lock release order: drop the unique_lock BEFORE calling
        // broadcast_share / notify_local_share — those acquire their
        // own locks (or post to io_context) and we don't want to hold
        // exclusive while they run.
        lk.unlock();

        pool::log_chain_start("BTC-CREATE-SHARE", job.prev_share_hash, unverified);
        // Retain the template's non-coinbase tx set keyed by THIS share's
        // hash for the won-block reconstructor (#840 decode contract:
        // [{"data": <raw-tx-hex>}, ...] in template order). A capture MISS
        // at won time decodes to empty -> a valid coinbase-only block.
        nlohmann::json tmpl_txs = nlohmann::json::array();
        if (job.tx_data)
            for (const auto& tx_hex : *job.tx_data)
                tmpl_txs.push_back(nlohmann::json::object({{"data", tx_hex}}));
        // F3: hand the template's tx set to the node (which owns
        // m_known_txs and takes its own lock) so every tx this share's
        // template committed to is forwardable and the share is backable
        // BEFORE we broadcast it. Must precede the capture move.
        node.register_template_txs(share_hash, tmpl_txs);

        if (deps.keep_template_txs)
            deps.keep_template_txs(share_hash, std::move(tmpl_txs));

        node.broadcast_share(share_hash);
        // The think() cycle that elects it is one for all shares of a pass
        // (ShareMints), else kicked here.
        node.notify_local_share(share_hash, /*think=*/a.think_after);
        LOG_INFO << "[BTC-CREATE-SHARE] OK + broadcast: hash="
                 << share_hash.GetHex().substr(0, 16);
        return MintOutcome{MintResult::Minted, MintDropReason::none, share_hash};
    } catch (const std::exception& e) {
        LOG_WARNING << "[BTC-CREATE-SHARE] threw ("
                    << (share_hash.IsNull() ? "no share" : "the share is made") << "): " << e.what();
    }
    // An error after the share went into the tracker loses no share: it is
    // counted as made, and the think that follows elects it.
    if (!share_hash.IsNull())
        return MintOutcome{MintResult::Minted, MintDropReason::none, share_hash};
    return dropped(MintDropReason::threw);
}

} // namespace btc::mint
