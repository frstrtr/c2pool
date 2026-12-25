// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// btc::stratum::BTCWorkSource — concrete `core::stratum::IWorkSource`
// implementation for c2pool-btc.
//
// Responsibility: bridge the coin-agnostic `core::StratumServer` (TCP,
// JSON-RPC, sessions, vardiff, rate monitor) to BTC-specific work
// generation + share validation. Produces stratum jobs from the local
// header chain + mempool via `btc::coin::TemplateBuilder::build_template`,
// validates submitted shares with SHA256d PoW, and dispatches mainnet-hit
// blocks to the B5 submit_block_p2p callback wired in main_btc.cpp.
//
// Lifetime: holds non-owning references to `HeaderChain` and `Mempool`
// — main_btc.cpp owns those for the process lifetime, BTCWorkSource is
// constructed after them and destroyed before. The submit-block callback
// captures whatever upstream state it needs (typically a coin_node ref +
// pending_submits map from B5).
//
// Threading: `core::StratumServer` runs on its own io_context; methods
// here may be invoked from any thread serviced by it. Internal
// synchronisation:
//   - `work_generation_`, `share_bits_`, `share_max_bits_` are atomics
//   - `workers_` is guarded by `workers_mutex_`
//   - the template cache is guarded by `template_mutex_`
//   - `chain_` and `mempool_` have their own internal locking
//
// What's deliberately MVP-incomplete in this commit (Stage 4a skeleton):
//   - All work-generation / submit methods return defaults or empty
//     results. Subsequent sub-stages (4b/4c/4d) implement the read-only
//     getters, the work assembly, and the share-validation hot path.
//   - No vardiff feedback loop yet — `update_stratum_worker` records but
//     doesn't yet drive set_difficulty back to sessions.

#include <core/stratum_work_source.hpp>
#include <core/uint256.hpp>
#include <pool/job_gate.hpp>   // pool::JobGate: no miners while the node still downloads shares

#include <atomic>
#include <cstdint>
#include <functional>
#include <optional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <utility>
#include <vector>

// Forward declarations — heavy headers live in the .cpp.
namespace btc::coin {
class HeaderChain;
class Mempool;
namespace rpc { struct WorkData; }
}  // namespace btc::coin

// Merged-mining manager (embedded NMC etc.) — heavy header lives in the .cpp.
namespace c2pool { namespace merged { class MergedMiningManager; } }

namespace btc::stratum {

// Extract the coinbase scriptSig from a reconstructed coinbase TRANSACTION.
// The mint seam (create_local_share) stores the scriptSig in share.m_coinbase,
// which share_init_verify bounds to 2..100 bytes — so the mint MUST be handed
// the scriptSig, NOT the full gentx. Coinbase tx layout:
//   version(4) | vin_count(1=0x01) | prev_hash(32) | prev_idx(4) |
//   scriptSig(varint len + bytes) | sequence(4) | ...
// so the scriptSig length varint sits at fixed offset 41 (matches the coinb1
// assembly in build_connection_coinbase). The 8-byte extranonce lands in the
// OP_RETURN nonce slot near the tail, never in the scriptSig, so the bytes
// recovered here are exactly the scriptSig the producer froze at template
// time — which is what keeps the mint's recomputed ref_hash equal to the one
// the miner's coinbase committed to. Port of dgb/stratum/work_source.cpp:118
// (per-coin copy per the coin-isolation invariant); lifted to the header so
// the mint call site in main_btc.cpp can reach it.
inline std::vector<unsigned char>
extract_coinbase_scriptsig(const std::vector<uint8_t>& coinbase_tx) {
    constexpr size_t kScriptOffset = 4 + 1 + 32 + 4;  // = 41
    if (coinbase_tx.size() < kScriptOffset + 1)
        return {};  // truncated -> empty (fail-closed; mint declines on size<2)
    size_t off = kScriptOffset;
    uint64_t len = coinbase_tx[off++];
    // A coinbase scriptSig is consensus-capped at 100 bytes, so its length is
    // always a single-byte varint (< 0xfd). Handle the wider markers only to
    // stay well-formed against a malformed buffer.
    if (len == 0xfd) {
        if (off + 2 > coinbase_tx.size()) return {};
        len = static_cast<uint64_t>(coinbase_tx[off])
            | (static_cast<uint64_t>(coinbase_tx[off + 1]) << 8);
        off += 2;
    } else if (len >= 0xfe) {
        return {};  // implausible for a coinbase scriptSig -> fail-closed
    }
    if (off + len > coinbase_tx.size())
        return {};  // length overruns the buffer -> fail-closed
    return std::vector<unsigned char>(coinbase_tx.begin() + off,
                                      coinbase_tx.begin() + off + len);
}

// The miner a found block's record names for a submit on `job`: the address of
// the payout the job's coinbase committed (JobSnapshot::payout_script, before
// any node-fee substitution), else the login (`username`). After a
// re-authorize the record so names the payout the job's shares carry.
std::string job_miner_name(const core::stratum::JobSnapshot& job, const std::string& username,
                           bool testnet);

class BTCWorkSource : public core::stratum::IWorkSource
{
public:
    /// Callback invoked when `mining_submit` validates a submission whose
    /// SHA256d PoW meets BTC mainnet difficulty. main_btc.cpp wires this
    /// to a lambda that calls `coin_node.get_p2p()->submit_block_raw(bytes)`
    /// + adds to the B5 pending_submits map. Raw-bytes form keeps
    /// BTCWorkSource decoupled from the BlockType serialization details.
    /// Returns true iff the won block reached at least one network sink
    /// (P2P relay or submitblock RPC fallback). A false return means it
    /// reached NEITHER and the won-block path logs a loud error.
    using SubmitBlockFn = std::function<bool(const std::vector<unsigned char>& block_bytes,
                                             uint32_t height)>;

    /// PPLNS payout query: walks back N shares from prev_share_hash and
    /// returns {payout_script_bytes → satoshi_amount}, the donation script's
    /// entry included. main_btc.cpp wires this to a lambda that calls
    /// `get_expected_payouts` (V36) or `get_v35_expected_payouts` (below V36)
    /// under a TrackerReadGuard, after setting the version's donation script
    /// (set_donation_script), which the job then pays. The work source adds
    /// the finder fee (subsidy/200 to the miner's payout, deducted from
    /// donation) only to a job whose share is below V36.
    /// Throws: no job (the job is held); main_btc throws for a V36 job while
    /// the sharechain is busy, and when the V36 payouts cannot be computed.
    /// An empty map (no PPLNS source yet) gives a job below V36 a
    /// single-output coinbase (full subsidy → miner); a V36 job is held (the
    /// V36 map always holds the donation entry). A V36 job keeps the 4000
    /// largest payouts, as the V36 rebuild.
    /// The job's merged scripts (chain id -> the aux script the stratum session
    /// resolved for its login), passed to both the ref and the mint so the
    /// share's V36 merged_addresses match the OP_RETURN ref
    /// (btc::merged_addr_entries keeps only named addresses). Empty on a
    /// node-fee job (the owner's identity) and when merged mining is off.
    using MergedScripts = std::vector<std::pair<uint32_t, std::vector<unsigned char>>>;

    using PplnsFn = std::function<std::map<std::vector<unsigned char>, double>(
        const uint256& best_share_hash,
        const uint256& block_target,
        uint64_t subsidy,
        const std::vector<unsigned char>& donation_script)>;

    /// The outputs of a V35 share this job authors, as the verifier rebuilds
    /// them (btc::compute_v35_payouts: address-string keys, the donation
    /// last).
    struct V35JobOutputs {
        std::vector<std::pair<std::vector<unsigned char>, uint64_t>> payouts;
        uint64_t donation_amount{0};
        std::vector<unsigned char> donation_script;
    };
    /// nullopt when the authored share is not V35 (the PPLNS map path runs).
    /// Throws when it is V35 and its outputs cannot be built (no V35 address
    /// form of the payout, the sharechain busy, a short window): the job is
    /// held, as is a job whose PPLNS map path finds the share V35.
    using V35OutputsFn = std::function<std::optional<V35JobOutputs>(
        const uint256& prev_share_hash,
        const uint256& block_target,
        uint64_t subsidy,
        const std::vector<unsigned char>& payout_script)>;

    /// Computes the ref_hash AND walks the share tracker for all
    /// chain-derived values needed to populate snap.frozen_ref. Phase 12:
    /// returns the full `core::stratum::RefHashResult` (already used by
    /// LTC for the same purpose) instead of just (ref_hash, nonce). The
    /// extra fields (bits, max_bits, absheight, abswork, far_share_hash,
    /// timestamp) are fed straight into snap.frozen_ref so create_local
    /// _share_v35 can override its in-function compute_share_target
    /// safely (has_frozen=true again) — and the work source updates its
    /// share_bits_/share_max_bits_ atomics so stratum_server's
    /// pool_difficulty gate becomes non-zero, finally letting
    /// mining_submit be called for ordinary pseudoshares.
    ///
    /// Inputs: `block_bits` is the BTC mainnet GBT block target (passed
    /// to compute_share_target as desired_target). `timestamp` is the
    /// candidate share timestamp; the lambda may clip it forward to
    /// `prev->m_timestamp + 1` and report the clipped value back via
    /// the result's `timestamp` field.
    /// `segwit_active`, `txid_merkle_branches` and `witness_root` carry the
    /// job's frozen segwit state so the ref_hash the OP_RETURN commits to
    /// serializes segwit_data identically to the share attempt_verify later
    /// reconstructs (share_check.hpp:574-587). All three are computed once,
    /// from the SAME template snapshot the coinbase is built from.
    ///
    /// `frozen_merged_coinbase_info` is the pre-serialized
    /// vector<btc::MergedCoinbaseEntry> blob built by build_connection_coinbase
    /// from the SAME merged-mining snapshot that produced the scriptSig aux
    /// commitment (SSOT). The lambda deserializes these exact bytes into the
    /// ref's merged_coinbase_info — the same bytes create_local_share later
    /// thaws into the minted share — so producer ref == verifier ref by
    /// construction. Empty when merged mining is off / the aux chain is not
    /// synced (V35 does not serialize the merged fields at all; V36 serializes
    /// an empty vector, identical to a merged-off node).
    using RefHashFn = std::function<core::stratum::RefHashResult(
        const uint256& prev_share_hash,
        const std::vector<unsigned char>& coinbase_scriptSig,
        const std::vector<unsigned char>& payout_script,
        uint64_t subsidy, uint32_t block_bits, uint32_t timestamp,
        bool segwit_active,
        const std::vector<uint256>& txid_merkle_branches,
        const uint256& witness_root,
        const std::vector<unsigned char>& frozen_merged_coinbase_info,
        const MergedScripts& merged_scripts)>;

    /// Sharechain WRITE path. Called from mining_submit when a share's
    /// SHA256d PoW meets sharechain (not block) target. main_btc.cpp wires
    /// this to a lambda that:
    ///   1. Acquires `unique_lock(p2p_node->tracker_mutex(), try_to_lock)`
    ///      — non-blocking; returns uint256::ZERO if compute thread busy
    ///   2. Calls btc::create_local_share() (templated on TrackerT) which
    ///      builds a v35 PaddingBugfixShare and tracker.add()s it
    ///   3. On non-zero return, calls p2p_node->broadcast_share(hash)
    ///      to announce to peers + notify_local_share(hash) to bump
    ///      local best so miners get fresh work tied to our new tip
    ///
    /// Returns the share hash on success, uint256::ZERO when no share is made
    /// now (the solve waits for a busy tracker, PoW recheck failed, prev_share
    /// unknown, etc.).
    /// mining_submit reports either share-accepted with the hash or
    /// share-deferred to the miner.
    ///
    /// The full_coinbase is the reconstructed coinb1||en1||en2||coinb2
    /// (non-witness form — txid math). The header_80b is the 80-byte
    /// block header bytes from mining_submit's classification step.
    using CreateShareFn = std::function<uint256(
        const std::vector<unsigned char>& full_coinbase,
        const std::vector<uint8_t>&        header_80b,
        const core::stratum::JobSnapshot&  job,
        const std::vector<unsigned char>& payout_script,
        const MergedScripts&              merged_scripts)>;

    BTCWorkSource(btc::coin::HeaderChain&       chain,
                  btc::coin::Mempool&           mempool,
                  bool                          is_testnet,
                  SubmitBlockFn                 submit_fn,
                  core::stratum::StratumConfig  config = {});
    ~BTCWorkSource() override;

    BTCWorkSource(const BTCWorkSource&)            = delete;
    BTCWorkSource& operator=(const BTCWorkSource&) = delete;

    // ── IWorkSource: config + read-only state ────────────────────────────
    const core::stratum::StratumConfig& get_stratum_config() const override;
    std::function<uint256()>            get_best_share_hash_fn() const override;
    std::string                         get_current_gbt_prevhash() const override;
    uint64_t                            get_work_generation() const override;
    bool                                has_merged_chain(uint32_t chain_id) const override;

    // ── IWorkSource: per-connection bookkeeping ──────────────────────────
    void register_stratum_worker(const std::string& session_id,
                                 const core::stratum::WorkerInfo& info) override;
    void unregister_stratum_worker(const std::string& session_id) override;
    void update_stratum_worker(const std::string& session_id,
                               double hashrate, double dead_hashrate, double difficulty,
                               uint64_t accepted, uint64_t rejected, uint64_t stale) override;
    /// Refresh the session's TCP round-trip latency (ms). The stratum session
    /// samples it from the kernel on every accepted submit; without this
    /// override the base no-op kept the value sampled at authorize, so the
    /// dashboard's Latency column froze at the connect-time reading.
    void update_stratum_worker_rtt(const std::string& session_id, double rtt_ms) override;

    /// Best Share card feed. The stratum session calls record_best_pseudoshare
    /// for every accepted pseudoshare with its achieved difficulty and the
    /// submit fields; the sink set here (the dashboard's MiningInterface,
    /// wired by main_btc.cpp) receives them. No sink: a no-op, as before. Display
    /// only: never affects acceptance, target or payout.
    using BestPseudoshareFn = std::function<void(
        double share_difficulty, const std::string& miner,
        const std::string& coinb1, const std::string& coinb2,
        const std::string& extranonce1, const std::string& extranonce2,
        const std::string& ntime, const std::string& nonce,
        uint32_t version, const std::string& prevhash_hex,
        const std::string& nbits_hex,
        const std::vector<std::string>& merkle_branches)>;
    void set_best_pseudoshare_fn(BestPseudoshareFn fn)
    {
        std::lock_guard<std::mutex> lk(best_pseudoshare_mutex_);
        best_pseudoshare_fn_ = std::move(fn);
    }
    void record_best_pseudoshare(
        double share_difficulty, const std::string& miner,
        const std::string& coinb1, const std::string& coinb2,
        const std::string& extranonce1, const std::string& extranonce2,
        const std::string& ntime, const std::string& nonce,
        uint32_t version, const std::string& prevhash_hex,
        const std::string& nbits_hex,
        const std::vector<std::string>& merkle_branches) override
    {
        BestPseudoshareFn fn;
        {
            std::lock_guard<std::mutex> lk(best_pseudoshare_mutex_);
            fn = best_pseudoshare_fn_;
        }
        if (!fn) return;
        try {
            fn(share_difficulty, miner, coinb1, coinb2, extranonce1, extranonce2,
               ntime, nonce, version, prevhash_hex, nbits_hex, merkle_branches);
        } catch (...) {
            // a display feed must not reach the submit path
        }
    }

    // ── IWorkSource: work generation ─────────────────────────────────────
    nlohmann::json                       get_current_work_template() const override;
    std::vector<std::string>             get_stratum_merkle_branches() const override;
    std::pair<std::string, std::string>  get_coinbase_parts() const override;
    core::stratum::CoinbaseResult        build_connection_coinbase(
        const uint256& prev_share_hash,
        const std::string& extranonce1_hex,
        const std::vector<unsigned char>& payout_script,
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs) const override;

    // ── IWorkSource: share submission ────────────────────────────────────
    nlohmann::json mining_submit(
        const std::string& username, const std::string& job_id,
        const std::string& extranonce1, const std::string& extranonce2,
        const std::string& ntime, const std::string& nonce,
        const std::string& request_id,
        const std::map<uint32_t, std::vector<unsigned char>>& merged_addresses,
        const core::stratum::JobSnapshot* job) override;

    // ── IWorkSource: atomic state ────────────────────────────────────────
    uint32_t get_share_bits() const override     { return share_bits_.load(); }
    uint32_t get_share_max_bits() const override { return share_max_bits_.load(); }

    // ── IWorkSource: per-coin PoW (BTC = SHA256d) ────────────────────────
    double compute_share_difficulty(
        const std::string& coinb1, const std::string& coinb2,
        const std::string& extranonce1, const std::string& extranonce2,
        const std::string& ntime, const std::string& nonce,
        uint32_t version, const std::string& prevhash_hex,
        const std::string& nbits_hex,
        const std::vector<std::string>& merkle_branches) const override;

    // ── BTC-specific control surface (called from main_btc.cpp) ──────────

    /// Increment work_generation. Called when the bitcoind tip moves
    /// (new_headers fires) or when sharechain tip moves. Triggers stratum
    /// sessions to re-push work on their next heartbeat.
    void bump_work_generation() { work_generation_.fetch_add(1, std::memory_order_relaxed); }
    /// Jobs refused because their block would pass the weight or sigop limit
    /// even on a template sized for their coinbase (/local_stats).
    uint64_t jobs_refused_oversize() const { return jobs_refused_oversize_.load(std::memory_order_relaxed); }
    /// Jobs refused because a template transaction has no weight or sigop
    /// count, so their block cannot be measured (/local_stats).
    uint64_t jobs_refused_unmeasured() const { return jobs_refused_unmeasured_.load(std::memory_order_relaxed); }
    /// The block weight the last job served was measured at
    /// (job_block_weight; tests compare it with the won block's bytes).
    uint64_t last_job_block_weight() const { return last_job_block_weight_.load(std::memory_order_relaxed); }
    /// Submits refused because their extranonces do not fill the coinbase's
    /// 8-byte nonce slot (job_block_fit.hpp extranonces_fill_slot) (/local_stats).
    uint64_t submits_refused_extranonce() const
    {
        return submits_refused_extranonce_.load(std::memory_order_relaxed);
    }
    /// Jobs refused because their merkle branches do not fold to the root over
    /// their own transactions (job_merkle_check.hpp) (/local_stats).
    uint64_t jobs_refused_merkle() const { return jobs_refused_merkle_.load(std::memory_order_relaxed); }
    /// Jobs held because their outputs do not sum to the coinbase value
    /// (/local_stats).
    uint64_t jobs_held_output_sum() const { return jobs_held_output_sum_.load(std::memory_order_relaxed); }
    /// Won blocks whose transactions' merkle root is not their header's
    /// (check_won_block_body, after the dispatch; logged only).
    uint64_t won_blocks_merkle_mismatch() const
    {
        return won_blocks_merkle_mismatch_.load(std::memory_order_relaxed);
    }

    /// Set the current share-target bits (compact-target encoding).
    /// `max_bits` is the easiest the share target can be. Both atomically
    /// visible to stratum sessions.
    void set_share_target(uint32_t bits, uint32_t max_bits)
    {
        share_bits_.store(bits, std::memory_order_relaxed);
        share_max_bits_.store(max_bits, std::memory_order_relaxed);
    }

    /// Record the most recent BTC BLOCK header nBits observed while building
    /// work (the GBT block target). Display-only: the dashboard derives the
    /// coin network difficulty from this (/local_stats net_difficulty). 0 =
    /// unknown (no work built yet).
    void note_block_bits(uint32_t bits) { last_block_bits_.store(bits, std::memory_order_relaxed); }
    uint32_t last_block_bits() const { return last_block_bits_.load(std::memory_order_relaxed); }

    /// Lock-safe copy of the per-connection worker registry, for the dashboard
    /// (set_stratum_workers_fn / set_stratum_hashrate_fn). The stratum sessions
    /// register/update here (workers_) but nothing bridged it to the WebServer,
    /// so /local_stats reported "No miners connected" while bitAXEs were live.
    std::map<std::string, core::stratum::WorkerInfo> snapshot_stratum_workers() const
    {
        std::lock_guard<std::mutex> lk(workers_mutex_);
        return workers_;
    }

    /// Wire the share-tracker accessor that returns the current best-share
    /// hash. Called once at startup from main_btc.cpp after ShareTracker
    /// is constructed.
    void set_best_share_hash_fn(std::function<uint256()> fn);

    /// The share gate (core/share_gate.hpp). While `reason` is not empty a
    /// login is refused with it and there is no template, so no job is sent.
    void set_work_hold(const std::string& reason) { job_gate_.set_hold(reason); }
    /// Asked when a job on no share is built; false: no job. Unset: it is built.
    void set_chain_start_fn(std::function<bool()> fn) { job_gate_.set_chain_start_fn(std::move(fn)); }

    /// Wire the PPLNS payout-map producer (see PplnsFn). Called once at
    /// startup. May be left unset, in which case build_connection_coinbase
    /// falls back to a single-output coinbase paying the full subsidy to the
    /// miner (degraded mode — no c2pool sharechain participation but valid
    /// BTC blocks still produced).
    void set_pplns_fn(PplnsFn fn);

    /// Wire the V35 author outputs (see V35OutputsFn). Called once at
    /// startup; when it yields outputs they replace the PPLNS map path.
    void set_v35_outputs_fn(V35OutputsFn fn);

    /// Wire the version of the shares this node mints (main_btc: the
    /// ratchet's last minted version). Below 36, a login whose payout has no
    /// V35 share form is refused (authorize_refusal). Unset: no refusal.
    void set_author_version_fn(std::function<int64_t()> fn);

    /// mining.authorize: while this node mints V35 shares, a payout address a
    /// V35 share cannot carry (v35_share_address_for_script) is refused with
    /// the reason; its every job would be held.
    std::string authorize_refusal(const std::string& username) const override;

    /// Wire the ref_hash producer. Called once at startup. May be left
    /// unset; in that case the coinbase OP_RETURN is omitted (degraded
    /// mode, but coinbase still valid for BTC).
    void set_ref_hash_fn(RefHashFn fn);

    /// The share-version ratchet's change count (main_btc: the entry's
    /// pair_changes()). A job build reads it before its first share-version
    /// step (V35 outputs or PPLNS map) and after its last (the share fields);
    /// if it moved, the job is held: its coinbase and its frozen share
    /// version could name two versions. May be left unset (no check).
    using ShareVersionEpochFn = std::function<uint64_t()>;
    void set_share_version_epoch_fn(ShareVersionEpochFn fn);

    /// Wire the share-create callback (sharechain WRITE path). Called once
    /// at startup. May be left unset — mining_submit then logs accepted
    /// shares but doesn't add them to the tracker, leaving c2pool-btc as
    /// a stratum proxy without sharechain participation.
    void set_create_share_fn(CreateShareFn fn);

    /// Wire the merged-mining manager (embedded NMC etc.). Called once at
    /// startup from main_btc.cpp when --merged is passed. null => no
    /// merged chains, has_merged_chain() returns false.
    void set_merged_mining_manager(c2pool::merged::MergedMiningManager* mm) { mm_manager_ = mm; }

    /// What the stratum submit knows about an aux (NMC) solve that the
    /// merged-mining manager does not: the found-block record's miner, share
    /// and parent. main_btc wraps the submit in the MiningInterface's
    /// MergedSubmitScope with it, so record_merged_found_block fills them.
    struct MergedSubmitInfo {
        std::string parent_hash;                  // the BTC block id (SHA256d of the header)
        std::string parent_prev_hash;             // the job's previousblockhash
        std::string miner;                        // job_miner_name: the job's payout address, else the login
        std::vector<unsigned char> miner_script;  // the minted share's payout
        std::string share_hash;                   // empty: no share was minted
    };
    using MergedSubmitScopeFn =
        std::function<void(const MergedSubmitInfo&, const std::function<void()>& submit)>;
    void set_merged_submit_scope_fn(MergedSubmitScopeFn fn)
    {
        std::lock_guard<std::mutex> lk(callback_mutex_);
        merged_submit_scope_fn_ = std::move(fn);
    }

    /// Set the donation script (bytes of the c2pool donation
    /// scriptPubKey — typically a P2PKH or P2WPKH for the c2pool donation
    /// address). Used by build_connection_coinbase as the residual
    /// recipient of any payout-rounding remainder, plus added to the
    /// PPLNS map so it always appears as an output.
    void set_donation_script(std::vector<unsigned char> script);

    /// p2pool -f/--fee node-owner fee. With probability `pct`% a job's payout
    /// IDENTITY becomes the owner's `script` (committed INTO the share via its
    /// existing pubkey_hash/address field — NOT a new coinbase output). The
    /// decision is a deterministic roll over (prev_share_hash, extranonce1,
    /// miner_script), which are identical at job build (build_connection_coinbase)
    /// and at submit (mining_submit), so template + share + verify stay coherent
    /// (the #1394 gentx-mismatch class is avoided without any share-format or
    /// verify change). pct<=0 or an empty owner script leaves every job paying the
    /// miner — i.e. the default is off. Ported from main_dash.cpp / LTC
    /// web_server.cpp set_node_fee_from_address.
    void set_node_owner_fee(double pct, std::vector<unsigned char> script);

    /// #961: mark this node as running on the BTC regtest network so the payout
    /// money-path validates a miner's address against the REGTEST address set
    /// (testnet base58 bytes + "bcrt" HRP) instead of mainnet — otherwise a
    /// legitimate --regtest payout address is wrongly rejected as Foreign.
    /// Called from main under --regtest. Address-validation scope only.
    void set_regtest(bool regtest) { is_regtest_ = regtest; }

    /// #961 cross-lane (B4): publish this coin's OWN payout-address acceptance
    /// into the StratumConfig the core StratumServer reads, so the SAME
    /// decide_payout_address() door-reject (mining.authorize) + no-empty-payout
    /// guard (send_notify_work) that LTC already runs apply on the BTC lane —
    /// a foreign-unconfigured payout is rejected at the door instead of being
    /// repurposed / burned. Own-coin + configured-merged stay accepted, so the
    /// built script is byte-identical for every previously-honoured address.
    /// Set once at startup, before the StratumServer starts reading config_.
    void set_payout_acceptance(std::vector<uint8_t> p2pkh_versions,
                               std::vector<uint8_t> p2sh_versions,
                               std::vector<std::string> bech32_hrps) {
        config_.payout_p2pkh_versions = std::move(p2pkh_versions);
        config_.payout_p2sh_versions  = std::move(p2sh_versions);
        config_.payout_bech32_hrps    = std::move(bech32_hrps);
    }

private:
    /// The operator's P2SH rule, told once per payout script (work_source.cpp).
    void warn_p2sh_aux_login(const std::vector<unsigned char>& payout_script,
                             const MergedScripts& merged_addrs,
                             int64_t share_version) const;
    mutable std::mutex                              p2sh_warned_mutex_;
    mutable std::set<std::vector<unsigned char>>    p2sh_warned_;

    /// Resolve the effective payout script for a job/share: the node owner's
    /// script with probability node_owner_fee_pct_%, else the miner's own
    /// script. Deterministic in its inputs so job build and submit agree.
    std::vector<unsigned char> effective_payout_script(
        const std::vector<unsigned char>& miner_script,
        const uint256& prev_share_hash,
        const std::string& extranonce1_hex) const;

    // External dependencies (non-owning references)
    btc::coin::HeaderChain&     chain_;
    btc::coin::Mempool&         mempool_;
    const bool                  is_testnet_;
    bool                        is_regtest_ = false;  // #961: --regtest address set

    // Submission dispatch
    SubmitBlockFn               submit_block_fn_;

    // Config (held by value; const after construction in MVP)
    core::stratum::StratumConfig config_;

    // Atomic state
    std::atomic<uint64_t>       work_generation_{0};
    // mutable so build_connection_coinbase (const) can refresh them from
    // ref_hash_fn's tracker.compute_share_target result (Phase 12).
    mutable std::atomic<uint32_t>       share_bits_{0};
    mutable std::atomic<uint32_t>       share_max_bits_{0};
    // Most recent BTC BLOCK header nBits (GBT block target) — dashboard net diff.
    std::atomic<uint32_t>               last_block_bits_{0};

    // Worker registry (per-connection metadata)
    mutable std::mutex          workers_mutex_;
    std::map<std::string, core::stratum::WorkerInfo> workers_;

    // The share gate (set_work_hold, set_chain_start_fn)
    pool::JobGate               job_gate_{"BTC-STRATUM"};

    // Best-share callback (from ShareTracker)
    mutable std::mutex          best_share_mutex_;
    std::function<uint256()>    best_share_hash_fn_;

    // Best Share card sink (set_best_pseudoshare_fn)
    mutable std::mutex          best_pseudoshare_mutex_;
    BestPseudoshareFn           best_pseudoshare_fn_;

    // PPLNS + ref_hash + share-create callbacks (from ShareTracker via main_btc.cpp)
    mutable std::mutex          callback_mutex_;
    PplnsFn                     pplns_fn_;
    V35OutputsFn                v35_outputs_fn_;
    std::function<int64_t()>    author_version_fn_;
    RefHashFn                   ref_hash_fn_;
    ShareVersionEpochFn         share_version_epoch_fn_;
    CreateShareFn               create_share_fn_;
    MergedSubmitScopeFn         merged_submit_scope_fn_;   // found NMC block record (main_btc)
    std::vector<unsigned char>  donation_script_;
    // Node-owner fee (p2pool -f/--fee). Guarded by callback_mutex_. Default off
    // (pct 0, empty script) => effective_payout_script always returns the miner.
    double                      node_owner_fee_pct_{0.0};
    std::vector<unsigned char>  node_owner_script_;

    // Merged-mining manager (embedded NMC etc.); non-owning, set by
    // main_btc.cpp. null => no merged chains configured.
    c2pool::merged::MergedMiningManager* mm_manager_ = nullptr;

    // Template cache (filled lazily; invalidated when work_generation_ bumps)
    // Stage 4c populates these.
    mutable std::mutex          template_mutex_;
    // H5 tx_data memo (single slot, guarded by template_mutex_): the per-job
    // tx-hex vector and a fingerprint over its merkle leaf set, so repeat
    // build_connection_coinbase calls against an unchanged tx set reuse the
    // shared_ptr instead of re-serializing the mempool. See tx_data_memo.hpp.
    mutable uint256                                     tx_data_fp_;
    mutable std::shared_ptr<std::vector<std::string>>   tx_data_memo_;
    // The template the job merkle check last ran on and its verdict (guarded
    // by template_mutex_): one check per template, not one per job.
    mutable std::weak_ptr<const btc::coin::rpc::WorkData> merkle_checked_wd_;
    mutable bool                                         merkle_checked_ok_{false};

    // Full work-template cache (heap opt). TemplateBuilder::build_template
    // (mempool walk + merkle + tx serialization) is the dominant per-notify
    // allocation. Reuse its result while neither the chain tip
    // (work_generation_) nor the mempool tx set (Mempool::epoch()) changed.
    // curtime is re-stamped fresh by callers, so this is value-invariant.
    mutable std::shared_ptr<const btc::coin::rpc::WorkData> template_cache_;
    mutable uint64_t template_cache_gen_{~0ull};
    mutable uint64_t template_cache_epoch_{~0ull};
    // The coinbase's room in the block. The template leaves the selected
    // transactions MAX_BLOCK_WEIGHT / MAX_BLOCK_SIGOPS_COST less the largest
    // coinbase built in this work generation or the one before (its weight
    // and legacy sigops, plus a margin; at least
    // TemplateBuilder::COINBASE_RESERVE / Core's 400), and each job checks
    // that its own block fits (build_connection_coinbase): a coinbase larger
    // than the mark raises it and the job is built again on a template with
    // the room; one that still does not fit gets no job (counted:
    // jobs_refused_oversize). The marks move on with the work generation, so
    // after the payout set shrinks the room shrinks within two generations.
    // The reserves are part of the cache key. The weight margin covers a
    // coinbase that outgrows the mark by a few outputs (a payee joining the
    // PPLNS window between two jobs) without a rebuild.
    static constexpr uint32_t kCoinbaseWeightMargin = 2000;  // WU
    static constexpr uint32_t kCoinbaseSigopMargin  = 4;     // legacy sigops
    mutable std::atomic<uint32_t> coinbase_weight_mark_{0};    // this generation
    mutable std::atomic<uint32_t> coinbase_sigops_mark_{0};
    mutable std::atomic<uint32_t> coinbase_weight_prev_{0};    // the generation before
    mutable std::atomic<uint32_t> coinbase_sigops_prev_{0};
    mutable uint64_t              coinbase_mark_gen_{0};        // under template_mutex_
    mutable std::atomic<uint64_t> jobs_refused_oversize_{0};
    mutable std::atomic<uint64_t> jobs_refused_unmeasured_{0};
    mutable std::atomic<uint64_t> last_job_block_weight_{0};
    mutable std::atomic<uint64_t> submits_refused_extranonce_{0};
    mutable std::atomic<uint64_t> jobs_refused_merkle_{0};
    mutable std::atomic<uint64_t> jobs_held_output_sum_{0};
    mutable std::atomic<uint64_t> won_blocks_merkle_mismatch_{0};
    // Rate limits on the refusal logs (steady-clock seconds of the last line;
    // kNeverLogged: none yet).
    static constexpr int64_t kNeverLogged = INT64_MIN;
    mutable std::atomic<int64_t> oversize_log_at_{kNeverLogged};
    mutable std::atomic<int64_t> rebuild_log_at_{kNeverLogged};
    mutable std::atomic<int64_t> extranonce_log_at_{kNeverLogged};
    mutable std::atomic<int64_t> merkle_log_at_{kNeverLogged};
    mutable std::atomic<int64_t> output_sum_log_at_{kNeverLogged};
    // The block a job makes (build_connection_coinbase_once): whether it fits
    // and, when it does not, what it measured.
    struct JobFit {
        bool     fits{true};
        bool     measured{true};   // every template tx carried its weight and sigops
        uint64_t block_weight{0};
        int64_t  block_sigops{0};
        uint64_t coinbase_weight{0};
        uint32_t coinbase_sigops{0};
        // The coinbase room the job's template was built with.
        uint32_t template_reserve_w{0};
        int64_t  template_reserve_s{0};
    };
    mutable uint32_t template_cache_reserve_w_{0};
    mutable int64_t  template_cache_reserve_s_{0};
    uint32_t coinbase_weight_reserve() const;
    int64_t  coinbase_sigop_reserve() const;
    core::stratum::CoinbaseResult build_connection_coinbase_once(
        const uint256& prev_share_hash,
        const std::string& extranonce1_hex,
        const std::vector<unsigned char>& payout_script,
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs,
        JobFit& fit) const;
    // Build-or-reuse the cached template under template_mutex_.
    // With reserve_w / reserve_s: the coinbase room it was built with.
    std::shared_ptr<const btc::coin::rpc::WorkData> cached_template(uint32_t* reserve_w = nullptr,
                                                                    int64_t* reserve_s = nullptr) const;

    // Fold the stratum merkle branches from an ALREADY-snapshotted template.
    // build_connection_coinbase uses this overload with the single `wd` it
    // read once, so the OP_RETURN ref_hash, the coinbase body, and the frozen
    // branches all come from the same template snapshot (no second
    // cached_template() read that a tip roll could desync). The no-arg public
    // override delegates here with cached_template().
    std::vector<std::string> get_stratum_merkle_branches(
        const std::shared_ptr<const btc::coin::rpc::WorkData>& wd) const;
};

}  // namespace btc::stratum