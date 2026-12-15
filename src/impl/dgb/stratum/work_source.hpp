// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#include <limits>

// dgb::stratum::DGBWorkSource — concrete `core::stratum::IWorkSource`
// implementation for c2pool-dgb (DigiByte Scrypt-only, V36).
//
// Responsibility: bridge the coin-agnostic `core::StratumServer` (TCP,
// JSON-RPC, sessions, vardiff, rate monitor) to DGB-specific work
// generation + share validation. Produces stratum jobs from the local
// header chain + mempool via `dgb::coin::TemplateBuilder` (Scrypt
// templates), validates submitted shares with **Scrypt** PoW (NOT
// SHA256d — DGB-Scrypt is the only algo this V36 binary mines; the other
// four DGB algos are accept-by-continuity / V37), and dispatches
// mainnet-hit blocks to the dual-path won-block broadcaster wired in
// main_dgb.cpp (coin/block_broadcast.hpp: P2P relay primary + submitblock
// RPC fallback — rpc.cpp:387 submit_block_hex, already real, NOT a stub).
//
// Lifetime: holds non-owning references to `HeaderChain` and `Mempool`
// — main_dgb.cpp owns those for the process lifetime, DGBWorkSource is
// constructed after them and destroyed before. The submit-block callback
// captures whatever upstream state it needs (typically a coin_node ref +
// the won-block dispatcher from PRs #166/#167).
//
// Threading: `core::StratumServer` runs on its own io_context; methods
// here may be invoked from any thread serviced by it. Internal
// synchronisation:
//   - `work_generation_`, `share_bits_`, `share_max_bits_` are atomics
//   - `workers_` is guarded by `workers_mutex_`
//   - the template cache is guarded by `template_mutex_`
//   - `mempool_` has its own internal locking; `chain_` has none and is read
//     on the io thread only (the mempool body's build gets its block from
//     mempool_body_tip, read there)
//
// What's deliberately MVP-incomplete in this commit (Stage 4a skeleton —
// mirrors btc::stratum::BTCWorkSource's own 4a landing @541c735f):
//   - All work-generation / submit methods return defaults or empty
//     results. Subsequent sub-stages (4b/4c/4d) implement the read-only
//     getters, the Scrypt work assembly, and the share-validation hot path.
//   - No vardiff feedback loop yet — `update_stratum_worker` records but
//     doesn't yet drive set_difficulty back to sessions.
// The skeleton is intentionally non-functional but compiles, instantiates,
// and lets us validate the StratumServer wiring in main_dgb.cpp end-to-end
// (the next stacked slice) before implementing the substantive logic.

#include <core/stratum_work_source.hpp>
#include <core/uint256.hpp>
#include <core/pow.hpp>       // core::SubsidyFunc — embedded coinbasevalue SSOT feed
#include <impl/dgb/coin/job_tx_set.hpp>
#include <impl/dgb/coin/mempool_body.hpp>         // MempoolCoinLookup, MempoolTxEligibleFn
#include <impl/dgb/coin/connection_coinbase.hpp>  // ConnCoinbasePplnsInputs (PPLNS->coinbase SSOT)
#include <impl/dgb/stale_report.hpp>              // mint::NewWorkState (the DOA rule, #2250)

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <memory>
#include <span>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

// Forward declarations — heavy headers live in the .cpp. Note the split
// namespaces: HeaderChain lives in c2pool::dgb (header_chain.hpp), Mempool
// in dgb::coin (mempool.hpp).
namespace c2pool::dgb {
class HeaderChain;
}  // namespace c2pool::dgb
namespace dgb::coin {
class Mempool;
struct u256;
}  // namespace dgb::coin
namespace c2pool::merged {
class MergedMiningManager;
}  // namespace c2pool::merged

namespace dgb::stratum {

class DGBWorkSource : public core::stratum::IWorkSource
{
public:
    /// Callback invoked when `mining_submit` validates a submission whose
    /// **Scrypt** PoW meets DGB mainnet difficulty. main_dgb.cpp wires this
    /// to the dual-path won-block broadcaster (coin/block_broadcast.hpp):
    /// P2P relay primary + submitblock RPC fallback. Raw-bytes form keeps
    /// DGBWorkSource decoupled from the BlockType serialization details.
    /// Returns true iff the won block reached at least one network sink
    /// (P2P relay or submitblock RPC fallback). A false return means it
    /// reached NEITHER and the won-block path must log a loud error
    /// (no silent drop — the dual-path broadcaster gate on #82).
    using SubmitBlockFn = std::function<bool(const std::vector<unsigned char>& block_bytes,
                                             uint32_t height)>;

    /// Inputs the worker->mint sharechain-accept path hands to the run-loop:
    /// the assembled fields of a submission whose **Scrypt** PoW met the SHARE
    /// target (but NOT the full block target). Raw-bytes form (header +
    /// coinbase) keeps DGBWorkSource decoupled from the share/BlockType
    /// serialization details, exactly like SubmitBlockFn -- main_dgb.cpp parses
    /// these into create_local_share()'s arguments.
    struct MintShareInputs {
        std::vector<unsigned char> header_bytes;    ///< 80-byte reconstructed block header
        std::vector<unsigned char> coinbase_bytes;  ///< p2pool coinbase scriptSig (BIP34 height + marker)
        uint64_t                   subsidy = 0;      ///< coinbasevalue (block reward)
        uint256                    prev_share;       ///< current sharechain tip = the new share's parent
        std::vector<uint256>       merkle_branches;  ///< coinbase txid -> merkle root branches
        std::vector<unsigned char> payout_script;    ///< finder's scriptPubKey
        bool                       segwit_active = false;
        /// #884: {mint, vote} version pair frozen into the job at template time
        /// (JobSnapshot::frozen_ref). The mint stamps these -- it never re-asks
        /// the AutoRatchet, so the share matches the coinbase the miner hashed.
        int64_t                    share_version = 36;
        uint64_t                   desired_version = 36;
        /// The coinbase the miner hashed (coinb1||en1||en2||coinb2): the share's
        /// header and hash_link are built from it, so the share is the work the
        /// miner did (the extranonce lives in its OP_RETURN nonce slot).
        std::vector<unsigned char> actual_coinbase;
        /// The share fields the job's ref_hash commits to (JobSnapshot::
        /// frozen_ref, from the producer); stamped by the mint when has_frozen.
        bool                       has_frozen = false;
        uint32_t                   frozen_absheight = 0;
        uint128                    frozen_abswork;
        uint256                    frozen_far_share_hash;
        uint32_t                   frozen_max_bits = 0;
        uint32_t                   frozen_bits = 0;
        uint32_t                   frozen_timestamp = 0;
        uint256                    frozen_merged_payout_hash;
        /// The merged-chain scripts the job's coinbase committed to (V36
        /// merged_addresses, in the producer's order), after the node-fee rule
        /// (effective_merged_addrs): the share carries exactly these.
        std::vector<std::pair<uint32_t, std::vector<unsigned char>>> merged_addrs;
        /// The share's donation when its job set one (a split job,
        /// JobSnapshot::share_donation); none: the node's own (--give-author).
        std::optional<uint16_t>    donation;
        /// The job's transactions (none: coinbase-only): their wtxid merkle
        /// root (segwit_data, under the P2Pool witness commitment), the
        /// share's merkle_link branch over their data hashes, and their bytes
        /// (hex, with witness) for the block.
        uint256                    witness_root;
        std::vector<uint256>       share_merkle_branch;
        std::shared_ptr<const std::vector<std::string>> tx_data;
        /// The solve also meets the block target (the won-block arm).
        bool                       won_block = false;
        /// #2250: the stale_info byte the job's ref_hash committed to
        /// (JobSnapshot::frozen_ref.stale_info: 0 none, 253 orphan, 254 doa);
        /// the share carries it.
        uint8_t                    stale_info = 0;
        /// #2250: the solve came after new work (mint::solve_is_doa: the best
        /// share, the DGB block or the DOGE commitment is not the job's); the
        /// node's stale ledger counts the share dead on arrival.
        bool                       solve_doa = false;
    };

    /// Callback invoked when `mining_submit` validates a submission whose
    /// **Scrypt** PoW meets the SHARE target but NOT the full block target --
    /// the worker->mint sharechain-accept branch (the mining_submit classify
    /// step "pow_hash <= share target -> record share in tracker"). main_dgb.cpp
    /// binds this to mint_local_share_with_ratchet (run_loop_mint.hpp, #294)
    /// -> create_local_share: the WorkSource hands out the found-share fields,
    /// the run-loop asks the AutoRatchet for the {mint, vote} version pair and
    /// inserts the share. Returns the minted share hash (NULL uint256 on
    /// failure). Parallel to SubmitBlockFn but for the share-difficulty (not
    /// block-difficulty) outcome -- the two non-reject classes of mining_submit.
    using MintShareFn =
        std::function<uint256(const MintShareInputs&)>;

    DGBWorkSource(c2pool::dgb::HeaderChain&     chain,
                  dgb::coin::Mempool&           mempool,
                  bool                          is_testnet,
                  SubmitBlockFn                 submit_fn,
                  core::SubsidyFunc             subsidy_func,
                  core::stratum::StratumConfig  config = {});
    ~DGBWorkSource() override;

    DGBWorkSource(const DGBWorkSource&)            = delete;
    DGBWorkSource& operator=(const DGBWorkSource&) = delete;

    // ── IWorkSource: config + read-only state ────────────────────────────
    const core::stratum::StratumConfig& get_stratum_config() const override;
    std::function<uint256()>            get_best_share_hash_fn() const override;
    std::string                         get_current_gbt_prevhash() const override;
    uint64_t                            get_work_generation() const override;
    bool                                has_merged_chain(uint32_t chain_id) const override;
    // A DGB P2SH payout's auto-derived DOGE entry is dropped (its DOGE share
    // takes the operator's P2SH split); see work_source.cpp. A job with no
    // payout (an empty login, the job sent before the login) arrives as case
    // 4 from the core when the login named a legacy DOGE address itself
    // (case4_from_login_given), else is the node's --redistribute policy's
    // (a dgb1 P2WSH/P2TR login is refused at authorize; a job built for one
    // keeps its payout and is held, never redirected): split (set_split_owner) pays the node owner,
    // its shares carrying core::kSplitShareDonation (returned: PPLNS gives
    // the owner and the donation half of their weight each); another policy
    // (set_fallback_payout_fn: pplns, fee, boost, donate) picks the payout,
    // at the node's donation. Decided when the job is built, so the share
    // minted from it carries the payout and donation its coinbase committed
    // to.
    std::optional<uint16_t> decide_job_payout(
        std::vector<unsigned char>& payout_script,
        std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged) const override;

    /// --redistribute split: the node owner's DGB script (P2PKH / P2SH) the
    /// jobs with no payout pay. Empty: off.
    void set_split_owner(std::vector<unsigned char> script);
    /// Whether a --redistribute policy pays the jobs with no payout (split,
    /// or a fallback picker).
    bool payout_policy_bound() const;

    // An empty login with no --redistribute policy bound (with one, its work
    // is the policy's), or a DGB address no share carries (P2WSH, P2TR:
    // whatever the policy, never redirected): refused at authorize, with the
    // reason.
    std::string                         authorize_refusal(const std::string& username) const override;

    // ── IWorkSource: per-connection bookkeeping ──────────────────────────
    void register_stratum_worker(const std::string& session_id,
                                 const core::stratum::WorkerInfo& info) override;
    void unregister_stratum_worker(const std::string& session_id) override;
    /// A copy of the registered stratum workers (the dashboard's
    /// set_stratum_workers_fn).
    std::map<std::string, core::stratum::WorkerInfo> snapshot_stratum_workers() const
    {
        std::lock_guard<std::mutex> lk(workers_mutex_);
        return workers_;
    }
    void update_stratum_worker(const std::string& session_id,
                               double hashrate, double dead_hashrate, double difficulty,
                               uint64_t accepted, uint64_t rejected, uint64_t stale) override;
    /// A submit's round-trip time for a registered session (the dashboard's
    /// worker RTT); an unregistered session's is dropped.
    void update_stratum_worker_rtt(const std::string& session_id, double rtt_ms) override;

    // ── IWorkSource: work generation ─────────────────────────────────────
    nlohmann::json                       get_current_work_template() const override;
    std::vector<std::string>             get_stratum_merkle_branches() const override;
    std::pair<std::string, std::string>  get_coinbase_parts() const override;
    core::stratum::CoinbaseResult        build_connection_coinbase(
        const uint256& prev_share_hash,
        const std::string& extranonce1_hex,
        const std::vector<unsigned char>& payout_script,
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs) const override;
    // The same, for a connection's login key: the job's share target is
    // sized by that login's local hash rate (set_local_rate_fn).
    // `share_donation`: decide_job_payout's for the job (a split job), the
    // donation its ref_hash commits to; none: the node's own (--give-author).
    // `desired_share_difficulty` (the login's "/N"): the job asks for
    // difficulty_to_target(N) in place of the per-login cap, as python's
    // get_work does, clipped into the chain's band.
    core::stratum::CoinbaseResult        build_connection_coinbase_for(
        const core::stratum::PayoutKey& login_key,
        const uint256& prev_share_hash,
        const std::string& extranonce1_hex,
        const std::vector<unsigned char>& payout_script,
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs,
        const std::optional<uint16_t>& share_donation = std::nullopt,
        const std::optional<double>& desired_share_difficulty = std::nullopt) const override;

    /// The local hash rate (attempts/s) of a login key, from the stratum
    /// server's per-address rates (main_dgb: get_local_addr_rates); unset or
    /// unknown: 0.
    using LocalRateFn = std::function<double(const core::stratum::PayoutKey&)>;
    void set_local_rate_fn(LocalRateFn fn);

    /// A new session's start difficulty (dgb_start_difficulty, as the python
    /// DGB network): node rate / 10 per second, else 3000x the dust target of
    /// the current template. The node rate is set_node_rate_fn's (main_dgb:
    /// the stratum server's total pseudoshare rate); unset: 0.
    double start_difficulty(const core::stratum::PayoutKey& login_key) const override;
    void set_node_rate_fn(std::function<double()> fn);

    // ── IWorkSource: share submission ────────────────────────────────────
    nlohmann::json mining_submit(
        const std::string& username, const std::string& job_id,
        const std::string& extranonce1, const std::string& extranonce2,
        const std::string& ntime, const std::string& nonce,
        const std::string& request_id,
        const std::map<uint32_t, std::vector<unsigned char>>& merged_addresses,
        const core::stratum::JobSnapshot* job) override;

    /// The merged (DOGE) check of an accepted submission the stratum session
    /// does not hand to mining_submit (not a pool share, not a block) and
    /// whose difficulty is at or above merged_check_difficulty(): the merged
    /// manager's check_difficulty() while it has a chain, else 0.
    /// check_merged_submission builds the submission's header, coinbase and
    /// scrypt as mining_submit does and runs mining_submit's merged submit
    /// only: no share is minted and no DGB block is sent.
    double merged_check_difficulty() const override;
    void check_merged_submission(
        const std::string& username,
        const std::string& extranonce1, const std::string& extranonce2,
        const std::string& ntime, const std::string& nonce,
        const core::stratum::JobSnapshot* job) override;

    /// Per-coin PoW-hash difficulty for a pseudoshare. DGB-Scrypt =
    /// scrypt_1024_1_1_256 over the reconstructed 80-byte header. Stage
    /// 4b/4c implements the assembly + scrypt call; the 4a skeleton
    /// returns 0.0 (the documented parse-error / not-yet default).
    double compute_share_difficulty(
        const std::string& coinb1, const std::string& coinb2,
        const std::string& extranonce1, const std::string& extranonce2,
        const std::string& ntime, const std::string& nonce,
        uint32_t version, const std::string& prevhash_hex,
        const std::string& nbits_hex,
        const std::vector<std::string>& merkle_branches) const override;

    /// The same, handing back the 80-byte header and its scrypt digest, which
    /// the stratum session passes to mining_submit (JobSnapshot::gate_pow).
    double compute_share_difficulty_pow(
        const std::string& coinb1, const std::string& coinb2,
        const std::string& extranonce1, const std::string& extranonce2,
        const std::string& ntime, const std::string& nonce,
        uint32_t version, const std::string& prevhash_hex,
        const std::string& nbits_hex,
        const std::vector<std::string>& merkle_branches,
        core::stratum::SharePow& pow) const override;

    /// Scrypt computations over a block header by compute_share_difficulty and
    /// mining_submit, since process start: the KAT seam that counts the submit
    /// path's hashes.
    static uint64_t header_scrypt_count();

    // ── IWorkSource: atomic state ────────────────────────────────────────
    uint32_t get_share_bits() const override     { return share_bits_.load(); }
    uint32_t get_share_max_bits() const override { return share_max_bits_.load(); }

    // ── DGB-specific control surface (called from main_dgb.cpp) ──────────

    /// Increment work_generation. Called when the DGB tip moves (new
    /// headers) or when the sharechain tip moves. Triggers stratum sessions
    /// to re-push work on their next heartbeat.
    void bump_work_generation() { work_generation_.fetch_add(1, std::memory_order_relaxed); }

    /// Set the current share-target bits (compact-target encoding).
    /// `max_bits` is the easiest the share target can be. Both atomically
    /// visible to stratum sessions.
    void set_share_target(uint32_t bits, uint32_t max_bits)
    {
        share_bits_.store(bits, std::memory_order_relaxed);
        share_max_bits_.store(max_bits, std::memory_order_relaxed);
    }

    /// Wire the share-tracker accessor that returns the current best-share
    /// hash. Called once at startup from main_dgb.cpp after ShareTracker
    /// is constructed.
    void set_best_share_hash_fn(std::function<uint256()> fn);

    /// Wire the worker->mint sharechain-accept dispatch. Called once at startup
    /// from main_dgb.cpp, bound to mint_local_share_with_ratchet (#294) ->
    /// create_local_share. Empty until wired (mirrors set_best_share_hash_fn);
    /// while empty, try_mint_share() no-ops with a loud log rather than
    /// silently dropping an accepted share.
    void set_mint_share_fn(MintShareFn fn);

    /// Optional node-local fallback payout selector (Redistribute V2, #307):
    /// the --redistribute policy's pick (pplns, fee, boost, donate; no pick:
    /// the donation) for an empty-login job, made when the job is built
    /// (decide_job_payout); an empty script: none now, the job held. Empty
    /// until bound. Consensus-safe: chooses only this node's own stamp.
    using FallbackPayoutFn = std::function<std::vector<unsigned char>()>;
    void set_fallback_payout_fn(FallbackPayoutFn fn);

    /// Producer seam for the per-connection coinbase (Phase B live-wire).
    /// Given the share-chain tip a miner builds ON TOP OF, plus this session's
    /// extranonce1 and resolved payout/merged scripts, returns the fully
    /// populated PPLNS inputs (weight map sourced from the ShareTracker, ref_hash,
    /// subsidy, donation script). Bound once at startup in main_dgb.cpp where the
    /// ShareTracker + CoinParams are in scope; the tracker walk lives THERE so no
    /// sharechain logic leaks into the work source. While UNBOUND,
    /// build_connection_coinbase() returns an empty result (byte-identical to the
    /// pre-wire stub -- no behavior change until the producer is bound). Returning
    /// std::nullopt (e.g. tip not yet known) also yields an empty, safe job. The
    /// emitted coinbase is byte-identical to the verifier's
    /// generate_share_transaction() BY CONSTRUCTION: both delegate to the single
    /// compute_pplns_payout_split() SSOT via build_connection_coinbase_from_pplns.
    /// `aux_mm_scriptsig`: the tagged DOGE merged-mining commitment
    /// ([0x2c][44 B]) the producer appends to the coinbase scriptSig BEFORE it
    /// builds the ref preimage and the coinbase; empty when merged mining is
    /// off or has no commitment yet.
    /// `block`: the block the job is built for, read from ONE template (the
    /// one whose header the job carries, CoinbaseResult::snapshot.has_header):
    /// its height (the coinbase's BIP34 height), its bits (the share's header
    /// bits, so the PPLNS walk's block target, p2pool generate_transaction's
    /// block_target) and the value its coinbase may claim.
    /// `local_hash_rate`: the login's local hash rate (attempts/s; 0 unknown),
    /// which sizes the job's share target; `share_difficulty`: the login's
    /// "/N", which replaces that cap (none: no "/N").
    struct JobBlock {
        uint32_t height = 0;
        uint32_t bits   = 0;
        uint64_t value  = 0;
        /// The block's transactions: the first `tx_count` of the template's
        /// parsed body (none: coinbase-only), after python's inclusion rule
        /// and DigiByte's block limits with this job's coinbase. The
        /// producer's segwit_data and the job's branches and body all come
        /// from these.
        std::shared_ptr<const dgb::coin::TemplateBody> body;
        std::size_t tx_count = 0;
        std::span<const dgb::coin::JobTx> txs() const
        {
            return body ? std::span<const dgb::coin::JobTx>(body->txs.data(), tx_count)
                        : std::span<const dgb::coin::JobTx>{};
        }
        double   local_hash_rate = 0.0;
        std::optional<double> share_difficulty;
        /// The job's share donation (a split job, decide_job_payout); none:
        /// the node's own (--give-author). The ref_hash commits to it.
        std::optional<uint16_t> share_donation;
    };
    using PplnsInputsFn = std::function<std::optional<dgb::coin::ConnCoinbasePplnsInputs>(
        const uint256& prev_share_hash,
        const std::string& extranonce1_hex,
        const std::vector<unsigned char>& payout_script,
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs,
        const std::vector<unsigned char>& aux_mm_scriptsig,
        const JobBlock& block)>;
    void set_pplns_inputs_fn(PplnsInputsFn fn);

    /// External-daemon GBT tip fallback (the fallback V36 mandates PERSIST).
    /// While the embedded HeaderChain is unfed -- tip_hash()==nullopt, which is
    /// the live state of a freshly-stood-up :5025 node whose Scrypt-only header
    /// ingest has not yet populated the chain -- the header walk can supply
    /// NEITHER previousblockhash NOR the authoritative MultiShield-V4 bits (a
    /// Scrypt-only walk cannot reconstruct the 5-algo retarget window == V37).
    /// This seam lets get_current_work_template() AND get_current_gbt_prevhash()
    /// source BOTH from the external digibyted getblocktemplate. Bound in
    /// main_dgb.cpp to a lambda over NodeRPC::getblocktemplate -- the RPC
    /// transport stays OUT of stratum/, mirroring set_pplns_inputs_fn and dash's
    /// dashd_fallback closure (#726). Returns nullopt when the seam is unbound,
    /// no digibyted creds are armed, or the RPC call fails -- both fields then
    /// stay a truthful ABSENCE exactly as before (never a fabricated tip/bits).
    /// Consumed ONLY when the embedded chain serves no tip (none, behind, or one
    /// appended unchecked: HeaderChain::template_tip_hash); a verified embedded
    /// tip always wins (single truthful source, never a prevhash/bits height split).
    struct GbtTip {
        std::string previousblockhash;  ///< GBT big-endian display hex (u256_be_display_hex convention)
        std::string bits;               ///< GBT nBits compact hex, daemon-authoritative
        uint32_t    height = 0;         ///< GBT height (the next block's); 0 = unknown: no work
        /// digibyted's block body: GBT transactions[] ({data, txid, hash,
        /// fee}, in template order) and coinbasevalue (none: the subsidy at
        /// `height` and no transactions).
        nlohmann::json              transactions = nlohmann::json::array();
        std::optional<uint64_t>     coinbasevalue;
        /// `transactions` parsed once (publish_gbt / the fallback's cache):
        /// every job built on this template shares it.
        std::shared_ptr<const dgb::coin::TemplateBody> parsed;
    };
    using GbtTipFn = std::function<std::optional<GbtTip>()>;
    void set_gbt_tip_fn(GbtTipFn fn);
    /// digibyted's template published by the GBT poller (its own thread and
    /// connection, coin::GbtPoller), stamped now. Once a poller is bound
    /// (set_gbt_poller_bound), the GBT fallback reads only this, never
    /// waiting on digibyted, and an embedded header whose prevhash and height
    /// it matches takes its body. A published value counts while at most
    /// kGbtBodyFreshSec old.
    void publish_gbt(const GbtTip& tip);
    void set_gbt_poller_bound(bool on) { gbt_poller_bound_.store(on); }
    static constexpr int64_t kGbtBodyFreshSec = 4;   // two 2 s poll periods
    /// Published template changes that move the work (the work generation):
    /// another block (prevhash, height, bits) at once; another body (the
    /// transaction set or coinbasevalue) at most once per kGbtTxRefreshSec
    /// (python's work refresh, about every 15 s).
    static constexpr int64_t kGbtTxRefreshSec = 15;
    /// digibyted's fresh template on the chain's tip (the same prevhash) at
    /// another height: digibyted's height at once, with that template's body
    /// (the next height is the parent's; this node's derivation differs),
    /// logged as an error and counted, whatever the direction.
    /// digibyted's fresh template for another parent than the embedded
    /// chain's tip (another prevhash) for kGbtDisagreeSec on end:
    ///  - digibyted behind (its height below the chain's next height, or its
    ///    prevhash a retained header below the chain's tip): the chain's tip;
    ///  - the chain behind (digibyted's height above, its prevhash not
    ///    below the tip), or competing tips (the same height, another
    ///    prevhash): digibyted's template (its prevhash, bits, height and
    ///    body), until they agree again or no fresh template is published.
    /// The same block with other bits: digibyted's bits at once, logged with
    /// both values and counted (gbt_cross_stats). Each change logged once.
    static constexpr int64_t kGbtDisagreeSec = 6;    // three 2 s poll periods
    struct GbtCrossStats {
        std::string state = "agree";   // agree | no_template | embedded_behind | digibyted_behind | competing_tips | heights_disagree
        uint64_t    bits_mismatches = 0;          // blocks served with digibyted's other bits
        uint32_t    last_mismatch_height = 0;
        std::string last_embedded_bits;
        std::string last_digibyted_bits;
        uint64_t    height_mismatches = 0;        // parents served at digibyted's other height
        uint64_t    bits_mismatch_episodes = 0;   // mismatch episodes (each logged once as an error)
        uint64_t    height_mismatch_episodes = 0;
        std::string last_height_parent;
        uint32_t    last_height_embedded = 0;     // the header chain's next height
        uint32_t    last_height_digibyted = 0;
    };
    GbtCrossStats gbt_cross_stats() const;
    /// The GBT cache's clock (seconds), a test seam; unset: std::time.
    void set_gbt_clock(std::function<int64_t()> fn)
    {
        std::lock_guard<std::mutex> lk(gbt_tip_mutex_);
        gbt_clock_ = std::move(fn);
    }

    /// Work is served from the embedded header chain only while its tip is
    /// recent: its median time past at most `sec` old (0, the default: not
    /// checked). Otherwise (header sync, or a tip that stopped moving) the
    /// GBT fallback's template is served when bound, else no work: the
    /// embedded template would be for an old height and prevhash.
    void set_tip_recent_sec(uint32_t sec) { tip_recent_sec_.store(sec); }
    /// The tip-age clock (seconds), a test seam; unset: std::time.
    void set_tip_clock(std::function<int64_t()> fn)
    {
        std::lock_guard<std::mutex> lk(tip_clock_mutex_);
        tip_clock_ = std::move(fn);
    }

    /// True when work comes from the embedded header chain: it has a tip and
    /// that tip is recent (set_tip_recent_sec); false: digibyted's GBT
    /// template, or none. The one source choice of the template, the prevhash
    /// getter and the work gate.
    bool embedded_chain_serves() const;

    /// Whether a template can be served now: the embedded chain serves, or
    /// digibyted's GBT answers with a height (through the GBT cache, so at
    /// most one getblocktemplate per TTL). The work gate's digibyted contact.
    bool template_servable() const;

    /// The stratum work gate (stratum_work_gate.hpp): a non-empty reason holds
    /// all work (no template, so no job) and refuses mining.authorize with it;
    /// empty serves work. Logged once per change.
    void set_work_hold(const std::string& reason);
    std::string work_hold() const;

    /// The last template this source served (display only: the dashboard's
    /// block value, network difficulty and height). A plain read: it never
    /// builds a template or reaches digibyted.
    struct TemplateSummary {
        uint32_t height = 0;
        uint32_t bits = 0;
        uint64_t coinbase_value = 0;
        /// The published mempool body for this block (prevhash and height):
        /// its candidates the announce quorum refused; 0 when none is.
        uint64_t quorum_refused = 0;
    };
    std::optional<TemplateSummary> last_template_summary() const;

    // ── The job body from the embedded mempool (serve_mempool_txs) ──────
    // A body is selected (coin::select_mempool_body) by build_mempool_body
    // on the publisher's thread (MempoolBodyPublisher), never on the stratum
    // io thread, for the block mempool_body_tip read on the io thread (the
    // header chain is read there only), and published immutable, keyed by
    // that block (the header chain's tip and the height after it) and the
    // UTXO view's best block it was priced against. A template whose header no fresh, agreeing
    // digibyted template serves takes it when serve is on, the published body
    // is for the template's prevhash and height, the view is at that prevhash
    // (its best block, and its height one below the template's), and every
    // transaction carries its fee; else no transactions (the subsidy alone).

    /// The UTXO view's best block and its height (UTXOViewCache::get_best).
    using ViewTipFn = std::function<std::pair<uint256, uint32_t>()>;
    /// Serve the mempool body in jobs; default off (no body is built).
    void set_serve_mempool_txs(bool on) { serve_mempool_txs_.store(on); }
    bool serve_mempool_txs() const { return serve_mempool_txs_.load(); }
    /// The view-at-tip seam (main_dgb: the UTXO view's get_best); unset: no
    /// body.
    void set_view_tip_fn(ViewTipFn fn);
    /// The coins the body's inputs spend (main_dgb: view_coin_lookup over the
    /// UTXO view); unset: no body.
    void set_mempool_coin_lookup(dgb::coin::MempoolCoinLookup fn);
    /// Check (e2) of the selector, the announce quorum, asked the wtxid of
    /// the pool's copy of each tx. Unset or empty: every tx is refused
    /// ("not-quorum").
    void set_mempool_tx_eligible(dgb::coin::MempoolTxEligibleFn fn);
    /// Witness transactions may enter the body (segwit active); default
    /// false. A job whose coinbase carries no witness commitment keeps only
    /// the transactions before the first witness one (fitting_prefix).
    void set_mempool_allow_witness(bool on) { mempool_allow_witness_.store(on); }
    /// main_dgb asks MempoolBodyPublisher for a body this often (seconds),
    /// and on each block the UTXO view connects.
    static constexpr int64_t kMempoolBodyRefreshSec = 15;

    /// The block a mempool body is built for: the header chain's tip, the
    /// height after it, and the tip's median time past (the lock-time cutoff).
    struct MempoolBodyTip {
        std::string prev;      // lowercase display hex
        uint32_t    height = 0;
        int64_t     mtp = 0;
    };
    /// Read on the header chain's thread (the io thread); none without a tip.
    std::optional<MempoolBodyTip> mempool_body_tip() const;

    /// A published mempool body.
    struct MempoolBodyView {
        std::string prev;      // the header chain tip it extends (lowercase display hex)
        uint32_t    height = 0;   // the block's height (that tip's + 1)
        uint256     view_best;    // the UTXO view's best block it was priced against
        std::shared_ptr<const dgb::coin::TemplateBody> body;   // block order; never null
        nlohmann::json transactions = nlohmann::json::array();  // the body as GBT transactions[]
        uint64_t    total_fees = 0;      // Σ JobTx.fee over the body
        uint64_t    quorum_refused = 0;  // candidates refused "not-quorum"
        std::size_t excluded = 0;        // pool entries left out, any reason
        std::string reason;    // empty: selected; "view-not-at-tip": no selection
    };
    /// Select a body for `tip` on the CALLING thread and publish it
    /// (publish_mempool_body); it reads no header chain. Nothing when serve
    /// is off or a seam is unset. True when the work generation moved.
    bool build_mempool_body(const MempoolBodyTip& tip);
    /// The published body (none before the first build).
    std::shared_ptr<const MempoolBodyView> published_mempool_body() const;
    /// Counts since start.
    struct MempoolBodyCounters {
        uint64_t builds = 0;             // build_mempool_body selections run
        uint64_t published = 0;          // published bodies that moved the work
        uint64_t view_not_at_tip = 0;    // builds and templates with the view not at the tip
        uint64_t fees_unknown = 0;       // templates whose body held a tx without a fee
    };
    MempoolBodyCounters mempool_body_counters() const;

    /// Dispatch one share-difficulty submission to the bound mint callback.
    /// The stage-4d mining_submit classify branch calls this on the
    /// "pow_hash <= share target" outcome. Returns the minted share hash, or a
    /// NULL uint256 when no mint callback is wired (logged, never crashes) or
    /// when the callback itself returns null. Thread-safe: copies the callback
    /// under lock before invoking so a concurrent set_mint_share_fn() cannot
    /// tear it out mid-call.
    uint256 try_mint_share(const MintShareInputs& in) const;

    /// Embedded-path coinbasevalue for the template builder (Stage 4c).
    /// Routes through dgb::coin::resolve_coinbase_value: when the external
    /// digibyted GBT supplied a coinbasevalue it is returned verbatim (the
    /// external-daemon fallback that MUST PERSIST); otherwise the value is
    /// derived locally as subsidy_func(height) + total_fees from the DGB
    /// oracle decay schedule. First PRODUCTION invocation site of
    /// CoinParams::subsidy_func (SSOT guarded by test_dgb_coinbase_value).
    uint64_t coinbase_value(uint32_t height, uint64_t total_fees,
                            std::optional<uint64_t> gbt_coinbasevalue) const;

    /// Embedded DGB-as-DOGE-parent merged-mining manager hook (--merged DOGE).
    /// Mirrors btc::stratum::BTCWorkSource::set_merged_mining_manager (the
    /// live-proven BTC->NMC parent lane). Bound in main_dgb.cpp when a --merged
    /// DOGE spec arms the embedded aux backend; otherwise stays null and every
    /// merged codepath below is a structural no-op (byte-identical standalone
    /// DGB coinbase). Non-owning: the manager outlives the work source.
    /// When set, build_connection_coinbase() splices the cached 44-byte AuxPoW
    /// commitment into the coinbase scriptSig and mining_submit() relays any aux
    /// (DOGE) block a submitted share solves via try_submit_merged_blocks().
    /// Binds the merged submit (MergedSubmitFn) to the manager's
    /// try_submit_merged_blocks, run while it has chains, the coinbase at
    /// index 0 of the parent merkle tree; null leaves no merged submit. Set
    /// before the first submission.
    void set_merged_mining_manager(c2pool::merged::MergedMiningManager* mm);

    /// The merged (DOGE) submit mining_submit runs once per accepted
    /// submission: the parent header (80 bytes) and coinbase as hex, the job's
    /// merkle branches (hex, internal byte order; the coinbase is leaf 0) and
    /// the parent's scrypt PoW hash.
    using MergedSubmitFn = std::function<void(const std::string& parent_header_hex,
                                              const std::string& parent_coinbase_hex,
                                              const std::vector<std::string>& parent_merkle_branch,
                                              const uint256& parent_hash)>;
    /// Replace the merged submit set_merged_mining_manager binds (a later
    /// set_merged_mining_manager binds it again). A replacement runs for
    /// every accepted submission, with or without a manager. Set before the
    /// first submission.
    void set_merged_submit_fn_for_test(MergedSubmitFn fn) { merged_submit_fn_ = std::move(fn); }

    /// #961: mark this node as running on the DGB regtest network so the payout
    /// money-path validates a miner's address against the REGTEST address set
    /// (testnet base58 bytes + "dgbrt" HRP) instead of mainnet — otherwise a
    /// legitimate --regtest payout address is wrongly rejected as Foreign.
    /// Called from main under --regtest. Address-validation scope only.
    void set_regtest(bool regtest) { is_regtest_ = regtest; }

    /// #961 cross-lane (B4): publish DGB's OWN payout-address acceptance into the
    /// StratumConfig the core StratumServer reads, so the SAME decide_payout_
    /// address() door-reject + no-empty-payout guard LTC runs apply on the DGB
    /// lane — a foreign-unconfigured payout is rejected at the door instead of
    /// redirected/left-empty. Own-coin + a CONFIGURED merged chain (DOGE) stay
    /// accepted, byte-identical. Set once at startup, before the server reads it.
    void set_payout_acceptance(std::vector<uint8_t> p2pkh_versions,
                               std::vector<uint8_t> p2sh_versions,
                               std::vector<std::string> bech32_hrps) {
        config_.payout_p2pkh_versions = std::move(p2pkh_versions);
        config_.payout_p2sh_versions  = std::move(p2sh_versions);
        config_.payout_bech32_hrps    = std::move(bech32_hrps);
    }

    /// The parent coin's (DGB's) P2PKH/P2SH versions on every network, never
    /// claimed by a merged chain when the core stratum server identifies a
    /// login address (StratumConfig::merged_parent_versions; main_dgb binds
    /// dgb::merged_parent_versions(), as main_ltc does for LTC).
    void set_merged_parent_versions(std::vector<uint8_t> versions) {
        config_.merged_parent_versions = std::move(versions);
    }

    /// Node-owner fee (p2pool -f/--fee). Arms the deterministic per-(tip,
    /// connection) payout-identity substitution used by build_connection_coinbase
    /// and mining_submit. pct 0 or empty script => disabled (byte-identical to no
    /// fee). Ported from BTCWorkSource::set_node_owner_fee.
    void set_node_owner_fee(double pct, std::vector<unsigned char> script);

    /// The node owner's merged-chain scripts (chain id -> script), written
    /// into the owner's node-fee shares instead of the miner's merged
    /// addresses. Empty (default): such shares carry no merged address.
    void set_owner_merged_scripts(std::vector<std::pair<uint32_t, std::vector<unsigned char>>> scripts);

private:
    /// Resolve the effective payout script for a job/share: the node owner's
    /// script with probability node_owner_fee_pct_%, else the miner's own
    /// script. Deterministic in its inputs (prev_share_hash + extranonce1 +
    /// miner_script) so job build and submit agree and attempt_verify reproduces
    /// the coinbase byte-for-byte. NOT a coinbase output — a payout-identity
    /// substitution into the share's existing committed pubkey_hash. Ported from
    /// BTCWorkSource::effective_payout_script.
    std::vector<unsigned char> effective_payout_script(
        const std::vector<unsigned char>& miner_script,
        const uint256& prev_share_hash,
        const std::string& extranonce1_hex) const;

    /// The merged addresses a job/share commits to: the miner's, unless the
    /// node fee substituted the owner's payout (effective != miner script),
    /// then the owner's merged scripts (set_owner_merged_scripts; none: no
    /// merged address). A node-fee share therefore never ties the owner's
    /// parent script to a miner's DOGE script (the tracker's per-miner merged
    /// address table would then pay that miner for the owner's other shares).
    std::vector<std::pair<uint32_t, std::vector<unsigned char>>> effective_merged_addrs(
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& miner_merged,
        const std::vector<unsigned char>& miner_script,
        const std::vector<unsigned char>& effective_script) const;

    // External dependencies (non-owning references)
    c2pool::dgb::HeaderChain&   chain_;
    dgb::coin::Mempool&         mempool_;
    const bool                  is_testnet_;
    bool                        is_regtest_ = false;  // #961: --regtest address set

    // Submission dispatch
    SubmitBlockFn               submit_block_fn_;

    // Embedded coinbasevalue SSOT feed (CoinParams::subsidy_func). Drives the
    // template builder's coinbasevalue when no external-daemon GBT value.
    core::SubsidyFunc           subsidy_func_;

    // Config (held by value; const after construction in MVP)
    core::stratum::StratumConfig config_;

    // Atomic state
    std::atomic<uint64_t>       work_generation_{0};
    std::atomic<uint32_t>       share_bits_{0};
    std::atomic<uint32_t>       share_max_bits_{0};

    // Worker registry (per-connection metadata)
    mutable std::mutex          workers_mutex_;
    std::map<std::string, core::stratum::WorkerInfo> workers_;

    // Best-share callback (from ShareTracker)
    mutable std::mutex          best_share_mutex_;
    std::function<uint256()>    best_share_hash_fn_;

    // Worker->mint sharechain-accept callback (to mint_local_share_with_ratchet
    // -> create_local_share, wired in main_dgb.cpp). Empty until set; the
    // mining_submit classify branch no-ops the mint when unbound.
    mutable std::mutex          mint_share_mutex_;
    MintShareFn                 mint_share_fn_;

    // Node-local --redistribute fallback payout selector (#307). Empty until
    // bound in main_dgb; consumed when a job with no payout is built
    // (decide_job_payout).
    mutable std::mutex          fallback_payout_mutex_;
    FallbackPayoutFn            fallback_payout_fn_;
    std::vector<unsigned char>  split_owner_script_;   // --redistribute split (under fallback_payout_mutex_)

    // Node-owner fee (p2pool -f/--fee). Guarded by node_owner_fee_mutex_.
    // Default off (pct 0, empty script) => effective_payout_script returns the
    // miner script, byte-identical to the pre-fee coinbase.
    mutable std::mutex          node_owner_fee_mutex_;
    double                      node_owner_fee_pct_{0.0};
    std::vector<unsigned char>  node_owner_script_;
    std::vector<std::pair<uint32_t, std::vector<unsigned char>>> owner_merged_scripts_;
    // P2SH payout scripts already told about the DOGE split (bounded).
    mutable std::mutex                          p2sh_warned_mutex_;
    // The last inline rebuild of a dirty DOGE payout cache (steady ns).
    mutable std::atomic<int64_t>                last_inline_rebuild_ns_{std::numeric_limits<int64_t>::min() / 2};
    mutable std::set<std::vector<unsigned char>> p2sh_warned_;

    // Per-connection coinbase PPLNS-inputs producer (#327/#330 live-wire).
    // Empty until set_pplns_inputs_fn() bound in main_dgb; while empty the
    // per-connection coinbase path returns an empty job (pre-wire behavior).
    mutable std::mutex          pplns_inputs_mutex_;
    PplnsInputsFn               pplns_inputs_fn_;
    std::atomic<uint32_t>       tip_recent_sec_{0};
    mutable std::mutex          work_hold_mutex_;
    std::string                 work_hold_;      // under work_hold_mutex_
    mutable std::mutex          summary_mutex_;
    mutable std::optional<TemplateSummary> summary_;   // under summary_mutex_
    mutable std::atomic<int>    tip_state_{-1};   // last logged: 1 at tip, 0 behind/held, 2 behind/GBT, 3 unverified tip
    mutable std::mutex          tip_clock_mutex_;
    std::function<int64_t()>    tip_clock_;      // under tip_clock_mutex_
    int64_t tip_age() const;   // seconds since the chain's median time past
    mutable std::mutex          local_rate_mutex_;
    LocalRateFn                 local_rate_fn_;
    std::function<double()>     node_rate_fn_;   // under local_rate_mutex_
    /// The template served now, and its parsed body (none: coinbase-only):
    /// get_current_work_template's choice of header and body. With
    /// `with_tx_json` false the JSON carries no transactions (the job build
    /// reads the parsed body).
    struct TemplateView {
        nlohmann::json tmpl;
        std::shared_ptr<const dgb::coin::TemplateBody> body;
    };
    TemplateView current_template(bool with_tx_json) const;
    /// #2250: the work the node serves now, for the DOA rule of a solve
    /// (mint::solve_is_doa): the best share, the template's previous block,
    /// the DOGE commitment (merged mining on).
    dgb::mint::NewWorkState new_work_state() const;
    /// Parse `tip.transactions` into `tip.parsed` unless already done.
    static void attach_parsed(GbtTip& tip);
    /// The published mempool body when the template for (`prev`, `height`)
    /// may take it (see build_mempool_body); none otherwise. `matched`: the
    /// published body is for that block (whether or not it is served).
    std::shared_ptr<const MempoolBodyView> mempool_body_for(
        const std::string& prev, uint32_t height,
        std::shared_ptr<const MempoolBodyView>* matched) const;
    /// Publish `v` as the mempool body (build_mempool_body's last step). A
    /// null body is published as an empty one. True, and the work generation
    /// moves, when a template for `v`'s block takes other transactions or
    /// fees from it than from the body published before (a body for another
    /// block, or one with no transactions, gives none).
    bool publish_mempool_body(MempoolBodyView v);
    /// The tests' way to publish a body of their own (mempool_job_body_test).
    friend struct MempoolBodyTestAccess;
    std::atomic<bool>                       serve_mempool_txs_{false};
    std::atomic<bool>                       mempool_allow_witness_{false};
    mutable std::mutex                      mempool_body_mutex_;
    ViewTipFn                               view_tip_fn_;             // under mempool_body_mutex_
    dgb::coin::MempoolCoinLookup            mempool_coin_lookup_;     // under mempool_body_mutex_
    dgb::coin::MempoolTxEligibleFn          mempool_tx_eligible_;     // under mempool_body_mutex_; empty: refuse
    std::shared_ptr<const MempoolBodyView>  published_mempool_body_;  // under mempool_body_mutex_
    std::mutex                              mempool_build_mutex_;     // one build at a time
    std::atomic<uint64_t>                   mb_builds_{0};
    std::atomic<uint64_t>                   mb_published_{0};
    mutable std::atomic<uint64_t>           mb_view_not_at_tip_{0};
    mutable std::atomic<uint64_t>           mb_fees_unknown_{0};
    int64_t                     last_tx_bump_ = 0;   // under gbt_tip_mutex_ (kGbtTxRefreshSec)
    core::stratum::CoinbaseResult build_coinbase(
        const uint256& prev_share_hash, const std::string& extranonce1_hex,
        const std::vector<unsigned char>& payout_script,
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs,
        double local_hash_rate, const std::optional<uint16_t>& share_donation,
        const std::optional<double>& share_difficulty = std::nullopt) const;

    // Embedded DGB-as-DOGE-parent merged-mining manager (set_merged_mining_manager).
    // Non-owning; null unless a --merged DOGE spec armed the aux backend in
    // main_dgb.cpp. While null the coinbase-commit splice and per-share aux
    // submit below are structural no-ops (standalone DGB coinbase, byte-identical
    // to a merged-off node). Mirrors btc::stratum work_source mm_manager_.
    c2pool::merged::MergedMiningManager* mm_manager_ = nullptr;
    // The merged submit: bound by set_merged_mining_manager, replaced by
    // set_merged_submit_fn_for_test. Empty: no merged submit.
    MergedSubmitFn                       merged_submit_fn_;

    /// The merged submit of one submission (mining_submit and
    /// check_merged_submission): its 80-byte header, its coinbase, the job's
    /// merkle branches (the coinbase is leaf 0) and its scrypt PoW hash, to
    /// merged_submit_fn_ (set_merged_mining_manager binds the manager's
    /// try_submit_merged_blocks, run while it has chains). Unset: nothing.
    void check_merged_mining(const std::vector<uint8_t>& header,
                             const std::vector<uint8_t>& coinbase,
                             const std::vector<std::string>& merkle_branches,
                             const dgb::coin::u256& pow_hash);

    // External-daemon GBT tip fallback (set_gbt_tip_fn). Empty until bound in
    // main_dgb; while empty the embedded-empty-chain path is byte-identical to
    // the prior truthful-absence. A short TTL cache bounds how often the blocking
    // getblocktemplate RPC round-trip runs on the single io_context thread (the
    // template + prevhash accessors can be polled per stratum session heartbeat).
    mutable std::mutex            gbt_tip_mutex_;
    GbtTipFn                      gbt_tip_fn_;
    mutable std::shared_ptr<const GbtTip> gbt_tip_cache_;
    mutable int64_t               gbt_tip_cache_time_ = 0;
    mutable int64_t               gbt_tip_fail_time_ = 0;   // last failed GBT (negative cache)
    std::function<int64_t()>      gbt_clock_;               // under gbt_tip_mutex_
    static constexpr int64_t      GBT_TIP_TTL_SECONDS = 5;
    std::shared_ptr<const GbtTip> published_gbt_;           // under gbt_tip_mutex_
    int64_t                       published_gbt_time_ = 0;  // under gbt_tip_mutex_
    std::atomic<bool>             gbt_poller_bound_{false};
    mutable std::atomic<int>      gbt_body_state_{-1};      // last logged: 0 none, 1 agrees, 2 differs
    mutable int64_t               disagree_since_ = 0;      // under cross_mutex_: first seen for disagree_prev_ (0: agrees)
    mutable std::string           disagree_prev_;           // under cross_mutex_: digibyted's prevhash being waited on
    // Cross-check states (gbt_cross_state_, last logged).
    static constexpr int kCrossAgree = 0, kCrossNoTemplate = 1, kCrossEmbeddedBehind = 2,
                         kCrossDigibytedBehind = 3, kCrossCompeting = 4, kCrossHeightsDisagree = 5;
    mutable std::atomic<int>      gbt_cross_state_{kCrossAgree};
    mutable std::mutex            cross_mutex_;
    mutable bool                  bits_mismatch_active_ = false;   // under cross_mutex_
    mutable bool                  height_mismatch_active_ = false; // under cross_mutex_
    mutable GbtCrossStats         cross_stats_;                    // under cross_mutex_ (not .state)
    void set_cross_state(int state, const GbtTip* pub, const std::string& prevhash, uint32_t height,
                         int64_t for_sec) const;
    void note_bits(uint32_t height, const std::string& embedded, const std::string* digibyted) const;
    void note_height(const std::string& parent, uint32_t embedded, const uint32_t* digibyted) const;
    int64_t gbt_now() const;
    /// The fresh published template when it has been for another block than
    /// (prevhash, height) for kGbtDisagreeSec (per digibyted prevhash:
    /// disagree_since_ / disagree_prev_),
    /// else none. Logs each change once.
    std::shared_ptr<const GbtTip> gbt_overrides_embedded(const std::string& prevhash, uint32_t height) const;
    /// The published GBT value when fresh (kGbtBodyFreshSec), else none.
    std::shared_ptr<const GbtTip> fresh_published_gbt() const;

    // Resolve the external-daemon GBT tip fallback (previousblockhash + bits),
    // TTL-cached. Returns nullopt when no seam is bound / RPC unavailable / the
    // call failed. Consumed by get_current_work_template() and
    // get_current_gbt_prevhash() ONLY when the embedded chain serves no tip
    // (embedded_chain_serves(): no verified tip, or behind).
    std::shared_ptr<const GbtTip> resolve_gbt_tip_fallback() const;

    // Template cache (filled lazily; invalidated when work_generation_ bumps)
    // Stage 4c populates these.
    mutable std::mutex          template_mutex_;
    // ... cache fields land here in stage 4c
};

}  // namespace dgb::stratum