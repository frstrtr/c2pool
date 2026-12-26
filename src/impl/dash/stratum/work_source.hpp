// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// dash::stratum::DASHWorkSource -- concrete `core::stratum::IWorkSource`
// implementation for c2pool-dash (Dash X11, V36).
//
// Responsibility: bridge the coin-agnostic `core::StratumServer` (TCP,
// JSON-RPC, sessions, vardiff, rate monitor) to DASH-specific work
// generation + share validation. It is the concrete class the fused
// `dash::stratum::get_work()` capstone (get_work.hpp) refers to as the
// eventual "DASHWorkSource::get_work()" -- the single miner-facing entry
// point that sources a base template off the node-held coin-state and
// assembles the per-miner stratum job targets over it.
//
// The X11 note (NOT scrypt, NOT SHA256d): DASH mines the X11 chained-hash
// PoW. `compute_share_difficulty` encapsulates the X11 hash so the
// coin-agnostic stratum server never hardcodes an algo; the LTC-scrypt /
// BTC-sha256d / DGB-scrypt siblings each override the same seam.
//
// Embedded / fallback duality (MUST PERSIST): work generation sources the
// base block template through `dash::stratum::get_work()`, which itself
// picks the EMBEDDED arm when the node-held `coin::NodeCoinState` bundle is
// populated and otherwise falls back to the always-reachable dashd GBT RPC
// arm (`dashd_fallback_`). The dashd-RPC fallback is never removed -- it is
// the safety + [GBT-XCHECK] cross-check path (operator standing rule).
//
// Lifetime: holds non-owning references to the node-held coin-state and the
// header chain / mempool -- main_dash.cpp owns those for the process
// lifetime, DASHWorkSource is constructed after them and destroyed before.
// The submit-block callback captures whatever upstream state it needs
// (a coin_node ref + the dual-path won-block dispatcher from the
// block-broadcast slice: embedded P2P relay primary + submitblock RPC
// fallback).
//
// Threading: `core::StratumServer` runs on its own io_context; methods here
// may be invoked from any thread serviced by it. Internal synchronisation:
//   - `work_generation_`, `share_bits_`, `share_max_bits_` are atomics
//   - `workers_` is guarded by `workers_mutex_`
//   - `best_share_hash_fn_` / `mint_share_fn_` guarded by their own mutexes
//   - the template cache (stage 4c) is guarded by `template_mutex_`
//   - `dashd_fallback_` is const
//   - `coin_state_` has NO internal locking (#1134 — the line here used to
//     claim it did, and that claim is what made the background re-source look
//     safe). `coin::NodeCoinState` contains ZERO mutexes and hands RAW POINTERS
//     into its live containers out of select_work(), so it may be read ONLY
//     from the thread that mutates it. In this class that is: cached_work(),
//     resolve_coin_state_arm() and get_work() — all reached from the single
//     ioc.run() thread. Everything that runs elsewhere (the refresh_executor_
//     job) takes a by-value CoinStateArm instead.
//
// What's deliberately MVP-incomplete in this 4a skeleton (mirrors
// dgb::stratum::DGBWorkSource's own 4a landing): every work-generation /
// submit method returns defaults or empty results; no vardiff feedback loop
// yet. The skeleton compiles, instantiates, and lets the next stacked slice
// validate the StratumServer wiring in main_dash.cpp end-to-end before the
// substantive X11 work-assembly + share-validation logic lands (4b/4c/4d).

#include <core/stratum_work_source.hpp>
#include <core/uint256.hpp>

#include <impl/dash/coin/node_coin_state.hpp>   // coin::NodeCoinState, coin::DashWorkData seam
#include <impl/dash/coin/serve_gate_journal.hpp> // coin::ServeGateJournal — decline rate policy (DEFECT-3)
#include <impl/dash/coin/serve_gate_ledger.hpp>  // coin::ServeGateLedger — cumulative cross-restart never-a-reject accounting
#include <impl/dash/coin/serve_gate_persist.hpp> // cross-restart cumulative accounting + QC-NULL-SERVE counters
#include <impl/dash/coin/embedded_shadow_compare.hpp> // coin::EmbeddedShadowCompare — OBSERVE-only serve-vs-dashd diff
#include <pool/job_gate.hpp>   // pool::JobGate: no miners while the node still downloads shares

#include <impl/dash/stratum/get_work.hpp>       // dash::stratum::get_work() fused capstone

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

// Forward declarations -- heavy headers live in the .cpp.
namespace dash::coin {
class HeaderChain;
class Mempool;
}  // namespace dash::coin

namespace dash::stratum {

// ─────────────────────────────────────────────────────────────────────────────
// INTERNAL, EXPOSED FOR TESTING ONLY.
//
// The pin splice lived in an anonymous namespace inside work_source.cpp, which
// made three of its guards unreachable from any test: the pipeline that calls
// it cannot produce a verdict/pin count disagreement (both come from one
// evaluate_pinned_txs call), cannot produce a height disagreement on the
// xcheck-swap arm (the swap only fires when dashd's height EQUALS ours), and
// cannot hand it a template that already carries the pin. An adversarial review
// proved exactly that by replacing two of the guards with `if (false)`,
// rebuilding, and watching every test still pass.
//
// A guard on the money path that no test can reach is not a guard. The function
// is pure -- it takes a DashWorkData and mutates only that -- so it is named,
// declared here, and driven directly.
namespace detail {

/// Splice the configured pinned local txs onto a SERVED dashd-fallback
/// template. `verdicts` is one-per-pin, resolved beside the coin state.
/// `from_xcheck_swap` marks the arm the GBT cross-check swapped in;
/// `xcheck_arm_enabled` / `block_budget_enabled` are the two money-path flags,
/// both DEFAULT OFF (see set_pin_splice_xcheck_arm / set_pin_splice_block_budget).
void splice_pins_onto_served_fallback(
    coin::DashWorkData& w,
    const std::vector<coin::MutableTransaction>* pins,
    const std::vector<coin::PinVerdict>& verdicts,
    bool from_xcheck_swap,
    bool xcheck_arm_enabled,
    bool block_budget_enabled);

/// " pins=K/N [pin_cause=…] [DONATION-DROPPED …]" for the arm-sourced log line.
std::string served_pins_field(const coin::DashWorkData& w,
                              const std::vector<coin::MutableTransaction>* pins);

}  // namespace detail

class DASHWorkSource : public core::stratum::IWorkSource
{
public:
    /// Callback invoked when `mining_submit` validates a submission whose
    /// **X11** PoW meets DASH mainnet difficulty. main_dash.cpp wires this
    /// to the dual-path won-block broadcaster: embedded P2P relay primary +
    /// submitblock RPC fallback. Raw-bytes form keeps DASHWorkSource
    /// decoupled from the BlockType serialization details. Returns true iff
    /// the won block reached at least one network sink -- a false return
    /// means it reached NEITHER and the won-block path must log loudly
    /// (no silent drop -- the block-viability gate).
    ///
    /// `height_race` is true when the submit-time payee guard classified the
    /// block as a HeightRace (the job's parent moved since issue): the block
    /// MIGHT be invalid at its real height, so the broadcaster dispatches it
    /// RPC-FIRST (local dashd validates before any coin-P2P relay) to avoid
    /// relaying an unvalidated block to peers and risking a coin-P2P ban.
    /// Daemonless (no RPC arm) keeps relay-first: the relay is then the ONLY
    /// path and dropping would forfeit a winnable block.
    using SubmitBlockFn = std::function<bool(const std::vector<unsigned char>& block_bytes,
                                             uint32_t height,
                                             bool height_race)>;

    /// Found-share fields handed to the sharechain mint dispatch when a
    /// stratum submission meets the share target (stage 4d). Mirrors the
    /// dgb::stratum::DGBWorkSource MintShareInputs seam: the run-loop binds
    /// the actual mint (ShareTracker add + peer broadcast) via
    /// set_mint_share_fn once the DASH node-side share-creation seam exists;
    /// until then submissions are accepted for vardiff and LOUDLY logged as
    /// earning no sharechain credit (never a silent drop).
    struct MintShareInputs {
        std::vector<unsigned char> header_bytes;    ///< the 80-byte solved header
        std::vector<unsigned char> coinbase_bytes;  ///< full reassembled coinbase tx
        uint64_t                   subsidy{0};      ///< coinbasevalue frozen at job time
        uint256                    prev_share_hash; ///< sharechain tip frozen at job time
        std::vector<uint256>       merkle_branches; ///< parsed LE-internal branch hashes
        /// The payout the stratum session froze with the job at notify time
        /// (JobSnapshot::payout_script): the connection's login payout then,
        /// before any --fee / --redistribute resolution. Never re-derived
        /// from the submit's username. Empty for a job built with no login
        /// payout (sent before mining.authorize, or an empty login).
        ///
        /// It is NOT necessarily the identity the job's coinbase and ref
        /// commit to. A producer job commits the RESOLVED identity
        /// (resolve_mint_identity: a --fee roll or --redistribute can make it
        /// the node owner), and the run loop freezes that identity with the
        /// ref (FrozenMintJob::payout_script_override). A binding MUST key the
        /// share on the identity frozen with `ref_hash` when it has one; it
        /// may use this field only when no identity was frozen, and then it
        /// is the payout the job's coinbase was built for.
        std::vector<unsigned char> payout_script;
        uint256                    pow_hash;        ///< X11 PoW hash of header_bytes
        // ── slice 3/3 (run-loop mint) additions ──────────────────────────
        /// The PPLNS OP_RETURN commitment of the job's coinbase — recovered
        /// from the coinb1 tail (the coinb1/coinb2 split sits immediately
        /// after the 32-byte ref_hash, before the 8-byte nonce64 slot). The
        /// run-loop keys its frozen-job registry on this; ZERO (non-producer
        /// coinbase) can never match a frozen job -> mint declines fail-closed.
        uint256                    ref_hash;
        /// nonce64 the miner filled into the OP_RETURN slot: LE u64 of
        /// extranonce1 || extranonce2 (4+4 bytes).
        uint64_t                   last_txout_nonce{0};
        /// Template tx hex frozen with the job (shared, may be null) — the
        /// run-loop registers these for share relay (remember_tx serving).
        std::shared_ptr<const std::vector<std::string>> tx_data;
        /// #889: this solve already cleared the COIN BLOCK target — the block
        /// has ALREADY been dispatched by the time the mint seam is invoked
        /// (#887/#888 ordering). It matters because the share is unrepeatable:
        /// there is no next solve to mint instead, and p2pool peers detect a
        /// pool block ONLY by seeing a share that meets the block target
        /// (p2pool/node.py:145-147), so failing to mint it also makes the won
        /// block invisible to the entire network. The mint binding uses this to
        /// take a BOUNDED WAIT on the tracker instead of the ordinary
        /// try-and-decline. false on the ordinary share arm — unchanged path.
        bool                       won_block{false};
    };
    /// Returns the minted share hash, or null-uint256 when the mint was
    /// declined/deferred (reason logged by the callee).
    using MintShareFn = std::function<uint256(const MintShareInputs&)>;

    /// PPLNS payout inputs for the per-connection coinbase (stage 4c). The
    /// run-loop walks the ShareTracker (walk_cumulative_weights) for the
    /// weight map + the ref-hash commitment and binds the walk here; the work
    /// source itself never reaches into the tracker. While UNBOUND (or when
    /// the producer returns nullopt) the coinbase degrades to the documented
    /// genesis form: the connecting miner's script carries the full
    /// worker_payout (fresh pool, empty sharechain) + the GBT-mandated
    /// masternode/superblock outputs + the donation tail.
    struct PplnsWeights {
        std::map<std::vector<unsigned char>, uint64_t> weights;  ///< script -> weight
        uint64_t total_weight{0};                                ///< grand total (incl. donation weight)
        uint256  ref_hash;                                       ///< PPLNS OP_RETURN commitment
    };
    using PplnsWeightsFn =
        std::function<std::optional<PplnsWeights>(const uint256& prev_share_hash)>;

    /// Producer-built share gentx for a connection's job (slice 3/3). When the
    /// run-loop binds set_producer_job_fn, build_connection_coinbase serves the
    /// producer share gentx VERBATIM as the stratum coinbase (split around the
    /// 8-byte nonce64 slot), so the bytes a miner hashes are byte-identical to
    /// what the mint-time rebuild (build_mint_share) reproduces — the mint's
    /// X11 identity gate then passes by construction. share_bits/max_bits are
    /// the oracle-retargeted share target committed in the share_info; the
    /// work source publishes them via set_share_target so the mining_submit
    /// classification gate matches the share's own target.
    struct ProducerJob {
        std::vector<unsigned char> gentx_bytes;    ///< full share gentx, nonce64 slot zeroed
        size_t                     nonce64_offset{0}; ///< first byte of the 8B nonce64 slot
        uint256                    ref_hash;       ///< PPLNS OP_RETURN commitment (registry key)
        uint32_t                   share_bits{0};  ///< share_info.bits (oracle retarget)
        uint32_t                   share_max_bits{0}; ///< share_info.max_bits
    };
    /// Returns nullopt when no producer job can be built right now (tracker
    /// busy, non-P2PKH payout, no template) — the coinbase then degrades to
    /// the non-producer path (block-valid, mint declines fail-closed).
    /// `desired_share_difficulty` is the connection login's "/N"
    /// (build_connection_coinbase_for; none: no "/N" or the plain
    /// build_connection_coinbase): the job's share target is
    /// difficulty_to_target(N) in place of the per-miner cap
    /// (dash::mint::desired_share_target).
    using ProducerJobFn = std::function<std::optional<ProducerJob>(
        const uint256& prev_share_hash,
        const std::vector<unsigned char>& payout_script,
        const coin::DashWorkData& wd,
        const std::optional<double>& desired_share_difficulty)>;

    /// Construct the DASH work source. Holds a NON-OWNING reference to the
    /// node-held coin-state (the embedded arm) and captures the REQUIRED dashd
    /// getblocktemplate fallback closure -- the always-reachable safety path +
    /// [GBT-XCHECK] cross-check, NEVER removed -- plus the dual-path won-block
    /// submit callback. main_dash.cpp owns coin_state for the process lifetime
    /// and constructs this after it (see the Lifetime note above); the fallback
    /// and submit closures capture the dashd RPC client + won-block dispatcher.
    /// `is_testnet` selects the coin params (address versions for GBT payee
    /// decode + the v36 version gate) the coinbase builder consumes.
    DASHWorkSource(const coin::NodeCoinState& coin_state,
                   std::function<coin::DashWorkData()> dashd_fallback,
                   SubmitBlockFn submit_fn = {},
                   core::stratum::StratumConfig config = {},
                   bool is_testnet = false);

    ~DASHWorkSource();

    /// Fused DASH work source: source the base template off the node-held
    /// coin-state (embedded when populated, retained dashd fallback on a
    /// set-gap) and assemble the per-miner job targets. This is the concrete
    /// DASHWorkSource::get_work() the capstone (get_work.hpp) forward-refs;
    /// the free function `dash::stratum::get_work()` carries the fusion so
    /// the member is a thin, node-bound adapter over it.
    GetWork get_work(const WorkJobTargetInputs& job_in) const;

    // ── IWorkSource: config + read-only state ────────────────────────────
    const core::stratum::StratumConfig& get_stratum_config() const override { return config_; }
    std::function<uint256()>            get_best_share_hash_fn() const override;
    std::string                         get_current_gbt_prevhash() const override;
    uint64_t                            get_work_generation() const override { return work_generation_.load(); }
    bool                                has_merged_chain(uint32_t chain_id) const override;

    /// #961 cross-lane (B4): publish DASH's OWN payout-address acceptance into the
    /// StratumConfig the core StratumServer reads, so the SAME decide_payout_
    /// address() door-reject + no-empty-payout guard LTC runs apply on the DASH
    /// lane — a foreign-unconfigured payout is rejected at the door instead of
    /// redirected. Own-coin addresses stay accepted, byte-identical. Set once at
    /// startup, before the server reads config_. The constructor already
    /// publishes this network's set when the caller passed none; the share's
    /// payout is the job's, so this door is where #961 is enforced.
    /// An all-empty set is REFUSED (logged, the current set kept): with no
    /// acceptance published the session falls back to the chain-agnostic
    /// address_to_script, which builds another coin's address into a payout.
    /// Returns whether the set was applied.
    bool set_payout_acceptance(std::vector<uint8_t> p2pkh_versions,
                               std::vector<uint8_t> p2sh_versions,
                               std::vector<std::string> bech32_hrps);

    /// --stratum-start-difficulty N (settings key stratum.start_difficulty):
    /// StratumConfig::start_difficulty, the first difficulty of a session
    /// whose miner names none (internal units; on DASH the wire value too).
    /// The constructor sets 1. Set once at startup, before the server reads
    /// config_.
    void set_start_difficulty(double start) { config_.start_difficulty = start; }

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

    /// Thread-safe snapshot of the per-connection worker registry
    /// (session_id -> WorkerInfo). The DASH stratum acceptor is a standalone
    /// core::StratumServer bound to THIS work source (main_dash.cpp), so its
    /// StratumSessions register/update HERE -- not into the dashboard
    /// WebServer's own MiningInterface registry (that acceptor is disabled).
    /// main_dash.cpp feeds this snapshot to
    /// MiningInterface::set_stratum_workers_fn so /local_stats reports the
    /// real per-worker hashrates + share/difficulty state (display only).
    std::map<std::string, core::stratum::WorkerInfo> get_stratum_workers() const;

    // ── IWorkSource: work generation ─────────────────────────────────────
    nlohmann::json                      get_current_work_template() const override;
    std::vector<std::string>            get_stratum_merkle_branches() const override;
    std::pair<std::string, std::string> get_coinbase_parts() const override;
    core::stratum::CoinbaseResult       build_connection_coinbase(
        const uint256& prev_share_hash,
        const std::string& extranonce1_hex,
        const std::vector<unsigned char>& payout_script,
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs) const override;
    // The same, for a stratum connection: `desired_share_difficulty` (the
    // login's "/N") reaches the producer job (ProducerJobFn), whose share
    // target is difficulty_to_target(N) in place of the per-miner cap, as
    // p2pool-dash get_work takes it, clipped into the chain's band. The login
    // key and share_donation are not used: DASH keeps the base
    // decide_job_payout, so the job's payout is the login's own and the cap
    // reads its rate, and no job carries a donation of its own.
    core::stratum::CoinbaseResult       build_connection_coinbase_for(
        const core::stratum::PayoutKey& login_key,
        const uint256& prev_share_hash,
        const std::string& extranonce1_hex,
        const std::vector<unsigned char>& payout_script,
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs,
        const std::optional<uint16_t>& share_donation = std::nullopt,
        const std::optional<double>& desired_share_difficulty = std::nullopt) const override;

    // ── IWorkSource: share submission (the hot path) ─────────────────────
    nlohmann::json mining_submit(
        const std::string& username, const std::string& job_id,
        const std::string& extranonce1, const std::string& extranonce2,
        const std::string& ntime, const std::string& nonce,
        const std::string& request_id,
        const std::map<uint32_t, std::vector<unsigned char>>& merged_addresses,
        const core::stratum::JobSnapshot* job) override;

    /// Per-coin PoW-hash difficulty for a pseudoshare. DASH = X11
    /// (chained BLAKE/BMW/Groestl/... over the reconstructed 80-byte
    /// header). Stage 4b/4c implements the assembly + X11 call; the 4a
    /// skeleton returns 0.0 (the documented parse-error / not-yet default).
    double compute_share_difficulty(
        const std::string& coinb1, const std::string& coinb2,
        const std::string& extranonce1, const std::string& extranonce2,
        const std::string& ntime, const std::string& nonce,
        uint32_t version, const std::string& prevhash_hex,
        const std::string& nbits_hex,
        const std::vector<std::string>& merkle_branches) const override;

    /// IWorkSource best-share feed: recompute the exact X11 pow-hash for this
    /// accepted pseudoshare and forward (difficulty, miner, pow_hash, the job's
    /// block nbits) to the dashboard best-share tracker via
    /// on_share_difficulty_fn_. Every accepted
    /// pseudoshare flows here (the stratum vardiff-accept path), so the "Best
    /// Share" card populates on the DASH solo path where shares seldom mint.
    void record_best_pseudoshare(
        double share_difficulty, const std::string& miner,
        const std::string& coinb1, const std::string& coinb2,
        const std::string& extranonce1, const std::string& extranonce2,
        const std::string& ntime, const std::string& nonce,
        uint32_t version, const std::string& prevhash_hex,
        const std::string& nbits_hex,
        const std::vector<std::string>& merkle_branches) override;

    // ── IWorkSource: atomic state ────────────────────────────────────────
    uint32_t get_share_bits() const override     { return share_bits_.load(); }
    uint32_t get_share_max_bits() const override { return share_max_bits_.load(); }

    // ── DASH-specific control surface (called from main_dash.cpp) ────────

    /// Increment work_generation. Called when the DASH tip moves (new
    /// headers / node coin-state republish) or the sharechain tip moves.
    /// Triggers stratum sessions to re-push work on their next heartbeat.
    void bump_work_generation() { work_generation_.fetch_add(1, std::memory_order_relaxed); }

    /// The template height the serve gate last refused with the PoSe pass
    /// (cause qc-real-pose-unfolded), or 0 when the last arm decision was
    /// anything else. Lock-free, because main_dash.cpp reads it from the PoSe
    /// oracle's block-connected handler.
    uint32_t pose_pass_decline_height() const
    { return pose_pass_decline_height_.load(std::memory_order_relaxed); }

    /// True when the PoSe oracle has just folded the parent of the height the
    /// gate refused with the PoSe pass. The header tip change re-sources the
    /// template as soon as the new header arrives, which is usually before
    /// the parent's body. A real commitment that punishes a member is then
    /// refused with stage=oracle-not-at-tip, and before this hook nothing
    /// re-sourced the template once the oracle had folded the body: the
    /// height waited for an unrelated re-source (up to the next block on the
    /// hotel reserve, h=2566523). The caller re-sources when this is true.
    static constexpr bool pose_oracle_refresh_due(uint32_t declined_height,
                                                  uint32_t folded_height)
    { return declined_height != 0 && declined_height == folded_height + 1; }

    /// Gate-lift (v0.2.4 trigger): allow the daemonless embedded arm on MAINNET.
    /// The embedded CbTx (version, merkleRootMNList, merkleRootQuorums, bestCL,
    /// creditPoolBalance) is proven BYTE-IDENTICAL to a real dashd
    /// getblocktemplate — both roots reproduced from the raw mnlistdiff wire
    /// (test_dash_embedded_cbtx_byte_parity.cpp + test_dash_mnlistdiff_root_parity.cpp).
    /// Default OFF: an unconfigured mainnet node stays on the reward-safe dashd
    /// fallback (unchanged behaviour). When ON, the embedded arm still serves
    /// ONLY when NodeCoinState viability holds — SML+quorum fresh AT the tip and
    /// not a superblock height — else it fails safe to the dashd fallback.
    void set_embedded_mainnet(bool v) { embedded_mainnet_ = v; }

    /// The DASH v36 network with a dashd RPC arm takes its mining work from
    /// dashd getblocktemplate only (coin/v36_work_policy.hpp; a daemonless v36
    /// node leaves this OFF and serves the embedded arm): when ON, the embedded template arm is
    /// never served -- on testnet/regtest and under --embedded-mainnet alike --
    /// and every template comes from the dashd fallback, whose tx bodies the
    /// finder assembles the won block from. The decline is published as
    /// no_work_reason "dashd-templates-only". Default OFF: the public profile
    /// is unchanged.
    void set_dashd_templates_only(bool v) { dashd_templates_only_ = v; }
    bool dashd_templates_only() const { return dashd_templates_only_; }

    /// GBT-xcheck reward-safety BACKSTOP (soak). When a dashd is reachable (the
    /// fallback arm), cross-check the EMBEDDED CbTx's creditPoolBalance against
    /// dashd getblocktemplate's before serving; on mismatch, serve dashd's
    /// reward-safe template instead. Catches ANY credit-pool seed bug (present or
    /// future) that the daemonless self-checks cannot. NOT pure-daemonless (uses
    /// dashd), so it is armed only where a dashd RPC arm actually exists.
    ///
    /// WIRING (main_dash.cpp): gbt_xcheck_ is set whenever the EMBEDDED ARM IS
    /// ENABLED **AND** a dashd RPC arm is ARMED — i.e.
    /// `(testnet || embedded_mainnet) && rpc`. The `testnet` leg is not an
    /// accident: the embedded arm is enabled unconditionally on testnet/regtest
    /// (embedded_arm_enabled = is_testnet_ || embedded_mainnet_, see
    /// work_source.cpp resource_template_now), so the backstop covers exactly
    /// the set of configurations that can serve an embedded template. The
    /// `&& rpc` leg matters because dashd_fallback_() is invoked on EVERY
    /// embedded template; an UNARMED arm returns the empty set-gap default and
    /// made every healthy daemonless serve read as a fallback in the log.
    /// Pure-daemonless mode (no rpc) therefore leaves it off and relies on the
    /// independent seed-height + pre-emit gates.
    void set_gbt_xcheck(bool v) { gbt_xcheck_ = v; }

    /// TX-SERVE-OWN-SET referee (--embedded-tx-serve-own-set). DEFAULT OFF.
    ///
    /// When OFF (default, and the shipped posture): a divergent-from-dashd
    /// mempool tx selection SWAPS to dashd's template exactly as before
    /// (cause gbt-xcheck-txmerkle-mismatch) -- byte-identical to today.
    ///
    /// When ON: on a tx-merkle divergence the arm runs the INTERNAL-
    /// CONSISTENCY referee (tx_serve_referee.hpp) instead of the dashd-parity
    /// backstop. If the embedded template is internally consistent (coinbase
    /// fee-exact, every served tx fee_fold_proven, no intra-set double-spend)
    /// AND -- when a shadow-compare validity probe is bound -- the mempool
    /// validity gate is currently open(), c2pool SERVES ITS OWN valid set (the
    /// divergence is logged as a shadow, not a fallback). Otherwise it fail-
    /// closes to the dashd template. The validity-gate coupling is the runtime
    /// guard against the already-mined / stale-UTXO-view class the referee
    /// cannot catch alone (h=2526403 field finding); see set_shadow_compare.
    void set_tx_serve_own_set(bool v) { tx_serve_own_set_ = v; }

    /// Path to the cross-restart cumulative serve-gate state file (JSON).
    /// Empty (default) => the cumulative accounting is OFF and this class is
    /// byte-identical to before: no load, no save, no extra log line. When set
    /// (--serve-gate-state-file), note_arm_decision() write-throughs the
    /// combined prior+live roll-up + QC-NULL-SERVE counters on each roll-up
    /// tick so a STANDING soak is readable across restarts.
    void set_serve_gate_state_file(std::string p) { serve_gate_state_path_ = std::move(p); }

    /// (b) QC-NULL-SERVE live hooks. Record one required DKG mining-window tip
    /// and its disposition (null-served / real-served / fell-back), and one
    /// block submission from a null-carrying template (never-a-reject
    /// conjunct). Thread-safe (serve_gate_mutex_). The per-tip disposition call
    /// site is the daemonless_qc_commitments fold consumer (soak-gated wiring);
    /// note_null_submit is called from the block-submit path.
    void note_null_serve_disposition(int llmq_type,
                                     coin::QcNullServeCounters::Disposition d) const {
        std::lock_guard<std::mutex> lk(serve_gate_mutex_);
        null_serve_counters_.note(llmq_type, d);
    }
    void note_null_submit(bool rejected) const {
        std::lock_guard<std::mutex> lk(serve_gate_mutex_);
        null_serve_counters_.note_submit(rejected);
    }

    /// PIN SPLICE ON THE XCHECK-SWAPPED ARM (--pin-splice-xcheck-arm).
    /// DEFAULT OFF -- this is the money path.
    ///
    /// When set_gbt_xcheck's backstop swaps the served arm it throws away an
    /// EMBEDDED template that already carries the pinned donation transactions
    /// and serves a fresh dashd one instead. Until 2026-08-07 that replacement
    /// never met the pin splice and never said so: 66 of 197 served fallback
    /// templates in one measured hour carried no pin and no reason, and one of
    /// them won block h=2518044 without the donation.
    ///
    /// OFF (default): the miss is NAMED -- each pin gets an outcome with
    /// cause=xcheck-swap-pin-gate-off and the arm line reports pins=0/N. Served
    /// bytes are IDENTICAL to before.
    /// ON: the pins ride that arm too, through the same unchanged admission
    /// gate (verdicts resolved beside the coin state), plus a height-agreement
    /// check and the block-size budget -- both of which can only EXCLUDE.
    void set_pin_splice_xcheck_arm(bool v) { pin_splice_xcheck_arm_ = v; }

    /// BLOCK-SIZE BUDGET FOR THE PIN SPLICE (--pin-splice-block-budget).
    /// DEFAULT OFF -- this is the money path, and the reason it is a flag is
    /// that the reviewer was right: it is NOT byte-neutral.
    ///
    /// The budget caps a pin against what the template it is being appended to
    /// ALREADY holds (kMaxPinnedBlockBytes = 2 MB minus a named reserve), and
    /// the declined-embedded arm has been splicing pins onto served templates
    /// in production since before this branch. Turning an inclusion there into
    /// an exclusion CHANGES THE SERVED TRANSACTION SET. "It only removes work"
    /// is not the exemption -- the exemption is "does not change served bytes"
    /// -- so it ships off and the operator arms it.
    ///
    /// OFF (default): an over-budget pin still rides, exactly as today, but the
    /// template records m_pin_block_budget_unenforced and the log says
    /// BLOCK-BUDGET EXCEEDED, NOT ENFORCED. Never silent.
    /// ON: the over-budget pin is EXCLUDED with cause=block-budget -- the
    /// 152258-byte lesson of block 2517855 (bad-txns-oversize), one level up:
    /// a bad or oversize pin costs the whole block, a missed pin costs only the
    /// donation.
    void set_pin_splice_block_budget(bool v) { pin_splice_block_budget_ = v; }

    /// Embedded-vs-dashd SHADOW-COMPARE DIAGNOSTIC (--embedded-shadow-compare).
    /// OBSERVE-ONLY: on every template re-source the just-resolved template is
    /// handed (by copy) to this probe, which best-effort field-compares it against
    /// dashd's getblocktemplate on a WORKER THREAD and logs a [SHADOW] line. It
    /// NEVER selects, blocks, delays, or alters the served template — the serve
    /// path only ENQUEUES and returns. Unset (default) => strict no-op. Distinct
    /// from set_gbt_xcheck (a reward-safety GATE that can swap the served arm);
    /// this one can never change what is served.
    void set_shadow_compare(std::shared_ptr<coin::EmbeddedShadowCompare> s) {
        shadow_compare_ = std::move(s);
    }

    /// Set the current share-target bits (compact-target encoding).
    /// `max_bits` is the easiest the share target can be. Both atomically
    /// visible to stratum sessions.
    void set_share_target(uint32_t bits, uint32_t max_bits)
    {
        share_bits_.store(bits, std::memory_order_relaxed);
        share_max_bits_.store(max_bits, std::memory_order_relaxed);
    }

    /// Wire the share-tracker accessor that returns the current best-share
    /// hash. Called once at startup from main_dash.cpp after the DASH
    /// ShareTracker is constructed.
    void set_best_share_hash_fn(std::function<uint256()> fn);

    /// The share gate (core/share_gate.hpp). While `reason` is not empty a
    /// login is refused with it and there is no template, so no job is sent.
    void set_work_hold(const std::string& reason) { job_gate_.set_hold(reason); }
    /// Asked when a job on no share is built; false: no job. Unset: it is built.
    void set_chain_start_fn(std::function<bool()> fn) { job_gate_.set_chain_start_fn(std::move(fn)); }
    std::string authorize_refusal(const std::string& /*username*/) const override { return job_gate_.reason(); }

    /// Best-share (highest-difficulty pseudoshare) reporter. Fired from
    /// record_best_pseudoshare for EVERY accepted submission with the actual
    /// PoW difficulty of the found hash (target_to_difficulty(pow_hash)), the
    /// submitting miner (stratum username), the pow-hash and the job's block
    /// nbits (8-char BE hex, the header's nBits: the block target the hash was
    /// checked against). main_dash.cpp binds this to
    /// dash::dashboard::record_stratum_best_share (Best Share legs only) so the
    /// dashboard "Best Share" card shows how close DASH solo shares got to net
    /// difficulty even when no share ever mints onto the sharechain. Display
    /// only — never touches share/target/payout logic. While unbound this is a
    /// no-op.
    using ShareDifficultyFn =
        std::function<void(double difficulty, const std::string& miner,
                           const uint256& pow_hash, const std::string& nbits_hex)>;
    void set_on_share_difficulty_fn(ShareDifficultyFn fn);

    /// Found-block reporter for the dashboard "Recent Blocks" card. Fired from
    /// mining_submit the moment a submission meets the full network block
    /// target AND is dispatched to the network (NOT on a local payee-guard
    /// reject). Carries the block height, the X11 block hash (== pow_hash for
    /// DASH), the submitting miner, whether at least one network sink was
    /// reached, and the block's subsidy. Height and subsidy are the JOB's (the
    /// coinbase's BIP34 height and the coinbasevalue frozen with the job), not
    /// the current template's: a solve on a stale job must be recorded at the
    /// height it was built at, or the confirm/orphan lane checks the wrong
    /// height (won_block_record.hpp). Height 0 means unknown. main_dash.cpp
    /// binds this to MiningInterface::record_found_block so DASH block wins
    /// appear in the found-block history. Display only — never gates the
    /// won-block dispatch. While unbound this is a no-op.
    using FoundBlockFn =
        std::function<void(uint32_t height, const uint256& block_hash,
                           const std::string& miner, bool reached_network,
                           uint64_t subsidy)>;
    void set_on_found_block_fn(FoundBlockFn fn);

    /// Called once per template re-source, on every exit of
    /// resource_template_now (a sourcing exception and a re-source with no arm
    /// armed included), with the final facts: whether the embedded arm sourced
    /// `work` after the GBT-xcheck swap, and whether `work` is not mineable
    /// (zero bits or null prev-block). main_dash.cpp binds this to
    /// MiningInterface::set_served_arm through dash::publish_served_arm.
    /// Display only and invoked under its own short leaf mutex, so the callee
    /// must not block or take another lock. While unbound this is a no-op.
    using ServedArmFn = std::function<void(bool embedded_arm_selected, bool no_work)>;
    void set_on_served_arm_fn(ServedArmFn fn);

    /// Wire the CUMULATIVE cross-restart serve-gate ledger to its persisted
    /// backing file (<data-dir>/<net_subdir>/serve_gate_ledger.json). Loads any
    /// existing blob (folding the previous process's carry, bumping epochs) and
    /// stamps `writer_commit` (C2POOL_VERSION) so the standing figure always
    /// names the binary that produced it. Idempotent-ish: call ONCE at wiring
    /// time, before the first template is sourced. While unset the ledger still
    /// accumulates in memory and logs [EMBED-CUMULATIVE], it just never persists
    /// across a restart — so this call is what turns the per-process figure into
    /// the standing, cut-gate figure.
    void set_serve_gate_ledger_path(const std::string& path,
                                    const std::string& writer_commit);

    /// Wire the sharechain mint dispatch (stage 4d follow-up). While unbound,
    /// share-target submissions are accepted for vardiff + loudly logged.
    void set_mint_share_fn(MintShareFn fn);

    /// Wire the ShareTracker PPLNS weight walk (stage 4c multi-output path).
    /// While unbound, the coinbase uses the genesis single-miner split.
    void set_pplns_weights_fn(PplnsWeightsFn fn);

    /// Wire the run-loop producer-job builder (slice 3/3). While unbound the
    /// coinbase path is byte-unchanged (compute_dash_payouts + coinbase::build)
    /// and share-target submissions cannot mint (loud fail-closed decline).
    void set_producer_job_fn(ProducerJobFn fn);

    /// The idle keepalive-notify cadence (StratumConfig::keepalive_notify_sec)
    /// this work source configures. Named so the frozen-job registry's age and
    /// grace (dash::mint::kFrozenJobAge, kFrozenJobGrace) are derived from it.
    static constexpr uint32_t kKeepaliveNotifySec = 25;

    /// The header time of a job built over `wd` at clock `now`: the clock, never
    /// below the template's own time or mintime. On testnet the block's bits
    /// depend on its time: there the time stops at the last one the template's
    /// bits are known to hold for (bits_hold_until, see WorkSnapshot). The
    /// share's own timestamp is not this one; it is committed in the coinbase's
    /// ref and does not move.
    struct JobTime {
        uint32_t time{0};
        uint32_t bits_hold_until{0};
    };
    static JobTime job_time(const coin::DashWorkData& wd, uint32_t now, bool testnet);

    /// The frozen-job registry's SAFETY BRAKE (dash::mint::FrozenJobRegistry::
    /// brake_on): true while the registry is over its byte cap with no
    /// evictable entry left. While it holds, the template store keeps the
    /// cached template instead of storing a same-tip refresh that changes only
    /// the tx set (store_brake_may_skip), and re-stamps it fresh; a tip change,
    /// any other change and any store after an invalidate still store. Called
    /// from whichever thread stores (io inline or the rpc_pool executor), so it
    /// must be thread-safe. Unbound: never engaged.
    using StoreBrakeFn = std::function<bool()>;
    void set_store_brake_fn(StoreBrakeFn fn);
    /// Template refreshes the brake kept out of the store, since construction.
    uint64_t store_brake_skips() const {
        return store_brake_skips_.load(std::memory_order_relaxed);
    }
    /// The brake's skip rule: `next` is a refresh of `cached` on the same coin
    /// tip (previous block, height and bits) with another tx set, NOT at a
    /// superblock height (governance payments are not tip state), with the
    /// same payees in the same order and a byte-equal CbTx payload. Only the
    /// amounts may differ (the masternode amount follows the fee total of the
    /// tx set). `superblock_cycle` is dashcore's nSuperblockCycle.
    static bool store_brake_may_skip(const coin::DashWorkData& cached,
                                     const coin::DashWorkData& next,
                                     int superblock_cycle);
    /// nSuperblockCycle of this work source's network.
    int superblock_cycle() const;

    /// --regtest: a third network. DASH rides the testnet flag for it (regtest
    /// reuses the testnet address bytes, so the payout-address set is the
    /// testnet one either way), but its nSuperblockCycle is 10, not 24: the
    /// store brake's skip rule must know it. Set once at wiring time, before
    /// the first template is sourced.
    void set_regtest(bool regtest) { is_regtest_ = regtest; }
    bool is_regtest() const { return is_regtest_; }

    /// Drop the cached template snapshot + bump work_generation. Wired to the
    /// NodeRPC reconnect hook in main_dash.cpp (stale-payee fix, defect 3):
    /// a "CoindRPC reconnecting" churn means any cached template — and the
    /// masternode payee frozen inside it — may predate the reconnect, so no
    /// further job may be served from it. The generation bump makes every
    /// stratum session re-pull a FRESH template on its next heartbeat.
    void invalidate_template_cache(const char* reason = "reconnect");

    /// N2: does the currently cached (served) template spend one of `inputs`
    /// under a txid other than `locked_txid`? Called once per BLS-VERIFIED
    /// isdlock adoption; main_dash invalidates the cache and pushes clean work
    /// on a hit. nullopt when nothing is cached (the next serve re-sources
    /// through the G4-guarded selection and the emit belt anyway). Any thread:
    /// copies the snapshot pointer under template_mutex_ and scans the
    /// immutable snapshot outside it.
    std::optional<coin::IslockConflict>
    served_template_islock_conflict(const uint256& locked_txid,
                                    const std::vector<std::pair<uint256, uint32_t>>& inputs) const;

    /// Non-fetching read of the last DashWorkData sourced through the
    /// embedded/dashd selector. Returns the cached snapshot (or nullptr when
    /// none has been sourced yet) WITHOUT triggering a refresh -- safe to call
    /// from the dashboard HTTP thread. main_dash.cpp feeds it to
    /// MiningInterface::set_coin_work_fn so /local_stats can report the real
    /// block_value / masternode payment split / network difficulty from the
    /// live template (display only; never drives coinbase or consensus).
    std::shared_ptr<const coin::DashWorkData> peek_template() const;

    /// Monotonic count of serve-time embedded re-check FAILURES (cached
    /// template dropped for stale creditPool/roots). Measurability seam:
    /// the path was LOG_WARNING-only before, so its fire rate could not be
    /// observed, which made every claim about it unfalsifiable.
    uint64_t serve_recheck_fail_count() const {
        return serve_recheck_fail_count_.load(std::memory_order_relaxed);
    }

    /// Serve timing, one summary per stored template. A "serve" is one
    /// build_connection_coinbase over the template (one job). Its SPAN is the
    /// DASH share of one session's serve on the serving thread: from that
    /// session's get_current_work_template() to the end of its
    /// build_connection_coinbase() (core::StratumSession::send_notify_work
    /// calls template, branches, coinbase, in that order, with no yield), so
    /// it covers the three cached_work() reads with their serve-time
    /// re-checks, both merkle-branch computations, the producer job or the
    /// payout split, and the frozen snapshot. Core's JSON and socket write are
    /// not in it. The summary of a template is written (one INFO line,
    /// format_serve_timing_line) when the first serve of the NEXT template is
    /// recorded; it carries counts, sizes and durations only.
    struct ServeTimingSummary {
        uint64_t seq{0};          ///< store sequence of the template
        uint32_t height{0};
        uint64_t txs{0};
        uint64_t body_bytes{0};
        uint64_t serves{0};
        uint64_t spans{0};        ///< serves with a measured span
        uint32_t serve_us_p50{0}, serve_us_p99{0}, serve_us_max{0};
        uint32_t coinbase_us_p50{0}, coinbase_us_p99{0}, coinbase_us_max{0};
        int64_t  live_hex_chars{0};   ///< coin::live_template_hex_chars() at the write
        bool     store_brake{false};     ///< the frozen-job registry's safety brake at the write
        uint64_t store_brake_skips{0};   ///< store_brake_skips() at the write
    };
    static std::string format_serve_timing_line(const ServeTimingSummary& s);
    /// The last summary written, and how many were written (tests).
    std::optional<ServeTimingSummary> last_serve_timing() const;
    uint64_t serve_timing_lines() const;

    /// Seconds since the cached template was sourced, -1 when none / unknown.
    /// Display only (the dashboard's block_value_age_sec): a template that is
    /// an hour old renders exactly like a live one without this, which is how
    /// the primary node (0 local miners, nothing refreshing the cache)
    /// presented a stale block_value as current on 2026-08-05.
    int64_t peek_template_age_sec() const;

    /// READ-ONLY observability (/embedded_template): a JSON snapshot of the
    /// LAST embedded template this node SERVED to miners. Sourced from
    /// peek_template() -- the same non-fetching cached snapshot the block-value
    /// card already reads -- so it triggers NO GBT fetch, reads NO NodeCoinState
    /// (safe from the dashboard HTTP thread), and has ZERO cost when unpolled
    /// (serialized on request only). It NEVER rebuilds the template: the tx set,
    /// header fields and CbTx payload are exactly the cached ones the miners got.
    ///
    /// The txs[] array is exactly the leaves folded into the served coinbase's
    /// merkle root ([coinbase placeholder, tx1..txN]), and the returned
    /// merkle_branch[] is recomputed from that same cached snapshot, so a
    /// consumer that recomputes the stratum branch from txs[] txids reproduces
    /// the branch miners received -- the byte-binding the live validation
    /// harness asserts before it testmempoolaccept's each served tx.
    ///
    /// coinbase_hex is the CANONICAL template coinbase (zero extranonce, no
    /// miner payout -> the whole worker portion routes to the donation tail),
    /// assembled purely from the cached template through the SAME
    /// compute_dash_payouts/build SSOTs the serve path uses; the per-session
    /// miner payout + extranonce vary, but the masternode/superblock/CbTx
    /// outputs and the tx set it commits to do not. merkleroot folds that
    /// coinbase txid over txs[].
    ///
    /// Returns a clear {"state":"no_template_served_yet"} object (NOT an error)
    /// when nothing has been sourced yet.
    nlohmann::json embedded_template_json() const;

private:
    /// build_connection_coinbase / build_connection_coinbase_for: the
    /// per-connection coinbase over the cached template, the producer job
    /// asked for with `desired_share_difficulty` (the login's "/N"; none
    /// from the plain build_connection_coinbase).
    core::stratum::CoinbaseResult serve_connection_coinbase(
        const uint256& prev_share_hash,
        const std::vector<unsigned char>& payout_script,
        const std::optional<double>& desired_share_difficulty) const;

    /// Template cache resolve: return the cached DashWorkData snapshot when it
    /// is still fresh (same work_generation AND younger than the staleness
    /// TTL), else re-source it through the embedded/fallback selector
    /// (coin_state_.select_work). Returns nullptr on an honest set-gap (no
    /// template source armed / empty template) -- never a fabricated one.
    /// Bumps work_generation_ when a refresh observes a moved coin tip so
    /// stratum sessions re-push work on their next heartbeat.
    ///
    /// COIN-STATE-OWNING THREAD ONLY (#1134). This reads NodeCoinState directly
    /// (the serve-time embedded re-check) and calls resolve_coin_state_arm();
    /// NodeCoinState carries ZERO mutexes, so it may only be read from the
    /// thread that mutates it. Every production caller reaches this through
    /// core::StratumServer, which is constructed over main_dash's `ioc` and
    /// creates no thread, strand or pool of its own -- so "the caller" is the
    /// single ioc.run() thread by construction, not by configuration.
    std::shared_ptr<const coin::DashWorkData> cached_work() const;

    /// Everything the template re-source needs to know from NodeCoinState,
    /// RESOLVED BY VALUE. It deliberately carries no pointer, reference or
    /// handle into the coin state -- see resolve_coin_state_arm().
    ///
    /// This is the DASHWorkSource sibling of EmbeddedOracleShadow::TipJob
    /// (PR #1135) and of the queue element EmbeddedShadowCompare::on_serve
    /// already used correctly: the owning thread resolves, the value crosses
    /// the thread boundary, the reader owns every byte it reads.
    struct CoinStateArm {
        /// work_generation_ observed BEFORE any sourcing began (including the
        /// resolution itself). The negative cache and the stored cache
        /// generation key off this, so it must be sampled at the FIRST step of
        /// the re-source, never after it -- see resource_template_now().
        uint64_t            gen_at_source{0};
        /// coin_state_.populated() AND the mainnet gate: the embedded arm was
        /// actually consulted. false => a pure dashd-fallback re-source.
        bool                try_embedded{false};
        /// The embedded arm won AND passed the pre-emit hard gate. When false
        /// the sourcing thread takes the dashd-RPC arm.
        bool                is_embedded{false};
        /// The embedded template, DEEP-COPIED out of the selector on the owning
        /// thread. Meaningful only when is_embedded. DashWorkData is
        /// all-by-value (coin/rpc_data.hpp) -- owning it is what makes the
        /// off-thread read safe.
        coin::DashWorkData  work;
        /// WHY the fallback arm will be taken, carried out of the SAME branch
        /// that chose it (never recomputed on the sourcing thread). viable{}
        /// when is_embedded.
        coin::DeclineReport decline;
        /// Height the embedded arm was refusing AT, when the pre-emit gate
        /// rejected its template. 0 otherwise. Used only to keep an UNARMED
        /// fallback's h=0 from erasing the one number the operator needs.
        uint32_t            declined_height{0};
        /// The resolution itself threw. The sourcing thread reproduces the
        /// pre-#1134 "template sourcing threw" log + empty-template outcome
        /// rather than swallowing it.
        bool                resolve_threw{false};
        std::string         resolve_error;
        /// PINNED LOCAL TX, served-dashd arm (donation lane). The gate runs
        /// beside the coin state -- it reads the UTXO view and the MN state
        /// machine, which the io thread mutates -- and only this VALUE crosses
        /// to the sourcing thread, which appends. Before this, the splice ran
        /// inside select_work()'s fallback arm, and on the serve path that arm
        /// is bound to a NO-OP empty template: the gate judged a throwaway at
        /// h=0 and the real dashd template was never spliced at all. That is
        /// what the production primary logged on 2026-08-07
        /// (`pinned tx EXCLUDED h=0`) -- an honest report about the wrong
        /// object.
        std::vector<coin::PinVerdict> pin_verdicts;
        /// Points at load-time-immutable storage (set once before serving,
        /// never mutated), which is why a pointer may cross where a container
        /// reference may not. nullptr when no pin is configured.
        const std::vector<coin::MutableTransaction>* pin_txs{nullptr};
    };

    /// COIN-STATE-OWNING THREAD ONLY (#1134). Reads NodeCoinState -- populated(),
    /// select_work(), describe_decline(), embedded_template_emit_ok() -- and
    /// returns a self-contained VALUE. NodeCoinState has ZERO mutexes and
    /// select_work() hands RAW POINTERS into its live containers
    /// (node_coin_state.hpp `&m_mnstates` / `&m_sml`) which the template
    /// assembly then dereferences, so reading it from the rpc_pool thread while
    /// the coin-P2P maintainer mutates it on the io thread is the 2026-08-05
    /// production heap-corruption shape -- on the SERVE path this time. Everything
    /// downstream of this call runs off a copy.
    ///
    /// The select_work() fallback arm is bound to a NO-OP here on purpose: the
    /// real fallback is a dashd getblocktemplate behind NodeRPC::m_rpc_mutex
    /// (12 s socket deadline) and this may run on the io thread. The dashd RPC
    /// is taken by resource_template_now() instead -- same call, same count, on
    /// whichever thread the re-source itself runs.
    CoinStateArm resolve_coin_state_arm() const;

    // io-thread-decouple: the blocking dashd-GBT re-source + cache update,
    // factored out so it runs either inline (legacy blocking path, no executor
    // wired) OR on the background rpc_pool thread (via refresh_executor_).
    // Updates the template cache under template_mutex_.
    //
    // ANY THREAD (#1134). This overload must NEVER name coin_state_: everything
    // it knows about the embedded arm arrives in `arm`, already resolved and
    // copied by resolve_coin_state_arm() on the owning thread. The structural
    // guard in test/test_dash_work_source_ownership.cpp pins that.
    void resource_template_now(CoinStateArm arm) const;

    // Convenience for the inline (no-executor) path: resolve on THIS thread and
    // source immediately. Identical to the pre-#1134 single-function form.
    void resource_template_now() const;

public:
    // io-thread-decouple: wire a background executor (main_dash.cpp posts onto
    // the dedicated rpc_pool). When set, cached_work() NEVER blocks the caller
    // on a dashd GBT: it serves the (possibly stale) cache immediately and hands
    // the blocking re-source to this executor as a SINGLE-FLIGHT background job.
    // Set once at startup before the io loop runs. Wired on EVERY arm with a
    // dashd rpc armed (#139: the coin-p2p arm used to take the inline path and
    // starved the io thread under tx-serving load); unset -> the legacy
    // inline-blocking path (rpc-less pure-daemonless / tests), which never
    // blocks on dashd because no rpc exists there. Safe off-io by the #1134
    // ownership handoff: the posted job receives a by-value CoinStateArm and
    // resource_template_now(arm) names no coin state.
    void set_refresh_executor(std::function<void(std::function<void()>)> fn)
    { refresh_executor_ = std::move(fn); }

    /// Diagnostics hook: called once per template tip (previous-block hash)
    /// at the moment a template on it is first handed to a miner, with the
    /// template height, that hash and the monotonic ms (diag::steady_now_ms)
    /// of the serve. main_dash forwards it to the coin-P2P client's
    /// tip-body latency line. Set once before serving; observation only.
    using TipTemplateServedFn =
        std::function<void(uint32_t height, const uint256& prev_hash, int64_t served_ms)>;
    void set_on_tip_template_served(TipTemplateServedFn fn)
    { on_tip_template_served_ = std::move(fn); }

    /// DEFECT-3 operator surface: WHY the embedded arm is not serving, in the
    /// shape the per-coin /api/node_topology entry publishes (no_work_reason +
    /// its measured value and threshold). Sourced from the SAME DeclineReport
    /// the arm-selection branch returned, so the web page and the journal can
    /// never disagree. `arm` is "EMBEDDED" while serving; "unknown" before the
    /// first template has been sourced -- never a fabricated "ok".
    nlohmann::json embedded_arm_status_json() const;

    // ── SERVE-STALENESS SENTINEL (2026-08-07 dead-height incident) ──────────
    //
    // For one hour this node handed h=2518006 to 26 rigs while the chain was at
    // h=2518028, and nothing said so. The reason no existing signal could fire
    // is that every one of them compares the node against ITSELF — see the
    // catalogue in coin/serve_staleness.hpp. The missing datum is exactly this
    // pair: the height we ACTUALLY handed out, and an INDEPENDENTLY observed
    // height to compare it against.
    //
    // Both halves are plain relaxed atomics on purpose. The reader is an
    // off-`ioc` sentinel thread and the HTTP status surface, and during the
    // incident the io thread held template_mutex_ across the ~733 ms pre-emit
    // gate — so a status path that takes ANY lock the serve path holds is dark
    // at precisely the moment it is needed. Relaxed is sufficient: these feed a
    // >=120 s sustain window, not a decision, and a torn read would at worst
    // delay one poll.
    //
    // REPORT-ONLY. Nothing reads these back into a serve decision, an arm
    // choice, or a template byte; the stores are pure observation.

    /// Height of the last template actually handed to a miner (0 = none yet).
    uint32_t last_served_height() const
    { return last_served_height_.load(std::memory_order_relaxed); }

    /// Steady-clock ms at which that happened (0 = none yet).
    int64_t last_served_at_ms() const
    { return last_served_at_ms_.load(std::memory_order_relaxed); }

    /// One sentinel poll, as published to the operator surface.
    ///
    /// EVERY AGE IS ITS OWN FIELD. The previous shape carried a single
    /// `stale_age_ms` that the sentinel overwrote with whichever sub-check had
    /// fired, so the same operator field meant io-silence on one poll and
    /// height-skew on the next. An operator field whose meaning depends on
    /// which branch fired is how the 2026-08-07 confusion started.
    /// `stale_age_ms` here is the age of the condition named by `stale_check`,
    /// and nothing else.
    struct ServeStalenessReport {
        uint32_t    observed_height{0};
        int64_t     observed_at_ms{0};
        std::string observed_src{"none"};
        /// D2 had an INDEPENDENT height this poll and therefore ran at all.
        /// False is published as an explicit "unavailable" on the surface —
        /// never as "no skew", which would be the node vouching for itself.
        bool        d2_armed{false};
        bool        stale{false};
        std::string stale_check{"none"};   ///< names which condition `stale` is.
        int64_t     stale_age_ms{0};       ///< age of THAT condition only.
        int64_t     io_silent_ms{0};       ///< D1, always populated.
        int64_t     skew_age_ms{0};        ///< D2, always populated.
        int64_t     serve_quiet_ms{0};     ///< D3, always populated.
    };

    /// Sentinel -> status surface. Publishes what an INDEPENDENT source said
    /// the chain height was, when it said it, which source answered, and the
    /// sentinel's own standing verdict. Called only from the sentinel thread;
    /// takes no lock. `observed_height == 0` means "no source answered", which
    /// is NOT the same claim as "we are current" and must never be rendered as
    /// one.
    void note_serve_observation(const ServeStalenessReport& r) const;

    /// The served-vs-observed staleness block, composed from RELAXED ATOMICS
    /// ONLY — no mutex is taken anywhere on this path.
    ///
    /// PUBLIC on purpose. embedded_arm_status_json() also embeds it, but that
    /// function additionally reads the arm bits behind serve_gate_mutex_, a
    /// lock the SERVE PATH holds (note_arm_decision, work_source.cpp:759). A
    /// status surface reachable only through a lock the failing path holds goes
    /// dark exactly when it is needed, which is the failure this whole lane is
    /// about. /api/node_topology calls THIS directly (main_dash.cpp), so the
    /// staleness block is reachable with zero locks even if the arm block is
    /// contended.
    nlohmann::json serve_staleness_json() const;

    /// F4 — the embedded arm WOULD serve (NodeCoinState::describe_decline()
    /// viable) and no miner is connected, so no template will be sourced to
    /// close the open decline segment. Close it now with terminal=ready-idle
    /// (journal + cumulative ledger, same lock as note_arm_decision). main_dash
    /// calls this from the 30 s diagnostics tick only while sessions == 0.
    /// Returns true when a segment was closed.
    bool note_ready_idle(uint32_t height) const;

private:
    /// Record ONE arm-selection outcome and, if the rate policy says so, emit
    /// the single named line. `why` MUST be the report the selecting branch
    /// returned -- never one recomputed here.
    void note_arm_decision(coin::ServeGateJournal::Served served,
                           const coin::DeclineReport& why,
                           uint32_t height) const;

    /// Record that height `h` was just handed to a miner. Two relaxed stores;
    /// no allocation, no lock, no branch on coin state. This is the ONLY
    /// addition to the serve path and it strictly adds observation — it cannot
    /// change which template is chosen or a single byte of it.
    void note_served_height(uint32_t h) const;
    /// set_on_tip_template_served: report `wd` when it is the first template
    /// served on its previous-block hash.
    void note_tip_template_served(const coin::DashWorkData& wd) const;

    // External dependencies (non-owning references) -- see Lifetime note.
    const coin::NodeCoinState&  coin_state_;    ///< embedded work arm (populated -> Embedded)
    std::function<coin::DashWorkData()> dashd_fallback_;  ///< always-reachable dashd GBT RPC arm (never removed)

    // Submission dispatch (dual-path won-block broadcaster).
    SubmitBlockFn               submit_block_fn_;

    // Config (held by value; const after construction in MVP).
    core::stratum::StratumConfig config_;

    // Network selector for coin-params resolution (address versions + v36 gate).
    bool is_testnet_{false};
    bool is_regtest_{false};  // #961: --regtest payout-address acceptance set
    bool embedded_mainnet_{false};   // gate-lift opt-in: daemonless embedded arm on mainnet
    bool dashd_templates_only_{false};   // DASH v36 network with dashd RPC (or no work source): never serve the embedded arm
    bool gbt_xcheck_{false};         // reward-safety backstop: cross-check embedded creditPool vs dashd
    bool tx_serve_own_set_{false};   // --embedded-tx-serve-own-set: serve own valid tx set instead of dashd-parity swap (DEFAULT OFF)
    // Observability for the own-set referee (lock-free; published in embedded_arm_status_json).
    mutable std::atomic<uint64_t> tx_serve_own_set_serves_{0};      // divergent set served as own (referee passed)
    mutable std::atomic<uint64_t> tx_serve_own_set_failclose_{0};   // divergent set fail-closed to dashd (referee/gate refused)
    // GBT-xcheck quorumroot-dashd-stale classifier state -- the fix for the
    // inverted reward-safety direction at LLMQ DKG commitment boundaries.
    // last_agreed_quorum_root_ is the most recent merkleRootQuorums both the
    // embedded and dashd arms matched on; the classifier KEEPS embedded when
    // dashd's current root REGRESSES to it while embedded ADVANCES past it.
    // Touched only inside the single-flight template re-source, but guarded for
    // defence in depth; mutable because resource_template_now() is const.
    mutable std::mutex quorum_root_cache_mutex_;
    mutable uint256    last_agreed_quorum_root_;
    mutable bool       has_agreed_quorum_root_{false};
    bool pin_splice_xcheck_arm_{false};  // money path: splice pins onto an xcheck-SWAPPED template (default OFF)
    bool pin_splice_block_budget_{false};  // money path: ENFORCE the block-size budget (changes served bytes; default OFF)

    // OBSERVE-only serve-vs-dashd shadow-compare (--embedded-shadow-compare).
    // Unset (default / pure-daemonless) => strict no-op. Never on the hot path:
    // on_serve() only enqueues a copy for a worker thread. Held by shared_ptr so
    // the driver's worker thread outlives no dangling reference at teardown.
    std::shared_ptr<coin::EmbeddedShadowCompare> shadow_compare_;

    // Slow heartbeat for an UNCHANGED decline cause. The transition and any
    // change of cause are emitted immediately regardless; this only bounds how
    // long a steady-state refusal can go unnamed in the journal. Long enough
    // that a per-template path (a re-source every few seconds under load)
    // cannot flood, short enough that any 5-minute window of the journal
    // answers "why is the arm not serving".
    static constexpr int64_t kDeclineHeartbeatSec = 300;

    // Cadence of the cumulative [EMBED-GATE-ROLLUP] line: seconds-per-cause
    // since start with the wall-clock DENOMINATOR printed alongside, so a soak
    // is readable without hand-reconstructing episodes (the #119 follow-up).
    // Hourly is far below the decline heartbeat's flood risk and dense enough
    // that any soak window carries at least one denominator-bearing summary.
    static constexpr int64_t kRollupHeartbeatSec = 3600;

    // DEFECT-3: the serve gate must NAME its refusal. `serve_gate_journal_` is
    // the rate policy (transition / cause-change / heartbeat); `last_decline_`
    // is the most recent DeclineReport as returned BY the arm-selection branch
    // -- never re-derived beside it -- and is what the web surface publishes.
    // Mutable because resource_template_now() is const.
    mutable std::mutex              serve_gate_mutex_;
    mutable coin::ServeGateJournal  serve_gate_journal_{kDeclineHeartbeatSec};
    mutable coin::DeclineReport     last_decline_;
    // Written beside last_decline_ (same decision); see pose_pass_decline_height().
    mutable std::atomic<uint32_t>   pose_pass_decline_height_{0};
    mutable bool                    last_arm_embedded_{false};
    mutable bool                    arm_ever_observed_{false};
    // Monotonic second of the last emitted cumulative roll-up; -1 until the
    // first arm decision, so the first observation seeds the cadence without
    // emitting an empty summary. Guarded by serve_gate_mutex_.
    mutable int64_t                 last_rollup_sec_{-1};

    // CUMULATIVE cross-restart never-a-reject accounting. ServeGateJournal wipes
    // on restart (its clock is process-monotonic steady_clock seconds), so the
    // program-level "% embedded / never-a-reject" figure is per-process. The
    // ledger banks the SAME events the journal sees (from note_arm_decision,
    // under serve_gate_mutex_) into cumulative totals, persisted write-through
    // to serve_gate_ledger_path_ (atomic tmp+rename) on the hourly roll-up tick
    // so the standing claim survives >=3 restarts. Guarded by serve_gate_mutex_.
    mutable coin::ServeGateLedger    serve_gate_ledger_;
    // Persisted backing file; empty until set_serve_gate_ledger_path() (then the
    // ledger accumulates in memory + logs, but never persists). Set once at
    // wiring time; read on the hourly flush. Guarded by serve_gate_mutex_.
    std::string                      serve_gate_ledger_path_;
    // Cross-restart cumulative accounting (flag-gated by serve_gate_state_path_).
    // serve_gate_prior_ is the PRIOR-process state loaded once at the first
    // roll-up tick; null_serve_counters_ are this process's live QC-NULL-SERVE
    // tallies. Both guarded by serve_gate_mutex_; combine()+save happen OFF the
    // lock in note_arm_decision. Empty path => all of this stays dormant.
    std::string                        serve_gate_state_path_;
    mutable coin::ServeGateCumulative  serve_gate_prior_;
    mutable bool                       serve_gate_prior_loaded_{false};
    mutable coin::QcNullServeCounters  null_serve_counters_;

    // ── Serve-staleness observation (lock-free by requirement) ─────────────
    // Written on the serve path (get_current_work_template /
    // build_connection_coinbase) and by the sentinel thread; read by the
    // sentinel and by embedded_arm_status_json BEFORE it takes any lock.
    // `observed_src_` is an index rather than a string precisely so the whole
    // block stays atomic: 0=none 1=rpc 2=peer 3=hdr 4=other (serve_src_name).
    mutable std::atomic<uint32_t> last_served_height_{0};
    mutable std::atomic<int64_t>  last_served_at_ms_{0};
    // set_on_tip_template_served: the last template tip reported (one call
    // per tip). Guarded by its own mutex; never held across the callback.
    TipTemplateServedFn on_tip_template_served_;
    mutable std::mutex  tip_template_served_mutex_;
    mutable uint256     tip_template_served_prev_;
    mutable std::atomic<uint32_t> observed_height_{0};
    mutable std::atomic<int64_t>  observed_at_ms_{0};
    mutable std::atomic<int>      observed_src_{0};
    mutable std::atomic<bool>     serve_d2_armed_{false};
    mutable std::atomic<bool>     serve_stale_{false};
    // Index of the check `serve_stale_` refers to (StaleServeCheck ordering:
    // 0=none 1=io-silence 2=height-skew 3=serve-silence). A NAMED check plus a
    // per-check age, rather than one age field that silently changed meaning.
    mutable std::atomic<int>      serve_stale_check_{0};
    mutable std::atomic<int64_t>  serve_stale_age_ms_{0};
    mutable std::atomic<int64_t>  serve_io_silent_ms_{0};
    mutable std::atomic<int64_t>  serve_skew_age_ms_{0};
    mutable std::atomic<int64_t>  serve_quiet_ms_{0};

    // Atomic state. work_generation_ is mutable: the const template-cache
    // resolve (cached_work) bumps it when a refresh observes a moved tip.
    mutable std::atomic<uint64_t> work_generation_{0};
    std::atomic<uint32_t>       share_bits_{0};
    std::atomic<uint32_t>       share_max_bits_{0};

    // Worker registry (per-connection metadata).
    mutable std::mutex          workers_mutex_;
    std::map<std::string, core::stratum::WorkerInfo> workers_;

    // Best-share callback (from ShareTracker). Empty until wired.
    pool::JobGate               job_gate_{"DASH-STRATUM"};
    mutable std::mutex          best_share_mutex_;
    std::function<uint256()>    best_share_hash_fn_;

    // Best-share (highest-difficulty pseudoshare) reporter. Empty until wired.
    mutable std::mutex          share_difficulty_mutex_;
    ShareDifficultyFn           on_share_difficulty_fn_;

    // Found-block reporter (dashboard recent-blocks card). Empty until wired.
    mutable std::mutex          found_block_mutex_;
    FoundBlockFn                on_found_block_fn_;
    mutable std::mutex          served_arm_mutex_;
    ServedArmFn                 on_served_arm_fn_;

    // Sharechain mint dispatch (stage 4d). Empty until wired.
    mutable std::mutex          mint_share_mutex_;
    MintShareFn                 mint_share_fn_;

    // PPLNS weight walk (stage 4c multi-output path). Empty until wired.
    mutable std::mutex          pplns_mutex_;
    PplnsWeightsFn              pplns_weights_fn_;

    // Producer-job builder (slice 3/3 run-loop mint). Empty until wired.
    mutable std::mutex          producer_job_mutex_;
    ProducerJobFn               producer_job_fn_;

    // Frozen-job registry safety brake (set_store_brake_fn). Empty until wired.
    mutable std::mutex          store_brake_mutex_;
    StoreBrakeFn                store_brake_fn_;
    mutable std::atomic<uint64_t> store_brake_skips_{0};
    bool store_brake_engaged() const;

    // Template cache (stage 4c): the last DashWorkData sourced through the
    // embedded/fallback selector, keyed on work_generation_ + a staleness TTL
    // (kStaleAfter). A failed fetch is negative-cached for kRetryAfter so a
    // down dashd is not hammered by every session's 1 s notify retry timer.
    mutable std::mutex          template_mutex_;
    mutable std::shared_ptr<const coin::DashWorkData> template_cache_;
    mutable uint64_t            template_cache_gen_{0};
    mutable std::chrono::steady_clock::time_point template_cache_at_{};
    // Whether the cached template came from the EMBEDDED arm. Serve-time re-check
    // (soak build-vs-serve skew): an embedded cache HIT is re-validated against
    // the CURRENT coin-state before being served, so a template built with a
    // stale credit-pool seed cannot be served after the seed advances.
    mutable bool                template_cache_is_embedded_{false};
    // Monotonic fire counter for the serve-time re-check FAILURE path (the
    // "cached EMBEDDED template failed serve-time re-check" drop above).
    // Formerly LOG_WARNING-only, so its rate was unmeasurable and any claim
    // about it unfalsifiable. Read via serve_recheck_fail_count() and
    // published in embedded_arm_status_json().
    mutable std::atomic<uint64_t> serve_recheck_fail_count_{0};
    mutable std::chrono::steady_clock::time_point template_last_fail_at_{};
    // Generation the last FAILED sourcing attempt was made against (captured
    // BEFORE the blocking source ran). The negative cache only holds while the
    // generation is unchanged: a bump (tip change / coin-state advance) is an
    // event that changes the answer and must re-source immediately instead of
    // waiting out kRetryAfter (soak0804e resume-quantization fix).
    mutable uint64_t            template_last_fail_gen_{0};
    // Store sequence: names each stored template instance (its TemplateTxHex
    // seq). Any thread that stores (io inline, or the rpc_pool executor).
    mutable std::atomic<uint64_t> template_store_seq_{0};

    // Serve timing (ServeTimingSummary): the open template's samples. Serves
    // record on the serving thread; the lock is held for a sample push, and
    // once per template for its summary (the log line is written after it).
    void note_serve_timing(const coin::DashWorkData& wd, int64_t serve_us,
                           int64_t coinbase_us) const;
    struct ServeTimingAcc {
        ServeTimingSummary    head;          // seq/height/txs/bytes + counts
        std::vector<uint32_t> serve_us;      // capped at kServeTimingSamples
        std::vector<uint32_t> coinbase_us;
    };
    static constexpr size_t kServeTimingSamples = 4096;
    mutable std::mutex                        serve_timing_mutex_;
    mutable ServeTimingAcc                    serve_timing_;
    mutable std::optional<ServeTimingSummary> last_serve_timing_;
    mutable uint64_t                          serve_timing_lines_{0};

    // io-thread-decouple: background single-flight template refresh.
    // refresh_executor_ posts the blocking re-source onto the rpc_pool thread
    // (set_refresh_executor); template_refresh_inflight_ collapses concurrent
    // refreshes to one. Empty executor -> legacy inline-blocking cached_work().
    std::function<void(std::function<void()>)> refresh_executor_;
    mutable std::atomic<bool>   template_refresh_inflight_{false};
};

}  // namespace dash::stratum
