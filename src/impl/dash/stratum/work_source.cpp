// SPDX-License-Identifier: AGPL-3.0-or-later
// dash::stratum::DASHWorkSource -- Stage 4c/4d bodies (issue #732).
//
// 4c (template serving): bridges the armed get_work() seam (#726 -- embedded
// coin-state when seeded, retained dashd GBT fallback otherwise) into the
// template trio the coin-agnostic StratumSession consumes in
// send_notify_work(): get_current_work_template() / get_stratum_merkle_
// branches() / build_connection_coinbase() (coinb1/coinb2 split around the
// 8-byte nonce64 extranonce slot). The DashWorkData snapshot is cached under
// template_mutex_, keyed on work_generation_ + a 30 s staleness TTL, so the
// per-session 1 s notify timers never turn into a dashd RPC storm.
//
// 4d (submit scoring): mining_submit() reconstructs the 80-byte header from
// the frozen JobSnapshot + miner inputs, runs the DASH X11 chained-hash PoW
// (the --selftest-pinned dash::crypto::hash_x11), and classifies: WonBlock ->
// full-block assembly (the same serialization the --mine-block leg uses,
// coin/block_producer.hpp idiom) -> submit_block_fn_ (dual-path won-block
// broadcaster bound in main_dash.cpp); ShareAccept -> mint_share_fn_ seam
// (accept-for-vardiff + LOUD log while unbound); else low-difficulty reject.
// compute_share_difficulty() is the same reconstruction ending in
// diff1 / x11(header), so the coin-agnostic vardiff gate engages.
//
// Coinbase byte-compatibility: the payout split + tx layout reuse the
// EXISTING SSOTs the verifier and the --mine-block producer already share --
// dash::coinbase::compute_dash_payouts (worker_tx || packed_payments ||
// donation tail, the share_check.hpp gentx order) and dash::coinbase::build /
// split_coinb (ref_hash + nonce64 OP_RETURN tail). No second payout or
// serialization implementation exists in this TU by construction.
//
// Embedded / fallback duality (MUST PERSIST): get_work() sources the base
// template through dash::stratum::get_work(), which picks the EMBEDDED arm when
// the node-held NodeCoinState bundle is populated and otherwise falls back to
// the always-reachable dashd GBT RPC arm. The dashd-RPC fallback is never
// removed -- it is the safety + [GBT-XCHECK] cross-check path (operator rule).

#include <impl/dash/stratum/work_source.hpp>

#include <impl/dash/stratum/submit_payee_guard.hpp>  // check_submit_payee (won-block stale-payee gate)
#include <impl/dash/stratum/won_block_record.hpp>    // won_block_height (the JOB's height, not the cache's)
#include <impl/dash/coin/serve_gate_rollup_json.hpp>  // serve_gate_rollup_json — #119 follow-up web leg (per-cause TIME)
#include <impl/dash/coin/serve_gate_ledger_json.hpp>  // serve_gate_ledger_{to_json,save,load} — cumulative cross-restart accounting
#include <impl/dash/coinbase_builder.hpp>     // compute_dash_payouts, build, split_coinb, merkle helpers
#include <impl/dash/coin/block_producer.hpp>  // compute_merkle_root, append_compact_size, target_from_nbits
#include <impl/dash/coin/subsidy.hpp>         // is_superblock_height (the store brake's skip rule)
#include <impl/dash/crypto/hash_x11.hpp>      // dash::crypto::hash_x11 (X11 PoW SSOT)
#include <impl/dash/params.hpp>               // dash::make_coin_params
#include <impl/dash/coin/vendor/cbtx.hpp>     // vendor::parse_cbtx (GBT-xcheck creditPool)
#include <impl/dash/coin/special_tx_pool_delta.hpp> // #107: explain the pool delta
#include <impl/dash/coin/tx_serve_referee.hpp>  // tx-serve internal-consistency referee (own-set vs dashd-parity)
#include <impl/dash/coin/gbt_quorum_staleness.hpp>   // GBT-xcheck quorumroot-dashd-stale classifier
#include <impl/dash/coin/gbt_xcheck_collateral.hpp>  // GBT-xcheck modulo-collateral label
#include <impl/dash/coin/gbt_xcheck_dashd_only_collateral.hpp>  // GBT-xcheck modulo-dashd-only-collateral label
#include <impl/dash/coin/serve_staleness.hpp> // serve-staleness sentinel (steady_now_ms + the incident catalogue)

#include <core/address_utils.hpp>             // core::CoinAddressAcceptance (the payout acceptance published in the ctor)
#include <core/log.hpp>
#include <core/target_utils.hpp>              // chain::target_to_difficulty

#include <btclibs/util/strencodings.h>        // ParseHex, HexStr

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <mutex>
#include <span>
#include <sstream>
#include <utility>

namespace dash::stratum {

namespace {

// Template staleness TTL: even without a work_generation bump (tip signal),
// re-source the template so ntime/mempool drift is bounded. Mirrors the ~30 s
// GBT re-poll every stratum sibling uses.
constexpr auto kStaleAfter = std::chrono::seconds(30);
// Negative-cache window after a failed sourcing attempt (set-gap / dashd
// down): sessions retry notify every 1 s -- don't turn that into an RPC storm.
constexpr auto kRetryAfter = std::chrono::seconds(5);

// Serve timing span (DASHWorkSource::ServeTimingSummary): when THIS thread's
// current session serve started, i.e. its get_current_work_template() call.
// A span longer than kServeSpanMax is not a serve (an aborted serve left the
// start behind) and is not measured.
struct ServeSpanStart {
    const void* owner{nullptr};
    std::chrono::steady_clock::time_point at{};
};
thread_local ServeSpanStart t_serve_span;
constexpr auto kServeSpanMax = std::chrono::seconds(5);

inline int64_t elapsed_us(std::chrono::steady_clock::time_point from,
                          std::chrono::steady_clock::time_point to)
{
    return std::chrono::duration_cast<std::chrono::microseconds>(to - from).count();
}

// p-th percentile (nearest rank below) of an unsorted sample; 0 when empty.
inline uint32_t percentile_us(std::vector<uint32_t> v, unsigned p)
{
    if (v.empty()) return 0;
    const size_t k = (v.size() - 1) * p / 100;
    std::nth_element(v.begin(), v.begin() + static_cast<std::ptrdiff_t>(k), v.end());
    return v[k];
}

// Stratum sends ntime/nonce/nbits as big-endian hex; sscanf(%x) decodes them.
inline uint32_t parse_be_hex_u32(const std::string& s)
{
    uint32_t v = 0;
    std::sscanf(s.c_str(), "%x", &v);
    return v;
}

// One merkle ascent step: sha256d(left||right) over the two LE-internal
// 32-byte node hashes (per-coin isolation: the dash-local pair fold, same
// idiom as coin/block_producer.hpp's compute_merkle_root inner step).
inline uint256 merkle_pair(const uint256& left, const uint256& right)
{
    unsigned char buf[64];
    std::memcpy(buf,      left.data(),  32);
    std::memcpy(buf + 32, right.data(), 32);
    return dash::coinbase::sha256d(std::span<const unsigned char>(buf, 64));
}

// Extract the 20-byte pubkey hash from a canonical P2PKH scriptPubKey
// (76 a9 14 <20B> 88 ac). DASH sharechain payouts are pubkey-hash keyed
// (share_check.hpp: pubkey_hash_to_script2), so this is the address shape a
// miner must authorize with to earn credit. Returns false for any other shape.
inline bool p2pkh_pubkey_hash(const std::vector<unsigned char>& script, uint160& out)
{
    if (script.size() != 25) return false;
    if (script[0] != 0x76 || script[1] != 0xa9 || script[2] != 0x14
        || script[23] != 0x88 || script[24] != 0xac) return false;
    std::memcpy(out.begin(), script.data() + 3, 20);
    return true;
}

}  // namespace

DASHWorkSource::DASHWorkSource(const coin::NodeCoinState& coin_state,
                               std::function<coin::DashWorkData()> dashd_fallback,
                               SubmitBlockFn submit_fn,
                               core::stratum::StratumConfig config,
                               bool is_testnet)
    : coin_state_(coin_state)
    , dashd_fallback_(std::move(dashd_fallback))
    , submit_block_fn_(std::move(submit_fn))
    , config_(std::move(config))
    , is_testnet_(is_testnet)
{
    // X11 uses the standard Bitcoin diff-1 scale (p2pool-dash net
    // DUMB_SCRYPT_DIFF = 1) -- override the StratumConfig default (65536, the
    // scrypt convention) exactly as the SHA256d BTC work source does. Without
    // this the advertised mining.set_difficulty is inflated 65536x and X11
    // miners self-throttle into never submitting.
    config_.set_difficulty_multiplier = 1.0;
    // Runtime coin tag for the coin-agnostic core log lines (#732 secondary
    // defect: the core hardcoded "[LTC]" and a DASH binary logged LTC).
    if (config_.coin_symbol.empty())
        config_.coin_symbol = "DASH";
    // Stale-payee fix: DASH's coinbase validity is height-bound (the
    // masternode payee rotates EVERY block), so the stratum session must
    // NEVER assemble a job from mixed template fetches — it requires the
    // atomic header+coinbase snapshot build_connection_coinbase() returns
    // (WorkSnapshot::has_header) and suppresses the job otherwise. This also
    // makes the core's legacy stub-coinbase fallback unreachable for DASH.
    config_.require_job_snapshot = true;
    // Dash Core v24 deploys v24 on version bit 13 and evo_shares on bit 14;
    // a rolled version must not clear or set them (BIP320's 0x1fffe000 would
    // let it). Bits 15..28 stay rollable.
    config_.version_rolling_pool_mask = 0x1fff8000u;
    // Vardiff target share rate: adopt p2pool-dash's FIELD-TUNED default of 10s
    // per pseudoshare (p2pool-dash/p2pool/main.py:1153 default=10., dest='share_rate'),
    // not the 3s jtoomim/BTC default (stratum_types.hpp:40). DASH's variable X11
    // hashrate at 3s recomputes vardiff 3.3x as often and chases the variance,
    // producing the observed oscillation (1170->2264->1405->2041 in minutes) and
    // the ~28% "Low difficulty share" reject storm. 10s cuts retarget frequency
    // 3.3x and stabilises vardiff at the source. DASH-only; other coins keep the
    // 3s StratumConfig default. Pairs with the per-job issued_difficulty grace.
    config_.target_time = 10.0;
    // Use the stable-by-construction hashrate-based vardiff (D = H_est*target/2^32)
    // instead of the ratio-feedback loop, which still limit-cycles ~2-3x even at
    // 10s for variable X11 hashrate — the residual "Low difficulty share" rejects.
    // Derived directly from a smoothed hashrate, so it cannot oscillate. DASH-only;
    // other coins keep the legacy ratio path (use_hashrate_vardiff=false).
    config_.use_hashrate_vardiff = true;
    // A session whose miner names no difficulty starts at 1, not at the
    // 0.0005 floor: firmware that reads mining.set_difficulty as an integer
    // reads 0.0005 as 0, never submits a share, and vardiff, which moves only
    // on shares, never raises it. 1 is on the hashrate vardiff's power-of-two
    // grid, and the bounds stay [min_difficulty, max_difficulty], so a slow
    // rig still goes below 1 after its shares. --stratum-start-difficulty
    // overrides it (set_start_difficulty).
    config_.start_difficulty = 1.0;
    // ── Zombie-session leak fix (production): OPT DASH IN to the live-session
    // hygiene knobs (default-off in StratumConfig so other coins are unchanged).
    // A NAT-dropped rig's TCP session is never FIN/RST'd, so socket_.is_open()
    // stays true forever and the session is never reaped -- every failed retry
    // minted an immortal subscribed session drawing full per-notify job builds
    // (66 sockets for ~23 rigs). Transport/liveness only; consensus-neutral.
    config_.tcp_keepalive_enabled    = true;   // kernel probes dead NAT paths (root fix)
    config_.tcp_keepalive_idle_sec   = 60;
    config_.tcp_keepalive_interval_sec = 10;
    config_.tcp_keepalive_count      = 3;       // ~90 s to detect a dead peer
    config_.handshake_timeout_sec    = 30;      // drop never-authorize probes
    // Idle reaper is a BACKSTOP to TCP keepalive (the real liveness authority),
    // not the primary zombie killer. 1800 s + the keepalive-aware skip in
    // start_idle_reaper() means an authorized rig on a high fixed-diff suffix
    // (e.g. ADDR+4096 at modest X11 hashrate -> multi-minute share intervals) is
    // NEVER reaped for idleness while its socket is keepalive-validated; only
    // genuinely dead / never-authorized sessions are reclaimed.
    config_.session_idle_timeout_sec = 1800;
    config_.max_write_queue_depth    = 256;     // drop a stuck-write dead peer
    // Idle keepalive-notify (coupled with the #751 idle-reconnect churn fix):
    // measured Antminer D9 rigs DROP a pool connection that receives no
    // mining.notify for 60.0 s (then retry after 30 s). Until the #751 fix, the
    // CoindRPC idle-reconnect churn re-broadcast work every ~30 s and was the
    // ONLY thing keeping idle BACKUP pool connections alive; reducing that churn
    // without feeding idle sessions would make every idle backup flap every
    // ~90 s. Re-notify the CURRENT job (non-clean, so no ASIC work reset) every
    // 25 s -- comfortably under the 60 s watchdog -- so any node is a stable
    // backup regardless of slot/path/RPC-timeout settings.
    config_.keepalive_notify_sec     = kKeepaliveNotifySec;   // 25 s
    // The idle repeat above and a job after a difficulty change carry the work
    // of the job before them. Some rigs start each job's search from the
    // beginning: the new time makes such a job new work.
    config_.new_time_per_job         = true;
    // The same result sent twice on one job is counted and dispatched once; the
    // repeat is refused with error 22 (p2pool work.py received_header_hashes).
    config_.reject_duplicate_submits = true;
    // #961: a share carries the payout its job was built with, and the stratum
    // session sets that payout from the login at mining.authorize and at each
    // job build, classified against StratumConfig.payout_*. Publish DASH's own
    // acceptance set here (mainnet 76/16, testnet 140/19, no bech32; regtest
    // reuses the testnet bytes) so a foreign-coin login is refused at that door
    // even when a caller never calls set_payout_acceptance. main_dash and the
    // v37 main publish this same set; a set the caller passes in is kept, and
    // set_payout_acceptance refuses an empty one, so the set is never empty.
    if (config_.payout_p2pkh_versions.empty() && config_.payout_p2sh_versions.empty()
        && config_.payout_bech32_hrps.empty()) {
        const auto acc = dash::address_acceptance(is_testnet_, /*regtest=*/false);
        config_.payout_p2pkh_versions = acc.p2pkh_versions;
        config_.payout_p2sh_versions  = acc.p2sh_versions;
        config_.payout_bech32_hrps    = acc.bech32_hrps;
    }
    LOG_INFO << "[DASH-STRATUM] DASHWorkSource constructed"
             << " (min_diff=" << config_.min_difficulty
             << " max_diff=" << config_.max_difficulty
             << " start_diff=" << config_.start_difficulty
             << " target_time=" << config_.target_time
             << "s vardiff=" << (config_.vardiff_enabled ? "on" : "off")
             << " dashd_fallback=" << (dashd_fallback_ ? "wired" : "UNSET")
             << " submit_fn=" << (submit_block_fn_ ? "wired" : "UNSET") << ")";
    if (!dashd_fallback_) {
        // The fallback is the always-reachable safety arm; an unbound one means
        // a set-gap (unpopulated bundle) would have NOTHING to source from.
        LOG_WARNING << "[DASH-STRATUM] dashd_fallback UNSET -- get_work() on a "
                       "coin-state set-gap has no template source (embedded arm "
                       "only). Bind the dashd GBT RPC fallback in main_dash.cpp.";
    }
}

DASHWorkSource::~DASHWorkSource() = default;

bool DASHWorkSource::set_payout_acceptance(std::vector<uint8_t> p2pkh_versions,
                                           std::vector<uint8_t> p2sh_versions,
                                           std::vector<std::string> bech32_hrps)
{
    // #961: the share's payout is the job's, and the job's payout is built at
    // the session's door from this set. An empty set would switch that door
    // to the chain-agnostic address_to_script (any coin's address built into
    // a payout), so it is never applied: the current set, never empty, stays.
    if (p2pkh_versions.empty() && p2sh_versions.empty() && bech32_hrps.empty()) {
        std::ostringstream cur;
        for (auto v : config_.payout_p2pkh_versions) cur << ' ' << static_cast<unsigned>(v);
        cur << " /";
        for (auto v : config_.payout_p2sh_versions) cur << ' ' << static_cast<unsigned>(v);
        LOG_ERROR << "[DASH-STRATUM] set_payout_acceptance REFUSED an empty payout-address "
                     "acceptance set: the stratum door would accept any coin's address "
                     "(#961). Keeping the current set (p2pkh / p2sh versions:"
                  << cur.str() << ")";
        return false;
    }
    config_.payout_p2pkh_versions = std::move(p2pkh_versions);
    config_.payout_p2sh_versions  = std::move(p2sh_versions);
    config_.payout_bech32_hrps    = std::move(bech32_hrps);
    return true;
}

// ─────────────────────────────────────────────────────────────────────────────
// Fused get_work(): the single miner-facing entry point. Thin node-bound
// adapter over the free dash::stratum::get_work() capstone (#698) -- source the
// base template off the node-held coin-state (embedded when populated, retained
// dashd fallback on a set-gap) and assemble the per-miner job targets over it.
// ─────────────────────────────────────────────────────────────────────────────
GetWork DASHWorkSource::get_work(const WorkJobTargetInputs& job_in) const
{
    // Mainnet embedded gate (see resource_template_now): default OFF keeps an
    // unconfigured mainnet node on the reward-safe dashd fallback (fail-closed);
    // testnet/regtest and the --embedded-mainnet opt-in run the embedded arm.
    if ((!is_testnet_ && !embedded_mainnet_) || dashd_templates_only_) {
        coin::DashWorkData w =
            dashd_fallback_ ? dashd_fallback_() : coin::DashWorkData{};
        // THE THIRD FALLBACK PRODUCER, and the last silent one. This legacy
        // adapter builds a dashd template without ever consulting the pin gate.
        // It is believed unreachable on the serve path (serving goes through
        // cached_work()/resource_template_now), but "believed unreachable" is
        // exactly the assumption that cost block h=2518044 -- so if it ever
        // does serve with pins configured, it says so instead of quietly
        // shipping a template without them.
        if (coin_state_.has_pinned_local_txs()) {
            static std::once_flag legacy_pin_path_logged;
            std::call_once(legacy_pin_path_logged, [] {
                LOG_WARNING << "[dashd-splice] pinned tx EXCLUDED "
                               "cause=legacy-get-work-path txid=(all) "
                               "-- DASHWorkSource::get_work() sourced a dashd "
                               "template directly; this adapter runs no pin "
                               "gate and no splice";
            });
        }
        return GetWork{ coin::WorkSource::DashdFallback, std::move(w),
                        assemble_work_job_targets(job_in) };
    }
    // Qualify the free function explicitly: unqualified `get_work` in this
    // member body resolves to THIS member (class scope shadows the namespace),
    // so name the capstone by its namespace to avoid a self-call.
    return ::dash::stratum::get_work(coin_state_, dashd_fallback_, job_in);
}

// ─────────────────────────────────────────────────────────────────────────────
// IWorkSource: config + read-only state -- real now.
// ─────────────────────────────────────────────────────────────────────────────

std::function<uint256()> DASHWorkSource::get_best_share_hash_fn() const
{
    std::lock_guard<std::mutex> lk(best_share_mutex_);
    return best_share_hash_fn_;  // empty until set_best_share_hash_fn() wires it
}

std::string DASHWorkSource::get_current_gbt_prevhash() const
{
    // GBT-conventional BE display hex of the tip the pool mines on -- a PURE
    // template_mutex_-guarded PEEK of the cached snapshot, same shape as
    // peek_template(). Empty on a set-gap (cache null) -- a truthful absence,
    // never a fabricated tip id.
    //
    // 2026-08-07/08 production freeze fix (0 of 26 rigs, twice): this getter's only
    // production caller is StratumSession::handle_submit's DOA statistics
    // compare (stratum_server.cpp), which runs PER SHARE SUBMIT on the single
    // io thread. Routing it through cached_work() ran the serve-time embedded
    // re-check -- embedded_template_emit_ok -> CSimplifiedMNList::
    // CalcMerkleRoot -- per submit: ~17 submits/s x ~2000 masternodes = ~68k
    // SHA256d/s on the io thread; the stratum recvQ grew 7 -> 62 MB and the
    // served tip froze. A submit-time tip READ must not evaluate the serve
    // gate, must not reset or re-source the cache, and must not record a
    // served height (note_served_height belongs to the getters through which
    // a height actually LEAVES the node: get_current_work_template /
    // build_connection_coinbase). The DOA compare is brace-scoped, guarded by
    // !current_prevhash.empty(), and statistics-only by its own comment -- a
    // stale peek costs at worst one wrong DOA counter tick, never a wrong
    // share or block.
    std::lock_guard<std::mutex> lk(template_mutex_);
    if (!template_cache_) return {};
    return template_cache_->m_previous_block.GetHex();
}

bool DASHWorkSource::has_merged_chain(uint32_t /*chain_id*/) const
{
    // DASH V36: standalone X11 parent, no merged mining. (Any future
    // merged-mining seam folds in at v37; never fabricated here.)
    return false;
}

// ─────────────────────────────────────────────────────────────────────────────
// IWorkSource: per-connection bookkeeping -- minimal but real now.
// ─────────────────────────────────────────────────────────────────────────────

void DASHWorkSource::register_stratum_worker(const std::string& session_id,
                                             const core::stratum::WorkerInfo& info)
{
    std::lock_guard<std::mutex> lk(workers_mutex_);
    workers_[session_id] = info;
    LOG_INFO << "[DASH-STRATUM] worker registered: session=" << session_id
             << " user=" << info.username;
}

void DASHWorkSource::unregister_stratum_worker(const std::string& session_id)
{
    std::lock_guard<std::mutex> lk(workers_mutex_);
    auto it = workers_.find(session_id);
    if (it != workers_.end()) {
        LOG_INFO << "[DASH-STRATUM] worker unregistered: session=" << session_id
                 << " user=" << it->second.username
                 << " accepted=" << it->second.accepted
                 << " rejected=" << it->second.rejected
                 << " stale=" << it->second.stale;
        workers_.erase(it);
    }
    // Unknown session_id: idempotent no-op (the server may double-unregister on
    // a racing disconnect) -- never a crash.
}

void DASHWorkSource::update_stratum_worker(const std::string& session_id,
                                           double hashrate, double dead_hashrate,
                                           double difficulty,
                                           uint64_t accepted, uint64_t rejected,
                                           uint64_t stale)
{
    std::lock_guard<std::mutex> lk(workers_mutex_);
    auto it = workers_.find(session_id);
    if (it == workers_.end()) return;  // update for an unregistered session: drop.
    if (accepted > it->second.accepted)
        it->second.last_accepted_at = std::chrono::steady_clock::now();
    it->second.hashrate      = hashrate;
    it->second.dead_hashrate = dead_hashrate;
    it->second.difficulty    = difficulty;
    it->second.accepted      = accepted;
    it->second.rejected      = rejected;
    it->second.stale         = stale;
}

void DASHWorkSource::update_stratum_worker_rtt(const std::string& session_id, double rtt_ms)
{
    std::lock_guard<std::mutex> lk(workers_mutex_);
    auto it = workers_.find(session_id);
    if (it == workers_.end()) return;  // update for an unregistered session: drop.
    it->second.rtt_ms = rtt_ms;
}

std::map<std::string, core::stratum::WorkerInfo>
DASHWorkSource::get_stratum_workers() const
{
    std::lock_guard<std::mutex> lk(workers_mutex_);
    return workers_;   // copy under lock -- dashboard stats seam
}

std::shared_ptr<const coin::DashWorkData> DASHWorkSource::peek_template() const
{
    std::lock_guard<std::mutex> lk(template_mutex_);
    return template_cache_;   // last-sourced snapshot; no refresh triggered
}

int64_t DASHWorkSource::peek_template_age_sec() const
{
    std::lock_guard<std::mutex> lk(template_mutex_);
    if (!template_cache_) return -1;
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::steady_clock::now() - template_cache_at_)
        .count();
}

// ─────────────────────────────────────────────────────────────────────────────
// READ-ONLY observability: /embedded_template.
//
// A JSON snapshot of the LAST embedded template this node SERVED to miners.
// Everything here reads the cached peek_template() snapshot -- an immutable
// shared_ptr<const DashWorkData> -- plus pure, coin-state-free helpers
// (make_coin_params over the is_testnet_ member, compute_dash_payouts, build,
// the coinbase merkle helpers). It touches NO NodeCoinState and takes NO lock
// the serve path holds, so it is safe from the dashboard HTTP thread, costs
// nothing when unpolled, and cannot perturb the coinbase the miners hash.
//
// The byte-binding contract (the harness acceptance test): txs[] is exactly the
// leaf set [tx1..txN] folded (with a coinbase placeholder at leaf 0) into the
// served coinbase merkle root, and merkle_branch[] is recomputed from that SAME
// cached snapshot -- so recomputing the stratum branch from txs[] txids
// reproduces the branch miners received.
// ─────────────────────────────────────────────────────────────────────────────
nlohmann::json DASHWorkSource::embedded_template_json() const
{
    auto wd = peek_template();   // last-served snapshot; no fetch, no coin-state
    if (!wd) {
        return nlohmann::json{
            {"state", "no_template_served_yet"},
            {"note",  "no embedded template has been sourced yet -- poll again"}};
    }

    nlohmann::json out = nlohmann::json::object();
    out["state"]             = "ok";
    out["height"]            = wd->m_height;
    out["previousblockhash"] = wd->m_previous_block.GetHex();
    out["version"]           = wd->m_version;
    out["nbits"]             = dash::coinbase::be_hex_u32(wd->m_bits);
    out["curtime"]           = static_cast<uint64_t>(
        wd->m_curtime ? wd->m_curtime
                      : static_cast<uint32_t>(std::time(nullptr)));
    if (wd->m_mintime)
        out["mintime"] = wd->m_mintime;
    out["coinbasevalue_duffs"] = wd->m_coinbase_value;
    out["template_age_sec"]    = peek_template_age_sec();

    // ── The served tx set (byte-binding subject) ─────────────────────────
    // txid is the block-explorer display form (GetHex, reverse-of-internal),
    // matching dashd's getrawtransaction / testmempoolaccept output so the
    // harness can correlate a served tx to dashd's verdict directly. The
    // merkle helpers below fold the INTERNAL bytes (GetChars) -- a consumer
    // reproducing the branch reverses each txid back to internal order.
    nlohmann::json txs = nlohmann::json::array();
    uint64_t total_fees = 0;
    for (size_t i = 0; i < wd->m_tx_hashes.size(); ++i) {
        nlohmann::json tx = nlohmann::json::object();
        tx["txid"] = wd->m_tx_hashes[i].GetHex();
        if (i < wd->m_tx_data_hex.size())
            tx["raw"] = wd->m_tx_data_hex[i];
        if (i < wd->m_tx_fees.size()) {
            tx["fee_duffs"] = wd->m_tx_fees[i];
            total_fees += wd->m_tx_fees[i];
        }
        txs.push_back(std::move(tx));
    }
    out["txs"]              = std::move(txs);
    out["total_fees_duffs"] = total_fees;

    // The contiguous mempool-sourced range of the body (the only range the
    // validity gate should probe: type-6 quorum commitments and a zero-fee
    // pinned donation are refused by relay policy BY DESIGN).
    out["mempool_tx_first_index"] = wd->m_mempool_tx_first_index;
    out["mempool_tx_count"]       = wd->m_mempool_tx_count;
    if (!wd->m_txset_empty_cause.empty())
        out["txset_empty_cause"] = wd->m_txset_empty_cause;

    // ── The served stratum merkle branch (recomputed from THIS snapshot) ──
    // Identical construction to get_stratum_merkle_branches(): [placeholder,
    // tx1..txN] with a coinbase placeholder at leaf 0. Emitted so the harness
    // has the reference branch to bind txs[] against.
    {
        std::vector<uint256> leaves;
        leaves.reserve(1 + wd->m_tx_hashes.size());
        leaves.push_back(uint256::ZERO);
        leaves.insert(leaves.end(), wd->m_tx_hashes.begin(), wd->m_tx_hashes.end());
        auto branch_hex = dash::coinbase::merkle_branches_hex(
            dash::coinbase::merkle_branches_raw(leaves));
        out["merkle_branch"] = branch_hex;
    }

    // ── Canonical template coinbase (pure assembly, no coin state) ────────
    // Zero extranonce, no miner payout (whole worker portion -> donation
    // tail), assembled through the SAME SSOTs the serve path uses. Lets the
    // harness fold a concrete merkleroot; the per-session miner payout +
    // extranonce vary but the masternode/superblock/CbTx outputs and the tx
    // set the coinbase commits to do not.
    try {
        const core::CoinParams params = dash::make_coin_params(is_testnet_);
        std::map<std::vector<unsigned char>, uint64_t> weights;  // empty
        uint160 finder_pkh;                                      // zero
        auto tx_outs = dash::coinbase::compute_dash_payouts(
            wd->m_coinbase_value, wd->m_packed_payments, finder_pkh,
            weights, /*total_weight=*/0, params);
        dash::coinbase::CoinbaseLayout layout = dash::coinbase::build(
            *wd, tx_outs,
            dash::SharechainConfig::coinbase_text(params.is_testnet),
            params, /*ref_hash=*/uint256::ZERO);

        out["coinbase_hex"] = HexStr(layout.bytes);
        out["coinbase_note"] =
            "canonical template coinbase (zero extranonce, no miner payout); "
            "per-session miner payout + extranonce vary";

        // Full-block merkle root over [coinbase_txid, tx1..txN].
        const uint256 cb_txid = dash::coin::coinbase_txid(layout.bytes);
        std::vector<uint256> block_leaves;
        block_leaves.reserve(1 + wd->m_tx_hashes.size());
        block_leaves.push_back(cb_txid);
        block_leaves.insert(block_leaves.end(),
                            wd->m_tx_hashes.begin(), wd->m_tx_hashes.end());
        out["coinbase_txid"] = cb_txid.GetHex();
        out["merkleroot"]    = dash::coin::compute_merkle_root(block_leaves).GetHex();
    } catch (const std::exception& e) {
        // Never a 500: report the canonical-coinbase failure inline and still
        // serve the tx set + branch (the byte-binding subject).
        out["coinbase_hex"]  = nullptr;
        out["merkleroot"]    = nullptr;
        out["coinbase_note"] = std::string("canonical coinbase unavailable: ") + e.what();
    }

    // ── CbTx (DIP4 coinbase special-tx payload) ──────────────────────────
    out["coinbase_payload_hex"] = HexStr(wd->m_coinbase_payload);
    coin::vendor::CCbTx cbtx;
    if (coin::vendor::parse_cbtx(wd->m_coinbase_payload, cbtx)) {
        nlohmann::json cb = nlohmann::json::object();
        cb["version"]           = cbtx.nVersion;
        cb["height"]            = cbtx.nHeight;
        cb["merkleRootMNList"]  = cbtx.merkleRootMNList.GetHex();
        if (cbtx.nVersion >= coin::vendor::CCbTx::VERSION_MERKLE_ROOT_QUORUMS)
            cb["merkleRootQuorums"] = cbtx.merkleRootQuorums.GetHex();
        if (cbtx.nVersion >= coin::vendor::CCbTx::VERSION_CLSIG_AND_BALANCE) {
            cb["bestCLHeightDiff"]  = cbtx.bestCLHeightDiff;
            cb["bestCLSig_present"] = cbtx.has_best_cl_signature();
            cb["creditPoolBalance"] = cbtx.creditPoolBalance;
        }
        out["cbtx"] = std::move(cb);
    } else {
        out["cbtx"] = nullptr;
    }

    // ── Superblock (governance treasury) outputs this coinbase pays ───────
    // Read from the snapshot's own m_superblock_payments -- the payees the
    // builder appended to m_packed_payments -- so it cannot disagree with
    // coinbase_hex. This used to be a hardcoded {active:false} placeholder:
    // at mainnet superblock 2558864 the served coinbase paid all six treasury
    // payees while this field reported none. active=false with no payouts on
    // an ordinary block or an unfunded superblock height. Payee is base58, or
    // "!"+script hex for a non-standard script (the m_packed_payments form).
    {
        nlohmann::json payouts = nlohmann::json::array();
        uint64_t sb_total = 0;
        for (const auto& pp : wd->m_superblock_payments) {
            payouts.push_back(nlohmann::json{
                {"payee",        pp.payee},
                {"amount_duffs", pp.amount}});
            sb_total += pp.amount;
        }
        const bool active = !payouts.empty();
        out["superblock"] = nlohmann::json{
            {"active",      active},
            {"payouts",     std::move(payouts)},
            {"total_duffs", sb_total}};
    }

    return out;
}

// ─────────────────────────────────────────────────────────────────────────────
// IWorkSource: work generation -- Stage 4c (the template trio).
// ─────────────────────────────────────────────────────────────────────────────

namespace detail {

// ─────────────────────────────────────────────────────────────────────────────
// THE ONE PLACE a pinned donation tx meets a SERVED dashd-fallback template.
//
// resource_template_now() has TWO producers of a served dashd-fallback
// template, and before this only one of them spliced:
//
//   (1) the declined-embedded branch  -- the fallback GBT, spliced inline;
//   (2) the GBT-xcheck swap           -- replaces an EMBEDDED selection that
//       ALREADY carries the pins with a fresh dashd_fallback_() template, and
//       ran no splice and logged no refusal.
//
// Measured on the production primary 2026-08-07 22:33:35 -> 23:32:45: of 197
// distinct served dashd-fallback templates, 131 came from (1) and 66 from (2).
// One of the 66 won block h=2518044 and the four pinned donation transactions
// were not in it -- 57 ms after the embedded builder had logged all four as
// INCLUDED on the template that was then thrown away.
//
// Running here, on the FINAL selection, means every producer passes through
// one gate. Two rules make the outcome legible:
//   * A pin either RIDES or leaves a NAMED cause. "Absent, no record" is the
//     defect itself -- it is indistinguishable from code that never ran.
//   * Every new decision FAILS TOWARD EXCLUSION. Dropping a zero-fee donation
//     pin costs the donation; a bad or oversize pin costs the whole block.
void splice_pins_onto_served_fallback(
    coin::DashWorkData& w,
    const std::vector<coin::MutableTransaction>* pins,
    const std::vector<coin::PinVerdict>& verdicts,
    bool from_xcheck_swap,
    bool xcheck_arm_enabled,
    bool block_budget_enabled)
{
    if (pins == nullptr || pins->empty()) return;   // nothing configured

    const char* const kArm = "dashd-splice";
    const std::string site = from_xcheck_swap ? " site=xcheck-swap"
                                              : " site=declined-embedded";

    auto pin_value = [](const coin::MutableTransaction& pin) {
        int64_t v = 0;
        for (const auto& o : pin.vout) v += o.value;
        return v;
    };

    auto record = [&](const coin::MutableTransaction& pin, bool included,
                      const char* cause, uint32_t gate_h) {
        coin::PinOutcome o;
        o.txid            = coin::dash_txid(pin);
        o.included        = included;
        o.cause           = included ? std::string() : std::string(cause);
        o.gate_height     = gate_h;
        o.template_height = w.m_height;
        o.value           = pin_value(pin);
        w.m_pin_outcomes.push_back(std::move(o));
    };

    // ── THE DROP ALARM ────────────────────────────────────────────────────
    // Emitted once per SERVED template that is missing at least one pin, at
    // WARNING, naming the count, the height, the satoshi value at stake and
    // every distinct cause. Runs on every exit path below (including the
    // count-mismatch early return), which is why it is a named lambda and not
    // a tail block.
    //
    // It exists because C1 of the review verdict is correct: with
    // --pin-splice-xcheck-arm at its default OFF the h=2518044 loss shape is
    // unchanged in BYTES -- the four pins are still absent from every swapped
    // template. What changes is that the loss is now stated, per template,
    // with the cause named and the money counted. An operator reading
    // "pins=0/4" learns nothing; an operator reading
    // "DONATION-DROPPED 4/4 pins h=2518044 value=... cause=xcheck-swap-pin-gate-off"
    // knows exactly what is being given up and which flag buys it back.
    //
    // WHAT THE ALARM ASSERTS, and therefore what it may NOT fire on. The WARNING
    // says "this template IS SERVED without the donation; if it wins, that value
    // does not land". That sentence is a claim about ONE fact: is the txid in
    // w.m_tx_hashes or not. `included` does not answer it -- `included` records
    // what THE SPLICE did (did this call append?), and a pin can be refused by
    // this function while sitting in the template anyway, because the template
    // we splice ONTO is not ours. The dashd fallback arm serves a template dashd
    // built from ITS mempool, which can already carry the donation.
    //
    // So the alarm keys on PRESENCE, not on the refusal cause. Keying on the
    // cause string is what shipped first and it was one refusal shape short:
    // `already-in-template` is only reached by guard (f) below, and FIVE guards
    // run before it and `continue` with a different cause -- the verdict-count
    // early return, (a) !v.ok, (b) xcheck-swap-pin-gate-off, (c) height
    // mismatch, (d)/(e) the size caps. Any of those on a pin dashd already
    // included reproduces the self-contradicting line this branch exists to
    // kill --
    //   pins=1/1 pin_cause=input-missing-or-spent DONATION-DROPPED 1/1 pins h=…
    // -- pins=1/1 counted by txid PRESENCE (served_pins_field, below) against a
    // DONATION-DROPPED counted by splice outcome, in one string.
    //
    // (a) is not a hypothetical: the embedded UTXO view is built forward from
    // the height we started at, so a coin older than that reads back
    // input-missing-or-spent (mempool.hpp:205 and the SECOND SOURCE note at
    // :212, added after the production primary refused a valid pin exactly so).
    //
    // The presence test subsumes the cause-string skip, which is therefore GONE
    // rather than kept beside it: two keys for one condition would leave this
    // one un-mutable -- delete the presence test and the already-in-template
    // shapes would still pass on the string, and a guard that cannot be made to
    // fail is not a guard.
    //
    // An alarm that also fires where the money DID land is worth less than
    // nothing: block 2518044 dropped four pins and block 2518186 landed all
    // four, same node, same arm, same pin set -- the next operator reading a
    // DONATION-DROPPED line has to be able to believe it.
    auto raise_drop_alarm = [&]() {
        size_t      dropped = 0;
        int64_t     lost    = 0;
        std::string causes;
        for (const auto& o : w.m_pin_outcomes) {
            if (o.included) continue;
            // THE TRUTH CONDITION: is it in the template we are about to serve?
            if (std::find(w.m_tx_hashes.begin(), w.m_tx_hashes.end(), o.txid)
                != w.m_tx_hashes.end())
                continue;  // refused by the splice, SERVED by the template
            ++dropped;
            lost += o.value;
            if (causes.find(o.cause) == std::string::npos)
                causes += (causes.empty() ? "" : ",") + o.cause;
        }
        if (dropped == 0) return;
        w.m_pin_drop_alarm =
            "DONATION-DROPPED " + std::to_string(dropped) + "/"
            + std::to_string(pins->size()) + " pins h="
            + std::to_string(w.m_height) + " value=" + std::to_string(lost)
            + "sat cause=" + causes + site;
        LOG_WARNING << "[" << kArm << "] " << w.m_pin_drop_alarm
                    << " -- this template IS SERVED to miners without the "
                       "donation; if it wins, that value does not land"
                    << (from_xcheck_swap && !xcheck_arm_enabled
                            ? " (carry it with --pin-splice-xcheck-arm)"
                            : "");
    };

    // The verdict vector is produced one-per-pin beside the coin state. A
    // length disagreement means the two crossed a thread boundary out of step:
    // refuse everything BY NAME rather than index into a guess.
    if (verdicts.size() != pins->size()) {
        for (const auto& pin : *pins) {
            LOG_WARNING << "[" << kArm << "] pinned tx EXCLUDED h=" << w.m_height
                        << " cause=pin-verdict-count-mismatch txid="
                        << coin::dash_txid(pin).GetHex().substr(0, 16)
                        << " (" << verdicts.size() << " verdicts for "
                        << pins->size() << " pins)" << site;
            record(pin, false, "pin-verdict-count-mismatch", 0);
        }
        raise_drop_alarm();
        return;
    }

    // What the template ALREADY holds, in serialized bytes. Prefer the GBT's
    // own "data" hex (exactly what will be written into the block) and fall
    // back to re-packing only when a producer left it empty.
    size_t existing_bytes = 0;
    for (size_t i = 0; i < w.m_txs.size(); ++i) {
        if (i < w.m_tx_data_hex.size() && !w.m_tx_data_hex[i].empty())
            existing_bytes += w.m_tx_data_hex[i].size() / 2;
        else
            existing_bytes +=
                ::pack(coin::MutableTransaction(w.m_txs[i])).get_span().size();
    }

    size_t spliced_bytes = 0;
    for (size_t i = 0; i < pins->size(); ++i) {
        const auto& pin  = (*pins)[i];
        const auto& v    = verdicts[i];
        const auto  txid = coin::dash_txid(pin).GetHex().substr(0, 16);

        // (a) The pin's OWN verdict, judged beside the coin state. Reported
        // first because it is a fact about the pin, not about this site.
        if (!v.ok) {
            LOG_INFO << "[" << kArm << "] pinned tx EXCLUDED h="
                     << v.at_height << " cause=" << v.cause
                     << " txid=" << txid
                     << " (template built without it; re-checked next build)"
                     << site;
            record(pin, false, v.cause, v.at_height);
            continue;
        }

        // (b) MONEY-PATH FLAG. Appending to an xcheck-swapped template changes
        // served bytes on a path that has never carried pins, so it ships OFF.
        // With the flag off this arm behaves exactly as before -- except that
        // the miss is now NAMED instead of silent.
        if (from_xcheck_swap && !xcheck_arm_enabled) {
            LOG_WARNING << "[" << kArm << "] pinned tx EXCLUDED h=" << v.at_height
                     << " cause=xcheck-swap-pin-gate-off txid=" << txid
                     << " value=" << pin_value(pin) << "sat"
                     << " (admissible; DROPPED BY POLICY -- enable with"
                        " --pin-splice-xcheck-arm)" << site;
            record(pin, false, "xcheck-swap-pin-gate-off", v.at_height);
            continue;
        }

        // (c) HEIGHT AGREEMENT, xcheck-swap arm only. The verdict was judged at
        // OUR tip+1; dref's height is dashd's. Coinbase maturity is a function
        // of height, so a disagreement means the verdict does not apply to this
        // template. Confined to the new arm on purpose: the declined-embedded
        // branch has always spliced regardless (its fallback template can
        // legitimately arrive with m_height==0, filled in from the bundle tip
        // -- see the h=0 fix), and widening the rule there would change bytes
        // this change is required not to touch.
        if (from_xcheck_swap && w.m_height != 0 && v.at_height != w.m_height) {
            LOG_WARNING << "[" << kArm << "] pinned tx EXCLUDED h=" << v.at_height
                        << " cause=xcheck-swap-height-mismatch txid=" << txid
                        << " (gate judged at " << v.at_height
                        << ", template is at " << w.m_height << ")" << site;
            record(pin, false, "xcheck-swap-height-mismatch", v.at_height);
            continue;
        }

        const size_t sz = ::pack(pin).get_span().size();

        // (d) Pins vs each other (pre-existing cap).
        if (spliced_bytes + sz > coin::Mempool::kMaxPinnedTotalBytes) {
            LOG_INFO << "[" << kArm << "] pinned tx EXCLUDED h=" << v.at_height
                     << " cause=pin-total-too-large txid=" << txid
                     << " (" << spliced_bytes << "+" << sz << " > "
                     << coin::Mempool::kMaxPinnedTotalBytes << ")" << site;
            record(pin, false, "pin-total-too-large", v.at_height);
            continue;
        }

        // (e) Pins vs THE BLOCK. FLAG-GATED (--pin-splice-block-budget),
        // DEFAULT OFF, because it is NOT byte-neutral: on the declined-embedded
        // arm -- which has spliced pins in production since before this branch
        // -- turning an inclusion into an exclusion changes the transaction set
        // of a template that is already being served. "Only ever removes work"
        // is not the exemption; the exemption is "does not change served
        // template bytes", and this changes them. The reviewer was right to
        // call it a rule breach, so it ships off.
        //
        // Removing it is not an option either: the cap exists because block
        // 2517855 was lost to bad-txns-oversize. So with the flag OFF the
        // overflow is not silently ignored -- it is a WARNING plus a recorded
        // flag on the template, and the operator can turn the exclusion on.
        if (existing_bytes + spliced_bytes + sz
            > coin::Mempool::kMaxPinnedBlockBytes) {
            if (block_budget_enabled) {
                LOG_WARNING << "[" << kArm << "] pinned tx EXCLUDED h=" << v.at_height
                            << " cause=block-budget txid=" << txid
                            << " (" << existing_bytes << "+" << spliced_bytes << "+"
                            << sz << " > " << coin::Mempool::kMaxPinnedBlockBytes
                            << ")" << site;
                record(pin, false, "block-budget", v.at_height);
                continue;
            }
            w.m_pin_block_budget_unenforced = true;
            LOG_WARNING << "[" << kArm << "] BLOCK-BUDGET EXCEEDED, NOT ENFORCED"
                        << " h=" << v.at_height << " txid=" << txid
                        << " (" << existing_bytes << "+" << spliced_bytes << "+"
                        << sz << " > " << coin::Mempool::kMaxPinnedBlockBytes
                        << ") -- serving this template ANYWAY because"
                           " --pin-splice-block-budget is off; if it wins the"
                           " block may be rejected bad-blk-length, the loss"
                           " that cost block 2517855" << site;
        }

        // (f) DUPLICATE / CONFLICT vs THE HOST TEMPLATE. The splice appends
        // blind: it never asked whether the template it is appending to already
        // carries this transaction, or already spends one of its inputs. Either
        // one produces a block that CANNOT be mined -- bad-txns-duplicate /
        // bad-txns-inputs-missingorspent -- so it costs the whole block, not
        // just the donation. The presence scan four functions down
        // (served_pins_field) already walks m_tx_hashes for exactly this txid;
        // it just ran AFTER the append, where it could only report.
        //
        // The scan also covers pins spliced EARLIER in this same loop, because
        // pin_append writes into the very containers it reads.
        //
        // WHY THIS ONE IS NOT FLAG-GATED AND (e) IS. Both remove a pin from a
        // template the declined-embedded arm already serves, so both change
        // served bytes -- but only one of them can change a template that was
        // MINEABLE. (e)'s threshold is a HEURISTIC with a 100 KB reserve: a
        // 1.95 MB template plus an 85-byte pin trips it while being 49915 bytes
        // inside the real 2 MB consensus limit, so enforcing it would drop the
        // donation from blocks that would have been accepted. This one is
        // CONSENSUS-EXACT: a block containing the same txid twice, or two
        // inputs spending one outpoint, is invalid unconditionally, at every
        // size, on every node. The only templates it changes are templates that
        // could never have produced a block. That is the exemption -- it does
        // not change what we can serve, only what we can never mine.
        {
            const auto id = coin::dash_txid(pin);
            if (std::find(w.m_tx_hashes.begin(), w.m_tx_hashes.end(), id)
                != w.m_tx_hashes.end()) {
                LOG_WARNING << "[" << kArm << "] pinned tx EXCLUDED h=" << v.at_height
                            << " cause=already-in-template txid=" << txid
                            << " (the served template already carries this txid;"
                               " appending it again is bad-txns-duplicate)" << site;
                record(pin, false, "already-in-template", v.at_height);
                continue;
            }
            const char* conflict = nullptr;
            for (const auto& pin_in : pin.vin) {
                for (const auto& host : w.m_txs) {
                    for (const auto& host_in : host.vin) {
                        if (host_in.prevout.index == pin_in.prevout.index
                            && host_in.prevout.hash == pin_in.prevout.hash) {
                            conflict = "input-spent-by-template";
                            break;
                        }
                    }
                    if (conflict) break;
                }
                if (conflict) break;
            }
            if (conflict) {
                LOG_WARNING << "[" << kArm << "] pinned tx EXCLUDED h=" << v.at_height
                            << " cause=" << conflict << " txid=" << txid
                            << " (an input of this pin is already spent by the"
                               " served template; the block would be rejected"
                               " bad-txns-inputs-missingorspent)" << site;
                record(pin, false, conflict, v.at_height);
                continue;
            }
        }

        coin::pin_append(w, pin);
        spliced_bytes += sz;
        record(pin, true, "", v.at_height);
        LOG_INFO << "[" << kArm << "] pinned tx INCLUDED h=" << v.at_height
                 << " txid=" << txid << " vin=" << pin.vin.size()
                 << " fee=0 (rides this template)" << site;
    }

    raise_drop_alarm();
}

// The NEGATIVE SPACE on the arm line. Counted by txid PRESENCE in the served
// template, so it is truthful for both arms and cannot drift from a splice
// that did or did not run. A silent miss becomes structurally unreportable:
// the line either says pins=N/N or it says which cause held them back.
std::string served_pins_field(const coin::DashWorkData& w,
                              const std::vector<coin::MutableTransaction>* pins)
{
    if (pins == nullptr || pins->empty()) return {};
    size_t k = 0;
    for (const auto& p : *pins) {
        const auto id = coin::dash_txid(p);
        if (std::find(w.m_tx_hashes.begin(), w.m_tx_hashes.end(), id)
            != w.m_tx_hashes.end())
            ++k;
    }
    std::string out = " pins=" + std::to_string(k) + "/"
                    + std::to_string(pins->size());
    for (const auto& o : w.m_pin_outcomes)
        if (!o.included && !o.cause.empty()) {
            out += " pin_cause=" + o.cause;
            break;
        }
    // The alarm rides the arm line too, so the ONE line an operator greps for
    // template provenance also carries "money went missing here, this much,
    // for this reason" instead of a bare ratio.
    if (!w.m_pin_drop_alarm.empty()) out += " " + w.m_pin_drop_alarm;
    if (w.m_pin_block_budget_unenforced)
        out += " BLOCK-BUDGET-UNENFORCED";
    return out;
}

}  // namespace detail

// ─────────────────────────────────────────────────────────────────────────────
// #1134 — OWNERSHIP SPLIT ON THE SERVE PATH.
//
// resource_template_now() used to read NodeCoinState itself, and it runs on the
// background rpc_pool thread whenever refresh_executor_ is wired. NodeCoinState
// has ZERO mutexes and select_work() hands RAW POINTERS into its live containers
// (`&m_mnstates`, `&m_sml`) which build_embedded_workdata() then dereferences
// for the WHOLE template assembly — the identical shape that took the production
// primary node down with glibc heap corruption on 2026-08-05 (PR #1135), except this
// one is on the path that serves miners.
//
// It did not fire only because of ARM EXCLUSIVITY: the executor is installed
// under `!coin_p2p` while every NodeCoinState mutator lives inside
// `if (coin_p2p)`, so on the arm that has the worker the coin state happened to
// be write-quiescent. Nothing in the code enforced that, and removing --coin-rpc
// steers the process straight into the combination it depends on being
// impossible.
//
// The split below is a LIFETIME/OWNERSHIP change only:
//
//   resolve_coin_state_arm()      OWNING THREAD. Every NodeCoinState read.
//                                 Returns a self-contained value.
//   resource_template_now(arm)    ANY THREAD. Every dashd RPC, the arm log,
//                                 the journal, the cache update. Names no
//                                 coin state at all.
//
// Same shape as EmbeddedOracleShadow::on_new_tip/process_tip (#1135) and
// EmbeddedShadowCompare::on_serve. NOT a mutex on NodeCoinState — see the PR
// body: this is the hot serve path (26 sessions per work-generation bump), a
// lock across select_work() is a lock across a 12 s dashd RPC deadline, the
// class exposes many reference-returning accessors so a partial lock only LOOKS
// safe, and WorkSelection is already all-by-value so the copy is not new work.
// ─────────────────────────────────────────────────────────────────────────────

DASHWorkSource::CoinStateArm DASHWorkSource::resolve_coin_state_arm() const
{
    CoinStateArm arm;

    // Captured BEFORE sourcing — and the resolution IS the first step of
    // sourcing. A failed attempt negative-caches against THIS generation, so an
    // event (work-generation bump) that lands while the blocking source runs
    // still breaks through the retry throttle (soak0804e resume-quantization
    // fix — see cached_work()). Sampling it here rather than on the rpc_pool
    // thread additionally covers the queueing delay, which can only ever make
    // the cache MORE willing to re-source, never less.
    arm.gen_at_source = work_generation_.load(std::memory_order_relaxed);

    // PIN GATE (donation lane) — evaluated HERE, beside the coin state, for the
    // served-dashd arm to append later. Unconditional because the verdict does
    // not depend on which arm wins: the embedded builder gates the pin itself,
    // and this copy is simply unused when it does.
    arm.pin_verdicts = coin_state_.evaluate_pinned_txs(&arm.pin_txs);

    // ── Mainnet embedded gate (v0.2.4 trigger) ──────────────────────────────
    // The SML/QuorumManager wiring emits a real DIP-0004 type-5 CCbTx, and its
    // byte-parity against a real dashd getblocktemplate is PROVEN (from the raw
    // mnlistdiff wire: both merkle roots + bestCL + creditPool accrual). The
    // mainnet gate LIFTS behind the explicit set_embedded_mainnet opt-in
    // (--embedded-mainnet). Default OFF => unconfigured mainnet nodes stay
    // FAIL-CLOSED on the reward-safe dashd-RPC fallback. Testnet/regtest always
    // run the embedded arm. Even when enabled, the NodeCoinState viability gate
    // (SML+quorum fresh at the tip, non-superblock, credit-pool seed height at
    // tip, bestCL fresh) fails safe to the fallback, so no invalid template mines.
    // set_dashd_templates_only (the DASH v36 network with a dashd RPC arm, or
    // with no work source at all) never serves the embedded arm. A daemonless
    // v36 node leaves it OFF and serves the embedded arm like the public profile.
    const bool embedded_arm_enabled =
        (is_testnet_ || embedded_mainnet_) && !dashd_templates_only_;
    try {
        const bool populated = coin_state_.populated();
        if (!embedded_arm_enabled && populated && !dashd_templates_only_) {
            static std::once_flag mainnet_gate_logged;
            std::call_once(mainnet_gate_logged, [] {
                LOG_WARNING << "[DASH-STRATUM-GBT] embedded template arm disabled on "
                               "mainnet (byte-parity proven; enable with --embedded-mainnet) "
                               "— using dashd-RPC fallback";
            });
        }
        arm.try_embedded = embedded_arm_enabled && populated;

        // Nothing to source at all (no embedded arm AND no dashd arm): leave the
        // arm empty and do NOT consult the clause list. Byte-identical to the
        // pre-split `if (try_embedded || dashd_fallback_)` guard.
        if (!arm.try_embedded && !dashd_fallback_) return arm;

        if (!arm.try_embedded) {
            // The mainnet gate refused BEFORE viability was ever consulted;
            // name that, or the operator reads "dashd-fallback" and starts
            // hunting a coin-state fault that does not exist.
            if (!embedded_arm_enabled && dashd_templates_only_) {
                // The DASH v36 network takes dashd templates only: the
                // embedded arm is refused by policy, not by coin state.
                arm.decline.viable    = false;
                arm.decline.cause     = "dashd-templates-only";
                arm.decline.value     = "v36-network";
                arm.decline.threshold = "--coin-rpc";
            } else if (!embedded_arm_enabled) {
                // The mainnet opt-in is off, so viability was never even
                // consulted. Name the GATE, not the coin state -- an
                // operator here must flip a flag, not chase a sync fault.
                arm.decline.viable    = false;
                arm.decline.cause     = "mainnet-gate-off";
                arm.decline.value     = "embedded_mainnet=false";
                arm.decline.threshold = "--embedded-mainnet";
            } else {
                // Armed but unpopulated. Ask THE clause list rather than
                // restating a poorer version of it here; that duplication
                // is precisely the drift this design exists to prevent.
                arm.decline = coin_state_.describe_decline();
            }
            return arm;
        }

        // THE embedded-arm resolution. The fallback closure is a NO-OP: this may
        // run on the io thread and the real fallback is a dashd getblocktemplate
        // RPC. select_dash_work() only invokes the fallback on the non-viable
        // branch, so binding it to an empty template here changes nothing except
        // WHICH THREAD makes the RPC — resource_template_now() makes exactly the
        // same one, exactly once, below.
        coin::WorkSelection sel =
            coin_state_.select_work([]() { return coin::DashWorkData{}; });
        if (sel.source != coin::WorkSource::Embedded) {
            arm.decline = std::move(sel.decline);
            // Keep the height a VIABILITY refusal was refusing at too, exactly
            // like the emit refusal below: on a daemonless node the fallback
            // template is empty (m_height == 0), and every [EMBED-GATE-SEG]
            // line closed by a cause change into a viability cause printed
            // h=0 (2026-10-26 incident logs). 0 = no tip yet => stays 0.
            if (coin_state_.prev_height() != 0)
                arm.declined_height = coin_state_.prev_height() + 1;
            return arm;
        }

        // BLOCKER-3 pre-emit HARD GATE (PR #780): re-validate an EMBEDDED
        // template's CbTx against consensus invariants (both roots recomputed,
        // DKG/superblock/bestCL/credit-pool-height guards) before it can be
        // served; on any failure DISCARD it for the reward-safe dashd arm.
        // Evaluated HERE, beside the selection it judges, because it reads the
        // same unguarded containers.
        coin::DeclineReport emit_why;
        if (!coin_state_.embedded_template_emit_ok(sel.work, &emit_why)) {
            // Keep the height the embedded arm was refusing AT: on a daemonless
            // node the fallback arm is UNARMED and returns an empty template
            // (m_height == 0), and "h=0" told the operator nothing — it is the
            // single most misleading field in the measured 08-03 fallback lines.
            arm.declined_height = sel.work.m_height;
            arm.decline         = std::move(emit_why);
            return arm;
        }

        arm.is_embedded = true;
        arm.work        = std::move(sel.work);   // DEEP COPY, owned by the value
        arm.decline     = std::move(sel.decline);
    } catch (const std::exception& e) {
        // Reproduced verbatim by resource_template_now() so the log line and the
        // empty-template outcome are byte-identical to the pre-split form.
        arm.resolve_threw = true;
        arm.resolve_error = e.what();
    } catch (...) {
        // NOTHING here throws a non-std exception today, but this resolution now
        // runs on the io thread BETWEEN template_refresh_inflight_ being claimed
        // and the job being posted. An escape there would strand the
        // single-flight flag set forever and wedge every future re-source, so it
        // fails closed into the same empty-template path instead.
        arm.resolve_threw = true;
        arm.resolve_error = "unknown exception";
    }
    return arm;
}

void DASHWorkSource::resource_template_now() const
{
    // Inline (no-executor) path: resolve and source on this thread, exactly as
    // the single pre-#1134 function did.
    resource_template_now(resolve_coin_state_arm());
}

void DASHWorkSource::resource_template_now(CoinStateArm arm) const
{
    // The blocking dashd-GBT re-source + cache update. Runs either inline on the
    // caller (legacy blocking path) OR on the background rpc_pool thread
    // (io-thread-decouple, via refresh_executor_). The RPC is done OUTSIDE the
    // lock; the cache is then updated under template_mutex_.
    //
    // THREAD CONTRACT (#1134): this function must NEVER name coin_state_.
    // Everything it knows about the embedded arm arrived in `arm`, already
    // resolved and deep-copied on the owning thread.
    const uint64_t gen_at_source = arm.gen_at_source;

    coin::DashWorkData work;
    bool work_is_embedded = false;   // tracks the FINAL sourced arm for the cache tag
    if (arm.resolve_threw) {
        LOG_WARNING << "[DASH-STRATUM] template sourcing threw: " << arm.resolve_error;
        work = coin::DashWorkData{};
    } else if (arm.try_embedded || dashd_fallback_) {
        try {
            coin::WorkSelection sel;
            if (arm.is_embedded) {
                sel = coin::WorkSelection{ std::move(arm.work),
                                           coin::WorkSource::Embedded,
                                           arm.decline };
            } else {
                // The fallback arm: the blocking dashd getblocktemplate. This is
                // the ONLY reason the io-decouple exists, and it stays here — on
                // whichever thread the re-source runs — rather than moving onto
                // the io thread with the coin-state resolution.
                coin::DashWorkData fb =
                    dashd_fallback_ ? dashd_fallback_() : coin::DashWorkData{};
                if (fb.m_height == 0 && arm.declined_height != 0)
                    fb.m_height = arm.declined_height;
                // PINNED LOCAL TX: the splice used to run HERE, which is why
                // the GBT-xcheck swap below could replace the whole selection
                // and lose the pins without a word. It now runs ONCE on the
                // FINAL selection (splice_pins_onto_served_fallback, after the
                // xcheck block), so every producer of a served fallback goes
                // through the same gate. For THIS branch the move is pure:
                // nothing between here and there touches sel.work when the
                // source is already DashdFallback.
                sel = coin::WorkSelection{ std::move(fb),
                                           coin::WorkSource::DashdFallback,
                                           arm.decline };
            }
            // GBT-xcheck reward-safety BACKSTOP (soak): when enabled and a dashd
            // is reachable, cross-check the embedded CbTx creditPoolBalance
            // against dashd getblocktemplate; on a same-height mismatch serve
            // dashd's template. Catches ANY seed bug the daemonless self-checks
            // miss.
            //
            // WIRING (corrected 2026-08-03 — the previous claim that this is
            // "opt-in via --embedded-mainnet-with-dashd" was stale; no such
            // flag exists). main_dash sets gbt_xcheck_ whenever the embedded
            // arm is enabled (testnet or --embedded-mainnet) AND a dashd RPC
            // arm is actually ARMED. The arm-check matters: dashd_fallback_()
            // is invoked HERE on every embedded template, and an UNARMED arm
            // returns the empty set-gap default after printing "fallback arm
            // UNARMED ... serving empty set-gap template" — which made every
            // healthy daemonless serve read as a fallback. The empty payload
            // fails parse_cbtx below so the mismatch branch is skipped and
            // EMBEDDED is served either way; the defect was purely in what the
            // log said, and it stole the one line that should mean a REAL
            // fallback.
            // Set when the xcheck REPLACED an embedded selection with a fresh
            // dashd template. The pins were inside the discarded one; the
            // replacement has never seen the splice. This is the flag that
            // tells the single splice point below which producer it is
            // serving -- and the 66-of-197 silent-miss class it closes.
            bool served_via_xcheck_swap = false;
            // TRUE once the internal-consistency referee has run on this
            // template (either the divergence branch below or the unconditional
            // post-cut self-validation after this block). Prevents a redundant
            // second referee pass on the same bytes.
            bool embedded_self_validated = false;
            if (sel.source == coin::WorkSource::Embedded && gbt_xcheck_ && dashd_fallback_) {
                coin::DashWorkData dref = dashd_fallback_();
                coin::vendor::CCbTx emb_cb, dref_cb;
                const bool emb_ok  = coin::vendor::parse_cbtx(sel.work.m_coinbase_payload, emb_cb);
                const bool dref_ok = coin::vendor::parse_cbtx(dref.m_coinbase_payload, dref_cb);
                if (emb_ok && dref_ok
                    && dref.m_height == sel.work.m_height
                    && emb_cb.creditPoolBalance != dref_cb.creditPoolBalance) {
                    // #107 phase 1 — EXPLAIN the delta before alarming on it.
                    // Our builder excludes every special tx BY DESIGN (C-3,
                    // mempool.hpp), so when dashd's template carries pending
                    // asset locks/unlocks its CbTx pool differs by EXACTLY
                    // their summed effect (DIP-0027: lock +sum(creditOutputs);
                    // unlock −(payload.fee + Σvout)). dashd's template hands us
                    // the exact tx list, so this is an equation, not a guess.
                    // Serving behaviour is UNCHANGED either way (dashd wins);
                    // only the classification differs, so the graduation-gate
                    // statistics stop counting a by-design exclusion as drift.
                    const coin::SpecialPoolDelta sp =
                        coin::special_tx_pool_delta(dref.m_txs);
                    const int64_t special_delta = sp.delta;
                    const unsigned special_n = sp.count;
                    const bool explained = sp.explains(emb_cb.creditPoolBalance,
                                                      dref_cb.creditPoolBalance);
                    if (explained) {
                        LOG_INFO << "[DASH-STRATUM-GBT] GBT-xcheck MATCH-MODULO-SPECIAL at h="
                                 << sel.work.m_height << " embedded creditPool="
                                 << emb_cb.creditPoolBalance << " dashd="
                                 << dref_cb.creditPoolBalance << " — delta "
                                 << special_delta << " fully explained by "
                                 << special_n << " pending asset lock/unlock tx(s)"
                                 << " dashd includes and we exclude by design"
                                 << " (serving dashd template; classification only)";
                        coin::DeclineReport xok;
                        xok.viable    = false;
                        xok.cause     = "gbt-xcheck-modulo-special-explained";
                        xok.value     = std::to_string(special_delta);
                        xok.threshold = std::to_string(special_n) + "-special-txs";
                        sel = coin::WorkSelection{ std::move(dref),
                                                   coin::WorkSource::DashdFallback,
                                                   std::move(xok) };
                        served_via_xcheck_swap = true;
                    } else {
                    LOG_WARNING << "[DASH-STRATUM-GBT] GBT-xcheck MISMATCH at h="
                                << sel.work.m_height << " embedded creditPool="
                                << emb_cb.creditPoolBalance << " dashd="
                                << dref_cb.creditPoolBalance
                                << " — serving dashd template (reward-safety backstop)"
                                << (special_n
                                        ? " [" + std::to_string(special_n)
                                              + " special txs seen but they do NOT"
                                                " explain the delta ("
                                              + std::to_string(special_delta) + ")]"
                                        : "");
                    coin::DeclineReport xcheck;
                    xcheck.viable    = false;
                    xcheck.cause     = "gbt-xcheck-creditpool-mismatch";
                    xcheck.value     = std::to_string(emb_cb.creditPoolBalance);
                    xcheck.threshold = std::to_string(dref_cb.creditPoolBalance);
                    sel = coin::WorkSelection{ std::move(dref),
                                               coin::WorkSource::DashdFallback,
                                               std::move(xcheck) };
                    served_via_xcheck_swap = true;
                    }
                }
                // #127 null-arm reward-safety — merkleRootQuorums / merkleRootMNList
                // xcheck. UNLIKE the creditPool delta above, a divergent quorum/MN
                // merkle-root can NEVER be "explained" by anything: it is the exact
                // bad-cbtx-quorummerkleroot / bad-cbtx-mnmerkleroot reject vector, so
                // ANY difference is a HARD swap to dashd's template. This is
                // UNCONDITIONAL (not behind --embedded-null-arm): it protects EVERY
                // embedded template, and it is byte-neutral whenever the roots already
                // match — which they do for every non-null template today, so current
                // production behaviour is unchanged. The sel.source==Embedded guard skips
                // this when the creditPool branch above already swapped (and MOVED
                // dref), so dref is never double-served.
                // Record the last quorum root the two arms AGREED on -- the
                // reference the DKG-boundary staleness classifier below compares
                // against. Guarded by sel.source==Embedded so a creditPool swap
                // above (which MOVED dref) can never make this read a moved-from
                // dref.m_height (the source guard short-circuits first).
                if (emb_ok && dref_ok
                    && sel.source == coin::WorkSource::Embedded
                    && dref.m_height == sel.work.m_height
                    && emb_cb.merkleRootQuorums == dref_cb.merkleRootQuorums) {
                    std::lock_guard<std::mutex> lk(quorum_root_cache_mutex_);
                    last_agreed_quorum_root_ = emb_cb.merkleRootQuorums;
                    has_agreed_quorum_root_  = true;
                }
                if (emb_ok && dref_ok
                    && sel.source == coin::WorkSource::Embedded
                    && dref.m_height == sel.work.m_height
                    && (emb_cb.merkleRootQuorums != dref_cb.merkleRootQuorums
                        || emb_cb.merkleRootMNList != dref_cb.merkleRootMNList)) {
                    const bool quorums_differ =
                        emb_cb.merkleRootQuorums != dref_cb.merkleRootQuorums;
                    const bool mnlist_matches =
                        emb_cb.merkleRootMNList == dref_cb.merkleRootMNList;
                    // GBT-xcheck quorumroot-dashd-stale reclassification. At an
                    // LLMQ DKG commitment boundary dashd's getblocktemplate
                    // briefly serves the PREVIOUS cycle's quorum root while our
                    // embedded arm already carries the freshly-committed one --
                    // chain-proven (mainnet 2525987 / 2526011): the mined block
                    // commits the EMBEDDED root, so swapping to dashd here would
                    // serve the would-be-rejected bad-cbtx-quorummerkleroot
                    // template. Isolated by the pure predicate; the inverse skew
                    // (embedded stale, dashd fresh) fails it and takes the swap.
                    bool dashd_stale = false;
                    if (quorums_differ) {
                        uint256 agreed;
                        bool     have_agreed;
                        {
                            std::lock_guard<std::mutex> lk(quorum_root_cache_mutex_);
                            agreed      = last_agreed_quorum_root_;
                            have_agreed = has_agreed_quorum_root_;
                        }
                        dashd_stale = coin::quorumroot_dashd_is_stale(
                            emb_cb.merkleRootQuorums, dref_cb.merkleRootQuorums,
                            mnlist_matches, have_agreed ? &agreed : nullptr);
                    }
                    if (dashd_stale) {
                        // KEEP embedded: classification-only, no swap. sel stays
                        // Embedded, served_via_xcheck_swap stays false, and the
                        // embedded arm's own pins ride untouched.
                        LOG_INFO << "[DASH-STRATUM-GBT] GBT-xcheck quorumroot-dashd-stale"
                                 << " at h=" << sel.work.m_height
                                 << " embedded quorums="
                                 << emb_cb.merkleRootQuorums.GetHex().substr(0, 16)
                                 << " dashd quorums="
                                 << dref_cb.merkleRootQuorums.GetHex().substr(0, 16)
                                 << " (== last agreed root one cycle earlier) —"
                                    " KEEP embedded: the chain commits the embedded"
                                    " quorum root at the DKG boundary; dashd's GBT"
                                    " is momentarily serving the pre-boundary cycle"
                                    " (swapping would serve a bad-cbtx-"
                                    "quorummerkleroot template)";
                    } else {
                    // MN-root difference explained EXACTLY by the collateral
                    // spends the embedded builder excludes by design
                    // (gbt_xcheck_collateral.hpp)? LABEL ONLY: the swap to
                    // dashd's template below happens either way.
                    const bool collateral_explained = !quorums_differ
                        && coin::classify_mnroot_xcheck(coin::MnRootXcheckInput{
                               emb_cb.merkleRootMNList, dref_cb.merkleRootMNList,
                               /*quorum_roots_equal=*/true,
                               sel.work.m_xcheck_collateral_alt_mnroot,
                               &sel.work.m_xcheck_collateral_excluded_txids,
                               &sel.work.m_tx_hashes, &dref.m_tx_hashes})
                           == coin::MnRootXcheck::CollateralExplained;
                    // Else: explained EXACTLY by collateral spends only dashd's
                    // template carries, txs we never had
                    // (gbt_xcheck_dashd_only_collateral.hpp)? A separate label:
                    // a freshness/relay matter, not a design exclusion. LABEL
                    // ONLY: the swap below happens either way.
                    coin::DashdOnlyCollateralVerdict dashd_only;
                    if (!quorums_differ && !collateral_explained)
                        dashd_only = coin::classify_dashd_only_collateral(
                            sel.work.m_xcheck_collateral_aid.get(),
                            emb_cb.merkleRootMNList, dref_cb.merkleRootMNList,
                            /*quorum_roots_equal=*/true,
                            sel.work.m_tx_hashes,
                            sel.work.m_xcheck_collateral_excluded_txids,
                            dref.m_tx_hashes, dref.m_txs);
                    const bool dashd_only_explained =
                        dashd_only.verdict == coin::DashdOnlyCollateral::Explained;
                    if (collateral_explained) {
                        LOG_INFO << "[DASH-STRATUM-GBT] GBT-xcheck MATCH-MODULO-COLLATERAL at h="
                                 << sel.work.m_height << " embedded mnlist="
                                 << emb_cb.merkleRootMNList.GetHex().substr(0, 16)
                                 << " dashd mnlist="
                                 << dref_cb.merkleRootMNList.GetHex().substr(0, 16)
                                 << " == embedded body + "
                                 << sel.work.m_xcheck_collateral_excluded_txids.size()
                                 << " excluded MN-collateral spend(s) dashd includes"
                                    " (same fold, byte-equal root) — serving dashd"
                                    " template; classification only";
                    } else if (dashd_only_explained) {
                        LOG_INFO << "[DASH-STRATUM-GBT] GBT-xcheck MATCH-MODULO-DASHD-ONLY-COLLATERAL at h="
                                 << sel.work.m_height << " embedded mnlist="
                                 << emb_cb.merkleRootMNList.GetHex().substr(0, 16)
                                 << " dashd mnlist="
                                 << dref_cb.merkleRootMNList.GetHex().substr(0, 16)
                                 << " == embedded fold + " << dashd_only.spends
                                 << " collateral spend(s) only dashd's template carries"
                                 << " (" << dashd_only.removed << " MN removed, "
                                 << dashd_only.dashd_only << " dashd-only tx(s);"
                                    " fold collateral loop, byte-equal root) — serving"
                                    " dashd template; classification only";
                    } else {
                    LOG_WARNING << "[DASH-STRATUM-GBT] GBT-xcheck "
                                << (quorums_differ ? "merkleRootQuorums"
                                                   : "merkleRootMNList")
                                << " MISMATCH at h=" << sel.work.m_height
                                << " embedded quorums="
                                << emb_cb.merkleRootQuorums.GetHex().substr(0, 16)
                                << " dashd quorums="
                                << dref_cb.merkleRootQuorums.GetHex().substr(0, 16)
                                << " embedded mnlist="
                                << emb_cb.merkleRootMNList.GetHex().substr(0, 16)
                                << " dashd mnlist="
                                << dref_cb.merkleRootMNList.GetHex().substr(0, 16)
                                << " collateral-aid alt="
                                << (sel.work.m_xcheck_collateral_alt_mnroot.IsNull()
                                        ? std::string("none")
                                        : sel.work.m_xcheck_collateral_alt_mnroot.GetHex().substr(0, 16))
                                << " excluded="
                                << sel.work.m_xcheck_collateral_excluded_txids.size()
                                << " dashd-only-aid="
                                << (quorums_differ ? "n/a" : dashd_only.why)
                                << " alt2="
                                << (dashd_only.alt_mnroot.IsNull()
                                        ? std::string("none")
                                        : dashd_only.alt_mnroot.GetHex().substr(0, 16))
                                << " — serving dashd template (reward-safety backstop:"
                                   " a wrong quorum/MN root is the bad-cbtx-"
                                   "quorummerkleroot reject vector)";
                    }
                    coin::DeclineReport xcheck;
                    xcheck.viable    = false;
                    xcheck.cause     = quorums_differ
                                           ? "gbt-xcheck-quorumroot-mismatch"
                                           : (collateral_explained
                                                  ? "gbt-xcheck-modulo-collateral-explained"
                                                  : (dashd_only_explained
                                                         ? "gbt-xcheck-modulo-dashd-only-collateral"
                                                         : "gbt-xcheck-mnroot-mismatch"));
                    xcheck.value     = (quorums_differ ? emb_cb.merkleRootQuorums
                                                       : emb_cb.merkleRootMNList).GetHex();
                    xcheck.threshold = (quorums_differ ? dref_cb.merkleRootQuorums
                                                       : dref_cb.merkleRootMNList).GetHex();
                    sel = coin::WorkSelection{ std::move(dref),
                                               coin::WorkSource::DashdFallback,
                                               std::move(xcheck) };
                    served_via_xcheck_swap = true;
                    }
                }
                // #130 tx-serving reward-safety — NON-COINBASE tx-merkleroot
                // xcheck. The #1216 creditPool / quorum / MN branches above
                // guard the CbTx (coinbase) axis; this guards the TRANSACTION-
                // SELECTION axis, which lives entirely in the non-coinbase txid
                // vector m_tx_hashes (mempool selection AND the type-6
                // commitment order both fold into it). Once
                // --embedded-serve-mempool-txs is armed, a divergent mempool tx
                // SELECTION or commitment ORDER yields a different block body ->
                // a different hashMerkleRoot -> the exact bad-txns- / orphan
                // reject vector. The embedded selector is KNOWN to diverge from
                // dashd's BlockAssembler (D1 ancestor-score primary key, D2
                // mapModifiedTx CPFP re-scoring, D3 within-package emit order --
                // see the PR body); this backstop makes that divergence
                // reward-SAFE by swapping to dashd's template on ANY non-
                // coinbase-body mismatch, exactly as the quorum branch does for
                // the CbTx roots. The selection-fidelity port that CLOSES D1/D2/
                // D3 in mempool.hpp is a separate follow-up; it only lowers the
                // swap rate, it is not needed for safety once this guard is in.
                //
                // FIELD — the fold over the ORDERED non-coinbase body,
                // coin::compute_merkle_root(m_tx_hashes), NOT the full-block
                // hashMerkleRoot. The full-block root folds [coinbase_txid]+
                // m_tx_hashes, and the embedded vs dashd-fallback coinbases
                // differ BY CONSTRUCTION (extranonce / payload / timestamp), so
                // a full-block-root compare would mismatch on EVERY template and
                // swap-to-dashd always, defeating the daemonless mandate.
                // Coinbase correctness is already covered by the #1216 CbTx
                // branches above; the tx-selection axis lives entirely here.
                // DashWorkData carries no hashMerkleRoot member, so the fold is
                // recomputed on the fly exactly as the assembler commits it
                // (block_producer.hpp compute_merkle_root).
                //
                // GATE — sel.work.m_mempool_tx_count > 0. When
                // --embedded-serve-mempool-txs is OFF (the default) the embedded
                // body is coinbase-only (m_tx_hashes empty, m_mempool_tx_count
                // ==0) while dref (a real getblocktemplate) carries mempool txs;
                // comparing the folds without this gate would mismatch on every
                // template and collapse embedded serving to always-dashd. The
                // gate is also SEMANTICALLY correct: a body with no mempool-
                // selected txs can never orphan for a bad-txset reason, so it
                // needs no tx-selection guard (pin-only bodies are owned by the
                // pin-splice machinery below, not by this axis). This is NOT a
                // feature-flag gate -- like #1216 it protects EVERY armed
                // template unconditionally; m_mempool_tx_count>0 is the natural
                // applicability precondition of a tx-selection guard, a body
                // that actually carries mempool txs. Byte-neutral today: with
                // the flag OFF the branch is skipped, so production behaviour is
                // bit-identical. Deliberately NOT gated on emb_ok && dref_ok:
                // the tx-merkle axis is a body/header axis independent of the
                // CbTx, so requiring cbtx-parse-success would create a silent
                // safety miss if a divergent-set template happened to fail cbtx
                // parse. The sel.source==Embedded re-check skips this branch when
                // a prior branch already swapped (and MOVED dref), so dref is
                // never double-served -- and it is evaluated FIRST so the moved
                // dref is never read.
                if (sel.source == coin::WorkSource::Embedded
                    && dref.m_height == sel.work.m_height
                    && sel.work.m_mempool_tx_count > 0) {
                    const uint256 emb_txroot =
                        coin::compute_merkle_root(sel.work.m_tx_hashes);
                    const uint256 dref_txroot =
                        coin::compute_merkle_root(dref.m_tx_hashes);
                    if (emb_txroot != dref_txroot) {
                        // The embedded selection DIVERGES from dashd's. Two
                        // independently-connected nodes never hold identical
                        // mempools, so a divergent-but-VALID set is NORMAL and
                        // yields a perfectly valid block. Whether we may serve
                        // OUR OWN set or must fall back to dashd is decided
                        // here, per --embedded-tx-serve-own-set:
                        //
                        //   OFF (default, shipped posture): the legacy dashd-
                        //   PARITY backstop -- swap to dashd on ANY divergence
                        //   (cause gbt-xcheck-txmerkle-mismatch). Byte-
                        //   identical to before this change.
                        //
                        //   ON: run the INTERNAL-CONSISTENCY referee
                        //   (tx_serve_referee.hpp): coinbase fee-exact, every
                        //   served tx fee_fold_proven, no intra-set double-
                        //   spend. The referee shares the selector's UTXO
                        //   view, so it CANNOT catch a tx that view still
                        //   shows unspent while dashd sees it spent (already-
                        //   mined / stale-view class, field-observed at
                        //   h=2526403: probed=4 invalid=4 on fee_fold_proven
                        //   txs). The MEMPOOL VALIDITY GATE catches exactly
                        //   that class via dashd testmempoolaccept over a
                        //   sustained clean window, so when a shadow-compare
                        //   probe is bound we require it OPEN before trusting
                        //   the referee. With NO probe bound (pure daemonless,
                        //   post-proof) the operator's arming of the flag is
                        //   the proof. Either way, failure fail-closes to
                        //   dashd -- safety is preserved on every branch.
                        // SELF-VALIDATION ONLY — the serve decision makes ZERO
                        // dashd calls. The dashd testmempoolaccept validity gate
                        // is DEMOTED to a pre-cut CONFIDENCE measurement
                        // (validity_gate_measurement below): logged, never
                        // gated. Own-set serving is decided SOLELY by the
                        // internal-consistency referee over OUR OWN state
                        // (every served tx fee_fold_proven vs our spent-aware
                        // UTXO view at build, coinbase == subsidy+Σfee+superblock,
                        // no intra-set double-spend) — the predicate that
                        // survives the --coin-rpc cut. The already-mined /
                        // stale-view class the gate used to backstop is a
                        // Window-1 propagation artefact (dashd already connected
                        // the block that spent/confirmed those inputs; the tx is
                        // valid on OUR fork and dashd serves the same competing
                        // set at the same instant) — unclosable without the
                        // block, and NOT a defect the gate was right to punish.
                        coin::TxServeRefereeVerdict rv;
                        const bool serve_own =
                            tx_serve_own_set_
                            && (rv = coin::tx_serve_internal_referee(sel.work))
                                   .serve_own_set;
                        embedded_self_validated = tx_serve_own_set_;
                        // CONFIDENCE (pre-cut, observe-only): does our self-
                        // validated verdict coincide with a dashd-clean window?
                        // Recorded in the log; it decides nothing.
                        const bool validity_gate_measurement =
                            shadow_compare_ && shadow_compare_->validity_gate_open();
                        if (serve_own) {
                            // SERVE OUR OWN VALID SET. The dashd divergence is
                            // a SHADOW (diagnostic), not a fallback trigger.
                            tx_serve_own_set_serves_.fetch_add(
                                1, std::memory_order_relaxed);
                            LOG_INFO << "[DASH-STRATUM-GBT] tx-serve OWN-SET at h="
                                     << sel.work.m_height
                                     << " embedded txs=" << sel.work.m_tx_hashes.size()
                                     << " root=" << emb_txroot.GetHex().substr(0, 16)
                                     << " != dashd txs=" << dref.m_tx_hashes.size()
                                     << " root=" << dref_txroot.GetHex().substr(0, 16)
                                     << " â SERVING OWN VALID SET (" << rv.detail
                                     << "); a different-but-valid selection is not"
                                        " a fallback trigger";
                            // sel stays Embedded â NO swap.
                        } else {
                            // FAIL-CLOSE to dashd. Own-set OFF (legacy parity)
                            // or the referee refused an internal-consistency
                            // defect. The dashd validity gate no longer
                            // participates (demoted to measurement), so it can
                            // never be the cause here.
                            std::string cause =
                                !tx_serve_own_set_
                                    ? std::string("gbt-xcheck-txmerkle-mismatch")
                                    : rv.fail_cause;
                            if (tx_serve_own_set_)
                                tx_serve_own_set_failclose_.fetch_add(
                                    1, std::memory_order_relaxed);
                            LOG_WARNING << "[DASH-STRATUM-GBT] GBT-xcheck tx-merkleroot"
                                        << " MISMATCH at h=" << sel.work.m_height
                                        << " embedded txs=" << sel.work.m_tx_hashes.size()
                                        << " root=" << emb_txroot.GetHex().substr(0, 16)
                                        << " dashd txs=" << dref.m_tx_hashes.size()
                                        << " root=" << dref_txroot.GetHex().substr(0, 16)
                                        << " â serving dashd template (cause="
                                        << cause
                                        << ")";
                            coin::DeclineReport xcheck;
                            xcheck.viable    = false;
                            xcheck.cause     = cause;
                            xcheck.value     = emb_txroot.GetHex();
                            xcheck.threshold = dref_txroot.GetHex();
                            sel = coin::WorkSelection{ std::move(dref),
                                                       coin::WorkSource::DashdFallback,
                                                       std::move(xcheck) };
                            served_via_xcheck_swap = true;
                        }
                    }
                }
            }
            // ── UNCONDITIONAL EMBEDDED SELF-VALIDATION (the cut-critical arm) ─
            // The gbt-xcheck block above runs ONLY when a dashd RPC is armed AND
            // the embedded selection DIVERGES from dashd's GBT. Post --coin-rpc
            // cut there is no dashd to diverge from (gbt_xcheck_ && dashd_fallback_
            // is false), so an armed embedded template would otherwise serve its
            // mempool set with ZERO serve-time self-validation. This runs the
            // internal-consistency referee on EVERY armed embedded template that
            // carries mempool txs and has not already been refereed above,
            // making ZERO dashd calls: coinbase == subsidy + Σfee + superblock,
            // every served tx fee_fold_proven against our spent-aware UTXO view
            // at build (the just-spent-input / missing-inputs class is caught
            // HERE, by OUR OWN state, not by dashd), no intra-set double-spend.
            // This is the self-validation the daemonless serve relies on.
            //
            // BYTE-NEUTRAL when --embedded-tx-serve-own-set is OFF (default):
            // the referee is not consulted and the template serves exactly as
            // before. Also inert when the template carries no mempool txs
            // (coinbase-only bodies cannot orphan for a bad-txset reason).
            //
            // FAIL ACTION is dashd-FREE: refuse to serve the internally-
            // inconsistent template (fail-closed to NoWork; the stratum holds
            // the last good work and re-sources). We do NOT ask dashd and do NOT
            // hand-strip a reward-critical coinbase at serve time — coinbase-only
            // is a BUILD-time posture (embedded_gbt suppress_mempool_txs), never
            // a serve-time edit. A referee failure here is a "cannot happen by
            // construction" corruption signal (the builder selects only
            // fee_fold_proven txs and sets the coinbase from the same subsidy
            // function the referee re-derives), so refusing the block rather
            // than mining a corrupt one is the only safe response.
            if (tx_serve_own_set_
                && !embedded_self_validated
                && sel.source == coin::WorkSource::Embedded
                && sel.work.m_mempool_tx_count > 0) {
                const coin::TxServeRefereeVerdict rv =
                    coin::tx_serve_internal_referee(sel.work);
                if (rv.serve_own_set) {
                    tx_serve_own_set_serves_.fetch_add(
                        1, std::memory_order_relaxed);
                    LOG_INFO << "[DASH-STRATUM] embedded self-validation OK at h="
                             << sel.work.m_height
                             << " txs=" << sel.work.m_tx_hashes.size()
                             << " (" << rv.detail
                             << ") — serving OWN valid set, ZERO dashd calls";
                } else {
                    tx_serve_own_set_failclose_.fetch_add(
                        1, std::memory_order_relaxed);
                    LOG_WARNING << "[DASH-STRATUM] embedded self-validation"
                                   " REFUSED at h=" << sel.work.m_height
                                << " cause=" << rv.fail_cause
                                << " (" << rv.detail << ") — refusing to serve an"
                                   " internally-inconsistent template (dashd-free"
                                   " fail-close to no-work; last good work held)";
                    coin::DeclineReport sv;
                    sv.viable    = false;
                    sv.cause     = "tx-serve-self-validation-refused:" + rv.fail_cause;
                    sv.value     = std::to_string(sel.work.m_coinbase_value);
                    sv.threshold = std::to_string(sel.work.m_mempool_tx_count)
                                 + "-mempool-txs";
                    sel.decline  = std::move(sv);
                    // Fail-closed: make this template not-mineable so the store
                    // below drops it and the stratum keeps the last good work.
                    sel.work.m_bits = 0;
                }
            }
            // ── THE SINGLE PIN SPLICE POINT ─────────────────────────────────
            // The arm is FINAL here: every producer of a served dashd-fallback
            // template -- the declined-embedded branch and both xcheck-swap
            // branches -- reaches this line, so a pin cannot go missing on a
            // path nobody remembered to wire. The embedded arm is untouched
            // (it splices in its own builder, embedded_gbt.hpp).
            if (sel.source == coin::WorkSource::DashdFallback)
                detail::splice_pins_onto_served_fallback(
                    sel.work, arm.pin_txs, arm.pin_verdicts,
                    served_via_xcheck_swap, pin_splice_xcheck_arm_,
                    pin_splice_block_budget_);
            // E2c observability: WHICH arm served this template + the MN payee
            // it carries (the payee-correctness axis of the embedded arm). One
            // line per re-source (cache-TTL cadence), INFO -- the field-
            // checkable "embedded arm is live and paying the right MN" signal
            // the E2c smoke gate and prod diagnosis both read.
            std::string mn_payee = "(none)";
            for (const auto& pp : sel.work.m_packed_payments)
                if (pp.payee != "!6a") { mn_payee = pp.payee; break; }
            // THE THIRD ARM STATE. `sel` is FINAL here (every arm producer has
            // written it above), so this is where the set-gap disposition is
            // known: a zeroed bits or a null prev-block is not mineable work on
            // ANY chain, so NEITHER arm produced a template -- that is not a
            // dashd-fallback serve, and the arm line must not say it is. Same
            // predicate the serve disposition at the store below (m_bits==0 ||
            // previous_block.IsNull()) uses, computed once on the pre-move sel.
            const bool no_work =
                (sel.work.m_bits == 0 || sel.work.m_previous_block.IsNull());
            LOG_INFO << "[DASH-STRATUM-GBT] template sourced: arm="
                     << (no_work
                             ? "none(set-gap/no-work)"
                             : (sel.source == coin::WorkSource::Embedded
                                    ? "EMBEDDED" : "dashd-fallback"))
                     << " h=" << sel.work.m_height
                     << " mn_payee=" << mn_payee
                     // A deliberately coinbase-only template says so ON THE ARM
                     // LINE, not only in the builder's log: the soak that
                     // measures serve-rate reads THIS line, and "served" without
                     // "served WHAT" would hide the fee trade-off entirely.
                     << (sel.work.m_txset_empty_cause.empty()
                             ? std::string()
                             : " txset=empty cause=" + sel.work.m_txset_empty_cause
                                   + " forgone_fees<="
                                   + std::to_string(sel.work.m_txset_forgone_fees))
                     // THE NEGATIVE SPACE. Before this the arm line said which
                     // arm served and nothing about the donation, so a template
                     // that quietly dropped every pin read exactly like one
                     // that carried them all. Counted by txid presence in what
                     // is ACTUALLY served, on BOTH arms.
                     << detail::served_pins_field(sel.work, arm.pin_txs);
            work_is_embedded = (sel.source == coin::WorkSource::Embedded);
            // ── DEFECT-3: the gate must SAY WHY it refused ──────────────────
            // sel.decline came out of the branch that chose the arm (dashd's
            // ValidationState idiom), so this line cannot drift from the
            // decision the way a reason recomputed here would. Rate policy:
            // the EMBEDDED->fallback transition and any change of cause emit
            // immediately; an unchanged cause emits on a slow heartbeat.
            //
            // THREE-VALUED: a set-gap template is neither an embedded serve nor
            // a dashd-fallback serve -- it is the NoWork third state, and it is
            // the FINAL disposition (the store below drops the cache and returns
            // without serving anything). Record THAT, so the journal's last word
            // is not the two-valued mis-report the daemonless soak surfaced.
            const coin::ServeGateJournal::Served served =
                no_work ? coin::ServeGateJournal::Served::NoWork
                        : (work_is_embedded
                               ? coin::ServeGateJournal::Served::Embedded
                               : coin::ServeGateJournal::Served::Fallback);
            note_arm_decision(served, sel.decline, sel.work.m_height);
            // OBSERVE-only serve-vs-dashd SHADOW-COMPARE (--embedded-shadow-compare).
            // Hand the JUST-RESOLVED template (by const-ref; on_serve copies) to
            // the diagnostic probe. This is ENQUEUE-ONLY: the dashd oracle fetch +
            // field-compare + [SHADOW] log all run on the probe's WORKER THREAD, so
            // nothing here waits on dashd and the served bytes below are untouched.
            // No-op when the probe is unset (default / pure-daemonless).
            // on_serve treats `sel.work` as a SERVED template; a set-gap NoWork
            // template is NOT served (the store below drops the cache and
            // returns), so the shadow-compare must not fire for it -- consistent
            // with the :1077 disposition. Genuine embedded/fallback serves are
            // unchanged.
            if (shadow_compare_ && !no_work)
                shadow_compare_->on_serve(sel.source, sel.work);
            work = std::move(sel.work);
        } catch (const std::exception& e) {
            LOG_WARNING << "[DASH-STRATUM] template sourcing threw: " << e.what();
            work = coin::DashWorkData{};
        }
    }

    // ── THE SERVED ARM, published once per re-source ────────────────────────
    // Every path above reaches this line: the resolve_threw branch, the
    // sourcing catch, a re-source with no arm armed, and every selected arm.
    // So the dashboard never keeps the arm of an earlier template after a
    // re-source that serves nothing. The facts are final here: `work` is what
    // the store below keeps or drops, and work_is_embedded is the arm after
    // the GBT-xcheck swap. No mineable work (the store's own predicate) is the
    // None arm whichever arm was selected. The safety-brake skip below keeps a
    // cached template of this same arm, so this publication holds for it too.
    // Display only: outside template_mutex_, served_arm_mutex_ is a leaf lock,
    // the bound callee is an atomic store, and nothing it does can change or
    // stop what is served.
    {
        const bool no_work_final =
            (work.m_bits == 0 || work.m_previous_block.IsNull());
        try {
            std::lock_guard<std::mutex> lk(served_arm_mutex_);
            if (on_served_arm_fn_) on_served_arm_fn_(work_is_embedded, no_work_final);
        } catch (...) {
            // The re-source must finish (the rpc_pool job clears its
            // single-flight flag after this function returns).
        }
    }

    // One tx-hex vector for every job this template will serve, set here,
    // once per store, outside the template lock. `work` is a local no other
    // thread can see; after the store below it is the immutable cached
    // snapshot, so the vector can never drift from its bodies.
    //
    // A rebuild on the same tip whose ordered tx-hash list equals the cached
    // template's (and whose bodies a txid may not pin are byte-equal) takes the
    // cached template's vector: it already holds exactly these bodies, in this
    // order (coin::template_tx_hex_reusable). Anything else encodes a fresh
    // one from this template's own bodies: another list, the same txs in
    // another order, a tip change, and any store after an invalidate, a set-gap
    // or a failed serve-time re-check (each drops the cache, so there is no
    // previous template to compare with). The candidate is read under the
    // lock; a store racing in between can only change WHICH equal-bodied
    // vector is taken.
    if (work.m_bits != 0 && !work.m_previous_block.IsNull()) {
        std::shared_ptr<const coin::DashWorkData> prev;
        bool prev_is_embedded = false;
        {
            std::lock_guard<std::mutex> lk(template_mutex_);
            prev = template_cache_;
            prev_is_embedded = template_cache_is_embedded_;
        }
        // SAFETY BRAKE (frozen-job registry over its byte cap with no
        // evictable entry left): a same-tip refresh from the same arm that
        // changes only the tx set (the same payees and CbTx payload, not at a
        // superblock height: store_brake_may_skip) is not stored. The cached template keeps
        // being served and is re-stamped fresh, with the same generation
        // discipline as a store, so the sessions do not re-source on every
        // request. A tip change, an arm change and any store after an
        // invalidate (the cache was dropped, so there is no `prev`: an islock
        // conflict, a reconnect, a failed serve-time re-check) still store.
        if (prev && prev_is_embedded == work_is_embedded
            && store_brake_may_skip(*prev, work, superblock_cycle()) && store_brake_engaged()) {
            bool skipped = false;
            uint64_t skips = 0;
            {
                std::lock_guard<std::mutex> lk(template_mutex_);
                if (template_cache_ == prev) {
                    const uint64_t gen_now = work_generation_.load(std::memory_order_relaxed);
                    template_cache_gen_ = (gen_now == gen_at_source) ? gen_now : gen_at_source;
                    template_cache_at_  = std::chrono::steady_clock::now();
                    template_last_fail_at_ = {};
                    skips   = store_brake_skips_.fetch_add(1, std::memory_order_relaxed) + 1;
                    skipped = true;
                }
            }
            if (skipped) {
                if (skips == 1 || skips % 20 == 0)
                    LOG_WARNING << "[DASH-STRATUM] SAFETY BRAKE: same-tip template refresh"
                                   " that changes only the tx set NOT stored (h="
                                << work.m_height << " txs kept=" << prev->m_tx_hashes.size()
                                << " offered=" << work.m_tx_hashes.size()
                                << " brake_skips=" << skips
                                << ") -- the frozen-job registry is over its byte cap;"
                                   " the cached template keeps being served";
                return;
            }
        }
        const uint64_t seq = template_store_seq_.fetch_add(1, std::memory_order_relaxed) + 1;
        work.m_tx_hex_shared =
            (prev && coin::template_tx_hex_reusable(*prev, work))
                ? coin::TemplateTxHex::reuse(prev->m_tx_hex_shared, seq)
                : coin::TemplateTxHex::encode(work.m_tx_data_hex, seq);
    }

    const auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lk(template_mutex_);
    if (work.m_bits == 0 || work.m_previous_block.IsNull()) {
        // Set-gap (unarmed fallback / empty GBT) OR a zero-prev template (the
        // pre-auth zero-hash job_0 defect: a zeroed prev is not mineable work
        // on any chain): an honest absence. Keep any previous cache DROPPED --
        // serving a stale tip is worse than waiting.
        template_cache_.reset();
        template_last_fail_at_  = now;
        template_last_fail_gen_ = gen_at_source;
        return;
    }
    // Tip moved since the last snapshot? Bump work_generation_ so sessions
    // detect stale work between their timer firings and re-push.
    uint64_t self_bumps = 0;
    if (template_cache_ && template_cache_->m_previous_block != work.m_previous_block) {
        work_generation_.fetch_add(1, std::memory_order_relaxed);
        self_bumps = 1;
    }
    template_cache_ = std::make_shared<const coin::DashWorkData>(std::move(work));
    // ── Tip-transition fallback leak (serve-tip promotion) ──────────────────
    // Stamp the snapshot with the generation observed BEFORE sourcing began
    // (gen_at_source, same discipline the negative cache already uses), not a
    // load() taken here at store time. The difference is exactly the events
    // that landed WHILE this (blocking — the fallback arm is a dashd GBT RPC)
    // source was in flight: on every new block the serve-tip promotion's
    // state-dirty bump (body fold, ~0.1-0.4 s after the header tip) routinely
    // races the pending-window re-source, and a store-time stamp swallowed it
    // — the dashd-fallback template read as CURRENT for the full kStaleAfter
    // (30 s) window and several fallback serves leaked per block after the
    // embedded arm was already viable. With the pre-source stamp a racing
    // bump leaves the stored snapshot one generation behind, so the very next
    // template request re-evaluates the arm gates (event-driven resume, the
    // same break-through semantics as the soak0804e negative-cache fix). The
    // own tip-moved bump above is accounted for (self_bumps): when NOTHING
    // external raced, the stamp equals today's load() and behaviour is
    // byte-identical — no re-source storm on ordinary tip rotation.
    const uint64_t gen_now = work_generation_.load(std::memory_order_relaxed);
    template_cache_gen_ = (gen_now == gen_at_source + self_bumps)
                              ? gen_now
                              : gen_at_source;
    template_cache_at_  = now;
    template_cache_is_embedded_ = work_is_embedded;
    template_last_fail_at_ = {};
}

// ─────────────────────────────────────────────────────────────────────────────
// DEFECT-3 (daemonless soak 2026-08-03): the serve gate refused SILENTLY.
//
// Measured: the embedded arm served three templates whose MN payee was
// byte-identical to a real dashd getblocktemplate, then flipped to
// "arm=dashd-fallback h=0 mn_payee=(none)" and stayed there, with the tip
// advancing normally and NO reason line of any kind. classify_decline() already
// knew the answer but was reachable only from EmbeddedOracleShadow, which needs
// --embedded-oracle-shadow AND a bound dashd oracle -- so on a daemonless node,
// the only node where the question is asked, it could never run.
//
// This is the one place the answer is emitted, and it emits the report the
// selecting branch RETURNED, so it cannot drift from the decision.
// ─────────────────────────────────────────────────────────────────────────────
void DASHWorkSource::note_arm_decision(coin::ServeGateJournal::Served served,
                                       const coin::DeclineReport& why,
                                       uint32_t height) const
{
    const bool served_embedded =
        (served == coin::ServeGateJournal::Served::Embedded);
    const auto now_sec = std::chrono::duration_cast<std::chrono::seconds>(
                             std::chrono::steady_clock::now().time_since_epoch())
                             .count();
    coin::ServeGateJournal::Decision d;
    coin::ServeGateJournal::Rollup rollup;
    bool emit_rollup = false;
    // Cumulative-ledger flush payload, captured under the lock and emitted /
    // persisted OUTSIDE it (I/O off the held mutex; the LevelDB found-block
    // ledger takes the same lock, and the status surface try_locks it).
    coin::ServeGateLedger::Totals cum_totals;
    std::string cum_path;
    bool emit_cum = false;
    coin::ServeGateCumulative cum_combined;
    coin::QcNullServeCounters cum_counters_snapshot;
    bool have_cum = false;
    {
        std::lock_guard<std::mutex> lk(serve_gate_mutex_);
        d = serve_gate_journal_.observe(served, why.cause, now_sec);
        // CUMULATIVE cross-restart accounting: bank the SAME decision the
        // journal just returned, so ledger and journal cannot disagree (the
        // ledger consumes Decision.prev_cause_sec — the exact quantity the
        // journal folds into m_cause_totals). Embedded maps to embedded_real
        // here; the null-arm split (embedded_null) is a follow-up that sets
        // DashWorkData.m_qc_null_slots — until then a null serve counts as
        // embedded_real, never as a fallback, so the never-a-reject denominator
        // is unaffected. why.cause is ignored by the ledger while serving.
        const auto ledger_arm =
            served_embedded ? coin::ServeGateLedger::Arm::EmbeddedReal
            : (served == coin::ServeGateJournal::Served::NoWork)
                ? coin::ServeGateLedger::Arm::NoWork
                : coin::ServeGateLedger::Arm::Fallback;
        serve_gate_ledger_.bank_serve(ledger_arm, why.cause, d, now_sec);
        last_decline_      = served_embedded ? coin::DeclineReport{} : why;
        pose_pass_decline_height_.store(
            (!served_embedded && why.cause == "qc-real-pose-unfolded") ? height : 0,
            std::memory_order_relaxed);
        last_arm_embedded_ = served_embedded;
        arm_ever_observed_ = true;
        // Cumulative roll-up on its own slow cadence, INDEPENDENT of whether
        // this decision emits a per-line entry: it must fire during a long
        // healthy (serving) stretch too, so the denominator keeps growing and a
        // soak is readable from the roll-up alone. Seed the cadence on the first
        // decision so the very first observation never prints an empty summary.
        if (last_rollup_sec_ < 0) {
            last_rollup_sec_ = now_sec;
        } else if (now_sec - last_rollup_sec_ >= kRollupHeartbeatSec) {
            last_rollup_sec_ = now_sec;
            rollup           = serve_gate_journal_.rollup(now_sec);
            emit_rollup      = true;
            // Piggyback the cumulative flush on the same hourly tick. Snapshot
            // the open segment into carry (folded once on next load), copy the
            // totals for the log line, and grab the path for the write-through.
            serve_gate_ledger_.snapshot_carry_for_flush();
            cum_totals = serve_gate_ledger_.totals();
            cum_path   = serve_gate_ledger_path_;
            emit_cum   = true;
            // (a)+(b) cross-restart cumulative accounting: load the prior
            // state ONCE, snapshot this process's live QC-NULL-SERVE counters.
            // combine()+save_atomic()+log run OFF the lock below (no file I/O
            // under serve_gate_mutex_). Empty path => dormant, byte-unchanged.
            if (!serve_gate_state_path_.empty()) {
                if (!serve_gate_prior_loaded_) {
                    serve_gate_prior_ =
                        coin::load_serve_gate_state(serve_gate_state_path_);
                    serve_gate_prior_loaded_ = true;
                }
                cum_counters_snapshot = null_serve_counters_;
                have_cum = true;
            }
        }
    }

    if (emit_rollup) {
        // DENOMINATOR FIRST, then the numerators it divides — a percentage
        // whose denominator is implicit is how the best-share bug shipped, so
        // observed= is never omitted and each cause carries its own share.
        std::ostringstream os;
        os << "[EMBED-GATE-ROLLUP] observed=" << rollup.observed_sec << "s"
           << " off_embedded=" << rollup.off_embedded_sec << "s";
        if (rollup.observed_sec > 0)
            os << " (" << (rollup.off_embedded_sec * 100 / rollup.observed_sec)
               << "% of wall clock)";
        os << " causes:";
        if (rollup.per_cause.empty()) {
            os << " (none)";
        } else {
            for (const auto& c : rollup.per_cause) {
                os << " " << c.first << "=" << c.second << "s";
                if (rollup.observed_sec > 0)
                    os << "(" << (c.second * 100 / rollup.observed_sec) << "%)";
            }
        }
        LOG_WARNING << os.str();

        // CUMULATIVE line ALONGSIDE the per-process one: prior + this process,
        // write-through to the state file so a STANDING soak (across restarts)
        // is readable from the log/file alone — closing the observed=7211s
        // per-process denominator trap (04:00 restart) the critic found. File
        // I/O is OFF serve_gate_mutex_; serve_gate_prior_ is immutable after
        // its one-time load, so reading it here without the lock is safe.
        if (have_cum) {
            cum_combined =
                coin::combine(serve_gate_prior_, rollup, cum_counters_snapshot);
            coin::save_serve_gate_state_atomic(serve_gate_state_path_,
                                               cum_combined);
            LOG_WARNING << coin::cumulative_rollup_line(cum_combined);
            LOG_WARNING << coin::qc_null_serve_line(cum_combined.null_serve);
        }
    }

    if (emit_cum) {
        // Write-through FIRST (atomic tmp+rename), so the standing figure the
        // line reports is the one now on disk; a failed write keeps the
        // in-memory ledger and simply loses this cadence of durations. Empty
        // path = set_serve_gate_ledger_path() was never called (the ledger
        // still accumulates + logs, it just does not persist across restarts).
        if (!cum_path.empty())
            coin::serve_gate_ledger_save(cum_path, cum_totals);
        // The operator-facing standing total: "null-arm covered the 4.51%
        // floor, 0 rejects over N heights", carried ACROSS restarts (epochs=N).
        // DENOMINATOR (observed) first, then the never-a-reject numerators —
        // any reject on an embedded arm is the hard cut-stopper, so it is named
        // explicitly and can never hide behind a percentage.
        const bool nar =
            cum_totals.rpc_rejected_embedded_real == 0 &&
            cum_totals.rpc_rejected_embedded_null == 0 &&
            cum_totals.orphaned_embedded_real == 0 &&
            cum_totals.orphaned_embedded_null == 0;
        const uint64_t serves_emb =
            cum_totals.serves_embedded_real + cum_totals.serves_embedded_null;
        const uint64_t serves_all = serves_emb + cum_totals.serves_fallback +
                                     cum_totals.serves_no_work;
        const uint64_t nr_span =
            cum_totals.nr_span_start_height == 0
                ? 0
                : (cum_totals.nr_span_last_height -
                   cum_totals.nr_span_start_height + 1);
        std::ostringstream cs;
        cs << "[EMBED-CUMULATIVE] epochs=" << cum_totals.epochs
           << " commit=" << (cum_totals.last_writer_commit.empty()
                                 ? "unknown" : cum_totals.last_writer_commit)
           << " observed=" << cum_totals.observed_sec << "s"
           << " off_embedded=" << cum_totals.off_embedded_sec << "s";
        if (cum_totals.observed_sec > 0)
            cs << " (" << (cum_totals.off_embedded_sec * 100 /
                           cum_totals.observed_sec) << "% off)";
        cs << " serves{real=" << cum_totals.serves_embedded_real
           << " null=" << cum_totals.serves_embedded_null
           << " fallback=" << cum_totals.serves_fallback
           << " no_work=" << cum_totals.serves_no_work << "}";
        if (serves_all > 0)
            cs << " embedded=" << (serves_emb * 100 / serves_all) << "%";
        cs << " blocks{won_real=" << cum_totals.blocks_won_embedded_real
           << " won_null=" << cum_totals.blocks_won_embedded_null
           << " won_fallback=" << cum_totals.blocks_won_fallback
           << " submitted=" << cum_totals.blocks_submitted
           << " confirmed=" << cum_totals.blocks_confirmed
           << " orphaned=" << cum_totals.blocks_orphaned << "}"
           << " rejects{rpc_real=" << cum_totals.rpc_rejected_embedded_real
           << " rpc_null=" << cum_totals.rpc_rejected_embedded_null
           << " rpc_fallback=" << cum_totals.rpc_rejected_fallback
           << " payee_guard=" << cum_totals.local_payee_guard_rejects << "}"
           << " null_arm{dkg_floor=" << cum_totals.null_dkg_floor_tips_served
           << " real_quorum_but_null="
           << cum_totals.null_real_quorum_available_but_null_served << "}"
           << " never_a_reject=" << (nar ? "true" : "false")
           << " reject_free_span=" << nr_span << "h"
           << " total_rejects=" << cum_totals.nr_total_rejects;
        LOG_WARNING << cs.str();
    }

    // A CAUSE SEGMENT closed on THIS decision (a cause change or a resume):
    // emit it in qc's exact shape so a `grep 'cause=... dur='` sums to the
    // CORRECT per-cause histogram. This is deliberately a SEPARATE line from the
    // episode line below — its dur= is the per-cause segment clock, never the
    // whole-episode dur=, so counts and seconds are never mixed on one line.
    if (d.emit() && d.prev_cause_sec >= 0 && !d.previous_cause.empty()) {
        if (const char* term =
                coin::ServeGateJournal::seg_terminal_name(d.trigger)) {
            LOG_WARNING << "[EMBED-GATE-SEG] h=" << height
                        << " cause=" << d.previous_cause
                        << " dur=" << d.prev_cause_sec << "s"
                        << " terminal=" << term;
        }
    }

    if (!d.emit()) return;

    // The COST of the episode, in seconds off the embedded arm. This is the
    // metric that RANKS the causes; the decline COUNT does not (measured
    // 2026-08-06: 109 dmn-stale episodes vs 3 qc-plan-underivable, but 5.6 s vs
    // 351 s of actual fallback serving). Emitting it here means nobody has to
    // reconstruct it by hand-pairing DECLINED/RESUMED lines again.
    const std::string dur =
        d.episode_sec >= 0 ? " dur=" + std::to_string(d.episode_sec) + "s"
                           : std::string();
    // The CURRENT cause's own clock, distinct from the whole-episode dur= above:
    // on a heartbeat this separates "the arm has been down 4 min" (episode) from
    // "this particular cause has held for 20 s" (segment), which read identically
    // when only episode_sec was printed (the h=2518004 attribution trap).
    const std::string cause_dur =
        d.cause_sec >= 0 ? " cause_dur=" + std::to_string(d.cause_sec) + "s"
                         : std::string();

    if (d.trigger == coin::ServeGateJournal::Trigger::Resumed) {
        LOG_WARNING << "[EMBED-GATE] h=" << height
                    << " arm=EMBEDDED RESUMED (was declining: "
                    << (d.previous_cause.empty() ? "unknown" : d.previous_cause)
                    << ";" << dur
                    << " " << d.suppressed << " decline(s) suppressed)";
        return;
    }
    // ONE named cause with its measured value and threshold -- never a list of
    // maybes, and never "declined" alone. THREE-VALUED arm: a set-gap decline
    // names the NoWork third state, not a dashd-fallback serve it never made.
    LOG_WARNING << "[EMBED-GATE] h=" << height
                << " arm="
                << (served == coin::ServeGateJournal::Served::NoWork
                        ? "none(set-gap/no-work)" : "dashd-fallback")
                << " DECLINED " << why.one_line()
                << " trigger=" << coin::ServeGateJournal::trigger_name(d.trigger)
                << dur
                << cause_dur
                << " suppressed=" << d.suppressed;
}

bool DASHWorkSource::note_ready_idle(uint32_t height) const
{
    const auto now_sec = std::chrono::duration_cast<std::chrono::seconds>(
                             std::chrono::steady_clock::now().time_since_epoch())
                             .count();
    coin::ServeGateJournal::Decision d;
    {
        std::lock_guard<std::mutex> lk(serve_gate_mutex_);
        d = serve_gate_journal_.observe_ready_idle(now_sec);
        pose_pass_decline_height_.store(0, std::memory_order_relaxed);
        if (!d.emit()) return false;
        serve_gate_ledger_.bank_ready_idle(d, now_sec);
        last_decline_ = coin::DeclineReport{};
    }
    if (d.prev_cause_sec >= 0 && !d.previous_cause.empty()) {
        LOG_WARNING << "[EMBED-GATE-SEG] h=" << height
                    << " cause=" << d.previous_cause
                    << " dur=" << d.prev_cause_sec << "s"
                    << " terminal=ready-idle";
    }
    LOG_WARNING << "[EMBED-GATE] h=" << height
                << " arm=READY-IDLE (the embedded arm would serve; no miner is"
                   " connected, so no template was sourced) — closed cause="
                << (d.previous_cause.empty() ? "unknown" : d.previous_cause)
                << (d.episode_sec >= 0
                        ? " episode dur=" + std::to_string(d.episode_sec) + "s"
                        : std::string())
                << " " << d.suppressed << " decline(s) suppressed. Time from"
                   " here until a miner asks is miner absence, not node"
                   " downtime, and is charged to no cause.";
    return true;
}

// Operator surface (per-coin /api/node_topology no_work_reason). Publishes the
// SAME DeclineReport the journal logged, so the page and the log cannot
// disagree; "unknown" before the first template is sourced, never a fabricated
// "ok".
// ── SERVE-STALENESS: the served height, recorded WHERE IT IS SERVED ─────────
//
// Two relaxed stores. That is the entire serve-path cost of this detector, and
// it is why the safety argument is short: it adds an observation and touches
// nothing else. Cited by the 2026-08-07 incident — the node had no record
// anywhere of the height it had actually handed out, only of what its own
// (frozen) coin state believed, so every check that existed was comparing the
// node against itself.
void DASHWorkSource::note_served_height(uint32_t h) const
{
    if (h == 0) return;   // no template -> nothing was served; do not fabricate
    last_served_height_.store(h, std::memory_order_relaxed);
    last_served_at_ms_.store(coin::diag::steady_now_ms(),
                             std::memory_order_relaxed);
}

// Tip-body latency line (coin-P2P client): the first serve on each template
// tip. One mutex-guarded compare per serve; the callback runs outside the lock
// and can never change what is served.
void DASHWorkSource::note_tip_template_served(const coin::DashWorkData& wd) const
{
    if (!on_tip_template_served_ || wd.m_height == 0 || wd.m_previous_block.IsNull())
        return;
    {
        std::lock_guard<std::mutex> lk(tip_template_served_mutex_);
        if (tip_template_served_prev_ == wd.m_previous_block) return;
        tip_template_served_prev_ = wd.m_previous_block;
    }
    try {
        on_tip_template_served_(wd.m_height, wd.m_previous_block,
                                coin::diag::steady_now_ms());
    } catch (...) {
        // Diagnostics only: never let the report end a serve.
    }
}

namespace {
// Index <-> name for the observed-height source. An index keeps the whole
// staleness block lock-free (a std::string cannot be an atomic), and naming the
// source matters: "we are 22 blocks behind according to a peer's advertised
// height" and "...according to our own dashd" are different claims and must not
// render identically.
const char* serve_src_name(int i)
{
    switch (i) {
        case 1:  return "rpc";
        case 2:  return "peer";
        case 3:  return "hdr";
        case 4:  return "other";
        default: return "none";
    }
}
int serve_src_index(const std::string& s)
{
    if (s == "rpc")  return 1;
    if (s == "peer") return 2;
    if (s == "hdr")  return 3;
    if (s == "none" || s.empty()) return 0;
    return 4;
}

// Which sub-check the standing `stale` verdict refers to. Same ordering as
// coin::StaleServeCheck; kept as an index for the same reason as the source --
// a std::string cannot be an atomic and this block must stay lock-free.
const char* serve_check_name(int i)
{
    switch (i) {
        case 1:  return "io-silence";
        case 2:  return "height-skew";
        case 3:  return "serve-silence";
        default: return "none";
    }
}
int serve_check_index(const std::string& s)
{
    if (s == "io-silence")    return 1;
    if (s == "height-skew")   return 2;
    if (s == "serve-silence") return 3;
    return 0;
}
}  // namespace

void DASHWorkSource::note_serve_observation(
    const DASHWorkSource::ServeStalenessReport& r) const
{
    observed_height_.store(r.observed_height, std::memory_order_relaxed);
    observed_at_ms_.store(r.observed_at_ms, std::memory_order_relaxed);
    observed_src_.store(serve_src_index(r.observed_src),
                        std::memory_order_relaxed);
    serve_d2_armed_.store(r.d2_armed, std::memory_order_relaxed);
    serve_stale_.store(r.stale, std::memory_order_relaxed);
    serve_stale_check_.store(serve_check_index(r.stale_check),
                             std::memory_order_relaxed);
    serve_stale_age_ms_.store(r.stale_age_ms, std::memory_order_relaxed);
    serve_io_silent_ms_.store(r.io_silent_ms, std::memory_order_relaxed);
    serve_skew_age_ms_.store(r.skew_age_ms, std::memory_order_relaxed);
    serve_quiet_ms_.store(r.serve_quiet_ms, std::memory_order_relaxed);
}

// Composed from RELAXED ATOMICS ONLY -- this function takes no mutex of any
// kind, and /api/node_topology calls it DIRECTLY rather than digging it out of
// embedded_arm_status_json's result (main_dash.cpp).
//
// That directness is the point. embedded_arm_status_json additionally reads the
// arm bits behind serve_gate_mutex_, and serve_gate_mutex_ is held by the SERVE
// PATH (note_arm_decision, :759 above). During the incident the io thread held
// template_mutex_ across the ~733 ms pre-emit gate; a status block reachable
// only THROUGH a lock the failing path holds is dark exactly when an operator
// needs it. Composing this block before that lock is not enough on its own --
// the caller still blocked on the lock a line later -- so the block is public
// and the topology surface reads it on its own.
//
// EVERY AGE IS ITS OWN FIELD, and `stale_check` names which condition
// `stale`/`stale_age_s` are about. The previous shape reused one age field for
// whichever sub-check happened to fire, so the same operator number meant
// io-silence on one poll and height-skew on the next.
nlohmann::json DASHWorkSource::serve_staleness_json() const
{
    const int64_t  now      = coin::diag::steady_now_ms();
    const uint32_t served   = last_served_height_.load(std::memory_order_relaxed);
    const int64_t  served_at= last_served_at_ms_.load(std::memory_order_relaxed);
    const uint32_t observed = observed_height_.load(std::memory_order_relaxed);
    const int64_t  obs_at   = observed_at_ms_.load(std::memory_order_relaxed);
    const int      src      = observed_src_.load(std::memory_order_relaxed);
    const bool     d2_armed = serve_d2_armed_.load(std::memory_order_relaxed);

    nlohmann::json s;
    s["served_height"]   = served;
    s["observed_height"] = observed;
    s["observed_src"]    = serve_src_name(src);
    s["stale"]           = serve_stale_.load(std::memory_order_relaxed);
    s["stale_check"]     =
        serve_check_name(serve_stale_check_.load(std::memory_order_relaxed));
    s["stale_age_s"]     =
        serve_stale_age_ms_.load(std::memory_order_relaxed) / 1000;
    // Per-check ages, always present, never standing in for one another.
    s["io_silent_s"]     =
        serve_io_silent_ms_.load(std::memory_order_relaxed) / 1000;
    s["skew_age_s"]      =
        serve_skew_age_ms_.load(std::memory_order_relaxed) / 1000;
    s["serve_quiet_s"]   = serve_quiet_ms_.load(std::memory_order_relaxed) / 1000;
    // D2 needs a height from OUTSIDE this process. Without one it does not run,
    // and the surface says so instead of publishing a silent self-comparison --
    // a node vouching for its own tip is exactly what stayed quiet for an hour.
    s["d2"] = d2_armed ? "armed" : "unavailable-no-independent-reference";
    // Ages, not timestamps: "served 3 s ago" survives a log paste, an absolute
    // steady-clock reading does not.
    s["served_age_s"]    = served_at > 0 ? (now - served_at) / 1000 : -1;
    s["observed_age_s"]  = obs_at    > 0 ? (now - obs_at)    / 1000 : -1;
    // behind is ABSENT, not 0, when either side is unknown. A missing
    // observation is not a claim of health, and rendering it as 0 is exactly
    // how the shadow oracle's honest a=0 got read as "fine".
    if (served > 0 && observed > 0 && observed > served)
        s["behind"] = observed - served;
    return s;
}

nlohmann::json DASHWorkSource::embedded_arm_status_json() const
{
    nlohmann::json j;
    // BEFORE the lock, deliberately -- see serve_staleness_json().
    j["serve_staleness"] = serve_staleness_json();
    // Atomic, lock-free: how many times the serve-time embedded re-check
    // dropped a cached template. Published so the fire RATE is measurable
    // from the operator surface, not inferred from log archaeology.
    j["serve_recheck_fail_count"] =
        serve_recheck_fail_count_.load(std::memory_order_relaxed);

    // --embedded-tx-serve-own-set observability (lock-free). serves = times a
    // divergent-from-dashd mempool selection was served as OUR OWN valid set
    // (internal-consistency referee passed AND the validity gate was proven
    // open); failclose = times such a divergence fell back to dashd (own-set
    // off, validity gate not open, or a referee defect). Both zero until the
    // flag is armed.
    j["tx_serve_own_set_serves"] =
        tx_serve_own_set_serves_.load(std::memory_order_relaxed);
    j["tx_serve_own_set_failclose"] =
        tx_serve_own_set_failclose_.load(std::memory_order_relaxed);

    // TRY_LOCK, not lock_guard. serve_gate_mutex_ is taken by the SERVE PATH
    // (note_arm_decision, :759; the found-block ledger, :1478). Blocking here
    // meant the whole status response waited on the very path this lane exists
    // to report on -- during the exact saturation the sentinel detects, the
    // endpoint hung with it. A status surface must degrade with a NAMED reason,
    // never hang: the staleness block above is already composed and is returned
    // regardless, and the arm block says which condition denied it.
    std::unique_lock<std::mutex> lk(serve_gate_mutex_, std::try_to_lock);
    if (!lk.owns_lock()) {
        j["arm"]               = "unknown";
        j["no_work_reason"]    = "status-serve-gate-busy";
        j["no_work_value"]     = "n/a";
        j["no_work_threshold"] = "n/a";
        return j;
    }
    // #119 FOLLOW-UP, WEB LEG — per-cause TIME, not just the last cause. The
    // fields below publish WHICH condition last declined; without seconds
    // beside them the surface reproduces the count-vs-time trap (109 dmn-stale
    // episodes vs 3 qc-plan-underivable BY COUNT; 5.6 s vs 351 s BY TIME —
    // measured 2026-08-06). rollup() is a const accessor over already-banked
    // totals plus the open segment's partial: it mutates nothing, takes no new
    // lock (serve_gate_mutex_ is already held via the try_lock above), and the
    // clock is the SAME steady_clock-seconds the serve path feeds observe()
    // (note_arm_decision), so the partial can never run backwards. On a busy
    // gate the field is simply absent (the early return above), matching the
    // existing degrade-with-a-named-reason pattern. Read-only status path;
    // serve behavior untouched.
    {
        const auto now_sec = std::chrono::duration_cast<std::chrono::seconds>(
                                 std::chrono::steady_clock::now().time_since_epoch())
                                 .count();
        j["gate_rollup"] =
            coin::serve_gate_rollup_json(serve_gate_journal_.rollup(now_sec));
        // CUMULATIVE cross-restart companion (the per-process gate_rollup above
        // wipes on restart; this survives via the persisted ledger, epochs=N).
        // Same lock already held; the ledger is a plain in-memory aggregate.
        j["gate_rollup_cumulative"] =
            coin::serve_gate_ledger_to_json(serve_gate_ledger_.totals());
    }
    if (!arm_ever_observed_) {
        j["arm"]               = "unknown";
        j["no_work_reason"]    = "no-template-sourced-yet";
        j["no_work_value"]     = "n/a";
        j["no_work_threshold"] = "n/a";
        return j;
    }
    if (last_arm_embedded_) {
        j["arm"]               = "EMBEDDED";
        j["no_work_reason"]    = "";
        j["no_work_value"]     = "n/a";
        j["no_work_threshold"] = "n/a";
        return j;
    }
    j["arm"]               = "dashd-fallback";
    j["no_work_reason"]    = last_decline_.cause;
    j["no_work_value"]     = last_decline_.value;
    j["no_work_threshold"] = last_decline_.threshold;
    return j;
}

std::shared_ptr<const coin::DashWorkData> DASHWorkSource::cached_work() const
{
    // COIN-STATE-OWNING THREAD ONLY (#1134) — see the declaration. This body
    // reads NodeCoinState (the serve-time embedded re-check below) and resolves
    // the arm for the background job; NodeCoinState has no lock. Production
    // reaches here only through core::StratumServer, which shares main_dash's
    // single-threaded `ioc` and creates no thread, strand or pool of its own.
    const uint64_t gen = work_generation_.load(std::memory_order_relaxed);
    const auto now = std::chrono::steady_clock::now();
    // Deferred to AFTER template_mutex_ is released: resolving the arm can build
    // a full embedded template, and holding the template lock across that would
    // stall peek_template() on the dashboard thread for no reason.
    bool post_refresh = false;
    std::shared_ptr<const coin::DashWorkData> executor_serve;
    {
        std::lock_guard<std::mutex> lk(template_mutex_);
        // FRESH cache (same generation, inside the TTL) -> serve it. The
        // generation key is load-bearing: bump_work_generation() is the "the tip
        // may have rotated, re-source" signal (double-fetch-race fix), so it must
        // still trigger a refresh -- but io-thread-decouple moves WHERE that
        // refresh runs off the stratum io thread (below).
        if (template_cache_ && template_cache_gen_ == gen
            && now - template_cache_at_ < kStaleAfter) {
            // Serve-time re-check (soak build-vs-serve skew): an EMBEDDED cached
            // template is re-validated against the CURRENT coin-state before it
            // is served. The credit-pool seed can advance without a
            // work_generation bump reaching here first, leaving a cached CbTx
            // that commits a stale creditPoolBalance (bad-cbtx-assetlocked-amount)
            // — the pre-emit gate's value/height re-check catches it. If it no
            // longer validates, drop the cache and re-source (below). A dashd
            // fallback cached template is served as-is.
            if (!template_cache_is_embedded_
                || coin_state_.embedded_template_emit_ok(*template_cache_))
                return template_cache_;
            // Monotonic fire counter: before this, the re-check failure path
            // was LOG_WARNING-only, so its rate was unmeasurable and every
            // claim about how often it fires was unfalsifiable. Relaxed
            // atomic -- a counter, not a synchronization point.
            serve_recheck_fail_count_.fetch_add(1, std::memory_order_relaxed);
            LOG_WARNING << "[DASH-STRATUM-GBT] cached EMBEDDED template failed "
                           "serve-time re-check (stale creditPool/roots) — re-sourcing"
                           " (fail_count="
                        << serve_recheck_fail_count_.load(std::memory_order_relaxed)
                        << ")";
            template_cache_.reset();
        }

        if (refresh_executor_) {
            // NON-BLOCKING scale path (the fix for 60+ sessions freezing on each
            // re-source): the io thread NEVER runs the blocking dashd-GBT. Hand
            // it to the background rpc_pool as a SINGLE-FLIGHT job and serve the
            // CURRENT cache (possibly stale, or null on a
            // set-gap) immediately. A minted share bumps the generation ~every
            // 15-30 s; before, that blocked the io thread on a full GBT -- now it
            // costs one background fetch, coalesced. A stale serve is bounded by
            // the bg refresh latency AND the 3 s tip-poll invalidation (which
            // RESETS the cache on a real tip change, so a rotated tip is served
            // as a set-gap until the fresh template lands, never as stale work).
            // soak0804e resume-quantization fix: the negative cache shields a
            // down dashd from every session's 1 s retry — but ONLY while
            // nothing has changed. A work-generation bump is an EVENT (tip
            // change / coin-state advance, e.g. the credit-pool seed catching
            // up to the tip body) that changes the answer, so it breaks
            // through; without this the event-driven resume was quantized to
            // the kRetryAfter (5 s) window even after the gate turned viable.
            const bool recently_failed =
                !template_cache_
                && template_last_fail_at_.time_since_epoch().count() != 0
                && now - template_last_fail_at_ < kRetryAfter
                && template_last_fail_gen_ == gen;
            if (!recently_failed && !template_refresh_inflight_.exchange(true))
                post_refresh = true;
            // Snapshot the cache UNDER the lock, exactly as the pre-#1134 form
            // returned it under the lock: the background job cannot have run
            // yet (it is posted below and must take template_mutex_ to store),
            // so this is the same stale-or-null value.
            executor_serve = template_cache_;   // null == honest set-gap
        } else {
            // Legacy inline-blocking path (executor not wired: embedded/tests) --
            // BYTE-IDENTICAL to the pre-decouple behaviour. Negative cache: a recent
            // failed sourcing attempt -> don't re-poll yet — UNLESS the generation
            // moved since the failure (an event changed the answer; same
            // soak0804e break-through as the executor path above).
            if (!template_cache_ && template_last_fail_at_.time_since_epoch().count() != 0
                && now - template_last_fail_at_ < kRetryAfter
                && template_last_fail_gen_ == gen)
                return nullptr;
        }
    }

    if (refresh_executor_) {
        if (post_refresh) {
            // ── #1134: THE OWNERSHIP HANDOFF ────────────────────────────────
            // Resolve every NodeCoinState-dependent input HERE, on the thread
            // that owns the coin state, and hand the background pool a
            // self-contained VALUE. Before this, the posted job called
            // resource_template_now() which read populated() / select_work() /
            // describe_decline() / embedded_template_emit_ok() on the rpc_pool
            // thread — select_work() hands raw pointers into m_mnstates/m_sml
            // and the template assembly dereferences them for its whole
            // duration, so a concurrent maintainer write was the 2026-08-05
            // heap-corruption shape, on the serve path.
            //
            // The dashd getblocktemplate RPC — the ONLY reason the decouple
            // exists — still runs inside the posted job, off this thread.
            CoinStateArm arm = resolve_coin_state_arm();
            refresh_executor_([this, arm = std::move(arm)]() mutable {
                resource_template_now(std::move(arm));
                template_refresh_inflight_.store(false);
            });
        }
        return executor_serve;   // stale-or-null; null == honest set-gap
    }

    // Legacy path only: re-source inline (blocks the caller) then serve.
    resource_template_now();
    std::lock_guard<std::mutex> lk(template_mutex_);
    return template_cache_;
}

nlohmann::json DASHWorkSource::get_current_work_template() const
{
    // The share gate: no template, so the stratum layer sends no job.
    if (job_gate_.held())
        return nlohmann::json::object();
    // GBT-shaped template with exactly the fields StratumSession::
    // send_notify_work() consumes: previousblockhash (BE display hex),
    // version (int), bits (8-char BE hex string), curtime, height. Empty
    // object on a set-gap -- the session skips the push and retries.
    //
    // The first of a session serve's three calls: the serve timing span
    // starts here (closed by build_connection_coinbase on this thread).
    t_serve_span = {this, std::chrono::steady_clock::now()};
    auto wd = cached_work();
    if (!wd) return nlohmann::json::object();

    // Serve-staleness sentinel: this is the moment a HEIGHT LEAVES THE NODE.
    // Recorded here rather than anywhere upstream because upstream is coin
    // state, and coin state is what froze on 2026-08-07 — a detector reading it
    // would have agreed with the freeze all hour. Two relaxed stores; no lock,
    // no allocation, no effect on the returned template.
    note_served_height(wd->m_height);
    note_tip_template_served(*wd);

    nlohmann::json tmpl;
    tmpl["previousblockhash"] = wd->m_previous_block.GetHex();
    tmpl["version"]           = wd->m_version;
    tmpl["bits"]              = dash::coinbase::be_hex_u32(wd->m_bits);
    tmpl["height"]            = wd->m_height;
    tmpl["coinbasevalue"]     = wd->m_coinbase_value;
    tmpl["curtime"]           = static_cast<uint64_t>(
        wd->m_curtime ? wd->m_curtime
                      : static_cast<uint32_t>(std::time(nullptr)));
    if (wd->m_mintime)
        tmpl["mintime"] = wd->m_mintime;
    return tmpl;
}

std::vector<std::string> DASHWorkSource::get_stratum_merkle_branches() const
{
    // Stratum merkle branches over [coinbase placeholder, tx1..txN]: the
    // sibling list a miner ascends from its own coinbase txid. Wire encoding
    // = hex of the LE-internal bytes (dash::coinbase::merkle_branches_hex --
    // NOT the reversed display form; see that helper's cpuminer note).
    auto wd = cached_work();
    if (!wd || wd->m_tx_hashes.empty()) return {};

    std::vector<uint256> leaves;
    leaves.reserve(1 + wd->m_tx_hashes.size());
    leaves.push_back(uint256::ZERO);   // coinbase placeholder at leaf 0
    leaves.insert(leaves.end(), wd->m_tx_hashes.begin(), wd->m_tx_hashes.end());
    return dash::coinbase::merkle_branches_hex(
        dash::coinbase::merkle_branches_raw(leaves));
}

DASHWorkSource::JobTime DASHWorkSource::job_time(const coin::DashWorkData& wd, uint32_t now,
                                                 bool testnet)
{
    JobTime jt;
    jt.time = std::max({now, wd.m_curtime, wd.m_mintime});
    if (testnet) {
        // Unknown (dashd's getblocktemplate does not say): the template's time.
        jt.bits_hold_until = wd.m_bits_hold_until ? wd.m_bits_hold_until : wd.m_curtime;
        if (jt.bits_hold_until != 0 && jt.time > jt.bits_hold_until)
            jt.time = jt.bits_hold_until;
    }
    return jt;
}

std::pair<std::string, std::string> DASHWorkSource::get_coinbase_parts() const
{
    // Session fallback when the per-connection builder yields nothing (e.g. a
    // pre-authorize notify): a pool coinbase with NO miner payout (worker
    // portion falls to the donation tail) but the correct masternode outputs
    // + nonce64 extranonce slot. Keeps the core's hardcoded legacy default
    // coinbase (an LTC-shaped stub) unreachable for DASH.
    auto cbr = build_connection_coinbase(uint256::ZERO, "", {}, {});
    return { cbr.coinb1, cbr.coinb2 };
}

core::stratum::CoinbaseResult DASHWorkSource::build_connection_coinbase(
    const uint256& prev_share_hash,
    const std::string& /*extranonce1_hex*/,
    const std::vector<unsigned char>& payout_script,
    const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& /*merged_addrs*/) const
{
    return serve_connection_coinbase(prev_share_hash, payout_script, std::nullopt);
}

core::stratum::CoinbaseResult DASHWorkSource::build_connection_coinbase_for(
    const core::stratum::PayoutKey& /*login_key*/,
    const uint256& prev_share_hash,
    const std::string& /*extranonce1_hex*/,
    const std::vector<unsigned char>& payout_script,
    const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& /*merged_addrs*/,
    const std::optional<uint16_t>& /*share_donation*/,
    const std::optional<double>& desired_share_difficulty) const
{
    return serve_connection_coinbase(prev_share_hash, payout_script, desired_share_difficulty);
}

core::stratum::CoinbaseResult DASHWorkSource::serve_connection_coinbase(
    const uint256& prev_share_hash,
    const std::vector<unsigned char>& payout_script,
    const std::optional<double>& desired_share_difficulty) const
{
    // 4c per-connection coinbase. Payout split + serialization go through the
    // EXISTING verifier-shared SSOTs (compute_dash_payouts -> build ->
    // split_coinb) so the coinbase a miner hashes is byte-identical to the
    // gentx shape share_check.hpp / pplns.hpp enforce -- no second payout
    // implementation to drift.
    //
    // PPLNS weights come from the set_pplns_weights_fn seam (ShareTracker
    // walk, bound by the run-loop). Genesis / unbound degradation: a fresh
    // pool's sharechain is EMPTY, so the single connecting miner carries the
    // whole worker_payout -- weights {payout_script: 1}, total 1 -- plus the
    // GBT-mandated masternode/superblock outputs and the donation tail.
    if (job_gate_.refuses_job_on(prev_share_hash)) {
        // A job on no share starts a chain, and this node may not start one
        // now: no job, the session tries again.
        core::stratum::CoinbaseResult held;
        held.held = true;
        held.held_reason = pool::JobGate::kNoShareToBuildOn;
        return held;
    }

    const auto coinbase_t0 = std::chrono::steady_clock::now();
    auto wd = cached_work();
    if (!wd) return {};   // no template -> no job (session retries)

    // Serve timing: recorded on every exit below, against THIS wd.
    struct TimingScope {
        const DASHWorkSource&                 ws_;
        const coin::DashWorkData&             wd_;
        std::chrono::steady_clock::time_point t0_;
        ~TimingScope()
        {
            const auto end = std::chrono::steady_clock::now();
            int64_t serve_us = -1;
            if (t_serve_span.owner == &ws_ && end - t_serve_span.at < kServeSpanMax)
                serve_us = elapsed_us(t_serve_span.at, end);
            t_serve_span.owner = nullptr;
            try {
                ws_.note_serve_timing(wd_, serve_us, elapsed_us(t0_, end));
            } catch (...) {
                // Diagnostics only: never let a timing record end a serve.
            }
        }
    } timing_scope{*this, *wd, coinbase_t0};

    // Serve-staleness sentinel: the per-connection coinbase path is the OTHER
    // way a height reaches a miner (get_current_work_template is the first).
    // Recording both means the detector's served_height cannot be stale merely
    // because the notify path happened to be quiet. Two relaxed stores.
    note_served_height(wd->m_height);

    // Shared frozen-snapshot tail: branches + tx set from the SAME wd the
    // coinbase was built over, so the session's job merkle always matches the
    // block body assembled at submit time. Used by BOTH coinbase paths below.
    auto freeze_snapshot = [&](core::stratum::CoinbaseResult& out,
                               const uint256& ref_hash) {
        // Freeze the header fields ATOMICALLY with the coinbase: prevhash /
        // version / nbits come from the SAME wd the coinbase was
        // built over, so the session's issued job and the block body
        // assembled at submit time can never mix template generations. This
        // is the stale-payee root-cause fix: the masternode payee inside
        // THIS coinbase is only valid at THIS wd's height — a job carrying a
        // different fetch's prevhash with this coinbase is a guaranteed
        // dashd bad-cb-payee reject (hex-confirmed @h1517420).
        out.snapshot.has_header      = true;
        out.snapshot.gbt_prevhash    = wd->m_previous_block.GetHex();
        out.snapshot.header_version  = static_cast<uint32_t>(wd->m_version);
        out.snapshot.block_nbits_hex = dash::coinbase::be_hex_u32(wd->m_bits);
        // The time alone is the job's, not the template's: a template serves
        // jobs for up to kStaleAfter, and a later job over it must be new work.
        const JobTime jt = job_time(*wd, static_cast<uint32_t>(std::time(nullptr)), is_testnet_);
        out.snapshot.curtime         = jt.time;
        out.snapshot.bits_hold_until = jt.bits_hold_until;
        out.snapshot.height          = wd->m_height;
        out.snapshot.subsidy             = wd->m_coinbase_value;
        out.snapshot.frozen_ref.ref_hash = ref_hash;
        if (!wd->m_tx_hashes.empty()) {
            std::vector<uint256> leaves;
            leaves.reserve(1 + wd->m_tx_hashes.size());
            leaves.push_back(uint256::ZERO);
            leaves.insert(leaves.end(), wd->m_tx_hashes.begin(), wd->m_tx_hashes.end());
            auto raw = dash::coinbase::merkle_branches_raw(leaves);
            out.snapshot.frozen_ref.frozen_merkle_branches = raw;
            out.snapshot.merkle_branches = dash::coinbase::merkle_branches_hex(raw);
        }
        // The template's own tx-hex vector, shared by every job over it (one
        // pointer copy). It sits inside the same immutable `wd` the branches
        // above came from, so the two cannot belong to different templates
        // (a reused vector holds exactly this wd's bodies, in this order).
        out.snapshot.tx_data = coin::job_tx_hex(*wd);
    };

    // ── Producer path (slice 3/3, run-loop mint) ─────────────────────────
    // When bound, the stratum coinbase IS the producer share gentx: split
    // verbatim around the zeroed nonce64 slot. Byte-parity with the mint-time
    // rebuild holds by construction — there is exactly ONE gentx serializer
    // on this path (producer::build_gentx). On nullopt/throw the non-producer
    // path below serves a block-valid coinbase (mint declines fail-closed).
    {
        ProducerJobFn pfn;
        {
            std::lock_guard<std::mutex> lk(producer_job_mutex_);
            pfn = producer_job_fn_;
        }
        if (pfn) {
            try {
                if (auto pj = pfn(prev_share_hash, payout_script, *wd, desired_share_difficulty)) {
                    if (pj->nonce64_offset + 8 <= pj->gentx_bytes.size()) {
                        core::stratum::CoinbaseResult out;
                        std::span<const unsigned char> b1(
                            pj->gentx_bytes.data(), pj->nonce64_offset);
                        std::span<const unsigned char> b2(
                            pj->gentx_bytes.data() + pj->nonce64_offset + 8,
                            pj->gentx_bytes.size() - pj->nonce64_offset - 8);
                        out.coinb1 = HexStr(b1);
                        out.coinb2 = HexStr(b2);
                        freeze_snapshot(out, pj->ref_hash);
                        // The share target THIS job's shares carry
                        // (share_info.bits/max_bits). The stratum session
                        // judges a submit by its own job's frozen bits
                        // (core::stratum::pool_share_bits), not by the node-
                        // global bits of the last job built for ANY
                        // connection: Cap 1 sizes each miner's target by its
                        // own rate (up to 30x apart), so judged by a bigger
                        // miner's job a smaller miner's shares were dropped
                        // as pseudoshares.
                        out.snapshot.frozen_ref.bits     = pj->share_bits;
                        out.snapshot.frozen_ref.max_bits = pj->share_max_bits;
                        // Also publish it as the node's live target: the
                        // dashboard reads it, and a job built without frozen
                        // bits (the non-producer path) is gated by it. The
                        // frozen value above is what gates THIS job.
                        // set_share_target only stores atomics; const_cast is
                        // safe here (build_connection_coinbase is const by
                        // interface contract, the target publish is a relaxed
                        // atomic store).
                        if (pj->share_bits != 0)
                            const_cast<DASHWorkSource*>(this)->set_share_target(
                                pj->share_bits, pj->share_max_bits);
                        return out;
                    }
                    LOG_ERROR << "[DASH-STRATUM] producer job nonce64 offset out of "
                                 "range -- falling back to non-producer coinbase";
                } else {
                    static int degrade_log = 0;
                    if (degrade_log++ % 50 == 0)
                        LOG_INFO << "[DASH-STRATUM] producer job unavailable "
                                    "(tracker busy / non-P2PKH payout / no template) "
                                    "-- serving non-producer coinbase (mint disabled "
                                    "for this job)";
                }
            } catch (const std::exception& e) {
                LOG_WARNING << "[DASH-STRATUM] producer job threw: " << e.what()
                            << " -- serving non-producer coinbase";
            }
        }
    }

    try {
        const core::CoinParams params = dash::make_coin_params(is_testnet_);

        PplnsWeightsFn pplns_fn;
        {
            std::lock_guard<std::mutex> lk(pplns_mutex_);
            pplns_fn = pplns_weights_fn_;
        }

        std::map<std::vector<unsigned char>, uint64_t> weights;
        uint64_t total_weight = 0;
        uint256  ref_hash     = uint256::ZERO;  // no sharechain commitment yet
        if (pplns_fn) {
            if (auto res = pplns_fn(prev_share_hash)) {
                weights      = std::move(res->weights);
                total_weight = res->total_weight;
                ref_hash     = res->ref_hash;
            }
        }

        // DASH sharechain payouts are P2PKH-keyed (share_check.hpp
        // pubkey_hash_to_script2); the finder pkh routes the pre-v36 2%
        // finder fee back to this miner's own output.
        uint160 finder_pkh;   // zero unless the payout script is P2PKH
        const bool have_pkh = p2pkh_pubkey_hash(payout_script, finder_pkh);

        // OWNERLESS SESSION ALARM (#960). The old warning sat inside the
        // genesis branch below, so a pool with a WARM sharechain served an
        // ownerless miner in complete silence -- and that is precisely the
        // case where money moved: the PPLNS window paid normally while the
        // 2% block-finder slice went to a zero pubkey hash. Warn on BOTH
        // arms, rate-limited the way the producer-degrade line above is, so
        // the operator sees the misconfiguration BEFORE a block is found
        // rather than after. Log-only: it changes no output.
        if (!have_pkh) {
            static int ownerless_log = 0;
            if (ownerless_log++ % 50 == 0)
                LOG_WARNING << "[DASH-STRATUM] OWNERLESS session: payout script is "
                            << (payout_script.empty()
                                    ? std::string("EMPTY")
                                    : (std::to_string(payout_script.size())
                                       + "B non-P2PKH"))
                            << " -- no finder output is emitted, the whole worker "
                               "payout routes to the donation tail, and this job "
                               "mints NO sharechain credit (authorize with a "
                               "P2PKH DASH address as the stratum username)";
        }

        if (weights.empty() || total_weight == 0) {
            if (have_pkh) {
                weights[payout_script] = 1;
                total_weight = 1;
            }
            // No usable miner script: all-to-donation (still a valid block).
        }

        auto tx_outs = dash::coinbase::compute_dash_payouts(
            wd->m_coinbase_value, wd->m_packed_payments, finder_pkh,
            weights, total_weight, params);

        dash::coinbase::CoinbaseLayout layout = dash::coinbase::build(
            *wd, tx_outs,
            /*coinbase_text=*/dash::SharechainConfig::coinbase_text(params.is_testnet),
            params, ref_hash);
        dash::coinbase::CoinbSplit split = dash::coinbase::split_coinb(layout);

        core::stratum::CoinbaseResult out;
        out.coinb1 = std::move(split.coinb1_hex);
        out.coinb2 = std::move(split.coinb2_hex);

        // Freeze the snapshot ATOMICALLY with the coinbase (shared helper:
        // header fields + branches + tx set from the SAME wd).
        freeze_snapshot(out, ref_hash);
        return out;
    } catch (const std::exception& e) {
        // Builder invariant tripped (logged): serve no job rather than a
        // malformed coinbase.
        LOG_ERROR << "[DASH-STRATUM] build_connection_coinbase failed: " << e.what();
        return {};
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// IWorkSource: share submission -- Stage 4d (the X11 hot path).
// ─────────────────────────────────────────────────────────────────────────────

nlohmann::json DASHWorkSource::mining_submit(
    const std::string& username, const std::string& job_id,
    const std::string& extranonce1, const std::string& extranonce2,
    const std::string& ntime, const std::string& nonce,
    const std::string& /*request_id*/,
    const std::map<uint32_t, std::vector<unsigned char>>& /*merged_addresses*/,
    const core::stratum::JobSnapshot* job)
{
    // Stage 4d -- the hot path. Reconstruct the 80-byte header from the frozen
    // JobSnapshot + miner inputs, run the DASH X11 chained-hash PoW, and place
    // the result in EXACTLY ONE of three classes: WonBlock -> full-block
    // assembly (the --mine-block serialization idiom) -> submit_block_fn_
    // (dual-path broadcaster bound in main_dash.cpp); ShareAccept ->
    // mint_share_fn_ seam; else low-difficulty reject.

    // Stratum JSON-RPC error payload (false + [code, message, null]).
    auto reject = [](int code, const char* msg) {
        return nlohmann::json::array({
            false, nlohmann::json::array({code, msg, nullptr})
        });
    };

    if (!job) {
        LOG_WARNING << "[DASH-STRATUM] submit reject (no JobSnapshot): user="
                    << username << " job=" << job_id;
        return reject(21, "Job not found");
    }

    // 1. coinbase = coinb1 || extranonce1 || extranonce2 || coinb2
    //    (en1(4B) + en2(4B) fill the 8-byte nonce64 slot in the OP_RETURN tail).
    auto coinb1_bytes = ParseHex(job->coinb1);
    auto en1_bytes    = ParseHex(extranonce1);
    auto en2_bytes    = ParseHex(extranonce2);
    auto coinb2_bytes = ParseHex(job->coinb2);

    std::vector<unsigned char> coinbase;
    coinbase.reserve(coinb1_bytes.size() + en1_bytes.size()
                     + en2_bytes.size() + coinb2_bytes.size());
    coinbase.insert(coinbase.end(), coinb1_bytes.begin(), coinb1_bytes.end());
    coinbase.insert(coinbase.end(), en1_bytes.begin(),    en1_bytes.end());
    coinbase.insert(coinbase.end(), en2_bytes.begin(),    en2_bytes.end());
    coinbase.insert(coinbase.end(), coinb2_bytes.begin(), coinb2_bytes.end());

    // 2. coinbase txid = sha256d (DASH non-witness canonical serialization).
    const uint256 coinbase_txid = dash::coin::coinbase_txid(coinbase);

    // 3. Ascend the frozen stratum merkle branches (LE-internal bytes --
    //    ParseHex+memcpy, NOT SetHex which reverses). Keep the parsed hashes
    //    for the mint seam.
    std::vector<uint256> branch_hashes;
    branch_hashes.reserve(job->merkle_branches.size());
    uint256 merkle_root = coinbase_txid;
    for (const auto& branch_hex : job->merkle_branches) {
        uint256 b;
        auto bb = ParseHex(branch_hex);
        if (bb.size() == 32) std::memcpy(b.begin(), bb.data(), 32);
        branch_hashes.push_back(b);
        merkle_root = merkle_pair(merkle_root, b);
    }

    // 4. 80-byte header via the block_producer SSOT serializer. prevhash
    //    arrives BE-display -> SetHex converts to internal LE.
    uint256 prev_block;
    prev_block.SetHex(job->gbt_prevhash.c_str());

    unsigned char header[80];
    dash::coin::serialize_header80(header,
        static_cast<int32_t>(job->version), prev_block, merkle_root,
        parse_be_hex_u32(ntime), parse_be_hex_u32(job->nbits),
        parse_be_hex_u32(nonce));

    // 5. X11 PoW (the --selftest-pinned dash::crypto::hash_x11 entry).
    const uint256 pow_hash = dash::crypto::hash_x11(header, sizeof(header));

    // Expand targets. Block target = the original GBT block bits; share
    // target = the frozen share_bits, permissive diff-1 fallback for jobs
    // frozen before a share target was set (never silently reject-everything).
    const uint256 block_target = dash::coin::target_from_nbits(parse_be_hex_u32(
        job->block_nbits.empty() ? job->nbits : job->block_nbits));
    const uint256 share_target = dash::coin::target_from_nbits(
        job->share_bits != 0 ? job->share_bits : 0x1d00ffffu);

    // The per-session accepted/rejected counters are owned by the stratum
    // session, which reports them through update_stratum_worker(session_id,
    // ...). Bumping here by username credited the FIRST registered session of
    // that address, so a failover connection of a rig that hashes through a
    // sibling session read as hashing. No registry write on this path.

    // NOTE: the dashboard "Best Share" feed is NOT recorded here — mining_submit
    // only runs for pool-quality shares / block solutions (the stratum session
    // gates it), so it would miss ordinary pseudoshares. Every accepted
    // pseudoshare is instead recorded via record_best_pseudoshare(), which the
    // core stratum session calls on the vardiff-accept path.

    // ── Sharechain mint (#887) ───────────────────────────────────────────────
    // Assemble the found-share fields and hand them to the mint seam. SHARED by
    // both accept classes: block_target <= share_target, so a solve that meets
    // the block target meets the share target too — it is the highest-work
    // share this node will ever produce, and the sharechain and the coin
    // blockchain are independent systems. Before #887 the won-block arm
    // returned without ever reaching the mint, forfeiting our own PPLNS weight
    // in the very window the block pays out from and denying peers our best
    // work. LTC has always minted on both classes (web_server.cpp).
    //
    // ORDERING — reward invariant: on the won-block arm this runs AFTER the
    // block has already been dispatched, never before. The mint walks the
    // tracker, can decline, and can throw; the block submit must never sit
    // behind any of that. Nothing below can affect a dispatch that already
    // happened.
    //
    // CONSENSUS: unchanged. Share construction, target derivation and
    // serialisation are entirely inside the (untouched) mint seam — this
    // changes only WHETHER it is invoked, not what it builds.
    //
    // SINGLE-CALL CONTRACT: it MOVES `coinbase` / `branch_hashes` into the mint
    // inputs, so exactly one classify arm may invoke it, exactly once. The
    // won-block arm therefore calls it only after block_bytes is fully built.
    //
    // THE PAYOUT HANDED TO THE MINT IS THE JOB'S, NEVER THE SUBMIT'S LOGIN.
    // The stratum session builds each job for the payout the connection has
    // at notify time and freezes that payout with the job (JobSnapshot::
    // has_payout / payout_script, as core MiningInterface::mining_submit
    // reads it). The login at submit time can differ from it: a job notified
    // on mining.subscribe was built before mining.authorize with an empty
    // payout, and a re-authorize between notify and submit changes the
    // login, not the job. So `in.payout_script` is the job's session payout
    // and the login is never re-read here.
    //
    // What the coinbase and its ref commit to is the RESOLVED identity, which
    // need not be that payout:
    //   * producer job (non-zero ref): the run loop resolves the session
    //     payout through the fee policy (resolve_mint_identity: a --fee roll
    //     or --redistribute can make it the node owner, with its donation),
    //     builds the gentx for that identity and freezes it with the ref
    //     (FrozenMintJob::payout_script_override). The binding must key the
    //     share on that frozen identity; `in.payout_script` is only its
    //     fallback when none was frozen;
    //   * non-producer job (zero ref): the coinbase pays the session payout
    //     itself, and main_dash's binding mints nothing from it.
    // main_dash's binding always has the frozen identity, so its credits are
    // unchanged by this; a binding that keys on `in.payout_script` (the v37
    // carrier) now gets the job's payout instead of the submit's login.
    //
    // #961 holds where the session payout is set: the session's
    // mining.authorize door and its per-job build classify the login against
    // DASH's own version bytes (StratumConfig.payout_*, which this work source
    // publishes in its constructor and never lets go empty; main_dash
    // publishes the same set) and refuse a foreign-coin address, so a job
    // never carries one.
    //
    // Which solves reach the mint:
    //   * a job with a session payout: always, with that payout;
    //   * a job built with an EMPTY payout (pre-authorize, or an empty login):
    //     only when its coinbase commits a producer ref (the identity the fee
    //     policy resolved, frozen with it), and the mint is handed the empty
    //     payout, so nothing but that frozen identity can key the share. A
    //     zero ref commits no identity at all: share arm skipped;
    //   * a job that records no payout decision (has_payout false: not built
    //     by a stratum session): share arm skipped.
    //   A skipped share is logged (rate-limited) and the miner's submit is
    //   still accepted. The block arm is not gated: the block went out from
    //   the job's frozen coinbase before this runs, and the block-winning
    //   share still reaches the mint (#887/#889) with the job's payout, empty
    //   or not.
    uint256 job_ref;   // the coinb1 tail: the job's OP_RETURN ref commitment
    if (coinb1_bytes.size() >= 32)
        std::memcpy(job_ref.begin(),
                    coinb1_bytes.data() + coinb1_bytes.size() - 32, 32);
    static const std::vector<unsigned char> kNoPayout;
    const std::vector<unsigned char>& job_payout =
        job->has_payout ? job->payout_script : kNoPayout;
    auto mint_solved_share = [&](bool won_block) {
        const char* tag = won_block ? "[DASH-STRATUM-BLOCK-SHARE]"
                                    : "[DASH-STRATUM-SHARE]";
        MintShareFn mint_fn;
        {
            std::lock_guard<std::mutex> lk(mint_share_mutex_);
            mint_fn = mint_share_fn_;
        }

        if (mint_fn && !won_block
            && (!job->has_payout || (job_payout.empty() && job_ref.IsNull()))) {
            static std::atomic<uint64_t> skip_log{0};
            if (skip_log.fetch_add(1, std::memory_order_relaxed) % 50 == 0)
                LOG_INFO << tag << " accepted, NOT minted: the job "
                         << (!job->has_payout
                                 ? "records no payout"
                                 : "was built with no payout (sent before "
                                   "mining.authorize, or an empty login) and "
                                   "commits no share identity")
                         << " -- the share would not match its coinbase "
                            "commitment (user=" << username << " job=" << job_id
                         << "; logged 1 in 50)";
            return;
        }

        uint256 share_hash;
        if (mint_fn) {
            MintShareInputs in;
            in.header_bytes.assign(header, header + 80);
            in.subsidy         = job->subsidy;
            in.prev_share_hash = job->prev_share_hash;
            in.merkle_branches = std::move(branch_hashes);
            in.payout_script   = job_payout;
            in.pow_hash        = pow_hash;
            // #889: tell the mint binding this solve is a WON BLOCK, so it
            // takes a bounded wait on the tracker rather than the ordinary
            // try-and-decline. The block has already been dispatched above —
            // this flag can only affect how hard we try to MINT, never the
            // submit. On the share arm it stays false: unchanged behaviour.
            in.won_block       = won_block;
            // ref_hash: the coinb1/coinb2 split sits immediately after the
            // 32-byte OP_RETURN ref_hash (before the 8B nonce64 slot), so the
            // commitment is the coinb1 tail. Raw LE-internal bytes — embedded
            // via ref_hash.data() at build time, recovered the same way.
            in.ref_hash        = job_ref;
            // nonce64 = LE u64 of extranonce1 || extranonce2 (4+4 bytes).
            if (en1_bytes.size() + en2_bytes.size() == 8) {
                unsigned char n64[8];
                std::memcpy(n64, en1_bytes.data(), en1_bytes.size());
                std::memcpy(n64 + en1_bytes.size(), en2_bytes.data(), en2_bytes.size());
                uint64_t v = 0;
                for (int i = 7; i >= 0; --i) v = (v << 8) | n64[i];
                in.last_txout_nonce = v;
            }
            in.tx_data         = job->tx_data;
            in.coinbase_bytes  = std::move(coinbase);
            try {
                share_hash = mint_fn(in);
            } catch (const std::exception& e) {
                LOG_WARNING << tag << " mint_share_fn threw: "
                            << e.what() << " -- share not minted";
            }
        }

        if (!share_hash.IsNull()) {
            LOG_INFO << tag << " ACCEPTED + MINTED user=" << username
                     << " share_hash=" << share_hash.GetHex().substr(0, 16)
                     << " job=" << job_id;
        } else if (mint_fn) {
            LOG_INFO << tag << " accepted (mint deferred/declined) "
                        "user=" << username << " job=" << job_id;
        } else {
            LOG_WARNING << tag << " accepted WITHOUT sharechain "
                           "credit (mint seam unbound -- set_mint_share_fn): user="
                        << username << " job=" << job_id;
        }
    };

    // 6. Classify (tighten-first: block target before share target).
    if (pow_hash <= block_target) {
        // A full network block. NEVER drop it.
        auto wd = cached_work();
        // The block's height comes from the JOB the miner hashed (its own
        // BIP34 coinbase push), never from the CURRENT template: a solve on a
        // stale job (the serve gate declining, the cache empty, the tip moved)
        // was recorded at the cache's height -- h=0 for block 2561316 on
        // 2026-10-25 -- and the confirm/orphan lane then asked about the wrong
        // height forever. Facts read off `wd` below describe the job only when
        // `wd` is the job's own template.
        const bool wd_is_jobs = template_is_jobs(wd.get(), job->gbt_prevhash);
        const uint32_t height = won_block_height(coinbase, job->gbt_prevhash, wd.get());
        LOG_WARNING << "[DASH-STRATUM-BLOCK] *** BLOCK FOUND *** user=" << username
                    << " height~=" << height
                    << " pow_hash=" << pow_hash.GetHex().substr(0, 16)
                    << " job=" << job_id;
        // ── THE SAME FACTS THE LEDGER TRACKS, AT FIND TIME ────────────────
        // 2026-08-05: block h=2516911 was won and accepted and neither production
        // node's log could prove it — and separately, the h=2516595 incident
        // turned on the MASTERNODE PAYOUT OUTPUT COUNT (1 = no operator split,
        // 2 = split), which was invisible without pulling the raw transaction.
        // Every fact below is already in hand here; not printing them was the
        // whole cost. One line per won block — won blocks are rare by
        // construction, so this needs no throttle.
        {
            size_t mn_outs = 0, burn_outs = 0;
            // The arm bits are written under serve_gate_mutex_ by
            // note_arm_decision(); read them the same way. A torn read here
            // would mislabel which arm produced the template we just won on —
            // the one attribution this line exists to make.
            bool arm_seen = false, arm_embedded = false;
            {
                std::lock_guard<std::mutex> lk(serve_gate_mutex_);
                arm_seen     = arm_ever_observed_;
                arm_embedded = last_arm_embedded_;
            }
            if (wd_is_jobs) {
                for (const auto& pp : wd->m_packed_payments) {
                    // dashd surfaces the platform credit-pool burn as a
                    // masternode[] entry with an EMPTY payee; counting it as a
                    // masternode payout would mis-report the split.
                    if (pp.payee.empty() || pp.payee.rfind("!", 0) == 0) ++burn_outs;
                    else ++mn_outs;
                }
            }
            // The payout split and the arm describe the CURRENT template. When
            // that is not the job's template (moved on, or none cached) they
            // say nothing about this block: print "?" rather than another
            // block's facts, and name why in template=.
            const char* arm_label = arm_seen ? (arm_embedded ? "EMBEDDED"
                                                             : "dashd-fallback")
                                             : "unobserved";
            const std::string unknown = "?";
            LOG_WARNING
                << "[BLOCK-LEDGER] event=found h=" << height
                << " hash=" << pow_hash.GetHex().substr(0, 16)
                << " miner=" << username
                << " arm=" << (wd_is_jobs ? std::string(arm_label) : unknown)
                << " coinbase_bytes=" << coinbase.size()
                << " mn_payout_outputs="
                << (wd_is_jobs ? std::to_string(mn_outs) : unknown)
                << " split=" << (wd_is_jobs ? (mn_outs >= 2 ? "operator" : "none")
                                            : unknown)
                << " burn_outputs="
                << (wd_is_jobs ? std::to_string(burn_outs) : unknown)
                << " txs=" << (job->tx_data ? job->tx_data->size() : 0)
                << " subsidy=" << job->subsidy
                << " template=" << (wd_is_jobs ? "job" : (wd ? "moved" : "none"))
                << " job=" << job_id;
        }

        // Full block = header || CompactSize(1+ntx) || coinbase || txs -- the
        // exact --mine-block serialization (coin/block_producer.hpp; DASH has
        // no segwit so the coinbase bytes go in verbatim).
        static const std::vector<std::string> kEmptyTxData;
        const std::vector<std::string>& txs =
            job->tx_data ? *job->tx_data : kEmptyTxData;

        std::vector<unsigned char> block_bytes;
        block_bytes.reserve(80 + 9 + coinbase.size() + txs.size() * 256);
        block_bytes.insert(block_bytes.end(), header, header + 80);
        dash::coin::append_compact_size(block_bytes, 1 + txs.size());
        block_bytes.insert(block_bytes.end(), coinbase.begin(), coinbase.end());
        for (const auto& tx_hex : txs) {
            auto tx_bytes = ParseHex(tx_hex);
            block_bytes.insert(block_bytes.end(), tx_bytes.begin(), tx_bytes.end());
        }

        // ── SUBMIT-TIME PAYEE GUARD (payee-script set-membership) ────────
        // Last line of defense before dispatch. REWARD INVARIANT: never refuse
        // a block dashd would ACCEPT (a false refusal forfeits ~0.44 DASH),
        // while still refusing one dashd would deterministically reject for
        // bad-cb-payee. The guard verifies the job's frozen coinbase pays every
        // GBT-mandated payee SCRIPT by SET MEMBERSHIP — it does NOT compare
        // amounts against the current template (the masternode amount is
        // subsidy + fees and drifts with the mempool on every re-pull; dashd
        // checks it against the block's OWN fees). Refuse only when a mandated
        // payee SCRIPT is genuinely absent (PayeeMissing); a moved-tip block is
        // a HeightRace and IS submitted (dashd is the authority at the block's
        // real height), and a guard-side parse failure never blocks a submit.
        // A HeightRace submit is dispatched RPC-FIRST (the is_height_race flag
        // threaded to submit_block_fn_ below): the local dashd validates the
        // block before we relay it to any coin-P2P peer, so an invalid race
        // block is rejected locally for free and never risks a coin-P2P ban.
        bool payee_guard_reject = false;
        bool is_height_race     = false;
        if (wd) {
            const auto guard = check_submit_payee(
                coinbase, job->gbt_prevhash, *wd,
                dash::make_coin_params(is_testnet_));
            switch (guard.verdict) {
            case PayeeGuardVerdict::PayeeMissing:
                payee_guard_reject = true;
                LOG_ERROR << "[DASH-STRATUM-PAYEE-GUARD] WON BLOCK LOCALLY "
                             "REJECTED, NOT submitted: " << guard.detail
                          << " user=" << username << " job=" << job_id
                          << " -- a coinbase that omits a mandated payee script "
                             "is a guaranteed bad-cb-payee network reject; the "
                             "job/template pipeline served stale work "
                             "(investigate!)";
                break;
            case PayeeGuardVerdict::HeightRace:
                // Parent moved since the job was issued -- but "parent moved"
                // is NOT "unwinnable". A chain-extend leaves us a valid
                // same-height competitor (dashd accepts, we race); a 1-block
                // reorg leaves us one above the tip (submitting reorgs the
                // network to us); only a 2+ deep bury is unwinnable, and even
                // then submitting is free (dashd stores a dead orphan). Per the
                // reward invariant we SUBMIT and let dashd decide -- dropping
                // would be a guaranteed, irreversible loss. NOT a reject. Flag
                // it so the broadcaster dispatches RPC-FIRST: the local dashd
                // validates the block before any coin-P2P relay, so an invalid
                // race block is rejected for free and never risks a peer-ban.
                is_height_race = true;
                LOG_WARNING << "[DASH-STRATUM-PAYEE-GUARD] WON BLOCK is a HEIGHT "
                               "RACE: " << guard.detail
                            << " user=" << username << " job=" << job_id
                            << " -- submitting anyway (RPC-first: dashd validates "
                               "before any coin-P2P relay); dashd is the authority "
                               "at the block's real height and will accept if "
                               "valid, reject for free if not";
                break;
            case PayeeGuardVerdict::Unverifiable:
                LOG_WARNING << "[DASH-STRATUM-PAYEE-GUARD] guard could not "
                               "verify (" << guard.detail
                            << ") -- submitting unblocked";
                break;
            case PayeeGuardVerdict::Ok:
                LOG_INFO << "[DASH-STRATUM-PAYEE-GUARD] coinbase pays all "
                            "mandated payee scripts at the current height ("
                         << guard.detail
                         << ") -- amount drift (if any) is validated by dashd "
                            "against the block's own fees; submitting";
                break;
            }
        }

        // Dual-path won-block dispatch: submit_block_fn_ (bound in
        // main_dash.cpp) relays via the dashd submitblock RPC arm + the
        // embedded P2P relay leg when armed; true iff >=1 sink reached. A won
        // block reaching NEITHER is a lost subsidy -- scream, never drop.
        bool reached_network = false;
        if (payee_guard_reject) {
            // Loud local reject: nothing dispatched. The share still counts
            // for the miner below — the miner's work was honest; the stale
            // template was ours.
        } else if (submit_block_fn_) {
            try {
                reached_network = submit_block_fn_(block_bytes, height, is_height_race);
            } catch (const std::exception& e) {
                LOG_ERROR << "[DASH-STRATUM-BLOCK] submit_block_fn threw: " << e.what();
            }
            if (!reached_network) {
                LOG_ERROR << "[DASH-STRATUM-BLOCK] WON BLOCK height=" << height
                          << " reached NEITHER the P2P relay NOR the submitblock "
                             "RPC -- lost subsidy!";
            }
        } else {
            LOG_ERROR << "[DASH-STRATUM-BLOCK] no submit_block_fn wired -- WON "
                         "BLOCK height=" << height << " not broadcast -- lost subsidy!";
        }

        // Recent-blocks dashboard record: a genuine block solution we
        // dispatched to the network. A local payee-guard reject was never sent
        // (not a won block) so it is skipped. Height and subsidy are the job's.
        // Display only; fired after the dispatch decision, never gates it.
        if (!payee_guard_reject) {
            FoundBlockFn fb_fn;
            {
                std::lock_guard<std::mutex> lk(found_block_mutex_);
                fb_fn = on_found_block_fn_;
            }
            if (fb_fn) fb_fn(height, pow_hash, username, reached_network, job->subsidy);
        }

        // #887: the won block is a SHARE too. Everything above (guard verdict,
        // dispatch, dashboard record) has already run, so nothing here can
        // delay, gate or endanger the block submit -- the mint is strictly
        // downstream of it.
        //
        // UNCONDITIONAL, including after a payee-guard reject: the guard is a
        // COIN-side verdict about a stale masternode payee, and the sharechain
        // is a different system with its own acceptance rule (the mint's own
        // X11-identity + pow<=own-committed-target gates). The existing reject
        // branch above already says as much -- "the share still counts for the
        // miner; the stale template was ours" -- and the share arm below has
        // never consulted the payee guard either. Withholding here would be a
        // second, self-inflicted loss on top of the forfeited block.
        mint_solved_share(/*won_block=*/true);
        return nlohmann::json(true);
    }

    if (pow_hash <= share_target) {
        // Meets the sharechain target but not the full block: hand the found-
        // share fields to the mint seam. While the DASH node-side share-
        // creation seam is unbound, accept for vardiff + LOUD log (documented
        // 4d follow-up) -- never a silent drop, never a false reject.
        mint_solved_share(/*won_block=*/false);
        return nlohmann::json(true);
    }

    return reject(23, "Low difficulty share");
}

// Shared header reconstruction → X11 pow-hash. Used by BOTH the vardiff-gate
// difficulty (compute_share_difficulty) and the best-share dashboard feed
// (record_best_pseudoshare) so the two never diverge. Returns a null uint256
// on any malformed input.
static uint256 dash_reconstruct_pow_hash(
    const std::string& coinb1, const std::string& coinb2,
    const std::string& extranonce1, const std::string& extranonce2,
    const std::string& ntime, const std::string& nonce,
    uint32_t version, const std::string& prevhash_hex,
    const std::string& nbits_hex,
    const std::vector<std::string>& merkle_branches)
{
    auto coinb1_bytes = ParseHex(coinb1);
    auto en1_bytes    = ParseHex(extranonce1);
    auto en2_bytes    = ParseHex(extranonce2);
    auto coinb2_bytes = ParseHex(coinb2);
    if (coinb1_bytes.empty() || coinb2_bytes.empty()) return uint256();

    std::vector<unsigned char> coinbase;
    coinbase.reserve(coinb1_bytes.size() + en1_bytes.size()
                     + en2_bytes.size() + coinb2_bytes.size());
    coinbase.insert(coinbase.end(), coinb1_bytes.begin(), coinb1_bytes.end());
    coinbase.insert(coinbase.end(), en1_bytes.begin(),    en1_bytes.end());
    coinbase.insert(coinbase.end(), en2_bytes.begin(),    en2_bytes.end());
    coinbase.insert(coinbase.end(), coinb2_bytes.begin(), coinb2_bytes.end());
    uint256 merkle_root = dash::coin::coinbase_txid(coinbase);

    for (const auto& branch_hex : merkle_branches) {
        uint256 b;
        auto bb = ParseHex(branch_hex);
        if (bb.size() == 32) std::memcpy(b.begin(), bb.data(), 32);
        merkle_root = merkle_pair(merkle_root, b);
    }

    auto prevhash_be = ParseHex(prevhash_hex);
    if (prevhash_be.size() != 32) return uint256();
    uint256 prev_block;
    prev_block.SetHex(prevhash_hex.c_str());

    unsigned char header[80];
    dash::coin::serialize_header80(header,
        static_cast<int32_t>(version), prev_block, merkle_root,
        parse_be_hex_u32(ntime), parse_be_hex_u32(nbits_hex),
        parse_be_hex_u32(nonce));

    return dash::crypto::hash_x11(header, sizeof(header));
}

double DASHWorkSource::compute_share_difficulty(
    const std::string& coinb1, const std::string& coinb2,
    const std::string& extranonce1, const std::string& extranonce2,
    const std::string& ntime, const std::string& nonce,
    uint32_t version, const std::string& prevhash_hex,
    const std::string& nbits_hex,
    const std::vector<std::string>& merkle_branches) const
{
    // Per-coin PoW difficulty for the vardiff gate: the SAME header
    // reconstruction as mining_submit, ending in diff1 / x11(header). 0.0 on
    // any malformed input (the documented parse-error sentinel the vardiff
    // gate treats as a hard reject).
    const uint256 pow_hash = dash_reconstruct_pow_hash(
        coinb1, coinb2, extranonce1, extranonce2, ntime, nonce,
        version, prevhash_hex, nbits_hex, merkle_branches);
    if (pow_hash.IsNull()) return 0.0;
    return chain::target_to_difficulty(pow_hash);
}

void DASHWorkSource::record_best_pseudoshare(
    double share_difficulty, const std::string& miner,
    const std::string& coinb1, const std::string& coinb2,
    const std::string& extranonce1, const std::string& extranonce2,
    const std::string& ntime, const std::string& nonce,
    uint32_t version, const std::string& prevhash_hex,
    const std::string& nbits_hex,
    const std::vector<std::string>& merkle_branches)
{
    ShareDifficultyFn fn;
    {
        std::lock_guard<std::mutex> lk(share_difficulty_mutex_);
        fn = on_share_difficulty_fn_;
    }
    if (!fn) return;
    const uint256 pow_hash = dash_reconstruct_pow_hash(
        coinb1, coinb2, extranonce1, extranonce2, ntime, nonce,
        version, prevhash_hex, nbits_hex, merkle_branches);
    // Prefer the difficulty the stratum session already computed; fall back to
    // the reconstructed hash if the caller passed 0.
    double diff = share_difficulty > 0.0
                      ? share_difficulty
                      : (pow_hash.IsNull() ? 0.0 : chain::target_to_difficulty(pow_hash));
    if (diff > 0.0)
        fn(diff, miner, pow_hash, nbits_hex);
}

// ─────────────────────────────────────────────────────────────────────────────
// DASH-specific control surface.
// ─────────────────────────────────────────────────────────────────────────────

void DASHWorkSource::set_best_share_hash_fn(std::function<uint256()> fn)
{
    std::lock_guard<std::mutex> lk(best_share_mutex_);
    best_share_hash_fn_ = std::move(fn);
}

void DASHWorkSource::set_on_share_difficulty_fn(ShareDifficultyFn fn)
{
    std::lock_guard<std::mutex> lk(share_difficulty_mutex_);
    on_share_difficulty_fn_ = std::move(fn);
}

void DASHWorkSource::set_on_found_block_fn(FoundBlockFn fn)
{
    std::lock_guard<std::mutex> lk(found_block_mutex_);
    on_found_block_fn_ = std::move(fn);
}

void DASHWorkSource::set_on_served_arm_fn(ServedArmFn fn)
{
    std::lock_guard<std::mutex> lk(served_arm_mutex_);
    on_served_arm_fn_ = std::move(fn);
}

void DASHWorkSource::set_mint_share_fn(MintShareFn fn)
{
    std::lock_guard<std::mutex> lk(mint_share_mutex_);
    mint_share_fn_ = std::move(fn);
}

void DASHWorkSource::set_serve_gate_ledger_path(const std::string& path,
                                                const std::string& writer_commit)
{
    std::lock_guard<std::mutex> lk(serve_gate_mutex_);
    serve_gate_ledger_path_ = path;
    // Restore any persisted blob so the cumulative figure carries across this
    // restart (folds the previous process's open-segment carry exactly once,
    // bumps epochs). Absent/unparseable => fresh at epoch 0. load() is called
    // unconditionally so epochs increments even from a default blob.
    coin::ServeGateLedger::Totals persisted;
    coin::serve_gate_ledger_load(path, persisted);  // best-effort; leaves default on miss
    serve_gate_ledger_.load(persisted);
    serve_gate_ledger_.set_writer_commit(writer_commit);
    LOG_INFO << "[EMBED-CUMULATIVE] ledger restored: epochs="
             << serve_gate_ledger_.totals().epochs
             << " observed=" << serve_gate_ledger_.totals().observed_sec << "s"
             << " never_a_reject="
             << (serve_gate_ledger_.never_a_reject() ? "true" : "false")
             << " path=" << path;
}

void DASHWorkSource::set_pplns_weights_fn(PplnsWeightsFn fn)
{
    std::lock_guard<std::mutex> lk(pplns_mutex_);
    pplns_weights_fn_ = std::move(fn);
}

void DASHWorkSource::set_producer_job_fn(ProducerJobFn fn)
{
    std::lock_guard<std::mutex> lk(producer_job_mutex_);
    producer_job_fn_ = std::move(fn);
}

void DASHWorkSource::set_store_brake_fn(StoreBrakeFn fn)
{
    std::lock_guard<std::mutex> lk(store_brake_mutex_);
    store_brake_fn_ = std::move(fn);
}

bool DASHWorkSource::store_brake_engaged() const
{
    StoreBrakeFn fn;
    {
        std::lock_guard<std::mutex> lk(store_brake_mutex_);
        fn = store_brake_fn_;
    }
    return fn && fn();
}

bool DASHWorkSource::store_brake_may_skip(const coin::DashWorkData& cached,
                                          const coin::DashWorkData& next,
                                          int superblock_cycle)
{
    // The same coin tip, and another tx set.
    if (cached.m_previous_block != next.m_previous_block || cached.m_height != next.m_height
        || cached.m_bits != next.m_bits)
        return false;
    if (cached.m_tx_hashes == next.m_tx_hashes)
        return false;
    // A superblock height pays governance triggers, which are not tip state: a
    // trigger funded at this tip changes the payments, and a block over the
    // kept template would fail bad-cb-payee. Never skip there.
    if (coin::is_superblock_height(next.m_height, superblock_cycle))
        return false;
    // Anywhere else the payee list (in order) and the CbTx payload must be
    // byte-equal. The amounts may differ: the masternode amount is a share of
    // subsidy + fees, so it moves with the tx set the kept template keeps
    // consistently (requiring equal amounts would never skip at all).
    if (cached.m_packed_payments.size() != next.m_packed_payments.size())
        return false;
    for (size_t i = 0; i < next.m_packed_payments.size(); ++i)
        if (cached.m_packed_payments[i].payee != next.m_packed_payments[i].payee)
            return false;
    return cached.m_coinbase_payload == next.m_coinbase_payload;
}

int DASHWorkSource::superblock_cycle() const
{
    // dashcore nSuperblockCycle: mainnet 16616, testnet 24, regtest 10.
    return coin::dash_superblock_cycle(is_testnet_, is_regtest_);
}

// ── Serve timing (ServeTimingSummary) ───────────────────────────────────────

std::string DASHWorkSource::format_serve_timing_line(const ServeTimingSummary& s)
{
    // A timing line, by name, for grep. Counts, sizes and durations only.
    std::ostringstream o;
    o << "[DASH-SERVE-TIMING] serve timing per template: seq=" << s.seq
      << " h=" << s.height << " txs=" << s.txs << " bytes=" << s.body_bytes
      << " serves=" << s.serves << " spans=" << s.spans
      << " serve_us p50=" << s.serve_us_p50 << " p99=" << s.serve_us_p99
      << " max=" << s.serve_us_max
      << " coinbase_us p50=" << s.coinbase_us_p50 << " p99=" << s.coinbase_us_p99
      << " max=" << s.coinbase_us_max
      << " live_hex_chars=" << s.live_hex_chars
      << " store_brake=" << (s.store_brake ? "on" : "off")
      << " brake_skips=" << s.store_brake_skips;
    return o.str();
}

void DASHWorkSource::note_serve_timing(const coin::DashWorkData& wd, int64_t serve_us,
                                       int64_t coinbase_us) const
{
    const uint64_t seq = wd.m_tx_hex_shared.seq();
    if (seq == 0) return;   // not a stored template
    auto clamp_us = [](int64_t us) {
        return static_cast<uint32_t>(std::clamp<int64_t>(us, 0, UINT32_MAX));
    };
    std::optional<ServeTimingSummary> done;
    {
        std::lock_guard<std::mutex> lk(serve_timing_mutex_);
        auto& acc = serve_timing_;
        if (acc.head.seq != seq) {
            if (acc.head.seq != 0 && acc.head.serves != 0) {
                ServeTimingSummary s = acc.head;
                s.serve_us_p50    = percentile_us(acc.serve_us, 50);
                s.serve_us_p99    = percentile_us(acc.serve_us, 99);
                s.coinbase_us_p50 = percentile_us(acc.coinbase_us, 50);
                s.coinbase_us_p99 = percentile_us(acc.coinbase_us, 99);
                s.live_hex_chars  = coin::live_template_hex_chars();
                s.store_brake       = store_brake_engaged();
                s.store_brake_skips = store_brake_skips_.load(std::memory_order_relaxed);
                last_serve_timing_ = s;
                ++serve_timing_lines_;
                done = s;
            }
            acc = ServeTimingAcc{};
            acc.head.seq        = seq;
            acc.head.height     = wd.m_height;
            acc.head.txs        = wd.m_tx_data_hex.size();
            acc.head.body_bytes = wd.m_tx_hex_shared.body_bytes();
        }
        ++acc.head.serves;
        const uint32_t cb = clamp_us(coinbase_us);
        acc.head.coinbase_us_max = std::max(acc.head.coinbase_us_max, cb);
        if (acc.coinbase_us.size() < kServeTimingSamples) acc.coinbase_us.push_back(cb);
        if (serve_us >= 0) {
            const uint32_t sv = clamp_us(serve_us);
            ++acc.head.spans;
            acc.head.serve_us_max = std::max(acc.head.serve_us_max, sv);
            if (acc.serve_us.size() < kServeTimingSamples) acc.serve_us.push_back(sv);
        }
    }
    if (done) LOG_INFO << format_serve_timing_line(*done);
}

std::optional<DASHWorkSource::ServeTimingSummary> DASHWorkSource::last_serve_timing() const
{
    std::lock_guard<std::mutex> lk(serve_timing_mutex_);
    return last_serve_timing_;
}

uint64_t DASHWorkSource::serve_timing_lines() const
{
    std::lock_guard<std::mutex> lk(serve_timing_mutex_);
    return serve_timing_lines_;
}

std::optional<coin::IslockConflict>
DASHWorkSource::served_template_islock_conflict(
    const uint256& locked_txid,
    const std::vector<std::pair<uint256, uint32_t>>& inputs) const
{
    std::shared_ptr<const coin::DashWorkData> snap;
    {
        std::lock_guard<std::mutex> lk(template_mutex_);
        snap = template_cache_;
    }
    if (!snap) return std::nullopt;
    return coin::body_conflicts_with_lock(snap->m_txs, snap->m_tx_hashes,
                                          locked_txid, inputs);
}

void DASHWorkSource::invalidate_template_cache(const char* reason)
{
    // Stale-payee fix (defect 3): a CoindRPC reconnect churn means the cached
    // template — and the masternode payee frozen inside it — may predate the
    // reconnect. Drop the cache (next cached_work() re-sources through the
    // embedded/fallback selector) and bump work_generation so EVERY stratum
    // session re-pushes fresh work on its next heartbeat instead of letting
    // miners keep hashing jobs whose payee may already have rotated.
    {
        std::lock_guard<std::mutex> lk(template_mutex_);
        template_cache_.reset();
        template_last_fail_at_ = {};   // allow an immediate re-source
    }
    work_generation_.fetch_add(1, std::memory_order_relaxed);
    LOG_WARNING << "[DASH-STRATUM] template cache INVALIDATED (" << reason
                << ") -- cached GBT/masternode-payee snapshot dropped; all "
                   "sessions will re-pull fresh work (generation="
                << work_generation_.load(std::memory_order_relaxed) << ")";
}

}  // namespace dash::stratum
