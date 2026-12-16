// SPDX-License-Identifier: AGPL-3.0-or-later
// dgb::stratum::DGBWorkSource — Stage 4a skeleton.
//
// All IWorkSource methods are stubbed to safe defaults. Subsequent
// sub-stages flesh them out (mirroring btc::stratum::BTCWorkSource's own
// 4b/4c/4d progression):
//   Stage 4b: read-only getters (config, prevhash, generation, workers)
//   Stage 4c: Scrypt work generation (template, merkle branches, coinbase)
//   Stage 4d: mining_submit hot path (Scrypt PoW classify + won-block dispatch)
//
// The skeleton is intentionally non-functional but compiles, instantiates,
// and lets us validate the StratumServer wiring in main_dgb.cpp end-to-end
// before implementing the substantive logic. DGB validates Scrypt blocks
// only (V36 / project_v36_dgb_scrypt_only); the other four DGB algos are
// accept-by-continuity / V37 and never reach this work source.

#include <impl/dgb/stratum/work_source.hpp>
#include <impl/dgb/stratum_start_difficulty.hpp>   // dgb_start_difficulty (VARDIFF item 2)

#include <impl/dgb/coin/header_chain.hpp>
#include <impl/dgb/coin/mempool.hpp>
#include <impl/dgb/coin/embedded_coinbase_value.hpp>
#include <impl/dgb/coin/dgb_block_algo.hpp>
#include <impl/dgb/coin/template_builder.hpp>
#include <impl/dgb/coin/embedded_tx_select.hpp>  // make_mempool_tx_source (mempool -> GBT transactions[])
#include <impl/dgb/config_pool.hpp>              // dgb::PoolConfig::BLOCK_MAX_WEIGHT
#include <impl/dgb/params.hpp>                   // dgb::address_acceptance (#961 registry-sourced payout check)
#include <impl/dgb/coin/hash_format.hpp>
#include <impl/dgb/coin/coinbase_scriptsig.hpp>   // bip34_height_of (the won block's height)
#include <impl/dgb/coin/scrypt_pow.hpp>        // scrypt_pow_hash (DGB-Scrypt PoW SSOT)
#include <impl/dgb/coin/submit_classify.hpp>   // classify_submission (Stage-4d decision SSOT)
#include <impl/dgb/coin/connection_coinbase.hpp>  // build_connection_coinbase_from_pplns SSOT
#include <c2pool/merged/merged_mining.hpp>       // MergedMiningManager (--merged DOGE aux backend)
#include <impl/dgb/coin/aux_doge_mm_commitment.hpp>  // AUX_MM_COMMITMENT_SIZE (44-byte MM blob)
#include <impl/dgb/coin/won_block_serialize.hpp>   // serialize_won_block SSOT (won-block framing)
#include <impl/dgb/coin/block_broadcast.hpp>       // won_block_lost_count
#include <impl/dgb/coin/header_sample_build.hpp>// compact_to_target (compact bits -> u256)

#include <core/author_fee.hpp>                     // kSplitShareDonation (--redistribute split)
#include <core/log.hpp>
#include <core/hash.hpp>                        // Hash (sha256d) for coinbase txid + merkle pair
#include <core/target_utils.hpp>            // chain::target_to_difficulty (vardiff/pool unit parity)
#include <core/address_utils.hpp>              // address_to_script (share payout from username)

#include <btclibs/base58.h>                      // DecodeBase58Check
#include <btclibs/util/strencodings.h>          // ParseHex, HexStr
#include <btclibs/span.h>                       // Span (HexStr arg)

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <chrono>
#include <ctime>
#include <span>
#include <sstream>
#include <string>
#include <limits>

namespace dgb::stratum {

namespace {
std::string lower_hex(std::string x)
{
    for (auto& c : x)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return x;
}
constexpr uint32_t kDogeChainId = 98;   // the DOGE AuxPoW chain id (--merged DOGE:98)
constexpr uint64_t kDustThreshold = 100000;   // DUST_THRESHOLD 0.001 DGB (params.hpp p.dust_threshold)
} // namespace

namespace {

// The submit path's scrypt over a block header, counted
// (DGBWorkSource::header_scrypt_count, the KAT seam).
std::atomic<uint64_t> s_header_scrypt_count{0};

dgb::coin::u256 counted_scrypt_pow_hash(const unsigned char header80[80])
{
    s_header_scrypt_count.fetch_add(1, std::memory_order_relaxed);
    return dgb::coin::scrypt_pow_hash(header80);
}

// previousblockhash big-endian display-hex rendering is the dgb::coin SSOT
// (coin/hash_format.hpp), shared with the embedded work path
// (coin/embedded_coin_node.hpp) so the two build_work_template callers
// cannot emit a divergent previousblockhash encoding.
using dgb::coin::u256_be_display_hex;

// -- Byte-stream helpers for the Stage-4d header/block reconstruction --------
// Little-endian Bitcoin wire encodings, identical to btc::stratum's own
// mining_submit assembly (the DGB header layout is byte-for-byte Bitcoin's;
// only the PoW digest differs -- Scrypt, not SHA256d).
inline void push_u32_le(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>( x        & 0xff));
    v.push_back(static_cast<uint8_t>((x >>  8) & 0xff));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xff));
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xff));
}

inline void push_u64_le(std::vector<uint8_t>& v, uint64_t x) {
    for (int i = 0; i < 8; ++i)
        v.push_back(static_cast<uint8_t>((x >> (i * 8)) & 0xff));
}

inline void push_varint(std::vector<uint8_t>& v, uint64_t n) {
    if (n < 0xfd) {
        v.push_back(static_cast<uint8_t>(n));
    } else if (n <= 0xffff) {
        v.push_back(0xfd);
        v.push_back(static_cast<uint8_t>(n & 0xff));
        v.push_back(static_cast<uint8_t>((n >> 8) & 0xff));
    } else if (n <= 0xffffffff) {
        v.push_back(0xfe);
        push_u32_le(v, static_cast<uint32_t>(n));
    } else {
        v.push_back(0xff);
        push_u64_le(v, n);
    }
}

// Stratum sends ntime/nonce/version as big-endian hex; sscanf(%x) decodes them.
inline uint32_t parse_be_hex_u32(const std::string& s) {
    uint32_t v = 0;
    std::sscanf(s.c_str(), "%x", &v);
    return v;
}

// One merkle ascent step: sha256d(left||right) over the two LE-internal 32-byte
// node hashes (the dgb-local equivalent of btc::coin::merkle_hash_pair -- kept
// in-tree per the per-coin isolation invariant rather than reaching into btc).
inline uint256 merkle_pair(const uint256& left, const uint256& right) {
    return Hash(std::span<const uint8_t>(left.data(),  32),
                std::span<const uint8_t>(right.data(), 32));
}

// Extract the coinbase scriptSig from a reconstructed coinbase TRANSACTION.
// The mint seam (create_local_share) stores the scriptSig in share.m_coinbase,
// which share_init_verify bounds to 2..100 bytes -- so the mint MUST be handed
// the scriptSig, NOT the full gentx. Coinbase tx layout (gentx_coinbase.hpp):
//   version(4) | vin_count(1=0x01) | prev_hash(32) | prev_idx(4) |
//   scriptSig(varint len + bytes) | sequence(4) | ...
// so the scriptSig length varint sits at fixed offset 41. The 8-byte extranonce
// lands in the OP_RETURN nonce slot near the tail (connection_coinbase.hpp),
// never in the scriptSig, so the bytes recovered here are exactly the scriptSig
// the producer froze at template time -- which is what keeps the mint's
// recomputed ref_hash equal to the one the miner's coinbase committed to.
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

// A submission's coinbase and 80-byte block header, built from its job as the
// miner built them (mining_submit, check_merged_submission). pow_hash, the
// header's DGB-Scrypt digest, is set only for an 80-byte header.
struct SubmitHeader {
    std::vector<uint8_t> coinbase;
    uint256              coinbase_txid;
    std::vector<uint256> branch_hashes;   // the job's merkle branches, parsed
    uint256              merkle_root;
    std::vector<uint8_t> header;
    dgb::coin::u256      pow_hash;
};

SubmitHeader build_submit_header(const core::stratum::JobSnapshot& job,
                                 const std::string& extranonce1, const std::string& extranonce2,
                                 const std::string& ntime, const std::string& nonce)
{
    SubmitHeader s;

    // 1. coinbase = coinb1 || extranonce1 || extranonce2 || coinb2
    auto coinb1_bytes = ParseHex(job.coinb1);
    auto en1_bytes    = ParseHex(extranonce1);
    auto en2_bytes    = ParseHex(extranonce2);
    auto coinb2_bytes = ParseHex(job.coinb2);

    s.coinbase.reserve(coinb1_bytes.size() + en1_bytes.size()
                       + en2_bytes.size() + coinb2_bytes.size());
    s.coinbase.insert(s.coinbase.end(), coinb1_bytes.begin(), coinb1_bytes.end());
    s.coinbase.insert(s.coinbase.end(), en1_bytes.begin(),    en1_bytes.end());
    s.coinbase.insert(s.coinbase.end(), en2_bytes.begin(),    en2_bytes.end());
    s.coinbase.insert(s.coinbase.end(), coinb2_bytes.begin(), coinb2_bytes.end());

    // 2. coinbase_txid = sha256d(coinbase) (non-witness txid for the merkle root)
    s.coinbase_txid = Hash(
        std::span<const uint8_t>(s.coinbase.data(), s.coinbase.size()));

    // 3. merkle_root = ascend the frozen stratum merkle branches from the txid.
    //    Branches are LE-internal bytes (ParseHex+memcpy, NOT SetHex which
    //    reverses). Keep the parsed branches to hand to the share-mint path.
    s.branch_hashes.reserve(job.merkle_branches.size());
    s.merkle_root = s.coinbase_txid;
    for (const auto& branch_hex : job.merkle_branches) {
        uint256 b;
        auto bb = ParseHex(branch_hex);
        if (bb.size() == 32) std::memcpy(b.begin(), bb.data(), 32);
        s.branch_hashes.push_back(b);
        s.merkle_root = merkle_pair(s.merkle_root, b);
    }

    // 4. header = version(LE) || prev(LE) || merkle_root || ntime(LE)
    //             || nbits(LE) || nonce(LE)  -- prevhash arrives BE-display, so
    //    reverse to internal byte order.
    auto prevhash_be = ParseHex(job.gbt_prevhash);
    std::vector<uint8_t> prevhash_le(prevhash_be.rbegin(), prevhash_be.rend());

    s.header.reserve(80);
    push_u32_le(s.header, job.version);
    s.header.insert(s.header.end(), prevhash_le.begin(), prevhash_le.end());
    s.header.insert(s.header.end(), s.merkle_root.data(), s.merkle_root.data() + 32);
    push_u32_le(s.header, parse_be_hex_u32(ntime));
    push_u32_le(s.header, parse_be_hex_u32(job.nbits));   // header carries share bits
    push_u32_le(s.header, parse_be_hex_u32(nonce));

    // 5. DGB-Scrypt PoW digest (scrypt_1024_1_1_256, the ONLY algo V36 validates).
    //    The vardiff gate's digest when it hashed these exact 80 bytes.
    if (s.header.size() == 80) {
        const unsigned char* gate_digest = job.gate_pow.digest_for(s.header.data(), s.header.size());
        s.pow_hash = gate_digest ? dgb::coin::u256::from_le_bytes(gate_digest)
                                 : counted_scrypt_pow_hash(s.header.data());
    }
    return s;
}

} // namespace

DGBWorkSource::DGBWorkSource(c2pool::dgb::HeaderChain&     chain,
                             dgb::coin::Mempool&           mempool,
                             bool                          is_testnet,
                             SubmitBlockFn                 submit_fn,
                             core::SubsidyFunc             subsidy_func,
                             core::stratum::StratumConfig  config)
    : chain_(chain)
    , mempool_(mempool)
    , is_testnet_(is_testnet)
    , submit_block_fn_(std::move(submit_fn))
    , subsidy_func_(std::move(subsidy_func))
    , config_(std::move(config))
{
    // Runtime coin tag for coin-agnostic core log lines (#732).
    if (config_.coin_symbol.empty())
        config_.coin_symbol = "DGB";
    // Idle keepalive-notify (cross-coin reuse of DASH's D9 mitigation): many
    // ASIC/proxy clients drop a pool connection that receives no mining.notify
    // within ~60 s. Re-notify the CURRENT job (non-clean, so no ASIC work reset
    // and NO work-generation bump) every 25 s -- comfortably under any
    // reasonable client watchdog -- so idle DGB sessions stay stable backups.
    // Transport/liveness only; ZERO wire-byte and consensus change.
    config_.keepalive_notify_sec = 25;
    // A repeated submit of the same header on a job is refused with error 22
    // (p2pool / kr1z1s work.py received_header_hashes).
    config_.reject_duplicate_submits = true;
    // Case 4 (a login with no payout a share can carry that names a legacy
    // DOGE address: its DGB parent paid to that address's own script) from
    // the addresses the login named itself, by the core (login_given_);
    // decide_job_payout pays the rest.
    config_.case4_from_login_given = true;
    // Session hygiene, the LTC / BTC / DASH profile (ltc/stratum_defaults.hpp):
    // a NAT-dropped rig's half-open socket and a client that connects and
    // never authorizes would each hold a slot forever, until the node refuses
    // every real miner at max_stratum_connections. Transport/liveness only.
    config_.tcp_keepalive_enabled      = true;   // kernel probes dead NAT paths
    config_.tcp_keepalive_idle_sec     = 60;
    config_.tcp_keepalive_interval_sec = 10;
    config_.tcp_keepalive_count        = 3;
    config_.handshake_timeout_sec      = 30;     // drop a connection that never authorizes
    config_.session_idle_timeout_sec   = 1800;   // backstop; never reaps an authorized session with keepalive on
    config_.max_write_queue_depth      = 256;    // drop a peer that stopped reading
    LOG_INFO << "[DGB-STRATUM] DGBWorkSource constructed"
             << " (testnet=" << is_testnet_
             << " min_diff=" << config_.min_difficulty
             << " max_diff=" << config_.max_difficulty
             << " target_time=" << config_.target_time
             << "s vardiff=" << (config_.vardiff_enabled ? "on" : "off")
             << " subsidy_func=" << (subsidy_func_ ? "wired" : "UNSET") << ")";
}

DGBWorkSource::~DGBWorkSource() = default;

// ──────────────────────────────────────────────────────────────────
// Embedded coinbasevalue — first PRODUCTION caller of CoinParams::subsidy_func.
// Delegates to the dgb::coin SSOT (embedded_coinbase_value.hpp) so the embedded
// TemplateBuilder coinbasevalue and the external-daemon GBT coinbasevalue are
// computed from ONE definition and can never silently diverge. The GBT value,
// when present, is authoritative and returned verbatim (external-daemon
// fallback MUST PERSIST); otherwise subsidy_func(height)+fees is derived from
// the DGB oracle decay schedule.
// ──────────────────────────────────────────────────────────────────
uint64_t DGBWorkSource::coinbase_value(uint32_t height, uint64_t total_fees,
                                       std::optional<uint64_t> gbt_coinbasevalue) const
{
    return dgb::coin::resolve_coinbase_value(subsidy_func_, height, total_fees,
                                             gbt_coinbasevalue);
}

// ─────────────────────────────────────────────────────────────────────────────
// IWorkSource: config + read-only state — Stage 4b will fill these in.
// ─────────────────────────────────────────────────────────────────────────────

const core::stratum::StratumConfig& DGBWorkSource::get_stratum_config() const
{
    return config_;
}

std::function<uint256()> DGBWorkSource::get_best_share_hash_fn() const
{
    std::lock_guard<std::mutex> lk(best_share_mutex_);
    return best_share_hash_fn_;  // empty function until set_best_share_hash_fn() called
}

int64_t DGBWorkSource::tip_age() const
{
    int64_t now = static_cast<int64_t>(std::time(nullptr));
    {
        std::lock_guard<std::mutex> lk(tip_clock_mutex_);
        if (tip_clock_)
            now = tip_clock_();
    }
    return now - chain_.median_time_past();
}

bool DGBWorkSource::embedded_chain_serves() const
{
    // The one template-source choice, read by the template, the prevhash
    // getter and the work gate: the embedded header chain while it has a tip whose median time
    // is at most tip_recent_sec old. While it syncs, or once its tip is that
    // stale (no header for an hour on a 15 s chain), its template is for an
    // old height and prevhash: digibyted's template when bound, else no work
    // (no latch).
    // Only a tip whose own PoW the chain verified (template_tip_hash): a
    // header appended unchecked on the tip is no parent to build on. Told
    // once while it lasts.
    if (!chain_.template_tip_hash()) {
        if (chain_.tip_hash() && tip_state_.exchange(3) != 3)
            LOG_WARNING << "[DGB-STRATUM] header chain tip " << u256_be_display_hex(*chain_.tip_hash())
                        << " was appended without its proof of work checked: no work from the header chain "
                           "until a verified header tops it";
        return false;
    }
    const uint32_t recent = tip_recent_sec_.load();
    if (recent == 0)
        return true;
    const int64_t age = tip_age();
    if (age > static_cast<int64_t>(recent))
        return false;
    if (tip_state_.exchange(1) != 1)
        LOG_INFO << "[DGB-STRATUM] header chain at its tip (median time " << age << " s old): serving work from it";
    return true;
}

bool DGBWorkSource::template_servable() const
{
    if (embedded_chain_serves())
        return true;
    const auto tip = resolve_gbt_tip_fallback();
    return tip && tip->height != 0;
}

std::string DGBWorkSource::get_current_gbt_prevhash() const
{
    // The tip block id as GBT-conventional big-endian display hex, drawn from
    // the SAME source as get_current_work_template()'s previousblockhash field
    // (chain_.template_tip_hash(): the HeaderChain tip, when its own PoW was
    // verified) through the SAME u256_be_display_hex formatter -- ONE truthful
    // source, so the dedicated getter and the assembled template can never
    // silently diverge. Empty string when the chain carries no verified real
    // tip hash (an empty chain, the block_hash==0 sentinel, or a tip appended
    // unchecked) -- a truthful absence, never a fabricated id.
    // The same source choice as the template (embedded_chain_serves): while
    // the embedded chain is behind its tip, the job push follows digibyted's
    // tip, not the syncing chain's.
    if (embedded_chain_serves())
        if (auto th = chain_.template_tip_hash()) {
            const std::string prev = u256_be_display_hex(*th);
            // digibyted's template for another block for kGbtDisagreeSec:
            // its prevhash, as the template serves it.
            if (auto pub = gbt_overrides_embedded(prev, chain_.next_block_height()))
                return pub->previousblockhash;
            return prev;
        }
    // Embedded chain unfed (or behind) -> external-daemon GBT fallback (the mining.notify
    // prevhash path: stratum_server.cpp get_current_gbt_prevhash caller). Drawn
    // from the SAME single GBT source as get_current_work_template()'s
    // previousblockhash, so the dedicated getter and the assembled template can
    // never diverge. Empty on unbound / no-creds / RPC-failure -- the server
    // then falls back to the best-share hash (its documented empty-prevhash path).
    if (auto tip = resolve_gbt_tip_fallback())
        return tip->previousblockhash;
    return {};
}

dgb::mint::NewWorkState DGBWorkSource::new_work_state() const
{
    // The sources the jobs are built from: the stratum best-share cell, the
    // job prevhash (the job push compares the same), the DOGE commitment the
    // next coinbase would carry.
    dgb::mint::NewWorkState s;
    if (auto best = get_best_share_hash_fn())
        s.best_share = best();
    s.prev_block_hex = get_current_gbt_prevhash();
    if (mm_manager_ && mm_manager_->has_chains()) {
        const auto commitment = mm_manager_->get_cached_header_infos_and_commitment().second;
        if (commitment.size() == dgb::coin::AUX_MM_COMMITMENT_SIZE)
            s.merged_commitment.assign(commitment.begin(), commitment.end());
    }
    return s;
}

uint64_t DGBWorkSource::get_work_generation() const
{
    return work_generation_.load(std::memory_order_relaxed);
}

void DGBWorkSource::set_merged_mining_manager(c2pool::merged::MergedMiningManager* mm)
{
    mm_manager_ = mm;
    if (!mm) {
        merged_submit_fn_ = nullptr;
        return;
    }
    merged_submit_fn_ = [mm](const std::string& parent_header_hex, const std::string& parent_coinbase_hex,
                             const std::vector<std::string>& parent_merkle_branch, const uint256& parent_hash) {
        if (mm->has_chains())
            mm->try_submit_merged_blocks(parent_header_hex, parent_coinbase_hex, parent_merkle_branch,
                                         /*parent_merkle_index=*/0, parent_hash);
    };
}

bool DGBWorkSource::has_merged_chain(uint32_t chain_id) const
{
    // The merged-mining manager main_dgb binds for --merged DOGE decides (as
    // btc work_source.cpp has_merged_chain). No manager (standalone DGB, or
    // no --merged) or a chain it does not mine => false. True arms the core
    // stratum login resolution for that chain: the "DGB,DOGE" login form, the
    // DOGE address auto-derived from the primary's key, and the #961 door
    // accepting the chain's addresses (stratum_server.cpp, merged_chain_addr.hpp).
    return mm_manager_ != nullptr && mm_manager_->has_chain(chain_id);
}

// ─────────────────────────────────────────────────────────────────────────────
// IWorkSource: per-connection bookkeeping — minimal but real now.
// ─────────────────────────────────────────────────────────────────────────────

void DGBWorkSource::register_stratum_worker(const std::string& session_id,
                                            const core::stratum::WorkerInfo& info)
{
    std::lock_guard<std::mutex> lk(workers_mutex_);
    workers_[session_id] = info;
    LOG_INFO << "[DGB-STRATUM] worker registered: session=" << session_id
             << " user=" << info.username
             << " worker=" << info.worker_name
             << " endpoint=" << info.remote_endpoint;
}

void DGBWorkSource::unregister_stratum_worker(const std::string& session_id)
{
    std::lock_guard<std::mutex> lk(workers_mutex_);
    auto it = workers_.find(session_id);
    if (it != workers_.end()) {
        LOG_INFO << "[DGB-STRATUM] worker unregistered: session=" << session_id
                 << " user=" << it->second.username
                 << " accepted=" << it->second.accepted
                 << " rejected=" << it->second.rejected
                 << " stale=" << it->second.stale;
        workers_.erase(it);
    }
}

void DGBWorkSource::update_stratum_worker(const std::string& session_id,
                                          double hashrate, double dead_hashrate,
                                          double difficulty,
                                          uint64_t accepted, uint64_t rejected, uint64_t stale)
{
    std::lock_guard<std::mutex> lk(workers_mutex_);
    auto it = workers_.find(session_id);
    if (it == workers_.end()) return;
    it->second.hashrate      = hashrate;
    it->second.dead_hashrate = dead_hashrate;
    it->second.difficulty    = difficulty;
    it->second.accepted      = accepted;
    it->second.rejected      = rejected;
    it->second.stale         = stale;
}

void DGBWorkSource::update_stratum_worker_rtt(const std::string& session_id, double rtt_ms)
{
    std::lock_guard<std::mutex> lk(workers_mutex_);
    auto it = workers_.find(session_id);
    if (it == workers_.end())
        return;   // an unregistered session's: dropped, never inserted
    it->second.rtt_ms = rtt_ms;
}

// ─────────────────────────────────────────────────────────────────────────────
// IWorkSource: work generation — Stage 4c will fill these in.
// ─────────────────────────────────────────────────────────────────────────────

void DGBWorkSource::set_work_hold(const std::string& reason)
{
    std::lock_guard<std::mutex> lk(work_hold_mutex_);
    if (reason == work_hold_)
        return;
    if (!reason.empty())
        LOG_WARNING << "[DGB-STRATUM] work held, miners refused: " << reason;
    else
        LOG_INFO << "[DGB-STRATUM] work hold over (" << work_hold_ << "): serving work";
    work_hold_ = reason;
}

std::string DGBWorkSource::work_hold() const
{
    std::lock_guard<std::mutex> lk(work_hold_mutex_);
    return work_hold_;
}

DGBWorkSource::TemplateView DGBWorkSource::current_template(bool with_tx_json) const
{
    // The work gate (no sharechain peers, lost contact with digibyted): no
    // template, so the stratum layer sends no job.
    if (!work_hold().empty())
        return {nlohmann::json::object(), nullptr};
    // The coinbasevalue for the NEXT block goes through the #207 SSOT
    // (coinbase_value -> resolve_coinbase_value -> subsidy_func) keyed on the
    // absolute next-block height from the #209 HeaderChain accessor
    // (next_block_height() == tip_height()+1, or base_height for an empty
    // chain): digibyted's coinbasevalue with its body, else the subsidy plus
    // the fees of the published mempool body's transactions, else the
    // subsidy alone.
    const uint32_t next_h = chain_.next_block_height();

    // The block's transactions are decided below, once the header's source
    // is known: digibyted's body, else the mempool body build_mempool_body
    // published (selected off this thread), else none.

    // GBT-scaffold fields the embedded path can derive TRUTHFULLY from current
    // chain state, ahead of a full dgb::coin::TemplateBuilder port (M3 TODO):
    //   version      — BIP9 base | the DGB Scrypt algo nibble. A DGB block
    //                  template MUST pin the Scrypt lane: the mining algo lives
    //                  in 4 nVersion bits (coin/dgb_block_algo.hpp SSOT) and
    //                  Scrypt is the all-zero codepoint (DGB_BLOCK_VERSION_SCRYPT
    //                  == 0x0000); any other nibble is a non-Scrypt algo that is
    //                  accept-by-continuity / V37 here, never a template we emit.
    //   curtime      — current wall-clock; GBT's suggested header nTime.
    //   mintime      — median_time_past()+1 (#209 accessor): DGB Core's
    //                  ContextualCheckBlockHeader lower bound (nTime > MTP). An
    //                  empty chain returns INT64_MIN (unconstrained) -> emit 0.
    //   transactions — the body chosen below as GBT {data,txid,hash,fee,sigops}
    //                  objects (only when asked for: the job build reads the
    //                  parsed body); none: an empty array.
    //
    // previousblockhash — the tip block id. Emitted ONLY when the HeaderChain
    //                  carries a real tip hash (tip_hash() accessor): the
    //                  Scrypt-only HeaderSample now carries a block_hash slot,
    //                  but the embedded P2P header-download -> validate_and_append
    //                  ingest that POPULATES it lands in a following slice, so on
    //                  today's chain state tip_hash() is nullopt and the field is
    //                  held back -- a truthful absence, never a fabricated hash.
    // bits          — HELD BACK. The only embedded next-target source is the
    //                  DigiShield/MultiShield damped multiply, which DGB Core
    //                  runs as MultiShield V4: a GLOBAL window across all 5 algos
    //                  with per-algo adjust + MTP deltas. A Scrypt-only header
    //                  walk cannot reconstruct that window (== V37, 5-algo
    //                  validation), so the ingest path deliberately demotes the
    //                  retarget gate to a no-op (see header_chain.hpp). Emitting
    //                  a digishield_next_target()-derived bits would be a
    //                  KNOWN-WRONG value -- the same fabrication the empty
    //                  transactions[] and total_fees=0 avoid. The authoritative
    //                  bits is the external-daemon GBT value. WorkTemplateInputs
    //                  now carries an optional bits field (template_builder.hpp),
    //                  so the plumb EXISTS: a daemon-GBT caller or the G1 replay
    //                  harness sets in.bits and the builder emits it. This
    //                  embedded Scrypt-only path still supplies none -- truthful
    //                  absence, identical to previousblockhash -- so bits stays
    //                  absent here until a daemon source is wired into this path.
    // and the per-connection coinbase (gentx + ShareTracker ref_hash + PPLNS
    // payout map) assembles in build_connection_coinbase() — that output is
    // consensus-bearing and surfaces for an operator tap, not in this field wire.
    // Shape the truthfully-derivable fields into the GBT template via the
    // dgb::coin::build_work_template SSOT so the embedded path and this work
    // source emit one template (Stage 4c extraction). version (Scrypt lane
    // pin), mintime (MTP+1 / 0 on empty chain), curtime, empty transactions[]
    // and the conditional previousblockhash all live in the builder now; this
    // method only resolves the chain-state inputs.
    dgb::coin::WorkTemplateInputs in;
    in.next_height       = next_h;
    in.median_time_past  = chain_.median_time_past();
    in.curtime           = static_cast<int64_t>(std::time(nullptr));
    // The template's block: the embedded header chain's tip, or digibyted's
    // getblocktemplate (the GBT fallback) when the chain is unfed or, during
    // its initial sync, behind its tip.
    bool from_gbt = false;
    bool embedded_behind = false;
    std::shared_ptr<const GbtTip> gbt_body;   // digibyted's reply the header came from (shared, not copied)
    if (auto th = chain_.template_tip_hash()) {
        // #179: derive the block-template bits from the synced header chain via
        // DigiByte-Core MultiShield V4 (chain_.next_scrypt_bits()), replacing the
        // fabricated diff-1 (0x1d00ffff) that made every won block INVALID and
        // every sharechain share weigh against a fake coin target. The V4 walk is
        // GLOBAL across all 5 algos and the header chain carries every algo's
        // header (continuity headers appended work-neutral), so the window is
        // fully present. When it is too shallow to run (< 61 headers) the accessor
        // returns nullopt: emit an EMPTY template so the stratum layer takes its
        // existing "waiting for block template (header sync)" wait path instead of
        // fabricating -- fail-closed, never a known-wrong target on the wire.
        auto nb = chain_.next_scrypt_bits();
        if (!nb)
            return {nlohmann::json::object(), nullptr};  // hold work until the window fills.
        // Work from the embedded chain only once it is at its tip
        // (embedded_chain_serves); behind: digibyted's template when the GBT
        // fallback is bound, else no work.
        embedded_behind = !embedded_chain_serves();
        if (!embedded_behind) {
            // Embedded chain carries a real tip -> source previousblockhash from it.
            in.previousblockhash = u256_be_display_hex(*th);
            char bits_buf[9];
            std::snprintf(bits_buf, sizeof(bits_buf), "%08x", *nb);
            in.bits = std::string(bits_buf);
        }
    }
    // digibyted's fresh template for another block than the embedded tip for
    // kGbtDisagreeSec: digibyted's template (header and body), as behind.
    if (in.previousblockhash) {
        if (auto pub = gbt_overrides_embedded(*in.previousblockhash, in.next_height)) {
            in.previousblockhash = pub->previousblockhash;
            in.bits              = pub->bits;
            in.next_height       = pub->height;
            gbt_body             = pub;
            from_gbt             = true;
        }
    }
    if (!in.previousblockhash) {
        // Embedded HeaderChain unfed (or behind) -> external-daemon GBT fallback
        // (persist per V36). Sources previousblockhash, the daemon-authoritative
        // bits AND the height from ONE getblocktemplate snapshot; the empty
        // header chain has no height (next_block_height() would be its base, 0).
        // No height: no work. Unbound / no creds / RPC failure -> all absent.
        auto tip = resolve_gbt_tip_fallback();
        if (tip && tip->height != 0) {
            in.previousblockhash = tip->previousblockhash;
            in.bits              = tip->bits;
            in.next_height       = tip->height;
            gbt_body             = tip;
            from_gbt = true;
        } else if (tip || embedded_behind) {
            if (embedded_behind && tip_state_.exchange(0) != 0)
                LOG_WARNING << "[DGB-STRATUM] header chain behind its tip (median time " << tip_age()
                            << " s old > " << tip_recent_sec_.load() << " s) and no digibyted template:"
                               " work held until it syncs";
            return {nlohmann::json::object(), nullptr};
        }
    }
    if (embedded_behind && from_gbt && tip_state_.exchange(2) != 2)
        LOG_WARNING << "[DGB-STRATUM] header chain behind its tip: serving digibyted's template until it syncs";

    // The block's transactions, in this order:
    //  - digibyted's header: its own body (GBT transactions[] and
    //    coinbasevalue), as python takes it;
    //  - an embedded header that digibyted's fresh published template is
    //    on (the same prevhash): that body, at digibyted's height and bits;
    //  - else (no digibyted body: none, stale, another block's) the published
    //    mempool body, when mempool_body_for serves it for this prevhash and
    //    height: coinbasevalue = subsidy + its fees;
    //  - else none: coinbase-only, the subsidy alone.
    // The body is the template's parsed set (attach_parsed): the JSON copy
    // only when asked for.
    if (!from_gbt && in.previousblockhash) {
        int state = 0;
        int bits_state = 0;
        int height_state = 0;
        const uint32_t embedded_next = in.next_height;
        if (auto pub = fresh_published_gbt()) {
            if (lower_hex(pub->previousblockhash) == lower_hex(*in.previousblockhash)) {
                gbt_body = pub;
                state = 1;
                // The same parent at another height: digibyted's, at once
                // (the parent fixes the next height; this node's differs).
                if (pub->height != 0 && pub->height != in.next_height) {
                    note_height(*in.previousblockhash, in.next_height, &pub->height);
                    in.next_height = pub->height;
                    height_state = 1;
                } else if (pub->height != 0) {
                    note_height(*in.previousblockhash, embedded_next, nullptr);   // compared: agrees
                }
                // The same block, other bits: digibyted's (its own
                // MultiShield), at once.
                if (in.bits && !pub->bits.empty() && lower_hex(pub->bits) != lower_hex(*in.bits)) {
                    note_bits(in.next_height, *in.bits, &pub->bits);
                    in.bits = pub->bits;
                    bits_state = 1;
                } else if (in.bits && !pub->bits.empty()) {
                    note_bits(in.next_height, *in.bits, nullptr);   // compared: agrees
                }
            } else {
                state = 2;
            }
        }
        // A mismatch episode ends only on a same-parent comparison that
        // agrees (above), not on a template for another parent or none.
        (void)bits_state;
        (void)height_state;
        const int was = gbt_body_state_.exchange(state);
        if (was != state && (state != 0 || was > 0)) {
            if (state == 1)
                LOG_INFO << "[DGB-STRATUM] digibyted's template agrees with the header chain: serving its transactions";
            else if (state == 2)
                LOG_WARNING << "[DGB-STRATUM] digibyted's template is for another block than the header chain's tip:"
                               " its transactions are not used";
            else
                LOG_WARNING << "[DGB-STRATUM] no fresh digibyted template: its transactions are not used";
        }
    }
    std::shared_ptr<const dgb::coin::TemplateBody> body;
    std::shared_ptr<const MempoolBodyView> mempool_matched;   // the published body for this block
    std::shared_ptr<const MempoolBodyView> mempool_body;
    if (!(gbt_body && gbt_body->coinbasevalue) && in.previousblockhash)
        mempool_body = mempool_body_for(*in.previousblockhash, in.next_height, &mempool_matched);
    if (gbt_body && gbt_body->coinbasevalue) {
        in.transactions  = with_tx_json && gbt_body->transactions.is_array() ? gbt_body->transactions
                                                                             : nlohmann::json::array();
        in.coinbasevalue = *gbt_body->coinbasevalue;
        body = gbt_body->parsed ? gbt_body->parsed : dgb::coin::parse_template_body(gbt_body->transactions);
    } else if (mempool_body) {
        // The subsidy plus every body tx's fee; a job that keeps a shorter
        // prefix claims the fees of that prefix only (build_coinbase:
        // python_inclusion / fitting_prefix -> subsidy_for_prefix).
        in.transactions  = with_tx_json ? mempool_body->transactions : nlohmann::json::array();
        in.coinbasevalue = coinbase_value(in.next_height, mempool_body->total_fees, std::nullopt);
        body = mempool_body->body;
    } else {
        in.transactions  = nlohmann::json::array();
        in.coinbasevalue = coinbase_value(in.next_height, /*total_fees=*/0, std::nullopt);
    }

    nlohmann::json t = dgb::coin::build_work_template(in);
    // The dashboard's summary of the template served (last_template_summary).
    // Display only: never lets the work path fail.
    try {
        if (t.contains("bits") && t["bits"].is_string() && t.contains("height")) {
            TemplateSummary sum;
            sum.height = t["height"].get<uint32_t>();
            sum.bits = static_cast<uint32_t>(std::stoul(t["bits"].get<std::string>(), nullptr, 16));
            sum.coinbase_value = t.value("coinbasevalue", uint64_t(0));
            sum.quorum_refused = mempool_matched ? mempool_matched->quorum_refused : 0;
            std::lock_guard<std::mutex> lk(summary_mutex_);
            summary_ = sum;
        }
    } catch (...) {
    }
    return {std::move(t), std::move(body)};
}

nlohmann::json DGBWorkSource::get_current_work_template() const
{
    return current_template(/*with_tx_json=*/true).tmpl;
}

std::optional<DGBWorkSource::TemplateSummary> DGBWorkSource::last_template_summary() const
{
    std::lock_guard<std::mutex> lk(summary_mutex_);
    return summary_;
}

std::vector<std::string> DGBWorkSource::get_stratum_merkle_branches() const
{
    // Stage 4c: return cached branches from last template build.
    return {};
}

std::pair<std::string, std::string> DGBWorkSource::get_coinbase_parts() const
{
    // Stage 4c: return cached coinb1/coinb2 (extranonce slot between them).
    return { {}, {} };
}

// core resolve_merged_login gives every configured merged
// chain the primary's hash160 when the miner names no address for it. A DGB
// P2SH primary ("S...", version 63) is not in core address_to_hash160's P2SH
// list, so it is typed P2PKH and its DOGE script becomes P2PKH(redeem-script
// hash): an output no key can spend, and as the share's Tier-1 merged address
// it also hid the P2SH rule below. On DGB a P2SH login without a DOGE address
// of its own takes the operator's P2SH split instead (its DOGE share goes to
// the node owner and the donation, doge_merged_payouts), so the job drops the
// chain-98 entry that is the P2PKH of the P2SH payout's own hash. A DOGE
// address the miner gave (any other key, or a P2SH of the same redeem script)
// is kept.
namespace {
bool payout_carried(const std::vector<unsigned char>& s);
} // namespace

std::optional<uint16_t> DGBWorkSource::decide_job_payout(
    std::vector<unsigned char>& payout_script,
    std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged) const
{
    // A dgb1 P2WSH / P2TR login is refused at authorize (authorize_refusal);
    // a job built for one anyway keeps its payout, which no share carries,
    // and is held (build_coinbase_parts): its work is never redirected.
    // Case 4 (an empty payout whose login named a legacy DOGE address
    // itself: its DGB parent paid to that address's own script, the named
    // entry kept) came from the core already (case4_from_login_given): such
    // a job arrives with that script as its payout. Split applies only when
    // nothing usable is named (#2347).
    if (payout_script.empty()) {
        // --redistribute split (the master default, #2347; dd049e9f1 on this
        // mint): a job with no payout pays the node owner with half its
        // weight to the donation. Its DOGE share follows the owner's DGB key
        // (a P2SH owner: the P2SH-owner rule, aux_doge_payout_provider.hpp).
        std::vector<unsigned char> owner;
        FallbackPayoutFn fallback;
        {
            std::lock_guard<std::mutex> lk(fallback_payout_mutex_);
            owner = split_owner_script_;
            fallback = fallback_payout_fn_;
        }
        if (!owner.empty()) {
            payout_script = std::move(owner);
            merged.clear();
            return core::kSplitShareDonation;
        }
        // Another --redistribute policy (pplns, fee, boost, donate): its pick
        // is the job's payout, at the node's donation (main_dgb's
        // redistribute_payout_script: no pick pays the donation); none here
        // (the tracker busy): the job is held, as with no policy.
        if (fallback) {
            std::vector<unsigned char> picked = fallback();
            if (payout_carried(picked)) {
                payout_script = std::move(picked);
                merged.clear();
            }
        }
        return std::nullopt;
    }
    if (!(payout_script.size() == 23 && payout_script[0] == 0xa9 && payout_script[1] == 0x14
          && payout_script[22] == 0x87))
        return std::nullopt;
    std::vector<unsigned char> derived{0x76, 0xa9, 0x14};
    derived.insert(derived.end(), payout_script.begin() + 2, payout_script.begin() + 22);
    derived.push_back(0x88);
    derived.push_back(0xac);
    merged.erase(std::remove_if(merged.begin(), merged.end(),
                                [&](const auto& e) { return e.first == kDogeChainId && e.second == derived; }),
                 merged.end());
    return std::nullopt;
}

void DGBWorkSource::set_split_owner(std::vector<unsigned char> script)
{
    std::lock_guard<std::mutex> lk(fallback_payout_mutex_);
    split_owner_script_ = std::move(script);
}

bool DGBWorkSource::payout_policy_bound() const
{
    std::lock_guard<std::mutex> lk(fallback_payout_mutex_);
    return !split_owner_script_.empty() || static_cast<bool>(fallback_payout_fn_);
}


namespace {
// The payouts a DGB share carries: a P2PKH, P2SH or 20-byte P2WPKH script (a
// V35 share's address, a V36 share's 20-byte payout hash), whole:
// 76a914<20>88ac, a914<20>87, 0014<20>.
bool payout_carried(const std::vector<unsigned char>& s)
{
    return (s.size() == 25 && s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14 && s[23] == 0x88 && s[24] == 0xac)
           || (s.size() == 23 && s[0] == 0xa9 && s[1] == 0x14 && s[22] == 0x87)
           || (s.size() == 22 && s[0] == 0x00 && s[1] == 0x14);
}
} // namespace

// An empty login has no payout a share can carry: with a --redistribute
// policy bound it is accepted and its work is the policy's
// (decide_job_payout: split, or the policy's pick, else the donation); with
// none, refused at authorize, with the reason. A dgb1 P2WSH /
// P2TR login is refused at authorize whatever the policy: c2pool-dgb pays
// only P2PKH, P2SH and 20-byte P2WPKH (D..., S..., dgb1q...) addresses, and
// its work is never redirected to another payout. Other logins (a DOGE
// address as the primary, a foreign or undecodable one) are left to the
// core door.
std::string DGBWorkSource::authorize_refusal(const std::string& username) const
{
    // The work gate first, as python's preprocess_request runs before the
    // login is read.
    if (std::string hold = work_hold(); !hold.empty())
        return hold;
    if (username.empty()) {
        // A --redistribute policy bound: an empty login's work is the
        // policy's (decide_job_payout: split, or the policy's pick), as
        // p2pool pays its node address for one.
        if (payout_policy_bound())
            return {};
        return "a DGB payout address is required (DGB_ADDRESS, or DGB_ADDRESS,DOGE_ADDRESS to name the "
               "DOGE payout)";
    }
    // An UPPERCASE bech32 login: the python network keys V35 weights by the
    // address string as typed, so the same key typed in both cases would be
    // two outputs there and one here. The lowercase form is the same address.
    // (A base58 P2PKH may itself start "DGB1": only a string that is not a
    // valid base58check is read as an uppercase bech32 one.)
    std::vector<unsigned char> b58;
    const bool is_base58 = DecodeBase58Check(username, b58, 21);
    for (const char* hrp : {"DGB1", "DGBT1", "DGBRT1"})
        if (!is_base58 && username.rfind(hrp, 0) == 0) {
            std::string lower = username;
            for (auto& c : lower)
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            return "use the lowercase form of this bech32 address (" + lower + ")";
        }
    std::vector<unsigned char> script;
    if (core::classify_address_for_coin(username, dgb::address_acceptance(is_testnet_, is_regtest_), script)
        != core::AddressCoinMatch::Own)
        return {};
    if (payout_carried(script))
        return {};
    return "P2WSH/P2TR payout addresses are not supported on this node yet; use a D..., S... or dgb1q... "
           "(20-byte) address";
}

void DGBWorkSource::set_node_owner_fee(double pct, std::vector<unsigned char> script)
{
    std::lock_guard<std::mutex> lk(node_owner_fee_mutex_);
    node_owner_fee_pct_ = pct;
    node_owner_script_  = std::move(script);
}

void DGBWorkSource::set_owner_merged_scripts(
    std::vector<std::pair<uint32_t, std::vector<unsigned char>>> scripts)
{
    std::lock_guard<std::mutex> lk(node_owner_fee_mutex_);
    owner_merged_scripts_ = std::move(scripts);
}

std::vector<std::pair<uint32_t, std::vector<unsigned char>>> DGBWorkSource::effective_merged_addrs(
    const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& miner_merged,
    const std::vector<unsigned char>& miner_script,
    const std::vector<unsigned char>& effective_script) const
{
    if (effective_script == miner_script)
        return miner_merged;
    std::lock_guard<std::mutex> lk(node_owner_fee_mutex_);
    return owner_merged_scripts_;
}

// Deterministic per-(tip, connection) node-fee roll — ported verbatim from
// BTCWorkSource::effective_payout_script. The DGB payout script is derived from
// the miner's username at BOTH job build (build_connection_coinbase) and submit
// (mining_submit), so a random template-side roll would make the created share's
// committed identity mismatch the frozen job coinbase (a self-decline). A pure
// function of data BOTH sites hold (prev_share_hash + the session extranonce1 +
// the miner script) keeps template + share + verify coherent with no job-state
// carry: prev_share_hash re-rolls the decision every share interval, extranonce1
// decorrelates concurrent connections. The fee is NOT a coinbase output — it is a
// payout-identity substitution that flows into the share's existing committed
// pubkey_hash, so verify reproduces the resulting coinbase byte-for-byte.
std::vector<unsigned char> DGBWorkSource::effective_payout_script(
    const std::vector<unsigned char>& miner_script,
    const uint256& prev_share_hash,
    const std::string& extranonce1_hex) const
{
    double pct;
    std::vector<unsigned char> owner;
    {
        std::lock_guard<std::mutex> lk(node_owner_fee_mutex_);
        pct   = node_owner_fee_pct_;
        owner = node_owner_script_;
    }
    if (pct <= 0.0 || owner.empty() || miner_script.empty())
        return miner_script;

    std::vector<uint8_t> buf;
    buf.reserve(32 + extranonce1_hex.size() + miner_script.size());
    uint256 psh = prev_share_hash;  // non-const copy: uint256 begin()/end() are non-const-only
    buf.insert(buf.end(), psh.begin(), psh.end());
    buf.insert(buf.end(), extranonce1_hex.begin(), extranonce1_hex.end());
    buf.insert(buf.end(), miner_script.begin(), miner_script.end());

    uint256 h = Hash(std::span<const uint8_t>(buf.data(), buf.size()));
    // First 8 bytes as a little-endian u64; modulo 100000 gives 0.001%-granular rolls.
    uint64_t roll = 0;
    for (int i = 0; i < 8; ++i)
        roll |= static_cast<uint64_t>(h.begin()[i]) << (8 * i);
    roll %= 100000;

    return (static_cast<double>(roll) < pct * 1000.0) ? owner : miner_script;
}

core::stratum::CoinbaseResult DGBWorkSource::build_connection_coinbase(
    const uint256& prev_share_hash,
    const std::string& extranonce1_hex,
    const std::vector<unsigned char>& payout_script,
    const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs) const
{
    return build_coinbase(prev_share_hash, extranonce1_hex, payout_script, merged_addrs, /*local_hash_rate=*/0.0,
                          std::nullopt);
}

core::stratum::CoinbaseResult DGBWorkSource::build_connection_coinbase_for(
    const core::stratum::PayoutKey& login_key,
    const uint256& prev_share_hash,
    const std::string& extranonce1_hex,
    const std::vector<unsigned char>& payout_script,
    const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs,
    const std::optional<uint16_t>& share_donation,
    const std::optional<double>& desired_share_difficulty) const
{
    LocalRateFn fn;
    {
        std::lock_guard<std::mutex> lk(local_rate_mutex_);
        fn = local_rate_fn_;
    }
    const double rate = fn ? fn(login_key) : 0.0;
    return build_coinbase(prev_share_hash, extranonce1_hex, payout_script, merged_addrs, rate, share_donation,
                          desired_share_difficulty);
}

void DGBWorkSource::set_local_rate_fn(LocalRateFn fn)
{
    std::lock_guard<std::mutex> lk(local_rate_mutex_);
    local_rate_fn_ = std::move(fn);
}

void DGBWorkSource::set_node_rate_fn(std::function<double()> fn)
{
    std::lock_guard<std::mutex> lk(local_rate_mutex_);
    node_rate_fn_ = std::move(fn);
}

double DGBWorkSource::start_difficulty(const core::stratum::PayoutKey&) const
{
    std::function<double()> fn;
    {
        std::lock_guard<std::mutex> lk(local_rate_mutex_);
        fn = node_rate_fn_;
    }
    const double node_rate = fn ? fn() : 0.0;
    uint32_t bits = 0;
    uint64_t value = 0;
    if (!(node_rate > 0.0)) {
        // No node rate yet: the current template's block.
        try {
            const nlohmann::json tmpl = get_current_work_template();
            if (tmpl.is_object() && tmpl.contains("bits") && tmpl.contains("height")) {
                bits = static_cast<uint32_t>(std::stoul(tmpl["bits"].get<std::string>(), nullptr, 16));
                value = coinbase_value(tmpl["height"].get<uint32_t>(), 0, std::nullopt);
            }
        } catch (const std::exception&) {
            return 0.0;
        }
    }
    return dgb::dgb_start_difficulty(node_rate, bits, value, dgb::PoolConfig::SPREAD, kDustThreshold);
}

core::stratum::CoinbaseResult DGBWorkSource::build_coinbase(
    const uint256& prev_share_hash,
    const std::string& extranonce1_hex,
    const std::vector<unsigned char>& payout_script,
    const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs,
    double local_hash_rate, const std::optional<uint16_t>& share_donation,
    const std::optional<double>& share_difficulty) const
{
    // Phase B live-wire: delegate to the PPLNS->coinbase SSOT
    // (build_connection_coinbase_from_pplns), which itself routes through the
    // single compute_pplns_payout_split() the verifier uses -- so the coinbase a
    // miner hashes here is byte-identical to the one generate_share_transaction()
    // enforces, by construction (no second payout implementation to keep in sync).
    //
    // The PPLNS inputs (weight map walked from the ShareTracker, ref_hash,
    // subsidy, donation script) are produced by the seam bound in main_dgb.cpp
    // -- the tracker walk lives there, not in the work source. While the seam is
    // UNBOUND (or returns nullopt) the result is HELD (no coinbase, no job).
    PplnsInputsFn fn;
    {
        std::lock_guard<std::mutex> lk(pplns_inputs_mutex_);
        fn = pplns_inputs_fn_;  // copy under lock; a concurrent set_*_fn() cannot
                                // tear it out mid-call.
    }
    // No coinbase its shares could carry (unbound producer, or the producer
    // declined below): HELD, never an empty result. An empty result made the
    // core stratum server fall back to the global coinbase (empty on DGB) and
    // then to its hard-coded stub (stratum_server.cpp send_notify_work: no
    // BIP34 height, 50 coins to hash160 0x00..00), so a miner hashed a coinbase
    // no share or block could ever be credited for. Held, the session sends no
    // job (the miner keeps its last real one) and retries, bounded by
    // StratumConfig::job_hold_limit_sec (CoinbaseResult::held).
    auto held = []() {
        core::stratum::CoinbaseResult r;
        r.held = true;
        return r;
    };
    if (!fn)
        return held();  // unbound producer: no job.

    // Node-owner fee (p2pool -f/--fee): resolve the payout IDENTITY that receives
    // this share's finder value (and, via the committed share, its future PPLNS
    // weight). effective_payout_script substitutes the node owner's script for
    // ~fee% of jobs, deterministically on (prev_share_hash, extranonce1,
    // payout_script) so the SAME decision is reproduced at submit time and by
    // verify. Default (fee 0 / no owner) => eff == payout_script, byte-identical.
    const std::vector<unsigned char> eff_payout_script =
        effective_payout_script(payout_script, prev_share_hash, extranonce1_hex);
    // No payout a share can carry: no job. An empty login's job was given
    // the --redistribute policy's pick (else the donation) or case 4's by
    // decide_job_payout, so an empty payout here has no policy bound (or the
    // tracker was busy); a P2WSH/P2TR login is refused at authorize and a job
    // built for one anyway (the stratum session may still build for a
    // refused login) keeps that payout: held here, never redirected, never
    // paid to a P2PKH of its program's first bytes.
    if (!payout_carried(eff_payout_script))
        return held();

    // ── DGB-as-DOGE-parent merged-mining commitment ───────────────────────────
    // Runtime-armed (--merged DOGE): the cached 44-byte AuxPoW commitment, as
    // [push 0x2c][fabe6d6d || aux_root32 BE || size4 LE || nonce4 LE] (the
    // cross-coin SSOT c2pool::merged::build_auxpow_commitment), read ONCE here
    // (rebuilt first when the payouts are dirty; no tracker lock is held yet,
    // the payout provider takes its own) and handed to the producer, which puts
    // it in the coinbase scriptSig BEFORE the ref preimage and the coinbase are
    // built (conn_job_producer.hpp). DOGE's AuxPoW check searches the whole
    // scriptSig for the magic. Before, it was appended to the scriptSig after
    // the producer had computed the ref: the share minted from that coinbase
    // committed to a scriptSig the OP_RETURN ref did not, so every local share
    // was declined once DOGE was on. Empty (merged off / no commitment yet):
    // the coinbase is byte-identical to standalone DGB.
    std::vector<unsigned char> aux_mm_scriptsig;
    if (mm_manager_ && mm_manager_->has_chains()) {
        // Rebuilt inline at most once a second:
        // while the tracker is busy the provider declines and re-marks the
        // payouts dirty, and every session's job build retried the rebuild;
        // the manager's own poll rebuilds a dirty cache too.
        if (mm_manager_->is_pplns_dirty()) {
            const int64_t now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count();
            int64_t last = last_inline_rebuild_ns_.load(std::memory_order_relaxed);
            if (now_ns - last >= 1000000000LL
                && last_inline_rebuild_ns_.compare_exchange_strong(last, now_ns))
                mm_manager_->rebuild_cached_blocks();
        }
        auto mm_snap = mm_manager_->get_cached_header_infos_and_commitment();
        const std::vector<uint8_t>& mm_commitment = mm_snap.second;
        // Push opcode == length for a 1..75-byte push; the commitment is 44 B => 0x2c.
        if (mm_commitment.size() == dgb::coin::AUX_MM_COMMITMENT_SIZE) {
            aux_mm_scriptsig.reserve(1 + mm_commitment.size());
            aux_mm_scriptsig.push_back(static_cast<unsigned char>(mm_commitment.size()));
            aux_mm_scriptsig.insert(aux_mm_scriptsig.end(), mm_commitment.begin(), mm_commitment.end());
        }
    }

    // The merged addresses the share commits to (V36 merged_addresses, in its
    // ref): the miner's, or the owner's on a node-fee job.
    const auto eff_merged_addrs = effective_merged_addrs(merged_addrs, payout_script, eff_payout_script);

    // The operator's P2SH rule, told to the miner once per payout script: a
    // P2SH login with DOGE configured and no DOGE address of its own gets no
    // DOGE (its DOGE share is split node owner / donation).
    // (Not for the node owner's own P2SH, the split jobs' payout: the
    // P2SH-owner rule pays its DOGE wholly to the owner's DOGE address, else
    // to the donation.)
    bool owner_payout = false;
    {
        std::lock_guard<std::mutex> lk(fallback_payout_mutex_);
        owner_payout = !split_owner_script_.empty() && payout_script == split_owner_script_;
    }
    // A V35 share carries no merged address: a P2SH
    // login's DOGE share is split so under V35 even when it names a DOGE
    // address; told once the job's share version is known (below).
    const bool p2sh_doge_rule = mm_manager_ && !owner_payout && payout_script.size() == 23
                                && payout_script[0] == 0xa9 && payout_script[1] == 0x14 && payout_script[22] == 0x87
                                && mm_manager_->has_chain(kDogeChainId);
    bool names_doge = false;
    for (const auto& [cid, _] : eff_merged_addrs)
        names_doge = names_doge || cid == kDogeChainId;

    // The block this job is for, from ONE template: the producer builds the
    // coinbase for its height, bits and value, and the job carries that
    // template's header (snapshot.has_header), so the share's header bits, the
    // PPLNS walk's block target and the coinbase value all belong to the block
    // the miner hashes. Before, the producer took the block bits from the PREV
    // share's header and the value from subsidy(share absheight): every
    // coinbase claimed the subsidy of a block height ~20M lower (a won block
    // was bad-cb-amount), and the walk's cap differed from the verifier's.
    // The block's transactions are the template's (one source with its
    // header: get_current_work_template), after python's inclusion rule; the
    // coinbase claims python's share subsidy for them (coin::python_inclusion:
    // coinbasevalue less the fees of any left out). No transactions: the
    // subsidy alone.
    const TemplateView view = current_template(/*with_tx_json=*/false);
    const nlohmann::json& tmpl = view.tmpl;
    JobBlock block;
    std::string tmpl_prev, tmpl_bits;
    try {
        if (!tmpl.is_object() || !tmpl.contains("height") || !tmpl.contains("bits")
            || !tmpl.contains("previousblockhash"))
            return held();  // no template (window not filled / no tip): no job.
        block.height = tmpl["height"].get<uint32_t>();
        tmpl_bits    = tmpl["bits"].get<std::string>();
        tmpl_prev    = tmpl["previousblockhash"].get<std::string>();
        if (tmpl_bits.size() != 8 || tmpl_prev.size() != 64)
            return held();
        block.bits = static_cast<uint32_t>(std::stoul(tmpl_bits, nullptr, 16));
    } catch (const std::exception&) {
        return held();
    }
    if (block.bits == 0)
        return held();
    const auto log_once_a_minute = [](std::atomic<int64_t>& last_log) {
        const int64_t now = static_cast<int64_t>(std::time(nullptr));
        int64_t last = last_log.load();
        return now - last >= 60 && last_log.compare_exchange_strong(last, now);
    };
    const std::shared_ptr<const dgb::coin::TemplateBody>& body = view.body;
    if (body && !body->error.empty()) {
        static std::atomic<int64_t> s_last_tx_log{0};
        if (log_once_a_minute(s_last_tx_log))
            LOG_ERROR << "[DGB-STRATUM] template transactions unreadable (" << body->error << "): no job";
        return held();
    }
    const std::span<const dgb::coin::JobTx> all_txs =
        body ? std::span<const dgb::coin::JobTx>(body->txs) : std::span<const dgb::coin::JobTx>{};
    const uint64_t base_subsidy = coinbase_value(block.height, /*total_fees=*/0, /*gbt_coinbasevalue=*/std::nullopt);
    const uint64_t template_value = tmpl.contains("coinbasevalue") && tmpl["coinbasevalue"].is_number_unsigned()
                                        ? tmpl["coinbasevalue"].get<uint64_t>()
                                        : base_subsidy;
    // python's inclusion over the template, then (below) DigiByte's limits
    // with this job's own coinbase. A template whose coinbasevalue is below
    // the fees left out (python raises): coinbase-only.
    dgb::coin::Inclusion inc = dgb::coin::python_inclusion(all_txs, template_value, base_subsidy);
    if (inc.malformed) {
        static std::atomic<int64_t> s_last_cbv_log{0};
        if (log_once_a_minute(s_last_cbv_log))
            LOG_ERROR << "[DGB-STRATUM] template coinbasevalue " << template_value
                      << " is below the fees of the transactions left out: coinbase-only jobs";
    }
    const auto set_body = [&](const dgb::coin::Inclusion& i) {
        block.body = i.count ? body : nullptr;
        block.tx_count = i.count;
        block.value = i.subsidy;
    };
    set_body(inc);
    block.local_hash_rate = local_hash_rate;
    block.share_difficulty = share_difficulty;
    block.share_donation = share_donation;

    // The producer and the PPLNS->coinbase build may throw (a V35 key the
    // split cannot turn into a script). The core session
    // has no try around its job build, so an escaping throw would leave the
    // io handler: no job instead, logged at most once a minute.
    std::optional<dgb::coin::ConnCoinbasePplnsInputs> inputs;
    dgb::coin::ConnCoinbaseParts parts;
    const auto produce = [&]() -> bool {
        inputs = fn(prev_share_hash, extranonce1_hex, eff_payout_script, eff_merged_addrs, aux_mm_scriptsig, block);
        if (!inputs)
            return false;   // producer declined (no or unknown prev share, tracker busy): no job.
        parts = dgb::coin::build_connection_coinbase_from_pplns(*inputs);
        return true;
    };
    // The block's room beside this job's coinbase (DigiByte's weight and
    // sigop cost limits), and whether its coinbase commits to witnesses.
    const auto room_now = [&]() {
        const bool segwit = inputs->segwit_commitment_script.has_value();
        uint64_t cb_sigops = 0;
        try {
            PackStream ps(parts.gentx.bytes);
            dgb::coin::MutableTransaction cb;
            dgb::coin::UnserializeTransaction(cb, ps, dgb::coin::TX_WITH_WITNESS);
            cb_sigops = dgb::coin::tx_legacy_sigop_cost(cb);
        } catch (const std::exception&) {
            // Its sigop cost unknown: no room at all, a coinbase-only body.
            return std::pair<dgb::coin::BlockRoom, bool>{dgb::coin::BlockRoom{0, 0}, segwit};
        }
        // The witness form adds marker, flag and the 32-byte reserved value.
        const uint64_t cb_weight = 4 * parts.gentx.bytes.size() + (segwit ? 2 + 1 + 1 + 32 : 0);
        return std::pair<dgb::coin::BlockRoom, bool>{dgb::coin::block_room(cb_weight, cb_sigops), segwit};
    };
    try {
        if (!produce())
            return held();
        // The body fits the coinbase built for it: within the limits, and
        // without witness transactions when the coinbase carries no witness
        // commitment (a V36 share). Else a shorter prefix (its parents stay
        // in), its subsidy recomputed, and the coinbase built again for it:
        // a coinbase never claims fees of transactions the block leaves out.
        auto [room, segwit] = room_now();
        const std::size_t fit = dgb::coin::fitting_prefix(all_txs, inc.count, room, segwit);
        if (fit < inc.count) {
            const auto sub = dgb::coin::subsidy_for_prefix(all_txs, fit, template_value, base_subsidy);
            const std::size_t was = inc.count;
            inc.count = sub ? fit : 0;
            inc.subsidy = sub ? *sub : base_subsidy;
            set_body(inc);
            if (!produce())
                return held();
            auto [room2, segwit2] = room_now();
            if (segwit2 != segwit || dgb::coin::fitting_prefix(all_txs, inc.count, room2, segwit2) < inc.count) {
                static std::atomic<int64_t> s_last_fit_log{0};
                if (log_once_a_minute(s_last_fit_log))
                    LOG_ERROR << "[DGB-STRATUM] the job's coinbase changed with its body: no job";
                return held();
            }
            static std::atomic<int64_t> s_last_cut_log{0};
            if (log_once_a_minute(s_last_cut_log))
                LOG_INFO << "[DGB-STRATUM] job body " << inc.count << " of " << was << " template transaction(s)"
                         << (segwit ? "" : " (a coinbase without the witness commitment takes none with a witness)")
                         << " within the block limits beside its coinbase";
        }
    } catch (const std::exception& e) {
        static std::atomic<int64_t> s_last_log{0};
        if (log_once_a_minute(s_last_log))
            LOG_ERROR << "[DGB-STRATUM] job coinbase build failed (" << e.what() << "): no job";
        return held();
    }

    if (p2sh_doge_rule && (!names_doge || inputs->share_version < 36)) {
        std::lock_guard<std::mutex> lk(p2sh_warned_mutex_);
        if (p2sh_warned_.size() < 4096 && p2sh_warned_.insert(payout_script).second) {
            const std::string hex = HexStr(Span<const uint8_t>(payout_script.data(), payout_script.size()));
            if (!names_doge)
                LOG_WARNING << "[DGB-MM] a P2SH login (" << hex
                            << ") gives no DOGE address: its DOGE share is split between the node owner"
                               " and the donation. Add ,DOGEADDR or /98:DOGEADDR to the login to receive DOGE.";
            else
                LOG_WARNING << "[DGB-MM] a P2SH login (" << hex
                            << ") names a DOGE address, but V35 shares carry no DOGE address: its DOGE share"
                               " is split between the node owner and the donation while shares are V35. A"
                               " P2PKH login receives DOGE at the same key.";
        }
    }

    core::stratum::CoinbaseResult out;
    out.coinb1 = std::move(parts.coinb1);
    out.coinb2 = std::move(parts.coinb2);
    // Freeze the consensus-bearing ref fields the submit path (mining_submit)
    // re-derives the won-block reconstruct from; the remaining snapshot fields
    // (merkle_branches / segwit) are populated by the template-cache follow-on.
    out.snapshot.subsidy                   = inputs->subsidy;
    // A coinbase carrying the P2Pool witness commitment (V35) is a segwit
    // coinbase: its won block is serialized in witness form.
    out.snapshot.segwit_active             = inputs->segwit_commitment_script.has_value();
    out.snapshot.frozen_ref.ref_hash       = inputs->ref_hash;
    out.snapshot.frozen_ref.last_txout_nonce = inputs->last_txout_nonce;
    // #884: freeze the ratchet-selected version pair the coinbase was built at,
    // so the stratum server carries it on the job back to mining_submit's mint.
    out.snapshot.frozen_ref.share_version   = inputs->share_version;
    out.snapshot.frozen_ref.desired_version = inputs->desired_version;
    // The share fields the ref commits to (the mint stamps them, has_frozen) and
    // the job's share target: core stratum classifies with frozen_ref.bits
    // (pool_share_bits), never a fallback diff-1.
    out.snapshot.frozen_ref.absheight          = inputs->frozen_absheight;
    out.snapshot.frozen_ref.abswork            = inputs->frozen_abswork;
    out.snapshot.frozen_ref.far_share_hash     = inputs->frozen_far_share_hash;
    out.snapshot.frozen_ref.max_bits           = inputs->frozen_max_bits;
    out.snapshot.frozen_ref.bits               = inputs->frozen_bits;
    out.snapshot.frozen_ref.timestamp          = inputs->frozen_timestamp;
    out.snapshot.frozen_ref.merged_payout_hash = inputs->frozen_merged_payout_hash;
    // #2250: the stale_info byte the ref_hash committed to (the core carries
    // it on the job to the submit snapshot; the mint stamps it).
    out.snapshot.frozen_ref.stale_info         = inputs->frozen_stale_info;
    // The job's header is the template the coinbase was built for.
    out.snapshot.has_header      = true;
    out.snapshot.gbt_prevhash    = tmpl_prev;
    out.snapshot.header_version  = static_cast<uint32_t>(tmpl.value("version", 0x20000000));
    out.snapshot.block_nbits_hex = tmpl_bits;
    out.snapshot.curtime         = static_cast<uint32_t>(tmpl.value("curtime", 0));
    out.snapshot.height          = block.height;
    // The job's transactions: the stratum branches over their txids (the
    // header's merkle root), their bytes for the block, and the segwit_data
    // root the share and its commitment carry. None: coinbase-only, as before.
    if (block.tx_count > 0) {
        const auto txs = block.txs();
        const auto branch = dgb::coin::stratum_branch_of(txs);
        const auto sd = dgb::coin::segwit_data_of(txs);
        out.snapshot.merkle_branches.reserve(branch.size());
        for (const uint256& b : branch)   // the internal byte order
            out.snapshot.merkle_branches.push_back(HexStr(Span<const unsigned char>(b.data(), 32)));
        // The template's shared hex when the job takes all of it.
        if (block.tx_count == block.body->hex->size())
            out.snapshot.tx_data = block.body->hex;
        else
            out.snapshot.tx_data = std::make_shared<std::vector<std::string>>(
                block.body->hex->begin(), block.body->hex->begin() + static_cast<std::ptrdiff_t>(block.tx_count));
        out.snapshot.witness_root = sd.m_wtxid_merkle_root;
        out.snapshot.frozen_ref.frozen_merkle_branches = branch;
        out.snapshot.frozen_ref.frozen_witness_root = sd.m_wtxid_merkle_root;
    }
    return out;
}

// ─────────────────────────────────────────────────────────────────────────────
// IWorkSource: share submission — Stage 4d (the hot path).
// ─────────────────────────────────────────────────────────────────────────────

nlohmann::json DGBWorkSource::mining_submit(
    const std::string& username, const std::string& job_id,
    const std::string& extranonce1, const std::string& extranonce2,
    const std::string& ntime, const std::string& nonce,
    const std::string& /*request_id*/,
    const std::map<uint32_t, std::vector<unsigned char>>& merged_addresses,
    const core::stratum::JobSnapshot* job)
{
    // Stage 4d -- the hot path. Reconstruct the 80-byte block header from the
    // JobSnapshot + miner inputs, run the DGB-Scrypt PoW digest, and place the
    // result in EXACTLY ONE of three classes via the decision SSOT
    // (coin/submit_classify.hpp): WonBlock -> dual-path broadcaster (#82),
    // ShareAccept -> sharechain mint (try_mint_share -> #294), Reject -> stratum
    // low-difficulty error. The header assembly mirrors btc::stratum byte-for-
    // byte (the DGB header layout IS Bitcoin's); ONLY the PoW digest differs
    // (scrypt_1024_1_1_256, the sole algo c2pool-dgb validates in V36).

    // Stratum JSON-RPC error payload (false + [code, message, null]).
    auto reject = [](int code, const char* msg) {
        return nlohmann::json::array({
            false, nlohmann::json::array({code, msg, nullptr})
        });
    };

    if (!job) {
        LOG_WARNING << "[DGB-STRATUM] submit reject (no JobSnapshot): user=" << username
                    << " job=" << job_id;
        return reject(21, "Job not found");
    }

    // Every coinbase this work source builds carries the producer's frozen ref
    // (build_connection_coinbase sets frozen_ref.ref_hash; the stratum server
    // carries it with the job to this snapshot). A job without one was not
    // built here: no share minted from it can be credited, so its share path
    // is refused below. A won block is NEVER refused: it is dispatched first,
    // whatever the job, and only its share is skipped.
    const bool built_here = !job->frozen_ref.ref_hash.IsNull();

    // 1-5. The coinbase, the 80-byte header and its DGB-Scrypt PoW digest
    //      (build_submit_header).
    const SubmitHeader built = build_submit_header(*job, extranonce1, extranonce2, ntime, nonce);
    const std::vector<uint8_t>& coinbase      = built.coinbase;
    const uint256&              coinbase_txid = built.coinbase_txid;
    const std::vector<uint256>& branch_hashes = built.branch_hashes;
    const uint256&              merkle_root   = built.merkle_root;
    const std::vector<uint8_t>& header        = built.header;

    if (header.size() != 80) {
        LOG_WARNING << "[DGB-STRATUM] submit reject (reconstructed header "
                    << header.size() << "B != 80): user=" << username
                    << " job=" << job_id;
        return reject(20, "Malformed header reconstruction");
    }
    const dgb::coin::u256& pow_hash = built.pow_hash;

    // Expand both compact targets to u256 (compact_to_target SSOT). Fall back to
    // a permissive diff-1 share target for jobs frozen before share_bits was set
    // so a missing share target never silently rejects every share.
    dgb::coin::u256 share_target = c2pool::dgb::compact_to_target(
        job->share_bits != 0 ? job->share_bits : 0x1d00ffffu);
    dgb::coin::u256 block_target = c2pool::dgb::compact_to_target(parse_be_hex_u32(
        job->block_nbits.empty() ? job->nbits : job->block_nbits));

    // 6. Classify via the Stage-4d SSOT (tighten-first: block target before share).
    const dgb::coin::SubmitClass klass =
        dgb::coin::classify_submission(pow_hash, block_target, share_target);

    auto bump_accepted = [&] {
        std::lock_guard<std::mutex> lk(workers_mutex_);
        for (auto& kv : workers_) {
            if (kv.second.username == username) { kv.second.accepted++; break; }
        }
    };

    // -- Merged mining (DOGE): submit any aux block THIS submission solves --
    // Runs once per accepted submission: after the share mint for a share or
    // a won block whose job carries a frozen ref, and on its own for a won
    // block whose job carries none (no share is minted from it). A share whose
    // job carries no frozen ref is refused before it. On the won-block arm it
    // runs after submit_block_fn_ has returned (main_dgb's hands the block to
    // the coin P2P relay and to submitblock's own thread, and waits on
    // neither), so the parent block goes first. Analog of the live-proven
    // BTC->NMC parent lane (btc work_source.cpp) and p2pool
    // check_merged_mining. The aux (DOGE) target sits well below the parent
    // DGB share target, so this runs per accepted share, not only on a won
    // parent block -- most found DOGE blocks ride ordinary shares.
    // try_submit_merged_blocks checks the parent hash against each aux target,
    // rebuilds the AuxPoW proof from the frozen aux header committed in THIS
    // job's coinbase (keyed by parent hash), and relays via the
    // CoinBroadcaster. DGB coinb1/coinb2 are witness-free by construction --
    // correct for the AuxPoW parent-coinbase merkle branch. The submit is
    // check_merged_mining through merged_submit_fn_ (set_merged_mining_manager
    // binds the manager's, run while it has chains); empty, it is a no-op.
    auto submit_merged_blocks = [&]() {
        check_merged_mining(header, coinbase, job->merkle_branches, pow_hash);
    };

    // -- Sharechain mint (#887) --
    // Hand the found-share fields to the run-loop mint dispatch
    // (try_mint_share -> mint_local_share_with_ratchet, #294). SHARED by both
    // accept classes: block_target <= share_target, so a solve that meets the
    // block target meets the share target too -- it is the highest-work share
    // this node will ever produce, and the sharechain and the coin blockchain
    // are independent systems. Before #887 the WonBlock case returned without
    // ever reaching this seam, forfeiting our own PPLNS weight in the very
    // window the block pays out from and denying peers our best work. LTC has
    // always minted on both classes (web_server.cpp).
    //
    // PRE-WIRING ON DGB (#884): main_dgb.cpp never calls set_mint_share_fn, so
    // DGB cannot mint ANY local share today -- neither this one nor an ordinary
    // ShareAccept. try_mint_share logs the unbound seam loudly and returns
    // null. This change makes the WonBlock arm REACH the seam so that DGB gets
    // the fix for free the moment #884 binds it; it does not by itself make a
    // DGB mint happen.
    //
    // ORDERING -- reward invariant: on the WonBlock arm this runs AFTER the
    // block has already been dispatched, never before. The mint can decline and
    // can throw; the block submit must never sit behind any of that.
    //
    // CONSENSUS: unchanged. Share construction, target derivation and
    // serialisation live entirely inside the (untouched) mint seam -- this
    // changes only WHETHER it is invoked, not what it builds.
    auto mint_solved_share = [&](bool won_block) {
        const char* tag = won_block ? "[DGB-STRATUM-BLOCK-SHARE]"
                                    : "[DGB-STRATUM-SHARE]";
        MintShareInputs in;
        in.header_bytes    = header;
        in.won_block       = won_block;
        // #884/#902: hand the mint the coinbase SCRIPTSIG (share.m_coinbase is
        // the scriptSig, bounded 2..100B by share_init_verify), extracted from
        // the reconstructed coinbase tx -- NOT the full gentx `coinbase`, which
        // is >100B and would make create_local_share throw "bad coinbase size".
        // Recovering it from the tx (rather than re-deriving) guarantees it is
        // byte-identical to the scriptSig the producer froze into the template.
        in.coinbase_bytes  = extract_coinbase_scriptsig(coinbase);
        in.subsidy         = job->subsidy;
        in.prev_share      = job->prev_share_hash;
        in.merkle_branches = branch_hashes;
        // The job's transactions: the share commits to their wtxid root and
        // carries python's merkle_link over their data hashes.
        in.witness_root    = job->witness_root;
        in.tx_data         = job->tx_data;
        if (job->tx_data && !job->tx_data->empty()) {
            std::vector<uint256> data_hashes;
            data_hashes.reserve(job->tx_data->size());
            for (const auto& hex : *job->tx_data) {
                const auto bytes = ParseHex(hex);
                data_hashes.push_back(Hash(std::span<const unsigned char>(bytes.data(), bytes.size())));
            }
            in.share_merkle_branch = dgb::coin::coinbase_merkle_branch(data_hashes);
        }
        // #961: validate the payout address against DGB's OWN version bytes / HRP
        // before building a script, so a foreign-coin address is rejected rather
        // than repurposed into a DGB script (which would MISDIRECT funds). The
        // accepted set is REGISTRY-SOURCED (dgb::address_acceptance → config_coin
        // SSOT) and derived from the TRUE network (mainnet/testnet/regtest) so a
        // --regtest payout address is accepted, not rejected as Foreign. Foreign
        // → empty → the existing redistribute/empty fallback below; never a
        // wrong-coin payment.
        {
            // The payout the job's coinbase was built for (the stratum server's
            // decision, JobSnapshot::payout_script), so the share commits to
            // the same script the producer did: also for a login whose primary
            // is a configured merged chain's address (Case 5), which DGB's own
            // classification below would reject. Jobs that carry no payout
            // derive it from the username as before.
            std::vector<unsigned char> payout_script;
            if (job->has_payout) {
                payout_script = job->payout_script;
            } else {
                auto amatch = core::classify_address_for_coin(
                    username, dgb::address_acceptance(is_testnet_, is_regtest_),
                    payout_script);
                if (amatch == core::AddressCoinMatch::Foreign)
                    LOG_WARNING << "[DGB-STRATUM] REJECTED foreign-coin payout address "
                                   "(user=" << username << ") — not a DGB address; "
                                   "refusing to misdirect funds";
            }
            // Node-owner fee (p2pool -f/--fee): substitute the owner's payout
            // identity for ~fee% of shares, deterministically on (prev_share,
            // extranonce1, miner_script) so this matches build_connection_coinbase
            // and verify exactly. A non-empty miner script that is substituted
            // stays non-empty (owner script), so the empty-only redistribute
            // fallback below never fires on it; an empty script is left empty
            // (effective_payout_script returns miner on empty) so --redistribute
            // is untouched. Default (fee 0) => byte-identical to before.
            in.payout_script =
                effective_payout_script(payout_script, job->prev_share_hash, extranonce1);
            // The merged scripts the job committed to (the map is ordered by
            // chain id, as the producer received them), after the node-fee rule.
            const std::vector<std::pair<uint32_t, std::vector<unsigned char>>> job_merged(
                merged_addresses.begin(), merged_addresses.end());
            in.merged_addrs = effective_merged_addrs(job_merged, payout_script, in.payout_script);
        }
        // A job with no payout is held (build_coinbase_parts), so none is
        // submitted: the --redistribute pick is the job's, made when it was
        // built (decide_job_payout), never at submit, where it would differ
        // from the payout the coinbase committed to.
        in.segwit_active   = job->segwit_active;
        // A split job's donation (the core kept decide_job_payout's with the
        // job): the share carries the donation its ref_hash committed to.
        in.donation        = job->share_donation;
        // #884: mint at the version pair frozen when this job's coinbase was built.
        in.share_version   = job->frozen_ref.share_version;
        in.desired_version = job->frozen_ref.desired_version;
        // The coinbase the miner hashed and the share fields its OP_RETURN ref
        // commits to: the mint records exactly this work (the BTC lane's
        // has_frozen path). Without them the mint rebuilt the gentx with no
        // extranonce and a submit-time timestamp, so the share never matched.
        in.actual_coinbase.assign(coinbase.begin(), coinbase.end());
        in.has_frozen                = !job->frozen_ref.ref_hash.IsNull();
        in.frozen_absheight          = job->frozen_ref.absheight;
        in.frozen_abswork            = job->frozen_ref.abswork;
        in.frozen_far_share_hash     = job->frozen_ref.far_share_hash;
        in.frozen_max_bits           = job->frozen_ref.max_bits;
        in.frozen_bits               = job->frozen_ref.bits;
        in.frozen_timestamp          = job->frozen_ref.timestamp;
        in.frozen_merged_payout_hash = job->frozen_ref.merged_payout_hash;
        // #2250: the share carries the stale_info byte its job's ref_hash
        // committed to; the solve is dead on arrival when the node's work
        // changed since the job (the DGB oracle's on_time, work.py:517: the
        // best share, the DGB block or the DOGE commitment is not the job's).
        in.stale_info = job->frozen_ref.stale_info;
        {
            dgb::mint::NewWorkState at_job;
            at_job.best_share        = job->prev_share_hash;
            at_job.prev_block_hex    = job->gbt_prevhash;
            at_job.merged_commitment = dgb::mint::merged_commitment_in(in.coinbase_bytes);
            in.solve_doa = dgb::mint::solve_is_doa(at_job, new_work_state());
        }

        uint256 share_hash;
        try {
            share_hash = try_mint_share(in);
        } catch (const std::exception& e) {
            LOG_WARNING << tag << " mint dispatch threw: " << e.what()
                        << " -- share not minted";
        }

        if (!share_hash.IsNull()) {
            LOG_INFO << tag << " ACCEPTED + MINTED user=" << username
                     << " share_hash=" << share_hash.GetHex().substr(0, 16)
                     << " job=" << job_id;
        } else {
            // PoW was valid (cleared the share target) so the miner still gets a
            // success reply; the share just earned no sharechain credit (no mint
            // fn wired, or the mint deferred/failed). try_mint_share logs the
            // reason -- never a silent drop.
            LOG_INFO << tag << " accepted (no sharechain credit) user="
                     << username << " job=" << job_id;
        }

        submit_merged_blocks();
    };

    switch (klass) {
    case dgb::coin::SubmitClass::WonBlock: {
        // pow_hash <= block_target -> a full network block. NEVER drop it.
        // The block's height: the BIP34 push of the coinbase the miner hashed
        // (the job's template's, also when the work follows digibyted's),
        // else the header chain's next.
        const auto bip34 = dgb::coin::bip34_height_of(extract_coinbase_scriptsig(coinbase));
        const uint32_t height = bip34 ? *bip34 : chain_.next_block_height();
        LOG_WARNING << "[DGB-STRATUM-BLOCK] *** BLOCK FOUND *** user=" << username
                    << " height~=" << height << " job=" << job_id;

        // Serialize the block through the dgb::coin::serialize_won_block SSOT
        // (coin/won_block_serialize.hpp).  It enforces the two invariants the
        // ALREADY-HASHED header pins and the old hand-rolled framing violated:
        //
        //   1. the body must be exactly the tx set the frozen merkle root
        //      commits to -- with NO merkle branches in the job the committed
        //      root is the bare coinbase txid, so the block is coinbase-only;
        //      appending job->tx_data anyway is a guaranteed bad-txnmrklroot;
        //   2. BIP144 witness form is emitted IFF the coinbase carries the
        //      BIP141 aa21a9ed commitment -- a witness-bearing coinbase
        //      without one is rejected (unexpected-witness), and the
        //      commitment cannot be injected here (it would change the
        //      coinbase txid and invalidate the header the miner hashed).
        //
        // Both conditions are LOGGED when they fire: they mean an upstream
        // job-build seam (branch cache / segwit_commitment_script producer)
        // is still unpopulated, and the block ships degraded-but-valid rather
        // than complete-but-rejected.
        static const std::vector<std::string> kEmptyTxData;
        const std::vector<std::string>& txs =
            job->tx_data ? *job->tx_data : kEmptyTxData;

        std::vector<std::vector<uint8_t>> other_txs;
        other_txs.reserve(txs.size());
        for (const auto& tx_hex : txs)
            other_txs.push_back(ParseHex(tx_hex));

        const dgb::coin::WonBlockAssembly asm_out = dgb::coin::serialize_won_block(
            header, coinbase, other_txs, job->segwit_active,
            /*committed_coinbase_only=*/job->merkle_branches.empty());
        const std::vector<uint8_t>& block_bytes = asm_out.bytes;

        if (asm_out.dropped_txs) {
            LOG_ERROR << "[DGB-STRATUM-BLOCK] job carried " << asm_out.dropped_txs
                      << " body tx(s) but NO merkle branches -- the frozen header"
                      << " commits to a COINBASE-ONLY block; shipping committed"
                      << " form (their fees are forfeit). Populate the branch"
                      << " cache (get_stratum_merkle_branches) to claim them.";
        }
        if (asm_out.witness_form_suppressed) {
            LOG_WARNING << "[DGB-STRATUM-BLOCK] segwit-active job but the coinbase"
                        << " carries no BIP141 commitment output -- emitting LEGACY"
                        << " (witness-form would be rejected unexpected-witness)."
                        << " Populate segwit_commitment_script at job build.";
        }

        // Won blocks are rare: dump the wire bytes so any daemon-side reject is
        // decodable offline without a second live repro.
        LOG_WARNING << "[DGB-STRATUM-BLOCK] wire: txs=" << asm_out.tx_count
                    << " witness_form=" << (asm_out.witness_form ? 1 : 0)
                    << " merkle_root=" << merkle_root.GetHex()
                    << " coinbase_txid=" << coinbase_txid.GetHex()
                    << " branches=" << job->merkle_branches.size()
                    << " block=" << HexStr(Span<const uint8_t>(block_bytes.data(),
                                                               block_bytes.size()));

        // Dual-path broadcaster (#82): submit_block_fn_ relays via P2P (primary)
        // and falls back to the submitblock RPC; true iff it reached >=1 sink. A
        // won block reaching NEITHER is a lost subsidy -- scream, never drop.
        bool reached_network = false;
        if (submit_block_fn_) {
            try {
                reached_network = submit_block_fn_(block_bytes, height);
            } catch (const std::exception& e) {
                LOG_ERROR << "[DGB-STRATUM-BLOCK] submit_block_fn threw: " << e.what();
            }
            if (!reached_network) {
                dgb::coin::won_block_lost_count().fetch_add(1, std::memory_order_relaxed);
                LOG_ERROR << "[DGB-STRATUM-BLOCK] WON BLOCK height=" << height
                          << " reached NEITHER P2P relay NOR submitblock RPC -- "
                          << "lost subsidy!";
            }
        } else {
            dgb::coin::won_block_lost_count().fetch_add(1, std::memory_order_relaxed);
            LOG_ERROR << "[DGB-STRATUM-BLOCK] no submit_block_fn wired -- WON BLOCK"
                      << " height=" << height << " not broadcast -- lost subsidy!";
        }

        // #887: the won block is a SHARE too. The dispatch above has already
        // happened, so nothing here can delay, gate or endanger the block
        // submit -- the mint is strictly downstream of it.
        if (built_here) {
            mint_solved_share(/*won_block=*/true);
        } else {
            LOG_WARNING << "[DGB-STRATUM] won block dispatched; its job carries no frozen ref, so no share"
                           " is minted: user=" << username << " job=" << job_id;
            submit_merged_blocks();
        }

        bump_accepted();
        return nlohmann::json(true);
    }

    case dgb::coin::SubmitClass::ShareAccept: {
        // share_target >= pow_hash > block_target -> meets sharechain difficulty
        // but not the full block.
        if (!built_here) {
            LOG_WARNING << "[DGB-STRATUM] submit reject (job carries no frozen ref): user=" << username
                        << " job=" << job_id;
            return reject(21, "Job not found");
        }
        mint_solved_share(/*won_block=*/false);

        bump_accepted();
        return nlohmann::json(true);
    }

    case dgb::coin::SubmitClass::Reject:
    default:
        return reject(23, "Low difficulty share");
    }
}

void DGBWorkSource::check_merged_mining(const std::vector<uint8_t>& header,
                                        const std::vector<uint8_t>& coinbase,
                                        const std::vector<std::string>& merkle_branches,
                                        const dgb::coin::u256& pow_hash)
{
    if (!merged_submit_fn_)
        return;
    try {
        std::string parent_header_hex =
            HexStr(Span<const uint8_t>(header.data(), 80));
        std::string parent_coinbase_hex =
            HexStr(Span<const uint8_t>(coinbase.data(), coinbase.size()));
        // dgb::coin::u256 -> core uint256: both hold a 32-byte
        // little-endian image; serialize pow_hash's limbs LE and read
        // them back through uint256's LE-vector ctor. The scrypt PoW hash
        // IS the parent block hash the aux-target gate compares.
        std::vector<unsigned char> ph_le(32, 0);
        for (int i = 0; i < 4; ++i)
            for (int j = 0; j < 8; ++j)
                ph_le[i * 8 + j] =
                    static_cast<unsigned char>((pow_hash.limb[i] >> (8 * j)) & 0xff);
        uint256 parent_hash(ph_le);
        merged_submit_fn_(parent_header_hex, parent_coinbase_hex, merkle_branches, parent_hash);
    } catch (const std::exception& e) {
        LOG_WARNING << "[DGB-MM] try_submit_merged_blocks threw: " << e.what();
    } catch (...) {
        LOG_WARNING << "[DGB-MM] try_submit_merged_blocks threw (non-std)";
    }
}

double DGBWorkSource::merged_check_difficulty() const
{
    return mm_manager_ && mm_manager_->has_chains() ? mm_manager_->check_difficulty() : 0.0;
}

// core::StratumSession calls this for an accepted submission that is neither
// a pool share nor a block, at or above merged_check_difficulty(). It runs
// mining_submit's merged submit on mining_submit's header, coinbase and
// scrypt (the gate's digest when it is of these 80 bytes); it mints no share
// and sends no DGB block.
void DGBWorkSource::check_merged_submission(const std::string& /*username*/,
                                            const std::string& extranonce1,
                                            const std::string& extranonce2,
                                            const std::string& ntime,
                                            const std::string& nonce,
                                            const core::stratum::JobSnapshot* job)
{
    if (!job || extranonce1.empty() || !mm_manager_ || !mm_manager_->has_chains())
        return;
    const SubmitHeader built = build_submit_header(*job, extranonce1, extranonce2, ntime, nonce);
    if (built.header.size() != 80)
        return;
    check_merged_mining(built.header, built.coinbase, job->merkle_branches, built.pow_hash);
}

double DGBWorkSource::compute_share_difficulty(
    const std::string& coinb1, const std::string& coinb2,
    const std::string& extranonce1, const std::string& extranonce2,
    const std::string& ntime, const std::string& nonce,
    uint32_t version, const std::string& prevhash_hex,
    const std::string& nbits_hex,
    const std::vector<std::string>& merkle_branches) const
{
    core::stratum::SharePow unused;
    return DGBWorkSource::compute_share_difficulty_pow(coinb1, coinb2, extranonce1, extranonce2,
                                                       ntime, nonce, version, prevhash_hex,
                                                       nbits_hex, merkle_branches, unused);
}

/*static*/
uint64_t DGBWorkSource::header_scrypt_count()
{
    return s_header_scrypt_count.load(std::memory_order_relaxed);
}

double DGBWorkSource::compute_share_difficulty_pow(
    const std::string& coinb1, const std::string& coinb2,
    const std::string& extranonce1, const std::string& extranonce2,
    const std::string& ntime, const std::string& nonce,
    uint32_t version, const std::string& prevhash_hex,
    const std::string& nbits_hex,
    const std::vector<std::string>& merkle_branches,
    core::stratum::SharePow& pow) const
{
    // Stage 4b/4c LIVE: reconstruct the 80-byte header EXACTLY as mining_submit
    // does (coinb1||en1||en2||coinb2 -> sha256d txid -> ascend merkle branches ->
    // header), run the DGB-Scrypt digest (scrypt_1024_1_1_256, the sole algo V36
    // validates), and return the achieved difficulty in the SAME unit the coin-
    // agnostic StratumServer vardiff/pool gate uses (chain::target_to_difficulty,
    // diff-1 == 0x1d00ffff). A malformed reconstruct (bad hex -> header != 80B)
    // returns the documented 0.0 not-scored sentinel, which the gate treats as a
    // hard reject -- so no garbage difficulty leaks into the rate monitor.

    // 1. coinbase = coinb1 || extranonce1 || extranonce2 || coinb2
    auto coinb1_bytes = ParseHex(coinb1);
    auto en1_bytes    = ParseHex(extranonce1);
    auto en2_bytes    = ParseHex(extranonce2);
    auto coinb2_bytes = ParseHex(coinb2);

    std::vector<uint8_t> coinbase;
    coinbase.reserve(coinb1_bytes.size() + en1_bytes.size()
                     + en2_bytes.size() + coinb2_bytes.size());
    coinbase.insert(coinbase.end(), coinb1_bytes.begin(), coinb1_bytes.end());
    coinbase.insert(coinbase.end(), en1_bytes.begin(),    en1_bytes.end());
    coinbase.insert(coinbase.end(), en2_bytes.begin(),    en2_bytes.end());
    coinbase.insert(coinbase.end(), coinb2_bytes.begin(), coinb2_bytes.end());

    // 2. coinbase_txid = sha256d(coinbase) (non-witness txid for the merkle root)
    uint256 coinbase_txid = Hash(
        std::span<const uint8_t>(coinbase.data(), coinbase.size()));

    // 3. merkle_root = ascend the frozen stratum merkle branches (LE-internal).
    uint256 merkle_root = coinbase_txid;
    for (const auto& branch_hex : merkle_branches) {
        uint256 b;
        auto bb = ParseHex(branch_hex);
        if (bb.size() == 32) std::memcpy(b.begin(), bb.data(), 32);
        merkle_root = merkle_pair(merkle_root, b);
    }

    // 4. header = version(LE) || prev(LE) || merkle_root || ntime(LE)
    //             || nbits(LE) || nonce(LE); prevhash arrives BE-display, so
    //    reverse to internal byte order (mirrors mining_submit byte-for-byte).
    auto prevhash_be = ParseHex(prevhash_hex);
    std::vector<uint8_t> prevhash_le(prevhash_be.rbegin(), prevhash_be.rend());

    std::vector<uint8_t> header;
    header.reserve(80);
    push_u32_le(header, version);
    header.insert(header.end(), prevhash_le.begin(), prevhash_le.end());
    header.insert(header.end(), merkle_root.data(), merkle_root.data() + 32);
    push_u32_le(header, parse_be_hex_u32(ntime));
    push_u32_le(header, parse_be_hex_u32(nbits_hex));   // share target bits
    push_u32_le(header, parse_be_hex_u32(nonce));

    if (header.size() != 80)
        return 0.0;  // malformed reconstruct -> not-scored sentinel (hard reject).

    // 5. DGB-Scrypt PoW digest, then difficulty relative to diff-1. Bridge the
    //    coin-space u256 into core uint256 via the u256_be_display_hex SSOT so
    //    the number is unit-identical to required_difficulty / pool_difficulty
    //    (both computed through chain::target_to_difficulty on the core side).
    //    `pow` takes the header and the raw digest for mining_submit.
    s_header_scrypt_count.fetch_add(1, std::memory_order_relaxed);
    dgb::coin::u256 pow_hash = dgb::coin::scrypt_pow_hash(header.data(), pow.digest.data());
    std::copy(header.begin(), header.end(), pow.header.begin());
    pow.valid = true;
    uint256 pow_core;
    pow_core.SetHex(dgb::coin::u256_be_display_hex(pow_hash));
    return chain::target_to_difficulty(pow_core);
}

// ─────────────────────────────────────────────────────────────────────────────
// DGB-specific control surface
// ─────────────────────────────────────────────────────────────────────────────

void DGBWorkSource::set_best_share_hash_fn(std::function<uint256()> fn)
{
    std::lock_guard<std::mutex> lk(best_share_mutex_);
    best_share_hash_fn_ = std::move(fn);
}

void DGBWorkSource::set_mint_share_fn(MintShareFn fn)
{
    std::lock_guard<std::mutex> lk(mint_share_mutex_);
    mint_share_fn_ = std::move(fn);
}

void DGBWorkSource::set_fallback_payout_fn(FallbackPayoutFn fn)
{
    std::lock_guard<std::mutex> lk(fallback_payout_mutex_);
    fallback_payout_fn_ = std::move(fn);
}

void DGBWorkSource::set_pplns_inputs_fn(PplnsInputsFn fn)
{
    std::lock_guard<std::mutex> lk(pplns_inputs_mutex_);
    pplns_inputs_fn_ = std::move(fn);
}

void DGBWorkSource::set_gbt_tip_fn(GbtTipFn fn)
{
    std::lock_guard<std::mutex> lk(gbt_tip_mutex_);
    gbt_tip_fn_ = std::move(fn);
    gbt_tip_cache_.reset();     // drop any stale cache when the seam is (re)bound
    gbt_tip_cache_time_ = 0;
    gbt_tip_fail_time_ = 0;
}

void DGBWorkSource::attach_parsed(GbtTip& tip)
{
    if (!tip.parsed)
        tip.parsed = dgb::coin::parse_template_body(tip.transactions);
}

void DGBWorkSource::publish_gbt(const GbtTip& tip)
{
    // Parsed here, on the publisher's thread, once per template.
    GbtTip copy = tip;
    attach_parsed(copy);
    auto v = std::make_shared<const GbtTip>(std::move(copy));
    bool bump = false;
    {
        std::lock_guard<std::mutex> lk(gbt_tip_mutex_);
        const int64_t now = gbt_clock_ ? gbt_clock_() : static_cast<int64_t>(std::time(nullptr));
        // The work moves with digibyted's template: another block (prevhash,
        // height, bits) at once; another body (the transaction set or the
        // coinbasevalue: fees) at most once per kGbtTxRefreshSec.
        const auto& old = published_gbt_;
        const auto same_txs = [](const GbtTip& a, const GbtTip& b) {
            if (!a.parsed || !b.parsed || a.parsed->txs.size() != b.parsed->txs.size())
                return a.parsed == b.parsed;
            for (std::size_t i = 0; i < a.parsed->txs.size(); ++i)
                if (a.parsed->txs[i].txid != b.parsed->txs[i].txid)
                    return false;
            return true;
        };
        if (!old || lower_hex(old->previousblockhash) != lower_hex(v->previousblockhash) || old->height != v->height
            || old->bits != v->bits) {
            bump = true;
            last_tx_bump_ = now;   // the new block's body counts as refreshed
        } else if ((!same_txs(*old, *v) || old->coinbasevalue != v->coinbasevalue)
                   && now - last_tx_bump_ >= kGbtTxRefreshSec) {
            bump = true;
            last_tx_bump_ = now;
        }
        published_gbt_time_ = now;
        published_gbt_ = std::move(v);
    }
    if (bump)
        bump_work_generation();
}

int64_t DGBWorkSource::gbt_now() const
{
    std::lock_guard<std::mutex> lk(gbt_tip_mutex_);
    return gbt_clock_ ? gbt_clock_() : static_cast<int64_t>(std::time(nullptr));
}

std::shared_ptr<const DGBWorkSource::GbtTip>
DGBWorkSource::gbt_overrides_embedded(const std::string& prevhash, uint32_t height) const
{
    auto pub = fresh_published_gbt();
    if (pub && pub->height == 0)
        pub = nullptr;   // a template with no height is no second view
    // Another parent. The same parent at another height is not one: the
    // template takes digibyted's height at once (get_current_work_template).
    const bool other_block = pub && lower_hex(pub->previousblockhash) != lower_hex(prevhash);
    if (!other_block) {
        // Agrees, or no fresh template (no second view to go by).
        {
            std::lock_guard<std::mutex> lk(cross_mutex_);
            disagree_since_ = 0;
            disagree_prev_.clear();
        }
        set_cross_state(pub ? kCrossAgree : kCrossNoTemplate, pub.get(), prevhash, height, 0);
        return nullptr;
    }
    // The wait runs per digibyted prevhash: another one starts it again.
    const int64_t now = gbt_now();
    int64_t since = 0;
    bool height_offset = false;
    {
        std::lock_guard<std::mutex> lk(cross_mutex_);
        const std::string theirs = lower_hex(pub->previousblockhash);
        if (disagree_since_ == 0 || disagree_prev_ != theirs) {
            disagree_since_ = now;
            disagree_prev_ = theirs;
        }
        since = disagree_since_;
        height_offset = height_mismatch_active_;
    }
    if (now - since < kGbtDisagreeSec)
        return nullptr;   // a block reaching one of them first: no change yet
    // Which side is behind. digibyted's prevhash a retained header below
    // the chain's tip (the tip is at height - 1): digibyted is behind,
    // whatever height it gives.
    bool known_below_tip = false;
    if (const auto ph = dgb::coin::u256_from_be_display_hex(pub->previousblockhash))
        if (const auto idx = chain_.find_index(*ph))
            known_below_tip = static_cast<uint64_t>(chain_.base_height()) + *idx + 1 < height;
    // While the block heights disagree (the same parent at another height,
    // not yet seen agreeing), height is no evidence: only a prevhash below
    // the tip decides (digibyted behind), else the chain's tip is kept.
    int state;
    if (known_below_tip || (!height_offset && pub->height < height))
        state = kCrossDigibytedBehind;
    else if (height_offset)
        state = kCrossHeightsDisagree;
    else if (pub->height > height)
        state = kCrossEmbeddedBehind;
    else
        state = kCrossCompeting;
    set_cross_state(state, pub.get(), prevhash, height, now - since);
    return state == kCrossEmbeddedBehind || state == kCrossCompeting ? pub : nullptr;
}

void DGBWorkSource::set_cross_state(int state, const GbtTip* pub, const std::string& prevhash, uint32_t height,
                                    int64_t for_sec) const
{
    const int was = gbt_cross_state_.exchange(state);
    if (was == state)
        return;
    const bool was_disagreeing = was == kCrossEmbeddedBehind || was == kCrossDigibytedBehind || was == kCrossCompeting;
    const auto views = [&]() {
        std::ostringstream o;
        o << "digibyted prev " << pub->previousblockhash << " height " << pub->height << ", header chain prev "
          << prevhash << " height " << height << ", for " << for_sec << " s";
        return o.str();
    };
    switch (state) {
    case kCrossAgree:
        if (was_disagreeing)
            LOG_INFO << "[DGB-STRATUM] digibyted's template agrees with the header chain again";
        break;
    case kCrossNoTemplate:
        if (was_disagreeing)
            LOG_INFO << "[DGB-STRATUM] no fresh digibyted template: serving the header chain's tip";
        break;
    case kCrossEmbeddedBehind:
        LOG_WARNING << "[DGB-STRATUM] embedded behind digibyted (" << views() << "): serving digibyted's template";
        break;
    case kCrossDigibytedBehind:
        LOG_WARNING << "[DGB-STRATUM] digibyted behind (" << views() << "): serving the header chain's tip";
        break;
    case kCrossCompeting:
        LOG_WARNING << "[DGB-STRATUM] competing tips at height " << height << " (" << views()
                    << "): serving digibyted's template (its node validates fully)";
        break;
    case kCrossHeightsDisagree:
        LOG_WARNING << "[DGB-STRATUM] digibyted's template is for another parent while the block heights disagree ("
                    << views() << "): serving the header chain's tip";
        break;
    default:
        break;
    }
}

void DGBWorkSource::note_bits(uint32_t height, const std::string& embedded, const std::string* digibyted) const
{
    std::lock_guard<std::mutex> lk(cross_mutex_);
    if (!digibyted) {
        if (bits_mismatch_active_)
            LOG_INFO << "[DGB-STRATUM] the header chain's bits agree with digibyted's again (height " << height << ")";
        bits_mismatch_active_ = false;
        return;
    }
    // One count per block served with digibyted's other bits.
    if (!bits_mismatch_active_ || cross_stats_.last_mismatch_height != height) {
        ++cross_stats_.bits_mismatches;
        cross_stats_.last_mismatch_height = height;
        cross_stats_.last_embedded_bits = embedded;
        cross_stats_.last_digibyted_bits = *digibyted;
    }
    if (!bits_mismatch_active_)
        ++cross_stats_.bits_mismatch_episodes;
    if (!bits_mismatch_active_)
        LOG_ERROR << "[DGB-STRATUM] DIFFICULTY MISMATCH at height " << height << ": the header chain's bits "
                  << embedded << ", digibyted's " << *digibyted
                  << " for the same block: serving digibyted's. This node's DGB difficulty calculation is"
                     " wrong for this algo/height.";
    bits_mismatch_active_ = true;
}

void DGBWorkSource::note_height(const std::string& parent, uint32_t embedded, const uint32_t* digibyted) const
{
    std::lock_guard<std::mutex> lk(cross_mutex_);
    if (!digibyted) {
        if (height_mismatch_active_)
            LOG_INFO << "[DGB-STRATUM] the header chain's next height agrees with digibyted's again (" << embedded
                     << " at parent " << parent << ")";
        height_mismatch_active_ = false;
        return;
    }
    // One count per parent (and digibyted height) served at digibyted's height.
    const bool fresh = !height_mismatch_active_ || cross_stats_.last_height_parent != parent
        || cross_stats_.last_height_digibyted != *digibyted;
    if (fresh) {
        ++cross_stats_.height_mismatches;
        cross_stats_.last_height_parent = parent;
        cross_stats_.last_height_embedded = embedded;
        cross_stats_.last_height_digibyted = *digibyted;
    }
    if (!height_mismatch_active_) {
        ++cross_stats_.height_mismatch_episodes;
        LOG_ERROR << "[DGB-STRATUM] HEIGHT MISMATCH at parent " << parent << ": header chain next " << embedded
                  << ", digibyted " << *digibyted << ": serving digibyted's height";
    }
    height_mismatch_active_ = true;
}

DGBWorkSource::GbtCrossStats DGBWorkSource::gbt_cross_stats() const
{
    GbtCrossStats s;
    {
        std::lock_guard<std::mutex> lk(cross_mutex_);
        s = cross_stats_;
    }
    switch (gbt_cross_state_.load()) {
    case kCrossNoTemplate:      s.state = "no_template"; break;
    case kCrossEmbeddedBehind:  s.state = "embedded_behind"; break;
    case kCrossDigibytedBehind: s.state = "digibyted_behind"; break;
    case kCrossCompeting:       s.state = "competing_tips"; break;
    case kCrossHeightsDisagree: s.state = "heights_disagree"; break;
    default:                    s.state = "agree"; break;
    }
    return s;
}

std::shared_ptr<const DGBWorkSource::GbtTip> DGBWorkSource::fresh_published_gbt() const
{
    std::lock_guard<std::mutex> lk(gbt_tip_mutex_);
    if (!published_gbt_)
        return nullptr;
    const int64_t now = gbt_clock_ ? gbt_clock_() : static_cast<int64_t>(std::time(nullptr));
    if (now - published_gbt_time_ > kGbtBodyFreshSec)
        return nullptr;
    return published_gbt_;
}

std::shared_ptr<const DGBWorkSource::GbtTip> DGBWorkSource::resolve_gbt_tip_fallback() const
{
    // A bound GBT poller: its published value only (never a request here),
    // shared, not copied.
    if (gbt_poller_bound_.load())
        return fresh_published_gbt();
    // Copy the seam + serve a fresh-enough cache under the lock; run the blocking
    // RPC round-trip OUTSIDE the lock (single io_context thread today, but never
    // hold a lock across network IO). TTL-bound so per-heartbeat template/prevhash
    // polls do not each trigger a getblocktemplate round-trip.
    GbtTipFn fn;
    std::function<int64_t()> clock;
    {
        std::lock_guard<std::mutex> lk(gbt_tip_mutex_);
        clock = gbt_clock_;
    }
    auto now_sec = [&clock]() { return clock ? clock() : static_cast<int64_t>(std::time(nullptr)); };
    const int64_t now = now_sec();
    {
        std::lock_guard<std::mutex> lk(gbt_tip_mutex_);
        if (gbt_tip_cache_ && (now - gbt_tip_cache_time_) < GBT_TIP_TTL_SECONDS)
            return gbt_tip_cache_;
        // A failure is cached as long: while digibyted
        // fails, each session's 1 s template retry would otherwise run its own
        // blocking getblocktemplate on the IO thread.
        if (gbt_tip_fail_time_ != 0 && (now - gbt_tip_fail_time_) < GBT_TIP_TTL_SECONDS)
            return nullptr;
        fn = gbt_tip_fn_;  // copy so a concurrent set_gbt_tip_fn() cannot tear it out
    }
    if (!fn)
        return nullptr;   // unbound (no digibyted creds armed) -> truthful absence

    std::optional<GbtTip> got = fn();   // blocking getblocktemplate; nullopt on RPC failure
    // Stamped when the call returns: an RPC to an
    // unreachable host can block ~2 min, longer than the TTL, and a stamp
    // from before the call would have expired already.
    const int64_t done = now_sec();
    std::shared_ptr<const GbtTip> tip;
    if (got) {
        attach_parsed(*got);   // one parse per cached template, outside the lock
        tip = std::make_shared<const GbtTip>(std::move(*got));
    }
    {
        std::lock_guard<std::mutex> lk(gbt_tip_mutex_);
        if (tip) {
            gbt_tip_cache_      = tip;
            gbt_tip_cache_time_ = done;
            gbt_tip_fail_time_  = 0;
        } else {
            gbt_tip_fail_time_  = done;
        }
    }
    return tip;
}

// ─────────────────────────────────────────────────────────────────────────────
// The job body from the embedded mempool.
// ─────────────────────────────────────────────────────────────────────────────

namespace {

// True at most once a minute per `last`.
bool once_a_minute(std::atomic<int64_t>& last)
{
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    int64_t was = last.load();
    return now - was >= 60 && last.compare_exchange_strong(was, now);
}

// The room a mempool body is selected for: DigiByte's block limits beside a
// coinbase of python's estimate (Share.gentx_weight, 200,000 WU) whose legacy
// sigop cost is that of PPLNS_MAX_OUTPUTS P2PKH payouts and a P2PKH donation
// (4 each). A job whose coinbase takes more keeps a shorter prefix
// (fitting_prefix) and claims the fees of that prefix only.
dgb::coin::BlockRoom mempool_body_room()
{
    return dgb::coin::block_room(dgb::coin::kGentxWeightEstimate,
                                 4 * (static_cast<uint64_t>(dgb::coin::PPLNS_MAX_OUTPUTS) + 1));
}

// The body as GBT transactions[] ({data, txid, hash, fee, sigops, weight}).
nlohmann::json body_transactions_json(const dgb::coin::TemplateBody& b)
{
    nlohmann::json a = nlohmann::json::array();
    for (std::size_t i = 0; i < b.txs.size(); ++i) {
        const dgb::coin::JobTx& t = b.txs[i];
        nlohmann::json e = {{"data", b.hex && i < b.hex->size() ? (*b.hex)[i] : std::string()},
                            {"txid", t.txid.GetHex()},
                            {"hash", t.wtxid.GetHex()},
                            {"sigops", t.sigops},
                            {"weight", dgb::coin::tx_weight(t)}};
        if (t.fee)
            e["fee"] = *t.fee;
        a.push_back(std::move(e));
    }
    return a;
}

// The txs a template for `v`'s block takes from `v`; none: no body.
const std::vector<dgb::coin::JobTx>* served_txs(const DGBWorkSource::MempoolBodyView& v)
{
    return v.reason.empty() && v.body && !v.body->txs.empty() ? &v.body->txs : nullptr;
}

// A template for `now`'s block takes the same txs and fees from `now` as it
// took from `old` (none from a body for another block).
bool serves_same(const DGBWorkSource::MempoolBodyView* old, const DGBWorkSource::MempoolBodyView& now)
{
    const auto* a = old && old->prev == now.prev && old->height == now.height ? served_txs(*old) : nullptr;
    const auto* b = served_txs(now);
    if (!a || !b)
        return a == b;
    if (old->view_best != now.view_best || old->total_fees != now.total_fees || a->size() != b->size())
        return false;
    for (std::size_t i = 0; i < a->size(); ++i)
        if ((*a)[i].txid != (*b)[i].txid)
            return false;
    return true;
}

} // namespace

void DGBWorkSource::set_view_tip_fn(ViewTipFn fn)
{
    std::lock_guard<std::mutex> lk(mempool_body_mutex_);
    view_tip_fn_ = std::move(fn);
}

void DGBWorkSource::set_mempool_coin_lookup(dgb::coin::MempoolCoinLookup fn)
{
    std::lock_guard<std::mutex> lk(mempool_body_mutex_);
    mempool_coin_lookup_ = std::move(fn);
}

void DGBWorkSource::set_mempool_tx_eligible(dgb::coin::MempoolTxEligibleFn fn)
{
    std::lock_guard<std::mutex> lk(mempool_body_mutex_);
    mempool_tx_eligible_ = std::move(fn);
}

std::optional<DGBWorkSource::MempoolBodyTip> DGBWorkSource::mempool_body_tip() const
{
    const auto th = chain_.tip_hash();
    const auto tip_h = chain_.tip_height();
    if (!th || !tip_h)
        return std::nullopt;
    MempoolBodyTip t;
    t.prev = lower_hex(u256_be_display_hex(*th));
    t.height = *tip_h + 1;
    t.mtp = chain_.median_time_past();
    return t;
}

bool DGBWorkSource::build_mempool_body(const MempoolBodyTip& tip)
{
    if (!serve_mempool_txs_.load())
        return false;
    std::lock_guard<std::mutex> build_lk(mempool_build_mutex_);
    ViewTipFn tip_fn;
    dgb::coin::MempoolCoinLookup lookup;
    dgb::coin::MempoolTxEligibleFn eligible;
    {
        std::lock_guard<std::mutex> lk(mempool_body_mutex_);
        tip_fn = view_tip_fn_;
        lookup = mempool_coin_lookup_;
        eligible = mempool_tx_eligible_;
    }
    if (!tip_fn || !lookup || tip.height == 0)
        return false;

    MempoolBodyView v;
    v.prev = lower_hex(tip.prev);
    v.height = tip.height;
    const std::pair<uint256, uint32_t> view = tip_fn();
    v.view_best = view.first;
    if (lower_hex(view.first.GetHex()) != v.prev || view.second + 1 != v.height) {
        // The view is not at the header chain's tip (its best block is not
        // the tip, or its height is not the tip's): no selection.
        mb_view_not_at_tip_.fetch_add(1, std::memory_order_relaxed);
        v.reason = "view-not-at-tip";
    } else {
        dgb::coin::MempoolBodyParams p;
        p.height = v.height;
        p.tip_mtp = tip.mtp;
        p.room = mempool_body_room();
        p.allow_witness = mempool_allow_witness_.load();
        // No hook: every tx refused.
        p.tx_eligible = eligible ? eligible : dgb::coin::announce_quorum_unwired();
        dgb::coin::MempoolBody mb =
            dgb::coin::select_mempool_body(mempool_.snapshot_entries(p.min_feerate_sat_per_kvb), lookup, p);
        mb_builds_.fetch_add(1, std::memory_order_relaxed);
        // The view moved during the selection: not published (the next
        // build is for its new best block).
        if (tip_fn() != view)
            return false;
        v.total_fees = mb.total_fees;
        v.quorum_refused = mb.quorum_refused;
        v.excluded = mb.excluded.size();
        v.transactions = body_transactions_json(mb.body);
        v.body = std::make_shared<const dgb::coin::TemplateBody>(std::move(mb.body));
        if (v.quorum_refused > 0) {
            static std::atomic<int64_t> s_last_quorum_log{0};
            if (once_a_minute(s_last_quorum_log))
                LOG_INFO << "[DGB-STRATUM] mempool body: " << v.quorum_refused
                         << " txs refused by the announce quorum (helper not wired)";
        }
    }
    return publish_mempool_body(std::move(v));
}

bool DGBWorkSource::publish_mempool_body(MempoolBodyView v)
{
    if (!v.body) {
        auto empty = std::make_shared<dgb::coin::TemplateBody>();
        empty->hex = std::make_shared<std::vector<std::string>>();
        v.body = std::move(empty);
    }
    auto pub = std::make_shared<const MempoolBodyView>(std::move(v));
    bool moved = false;
    {
        std::lock_guard<std::mutex> lk(mempool_body_mutex_);
        moved = !serves_same(published_mempool_body_.get(), *pub);
        published_mempool_body_ = std::move(pub);
    }
    if (moved) {
        mb_published_.fetch_add(1, std::memory_order_relaxed);
        bump_work_generation();
    }
    return moved;
}

std::shared_ptr<const DGBWorkSource::MempoolBodyView> DGBWorkSource::published_mempool_body() const
{
    std::lock_guard<std::mutex> lk(mempool_body_mutex_);
    return published_mempool_body_;
}

DGBWorkSource::MempoolBodyCounters DGBWorkSource::mempool_body_counters() const
{
    MempoolBodyCounters c;
    c.builds = mb_builds_.load();
    c.published = mb_published_.load();
    c.view_not_at_tip = mb_view_not_at_tip_.load();
    c.fees_unknown = mb_fees_unknown_.load();
    return c;
}

std::shared_ptr<const DGBWorkSource::MempoolBodyView> DGBWorkSource::mempool_body_for(
    const std::string& prev, uint32_t height, std::shared_ptr<const MempoolBodyView>* matched) const
{
    std::shared_ptr<const MempoolBodyView> pub;
    ViewTipFn tip_fn;
    {
        std::lock_guard<std::mutex> lk(mempool_body_mutex_);
        pub = published_mempool_body_;
        tip_fn = view_tip_fn_;
    }
    // A body for this block: the template's prevhash and height.
    if (!pub || !pub->body || pub->prev != lower_hex(prev) || pub->height != height)
        return nullptr;
    if (matched)
        *matched = pub;
    if (!serve_mempool_txs_.load())
        return nullptr;
    if (!pub->reason.empty() || pub->body->txs.empty())
        return nullptr;
    // The view at the template's tip: its best block is the template's
    // prevhash, its height one below the template's, and it is the view the
    // body was priced against.
    const std::pair<uint256, uint32_t> view = tip_fn ? tip_fn() : std::pair<uint256, uint32_t>{};
    if (!tip_fn || lower_hex(view.first.GetHex()) != pub->prev || view.second + 1 != height
        || view.first != pub->view_best) {
        mb_view_not_at_tip_.fetch_add(1, std::memory_order_relaxed);
        static std::atomic<int64_t> s_last_view_log{0};
        if (once_a_minute(s_last_view_log))
            LOG_INFO << "[DGB-STRATUM] mempool body for height " << height
                     << " not served: the UTXO view is not at the tip (view-not-at-tip)";
        return nullptr;
    }
    // Every transaction carries its fee.
    if (!dgb::coin::body_fees_all_known(*pub->body)) {
        mb_fees_unknown_.fetch_add(1, std::memory_order_relaxed);
        static std::atomic<int64_t> s_last_fee_log{0};
        if (once_a_minute(s_last_fee_log))
            LOG_ERROR << "[DGB-STRATUM] mempool body for height " << height
                      << " holds a transaction without a known fee (fee-unknown): dropped, coinbase-only";
        return nullptr;
    }
    return pub;
}

uint256 DGBWorkSource::try_mint_share(const MintShareInputs& in) const
{
    MintShareFn fn;
    {
        std::lock_guard<std::mutex> lk(mint_share_mutex_);
        fn = mint_share_fn_;  // copy so a concurrent set cannot tear it out mid-call
    }
    if (!fn) {
        LOG_WARNING << "[DGB-STRATUM] share met share-target but no mint callback "
                       "wired -- share NOT recorded (set_mint_share_fn unbound). "
                       "No silent drop: logged.";
        return uint256{};
    }
    return fn(in);
}

}  // namespace dgb::stratum