// SPDX-License-Identifier: AGPL-3.0-or-later
// btc::stratum::BTCWorkSource — Stage 4a skeleton.
//
// All IWorkSource methods are stubbed to safe defaults. Subsequent
// sub-stages flesh them out:
//   Stage 4b: read-only getters (config, prevhash, generation, workers)
//   Stage 4c: work generation (template, merkle branches, coinbase)
//   Stage 4d: mining_submit hot path (PoW classify + B5 dispatch)
//
// The skeleton is intentionally non-functional but compiles, instantiates,
// and lets us validate the wiring in main_btc.cpp end-to-end before
// implementing the substantive logic.

#include <impl/btc/stratum/work_source.hpp>
#include <impl/btc/stratum/tx_data_memo.hpp>   // H5 tx_data memo seam (work_source.cpp:634 churn fix)
#include <impl/btc/stratum/finder_fee.hpp>  // D2 v35_finder_fee_split integer-exact SSOT
#include <impl/btc/stratum/bip34_height.hpp> // BIP34 height push (OP_0/OP_1..OP_16 small heights)
#include <impl/btc/stratum/job_block_fit.hpp> // the job's block weight / sigop fit, the nonce slot
#include <impl/btc/stratum/job_merkle_check.hpp> // the merkle checks over a job's own leaves
#include <memory>

#include <impl/btc/coin/header_chain.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <impl/btc/config_coin.hpp>             // btc::address_acceptance (#961 registry-sourced payout check)
#include <impl/btc/v35_address.hpp>             // v35_share_address_for_script (the V35 login refusal)
#include <impl/btc/v35_payouts.hpp>             // V35_MAX_DESTS (a cut V35 list)
#include <impl/btc/coin/template_builder.hpp>  // build_template + merkle_hash_pair
#include <impl/btc/coin/sigops.hpp>            // the job block-fit check (sigop cost)
#include <core/coin/sigop_cost.hpp>
#include <impl/btc/coin/transaction.hpp>
#include <c2pool/merged/merged_mining.hpp>   // MergedMiningManager::has_chain (PR-2a)
#include <impl/btc/share_types.hpp>          // btc::MergedCoinbaseEntry, BaseScript (frozen aux blob)
#include <impl/btc/coin/merged_backend.hpp>   // btc::is_parent_key_derivation (the P2SH NMC login warning)
#include <core/pack.hpp>                     // PackStream (frozen merged coinbase serialization)

#include <core/address_utils.hpp>               // address_to_script (for share write path)
#include <core/donation.hpp>                    // DONATION_SCRIPT (a V35 job's donation)
#include <core/hash.hpp>
#include <core/log.hpp>
#include <core/target_utils.hpp>                // chain::target_to_difficulty
#include <btclibs/util/strencodings.h>          // HexStr, ParseHex

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <limits>
#include <utility>

namespace {

// True at most once per `interval_s` for one log line (`at`: the
// steady-clock second it last returned true, INT64_MIN for never).
bool log_due(std::atomic<int64_t>& at, int64_t interval_s)
{
    const int64_t now = std::chrono::duration_cast<std::chrono::seconds>(
                            std::chrono::steady_clock::now().time_since_epoch()).count();
    int64_t last = at.load(std::memory_order_relaxed);
    if (last != std::numeric_limits<int64_t>::min() && now - last < interval_s)
        return false;
    return at.compare_exchange_strong(last, now, std::memory_order_relaxed);
}

constexpr int64_t kRefusalLogIntervalSec = 60;

// The payouts a V36 coinbase carries at most: the V36 rebuild keeps the 4000
// largest (generate_share_transaction MAX_OUTPUTS, p2pool [-4000:]).
constexpr size_t kV36MaxPayouts = 4000;

// ── Byte-stream helpers used by coinbase + header construction ──────────────
// All encodings are little-endian (Bitcoin wire format). Push helpers append
// to a std::vector<uint8_t> for incremental building; the result becomes the
// raw serialized form ready for HexStr() conversion.

inline void push_u32_le(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>(x       & 0xff));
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

// Parse a BE hex string into a uint32_t. Stratum sends ntime/nonce/version
// as 8-char BE hex; sscanf(%x) is enough.
inline uint32_t parse_be_hex_u32(const std::string& s) {
    uint32_t v = 0;
    std::sscanf(s.c_str(), "%x", &v);
    return v;
}

// BIP 141 witness reserved value: the p2pool witness nonce '[P2Pool]' repeated
// 4 times (32 bytes), embedded as the only stack item in the coinbase witness.
// The BIP141 commitment in the coinbase OP_RETURN is SHA256d(witness_root ||
// reserved_value); the verify side (share_check.hpp compute_p2pool_witness_-
// commitment, P2POOL_WITNESS_NONCE) rebuilds the commitment against exactly this
// value, so the template MUST use the same bytes here AND in the won-block BIP144
// witness stack item below — otherwise attempt_verify rejects the share
// (GenerateShareTransaction mismatch) and a real won block is rejected by
// bitcoind as bad-witness-merkle-match. BIP141 permits any reserved value as
// long as commitment == SHA256d(witness_root || reserved) — this is what
// upstream p2pool ships.
constexpr std::array<uint8_t, 32> WITNESS_RESERVED_VALUE{
    '[', 'P', '2', 'P', 'o', 'o', 'l', ']', '[', 'P', '2', 'P', 'o', 'o', 'l', ']',
    '[', 'P', '2', 'P', 'o', 'o', 'l', ']', '[', 'P', '2', 'P', 'o', 'o', 'l', ']'};

// BIP 141 witness commitment magic: OP_RETURN OP_PUSHBYTES_36 + "aa21a9ed".
// Followed by 32 bytes of commitment hash for total OP_RETURN script of 38 bytes.
constexpr std::array<uint8_t, 6> WITNESS_COMMIT_HEADER = {
    0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed
};

}  // anonymous namespace

namespace btc::stratum {

BTCWorkSource::BTCWorkSource(btc::coin::HeaderChain&       chain,
                             btc::coin::Mempool&           mempool,
                             bool                          is_testnet,
                             SubmitBlockFn                 submit_fn,
                             core::stratum::StratumConfig  config)
    : chain_(chain)
    , mempool_(mempool)
    , is_testnet_(is_testnet)
    , submit_block_fn_(std::move(submit_fn))
    , config_(std::move(config))
{
    // BTC is SHA256d: p2pool's net.DUMB_SCRYPT_DIFF == 1 for SHA256d nets
    // (scrypt nets use 2^16). The shared StratumConfig defaults to the scrypt
    // 65536, so override here — otherwise mining.set_difficulty advertises a
    // 65536x-inflated wire diff that starves low-rate SHA256d miners of
    // acceptable shares. Wire-only; does not touch the share-accept target.
    config_.set_difficulty_multiplier = 1.0;
    // Runtime coin tag for coin-agnostic core log lines (#732).
    if (config_.coin_symbol.empty())
        config_.coin_symbol = "BTC";
    // A job is served only with the header its coinbase was built for
    // (build_connection_coinbase's WorkSnapshot::has_header); a job without
    // one is held, never assembled from another template read or a stub
    // coinbase.
    config_.require_job_snapshot = true;

    // ── Zombie-session leak fix: OPT BTC IN to the live-session hygiene knobs
    // (default-off in StratumConfig so other coins stay byte-unchanged; the
    // machinery lives in core::StratumServer). The live c2pool-btc node serves
    // ~23 public/NAT rigs, and a NAT-dropped rig's TCP session is frequently
    // never FIN/RST'd, so socket_.is_open() stays true forever and the session
    // is never reaped -- every failed retry mints an immortal subscribed session
    // that keeps drawing full per-notify job builds (the 66-sockets-for-~23-rigs
    // class), multiplying the per-notify JSON churn. Transport/liveness only;
    // ZERO wire-byte change and consensus-neutral.
    config_.tcp_keepalive_enabled      = true;   // kernel probes dead NAT paths (root fix)
    config_.tcp_keepalive_idle_sec     = 60;
    config_.tcp_keepalive_interval_sec = 10;
    config_.tcp_keepalive_count        = 3;      // ~90 s to detect a dead peer
    config_.handshake_timeout_sec      = 30;     // drop never-authorize probes
    // Idle reaper is a BACKSTOP to TCP keepalive (the real liveness authority),
    // NOT the primary zombie killer. 1800 s (NOT the 600 s that would clip a
    // live rig) + the keepalive-aware skip in core::StratumServer::
    // start_idle_reaper() means an AUTHORIZED rig on a high fixed-diff suffix
    // (e.g. ADDR+65536 at modest SHA256d hashrate -> multi-minute share
    // intervals) is NEVER reaped for idleness while its socket is keepalive-
    // validated; only genuinely dead / never-authorized sessions are reclaimed.
    config_.session_idle_timeout_sec   = 1800;
    config_.max_write_queue_depth      = 256;    // drop a stuck-write dead peer
    // Idle keepalive-notify (cross-coin reuse of DASH's D9 mitigation): rigs on
    // a high fixed-diff suffix can go multiple minutes between shares, and many
    // ASIC/proxy clients drop a pool connection that receives no mining.notify
    // within ~60 s (then retry). Re-notify the CURRENT job (non-clean, so no
    // ASIC work reset and NO work-generation bump) every 25 s -- comfortably
    // under any reasonable client watchdog -- so idle BTC sessions stay stable
    // backups. Transport/liveness only; ZERO wire-byte and consensus change.
    config_.keepalive_notify_sec       = 25;

    LOG_INFO << "[BTC-STRATUM] BTCWorkSource constructed"
             << " (testnet=" << is_testnet_
             << " min_diff=" << config_.min_difficulty
             << " max_diff=" << config_.max_difficulty
             << " target_time=" << config_.target_time
             << "s vardiff=" << (config_.vardiff_enabled ? "on" : "off") << ")";
}

BTCWorkSource::~BTCWorkSource() = default;

// ─────────────────────────────────────────────────────────────────────────────
// IWorkSource: config + read-only state — Stage 4b will fill these in.
// ─────────────────────────────────────────────────────────────────────────────

const core::stratum::StratumConfig& BTCWorkSource::get_stratum_config() const
{
    return config_;
}

std::function<uint256()> BTCWorkSource::get_best_share_hash_fn() const
{
    std::lock_guard<std::mutex> lk(best_share_mutex_);
    return best_share_hash_fn_;  // empty function until set_best_share_hash_fn() called
}

std::string BTCWorkSource::get_current_gbt_prevhash() const
{
    // BE display-hex of the current bitcoind chain tip. Stratum sessions
    // use this both as the `prevhash` field in mining.notify and as the
    // dedup key for `clean_jobs` detection (when prevhash changes, all
    // outstanding jobs are invalidated and miners reset).
    //
    // Empty string if HeaderChain has no tip yet (uninitialized / pre-IBD).
    auto tip = chain_.tip();
    if (!tip) return {};
    return tip->block_hash.GetHex();
}

uint64_t BTCWorkSource::get_work_generation() const
{
    return work_generation_.load(std::memory_order_relaxed);
}

bool BTCWorkSource::has_merged_chain(uint32_t chain_id) const
{
    // Wired in PR-2a: consult the merged-mining manager if main_btc set one
    // (--merged NMC:...). No manager or unknown chain_id => false.
    return mm_manager_ != nullptr && mm_manager_->has_chain(chain_id);
}

// ─────────────────────────────────────────────────────────────────────────────
// IWorkSource: per-connection bookkeeping — minimal but real now.
// ─────────────────────────────────────────────────────────────────────────────

void BTCWorkSource::register_stratum_worker(const std::string& session_id,
                                            const core::stratum::WorkerInfo& info)
{
    std::lock_guard<std::mutex> lk(workers_mutex_);
    workers_[session_id] = info;
    LOG_INFO << "[BTC-STRATUM] worker registered: session=" << session_id
             << " user=" << info.username
             << " worker=" << info.worker_name
             << " endpoint=" << info.remote_endpoint;
}

void BTCWorkSource::unregister_stratum_worker(const std::string& session_id)
{
    std::lock_guard<std::mutex> lk(workers_mutex_);
    auto it = workers_.find(session_id);
    if (it != workers_.end()) {
        LOG_INFO << "[BTC-STRATUM] worker unregistered: session=" << session_id
                 << " user=" << it->second.username
                 << " accepted=" << it->second.accepted
                 << " rejected=" << it->second.rejected
                 << " stale=" << it->second.stale;
        workers_.erase(it);
    }
}

void BTCWorkSource::update_stratum_worker(const std::string& session_id,
                                          double hashrate, double dead_hashrate,
                                          double difficulty,
                                          uint64_t accepted, uint64_t rejected, uint64_t stale)
{
    std::lock_guard<std::mutex> lk(workers_mutex_);
    auto it = workers_.find(session_id);
    if (it == workers_.end()) return;
    if (accepted > it->second.accepted)
        it->second.last_accepted_at = std::chrono::steady_clock::now();
    it->second.hashrate      = hashrate;
    it->second.dead_hashrate = dead_hashrate;
    it->second.difficulty    = difficulty;
    it->second.accepted      = accepted;
    it->second.rejected      = rejected;
    it->second.stale         = stale;
}

void BTCWorkSource::update_stratum_worker_rtt(const std::string& session_id, double rtt_ms)
{
    std::lock_guard<std::mutex> lk(workers_mutex_);
    auto it = workers_.find(session_id);
    if (it == workers_.end()) return;  // update for an unregistered session: drop.
    it->second.rtt_ms = rtt_ms;
}

// ─────────────────────────────────────────────────────────────────────────────
// IWorkSource: work generation — Stage 4c will fill these in.
// ─────────────────────────────────────────────────────────────────────────────

std::shared_ptr<const btc::coin::rpc::WorkData>
BTCWorkSource::cached_template(uint32_t* reserve_w_out, int64_t* reserve_s_out) const
{
    const uint64_t gen = work_generation_.load(std::memory_order_relaxed);
    const uint64_t mep = mempool_.epoch();
    {
        // A new work generation: this generation's marks become the previous
        // ones and the new generation starts from none (the decay).
        std::lock_guard<std::mutex> lk(template_mutex_);
        if (gen != coinbase_mark_gen_) {
            coinbase_weight_prev_.store(coinbase_weight_mark_.exchange(0, std::memory_order_relaxed),
                                        std::memory_order_relaxed);
            coinbase_sigops_prev_.store(coinbase_sigops_mark_.exchange(0, std::memory_order_relaxed),
                                        std::memory_order_relaxed);
            coinbase_mark_gen_ = gen;
        }
    }
    const uint32_t reserve_w = coinbase_weight_reserve();
    const int64_t  reserve_s = coinbase_sigop_reserve();
    {
        std::lock_guard<std::mutex> lk(template_mutex_);
        if (template_cache_ && template_cache_gen_ == gen && template_cache_epoch_ == mep
            && template_cache_reserve_w_ == reserve_w && template_cache_reserve_s_ == reserve_s) {
            if (reserve_w_out)
                *reserve_w_out = reserve_w;
            if (reserve_s_out)
                *reserve_s_out = reserve_s;
            return template_cache_;
        }
    }
    using btc::coin::TemplateBuilder;
    const uint32_t tx_weight = reserve_w < TemplateBuilder::MAX_BLOCK_WEIGHT
                             ? TemplateBuilder::MAX_BLOCK_WEIGHT - reserve_w : 0;
    const int64_t tx_sigops = std::max<int64_t>(
        0, btc::coin::sigops::BTC_SIGOP_RULES.max_block_cost - reserve_s);
    auto built = TemplateBuilder::build_template(chain_, mempool_, is_testnet_, nullptr, tx_weight, tx_sigops);
    if (!built) return nullptr;
    auto sp = std::make_shared<const btc::coin::rpc::WorkData>(std::move(*built));
    std::lock_guard<std::mutex> lk(template_mutex_);
    template_cache_       = sp;
    template_cache_gen_   = gen;
    template_cache_epoch_ = mep;
    template_cache_reserve_w_ = reserve_w;
    template_cache_reserve_s_ = reserve_s;
    if (reserve_w_out)
        *reserve_w_out = reserve_w;
    if (reserve_s_out)
        *reserve_s_out = reserve_s;
    return sp;
}

nlohmann::json BTCWorkSource::get_current_work_template() const
{
    // The share gate: no template, so the stratum layer sends no job.
    if (job_gate_.held())
        return nlohmann::json::object();
    // TemplateBuilder::build_template already shapes the result as a
    // GBT-style nlohmann::json in WorkData::m_data — exactly what stratum
    // sessions expect (previousblockhash, bits, version, curtime, mintime,
    // height, coinbasevalue, transactions[]). Return that directly.
    //
    // Returns an empty object if HeaderChain isn't past genesis yet — the
    // session will skip work-push and retry on next poll.
    auto wd = cached_template();
    if (!wd) return nlohmann::json::object();
    nlohmann::json data = wd->m_data;
    data["curtime"] = static_cast<int64_t>(btc::coin::restamp_curtime(
        data, static_cast<uint32_t>(std::time(nullptr))));
    return data;
}

std::vector<std::string> BTCWorkSource::get_stratum_merkle_branches() const
{
    // Public override: fold the branches from a freshly-read template.
    return get_stratum_merkle_branches(cached_template());
}

std::vector<std::string> BTCWorkSource::get_stratum_merkle_branches(
    const std::shared_ptr<const btc::coin::rpc::WorkData>& wd) const
{
    // Stratum merkle branches: at each level, the SIBLING of the left-most
    // node (the one that descends from the coinbase). The miner reconstructs
    // the merkle root by:
    //     hash_0 = SHA256d(coinbase_txid || branch[0])
    //     hash_1 = SHA256d(hash_0       || branch[1])
    //     ...continue until single hash → merkle_root
    //
    // Algorithm matches Bitcoin Core's merkle.cpp: at every level, if the
    // count is odd, duplicate the last element. The branches list is
    // typically log2(N) entries for N transactions.
    //
    // Folds the CALLER-supplied template snapshot so build_connection_coinbase
    // can freeze the branches from the exact same `wd` it built the coinbase
    // and OP_RETURN ref_hash from (no second cached_template() read).
    if (!wd || wd->m_hashes.empty()) return {};

    // PRODUCER/CONSUMER CONTRACT: wd->m_hashes is the pure tx-hash list
    // [tx1..txN] with NO coinbase slot (filled by rpc.cpp / template_builder.hpp
    // straight from GBT transactions[]). The stratum merkle tree, however, has
    // the coinbase as leaf 0. Prepend a placeholder leaf for it before folding
    // — the actual coinbase hash doesn't matter for branch computation since
    // the miner provides their own coinbase; we only need the leaf STRUCTURE.
    // Without this prepend, level[1] below would be tx2 (not tx1), tx1 would be
    // dropped, and the header merkle root would diverge from the serialized
    // body → bad-txnmrklroot rejection on any populated (>=1 tx) won block.
    // SSOT: branch sibling structure lives in btc::coin::stratum_merkle_siblings
    // (template_builder.hpp) so the merkle self-check in mining_submit and any
    // KAT exercise the SAME fold as the wire path. We only hex-encode here.
    std::vector<uint256> level = btc::coin::stratum_merkle_siblings(wd->m_hashes);
    std::vector<std::string> branches;
    branches.reserve(level.size());
    for (const auto& sib : level) {
        // Right-sibling of the left-most node = level[1].
        // Wire encoding: hex of LE-internal bytes (NOT GetHex() which is
        // BE display). Matches cgminer convention + LTC's working
        // compute_merkle_branches (web_server.cpp:1299). The miner does
        // hex2bin on this string and uses bytes directly in SHA256d, so
        // the bytes on the wire MUST be the same LE-internal bytes the
        // pool used to build the merkle tree. GetHex() reverses them and
        // produces a totally different merkle root in the miner's view.
        branches.push_back(HexStr(std::span<const unsigned char>(sib.data(), 32)));
    }
    return branches;
}

std::pair<std::string, std::string> BTCWorkSource::get_coinbase_parts() const
{
    // Fallback coinbase split with no payout output (the per-connection
    // builder produces the real one). Used only when stratum sessions
    // ask for default parts before authorize completes — they then skip
    // mining.notify until build_connection_coinbase becomes available.
    return { {}, {} };
}

// What a P2SH login's NMC share becomes, told to the miner once per payout
// script (btc::nmc_merged_payouts). While the node mints V35 shares (the
// operator's rule, 2026-11-29) it is never paid as the same P2SH: it is split
// between the node owner and the donation, even when the login names an NMC
// address (a V35 share carries none). From V36 on, a login naming an NMC
// address is paid there; one naming none is paid as the same P2SH on NMC,
// as canonical p2pool V36 does. A P2PKH/P2WPKH login receives NMC at the same
// key.
void BTCWorkSource::warn_p2sh_aux_login(const std::vector<unsigned char>& payout_script,
                                        const MergedScripts& merged_addrs,
                                        int64_t share_version) const
{
    constexpr uint32_t kNmcChainId = 1;
    const bool p2sh = payout_script.size() == 23 && payout_script[0] == 0xa9
                      && payout_script[1] == 0x14 && payout_script[22] == 0x87;
    if (!p2sh || !mm_manager_ || !mm_manager_->has_chain(kNmcChainId))
        return;
    bool names_nmc = false;
    for (const auto& [cid, script] : merged_addrs)
        names_nmc = names_nmc
                    || (cid == kNmcChainId && !script.empty() && !btc::is_parent_key_derivation(script, payout_script));
    if (names_nmc && share_version >= 36)
        return;
    // Once per payout script AND per version class: a login warned while
    // the shares were V35 is told again, with the V36 text, after the switch.
    std::vector<unsigned char> once_key = payout_script;
    once_key.push_back(share_version >= 36 ? 0x36 : 0x35);
    std::lock_guard<std::mutex> lk(p2sh_warned_mutex_);
    if (p2sh_warned_.size() >= 4096 || !p2sh_warned_.insert(std::move(once_key)).second)
        return;
    const std::string hex = HexStr(std::span<const uint8_t>(payout_script.data(), payout_script.size()));
    if (!names_nmc && share_version >= 36)
        LOG_WARNING << "[BTC-MM] a P2SH login (" << hex
                    << ") gives no NMC address: its NMC share is paid to the same P2SH on NMC."
                       " If that is a wrapped-segwit (P2SH-P2WPKH) address, add ,NMCADDR or"
                       " /1:NMCADDR to the login.";
    else if (!names_nmc)
        LOG_WARNING << "[BTC-MM] a P2SH login (" << hex
                    << ") gives no NMC address: its NMC share is split between the node owner"
                       " and the donation while shares are V35. Add ,NMCADDR or /1:NMCADDR to the"
                       " login to receive NMC from V36 on; a P2PKH login receives NMC at the same key.";
    else
        LOG_WARNING << "[BTC-MM] a P2SH login (" << hex
                    << ") names an NMC address, but V35 shares carry no NMC address: its NMC share"
                       " is split between the node owner and the donation while shares are V35. A"
                       " P2PKH login receives NMC at the same key.";
}

uint32_t BTCWorkSource::coinbase_weight_reserve() const
{
    const uint32_t mark = std::max(coinbase_weight_mark_.load(std::memory_order_relaxed),
                                   coinbase_weight_prev_.load(std::memory_order_relaxed));
    return std::max<uint32_t>(btc::coin::TemplateBuilder::COINBASE_RESERVE,
                              mark ? mark + kCoinbaseWeightMargin : 0);
}

int64_t BTCWorkSource::coinbase_sigop_reserve() const
{
    const uint32_t mark = std::max(coinbase_sigops_mark_.load(std::memory_order_relaxed),
                                   coinbase_sigops_prev_.load(std::memory_order_relaxed));
    const int64_t scaled = static_cast<int64_t>(mark ? mark + kCoinbaseSigopMargin : 0)
                         * btc::coin::sigops::BTC_SIGOP_RULES.scale;
    return std::max<int64_t>(btc::coin::sigops::COINBASE_SIGOP_RESERVE, scaled);
}

core::stratum::CoinbaseResult BTCWorkSource::build_connection_coinbase(
    const uint256& prev_share_hash,
    const std::string& extranonce1_hex,
    const std::vector<unsigned char>& payout_script,
    const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs) const
{
    if (job_gate_.refuses_job_on(prev_share_hash)) {
        // A job on no share starts a chain, and this node may not start one
        // now: no job, the session tries again.
        core::stratum::CoinbaseResult held;
        held.held = true;
        held.held_reason = pool::JobGate::kNoShareToBuildOn;
        return held;
    }
    // The job's block must fit MAX_BLOCK_WEIGHT and MAX_BLOCK_SIGOPS_COST
    // (bad-blk-weight / bad-blk-sigops). A coinbase too large for the
    // template's room raises the mark (build_connection_coinbase_once); when
    // that raises the room, the job is built once more on a template with it.
    // A job that still does not fit, or whose template cannot be measured,
    // gets no job: the session holds it (held_reason) and retries.
    JobFit fit;
    for (int attempt = 0; attempt < 2; ++attempt) {
        auto r = build_connection_coinbase_once(prev_share_hash, extranonce1_hex, payout_script,
                                                merged_addrs, fit);
        if (fit.fits) {
            last_job_block_weight_.store(fit.block_weight, std::memory_order_relaxed);
            return r;
        }
        // The room the template was built with is the room it would be built
        // with again: building again cannot fit.
        if (!fit.measured
            || (coinbase_weight_reserve() == fit.template_reserve_w
                && coinbase_sigop_reserve() == fit.template_reserve_s))
            break;
        if (attempt == 0 && log_due(rebuild_log_at_, kRefusalLogIntervalSec))
            LOG_WARNING << "[BTC-STRATUM] the job's block would be " << fit.block_weight << " WU / "
                        << fit.block_sigops << " sigop cost (coinbase " << fit.coinbase_weight << " WU, "
                        << fit.coinbase_sigops << " sigops): building it on a template with room for "
                        << "this coinbase";
    }
    const uint64_t refused =
        (fit.measured ? jobs_refused_oversize_ : jobs_refused_unmeasured_).fetch_add(1, std::memory_order_relaxed) + 1;
    core::stratum::CoinbaseResult held;
    held.held = true;
    held.held_reason = fit.measured
        ? "the block with this coinbase would exceed the block weight or sigop limit"
        : "a template transaction has no weight or sigop count";
    if (log_due(oversize_log_at_, kRefusalLogIntervalSec))
        LOG_ERROR << "[BTC-STRATUM] no job: " << held.held_reason << " (block " << fit.block_weight
                  << " WU / " << fit.block_sigops << " sigop cost, coinbase " << fit.coinbase_weight
                  << " WU; refused so far: " << refused << ")";
    return held;
}

core::stratum::CoinbaseResult BTCWorkSource::build_connection_coinbase_once(
    const uint256& prev_share_hash,
    const std::string& extranonce1_hex,
    const std::vector<unsigned char>& payout_script,
    const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& merged_addrs,
    JobFit& fit) const
{
    fit = JobFit{};
    // c2pool BTC v35 coinbase layout (Phase 8b — full PPLNS + ref_hash).
    //
    // Reference: core/web_server.cpp::MiningInterface::build_coinbase_parts
    // (lines 1576-1735). We port that algorithm with BTC v35 simplifications
    // (no DOGE merged-mining, no state_root V37 prep, no MWEB):
    //
    //   ScriptSig (no extranonce — c2pool puts it in OP_RETURN nonce instead):
    //     [BIP 34 height push — incl. opcode prefix]
    //     [/c2pool-btc/ tag with 1-byte push opcode prefix]
    //
    //   Outputs:
    //     ── (segwit witness commitment FIRST if active — TODO 8c)
    //     ── PPLNS payouts (sorted asc by amount, asc by script)
    //        + below V36: finder fee subsidy/200 added to miner, deducted
    //          from donation (a V36 job pays no finder fee)
    //     ── donation output: the residual, so the outputs sum to the
    //        coinbase value (a job whose outputs do not is held)
    //     ── OP_RETURN: 0 sats, script = 6a 28 [ref_hash 32B] [nonce 8B-slot]
    //        The 8-byte nonce slot is filled at submit time by
    //        extranonce1(4) || extranonce2(4) — see c2pool's hash_link
    //        deterministic-coinbase scheme.
    //
    //   coinb1 = entire coinbase tx UP TO AND INCLUDING ref_hash (NOT the
    //            8B nonce slot)
    //   coinb2 = "00000000" (just locktime)
    //
    // If pplns_fn_ or ref_hash_fn_ are unset (cold start, ShareTracker not
    // ready) the coinbase degrades gracefully: single-output paying full
    // subsidy to the miner, no OP_RETURN. Valid BTC block but no c2pool
    // sharechain credit.

    auto wd = cached_template(&fit.template_reserve_w, &fit.template_reserve_s);
    if (!wd) {
        // No template (the header chain has no tip yet): no job; the session
        // holds and retries.
        core::stratum::CoinbaseResult held;
        held.held = true;
        held.held_reason = "no block template yet";
        return held;
    }

    const uint32_t height        = wd->m_data.value("height", 0u);
    const uint64_t coinbasevalue = wd->m_data.value("coinbasevalue", uint64_t{0});

    // GBT block-target bits (NOT the share-target bits — that's in nbits).
    uint32_t block_bits = 0;
    if (auto it = wd->m_data.find("bits"); it != wd->m_data.end() && it->is_string())
        block_bits = parse_be_hex_u32(it->get<std::string>());
    // The share's timestamp is wall clock (p2pool work.py: the share's
    // desired_timestamp is time.time()), which the ref lambda clips to the
    // previous share's + 1. Only the block header's time -- the job's ntime,
    // get_current_work_template's curtime -- is clamped to MTP + 1. Stamping
    // the share with that clamped time gives it m_timestamp > now + 600
    // whenever the chain's MTP runs that far ahead, and every peer (and our
    // own share_check) rejects such a share.
    const uint32_t share_timestamp = static_cast<uint32_t>(std::time(nullptr));

    // Detect segwit activation. GBT exposes this in two redundant ways:
    // a "rules" array containing "!segwit" or "segwit", or the presence of
    // a non-empty "default_witness_commitment" (which TemplateBuilder doesn't
    // currently emit, so we go off "rules"). For BTC mainnet segwit has been
    // active since 2017, so for our purposes this is effectively always true
    // post-IBD. We still gate on it to remain correct for testnet edges and
    // synthetic test fixtures.
    bool segwit_active = false;
    if (auto it = wd->m_data.find("rules"); it != wd->m_data.end() && it->is_array()) {
        for (const auto& r : *it) {
            if (!r.is_string()) continue;
            auto s = r.get<std::string>();
            if (s == "segwit" || s == "!segwit") { segwit_active = true; break; }
        }
    }

    // Snapshot callbacks under the lock (invoke them unlocked).
    PplnsFn pplns_fn;
    V35OutputsFn v35_outputs_fn;
    RefHashFn ref_hash_fn;
    ShareVersionEpochFn share_version_epoch_fn;
    std::vector<unsigned char> donation_script;
    {
        std::lock_guard<std::mutex> lk(callback_mutex_);
        pplns_fn        = pplns_fn_;
        v35_outputs_fn  = v35_outputs_fn_;
        ref_hash_fn     = ref_hash_fn_;
        share_version_epoch_fn = share_version_epoch_fn_;
        donation_script = donation_script_;
    }

    // ── Merged-mining (NMC AuxPoW) commitment snapshot ────────────────────
    // Port of LTC web_server.cpp:1511-1513 (rebuild-if-dirty) + :1127-1133
    // (ONE atomic read of the pre-built aux header infos + 44-byte commitment).
    // The 44-byte commitment (fabe6d6d + 32-byte mm_root BE + tree_size LE +
    // nonce LE, built by c2pool::merged::build_auxpow_commitment) is spliced
    // into the coinbase scriptSig below; the SAME header infos are frozen
    // per-share (mci_blob, further down) so the commitment the PRODUCER writes
    // and the commitment the VERIFIER checks (share_check.hpp
    // verify_merged_coinbase_commitment) agree byte-for-byte. Structural sync
    // gate: get_cached_header_infos_and_commitment() only returns a non-empty
    // commitment/infos once the aux chain is synced and rebuild_cached_blocks
    // has run with a payout provider (merged_mining.cpp:1152/:1289) — so
    // merged-off / pre-sync leaves the coinbase byte-identical to today.
    std::vector<uint8_t> mm_commitment;
    std::vector<c2pool::merged::MergedMiningManager::MergedHeaderInfo> mm_infos;
    if (mm_manager_ && mm_manager_->has_chains()) {
        if (mm_manager_->is_pplns_dirty())
            mm_manager_->rebuild_cached_blocks();
        auto mm_snap = mm_manager_->get_cached_header_infos_and_commitment();
        mm_infos      = std::move(mm_snap.first);
        mm_commitment = std::move(mm_snap.second);
    }
    // ONE flag gates BOTH the scriptSig splice and the frozen blob. A
    // commitment-without-info or info-without-commitment is precisely the
    // split-brain state verify_merged_coinbase_commitment hard-rejects, so
    // derive both from this single snapshot + single flag. (<76: the push
    // opcode equals the length for 1..75-byte pushes; the commitment is 44 B.)
    const bool emit_mm = !mm_commitment.empty() && !mm_infos.empty()
                       && mm_commitment.size() < 76;

    // ── ScriptSig assembly (always the same — coinbase deterministic) ──
    auto bip34 = btc::stratum::bip34_height_push(height);
    static const std::string POOL_TAG = "/c2pool-btc/";

    std::vector<uint8_t> scriptsig;
    scriptsig.insert(scriptsig.end(), bip34.begin(), bip34.end());
    // Layout [height][mm commitment][tag] — matches the LTC producer order
    // (web_server.cpp:1212-1214: height_hex, then mm push, then tag push).
    if (emit_mm) {
        // Push opcode == length for 1-75 bytes (44 => 0x2c).
        scriptsig.push_back(static_cast<uint8_t>(mm_commitment.size()));
        scriptsig.insert(scriptsig.end(), mm_commitment.begin(), mm_commitment.end());
    }
    if (!POOL_TAG.empty() && POOL_TAG.size() < 76) {
        // Push opcode: for 1-75 bytes, the opcode IS the length.
        scriptsig.push_back(static_cast<uint8_t>(POOL_TAG.size()));
        scriptsig.insert(scriptsig.end(), POOL_TAG.begin(), POOL_TAG.end());
    }

    // Node-owner fee (p2pool -f/--fee): resolve the payout IDENTITY that
    // receives this share's finder fee (and, via the committed share, its future
    // PPLNS weight). effective_payout_script substitutes the node owner's script
    // for ~fee% of jobs, deterministically on (prev_share_hash, extranonce1,
    // miner_script) so the SAME decision is reproduced at submit time
    // (mining_submit, on the job's payout) — no new coinbase output, no
    // share-format change. Default (fee 0 / no owner) => eff_script == payout_script,
    // byte-identical to the pre-fee coinbase. eff_script also feeds the ref_hash_fn
    // below so the OP_RETURN commits to the substituted identity.
    const std::vector<unsigned char> eff_script =
        effective_payout_script(payout_script, prev_share_hash, extranonce1_hex);

    // The ratchet's change count before this job's first share-version step;
    // compared after its last (below).
    const uint64_t version_epoch_at_start = share_version_epoch_fn ? share_version_epoch_fn() : 0;

    // ── V35 author: the exact outputs the verifier rebuilds for the share
    // (address-string keys, the finder keyed by the string the mint writes).
    std::optional<V35JobOutputs> v35_out;
    if (v35_outputs_fn && !eff_script.empty()) {
        uint256 block_target;
        if (block_bits != 0) block_target.SetCompact(block_bits);
        try {
            v35_out = v35_outputs_fn(prev_share_hash, block_target, coinbasevalue, eff_script);
        } catch (const std::exception& e) {
            // A V35 share whose outputs cannot be built gets no job: any other
            // coinbase is not the one the verifier rebuilds for it.
            core::stratum::CoinbaseResult held;
            held.held = true;
            held.held_reason = std::string("no V35 payouts: ") + e.what();
            return held;
        }
        if (v35_out)
            donation_script = v35_out->donation_script;
    }

    // ── PPLNS payouts ──
    std::map<std::vector<unsigned char>, double> payouts;
    if (pplns_fn && !v35_out) {
        uint256 block_target;
        if (block_bits != 0) block_target.SetCompact(block_bits);
        try {
            payouts = pplns_fn(prev_share_hash, block_target, coinbasevalue, donation_script);
        } catch (const std::exception& e) {
            // No PPLNS map (main_btc: a V36 job while the sharechain is busy):
            // no job, as a V35 job without its outputs.
            core::stratum::CoinbaseResult held;
            held.held = true;
            held.held_reason = std::string("no PPLNS payouts: ") + e.what();
            return held;
        }
        // The donation script of the map's share version (main_btc sets it
        // before the map): the job's donation output, also on the first job
        // after the share version changed.
        {
            std::lock_guard<std::mutex> lk(callback_mutex_);
            donation_script = donation_script_;
        }
        // The PPLNS map path found the share V35 (its donation script is the
        // V35 one): the share version changed after the V35 outputs were
        // asked for. A share minted on this job would not verify: no job.
        if (v35_outputs_fn && !eff_script.empty()) {
            const std::vector<unsigned char>& now_donation = donation_script;
            if (std::equal(now_donation.begin(), now_donation.end(),
                           core::donation::DONATION_SCRIPT.begin(), core::donation::DONATION_SCRIPT.end())) {
                core::stratum::CoinbaseResult held;
                held.held = true;
                held.held_reason = "the share version changed while the job was built";
                return held;
            }
        }
    }

    // No coinbase output ever has an empty script: a PPLNS map with an
    // empty-script entry gets no job (the verify side refuses such a gentx,
    // build_payout_outputs_excluding_donation).
    for (const auto& [script, amount] : payouts)
        if (script.empty()) {
            core::stratum::CoinbaseResult held;
            held.held = true;
            held.held_reason = "a payout output has an empty script";
            return held;
        }

    // ── Freeze the segwit inputs to the ref_hash BEFORE computing it ──
    // The v33+ share serializes segwit_data (txid merkle branches + wtxid
    // merkle root) into the ref that the OP_RETURN commits to. So these must
    // be computed here, from THIS template snapshot (`wd`), and fed into
    // ref_hash_fn — otherwise the committed ref_hash omits segwit while
    // attempt_verify's recompute (off the stored share) includes it, and the
    // share is rejected with no PPLNS credit. Computing them once off `wd`
    // (not a second cached_template() read) also closes the sub-ms template
    // -roll race between the coinbase body and its frozen branches.
    std::vector<std::string> branch_hexes = get_stratum_merkle_branches(wd);
    std::vector<uint256> frozen_branches_u256;
    frozen_branches_u256.reserve(branch_hexes.size());
    for (const auto& h : branch_hexes) {
        uint256 b;
        auto bb = ParseHex(h);
        if (bb.size() == 32) std::memcpy(b.begin(), bb.data(), 32);
        frozen_branches_u256.push_back(b);
    }

    // wtxid merkle root — the coinbase-only witness root is the leaf-0
    // placeholder folded by witness_merkle_root(). Computed here off `wd` so
    // both the ref_hash (below) and the BIP141 commitment output (further
    // down) share ONE value.
    uint256 witness_root_uint;
    if (segwit_active) {
        std::vector<uint256> other_wtxids;
        other_wtxids.reserve(wd->m_txs.size());
        if (auto txs_field = wd->m_data.find("transactions");
            txs_field != wd->m_data.end() && txs_field->is_array())
        {
            for (const auto& t : *txs_field) {
                if (!t.is_object()) continue;
                if (auto h = t.find("hash"); h != t.end() && h->is_string()) {
                    uint256 wt; wt.SetHex(h->get<std::string>().c_str());
                    other_wtxids.push_back(wt);
                }
            }
        }
        witness_root_uint = btc::coin::witness_merkle_root(other_wtxids);
    }

    // ── ref_hash + chain-walked frozen_ref values (Phase 12) ──
    // The ref_hash_fn lambda walks the share tracker for the actual
    // network share target (bits/max_bits) plus the chain-position
    // fields (absheight/abswork/far_share_hash) and the clipped
    // timestamp. We update the share_bits_/share_max_bits_ atomics so
    // stratum_server's pool_difficulty gate sees the live network share
    // difficulty (was forever 0 before Phase 12 → mining_submit was
    // never called for ordinary pseudoshares → chain-share creation
    // never triggered).
    // ── Freeze the merged-mining coinbase info (SSOT) ─────────────────────
    // Serialize the aux header infos ONCE, from the SAME mm snapshot that
    // produced the scriptSig commitment above (mirror main_ltc.cpp:4846-4892
    // field map). This blob is (a) passed to ref_hash_fn, which deserializes
    // it into the ref's merged_coinbase_info, and (b) frozen into
    // snap.frozen_ref.frozen_merged_coinbase_info, which create_local_share
    // thaws back into share.m_merged_coinbase_info verbatim
    // (share_check.hpp:2790-2799) — so the bytes hashed into the OP_RETURN ref
    // are definitionally the bytes the minted share carries and the bytes
    // attempt_verify re-serializes. Empty when !emit_mm (V35 omits the merged
    // fields; V36 serializes an empty vector — identical to a merged-off node).
    std::vector<unsigned char> mci_blob;
    if (emit_mm) {
        std::vector<btc::MergedCoinbaseEntry> entries;
        entries.reserve(mm_infos.size());
        for (const auto& hi : mm_infos) {
            btc::MergedCoinbaseEntry e;
            e.m_chain_id       = hi.chain_id;
            e.m_coinbase_value = hi.coinbase_value;
            e.m_block_height   = hi.block_height;
            // 80-byte header guard: verify (share_check.hpp:1730) hard-errors on
            // a header < 80 bytes; zero-fill a malformed one rather than emit it.
            if (hi.block_header.size() == 80)
                e.m_block_header.m_data = hi.block_header;
            else
                e.m_block_header.m_data.assign(80, 0);
            e.m_coinbase_merkle_link.m_branch = hi.coinbase_merkle_branches;
            e.m_coinbase_merkle_link.m_index  = 0;
            e.m_coinbase_script.m_data        = hi.coinbase_script;
            entries.push_back(std::move(e));
        }
        try {
            PackStream ps;
            ps << entries;
            mci_blob.assign(
                reinterpret_cast<const unsigned char*>(ps.data()),
                reinterpret_cast<const unsigned char*>(ps.data()) + ps.size());
        } catch (const std::exception& e) {
            LOG_WARNING << "[BTC-STRATUM] merged_coinbase_info serialize threw: "
                        << e.what() << " — merged commitment dropped for this job";
            mci_blob.clear();
        }
    }

    core::stratum::RefHashResult rh_result;
    if (ref_hash_fn) {
        try {
            // A node-fee job pays the owner's identity: not the miner's
            // named aux addresses.
            const MergedScripts job_merged = eff_script == payout_script ? merged_addrs : MergedScripts{};
            rh_result = ref_hash_fn(prev_share_hash, scriptsig, eff_script,
                                    coinbasevalue, block_bits, share_timestamp,
                                    segwit_active, frozen_branches_u256,
                                    witness_root_uint, mci_blob, job_merged);
            if (rh_result.bits != 0) {
                share_bits_.store(rh_result.bits, std::memory_order_relaxed);
                share_max_bits_.store(rh_result.max_bits, std::memory_order_relaxed);
            }
        } catch (const std::exception& e) {
            LOG_WARNING << "[BTC-STRATUM] ref_hash_fn threw: " << e.what()
                        << " — coinbase will lack OP_RETURN commitment";
        }
        if (eff_script == payout_script)
            warn_p2sh_aux_login(payout_script, merged_addrs, rh_result.share_version);
    }
    // The ratchet's answer changed between this job's first share-version
    // step and its last: its outputs and the share version frozen below could
    // name two versions. No job; the work refresh that follows builds it again.
    if (share_version_epoch_fn && share_version_epoch_fn() != version_epoch_at_start) {
        core::stratum::CoinbaseResult held;
        held.held = true;
        held.held_reason = "the share version changed while the job was built";
        return held;
    }

    // The share version the job mints (frozen below as
    // frozen_ref.share_version): its outputs follow the same version.
    const int64_t job_share_version = rh_result.share_version;
    // A job the V35 outputs step found not V35 (a V36 job, the PPLNS map)
    // whose share fields came back below V36 (main_btc: the sharechain was
    // busy at the share fields) would mint a share of another version than
    // its outputs. No job.
    if (v35_outputs_fn && !eff_script.empty() && !v35_out && job_share_version < 36) {
        core::stratum::CoinbaseResult held;
        held.held = true;
        held.held_reason = "the share fields of a V36 job are not V36 (the sharechain is busy)";
        return held;
    }

    // Finder fee, by the share version the job mints (job_share_version):
    // below V36 the share-finder's output gets 0.5% of the coinbase value on
    // top of the PPLNS map, as the rebuild of that share adds it
    // (generate_share_transaction: amounts[finder] += subsidy/200 when the V36
    // PPLNS is not in use; p2pool data.py generate_transaction). A V36 job pays
    // the finder no 1/200 amount, as the V36 rebuild. The donation output is the
    // residual (subsidy − sum(payouts)) after this, as the rebuild derives it.
    // Integer floor division (subsidy//200), no floating point in the amounts; the
    // moved value is an exact integer satoshi count (<= 2^53, exact in double).
    if (job_share_version < 36 && !payouts.empty() && coinbasevalue > 0 && !eff_script.empty()) {
        payouts[eff_script] += static_cast<double>(coinbasevalue / 200);
    }

    // A V36 job pays its PPLNS map, which always holds the donation entry
    // (get_expected_payouts): an empty map from the map callback is no map,
    // and the job is held. The single output below stays for jobs below V36
    // and for a work source with no map callback.
    if (pplns_fn && !v35_out && job_share_version >= 36 && payouts.empty()) {
        core::stratum::CoinbaseResult held;
        held.held = true;
        held.held_reason = "no PPLNS payouts: the V36 map is empty";
        return held;
    }

    // Degraded fallback: full subsidy → miner/owner (only if the resolved
    // address is OK).
    if (payouts.empty() && !eff_script.empty()) {
        payouts[eff_script] = static_cast<double>(coinbasevalue);
    }

    // ── Donation output: extract it so it is NEVER amount-sorted into the payout
    // list. The p2pool-canonical layout (which the verify side and the v35
    // hash_link const-ending both require) places the single donation output
    // SECOND-TO-LAST, immediately before the OP_RETURN — NOT interleaved among the
    // PPLNS outputs. Verify (generate_share_transaction) builds payout_outputs that
    // EXCLUDE the donation script, then writes one donation output last-but-one;
    // compute_gentx_before_refhash likewise assumes VarStr(DONATION_SCRIPT)+
    // int64(0)+6a28… directly precede ref_hash. Pull the donation entry out here;
    // its value is recomputed below as the residual so total == subsidy and it is
    // ALWAYS emitted (even at 0), mirroring verify. Serialized further down.
    if (!donation_script.empty()) {
        if (auto dit = payouts.find(donation_script); dit != payouts.end())
            payouts.erase(dit);
    }

    // ── Sort outputs: by amount asc, then by script asc (matches LTC/verify) ──
    std::vector<std::pair<std::vector<unsigned char>, uint64_t>> outputs;
    outputs.reserve(payouts.size());
    for (const auto& [script, amount_d] : payouts) {
        // Round to satoshi. Anything < 1 sat is dust — drop it (matches
        // Bitcoin Core dust-out-policy + LTC payout manager behaviour).
        // Empty scripts already filtered above but defense-in-depth.
        if (script.empty()) continue;
        const uint64_t amount = static_cast<uint64_t>(amount_d);
        if (amount > 0)
            outputs.emplace_back(script, amount);
    }
    std::sort(outputs.begin(), outputs.end(), [](const auto& a, const auto& b) {
        if (a.second != b.second) return a.second < b.second;
        return a.first  < b.first;
    });

    // Donation = residual: subsidy − sum(emitted non-donation outputs), computed
    // over the SAME set of outputs that get serialized (post empty/dust filter) so
    // it byte-matches verify's donation = subsidy − sum(amounts). Clamped >= 0.
    uint64_t donation_amount = 0;
    {
        uint64_t paid = 0;
        for (const auto& [script, amount] : outputs) paid += amount;
        donation_amount = (coinbasevalue > paid) ? (coinbasevalue - paid) : 0;
    }
    // A V36 list keeps its kV36MaxPayouts largest payouts, the last ones after
    // the sort above, as the V36 rebuild (sorted by (amount, script), [-4000:]).
    // The donation output stays the residual over the whole list, computed
    // above before the cut as the rebuild computes it: a cut V36 list sums to
    // the coinbase value less the payouts it leaves out.
    uint64_t v36_cut_amount = 0;
    if (job_share_version >= 36 && !v35_out && outputs.size() > kV36MaxPayouts) {
        const size_t drop = outputs.size() - kV36MaxPayouts;
        for (size_t i = 0; i < drop; ++i)
            v36_cut_amount += outputs[i].second;
        outputs.erase(outputs.begin(), outputs.begin() + static_cast<std::ptrdiff_t>(drop));
    }
    // A V35 list cut to the reference's 3999 payouts (v35_payouts.hpp,
    // [-4000:]) pays less than the coinbase value, as the rebuild.
    const bool v35_cut = v35_out && v35_out->payouts.size() >= btc::V35_MAX_DESTS - 1;
    if (v35_out) {
        outputs = std::move(v35_out->payouts);
        donation_amount = v35_out->donation_amount;
    }

    // ── The outputs pay the coinbase value ──
    // The serialized outputs (the payouts, the donation output; the witness
    // commitment and the OP_RETURN carry 0) sum to the coinbase value, the sum
    // the rebuild of the job's share pays; a cut V36 list sums to the coinbase
    // value less the payouts it left out, and a cut V35 list to less. A job
    // whose outputs sum to anything else is held and counted
    // (jobs_held_output_sum).
    {
        uint64_t total = 0;
        bool wraps = false;
        auto add = [&](uint64_t v) {
            if (v > std::numeric_limits<uint64_t>::max() - total) wraps = true;
            else total += v;
        };
        for (const auto& [script, amount] : outputs) add(amount);
        if (!donation_script.empty()) add(donation_amount);
        const uint64_t want = v36_cut_amount <= coinbasevalue ? coinbasevalue - v36_cut_amount : 0;
        if (wraps || v36_cut_amount > coinbasevalue || total > want || (total < want && !v35_cut)) {
            const uint64_t held_n = jobs_held_output_sum_.fetch_add(1, std::memory_order_relaxed) + 1;
            if (log_due(output_sum_log_at_, kRefusalLogIntervalSec))
                LOG_ERROR << "[BTC-STRATUM] no job: its outputs sum to "
                          << (wraps ? std::string("more than 2^64") : std::to_string(total))
                          << " sat, the coinbase value is " << coinbasevalue
                          << " (share version " << job_share_version << "; held so far: " << held_n << ")";
            core::stratum::CoinbaseResult held;
            held.held = true;
            held.held_reason = "the job's outputs do not sum to the coinbase value";
            return held;
        }
    }
    const uint256&  ref_hash      = rh_result.ref_hash;
    const uint64_t  ref_nonce     = rh_result.last_txout_nonce;
    const bool      emit_op_return = ref_hash_fn && !ref_hash.IsNull();

    // ── BIP 141 witness commitment (Output 0 if segwit active) ──
    //
    // Required for mainnet block acceptance since segwit activation
    // (2017-08). bitcoind validates: SHA256d(witness_root || reserved_value)
    // == commitment_hash present in coinbase OP_RETURN with magic aa21a9ed.
    //
    // witness_root is the merkle root of WTXIDs of all txs in the block.
    // The coinbase WTXID is conventionally 32 zero bytes (BIP 141), so it
    // takes the leftmost slot. Other txs' wtxids come from the GBT
    // template's "hash" field (TemplateBuilder line 226 emits this).
    //
    // For coinbase-only templates (no other txs) the witness root is just
    // the coinbase wtxid (zero), so commitment = SHA256d(zero32 || zero32).
    std::vector<uint8_t> witness_commitment_script;  // empty if segwit not active
    // witness_root_uint was computed ONCE above (before ref_hash_fn) off the
    // same `wd`; reuse it here so the BIP141 commitment output and the frozen
    // ref's segwit wtxid root are guaranteed identical.
    if (segwit_active) {
        // commitment_hash = SHA256d(witness_root || witness_reserved_value)
        std::array<uint8_t, 64> commit_in;
        std::memcpy(commit_in.data(),      witness_root_uint.data(),    32);
        std::memcpy(commit_in.data() + 32, WITNESS_RESERVED_VALUE.data(), 32);
        uint256 commit_hash = Hash(std::span<const uint8_t>(commit_in.data(), 64));

        // Build OP_RETURN script: 0x6a 0x24 [aa21a9ed] [commit 32B] = 38 bytes total
        witness_commitment_script.reserve(38);
        witness_commitment_script.insert(witness_commitment_script.end(),
            WITNESS_COMMIT_HEADER.begin(), WITNESS_COMMIT_HEADER.end());
        witness_commitment_script.insert(witness_commitment_script.end(),
            commit_hash.data(), commit_hash.data() + 32);
    }

    // ── Assemble coinb1: full tx up to (and including) ref_hash ──
    // Output count = [witness commitment if segwit] + [PPLNS outputs]
    //              + [donation output (always, unless no donation script)]
    //              + [OP_RETURN ref_hash if any]. Verify counts the donation output
    // unconditionally (generate_share_transaction n_outs += 1 /* donation */).
    const size_t output_count = (segwit_active ? 1 : 0)
                              + outputs.size()
                              + (donation_script.empty() ? 0 : 1)
                              + (emit_op_return ? 1 : 0);

    std::vector<uint8_t> coinb1;
    push_u32_le(coinb1, /*tx version*/ 1);  // c2pool reference uses version 1
    coinb1.push_back(0x01);                  // vin_count = 1
    coinb1.insert(coinb1.end(), 32, 0x00);   // prev_hash = 32 zero bytes
    push_u32_le(coinb1, 0xFFFFFFFFu);        // prev_vout
    push_varint(coinb1, scriptsig.size());
    coinb1.insert(coinb1.end(), scriptsig.begin(), scriptsig.end());
    push_u32_le(coinb1, 0xFFFFFFFFu);        // sequence
    push_varint(coinb1, output_count);

    // Output 0: BIP 141 witness commitment (FIRST so it's stable across
    // PPLNS reordering — bitcoind scans for the LAST aa21a9ed commitment
    // but stable position helps reproducibility).
    if (segwit_active) {
        push_u64_le(coinb1, /*sats*/ 0);
        push_varint(coinb1, witness_commitment_script.size());
        coinb1.insert(coinb1.end(),
            witness_commitment_script.begin(), witness_commitment_script.end());
    }

    // PPLNS / payout outputs (already sorted, donation-free)
    for (const auto& [script, amount] : outputs) {
        push_u64_le(coinb1, amount);
        push_varint(coinb1, script.size());
        coinb1.insert(coinb1.end(), script.begin(), script.end());
    }

    // Donation output — p2pool-canonical SECOND-TO-LAST, immediately before the
    // OP_RETURN. ALWAYS emitted (even at 0 sats) so the coinbase byte layout equals
    // the verify-side rebuild (generate_share_transaction writes the donation
    // output last-but-one) and the v35 hash_link const-ending
    // (compute_gentx_before_refhash) resumes over the true tail bytes. Skipped only
    // if no donation script is configured (degraded; never in production).
    if (!donation_script.empty()) {
        push_u64_le(coinb1, donation_amount);
        push_varint(coinb1, donation_script.size());
        coinb1.insert(coinb1.end(), donation_script.begin(), donation_script.end());
    }

    // Output last: OP_RETURN with c2pool ref_hash + 8B nonce slot.
    // Script: 6a (OP_RETURN) 28 (PUSH_40) ref_hash(32) nonce(8) — total 42 bytes.
    // The 8B nonce comes from extranonce1+extranonce2 between coinb1 and coinb2.
    if (emit_op_return) {
        push_u64_le(coinb1, /*sats*/ 0);
        coinb1.push_back(0x2a);   // script_len = 42
        coinb1.push_back(0x6a);   // OP_RETURN
        coinb1.push_back(0x28);   // PUSH_40
        coinb1.insert(coinb1.end(), ref_hash.data(), ref_hash.data() + 32);
        // [8B nonce slot — coinb1 ends here; en1+en2 fills it]
    }

    // ── coinb2: locktime only ──
    std::vector<uint8_t> coinb2;
    push_u32_le(coinb2, 0u);  // locktime = 0

    // ── Does the block fit? (bad-blk-weight / bad-blk-sigops) ──
    // The block's weight: job_block_weight (job_block_fit.hpp). The
    // coinbase's sigops are legacy only (x4). The transactions: the
    // template's own "weight" / "sigops"; a transaction without them cannot
    // be measured, and its job does not fit.
    {
        namespace sg = core::coin::sigops;
        const uint64_t cb_weight = job_coinbase_weight(coinb1.size(), coinb2.size(), segwit_active);
        uint32_t cb_sigops = sg::script_sigops(sg::Bytes(scriptsig.data(), scriptsig.size()), false);
        if (segwit_active)
            cb_sigops += sg::script_sigops(sg::Bytes(witness_commitment_script.data(),
                                                     witness_commitment_script.size()), false);
        for (const auto& [script, amount] : outputs)
            cb_sigops += sg::script_sigops(sg::Bytes(script.data(), script.size()), false);
        if (!donation_script.empty())
            cb_sigops += sg::script_sigops(sg::Bytes(donation_script.data(), donation_script.size()), false);
        TemplateTxTotals txs;
        if (auto it = wd->m_data.find("transactions"); it != wd->m_data.end())
            txs = template_tx_totals(*it);
        fit.measured = txs.measured;
        const uint64_t block_weight = job_block_weight(coinb1.size(), coinb2.size(), segwit_active,
                                                       txs.weight, txs.count);
        const int64_t  block_sigops = txs.sigops + static_cast<int64_t>(cb_sigops)
                                    * btc::coin::sigops::BTC_SIGOP_RULES.scale;
        uint32_t prev_w = coinbase_weight_mark_.load(std::memory_order_relaxed);
        while (cb_weight > prev_w
               && !coinbase_weight_mark_.compare_exchange_weak(prev_w, static_cast<uint32_t>(cb_weight))) {
        }
        uint32_t prev_s = coinbase_sigops_mark_.load(std::memory_order_relaxed);
        while (cb_sigops > prev_s && !coinbase_sigops_mark_.compare_exchange_weak(prev_s, cb_sigops)) {
        }
        fit.block_weight    = block_weight;
        fit.block_sigops    = block_sigops;
        fit.coinbase_weight = cb_weight;
        fit.coinbase_sigops = cb_sigops;
        fit.fits = fit.measured && job_block_fits(block_weight, block_sigops);
    }

    core::stratum::CoinbaseResult result;
    result.coinb1 = HexStr(std::span<const uint8_t>(coinb1.data(), coinb1.size()));
    result.coinb2 = HexStr(std::span<const uint8_t>(coinb2.data(), coinb2.size()));

    // ── Snapshot — frozen state matching this coinbase ──
    auto& snap = result.snapshot;
    snap.subsidy                    = coinbasevalue;
    snap.segwit_active              = segwit_active;
    // The job's header from the template this coinbase was built on, so the
    // header's parent and the coinbase's height (BIP34) are one block's. Its
    // time is the template's curtime refreshed to now, never below the
    // template's mintime (as get_current_work_template's).
    snap.has_header      = true;
    snap.gbt_prevhash    = wd->m_data.value("previousblockhash", std::string());
    snap.header_version  = static_cast<uint32_t>(wd->m_data.value("version", 0));
    snap.block_nbits_hex = wd->m_data.value("bits", std::string());
    snap.curtime         = btc::coin::restamp_curtime(wd->m_data, static_cast<uint32_t>(std::time(nullptr)));
    snap.height          = height;
    snap.witness_root               = witness_root_uint;
    if (!witness_commitment_script.empty()) {
        snap.witness_commitment_hex = HexStr(std::span<const uint8_t>(
            witness_commitment_script.data(), witness_commitment_script.size()));
    }
    snap.frozen_ref.share_version   = rh_result.share_version;   // Pillar 1: AutoRatchet-voted
    snap.frozen_ref.desired_version = rh_result.desired_version;
    // Phase 12: source bits/max_bits/absheight/abswork/far_share_hash
    // from the ref_hash_fn result (which already walked the tracker for
    // the same values to feed compute_ref_hash_for_work). With these
    // populated, has_frozen=true in the create_share lambda properly
    // overrides create_local_share_v35's in-function tracker walk —
    // the override values are now correct (matching peers), instead of
    // forcing absheight=0 + share.m_bits=hardcoded-diff-1.
    snap.frozen_ref.bits            = rh_result.bits ? rh_result.bits
                                                      : share_bits_.load();
    snap.frozen_ref.max_bits        = rh_result.max_bits ? rh_result.max_bits
                                                          : share_max_bits_.load();
    snap.frozen_ref.timestamp       = rh_result.timestamp ? rh_result.timestamp
                                                           : share_timestamp;
    snap.frozen_ref.absheight       = rh_result.absheight;
    snap.frozen_ref.abswork         = rh_result.abswork;
    snap.frozen_ref.far_share_hash  = rh_result.far_share_hash;
    snap.frozen_ref.ref_hash        = ref_hash;
    snap.frozen_ref.last_txout_nonce = ref_nonce;
    // Freeze the SAME branches + wtxid root that fed the ref_hash above so the
    // mint (create_local_share_v35) reconstructs byte-identical segwit_data.
    snap.frozen_ref.frozen_merkle_branches = frozen_branches_u256;
    snap.frozen_ref.frozen_witness_root    = witness_root_uint;
    // Merged-mining (NMC AuxPoW): freeze the per-share PPLNS commitment hash
    // and the serialized aux-header blob so the generic downstream plumbing
    // (stratum_server.cpp payload store/restore -> create_local_share) mints a
    // share whose m_merged_coinbase_info / m_merged_payout_hash reproduce THIS
    // job's OP_RETURN ref byte-for-byte. Empty/null when merged-off (no delta
    // vs today). Both come from the SAME rh_result the ref_hash above committed.
    snap.frozen_ref.merged_payout_hash          = rh_result.merged_payout_hash;
    snap.frozen_ref.frozen_merged_coinbase_info = rh_result.frozen_merged_coinbase_info;

    auto txs_field = wd->m_data.find("transactions");
    if (txs_field != wd->m_data.end() && txs_field->is_array()) {
        // a1 + H5 memo: build the per-tx hex vector ONCE and hand the snapshot a
        // shared_ptr to it (copies along CoinbaseResult -> JobSnapshot -> JobEntry
        // become refcount bumps, not deep copies of the full mempool tx hex).
        // The memo seam goes one further: it keys a single-slot cache to a
        // fingerprint over the merkle leaf set (wd->m_hashes) and each tx's
        // wtxid (its serialized bytes, witness included), so a repeat call
        // against an UNCHANGED tx set reuses the cached shared_ptr instead of
        // re-serializing the whole mempool -- the dominant churn site in the
        // 2026-06-02 heaptrack (768MB / 1.2M calls); a tx whose witness
        // changed under the same txid is a new key. The seam does no
        // locking; build_connection_coinbase runs on connection threads, so
        // guard the memo members with template_mutex_.
        std::lock_guard<std::mutex> lk(template_mutex_);
        snap.tx_data = btc::stratum::detail::tx_data_memo_get_or_build(
            wd->m_hashes, *txs_field, tx_data_fp_, tx_data_memo_);
    }

    // The job's own leaf set: its branches fold to the root over the
    // template's txids, and its tx_data carries one transaction per txid. A
    // job that fails either would win a block the network refuses
    // (bad-txnmrklroot): it is not served. The branches and tx_data come from
    // `wd` alone, so one check per template object.
    {
        bool checked = false, ok = false;
        {
            std::lock_guard<std::mutex> lk(template_mutex_);
            if (merkle_checked_wd_.lock() == wd) {
                checked = true;
                ok = merkle_checked_ok_;
            }
        }
        if (!checked) {
            ok = job_leaves_ok(frozen_branches_u256, wd->m_hashes,
                               snap.tx_data ? snap.tx_data->size() : 0);
            std::lock_guard<std::mutex> lk(template_mutex_);
            merkle_checked_wd_ = wd;
            merkle_checked_ok_ = ok;
        }
        if (!ok) {
            const uint64_t refused = jobs_refused_merkle_.fetch_add(1, std::memory_order_relaxed) + 1;
            if (log_due(merkle_log_at_, kRefusalLogIntervalSec))
                LOG_ERROR << "[BTC-STRATUM] no job: its merkle branches do not fold to the root over its own "
                          << wd->m_hashes.size() << " txids, or its transactions ("
                          << (snap.tx_data ? snap.tx_data->size() : 0)
                          << ") are not one per txid (refused so far: " << refused << ")";
            core::stratum::CoinbaseResult held;
            held.held = true;
            held.held_reason = "the job's merkle branches do not match its own transactions";
            return held;
        }
    }
    snap.merkle_branches = std::move(branch_hexes);

    return result;
}

// ─────────────────────────────────────────────────────────────────────────────
// IWorkSource: share submission — Stage 4d (the hot path).
// ─────────────────────────────────────────────────────────────────────────────

std::string job_miner_name(const core::stratum::JobSnapshot& job, const std::string& username,
                           bool testnet)
{
    if (job.has_payout && !job.payout_script.empty()) {
        std::string addr = core::script_to_address(job.payout_script, /*is_litecoin=*/false, testnet);
        if (!addr.empty())
            return addr;
    }
    return username;
}

nlohmann::json BTCWorkSource::mining_submit(
    const std::string& username, const std::string& job_id,
    const std::string& extranonce1, const std::string& extranonce2,
    const std::string& ntime, const std::string& nonce,
    const std::string& /*request_id*/,
    const std::map<uint32_t, std::vector<unsigned char>>& merged_addresses,
    const core::stratum::JobSnapshot* job)
{
    // Stratum-style JSON-RPC error payload (false + [code, message, null]).
    auto reject = [](int code, const char* msg) {
        return nlohmann::json::array({
            false, nlohmann::json::array({code, msg, nullptr})
        });
    };

    if (!job) {
        LOG_WARNING << "[BTC-STRATUM] submit reject (no JobSnapshot): user=" << username
                    << " job=" << job_id;
        return reject(21, "Job not found");
    }

    // The extranonces must fill the coinbase's 8-byte nonce slot: any other
    // length gives another coinbase than the one the job measured and
    // committed to.
    if (!extranonces_fill_slot(extranonce1, extranonce2)) {
        const uint64_t refused = submits_refused_extranonce_.fetch_add(1, std::memory_order_relaxed) + 1;
        if (log_due(extranonce_log_at_, kRefusalLogIntervalSec))
            LOG_WARNING << "[BTC-STRATUM] submit reject: extranonce2 of " << extranonce2.size()
                        << " hex digits (with extranonce1 of " << extranonce1.size()
                        << ") does not fill the 8-byte nonce slot: user=" << username
                        << " (refused so far: " << refused << ")";
        return reject(20, "Invalid extranonce2 length");
    }

    // ── Reconstruct full 80-byte block header from JobSnapshot + miner inputs ──
    //
    // 1. Coinbase = coinb1 ‖ extranonce1 ‖ extranonce2 ‖ coinb2
    // 2. coinbase_txid = SHA256d(coinbase) — non-witness for this stub
    // 3. merkle_root = ascend through frozen merkle branches starting from txid
    // 4. header = version(LE) ‖ prev_hash(LE) ‖ merkle_root ‖ ntime(LE)
    //             ‖ nbits(LE) ‖ nonce(LE)         (80 bytes total)
    // 5. pow_hash = SHA256d(header)
    // 6. Compare to block target + share target → classify

    auto coinb1_bytes = ParseHex(job->coinb1);
    auto en1_bytes    = ParseHex(extranonce1);
    auto en2_bytes    = ParseHex(extranonce2);
    auto coinb2_bytes = ParseHex(job->coinb2);

    std::vector<uint8_t> coinbase;
    coinbase.reserve(coinb1_bytes.size() + en1_bytes.size() + en2_bytes.size() + coinb2_bytes.size());
    coinbase.insert(coinbase.end(), coinb1_bytes.begin(), coinb1_bytes.end());
    coinbase.insert(coinbase.end(), en1_bytes.begin(),    en1_bytes.end());
    coinbase.insert(coinbase.end(), en2_bytes.begin(),    en2_bytes.end());
    coinbase.insert(coinbase.end(), coinb2_bytes.begin(), coinb2_bytes.end());

    uint256 coinbase_txid = Hash(std::span<const uint8_t>(coinbase.data(), coinbase.size()));

    // Ascend the stratum merkle branches. Branches are wire-formatted as
    // LE-internal bytes (see get_stratum_merkle_branches comment) — must
    // be parsed with ParseHex+memcpy, NOT SetHex (which reverses bytes).
    uint256 merkle_root = coinbase_txid;
    for (const auto& branch_hex : job->merkle_branches) {
        uint256 b;
        auto bb = ParseHex(branch_hex);
        if (bb.size() == 32) std::memcpy(b.begin(), bb.data(), 32);
        merkle_root = btc::coin::merkle_hash_pair(merkle_root, b);
    }

    // Build the 80-byte header (all little-endian little-endian).
    // prev_hash arrives in BE display-hex; reverse to internal byte order.
    auto prevhash_be = ParseHex(job->gbt_prevhash);
    std::vector<uint8_t> prevhash_le(prevhash_be.rbegin(), prevhash_be.rend());

    // 80-byte block header. version comes from the JobSnapshot as a uint32
    // (decimal). TODO(version-rolling): when BIP 310 is wired, the miner's
    // submitted version may differ from job->version within POOL_VERSION_MASK
    // — accept and use the miner's version then.
    std::vector<uint8_t> header;
    header.reserve(80);
    push_u32_le(header, job->version);
    header.insert(header.end(), prevhash_le.begin(), prevhash_le.end());
    header.insert(header.end(), merkle_root.data(), merkle_root.data() + 32);
    push_u32_le(header, parse_be_hex_u32(ntime));
    push_u32_le(header, parse_be_hex_u32(job->nbits));      // share-target bits in header
    push_u32_le(header, parse_be_hex_u32(nonce));

    uint256 pow_hash = Hash(std::span<const uint8_t>(header.data(), header.size()));

    // The merkle root of this header is the job's own: the job's branches and
    // its tx_data were frozen from one template, and the job was checked
    // against its own leaves when it was built (job_merkle_check.hpp). The
    // current template is not compared here: it follows the mempool, and a
    // job built before a mempool change is not a fault.

    // Decode share target (separate from block target — pre-this-fix we
    // were comparing pow_hash against block target which is network
    // difficulty, so every share got rejected as low-diff. The miner
    // submits when their hash beats the per-session set_difficulty
    // target; we validate against the per-job share_bits (compact form
    // set by IWorkSource via get_share_bits()).
    uint256 share_target;
    if (job->share_bits != 0) {
        share_target.SetCompact(job->share_bits);
    } else {
        // Fallback for jobs frozen before share_bits was set — be
        // permissive: use the loosest possible target so PoW classifier
        // doesn't silently reject everything.
        share_target.SetCompact(/*diff 1*/ 0x1d00ffff);
    }

    uint256 block_target;
    block_target.SetCompact(parse_be_hex_u32(
        job->block_nbits.empty() ? job->nbits : job->block_nbits));

    auto pow_hex_short = pow_hash.GetHex().substr(0, 16);

    // ── Sharechain write (#887) ───────────────────────────────────────────
    // Phase 11 dispatch to create_share_fn_, which builds a v35
    // PaddingBugfixShare, adds it to btc::ShareTracker, broadcasts to peers
    // and bumps the local best. If the callback is unset (degraded mode) we
    // just log the acceptance — miner gets a success reply but the share
    // doesn't earn sharechain credit.
    //
    // SHARED by both accept classes: block_target <= share_target, so a solve
    // that meets the block target meets the share target too — it is the
    // highest-work share this node will ever produce, and the sharechain and
    // the coin blockchain are independent systems. Before #887 the won-block
    // arm returned without ever reaching this seam, forfeiting our own PPLNS
    // weight in the very window the block pays out from and denying peers our
    // best work. LTC has always written on both classes (web_server.cpp).
    //
    // ORDERING — reward invariant: on the won-block arm this runs AFTER the
    // block has already been dispatched, never before. create_share_fn_ takes
    // the exclusive tracker lock, can decline, and can throw; the block submit
    // must never sit behind any of that.
    //
    // CONSENSUS: unchanged. Share construction, target derivation and
    // serialisation live entirely inside the (untouched) create_local_share
    // seam — this changes only WHETHER it is invoked, not what it builds.
    auto write_solved_share = [&](bool won_block) {
        const char* tag = won_block ? "[BTC-STRATUM-BLOCK-SHARE]"
                                    : "[BTC-STRATUM-SHARE]";
        CreateShareFn create_fn;
        {
            std::lock_guard<std::mutex> lk(callback_mutex_);
            create_fn = create_share_fn_;
        }

        uint256 share_hash;
        std::vector<unsigned char> share_payout_script;   // the found-block record's miner
        bool no_payout = false;   // the job's coinbase committed no payout: no share
        if (create_fn) {
            // The share's payout. A stratum job carries the payout its coinbase
            // (its ref_hash) committed, fixed when the session built the job
            // (JobSnapshot::has_payout / payout_script): the share carries
            // exactly that one, whatever the session's login is at submit time.
            // The stratum session sets it on every job it builds with a
            // per-connection coinbase; only a snapshot without it (a caller
            // other than the stratum session) takes the username's.
            // Node-owner fee (p2pool -f/--fee): apply the SAME deterministic
            // substitution build_connection_coinbase used at job-build time, so
            // the share this mint commits carries the identity the frozen job
            // coinbase (and its OP_RETURN ref_hash) already paid — otherwise a
            // substituted share hits the #1394 gentx-mismatch decline. Inputs
            // (job->prev_share_hash, session extranonce1, miner script) are the
            // exact ones the build side rolled on. Default (fee off) => identity.
            // #961: validate the payout address against BTC's OWN version bytes
            // / HRP before building a script. The chain-agnostic
            // address_to_script() would repurpose a foreign-coin address into a
            // BTC script and MISDIRECT the miner's funds; a Foreign address here
            // yields an empty script — the same behaviour as an unparseable
            // address (share added locally, no wrong-coin payment). The accepted
            // set is REGISTRY-SOURCED (btc::address_acceptance) and derived from
            // the TRUE network (mainnet/testnet/regtest) so a --regtest payout
            // address is accepted rather than rejected as Foreign.
            std::vector<unsigned char> miner_script;
            if (job->has_payout) {
                miner_script = job->payout_script;
            } else {
                auto amatch = core::classify_address_for_coin(
                    username, btc::address_acceptance(is_testnet_, is_regtest_),
                    miner_script);
                if (amatch == core::AddressCoinMatch::Foreign)
                    LOG_WARNING << "[BTC-STRATUM] REJECTED foreign-coin payout "
                                   "address (user=" << username << ") — not a BTC "
                                   "address; refusing to misdirect funds";
            }
            auto payout_script = effective_payout_script(
                miner_script, job->prev_share_hash, extranonce1);
            // The job's merged scripts, as build_connection_coinbase gave the
            // ref (none on a node-fee job).
            const MergedScripts job_merged = payout_script == miner_script
                ? MergedScripts(merged_addresses.begin(), merged_addresses.end())
                : MergedScripts{};
            share_payout_script = payout_script;

            // A job whose coinbase committed no payout (built before the
            // session's login): no share. The block and any merged block this
            // solve meets go out regardless.
            no_payout = job->has_payout && payout_script.empty();
            if (no_payout) {
                LOG_INFO << tag << " no share: the job's coinbase committed no payout user=" << username
                         << " pow_hash=" << pow_hex_short << " job=" << job_id;
            } else {
                try {
                    share_hash = create_fn(coinbase, header, *job, payout_script, job_merged);
                } catch (const std::exception& e) {
                    LOG_WARNING << tag << " create_share_fn threw: "
                                << e.what() << " — share not added";
                }
            }
        }

        if (!share_hash.IsNull()) {
            LOG_INFO << tag << " ACCEPTED + ADDED user=" << username
                     << " share_hash=" << share_hash.GetHex().substr(0, 16)
                     << " pow_hash="   << pow_hex_short
                     << " job=" << job_id;
        } else if (create_fn && !no_payout) {
            // Callback was wired but couldn't add (tracker busy, prev_share
            // unknown, PoW recheck failed inside create_local_share, etc.).
            // Miner still gets a success reply since their PoW was valid.
            LOG_INFO << tag << " accepted (deferred) user=" << username
                     << " pow_hash=" << pow_hex_short
                     << " job=" << job_id;
        } else {
            // No callback wired — degraded mode (proxy without sharechain).
            LOG_INFO << tag << " accepted (no-tracker) user=" << username
                     << " pow_hash=" << pow_hex_short
                     << " job=" << job_id;
        }

        // ── Merged-mining: submit any aux (NMC) block THIS share solves ──
        // Analog of MiningInterface::check_merged_mining (web_server.cpp:406,
        // called on every accepted stratum share :9124). The aux target is far
        // below the parent share target, so this must run per ACCEPTED SHARE,
        // not only on a won parent block — most found NMC blocks ride ordinary
        // shares. try_submit_merged_blocks self-gates on the aux target
        // (merged_mining.cpp:880-900), rebuilds the AuxPoW proof from the frozen
        // aux header committed in THIS job's coinbase (keyed by its block hash
        // in frozen_history), and relays via the #1390 CoinBroadcaster. BTC
        // coinb1/coinb2 are witness-free by construction — correct for the
        // AuxPoW parent-coinbase merkle branch. On the won-block arm this runs
        // AFTER the parent block was already dispatched (reward invariant).
        if (mm_manager_ && mm_manager_->has_chains()) {
            try {
                std::string parent_header_hex =
                    HexStr(std::span<const uint8_t>(header.data(), 80));
                std::string parent_coinbase_hex =
                    job->coinb1 + extranonce1 + extranonce2 + job->coinb2;
                auto submit = [&]() {
                    mm_manager_->try_submit_merged_blocks(
                        parent_header_hex, parent_coinbase_hex,
                        job->merkle_branches, 0, pow_hash);
                };
                MergedSubmitScopeFn scope_fn;
                {
                    std::lock_guard<std::mutex> lk(callback_mutex_);
                    scope_fn = merged_submit_scope_fn_;
                }
                if (scope_fn) {
                    // The found NMC block's record: this share's miner, the
                    // share and the BTC block id (pow_hash is SHA256d of the
                    // header).
                    MergedSubmitInfo info;
                    info.parent_hash      = pow_hash.GetHex();
                    info.parent_prev_hash = job->gbt_prevhash;
                    info.miner            = job_miner_name(*job, username, is_testnet_ || is_regtest_);
                    info.miner_script     = share_payout_script;
                    if (!share_hash.IsNull())
                        info.share_hash = share_hash.GetHex();
                    scope_fn(info, submit);
                } else {
                    submit();
                }
            } catch (const std::exception& e) {
                LOG_WARNING << "[BTC-MM] try_submit_merged_blocks threw: " << e.what();
            }
        }
    };

    // ── Classify ──────────────────────────────────────────────────────────

    if (!(pow_hash > block_target)) {
        // pow_hash <= block_target → BLOCK FOUND.
        uint32_t height = 0;
        if (auto tip = chain_.tip(); tip) height = tip->height + 1;

        LOG_WARNING << "[BTC-STRATUM-BLOCK] *** BLOCK FOUND *** user=" << username
                    << " height~=" << height
                    << " pow_hash=" << pow_hex_short
                    << " job=" << job_id;

        // Build the full serialized block: header ‖ tx_count ‖ coinbase ‖ other_txs.
        // For segwit-active templates the coinbase MUST be serialized in BIP 144
        // form with the 32-byte witness reserved value as its single witness
        // stack item — bitcoind validates the OP_RETURN aa21a9ed commitment by
        // hashing (witness_root || reserved_value), and a missing witness here
        // makes that hash mismatch → block rejected as bad-witness-merkle-match.
        //
        // BIP 144 witness format inserts a marker(0x00) + flag(0x01) right
        // after the 4-byte version, and witness data right before the
        // 4-byte locktime. Coinbase witness = 1 stack item = WITNESS_RESERVED_VALUE.
        std::vector<uint8_t> coinbase_serialized = coinbase;
        if (job->segwit_active) {
            // Insert marker+flag after version (offset 4)
            const std::array<uint8_t, 2> marker_flag = {0x00, 0x01};
            coinbase_serialized.insert(coinbase_serialized.begin() + 4,
                marker_flag.begin(), marker_flag.end());
            // Append witness BEFORE locktime (last 4 bytes):
            //   [stack_count = 1][item_len = 0x20][WITNESS_RESERVED_VALUE 32B]
            // The stack item MUST be the SAME reserved value hashed into the BIP141
            // commitment output above ('[P2Pool]'*4) — bitcoind validates the
            // aa21a9ed commitment as SHA256d(witness_root || reserved_value), so a
            // mismatch here (e.g. 32 zero bytes) would make a real won block
            // rejected as bad-witness-merkle-match.
            std::array<uint8_t, 34> witness_bytes{};
            witness_bytes[0] = 0x01;  // stack_count
            witness_bytes[1] = 0x20;  // item_len = 32
            std::memcpy(witness_bytes.data() + 2, WITNESS_RESERVED_VALUE.data(), 32);
            coinbase_serialized.insert(coinbase_serialized.end() - 4,
                witness_bytes.begin(), witness_bytes.end());
        }

        // a1: lazy materialize the tx hex at submit time (the only reader).
        static const std::vector<std::string> kEmptyTxData;
        const std::vector<std::string>& txs =
            job->tx_data ? *job->tx_data : kEmptyTxData;

        std::vector<uint8_t> block_bytes;
        block_bytes.reserve(80 + 9 + coinbase_serialized.size() + txs.size() * 256);
        block_bytes.insert(block_bytes.end(), header.begin(), header.end());

        push_varint(block_bytes, 1 + txs.size());  // total tx count
        block_bytes.insert(block_bytes.end(),
            coinbase_serialized.begin(), coinbase_serialized.end());
        for (const auto& tx_hex : txs) {
            auto tx_bytes = ParseHex(tx_hex);
            block_bytes.insert(block_bytes.end(), tx_bytes.begin(), tx_bytes.end());
        }

        // A won block is a full subsidy: it must NEVER be silently dropped.
        // submit_block_fn_ relays via P2P (primary) and falls back to the
        // submitblock RPC; it returns true iff the block reached at least one
        // sink. If it reaches neither (false / throw / no fn wired) we scream.
        bool reached_network = false;
        if (submit_block_fn_) {
            try {
                reached_network = submit_block_fn_(block_bytes, height);
            } catch (const std::exception& e) {
                LOG_ERROR << "[BTC-STRATUM-BLOCK] submit_block_fn threw: " << e.what();
            }
            if (!reached_network) {
                LOG_ERROR << "[BTC-STRATUM-BLOCK] WON BLOCK height=" << height
                          << " reached NEITHER P2P nor RPC — lost subsidy!";
            }
        } else {
            LOG_ERROR << "[BTC-STRATUM-BLOCK] no submit_block_fn wired — WON BLOCK height="
                      << height << " not broadcast — lost subsidy!";
        }

        // The block's own body against its header, strictly after the
        // dispatch above (nothing here can delay or gate it): the root over
        // the txids of the transactions it carries must be its header's.
        // Logged only.
        {
            const WonBlockBodyCheck chk = check_won_block_body(
                std::span<const unsigned char>(block_bytes.data(), block_bytes.size()));
            if (chk.ok) {
                LOG_INFO << "[BTC-STRATUM-BLOCK] merkle check OK (" << chk.tx_count << " txs)";
            } else {
                won_blocks_merkle_mismatch_.fetch_add(1, std::memory_order_relaxed);
                LOG_ERROR << "[BTC-STRATUM-BLOCK] merkle check FAILED: " << chk.reason
                          << " header_root=" << chk.header_root.GetHex()
                          << " body_root=" << chk.body_root.GetHex()
                          << " txs=" << chk.tx_count;
            }
        }

        // #887: the won block is a SHARE too. The dispatch above has already
        // happened, so nothing here can delay, gate or endanger the block
        // submit — the sharechain write is strictly downstream of it.
        write_solved_share(/*won_block=*/true);

        // Update worker stats (block-find counts as accepted)
        {
            std::lock_guard<std::mutex> lk(workers_mutex_);
            for (auto& [_, w] : workers_) {
                if (w.username == username) { w.accepted++; break; }
            }
        }
        return nlohmann::json(true);
    }

    if (!(pow_hash > share_target)) {
        // pow_hash <= share_target → share meets sharechain target.
        write_solved_share(/*won_block=*/false);

        {
            std::lock_guard<std::mutex> lk(workers_mutex_);
            for (auto& [_, w] : workers_) {
                if (w.username == username) { w.accepted++; break; }
            }
        }
        return nlohmann::json(true);
    }

    // pow_hash > share_target → low-difficulty rejection.
    {
        std::lock_guard<std::mutex> lk(workers_mutex_);
        for (auto& [_, w] : workers_) {
            if (w.username == username) { w.rejected++; break; }
        }
    }
    return reject(23, "Low difficulty share");
}

// ─────────────────────────────────────────────────────────────────────────────
// BTC-specific control surface
// ─────────────────────────────────────────────────────────────────────────────

void BTCWorkSource::set_best_share_hash_fn(std::function<uint256()> fn)
{
    std::lock_guard<std::mutex> lk(best_share_mutex_);
    best_share_hash_fn_ = std::move(fn);
}

void BTCWorkSource::set_pplns_fn(PplnsFn fn)
{
    std::lock_guard<std::mutex> lk(callback_mutex_);
    pplns_fn_ = std::move(fn);
}

void BTCWorkSource::set_v35_outputs_fn(V35OutputsFn fn)
{
    std::lock_guard<std::mutex> lk(callback_mutex_);
    v35_outputs_fn_ = std::move(fn);
}

void BTCWorkSource::set_author_version_fn(std::function<int64_t()> fn)
{
    std::lock_guard<std::mutex> lk(callback_mutex_);
    author_version_fn_ = std::move(fn);
}

std::string BTCWorkSource::authorize_refusal(const std::string& username) const
{
    // The share gate first: no login while the node still downloads shares.
    if (std::string why = job_gate_.reason(); !why.empty())
        return why;
    std::function<int64_t()> author_version_fn;
    {
        std::lock_guard<std::mutex> lk(callback_mutex_);
        author_version_fn = author_version_fn_;
    }
    if (!author_version_fn || username.empty() || author_version_fn() >= 36)
        return {};
    // The login's own-coin payout script, as its jobs pay it; other logins
    // (another chain's address, an invalid one) are decided elsewhere.
    std::vector<unsigned char> script;
    if (core::classify_address_for_coin(username, btc::address_acceptance(is_testnet_, is_regtest_), script)
            != core::AddressCoinMatch::Own
        || script.empty())
        return {};
    if (!btc::v35_share_address_for_script(script, btc::v35_address_net(is_testnet_)).empty())
        return {};
    return "this chain mints V35 shares, which carry only a base58 P2PKH or P2SH address or a "
           "bech32 v0 address (P2WPKH, or P2WSH whose program starts and ends with a byte of "
           "0x10 or above); this payout address has no such form";
}

void BTCWorkSource::set_ref_hash_fn(RefHashFn fn)
{
    std::lock_guard<std::mutex> lk(callback_mutex_);
    ref_hash_fn_ = std::move(fn);
}

void BTCWorkSource::set_share_version_epoch_fn(ShareVersionEpochFn fn)
{
    std::lock_guard<std::mutex> lk(callback_mutex_);
    share_version_epoch_fn_ = std::move(fn);
}

void BTCWorkSource::set_create_share_fn(CreateShareFn fn)
{
    std::lock_guard<std::mutex> lk(callback_mutex_);
    create_share_fn_ = std::move(fn);
}

double BTCWorkSource::compute_share_difficulty(
    const std::string& coinb1, const std::string& coinb2,
    const std::string& extranonce1, const std::string& extranonce2,
    const std::string& ntime, const std::string& nonce,
    uint32_t version, const std::string& prevhash_hex,
    const std::string& nbits_hex,
    const std::vector<std::string>& merkle_branches) const
{
    // Mirror of MiningInterface::calculate_share_difficulty (web_server.cpp)
    // but with SHA256d instead of scrypt for the PoW step. This is the
    // function whose return value gates pseudoshare acceptance in
    // stratum_server.cpp's handle_submit — getting this wrong (falling
    // back to LTC's scrypt) makes EVERY BTC submission look like garbage
    // diff and reject at the vardiff gate. Bitaxe testing 2026-05-01.

    // Reconstruct full coinbase: coinb1 || en1 || en2 || coinb2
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
    uint256 coinbase_txid = Hash(std::span<const uint8_t>(coinbase.data(), coinbase.size()));

    // Ascend stratum merkle branches. Branches are wire-formatted as LE
    // internal byte order (despite looking like BE display hex) — the
    // miner does `hex2bin` and feeds bytes directly into SHA256d.  Match
    // LTC's reconstruct_merkle_root (web_server.cpp:1330) which parses
    // via ParseHex + memcpy, NOT SetHex (which would reverse bytes and
    // produce a totally different merkle root than the miner computed).
    uint256 merkle_root = coinbase_txid;
    for (const auto& bhex : merkle_branches) {
        uint256 b;
        auto bb = ParseHex(bhex);
        if (bb.size() == 32) std::memcpy(b.begin(), bb.data(), 32);
        merkle_root = btc::coin::merkle_hash_pair(merkle_root, b);
    }

    // Build 80-byte header. prevhash arrives as BE display hex; reverse
    // to LE for header bytes.
    auto prevhash_be = ParseHex(prevhash_hex);
    std::vector<uint8_t> prevhash_le(prevhash_be.rbegin(), prevhash_be.rend());

    std::vector<uint8_t> header;
    header.reserve(80);
    push_u32_le(header, version);
    header.insert(header.end(), prevhash_le.begin(), prevhash_le.end());
    header.insert(header.end(), merkle_root.data(), merkle_root.data() + 32);
    push_u32_le(header, parse_be_hex_u32(ntime));
    push_u32_le(header, parse_be_hex_u32(nbits_hex));
    push_u32_le(header, parse_be_hex_u32(nonce));
    if (header.size() != 80) return 0.0;

    // SHA256d the header → pow_hash
    uint256 pow_hash = Hash(std::span<const uint8_t>(header.data(), header.size()));

    // diff = max_target / pow_hash (max_target = bitcoin diff-1 target)
    if (pow_hash.IsNull()) return 0.0;
    double diff = chain::target_to_difficulty(pow_hash);

    // Diagnostic — only first 5 to avoid spam. Detailed dump so we can
    // reproduce the bitaxe's expected hash off-line and pinpoint the
    // header-reconstruction bug (coinbase txid? merkle ascent? prevhash
    // byte-order? version-rolling convention?).
    {
        static std::atomic<int> diag{0};
        if (diag.fetch_add(1) < 5) {
            static const char* HX = "0123456789abcdef";
            auto to_hex = [&](const std::vector<uint8_t>& v) {
                std::string s; s.reserve(v.size()*2);
                for (auto b : v) { s += HX[b>>4]; s += HX[b&0xf]; }
                return s;
            };
            std::string hdr_hex; for (auto b : header) { hdr_hex += HX[b>>4]; hdr_hex += HX[b&0xf]; }
            LOG_INFO << "[BTC-DIFF] hdr=" << hdr_hex
                     << " pow=" << pow_hash.GetHex().substr(0,16)
                     << " diff=" << diff
                     << " ver=" << version << " ntime=" << ntime
                     << " nbits=" << nbits_hex << " nonce=" << nonce
                     << " en2=" << extranonce2;
            LOG_INFO << "[BTC-DIFF-CB] coinb1=" << coinb1
                     << " en1=" << extranonce1
                     << " en2=" << extranonce2
                     << " coinb2=" << coinb2;
            LOG_INFO << "[BTC-DIFF-CB] coinbase_full=" << to_hex(coinbase)
                     << " coinbase_txid_LE=" << HexStr(std::span<const uint8_t>(coinbase_txid.data(), 32))
                     << " coinbase_txid_BE=" << coinbase_txid.GetHex();
            for (size_t i = 0; i < merkle_branches.size(); ++i) {
                LOG_INFO << "[BTC-DIFF-MR] step=" << i
                         << " branch=" << merkle_branches[i];
            }
            LOG_INFO << "[BTC-DIFF-MR] merkle_root_LE="
                     << HexStr(std::span<const uint8_t>(merkle_root.data(), 32))
                     << " prevhash_in=" << prevhash_hex;
        }
    }
    return diff;
}

void BTCWorkSource::set_donation_script(std::vector<unsigned char> script)
{
    std::lock_guard<std::mutex> lk(callback_mutex_);
    donation_script_ = std::move(script);
}

void BTCWorkSource::set_node_owner_fee(double pct, std::vector<unsigned char> script)
{
    std::lock_guard<std::mutex> lk(callback_mutex_);
    node_owner_fee_pct_ = pct;
    node_owner_script_  = std::move(script);
}

// Deterministic per-(tip, connection) node-fee roll. Job build
// (build_connection_coinbase) rolls it on the job's payout, and submit
// (mining_submit) rolls it again on the same payout, which the job carries
// (JobSnapshot::payout_script); a random template-side roll would make the
// created share's committed identity mismatch the frozen job coinbase — exactly
// the #1394 gentx-mismatch decline class. A pure function of data BOTH sites
// hold (prev_share_hash + the session extranonce1 + the miner script) keeps
// template + share + verify coherent with no job-state carry: prev_share_hash
// re-rolls the decision every share interval (statistically p2pool's per-getwork
// roll, work.py:1592), extranonce1 decorrelates concurrent connections. The fee
// is NOT a coinbase output — it is a payout-identity substitution that flows
// into the share's existing committed pubkey_hash/address, so attempt_verify
// reproduces the resulting coinbase byte-for-byte with zero verify changes.
std::vector<unsigned char> BTCWorkSource::effective_payout_script(
    const std::vector<unsigned char>& miner_script,
    const uint256& prev_share_hash,
    const std::string& extranonce1_hex) const
{
    double pct;
    std::vector<unsigned char> owner;
    {
        std::lock_guard<std::mutex> lk(callback_mutex_);
        pct   = node_owner_fee_pct_;
        owner = node_owner_script_;
    }
    if (pct <= 0.0 || owner.empty() || miner_script.empty())
        return miner_script;

    std::vector<uint8_t> buf;
    buf.reserve(32 + extranonce1_hex.size() + miner_script.size());
    uint256 psh = prev_share_hash;  // non-const copy: core::uint256 begin()/end() are non-const-only
    buf.insert(buf.end(), psh.begin(), psh.end());
    buf.insert(buf.end(), extranonce1_hex.begin(), extranonce1_hex.end());
    buf.insert(buf.end(), miner_script.begin(), miner_script.end());

    uint256 h = Hash(std::span<const uint8_t>(buf.data(), buf.size()));
    // First 8 bytes as a little-endian u64 (no dependency on a uint256 accessor
    // name); modulo 100000 gives 0.001%-granular rolls.
    uint64_t roll = 0;
    for (int i = 0; i < 8; ++i)
        roll |= static_cast<uint64_t>(h.begin()[i]) << (8 * i);
    roll %= 100000;

    return (static_cast<double>(roll) < pct * 1000.0) ? owner : miner_script;
}

}  // namespace btc::stratum