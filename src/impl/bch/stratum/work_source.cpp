// SPDX-License-Identifier: AGPL-3.0-or-later
// bch::stratum::BCHWorkSource — slice-c implementation.
//
// Implements the read-only state accessors, per-connection worker
// bookkeeping, and the WORK-ASSEMBLY read path that bridges the
// coin-agnostic core::StratumServer to BCH work generation off
// bch::coin::TemplateBuilder::build_template:
//
//   - cached_template()            single-slot template memo (template cache)
//   - get_current_work_template()  GBT-shaped json for mining.notify
//   - get_stratum_merkle_branches()coinbase-left merkle siblings (CTOR order)
//   - get_coinbase_parts()         trivial fallback split
//   - get_current_gbt_prevhash()   tip display-hex for clean_jobs dedup
//   - worker registry + atomics
//
// DEFERRED to slice-d (share-WRITE / validation hot path, left as safe
// defaults here so the TU links and the read path is exercisable):
//   - build_connection_coinbase()  full PPLNS + ref_hash coinbase build
//   - mining_submit()              SHA256d classify + sharechain add + won-block
//   - compute_share_difficulty()   per-submission SHA256d difficulty
//
// BCH divergences from the BTC work source are confined here: no SegWit
// (non-witness coinbase + merkle throughout), CashTokens transparent-carry
// (build_template hands token-prefixed txs through unchanged), ABLA budget
// owned by TemplateBuilder. Per-coin isolation: bch tree only.

#include <impl/bch/stratum/work_source.hpp>

#include <impl/bch/stratum/coinbase_outputs.hpp>  // assemble_v36_coinbase_outputs
#include <impl/bch/stratum/coinbase_slot_guard.hpp> // coinb1_ends_in_commitment_slot

#include <impl/bch/coin/block_assembly.hpp>    // verify_assembled_block (won-block self-check)
#include <impl/bch/coinbase_commitment.hpp>           // build_bip34_height_push (BCHN CScript() << h)
#include <impl/bch/coin/header_chain.hpp>
#include <impl/bch/coin/mempool.hpp>
#include <impl/bch/coin/merkle.hpp>            // merkle_hash_pair (CTOR SHA256d)
#include <impl/bch/coin/header_ibd.hpp>        // headers_caught_up (header IBD job hold)
#include <impl/bch/coin/template_builder.hpp>  // build_template + rpc::WorkData
#include <impl/bch/config_pool.hpp>            // PoolConfig::max_target (G2 cold-start floor)
#include <impl/bch/config_coin.hpp>            // bch::address_acceptance (#961 registry-sourced payout check)
#include <impl/bch/v35_address.hpp>            // v35_script_to_address (v35 share address form)

#include <core/log.hpp>
#include <btclibs/util/strencodings.h>         // HexStr

#include <ctime>
#include <cstdlib>   // std::getenv (BCH_DEMO_BLOCK_BITS isolated-net pin)
#include <span>
#include <utility>

#include <core/address_utils.hpp>             // address_to_script (share write path)
#include <core/hash.hpp>                      // Hash (SHA256d)
#include <core/target_utils.hpp>              // chain::target_to_difficulty
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <memory>

namespace {

// Little-endian Bitcoin-wire byte helpers (shared with BTC; non-witness here).
inline void push_u32_le(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xff));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xff));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xff));
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xff));
}
inline void push_u64_le(std::vector<uint8_t>& v, uint64_t x) {
    for (int i = 0; i < 8; ++i)
        v.push_back(static_cast<uint8_t>((x >> (i * 8)) & 0xff));
}
inline void push_varint(std::vector<uint8_t>& v, uint64_t n) {
    if (n < 0xfd) { v.push_back(static_cast<uint8_t>(n)); }
    else if (n <= 0xffff) {
        v.push_back(0xfd);
        v.push_back(static_cast<uint8_t>(n & 0xff));
        v.push_back(static_cast<uint8_t>((n >> 8) & 0xff));
    } else if (n <= 0xffffffff) {
        v.push_back(0xfe); push_u32_le(v, static_cast<uint32_t>(n));
    } else { v.push_back(0xff); push_u64_le(v, n); }
}
inline uint32_t parse_be_hex_u32(const std::string& str) {
    uint32_t v = 0; std::sscanf(str.c_str(), "%x", &v); return v;
}

}  // anonymous namespace

namespace bch::stratum {

BCHWorkSource::BCHWorkSource(bch::coin::HeaderChain&       chain,
                             bch::coin::Mempool&           mempool,
                             bool                          is_testnet,
                             SubmitBlockFn                 submit_fn,
                             core::stratum::StratumConfig  config)
    : chain_(chain)
    , mempool_(mempool)
    , is_testnet_(is_testnet)
    , submit_block_fn_(std::move(submit_fn))
    , config_(std::move(config))
{
    // Idle keepalive-notify (cross-coin reuse of DASH's D9 mitigation): many
    // ASIC/proxy clients drop a pool connection that receives no mining.notify
    // within ~60 s. Re-notify the CURRENT job (non-clean, so no ASIC work reset
    // and NO work-generation bump) every 25 s -- comfortably under any
    // reasonable client watchdog -- so idle BCH sessions stay stable backups.
    // Transport/liveness only; ZERO wire-byte and consensus change.
    config_.keepalive_notify_sec = 25;
    // A job is issued only with the atomic header snapshot the per-connection
    // coinbase carries (build_connection_coinbase): its header comes from the
    // template its coinbase was built over, and a session without a payout
    // (before mining.authorize) is issued no job.
    config_.require_job_snapshot = true;
    LOG_INFO << "[BCH-STRATUM] BCHWorkSource constructed (testnet="
             << (is_testnet_ ? "1" : "0") << ")";
}

BCHWorkSource::~BCHWorkSource() = default;

// -- IWorkSource: config + read-only state ------------------------------------

const core::stratum::StratumConfig& BCHWorkSource::get_stratum_config() const
{
    return config_;
}

std::function<uint256()> BCHWorkSource::get_best_share_hash_fn() const
{
    std::lock_guard<std::mutex> lk(best_share_mutex_);
    return best_share_hash_fn_;  // empty until set_best_share_hash_fn()
}

std::string BCHWorkSource::get_current_gbt_prevhash() const
{
    // BE display-hex of the current BCH chain tip -- both the mining.notify
    // prevhash field and the clean_jobs dedup key. Empty until the header
    // chain has a tip (pre-IBD).
    auto tip = chain_.tip();
    if (!tip) return {};
    return tip->block_hash.GetHex();
}

uint64_t BCHWorkSource::get_work_generation() const
{
    return work_generation_.load(std::memory_order_relaxed);
}

bool BCHWorkSource::has_merged_chain(uint32_t /*chain_id*/) const
{
    // BCH is a STANDALONE parent in V36 -- no merged-mining aux module.
    return false;
}

// -- IWorkSource: per-connection bookkeeping ----------------------------------

void BCHWorkSource::register_stratum_worker(const std::string& session_id,
                                            const core::stratum::WorkerInfo& info)
{
    std::lock_guard<std::mutex> lk(workers_mutex_);
    workers_[session_id] = info;
    LOG_INFO << "[BCH-STRATUM] worker registered: session=" << session_id
             << " user=" << info.username
             << " worker=" << info.worker_name
             << " endpoint=" << info.remote_endpoint;
}

void BCHWorkSource::unregister_stratum_worker(const std::string& session_id)
{
    std::lock_guard<std::mutex> lk(workers_mutex_);
    auto it = workers_.find(session_id);
    if (it != workers_.end()) {
        LOG_INFO << "[BCH-STRATUM] worker unregistered: session=" << session_id
                 << " user=" << it->second.username
                 << " accepted=" << it->second.accepted
                 << " rejected=" << it->second.rejected
                 << " stale=" << it->second.stale;
        workers_.erase(it);
    }
}

void BCHWorkSource::update_stratum_worker(const std::string& session_id,
                                          double hashrate, double dead_hashrate,
                                          double difficulty,
                                          uint64_t accepted, uint64_t rejected,
                                          uint64_t stale)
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

// -- IWorkSource: work generation (slice-c) -----------------------------------

bool BCHWorkSource::work_ready() const
{
    const bool ready = !hold_during_header_ibd_
        || bch::coin::headers_caught_up(chain_, static_cast<int64_t>(std::time(nullptr)));
    if (held_logged_.exchange(!ready) != !ready) {
        if (ready)
            LOG_INFO << "[BCH-STRATUM] header chain caught up (height " << chain_.height()
                     << ") -- serving jobs";
        else
            LOG_INFO << "[BCH-STRATUM] header IBD (height " << chain_.height() << " of "
                     << chain_.peer_tip_height() << ") -- jobs held until the headers catch up";
    }
    return ready;
}

std::shared_ptr<const bch::coin::rpc::WorkData>
BCHWorkSource::cached_template() const
{
    // Header IBD: no job on a tip the network left long ago (sessions get an
    // empty template, skip the work push and retry).
    if (!work_ready())
        return nullptr;

    const uint64_t gen = work_generation_.load(std::memory_order_relaxed);
    uint256 tip_hash{};
    if (auto tip = chain_.tip()) tip_hash = tip->block_hash;

    {
        std::lock_guard<std::mutex> lk(template_mutex_);
        if (template_cache_ &&
            template_cache_gen_ == gen &&
            template_cache_tip_ == tip_hash)
            return template_cache_;
    }

    // build_template is read-only over chain_ + mempool_ (their own internal
    // locking). Done OUTSIDE template_mutex_ so a slow build never blocks a
    // concurrent cache hit on another connection thread.
    auto built = bch::coin::TemplateBuilder::build_template(chain_, mempool_, is_testnet_);
    if (!built) return nullptr;  // chain has no tip yet

    // [ISOLATED-NET DEMO / G2] Env-gated block-target pin (single source).
    // On a genesis-difficulty isolated net the substrate hands GBT bits =
    // powLimit (regtest 0x207fffff), so every pseudoshare trivially clears
    // block and the p2pool sharechain counter cannot move distinct from
    // block-founds. When BCH_DEMO_BLOCK_BITS is set, pin the template block
    // bits to a fixed harder compact target here -- on the mutable build
    // result before it is frozen into the shared cache -- so the coinbase,
    // the header nBits, and core stratum_server gbt_block_nbits all read one
    // consistent value; the bulk of accepted shares then land as STORED
    // shares and block-founds stay rare. OFF unless the env var is set;
    // never active on normal or mainnet runs. BCH-local (no shared-core edit).
    if (const char* e = std::getenv("BCH_DEMO_BLOCK_BITS"); e && *e)
        built->m_data["bits"] = std::string(e);

    // [G2 cold-start] Seed the pool share-target floor on the WORK-GEN path.
    // build_connection_coinbase() also seeds share_bits_ from ref_hash_fn's
    // genesis max_bits, but that path runs only AFTER a share is created --
    // which core::StratumServer gates on pool_difficulty>0, itself derived
    // from share_bits_. On an empty sharechain share_bits_==0 => pool
    // difficulty==0 => the is_pool_share gate never fires => no share is
    // created => share_bits_ can never advance: a cold-start deadlock the
    // share-create seed cannot break because it sits behind the very gate it
    // needs to open. cached_template() runs on every work poll, BEFORE and
    // INDEPENDENT of share creation, so seeding the floor here bootstraps
    // pool_difficulty and lets the first real submission cross the gate.
    // Idempotent (fires only while unseeded); uses the exact floor
    // compute_share_target's genesis branch emits for max_bits.
    if (share_bits_.load(std::memory_order_relaxed) == 0) {
        // [ISOLATED-NET DEMO / G2] Symmetric to BCH_DEMO_BLOCK_BITS above: on a
        // genesis-difficulty isolated net PoolConfig::max_target() (the p2pool
        // network share floor, ~diff-1 / 0x1d00ffff) is far too hard for a CPU
        // grinder to clear at a useful rate, so the sharechain STORED counter
        // never advances independently of block-founds even after the
        // cold-start deadlock fix. BCH_DEMO_SHARE_BITS pins this cold-start
        // share floor to a CPU-clearable compact target (e.g. regtest powLimit
        // 0x207fffff) so a grinder promotes real STORED shares while
        // BCH_DEMO_BLOCK_BITS keeps block-founds rare -- proving 0->N sharechain
        // accumulation without ASIC hashrate. OFF unless set; never active on
        // normal or mainnet runs. BCH-local (no shared-core edit).
        uint32_t floor_bits;
        if (const char* e = std::getenv("BCH_DEMO_SHARE_BITS"); e && *e)
            floor_bits = static_cast<uint32_t>(std::strtoul(e, nullptr, 16));
        else
            floor_bits =
                chain::target_to_bits_upper_bound(bch::PoolConfig::max_target());
        share_bits_.store(floor_bits, std::memory_order_relaxed);
        share_max_bits_.store(floor_bits, std::memory_order_relaxed);
    }

    auto sp = std::make_shared<const bch::coin::rpc::WorkData>(std::move(*built));
    std::lock_guard<std::mutex> lk(template_mutex_);
    template_cache_     = sp;
    template_cache_gen_ = gen;
    template_cache_tip_ = tip_hash;
    return sp;
}

nlohmann::json BCHWorkSource::get_current_work_template() const
{
    // TemplateBuilder::build_template already shapes WorkData::m_data as the
    // GBT-style json stratum sessions consume (previousblockhash, bits,
    // version, curtime, mintime, height, coinbasevalue, transactions[]).
    // Empty object until the header chain is past genesis -- sessions skip
    // work-push and retry. curtime is refreshed per-poll so mining.notify
    // ntime tracks wall-clock even on a cache hit.
    auto wd = cached_template();
    if (!wd) return nlohmann::json::object();
    nlohmann::json data = wd->m_data;
    data["curtime"] = static_cast<int64_t>(std::time(nullptr));
    return data;
}

std::vector<std::string> BCHWorkSource::get_stratum_merkle_branches() const
{
    return get_stratum_merkle_branches(cached_template());
}

std::vector<std::string> BCHWorkSource::get_stratum_merkle_branches(
    const std::shared_ptr<const bch::coin::rpc::WorkData>& wd) const
{
    // Coinbase-left merkle siblings for mining.notify. The miner rebuilds
    // the root via SHA256d(coinbase_txid || branch[0]), then folds in each
    // subsequent branch. BCH uses CTOR (Nov 2018) for the block tx ORDER,
    // but the merkle tree itself is the same SHA256d pairwise structure as
    // BTC with NO witness commitment -- so the branch algorithm is identical;
    // build_template has already emitted m_hashes in canonical (CTOR) order.
    //
    // wd->m_hashes is the body txid list [tx1..txN] with NO coinbase slot;
    // bch::coin::stratum_merkle_siblings prepends the coinbase leaf 0.
    //
    // Wire encoding: hex of the LE-internal 32 bytes (NOT GetHex() display
    // order) -- the miner hex2bin-s this straight into SHA256d, so the bytes
    // must match the leaves the pool hashed.
    if (!wd || wd->m_hashes.empty()) return {};

    const std::vector<uint256> siblings = bch::coin::stratum_merkle_siblings(wd->m_hashes);
    std::vector<std::string> branches;
    branches.reserve(siblings.size());
    for (const auto& sib : siblings)
        branches.push_back(HexStr(std::span<const unsigned char>(sib.data(), 32)));
    return branches;
}

std::pair<std::string, std::string> BCHWorkSource::get_coinbase_parts() const
{
    // Fallback split with no payout output -- the per-connection builder
    // (build_connection_coinbase, slice-d) produces the real coinbase.
    return { {}, {} };
}

// -- IWorkSource: setters (callback wiring from main_bch.cpp) ------------------

void BCHWorkSource::set_best_share_hash_fn(std::function<uint256()> fn)
{
    std::lock_guard<std::mutex> lk(best_share_mutex_);
    best_share_hash_fn_ = std::move(fn);
}

void BCHWorkSource::set_pplns_fn(PplnsFn fn)
{
    std::lock_guard<std::mutex> lk(callback_mutex_);
    pplns_fn_ = std::move(fn);
}

void BCHWorkSource::set_v35_outputs_fn(V35OutputsFn fn)
{
    std::lock_guard<std::mutex> lk(callback_mutex_);
    v35_outputs_fn_ = std::move(fn);
}

void BCHWorkSource::set_author_version_fn(std::function<int64_t()> fn)
{
    std::lock_guard<std::mutex> lk(callback_mutex_);
    author_version_fn_ = std::move(fn);
}

void BCHWorkSource::set_ref_hash_fn(RefHashFn fn)
{
    std::lock_guard<std::mutex> lk(callback_mutex_);
    ref_hash_fn_ = std::move(fn);
}

void BCHWorkSource::set_create_share_fn(CreateShareFn fn)
{
    std::lock_guard<std::mutex> lk(callback_mutex_);
    create_share_fn_ = std::move(fn);
}

void BCHWorkSource::set_donation_script(std::vector<unsigned char> script)
{
    std::lock_guard<std::mutex> lk(callback_mutex_);
    donation_script_ = std::move(script);
}

void BCHWorkSource::set_on_found_block_fn(OnFoundBlockFn fn)
{
    std::lock_guard<std::mutex> lk(callback_mutex_);
    on_found_block_fn_ = std::move(fn);
}

// -- slice-d: share-WRITE / validation hot path (SHA256d, non-SegWit) ---------

void BCHWorkSource::set_node_owner_fee(double pct, std::vector<unsigned char> script)
{
    std::lock_guard<std::mutex> lk(node_owner_fee_mutex_);
    node_owner_fee_pct_ = pct;
    node_owner_script_  = std::move(script);
}

// Deterministic per-(tip, connection) node-fee roll — ported verbatim from
// BTCWorkSource::effective_payout_script. The payout script is derived from the
// miner's username at BOTH job build (build_connection_coinbase) and submit
// (mining_submit), so a random template-side roll would make the created share's
// committed identity mismatch the frozen job coinbase (a self-decline). A pure
// function of data BOTH sites hold (prev_share_hash + the session extranonce1 +
// the miner script) keeps template + share + verify coherent: prev_share_hash
// re-rolls each share interval, extranonce1 decorrelates concurrent connections.
// The fee is NOT a coinbase output — it is a payout-identity substitution into
// the share's existing committed pubkey_hash, so verify reproduces the coinbase
// byte-for-byte.
std::string BCHWorkSource::authorize_refusal(const std::string& username) const
{
    std::function<int64_t()> author_version_fn;
    {
        std::lock_guard<std::mutex> lk(callback_mutex_);
        author_version_fn = author_version_fn_;
    }
    const int64_t author_version = author_version_fn ? author_version_fn() : 35;
    if (author_version >= 36)
        return {};
    // The same decode mining_submit applies: own legacy Base58, else CashAddr.
    std::vector<unsigned char> script;
    const auto match = core::classify_address_for_coin(
        username, bch::address_acceptance(is_testnet_, is_regtest_), script);
    if (match == core::AddressCoinMatch::Invalid)
        script = core::address_to_script(username);
    if (script.empty())
        return {};   // undecodable / foreign: the existing door and submit checks handle it
    if (!bch::v35_script_to_address(script, bch::V35_MAINNET).empty())
        return {};
    return "this chain mints v35 shares, which carry only a P2PKH or 20-byte P2SH "
           "address; this payout address has neither form (use a P2PKH or 20-byte "
           "P2SH address)";
}

std::vector<unsigned char> BCHWorkSource::effective_payout_script(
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

core::stratum::CoinbaseResult BCHWorkSource::build_connection_coinbase(
    const uint256& prev_share_hash,
    const std::string& extranonce1_hex,
    const std::vector<unsigned char>& payout_script,
    const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>& /*merged_addrs*/) const
{
    // c2pool BCH v36 coinbase. Ported from the BTC v35 work source with the
    // BCH divergences applied:
    //   - NO SegWit: no witness-commitment output, no BIP141 reserved value;
    //     BCH never activated SegWit (M1 4) so the coinbase is non-witness.
    //   - pool tag is /c2pool-bch/.
    //   - CashTokens ride through build_template's mempool slice unchanged
    //     (transparent-carry; the coinbase author never inspects them).
    //   - CTOR governs block tx ORDER, not these coinbase bytes.
    // Byte-shape (PPLNS split + sv>=36 donation P2SH + OP_RETURN ref_hash) is
    // consensus-bearing -> pinned by the coinbase-KAT vs the p2pool-merged-v36
    // BCH oracle; any divergence is a HARD STOP, not a silent ship.
    // No payout (a session before mining.authorize): no coinbase, so no job
    // (require_job_snapshot) -- never a job whose shares cannot be minted.
    if (payout_script.empty())
        return {};

    auto wd = cached_template();
    if (!wd) return {};

    const uint32_t height        = wd->m_data.value("height", 0u);
    const uint64_t coinbasevalue = wd->m_data.value("coinbasevalue", uint64_t{0});

    uint32_t block_bits = 0;
    if (auto it = wd->m_data.find("bits"); it != wd->m_data.end() && it->is_string())
        block_bits = parse_be_hex_u32(it->get<std::string>());
    const uint32_t curtime = static_cast<uint32_t>(std::time(nullptr));

    PplnsFn pplns_fn; RefHashFn ref_hash_fn; V35OutputsFn v35_outputs_fn;
    std::vector<unsigned char> donation_script;
    std::function<int64_t()> author_version_fn;
    {
        std::lock_guard<std::mutex> lk(callback_mutex_);
        pplns_fn = pplns_fn_; ref_hash_fn = ref_hash_fn_; donation_script = donation_script_;
        author_version_fn = author_version_fn_; v35_outputs_fn = v35_outputs_fn_;
    }
    // Author version gates the pre-v36 finder-fee shape (applied below, needs
    // this connection\x27s payout_script). Unset => 35 (safe: fresh chains author
    // at v35). sv>=36 => pure PPLNS, no finder fee.
    const int64_t author_version = author_version_fn ? author_version_fn() : 35;

    // scriptSig (deterministic): BIP34 height + pool tag.
    // One BCH encoder (OP_0 / OP_1..OP_16 / data push) shared with the
    // consensus validator + regtest builder -- see coinbase_commitment.hpp.
    auto bip34 = bch::consensus::build_bip34_height_push(static_cast<int64_t>(height));
    static const std::string POOL_TAG = "/c2pool-bch/";
    std::vector<uint8_t> scriptsig;
    scriptsig.insert(scriptsig.end(), bip34.begin(), bip34.end());
    if (!POOL_TAG.empty() && POOL_TAG.size() < 76) {
        scriptsig.push_back(static_cast<uint8_t>(POOL_TAG.size()));
        scriptsig.insert(scriptsig.end(), POOL_TAG.begin(), POOL_TAG.end());
    }

    // Node-owner fee (p2pool -f/--fee): resolve the payout IDENTITY that receives
    // this share's finder value (and, via the committed share, its future PPLNS
    // weight). effective_payout_script substitutes the node owner's script for
    // ~fee% of jobs, deterministically on (prev_share_hash, extranonce1,
    // payout_script) so the SAME decision is reproduced at submit time and by
    // verify. Default (fee 0 / no owner) => eff == payout_script, byte-identical.
    // It feeds the v35 outputs / finder fee, the degraded fallback, AND the
    // ref_hash below so the OP_RETURN commits to the substituted identity.
    const std::vector<unsigned char> eff_payout_script =
        effective_payout_script(payout_script, prev_share_hash, extranonce1_hex);

    uint256 block_target;
    if (block_bits != 0) block_target.SetCompact(block_bits);

    // Pre-v36 authors: the exact outputs the verifier rebuilds (python rule,
    // keyed by address string, donation last). Falls through to the generic
    // path below only when the producer is unset or throws.
    std::vector<std::pair<std::vector<unsigned char>, uint64_t>> outputs;
    bool have_outputs = false;
    if (author_version < 36 && v35_outputs_fn) {
        try {
            outputs = v35_outputs_fn(prev_share_hash, block_target, coinbasevalue, eff_payout_script);
            have_outputs = true;
        } catch (const std::exception& e) {
            LOG_WARNING << "[BCH-STRATUM] v35_outputs_fn threw: " << e.what()
                        << " -- falling back to the generic PPLNS coinbase";
        }
    }

    // PPLNS payouts.
    std::map<std::vector<unsigned char>, double> payouts;
    if (!have_outputs && pplns_fn) {
        try { payouts = pplns_fn(prev_share_hash, block_target, coinbasevalue, donation_script); }
        catch (const std::exception& e) {
            LOG_WARNING << "[BCH-STRATUM] pplns_fn threw: " << e.what()
                        << " -- falling back to single-output coinbase";
            payouts.clear();
        }
    }

    // Drop empty-script entries; reabsorb their value into donation.
    {
        size_t dropped_n = 0; uint64_t dropped_value = 0;
        for (auto it = payouts.begin(); it != payouts.end(); ) {
            if (it->first.empty()) {
                dropped_n++; dropped_value += static_cast<uint64_t>(it->second);
                it = payouts.erase(it);
            } else { ++it; }
        }
        if (dropped_n > 0 && !donation_script.empty())
            payouts[donation_script] += static_cast<double>(dropped_value);
    }

    // Pre-v36 finder fee: sub-36 authors owe generate_share_transaction\x27s v35
    // credit of subsidy/200 to the (creator==finder==) miner\x27s own payout_script,
    // deducted from the donation residual. Header-only apply_v35_finder_fee keeps
    // this byte-identical to the KAT-pinned math; sv>=36 skips it entirely.
    if (!have_outputs && author_version < 36)
        apply_v35_finder_fee(payouts, eff_payout_script, donation_script, coinbasevalue);

    // V36 removes the finder fee -- pure PPLNS accounting. The oracle
    // (p2pool-merged-v36 data.py ~945) fires the subsidy/200 finder fee ONLY in
    // the `not v36_active` branch; the v36 gentx pays no finder fee. Byte-parity
    // to the canonical merged-v36 gentx is the HARD invariant, so the sv>=36
    // coinbase author deducts NOTHING here (integrator conform ruling 2026-06-27,
    // same shape as the DASH dust call). The pre-v36 (v35) finder fee lives in
    // the legacy work source's not-v36 path, not in this v36-only builder.

    // Degraded fallback: full subsidy -> miner/owner.
    if (!have_outputs && payouts.empty() && !eff_payout_script.empty())
        payouts[eff_payout_script] = static_cast<double>(coinbasevalue);

    // === Oracle-conforming output assembly (p2pool-merged-v36 data.py gentx) ===
    // The donation/marker output is forced LAST (immediately before the
    // OP_RETURN), EXCLUDED from the (amount asc, script asc) sort, and obeys the
    // V36 >= 1-satoshi consensus marker rule. PPLNS dests sort ascending and are
    // capped to the largest 4000 (oracle dests[-4000:]).

    // The donation forced-LAST rule, the V36 >=1-sat marker rule, the
    // (amount asc, script asc) sort and the dests[-4000:] cap all live in the
    // pure, header-only assemble_v36_coinbase_outputs() so the byte-shape is
    // pinned by coinbase_author_kat_test against the p2pool-merged-v36 oracle
    // (data.py generate_transaction) rather than asserted against this builder.
    if (!have_outputs)
        outputs = assemble_v36_coinbase_outputs(std::move(payouts), donation_script, coinbasevalue);

    // ref_hash + frozen chain-walk values.
    core::stratum::RefHashResult rh_result;
    if (ref_hash_fn) {
        try {
            rh_result = ref_hash_fn(prev_share_hash, scriptsig, eff_payout_script,
                                    coinbasevalue, block_bits, curtime);
            if (rh_result.bits != 0) {
                share_bits_.store(rh_result.bits, std::memory_order_relaxed);
                share_max_bits_.store(rh_result.max_bits, std::memory_order_relaxed);
            } else if (share_bits_.load(std::memory_order_relaxed) == 0 &&
                       rh_result.max_bits != 0) {
                // Cold-start seed (empty sharechain): compute_share_target's
                // genesis branch yields bits==0 while max_bits carries the
                // MAX_TARGET floor (easiest share target). Without a nonzero
                // share_bits_, StratumServer derives pool_difficulty==0, its
                // is_pool_share gate never fires, no share is ever created, and
                // share_bits_ can never advance past 0 -> cold-start deadlock.
                // Seed both atomics to the max_bits floor so the first real
                // submission clears the gate and bootstraps the sharechain.
                share_bits_.store(rh_result.max_bits, std::memory_order_relaxed);
                share_max_bits_.store(rh_result.max_bits, std::memory_order_relaxed);
            }
        } catch (const std::exception& e) {
            LOG_WARNING << "[BCH-STRATUM] ref_hash_fn threw: " << e.what()
                        << " -- coinbase will lack OP_RETURN commitment";
        }
    }
    const uint256&  ref_hash       = rh_result.ref_hash;
    const uint64_t  ref_nonce      = rh_result.last_txout_nonce;

    // ── G2 HARDENING (2026-07-23): the commitment output is STRUCTURAL ──────
    // The extranonce (en1||en2, 8 bytes) is spliced at the coinb1/coinb2 seam.
    // That seam is only well-defined when it falls INSIDE a real output's
    // script; if the commitment output is suppressed, the seam degenerates to
    // "end of the output vector" and the miner's 8 extranonce bytes land
    // between the output vector and the locktime. The published job then hashes
    // a byte string that does not deserialize as the transaction anyone
    // reconstructs, and every solved block is rejected `bad-txnmrklroot`.
    //
    // That is exactly what happened on the live pool: coinb1 terminated at an
    // output count of 0x00 after 62 bytes, and ~774k accepted solutions yielded
    // ZERO blocks. So the OP_RETURN commitment output is now emitted
    // UNCONDITIONALLY -- it is the extranonce's container, not an optional
    // decoration -- which also makes a zero-output generation transaction
    // structurally unreachable (output_count >= 1 always).
    //
    // A null reference hash is still a real problem (the resulting share cannot
    // link to the sharechain), but it is a LOUD, LOCAL one: it is logged here
    // and caught at share verification, instead of silently producing
    // merkle-invalid blocks for the rest of the pool's life.
    if (!ref_hash_fn) {
        LOG_ERROR << "[BCH-STRATUM] no ref_hash callback wired -- emitting the "
                     "commitment output with a null reference hash so the "
                     "extranonce still sits inside a real output; shares from "
                     "this job will NOT link to the sharechain";
    } else if (ref_hash.IsNull()) {
        LOG_WARNING << "[BCH-STRATUM] reference hash is null -- commitment "
                       "output still emitted (extranonce container); the share "
                       "authored from this job will not link";
    }

    // Assemble coinb1: full tx up to (and including) ref_hash. NO SegWit
    // output -> output_count is PPLNS outputs + the always-present commitment.
    const size_t output_count = outputs.size() + 1;

    std::vector<uint8_t> coinb1;
    push_u32_le(coinb1, 1);                  // tx version
    coinb1.push_back(0x01);                  // vin_count = 1
    coinb1.insert(coinb1.end(), 32, 0x00);   // prev_hash = 32 zero bytes
    push_u32_le(coinb1, 0xFFFFFFFFu);        // prev_vout
    push_varint(coinb1, scriptsig.size());
    coinb1.insert(coinb1.end(), scriptsig.begin(), scriptsig.end());
    push_u32_le(coinb1, 0xFFFFFFFFu);        // sequence
    push_varint(coinb1, output_count);

    for (const auto& [script, amount] : outputs) {
        push_u64_le(coinb1, amount);
        push_varint(coinb1, script.size());
        coinb1.insert(coinb1.end(), script.begin(), script.end());
    }
    {
        // Commitment output -- ALWAYS emitted; carries the 8-byte extranonce
        // slot at its tail, which is where coinb1 ends and en1||en2 is spliced.
        push_u64_le(coinb1, 0);   // 0 sats
        coinb1.push_back(0x2a);   // script_len = 42
        coinb1.push_back(0x6a);   // OP_RETURN
        coinb1.push_back(0x28);   // PUSH_40
        coinb1.insert(coinb1.end(), ref_hash.data(), ref_hash.data() + 32);
        // [8B nonce slot -- coinb1 ends here; en1+en2 fills it]
    }

    // Fail-closed post-condition. The invariants above make both branches
    // unreachable; if a future edit breaks one, REFUSE to publish the job
    // rather than hand miners a template whose solutions can never be relayed.
    // (Caller treats an empty coinb1 as "no per-connection coinbase".)
    if (output_count == 0 || !bch::stratum::coinb1_ends_in_commitment_slot(coinb1)) {
        LOG_ERROR << "[BCH-STRATUM] REFUSING to publish generation transaction: "
                     "output_count=" << output_count
                  << " and the extranonce slot is not inside a commitment "
                     "output -- this is the G2 bad-txnmrklroot shape";
        return core::stratum::CoinbaseResult{};
    }

    std::vector<uint8_t> coinb2;
    push_u32_le(coinb2, 0u);  // locktime

    core::stratum::CoinbaseResult result;
    result.coinb1 = HexStr(std::span<const uint8_t>(coinb1.data(), coinb1.size()));
    result.coinb2 = HexStr(std::span<const uint8_t>(coinb2.data(), coinb2.size()));

    auto& snap = result.snapshot;
    // The job's header, from the template this coinbase was built over.
    snap.has_header      = true;
    snap.gbt_prevhash    = wd->m_data.value("previousblockhash", std::string());
    snap.header_version  = static_cast<uint32_t>(wd->m_data.value("version", 0));
    snap.block_nbits_hex = wd->m_data.value("bits", std::string());
    snap.curtime         = curtime;
    snap.height          = height;
    snap.subsidy       = coinbasevalue;
    snap.segwit_active = false;   // BCH: never SegWit
    snap.frozen_ref.share_version   = rh_result.share_version;
    snap.frozen_ref.desired_version = rh_result.desired_version;
    snap.frozen_ref.bits      = rh_result.bits ? rh_result.bits : share_bits_.load();
    snap.frozen_ref.max_bits  = rh_result.max_bits ? rh_result.max_bits : share_max_bits_.load();
    snap.frozen_ref.timestamp = rh_result.timestamp ? rh_result.timestamp : curtime;
    snap.frozen_ref.absheight = rh_result.absheight;
    snap.frozen_ref.abswork   = rh_result.abswork;
    snap.frozen_ref.far_share_hash   = rh_result.far_share_hash;
    snap.frozen_ref.ref_hash         = ref_hash;
    snap.frozen_ref.last_txout_nonce = ref_nonce;

    // Branches from the SAME template snapshot as tx_data below and the
    // coinbase value above (no second cached_template() read).
    auto branches = get_stratum_merkle_branches(wd);
    for (const auto& h : branches) {
        uint256 b; auto bb = ParseHex(h);
        if (bb.size() == 32) std::memcpy(b.begin(), bb.data(), 32);
        snap.frozen_ref.frozen_merkle_branches.push_back(b);
    }

    // tx_data: raw tx hex for full-block assembly at submit time. Built inline
    // (no cross-tree btc memo include -- per-coin isolation); a memo seam is a
    // follow-up only if a BCH heaptrack shows churn here.
    if (auto txs_field = wd->m_data.find("transactions");
        txs_field != wd->m_data.end() && txs_field->is_array())
    {
        auto txv = std::make_shared<std::vector<std::string>>();
        txv->reserve(txs_field->size());
        for (const auto& t : *txs_field) {
            if (!t.is_object()) continue;
            if (auto d = t.find("data"); d != t.end() && d->is_string())
                txv->push_back(d->get<std::string>());
        }
        snap.tx_data = txv;
    }
    snap.merkle_branches = std::move(branches);
    return result;
}

nlohmann::json BCHWorkSource::mining_submit(
    const std::string& username, const std::string& job_id,
    const std::string& extranonce1, const std::string& extranonce2,
    const std::string& ntime, const std::string& nonce,
    const std::string& /*request_id*/,
    const std::map<uint32_t, std::vector<unsigned char>>& /*merged_addresses*/,
    const core::stratum::JobSnapshot* job)
{
    auto reject = [](int code, const char* msg) {
        return nlohmann::json::array({ false, nlohmann::json::array({code, msg, nullptr}) });
    };
    if (!job) {
        LOG_WARNING << "[BCH-STRATUM] submit reject (no JobSnapshot): user=" << username
                    << " job=" << job_id;
        return reject(21, "Job not found");
    }

    // Reconstruct full coinbase: coinb1 || en1 || en2 || coinb2 (non-witness).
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

    // Ascend stratum merkle branches (LE-internal byte order; ParseHex+memcpy).
    uint256 merkle_root = coinbase_txid;
    for (const auto& branch_hex : job->merkle_branches) {
        uint256 b; auto bb = ParseHex(branch_hex);
        if (bb.size() == 32) std::memcpy(b.begin(), bb.data(), 32);
        merkle_root = bch::coin::merkle_hash_pair(merkle_root, b);
    }

    auto prevhash_be = ParseHex(job->gbt_prevhash);
    std::vector<uint8_t> prevhash_le(prevhash_be.rbegin(), prevhash_be.rend());

    std::vector<uint8_t> header; header.reserve(80);
    push_u32_le(header, job->version);
    header.insert(header.end(), prevhash_le.begin(), prevhash_le.end());
    header.insert(header.end(), merkle_root.data(), merkle_root.data() + 32);
    push_u32_le(header, parse_be_hex_u32(ntime));
    push_u32_le(header, parse_be_hex_u32(job->nbits));       // share-target bits in header
    push_u32_le(header, parse_be_hex_u32(nonce));

    uint256 pow_hash = Hash(std::span<const uint8_t>(header.data(), header.size()));

    uint256 share_target;
    if (job->share_bits != 0) share_target.SetCompact(job->share_bits);
    else share_target.SetCompact(/*diff 1*/ 0x1d00ffff);

    uint256 block_target;
    block_target.SetCompact(parse_be_hex_u32(
        job->block_nbits.empty() ? job->nbits : job->block_nbits));

    auto pow_hex_short = pow_hash.GetHex().substr(0, 16);

    // -- Sharechain write (#887) --
    // Dispatch to create_share_fn_ (v36 share add). SHARED by both accept
    // classes: block_target <= share_target, so a solve that meets the block
    // target meets the share target too -- it is the highest-work share this
    // node will ever produce, and the sharechain and the coin blockchain are
    // independent systems. Before #887 the won-block arm returned without ever
    // reaching this seam, forfeiting our own PPLNS weight in the very window
    // the block pays out from and denying peers our best work. LTC has always
    // written on both classes (web_server.cpp).
    //
    // ORDERING -- reward invariant: on the won-block arm this runs AFTER the
    // block has already been dispatched, never before. create_share_fn_ takes
    // the exclusive tracker lock, can decline, and can throw; the block submit
    // must never sit behind any of that.
    //
    // CONSENSUS: unchanged. Share construction, target derivation and
    // serialisation live entirely inside the (untouched) create_local_share
    // seam -- this changes only WHETHER it is invoked, not what it builds.
    auto write_solved_share = [&](bool won_block) {
        const char* tag = won_block ? "[BCH-STRATUM-BLOCK-SHARE]"
                                    : "[BCH-STRATUM-SHARE]";
        CreateShareFn create_fn;
        { std::lock_guard<std::mutex> lk(callback_mutex_); create_fn = create_share_fn_; }

        uint256 share_hash;
        if (create_fn) {
            // #961: validate the payout address against BCH's OWN version bytes
            // before building a script, so a foreign-coin base58 address (e.g.
            // an LTC/DASH/DGB address) is rejected rather than repurposed into a
            // BCH script — which would MISDIRECT the miner's funds. BCH legacy
            // base58: mainnet 0x00/0x05, testnet 0x6f/0xc4 (no segwit). BCH's
            // native CashAddr is a different format with no base58 version byte;
            // it (and only it) falls through to the coin-registered CashAddr
            // decoder via address_to_script(). NOTE: BCH legacy base58 shares
            // BTC's version bytes, an inherent BCH/BTC ambiguity — a BTC legacy
            // address is therefore accepted here (same hash160/key), which is
            // NOT a misdirection.
            // Accepted set REGISTRY-SOURCED (bch::address_acceptance): legacy
            // base58 only (BCH's native CashAddr yields Invalid and falls through
            // to the coin-registered decoder below), derived from the active
            // network so a --regtest legacy address is accepted.
            // The payout the job committed to (its coinbase and ref_hash were
            // built for it), whatever the session's username is now. A job
            // without one: the username's script, as before.
            std::vector<unsigned char> payout_script;
            if (job->has_payout) {
                payout_script = job->payout_script;
            } else {
                auto amatch = core::classify_address_for_coin(
                    username, bch::address_acceptance(is_testnet_, is_regtest_),
                    payout_script);
                if (amatch == core::AddressCoinMatch::Foreign)
                    LOG_WARNING << "[BCH-STRATUM] REJECTED foreign-coin payout address "
                                   "(user=" << username << ") — not a BCH address; "
                                   "refusing to misdirect funds";
                else if (amatch == core::AddressCoinMatch::Invalid)
                    payout_script = core::address_to_script(username);  // CashAddr decoder
            }
            // #961 B4 — ZERO-HASH160 BURN GUARD (money path): a Foreign (wrong-
            // coin) or otherwise-undecodable username leaves payout_script EMPTY.
            // Building the share anyway made create_local_share() default the
            // finder's pubkey_hash to all-zero — an UNSPENDABLE coinbase output
            // PPLNS then credits this miner's work against every block, BURNING
            // their reward (the fresh cycle-1 BCH accept-and-burn). Refuse to
            // build the share at all: no zero-hash160 share is ever minted. The
            // core StratumServer already door-rejects such a username at
            // mining.authorize (payout_* now published), so a live rig never
            // reaches here; this is the defence-in-depth money-path backstop.
            if (payout_script.empty()) {
                LOG_WARNING << tag << " REFUSING to build share for user=" << username
                            << " — no BCH payout script (foreign/undecodable address);"
                               " never minting a zero-hash160 (unspendable) share (#961)";
            } else {
                // Node-owner fee (p2pool -f/--fee): substitute the owner's payout
                // identity for ~fee% of shares, deterministically on (prev_share,
                // extranonce1, miner_script) so this matches build_connection_coinbase
                // and verify exactly. Applied AFTER the #961 empty-script guard, so
                // the guard's zero-hash160 protection is never bypassed; a non-empty
                // miner script is only ever replaced by a non-empty owner script.
                // Default (fee 0) => byte-identical to before.
                std::vector<unsigned char> eff_payout_script =
                    effective_payout_script(payout_script, job->prev_share_hash, extranonce1);
                try { share_hash = create_fn(coinbase, header, *job, eff_payout_script); }
                catch (const std::exception& e) {
                    LOG_WARNING << tag << " create_share_fn threw: " << e.what()
                                << " -- share not added";
                }
            }
        }

        if (!share_hash.IsNull())
            LOG_INFO << tag << " ACCEPTED + ADDED user=" << username
                     << " share_hash=" << share_hash.GetHex().substr(0, 16)
                     << " pow_hash=" << pow_hex_short << " job=" << job_id;
        else if (create_fn)
            LOG_INFO << tag << " accepted (deferred) user=" << username
                     << " pow_hash=" << pow_hex_short << " job=" << job_id;
        else
            LOG_INFO << tag << " accepted (no-tracker) user=" << username
                     << " pow_hash=" << pow_hex_short << " job=" << job_id;
    };

    // -- Classify --
    if (!(pow_hash > block_target)) {
        // BLOCK FOUND.
        uint32_t height = 0;
        if (auto tip = chain_.tip(); tip) height = tip->height + 1;
        LOG_WARNING << "[BCH-STRATUM-BLOCK] *** BLOCK FOUND *** user=" << username
                    << " height~=" << height << " pow_hash=" << pow_hex_short
                    << " job=" << job_id;

        // Full block: header || tx_count || coinbase || other_txs. BCH has NO
        // SegWit, so the coinbase is serialized as-is (no marker/flag/witness).
        static const std::vector<std::string> kEmptyTxData;
        const std::vector<std::string>& txs = job->tx_data ? *job->tx_data : kEmptyTxData;

        std::vector<uint8_t> block_bytes;
        block_bytes.reserve(80 + 9 + coinbase.size() + txs.size() * 256);
        block_bytes.insert(block_bytes.end(), header.begin(), header.end());
        push_varint(block_bytes, 1 + txs.size());
        block_bytes.insert(block_bytes.end(), coinbase.begin(), coinbase.end());
        for (const auto& tx_hex : txs) {
            auto tx_bytes = ParseHex(tx_hex);
            block_bytes.insert(block_bytes.end(), tx_bytes.begin(), tx_bytes.end());
        }

        // Won block: dual-path broadcast (embedded P2P relay + BCHN-RPC
        // submitblock fallback). submit_block_fn_ returns true iff it reached
        // at least one sink; NEITHER is a loud error (lost subsidy).
        bool reached_network = false;
        if (submit_block_fn_) {
            try { reached_network = submit_block_fn_(block_bytes, height); }
            catch (const std::exception& e) {
                LOG_ERROR << "[BCH-STRATUM-BLOCK] submit_block_fn threw: " << e.what();
            }
            if (!reached_network)
                LOG_ERROR << "[BCH-STRATUM-BLOCK] WON BLOCK height=" << height
                          << " reached NEITHER P2P nor RPC -- lost subsidy!";
        } else {
            LOG_ERROR << "[BCH-STRATUM-BLOCK] no submit_block_fn wired -- WON BLOCK height="
                      << height << " not broadcast -- lost subsidy!";
        }

        // Body-vs-header merkle self-check, strictly after the dispatch above:
        // re-deserialize the block and recompute the root over
        // [coinbase, tx1..txN]; it must equal the root folded from the job's
        // branches into the header. Logged only. Runs on this thread, so it
        // is skipped above kSelfCheckMaxBytes (~27 us/KB: <= ~0.1 s).
        static constexpr size_t kSelfCheckMaxBytes = 4'000'000;
        if (block_bytes.size() > kSelfCheckMaxBytes) {
            LOG_INFO << "[BCH-STRATUM-BLOCK] merkle self-check skipped ("
                     << block_bytes.size() << " bytes > " << kSelfCheckMaxBytes << ")";
        } else {
            const bch::coin::BlockSelfCheck chk = bch::coin::verify_assembled_block(
                std::span<const unsigned char>(block_bytes.data(), block_bytes.size()));
            if (chk.ok) {
                LOG_INFO << "[BCH-STRATUM-BLOCK] merkle self-check OK ("
                         << chk.tx_count << " txs)";
            } else {
                LOG_ERROR << "[BCH-STRATUM-BLOCK] merkle self-check FAILED: " << chk.reason
                          << " header_root=" << chk.header_merkle_root.GetHex()
                          << " body_root=" << chk.computed_merkle_root.GetHex()
                          << " txs=" << chk.tx_count;
            }
        }

        // Found-block telemetry sink (#995 BCH arm): record the won block to the
        // operator dashboard + arm the confirm/orphan poller. STRICTLY DOWNSTREAM
        // of the submit above -- a throw here can never affect the broadcast, and
        // it is skipped entirely when no sink is wired. pow_hash == SHA256d(header)
        // == the BCH block id.
        {
            OnFoundBlockFn found_sink;
            { std::lock_guard<std::mutex> lk(callback_mutex_); found_sink = on_found_block_fn_; }
            if (found_sink) {
                try { found_sink(height, pow_hash, username, reached_network); }
                catch (const std::exception& e) {
                    LOG_WARNING << "[BCH-STRATUM-BLOCK] on_found_block sink threw: "
                                << e.what() << " (telemetry only; block already dispatched)";
                }
            }
        }

        // #887: the won block is a SHARE too. The dispatch above has already
        // happened, so nothing here can delay, gate or endanger the block
        // submit -- the sharechain write is strictly downstream of it.
        write_solved_share(/*won_block=*/true);

        {
            std::lock_guard<std::mutex> lk(workers_mutex_);
            for (auto& [sid, w] : workers_) { (void)sid; if (w.username == username) { w.accepted++; break; } }
        }
        return nlohmann::json(true);
    }

    if (!(pow_hash > share_target)) {
        // Share meets sharechain target -> create_share_fn_ (v36 share add).
        write_solved_share(/*won_block=*/false);

        {
            std::lock_guard<std::mutex> lk(workers_mutex_);
            for (auto& [sid, w] : workers_) { (void)sid; if (w.username == username) { w.accepted++; break; } }
        }
        return nlohmann::json(true);
    }

    // pow_hash > share_target -> low-difficulty rejection.
    {
        std::lock_guard<std::mutex> lk(workers_mutex_);
        for (auto& [sid, w] : workers_) { (void)sid; if (w.username == username) { w.rejected++; break; } }
    }
    return reject(23, "Low difficulty share");
}

double BCHWorkSource::compute_share_difficulty(
    const std::string& coinb1, const std::string& coinb2,
    const std::string& extranonce1, const std::string& extranonce2,
    const std::string& ntime, const std::string& nonce,
    uint32_t version, const std::string& prevhash_hex,
    const std::string& nbits_hex,
    const std::vector<std::string>& merkle_branches) const
{
    // SHA256d per-submission difficulty (BCH shares the BTC SHA256d PoW
    // family). Reconstruct coinbase -> txid -> merkle ascent -> 80B header
    // -> SHA256d -> target_to_difficulty. NO scrypt, NO SegWit.
    auto coinb1_bytes = ParseHex(coinb1);
    auto en1_bytes    = ParseHex(extranonce1);
    auto en2_bytes    = ParseHex(extranonce2);
    auto coinb2_bytes = ParseHex(coinb2);
    std::vector<uint8_t> coinbase;
    coinbase.reserve(coinb1_bytes.size() + en1_bytes.size() + en2_bytes.size() + coinb2_bytes.size());
    coinbase.insert(coinbase.end(), coinb1_bytes.begin(), coinb1_bytes.end());
    coinbase.insert(coinbase.end(), en1_bytes.begin(),    en1_bytes.end());
    coinbase.insert(coinbase.end(), en2_bytes.begin(),    en2_bytes.end());
    coinbase.insert(coinbase.end(), coinb2_bytes.begin(), coinb2_bytes.end());
    uint256 coinbase_txid = Hash(std::span<const uint8_t>(coinbase.data(), coinbase.size()));

    uint256 merkle_root = coinbase_txid;
    for (const auto& bhex : merkle_branches) {
        uint256 b; auto bb = ParseHex(bhex);
        if (bb.size() == 32) std::memcpy(b.begin(), bb.data(), 32);
        merkle_root = bch::coin::merkle_hash_pair(merkle_root, b);
    }

    auto prevhash_be = ParseHex(prevhash_hex);
    std::vector<uint8_t> prevhash_le(prevhash_be.rbegin(), prevhash_be.rend());
    std::vector<uint8_t> header; header.reserve(80);
    push_u32_le(header, version);
    header.insert(header.end(), prevhash_le.begin(), prevhash_le.end());
    header.insert(header.end(), merkle_root.data(), merkle_root.data() + 32);
    push_u32_le(header, parse_be_hex_u32(ntime));
    push_u32_le(header, parse_be_hex_u32(nbits_hex));
    push_u32_le(header, parse_be_hex_u32(nonce));
    if (header.size() != 80) return 0.0;

    uint256 pow_hash = Hash(std::span<const uint8_t>(header.data(), header.size()));
    if (pow_hash.IsNull()) return 0.0;
    return chain::target_to_difficulty(pow_hash);
}

}  // namespace bch::stratum