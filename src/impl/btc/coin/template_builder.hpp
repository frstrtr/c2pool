// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Phase 3: LTC Template Builder
///
/// Builds block templates (WorkData) natively from HeaderChain + Mempool,
/// removing the getblocktemplate RPC dependency for LTC.
///
/// Provides:
///   get_block_subsidy()   — BTC halving schedule (50 BTC, per-network halving interval)
///   compute_merkle_root() — SHA256d-based Merkle tree (Bitcoin/Litecoin compatible)
///   TemplateBuilder       — static build_template() → WorkData
///   CoinNodeInterface     — abstract interface (getwork / submit_block / getblockchaininfo)
///   EmbeddedCoinNode      — concrete implementation backed by HeaderChain + Mempool

#include <functional>
#include "header_chain.hpp"
#include "mempool.hpp"
#include "rpc_data.hpp"
#include "transaction.hpp"
#include "block.hpp"

#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/log.hpp>

#include <btclibs/util/strencodings.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <ctime>
#include <cstdio>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace btc {
namespace coin {

// ─── BTC Subsidy ─────────────────────────────────────────────────────────────

/// BTC block subsidy (miner reward) in satoshis at a given block height.
/// Initial subsidy: 50 BTC = 5,000,000,000 satoshis.
/// Halving: every halving_interval blocks (210,000 mainnet/testnet, 150 regtest).
/// Subsidy drops to 0 after 64 halvings (never in practice — block ~13.4 M).
/// Reference: ref/bitcoin/src/validation.cpp GetBlockSubsidy().
inline uint64_t get_block_subsidy(uint32_t height,
                                  uint32_t halving_interval = 210'000u) {
    static constexpr uint64_t COIN            = 100'000'000ULL;   // satoshis per BTC
    static constexpr uint64_t INITIAL_SUBSIDY = 50ULL * COIN;     // 50 BTC
    // halving_interval is per-network (Bitcoin Core consensus.nSubsidyHalvingInterval):
    // mainnet/testnet 210,000, regtest 150. Default keeps single-arg callers on mainnet.
    if (halving_interval == 0) return INITIAL_SUBSIDY;  // guard div-by-zero

    int halvings = static_cast<int>(height / halving_interval);
    if (halvings >= 64) return 0;
    return INITIAL_SUBSIDY >> halvings;
}

// ─── Merkle Tree ─────────────────────────────────────────────────────────────

/// Hash two adjacent Merkle nodes together (SHA256d of concatenation).
inline uint256 merkle_hash_pair(const uint256& left, const uint256& right) {
    auto sl = std::span<const uint8_t>(left.data(),  32);
    auto sr = std::span<const uint8_t>(right.data(), 32);
    return Hash(sl, sr);
}

/// Compute the Merkle root of a list of txids.
/// Implements Bitcoin/Litecoin Core's ComputeMerkleRoot() algorithm
/// (SHA256d pairwise, duplicating the last element if count is odd).
/// Returns uint256::ZERO for an empty list.
inline uint256 compute_merkle_root(std::vector<uint256> hashes) {
    if (hashes.empty()) return uint256::ZERO;

    while (hashes.size() > 1) {
        if (hashes.size() & 1u)
            hashes.push_back(hashes.back());  // duplicate last for odd count

        std::vector<uint256> next;
        next.reserve(hashes.size() / 2);
        for (size_t i = 0; i < hashes.size(); i += 2)
            next.push_back(merkle_hash_pair(hashes[i], hashes[i + 1]));
        hashes = std::move(next);
    }
    return hashes[0];
}

/// Stratum coinbase merkle branch siblings for a populated template.
///
/// PRODUCER/CONSUMER CONTRACT: `tx_hashes` is the pure tx-hash list
/// [tx1..txN] with NO coinbase slot (template_builder / GBT transactions[]).
/// The stratum merkle tree has the coinbase as leaf 0, so we prepend a
/// placeholder leaf before folding. At each level we emit the SIBLING of the
/// left-most (coinbase-descended) node -- exactly the branch list a miner
/// folds against its own coinbase txid to rebuild the header merkle root:
///     acc = coinbase_txid
///     for b in siblings: acc = merkle_hash_pair(acc, b)
///     acc == compute_merkle_root([coinbase_txid, tx1..txN])
///
/// SSOT for both BTCWorkSource::get_stratum_merkle_branches() (which hex-
/// encodes these for the wire) and the merkle self-check in mining_submit.
/// Without the leaf-0 prepend, tx1 is dropped and the folded root diverges
/// from the serialized body -> bad-txnmrklroot on any populated won block.
/// Returns {} for an empty (coinbase-only) template.
inline std::vector<uint256> stratum_merkle_siblings(const std::vector<uint256>& tx_hashes) {
    if (tx_hashes.empty()) return {};

    std::vector<uint256> level;
    level.reserve(tx_hashes.size() + 1);
    level.push_back(uint256::ZERO);  // coinbase placeholder leaf (leaf 0)
    level.insert(level.end(), tx_hashes.begin(), tx_hashes.end());

    std::vector<uint256> siblings;
    while (level.size() > 1) {
        siblings.push_back(level[1]);  // right-sibling of the coinbase node

        std::vector<uint256> next;
        next.reserve((level.size() + 2) / 2);
        next.push_back(uint256::ZERO);  // placeholder for combo of (cb, level[1])
        for (size_t i = 2; i < level.size(); i += 2) {
            const uint256& l = level[i];
            const uint256& r = (i + 1 < level.size()) ? level[i + 1] : level[i];
            next.push_back(merkle_hash_pair(l, r));
        }
        level = std::move(next);
    }
    return siblings;
}

/// Compute the BIP141 segwit witness-commitment merkle root.
///
/// The coinbase transaction's own wtxid is DEFINED as 32 zero bytes and MUST
/// occupy leaf 0 of the witness merkle tree; the remaining leaves are the
/// other transactions' wtxids IN BLOCK ORDER. This helper is the single source
/// of truth for that leaf-0 placeholder contract -- the witness-tree analogue
/// of the txid-merkle coinbase leaf-0 fix (PR #570). Keeping it in one place
/// means a populated segwit block cannot silently drop the first tx's wtxid
/// (which bitcoind rejects as bad-witness-merkle-match).
///
/// other_wtxids: wtxids of every tx EXCEPT the coinbase, in block order.
inline uint256 witness_merkle_root(const std::vector<uint256>& other_wtxids) {
    std::vector<uint256> leaves;
    leaves.reserve(1 + other_wtxids.size());
    leaves.push_back(uint256::ZERO);  // coinbase wtxid placeholder (BIP141)
    leaves.insert(leaves.end(), other_wtxids.begin(), other_wtxids.end());
    return compute_merkle_root(std::move(leaves));
}

// ─── CoinNodeInterface ────────────────────────────────────────────────────────

/// Abstract interface for obtaining work and submitting blocks.
/// Allows swapping between RPC (legacy), embedded, or hybrid implementations
/// without changing downstream code (share creation, Stratum, etc.).
class CoinNodeInterface {
public:
    virtual ~CoinNodeInterface() = default;

    /// Return a block template as WorkData.
    /// Throws std::runtime_error if no template can be produced.
    virtual rpc::WorkData getwork() = 0;

    /// Submit a found block.
    virtual void submit_block(BlockType& block) = 0;

    /// Return chain info (analogous to getblockchaininfo RPC).
    virtual nlohmann::json getblockchaininfo() = 0;

    /// True when the embedded chain is up to date with the network
    /// AND has enough UTXO depth for coinbase maturity validation.
    virtual bool is_synced() const { return false; }
};

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Format a compact bits value as an 8-character lowercase hex string,
/// matching the format litecoind returns in getblocktemplate.
inline std::string bits_to_hex(uint32_t bits) {
    char buf[9];
    std::snprintf(buf, sizeof(buf), "%08x", bits);
    return std::string(buf);
}

// ── Underfill guard (v36 cutover deploy path) ───────────────────────────────
// Port of the LTC/DOGE template-builder guard (src/impl/ltc/coin/
// template_builder.hpp, src/impl/doge/coin/template_builder.hpp) to the BTC
// embedded template path, in the DASH free-predicate form
// (src/impl/dash/coin/embedded_gbt.hpp). Detects the "near-empty template on a
// non-empty mempool" regression: the tx selector returns almost no
// transactions even though the local mempool holds a substantial fee-paying
// backlog. c2pool-side template-fill safety net — NOT the byte-parity KAT
// axis; thresholds are the v36-native shared structure (standardize
// cross-coin) pinned to the legacy p2pool near-empty floor (~50 kB),
// identical to LTC/DOGE/DASH.
inline constexpr uint64_t UNDERFILL_MIN_FILL_BYTES = 50'000ull; // < this = near-empty block
inline constexpr uint64_t UNDERFILL_BACKLOG_SLACK  = 50'000ull; // unselected fee-paying material that should have filled it

/// Pure trip predicate — the exact boolean the LTC/DOGE guards evaluate.
/// Factored out so the KAT can pin it without a log scraper:
///   near_empty  : template packed fewer bytes than the near-empty floor
///   has_backlog : the mempool holds fee-paying material (known fees > 0)
///                 well beyond what was selected (> selected + slack)
/// Genuinely empty (or fee-unknown-only) mempools never trip.
inline bool underfill_guard_trips(uint64_t selected_bytes,
                                  uint64_t mempool_bytes,
                                  uint64_t mempool_known_fees)
{
    const bool near_empty  = selected_bytes < UNDERFILL_MIN_FILL_BYTES;
    const bool has_backlog = mempool_known_fees > 0
                          && mempool_bytes > selected_bytes + UNDERFILL_BACKLOG_SLACK;
    return near_empty && has_backlog;
}

// ── Block time (Bitcoin Core UpdateTime; the time-too-old rule) ─────────────
// A block is invalid ("time-too-old") unless nTime > MedianTimePast(prev).
// Core's miner never stamps raw wall clock: UpdateTime() sets
// nTime = max(MTP(prev) + 1, now), and GBT reports mintime = MTP(prev) + 1.
// Stamping wall clock breaks whenever the chain's MTP runs ahead of local
// time -- a testnet3 min-diff storm, a skewed peer clock, a fresh regtest
// chain seeded in the future. The G3b testnet3 block found 2026-10-25 was
// rejected exactly this way (MTP ~98 min ahead of wall clock).
inline constexpr uint32_t MEDIAN_TIME_SPAN = 11;

/// Core CBlockIndex::GetMedianTimePast: median nTime over `tip` and up to
/// MEDIAN_TIME_SPAN-1 ancestors, walked by prev-hash (not height, so a
/// concurrent reorg cannot splice in another branch). A short chain uses
/// whatever ancestors exist; the walk stops at a null prev (genesis or a
/// fast-start checkpoint root). Returns sorted[n/2], matching Core.
inline uint32_t median_time_past(const HeaderChain& chain, const IndexEntry& tip)
{
    std::vector<uint32_t> times;
    times.reserve(MEDIAN_TIME_SPAN);
    times.push_back(tip.header.m_timestamp);
    uint256 prev = tip.header.m_previous_block;
    while (times.size() < MEDIAN_TIME_SPAN && !prev.IsNull()) {
        auto e = chain.get_header(prev);
        if (!e) break;
        times.push_back(e->header.m_timestamp);
        prev = e->header.m_previous_block;
    }
    std::sort(times.begin(), times.end());
    return times[times.size() / 2];
}

/// How far below the tip BranchMedianTimes walks (more than any BIP68 time
/// lock reaches: 0xffff x 512 s).
inline constexpr size_t kMtpWalkMaxDepth = 65'536;

/// Median times past on the branch ending at `tip`, for BIP68 coin times:
/// walked back from `tip` by prev-hash (a concurrent reorg cannot splice in
/// another branch) and kept while one template is built. at(h): the median
/// time past of the block at height h over a full MEDIAN_TIME_SPAN window of
/// known headers; nullopt (fails closed: a time lock on that coin is not
/// met) above the tip, or when the window reaches the seeded root (its
/// header is not known), a missing header or more than `max_depth` blocks
/// below the tip.
class BranchMedianTimes {
public:
    BranchMedianTimes(const HeaderChain& chain, const IndexEntry& tip,
                      size_t max_depth = kMtpWalkMaxDepth)
        : m_chain(&chain), m_tip_height(tip.height), m_max_depth(max_depth)
    {
        if (tip.header.m_previous_block.IsNull()) {   // the root
            m_end = true;
            return;
        }
        m_times.push_back(tip.header.m_timestamp);
        m_next = tip.header.m_previous_block;
    }

    std::optional<int64_t> at(uint32_t h)
    {
        if (h > m_tip_height)
            return std::nullopt;
        const size_t i = m_tip_height - h;   // m_times[i] is the block at h
        if (i + MEDIAN_TIME_SPAN > m_max_depth)
            return std::nullopt;
        while (m_times.size() < i + MEDIAN_TIME_SPAN) {
            if (m_end)
                return std::nullopt;
            const auto e = m_chain->get_header(m_next);
            if (!e || e->header.m_previous_block.IsNull()) {   // missing, or the root
                m_end = true;
                return std::nullopt;
            }
            m_times.push_back(e->header.m_timestamp);
            m_next = e->header.m_previous_block;
        }
        std::array<uint32_t, MEDIAN_TIME_SPAN> w{};
        std::copy_n(m_times.begin() + static_cast<std::ptrdiff_t>(i), MEDIAN_TIME_SPAN, w.begin());
        std::sort(w.begin(), w.end());
        return static_cast<int64_t>(w[MEDIAN_TIME_SPAN / 2]);
    }

private:
    const HeaderChain*    m_chain;
    uint32_t              m_tip_height;
    size_t                m_max_depth;
    std::vector<uint32_t> m_times;   // [k]: the block at m_tip_height - k
    uint256               m_next;    // the next block down
    bool                  m_end{false};
};

/// Core UpdateTime: the earliest valid time is MTP + 1; never go below it.
inline uint32_t clamp_block_time(uint32_t now, uint32_t mtp)
{
    return std::max<uint32_t>(now, mtp + 1);
}

/// Re-stamp a cached template's curtime to "now" without undercutting the
/// template's own mintime (MTP + 1). Used by the stratum work source, which
/// refreshes curtime on every job instead of reusing the build-time value.
inline uint32_t restamp_curtime(const nlohmann::json& tmpl, uint32_t now)
{
    uint32_t mintime = 0;
    if (auto it = tmpl.find("mintime"); it != tmpl.end() && it->is_number())
        mintime = static_cast<uint32_t>(it->get<int64_t>());
    return std::max<uint32_t>(now, mintime);
}

// ─── TemplateBuilder ─────────────────────────────────────────────────────────

/// Builds an LTC block template from a validated HeaderChain and Mempool.
///
/// The resulting WorkData is layout-compatible with the GBT JSON that
/// NodeRPC::getwork() returns, so all downstream code (web_server, share
/// creation, Stratum) works without modification.
///
/// JSON fields produced:
///   version           — derived from chain tip (BIP9 base 0x20000000 + signaling bits)
///   previousblockhash — SHA256d hex of tip header (big-endian display)
///   bits              — compact target for next block as 8-char hex
///   height            — next block height
///   curtime           — max(wall clock, MTP + 1)  (Core UpdateTime)
///   coinbasevalue     — miner subsidy in satoshis (no fees — no UTXO set)
///   transactions      — array with "data" (hex) and "txid" per tx
///   rules             — ["segwit"]
///   coinbaseflags     — "" (empty)
///   sigoplimit        — 80000
///   sizelimit         — 4000000
///   weightlimit       — 4000000
///   mintime           — MTP(tip) + 1  (nTime > MTP: the time-too-old rule)
class TemplateBuilder {
public:
    // BIP9 base version — all modern blocks use 0x20000000 as the base with
    // optional version-bit signaling.  We derive the actual version from the
    // chain tip so we automatically mirror whatever signaling bits the network
    // is using (e.g. Taproot, future soft-forks).
    static constexpr uint32_t BIP9_BASE_VERSION = 0x20000000u;
    static constexpr uint32_t MAX_BLOCK_WEIGHT  = 4'000'000u;
    static constexpr uint32_t COINBASE_RESERVE  = 2'000u;   // weight reserved for coinbase tx

    /// Build a WorkData template from the current chain tip + mempool.
    /// Returns std::nullopt if the chain has no tip yet (not synced to genesis).
    /// underfill_tripped: optional underfill-guard observation seam. Defaults
    /// to nullptr so every existing caller is byte-for-byte unchanged
    /// (SAFE-ADDITIVE); the guard KAT passes a bool to pin the wiring without
    /// a log scraper. The guard itself is log-only (WARNING), exactly like
    /// LTC/DOGE — it never alters the template.
    ///
    /// max_tx_weight / max_tx_sigop_cost: what the selected transactions may
    /// use of the block's MAX_BLOCK_WEIGHT and MAX_BLOCK_SIGOPS_COST: the rest
    /// is the coinbase's (the work source sizes it from the coinbases it
    /// builds). Each transactions[] entry carries its "weight" and "sigops"
    /// (getblocktemplate's fields) so a job can check its block fits.
    static std::optional<rpc::WorkData> build_template(
        const HeaderChain& chain,
        const Mempool&     pool,
        bool               is_testnet = false,
        bool*              underfill_tripped = nullptr,
        uint32_t           max_tx_weight = MAX_BLOCK_WEIGHT - COINBASE_RESERVE,
        int64_t            max_tx_sigop_cost = sigops::BTC_SIGOP_RULES.max_block_cost
                                               - sigops::COINBASE_SIGOP_RESERVE)
    {
        (void)is_testnet;  // reserved for future per-network rules
        auto t0 = std::chrono::steady_clock::now();

        auto tip_opt = chain.tip();
        if (!tip_opt)
            return std::nullopt;  // chain has no genesis yet

        const IndexEntry& tip       = *tip_opt;
        uint32_t          next_h    = tip.height + 1;
        const uint32_t    mtp       = median_time_past(chain, tip);
        uint32_t          now_ts    = clamp_block_time(
            static_cast<uint32_t>(std::time(nullptr)), mtp);

        // ── Next difficulty ────────────────────────────────────────────────
        auto get_ancestor = [&](uint32_t h) -> std::optional<IndexEntry> {
            return chain.get_header_by_height(h);
        };
        uint32_t next_bits = get_next_work_required(
            get_ancestor,
            tip.height,
            tip.header.m_bits,
            tip.header.m_timestamp,
            now_ts,
            chain.params());
        // After a checkpoint, the chain may lack enough headers for difficulty
        // calculation (need 2016+ ancestors). Fall back to tip's bits or
        // pow_limit if bits came back as 0.
        if (next_bits == 0) {
            if (tip.header.m_bits != 0)
                next_bits = tip.header.m_bits;
            else
                next_bits = chain.params().pow_limit.GetCompact();
            LOG_INFO << "[EMB-BTC] TemplateBuilder: bits fallback to 0x"
                     << std::hex << next_bits << std::dec
                     << " (chain too short for retarget)";
        }

        // ── Block version ──────────────────────────────────────────────────
        // Canonical GBT version, matching bitcoind ComputeBlockVersion: TOP_BITS
        // only (no deployments to signal). NEVER inherit tip.header.m_version — a
        // mainnet tip carries another miner's BIP310-rolled bits inside the
        // 0x1fffe000 rolling mask; advertising them makes a version-rolling
        // miner's submitted version_bits lossy, so no pool-side formula can
        // recover the hashed version and every share rejects as a random hash.
        uint32_t block_version = BIP9_BASE_VERSION;

        // ── Subsidy ────────────────────────────────────────────────────────
        uint64_t subsidy = get_block_subsidy(next_h, chain.params().subsidy_halving_interval);

        // ── Transactions from mempool (fee-sorted when UTXO available) ────
        // Final in this block (IsFinalTx at next_h and the tip's median time
        // past, BIP113) with their BIP68 relative lock-times met; mtp_at gives
        // the median time past of an ancestor on the tip's branch (a time
        // lock's coin time; BranchMedianTimes).
        auto branch = std::make_shared<BranchMedianTimes>(chain, tip);
        const core::coin::LockTimeCutoff cutoff{
            next_h, static_cast<int64_t>(mtp),
            [branch](uint32_t h) -> std::optional<int64_t> { return branch->at(h); }};
        auto [selected_txs, total_fees] =
            pool.get_sorted_txs_with_fees(max_tx_weight, max_tx_sigop_cost, cutoff);

        // coinbasevalue = block reward + included transaction fees
        // Matches litecoind's getblocktemplate coinbasevalue field.
        uint64_t coinbasevalue = subsidy + total_fees;

        nlohmann::json         tx_array = nlohmann::json::array();
        std::vector<Transaction> tx_objects;
        std::vector<uint256>     tx_hashes;

        uint64_t selected_bytes = 0;  // wire bytes packed into this template (underfill guard)
        for (const auto& stx : selected_txs) {
            uint256     txid     = compute_txid(stx.tx);
            auto        packed   = pack(TX_WITH_WITNESS(stx.tx));
            selected_bytes += packed.get_span().size();
            std::string hex_data = HexStr(packed.get_span());
            // wtxid = SHA256d of witness serialization (for witness merkle tree)
            uint256     wtxid    = Hash(packed.get_span());

            nlohmann::json entry;
            entry["data"] = hex_data;
            entry["txid"] = txid.GetHex();
            entry["hash"] = wtxid.GetHex();  // wtxid for witness commitment
            // Per-tx fee field — p2pool reads this in helper.py:123
            // and uses it in data.py:876-884 to adjust subsidy when
            // transactions are excluded from shares.
            if (stx.fee_known)
                entry["fee"] = static_cast<int64_t>(stx.fee);
            else
                entry["fee"] = nullptr;  // JSON null → p2pool uses base_subsidy fallback
            entry["weight"] = stx.weight;
            entry["sigops"] = stx.sigop_cost;
            tx_array.push_back(std::move(entry));

            tx_objects.push_back(Transaction(stx.tx));
            tx_hashes.push_back(txid);
        }

        // ── Underfill guard ────────────────────────────────────────────────
        // Do not silently treat a near-empty template as healthy when the
        // mempool held fee-paying backlog that should have filled it. We cannot
        // fabricate transactions, so we surface loudly (WARNING) for
        // contabo-prod-watch / the operator rather than shipping a false-empty
        // block as normal. Genuinely empty mempools never trip this. Mirrors
        // the LTC/DOGE TemplateBuilder guard; additive only — the GBT JSON
        // below is untouched either way.
        {
            const uint64_t mempool_bytes = static_cast<uint64_t>(pool.byte_size());
            const uint64_t mempool_fees  = pool.total_fees();
            const bool tripped = underfill_guard_trips(selected_bytes,
                                                       mempool_bytes,
                                                       mempool_fees);
            if (underfill_tripped) *underfill_tripped = tripped;
            if (tripped) {
                LOG_WARNING << "[EMB-BTC] TemplateBuilder UNDERFILL: selected "
                            << selected_txs.size() << " tx / " << selected_bytes
                            << "B into template while mempool holds " << pool.size()
                            << " tx / " << mempool_bytes << "B (" << mempool_fees
                            << " sat fees) — near-empty block on a non-empty "
                            << "mempool; template-fill regression, gates cutover.";
            }
        }

        // ── Build GBT-compatible JSON ──────────────────────────────────────
        nlohmann::json data;
        data["version"]           = static_cast<int>(block_version);
        data["previousblockhash"] = tip.block_hash.GetHex();
        data["bits"]              = bits_to_hex(next_bits);
        data["height"]            = static_cast<int>(next_h);
        data["curtime"]           = static_cast<int64_t>(now_ts);
        data["coinbasevalue"]     = static_cast<int64_t>(coinbasevalue);
        data["transactions"]      = std::move(tx_array);
        // Bitcoin rules: BTC has only segwit (no MWEB).
        data["rules"]             = nlohmann::json::array({"segwit"});
        data["coinbaseflags"]     = "";
        data["sigoplimit"]        = 80000;
        data["sizelimit"]         = 4'000'000;
        data["weightlimit"]       = 4'000'000;
        data["mintime"]           = static_cast<int64_t>(mtp) + 1;

        LOG_INFO << "[EMB-BTC] TemplateBuilder: height=" << next_h
                 << " version=0x" << std::hex << block_version << std::dec
                 << " prev=" << tip.block_hash.GetHex().substr(0, 16) << "..."
                 << " bits=" << bits_to_hex(next_bits)
                 << " subsidy=" << subsidy << " fees=" << total_fees
                 << " coinbasevalue=" << coinbasevalue << " sat"
                 << " txs=" << data["transactions"].size()
                 << " tip_ts=" << tip.header.m_timestamp
                 << " now=" << now_ts
                 << " mtp=" << mtp
                 << " synced=" << chain.is_synced();
        auto t1 = std::chrono::steady_clock::now();
        auto latency_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        return rpc::WorkData{std::move(data), std::move(tx_objects), std::move(tx_hashes), latency_ms};
    }

};

// ─── EmbeddedCoinNode ─────────────────────────────────────────────────────────

/// Concrete CoinNodeInterface backed by a HeaderChain and Mempool.
/// Calls TemplateBuilder::build_template() for getwork().
class EmbeddedCoinNode : public CoinNodeInterface {
public:
    EmbeddedCoinNode(HeaderChain& chain, Mempool& pool, bool testnet = false)
        : m_chain(chain)
        , m_pool(pool)
        , m_testnet(testnet)
    {}

    /// Build a template from the current chain tip + mempool.
    /// Throws std::runtime_error if the chain has no genesis yet or not synced.
    rpc::WorkData getwork() override {
        LOG_DEBUG_COIND << "[EMB-BTC] EmbeddedCoinNode::getwork() called"
                  << " chain_height=" << m_chain.height()
                  << " mempool_size=" << m_pool.size()
                  << " synced=" << m_chain.is_synced();
        if (!m_chain.is_synced()) {
            LOG_INFO << "[EMB-BTC] getwork() blocked: chain not synced (height="
                     << m_chain.height() << ")";
            throw std::runtime_error("EmbeddedCoinNode::getwork: chain not synced — waiting for header sync");
        }
        auto result = TemplateBuilder::build_template(m_chain, m_pool, m_testnet);
        if (!result) {
            LOG_WARNING << "[EMB-BTC] EmbeddedCoinNode::getwork() FAILED: no tip (chain empty)";
            throw std::runtime_error("EmbeddedCoinNode::getwork: chain has no tip (not yet synced to genesis)");
        }
        return *result;
    }

    /// Block relay in embedded mode is handled by CoinBroadcaster via
    /// MiningInterface::on_block_relay, not through this interface.
    /// This override is intentionally empty — the RPC-based NodeRPC path
    /// uses its own submit_block_hex() directly.
    void submit_block(BlockType& /*block*/) override { }

    /// Return basic chain state info (analogous to getblockchaininfo RPC).
    nlohmann::json getblockchaininfo() override {
        nlohmann::json info;
        info["chain"]    = m_testnet ? "test" : "main";
        info["blocks"]   = static_cast<int>(m_chain.height());
        info["headers"]  = static_cast<int>(m_chain.height());
        info["synced"]   = m_chain.is_synced();

        auto tip = m_chain.tip();
        if (tip) {
            info["bestblockhash"] = tip->block_hash.GetHex();
            info["bits"]          = bits_to_hex(tip->header.m_bits);
        } else {
            info["bestblockhash"] = std::string(64, '0');
            info["bits"]          = "00000000";
        }
        LOG_DEBUG_COIND << "[EMB-BTC] getblockchaininfo: height=" << info["blocks"].get<int>()
                  << " synced=" << info["synced"].get<bool>()
                  << " best=" << info["bestblockhash"].get<std::string>().substr(0, 16);
        return info;
    }

    /// Set UTXO readiness callback — blocks getwork() until UTXO has
    /// enough depth for coinbase maturity validation (100 blocks for LTC).
    void set_utxo_ready_fn(std::function<bool()> fn) { m_utxo_ready = std::move(fn); }

    bool is_synced() const override {
        if (!m_chain.is_synced()) return false;
        if (m_utxo_ready && !m_utxo_ready()) return false;
        return true;
    }

private:
    HeaderChain& m_chain;
    Mempool&     m_pool;
    std::function<bool()> m_utxo_ready;  // coinbase maturity gate
    bool         m_testnet;
};

} // namespace coin
} // namespace btc