// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// P1 PC: NMC (Namecoin) Template Builder
///
/// Re-homed mirror of src/impl/btc/coin/template_builder.hpp into namespace
/// nmc::coin. Builds block templates (WorkData) natively from a validated
/// HeaderChain + Mempool, removing the getblocktemplate RPC dependency for the
/// embedded merge-mined Namecoin chain.
///
/// Provides:
///   get_block_subsidy()   - Namecoin halving schedule (50 NMC, halving every
///                           210,000 blocks - identical to Bitcoin)
///   compute_merkle_root() - SHA256d-based Merkle tree (Bitcoin/Namecoin compatible)
///   TemplateBuilder       - static build_template() -> WorkData
///   CoinNodeInterface     - abstract interface (getwork / submit_block / getblockchaininfo)
///   EmbeddedCoinNode      - concrete implementation backed by HeaderChain + Mempool
///
/// SCOPE: PC is the STRUCTURAL template builder only. The merge-mining
/// specifics (aux commitment in the parent coinbase, dual-target submission)
/// are a LATER phase (PD) and are NOT implemented here.
///
/// Per-coin isolation: src/impl/nmc/ only; btc tree consumed READ-ONLY (this is
/// an independent NMC-local re-home, fence #4). No btc/core header is modified.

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

#include <array>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <cstdio>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace nmc {
namespace coin {

// NMC Subsidy

/// NMC block subsidy (miner reward) in satoshis at a given block height.
/// Initial subsidy: 50 NMC = 5,000,000,000 satoshis.
/// Halving: every 210,000 blocks (Namecoin shares Bitcoin's halving schedule).
/// Subsidy drops to 0 after 64 halvings (never in practice).
/// Reference: ref/namecoin / Bitcoin validation.cpp GetBlockSubsidy() -
/// Namecoin inherits Bitcoin's GetBlockSubsidy verbatim.
/// `halving_interval`: consensus.nSubsidyHalvingInterval (210000; 150 on
/// regtest, NMCChainParams::subsidy_halving_interval).
inline uint64_t get_block_subsidy(uint32_t height, uint32_t halving_interval = 210'000u) {
    static constexpr uint64_t COIN            = 100'000'000ULL;   // satoshis per NMC
    static constexpr uint64_t INITIAL_SUBSIDY = 50ULL * COIN;     // 50 NMC

    int halvings = static_cast<int>(height / halving_interval);
    if (halvings >= 64) return 0;
    return INITIAL_SUBSIDY >> halvings;
}

// Merkle Tree

/// Hash two adjacent Merkle nodes together (SHA256d of concatenation).
inline uint256 merkle_hash_pair(const uint256& left, const uint256& right) {
    auto sl = std::span<const uint8_t>(left.data(),  32);
    auto sr = std::span<const uint8_t>(right.data(), 32);
    return Hash(sl, sr);
}

/// Compute the Merkle root of a list of txids.
/// Implements Bitcoin/Namecoin Core's ComputeMerkleRoot() algorithm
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

// CoinNodeInterface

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

    /// True when the embedded chain is up to date with the network.
    virtual bool is_synced() const { return false; }
};

// Helpers

/// Format a compact bits value as an 8-character lowercase hex string,
/// matching the format namecoind returns in getblocktemplate.
inline std::string bits_to_hex(uint32_t bits) {
    char buf[9];
    std::snprintf(buf, sizeof(buf), "%08x", bits);
    return std::string(buf);
}

// Underfill guard (v36 cutover deploy path)
//
// Port of the LTC/DOGE template-builder guard (src/impl/ltc/coin/
// template_builder.hpp, src/impl/doge/coin/template_builder.hpp) to the NMC
// embedded template path, in the DASH free-predicate form
// (src/impl/dash/coin/embedded_gbt.hpp) — same shape as the BTC port
// (src/impl/btc/coin/template_builder.hpp). Detects the "near-empty template
// on a non-empty mempool" regression: the tx selector returns almost no
// transactions even though the local mempool holds a substantial fee-paying
// backlog. c2pool-side template-fill safety net — NOT the byte-parity KAT
// axis; thresholds are the v36-native shared structure (standardize
// cross-coin) pinned to the legacy p2pool near-empty floor (~50 kB),
// identical to LTC/DOGE/DASH/BTC. NMC is BTC's merge-mined aux child, so a
// near-empty aux block does not waste parent PoW (severity LOW) — this port
// completes the all-coin underfill matrix.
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

// TemplateBuilder

/// Builds an NMC block template from a validated HeaderChain and Mempool.
///
/// The resulting WorkData is layout-compatible with the GBT JSON that the
/// legacy RPC getwork() path returned, so all downstream code works without
/// modification.
///
/// JSON fields produced:
///   version           - base version 4 | aux chain id << 16 (no AuxPoW flag)
///   previousblockhash - SHA256d hex of tip header (big-endian display)
///   bits              - compact target for next block as 8-char hex
///   height            - next block height
///   curtime           - current wall-clock timestamp
///   coinbasevalue     - miner subsidy + included fees in satoshis
///   transactions      - array with "data" (hex) and "txid" per tx
///   rules             - ["segwit"] from the params' segwit height, else []
///   coinbaseflags     - "" (empty)
///   sigoplimit        - 80000
///   sizelimit         - 4000000
///   weightlimit       - 4000000
///   mintime           - tip.timestamp + 1
class TemplateBuilder {
public:
    // Block version, as namecoin-core's CreateNewBlock sets it
    // (src/node/miner.cpp: pblock->SetBaseVersion(4, nChainId)): base
    // version 4 in the low byte, the AuxPoW chain id from bit 16
    // (src/primitives/pureheader.cpp SetBaseVersion). The AuxPoW flag 0x100
    // is not part of the template: the merged-mining manager sets it on the
    // aux header it builds. A BIP9 version (0x20000000 | bits) must not be
    // used: Namecoin reads it as chain id 0x2000 and base version 0, which
    // CheckProofOfWork ("block does not have our chain ID") and
    // ContextualCheckBlockHeader ("bad-version") reject.
    static constexpr uint32_t BASE_VERSION      = 4u;
    static constexpr uint32_t VERSION_AUXPOW    = 0x100u;
    static constexpr uint32_t MAX_BLOCK_WEIGHT  = 4'000'000u;
    static constexpr uint32_t COINBASE_RESERVE  = 2'000u;   // weight reserved for coinbase tx

    static constexpr uint32_t version_for_chain(int32_t aux_chain_id) {
        return BASE_VERSION | (static_cast<uint32_t>(aux_chain_id) << 16);
    }

    /// Build a WorkData template from the current chain tip + mempool.
    /// Returns std::nullopt if the chain has no tip yet (not synced to genesis).
    /// underfill_tripped: optional underfill-guard observation seam. Defaults
    /// to nullptr so every existing caller is byte-for-byte unchanged
    /// (SAFE-ADDITIVE); the guard KAT passes a bool to pin the wiring without
    /// a log scraper. The guard itself is log-only (WARNING), exactly like
    /// LTC/DOGE/BTC — it never alters the template.
    static std::optional<rpc::WorkData> build_template(
        const HeaderChain& chain,
        const Mempool&     pool,
        bool               is_testnet = false,
        bool*              underfill_tripped = nullptr)
    {
        (void)is_testnet;  // reserved for future per-network rules
        auto t0 = std::chrono::steady_clock::now();

        auto tip_opt = chain.tip();
        if (!tip_opt)
            return std::nullopt;  // chain has no genesis yet

        const IndexEntry& tip       = *tip_opt;
        uint32_t          next_h     = tip.height + 1;
        uint32_t          now_ts     = static_cast<uint32_t>(std::time(nullptr));

        // Next difficulty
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
            LOG_INFO << "[EMB-NMC] TemplateBuilder: bits fallback to 0x"
                     << std::hex << next_bits << std::dec
                     << " (chain too short for retarget)";
        }

        // Block version: not the tip's (see version_for_chain above).
        const uint32_t block_version = version_for_chain(chain.params().aux_chain_id);

        // Subsidy
        uint64_t subsidy = get_block_subsidy(next_h, chain.params().subsidy_halving_interval);

        // Transactions from mempool (fee-sorted when UTXO available)
        auto [selected_txs, total_fees] =
            pool.get_sorted_txs_with_fees(MAX_BLOCK_WEIGHT - COINBASE_RESERVE);

        // coinbasevalue = block reward + included transaction fees
        uint64_t coinbasevalue = subsidy + total_fees;

        nlohmann::json           tx_array = nlohmann::json::array();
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
            if (stx.fee_known)
                entry["fee"] = static_cast<int64_t>(stx.fee);
            else
                entry["fee"] = nullptr;  // JSON null -> consumer uses base_subsidy fallback
            tx_array.push_back(std::move(entry));

            tx_objects.push_back(Transaction(stx.tx));
            tx_hashes.push_back(txid);
        }

        // Underfill guard
        //
        // Do not silently treat a near-empty template as healthy when the
        // mempool held fee-paying backlog that should have filled it. We cannot
        // fabricate transactions, so we surface loudly (WARNING) for
        // contabo-prod-watch / the operator rather than shipping a false-empty
        // block as normal. Genuinely empty mempools never trip this. Mirrors
        // the LTC/DOGE/BTC TemplateBuilder guard; additive only — the GBT JSON
        // below is untouched either way.
        {
            const uint64_t mempool_bytes = static_cast<uint64_t>(pool.byte_size());
            const uint64_t mempool_fees  = pool.total_fees();
            const bool tripped = underfill_guard_trips(selected_bytes,
                                                       mempool_bytes,
                                                       mempool_fees);
            if (underfill_tripped) *underfill_tripped = tripped;
            if (tripped) {
                LOG_WARNING << "[EMB-NMC] TemplateBuilder UNDERFILL: selected "
                            << selected_txs.size() << " tx / " << selected_bytes
                            << "B into template while mempool holds " << pool.size()
                            << " tx / " << mempool_bytes << "B (" << mempool_fees
                            << " sat fees) — near-empty aux block on a non-empty "
                            << "mempool; template-fill regression, gates cutover.";
            }
        }

        // Build GBT-compatible JSON
        nlohmann::json data;
        data["version"]           = static_cast<int>(block_version);
        data["previousblockhash"] = tip.block_hash.GetHex();
        data["bits"]              = bits_to_hex(next_bits);
        data["height"]            = static_cast<int>(next_h);
        data["curtime"]           = static_cast<int64_t>(now_ts);
        data["coinbasevalue"]     = static_cast<int64_t>(coinbasevalue);
        data["transactions"]      = std::move(tx_array);
        // The segwit rule from its activation height (the params'
        // SegwitHeight), as getblocktemplate names it; the merged-mining
        // manager then commits the witness (aux_witness_commitment). No MWEB.
        data["rules"]             = chain.params().is_segwit_active(static_cast<int32_t>(next_h))
                                        ? nlohmann::json::array({"segwit"})
                                        : nlohmann::json::array();
        data["coinbaseflags"]     = "";
        data["sigoplimit"]        = 80000;
        data["sizelimit"]         = 4'000'000;
        data["weightlimit"]       = 4'000'000;
        data["mintime"]           = static_cast<int64_t>(tip.header.m_timestamp + 1);

        LOG_INFO << "[EMB-NMC] TemplateBuilder: height=" << next_h
                 << " version=0x" << std::hex << block_version << std::dec
                 << " prev=" << tip.block_hash.GetHex().substr(0, 16) << "..."
                 << " bits=" << bits_to_hex(next_bits)
                 << " subsidy=" << subsidy << " fees=" << total_fees
                 << " coinbasevalue=" << coinbasevalue << " sat"
                 << " txs=" << data["transactions"].size()
                 << " tip_ts=" << tip.header.m_timestamp
                 << " now=" << now_ts
                 << " synced=" << chain.is_synced();
        auto t1 = std::chrono::steady_clock::now();
        auto latency_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        return rpc::WorkData{std::move(data), std::move(tx_objects), std::move(tx_hashes), latency_ms};
    }

};

// EmbeddedCoinNode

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
        LOG_DEBUG_COIND << "[EMB-NMC] EmbeddedCoinNode::getwork() called"
                  << " chain_height=" << m_chain.height()
                  << " mempool_size=" << m_pool.size()
                  << " synced=" << m_chain.is_synced();
        if (!m_chain.is_synced()) {
            LOG_INFO << "[EMB-NMC] getwork() blocked: chain not synced (height="
                     << m_chain.height() << ")";
            throw std::runtime_error("EmbeddedCoinNode::getwork: chain not synced - waiting for header sync");
        }
        auto result = TemplateBuilder::build_template(m_chain, m_pool, m_testnet);
        if (!result) {
            LOG_WARNING << "[EMB-NMC] EmbeddedCoinNode::getwork() FAILED: no tip (chain empty)";
            throw std::runtime_error("EmbeddedCoinNode::getwork: chain has no tip (not yet synced to genesis)");
        }
        return *result;
    }

    /// Block relay in embedded mode is handled by the broadcaster, not through
    /// this interface. This override is intentionally empty.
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
        LOG_DEBUG_COIND << "[EMB-NMC] getblockchaininfo: height=" << info["blocks"].get<int>()
                  << " synced=" << info["synced"].get<bool>()
                  << " best=" << info["bestblockhash"].get<std::string>().substr(0, 16);
        return info;
    }

    /// Set UTXO readiness callback - blocks getwork() until UTXO has enough
    /// depth for coinbase maturity validation.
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
} // namespace nmc