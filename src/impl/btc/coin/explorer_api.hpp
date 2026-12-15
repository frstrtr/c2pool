// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Read-only /api/explorer feeds for c2pool-btc (the methods explorer.py's
/// c2pool mode calls), and the raw-block retention they read.
///
/// - ExplorerRetention: keeps the received block bodies getblock serves (the
///   last EXPLORER_DEPTH heights below the header tip) in the UTXOViewDB.
/// - explorer_getblock_body(): the full verbosity=2 body when retained and in
///   the window, else a header partial that names what it cannot serve.
/// - install_explorer_api(): sets the MiningInterface explorer callbacks.
///
/// The JSON shapes match the LTC, DASH and BIP110 lanes. Display only: nothing
/// here writes to the header chain, mempool, sharechain or any reward path.

#include "block.hpp"
#include "block_json.hpp"     // ExplorerChainParams, block_to_explorer_json, bits_to_hex_str
#include "header_chain.hpp"   // HeaderChain, IndexEntry, block_hash, target_from_bits
#include "mempool.hpp"

#include <core/address_utils.hpp>
#include <core/coin/utxo_view_db.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <ctime>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace btc {
namespace coin {

/// Bodies kept for getblock: 288 blocks (about two days), the LTC lane default.
inline constexpr uint32_t EXPLORER_DEPTH = 288;

/// The methods explorer.py's c2pool mode (C2PoolRPC.call) sends to the node.
inline constexpr std::array<const char*, 6> EXPLORER_METHODS = {
    "getblockchaininfo", "getblockhash", "getblock",
    "getmempoolinfo", "getrawmempool", "getmempoolentry"};

/// Address encoding and the getblockchaininfo "chain" string per network.
inline ExplorerChainParams explorer_chain_params(bool testnet, bool testnet4, bool regtest)
{
    ExplorerChainParams p;
    if (regtest)       { p.bech32_hrp = "bcrt"; p.p2pkh_ver = 0x6f; p.p2sh_ver = 0xc4; p.chain_name = "regtest"; }
    else if (testnet4) { p.bech32_hrp = "tb";   p.p2pkh_ver = 0x6f; p.p2sh_ver = 0xc4; p.chain_name = "testnet4"; }
    else if (testnet)  { p.bech32_hrp = "tb";   p.p2pkh_ver = 0x6f; p.p2sh_ver = 0xc4; p.chain_name = "test"; }
    else               { p.bech32_hrp = "bc";   p.p2pkh_ver = 0x00; p.p2sh_ver = 0x05; p.chain_name = "main"; }
    return p;
}

using HeightResolver = std::function<std::optional<uint32_t>(const uint256&)>;

/// Keeps in the UTXOViewDB only the block bodies getblock serves: those at
/// heights within `depth` of the header-chain tip.
class ExplorerRetention {
public:
    explicit ExplorerRetention(core::coin::UTXOViewDB& udb, uint32_t depth = EXPLORER_DEPTH)
        : m_udb(udb), m_depth(depth) {}

    /// Stores `block` at its header-chain height when that height is in the
    /// served window of `tip`, then removes the bodies below the window. The
    /// first call also removes every body below the window left by an
    /// earlier run. Returns the height stored, or nullopt.
    std::optional<uint32_t> on_block(const HeightResolver& height_of, uint32_t tip,
                                     const BlockType& block)
    {
        const uint32_t floor = tip > m_depth ? tip - m_depth : 0;   // lowest served height
        if (!m_swept) {
            remove_below(floor);
            m_swept = true;
        }
        std::optional<uint32_t> stored;
        const auto height = height_of(block_hash(static_cast<const BlockHeaderType&>(block)));
        if (height && *height > 0 && *height >= floor) {
            PackStream ps;
            ps << block;
            auto span = ps.get_span();
            std::vector<uint8_t> raw(reinterpret_cast<const uint8_t*>(span.data()),
                                     reinterpret_cast<const uint8_t*>(span.data()) + span.size());
            if (m_udb.put_raw_block(*height, raw))
                stored = *height;
        }
        m_udb.prune_raw_blocks(tip, m_depth);
        return stored;
    }

private:
    // Removes every stored body below `floor`. Keys are 'F' + big-endian
    // height, so the first record is the lowest height: read that one key,
    // delete by key the depth + 1 heights from it (one run's window), repeat
    // until the lowest stored height is in the window. One record read per
    // window, no body copied.
    void remove_below(uint32_t floor)
    {
        std::optional<uint32_t> prev;
        for (;;) {
            std::optional<uint32_t> low;
            m_udb.for_each_record_at(m_udb.snapshot(), "F",
                [&](std::string_view key, std::string_view) {
                    if (key.size() == 5)
                        low = (uint32_t(uint8_t(key[1])) << 24) | (uint32_t(uint8_t(key[2])) << 16)
                            | (uint32_t(uint8_t(key[3])) << 8) | uint32_t(uint8_t(key[4]));
                    return false;   // the first record only
                });
            if (!low || *low >= floor || low == prev)
                return;
            prev = low;
            const uint64_t end = std::min<uint64_t>(floor, uint64_t(*low) + m_depth + 1);
            for (uint64_t h = *low; h < end; ++h)
                m_udb.remove_raw_block(static_cast<uint32_t>(h));
        }
    }

    core::coin::UTXOViewDB& m_udb;
    uint32_t m_depth;
    bool m_swept = false;
};

/// getblock answer from the header alone: header fields, confirmations, and
/// "unavailable" naming the body fields, with partial:true. No "error" key, so
/// explorer.py still renders the row.
inline nlohmann::json explorer_header_partial(
    const IndexEntry& e,
    uint32_t tip_height,
    const std::optional<uint256>& next_block_hash,
    const uint256& pow_limit,
    uint32_t depth)
{
    nlohmann::json r;
    r["hash"]              = e.block_hash.GetHex();
    r["height"]            = e.height;
    r["version"]           = static_cast<int64_t>(e.header.m_version);
    r["previousblockhash"] = e.header.m_previous_block.GetHex();
    r["merkleroot"]        = e.header.m_merkle_root.GetHex();
    r["time"]              = e.header.m_timestamp;
    r["bits"]              = detail::bits_to_hex_str(e.header.m_bits);
    r["nonce"]             = e.header.m_nonce;
    r["confirmations"]     = static_cast<int64_t>(tip_height) - static_cast<int64_t>(e.height) + 1;
    if (next_block_hash)
        r["nextblockhash"] = next_block_hash->GetHex();
    auto target = target_from_bits(e.header.m_bits);
    if (!target.IsNull())
        r["difficulty"] = pow_limit.getdouble() / target.getdouble();
    const std::string why = "requires the block body; this node keeps bodies for the last "
                            + std::to_string(depth) + " blocks once received";
    nlohmann::json unavailable = nlohmann::json::object();
    for (const char* f : {"tx", "nTx", "size", "strippedsize", "weight"})
        unavailable[f] = why;
    r["unavailable"] = unavailable;
    r["partial"] = true;
    return r;
}

/// getblock: the full body when it is retained and within `depth` of the tip,
/// else the header partial.
inline nlohmann::json explorer_getblock_body(
    const IndexEntry& entry,
    uint32_t tip_height,
    const std::optional<uint256>& next_block_hash,
    const uint256& pow_limit,
    core::coin::UTXOViewDB& udb,
    uint32_t depth,
    const ExplorerChainParams& params)
{
    auto partial = [&]() {
        return explorer_header_partial(entry, tip_height, next_block_hash, pow_limit, depth);
    };
    const uint32_t height = entry.height;
    if (tip_height > depth && height < tip_height - depth)
        return partial();
    auto raw = udb.get_raw_block(height);
    if (!raw)
        return partial();
    BlockType block;
    try {
        PackStream ps(*raw);
        ps >> block;
    } catch (...) {
        return partial();
    }
    // A body stored at this height for another block (a replaced tip).
    if (block_hash(static_cast<const BlockHeaderType&>(block)) != entry.block_hash)
        return partial();
    try {
        return block_to_explorer_json(block, height, entry.block_hash, params);
    } catch (...) {
        return partial();
    }
}

/// Sets the explorer callbacks on `mi` (a core::MiningInterface) and turns the
/// gate on. The chain key explorer.py sends for this coin is "btc"; an empty
/// key means the node's primary chain, also btc.
template <class MI>
void install_explorer_api(MI& mi,
                          const HeaderChain& header_chain,
                          core::coin::UTXOViewDB& utxo_db,
                          const Mempool& mempool,
                          const ExplorerChainParams& params,
                          uint32_t depth = EXPLORER_DEPTH)
{
    mi.set_explorer_enabled(true);
    auto chain_ok = [](const std::string& c) { return c.empty() || c == "btc"; };
    const HeaderChain* hc = &header_chain;
    core::coin::UTXOViewDB* udb = &utxo_db;
    const Mempool* mp = &mempool;

    mi.set_explorer_chaininfo_fn(
        [hc, chain_ok, params, depth](const std::string& chain) -> nlohmann::json {
            if (!chain_ok(chain))
                return nlohmann::json{{"error", "Unknown chain or chain not enabled"}};
            nlohmann::json r;
            r["chain"]          = params.chain_name;
            r["blocks"]         = hc->height();
            r["headers"]        = static_cast<uint64_t>(hc->size());
            r["explorer_depth"] = depth;
            auto t = hc->tip();
            r["bestblockhash"] = t ? t->block_hash.GetHex() : "";
            if (t) {
                auto target = target_from_bits(t->header.m_bits);
                r["difficulty"] = target.IsNull() ? 0.0
                    : hc->params().pow_limit.getdouble() / target.getdouble();
            }
            return r;
        });

    mi.set_explorer_blockhash_fn(
        [hc, chain_ok](uint32_t height, const std::string& chain) -> std::string {
            if (!chain_ok(chain))
                return {};
            auto e = hc->get_header_by_height(height);
            return e ? e->block_hash.GetHex() : std::string{};
        });

    mi.set_explorer_getblock_fn(
        [hc, udb, chain_ok, params, depth](const std::string& hash_hex,
                                           const std::string& chain) -> nlohmann::json {
            if (!chain_ok(chain))
                return nlohmann::json{{"error", "Unknown chain or chain not enabled"}};
            uint256 h;
            h.SetHex(hash_hex);
            auto entry = hc->get_header(h);
            if (!entry)
                return nlohmann::json{{"error", "Block not in header chain"}};
            std::optional<uint256> next;
            if (auto n = hc->get_header_by_height(entry->height + 1);
                n && n->header.m_previous_block == entry->block_hash)
                next = n->block_hash;
            return explorer_getblock_body(*entry, hc->height(), next,
                                          hc->params().pow_limit, *udb, depth, params);
        });

    mi.set_explorer_mempoolinfo_fn(
        [mp, chain_ok](const std::string& chain) -> nlohmann::json {
            if (!chain_ok(chain))
                return nlohmann::json{{"error", "Mempool not available for chain"}};
            auto snap = mp->get_summary();
            const time_t now = std::time(nullptr);
            struct Bucket { double lo, hi; size_t count{0}; size_t bytes{0}; };
            std::vector<Bucket> buckets = {{0, 1}, {1, 5}, {5, 20}, {20, 100}, {100, 1e9}};
            for (const auto& e : snap.entries) {
                const double fr = e.feerate();
                for (auto& b : buckets)
                    if (fr >= b.lo && fr < b.hi) { ++b.count; b.bytes += e.base_size; break; }
            }
            nlohmann::json hist = nlohmann::json::array();
            for (const auto& b : buckets)
                hist.push_back({{"min_feerate", b.lo},
                                {"max_feerate", b.hi >= 1e9 ? nlohmann::json("inf") : nlohmann::json(b.hi)},
                                {"count", b.count}, {"bytes", b.bytes}});
            return nlohmann::json{
                {"size", snap.tx_count},
                {"bytes", snap.total_bytes},
                {"total_size", snap.total_size},
                {"max_size", snap.max_bytes},
                {"unpriced_count", snap.unpriced_count},
                {"feerate_index_nodes", snap.feerate_index_nodes},
                {"unpriced_expired", snap.unpriced_expired},
                {"unpriced_evicted", snap.unpriced_evicted},
                {"refused_tx_size", snap.refused_tx_size},
                {"total_weight", snap.total_weight},
                {"total_fees", snap.total_fees},
                {"fee_known_count", snap.fee_known_count},
                {"fee_unknown_count", snap.tx_count - snap.fee_known_count},
                {"min_feerate", snap.min_feerate},
                {"max_feerate", snap.max_feerate},
                {"median_feerate", snap.median_feerate},
                {"avg_feerate", snap.avg_feerate},
                {"oldest_age_sec", (snap.oldest_time > 0 && now > snap.oldest_time)
                                       ? (now - snap.oldest_time) : 0},
                {"fee_histogram", hist},
                {"chain", "btc"}};
        });

    mi.set_explorer_rawmempool_fn(
        [mp, chain_ok](const std::string& chain, bool verbose, uint32_t limit) -> nlohmann::json {
            if (!chain_ok(chain))
                return nlohmann::json{{"error", "Mempool not available for chain"}};
            nlohmann::json arr = nlohmann::json::array();
            if (!verbose) {
                for (const auto& id : mp->all_txids())
                    arr.push_back(id.GetHex());
                return arr;
            }
            auto snap = mp->get_summary();
            const time_t now = std::time(nullptr);
            uint32_t count = 0;
            for (const auto& e : snap.entries) {
                if (count >= limit) break;
                arr.push_back({{"txid", e.txid.GetHex()},
                               {"size", e.base_size},
                               {"weight", e.weight},
                               {"fee", e.fee},
                               {"fee_known", e.fee_known},
                               {"feerate", e.feerate()},
                               {"time_added", e.time_added},
                               {"age_sec", (e.time_added > 0 && now > e.time_added) ? (now - e.time_added) : 0},
                               {"n_vin", e.n_vin},
                               {"n_vout", e.n_vout}});
                ++count;
            }
            return arr;
        });

    mi.set_explorer_mempoolentry_fn(
        [mp, chain_ok, params](const std::string& txid_hex, const std::string& chain) -> nlohmann::json {
            if (!chain_ok(chain))
                return nlohmann::json{{"error", "Mempool not available for chain"}};
            uint256 txid;
            txid.SetHex(txid_hex);
            auto opt = mp->get_entry(txid);
            if (!opt)
                return nlohmann::json{{"error", "Transaction not in mempool"}};
            const auto& e = *opt;
            const time_t now = std::time(nullptr);
            nlohmann::json vin_arr = nlohmann::json::array();
            for (const auto& inp : e.tx.vin)
                vin_arr.push_back({{"prevout_hash", inp.prevout.hash.GetHex()},
                                   {"prevout_n", inp.prevout.index},
                                   {"sequence", inp.sequence == 0xffffffff
                                                    ? "ffffffff" : std::to_string(inp.sequence)}});
            nlohmann::json vout_arr = nlohmann::json::array();
            for (size_t i = 0; i < e.tx.vout.size(); ++i) {
                const auto& out = e.tx.vout[i];
                std::vector<unsigned char> script(out.scriptPubKey.m_data.begin(),
                                                  out.scriptPubKey.m_data.end());
                auto cls = core::classify_script(script, params.bech32_hrp,
                                                 params.p2pkh_ver, params.p2sh_ver);
                nlohmann::json o = {{"n", i},
                                    {"value_sat", out.value},
                                    {"scriptPubKey_hex", cls.hex},
                                    {"type", cls.type}};
                if (!cls.addresses.empty()) o["address"] = cls.addresses[0];
                if (cls.addresses.size() > 1) o["addresses"] = cls.addresses;
                vout_arr.push_back(std::move(o));
            }
            return nlohmann::json{
                {"txid", e.txid.GetHex()},
                {"size", e.base_size},
                {"witness_size", e.witness_size},
                {"weight", e.weight},
                {"fee", e.fee},
                {"fee_known", e.fee_known},
                {"feerate", e.feerate()},
                {"time_added", e.time_added},
                {"age_sec", (e.time_added > 0 && now > e.time_added) ? (now - e.time_added) : 0},
                {"vin", vin_arr},
                {"vout", vout_arr},
                {"chain", "btc"}};
        });
}

} // namespace coin
} // namespace btc
