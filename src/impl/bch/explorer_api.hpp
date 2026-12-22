// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// BCH /api/explorer feeds: the node side of explorer/explorer.py --c2pool
// (chain "bch"). Direct local requests only (core http_session), read-only,
// display only.
//
//   getblockchaininfo  header chain tip
//   getblockhash       header chain, by height
//   getblock           the body of one of the last DEPTH best-chain blocks this
//                      node received (bitcoind verbosity-2 shape), else the
//                      header alone, marked partial, with the reason
//   getmempoolinfo     mempool summary + feerate histogram
//   getrawmempool      txids, or the verbose entries
//   getmempoolentry    one mempool tx with its inputs and outputs
//
// Same JSON shapes as the LTC/DASH/BIP110 arms. BCH has one, witness-free tx
// serialization: "weight" is 4 x size, "witness_size" is 0.
//
// Bodies are kept in their own store (<chain state>/explorer_blocks, opened
// only with --explorer and --http), keyed by height, only for best-chain
// blocks of the last DEPTH heights, at most BodyStore::MAX_BYTES (1 GiB) in
// all; every store prunes outside that window, the first one after a start
// included. The full_block slot runs the header checks and copies a block it
// keeps; the write is posted (pool_entrypoint.hpp). No consensus, share,
// reward, block template or wire path reads or writes anything here.

#include "coin/block.hpp"
#include "coin/block_json.hpp"
#include "coin/header_chain.hpp"
#include "coin/mempool.hpp"

#include <core/leveldb_store.hpp>
#include <core/log.hpp>
#include <core/pack.hpp>
#include <core/target_utils.hpp>
#include <core/uint256.hpp>
#include <core/web_server.hpp>

#include <nlohmann/json.hpp>

#include <cstdint>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace bch::explorer {

/// Bodies kept for the last DEPTH heights, tip-DEPTH+1..tip (LTC's default).
inline constexpr uint32_t DEPTH = 288;

/// explorer.py sends ?chain=bch; http_session fills an absent ?chain= with the
/// node's primary_chain_key(), "btc" on Blockchain::BITCOIN. This node serves
/// one chain, so all three mean it.
inline bool chain_ok(const std::string& c)
{
    return c.empty() || c == "bch" || c == "btc";
}

inline coin::ExplorerChainParams chain_params(bool testnet, bool regtest)
{
    coin::ExplorerChainParams p;
    p.p2pkh_ver  = testnet ? 0x6f : 0x00;
    p.p2sh_ver   = testnet ? 0xc4 : 0x05;
    p.chain_name = regtest ? "regtest" : testnet ? "test" : "main";
    return p;
}

inline double difficulty_of(uint32_t bits)
{
    return chain::target_to_difficulty(chain::bits_to_target(bits));
}

/// The window: the `depth` heights tip-depth+1..tip.
inline bool in_window(uint32_t height, uint32_t tip, uint32_t depth)
{
    return static_cast<uint64_t>(height) + depth > tip;
}

/// Raw block bodies by height: key "b" + 8 hex digits (sorts by height). At
/// most max_bytes of bodies in all; past that the lowest heights go first.
class BodyStore {
public:
    /// 1 GiB on disk (288 bodies of 32 MB blocks would be about 9 GB).
    static constexpr uint64_t MAX_BYTES = 1ull << 30;

    explicit BodyStore(const std::string& path, uint64_t max_bytes = MAX_BYTES)
        : m_db(path, core::LevelDBOptions{}), m_max_bytes(max_bytes) {}

    /// Opens the DB and reads the size of every stored body.
    bool open()
    {
        if (!m_db.open())
            return false;
        m_sizes.clear();
        m_bytes = 0;
        return m_db.for_each_prefix_at(nullptr, "b", [this](std::string_view k, std::string_view v) {
            if (k.size() == 9) {
                m_sizes[static_cast<uint32_t>(std::stoul(std::string(k.substr(1)), nullptr, 16))] = v.size();
                m_bytes += v.size();
            }
            return true;
        });
    }

    bool put(uint32_t height, const std::vector<uint8_t>& raw)
    {
        if (!m_db.put(key(height), raw))
            return false;
        auto& size = m_sizes[height];
        m_bytes = m_bytes - size + raw.size();
        size = raw.size();
        return true;
    }

    std::optional<std::vector<uint8_t>> get(uint32_t height)
    {
        std::vector<uint8_t> raw;
        if (!m_db.get(key(height), raw))
            return std::nullopt;
        return raw;
    }

    /// Stored heights, ascending.
    std::vector<uint32_t> heights() const
    {
        std::vector<uint32_t> out;
        for (const auto& [h, size] : m_sizes)
            out.push_back(h);
        return out;
    }

    uint64_t bytes() const { return m_bytes; }

    /// Removes every body outside the window of `tip`, wherever it came from
    /// (a restart's leftovers go on the first call), then the lowest heights
    /// while the bodies exceed max_bytes. Returns the count removed.
    uint32_t prune(uint32_t tip, uint32_t depth)
    {
        uint32_t n = 0;
        for (auto it = m_sizes.begin(); it != m_sizes.end();) {
            if (in_window(it->first, tip, depth) && m_bytes <= m_max_bytes)
                break;
            if (!m_db.remove(key(it->first)))
                break;
            m_bytes -= it->second;
            it = m_sizes.erase(it);
            ++n;
        }
        return n;
    }

private:
    static std::string key(uint32_t height)
    {
        char buf[10];
        std::snprintf(buf, sizeof(buf), "b%08x", height);
        return buf;
    }

    core::LevelDBStore m_db;
    uint64_t m_max_bytes;
    std::map<uint32_t, uint64_t> m_sizes;   // height -> body bytes
    uint64_t m_bytes{0};
};

/// Opens the body store; nullptr (logged) when it cannot be opened, and then
/// getblock answers with headers only.
inline std::unique_ptr<BodyStore> open_store(const std::string& chain_state_dir)
{
    const std::string path = (std::filesystem::path(chain_state_dir) / "explorer_blocks").string();
    auto db = std::make_unique<BodyStore>(path);
    if (!db->open()) {
        LOG_WARNING << "[BCH-EXPLORER] body store " << path
                    << " did not open; getblock serves headers only";
        return nullptr;
    }
    return db;
}

/// The height to keep a received block at: on the best chain and within depth
/// of the tip. Cheap (header lookups only); run in the full_block slot.
inline std::optional<uint32_t> keep_height(const coin::HeaderChain& hc,
                                           const coin::BlockType& block,
                                           uint32_t depth = DEPTH)
{
    const uint256 h = coin::block_hash(static_cast<const coin::BlockHeaderType&>(block));
    const auto e = hc.get_header(h);
    if (!e || e->height == 0)
        return std::nullopt;
    const auto best = hc.get_header_by_height(e->height);
    if (!best || best->block_hash != h)
        return std::nullopt;                       // not on the best chain
    if (!in_window(e->height, hc.height(), depth))
        return std::nullopt;                       // below the window
    return e->height;
}

/// Stores the body at `height` unless it has fallen below the window of `tip`
/// meanwhile, then prunes below that window. Posted off the full_block slot.
inline bool store_block(BodyStore& db, const coin::BlockType& block, uint32_t height,
                        uint32_t tip, uint32_t depth = DEPTH)
{
    if (!in_window(height, tip, depth))
        return false;                              // below the window
    PackStream ps;
    ps << block;
    const auto span = ps.get_span();
    std::vector<uint8_t> bytes(reinterpret_cast<const uint8_t*>(span.data()),
                               reinterpret_cast<const uint8_t*>(span.data()) + span.size());
    if (!db.put(height, bytes))
        return false;
    db.prune(tip, depth);
    return true;
}

/// keep_height + store_block in one call. Returns the stored height.
inline std::optional<uint32_t> retain_block(const coin::HeaderChain& hc, BodyStore& db,
                                            const coin::BlockType& block,
                                            uint32_t depth = DEPTH)
{
    const auto h = keep_height(hc, block, depth);
    if (!h || !store_block(db, block, *h, hc.height(), depth))
        return std::nullopt;
    return h;
}

/// Confirmations as bitcoind gives them: -1 off the best chain.
inline int64_t confirmations(uint32_t height, uint32_t tip, bool on_best)
{
    return on_best ? static_cast<int64_t>(tip) - static_cast<int64_t>(height) + 1 : -1;
}

/// The header alone (no body held): partial, with the reason per field.
inline nlohmann::json header_partial(const coin::IndexEntry& e, uint32_t tip,
                                     const std::optional<uint256>& next, bool on_best)
{
    nlohmann::json r;
    r["hash"]              = e.block_hash.GetHex();
    r["height"]            = e.height;
    r["version"]           = static_cast<int64_t>(e.header.m_version);
    r["previousblockhash"] = e.header.m_previous_block.GetHex();
    r["merkleroot"]        = e.header.m_merkle_root.GetHex();
    r["time"]              = e.header.m_timestamp;
    r["bits"]              = coin::detail::bits_to_hex_str(e.header.m_bits);
    r["nonce"]             = e.header.m_nonce;
    r["difficulty"]        = difficulty_of(e.header.m_bits);
    r["confirmations"]     = confirmations(e.height, tip, on_best);
    if (next)
        r["nextblockhash"] = next->GetHex();
    const char* why = "requires the block body; this node keeps the bodies of the "
                      "last 288 best-chain blocks it received";
    nlohmann::json unavailable = nlohmann::json::object();
    for (const char* f : {"tx", "nTx", "size"})
        unavailable[f] = why;
    r["unavailable"] = unavailable;
    r["partial"] = true;
    return r;
}

/// getblock: the stored body when it is this block's, else the header alone.
inline nlohmann::json getblock(const coin::HeaderChain& hc, BodyStore* db,
                               const std::string& hash_hex,
                               const coin::ExplorerChainParams& params,
                               uint32_t depth = DEPTH)
{
    uint256 h;
    h.SetHex(hash_hex);
    const auto e = hc.get_header(h);
    if (!e)
        return nlohmann::json{{"error", "Block not in header chain"}};
    const uint32_t tip = hc.height();
    const auto best = hc.get_header_by_height(e->height);
    const bool on_best = best && best->block_hash == h;
    std::optional<uint256> next;
    if (on_best)
        if (const auto n = hc.get_header_by_height(e->height + 1))
            next = n->block_hash;
    const auto partial = [&] { return header_partial(*e, tip, next, on_best); };

    if (db == nullptr || !in_window(e->height, tip, depth))
        return partial();
    const auto raw = db->get(e->height);
    if (!raw)
        return partial();
    coin::BlockType block;
    try {
        PackStream ps(*raw);
        ps >> block;
    } catch (...) {
        return partial();
    }
    // The store is keyed by height: after a reorg it may hold another block.
    if (coin::block_hash(static_cast<const coin::BlockHeaderType&>(block)) != h)
        return partial();
    try {
        auto j = coin::block_to_explorer_json(block, e->height, h, params, raw->size());
        j["nTx"] = block.m_txs.size();
        j["confirmations"] = confirmations(e->height, tip, on_best);
        if (next)
            j["nextblockhash"] = next->GetHex();
        return j;
    } catch (...) {
        return partial();
    }
}

inline nlohmann::json chaininfo(const coin::HeaderChain& hc, const coin::ExplorerChainParams& params)
{
    nlohmann::json r;
    r["chain"]          = params.chain_name;
    r["blocks"]         = hc.height();
    r["headers"]        = hc.height();
    r["explorer_depth"] = DEPTH;
    const auto t = hc.tip();
    r["bestblockhash"]  = t ? t->block_hash.GetHex() : "";
    if (t) {
        r["difficulty"] = difficulty_of(t->header.m_bits);
        r["time"]       = t->header.m_timestamp;
    }
    r["initialblockdownload"] = !hc.is_synced();
    return r;
}

inline nlohmann::json mempoolinfo(const coin::Mempool& mp, time_t now)
{
    const auto snap = mp.get_summary();
    struct Bucket { double lo, hi; size_t count{0}; size_t bytes{0}; };
    std::vector<Bucket> buckets = {{0, 1}, {1, 5}, {5, 20}, {20, 100}, {100, 1e9}};
    for (const auto& e : snap.entries) {
        const double fr = e.feerate();
        for (auto& b : buckets)
            if (fr >= b.lo && fr < b.hi) { ++b.count; b.bytes += e.byte_size; break; }
    }
    nlohmann::json hist = nlohmann::json::array();
    for (const auto& b : buckets)
        hist.push_back({
            {"min_feerate", b.lo},
            {"max_feerate", b.hi >= 1e9 ? nlohmann::json("inf") : nlohmann::json(b.hi)},
            {"count", b.count}, {"bytes", b.bytes}});
    return nlohmann::json{
        {"size", snap.tx_count},
        {"bytes", snap.total_bytes},
        {"total_weight", snap.total_bytes * 4},
        {"total_fees", snap.total_fees},
        {"fee_known_count", snap.fee_known_count},
        {"fee_unknown_count", snap.tx_count - snap.fee_known_count},
        {"feerate_index_nodes", snap.feerate_index_nodes},
        {"unpriced_count", mp.unpriced_count()},
        {"unpriced_expired", mp.unpriced_expired()},
        {"unpriced_evicted", mp.unpriced_evicted()},
        {"min_feerate", snap.min_feerate},
        {"max_feerate", snap.max_feerate},
        {"median_feerate", snap.median_feerate},
        {"avg_feerate", snap.avg_feerate},
        {"oldest_age_sec", (snap.oldest_time > 0 && now > snap.oldest_time)
                               ? (now - snap.oldest_time) : 0},
        {"fee_histogram", hist},
        {"chain", "bch"}};
}

inline nlohmann::json rawmempool(const coin::Mempool& mp, bool verbose, uint32_t limit, time_t now)
{
    nlohmann::json arr = nlohmann::json::array();
    if (!verbose) {
        for (const auto& id : mp.all_txids())
            arr.push_back(id.GetHex());
        return arr;
    }
    const auto snap = mp.get_summary();
    uint32_t count = 0;
    for (const auto& e : snap.entries) {
        if (count >= limit)
            break;
        arr.push_back({
            {"txid", e.txid.GetHex()},
            {"size", e.byte_size},
            {"weight", static_cast<uint64_t>(e.byte_size) * 4},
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
}

inline nlohmann::json mempoolentry(const coin::Mempool& mp, const std::string& txid_hex,
                                   const coin::ExplorerChainParams& params, time_t now)
{
    uint256 txid;
    txid.SetHex(txid_hex);
    const auto opt = mp.get_entry(txid);
    if (!opt)
        return nlohmann::json{{"error", "Transaction not in mempool"}};
    const auto& e = *opt;
    nlohmann::json vin = nlohmann::json::array();
    for (const auto& in : e.tx.vin)
        vin.push_back({
            {"prevout_hash", in.prevout.hash.GetHex()},
            {"prevout_n", in.prevout.index},
            {"sequence", in.sequence}});
    nlohmann::json vout = nlohmann::json::array();
    for (size_t i = 0; i < e.tx.vout.size(); ++i) {
        const auto& out = e.tx.vout[i];
        std::vector<unsigned char> script(out.scriptPubKey.m_data.begin(), out.scriptPubKey.m_data.end());
        const auto cls = coin::detail::classify_bch_script(script, params.p2pkh_ver, params.p2sh_ver);
        nlohmann::json o = {
            {"n", i},
            {"value_sat", out.value},
            {"scriptPubKey_hex", cls.hex},
            {"type", cls.type}};
        if (!cls.addresses.empty())
            o["address"] = cls.addresses[0];
        if (cls.addresses.size() > 1)
            o["addresses"] = cls.addresses;
        vout.push_back(std::move(o));
    }
    return nlohmann::json{
        {"txid", e.txid.GetHex()},
        {"size", e.byte_size},
        {"witness_size", 0},
        {"weight", static_cast<uint64_t>(e.byte_size) * 4},
        {"fee", e.fee},
        {"fee_known", e.fee_known},
        {"feerate", e.feerate()},
        {"time_added", e.time_added},
        {"age_sec", (e.time_added > 0 && now > e.time_added) ? (now - e.time_added) : 0},
        {"vin", vin},
        {"vout", vout},
        {"chain", "bch"}};
}

/// Opens /api/explorer on this node (set_explorer_enabled) and installs the
/// six feeds. hc and mp must outlive mi; db may be null (headers only).
inline void install(core::MiningInterface& mi, const coin::HeaderChain& hc,
                    const coin::Mempool& mp, BodyStore* db,
                    const coin::ExplorerChainParams& params)
{
    mi.set_explorer_enabled(true);
    const auto* chain = &hc;
    const auto* pool  = &mp;
    const nlohmann::json refused = {{"error", "Unknown chain or chain not enabled"}};
    const nlohmann::json no_pool = {{"error", "Mempool not available for chain"}};

    mi.set_explorer_chaininfo_fn([chain, params, refused](const std::string& c) {
        return chain_ok(c) ? chaininfo(*chain, params) : refused;
    });
    mi.set_explorer_blockhash_fn([chain](uint32_t height, const std::string& c) -> std::string {
        if (!chain_ok(c))
            return {};
        const auto e = chain->get_header_by_height(height);
        return e ? e->block_hash.GetHex() : std::string{};
    });
    mi.set_explorer_getblock_fn([chain, db, params, refused](const std::string& hash, const std::string& c) {
        return chain_ok(c) ? getblock(*chain, db, hash, params) : refused;
    });
    mi.set_explorer_mempoolinfo_fn([pool, no_pool](const std::string& c) {
        return chain_ok(c) ? mempoolinfo(*pool, std::time(nullptr)) : no_pool;
    });
    mi.set_explorer_rawmempool_fn([pool, no_pool](const std::string& c, bool verbose, uint32_t limit) {
        return chain_ok(c) ? rawmempool(*pool, verbose, limit, std::time(nullptr)) : no_pool;
    });
    mi.set_explorer_mempoolentry_fn([pool, params, no_pool](const std::string& txid, const std::string& c) {
        return chain_ok(c) ? mempoolentry(*pool, txid, params, std::time(nullptr)) : no_pool;
    });
}

} // namespace bch::explorer
