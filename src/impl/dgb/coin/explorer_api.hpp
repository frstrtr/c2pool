// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ---------------------------------------------------------------------------
// The node's read-only /api/explorer answers (explorer/explorer.py --c2pool):
// getblockchaininfo, getblockhash, getblock, getmempoolinfo, getrawmempool,
// getmempoolentry, in the shapes the BIP110 and LTC nodes give.
//
// The sources are the header chain (a window of the last 16384 headers), the
// block bodies this node received over the coin P2P network, kept in memory
// for the last kExplorerDepth heights (ExplorerBlockRing), and the mempool.
// A block in the header window whose body is not kept is answered with its
// header fields and an "unavailable" map naming the body fields (no "error"
// key, so explorer.py still shows the row; never an empty tx list).
//
// Display only: nothing here is read by the share chain, the work template,
// the payout or a block submission. The callers run on the io thread
// (MiningInterface::thread_safe_wrap posts there), as the chain and the ring.
// ---------------------------------------------------------------------------

#include <core/address_utils.hpp>   // core::classify_script
#include <core/pack.hpp>
#include <core/target_utils.hpp>    // chain::bits_to_target, chain::target_to_difficulty
#include <core/uint256.hpp>

#include <impl/dgb/address_encoding.hpp>        // dgb::addr
#include <impl/dgb/coin/block.hpp>
#include <impl/dgb/coin/dgb_block_algo.hpp>
#include <impl/dgb/coin/hash_format.hpp>        // u256_be_display_hex
#include <impl/dgb/coin/header_chain.hpp>
#include <impl/dgb/coin/header_sample_build.hpp> // make_header_fields
#include <impl/dgb/coin/mempool.hpp>            // Mempool, compute_txid
#include <impl/dgb/coin/transaction.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace dgb::coin
{

/// Heights whose bodies the explorer keeps, the tip's included: tip-287..tip
/// (LTC's explorer_depth_ltc).
inline constexpr uint32_t kExplorerDepth = 288;
/// Algos active at a time (MultiAlgo: five; Odo took Groestl's place).
inline constexpr std::size_t kExplorerActiveAlgos = 5;
/// At most this many bytes of kept bodies (DGB blocks may reach 2 MB).
inline constexpr std::size_t kExplorerRingBytes = 64u << 20;

/// The network's address encodings and getblockchaininfo name.
struct ExplorerNet {
    std::string chain = "main";
    std::string bech32_hrp = addr::BECH32_MAIN;
    uint8_t p2pkh = addr::P2PKH_MAIN;
    uint8_t p2sh = addr::P2SH_MAIN;
};

inline ExplorerNet explorer_net(bool testnet, bool regtest)
{
    ExplorerNet n;
    if (regtest || testnet) {
        n.chain = regtest ? "regtest" : "test";
        n.bech32_hrp = regtest ? addr::BECH32_REGTEST : addr::BECH32_TESTNET;
        n.p2pkh = addr::P2PKH_TESTNET;
        n.p2sh = addr::P2SH_TESTNET;
    }
    return n;
}

/// The ?chain= values this node answers: explorer.py's coin id ("dgb"), the
/// node's own key (primary_chain_key(), also "dgb") and none.
inline bool explorer_chain_ok(const std::string& chain)
{
    return chain.empty() || chain == "dgb" || chain == "digibyte";
}

/// DigiByte Core's algo names (GetAlgoName).
inline const char* explorer_algo_name(int32_t n_version)
{
    switch (dgb_block_algo(n_version)) {
        case DgbAlgo::SHA256D: return "sha256d";
        case DgbAlgo::SCRYPT:  return "scrypt";
        case DgbAlgo::GROESTL: return "groestl";
        case DgbAlgo::SKEIN:   return "skein";
        case DgbAlgo::QUBIT:   return "qubit";
        case DgbAlgo::ODO:     return "odo";
        default:               return "unknown";
    }
}

/// Block bodies by height, the last kExplorerDepth heights (the tip's
/// included), at most kExplorerRingBytes. A body is served only for the
/// block id it was kept under (a reorg's replacement at that height is not
/// answered with the old body).
class ExplorerBlockRing
{
public:
    explicit ExplorerBlockRing(uint32_t depth = kExplorerDepth, std::size_t max_bytes = kExplorerRingBytes)
        : m_depth(depth), m_max_bytes(max_bytes)
    {
    }

    void put(uint32_t height, const u256& id, std::vector<unsigned char> raw, uint32_t tip_height)
    {
        erase(height);
        m_bytes += raw.size();
        m_bodies[height] = Body{id, std::move(raw)};
        while (!m_bodies.empty()
               && (uint64_t(m_bodies.begin()->first) + m_depth <= tip_height || m_bytes > m_max_bytes))
            erase(m_bodies.begin()->first);
    }

    const std::vector<unsigned char>* get(uint32_t height, const u256& id) const
    {
        const auto it = m_bodies.find(height);
        if (it == m_bodies.end() || !(it->second.id == id))
            return nullptr;
        return &it->second.raw;
    }

    std::size_t size() const { return m_bodies.size(); }
    std::size_t bytes() const { return m_bytes; }
    uint32_t depth() const { return m_depth; }
    /// The lowest height a body is kept for; none while empty.
    std::optional<uint32_t> lowest_height() const
    {
        if (m_bodies.empty())
            return std::nullopt;
        return m_bodies.begin()->first;
    }

private:
    struct Body {
        u256 id;
        std::vector<unsigned char> raw;
    };

    void erase(uint32_t height)
    {
        const auto it = m_bodies.find(height);
        if (it == m_bodies.end())
            return;
        m_bytes -= it->second.raw.size();
        m_bodies.erase(it);
    }

    uint32_t m_depth;
    std::size_t m_max_bytes;
    std::size_t m_bytes = 0;
    std::map<uint32_t, Body> m_bodies;
};

/// The height a received block's body would be kept at: its header is in the
/// header chain, at most the ring's depth below the tip (the heights served).
/// None otherwise. Cheap: the header's id and an index lookup.
inline std::optional<uint32_t> explorer_keep_height(const ExplorerBlockRing& ring, const c2pool::dgb::HeaderChain& chain,
                                                    const BlockHeaderType& header)
{
    const auto s = c2pool::dgb::make_header_fields(header);
    const auto pos = chain.find_index(s.block_hash);
    if (!pos)
        return std::nullopt;
    const uint32_t height = chain.base_height() + static_cast<uint32_t>(*pos);
    const uint32_t tip = chain.tip_height().value_or(height);
    if (uint64_t(height) + ring.depth() <= tip)
        return std::nullopt;
    return height;
}

/// Keeps a received block's body at explorer_keep_height; its height, or none
/// (nothing kept).
inline std::optional<uint32_t> explorer_retain_block(ExplorerBlockRing& ring, const c2pool::dgb::HeaderChain& chain,
                                                     const BlockType& block)
{
    const auto& header = static_cast<const BlockHeaderType&>(block);
    const auto height = explorer_keep_height(ring, chain, header);
    if (!height)
        return std::nullopt;
    const auto s = c2pool::dgb::make_header_fields(header);
    PackStream ps;
    ps << block;
    const auto span = ps.get_span();
    std::vector<unsigned char> raw(reinterpret_cast<const unsigned char*>(span.data()),
                                   reinterpret_cast<const unsigned char*>(span.data()) + span.size());
    ring.put(*height, s.block_hash, std::move(raw), chain.tip_height().value_or(*height));
    return height;
}

namespace explorer_detail
{
inline std::string hex(const unsigned char* data, std::size_t len)
{
    static constexpr char H[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out += H[data[i] >> 4];
        out += H[data[i] & 0x0f];
    }
    return out;
}

inline std::string bits_hex(uint32_t bits)
{
    char buf[9];
    std::snprintf(buf, sizeof(buf), "%08x", bits);
    return buf;
}

inline double difficulty(uint32_t bits)
{
    return ::chain::target_to_difficulty(::chain::bits_to_target(bits));
}

inline u256 id_of(const std::string& hash_hex)
{
    uint256 h;
    h.SetHex(hash_hex);
    return u256::from_le_bytes(reinterpret_cast<const unsigned char*>(h.begin()));
}

inline nlohmann::json script_json(const std::vector<unsigned char>& script, const ExplorerNet& net)
{
    const auto sc = core::classify_script(script, net.bech32_hrp, net.p2pkh, net.p2sh);
    nlohmann::json spk;
    spk["type"] = sc.type;
    spk["hex"] = sc.hex;
    if (!sc.addresses.empty()) {
        spk["addresses"] = sc.addresses;
        if (sc.addresses.size() == 1)
            spk["address"] = sc.addresses[0];
    }
    if (sc.type == "pubkey" && !sc.pubkey.empty())
        spk["pubkey"] = sc.pubkey;
    if (sc.type == "nulldata" && !sc.op_return_hex.empty())
        spk["data"] = sc.op_return_hex;
    return spk;
}

/// Header fields every answer for a block carries.
inline void header_fields(nlohmann::json& j, const std::string& hash_hex, uint32_t height, uint32_t tip_height,
                          const std::optional<u256>& next_id, int32_t version, uint32_t time, uint32_t bits)
{
    j["hash"] = hash_hex;
    j["height"] = height;
    j["confirmations"] = static_cast<int64_t>(tip_height) - static_cast<int64_t>(height) + 1;
    j["version"] = static_cast<int64_t>(version);
    j["pow_algo"] = explorer_algo_name(version);
    j["time"] = time;
    j["bits"] = bits_hex(bits);
    j["difficulty"] = difficulty(bits);
    if (next_id)
        j["nextblockhash"] = u256_be_display_hex(*next_id);
}
} // namespace explorer_detail

/// getblock for a kept body (verbosity 2: transactions decoded); `size` is
/// the kept body's byte count.
inline nlohmann::json explorer_block_json(const BlockType& block, std::size_t size, uint32_t height,
                                          uint32_t tip_height, const std::optional<u256>& next_id,
                                          const ExplorerNet& net)
{
    using namespace explorer_detail;
    const auto s = c2pool::dgb::make_header_fields(static_cast<const BlockHeaderType&>(block));
    nlohmann::json j;
    header_fields(j, u256_be_display_hex(s.block_hash), height, tip_height, next_id,
                  static_cast<int32_t>(block.m_version), block.m_timestamp, block.m_bits);
    j["previousblockhash"] = block.m_previous_block.GetHex();
    j["merkleroot"] = block.m_merkle_root.GetHex();
    j["nonce"] = block.m_nonce;
    j["size"] = size;
    j["nTx"] = block.m_txs.size();

    nlohmann::json txs = nlohmann::json::array();
    for (std::size_t t = 0; t < block.m_txs.size(); ++t) {
        const auto& mtx = block.m_txs[t];
        nlohmann::json tx;
        tx["txid"] = compute_txid(mtx).GetHex();
        {
            auto packed = pack(TX_WITH_WITNESS(mtx));
            tx["hash"] = Hash(packed.get_span()).GetHex();   // wtxid
        }
        nlohmann::json vins = nlohmann::json::array();
        if (t == 0 && !mtx.vin.empty()) {
            const auto& sig = mtx.vin[0].scriptSig.m_data;
            vins.push_back({{"coinbase", hex(sig.data(), sig.size())}, {"sequence", mtx.vin[0].sequence}});
        } else {
            for (const auto& in : mtx.vin)
                vins.push_back({{"txid", in.prevout.hash.GetHex()}, {"vout", in.prevout.index},
                                {"sequence", in.sequence}});
        }
        tx["vin"] = std::move(vins);
        nlohmann::json vouts = nlohmann::json::array();
        for (std::size_t i = 0; i < mtx.vout.size(); ++i) {
            const auto& out = mtx.vout[i];
            std::vector<unsigned char> script(out.scriptPubKey.m_data.begin(), out.scriptPubKey.m_data.end());
            vouts.push_back({{"value", static_cast<double>(out.value) / 1e8}, {"n", i},
                             {"scriptPubKey", script_json(script, net)}});
        }
        tx["vout"] = std::move(vouts);
        txs.push_back(std::move(tx));
    }
    j["tx"] = std::move(txs);
    return j;
}

/// getblock for a header whose body is not kept: what the header chain holds,
/// and the body fields named as unavailable.
inline nlohmann::json explorer_header_partial(const c2pool::dgb::HeaderSample& h, uint32_t height,
                                              uint32_t tip_height, const std::optional<u256>& next_id,
                                              uint32_t depth)
{
    using namespace explorer_detail;
    nlohmann::json j;
    header_fields(j, u256_be_display_hex(h.block_hash), height, tip_height, next_id, h.n_version,
                  static_cast<uint32_t>(h.n_time), h.n_bits);
    j["previousblockhash"] = u256_be_display_hex(h.prev_hash);
    const std::string why = "requires the block body; this node keeps the bodies of at most the last "
                            + std::to_string(depth) + " blocks it received";
    nlohmann::json unavailable = nlohmann::json::object();
    for (const char* f : {"tx", "nTx", "size", "merkleroot", "nonce"})
        unavailable[f] = why;
    j["unavailable"] = std::move(unavailable);
    j["partial"] = true;
    return j;
}

/// DigiByte Core's getblockchaininfo "difficulties": each active algo's
/// difficulty at its last header, from the tip down through the header
/// window.
inline nlohmann::json explorer_difficulties(const c2pool::dgb::HeaderChain& chain)
{
    nlohmann::json d = nlohmann::json::object();
    const auto tip = chain.tip_height();
    if (!tip)
        return d;
    for (uint64_t h = uint64_t(*tip) + 1; h-- > chain.base_height() && d.size() < kExplorerActiveAlgos;) {
        const auto s = chain.at_height(static_cast<uint32_t>(h));
        if (!s)
            break;
        const std::string name = explorer_algo_name(s->n_version);
        if (name != "unknown" && !d.contains(name))
            d[name] = explorer_detail::difficulty(s->n_bits);
    }
    return d;
}

/// getblockchaininfo. `difficulty` is scrypt's (the algo this pool mines),
/// not the tip's: the tip's algo changes from block to block, and with it
/// the scale. `explorer_depth` is how many heights getblock has a body for
/// now: from the lowest body kept to the tip, at most the ring's depth
/// (fewer after a restart, or when the byte cap evicted the oldest).
inline nlohmann::json explorer_getblockchaininfo(const c2pool::dgb::HeaderChain& chain, const ExplorerNet& net,
                                                 const ExplorerBlockRing& ring)
{
    nlohmann::json r;
    r["chain"] = net.chain;
    const auto tip = chain.tip_height();
    r["blocks"] = tip ? *tip : 0;
    r["headers"] = tip ? *tip : 0;
    r["bestblockhash"] = chain.tip_hash() ? u256_be_display_hex(*chain.tip_hash()) : std::string();
    const auto difficulties = explorer_difficulties(chain);
    if (difficulties.contains("scrypt"))
        r["difficulty"] = difficulties.at("scrypt");
    r["difficulties"] = difficulties;
    if (tip)
        if (const auto t = chain.at_height(*tip))
            r["pow_algo"] = explorer_algo_name(t->n_version);
    if (tip)
        r["mediantime"] = chain.median_time_past();
    const auto low = ring.lowest_height();
    r["explorer_depth"] = (tip && low && *low <= *tip) ? std::min<uint32_t>(*tip - *low + 1, ring.depth()) : 0u;
    r["explorer_bodies"] = ring.size();
    r["explorer_window_start"] = chain.base_height();
    return r;
}

/// getblockhash: the block id at `height` in the header window, or "".
inline std::string explorer_getblockhash(const c2pool::dgb::HeaderChain& chain, uint32_t height)
{
    const auto h = chain.at_height(height);
    return h && !h->block_hash.is_zero() ? u256_be_display_hex(h->block_hash) : std::string();
}

inline nlohmann::json explorer_getblock(const c2pool::dgb::HeaderChain& chain, const ExplorerBlockRing& ring,
                                        const std::string& hash_hex, const ExplorerNet& net)
{
    const u256 id = explorer_detail::id_of(hash_hex);
    const auto pos = chain.find_index(id);
    if (!pos)
        return nlohmann::json{{"error", "Block not in header chain"}};
    const uint32_t height = chain.base_height() + static_cast<uint32_t>(*pos);
    const uint32_t tip = chain.tip_height().value_or(height);
    std::optional<u256> next_id;
    if (const auto n = chain.at_height(height + 1))
        next_id = n->block_hash;
    if (const auto* raw = ring.get(height, id)) {
        try {
            PackStream ps(*raw);
            BlockType block;
            ps >> block;
            return explorer_block_json(block, raw->size(), height, tip, next_id, net);
        } catch (...) {
        }
    }
    return explorer_header_partial(*chain.at_height(height), height, tip, next_id, ring.depth());
}

inline nlohmann::json explorer_getmempoolinfo(const Mempool& mp)
{
    const auto snap = mp.get_summary();
    const time_t now = std::time(nullptr);
    struct Bucket {
        double lo, hi;
        std::size_t count = 0, bytes = 0;
    };
    std::vector<Bucket> buckets = {{0, 1}, {1, 5}, {5, 20}, {20, 100}, {100, 1e9}};
    for (const auto& e : snap.entries) {
        const double fr = e.feerate();
        for (auto& b : buckets)
            if (fr >= b.lo && fr < b.hi) {
                ++b.count;
                b.bytes += e.base_size;
                break;
            }
    }
    nlohmann::json hist = nlohmann::json::array();
    for (const auto& b : buckets)
        hist.push_back({{"min_feerate", b.lo},
                        {"max_feerate", b.hi >= 1e9 ? nlohmann::json("inf") : nlohmann::json(b.hi)},
                        {"count", b.count},
                        {"bytes", b.bytes}});
    return nlohmann::json{{"size", snap.tx_count},
                          {"bytes", snap.total_bytes},
                          {"total_weight", snap.total_weight},
                          {"total_fees", snap.total_fees},
                          {"fee_known_count", snap.fee_known_count},
                          {"fee_unknown_count", snap.tx_count - snap.fee_known_count},
                          {"min_feerate", snap.min_feerate},
                          {"max_feerate", snap.max_feerate},
                          {"median_feerate", snap.median_feerate},
                          {"avg_feerate", snap.avg_feerate},
                          {"oldest_age_sec",
                           (snap.oldest_time > 0 && now > snap.oldest_time) ? (now - snap.oldest_time) : 0},
                          {"fee_histogram", hist},
                          {"chain", "dgb"}};
}

inline nlohmann::json explorer_getrawmempool(const Mempool& mp, bool verbose, uint32_t limit)
{
    nlohmann::json arr = nlohmann::json::array();
    if (!verbose) {
        for (const auto& id : mp.all_txids())
            arr.push_back(id.GetHex());
        return arr;
    }
    const auto snap = mp.get_summary();
    const time_t now = std::time(nullptr);
    for (const auto& e : snap.entries) {
        if (arr.size() >= limit)
            break;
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
    }
    return arr;
}

inline nlohmann::json explorer_getmempoolentry(const Mempool& mp, const std::string& txid_hex, const ExplorerNet& net)
{
    uint256 txid;
    txid.SetHex(txid_hex);
    const auto opt = mp.get_entry(txid);
    if (!opt)
        return nlohmann::json{{"error", "Transaction not in mempool"}};
    const auto& e = *opt;
    const time_t now = std::time(nullptr);
    nlohmann::json vin = nlohmann::json::array();
    for (const auto& in : e.tx.vin)
        vin.push_back({{"prevout_hash", in.prevout.hash.GetHex()},
                       {"prevout_n", in.prevout.index},
                       {"sequence", in.sequence}});
    nlohmann::json vout = nlohmann::json::array();
    for (std::size_t i = 0; i < e.tx.vout.size(); ++i) {
        const auto& out = e.tx.vout[i];
        std::vector<unsigned char> script(out.scriptPubKey.m_data.begin(), out.scriptPubKey.m_data.end());
        const auto sc = core::classify_script(script, net.bech32_hrp, net.p2pkh, net.p2sh);
        nlohmann::json o = {{"n", i}, {"value_sat", out.value}, {"scriptPubKey_hex", sc.hex}, {"type", sc.type}};
        if (!sc.addresses.empty())
            o["address"] = sc.addresses[0];
        if (sc.addresses.size() > 1)
            o["addresses"] = sc.addresses;
        vout.push_back(std::move(o));
    }
    return nlohmann::json{{"txid", e.txid.GetHex()},
                          {"size", e.base_size},
                          {"witness_size", e.witness_size},
                          {"weight", e.weight},
                          {"fee", e.fee},
                          {"fee_known", e.fee_known},
                          {"feerate", e.feerate()},
                          {"time_added", e.time_added},
                          {"age_sec", (e.time_added > 0 && now > e.time_added) ? (now - e.time_added) : 0},
                          {"vin", vin},
                          {"vout", vout},
                          {"chain", "dgb"}};
}

} // namespace dgb::coin
