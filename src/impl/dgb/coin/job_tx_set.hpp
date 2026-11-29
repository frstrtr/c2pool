// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// The transactions of a DGB job, exactly as the python DGB network handles
// them (p2pool-dgb-scrypt bitcoin/helper.py, data.py generate_transaction):
//   - each transaction's hash is hash256(data), its bytes as served (GBT
//     `data`, with witness): the wtxid of a witness transaction;
//   - inclusion (python_inclusion): template order, stopping at the first one
//     past BLOCK_MAX_SIZE / BLOCK_MAX_WEIGHT with python's estimates (80-byte
//     header, gentx 50000 bytes / 200000 weight, 500 / 2000 slack; a
//     transaction's size and "real size" are both its stripped size);
//   - the share subsidy: coinbasevalue less the fees of the transactions left
//     out when all of those are known, else SUBSIDY(height) + the known fees
//     of the included ones;
//   - V35 segwit_data: txid_merkle_link over [None] + txids, wtxid_merkle_root
//     = merkle_hash([0] + wtxids) (a transaction with no witness: wtxid =
//     txid);
//   - the share's merkle_link: over [None] + the hash256(data) hashes.
// A block also fits DigiByte's consensus limits (consensus/consensus.h):
// MAX_BLOCK_WEIGHT 4,000,000 and MAX_BLOCK_SIGOPS_COST 80,000, with the
// job's own coinbase (fitting_prefix). Every body is a prefix of the
// template's order, so a transaction's parents (listed before it) stay in.
// ---------------------------------------------------------------------------

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <btclibs/util/strencodings.h>   // ParseHex, HexStr
#include <nlohmann/json.hpp>

#include <impl/dgb/share_types.hpp>   // dgb::SegwitData, MerkleLink

#include "merkle_link.hpp"
#include "mempool.hpp"                // compute_txid
#include "transaction.hpp"

namespace dgb {
namespace coin {

struct JobTx {
    std::vector<unsigned char> data;   // the bytes as served (with witness)
    uint256 txid;                      // hash256 of the stripped serialization
    uint256 data_hash;                 // hash256(data): python's transaction hash
    uint256 wtxid;                     // data_hash with a non-empty witness, else txid
    uint64_t stripped_size = 0;
    std::optional<uint64_t> fee;       // none: unknown
    uint64_t sigops = 0;               // sigop cost (GBT "sigops", else the legacy count x 4)
    bool has_witness = false;
};

/// The legacy sigop count of a script (DigiByte Core CScript::GetSigOpCount
/// (false)): CHECKSIG(VERIFY) 1, CHECKMULTISIG(VERIFY) 20; a truncated push
/// ends the count.
inline uint64_t script_legacy_sigops(const std::vector<unsigned char>& s)
{
    uint64_t n = 0;
    std::size_t i = 0;
    while (i < s.size()) {
        const unsigned char op = s[i++];
        std::size_t len = 0;
        if (op >= 0x01 && op <= 0x4b) {
            len = op;
        } else if (op == 0x4c || op == 0x4d || op == 0x4e) {
            const std::size_t w = op == 0x4c ? 1 : op == 0x4d ? 2 : 4;
            if (i + w > s.size())
                break;
            for (std::size_t k = 0; k < w; ++k)
                len |= static_cast<std::size_t>(s[i + k]) << (8 * k);
            i += w;
        } else if (op == 0xac || op == 0xad) {
            n += 1;
        } else if (op == 0xae || op == 0xaf) {
            n += 20;
        }
        if (len > s.size() - i)
            break;
        i += len;
    }
    return n;
}

/// The legacy sigop cost of a transaction (GetLegacySigOpCount x 4): its
/// inputs' and outputs' scripts. A coinbase's whole cost; a lower bound for
/// another transaction (its P2SH and witness sigops need the spent outputs).
inline uint64_t tx_legacy_sigop_cost(const MutableTransaction& tx)
{
    uint64_t n = 0;
    for (const auto& in : tx.vin)
        n += script_legacy_sigops(in.scriptSig.m_data);
    for (const auto& out : tx.vout)
        n += script_legacy_sigops(out.scriptPubKey.m_data);
    return 4 * n;
}

/// One transaction from its served bytes, its GBT sigop cost when known.
/// Throws on bytes that are not exactly one transaction.
inline JobTx make_job_tx(std::vector<unsigned char> data, std::optional<uint64_t> fee,
                         std::optional<uint64_t> sigops = std::nullopt)
{
    JobTx t;
    PackStream ps(data);
    MutableTransaction tx;
    UnserializeTransaction(tx, ps, TX_WITH_WITNESS);
    if (!ps.empty())
        throw std::out_of_range("make_job_tx: trailing bytes after the transaction");
    t.txid = compute_txid(tx);
    t.data_hash = Hash(std::span<const unsigned char>(data.data(), data.size()));
    t.has_witness = tx.HasWitness();
    t.wtxid = t.has_witness ? t.data_hash : t.txid;
    auto stripped = pack(TX_NO_WITNESS(tx));
    t.stripped_size = stripped.get_span().size();
    t.sigops = sigops ? *sigops : tx_legacy_sigop_cost(tx);
    t.data = std::move(data);
    t.fee = fee;
    return t;
}

/// A transaction's block weight: 3 x stripped size + full size.
inline uint64_t tx_weight(const JobTx& t)
{
    return 3 * t.stripped_size + t.data.size();
}

inline constexpr uint64_t kDgbMaxBlockWeight = 4'000'000;    // DigiByte MAX_BLOCK_WEIGHT
inline constexpr uint64_t kDgbMaxBlockSigopsCost = 80'000;   // DigiByte MAX_BLOCK_SIGOPS_COST

inline constexpr uint64_t kBlockMaxSize = 32'000'000;     // DGB net BLOCK_MAX_SIZE
inline constexpr uint64_t kBlockMaxWeight = 128'000'000;  // DGB net BLOCK_MAX_WEIGHT
inline constexpr uint64_t kGentxSizeEstimate = 50'000;    // Share.gentx_size
inline constexpr uint64_t kGentxWeightEstimate = 200'000; // Share.gentx_weight

/// The job's body: the first `count` transactions of the template, and the
/// share subsidy for them. `malformed`: coinbasevalue was below the fees
/// left out (python raises): coinbase-only, the base subsidy.
struct Inclusion {
    std::size_t count = 0;
    uint64_t subsidy = 0;
    bool malformed = false;
};

/// python's share subsidy for the first `n` of `desired`: coinbasevalue less
/// the fees of the others when all are known, else base_subsidy + the known
/// fees of the first n. None when coinbasevalue is below the fees left out.
inline std::optional<uint64_t> subsidy_for_prefix(std::span<const JobTx> desired, std::size_t n,
                                                  uint64_t coinbasevalue, uint64_t base_subsidy)
{
    bool removed_unknown = false;
    uint64_t removed = 0, definite = 0;
    for (std::size_t i = n; i < desired.size(); ++i) {
        if (!desired[i].fee)
            removed_unknown = true;
        else
            removed += *desired[i].fee;
    }
    for (std::size_t i = 0; i < n && i < desired.size(); ++i)
        definite += desired[i].fee.value_or(0);
    if (removed_unknown)
        return base_subsidy + definite;
    if (removed > coinbasevalue)
        return std::nullopt;
    return coinbasevalue - removed;
}

/// python's inclusion and share subsidy over `desired` (template order).
inline Inclusion python_inclusion(std::span<const JobTx> desired, uint64_t coinbasevalue, uint64_t base_subsidy,
                                  uint64_t block_max_size = kBlockMaxSize,
                                  uint64_t block_max_weight = kBlockMaxWeight)
{
    Inclusion out;
    uint64_t all_stripped = 0, all_weight = 0;
    std::size_t n = 0;
    for (; n < desired.size(); ++n) {
        const uint64_t s = desired[n].stripped_size;
        const uint64_t w = s + 3 * s;   // python: real size is the stripped size too
        if (all_stripped + s + 80 + kGentxSizeEstimate + 500 > block_max_size)
            break;
        if (all_weight + w + 4 * 80 + kGentxWeightEstimate + 2000 > block_max_weight)
            break;
        all_stripped += s;
        all_weight += w;
    }
    const auto sub = subsidy_for_prefix(desired, n, coinbasevalue, base_subsidy);
    if (!sub) {
        out.malformed = true;
        out.subsidy = base_subsidy;
        return out;
    }
    out.count = n;
    out.subsidy = *sub;
    return out;
}

/// What a block has left for transactions besides its coinbase.
struct BlockRoom {
    uint64_t weight = 0;
    uint64_t sigops = 0;
};

/// The room DigiByte's limits leave beside a coinbase of `coinbase_weight`
/// and `coinbase_sigops` (and the 80-byte header and a 3-byte tx count).
inline BlockRoom block_room(uint64_t coinbase_weight, uint64_t coinbase_sigops)
{
    BlockRoom r;
    const uint64_t fixed = 4 * 80 + 4 * 3 + coinbase_weight;
    r.weight = fixed < kDgbMaxBlockWeight ? kDgbMaxBlockWeight - fixed : 0;
    r.sigops = coinbase_sigops < kDgbMaxBlockSigopsCost ? kDgbMaxBlockSigopsCost - coinbase_sigops : 0;
    return r;
}

/// How many of the first `n` of `txs` fit `room`, in order: the walk stops
/// at the first one past the weight or the sigop cost, or (with
/// `allow_witness` false: a coinbase without the witness commitment) at the
/// first transaction with a witness.
inline std::size_t fitting_prefix(std::span<const JobTx> txs, std::size_t n, const BlockRoom& room,
                                  bool allow_witness)
{
    uint64_t weight = 0, sigops = 0;
    std::size_t k = 0;
    for (; k < n && k < txs.size(); ++k) {
        if (!allow_witness && txs[k].has_witness)
            break;
        const uint64_t w = tx_weight(txs[k]);
        if (weight + w > room.weight || sigops + txs[k].sigops > room.sigops)
            break;
        weight += w;
        sigops += txs[k].sigops;
    }
    return k;
}

/// A template's transactions, parsed once and shared by every job built on
/// it: each transaction, its data hex, and the full set's branches.
struct TemplateBody {
    std::vector<JobTx> txs;                                // template order
    std::shared_ptr<const std::vector<std::string>> hex;   // each transaction's data, hex
    std::string error;                                     // non-empty: an unreadable entry
};

/// Parse a GBT transactions[] (data, fee, sigops; a fee or sigops a
/// non-negative integer, else unknown). An entry without its sigop cost
/// counts the whole block's (kDgbMaxBlockSigopsCost): a body stops before
/// it. Never throws: an unreadable entry gives a body with `error` set.
inline std::shared_ptr<const TemplateBody> parse_template_body(const nlohmann::json& transactions)
{
    auto body = std::make_shared<TemplateBody>();
    auto hex = std::make_shared<std::vector<std::string>>();
    const auto count_of = [](const nlohmann::json& e, const char* key) -> std::optional<uint64_t> {
        const auto it = e.find(key);
        if (it == e.end())
            return std::nullopt;
        if (it->is_number_unsigned())
            return it->get<uint64_t>();
        if (it->is_number_integer() && it->get<int64_t>() >= 0)
            return static_cast<uint64_t>(it->get<int64_t>());
        return std::nullopt;
    };
    try {
        if (transactions.is_array()) {
            body->txs.reserve(transactions.size());
            hex->reserve(transactions.size());
            for (const auto& e : transactions) {
                const std::string& data = e.at("data").get_ref<const std::string&>();
                body->txs.push_back(make_job_tx(ParseHex(data), count_of(e, "fee"),
                                                count_of(e, "sigops").value_or(kDgbMaxBlockSigopsCost)));
                hex->push_back(data);
            }
        }
    } catch (const std::exception& ex) {
        body->txs.clear();
        hex->clear();
        body->error = ex.what();
    }
    body->hex = std::move(hex);
    return body;
}

/// V35 segwit_data of a job's transactions.
inline SegwitData segwit_data_of(std::span<const JobTx> txs)
{
    std::vector<uint256> txids, wtxids;
    for (const auto& t : txs) {
        txids.push_back(t.txid);
        wtxids.push_back(t.wtxid);
    }
    MerkleLink link;
    link.m_branch = coinbase_merkle_branch(txids);
    link.m_index = 0;
    return SegwitData(link, witness_merkle_root(wtxids));
}

/// The stratum branch (over txids): the header's merkle root path.
inline std::vector<uint256> stratum_branch_of(std::span<const JobTx> txs)
{
    std::vector<uint256> txids;
    for (const auto& t : txs)
        txids.push_back(t.txid);
    return coinbase_merkle_branch(txids);
}

/// The share's merkle_link branch (over the hash256(data) hashes).
inline std::vector<uint256> share_merkle_branch_of(std::span<const JobTx> txs)
{
    std::vector<uint256> hs;
    for (const auto& t : txs)
        hs.push_back(t.data_hash);
    return coinbase_merkle_branch(hs);
}

} // namespace coin
} // namespace dgb
