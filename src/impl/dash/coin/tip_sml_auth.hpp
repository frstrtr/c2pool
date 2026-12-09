// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Tip mnlistdiff authentication: the rules a TIP diff (the one the
/// CoinStateMaintainer applies to the live SML and quorum set) must meet
/// before it is applied.
///
///   (a) its cbTx is a type-5 coinbase special tx whose CCbTx payload parses
///       and carries nHeight > 0;
///   (b) the block it names is the best-chain header at that nHeight
///       (TipHeaderLookup::Held), and its cbTxMerkleTree proves that cbTx
///       into that header's merkle root: a non-null root equal to the header
///       root, exactly one match, at index 0 (the coinbase position), equal
///       to dash_txid(cbTx);
///   (c) the SML rebuilt from the diff hashes to cbTx.merkleRootMNList, and,
///       for a cbTx of version >= VERSION_MERKLE_ROOT_QUORUMS, the quorum set
///       rebuilt from the diff hashes to cbTx.merkleRootQuorums.
///
/// (a) and (b) are the pure functions below; (c) runs in the maintainer on
/// copies of its state (coin_state_maintainer.hpp). The historical-snapshot
/// check (historical_sml.hpp authenticate_historical_snapshot) binds the
/// height to the REQUESTED height instead of the best-chain header at the
/// cbTx's own height, so it keeps its own implementation.

#include <impl/dash/coin/utxo_adapter.hpp>            // dash_txid
#include <impl/dash/coin/vendor/cbtx.hpp>             // CCbTx, parse_cbtx
#include <impl/dash/coin/vendor/smldiff.hpp>          // CSimplifiedMNListDiff

#include <core/uint256.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace dash {
namespace coin {

/// How the maintainer uses the rules above when the header lookup is wired.
///   Strict (default): a tip diff that fails any rule is not applied.
///   Shadow: the diff is handled exactly as without the rules (applied in
///           place, same order, same tail-failure wipe and resync); every
///           rule still runs on copies and its result is counted and logged.
enum class SmlAuthMode : uint8_t { Strict, Shadow };

inline const char* sml_auth_mode_name(SmlAuthMode m)
{
    return m == SmlAuthMode::Shadow ? "shadow" : "strict";
}

inline std::optional<SmlAuthMode> parse_sml_auth_mode(const std::string& s)
{
    if (s == "strict") return SmlAuthMode::Strict;
    if (s == "shadow") return SmlAuthMode::Shadow;
    return std::nullopt;
}

/// Process-wide value of --coin-sml-auth (default strict). main_dash parses
/// the flag into it and hands it to the maintainer it constructs.
inline SmlAuthMode& sml_auth_mode_setting()
{
    static SmlAuthMode m = SmlAuthMode::Strict;
    return m;
}

/// Answer of the best-chain header lookup for (block_hash, height).
struct TipHeaderLookup {
    enum class Status : uint8_t {
        Held,            // block_hash IS the best-chain header at height
        NotYetHeld,      // our best-chain header height is below height
        NotOnBestChain,  // a best-chain header at height has another hash
    };
    Status  status{Status::NotYetHeld};
    uint256 merkle_root;   // valid only when status == Held
};

using TipHeaderLookupFn =
    std::function<TipHeaderLookup(const uint256& block_hash, uint32_t height)>;

/// The best-chain header held at a height (hash + merkle root).
struct HeldHeader {
    uint256 hash;
    uint256 merkle_root;
};

/// Classify (block_hash, height) against the best chain:
///   best_height < height          -> NotYetHeld;
///   no header held at height      -> NotOnBestChain;
///   held hash != block_hash       -> NotOnBestChain (this also covers a
///                                    block_hash held off the best chain);
///   otherwise                     -> Held with that header's merkle root.
inline TipHeaderLookup classify_tip_header(uint32_t best_height,
                                           uint32_t height,
                                           const uint256& block_hash,
                                           const std::optional<HeldHeader>& at_height)
{
    TipHeaderLookup r;
    if (best_height < height) {
        r.status = TipHeaderLookup::Status::NotYetHeld;
        return r;
    }
    if (!at_height || at_height->hash != block_hash) {
        r.status = TipHeaderLookup::Status::NotOnBestChain;
        return r;
    }
    r.status      = TipHeaderLookup::Status::Held;
    r.merkle_root = at_height->merkle_root;
    return r;
}

/// Result of the cbTx checks, in the order they run.
enum class CbTxProof : uint8_t {
    Proven,
    NotCbTx,          // not a type-5 special tx with a payload
    Unparseable,      // CCbTx payload does not parse
    ZeroHeight,       // CCbTx nHeight <= 0
    HeaderRootNull,   // the header merkle root given is null
    RootMismatch,     // proof root null or != header merkle root
    NotAtCoinbase,    // not exactly one match at index 0 equal to dash_txid(cbTx)
};

inline const char* cbtx_proof_name(CbTxProof r)
{
    switch (r) {
    case CbTxProof::Proven:         return "proven";
    case CbTxProof::NotCbTx:        return "cbTx is not a type-5 CbTx";
    case CbTxProof::Unparseable:    return "cbTx payload does not parse";
    case CbTxProof::ZeroHeight:     return "cbTx nHeight <= 0";
    case CbTxProof::HeaderRootNull: return "header merkle root is null";
    case CbTxProof::RootMismatch:   return "cbTxMerkleTree root != header merkle root";
    case CbTxProof::NotAtCoinbase:  return "cbTx not proven at the coinbase position";
    }
    return "unknown";
}

/// (a) The cbTx shape: type 5 with a payload, CCbTx parses, nHeight > 0.
/// `out` holds the parsed CCbTx when the result is Proven.
inline CbTxProof read_tip_cbtx(const vendor::CSimplifiedMNListDiff& diff,
                               vendor::CCbTx& out)
{
    if (diff.cbTx.type != 5 || diff.cbTx.extra_payload.empty())
        return CbTxProof::NotCbTx;
    if (!vendor::parse_cbtx(diff.cbTx.extra_payload, out))
        return CbTxProof::Unparseable;
    if (out.nHeight <= 0)
        return CbTxProof::ZeroHeight;
    return CbTxProof::Proven;
}

/// (b) The merkle path: cbTxMerkleTree proves dash_txid(cbTx) into
/// `header_root` at index 0, as the only match.
inline CbTxProof prove_cbtx_merkle_path(const vendor::CSimplifiedMNListDiff& diff,
                                        const uint256& header_root)
{
    if (header_root.IsNull())
        return CbTxProof::HeaderRootNull;
    std::vector<uint256>      matches;
    std::vector<unsigned int> match_idx;
    const uint256 proof_root =
        diff.cbTxMerkleTree.ExtractMatches(matches, match_idx);
    if (proof_root.IsNull() || proof_root != header_root)
        return CbTxProof::RootMismatch;
    if (matches.size() != 1 || match_idx.size() != 1 || match_idx[0] != 0
        || matches[0] != dash_txid(diff.cbTx))
        return CbTxProof::NotAtCoinbase;
    return CbTxProof::Proven;
}

/// (a) then (b) against a given header merkle root.
inline CbTxProof prove_cbtx_against_header_root(const vendor::CSimplifiedMNListDiff& diff,
                                                const uint256& header_root,
                                                vendor::CCbTx& out)
{
    const CbTxProof shape = read_tip_cbtx(diff, out);
    if (shape != CbTxProof::Proven) return shape;
    return prove_cbtx_merkle_path(diff, header_root);
}

} // namespace coin
} // namespace dash
