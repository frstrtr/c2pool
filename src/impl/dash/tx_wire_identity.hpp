// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Share relay rule for Dash Core v24 version 2 asset unlocks.
///
/// A share whose new-transaction list names a version 2 asset unlock by its
/// stable txid is not pushed to peers whose subversion does not start with
/// "c2pool"; they fetch it by sharereq. send_shares (node.cpp) applies the
/// rule. c2pool peers get every share; every c2pool build sends a subversion
/// starting with "c2pool" (NodeImpl::send_version).
///
/// The two ids of a transaction: its txid, dash_txid (Dash Core
/// CTransaction::GetHash, coin/dash_txid.hpp), and its instance hash, the
/// SHA256d of all of its bytes. They differ only for a version 2 asset
/// unlock, whose txid zeroes its quorum signing info. A share lists its new
/// transactions by txid, the id the block's merkle root needs.
///
/// Relay policy only. Nothing here reads or writes share bytes, share
/// validity, templates, payouts or the sharechain.

#include <impl/dash/coin/dash_txid.hpp>
#include <impl/dash/coin/transaction.hpp>

#include <core/uint256.hpp>

#include <string_view>
#include <vector>

namespace dash {

/// True when the relay rule above applies to a share-network peer with this
/// version subversion: it does not start with "c2pool".
inline bool peer_keys_txs_by_instance_hash(std::string_view subversion)
{
    return !subversion.starts_with("c2pool");
}

/// Whether a peer that keys transactions by instance hash finds `body` under
/// `id`. Every tx but a version 2 asset unlock has a txid equal to its instance
/// hash, so this is true for any other body. A version 2 unlock is found only
/// under its instance hash, never under its stable txid.
template <typename Tx>
inline bool instance_keyed_peer_finds(const uint256& id, const Tx& body)
{
    if (!coin::is_asset_unlock_with_stable_txid(body))
        return true;
    return coin::dash_instance_hash(coin::MutableTransaction(body)) == id;
}

/// Whether a peer that keys transactions by instance hash can resolve every id
/// in `new_tx_hashes` from the bodies in `held` (a map from id to tx; needs
/// find() and end()). An id with no body in `held` is not resolvable; the
/// broadcast gate (core/known_txs_backing.hpp) already withholds such a share
/// from every peer.
template <typename Held>
inline bool instance_keyed_peer_resolves_all(const std::vector<uint256>& new_tx_hashes,
                                             const Held& held)
{
    for (const auto& h : new_tx_hashes) {
        const auto it = held.find(h);
        if (it == held.end())
            return false;
        if (!instance_keyed_peer_finds(h, it->second))
            return false;
    }
    return true;
}

} // namespace dash
