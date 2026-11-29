// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// The id a share-network peer finds a transaction under, and whether a peer
/// can resolve a share's new-transaction ids from the bodies we forward.
///
/// c2pool keys its known and remembered transactions by the block txid,
/// dash_txid (Dash Core CTransaction::GetHash, coin/dash_txid.hpp).
/// p2pool-dash keys them by the SHA256d of the transaction's bytes, its
/// instance hash: a remember_tx body is stored under hash256(tx_type.pack(tx))
/// (p2p.py handle_remember_tx), and its own template ids are hash256 of the
/// packed txs (dash/helper.py getwork, work.py get_work). The two ids differ
/// only for a Dash Core v24 version 2 asset unlock, whose txid zeroes its
/// quorum signing info.
///
/// A v16 share lists its new transactions by the ids its merkle_link folds:
/// p2pool-dash Share.check requires calculate_merkle_link([None] +
/// other_tx_hashes, 0) == merkle_link, and the block's merkle root needs the
/// txid. So a share that carries a version 2 unlock lists its stable txid, on
/// every peer alike. A p2pool-dash peer cannot find that id. Its handle_shares
/// disconnects on the unknown transaction, and the forget_tx that closes the
/// remember bracket raises KeyError in handle_forget_tx, which also
/// disconnects. send_shares (node.cpp) therefore does not push such a share
/// to a peer that keys by instance hash. That peer still fetches the share
/// with sharereq, as the parent of the next share it is pushed: a share reply
/// carries no tx bodies, and Share.check needs none.
///
/// Which peers key by instance hash: every peer whose version subversion does
/// not start with "c2pool". Every c2pool build sends "c2pool"
/// (NodeImpl::send_version). A c2pool build older than v0.2.10 also keys by
/// instance hash, but it only logs an unknown transaction, so pushing to it
/// costs nothing and it is treated as c2pool.
///
/// Relay policy only. Nothing here reads or writes share bytes, share
/// validity, templates, payouts or the sharechain.

#include <impl/dash/coin/dash_txid.hpp>
#include <impl/dash/coin/transaction.hpp>

#include <core/uint256.hpp>

#include <string_view>
#include <vector>

namespace dash {

/// True when a share-network peer with this version subversion keys
/// transactions by their instance hash (p2pool-dash and anything else that is
/// not c2pool).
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
