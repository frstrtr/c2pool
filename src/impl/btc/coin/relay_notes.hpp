// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ---------------------------------------------------------------------------
// What the BTC node notes for relay eligibility (Mempool::note_relay), by
// source:
//   * a coin peer pool slot's wtxid announcement (BasicCoinPeerPoolHost::
//     on_tx_announced; a txid (MSG_TX) announcement is never reported), by
//     the slot's quorum key (relay_quorum_key);
//   * a copy a pool slot delivered (on_tx_from: asked of it), under the
//     copy's wtxid, by the slot's quorum key;
//   * a copy from the configured local daemon (--bitcoind), under its
//     wtxid, by the daemon's key, the protected peer.
// ---------------------------------------------------------------------------

#include "basic_coin_peer_pool.hpp"   // relay_quorum_key
#include "mempool.hpp"

#include <core/uint256.hpp>

#include <optional>
#include <string>

namespace btc::coin {

inline void note_relay_announcement(Mempool& pool, const uint256& wtxid, const std::string& peer_key,
                                    const std::optional<std::string>& daemon_key)
{
    pool.note_relay(wtxid, relay_quorum_key(peer_key, daemon_key));
}

inline void note_relay_delivery(Mempool& pool, const std::string& peer_key, const MutableTransaction& tx,
                                const std::optional<std::string>& daemon_key)
{
    pool.note_relay(relay_wtxid_of(tx), relay_quorum_key(peer_key, daemon_key));
}

inline void note_daemon_tx(Mempool& pool, const MutableTransaction& tx, const std::optional<std::string>& daemon_key)
{
    if (daemon_key)
        pool.note_relay(relay_wtxid_of(tx), *daemon_key);
}

}  // namespace btc::coin
