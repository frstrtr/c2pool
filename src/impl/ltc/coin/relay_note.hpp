// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// What an LTC or DOGE node notes for relay eligibility when a peer sent it
/// a tx (Mempool::note_relay): the key of the copy the peer sent
/// (compute_tx_key: its wtxid, or the hash of all its bytes when it has an
/// MWEB part) under the peer's key, the protected peer being the
/// broadcaster's local daemon while its slot is handshaked
/// (live_local_daemon_key), never merely the configured one.

#include "mempool.hpp"

#include <string>

namespace ltc::coin {

template <typename Broadcaster>
void note_relayed_tx(Mempool& pool, const Broadcaster& bc, const std::string& peer_key,
                     const MutableTransaction& tx)
{
    pool.set_relay_protected(bc.live_local_daemon_key());
    pool.note_relay(compute_tx_key(tx), peer_key);
}

} // namespace ltc::coin
