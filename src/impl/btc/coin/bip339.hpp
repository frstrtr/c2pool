// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ---------------------------------------------------------------------------
// BIP 339 (wtxid-based transaction relay) for the BTC coin P2P driver:
//   * wtxidrelay is sent after the peer's version and before our verack, to a
//     peer whose protocol version is at least 70016;
//   * it is negotiated when both sides sent it before verack (one the peer
//     sends after its verack is ignored);
//   * once negotiated, an MSG_WTX inv carries a wtxid and is asked for with
//     getdata MSG_WTX, and an MSG_TX inv is ignored; without it an MSG_TX inv
//     carries a txid and is asked for with MSG_WITNESS_TX (BIP 144), and an
//     MSG_WTX inv is ignored (Core net_processing: an inv that does not
//     match the peer's wtxidrelay setting is ignored).
// ---------------------------------------------------------------------------

#include <cstdint>

namespace btc::coin::bip339 {

inline constexpr uint32_t kWtxidRelayVersion = 70016;

inline bool send_wtxidrelay(uint32_t peer_version)
{
    return peer_version >= kWtxidRelayVersion;
}

enum class TxAsk { none, witness_tx_by_txid, wtx_by_wtxid };

/// How an announced transaction is asked for: an MSG_WTX inv (`is_wtx`) or
/// an MSG_TX one, with wtxidrelay `negotiated` or not.
inline TxAsk ask_for(bool is_wtx, bool negotiated)
{
    if (is_wtx)
        return negotiated ? TxAsk::wtx_by_wtxid : TxAsk::none;
    return negotiated ? TxAsk::none : TxAsk::witness_tx_by_txid;
}

}  // namespace btc::coin::bip339
