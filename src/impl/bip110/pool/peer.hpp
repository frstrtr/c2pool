// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
//
// bip110::pool::Peer — sharechain peer state. Structural copy of the BTC lane's
// peer.hpp; coin:: resolves to bip110::coin via enclosing-namespace lookup, so the
// remembered/remote tx types bind to the BIP-110 coin transaction.

#include "../coin/transaction.hpp"

#include <chrono>
#include <set>
#include <map>
#include <optional>
#include <core/netaddress.hpp>
#include <core/tx_advertiser.hpp>
#include <core/uint256.hpp>

namespace bip110::pool
{

struct Peer
{
    std::optional<uint32_t> m_other_version;
    std::string m_other_subversion;
    uint64_t m_other_services;
    uint64_t m_nonce;
    std::chrono::steady_clock::time_point m_connected_at{std::chrono::steady_clock::now()};
    // When a message last arrived on this connection (stamped at the receive
    // choke point, Node::handle, next to the peer-timeout restart). A link not
    // quiet for DUP_STALE_AFTER is live: a duplicate-nonce connection replaces
    // it only by the same-IP lower-nonce tie-break (NodeImpl::handle_version).
    std::chrono::steady_clock::time_point m_last_recv{std::chrono::steady_clock::now()};
    // Where the peer accepts connections: this connection's IP and the port it
    // advertises (version addr_from, then its first addrme). The dialer skips
    // an address a connected peer listens on.
    std::optional<NetService> m_listen_addr;
    bool m_addrme_seen{false};   // only the first addrme (port != 0) on a connection is the peer's own
    // For an outbound connection: the address we dialed, as configured (a
    // HOST:PORT name stays a name); the socket's endpoint is the resolved one.
    std::optional<NetService> m_dialed;
    // The peer's version subversion carries DUPKEEP_TOKEN: it keeps a live
    // link on a duplicate nonce (NodeImpl::handle_version) instead of
    // accepting the newest connection.
    bool m_dupkeep{false};

    std::set<uint256> m_remote_txs; // hashes

    std::map<uint256, coin::Transaction> m_remembered_txs;

    // Send-side tx-pool advertisement state (mirror of core/tx_advertiser.hpp).
    core::TxAdvertState m_tx_advert;
};

} // namespace bip110::pool
