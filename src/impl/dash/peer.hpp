// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Dash p2pool sharechain pool-peer state.
//
// S8 pool-node leaf 1 of N. Mirrors btc::Peer / dgb::Peer: the per-peer state a
// pool Node keeps for every connected p2pool share-network peer (NOT a dashd
// coin-daemon peer — that layer is coin/p2p_connection.hpp). Tracks the
// negotiated version/subversion/services from the `version` handshake, the
// connection timestamp, and the remembered-transaction sets used by the
// share-message protocol (remote_txs = hashes the peer advertises; remembered_txs
// = full txs we have forwarded/learned, keyed by hash).
//
// Pure state struct, no socket/IO — header-only, rig-free, fenced to src/impl/dash/.

#include "coin/transaction.hpp"
#include "remembered_txs.hpp"    // dash::RememberedLedger / MAX_REMEMBERED_TXS_BYTES
#include "tx_inject_relay.hpp"   // #157 M2: dash::PeerInjectGuard
#include "alert_relay.hpp"       // D-MINER.7: dash::alert::PeerAlertGuard

#include <chrono>
#include <cstddef>
#include <map>
#include <optional>
#include <set>
#include <string>

#include <core/tx_advertiser.hpp>
#include <core/uint256.hpp>

namespace dash
{

struct Peer
{
    // === negotiated via the `version` handshake ===
    std::optional<uint32_t> m_other_version;
    std::string m_other_subversion;
    uint64_t m_other_services{0};
    uint64_t m_nonce{0};

    std::chrono::steady_clock::time_point m_connected_at{std::chrono::steady_clock::now()};

    // === remembered-transaction protocol state ===
    std::set<uint256> m_remote_txs;                       // hashes the remote peer has advertised
    std::map<uint256, coin::Transaction> m_remembered_txs; // full txs keyed by hash
    // Charge of every entry in m_remembered_txs (100 + packed size), capped at
    // MAX_REMEMBERED_TXS_BYTES (remembered_txs.hpp). remember_tx / forget_tx
    // go through it so a forget refunds exactly what the remember charged.
    dash::RememberedLedger<std::map<uint256, coin::Transaction>> m_remembered_ledger;

    // #950 F1: this peer's STANDING remembered set, hash -> the canonical charge
    // (100 + packed size) we billed for it. It tracks the CURRENT template:
    // seeded at handshake (canonical p2p.py:267-269) and re-synced on every
    // template transition, forgetting what left and remembering what arrived
    // (p2p.py:254-264), minus any arrival that did not fit under the peer's cap.
    // send_shares keeps these OUT of its transient remember/forget bracket, as
    // canonical does with mining_txs (p2p.py:377): re-remembering one makes a
    // canonical peer disconnect (p2p.py:473-476) and forgetting one erases it
    // (p2p.py:493-497). Per peer, because a skipped arrival is per-peer state.
    std::map<uint256, std::size_t> m_standing_remembered;

    // #950 F1: what this peer counts in its remembered_txs_size for us
    // (canonical remote_remembered_txs_size, p2p.py:78) = the sum of the
    // standing charges above. The peer raises at >= 2 500 000 (p2p.py:30/:488),
    // so a send_shares bracket is admitted only while the total stays STRICTLY
    // below that cap, and a standing arrival only while it stays strictly below
    // the cap minus the bracket headroom (NodeImpl::MAX_STANDING_REMEMBERED_SIZE).
    std::size_t m_remote_remembered_size{0};

    // Send side of the tx-pool advertisement: our reconstruction of what this
    // peer believes WE hold, so each sweep can emit only the delta as
    // have_tx / losing_tx. Mirror image of m_remote_txs above (what the peer
    // told us IT holds). See core/tx_advertiser.hpp for canonical semantics.
    core::TxAdvertState m_tx_advert;

    // #157 M2: per-peer tx-injection DoS state — a sliding-window rate cap plus a
    // bounded per-peer txid dedup set, consulted by ingest_peer_inject before any
    // submit_inject work. Inert unless --embedded-tx-inject is armed.
    dash::PeerInjectGuard m_inject_guard;

    // D-MINER.7: per-peer alert/alertack rate windows, consulted before any
    // alert-relay work. Inert unless an --alert-relay-* role is armed.
    dash::alert::PeerAlertGuard m_alert_guard;
};

}; // namespace dash