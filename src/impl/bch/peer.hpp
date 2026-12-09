// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "coin/transaction.hpp"

#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <core/tx_advertiser.hpp>
#include <core/uint256.hpp>

namespace bch
{

// Per-connection peer state for the BCH share/pool p2p layer.
// Mirrors btc::Peer; BCH carries no witness data, so m_remembered_txs holds
// plain (non-witness) coin::Transaction — see coin/transaction.hpp.
struct Peer
{
    std::optional<uint32_t> m_other_version;
    std::string m_other_subversion;
    uint64_t m_other_services;
    uint64_t m_nonce;
    std::chrono::steady_clock::time_point m_connected_at{std::chrono::steady_clock::now()};

    std::set<uint256> m_remote_txs; // hashes advertised by the peer

    std::map<uint256, coin::Transaction> m_remembered_txs;

    // Bytes charged per remembered entry; forget_tx gives back exactly this.
    std::map<uint256, std::int64_t> m_remembered_txs_bytes;
    std::int64_t m_remembered_txs_size = 0;

    // max_remembered_txs_size of the p2pool the BCH network's peers run
    // (frstrtr/p2poolBCH@154df0b47 p2p.py:30,
    // jtoomim/p2pool@ece15b03f p2p.py:30): a peer's remembered set is capped at
    // 25,000,000 bytes, each tx charged its packed size plus 100 bytes.
    static constexpr std::int64_t MAX_REMEMBERED_TXS_SIZE = 25000000;
    static constexpr std::int64_t REMEMBERED_TX_OVERHEAD = 100;

    /// What one remembered tx of `packed_bytes` costs; the sender uses it too.
    static constexpr std::int64_t remembered_tx_charge(std::int64_t packed_bytes)
    {
        return packed_bytes + REMEMBERED_TX_OVERHEAD;
    }

    /// Store one remembered tx and charge its packed size to this peer.
    void remember_tx(const uint256& hash, const coin::Transaction& tx,
                     std::int64_t packed_bytes)
    {
        const std::int64_t charge = remembered_tx_charge(packed_bytes);
        auto it = m_remembered_txs_bytes.find(hash);
        if (it != m_remembered_txs_bytes.end())
            m_remembered_txs_size -= it->second;   // insert_or_assign overwrite
        m_remembered_txs.insert_or_assign(hash, tx);
        m_remembered_txs_bytes[hash] = charge;
        m_remembered_txs_size += charge;
    }

    /// Drop one remembered tx and give back exactly what it was charged.
    void forget_tx(const uint256& hash)
    {
        auto it = m_remembered_txs_bytes.find(hash);
        if (it != m_remembered_txs_bytes.end())
        {
            m_remembered_txs_size -= it->second;
            m_remembered_txs_bytes.erase(it);
        }
        m_remembered_txs.erase(hash);
        if (m_remembered_txs_size < 0) m_remembered_txs_size = 0;
    }

    bool remembered_txs_over_cap() const
    {
        return m_remembered_txs_size > MAX_REMEMBERED_TXS_SIZE;
    }

    // Send side of the tx-pool advertisement: our reconstruction of what this
    // peer believes WE hold, so each sweep can emit only the delta as
    // have_tx / losing_tx. Mirror image of m_remote_txs above (what the peer
    // told us IT holds). See core/tx_advertiser.hpp for canonical semantics.
    core::TxAdvertState m_tx_advert;
};

}; // namespace bch