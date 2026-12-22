// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "coin/transaction.hpp"

#include <chrono>
#include <cstdint>
#include <map>
#include <set>
#include <optional>
#include <core/tx_advertiser.hpp>
#include <core/uint256.hpp>

namespace dgb
{

struct Peer
{
    std::optional<uint32_t> m_other_version;
    std::string m_other_subversion;
    uint64_t m_other_services;
    uint64_t m_nonce;
    std::chrono::steady_clock::time_point m_connected_at{std::chrono::steady_clock::now()};

    std::set<uint256> m_remote_txs; // hashes

    // Send side (p2pool p2p.py sendShares): bytes of the remember_tx batch we
    // asked this peer to hold and have not yet released with forget_tx.
    std::int64_t m_remote_remembered_txs_size = 0;

    // Receive side: txs this peer asked us to remember. Byte-bounded as in
    // p2pool p2p.py handle_remember_tx: each entry is charged its packed size
    // plus REMEMBERED_TX_OVERHEAD; a total above MAX_REMEMBERED_TXS_SIZE after
    // any one entry disconnects the peer at once, a total equal to it is kept.
    std::map<uint256, coin::Transaction> m_remembered_txs;

    // Charge stored per entry; forget_tx subtracts exactly the stored charge.
    std::map<uint256, std::int64_t> m_remembered_txs_bytes;
    std::int64_t m_remembered_txs_size = 0;

    // max_remembered_txs_size = 25000000 (frstrtr/p2pool-dgb-scrypt@22761e7
    // p2p.py:30); 100 B charged per tx on top of its packed size.
    static constexpr std::int64_t MAX_REMEMBERED_TXS_SIZE = 25000000;
    static constexpr std::int64_t REMEMBERED_TX_OVERHEAD = 100;

    /// Store one remembered tx and charge its packed size to this peer.
    void remember_tx(const uint256& hash, const coin::Transaction& tx,
                     std::int64_t packed_bytes)
    {
        const std::int64_t charge = packed_bytes + REMEMBERED_TX_OVERHEAD;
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

    /// Send-side rule (p2pool p2p.py sendShares): a remember_tx batch is sent
    /// only if this peer's remembered total stays strictly below
    /// MAX_REMEMBERED_TXS_SIZE; an admitted batch is added to the total.
    bool reserve_remote_remembered(std::int64_t batch_bytes)
    {
        const std::int64_t next = m_remote_remembered_txs_size + batch_bytes;
        if (next >= MAX_REMEMBERED_TXS_SIZE)
            return false;
        m_remote_remembered_txs_size = next;
        return true;
    }

    /// Send-side rule (p2pool p2p.py sendShares): the forget_tx that closes a
    /// batch subtracts that batch from the total.
    void release_remote_remembered(std::int64_t batch_bytes)
    {
        m_remote_remembered_txs_size -= batch_bytes;
        if (m_remote_remembered_txs_size < 0) m_remote_remembered_txs_size = 0;
    }

    // Send side of the tx-pool advertisement: our reconstruction of what this
    // peer believes WE hold, so each sweep can emit only the delta as
    // have_tx / losing_tx. Mirror image of m_remote_txs above (what the peer
    // told us IT holds). See core/tx_advertiser.hpp for canonical semantics.
    core::TxAdvertState m_tx_advert;
};

/// Bytes one remembered tx charges its holder: packed size (with witness)
/// plus Peer::REMEMBERED_TX_OVERHEAD, the charge Peer::remember_tx applies.
template <typename Tx>
std::int64_t remembered_tx_size(const Tx& tx)
{
    return static_cast<std::int64_t>(pack(coin::TX_WITH_WITNESS(tx)).size())
         + Peer::REMEMBERED_TX_OVERHEAD;
}

}; // namespace dgb
