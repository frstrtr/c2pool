// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "coin/transaction.hpp"
#include "share_tx_refs.hpp"

#include <chrono>
#include <cstdint>
#include <map>
#include <set>
#include <optional>
#include <core/tx_advertiser.hpp>
#include <core/uint256.hpp>

namespace ltc
{

struct Peer
{
    std::optional<uint32_t> m_other_version;
    std::string m_other_subversion;
    uint64_t m_other_services;
    uint64_t m_nonce;
    std::chrono::steady_clock::time_point m_connected_at{std::chrono::steady_clock::now()};

    uint256 m_named_best;   // the best share its version message named (IO thread)

    std::set<uint256> m_remote_txs; // hashes
    // int32_t remote_remembered_txs_size = 0;

    // ── Per-peer remembered-tx store, byte-bounded (p2pool p2p.py) ────────
    // Each entry is charged remembered_tx_charge(packed size with witness). A
    // peer whose set reaches MAX_REMEMBERED_TXS_SIZE is disconnected (p2p.py
    // :561-562). forget_tx from the peer releases an entry and its charge.
    //
    // REWARD-SAFE: m_remembered_txs feeds only the send-side tx-completeness
    // gate and the v13-33 tx lookup; v36 shares carry no new-tx list through it.
    // Dropping the peer drops its map; shares it already delivered are in the
    // chain and unaffected. No share acceptance, PPLNS input or payout reads it.
    std::map<uint256, coin::Transaction> m_remembered_txs;

    // Packed size charged per entry, so forget_tx subtracts EXACTLY what
    // remember_tx added (re-packing on forget could drift and un-bound the cap).
    std::map<uint256, std::int64_t> m_remembered_txs_bytes;
    std::int64_t m_remembered_txs_size = 0;

    // p2pool p2p.py max_remembered_txs_size as the LTC network's peers run it
    // (p2pool-merged-v36@b91879d p2p.py:40 and :561-562): a peer's remembered
    // set is capped at 25,000,000 bytes, each tx charged its packed size plus
    // 100 bytes, and a peer whose set reaches the cap is disconnected. A python
    // peer whose current share version at connect is below 34 also keeps its
    // template tx set remembered at our node (p2p.py:222-223, :263-284).
    static constexpr std::int64_t MAX_REMEMBERED_TXS_SIZE = 25000000;
    static constexpr std::int64_t REMEMBERED_TX_OVERHEAD = 100;

    // Send side: the remember_tx of one send_shares stays strictly under this
    // many bytes, charged as the receiver charges them (remembered_tx_charge).
    // TODO: raise to MAX_REMEMBERED_TXS_SIZE once no c2pool receiver capped at
    // 2,500,000 bytes is left on the network.
    static constexpr std::int64_t MAX_REMEMBER_TX_SEND = 2500000;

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

    /// True once the remembered set reaches the cap (p2pool: `>=`). Checked
    /// after each entry; within one remember_tx the set only grows, so this
    /// fires exactly when p2pool's check at the message end would.
    bool remembered_txs_over_cap() const
    {
        return m_remembered_txs_size >= MAX_REMEMBERED_TXS_SIZE;
    }

    // Send side of the tx-pool advertisement: our reconstruction of what this
    // peer believes WE hold, so each sweep can emit only the delta as
    // have_tx / losing_tx. Mirror image of m_remote_txs above (what the peer
    // told us IT holds). See core/tx_advertiser.hpp for canonical semantics.
    core::TxAdvertState m_tx_advert;
};

// ── Send side of the remembered-tx cap (send_shares) ─────────────────────
// The needed rule and the charge of the remember_tx send_shares writes ahead
// of a shares message: one definition for send_shares and its tests.

/// Whether a tx a share lists goes in the remember_tx we send `peer`: not when
/// the peer announced it (have_tx) or remembered it at our node.
inline bool remember_send_needed(const Peer& peer, const uint256& hash)
{
    return !peer.m_remote_txs.count(hash) && !peer.m_remembered_txs.count(hash);
}

/// What remembering `hash` costs at the receiver: the packed size with witness
/// of our copy plus 100 bytes (Peer::remembered_tx_charge); 0 when we hold none.
inline std::int64_t remember_send_charge(const std::map<uint256, coin::Transaction>& known_txs,
                                         const uint256& hash)
{
    auto it = known_txs.find(hash);
    if (it == known_txs.end())
        return 0;
    return Peer::remembered_tx_charge(static_cast<std::int64_t>(pack(coin::TX_WITH_WITNESS(it->second)).size()));
}

struct RememberSendPlan
{
    std::size_t fits = 0;        // the shares sent: the longest prefix that fits
    std::set<uint256> needed;    // the txs of those shares that go in the remember_tx
};

/// The remember_tx of one send_shares to `peer`. `per_share_refs` holds each
/// share's new-tx list, in send order. The prefix is the longest whose needed
/// txs, each charged once, total strictly less than `cap` (remember_cap_prefix).
template <typename PerShareRefs>
RememberSendPlan remember_send_plan(const Peer& peer, const std::map<uint256, coin::Transaction>& known_txs,
                                    const PerShareRefs& per_share_refs,
                                    std::int64_t cap = Peer::MAX_REMEMBER_TX_SEND)
{
    const auto needed = [&](const uint256& h) { return remember_send_needed(peer, h); };
    const auto charge = [&](const uint256& h) { return remember_send_charge(known_txs, h); };
    RememberSendPlan plan;
    plan.fits = remember_cap_prefix(per_share_refs, cap, needed, charge);
    for (std::size_t i = 0; i < plan.fits; ++i)
        for (const auto& h : per_share_refs[i])
            if (needed(h))
                plan.needed.insert(h);
    return plan;
}

}; // namespace ltc