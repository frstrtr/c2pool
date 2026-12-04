// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Remembered-transaction accounting for the share protocol (remember_tx /
/// forget_tx), after canonical p2pool-dash p2p.py
/// (frstrtr/p2pool-dash@9a0a609).
///
/// - Each entry a peer asks us to remember is charged 100 + its packed size
///   (p2p.py:469, :485). Both ends of a link use remembered_tx_size(), so what
///   we bill a peer when sending equals what it bills us when receiving.
/// - A peer's remembered set is capped at MAX_REMEMBERED_TXS_BYTES
///   (max_remembered_txs_size = 2500000, p2p.py:30). A remember_tx that brings
///   it to the cap or beyond disconnects the peer (p2p.py:488,
///   `remembered_txs_size >= max_remembered_txs_size`). Our senders stay
///   strictly below it. forget_tx gives back exactly the charge of each entry
///   it removes.
/// - Transactions learned from peers' remember_tx bodies are kept in the
///   node's known-tx map in a bounded window (PeerKnownTxs): past its byte
///   budget the oldest are dropped, except one still held by a peer's
///   remembered set or by a retained template.

#include <impl/dash/coin/transaction.hpp>

#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <algorithm>
#include <cstddef>
#include <deque>
#include <map>
#include <utility>

namespace dash {

inline constexpr std::size_t MAX_REMEMBERED_TXS_BYTES = 2500000;
inline constexpr std::size_t REMEMBERED_TX_OVERHEAD = 100;

/// The charge of one remembered entry: 100 + the tx's packed size.
inline std::size_t remembered_tx_size(const coin::Transaction& tx)
{
    coin::MutableTransaction mtx(tx);
    return REMEMBERED_TX_OVERHEAD + pack(coin::TX_WITH_WITNESS(mtx)).get_span().size();
}

/// One peer's inbound remembered-set ledger: the charge of every entry, so a
/// forget gives back exactly what the remember charged.
template <typename TxMap>
struct RememberedLedger {
    std::map<uint256, std::size_t> bytes;
    std::size_t total = 0;

    /// Charge `charge` for `hash` (an overwrite first refunds the old charge)
    /// and store `tx` in `txs`.
    template <typename Tx>
    void remember(TxMap& txs, const uint256& hash, const Tx& tx, std::size_t charge)
    {
        auto it = bytes.find(hash);
        if (it != bytes.end())
            total -= std::min(total, it->second);
        txs.insert_or_assign(hash, tx);
        bytes[hash] = charge;
        total += charge;
    }

    /// Remove `hash` from `txs` and refund its charge.
    void forget(TxMap& txs, const uint256& hash)
    {
        auto it = bytes.find(hash);
        if (it != bytes.end()) {
            total -= std::min(total, it->second);
            bytes.erase(it);
        }
        txs.erase(hash);
    }

    /// p2p.py:488: the peer is disconnected once its total reaches the cap.
    bool reached_cap() const { return total >= MAX_REMEMBERED_TXS_BYTES; }
};

/// Insertion-ordered window over the known-tx entries that came from peers'
/// remember_tx bodies, bounded by bytes.
struct PeerKnownTxs {
    std::deque<std::pair<uint256, std::size_t>> order;  // front = oldest
    std::size_t bytes = 0;

    void note(const uint256& hash, std::size_t charge)
    {
        order.emplace_back(hash, charge);
        bytes += charge;
    }

    /// Drop the oldest entries from `known` until the window is within `cap`
    /// bytes. An entry for which `held(hash)` is true (a peer still remembers
    /// it, or a retained template lists it) stays in `known` and is re-queued
    /// at the back; one pass over the window at most, so this always ends.
    template <typename Map, typename HeldFn>
    void evict_to_cap(Map& known, std::size_t cap, HeldFn held)
    {
        std::size_t budget = order.size();
        while (bytes > cap && budget-- > 0 && !order.empty()) {
            auto [hash, charge] = order.front();
            order.pop_front();
            if (held(hash)) {
                order.emplace_back(hash, charge);
                continue;
            }
            bytes -= std::min(bytes, charge);
            known.erase(hash);
        }
    }
};

} // namespace dash
