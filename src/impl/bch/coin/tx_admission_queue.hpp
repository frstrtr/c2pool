// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// The BCH relay admission queue: a transaction a pooled coin peer delivered
// waits here, under that peer's key, until the admission worker takes it into
// the mempool (off the io thread).
//   - push(peer, tx, bytes): kept unless that peer already holds kPerPeer
//     transactions or kPerPeerBytes bytes, or all peers together hold kTotal
//     or kTotalBytes; a transaction not kept is dropped and counted.
//   - pop(): the next transaction, round-robin over the peers that hold one,
//     one per turn, oldest first within a peer, so one peer's backlog does
//     not hold up another's.
// Thread-safe.
#include "transaction.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <utility>

namespace bch::coin {

class TxAdmissionQueue {
public:
    /// The bounds. Class: POLICY, local memory bounds (no peer sees them; no
    /// consensus or relay rule depends on them). How each is derived:
    ///   kPerPeer      5000:   kCoinPoolTxDeferredMax (Core
    ///                         MAX_PEER_TX_ANNOUNCEMENTS), the asks one peer
    ///                         may have waiting in the coin peer pool.
    ///   kPerPeerBytes 8 MiB:  room for 8 transactions at the consensus size
    ///                         bound (kMaxTxSize, 1,000,000 B), 83 at the
    ///                         standard bound (kMaxStandardTxSize, 100,000 B);
    ///                         at a mean size under 1,677 B the count bound
    ///                         binds first.
    ///   kTotal        50000:  10 x kPerPeer, half of the pool's
    ///                         kCoinPoolTargetPeers (20) with full queues.
    ///   kTotalBytes   64 MiB: 8 x kPerPeerBytes, about a fifth of the
    ///                         mempool's Mempool::DEFAULT_MAX_BYTES (300 MiB).
    static constexpr size_t kPerPeer      = 5000;
    static constexpr size_t kPerPeerBytes = 8ull * 1024 * 1024;
    static constexpr size_t kTotal        = 50000;
    static constexpr size_t kTotalBytes   = 64ull * 1024 * 1024;

    struct Item {
        std::string        peer;
        MutableTransaction tx;
        size_t             bytes{0};
    };

    struct Limits {
        size_t per_peer{kPerPeer};
        size_t per_peer_bytes{kPerPeerBytes};
        size_t total{kTotal};
        size_t total_bytes{kTotalBytes};
    };

    TxAdmissionQueue() : TxAdmissionQueue(Limits{}) {}
    explicit TxAdmissionQueue(Limits lim) : m_lim(lim) {}

    bool push(const std::string& peer, MutableTransaction tx, size_t bytes)
    {
        std::lock_guard<std::mutex> lock(m_mu);
        auto& q = m_queues[peer];
        if (q.items.size() >= m_lim.per_peer || q.bytes + bytes > m_lim.per_peer_bytes
            || m_total >= m_lim.total || m_bytes + bytes > m_lim.total_bytes) {
            if (q.items.empty())
                m_queues.erase(peer);
            ++m_dropped;
            return false;
        }
        q.items.push_back(Item{peer, std::move(tx), bytes});
        q.bytes += bytes;
        ++m_total;
        m_bytes += bytes;
        return true;
    }

    std::optional<Item> pop()
    {
        std::lock_guard<std::mutex> lock(m_mu);
        if (m_queues.empty())
            return std::nullopt;
        auto it = m_have_last ? m_queues.upper_bound(m_last) : m_queues.begin();
        if (it == m_queues.end())
            it = m_queues.begin();
        PeerQueue& q = it->second;
        Item item = std::move(q.items.front());
        q.items.pop_front();
        q.bytes -= item.bytes;
        --m_total;
        m_bytes -= item.bytes;
        m_last = it->first;
        m_have_last = true;
        if (q.items.empty())
            m_queues.erase(it);
        return item;
    }

    size_t size() const
    {
        std::lock_guard<std::mutex> lock(m_mu);
        return m_total;
    }
    size_t bytes() const
    {
        std::lock_guard<std::mutex> lock(m_mu);
        return m_bytes;
    }
    size_t size_of(const std::string& peer) const
    {
        std::lock_guard<std::mutex> lock(m_mu);
        auto it = m_queues.find(peer);
        return it == m_queues.end() ? 0 : it->second.items.size();
    }
    uint64_t dropped() const
    {
        std::lock_guard<std::mutex> lock(m_mu);
        return m_dropped;
    }
    void clear()
    {
        std::lock_guard<std::mutex> lock(m_mu);
        m_queues.clear();
        m_total = 0;
        m_bytes = 0;
    }

private:
    struct PeerQueue {
        std::deque<Item> items;
        size_t           bytes{0};
    };

    Limits                           m_lim;
    mutable std::mutex               m_mu;
    std::map<std::string, PeerQueue> m_queues;
    std::string                      m_last;          // the peer served last
    bool                             m_have_last{false};
    size_t                           m_total{0};
    size_t                           m_bytes{0};
    uint64_t                         m_dropped{0};
};

}  // namespace bch::coin
