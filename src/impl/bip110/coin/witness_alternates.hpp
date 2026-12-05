// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Copies of a transaction the mempool already holds (same txid) with another
// witness (another wtxid). The mempool keeps the first copy it got; a
// template takes a stored copy only when its wtxid is eligible. resolve()
// swaps an alternate in for the stored copy once the alternate's wtxid is
// eligible and the stored copy's is not; the stored copy's in-pool children
// spend the txid, which both copies share. Bounded (kMax, the oldest dropped
// first). Thread-safe.

#include <cstddef>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <vector>

#include <core/coin/utxo_view_cache.hpp>
#include <core/uint256.hpp>

#include "block_assembler.hpp"   // compute_wtxid
#include "mempool.hpp"

namespace bip110::coin
{

class WitnessAlternates
{
public:
    static constexpr size_t kMax = 1000;

    /// `tx` arrived; if the pool holds its txid under another wtxid, keep it.
    /// True when kept.
    bool offer(const Mempool& pool, const MutableTransaction& tx)
    {
        const uint256 txid = compute_txid(tx);
        const auto stored = pool.wtxid_of(txid);
        if (!stored) return false;
        const uint256 wtxid = compute_wtxid(tx);
        if (*stored == wtxid) return false;
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!m_alts.emplace(wtxid, Alt{txid, tx}).second) return false;
        m_order.push_back(wtxid);
        while (m_order.size() > kMax) {
            m_alts.erase(m_order.front());
            m_order.pop_front();
        }
        return true;
    }

    /// Swap in every alternate whose wtxid is eligible while the stored
    /// copy's is not; drop alternates whose txid left the pool. Returns the
    /// number swapped in.
    template <typename Eligible>
    size_t resolve(Mempool& pool, core::coin::UTXOViewCache* utxo, Eligible&& eligible)
    {
        std::vector<std::pair<uint256, Alt>> todo;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto& [w, a] : m_alts) todo.emplace_back(w, a);
        }
        size_t swapped = 0;
        std::vector<uint256> done;
        for (const auto& [w, a] : todo) {
            const auto stored = pool.wtxid_of(a.txid);
            if (!stored || *stored == w) {
                done.push_back(w);
                continue;
            }
            if (eligible(w) && !eligible(*stored)) {
                pool.remove_tx(a.txid);
                pool.add_tx(a.tx, utxo);
                ++swapped;
                done.push_back(w);
            }
        }
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const auto& w : done) m_alts.erase(w);   // m_order entries age out
        return swapped;
    }

    size_t size() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_alts.size();
    }

private:
    struct Alt
    {
        uint256 txid;
        MutableTransaction tx;
    };
    mutable std::mutex m_mutex;
    std::map<uint256, Alt> m_alts;   // wtxid -> the copy
    std::deque<uint256> m_order;
};

} // namespace bip110::coin
