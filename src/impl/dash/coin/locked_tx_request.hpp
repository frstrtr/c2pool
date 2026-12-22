// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Asking peers for the tx of a verified InstantSend lock we hold while the tx
/// is neither in our pool nor in a block on record: a lock adopted before its
/// tx arrived, or a lock whose confirming block left the active chain (a node
/// does not put such txs back into its pool). Dash Core asks its peers for a
/// locked tx it does not have (instantsend/net_instantsend.cpp:396-399, :429
/// @v24.0.5, PeerAskPeersForTransaction).
///
/// LockedTxRequester is the scheduling only: which peer to ask for which txid
/// and when. The coin-P2P client sends the getdata(MSG_TX) on its pool tick,
/// on the tx-pull lane (strict tip-body priority), and the tx comes back
/// through the `tx` handler into normal admission.
///
///   * first ask: the peer that delivered the lock when it is known and has
///     room, else the peer with the fewest asks outstanding;
///   * an ask unanswered for `retry_secs`, or answered notfound, is over; the
///     next one waits until `retry_secs` after the last one and prefers a
///     peer not asked yet;
///   * after `max_attempts` asks the txid is no longer asked for (the lock
///     stays held), and is not taken in again for `gave_up_secs` (at most
///     `gave_up_max` such txids remembered) unless its lock's confirming
///     block left the active chain since;
///   * at most `per_peer` asks outstanding per peer and `total` in all; at
///     most `max_tracked` txids waiting or asked, the oldest leave first.
///
/// Single-threaded by contract (the client's io thread).

#include <core/uint256.hpp>

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace dash::coin {

class LockedTxRequester {
public:
    struct Limits {
        size_t   per_peer{16};
        size_t   total{256};
        int64_t  retry_secs{30};
        uint32_t max_attempts{4};
        size_t   max_tracked{4096};
        int64_t  gave_up_secs{3600};
        size_t   gave_up_max{4096};
    };
    struct Ask {
        std::string peer;
        uint256     txid;
    };
    struct Counters {
        uint64_t wanted{0};      // txids taken in
        uint64_t asked{0};       // getdata sent
        uint64_t delivered{0};   // the tx arrived while wanted
        uint64_t notfound{0};    // asks answered notfound
        uint64_t timed_out{0};   // asks unanswered for retry_secs
        uint64_t gave_up{0};     // txids dropped after max_attempts
        uint64_t dropped{0};     // txids no longer wanted, or pushed out by max_tracked
        uint64_t held_back{0};   // want() refused: given up on within gave_up_secs
    };

    LockedTxRequester() = default;
    explicit LockedTxRequester(Limits l) : m_limits(l) {}

    /// Ask for `txid`; `source` is the peer that delivered the lock ("" =
    /// unknown). False when it is already wanted, or was given up on within
    /// gave_up_secs of `now` and `after_clear` is false (`after_clear`: its
    /// lock's confirming block left the active chain, so peers may hold the
    /// tx again).
    bool want(const uint256& txid, const std::string& source, int64_t now = 0,
              bool after_clear = false)
    {
        if (m_entries.count(txid)) return false;
        while (!m_gave_up_order.empty()
               && (now - m_gave_up_order.front().first >= m_limits.gave_up_secs
                   || m_gave_up_order.size() > m_limits.gave_up_max)) {
            const auto& [at, t] = m_gave_up_order.front();
            const auto it = m_gave_up.find(t);
            if (it != m_gave_up.end() && it->second == at) m_gave_up.erase(it);
            m_gave_up_order.pop_front();
        }
        if (const auto g = m_gave_up.find(txid); g != m_gave_up.end()) {
            if (!after_clear) {
                ++m_counters.held_back;
                return false;
            }
            m_gave_up.erase(g);
        }
        while (m_entries.size() >= m_limits.max_tracked && !m_order.empty()) {
            const uint256 oldest = m_order.begin()->second;
            drop(oldest);
            ++m_counters.dropped;
        }
        Entry e;
        e.source = source;
        e.seq = m_next_seq++;
        m_order.emplace(e.seq, txid);
        m_entries.emplace(txid, std::move(e));
        ++m_counters.wanted;
        return true;
    }

    /// The tx arrived (from any peer): no more asks. True when it was wanted.
    bool on_tx(const uint256& txid)
    {
        if (!m_entries.count(txid)) return false;
        drop(txid);
        ++m_counters.delivered;
        return true;
    }

    /// `peer` answered notfound for `txid`: that ask is over.
    void on_notfound(const std::string& peer, const uint256& txid)
    {
        auto it = m_entries.find(txid);
        if (it == m_entries.end() || it->second.asked != peer) return;
        end_ask(it->second);
        ++m_counters.notfound;
    }

    /// `peer` left: its asks are over.
    void on_peer_gone(const std::string& peer)
    {
        for (auto& [txid, e] : m_entries)
            if (e.asked == peer) end_ask(e);
    }

    /// The asks to send now. `peers`: the peers that can be asked;
    /// `wanted(txid)` false drops the txid (the tx arrived or was mined).
    std::vector<Ask> tick(int64_t now, const std::vector<std::string>& peers,
                          const std::function<bool(const uint256&)>& wanted = {})
    {
        std::vector<Ask> out;
        // Asks unanswered for retry_secs are over.
        for (auto& [txid, e] : m_entries)
            if (!e.asked.empty() && now - e.asked_at >= m_limits.retry_secs) {
                end_ask(e);
                ++m_counters.timed_out;
            }
        std::vector<uint256> done;
        for (const auto& [seq, txid] : m_order) {
            Entry& e = m_entries.at(txid);
            if (!e.asked.empty()) continue;
            if (e.attempts >= m_limits.max_attempts) {
                done.push_back(txid);
                ++m_counters.gave_up;
                m_gave_up[txid] = now;
                m_gave_up_order.emplace_back(now, txid);
                continue;
            }
            if (wanted && !wanted(txid)) {
                done.push_back(txid);
                ++m_counters.dropped;
                continue;
            }
            if (e.attempts > 0 && now < e.asked_at + m_limits.retry_secs) continue;
            if (m_outstanding >= m_limits.total) break;
            const std::string* peer = pick(e, peers);
            if (peer == nullptr) continue;
            e.asked = *peer;
            e.asked_at = now;
            ++e.attempts;
            e.tried.insert(*peer);
            ++m_per_peer[*peer];
            ++m_outstanding;
            ++m_counters.asked;
            out.push_back(Ask{*peer, txid});
        }
        for (const auto& t : done) drop(t);
        return out;
    }

    size_t tracked()     const { return m_entries.size(); }
    size_t outstanding() const { return m_outstanding; }
    size_t outstanding_for(const std::string& peer) const
    {
        const auto it = m_per_peer.find(peer);
        return it == m_per_peer.end() ? 0 : it->second;
    }
    bool wanted(const uint256& txid) const { return m_entries.count(txid) > 0; }
    size_t gave_up_remembered() const { return m_gave_up.size(); }
    const Counters& counters() const { return m_counters; }
    const Limits&   limits()   const { return m_limits; }

private:
    struct Entry {
        std::string           source;
        std::set<std::string> tried;
        uint32_t              attempts{0};
        std::string           asked;      // peer of the ask outstanding ("" = none)
        int64_t               asked_at{0};
        uint64_t              seq{0};
    };

    const std::string* pick(const Entry& e, const std::vector<std::string>& peers) const
    {
        auto has_room = [&](const std::string& p) {
            return outstanding_for(p) < m_limits.per_peer;
        };
        if (e.attempts == 0 && !e.source.empty())
            for (const auto& p : peers)
                if (p == e.source && has_room(p)) return &p;
        const std::string* best = nullptr;
        bool best_tried = true;
        for (const auto& p : peers) {
            if (!has_room(p)) continue;
            const bool tried = e.tried.count(p) > 0;
            if (best == nullptr || (best_tried && !tried)
                || (tried == best_tried && outstanding_for(p) < outstanding_for(*best))) {
                best = &p;
                best_tried = tried;
            }
        }
        return best;
    }

    void end_ask(Entry& e)
    {
        if (e.asked.empty()) return;
        auto it = m_per_peer.find(e.asked);
        if (it != m_per_peer.end() && --it->second == 0) m_per_peer.erase(it);
        if (m_outstanding > 0) --m_outstanding;
        e.asked.clear();
    }

    void drop(const uint256& txid)
    {
        auto it = m_entries.find(txid);
        if (it == m_entries.end()) return;
        end_ask(it->second);
        m_order.erase({it->second.seq, txid});
        m_entries.erase(it);
    }

    Limits                                  m_limits{};
    std::map<uint256, Entry>                m_entries;
    std::set<std::pair<uint64_t, uint256>>  m_order;   // (seq, txid): oldest first
    std::map<std::string, size_t>           m_per_peer;
    size_t                                  m_outstanding{0};
    uint64_t                                m_next_seq{0};
    std::map<uint256, int64_t>              m_gave_up;         // txid -> given up at
    std::deque<std::pair<int64_t, uint256>> m_gave_up_order;   // oldest first
    Counters                                m_counters{};
};

/// Teardown discipline for the client's locked-tx predicate (the
/// CompactMempoolBinding pattern, compact_mempool_provider.hpp): the client
/// can outlive the Mempool the predicate reads, so the binding, declared
/// after the Mempool, takes the predicate out of the client before the
/// Mempool is destroyed. Client needs set_locked_tx_wanted_fn.
template <class Client>
class LockedTxWantedBinding {
public:
    LockedTxWantedBinding() = default;
    LockedTxWantedBinding(const LockedTxWantedBinding&) = delete;
    LockedTxWantedBinding& operator=(const LockedTxWantedBinding&) = delete;
    ~LockedTxWantedBinding() { unbind(); }

    void bind(const std::shared_ptr<Client>& client, std::function<bool(const uint256&)> wanted)
    {
        unbind();
        if (!client) return;
        client->set_locked_tx_wanted_fn(std::move(wanted));
        m_client = client;
    }
    void unbind()
    {
        if (auto c = m_client.lock()) c->set_locked_tx_wanted_fn({});
        m_client.reset();
    }

private:
    std::weak_ptr<Client> m_client;
};

} // namespace dash::coin
