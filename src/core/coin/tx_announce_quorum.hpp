// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// core::coin::TxAnnounceQuorum: which relayed transactions a block template
/// may carry, by who sent them.
///
/// A coin node notes every peer that sent it a transaction, under the
/// transaction's id; the caller keys it by wtxid (the witness included), so
/// a copy with other witness data is another record. An id is eligible for
/// a template when either
///   - the protected peer (the node's own local daemon of that chain, set only
///     while its slot has completed a handshake) noted it, or
///   - peers in at least `min_groups` distinct network groups noted it.
/// Network group (Core CNetAddr::GetGroup): IPv4 /16; an IPv6 address that
/// carries an IPv4 one (IPv4-mapped, SIIT, NAT64 64:ff9b::/96, 6to4,
/// Teredo) by that IPv4's /16; other IPv6 /32 (Hurricane Electric
/// 2001:470::/36 by /36); a host that is not an IP address is one group per
/// network (every .onion one group, every .i2p one, every other name one).
///
/// Bounded: at most `max_entries` ids; past the bound the oldest eligible
/// one the caller's pool does not hold (set_pooled) goes first, then the
/// oldest pending one (not yet eligible, by first note), then the oldest
/// eligible one. A peer is the first noter of at most
/// `max_pending_per_peer` pending ids; past that its own oldest pending one
/// goes. An id not yet eligible is dropped `pending_expiry` after its first
/// note; an eligible one stays until forget() (the caller's pool removed
/// it), the bound, or `eligible_backstop` after its first note. Once
/// eligible an id keeps no further groups. Thread-safe.
///
/// TODO: use core::netgroup once it is on master; netgroup() here is the
/// same rule (merged::get_network_group).

#include <core/uint256.hpp>

#include <boost/asio/ip/address.hpp>

#include <chrono>
#include <cstddef>
#include <cstdio>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <utility>

namespace core::coin {

class TxAnnounceQuorum {
public:
    using Clock = std::chrono::steady_clock;

    struct Config {
        size_t min_groups{2};
        size_t max_entries{200000};
        /// Pending ids one peer may have first-noted (Core
        /// MAX_PEER_TX_ANNOUNCEMENTS, txrequest.h).
        size_t max_pending_per_peer{5000};
        /// An id not yet eligible is dropped this long after its first note.
        std::chrono::seconds pending_expiry{1800};
        /// An eligible id stays until forget() or the bound; this backstop
        /// drops it this long after its first note in any case.
        std::chrono::seconds eligible_backstop{72 * 3600};
    };

    TxAnnounceQuorum() : TxAnnounceQuorum(Config{}) {}
    explicit TxAnnounceQuorum(Config cfg) : m_cfg(cfg) {}

    /// A peer sent the transaction `id` (the caller's key: its wtxid). The
    /// peer key is PeerEndpoint::to_string() ("host:port", an IPv6 host
    /// unbracketed) or "[v6]:port".
    void note(const uint256& id, const std::string& peer_key, Clock::time_point now = Clock::now())
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        expire_locked(now);
        auto it = m_entries.find(id);
        if (it == m_entries.end()) {
            if (m_cfg.max_entries == 0 || m_cfg.max_pending_per_peer == 0)
                return;
            auto own = m_pending_by_peer.find(peer_key);
            if (own != m_pending_by_peer.end() && own->second.size() >= m_cfg.max_pending_per_peer)
                erase_locked(own->second.begin()->second);   // the peer's own oldest pending id
            while (m_entries.size() >= m_cfg.max_entries && !m_by_first.empty())
                erase_locked(!m_eligible_unpooled.empty() ? m_eligible_unpooled.begin()->second
                             : !m_pending.empty()         ? m_pending.begin()->second
                                                          : m_by_first.begin()->second);
            it = m_entries.emplace(id, Entry{now, {}, false, peer_key}).first;
            m_by_first.emplace(now, id);
            m_pending.emplace(now, id);
            m_pending_by_peer[peer_key].emplace(now, id);
        }
        Entry& e = it->second;
        if (is_eligible(e))
            return;                                   // eligible: nothing more to keep
        if (m_protected && peer_key == *m_protected)
            e.protected_noted = true;
        e.groups.insert(netgroup(host_of(peer_key)));
        if (is_eligible(e)) {
            unpend_locked(id, e);                     // no longer subject to the pending expiry
            if (!e.pooled)
                m_eligible_unpooled.emplace(e.first_noted, id);
        }
    }

    /// Whether the caller's pool holds the transaction `id` (an eligible id
    /// it does not hold goes first at the bound). No record: nothing.
    void set_pooled(const uint256& id, bool pooled)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_entries.find(id);
        if (it == m_entries.end() || it->second.pooled == pooled)
            return;
        it->second.pooled = pooled;
        if (pooled)
            m_eligible_unpooled.erase({it->second.first_noted, id});
        else if (is_eligible(it->second))
            m_eligible_unpooled.emplace(it->second.first_noted, id);
    }

    /// The protected peer's key, or nullopt. One note from it is enough.
    void set_protected(std::optional<std::string> peer_key)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_protected = std::move(peer_key);
    }

    bool eligible(const uint256& id, Clock::time_point now = Clock::now()) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_entries.find(id);
        if (it == m_entries.end())
            return false;
        const Entry& e = it->second;
        if (!is_eligible(e))
            return false;
        return now - e.first_noted < m_cfg.eligible_backstop;
    }

    /// The id left the pool (confirmed, conflicted, evicted, expired).
    void forget(const uint256& id)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        erase_locked(id);
    }

    /// Forget every id (the caller's pool was cleared).
    void clear()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_entries.clear();
        m_by_first.clear();
        m_pending.clear();
        m_pending_by_peer.clear();
        m_eligible_unpooled.clear();
    }

    size_t size() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_entries.size();
    }

    /// The order indices' sizes (tests: forget leaves nothing behind).
    std::pair<size_t, size_t> index_sizes() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return {m_by_first.size(), m_pending.size()};
    }

    /// Eligible ids the caller's pool does not hold (set_pooled).
    size_t eligible_unpooled() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_eligible_unpooled.size();
    }

    /// Pending ids `peer_key` first-noted.
    size_t pending_of(const std::string& peer_key) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_pending_by_peer.find(peer_key);
        return it == m_pending_by_peer.end() ? 0 : it->second.size();
    }

    /// The network groups kept for `id` (0: no record).
    size_t group_count(const uint256& id) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_entries.find(id);
        return it == m_entries.end() ? 0 : it->second.groups.size();
    }

    /// The host part of a peer key: "1.2.3.4:9333" -> "1.2.3.4",
    /// "2001:db8::1:9333" (PeerEndpoint::to_string) -> "2001:db8::1",
    /// "[2001:db8::1]:9333" -> "2001:db8::1": the port follows the last ':'.
    /// A key without a ':' is all host.
    static std::string host_of(const std::string& peer_key)
    {
        if (!peer_key.empty() && peer_key.front() == '[') {
            const auto close = peer_key.find(']');
            return close == std::string::npos ? peer_key : peer_key.substr(1, close - 1);
        }
        const auto colon = peer_key.rfind(':');
        return colon == std::string::npos ? peer_key : peer_key.substr(0, colon);
    }

    /// Core CNetAddr::GetGroup: IPv4 /16; an IPv6 address carrying an IPv4
    /// one (linked_v4) by that IPv4's /16; other IPv6 /32, 2001:470::/36 by
    /// /36. A host that is not an IP address is one group per network: every
    /// .onion is "onion", every .i2p is "i2p", any other name is "name".
    static std::string netgroup(const std::string& host)
    {
        boost::system::error_code ec;
        const auto addr = boost::asio::ip::make_address(host, ec);
        if (ec) {
            auto ends_with = [&](const char* suffix) {
                const std::string sfx(suffix);
                return host.size() >= sfx.size()
                    && host.compare(host.size() - sfx.size(), sfx.size(), sfx) == 0;
            };
            if (ends_with(".onion")) return "onion";
            if (ends_with(".i2p")) return "i2p";
            return "name";
        }
        if (addr.is_v4())
            return v4_group(addr.to_v4());
        const auto b = addr.to_v6().to_bytes();
        if (const auto v4 = linked_v4(b))
            return v4_group(*v4);
        char buf[32];
        if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x04 && b[3] == 0x70)   // 2001:470::/36
            std::snprintf(buf, sizeof buf, "v6:%02x%02x:%02x%02x:%x", b[0], b[1], b[2], b[3], b[4] >> 4);
        else
            std::snprintf(buf, sizeof buf, "v6:%02x%02x:%02x%02x", b[0], b[1], b[2], b[3]);
        return buf;
    }

private:
    struct Entry {
        Clock::time_point first_noted;
        std::set<std::string> groups;
        bool protected_noted{false};
        std::string first_peer;   // whose pending count it is in while pending
        bool pooled{false};       // the caller's pool holds it (set_pooled)
    };

    bool is_eligible(const Entry& e) const
    {
        return e.protected_noted || e.groups.size() >= m_cfg.min_groups;
    }

    /// Core CNetAddr::GetLinkedIPv4: the IPv4 address an IPv6 one carries.
    static std::optional<boost::asio::ip::address_v4> linked_v4(const boost::asio::ip::address_v6::bytes_type& b)
    {
        auto zero = [&](size_t from, size_t to) {
            for (size_t i = from; i < to; ++i)
                if (b[i] != 0)
                    return false;
            return true;
        };
        auto v4 = [&](size_t at, uint8_t x) {
            return boost::asio::ip::address_v4(boost::asio::ip::address_v4::bytes_type{
                static_cast<uint8_t>(b[at] ^ x), static_cast<uint8_t>(b[at + 1] ^ x),
                static_cast<uint8_t>(b[at + 2] ^ x), static_cast<uint8_t>(b[at + 3] ^ x)});
        };
        if (zero(0, 10) && b[10] == 0xff && b[11] == 0xff)                       // IPv4-mapped
            return v4(12, 0);
        if (zero(0, 8) && b[8] == 0xff && b[9] == 0xff && zero(10, 12))          // SIIT (RFC 6145)
            return v4(12, 0);
        if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b && zero(4, 12))   // NAT64 (RFC 6052)
            return v4(12, 0);
        if (b[0] == 0x20 && b[1] == 0x02)                                        // 6to4 (RFC 3964)
            return v4(2, 0);
        if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00)        // Teredo (RFC 4380)
            return v4(12, 0xff);
        return std::nullopt;
    }

    static std::string v4_group(const boost::asio::ip::address_v4& a)
    {
        const auto b = a.to_bytes();
        return "v4:" + std::to_string(b[0]) + "." + std::to_string(b[1]);
    }

    /// Out of the pending indices (it became eligible, or it goes).
    void unpend_locked(const uint256& id, const Entry& e)
    {
        m_pending.erase({e.first_noted, id});
        auto own = m_pending_by_peer.find(e.first_peer);
        if (own != m_pending_by_peer.end()) {
            own->second.erase({e.first_noted, id});
            if (own->second.empty())
                m_pending_by_peer.erase(own);
        }
    }

    void erase_locked(const uint256 id)
    {
        auto it = m_entries.find(id);
        if (it == m_entries.end())
            return;
        m_by_first.erase({it->second.first_noted, id});
        m_eligible_unpooled.erase({it->second.first_noted, id});
        unpend_locked(id, it->second);
        m_entries.erase(it);
    }

    void expire_locked(Clock::time_point now)
    {
        while (!m_pending.empty() && now - m_pending.begin()->first >= m_cfg.pending_expiry)
            erase_locked(m_pending.begin()->second);
        while (!m_by_first.empty() && now - m_by_first.begin()->first >= m_cfg.eligible_backstop)
            erase_locked(m_by_first.begin()->second);
    }

    Config m_cfg;
    mutable std::mutex m_mutex;
    std::map<uint256, Entry> m_entries;
    // Every entry by first note (the bound, the backstop), and the entries
    // not yet eligible by first note (the pending expiry).
    std::set<std::pair<Clock::time_point, uint256>> m_by_first;
    std::set<std::pair<Clock::time_point, uint256>> m_pending;
    // The eligible entries the caller's pool does not hold, by first note.
    std::set<std::pair<Clock::time_point, uint256>> m_eligible_unpooled;
    // The pending entries by first noter, by first note (the per-peer cap).
    std::map<std::string, std::set<std::pair<Clock::time_point, uint256>>> m_pending_by_peer;
    std::optional<std::string> m_protected;
};

} // namespace core::coin
