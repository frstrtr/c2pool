// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// core::coin::TxAnnounceQuorum: which relayed transactions a block template
/// may carry, by who announced them.
///
/// A coin node notes every peer that announced (inv) or sent (tx) a txid.
/// A txid is eligible for a template when either
///   - the protected peer (the node's own local daemon of that chain, set only
///     while its slot has completed a handshake) noted it, or
///   - peers in at least `min_groups` distinct network groups noted it.
/// Network group: IPv4 /16, IPv6 /32 (an IPv4-mapped IPv6 address counts as
/// IPv4); a host that is not an IP address is one group per network (every
/// .onion one group, every .i2p one, every other name one).
///
/// Bounded: at most `max_entries` txids; past the bound the oldest (by first
/// note) go first. A txid not yet eligible is dropped `pending_expiry` after
/// its first note; an eligible one stays until forget() (the caller's pool
/// removed it), the bound, or `eligible_backstop` after its first note.
/// Thread-safe.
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
        /// A txid not yet eligible is dropped this long after its first note.
        std::chrono::seconds pending_expiry{1800};
        /// An eligible txid stays until forget() or the bound; this backstop
        /// drops it this long after its first note in any case.
        std::chrono::seconds eligible_backstop{72 * 3600};
    };

    TxAnnounceQuorum() : TxAnnounceQuorum(Config{}) {}
    explicit TxAnnounceQuorum(Config cfg) : m_cfg(cfg) {}

    /// A peer ("host:port", "[v6]:port" or a bare host) announced or sent txid.
    void note(const uint256& txid, const std::string& peer_key, Clock::time_point now = Clock::now())
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        expire_locked(now);
        auto it = m_entries.find(txid);
        if (it == m_entries.end()) {
            if (m_cfg.max_entries == 0)
                return;
            while (m_entries.size() >= m_cfg.max_entries && !m_by_first.empty())
                erase_locked(m_by_first.begin()->second);
            it = m_entries.emplace(txid, Entry{now, {}, false}).first;
            m_by_first.emplace(now, txid);
            m_pending.emplace(now, txid);
        }
        Entry& e = it->second;
        const bool was = is_eligible(e);
        if (m_protected && peer_key == *m_protected)
            e.protected_noted = true;
        e.groups.insert(netgroup(host_of(peer_key)));
        if (!was && is_eligible(e))
            m_pending.erase({e.first_noted, txid});   // no longer subject to the pending expiry
    }

    /// The protected peer's key, or nullopt. One note from it is enough.
    void set_protected(std::optional<std::string> peer_key)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_protected = std::move(peer_key);
    }

    bool eligible(const uint256& txid, Clock::time_point now = Clock::now()) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_entries.find(txid);
        if (it == m_entries.end())
            return false;
        const Entry& e = it->second;
        if (!is_eligible(e))
            return false;
        return now - e.first_noted < m_cfg.eligible_backstop;
    }

    /// The txid left the pool (confirmed, conflicted, evicted, expired).
    void forget(const uint256& txid)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        erase_locked(txid);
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

    /// The host part of a peer key: "1.2.3.4:9333" -> "1.2.3.4",
    /// "[2001:db8::1]:9333" -> "2001:db8::1", a bare host unchanged.
    static std::string host_of(const std::string& peer_key)
    {
        if (!peer_key.empty() && peer_key.front() == '[') {
            const auto close = peer_key.find(']');
            return close == std::string::npos ? peer_key : peer_key.substr(1, close - 1);
        }
        const auto colon = peer_key.find(':');
        if (colon != std::string::npos && peer_key.find(':', colon + 1) == std::string::npos)
            return peer_key.substr(0, colon);   // exactly one ':' -> host:port
        return peer_key;                         // a bare IPv6 or a bare host
    }

    /// IPv4 /16, IPv6 /32 (IPv4-mapped as IPv4). A host that is not an IP
    /// address is one group per network: every .onion is "onion", every
    /// .i2p is "i2p", any other name is "name".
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
        if (addr.is_v6() && addr.to_v6().is_v4_mapped())
            return v4_group(boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, addr.to_v6()));
        if (addr.is_v4())
            return v4_group(addr.to_v4());
        const auto b = addr.to_v6().to_bytes();
        char buf[32];
        std::snprintf(buf, sizeof buf, "v6:%02x%02x:%02x%02x", b[0], b[1], b[2], b[3]);
        return buf;
    }

private:
    struct Entry {
        Clock::time_point first_noted;
        std::set<std::string> groups;
        bool protected_noted{false};
    };

    bool is_eligible(const Entry& e) const
    {
        return e.protected_noted || e.groups.size() >= m_cfg.min_groups;
    }

    static std::string v4_group(const boost::asio::ip::address_v4& a)
    {
        const auto b = a.to_bytes();
        return "v4:" + std::to_string(b[0]) + "." + std::to_string(b[1]);
    }

    void erase_locked(const uint256& txid)
    {
        auto it = m_entries.find(txid);
        if (it == m_entries.end())
            return;
        m_by_first.erase({it->second.first_noted, txid});
        m_pending.erase({it->second.first_noted, txid});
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
    std::optional<std::string> m_protected;
};

} // namespace core::coin
