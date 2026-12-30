// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ===========================================================================
// src/c2pool/v37/xmr/relay/xmr_relay_peerbook.hpp   (RELAY-DISCOVERY)
//
// The relay's address book: every relay address this node has heard of for
// ITS pool (one book per pool id + network; the daemon keys the file on both),
// what it knows of each (first/last seen, "good" = this node completed a HELLO
// with the right pool id on a link it DIALED to that address, dial failures),
// and the policy that uses it (mirrors v36 got_addr / get_good_peers):
//   learn()          a candidate (from FB_ADDR, an inbound peer's listen port,
//                    the seed list); never good by itself
//   mark_good()      HELLO ok on a link dialed to that address
//   mark_failed()    dial failed / link ended before HELLO -> backoff, and
//                    dropped after max_fails that count: a failure counts
//                    only while another link that has said HELLO stands, and
//                    never against an address of the program's bootstrap list
//                    (the caller says which: `linked`)
//   mark_bad()       refused at HELLO (another pool): erased and never
//                    re-learned (bounded memory of such addresses)
//   mark_refused()   refused at HELLO for what an update of either node ends
//                    (other lane rules, an older frame version or codec): an
//                    address that was good stays, is not handed out while it
//                    refuses, and is tried again up to once per backoff_cap_s
//   mark_self()      NODE-NONCE: this node's own address (a HELLO carried our
//                    node nonce, or it is our listen address): erased, never
//                    learned / good / dialed / handed out again (bounded)
//   sample_good()    the FB_ADDR answer: a random sample of good entries
//   dial_candidates() the good and those of the bootstrap list first, in turn
//                    while none answers, then candidates, honouring backoff;
//                    those that refused last
//   expire()         drops stale candidates / stale good entries
// Bounded: max_entries (evicts the stalest non-good entry first).
//
// Boost-free and core-free, so it links into the stdlib-only relay KATs. The
// on-disk form is core::AddrStore (xmr_relay_peerstore.hpp): records() /
// load() are the seam.
// ===========================================================================
#pragma once

#include <algorithm>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace c2pool::v37n::xmr::relay {

// One persisted address. `good` and `fails` ride core::AddrValue::m_service.
struct PeerRecord {
    std::string   host;
    std::uint16_t port = 0;
    std::uint64_t first_seen = 0;   // unix s
    std::uint64_t last_seen = 0;    // unix s
    bool          good = false;
    std::uint32_t fails = 0;
    bool operator==(const PeerRecord&) const = default;
};

inline std::string peer_key(const std::string& host, std::uint16_t port) { return host + ":" + std::to_string(port); }

class PeerBook {
public:
    struct Limits {
        std::size_t   max_entries = 1024;
        std::uint64_t candidate_ttl_s = 7 * 86400;    // a never-good address unseen this long is dropped
        std::uint64_t good_ttl_s = 30 * 86400;        // a good address unseen this long is dropped
        std::uint32_t max_fails = 8;                  // consecutive failures that count before an entry is dropped
        std::uint64_t backoff_base_s = 5;             // retry after base * 2^(fails-1), capped
        std::uint64_t backoff_cap_s = 3600;
        std::size_t   bad_memory = 1024;              // refused addresses remembered (never re-learned)
        std::size_t   self_memory = 64;               // NODE-NONCE: own addresses remembered (never dialed)
    };
    PeerBook() = default;
    explicit PeerBook(Limits l) : m_l(l) {}
    void set_limits(Limits l) { std::lock_guard<std::mutex> lk(m_mtx); m_l = l; }

    // Load persisted records (start-up). Capped; last_seen clamped to now.
    void load(const std::vector<PeerRecord>& v, std::uint64_t now) {
        std::lock_guard<std::mutex> lk(m_mtx);
        for (const auto& r : v) {
            if (r.host.empty() || r.port == 0) continue;
            Ent e; e.r = r; e.r.last_seen = std::min(r.last_seen, now); e.r.first_seen = std::min(r.first_seen, e.r.last_seen);
            put_locked(peer_key(r.host, r.port), e);
        }
    }
    std::vector<PeerRecord> records() const {
        std::lock_guard<std::mutex> lk(m_mtx);
        std::vector<PeerRecord> v; v.reserve(m_e.size());
        for (const auto& [k, e] : m_e) { (void)k; v.push_back(e.r); }
        return v;
    }
    // A candidate address. true = it is new to the book.
    bool learn(const std::string& host, std::uint16_t port, std::uint64_t seen, std::uint64_t now) {
        if (host.empty() || port == 0) return false;
        const std::string k = peer_key(host, port);
        std::lock_guard<std::mutex> lk(m_mtx);
        if (m_bad.count(k) || m_self.count(k)) return false;
        seen = std::min(seen, now);
        auto it = m_e.find(k);
        if (it != m_e.end()) {
            if (seen > it->second.r.last_seen) { it->second.r.last_seen = seen; m_dirty = true; }
            return false;
        }
        Ent e; e.r.host = host; e.r.port = port; e.r.first_seen = seen; e.r.last_seen = seen;
        return put_locked(k, e);
    }
    void mark_good(const std::string& host, std::uint16_t port, std::uint64_t now) {
        const std::string k = peer_key(host, port);
        std::lock_guard<std::mutex> lk(m_mtx);
        if (m_self.count(k)) return;   // NODE-NONCE: our own address is never good
        m_bad.erase(k);
        auto it = m_e.find(k);
        if (it == m_e.end()) {
            Ent e; e.r.host = host; e.r.port = port; e.r.first_seen = now;
            if (!put_locked(k, e)) return;
            it = m_e.find(k);
        }
        it->second.r.good = true; it->second.r.fails = 0; it->second.r.last_seen = now; it->second.next_try = 0;
        it->second.refused = 0; it->second.refused_dial = false; it->second.alone = 0;
        m_dirty = true;
    }
    // `linked`: another link that has said HELLO stands, and the address is none
    // of the program's bootstrap list; the failure counts toward the drop. Without
    // such a link this node's own network may be away, and a bootstrap address
    // is the way back to the pool: the failure sets the pause alone, which
    // doubles as for one that counts, up to the longest there is before a drop.
    // It drops nothing, the record (what is saved) stays as it was, and the next
    // one that counts goes on from there.
    void mark_failed(const std::string& host, std::uint16_t port, std::uint64_t now, bool linked = true) {
        std::lock_guard<std::mutex> lk(m_mtx);
        auto it = m_e.find(peer_key(host, port));
        if (it == m_e.end()) return;
        Ent& e = it->second;
        if (e.refused_dial) {   // the end of a refused dial (mark_refused)
            e.refused_dial = false;
            e.next_try = std::max(e.next_try, now + backoff_locked(e.refused));
            return;
        }
        if (!linked) {
            ++e.alone;
            e.next_try = now + std::max(backoff_locked(silent_locked(e.r.fails, e.alone)), backoff_locked(e.refused));
            return;
        }
        e.alone = 0;
        if (++e.r.fails >= m_l.max_fails) { m_e.erase(it); m_dirty = true; return; }
        e.next_try = now + std::max(backoff_locked(e.r.fails), backoff_locked(e.refused));
        m_dirty = true;
    }
    // A good address as it stood when the HELLO of a dial to it arrived: the
    // dial's end is not booked then. nullopt: it was never good.
    struct Answered { PeerRecord r; std::uint32_t refused; std::uint32_t alone; };
    std::optional<Answered> answered(const std::string& host, std::uint16_t port) const {
        std::lock_guard<std::mutex> lk(m_mtx);
        auto it = m_e.find(peer_key(host, port));
        if (it == m_e.end() || !it->second.r.good) return std::nullopt;
        return Answered{it->second.r, it->second.refused, it->second.alone};
    }
    // Refused at HELLO for what an update of either node ends. An address that
    // was good (`was`) answered, so it is not silent: its failures start again at
    // 0, and the failure booked for this same dial does not count, whichever of
    // the two comes first; one it was dropped for is undone. It stays for
    // good_ttl_s and is saved; while it refuses it is not handed out
    // (sample_good) and is dialed last, at a backoff counted by its refusals (not
    // saved). An address that was never good: no call, its dial's end books a
    // failed dial.
    void mark_refused(const Answered& was, std::uint64_t now) {
        const std::string k = peer_key(was.r.host, was.r.port);
        std::lock_guard<std::mutex> lk(m_mtx);
        auto it = m_e.find(k);
        const bool booked = it == m_e.end() || it->second.r.fails != was.r.fails
                            || it->second.alone != was.alone;   // the dial's end came first
        if (it == m_e.end()) {
            Ent back; back.r = was.r;
            if (!put_locked(k, back)) return;
            it = m_e.find(k);
        }
        Ent& e = it->second;
        e.refused_dial = !booked;
        e.r.fails = 0;
        e.alone = 0;
        e.refused = was.refused + 1;
        e.next_try = std::max(e.next_try,
                              now + backoff_locked(std::max(silent_locked(was.r.fails + 1, was.alone), was.refused + 1)));
        m_dirty = true;
    }
    void mark_bad(const std::string& host, std::uint16_t port) {
        const std::string k = peer_key(host, port);
        std::lock_guard<std::mutex> lk(m_mtx);
        if (m_e.erase(k)) m_dirty = true;
        if (m_bad.insert(k).second) {
            m_bad_order.push_back(k);
            while (m_bad_order.size() > m_l.bad_memory) { m_bad.erase(m_bad_order.front()); m_bad_order.pop_front(); }
        }
    }
    // NODE-NONCE: this node's own address. Sticky (mark_good cannot undo it),
    // bounded (self_memory, oldest forgotten first), not persisted: the daemon
    // re-marks its listen addresses at start and a HELLO nonce re-detects the rest.
    void mark_self(const std::string& host, std::uint16_t port) {
        if (host.empty() || port == 0) return;
        const std::string k = peer_key(host, port);
        std::lock_guard<std::mutex> lk(m_mtx);
        if (m_e.erase(k)) m_dirty = true;
        m_bad.erase(k);
        if (m_self.insert(k).second) {
            m_self_order.push_back(k);
            while (m_self_order.size() > m_l.self_memory) { m_self.erase(m_self_order.front()); m_self_order.pop_front(); }
        }
    }
    bool is_self(const std::string& host, std::uint16_t port) const {
        std::lock_guard<std::mutex> lk(m_mtx); return m_self.count(peer_key(host, port)) != 0;
    }
    std::size_t self_size() const { std::lock_guard<std::mutex> lk(m_mtx); return m_self.size(); }
    bool is_bad(const std::string& host, std::uint16_t port) const {
        std::lock_guard<std::mutex> lk(m_mtx); return m_bad.count(peer_key(host, port)) != 0;
    }
    bool is_good(const std::string& host, std::uint16_t port) const {
        std::lock_guard<std::mutex> lk(m_mtx);
        auto it = m_e.find(peer_key(host, port));
        return it != m_e.end() && it->second.r.good;
    }
    bool contains(const std::string& host, std::uint16_t port) const {
        std::lock_guard<std::mutex> lk(m_mtx); return m_e.count(peer_key(host, port)) != 0;
    }
    // FB_ADDR answer: up to n good entries at random, none that refuses now;
    // `keep` filters (private / asker exclusion is the caller's policy).
    template <class Keep>
    std::vector<PeerRecord> sample_good(std::size_t n, Keep keep) const {
        std::vector<PeerRecord> v;
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            for (const auto& [k, e] : m_e) { (void)k; if (e.r.good && e.refused == 0 && keep(e.r)) v.push_back(e.r); }
        }
        thread_local std::mt19937_64 rng{std::random_device{}()};
        std::shuffle(v.begin(), v.end(), rng);
        if (v.size() > n) v.resize(n);
        return v;
    }
    // Addresses to dial now: first the good ones and those in `listed` (the keys
    // of the bootstrap list), then the other candidates, then those that refused;
    // entries in backoff or whose key is in `skip` are left out. Among each of
    // these the one whose pause ended first goes first (none since the start or
    // the last HELLO: before all), so more addresses than places take turns while
    // none answers, however long each was silent before. Where no pause tells them
    // apart: the fewest failures, a good one before one of the list, the freshest.
    std::vector<PeerRecord> dial_candidates(std::size_t n, std::uint64_t now, const std::set<std::string>& skip,
                                            const std::set<std::string>& listed = {}) const {
        struct Due { bool refused, first; std::uint64_t since; PeerRecord r; };
        std::vector<Due> v;
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            for (const auto& [k, e] : m_e) {
                if (skip.count(k) || e.next_try > now) continue;
                const bool first = e.r.good || listed.count(k) != 0;
                v.push_back(Due{e.refused != 0, first, e.next_try, e.r});
            }
        }
        std::sort(v.begin(), v.end(), [](const Due& x, const Due& y) {
            if (x.refused != y.refused) return y.refused;
            if (x.first != y.first) return x.first;
            if (x.since != y.since) return x.since < y.since;
            if (x.r.fails != y.r.fails) return x.r.fails < y.r.fails;
            if (x.r.good != y.r.good) return x.r.good;
            return x.r.last_seen > y.r.last_seen;
        });
        std::vector<PeerRecord> out;
        for (std::size_t i = 0; i < v.size() && i < n; ++i) out.push_back(std::move(v[i].r));
        return out;
    }
    // Drop stale entries. Returns how many went.
    std::size_t expire(std::uint64_t now) {
        std::lock_guard<std::mutex> lk(m_mtx);
        std::size_t n = 0;
        for (auto it = m_e.begin(); it != m_e.end();) {
            const auto& r = it->second.r;
            const std::uint64_t ttl = r.good ? m_l.good_ttl_s : m_l.candidate_ttl_s;
            if (now > r.last_seen && now - r.last_seen > ttl) { it = m_e.erase(it); ++n; } else ++it;
        }
        if (n) m_dirty = true;
        return n;
    }
    std::size_t size() const { std::lock_guard<std::mutex> lk(m_mtx); return m_e.size(); }
    std::size_t good() const {
        std::lock_guard<std::mutex> lk(m_mtx);
        std::size_t g = 0; for (const auto& [k, e] : m_e) { (void)k; g += e.r.good ? 1 : 0; } return g;
    }
    std::size_t bad_size() const { std::lock_guard<std::mutex> lk(m_mtx); return m_bad.size(); }
    bool take_dirty() { std::lock_guard<std::mutex> lk(m_mtx); const bool d = m_dirty; m_dirty = false; return d; }

private:
    struct Ent {
        PeerRecord    r;
        std::uint64_t next_try = 0;
        std::uint32_t refused = 0;           // refusals in a row (mark_refused); not saved
        bool          refused_dial = false;  // the end of the refused dial is still to be booked
        std::uint32_t alone = 0;             // failures since the last that counted (mark_failed); not saved
    };
    // The wait after the n-th failure or refusal in a row; none: 0.
    std::uint64_t backoff_locked(std::uint32_t n) const {
        return n == 0 ? 0 : std::min(m_l.backoff_cap_s, m_l.backoff_base_s << std::min<std::uint32_t>(n - 1, 20));
    }
    // The failures in a row that the wait goes by: those that count, and with
    // `alone` those after them that do not, up to the last before a drop.
    std::uint32_t silent_locked(std::uint32_t fails, std::uint32_t alone) const {
        return alone == 0 ? fails : std::min(fails + alone, m_l.max_fails - 1);
    }
    // insert under the cap: evict the stalest non-good entry, else refuse
    // (a full book of good peers is never displaced by an unverified one).
    bool put_locked(const std::string& k, const Ent& e) {
        if (m_bad.count(k) || m_self.count(k)) return false;
        if (!m_e.count(k) && m_e.size() >= m_l.max_entries) {
            auto victim = m_e.end();
            for (auto it = m_e.begin(); it != m_e.end(); ++it)
                if (!it->second.r.good && (victim == m_e.end() || it->second.r.last_seen < victim->second.r.last_seen)) victim = it;
            if (victim == m_e.end() || (e.r.good == false && victim->second.r.last_seen > e.r.last_seen)) return false;
            m_e.erase(victim);
        }
        m_e[k] = e;
        m_dirty = true;
        return true;
    }
    Limits m_l{};
    mutable std::mutex m_mtx;
    std::map<std::string, Ent> m_e;
    std::set<std::string> m_bad;
    std::deque<std::string> m_bad_order;
    std::set<std::string> m_self;              // NODE-NONCE
    std::deque<std::string> m_self_order;
    bool m_dirty = false;
};

// NODE-NONCE: which of two HELLO-ok links to the SAME node (equal peer node
// nonce) to close. Both ends evaluate it on their own view and close the SAME
// socket: a link's DIALER nonce is known to both ends (ours if we dialed it,
// the peer's HELLO nonce if it dialed us).
//   different dialers  -> keep the link dialed by the LOWER nonce (both ends agree)
//   same dialer, us    -> we close the newer link `p` (only the dialer decides)
//   same dialer, peer  -> Defer: keep both, the peer closes one (no race where
//                         each end closes a different one and both links die)
// No penalty either way: no DoS strike, no book failure, no ban.
enum class DupPick { DropNew, DropOld, Defer };
inline DupPick dup_link_rule(std::uint64_t ours, std::uint64_t theirs, bool new_outbound, bool old_outbound) {
    const std::uint64_t dn = new_outbound ? ours : theirs;
    const std::uint64_t d0 = old_outbound ? ours : theirs;
    if (dn != d0) return dn > d0 ? DupPick::DropNew : DupPick::DropOld;
    return dn == ours ? DupPick::DropNew : DupPick::Defer;
}

} // namespace c2pool::v37n::xmr::relay
