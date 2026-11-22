// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// pathb_ask_meter.hpp -- the relay node's frame meter and its two ask records
// (Path B relay):
//
//   FrameMeter    one bucket per address key (a link id where the link has no
//                 address key), one unit per wire frame: an unsolicited
//                 FC_CARRIER or FB_RECEIPTS frame over the bucket is dropped
//                 and counted, never banned; a key not seen starts at `start`;
//                 a key whose links are all gone is kept (a FIFO of distinct
//                 keys up to `keys`, the oldest evicted first, a live key never)
//                 and dropped once its bucket is full again
//   AskedRecord   the node's own asks (the header page's body asks and the
//                 parent asks), per peer: no clear; an id lives while the
//                 node's own record of its ask does (a copy of the node's last
//                 ask time per id, ended `life` seconds after it); its capacity
//                 twice the node's deferred store cap (2 x P-47 by default:
//                 one store room of page ids, one parent ask per parked
//                 frame); an expiry
//                 index drops the ended ids first, so a peer's set holds live
//                 ids only: room O(1), record O(log) per id
//   RelayRecord   the relay's own asks (the missing-bodies fetch, the body-set
//                 ask), per peer, each with its kind: a NEW id at a full record
//                 clears that peer's record first; a recorded id is neither
//                 counted again nor a cause of a clear
//   page_want     a header page's body asks: at most the asked record's room
//                 (a hard limit) and the store's room (at least the first id)
#pragma once

#include <algorithm>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <unordered_map>
#include <utility>
#include <vector>

#include "impl/xmr/pathb/pathb_params.hpp"

namespace c2pool::xmr::pathb {

// ---- the frame meter ----
struct FrameMeterPolicy {
    double rate = 0;       // units refilled per second, per key
    double burst = 0;      // the bucket's cap
    double start = 0;      // the level of a key not seen
    std::size_t keys = 0;  // keys kept after their last link goes
};

class FrameMeter {
public:
    struct Stats {
        std::uint64_t taken = 0;    // units taken
        std::uint64_t dropped = 0;  // frames over a bucket: dropped and counted
        std::uint64_t evicted = 0;  // kept keys evicted at the cap
        std::uint64_t full = 0;     // kept keys dropped once full again
    };
    explicit FrameMeter(FrameMeterPolicy p = {}) : p_(p) {}
    void set_policy(FrameMeterPolicy p) {
        std::lock_guard<std::mutex> lk(mu_);
        p_ = p;
    }
    FrameMeterPolicy policy() const {
        std::lock_guard<std::mutex> lk(mu_);
        return p_;
    }
    // A link of key `k` came up.
    void link_up(std::uint64_t k, std::uint64_t now_ns) {
        std::lock_guard<std::mutex> lk(mu_);
        Entry& e = get_(k, now_ns);
        if (e.live == 0 && e.seq != 0) {  // kept: live again, out of the FIFO
            e.seq = 0;
            --kept_;
        }
        ++e.live;
    }
    // A link of key `k` went down: at its last link the key is kept, or dropped when its bucket is full.
    // KATs: the links counted live on `k`.
    std::uint32_t live_links(std::uint64_t k) const {
        std::lock_guard<std::mutex> lk(mu_);
        const auto it = m_.find(k);
        return it == m_.end() ? 0 : it->second.live;
    }
    void link_down(std::uint64_t k, std::uint64_t now_ns) {
        std::lock_guard<std::mutex> lk(mu_);
        const auto it = m_.find(k);
        if (it == m_.end() || it->second.live == 0) return;
        if (--it->second.live > 0) return;
        refill_(it->second, now_ns);
        if (it->second.level >= p_.burst) {
            m_.erase(it);
            ++st_.full;
            return;
        }
        it->second.seq = ++seq_;
        fifo_.emplace_back(k, it->second.seq);
        ++kept_;
        while (kept_ > p_.keys && evict_oldest_()) {
        }
    }
    // One unit for a frame of key `k`: true taken; false over the bucket (drop and count).
    bool take(std::uint64_t k, std::uint64_t now_ns) {
        std::lock_guard<std::mutex> lk(mu_);
        Entry& e = get_(k, now_ns);
        refill_(e, now_ns);
        if (e.level < 1.0) {
            ++st_.dropped;
            return false;
        }
        e.level -= 1.0;
        ++st_.taken;
        return true;
    }
    // The kept keys whose bucket is full again are dropped (O(kept)).
    void sweep(std::uint64_t now_ns) {
        std::lock_guard<std::mutex> lk(mu_);
        std::deque<std::pair<std::uint64_t, std::uint64_t>> keep;
        for (const auto& [k, s] : fifo_) {
            const auto it = m_.find(k);
            if (it == m_.end() || it->second.live != 0 || it->second.seq != s) continue;  // stale
            refill_(it->second, now_ns);
            if (it->second.level >= p_.burst) {
                m_.erase(it);
                --kept_;
                ++st_.full;
                continue;
            }
            keep.emplace_back(k, s);
        }
        fifo_.swap(keep);
    }
    std::optional<double> level(std::uint64_t k, std::uint64_t now_ns) const {
        std::lock_guard<std::mutex> lk(mu_);
        const auto it = m_.find(k);
        if (it == m_.end()) return std::nullopt;
        Entry e = it->second;
        refill_(e, now_ns);
        return e.level;
    }
    std::size_t keys() const {
        std::lock_guard<std::mutex> lk(mu_);
        return m_.size();
    }
    std::size_t kept() const {
        std::lock_guard<std::mutex> lk(mu_);
        return kept_;
    }
    bool live(std::uint64_t k) const {
        std::lock_guard<std::mutex> lk(mu_);
        const auto it = m_.find(k);
        return it != m_.end() && it->second.live > 0;
    }
    Stats stats() const {
        std::lock_guard<std::mutex> lk(mu_);
        return st_;
    }

private:
    struct Entry {
        double level = 0;
        std::uint64_t t_ns = 0;
        std::uint32_t live = 0;
        std::uint64_t seq = 0;  // its place in the FIFO while kept (0: not kept)
    };
    Entry& get_(std::uint64_t k, std::uint64_t now_ns) {
        const auto [it, fresh] = m_.try_emplace(k);
        if (fresh) {
            it->second.level = p_.start;
            it->second.t_ns = now_ns;
        }
        return it->second;
    }
    void refill_(Entry& e, std::uint64_t now_ns) const {
        if (now_ns > e.t_ns) {
            e.level = std::min(p_.burst, e.level + p_.rate * static_cast<double>(now_ns - e.t_ns) / 1e9);
            e.t_ns = now_ns;
        }
    }
    bool evict_oldest_() {
        while (!fifo_.empty()) {
            const auto [k, s] = fifo_.front();
            fifo_.pop_front();
            const auto it = m_.find(k);
            if (it == m_.end() || it->second.live != 0 || it->second.seq != s) continue;  // stale
            m_.erase(it);
            --kept_;
            ++st_.evicted;
            return true;
        }
        kept_ = 0;
        return false;
    }
    mutable std::mutex mu_;
    FrameMeterPolicy p_;
    std::unordered_map<std::uint64_t, Entry> m_;
    std::deque<std::pair<std::uint64_t, std::uint64_t>> fifo_;  // kept keys, oldest first: (key, seq)
    std::size_t kept_ = 0;
    std::uint64_t seq_ = 0;
    Stats st_;
};

// ---- the asked record (the node's own asks) ----
// Each id keeps the node's last ask time (to any peer) and the peers whose record holds it; one expiry index of (time,
// id) holds the oldest first. A call that reads the node's time drops the ended ids first, each once, from every peer
// that holds it, so a peer's set holds live ids only and its size is its live count: room O(1) after that drop; record
// O(log T) per id (T ids held, T <= P a); an ended id O(log T + p log a) for the p peers that hold it; memory one set
// entry per (peer, id) and one map entry and one index entry per id. An id's holders' list keeps fewer than
// kHoldersRelease x its holders' slots at every exit (released when a quarter full or less), so a (peer, id) entry
// costs at most 80 + 112 + 80 + 32 = 304 B (the most at one holder: 3 slots, one 32 B chunk).
class AskedRecord {
public:
    explicit AskedRecord(std::size_t max) : max_(max) {}
    void set_max(std::size_t max) { max_ = max; }
    std::size_t max() const { return max_; }
    // The ids of one ask of `peer`, made at node time `t`, at node time `now` (an id lives `life` s from its last
    // ask): the ended ids go first, from every peer, so an ended id asked again is dropped everywhere before its new
    // time is written. The ids this call added.
    std::vector<Hash32> record(std::uint64_t peer, const std::vector<Hash32>& ids, std::uint64_t t, std::uint64_t now,
                               std::uint64_t life) {
        drop_ended_(now, life);
        std::vector<Hash32> added;
        std::set<Hash32>& mine = per_[peer];
        for (const Hash32& id : ids) {
            const auto [it, fresh] = ids_.try_emplace(id);
            Entry& e = it->second;
            if (!fresh) ends_.erase({e.t, id});
            e.t = t;
            ends_.insert({t, id});
            if (mine.insert(id).second) {
                e.peers.push_back(peer);
                added.push_back(id);
            }
        }
        if (mine.size() > max_) ++over_;
        return added;
    }
    // A frame the link did not take: the ids that call added go.
    void unrecord(std::uint64_t peer, const std::vector<Hash32>& added) {
        for (const Hash32& id : added) (void)remove_(peer, id);
    }
    // The asks `peer` may take now.
    std::size_t room(std::uint64_t peer, std::uint64_t now, std::uint64_t life) {
        drop_ended_(now, life);
        const std::size_t n = size(peer);
        return n < max_ ? max_ - n : 0;
    }
    // A reply of `peer` names `id`: true when it was recorded (classed by presence); the entry goes.
    bool erase(std::uint64_t peer, const Hash32& id) { return remove_(peer, id); }
    bool holds(std::uint64_t peer, const Hash32& id) const {
        const auto it = per_.find(peer);
        return it != per_.end() && it->second.count(id) != 0;
    }
    bool empty(std::uint64_t peer) const {
        const auto it = per_.find(peer);
        return it == per_.end() || it->second.empty();
    }
    std::size_t size(std::uint64_t peer) const {
        const auto it = per_.find(peer);
        return it == per_.end() ? 0 : it->second.size();
    }
    std::size_t live(std::uint64_t peer, std::uint64_t now, std::uint64_t life) {
        drop_ended_(now, life);
        return size(peer);
    }
    // The ended ids go from every peer (the relay's tick).
    void sweep(std::uint64_t now, std::uint64_t life) { drop_ended_(now, life); }
    void forget_peer(std::uint64_t peer) {
        const auto it = per_.find(peer);
        if (it == per_.end()) return;
        for (const Hash32& id : it->second) unlink_(peer, id);
        per_.erase(it);
    }
    std::uint64_t over() const { return over_; }
    std::size_t ids() const { return ids_.size(); }  // the ids held, each once (KATs)
    // KATs: an id's holders and its holders' list's capacity (0: the id not held).
    std::size_t holders(const Hash32& id) const {
        const auto it = ids_.find(id);
        return it == ids_.end() ? 0 : it->second.peers.size();
    }
    std::size_t holders_capacity(const Hash32& id) const {
        const auto it = ids_.find(id);
        return it == ids_.end() ? 0 : it->second.peers.capacity();
    }
    // The release point of a holders' list: DERIVED from the growth factor g = 2 of libstdc++'s vector (a full list
    // grows to size + max(size, 1), bits/stl_vector.h:1896-1903 via bits/vector.tcc:455), as g x g = 4. After a release
    // to its size s the list grows to 2 s, and the next release needs at most s / 2 holders, so releases cannot thrash
    // (O(1) amortised per removal); after a growth the capacity is at most 2 x size and after a removal below 4 x size.
    static constexpr std::size_t kHoldersRelease = 4;

private:
    struct Entry {
        std::uint64_t t = 0;               // the node's last ask of this id, to any peer
        std::vector<std::uint64_t> peers;  // the peers whose record holds it
    };
    void drop_ended_(std::uint64_t now, std::uint64_t life) {
        while (!ends_.empty() && now >= ends_.begin()->first + life) {
            const Hash32 id = ends_.begin()->second;
            ends_.erase(ends_.begin());
            const auto it = ids_.find(id);
            if (it == ids_.end()) continue;
            for (const std::uint64_t p : it->second.peers)
                if (const auto pi = per_.find(p); pi != per_.end()) pi->second.erase(id);
            ids_.erase(it);
        }
    }
    bool remove_(std::uint64_t peer, const Hash32& id) {
        const auto pi = per_.find(peer);
        if (pi == per_.end() || pi->second.erase(id) == 0) return false;
        unlink_(peer, id);
        return true;
    }
    // `peer` leaves the id's holders; an id no peer holds goes, its time with it.
    void unlink_(std::uint64_t peer, const Hash32& id) {
        const auto it = ids_.find(id);
        if (it == ids_.end()) return;
        std::vector<std::uint64_t>& ps = it->second.peers;
        ps.erase(std::remove(ps.begin(), ps.end(), peer), ps.end());
        if (ps.empty()) {
            ends_.erase({it->second.t, id});
            ids_.erase(it);
        } else if (ps.size() * kHoldersRelease <= ps.capacity()) {
            // a copy holds exactly its size (bits/stl_vector.h:601-609): the spare slots released
            std::vector<std::uint64_t>(ps).swap(ps);
        }
    }
    std::size_t max_;
    std::unordered_map<std::uint64_t, std::set<Hash32>> per_;  // per peer: its live ids
    std::map<Hash32, Entry> ids_;                              // per id: its last ask time, the peers holding it
    std::set<std::pair<std::uint64_t, Hash32>> ends_;          // (last ask time, id), the oldest first
    std::uint64_t over_ = 0;
};

// ---- the relay record (the relay's own asks) ----
enum class RelayAsk : std::uint8_t { Fetch, BodySet };

class RelayRecord {
public:
    explicit RelayRecord(std::size_t max) : max_(max) {}
    void set_max(std::size_t max) { max_ = max; }
    bool holds(std::uint64_t peer, const Hash32& id) const {
        const auto it = per_.find(peer);
        return it != per_.end() && it->second.count(id) != 0;
    }
    // A NEW id: at a full record that peer's record is cleared first (master's rule); a recorded id: nothing.
    // true: recorded now.
    bool record(std::uint64_t peer, const Hash32& id, RelayAsk kind) {
        std::map<Hash32, RelayAsk>& r = per_[peer];
        if (r.count(id) != 0) return false;
        if (r.size() >= max_) {
            r.clear();
            ++clears_;
        }
        r.emplace(id, kind);
        return true;
    }
    void unrecord(std::uint64_t peer, const Hash32& id) {
        const auto it = per_.find(peer);
        if (it != per_.end()) it->second.erase(id);
    }
    // A reply of `peer` names `id`: its kind, the entry gone; none: not recorded.
    std::optional<RelayAsk> take(std::uint64_t peer, const Hash32& id) {
        const auto it = per_.find(peer);
        if (it == per_.end()) return std::nullopt;
        const auto j = it->second.find(id);
        if (j == it->second.end()) return std::nullopt;
        const RelayAsk k = j->second;
        it->second.erase(j);
        return k;
    }
    bool empty(std::uint64_t peer) const {
        const auto it = per_.find(peer);
        return it == per_.end() || it->second.empty();
    }
    std::size_t size(std::uint64_t peer) const {
        const auto it = per_.find(peer);
        return it == per_.end() ? 0 : it->second.size();
    }
    void forget_peer(std::uint64_t peer) { per_.erase(peer); }
    std::uint64_t clears() const { return clears_; }

private:
    std::size_t max_;
    std::map<std::uint64_t, std::map<Hash32, RelayAsk>> per_;
    std::uint64_t clears_ = 0;
};

// ---- a header page's body asks ----
struct PageWant {
    std::vector<Hash32> want;
    bool record_full = false;  // the asked record's room stopped the page
};
// `ids` in page order; `store_room`: the deferred store's free room (at least the first id goes, master's rule);
// `record_room`: the asked record's room for that server (a hard limit); `skip(id)`: held or waiting.
template <class Skip>
PageWant page_want(const std::vector<Hash32>& ids, std::uint64_t store_room, std::uint64_t record_room, Skip&& skip) {
    PageWant o;
    for (const Hash32& id : ids) {
        if (o.want.size() >= record_room) {
            o.record_full = true;
            break;
        }
        if (store_room == 0 && !o.want.empty()) break;
        if (skip(id)) continue;
        o.want.push_back(id);
        if (store_room > 0) --store_room;
    }
    if (record_room == 0) o.record_full = true;
    return o;
}

}  // namespace c2pool::xmr::pathb
