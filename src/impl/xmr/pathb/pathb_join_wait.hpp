// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/impl/xmr/pathb/pathb_join_wait.hpp
// A node with no chain compares the chains of its servers before it takes one.
// This file: whose chains (the set S), and each server's clock. Node policy: no
// frame, no verdict on a carrier and no score reads it.
//
//   A server is its address, not its link: two links to one address, or a link
//   that came back, are one server with one clock. A link without an address is
//   a server of its own.
//   S     the servers at a listed address (the owner's list and the bootstrap
//         list) that passed HELLO, whoever dialled whom. It grows until each
//         listed address was tried once. Only where none of them answered: the
//         servers linked when the last one was tried, or when the comparison
//         begins if that is later; it does not grow after that.
//   A server of S holds the node until it has its verdict or its clock is
//   spent.
//   The clock counts the time this server took, over all its attempts, tips and
//   links: each request from its send to its reply, the wait for a Monero block
//   it named, the wait for its bucket window, the pause after an unserved end,
//   and the time it has no link (nothing can be asked of it then). A request that
//   is still open counts. Where the clock ends (left_ms) a bucket reply ends too,
//   for nothing else ends it; a header or body reply is heard to its last frame,
//   for its server was asked in time and an honest slow one answers: at most the
//   abandon timeout a frame, once a server. Not counted: this node's own
//   hashing, the other servers' turns, and what a Monero view that is not level
//   costs. The limit is the requests its own chain needs, each with the abandon
//   timeout (P-53), and never less than before that chain was known: a server
//   that missed a reply first is not over because its chain is short.
//
// Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>

namespace c2pool::xmr::pathb {

struct ServerClock {
    std::uint64_t spent_ms = 0;
    // The requests its chain needs. Headers: those of the smallest span until its header list is held (more where more
    // were served), then the list's own. The rest (bodies, buckets, what a carrier names): known with the list.
    std::uint64_t headers = 0;
    std::uint64_t rest = 0;
    // What the limit was made of before a list was held: it does not fall below that.
    std::uint64_t first = 0;
    bool list_held = false;

    std::uint64_t limit_ms(std::uint64_t timeout_s) const noexcept {
        return std::max(first, headers + rest) * timeout_s * 1000;
    }
    bool over(std::uint64_t timeout_s, std::uint64_t away_ms = 0) const noexcept {
        return spent_ms + away_ms >= limit_ms(timeout_s);
    }
    std::uint64_t left_ms(std::uint64_t timeout_s) const noexcept {
        const std::uint64_t limit = limit_ms(timeout_s);
        return limit - std::min(limit, spent_ms);
    }
    // `served` header requests of the list being read were served, and one more follows.
    void header_page(std::uint64_t served) noexcept {
        if (!list_held) headers = std::max(headers, served + 1);
    }
    // The list is held: it took `served` requests, and `more` follow.
    void list(std::uint64_t served, std::uint64_t more) noexcept {
        headers = list_held ? std::max(headers, served) : served;
        needs(more);
        list_held = true;
    }
    // `more` requests beside the headers, of one whole attempt at its chain: the counted ones, and those that attempt was
    // asked for beside them. The limit is the most that one attempt needs; an attempt made again adds nothing.
    void needs(std::uint64_t more) noexcept { rest = std::max(rest, more); }
};

class JoinServers {
public:
    struct Server {
        std::set<std::uint64_t> links;    // its links past HELLO, by peer id
        bool listed = false;
        bool dialled = false;             // this node dialled one of its links
        bool member = false;              // in S
        bool done = false;                // it has its verdict: it holds nothing
        bool away = false;                // no link now
        std::uint64_t away_since_ms = 0;
        std::uint64_t not_before_ms = 0;  // the pause after an unserved end
        ServerClock clock;
    };

    // A link passed HELLO. `addr`: its server's address (empty: none known); `listed`: that address is on a list. A link
    // named again under another address is that server's alone.
    void link(std::uint64_t peer, const std::string& addr, bool listed, bool dialled, std::uint64_t now_ms) {
        const std::string key = addr.empty() ? "link " + std::to_string(peer) : addr;
        if (const auto a = addr_.find(peer); a != addr_.end() && a->second != key) unlink(peer, now_ms);
        Server& s = servers_[key];
        addr_[peer] = key;
        s.links.insert(peer);
        s.listed = s.listed || listed;
        s.dialled = s.dialled || dialled;
        told_ = true;
        if (s.away) {
            if (!s.done) s.clock.spent_ms += away_ms(s, now_ms);
            s.away = false;
        }
        if (begun_ && !closed_ && s.listed) join(s);
    }
    void unlink(std::uint64_t peer, std::uint64_t now_ms) {
        const auto a = addr_.find(peer);
        if (a == addr_.end()) return;
        const auto it = servers_.find(a->second);
        addr_.erase(a);
        if (it == servers_.end()) return;
        it->second.links.erase(peer);
        if (!it->second.links.empty()) return;
        if (!it->second.member) {
            servers_.erase(it);
            return;
        }
        it->second.away = true;
        it->second.away_since_ms = now_ms;
    }
    // Each listed address was tried once (nobody listed: true from the start).
    void set_tried(bool all) {
        tried_ = all;
        if (begun_ && tried_ && !closed_) close();
    }

    // The comparison begins; `first_requests`: a server's header requests before its chain is known.
    void begin(std::uint64_t first_requests) {
        begun_ = true;
        first_requests_ = first_requests;
        for (auto& [key, s] : servers_)
            if (s.listed) join(s);
        if (tried_) close();
    }
    // It is over: a chain was taken. S and the clocks go, the links stay.
    void end() {
        begun_ = closed_ = false;
        for (auto it = servers_.begin(); it != servers_.end();) {
            if (it->second.links.empty()) {
                it = servers_.erase(it);
                continue;
            }
            Server& s = it->second;
            s.member = s.done = false;
            s.not_before_ms = 0;
            s.clock = ServerClock{};
            ++it;
        }
    }

    bool told() const noexcept { return told_; }  // the caller names its servers
    bool begun() const noexcept { return begun_; }
    bool closed() const noexcept { return closed_; }  // S does not grow any more
    const std::map<std::string, Server>& all() const noexcept { return servers_; }
    Server* of(std::uint64_t peer) {
        const auto a = addr_.find(peer);
        return a == addr_.end() ? nullptr : &servers_.at(a->second);
    }
    const Server* of(std::uint64_t peer) const { return const_cast<JoinServers*>(this)->of(peer); }
    Server* at(const std::string& addr) {
        const auto it = servers_.find(addr);
        return it == servers_.end() ? nullptr : &it->second;
    }
    std::string addr_of(std::uint64_t peer) const {
        const auto a = addr_.find(peer);
        return a == addr_.end() ? std::string() : a->second;
    }
    // The time a server with no link has been away, on its clock.
    static std::uint64_t away_ms(const Server& s, std::uint64_t now_ms) noexcept {
        return s.away && now_ms > s.away_since_ms ? now_ms - s.away_since_ms : 0;
    }
    // The server is in S, has no verdict and has time left.
    static bool open(const Server& s, std::uint64_t timeout_s, std::uint64_t now_ms) noexcept {
        return s.member && !s.done && !s.clock.over(timeout_s, away_ms(s, now_ms));
    }
    std::size_t members() const {
        return static_cast<std::size_t>(
                std::count_if(servers_.begin(), servers_.end(), [](const auto& kv) { return kv.second.member; }));
    }
    // Those of S that this node knows only by a link they dialled.
    std::size_t incoming_only() const {
        return static_cast<std::size_t>(std::count_if(servers_.begin(), servers_.end(), [](const auto& kv) {
            return kv.second.member && !kv.second.dialled;
        }));
    }

private:
    void join(Server& s) {
        s.member = true;
        if (s.clock.headers == 0) s.clock.headers = s.clock.first = first_requests_;
    }
    void close() {
        closed_ = true;
        if (members() != 0) return;
        for (auto& [key, s] : servers_)
            if (!s.links.empty()) join(s);
    }

    std::map<std::string, Server> servers_;      // by address
    std::map<std::uint64_t, std::string> addr_;  // a link's server
    std::uint64_t first_requests_ = 0;
    bool told_ = false;
    bool tried_ = true;
    bool begun_ = false;
    bool closed_ = false;
};

}  // namespace c2pool::xmr::pathb
