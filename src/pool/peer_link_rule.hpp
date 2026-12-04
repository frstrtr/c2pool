#pragma once

// One link per peer node.
//
// keep(): a handshake whose nonce already has a link keeps exactly one of the
// two links, and both ends pick the same one.
//   * python p2pool peer (version.services == 0): keep the old link, as
//     p2pool p2p.py handle_version does ("Detected duplicate connection").
//   * c2pool peer with this rule (services bit 1): links in opposite
//     directions -> the link dialed by the lower nonce; links in the same
//     direction -> the new link (the dialer only redials a node it no longer
//     holds).
//   * c2pool peer without this rule (services bit 0 only): the new link.
//
// LinkRecords: which addresses are not dialed.
//   * an address recorded against a nonce that has a live link (a completed
//     outbound handshake, a refused duplicate, an addrme, an early end next
//     to the one inbound link from the same IP). A link dialed as a HOST:PORT
//     name records both the name and the endpoint;
//   * an address held after a python link ended unanswered on our side
//     (python keeps its end until its own 100 s timeout);
//   * an address backed off after dials that ended before the peer's version.
// Every map is capped; the oldest entry goes first.

#include <core/log.hpp>
#include <core/netaddress.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <functional>
#include <iomanip>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace pool::link
{

constexpr uint64_t SERVICE_C2POOL    = 1;   // c2pool builds send this bit
constexpr uint64_t SERVICE_LINK_RULE = 2;   // this rule
constexpr uint64_t OUR_SERVICES      = SERVICE_C2POOL | SERVICE_LINK_RULE;

// A HOST:PORT name we dialed that turned out to be this node is banned at
// least this long: python's first self-connection ban (3600 s x banscore^2).
constexpr std::chrono::seconds SELF_NAME_BAN{3600};

enum class PeerKind { python, c2pool_legacy, c2pool };

inline PeerKind peer_kind(uint64_t services)
{
    if (services & SERVICE_LINK_RULE)
        return PeerKind::c2pool;
    if (services & SERVICE_C2POOL)
        return PeerKind::c2pool_legacy;
    return PeerKind::python;
}

inline const char* kind_name(PeerKind kind)
{
    switch (kind) {
    case PeerKind::python:        return "python";
    case PeerKind::c2pool_legacy: return "c2pool-legacy";
    case PeerKind::c2pool:        return "c2pool";
    }
    return "?";
}

enum class Keep { old_link, new_link };

// old_outbound / new_outbound: whether each link was dialed by us.
inline Keep keep(bool old_outbound, bool new_outbound,
                 uint64_t our_nonce, uint64_t peer_nonce, PeerKind kind)
{
    switch (kind) {
    case PeerKind::python:
        return Keep::old_link;
    case PeerKind::c2pool_legacy:
        return Keep::new_link;
    case PeerKind::c2pool:
        if (old_outbound == new_outbound)
            return Keep::new_link;
        {
            // The link dialed by the lower nonce stays.
            const bool keep_our_outbound = our_nonce < peer_nonce;
            return new_outbound == keep_our_outbound ? Keep::new_link : Keep::old_link;
        }
    }
    return Keep::old_link;
}

// Error texts of a link that ended without an answer from the peer: the
// kernel's retransmission / user timeout, seen by a read (parse_net_error) or
// by a write in flight (core::write_error_text), or our own peer timeout.
// Both timeout texts are fixed, not ec.message(), so they match on every
// platform.
constexpr const char* TIMED_OUT_TEXT       = "Connection timed out";
constexpr const char* WRITE_TIMED_OUT_TEXT = "Socket::write error: Connection timed out";
constexpr const char* PEER_TIMEOUT_TEXT    = "peer timeout!";

inline bool ended_unanswered(const std::string& err)
{
    return err == TIMED_OUT_TEXT || err == WRITE_TIMED_OUT_TEXT || err == PEER_TIMEOUT_TEXT;
}

class LinkRecords
{
public:
    static constexpr std::size_t MAX_RECORDS   = 512;
    static constexpr std::size_t MAX_BACKOFFS  = 512;
    static constexpr std::size_t MAX_DUP_NONCES = 256;
    static constexpr time_t      PYTHON_HOLD   = 110;   // p2p.py _timeout 100 s + margin
    static constexpr time_t      BACKOFF_FIRST = 30;
    static constexpr time_t      BACKOFF_MAX   = 1800;
    static constexpr time_t      BACKOFF_MAX_PINNED = 120;   // bootstrap / addnode / operator peers

    // A is the address of node `nonce`.
    void record(const NetService& a, uint64_t nonce)
    {
        auto it = m_records.find(a);
        if (it != m_records.end()) {
            if (it->second.nonce != nonce)
                it->second.hold_until = 0;
            it->second.nonce = nonce;
            it->second.seq = ++m_seq;
            return;
        }
        if (m_records.size() >= MAX_RECORDS)
            evict_oldest(m_records);
        m_records.emplace(a, Record{nonce, 0, ++m_seq});
    }

    // The addresses of `nonce` stay undialed until `until` even without a live link.
    void hold(uint64_t nonce, time_t until)
    {
        for (auto& [a, r] : m_records)
            if (r.nonce == nonce && r.hold_until < until)
                r.hold_until = until;
    }

    // The last live link of `nonce` closed: its records go, except held ones,
    // and so do the backoffs of all its addresses (their early ends were this
    // node refusing a duplicate, which no longer applies).
    void forget(uint64_t nonce, time_t now)
    {
        for (auto it = m_records.begin(); it != m_records.end(); ) {
            if (it->second.nonce != nonce) {
                ++it;
                continue;
            }
            m_backoffs.erase(it->first);
            if (it->second.hold_until <= now)
                it = m_records.erase(it);
            else
                ++it;
        }
        m_duplicates.erase(nonce);
    }

    // A handshake with `nonce` completed (either direction): the backoffs of
    // its addresses go.
    void clear_backoffs(uint64_t nonce)
    {
        for (const auto& [a, r] : m_records)
            if (r.nonce == nonce)
                m_backoffs.erase(a);
    }

    // Bootstrap and --sharechain-addnode addresses back off to BACKOFF_MAX_PINNED at most.
    void pin(const std::vector<NetService>& addrs)
    {
        m_pinned.insert(addrs.begin(), addrs.end());
    }

    // So does an address the operator dialed by hand (admin dial).
    void pin(const NetService& a) { m_pinned.insert(a); }

    // And an operator's peer as the node sees it at the time (its whitelist).
    void cap_operator_peers(std::function<bool(const NetService&)> is_operator_peer)
    {
        m_operator_peer = std::move(is_operator_peer);
    }

    // A dial to A is a known duplicate.
    template <typename NonceLive>
    bool held(const NetService& a, time_t now, NonceLive&& nonce_live) const
    {
        auto it = m_records.find(a);
        if (it == m_records.end())
            return false;
        return it->second.hold_until > now || nonce_live(it->second.nonce);
    }

    // A dial to A ended before the peer's version arrived.
    void early_end(const NetService& a, time_t now)
    {
        auto it = m_backoffs.find(a);
        if (it == m_backoffs.end()) {
            if (m_backoffs.size() >= MAX_BACKOFFS)
                evict_oldest(m_backoffs);
            it = m_backoffs.emplace(a, Backoff{0, 0, 0}).first;
        }
        auto& b = it->second;
        const bool pinned = m_pinned.contains(a) || (m_operator_peer && m_operator_peer(a));
        const time_t cap = pinned ? BACKOFF_MAX_PINNED : BACKOFF_MAX;
        b.step = b.step == 0 ? BACKOFF_FIRST : std::min<time_t>(b.step * 2, cap);
        b.until = now + b.step;
        b.seq = ++m_seq;
    }

    void handshake_ok(const NetService& a) { m_backoffs.erase(a); }

    bool backed_off(const NetService& a, time_t now) const
    {
        auto it = m_backoffs.find(a);
        return it != m_backoffs.end() && it->second.until > now;
    }

    // A duplicate link from `nonce`. True for the first one of a nonce (logged
    // at INFO); the rest are counted and logged at DEBUG.
    bool note_duplicate(uint64_t nonce)
    {
        ++m_duplicates_total;
        auto it = m_duplicates.find(nonce);
        if (it != m_duplicates.end()) {
            ++it->second.count;
            return false;
        }
        if (m_duplicates.size() >= MAX_DUP_NONCES)
            evict_oldest(m_duplicates);
        m_duplicates.emplace(nonce, Duplicates{1, ++m_seq});
        return true;
    }

    uint64_t duplicates_total() const { return m_duplicates_total; }
    std::size_t record_count() const { return m_records.size(); }
    std::size_t backoff_count() const { return m_backoffs.size(); }
    std::size_t duplicate_nonce_count() const { return m_duplicates.size(); }

private:
    struct Record   { uint64_t nonce; time_t hold_until; uint64_t seq; };
    struct Backoff  { time_t until; time_t step; uint64_t seq; };
    struct Duplicates { uint64_t count; uint64_t seq; };

    template <typename Map>
    static void evict_oldest(Map& m)
    {
        auto oldest = m.begin();
        for (auto it = m.begin(); it != m.end(); ++it)
            if (it->second.seq < oldest->second.seq)
                oldest = it;
        if (oldest != m.end())
            m.erase(oldest);
    }

    std::map<NetService, Record>  m_records;
    std::map<NetService, Backoff> m_backoffs;
    std::map<uint64_t, Duplicates>  m_duplicates;
    std::set<NetService>            m_pinned;      // config and admin dials, not capped
    std::function<bool(const NetService&)> m_operator_peer;
    uint64_t m_seq = 0;
    uint64_t m_duplicates_total = 0;
};

inline std::string nonce_hex(uint64_t nonce)
{
    std::ostringstream o;
    o << std::hex << std::setw(16) << std::setfill('0') << nonce;
    return o.str();
}

// ---------------------------------------------------------------------------
// Node glue, shared by every coin's NodeImpl. `peers` is the node's
// nonce -> peer map, `outbound` the set of addresses it dialed.

// The link's endpoint and, for a name dial, its name, both as node `nonce`.
template <typename PeerPtr>
void record_link(LinkRecords& rec, const PeerPtr& p, uint64_t nonce)
{
    rec.record(p->addr(), nonce);
    if (const NetService d = p->dialed(); d != p->addr())
        rec.record(d, nonce);
}

// addrme on a link. For a node that advertises itself by addrme, the link's
// first one is its own listen port: p2pool sends it as the handshake completes
// (p2p.py sendAdvertisement, run at once by run_repeatedly), c2pool from
// handle_version. A later one may be a relay: a node forwards a loopback
// peer's addrme as an addrme to a random peer (p2p.py:296-298), and that port
// belongs to another node. A p2pool node that advertises by addrs
// (--external-ip) or not at all sends no addrme of its own, so its first one
// can be such a relay.
template <typename PeerPtr>
void on_addrme(LinkRecords& rec, const PeerPtr& peer, uint16_t port)
{
    if (!peer->m_other_version.has_value() || peer->m_advertised)
        return;
    peer->m_advertised = true;
    rec.record(NetService{peer->addr().address(), port}, peer->m_nonce);
}

// handle_version, before the new peer is entered under `peer_nonce`.
// Returns true when the new link is refused (the caller returns nullopt and
// the bridge closes it). When the old link loses, it is erased from `peers`
// and closed through close_link.
template <typename Peers, typename Outbound, typename PeerPtr, typename CloseFn>
bool refuse_duplicate(LinkRecords& rec, Peers& peers, const Outbound& outbound,
                      const PeerPtr& new_peer, uint64_t our_nonce, uint64_t peer_nonce,
                      uint64_t peer_services, CloseFn&& close_link)
{
    const NetService new_addr = new_peer->addr();
    auto dup = peers.find(peer_nonce);
    if (dup == peers.end())
        return false;
    if (!dup->second || dup->second->addr() == new_addr) {
        peers.erase(dup);   // a stale entry for this very socket
        return false;
    }
    const NetService old_addr = dup->second->addr();
    const bool old_out = outbound.contains(old_addr);
    const bool new_out = outbound.contains(new_addr);
    const PeerKind kind = peer_kind(peer_services);
    const Keep verdict = keep(old_out, new_out, our_nonce, peer_nonce, kind);
    const bool first = rec.note_duplicate(peer_nonce);
    if (verdict == Keep::old_link) {
        if (new_out)
            record_link(rec, new_peer, peer_nonce);
        if (first)
            LOG_INFO << "[Pool] Duplicate link to peer " << nonce_hex(peer_nonce) << " (" << kind_name(kind)
                     << "): keeping " << old_addr.to_string() << ", refusing " << new_addr.to_string()
                     << " (later duplicates of this peer at debug level)";
        else
            LOG_DEBUG_POOL << "[Pool] Duplicate link to peer " << nonce_hex(peer_nonce) << ": keeping "
                           << old_addr.to_string() << ", refusing " << new_addr.to_string();
        return true;
    }
    if (first)
        LOG_INFO << "[Pool] Duplicate link to peer " << nonce_hex(peer_nonce) << " (" << kind_name(kind)
                 << "): keeping " << new_addr.to_string() << ", closing " << old_addr.to_string()
                 << " (later duplicates of this peer at debug level)";
    else
        LOG_DEBUG_POOL << "[Pool] Duplicate link to peer " << nonce_hex(peer_nonce) << ": keeping "
                       << new_addr.to_string() << ", closing " << old_addr.to_string();
    if (old_out)
        record_link(rec, dup->second, peer_nonce);
    peers.erase(dup);
    close_link(old_addr);
    return false;
}

// handle_version, after the new peer is entered: the node's addresses lose
// their backoffs; a completed outbound handshake also records the dialed
// address.
template <typename Outbound, typename PeerPtr>
void on_handshake(LinkRecords& rec, const Outbound& outbound, const PeerPtr& peer, uint64_t peer_nonce)
{
    rec.clear_backoffs(peer_nonce);
    if (!outbound.contains(peer->addr()))
        return;
    record_link(rec, peer, peer_nonce);
    rec.handshake_ok(peer->addr());
    rec.handshake_ok(peer->dialed());
}

// handle_version's self path (our own nonce came back): a name we dialed that
// resolves to this node is banned with its host, for at least SELF_NAME_BAN.
// Never on 127.0.0.1, which p2pool (p2p.py:113) and ban_self_connection never ban.
template <typename Node, typename PeerPtr>
void ban_self_name(Node& node, const PeerPtr& peer)
{
    if (peer->addr().address() == "127.0.0.1")
        return;
    node.ban_name_with(peer->dialed(), peer->addr(), SELF_NAME_BAN);
}

// The node's nonce for the live link at `addr`, if it completed a handshake.
template <typename Peers>
std::optional<uint64_t> nonce_at(const Peers& peers, const NetService& addr)
{
    for (const auto& [n, p] : peers)
        if (p && p->addr() == addr)
            return n;
    return std::nullopt;
}

// connected(), for our dial: true when it landed on an endpoint that already
// has a link (a HOST:PORT name that resolves to a node we hold by IP). Links
// are keyed by endpoint, so registering the new socket would put it in the
// live link's slot, and the end of either socket would then close both. The
// caller closes the new socket instead; the name is recorded against the live
// link's node, so it is not dialed while that node is linked.
template <typename Connections, typename Peers>
bool landed_on_live_link(LinkRecords& rec, const Connections& connections, const Peers& peers,
                         const NetService& addr, const NetService& dialed)
{
    if (!connections.contains(addr))
        return false;
    if (const auto n = nonce_at(peers, addr); n && dialed != addr)
        rec.record(dialed, *n);
    return true;
}

// error(), before the node's own cleanup of `addr`. The link's peer is found
// in `connections` (address -> peer), else in `peers` by address.
template <typename Connections, typename Peers, typename Outbound>
void on_link_error(LinkRecords& rec, const Connections& connections, const Peers& peers,
                   const Outbound& outbound, const NetService& addr, const std::string& err, time_t now)
{
    typename Peers::mapped_type peer{};
    if (auto c = connections.find(addr); c != connections.end())
        peer = c->second;
    else
        for (const auto& [n, p] : peers)
            if (p && p->addr() == addr) {
                peer = p;
                break;
            }
    if (!peer)
        return;
    const bool was_out = outbound.contains(addr);
    if (!peer->m_other_version.has_value()) {
        if (!was_out)
            return;
        // Our dial ended before the peer's version: back off, and if exactly
        // one live inbound link from the same IP exists, this address is that
        // node (with two, it could be either).
        rec.early_end(addr, now);
        if (const NetService d = peer->dialed(); d != addr)
            rec.early_end(d, now);
        std::optional<uint64_t> inbound_nonce;
        int inbound_links = 0;
        for (const auto& [n, p] : peers)
            if (p && p->addr().address() == addr.address() && !outbound.contains(p->addr())) {
                ++inbound_links;
                inbound_nonce = n;
            }
        if (inbound_links == 1)
            record_link(rec, peer, *inbound_nonce);
        return;
    }
    if (!ended_unanswered(err) || peer_kind(peer->m_other_services) != PeerKind::python)
        return;
    // Python keeps its end of this link until its own timeout: its addresses
    // are not dialed until then.
    if (auto n = nonce_at(peers, addr)) {
        if (was_out)
            record_link(rec, peer, *n);
        rec.hold(*n, now + LinkRecords::PYTHON_HOLD);
    }
}

// error() and close_connection(), after the node's cleanup: a nonce without a
// live link drops its unheld records.
template <typename Peers>
void after_link_removed(LinkRecords& rec, const Peers& peers, std::optional<uint64_t> nonce, time_t now)
{
    if (nonce && !peers.contains(*nonce))
        rec.forget(*nonce, now);
}

// The dial loop: a dial to `a` is a known duplicate or backed off.
template <typename Peers>
bool dial_held(const LinkRecords& rec, const Peers& peers, const NetService& a, time_t now)
{
    return rec.backed_off(a, now)
        || rec.held(a, now, [&](uint64_t n) { return peers.contains(n); });
}

} // namespace pool::link
