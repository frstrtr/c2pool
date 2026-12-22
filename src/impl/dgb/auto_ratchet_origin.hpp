// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Distinct-origin precondition for the DGB AutoRatchet (#920; the DASH rule of
// #2052, itself a port of the LTC guard #930 / #1362).
//
// A 95% YES-vote window is necessary but not sufficient for VOTING ->
// ACTIVATED: the YES-votes in the window must come from at least
// MIN_DISTINCT_ORIGINS distinct origins. Without it a DGB node that is alone on
// its sharechain (a fresh chain, a testnet, a partitioned segment, a node whose
// peers all dropped) is 100% of its own window: with --v36-ratchet it votes 36,
// reaches 95% of itself, activates, and starts minting V36 shares that every V35
// peer refuses.
//
// Origins:
//  - Self is one origin: every share minted here, i.e. whose peer_addr has
//    port 0 (NetService{} or 0.0.0.0:0) and is not the restored marker below.
//    A share received from a peer carries that connection's remote endpoint,
//    whose port is never 0.
//  - A share restored from LevelDB at startup adds no origin, neither self nor
//    a peer. node.cpp loads it with restored_share_origin() (port 0, address
//    "database"). DGB stores only the shares it received from a peer
//    (node.cpp processing_shares), never one it minted, so every restored
//    share arrived from another node; the address it arrived from was not
//    stored. Counted as self, they would be an origin that nothing in this
//    run has shown: after a restart, a node whose window holds YES-votes from
//    one peer only would count 2 origins (the restored shares as self, plus
//    that peer's new shares) and activate, where before the restart the same
//    window held it in VOTING. The restored shares still count in the 95%
//    vote.
//  - Each other origin is one peer IP address. The port is not part of the key,
//    so a peer that reconnects from a new port counts once. The key is the
//    address string the connection's endpoint gives: an IPv6 peer is an
//    origin; one host seen over IPv4 and over IPv6 is two origins (two
//    addresses); an IPv4 peer that reaches the dual-stack listener as an
//    IPv4-mapped IPv6 address is keyed by its IPv4 address (NetAddress).
//  - Only YES-votes count, the same set the 95% gate counts (desired_version >=
//    the target): a peer on the chain that votes for something else is not an
//    origin of the supermajority. A vote above the target (37 while the target
//    is 36) is a YES-vote, and its sender an origin.
//  - A peer origin counts only for a share stamped at or after live_since:
//    this process's start plus SHARE_TIMESTAMP_LEAD_S, the most a share's
//    timestamp may run ahead of the clock (share_check.hpp:1784). DGB stores
//    only the shares it received (node.cpp processing_shares), not the ones it
//    minted, so after a restart this node's own earlier shares come back from
//    a peer and carry that peer's address. Without this rule a lone node with
//    one peer would count its own re-downloaded YES-votes as a second origin.
//    A share minted before the start, by anyone, is stamped before live_since
//    and adds no peer origin; the peer's shares after that do. Self counts
//    whatever the timestamp. If the wall clock is set forward after the start,
//    live_since follows it (advance_live_since).
//
// What it allows: a crossing between two operators still activates (each sees
// its own YES-votes plus the other's relayed ones = 2 origins). After a
// restart the restored shares add no origin: self returns as soon as this node
// mints a fresh YES share, which counts whatever its timestamp, and the other
// node once its shares are stamped past live_since (about 10 minutes). A pool
// that is one node never activates on its own; it keeps minting the V35
// baseline, which every peer accepts. peer_addr is reception metadata, not
// part of any share's hash, so the rule can only delay this node's own switch
// to minting V36; it changes no share's validity or work.
//
// Scope (as on LTC and DASH): origins are counted by reception IP address. The
// rule raises the minimum from 1 origin to 2; it is not an identity check.

#include <core/netaddress.hpp>

#include <cstdint>
#include <set>
#include <string>

namespace dgb
{

inline constexpr int MIN_DISTINCT_ORIGINS = 2;

// The most a share's timestamp may run ahead of the receiving node's clock
// (share_check.hpp:1784). A node's own shares inherit a peer's lead through the
// prev+1 clip, so a share minted before a restart can be stamped up to this
// many seconds after it.
inline constexpr int64_t SHARE_TIMESTAMP_LEAD_S = 600;

// live_since, kept monotone against a wall clock that is stepped forward after
// the start (a host without a battery clock that boots behind and is set by
// NTP later): the start as the wall clock now dates it (wall_now minus the
// steady time elapsed since the start) plus the lead, or `current` when that
// is later. It only moves later, so it can only delay an activation.
inline int64_t advance_live_since(int64_t current, int64_t wall_now, int64_t steady_elapsed_s)
{
    const int64_t dated = wall_now - steady_elapsed_s + SHARE_TIMESTAMP_LEAD_S;
    return dated > current ? dated : current;
}

// The one marker of a share restored from LevelDB at startup: node.cpp
// (load_persisted_shares) passes it to load_share as the share's peer_addr,
// and the origin rule compares against it, so both read the same value.
inline NetService restored_share_origin()
{
    return NetService{"database", 0};
}

inline bool is_restored_origin(const NetService& peer_addr)
{
    return peer_addr == restored_share_origin();
}

// Minted here: port 0 (not received from a peer) and not restored.
inline bool is_self_origin(const NetService& peer_addr)
{
    return peer_addr.port() == 0 && !is_restored_origin(peer_addr);
}

// Distinct origins of the YES-votes in a window: self once, plus each distinct
// peer IP address among the shares stamped at or after live_since. A restored
// share adds none. The caller adds the peer_addr and m_timestamp of every
// share it counts as a YES-vote, over the same shares the vote percentage
// reads.
class YesVoteOrigins
{
public:
    explicit YesVoteOrigins(int64_t live_since) : live_since_(live_since) {}

    void add(const NetService& peer_addr, int64_t share_timestamp)
    {
        if (is_restored_origin(peer_addr))
            return;
        if (is_self_origin(peer_addr))
            self_ = true;
        else if (share_timestamp >= live_since_)
            peer_ips_.insert(peer_addr.address());
    }

    int count() const
    {
        return static_cast<int>(peer_ips_.size()) + (self_ ? 1 : 0);
    }

private:
    int64_t live_since_;
    bool self_ = false;
    std::set<std::string> peer_ips_;
};

} // namespace dgb
