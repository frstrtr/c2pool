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
//  - Self is one origin: every share whose peer_addr has port 0, i.e. every
//    share that did not arrive from a peer. That covers shares minted here
//    (NetService{} or 0.0.0.0:0) and shares restored from LevelDB at startup,
//    which node.cpp loads with NetService{"database", 0}. A share received from
//    a peer carries that connection's remote endpoint, whose port is never 0.
//  - Each other origin is one peer IP address. The port is not part of the key,
//    so a peer that reconnects from a new port counts once.
//  - Only YES-votes count, the same set the 95% gate counts (desired_version >=
//    the target): a peer on the chain that votes for something else is not an
//    origin of the supermajority.
//
// What it allows: a crossing between two operators still activates (each sees
// its own YES-votes plus the other's relayed ones = 2 origins). A pool that is
// one node never activates on its own; it keeps minting the V35 baseline, which
// every peer accepts. After a restart, restored shares count as self, so a node
// alone on its chain still sees one origin. peer_addr is reception metadata,
// not part of any share's hash, so the guard can only delay this node's own
// switch to minting V36; it changes no share's validity or work.
//
// Scope (as on LTC and DASH): origins are counted by reception IP address. The
// rule raises the minimum from 1 origin to 2; it is not an identity check.

#include <core/netaddress.hpp>

#include <set>
#include <string>

namespace dgb
{

inline constexpr int MIN_DISTINCT_ORIGINS = 2;

// Port 0 = not received from a peer (minted here, or restored from LevelDB).
inline bool is_self_origin(const NetService& peer_addr)
{
    return peer_addr.port() == 0;
}

// Distinct origins of the YES-votes in a window: self once, plus each distinct
// peer IP address. The caller adds the peer_addr of every share it counts as a
// YES-vote, over the same shares the vote percentage reads.
class YesVoteOrigins
{
public:
    void add(const NetService& peer_addr)
    {
        if (is_self_origin(peer_addr))
            self_ = true;
        else
            peer_ips_.insert(peer_addr.address());
    }

    int count() const
    {
        return static_cast<int>(peer_ips_.size()) + (self_ ? 1 : 0);
    }

private:
    bool self_ = false;
    std::set<std::string> peer_ips_;
};

} // namespace dgb
