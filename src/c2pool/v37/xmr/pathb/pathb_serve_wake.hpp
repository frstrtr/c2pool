// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/c2pool/v37/xmr/pathb/pathb_serve_wake.hpp
// The serve loop's rest between two passes ends when the pool's best tip or the
// Monero tip moves, so that the next job stands on the new tip at once:
//   ServeWake::moved   told by the relay node: the best tip moved; after
//                      each hold of the node lock that moved it (PathbRelayNode
//                      ::set_on_best_moved), on the thread that held it: a
//                      relay worker, the join's worker, a miner connection's,
//                      the serve loop's own
//                      and that the template gate opened, though no tip moved
//                      (a wait is over, the store is caught up): the first
//                      job can be given
//                      and that the bins a template's window waited for are
//                      whole, though no tip moved
//                      told by the built-in miner: a hit waits in its queue
//                      (CpuMiner::set_on_hit), on its worker's thread. Only a
//                      pass takes a hit; as an own share it moves the best tip,
//                      and that is told in its turn
//                      told by the Monero follower: a new Monero block is its
//                      tip (tell_new_blocks), on the thread that connected it
//   ServeWake::seen    the moves told so far; the loop reads it before it
//                      drains the follower's events (seen_then_drain), looks at
//                      the best tip and takes the hits
//   ServeWake::rest    the rest (serve_rest, pathb_serve_decision.hpp): ended
//                      by a move told after `seen`, also one told while the
//                      pass still ran, so that none is lost between the look
//                      and the wait; many of them end one rest
//   tell_new_blocks    puts the follower's part of `moved` on its index
//   seen_then_drain    the two first steps of a pass, in the order that loses
//                      no block
// A node's own policy: it decides when the loop looks again, never what a pass
// does, and no frame, digest or verdict reads it.
//
// Its lock is held for a count and nothing is called under it: moved() may be
// called under any lock of the caller's.
//
// Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <thread>

#include "c2pool/v37/xmr/pathb/pathb_serve_decision.hpp"
#include "impl/xmr/native/contracts/chain_index.hpp"

namespace c2pool::xmr::pathb {

class ServeWake {
public:
    std::uint64_t seen() const {
        std::lock_guard<std::mutex> lk(m_);
        return moves_;
    }
    void moved() {
        {
            std::lock_guard<std::mutex> lk(m_);
            ++moves_;
        }
        cv_.notify_all();
    }
    // `looked`: what seen() was before the pass looked at the best tip. True: a move told since ended it.
    bool rest(const ServeRest& r, std::uint64_t looked) {
        std::this_thread::sleep_for(std::chrono::milliseconds(r.least_ms));
        if (r.most_ms <= r.least_ms) return false;
        std::unique_lock<std::mutex> lk(m_);
        return cv_.wait_for(lk, std::chrono::milliseconds(r.most_ms - r.least_ms), [&] { return moves_ != looked; });
    }

private:
    mutable std::mutex m_;
    std::condition_variable cv_;
    std::uint64_t moves_ = 0;
};

// A new Monero block ends the rest: one more sink on the follower's index. What is told is a connected block that is the
// index's tip while the index is synced. So a batch of blocks, or a switch to another branch, is told once, for its last
// block, and the blocks of a catch-up are not told: before it is synced the follower gives no work, and a pass would find
// none and rest in full. Not told either: the tip that goes back with no new block, and a follower that becomes synced
// without one; the next pass sees both.
// Called after the node has put its own sinks there: they run in the order they were put, so the output set and the pool of
// transactions stand on the block before the rest ends. The sink runs on the thread that connected the block (the verify
// thread, a relay worker's, a miner connection's), with no lock of the index held. It is never taken off, so `wake` must
// outlive whatever can still connect a block.
inline void tell_new_blocks(::c2pool::xmr::native::IChainView& index, ServeWake& wake) {
    index.subscribe_txs([view = &index, w = &wake](const ::c2pool::xmr::native::BlockTxEvent& e) {
        if (e.kind != ::c2pool::xmr::native::BlockTxEvent::Kind::Connected) return;
        const auto tip = view->tip();
        if (!tip || tip->id != e.block_id) return;
        if (!view->sync_state().synced) return;
        w->moved();
    });
}

// A pass begins so: the moves told so far are read, and then `drain` takes the follower's events. An event is queued before
// its block is told, so a block told before the reading is drained by this pass, and one told after it ends this pass's
// rest (`rest` with what this returns): none waits for a whole rest. One that comes between the two is drained and ends the
// rest as well: one pass more.
template <class Drain>
std::uint64_t seen_then_drain(const ServeWake& wake, Drain&& drain) {
    const std::uint64_t looked = wake.seen();
    drain();
    return looked;
}

}  // namespace c2pool::xmr::pathb
