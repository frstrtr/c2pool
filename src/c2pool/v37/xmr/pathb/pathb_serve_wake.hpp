// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/c2pool/v37/xmr/pathb/pathb_serve_wake.hpp
// The serve loop's rest between two passes ends when the pool's best tip moves,
// so that the next job stands on the new tip at once:
//   ServeWake::moved   told by the relay node: the best tip moved; after
//                      each hold of the node lock that moved it (PathbRelayNode
//                      ::set_on_best_moved), on the thread that held it: a
//                      relay worker, the join's worker, a miner connection's,
//                      the serve loop's own
//                      and that the template gate opened, though no tip moved
//                      (a wait is over, the store is caught up): the first
//                      job can be given
//                      told by the built-in miner: a hit waits in its queue
//                      (CpuMiner::set_on_hit), on its worker's thread. Only a
//                      pass takes a hit; as an own share it moves the best tip,
//                      and that is told in its turn
//   ServeWake::seen    the moves told so far; the loop reads it before it looks
//                      at the best tip and takes the hits
//   ServeWake::rest    the rest (serve_rest, pathb_serve_decision.hpp): ended
//                      by a move told after `seen`, also one told while the
//                      pass still ran, so that none is lost between the look
//                      and the wait; many of them end one rest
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

}  // namespace c2pool::xmr::pathb
