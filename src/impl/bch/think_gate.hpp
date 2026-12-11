// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ============================================================================
// think_gate.hpp: the BCH think-slot protocol (port of LTC #2266,
// src/impl/ltc/think_gate.hpp, itself a port of DASH #854).
//
// The BCH node runs one think()/clean cycle at a time: the compute pool has a
// single thread, the cycle holds m_tracker_mutex exclusively, and a `running`
// flag (m_think_running) is set when a cycle is dispatched and cleared by its
// IO-phase epilogue.
//
// A run_think() that found the flag set was DROPPED. The flag is still set
// after the compute thread has released the tracker lock, until the epilogue
// runs on the IO thread, so a local mint (notify_local_share -> run_think) or
// a peer batch (processing_shares_phase2 -> run_think) landing in that window
// was in the chain but never elected: no best-share change, no stratum push,
// miners kept the old prev_share_hash until some later trigger. Now a request
// that loses the race is remembered (`rethink_pending`) and the cycle that
// owns the slot posts one run_think() when it releases.
//
// clean_tracker() runs think() twice (Step 1 and, after the prune, Step 4).
// The best share it reports is the one at cycle exit against the one at cycle
// entry (clean_cycle_best_changed); comparing Step 4 with Step 1 missed every
// change Step 1 made. BCH also notifies when Step 4 replaced the best Step 1
// had elected (clean_cycle_must_notify, not in LTC).
//
// A clean_tracker() that loses the slot to a think is recorded (clean_owed)
// and the think's epilogue runs one clean when it releases (port of LTC
// #2659), so a stream of thinks cannot starve the prune.
//
// THREADING. BCH run_think() runs on the IO thread. acquire_think_slot() is
// written for any thread (see its note); acquire_clean_slot() and
// take_owed_clean() are IO thread only; release happens on the IO thread
// (the epilogues).
//
// Consensus-neutral: this decides only WHEN an election re-runs and when
// miners and peers are told. No share bytes, PPLNS weight or block-submit path.
// ============================================================================

#include <core/uint256.hpp>

#include <atomic>

namespace bch::think {

/// Take the think slot for a run_think() cycle. True: the caller owns the
/// cycle and must release it. False: a cycle is in flight and the request is
/// recorded; the owner posts one run_think() when it releases.
///
/// Any thread. The owner releases with running=false THEN pending.exchange.
/// A requester that set `pending` after that exchange, and then sees the
/// slot free, takes its request back and retries the slot; if the request
/// is already gone, whoever consumed it serves it (an owner posts a think, a
/// requester retries the slot itself). So a request is never left with no
/// cycle to serve it. All operations are sequentially consistent.
inline bool acquire_think_slot(std::atomic<bool>& running,
                               std::atomic<bool>& rethink_pending)
{
    while (running.exchange(true)) {
        rethink_pending.store(true);
        if (running.load())
            return false;                       // the owner will see it on release
        if (!rethink_pending.exchange(false))
            return false;                       // consumed: served by the consumer
    }
    return true;
}

/// Take the slot for the periodic CLEAN cycle. True: the caller owns the
/// cycle. False: a cycle is in flight and the clean is recorded in
/// `clean_owed`; the owner runs one clean when it releases
/// (take_owed_clean).
///
/// IO THREAD ONLY, together with take_owed_clean() and the clean it leads
/// to: the caller wraps this in its own re-entry flag (m_clean_running), and
/// a clean served from another thread while the loser still holds that flag
/// would be dropped. compare_exchange, not load-then-store, so a run_think()
/// on another thread cannot take the slot in between. The loop is
/// acquire_think_slot()'s; on the io thread the slot cannot be released
/// between the failed exchange and the load, so it returns at the first
/// `return false`.
inline bool acquire_clean_slot(std::atomic<bool>& running,
                               std::atomic<bool>& clean_owed)
{
    bool expected = false;
    while (!running.compare_exchange_strong(expected, true)) {
        clean_owed.store(true);
        if (running.load())
            return false;                       // the owner will see it on release
        if (!clean_owed.exchange(false))
            return false;                       // consumed by the owner's release
        expected = false;
    }
    return true;
}

/// Release the slot at the end of a cycle's IO phase. True: at least one
/// run_think() was skipped while the slot was held, so the caller must post
/// one. Any number of skipped requests collapse into one (think() is a full
/// re-election). `running` is cleared first: a request that interleaves sees
/// the slot free and takes it itself.
inline bool release_think_slot(std::atomic<bool>& running,
                               std::atomic<bool>& rethink_pending)
{
    running.store(false);
    return rethink_pending.exchange(false);
}

/// After release_think_slot(), on the io thread: true when a clean lost the
/// slot to the cycle that just released it, so the caller must run one clean.
/// Any number of lost cleans collapse into one. The caller runs it INLINE,
/// not posted: it takes the free slot ahead of every run_think() queued on
/// the io thread, and a think that finds it held is served by its release.
inline bool take_owed_clean(std::atomic<bool>& clean_owed)
{
    return clean_owed.exchange(false);
}

/// Did the CLEAN cycle move the sharechain tip? The tip at cycle entry (lock
/// taken) against the tip after the last step that set it catches a change
/// made in Step 1 or Step 4, and one a later step threw past. A null exit is
/// a node that never elected anything, not a change.
inline bool clean_cycle_best_changed(const uint256& best_at_entry,
                                     const uint256& best_at_exit)
{
    return !best_at_exit.IsNull() && best_at_exit != best_at_entry;
}

/// Must the CLEAN cycle's IO phase fire the best-share slot? Yes when the tip
/// moved (clean_cycle_best_changed), and also when Step 1 elected a best that
/// Step 4 then replaced, even with the entry best. Between the two steps that
/// best was in m_best_share_hash, so a stratum job built during the clean
/// (authorize, vardiff, keepalive, the 1 s retry) can carry it as its prev
/// share; with entry == exit nothing would push work over that job. The cost
/// is one clean push of an unchanged best in that cycle. `best_after_step1`
/// is the best after Step 1: the entry best when Step 1 elected nothing. A
/// null one is no intermediate best. BCH only: LTC #2266 has the two-argument
/// compare alone, kept above unchanged.
inline bool clean_cycle_must_notify(const uint256& best_at_entry,
                                    const uint256& best_after_step1,
                                    const uint256& best_at_exit)
{
    if (clean_cycle_best_changed(best_at_entry, best_at_exit))
        return true;
    return !best_after_step1.IsNull() && !best_at_exit.IsNull()
        && best_after_step1 != best_at_exit;
}

} // namespace bch::think
