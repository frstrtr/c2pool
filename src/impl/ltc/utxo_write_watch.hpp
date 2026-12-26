// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ============================================================================
// utxo_write_watch.hpp — how long the c2pool-ltc watchdog lets the io thread
// stay silent.
//
// The io thread writes the embedded LTC UTXO store (its LevelDB) in
// main_ltc.cpp at these sites (UtxoWriteSite):
//   block      a block connected as it arrives: connect, undo record, flush,
//              undo pruning
//   drain      the same four steps for each block of the in-order drain
//   rewind     the walk back to the best chain: disconnects, flush, undo removal
//   wipe       the re-anchor wipe, with two callers: the rewind that cannot
//              finish, and the Bootstrap armed again (cold start timer)
//   raw block  the explorer's copy of a block and its pruning (same LevelDB)
// and the small DOGE UTXO set (the accrual lane, its own LevelDB) at:
//   doge block      a DOGE block fed to the lane: connect, flush, the in-order
//                   drain, the walk back on a parent mismatch, and the
//                   explorer's copies made in the lane's connected() hook
//   doge tip        a DOGE tip change: on a reorg, the walk back to the best
//                   chain (disconnects, flush, wipe)
//   doge startup    the same walk back once at start (a reorg whose tip was
//                   stored but whose walk back never ran)
//   doge raw block  the explorer's copy of a DOGE block and its pruning, made
//                   in the block handler after the lane
// The full DOGE set's lane runs on its own thread and is not marked.
// Each write runs inside a UtxoWriteScope. A scope covers the whole call:
// the disk I/O, the in-memory work and the cache lock it takes. The mark
// adds up the time spent in marked writes; the io pulse records that total
// each time it fires, after it stores its own time, and once when the pulse
// time is first set. The watchdog reads the mark (UtxoWriteSnapshot) before
// the pulse time.
//
// The external watchdog checks every 10 s, with
//   silence = time since the io pulse fired
//   written = time in marked writes since then (a running write included)
//   outside = silence - written
// and acts:
//   silence <= kFreezeSec (30 s)                         nothing
//   silence >  kUtxoWriteCapSec (300 s)                  abort (core dump)
//   written > 0 and outside <= kFreezeSec                wait; one stall line
//   otherwise                                            abort (core dump)
// ============================================================================

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <string>

namespace ltc {

// Seconds of io silence outside UTXO writes that abort the process.
inline constexpr int64_t kFreezeSec = 30;
// Seconds of io silence that abort the process whatever it was spent on.
inline constexpr int64_t kUtxoWriteCapSec = 300;

// The clock of the io pulse, in ms.
using WatchClock = int64_t (*)();

enum class UtxoWriteSite : int {
    None = 0, Block = 1, Drain = 2, Rewind = 3, Wipe = 4, RawBlock = 5,
    DogeBlock = 6, DogeTip = 7, DogeStartup = 8, DogeRawBlock = 9
};

inline const char* utxo_write_site_name(UtxoWriteSite s)
{
    switch (s) {
    case UtxoWriteSite::Block:        return "block";
    case UtxoWriteSite::Drain:        return "drain";
    case UtxoWriteSite::Rewind:       return "rewind";
    case UtxoWriteSite::Wipe:         return "wipe";
    case UtxoWriteSite::RawBlock:     return "raw block";
    case UtxoWriteSite::DogeBlock:    return "doge block";
    case UtxoWriteSite::DogeTip:      return "doge tip";
    case UtxoWriteSite::DogeStartup:  return "doge startup";
    case UtxoWriteSite::DogeRawBlock: return "doge raw block";
    default:                          return "none";
    }
}

// Written by the io thread only, read by the watchdog thread.
class UtxoWriteMark
{
public:
    void enter(int64_t at_ms, UtxoWriteSite site, uint32_t height)
    {
        m_site.store(static_cast<int>(site), std::memory_order_relaxed);
        m_height.store(height, std::memory_order_relaxed);
        m_since_ms.store(at_ms > 0 ? at_ms : 1, std::memory_order_seq_cst);
    }
    // The total grows before the mark clears: a check that reads both while
    // a write ends counts that write at most twice, never zero times.
    void leave(int64_t at_ms)
    {
        const int64_t since = m_since_ms.load(std::memory_order_relaxed);
        if (since != 0 && at_ms > since)
            m_written_ms.store(m_written_ms.load(std::memory_order_relaxed) + (at_ms - since),
                               std::memory_order_seq_cst);
        m_since_ms.store(0, std::memory_order_seq_cst);
    }
    // Called on the io thread when no write runs: by the io pulse handler,
    // and once where the pulse time is first set.
    void note_pulse()
    {
        m_written_at_pulse_ms.store(m_written_ms.load(std::memory_order_relaxed),
                                    std::memory_order_seq_cst);
    }

    // Start of the running write; 0 when none runs.
    int64_t since_ms() const { return m_since_ms.load(std::memory_order_seq_cst); }
    // Time in marked writes since the process started (finished writes).
    int64_t written_ms() const { return m_written_ms.load(std::memory_order_seq_cst); }
    // written_ms() when the io pulse last fired.
    int64_t written_at_pulse_ms() const { return m_written_at_pulse_ms.load(std::memory_order_seq_cst); }
    // The running write's site and height, or the last write's.
    UtxoWriteSite site() const
    {
        return static_cast<UtxoWriteSite>(m_site.load(std::memory_order_relaxed));
    }
    uint32_t height() const { return m_height.load(std::memory_order_relaxed); }

    // All fields read together: the running write is the same before and after.
    struct Snapshot
    {
        int64_t since_ms{0};
        int64_t written_ms{0};
        int64_t written_at_pulse_ms{0};
        UtxoWriteSite site{UtxoWriteSite::None};
        uint32_t height{0};
    };
    Snapshot snapshot() const
    {
        Snapshot r;
        for (int tries = 0; tries < 8; ++tries) {
            r.since_ms = since_ms();
            r.written_ms = written_ms();
            r.written_at_pulse_ms = written_at_pulse_ms();
            r.site = site();
            r.height = height();
            if (since_ms() == r.since_ms)
                break;
        }
        return r;
    }

private:
    std::atomic<int64_t> m_since_ms{0};
    std::atomic<int64_t> m_written_ms{0};
    std::atomic<int64_t> m_written_at_pulse_ms{0};
    std::atomic<int> m_site{0};
    std::atomic<uint32_t> m_height{0};
};

using UtxoWriteSnapshot = UtxoWriteMark::Snapshot;

// Marks one UTXO write for the life of the scope. A scope opened while a
// write is marked leaves the mark to the outer scope.
class UtxoWriteScope
{
public:
    UtxoWriteScope(UtxoWriteMark& mark, WatchClock clock, UtxoWriteSite site, uint32_t height)
        : m_mark(mark), m_clock(clock), m_owner(mark.since_ms() == 0)
    {
        if (m_owner)
            m_mark.enter(m_clock(), site, height);
    }
    ~UtxoWriteScope()
    {
        if (m_owner)
            m_mark.leave(m_clock());
    }
    UtxoWriteScope(const UtxoWriteScope&) = delete;
    UtxoWriteScope& operator=(const UtxoWriteScope&) = delete;

private:
    UtxoWriteMark& m_mark;
    WatchClock m_clock;
    const bool m_owner;
};

enum class FreezeAction { None, Wait, Abort };

struct FreezeVerdict
{
    FreezeAction action{FreezeAction::None};
    int64_t silence_sec{0};
    int64_t written_ms{0};        // in marked writes since the pulse
    int64_t written_sec{0};
    int64_t outside_sec{0};       // silence - written
    bool writing{false};          // a write runs at the check
    int64_t write_age_sec{0};     // the running write's age, when writing
    UtxoWriteSite site{UtxoWriteSite::None};
    uint32_t height{0};
};

// The watchdog's rule for one check at `at_ms`, with the io pulse last seen
// at `last_pulse_ms` (the table at the top of this file). `at_ms` is read
// first, then the mark, then the pulse time.
inline FreezeVerdict judge_io_freeze(int64_t at_ms, int64_t last_pulse_ms, const UtxoWriteSnapshot& mark,
                                     int64_t freeze_sec = kFreezeSec,
                                     int64_t cap_sec = kUtxoWriteCapSec)
{
    const int64_t since = mark.since_ms;
    const int64_t done = mark.written_ms;
    const int64_t at_pulse = mark.written_at_pulse_ms;
    FreezeVerdict v;
    const int64_t silence_ms = std::max<int64_t>(0, at_ms - last_pulse_ms);
    int64_t written_ms = done - at_pulse;
    if (since != 0) {
        v.writing = true;
        v.write_age_sec = std::max<int64_t>(0, at_ms - since) / 1000;
        written_ms += std::max<int64_t>(0, at_ms - since);
    }
    written_ms = std::clamp<int64_t>(written_ms, 0, silence_ms);
    v.silence_sec = silence_ms / 1000;
    v.written_ms = written_ms;
    v.written_sec = written_ms / 1000;
    v.outside_sec = (silence_ms - written_ms) / 1000;
    v.site = mark.site;
    v.height = mark.height;
    if (v.silence_sec <= freeze_sec)
        return v;
    if (v.silence_sec <= cap_sec && written_ms > 0 && v.outside_sec <= freeze_sec)
        v.action = FreezeAction::Wait;
    else
        v.action = FreezeAction::Abort;
    return v;
}

inline FreezeVerdict judge_io_freeze(int64_t at_ms, int64_t last_pulse_ms, const UtxoWriteMark& mark,
                                     int64_t freeze_sec = kFreezeSec,
                                     int64_t cap_sec = kUtxoWriteCapSec)
{
    return judge_io_freeze(at_ms, last_pulse_ms, mark.snapshot(), freeze_sec, cap_sec);
}

// " (UTXO writes <n> s, outside <m> s; <site> h=<height>, running <a> s)"
// when marked writes fall in the silence, "" otherwise.
inline std::string utxo_write_note(const FreezeVerdict& v)
{
    if (v.written_ms == 0 && !v.writing)
        return {};
    std::string s = " (UTXO writes " + std::to_string(v.written_sec) + " s, outside "
        + std::to_string(v.outside_sec) + " s; " + utxo_write_site_name(v.site) + " h="
        + std::to_string(v.height);
    s += v.writing ? ", running " + std::to_string(v.write_age_sec) + " s)" : ", ended)";
    return s;
}

// The line the watchdog writes on each check that waits.
inline std::string utxo_write_stall_line(const FreezeVerdict& v, int64_t freeze_sec = kFreezeSec,
                                         int64_t cap_sec = kUtxoWriteCapSec)
{
    return "[WATCHDOG] io_context silent " + std::to_string(v.silence_sec) + " s" + utxo_write_note(v)
        + "; abort past " + std::to_string(cap_sec) + " s, or past " + std::to_string(freeze_sec)
        + " s outside UTXO writes";
}

} // namespace ltc
