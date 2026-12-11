// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
//
// round_split_walk.hpp -- one round segment per recorded found block, walked
// off a sharechain (#1830, core/round_split.hpp). Coin-generic and display
// only: nothing here reaches a share target, a PPLNS weight, a payout or a
// block. Depends on core/round_split.hpp alone; a share is read through the
// caller's lookup.
//
// THE WALK. When a found block is recorded, snapshot() walks from its start
// share (inclusive) along the prev links and sums each share's work under its
// payout script, until
//   * a share at or below the MARK (the last recorded finder's absheight):
//     the previous finder is reached, that share is not counted; or
//   * a share that is not held, or one without a parent: the TAIL.
// At the tail the segment also takes the work the accumulator gathered; a
// walk that reached the mark discards it. Either way the accumulator starts
// again and the mark moves to the start share.
//
// THE ACCUMULATOR. on_removed() is the body of the sharechain's removed
// signal: a pruned share's work is added under its script when the share is
// above the mark and was dropped from the tail side with descendants kept
// (the caller says so). A share the walk counted is at or below the mark by
// then, so it is never counted twice; a head eaten off a dead fork has no
// kept descendant and is not counted.
//
// FINDER. The segment's finder_script is the start share's own script when
// the caller says the start share is the finding share, else "". It is never
// an address a caller passes in.
//
// NEEDED. With a previous mark, the round holds (start absheight - mark
// absheight) shares; the walk and the accumulator saw `seen` of them, so
//     needed = total work seen * shares in the round / shares seen
// (the unseen shares taken at the mean work of the seen ones). Without a
// previous mark the round's start is unknown and needed is 0, which
// core::luck::RoundSplit::coverage() reads as not covered; a caller that
// knows the round's work passes it as `needed_hint`.
//
// A STALE MARK. A share chain that was reset or resynced lower leaves a
// stored mark above everything held. The mark is dropped (with the
// accumulator) and the walk runs as if none was set when the start share is
// below the mark and either the mark's share is not held (the caller's
// `mark_held`) or the mark is more than the held window above it
// (set_held_window). on_removed() drops a mark more than the held window
// above the pruned share only when the mark's share is not held either: a
// tracker prunes past that distance while a trailing fork head holds its
// tail, and the recorded finder above it is still held then.
//
// One script has one spelling here: lower-case hex.

#include <core/round_split.hpp>

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace sharechain {
namespace round_walk {

/// A walk longer than this ends as if it met the tail.
inline constexpr size_t kMaxWalkShares = size_t{1} << 22;

/// What the walk reads of one share.
template <class Hash>
struct Node {
    std::string script;        ///< payout script, hex (any case)
    double      work{0.0};     ///< target_to_average_attempts of the share's bits
    uint64_t    absheight{0};
    Hash        prev{};        ///< the parent share
    bool        has_prev{false};
};

/// The one spelling of a script: lower-case hex.
inline std::string canonical_script(std::string s)
{
    for (char& c : s)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return s;
}

/// The last recorded finder's share.
struct Mark {
    bool        set{false};
    std::string share;         ///< the caller's id of the share (its hash, hex)
    uint64_t    absheight{0};
};

/// What snapshot() did, beside the segment.
struct WalkInfo {
    size_t shares{0};              ///< shares the walk counted
    bool   reached_mark{false};    ///< stopped at the previous finder
    bool   took_accumulator{false};///< the accumulator's work is in the segment
    bool   dropped_stale_mark{false};///< the mark was stale and was dropped first
};

/// Per chain: the mark, the accumulator of pruned work above it, and the
/// walk that turns both into a segment. Thread-safe: one mutex, held for
/// memory work only (snapshot() holds it across the caller's lookups). Every
/// method may be called with the tracker's lock held; it takes no other lock.
class RoundWalker
{
public:
    /// The segment of the found block whose start share is `start`.
    ///
    /// `lookup(hash)` returns std::optional<Node<Hash>>: nullopt when the
    /// share is not held. `start_id` names the start share (its hash, hex).
    /// `start_is_finder`: the start share is the share that found the block
    /// (false: the block has no share of its own and `start` is the share it
    /// was built on; the finder is then unknown).
    ///
    /// `mark_held(id)`: the share a mark names is still held (unset: not
    /// asked; only the held window then tells a stale mark).
    ///
    /// nullopt, and nothing changes: the start share is not held, or it is
    /// the mark (this finder is recorded already). A start share at or below
    /// a mark that is not stale gives an empty segment and leaves mark and
    /// accumulator.
    template <class Hash, class Lookup>
    std::optional<core::luck::RoundSegment>
    snapshot(const Hash& start, const std::string& start_id, bool start_is_finder,
             Lookup&& lookup, double needed_hint = 0.0, WalkInfo* info = nullptr,
             size_t max_shares = kMaxWalkShares,
             const std::function<bool(const std::string&)>& mark_held = {})
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        std::optional<Node<Hash>> cur = lookup(start);
        if (!cur) return std::nullopt;
        if (m_mark.set && m_mark.share == start_id) return std::nullopt;

        const uint64_t start_height = cur->absheight;
        WalkInfo wi;
        if (m_mark.set && start_height < m_mark.absheight
            && (beyond_window(start_height) || (mark_held && !mark_held(m_mark.share)))) {
            drop_mark();
            wi.dropped_stale_mark = true;
        }
        const std::string finder = start_is_finder ? canonical_script(cur->script) : std::string();
        const bool advances = !m_mark.set || start_height > m_mark.absheight;

        std::map<std::string, double> by_script;
        while (cur) {
            if (m_mark.set && cur->absheight <= m_mark.absheight) {
                wi.reached_mark = true;
                break;
            }
            if (cur->work > 0.0 && std::isfinite(cur->work))
                by_script[canonical_script(cur->script)] += cur->work;
            ++wi.shares;
            if (!cur->has_prev || wi.shares >= max_shares) break;
            const Hash prev = cur->prev;
            cur = lookup(prev);
        }

        double needed = 0.0;
        if (advances) {
            uint64_t seen = wi.shares;
            if (!wi.reached_mark) {
                for (const auto& [s, w] : m_acc.take()) by_script[s] += w;
                seen += m_acc_shares;
                wi.took_accumulator = true;
            } else {
                m_acc.take();
            }
            if (m_mark.set && seen > 0) {
                double total = 0.0;
                for (const auto& [s, w] : by_script) total += w;
                const uint64_t span = start_height - m_mark.absheight;
                needed = span > seen
                    ? total * static_cast<double>(span) / static_cast<double>(seen)
                    : total;
            }
            m_acc_shares = 0;
            m_mark.set = true;
            m_mark.share = start_id;
            m_mark.absheight = start_height;
            ++m_version;
        }
        if (needed_hint > 0.0 && std::isfinite(needed_hint)) needed = needed_hint;
        if (info) *info = wi;
        return core::luck::RoundSegment::make(finder, by_script, needed);
    }

    /// The removed signal's body: the share `script`/`work`/`absheight` is
    /// leaving the tracker. `kept_descendants`: it was dropped from the tail
    /// side and shares above it stay held. Counted when that holds and the
    /// share is above the mark. `mark_held(id)`: the share a mark names is
    /// still held (unset: not held). true: counted.
    bool on_removed(const std::string& script, double work, uint64_t absheight, bool kept_descendants,
                    const std::function<bool(const std::string&)>& mark_held = {})
    {
        if (!kept_descendants) return false;
        std::lock_guard<std::mutex> lk(m_mutex);
        if (m_mark.set && beyond_window(absheight) && !(mark_held && mark_held(m_mark.share)))
            drop_mark();
        if (m_mark.set && absheight <= m_mark.absheight) return false;
        if (!m_acc.add(canonical_script(script), work)) return false;
        ++m_acc_shares;
        ++m_version;
        return true;
    }

    /// The most shares a tracker holds below its head (2 * chain length + 10
    /// on a p2pool chain). 0: unknown, and no mark is stale by distance.
    void set_held_window(uint64_t shares)
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        m_held_window = shares;
    }

    Mark mark() const
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        return m_mark;
    }
    core::luck::RoundAccumulator accumulator() const
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        return m_acc;
    }
    uint64_t accumulated_shares() const
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        return m_acc_shares;
    }

    /// What a restart needs beside the accumulator. Bytes: u8 version 1,
    /// u8 mark set, mark share (u32-length-prefixed), u64 mark absheight,
    /// u64 accumulated shares.
    std::vector<unsigned char> serialize_state() const
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        return state_bytes();
    }

    /// What a save writes: the accumulator and the state bytes, read
    /// together, and the version they are at (it grows with every change).
    struct Checkpoint {
        core::luck::RoundAccumulator accumulator;
        std::vector<unsigned char> state;
        uint64_t version{0};
    };
    Checkpoint checkpoint() const
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        Checkpoint cp{m_acc, state_bytes(), m_version};
        return cp;
    }

    /// The checkpoint at `version` is stored.
    void saved(uint64_t version)
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        if (version > m_saved_version) m_saved_version = version;
    }

    /// Something changed since the newest stored checkpoint.
    bool dirty() const
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        return m_version != m_saved_version;
    }

    /// Start from a stored accumulator and state. false, and the walker is
    /// left empty: the state bytes do not parse (the accumulator's work has
    /// no mark to sit above, so it is dropped as well). `acc` nullopt: the
    /// stored accumulator is missing or does not parse; the mark is kept and
    /// the accumulator starts empty, with no shares behind it.
    bool restore(const std::optional<core::luck::RoundAccumulator>& acc,
                 const std::vector<unsigned char>& state)
    {
        using core::luck::RoundSegment;
        std::lock_guard<std::mutex> lk(m_mutex);
        m_acc = core::luck::RoundAccumulator();
        m_mark = Mark();
        m_acc_shares = 0;
        m_saved_version = m_version;
        if (state.size() < 2 || state[0] != 1 || state[1] > 1) return false;
        size_t pos = 2;
        Mark mark;
        mark.set = state[1] == 1;
        uint64_t height = 0, shares = 0;
        if (!RoundSegment::get_str(state, pos, mark.share) || !get_u64(state, pos, height)
            || !get_u64(state, pos, shares) || pos != state.size())
            return false;
        mark.absheight = height;
        m_mark = std::move(mark);
        if (acc) {
            m_acc = *acc;
            m_acc_shares = shares;
        }
        return true;
    }

private:
    /// The mark is more than the held window above `absheight`.
    bool beyond_window(uint64_t absheight) const
    {
        return m_held_window > 0 && m_mark.absheight > absheight
            && m_mark.absheight - absheight > m_held_window;
    }
    void drop_mark()
    {
        m_mark = Mark();
        m_acc.take();
        m_acc_shares = 0;
        ++m_version;
    }
    std::vector<unsigned char> state_bytes() const
    {
        using core::luck::RoundSegment;
        std::vector<unsigned char> out{1, static_cast<unsigned char>(m_mark.set ? 1 : 0)};
        RoundSegment::put_str(out, m_mark.share);
        put_u64(out, m_mark.absheight);
        put_u64(out, m_acc_shares);
        return out;
    }
    static void put_u64(std::vector<unsigned char>& o, uint64_t v)
    {
        for (int i = 0; i < 8; ++i) o.push_back(static_cast<unsigned char>(v >> (8 * i)));
    }
    static bool get_u64(const std::vector<unsigned char>& in, size_t& pos, uint64_t& v)
    {
        if (pos + 8 > in.size()) return false;
        v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(in[pos + i]) << (8 * i);
        pos += 8;
        return true;
    }

    mutable std::mutex m_mutex;
    Mark m_mark;
    core::luck::RoundAccumulator m_acc;
    uint64_t m_acc_shares{0};   ///< shares behind m_acc's work
    uint64_t m_held_window{0};  ///< see set_held_window
    uint64_t m_version{0};        ///< grows with every change
    uint64_t m_saved_version{0};  ///< the newest stored checkpoint
};

} // namespace round_walk
} // namespace sharechain
