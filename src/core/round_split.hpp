// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
//
// round_split.hpp -- blocks expected vs found per payout script (#1830).
// Display only: nothing here reaches a share target, a PPLNS weight, a payout
// or a block.
//
// THE MODEL. Each main-chain round r of a chain has an effort E'_r: the part
// of it a period counts (core/pool_luck.hpp period_parts -- the covered
// integral clipped to the window, the open round included). The round's work
// is split by payout script: W_{s,r} is the work (target_to_average_attempts
// of each share's bits) of script s's shares along the finder's ancestry,
// from the previous finder's share (exclusive) to the finding share
// (inclusive). Then
//
//     expected_s = sum over attributed rounds of E'_r * W_{s,r} / W_r
//     found_s    = attributed counted blocks whose finder script is s
//
// with the exact Poisson interval on found_s over expected_s.
//
// A round is ATTRIBUTED when its split covers at least kSplitCoverageFloor
// of the work the round needed, its finder script is known, and that script
// is in the split (or in its `other` bucket); W_r > 0. Otherwise both its
// E'_r and its block go to `unattributed` -- never one side alone. A first
// block (no predecessor) is unattributed. The open round (no block, no
// finder) is attributed by its live split alone.
//
// SEGMENTS. A node records one segment per found-block row it records (any
// status), when it records it: the work per script along the finder's
// ancestry back to the previous recorded finder's share, plus what the
// per-chain RoundAccumulator gathered from shares the tracker pruned since
// then (a round can outlast the tracker's held window). At read time the
// segments of every row from the previous main-chain block (exclusive) to
// the round's block (inclusive) are summed: an orphan's segment joins the
// round of the next main-chain block, and rows recorded out of order sum the
// same way.
//
// IDENTITY. rows + other + unattributed = the pool's PeriodLuck {k, expected}
// over the same period. A row recorded after the newest main-chain block (an
// orphan of the open round) is not in the open round's live split.

#include "pool_luck.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace core {
namespace luck {

/// At most this many scripts per segment; the rest of the work is `other`.
inline constexpr size_t kRoundSplitMaxScripts = 256;
/// A split that covers less of the round's work than this is not attributed
/// (the same floor an imported effort needs).
inline constexpr double kSplitCoverageFloor = kImportedCoverageFloor;
/// A miner's flag needs at least this many blocks expected.
inline constexpr double kFlagMinExpected = 3.0;
/// The family-wise level of the miners' flags (Holm).
inline constexpr double kFlagFamilyAlpha = 0.05;
/// A payout script (hex) longer than this is kept as `other` work.
inline constexpr size_t kRoundSplitMaxScriptChars = 1024;

/// One recorded row's share of its round's work, by payout script (hex).
struct RoundSegment {
    std::string finder_script;            ///< the finding share's script; "" = unknown
    std::map<std::string, double> work;   ///< script -> work, at most kRoundSplitMaxScripts
    double other{0.0};                    ///< work of the scripts past the cap
    double total{0.0};                    ///< all the segment's work (work + other)
    double needed{0.0};                   ///< work the round needed; 0 = unknown
    bool   partial{false};                ///< some scripts went to `other`

    /// The segment of `by_script` (every script's work): the largest
    /// kRoundSplitMaxScripts kept (ties by script), the rest and any script
    /// longer than kRoundSplitMaxScriptChars summed into `other`. Non-positive
    /// or non-finite work is left out; a finder past the length is unknown.
    static RoundSegment make(std::string finder, const std::map<std::string, double>& by_script,
                             double needed_work)
    {
        RoundSegment seg;
        if (finder.size() <= kRoundSplitMaxScriptChars)
            seg.finder_script = std::move(finder);
        seg.needed = (needed_work > 0.0 && std::isfinite(needed_work)) ? needed_work : 0.0;
        std::vector<std::pair<std::string, double>> v;
        v.reserve(by_script.size());
        for (const auto& [s, w] : by_script) {
            if (!(w > 0.0 && std::isfinite(w)))
                continue;
            if (s.size() > kRoundSplitMaxScriptChars) {
                seg.other += w;
                seg.total += w;
                seg.partial = true;
                continue;
            }
            v.emplace_back(s, w);
        }
        std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) {
            return a.second != b.second ? a.second > b.second : a.first < b.first;
        });
        for (size_t i = 0; i < v.size(); ++i) {
            if (i < kRoundSplitMaxScripts)
                seg.work.emplace(v[i].first, v[i].second);
            else {
                seg.other += v[i].second;
                seg.partial = true;
            }
            seg.total += v[i].second;
        }
        return seg;
    }

    /// Bytes: u8 version 1, finder, u32 count, (script, f64 work)*, f64 other,
    /// f64 total, f64 needed, u8 partial. Strings are u32-length-prefixed.
    std::vector<unsigned char> serialize() const
    {
        std::vector<unsigned char> out;
        out.push_back(1);
        put_str(out, finder_script);
        put_u32(out, static_cast<uint32_t>(work.size()));
        for (const auto& [s, w] : work) {
            put_str(out, s);
            put_f64(out, w);
        }
        put_f64(out, other);
        put_f64(out, total);
        put_f64(out, needed);
        out.push_back(partial ? 1 : 0);
        return out;
    }

    /// nullopt on a truncated, oversized or unknown-version record, on work
    /// that is negative or not finite, or on a script listed twice. `total`
    /// is the sum of the parts read.
    static std::optional<RoundSegment> parse(const std::vector<unsigned char>& in)
    {
        size_t pos = 0;
        auto u8 = [&](uint8_t& v) { if (pos + 1 > in.size()) return false; v = in[pos++]; return true; };
        uint8_t ver = 0;
        if (!u8(ver) || ver != 1) return std::nullopt;
        RoundSegment seg;
        uint32_t n = 0;
        if (!get_str(in, pos, seg.finder_script) || !get_u32(in, pos, n) || n > kRoundSplitMaxScripts)
            return std::nullopt;
        for (uint32_t i = 0; i < n; ++i) {
            std::string s;
            double w = 0.0;
            if (!get_str(in, pos, s) || !get_f64(in, pos, w) || !usable(w)
                || !seg.work.emplace(std::move(s), w).second)
                return std::nullopt;
        }
        uint8_t partial = 0;
        double stored_total = 0.0;
        if (!get_f64(in, pos, seg.other) || !get_f64(in, pos, stored_total) || !get_f64(in, pos, seg.needed)
            || !u8(partial) || pos != in.size() || !usable(seg.other) || !usable(seg.needed))
            return std::nullopt;
        seg.partial = partial != 0;
        seg.total = seg.other;
        for (const auto& [s, w] : seg.work) seg.total += w;
        return seg;
    }

    /// Stored work: finite and not negative.
    static bool usable(double w) { return std::isfinite(w) && w >= 0.0; }

    static void put_u32(std::vector<unsigned char>& o, uint32_t v)
    {
        for (int i = 0; i < 4; ++i) o.push_back(static_cast<unsigned char>(v >> (8 * i)));
    }
    static void put_f64(std::vector<unsigned char>& o, double d)
    {
        uint64_t v;
        std::memcpy(&v, &d, sizeof v);
        for (int i = 0; i < 8; ++i) o.push_back(static_cast<unsigned char>(v >> (8 * i)));
    }
    static void put_str(std::vector<unsigned char>& o, const std::string& s)
    {
        put_u32(o, static_cast<uint32_t>(s.size()));
        o.insert(o.end(), s.begin(), s.end());
    }
    static bool get_u32(const std::vector<unsigned char>& in, size_t& pos, uint32_t& v)
    {
        if (pos + 4 > in.size()) return false;
        v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(in[pos + i]) << (8 * i);
        pos += 4;
        return true;
    }
    static bool get_f64(const std::vector<unsigned char>& in, size_t& pos, double& d)
    {
        if (pos + 8 > in.size()) return false;
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(in[pos + i]) << (8 * i);
        std::memcpy(&d, &v, sizeof d);
        pos += 8;
        return true;
    }
    static bool get_str(const std::vector<unsigned char>& in, size_t& pos, std::string& s)
    {
        uint32_t n = 0;
        if (!get_u32(in, pos, n) || n > kRoundSplitMaxScriptChars || pos + n > in.size()) return false;
        s.assign(reinterpret_cast<const char*>(in.data() + pos), n);
        pos += n;
        return true;
    }
};

/// Per chain: the work by script of the shares the tracker pruned since the
/// last recorded finder (a pruned share is final). A recorded finder's
/// segment takes it and starts it again.
class RoundAccumulator
{
public:
    /// Positive finite work under a script of at most kRoundSplitMaxScriptChars.
    bool add(const std::string& script, double work)
    {
        if (!(work > 0.0 && std::isfinite(work)) || script.size() > kRoundSplitMaxScriptChars)
            return false;
        m_work[script] += work;
        return true;
    }
    /// The gathered work, emptied.
    std::map<std::string, double> take()
    {
        std::map<std::string, double> out;
        out.swap(m_work);
        return out;
    }
    const std::map<std::string, double>& work() const { return m_work; }
    bool empty() const { return m_work.empty(); }

    /// Bytes: u8 version 1, u32 count, (script, f64)*; nullopt on a bad record
    /// (as RoundSegment::parse: truncated, unusable work, a script twice).
    std::vector<unsigned char> serialize() const
    {
        std::vector<unsigned char> out{1};
        RoundSegment::put_u32(out, static_cast<uint32_t>(m_work.size()));
        for (const auto& [s, w] : m_work) {
            RoundSegment::put_str(out, s);
            RoundSegment::put_f64(out, w);
        }
        return out;
    }
    static std::optional<RoundAccumulator> parse(const std::vector<unsigned char>& in)
    {
        if (in.empty() || in[0] != 1) return std::nullopt;
        size_t pos = 1;
        uint32_t n = 0;
        if (!RoundSegment::get_u32(in, pos, n)) return std::nullopt;
        RoundAccumulator acc;
        for (uint32_t i = 0; i < n; ++i) {
            std::string s;
            double w = 0.0;
            if (!RoundSegment::get_str(in, pos, s) || !RoundSegment::get_f64(in, pos, w)
                || acc.m_work.count(s) || !acc.add(s, w))
                return std::nullopt;
        }
        if (pos != in.size()) return std::nullopt;
        return acc;
    }

private:
    std::map<std::string, double> m_work;
};

/// A round's split: the segments of its rows, summed.
struct RoundSplit {
    std::map<std::string, double> work;
    double other{0.0};
    double total{0.0};
    double needed{0.0};
    bool   partial{false};
    bool   any{false};            ///< at least one segment
    bool   need_unknown{false};   ///< a segment with work has no need

    void add(const RoundSegment& seg)
    {
        for (const auto& [s, w] : seg.work) work[s] += w;
        other += seg.other;
        total += seg.total;
        // Each segment needs the work of its own stretch of the round.
        needed += seg.needed;
        need_unknown = need_unknown || (seg.total > 0.0 && !(seg.needed > 0.0));
        partial = partial || seg.partial;
        any = true;
    }
    /// The share of the work the round needed that the split covers; 0 when
    /// the need, or the need of any segment with work, is unknown (a walk
    /// that did not see where its stretch began).
    double coverage() const
    {
        if (need_unknown || !(needed > 0.0)) return 0.0;
        return std::min(1.0, total / needed);
    }
};

/// One script's figures over a period.
struct ScriptLuck {
    std::string script;
    uint64_t found{0};
    double   expected{0.0};
    double   luck{0.0};       ///< percent; 0 when nothing is expected
    double   ci_low{0.0};     ///< percent
    double   ci_high{0.0};    ///< percent
    double   p_low{1.0};      ///< P(at most `found` | expected), one-sided
    bool     flagged{false};  ///< below expectation after Holm (operator view)
};

struct FoundExpected {
    uint64_t found{0};
    double   expected{0.0};
};

/// The period's figures per script; rows + other + unattributed = pool.
struct MinerLuck {
    std::vector<ScriptLuck> rows;     ///< by expected, largest first
    FoundExpected other;              ///< capped scripts and rows past max_rows
    FoundExpected unattributed;       ///< rounds that are not attributed (both sides)
    PeriodLuck pool;
};

namespace detail {
inline void fill_luck(ScriptLuck& r)
{
    if (r.expected > 0.0) {
        r.luck = 100.0 * static_cast<double>(r.found) / r.expected;
        const auto ci = poisson_ci95(r.found);
        r.ci_low = 100.0 * ci.first / r.expected;
        r.ci_high = 100.0 * ci.second / r.expected;
        // P(X <= k), X ~ Poisson(expected) = 1 - P(k + 1, expected).
        r.p_low = 1.0 - regularized_gamma_p(static_cast<double>(r.found) + 1.0, r.expected);
    }
}
} // namespace detail

/// Holm step-down over the rows with at least kFlagMinExpected expected:
/// a row is flagged when its p_low (and every smaller one before it) is at
/// or under kFlagFamilyAlpha / (m - rank).
inline void holm_flags(std::vector<ScriptLuck>& rows)
{
    std::vector<size_t> idx;
    for (size_t i = 0; i < rows.size(); ++i)
        if (rows[i].expected >= kFlagMinExpected) idx.push_back(i);
    std::sort(idx.begin(), idx.end(), [&](size_t a, size_t b) { return rows[a].p_low < rows[b].p_low; });
    const size_t m = idx.size();
    for (size_t rank = 0; rank < m; ++rank) {
        if (rows[idx[rank]].p_low <= kFlagFamilyAlpha / static_cast<double>(m - rank))
            rows[idx[rank]].flagged = true;
        else
            break;
    }
}

/// Blocks expected vs found per payout script over [window_start, now].
///
/// `rows`/`res`/`hist`/`opt`/`open` are period_luck's inputs. `segments[i]`
/// is row i's recorded segment (nullptr: none). `open_split` is the open
/// round's live split (nullptr: none). At most `max_rows` scripts are
/// listed; the others are summed into `other`.
inline MinerLuck miner_luck(const std::vector<RoundInput>& rows,
                            const std::vector<RoundResult>& res,
                            const RateHistory& hist, const RoundOptions& opt,
                            const OpenRound& open, double window_start, double now,
                            const std::vector<const RoundSegment*>& segments,
                            const RoundSegment* open_split, size_t max_rows = 100)
{
    MinerLuck out;
    out.pool = period_luck(rows, res, hist, opt, open, window_start, now);
    const PeriodParts pp = period_parts(rows, res, hist, opt, open, window_start, now);
    const std::vector<int> order = time_order(rows);
    std::vector<int> pos(rows.size(), -1);   // row -> place in time order
    for (size_t k = 0; k < order.size(); ++k) pos[order[k]] = static_cast<int>(k);

    std::map<std::string, ScriptLuck> by;
    // `no_block`: the open round has no block, so no finder is needed.
    auto credit = [&](const RoundSplit& split, double e, bool counted, const std::string& finder,
                      bool no_block = false) {
        const bool finder_known = no_block
            || (!finder.empty() && (split.work.count(finder) || (split.partial && split.other > 0.0)));
        if (!split.any || !(split.total > 0.0) || split.coverage() < kSplitCoverageFloor
            || !finder_known) {
            out.unattributed.expected += e;
            if (counted) ++out.unattributed.found;
            return;
        }
        for (const auto& [s, w] : split.work) {
            ScriptLuck& r = by[s];
            r.script = s;
            r.expected += e * w / split.total;
        }
        out.other.expected += e * split.other / split.total;
        if (counted) {
            if (split.work.count(finder)) {
                ScriptLuck& r = by[finder];
                r.script = finder;
                ++r.found;
            } else {
                ++out.other.found;
            }
        }
    };

    for (const PeriodPart& part : pp.parts) {
        if (part.row < 0) {
            // The open round: its live split, no block.
            RoundSplit split;
            if (open_split) split.add(*open_split);
            credit(split, part.expected, false, std::string(), /*no_block=*/true);
            continue;
        }
        const RoundResult& r = res[static_cast<size_t>(part.row)];
        // A round's walk starts where the previous main-chain block's walk
        // ended. Without that block's segment, or with an empty one (a walk
        // that did not run there), the start is not known.
        const bool prev_recorded = r.prev >= 0 && static_cast<size_t>(r.prev) < segments.size()
            && segments[static_cast<size_t>(r.prev)]
            && segments[static_cast<size_t>(r.prev)]->total > 0.0;
        if (r.method == EffortMethod::first_block || !prev_recorded) {
            out.unattributed.expected += part.expected;
            if (part.counted) ++out.unattributed.found;
            continue;
        }
        // Every row after the previous main-chain block, up to this one, in
        // time order: an orphan's segment joins this round.
        RoundSplit split;
        const int from = pos[static_cast<size_t>(r.prev)], to = pos[static_cast<size_t>(part.row)];
        for (int k = from + 1; k <= to; ++k) {
            const size_t row = static_cast<size_t>(order[static_cast<size_t>(k)]);
            if (row < segments.size() && segments[row]) split.add(*segments[row]);
        }
        const RoundSegment* own = static_cast<size_t>(part.row) < segments.size()
            ? segments[static_cast<size_t>(part.row)] : nullptr;
        credit(split, part.expected, part.counted, own ? own->finder_script : "");
    }

    std::vector<ScriptLuck> all;
    all.reserve(by.size());
    for (auto& [s, r] : by)
        if (r.expected > 0.0 || r.found > 0)   // a script seen only in unmeasured rounds has no row
            all.push_back(std::move(r));
    std::sort(all.begin(), all.end(), [](const ScriptLuck& a, const ScriptLuck& b) {
        return a.expected != b.expected ? a.expected > b.expected : a.script < b.script;
    });
    for (size_t i = 0; i < all.size(); ++i) {
        if (i < max_rows) {
            detail::fill_luck(all[i]);
            out.rows.push_back(std::move(all[i]));
        } else {
            out.other.expected += all[i].expected;
            out.other.found += all[i].found;
        }
    }
    holm_flags(out.rows);
    return out;
}

} // namespace luck
} // namespace core
