// SPDX-License-Identifier: AGPL-3.0-or-later
//
// (22) round segments (#1830): the walk of sharechain/round_split_walk.hpp
// against a fake lookup, and c2pool/storage/round_split_recorder.hpp against
// a fake chain and a LevelDB in a temporary directory; (23) the ordered
// round-record queue of c2pool/storage/round_record_queue.hpp. Part of
// bip110_m3_serving_kat (an allowlisted target). Display-only code: nothing
// under test reaches a share target, a PPLNS weight, a payout or a block.
//
// Rules held here:
//   a  the finder is the start share's own script, and only when the start
//      share is the finding share;
//   b  the walk stops at the previous finder's share, which is not counted;
//   c  a walk that meets the tail takes the accumulator and empties it;
//   d  a pruned share at or below the last finder, or one without kept
//      descendants, is not accumulated;
//   e  one script in two spellings is one script;
//   f  a round of zero work gives a segment of zero total;
//   g  a finder recorded twice, or a start share that is not held, gives no
//      segment and changes nothing;
//   h  a start share at or below the mark gives an empty segment and leaves
//      the mark and the accumulator;
//   i  a walk that reaches the mark discards the accumulator;
//   j  the needed work scales the seen work by shares in the round over
//      shares seen; without a previous mark it is 0; a hint replaces it;
//   k  the mark and the accumulator survive a save and a load;
//   l  the recorder stores the segment under the block hash, the finder being
//      the finding share's script, and counts a removal only from the tail
//      side;
//   m  a walk writes nothing until it is committed; the accumulator and the
//      mark of an older walker version never replace a newer stored one;
//   n  removals on one thread and saves on another lose nothing;
//   o  a stored segment is replaced only by one with a larger total; every
//      recorded block gets a segment, an empty one when nothing is walked;
//   p  a write that fails is written by the next save;
//   q  a stored accumulator that does not parse restores empty, with no
//      shares behind it, and the mark stays;
//   r  a mark above everything held (its share not held, or more than the
//      held window above) is dropped, by the walk and by a removal;
//   s  on a real ShareChain, a tail child's removal (remove() branches 3 and
//      4) is accumulated and a head's is not;
//   t  a finder off the best chain: its segment is its own ancestry above the
//      mark, and the next finder's walk stops at its absheight.
//
// (23) the ordered round-record queue (c2pool/storage/round_record_queue.hpp)
// over a test node (a shared_mutex, a real bip110 ShareChain, read_tracker())
// and a real LevelDB recorder:
//   a  report() appends under the queue's own mutex and posts the arm step,
//      nothing else; a report is recorded by drain_now() with the IO context
//      never run;
//   b  the reports of one burst are walked in ascending absheight of their
//      start shares, equal ones in arrival order (24 on one share included):
//      each gets its own round;
//   c  a report waiting for a start share not held yet holds every other
//      report; nothing is walked meanwhile; then all go oldest first;
//   d  a waiting share that never arrives: an empty segment, or a walk from
//      the best share without a finder (absent_walks_from_best); a null start
//      share is the best share without a finder;
//   e  a busy tracker is tried again and never waited for; when the tries run
//      out every pending report gets an empty segment; a tracker read that
//      succeeds gives the next busy episode its full tries;
//   f  the drain runs kSettle after the latest report, at most kSettleMax
//      after the first pending one;
//   g  the walk runs under the tracker's guard, the commit with the tracker's
//      lock free, and the queue's own mutex is free during both;
//   h  nothing thrown leaves report(), a drain or a retried drain; a report
//      whose walk throws gets an empty segment and the others their walks;
//   i  drain_now() records everything pending (more than one drain's worth
//      included), a waiting report as out of tries; it waits 20 x 50 ms for
//      a busy tracker, then stores empty segments;
//   j  every reported block gets a segment row, more than one drain's worth
//      included;
//   k  the constants: 2 s, 10 s, 1 s, 30 tries; 20 x 50 ms in drain_now();
//   l  of two reports of one block in a drain one is walked: the held finder
//      start, else a held start, else the first to arrive; on the paths that
//      walk nothing (busy tries run out, a tracker read that throws, no node)
//      the block still gets one row and the other report counts as merged;
//   m  the stop's close of the round stores (bip110::stratum::
//      close_round_stores), run before the exit while a compute cycle holds
//      the tracker past its deadline: within drain_now()'s wait every
//      pending report has its row on disk (an empty segment); and an
//      accumulator not yet saved is on disk after it.

#include <c2pool/storage/found_block_store.hpp>
#include <c2pool/storage/round_record_queue.hpp>
#include <c2pool/storage/round_split_recorder.hpp>
#include <core/leveldb_store.hpp>
#include <core/round_split.hpp>
#include <core/uint256.hpp>
#include <sharechain/round_split_walk.hpp>
#include <btclibs/util/strencodings.h>
#include <impl/bip110/pool/share.hpp>                  // (22s) a real ShareChain
#include <impl/bip110/stratum/sharechain_wiring.hpp>   // (22s) RoundShareScript

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>

#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_rs_fail = 0;
void rs_expect(const std::string& what, bool ok)
{
    std::printf("  [%s] %s\n", ok ? "PASS" : "FAIL", what.c_str());
    if (!ok) ++g_rs_fail;
}

bool close_to(double a, double b) { return std::fabs(a - b) <= 1e-9 * (1.0 + std::fabs(b)); }

using sharechain::round_walk::Node;
using sharechain::round_walk::RoundWalker;
using sharechain::round_walk::WalkInfo;

// A fake sharechain: id -> node; ids are also the absheights.
struct FakeShares {
    std::map<int, Node<int>> held;
    void add(int id, const std::string& script, double work)
    {
        Node<int> n;
        n.script = script;
        n.work = work;
        n.absheight = static_cast<uint64_t>(id);
        n.prev = id - 1;
        n.has_prev = id > 1;
        held[id] = n;
    }
    // A share with its own parent and absheight (a fork).
    void add_at(int id, int prev, uint64_t absheight, const std::string& script, double work)
    {
        Node<int> n;
        n.script = script;
        n.work = work;
        n.absheight = absheight;
        n.prev = prev;
        n.has_prev = true;
        held[id] = n;
    }
    auto lookup()
    {
        return [this](const int& id) -> std::optional<Node<int>> {
            auto it = held.find(id);
            if (it == held.end()) return std::nullopt;
            return it->second;
        };
    }
};

double work_of(const core::luck::RoundSegment& seg, const std::string& script)
{
    auto it = seg.work.find(script);
    return it == seg.work.end() ? 0.0 : it->second;
}

void walker_rules()
{
    std::printf("(22) round segments: the walk\n");
    const std::string A = "0014aa", B = "0014bb", C = "0014cc", D = "0014dd";

    {   // a, b, j
        FakeShares fs;
        fs.add(1, A, 10); fs.add(2, B, 20); fs.add(3, C, 30);
        fs.add(4, A, 40); fs.add(5, B, 50); fs.add(6, D, 60);
        RoundWalker w;
        WalkInfo wi;
        auto first = w.snapshot(3, "3", true, fs.lookup(), 0.0, &wi);
        rs_expect("[22a] the finder is the start share's script (C), not the first or the largest",
                  first && first->finder_script == C);
        rs_expect("[22b] without a mark the walk runs to the tail (3 shares)",
                  first && wi.shares == 3 && !wi.reached_mark && close_to(first->total, 60));
        rs_expect("[22j] without a previous mark the needed work is 0", first && first->needed == 0.0);

        auto second = w.snapshot(6, "6", true, fs.lookup(), 0.0, &wi);
        rs_expect("[22b] the next walk stops at the previous finder: shares 6, 5, 4 only",
                  second && wi.shares == 3 && wi.reached_mark && close_to(second->total, 150));
        rs_expect("[22b] the previous finder's own share is not counted (no C work)",
                  second && second->work.count(C) == 0 && close_to(work_of(*second, A), 40)
                    && close_to(work_of(*second, B), 50) && close_to(work_of(*second, D), 60));
        rs_expect("[22a] the finder is share 6's script (D)", second && second->finder_script == D);
        rs_expect("[22j] every share of the round seen: needed equals the total",
                  second && close_to(second->needed, second->total));
        rs_expect("[22b] the mark is the last recorded finder",
                  w.mark().set && w.mark().share == "6" && w.mark().absheight == 6);
    }
    {   // a: a block without a share has no finder
        FakeShares fs;
        fs.add(1, A, 10); fs.add(2, B, 20);
        RoundWalker w;
        auto seg = w.snapshot(2, "2", /*start_is_finder=*/false, fs.lookup());
        rs_expect("[22a] a start share that is not the finding share gives no finder",
                  seg && seg->finder_script.empty() && close_to(seg->total, 30));
    }
    {   // c, d, j
        FakeShares fs;
        for (int i = 1; i <= 3; ++i) fs.add(i, A, 10);
        RoundWalker w;
        rs_expect("[22c] first finder recorded at share 3", w.snapshot(3, "3", true, fs.lookup()).has_value());
        // Shares 1..7 leave the tracker; 8..10 stay held.
        rs_expect("[22d] a pruned share below the last finder is not accumulated",
                  !w.on_removed(A, 10, 2, true));
        rs_expect("[22d] the last finder's own share is not accumulated", !w.on_removed(A, 10, 3, true));
        rs_expect("[22d] a removed share without kept descendants is not accumulated",
                  !w.on_removed(B, 999, 5, false));
        rs_expect("[22d] nothing gathered so far", w.accumulator().empty() && w.accumulated_shares() == 0);
        bool all = true;
        for (int i = 4; i <= 7; ++i) all = w.on_removed(i % 2 ? B : C, 100, static_cast<uint64_t>(i), true) && all;
        rs_expect("[22c] pruned shares above the last finder are accumulated",
                  all && w.accumulated_shares() == 4 && close_to(w.accumulator().work().at(B), 200)
                    && close_to(w.accumulator().work().at(C), 200));
        fs.held.clear();
        for (int i = 8; i <= 10; ++i) fs.add(i, D, 7);
        WalkInfo wi;
        auto seg = w.snapshot(10, "10", true, fs.lookup(), 0.0, &wi);
        rs_expect("[22c] the walk met the tail and took the accumulator",
                  seg && wi.shares == 3 && !wi.reached_mark && wi.took_accumulator);
        rs_expect("[22c] the segment holds the walked work and the accumulated work",
                  seg && close_to(work_of(*seg, D), 21) && close_to(work_of(*seg, B), 200)
                    && close_to(work_of(*seg, C), 200) && close_to(seg->total, 421));
        rs_expect("[22c] the accumulator is empty afterwards",
                  w.accumulator().empty() && w.accumulated_shares() == 0);
        rs_expect("[22j] 7 shares in the round, 7 seen: needed equals the total",
                  seg && close_to(seg->needed, 421));
    }
    {   // j: an unseen share lowers the coverage
        FakeShares fs;
        for (int i = 1; i <= 3; ++i) fs.add(i, A, 10);
        RoundWalker w;
        w.snapshot(3, "3", true, fs.lookup());
        for (int i = 4; i <= 6; ++i) w.on_removed(B, 100, static_cast<uint64_t>(i), true);   // 7 is lost
        fs.held.clear();
        for (int i = 8; i <= 10; ++i) fs.add(i, D, 100);
        auto seg = w.snapshot(10, "10", true, fs.lookup());
        rs_expect("[22j] 6 of the round's 7 shares seen: needed = total * 7 / 6",
                  seg && close_to(seg->total, 600) && close_to(seg->needed, 700));
        core::luck::RoundSplit split;
        if (seg) split.add(*seg);
        rs_expect("[22j] the split's coverage is 6/7", close_to(split.coverage(), 6.0 / 7.0));
        auto hinted = w.snapshot(8, "8", true, fs.lookup(), 55.0);
        rs_expect("[22h] a start share below the mark gives an empty segment; a hint sets needed",
                  hinted && hinted->total == 0.0 && hinted->work.empty() && hinted->needed == 55.0);
    }
    {   // e
        FakeShares fs;
        fs.add(1, "76a914ab88ac", 10); fs.add(2, "76A914AB88AC", 20); fs.add(3, "76A914ab88AC", 30);
        RoundWalker w;
        auto seg = w.snapshot(3, "3", true, fs.lookup());
        rs_expect("[22e] one script in three spellings is one script with the summed work",
                  seg && seg->work.size() == 1 && close_to(work_of(*seg, "76a914ab88ac"), 60));
        rs_expect("[22e] the finder has the same one spelling", seg && seg->finder_script == "76a914ab88ac");
        w.on_removed("00AA", 5, 9, true);
        w.on_removed("00aa", 6, 10, true);
        rs_expect("[22e] the accumulator holds one spelling",
                  w.accumulator().work().size() == 1 && close_to(w.accumulator().work().at("00aa"), 11));
    }
    {   // f
        FakeShares fs;
        fs.add(1, A, 0); fs.add(2, B, 0);
        RoundWalker w;
        auto seg = w.snapshot(2, "2", true, fs.lookup());
        rs_expect("[22f] zero work: a segment of zero total with its finder",
                  seg && seg->total == 0.0 && seg->work.empty() && seg->finder_script == B);
        core::luck::RoundSplit split;
        if (seg) split.add(*seg);
        rs_expect("[22f] its split covers nothing", split.any && split.coverage() == 0.0);
        rs_expect("[22f] the mark still moved", w.mark().set && w.mark().absheight == 2);
    }
    {   // g, h, i
        FakeShares fs;
        for (int i = 1; i <= 6; ++i) fs.add(i, i % 2 ? A : B, 10);
        RoundWalker w;
        rs_expect("[22g] a start share that is not held gives no segment",
                  !w.snapshot(99, "99", true, fs.lookup()).has_value() && !w.mark().set);
        w.snapshot(4, "4", true, fs.lookup());
        w.on_removed(C, 500, 5, true);
        const auto state = w.serialize_state();
        rs_expect("[22g] the same finder recorded again gives no segment",
                  !w.snapshot(4, "4", true, fs.lookup()).has_value());
        rs_expect("[22g] and changes nothing",
                  w.serialize_state() == state && close_to(w.accumulator().work().at(C), 500));
        auto low = w.snapshot(2, "2", true, fs.lookup());
        rs_expect("[22h] a start share below the mark: an empty segment with its finder",
                  low && low->total == 0.0 && low->finder_script == B);
        rs_expect("[22h] the mark and the accumulator stay",
                  w.mark().share == "4" && w.mark().absheight == 4 && w.accumulated_shares() == 1);
        WalkInfo wi;
        auto seg = w.snapshot(6, "6", true, fs.lookup(), 0.0, &wi);
        rs_expect("[22i] a walk that reaches the mark does not add the accumulator",
                  seg && wi.reached_mark && !wi.took_accumulator && seg->work.count(C) == 0
                    && close_to(seg->total, 20));
        rs_expect("[22i] and empties it", w.accumulator().empty() && w.accumulated_shares() == 0);
    }
    {   // the walk's bound
        FakeShares fs;
        for (int i = 1; i <= 5; ++i) fs.add(i, A, 10);
        RoundWalker w;
        WalkInfo wi;
        auto seg = w.snapshot(5, "5", true, fs.lookup(), 0.0, &wi, /*max_shares=*/2);
        rs_expect("[22b] a bounded walk counts no more than its bound", seg && wi.shares == 2 && close_to(seg->total, 20));
    }
    {   // k
        FakeShares fs;
        for (int i = 1; i <= 3; ++i) fs.add(i, A, 10);
        RoundWalker w;
        w.snapshot(3, "3", true, fs.lookup());
        w.on_removed(B, 40, 4, true);
        w.on_removed(B, 2, 5, true);
        RoundWalker r;
        rs_expect("[22k] a stored state restores", r.restore(w.accumulator(), w.serialize_state()));
        rs_expect("[22k] the mark, the accumulator and its share count are the same",
                  r.mark().set && r.mark().share == "3" && r.mark().absheight == 3
                    && r.accumulated_shares() == 2 && close_to(r.accumulator().work().at(B), 42));
        rs_expect("[22k] a restored walker keeps the rule: below the mark is not accumulated",
                  !r.on_removed(A, 1, 3, true) && r.on_removed(A, 1, 6, true));
        auto bytes = w.serialize_state();
        bytes.pop_back();
        RoundWalker bad;
        rs_expect("[22k] a truncated state is refused and leaves the walker empty",
                  !bad.restore(w.accumulator(), bytes) && !bad.mark().set && bad.accumulator().empty());
        bytes = w.serialize_state();
        bytes[0] = 2;
        rs_expect("[22k] an unknown state version is refused", !bad.restore(w.accumulator(), bytes));
    }
    {   // r: a stale mark
        const auto reset_chain = [&](FakeShares& fs) {
            fs.held.clear();
            for (int i = 1; i <= 5; ++i) fs.add(i, B, 10);
        };
        {   // by distance
            FakeShares fs;
            for (int i = 998; i <= 1000; ++i) fs.add(i, A, 10);
            RoundWalker w;
            w.set_held_window(10);
            w.snapshot(1000, "1000", true, fs.lookup());
            w.on_removed(C, 5, 1001, true);
            reset_chain(fs);
            WalkInfo wi;
            auto seg = w.snapshot(5, "5", true, fs.lookup(), 0.0, &wi);
            rs_expect("[22r] a mark more than the held window above the start share is dropped",
                      seg && wi.dropped_stale_mark && wi.shares == 5 && close_to(seg->total, 50)
                        && seg->work.count(C) == 0 && seg->needed == 0.0);
            rs_expect("[22r] and the mark is the new finder", w.mark().set && w.mark().share == "5"
                        && w.mark().absheight == 5);
        }
        {   // within the window, mark share held: an out-of-order finder, not a reset
            FakeShares fs;
            for (int i = 1; i <= 8; ++i) fs.add(i, A, 10);
            RoundWalker w;
            w.set_held_window(10);
            w.snapshot(8, "8", true, fs.lookup());
            WalkInfo wi;
            auto seg = w.snapshot(5, "5", true, fs.lookup(), 0.0, &wi, sharechain::round_walk::kMaxWalkShares,
                                  [](const std::string&) { return true; });
            rs_expect("[22r] a start share below a held mark inside the window keeps the mark",
                      seg && !wi.dropped_stale_mark && seg->total == 0.0 && w.mark().share == "8");
        }
        {   // the mark's share is not held
            FakeShares fs;
            for (int i = 6; i <= 8; ++i) fs.add(i, A, 10);
            RoundWalker w;   // no window known
            w.snapshot(8, "8", true, fs.lookup());
            reset_chain(fs);
            WalkInfo wi;
            auto seg = w.snapshot(5, "5", true, fs.lookup(), 0.0, &wi, sharechain::round_walk::kMaxWalkShares,
                                  [&](const std::string& id) { return fs.held.count(std::stoi(id)) != 0; });
            rs_expect("[22r] a start share below a mark whose share is not held drops the mark",
                      seg && wi.dropped_stale_mark && close_to(seg->total, 50) && w.mark().share == "5");
        }
        {   // a removal far below the mark
            FakeShares fs;
            for (int i = 998; i <= 1000; ++i) fs.add(i, A, 10);
            RoundWalker w;
            w.set_held_window(10);
            w.snapshot(1000, "1000", true, fs.lookup());
            rs_expect("[22r] a removal inside the window below the mark is not accumulated, the mark stays",
                      !w.on_removed(B, 10, 995, true) && w.mark().set);
            rs_expect("[22r] a removal more than the window below the mark drops the mark and is accumulated",
                      w.on_removed(B, 10, 3, true) && !w.mark().set && w.accumulated_shares() == 1);
        }
        {   // a removal far below a mark whose share is still held (a trailing fork head)
            FakeShares fs;
            for (int i = 998; i <= 1000; ++i) fs.add(i, A, 10);
            RoundWalker w;
            w.set_held_window(10);
            w.snapshot(1000, "1000", true, fs.lookup());
            const std::function<bool(const std::string&)> held = [](const std::string&) { return true; };
            rs_expect("[22r] a removal more than the window below a mark whose share is held keeps the mark",
                      !w.on_removed(B, 10, 3, true, held) && w.mark().set && w.mark().share == "1000"
                        && w.accumulated_shares() == 0);
        }
    }
    {   // t: a finder off the best chain
        const std::string F = "0014ff";
        FakeShares fs;
        for (int i = 1; i <= 6; ++i) fs.add(i, A, 10);
        fs.add_at(104, 3, 4, F, 7);     // a fork off share 3
        fs.add_at(105, 104, 5, F, 7);
        RoundWalker w;
        w.snapshot(3, "3", true, fs.lookup());
        WalkInfo wi;
        auto orphan = w.snapshot(105, "105", true, fs.lookup(), 0.0, &wi);
        rs_expect("[22t] the fork's finder: its own two shares above the mark, and its own script",
                  orphan && wi.shares == 2 && wi.reached_mark && orphan->finder_script == F
                    && orphan->work.size() == 1 && close_to(orphan->total, 14));
        auto next = w.snapshot(6, "6", true, fs.lookup(), 0.0, &wi);
        rs_expect("[22t] the next finder on the best chain stops at the fork finder's absheight",
                  next && wi.shares == 1 && wi.reached_mark && close_to(next->total, 10)
                    && next->work.count(F) == 0 && next->finder_script == A);
    }
}

// A fake ShareChain of the shape the recorder reads.
struct FakeShare {
    uint256 m_prev_hash;
    uint32_t m_bits{0};
    uint32_t m_absheight{0};
    std::vector<unsigned char> script;
};
struct FakeVariant {
    FakeShare s;
    template <class F> void invoke(F&& f) { f(&s); }
};
struct FakeData { FakeVariant share; };
struct FakeChain {
    std::map<uint256, FakeData> items;
    std::map<uint256, std::set<uint256>> tails;
    bool contains(const uint256& h) const { return items.count(h) != 0; }
    FakeData& get(const uint256& h) { return items.at(h); }
    const std::map<uint256, std::set<uint256>>& get_tails() const { return tails; }
};

uint256 id_of(unsigned n)
{
    uint256 u;
    std::memset(u.data(), 0, 32);
    u.data()[0] = static_cast<unsigned char>(n);
    u.data()[1] = 0x22;
    return u;
}

std::vector<unsigned char> p2wpkh_of(unsigned char fill)
{
    std::vector<unsigned char> s = {0x00, 0x14};
    s.insert(s.end(), 20, fill);
    return s;
}

void recorder_rules()
{
    std::printf("(22) round segments: the recorder\n");
    namespace st = c2pool::storage;
    const uint32_t kBits = 0x207fffffu;
    const double w1 = st::round_split_share_work(kBits);
    rs_expect("[22l] a share's work is positive", w1 > 0.0 && std::isfinite(w1));

    const auto script_of = [](const auto* share) { return share->script; };
    const auto PA = p2wpkh_of(0x5a), PB = p2wpkh_of(0x6b);
    const std::string hexA = HexStr(PA), hexB = HexStr(PB);

    FakeChain fc;
    auto add = [&](unsigned n, const std::vector<unsigned char>& script) {
        FakeShare s;
        s.m_prev_hash = n > 1 ? id_of(n - 1) : uint256::ZERO;
        s.m_bits = kBits;
        s.m_absheight = n;
        s.script = script;
        fc.items[id_of(n)].share.s = s;
    };
    // Shares 1..6: A, A, B, A, B, B.
    add(1, PA); add(2, PA); add(3, PB); add(4, PA); add(5, PB); add(6, PB);

    const std::filesystem::path dir = std::filesystem::temp_directory_path()
        / ("c2pool_bip110_round_split_kat_" + std::to_string(::getpid()));
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    const std::string block1(64, '1'), block2(64, '2'), block3(64, '3');
    {
        auto db = std::make_shared<core::LevelDBStore>(dir.string(), core::LevelDBOptions{});
        rs_expect("[22l] the temporary LevelDB opens", db->open());
        st::RoundSplitRecorder rec(db, "BIP110");
        st::RoundSplitStore store(*db);

        auto pend = rec.prepare(fc, id_of(4), /*start_is_finder=*/true, block1, script_of);
        rs_expect("[22m] a prepared walk has written nothing",
                  pend.walked && !store.load_segment("BIP110", block1).has_value() && rec.walker().dirty());
        rs_expect("[22m] the commit stores it", rec.commit(pend) && !rec.walker().dirty());
        const core::luck::RoundSegment* seg = &pend.segment;
        rs_expect("[22l] the segment's finder is the finding share's script (A)",
                  seg && seg->finder_script == hexA);
        rs_expect("[22l] its work is the shares' work by script: A three, B one",
                  seg && close_to(work_of(*seg, hexA), 3 * w1) && close_to(work_of(*seg, hexB), w1)
                    && close_to(seg->total, 4 * w1));
        const auto stored = store.load_segment("BIP110", block1);
        rs_expect("[22l] the segment is stored under the block hash",
                  stored && seg && stored->finder_script == seg->finder_script
                    && stored->work == seg->work && stored->total == seg->total);
        {
            const auto dup = rec.prepare(fc, id_of(4), true, block3, script_of);
            rs_expect("[22g] the same finder under another block: nothing walked, an empty segment",
                      !dup.walked && dup.segment.total == 0.0 && dup.segment.finder_script.empty()
                        && !rec.walker().dirty());
            const auto empty3 = rec.commit(dup) ? store.load_segment("BIP110", block3) : std::nullopt;
            rs_expect("[22o] the empty segment is stored: every recorded block has one",
                      empty3 && empty3->total == 0.0 && empty3->work.empty());
            // The first block recorded again: by the same share, and with no share held.
            rs_expect("[22o] a repeated record of a block commits",
                      rec.commit(rec.prepare(fc, id_of(4), true, block1, script_of))
                        && rec.commit(rec.prepare(fc, uint256::ZERO, false, block1, script_of)));
            const auto kept = store.load_segment("BIP110", block1);
            rs_expect("[22o] and its stored segment stays (an empty one does not replace it)",
                      kept && kept->finder_script == hexA && close_to(kept->total, 4 * w1));
            // A larger one replaces a smaller one.
            st::RoundSplitRecorder::Pending bigger;
            bigger.block_hash = block3;
            bigger.segment = core::luck::RoundSegment::make(hexB, {{hexB, 5.0}}, 0.0);
            bigger.walked = true;
            const auto grown = rec.commit(bigger) ? store.load_segment("BIP110", block3) : std::nullopt;
            rs_expect("[22o] a segment with a larger total replaces a stored one",
                      grown && close_to(grown->total, 5.0) && grown->finder_script == hexB);
        }

        // Share 5 leaves from the head side (no tails entry): not counted.
        rec.on_removed(fc, id_of(5), script_of);
        rs_expect("[22l] a removal that is not from the tail side is not accumulated",
                  rec.walker().accumulator().empty());
        // Share 5 leaves from the tail side: the chain made it the tail of a head.
        fc.tails[id_of(5)] = {id_of(6)};
        rec.on_removed(fc, id_of(5), script_of);
        rs_expect("[22l] a tail-side removal above the mark is accumulated under its script",
                  close_to(rec.walker().accumulator().work().count(hexB)
                         ? rec.walker().accumulator().work().at(hexB) : 0.0, w1));
        // Share 3 (below the mark) leaves from the tail side: not counted.
        fc.tails[id_of(3)] = {id_of(6)};
        rec.on_removed(fc, id_of(3), script_of);
        rs_expect("[22d] a tail-side removal below the mark is not accumulated",
                  rec.walker().accumulated_shares() == 1);
        rs_expect("[22k] the accumulator is saved", rec.walker().dirty() && rec.flush() && !rec.walker().dirty());
    }
    {
        // A restart: the mark and the accumulator come back from the store.
        auto db = std::make_shared<core::LevelDBStore>(dir.string(), core::LevelDBOptions{});
        rs_expect("[22k] the LevelDB reopens", db->open());
        st::RoundSplitRecorder rec(db, "BIP110");
        st::RoundSplitStore store(*db);
        rs_expect("[22k] the mark is the last recorded finder after a restart",
                  rec.walker().mark().set && rec.walker().mark().share == id_of(4).GetHex()
                    && rec.walker().mark().absheight == 4);
        rs_expect("[22k] the accumulator is back",
                  rec.walker().accumulated_shares() == 1
                    && close_to(rec.walker().accumulator().work().count(hexB)
                              ? rec.walker().accumulator().work().at(hexB) : 0.0, w1));

        // Share 5 is gone from the chain; the block on share 6 has no share of
        // its own (start = the share it was built on).
        fc.items.erase(id_of(5));
        auto pend = rec.prepare(fc, id_of(6), /*start_is_finder=*/false, block2, script_of);
        const core::luck::RoundSegment* seg = &pend.segment;
        rs_expect("[22a] a block without a share: a segment without a finder",
                  seg && seg->finder_script.empty());
        rs_expect("[22c] the walk met the tail: share 6 and the accumulated share 5",
                  seg && close_to(work_of(*seg, hexB), 2 * w1) && close_to(seg->total, 2 * w1)
                    && close_to(seg->needed, 2 * w1));
        // Before the commit lands, a share above the new mark is pruned and saved.
        add(7, PA); add(8, PA);
        fc.tails[id_of(7)] = {id_of(8)};
        rec.on_removed(fc, id_of(7), script_of);
        rs_expect("[22m] a newer accumulator is saved first", rec.flush());
        rs_expect("[22m] a save between a walk and its commit writes the walk's segment with its mark",
                  store.load_segment("BIP110", block2).has_value());
        rs_expect("[22m] the older walk's commit stores its segment", rec.commit(pend));
        const auto stored = store.load_segment("BIP110", block2);
        rs_expect("[22l] the second segment is stored under its block hash",
                  stored && seg && stored->work == seg->work);
        const auto acc = store.load_accumulator("BIP110");
        rs_expect("[22m] and leaves the newer stored accumulator (the pruned share 7)",
                  acc.work().count(hexA) && close_to(acc.work().at(hexA), w1) && !rec.walker().dirty());
        rs_expect("[22l] another chain label has no segment for that block",
                  !store.load_segment("BTC", block2).has_value());
    }
    {
        // (n) Removals on one thread, saves on another: after both end and a
        // last save, a restart reads every removal.
        auto db = std::make_shared<core::LevelDBStore>(dir.string(), core::LevelDBOptions{});
        rs_expect("[22n] the LevelDB reopens", db->open());
        constexpr unsigned kRemovals = 2000;
        uint64_t before = 0;
        {
            st::RoundSplitRecorder rec(db, "BIP110");
            before = rec.walker().accumulated_shares();
            FakeChain big;
            for (unsigned n = 0; n < kRemovals; ++n) {
                FakeShare sh;
                sh.m_bits = kBits;
                sh.m_absheight = 100 + n;
                sh.script = PB;
                uint256 id = id_of(n & 0xff);
                id.data()[2] = static_cast<unsigned char>(n >> 8);
                id.data()[3] = 0x6e;
                big.items[id].share.s = sh;
                big.tails[id] = {id_of(1)};
            }
            std::thread remover([&] {
                for (const auto& [id, data] : big.items) {
                    (void)data;
                    rec.on_removed(big, id, script_of);
                }
            });
            bool saves_ok = true;
            std::thread saver([&] {
                for (int i = 0; i < 200; ++i) saves_ok = rec.flush() && saves_ok;
            });
            remover.join();
            saver.join();
            rs_expect("[22n] every save succeeded, and the last one leaves nothing unsaved",
                      saves_ok && rec.flush() && !rec.walker().dirty());
            rs_expect("[22n] every removal is in the walker",
                      rec.walker().accumulated_shares() == before + kRemovals);
        }
        st::RoundSplitRecorder again(db, "BIP110");
        rs_expect("[22n] a restart reads every removal",
                  again.walker().accumulated_shares() == before + kRemovals
                    && again.walker().accumulator().work().count(hexB)
                    && close_to(again.walker().accumulator().work().at(hexB), kRemovals * w1));
    }
    {
        // (p) A failing store: the write is kept and the next save writes it.
        // The mark is at share 6; shares 7 and 8 (A) are held above it.
        const std::string block4(64, '4');
        auto db = std::make_shared<core::LevelDBStore>(dir.string(), core::LevelDBOptions{});
        rs_expect("[22p] the LevelDB reopens", db->open());
        st::RoundSplitRecorder rec(db, "BIP110");
        const auto pend = rec.prepare(fc, id_of(8), true, block4, script_of);
        db->close();
        rs_expect("[22p] with the store closed the commit fails and the segment is kept",
                  pend.walked && !rec.commit(pend) && rec.unwritten() == 1 && rec.walker().dirty());
        rs_expect("[22p] a save fails too while the store is closed", !rec.flush() && rec.unwritten() == 1);
        rs_expect("[22p] the store opens again", db->open());
        st::RoundSplitStore store(*db);
        rs_expect("[22p] nothing of it was stored", !store.load_segment("BIP110", block4).has_value());
        rs_expect("[22p] the next save writes it", rec.flush() && rec.unwritten() == 0 && !rec.walker().dirty());
        const auto stored = store.load_segment("BIP110", block4);
        rs_expect("[22p] the kept segment is stored: shares 8 and 7, finder A",
                  stored && stored->finder_script == hexA && close_to(stored->total, 2 * w1));
        st::RoundSplitRecorder again(db, "BIP110");
        rs_expect("[22p] and the stored mark is its finder",
                  again.walker().mark().set && again.walker().mark().share == id_of(8).GetHex());

        // (q) An accumulator that does not parse, next to a good mark.
        add(9, PB); add(10, PB);
        fc.tails[id_of(9)] = {id_of(10)};
        rec.on_removed(fc, id_of(9), script_of);
        rs_expect("[22q] one pruned share saved", rec.walker().accumulated_shares() == 1 && rec.flush());
        st::RoundSplitRecorder good(db, "BIP110");
        rs_expect("[22q] a good accumulator restores with its share count",
                  good.walker().accumulated_shares() == 1 && !good.walker().accumulator().empty());
        rs_expect("[22q] the stored accumulator is overwritten with bytes that do not parse",
                  db->put(st::RoundSplitStore::accumulator_key("BIP110"), std::vector<uint8_t>{0xff, 0x01}));
        st::RoundSplitRecorder bad(db, "BIP110");
        rs_expect("[22q] it restores empty, with no shares behind it, and the mark stays",
                  bad.walker().accumulator().empty() && bad.walker().accumulated_shares() == 0
                    && bad.walker().mark().set && bad.walker().mark().share == id_of(8).GetHex());
    }
    {
        // (r) A share chain reset under a stored mark: the mark's share is not held.
        auto db = std::make_shared<core::LevelDBStore>(dir.string(), core::LevelDBOptions{});
        rs_expect("[22r] the LevelDB reopens", db->open());
        st::RoundSplitRecorder rec(db, "BIP110");   // mark: share 8
        FakeChain fresh;
        for (unsigned n = 1; n <= 3; ++n) {
            FakeShare sh;
            sh.m_prev_hash = n > 1 ? id_of(100 + n - 1) : uint256::ZERO;
            sh.m_bits = kBits;
            sh.m_absheight = n;
            sh.script = PB;
            fresh.items[id_of(100 + n)].share.s = sh;
        }
        const auto pend = rec.prepare(fresh, id_of(103), true, std::string(64, '5'), script_of);
        rs_expect("[22r] the recorder drops a mark whose share the chain does not hold, and walks",
                  pend.walked && close_to(pend.segment.total, 3 * w1) && pend.segment.finder_script == hexB
                    && rec.walker().mark().share == id_of(103).GetHex());
    }
    {
        // (s) The removal rule on a real ShareChain (remove() branches 1..4).
        // Shares 1-2-3-4-5 in a line; 6 is a second child of 4 and 12 a second
        // child of 1. Heads: 5, 6, 12.
        auto db = std::make_shared<core::LevelDBStore>(dir.string(), core::LevelDBOptions{});
        rs_expect("[22s] the LevelDB reopens", db->open());
        st::RoundSplitRecorder rec(db, "REAL");
        bip110::pool::ShareChain chain;
        auto real = [&](unsigned n, unsigned prev, uint32_t absheight, unsigned char fill) {
            auto* sh = new bip110::pool::MergedMiningShare(id_of(200 + n), prev ? id_of(200 + prev) : uint256::ZERO);
            sh->m_bits = kBits;
            sh->m_max_bits = kBits;
            sh->m_absheight = absheight;
            sh->m_pubkey_type = 1;
            std::memset(sh->m_pubkey_hash.data(), fill, 20);
            chain.add(sh);
        };
        real(1, 0, 1, 0xa1); real(2, 1, 2, 0xa2); real(12, 1, 2, 0xac); real(3, 2, 3, 0xa3);
        real(4, 3, 4, 0xa4); real(5, 4, 5, 0xa5); real(6, 4, 5, 0xa6);
        chain.on_removed([&](const uint256& h) {
            rec.on_removed(chain, h, bip110::stratum::RoundShareScript{});
        });
        const auto has = [&](unsigned char fill) {
            return rec.walker().accumulator().work().count(HexStr(p2wpkh_of(fill))) != 0;
        };
        rs_expect("[22s] a fork's head is removed", chain.remove(id_of(206)));
        rs_expect("[22s] a head's removal is not accumulated", rec.walker().accumulated_shares() == 0);
        rs_expect("[22s] the tail's only child is removed (branch 3)", chain.remove(id_of(201)));
        rs_expect("[22s] it is accumulated under its script",
                  rec.walker().accumulated_shares() == 1 && has(0xa1)
                    && close_to(rec.walker().accumulator().work().at(HexStr(p2wpkh_of(0xa1))), w1));
        rs_expect("[22s] one of the tail's two children, with shares above it, is removed (branch 4)",
                  chain.remove(id_of(202)));
        rs_expect("[22s] it is accumulated", rec.walker().accumulated_shares() == 2 && has(0xa2));
        rs_expect("[22s] the other child, a head with nothing above it, is removed (branch 1)",
                  chain.remove(id_of(212)));
        rs_expect("[22s] it is not accumulated: two shares, the scripts of 1 and 2 only",
                  rec.walker().accumulated_shares() == 2 && !has(0xac) && !has(0xa6)
                    && rec.walker().accumulator().work().size() == 2);
    }
    {
        // (u) A prune far below a held finder: shares 1..6 in a line, the
        // finder at 6, a held window of 2. Pruning share 1 (5 below the
        // mark) keeps the mark, and share 1 is not accumulated.
        auto db = std::make_shared<core::LevelDBStore>(dir.string(), core::LevelDBOptions{});
        rs_expect("[22u] the LevelDB reopens", db->open());
        st::RoundSplitRecorder rec(db, "HELD", /*held_window=*/2);
        bip110::pool::ShareChain chain;
        for (unsigned n = 1; n <= 6; ++n) {
            auto* sh = new bip110::pool::MergedMiningShare(id_of(300 + n), n > 1 ? id_of(300 + n - 1) : uint256::ZERO);
            sh->m_bits = kBits;
            sh->m_max_bits = kBits;
            sh->m_absheight = n;
            sh->m_pubkey_type = 1;
            std::memset(sh->m_pubkey_hash.data(), 0xb0 + n, 20);
            chain.add(sh);
        }
        chain.on_removed([&](const uint256& h) {
            rec.on_removed(chain, h, bip110::stratum::RoundShareScript{});
        });
        const auto pend = rec.prepare(chain, id_of(306), true, std::string(64, '6'),
                                      bip110::stratum::RoundShareScript{});
        rs_expect("[22u] the finder at 6 is the mark", pend.walked && rec.walker().mark().set
                    && rec.walker().mark().share == id_of(306).GetHex());
        rs_expect("[22u] share 1 is pruned from the tail", chain.remove(id_of(301)));
        rs_expect("[22u] the mark stays at the held finder and share 1 is not accumulated",
                  rec.walker().mark().set && rec.walker().mark().share == id_of(306).GetHex()
                    && rec.walker().accumulated_shares() == 0);
    }
    std::filesystem::remove_all(dir, ec);
}


// ── (23) the ordered round-record queue ─────────────────────────────────────

namespace qst = c2pool::storage;
using QClock = std::chrono::steady_clock;
using std::chrono::milliseconds;

struct QTracker {
    bip110::pool::ShareChain chain;
};

// The node the queue reads: read_tracker() is a try-lock, as a lane's is.
struct QNode {
    std::shared_mutex mtx;
    QTracker tracker;
    uint256 best;                        // written under the exclusive lock
    std::atomic<int> reads{0};           // read_tracker() calls
    std::atomic<int> busy_reads{0};      // those that met a busy tracker
    std::atomic<bool> read_throws{false};

    struct Guard {
        std::shared_lock<std::shared_mutex> lock;
        QTracker* t;
        explicit operator bool() const { return lock.owns_lock(); }
        QTracker* operator->() { return t; }
        QTracker& operator*() { return *t; }
    };
    Guard read_tracker()
    {
        ++reads;
        if (read_throws.load()) throw std::runtime_error("read_tracker");
        Guard g{std::shared_lock<std::shared_mutex>(mtx, std::try_to_lock), &tracker};
        if (!g) ++busy_reads;
        return g;
    }
};

struct QHooks {
    std::atomic<int> throw_fill{-1};     // a share script with this fill byte throws
    std::atomic<bool> best_throws{false};
    std::function<void()> in_walk;       // called from the script read (set while no drain runs)
};

struct QBest {
    std::shared_ptr<QHooks> hooks;
    uint256 operator()(QNode& node, QNode::Guard&) const
    {
        if (hooks && hooks->best_throws.load()) throw std::runtime_error("best share");
        return node.best;
    }
};

struct QScript {
    std::shared_ptr<QHooks> hooks;
    std::vector<unsigned char> operator()(const auto* share) const
    {
        std::vector<unsigned char> script = bip110::stratum::RoundShareScript{}(share);
        if (hooks) {
            const int fill = hooks->throw_fill.load();
            if (fill >= 0 && script.size() > 2 && script[2] == static_cast<unsigned char>(fill))
                throw std::runtime_error("share script");
            if (hooks->in_walk) hooks->in_walk();
        }
        return script;
    }
};

using Queue = qst::RoundRecordQueue<QNode, QBest, QScript>;

constexpr uint32_t kQBits = 0x207fffffu;

uint256 qid(unsigned n)
{
    uint256 u;
    std::memset(u.data(), 0, 32);
    u.data()[0] = static_cast<unsigned char>(n & 0xff);
    u.data()[1] = static_cast<unsigned char>(n >> 8);
    u.data()[2] = 0x51;
    return u;
}

std::string qblock(unsigned n)
{
    char buf[65];
    std::snprintf(buf, sizeof(buf), "%064x", 0xb10c0000u + n);
    return std::string(buf);
}

// The script (hex) of the share added with `fill`.
std::string qscript(unsigned fill) { return HexStr(p2wpkh_of(static_cast<unsigned char>(fill))); }

qst::RoundReport qrep(const std::string& block, const uint256& start, bool finder, int tries = 0,
                      bool from_best = false)
{
    qst::RoundReport r;
    r.block_hash = block;
    r.start = start;
    r.start_is_finder = finder;
    r.share_tries = tries;
    r.absent_walks_from_best = from_best;
    return r;
}

qst::RoundQueueTiming qtiming(int settle_ms, int settle_max_ms, int retry_ms, int busy_tries)
{
    qst::RoundQueueTiming t;
    t.settle = milliseconds(settle_ms);
    t.settle_max = milliseconds(settle_max_ms);
    t.retry = milliseconds(retry_ms);
    t.busy_tries = busy_tries;
    return t;
}

// The queue's own mutex is free: another thread takes it at once.
bool queue_mutex_free(const std::shared_ptr<Queue>& q)
{
    auto done = std::make_shared<std::promise<void>>();
    auto fut = done->get_future();
    std::thread([q, done] {
        (void)q->pending();
        done->set_value();
    }).detach();
    return fut.wait_for(milliseconds(3000)) == std::future_status::ready;
}

// The tracker's lock is free: another thread takes it exclusively at once.
bool tracker_lock_free(std::shared_mutex& mtx)
{
    bool is_free = false;
    std::thread probe([&] {
        std::unique_lock<std::shared_mutex> lk(mtx, std::try_to_lock);
        is_free = lk.owns_lock();
    });
    probe.join();
    return is_free;
}

// One queue over its own node, recorder (chain label `label`) and IO context.
struct QRig {
    std::shared_ptr<core::LevelDBStore> db;
    std::string label;
    QNode node;
    std::shared_ptr<QHooks> hooks = std::make_shared<QHooks>();
    std::shared_ptr<qst::RoundSplitRecorder> rec;
    boost::asio::io_context io;
    std::optional<boost::asio::executor_work_guard<boost::asio::io_context::executor_type>> work;
    std::shared_ptr<Queue> q;
    std::thread th;

    QRig(std::shared_ptr<core::LevelDBStore> db_, std::string label_, qst::RoundQueueTiming timing)
        : db(std::move(db_)), label(std::move(label_))
    {
        rec = std::make_shared<qst::RoundSplitRecorder>(db, label);
        q = Queue::create(io, &node, rec, QBest{hooks}, QScript{hooks}, "KAT-ROUND", timing);
    }
    ~QRig() { stop(); }

    void start()
    {
        work.emplace(boost::asio::make_work_guard(io));
        th = std::thread([this] { io.run(); });
    }
    void stop()
    {
        work.reset();
        io.stop();
        if (th.joinable()) th.join();
    }

    // Reports that arrive together: one IO task puts them all on the queue.
    // Returns once that task has run.
    void burst(std::vector<qst::RoundReport> reports)
    {
        auto ran = std::make_shared<std::promise<void>>();
        auto fut = ran->get_future();
        boost::asio::post(io, [queue = q, reports = std::move(reports), ran]() mutable {
            for (auto& r : reports) queue->report_on_io(std::move(r));
            ran->set_value();
        });
        fut.wait_for(milliseconds(10000));
    }

    // Add a share under the tracker's exclusive lock; `prev` 0: no parent.
    void share(unsigned n, unsigned prev, uint32_t absheight, unsigned fill)
    {
        std::unique_lock<std::shared_mutex> lk(node.mtx);
        auto* sh = new bip110::pool::MergedMiningShare(qid(n), prev ? qid(prev) : uint256::ZERO);
        sh->m_bits = kQBits;
        sh->m_max_bits = kQBits;
        sh->m_absheight = absheight;
        sh->m_pubkey_type = 1;
        std::memset(sh->m_pubkey_hash.data(), static_cast<int>(fill & 0xff), 20);
        node.tracker.chain.add(sh);
    }
    // Shares from..to in a line: share n at absheight n, on n - 1, script fill n.
    void line(unsigned from, unsigned to)
    {
        for (unsigned n = from; n <= to; ++n) share(n, n > 1 ? n - 1 : 0, n, n);
    }
    void set_best(unsigned n)
    {
        std::unique_lock<std::shared_mutex> lk(node.mtx);
        node.best = qid(n);
    }

    std::optional<core::luck::RoundSegment> seg(const std::string& block)
    {
        qst::RoundSplitStore store(*db);
        return store.load_segment(label, block);
    }
    std::optional<core::luck::RoundSegment> wait_seg(const std::string& block, int ms = 5000)
    {
        std::optional<core::luck::RoundSegment> s;
        for (int waited = 0; waited <= ms && !(s = seg(block)); waited += 20)
            std::this_thread::sleep_for(milliseconds(20));
        return s;
    }
    // A task posted now runs within `ms`.
    bool io_free(int ms = 300)
    {
        auto ran = std::make_shared<std::promise<void>>();
        auto fut = ran->get_future();
        boost::asio::post(io, [ran] { ran->set_value(); });
        return fut.wait_for(milliseconds(ms)) == std::future_status::ready;
    }
    template <class Pred>
    bool wait_for(Pred pred, int ms = 5000)
    {
        for (int waited = 0; waited <= ms; waited += 10) {
            if (pred()) return true;
            std::this_thread::sleep_for(milliseconds(10));
        }
        return pred();
    }
};

void queue_rules()
{
    std::printf("(23) round segments: the ordered record queue\n");
    const double w1 = qst::round_split_share_work(kQBits);
    const auto empty_row = [](const std::optional<core::luck::RoundSegment>& s) {
        return s && s->total == 0.0 && s->work.empty() && s->finder_script.empty();
    };

    const std::filesystem::path dir = std::filesystem::temp_directory_path()
        / ("c2pool_bip110_round_queue_kat_" + std::to_string(::getpid()));
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    auto db = std::make_shared<core::LevelDBStore>(dir.string(), core::LevelDBOptions{});
    rs_expect("[23] the temporary LevelDB opens", db->open());

    {   // k: the constants
        using T = qst::RoundQueueTiming;
        rs_expect("[23k] the drain settles 2 s after the latest report, 10 s at most after the first",
                  T::kSettle == std::chrono::seconds(2) && T::kSettleMax == std::chrono::seconds(10));
        rs_expect("[23k] a busy tracker or a waiting report is tried again after 1 s, a busy one 30 times",
                  T::kRetry == std::chrono::seconds(1) && T::kBusyTries == 30);
        QNode node;
        boost::asio::io_context io;
        auto rec = std::make_shared<qst::RoundSplitRecorder>(db, "QK");
        const auto q = Queue::create(io, &node, rec);
        rs_expect("[23k] drain_now() tries a busy tracker again 20 times, 50 ms apart",
                  T::kFinalBusyTries == 20 && T::kFinalBusyWait == milliseconds(50));
        rs_expect("[23k] a queue made without a timing runs on those values",
                  q->timing().settle == T::kSettle && q->timing().settle_max == T::kSettleMax
                    && q->timing().retry == T::kRetry && q->timing().busy_tries == T::kBusyTries);
        const qst::RoundReport probe{};   // built outside noexcept(): only the calls are checked
        rs_expect("[23h] report() and drain_now() are noexcept",
                  noexcept(q->report(probe)) && noexcept(q->drain_now()));
    }

    {   // a: report appends and posts the arm
        QRig g(db, "QA", qtiming(1000, 3000, 100, 3));   // no drain is due while the tasks are polled
        g.line(1, 3);
        const std::string b1 = qblock(0xa1), b2 = qblock(0xa2);
        g.q->report(qrep(b1, qid(3), true));
        rs_expect("[23a] report() alone puts the report on the pending list, reads no tracker and stores nothing",
                  g.q->pending() == 1 && g.node.reads.load() == 0 && g.q->stats().drains == 0
                    && !g.seg(b1).has_value() && !g.rec->walker().mark().set);
        {
            std::unique_lock<std::shared_mutex> hold(g.node.mtx);
            const auto t0 = QClock::now();
            g.q->report(qrep(b2, qid(2), true));
            rs_expect("[23a] report() returns at once while the tracker is locked exclusively",
                      QClock::now() - t0 < milliseconds(200) && g.node.reads.load() == 0
                        && g.q->pending() == 2);
        }
        g.io.poll();   // the posted arm tasks, nothing else is due yet
        rs_expect("[23a] the posted task only arms the timer: no tracker read, no drain, no row",
                  g.q->pending() == 2 && g.node.reads.load() == 0 && g.q->stats().drains == 0
                    && !g.seg(b1).has_value() && !g.seg(b2).has_value());
        const std::string b3 = qblock(0xa3);
        size_t after_on_io = 0;
        boost::asio::post(g.io, [&] {
            g.q->report_on_io(qrep(b3, qid(1), true));
            after_on_io = g.q->pending();
        });
        g.io.poll();
        rs_expect("[23a] report_on_io() queues the report within its caller's task: no drain, no row",
                  after_on_io == 3 && g.node.reads.load() == 0 && g.q->stats().drains == 0
                    && !g.seg(b3).has_value());
        g.start();
        const auto s3 = g.wait_seg(b3);
        const auto s1 = g.wait_seg(b1), s2 = g.wait_seg(b2);
        rs_expect("[23a] the drain records all three: the oldest start share first",
                  s3 && close_to(s3->total, w1) && s3->finder_script == qscript(1));
        rs_expect("[23a] and the two posted by report(), a round of one share each",
                  s1 && s2 && close_to(s2->total, w1) && close_to(s1->total, w1)
                    && s1->finder_script == qscript(3) && s2->finder_script == qscript(2)
                    && g.q->pending() == 0);
    }

    {   // a: a report is pending without the IO context: drain_now() records it
        QRig g(db, "QS", qtiming(150, 600, 100, 3));
        g.line(1, 3);
        const std::string b = qblock(0xa8);
        g.q->report(qrep(b, qid(3), true));
        g.q->drain_now();   // the IO context of this queue never runs
        const auto s = g.seg(b);
        rs_expect("[23a] report() then drain_now(), the IO context never run: the block's segment is stored",
                  s && close_to(s->total, 3 * w1) && s->finder_script == qscript(3)
                    && g.q->pending() == 0 && g.q->stats().walked == 1
                    && g.rec->walker().mark().share == qid(3).GetHex());
    }

    {   // b: one burst, newest first
        QRig g(db, "QB", qtiming(150, 600, 100, 3));
        g.line(1, 6);
        const std::string older = qblock(0xb1), newer = qblock(0xb2);
        g.q->report(qrep(newer, qid(6), true));
        g.q->report(qrep(older, qid(3), true));
        g.start();
        const auto so = g.wait_seg(older), sn = g.wait_seg(newer);
        rs_expect("[23b] the older block's round is its own: shares 3, 2, 1 and its finder",
                  so && close_to(so->total, 3 * w1) && so->finder_script == qscript(3)
                    && so->work.count(qscript(1)) && so->work.count(qscript(2)) && so->work.count(qscript(3)));
        rs_expect("[23b] the newer block's round is its own: shares 6, 5, 4 and its finder",
                  sn && close_to(sn->total, 3 * w1) && sn->finder_script == qscript(6) && sn->work.size() == 3
                    && sn->work.count(qscript(4)) && sn->work.count(qscript(5)) && sn->work.count(qscript(6)));
        rs_expect("[23b] one drain walked both and the mark is the newer finder",
                  g.q->stats().drains == 1 && g.q->stats().walked == 2
                    && g.rec->walker().mark().share == qid(6).GetHex());

        // Equal start shares go in arrival order; a lower one reported last goes first.
        g.line(7, 8);
        const std::string x = qblock(0xb3), y = qblock(0xb4), z = qblock(0xb5);
        g.burst({qrep(x, qid(8), true), qrep(y, qid(8), true), qrep(z, qid(7), true)});
        const auto sx = g.wait_seg(x), sy = g.wait_seg(y), sz = g.wait_seg(z);
        rs_expect("[23b] the lower start share reported last is walked first (share 7 alone)",
                  sz && close_to(sz->total, w1) && sz->finder_script == qscript(7));
        rs_expect("[23b] of two reports on one start share the first to arrive has the round",
                  sx && close_to(sx->total, w1) && sx->finder_script == qscript(8) && empty_row(sy));
    }

    {   // b: 24 reports on one start share, other start shares in between
        constexpr unsigned kTies = 24;
        QRig g(db, "QT", qtiming(150, 600, 100, 3));
        g.line(1, 10);
        const std::string lo = qblock(0xb6), mid = qblock(0xb7), hi = qblock(0xb8);
        g.q->report(qrep(lo, qid(5), true));
        for (unsigned k = 0; k < kTies; ++k) {
            g.q->report(qrep(qblock(0x300 + k), qid(8), true));
            if (k == 3) g.q->report(qrep(mid, qid(9), true));
            if (k == 11) g.q->report(qrep(hi, qid(10), true));
        }
        g.start();
        const auto s_first = g.wait_seg(qblock(0x300));
        unsigned empty_rest = 0;
        for (unsigned k = 1; k < kTies; ++k)
            if (empty_row(g.wait_seg(qblock(0x300 + k)))) ++empty_rest;
        const auto s_lo = g.wait_seg(lo), s_mid = g.wait_seg(mid), s_hi = g.wait_seg(hi);
        rs_expect("[23b] of 24 reports on one start share the first to arrive has the whole round (shares 8, 7, 6)",
                  s_first && close_to(s_first->total, 3 * w1) && s_first->finder_script == qscript(8));
        rs_expect("[23b] and the 23 after it have empty segments", empty_rest == kTies - 1);
        rs_expect("[23b] the start shares below and above them keep their own rounds",
                  s_lo && close_to(s_lo->total, 5 * w1) && s_mid && close_to(s_mid->total, w1)
                    && s_hi && close_to(s_hi->total, w1) && g.q->stats().drains == 1
                    && g.q->stats().walked == 4);
    }

    {   // l: one walk per block in a drain
        QRig g(db, "QL", qtiming(150, 600, 100, 3));
        g.line(1, 5);
        const std::string b = qblock(0xba), c = qblock(0xbb);
        // The block's job share first (no finder), then its finding share.
        g.q->report(qrep(b, qid(4), false));
        g.q->report(qrep(b, qid(5), true));
        g.start();
        const auto sb = g.wait_seg(b);
        rs_expect("[23l] a block reported with its job's share and then its finding share: the finder's full round",
                  sb && close_to(sb->total, 5 * w1) && sb->finder_script == qscript(5) && sb->work.size() == 5
                    && g.rec->walker().mark().share == qid(5).GetHex());
        rs_expect("[23l] one walk for the two reports", g.q->stats().walked == 1 && g.q->stats().merged == 1
                    && g.q->stats().empty == 0);
        // A finder start that is not held, then a held start without a finder.
        g.line(6, 7);
        g.burst({qrep(c, qid(99), true), qrep(c, qid(7), false)});
        const auto sc = g.wait_seg(c);
        rs_expect("[23l] a held start share goes before a finder start that is not held",
                  sc && close_to(sc->total, 2 * w1) && sc->finder_script.empty()
                    && g.q->stats().walked == 2 && g.q->stats().merged == 2 && g.q->stats().empty == 0);
    }

    {   // l: one row per block on the paths that walk nothing
        // The busy tries run out (none to spend): the drain gives up at once.
        QRig g(db, "QLB", qtiming(50, 600, 50, 0));
        g.line(1, 2);
        const std::string b = qblock(0xbc);
        {
            std::unique_lock<std::shared_mutex> hold(g.node.mtx);
            g.q->report(qrep(b, qid(2), true));
            g.q->report(qrep(b, qid(2), true));
            g.start();
            g.wait_for([&] {
                const auto st = g.q->stats();
                return g.q->pending() == 0 && st.busy_exhausted == 1 && st.empty + st.merged >= 2;
            });
            g.stop();
        }
        const auto st = g.q->stats();
        rs_expect("[23l] tracker busy past its tries: a block reported twice gets one empty row, the other report merged",
                  empty_row(g.seg(b)) && st.busy_exhausted == 1 && st.walked == 0 && st.empty == 1
                    && st.merged == 1);
    }
    {   // l: a tracker read that throws, drain_now()
        QRig g(db, "QLT", qtiming(60000, 600000, 60000, 3));   // no timer fires in this case
        g.line(1, 2);
        g.node.read_throws.store(true);
        const std::string b = qblock(0xbd);
        g.q->report(qrep(b, qid(2), true));
        g.q->report(qrep(b, qid(2), true));
        g.q->drain_now();
        const auto st = g.q->stats();
        rs_expect("[23l] a tracker read that throws: a block reported twice gets one empty row, the other report merged",
                  empty_row(g.seg(b)) && g.q->pending() == 0 && st.walked == 0 && st.empty == 1
                    && st.merged == 1);
        g.io.poll();
    }
    {   // l: a queue without a node, drain_now()
        boost::asio::io_context io;
        auto rec = std::make_shared<qst::RoundSplitRecorder>(db, "QLN");
        auto q = Queue::create(io, nullptr, rec, QBest{}, QScript{}, "KAT-ROUND",
                               qtiming(60000, 600000, 60000, 3));
        const std::string b = qblock(0xbe);
        q->report(qrep(b, qid(2), true));
        q->report(qrep(b, qid(2), true));
        q->drain_now();
        const auto st = q->stats();
        qst::RoundSplitStore store(*db);
        rs_expect("[23l] a queue without a node: a block reported twice gets one empty row, the other report merged",
                  empty_row(store.load_segment("QLN", b)) && q->pending() == 0 && st.walked == 0
                    && st.empty == 1 && st.merged == 1);
        io.poll();
    }

    {   // g: the locks during the walk and the commit
        QRig g(db, "QG", qtiming(150, 600, 100, 3));
        g.line(1, 3);
        auto walk_seen = std::make_shared<std::atomic<bool>>(false);
        auto walk_guarded = std::make_shared<std::atomic<bool>>(false);
        auto walk_queue_free = std::make_shared<std::atomic<bool>>(false);
        auto write_seen = std::make_shared<std::atomic<bool>>(false);
        auto write_tracker_free = std::make_shared<std::atomic<bool>>(false);
        auto write_queue_free = std::make_shared<std::atomic<bool>>(false);
        std::weak_ptr<Queue> wq = g.q;
        QNode* node = &g.node;
        // Both probes take their lock on a thread of their own.
        g.hooks->in_walk = [=] {
            if (walk_seen->exchange(true)) return;
            walk_guarded->store(!tracker_lock_free(node->mtx));
            if (auto q = wq.lock()) walk_queue_free->store(queue_mutex_free(q));
        };
        g.rec->before_write_for_test = [=] {
            if (write_seen->exchange(true)) return;
            write_tracker_free->store(tracker_lock_free(node->mtx));
            if (auto q = wq.lock()) write_queue_free->store(queue_mutex_free(q));
        };
        const std::string b = qblock(0xc1);
        g.q->report(qrep(b, qid(3), true));
        g.start();
        const auto s = g.wait_seg(b);
        rs_expect("[23g] the walk runs under the tracker's guard", s && walk_seen->load() && walk_guarded->load());
        rs_expect("[23g] the queue's own mutex is free while the tracker's guard is held",
                  walk_queue_free->load());
        rs_expect("[23g] the commit runs with the tracker's lock free",
                  write_seen->load() && write_tracker_free->load());
        rs_expect("[23g] the queue's own mutex is free while the recorder writes", write_queue_free->load());
        g.stop();
        g.rec->before_write_for_test = nullptr;
        g.hooks->in_walk = nullptr;
    }

    {   // c: a waiting start share holds the later reports
        QRig g(db, "QC", qtiming(150, 600, 150, 3));
        // Held: 1, 2, 3 and, above the missing 4 and 5, shares 6 and 7.
        g.line(1, 3);
        g.share(6, 5, 6, 6);
        g.share(7, 6, 7, 7);
        const std::string a = qblock(0xd1), c = qblock(0xd2);
        g.q->report(qrep(a, qid(5), true, /*tries=*/200));   // its share is not held yet
        g.q->report(qrep(c, qid(7), true));                   // a later block, share held
        g.start();
        const bool waited = g.wait_for([&] { return g.q->stats().share_waits >= 2; });
        rs_expect("[23c] while one report waits for its start share nothing is walked or stored",
                  waited && g.q->stats().walked == 0 && !g.seg(a).has_value() && !g.seg(c).has_value()
                    && !g.rec->walker().mark().set);
        g.share(4, 3, 4, 4);
        g.share(5, 4, 5, 5);
        const auto sa = g.wait_seg(a), sc = g.wait_seg(c);
        rs_expect("[23c] once the share is held the waiting block goes first: shares 5..1, its finder",
                  sa && close_to(sa->total, 5 * w1) && sa->finder_script == qscript(5));
        rs_expect("[23c] and the later block has its own round: shares 7 and 6",
                  sc && close_to(sc->total, 2 * w1) && sc->finder_script == qscript(7) && sc->work.size() == 2
                    && g.rec->walker().mark().share == qid(7).GetHex());
    }

    {   // d: a start share that never arrives; a null start share
        QRig g(db, "QD", qtiming(100, 600, 100, 3));
        g.line(1, 4);
        g.set_best(4);
        g.start();
        const std::string e = qblock(0xe1), f = qblock(0xe2), n = qblock(0xe3);
        g.q->report(qrep(e, qid(50), true, /*tries=*/2, /*from_best=*/false));
        const auto se = g.wait_seg(e);
        rs_expect("[23d] a start share that never arrives: an empty segment after its 2 tries",
                  empty_row(se) && g.q->stats().share_waits == 2 && g.q->stats().walked == 0
                    && !g.rec->walker().mark().set);
        g.q->report(qrep(f, qid(51), true, /*tries=*/1, /*from_best=*/true));
        const auto sf = g.wait_seg(f);
        rs_expect("[23d] with absent_walks_from_best: the walk from the best share, without a finder",
                  sf && close_to(sf->total, 4 * w1) && sf->finder_script.empty()
                    && g.q->stats().share_waits == 3 && g.rec->walker().mark().share == qid(4).GetHex());
        g.line(5, 6);
        g.set_best(6);
        g.q->report(qrep(n, uint256::ZERO, /*finder=*/true));
        const auto sn = g.wait_seg(n);
        rs_expect("[23d] a null start share: the walk from the best share, never a finder",
                  sn && close_to(sn->total, 2 * w1) && sn->finder_script.empty()
                    && g.rec->walker().mark().share == qid(6).GetHex());
    }

    {   // e: a busy tracker
        QRig g(db, "QE", qtiming(100, 600, 200, 30));
        g.line(1, 3);
        const std::string h1 = qblock(0xf1), h2 = qblock(0xf2);
        {
            std::unique_lock<std::shared_mutex> hold(g.node.mtx);
            g.q->report(qrep(h1, qid(3), true));
            g.q->report(qrep(h2, qid(2), true));
            g.start();
            const bool tried = g.wait_for([&] { return g.node.busy_reads.load() >= 1; });
            rs_expect("[23e] a drain that meets a busy tracker stores nothing",
                      tried && !g.seg(h1).has_value() && !g.seg(h2).has_value());
            rs_expect("[23e] the IO context stays free while the drain waits for the tracker", g.io_free());
        }
        const auto s1 = g.wait_seg(h1), s2 = g.wait_seg(h2);
        rs_expect("[23e] after the lock is released a retry walks both, oldest first",
                  s1 && s2 && close_to(s2->total, 2 * w1) && close_to(s1->total, w1)
                    && g.q->stats().busy_retries >= 1 && g.q->stats().busy_exhausted == 0);
    }
    {   // e: the busy tries run out
        QRig g(db, "QX", qtiming(100, 600, 200, 3));
        g.line(1, 3);
        const std::string x1 = qblock(0x101), x2 = qblock(0x102), x3 = qblock(0x103);
        {
            std::unique_lock<std::shared_mutex> hold(g.node.mtx);
            g.q->report(qrep(x1, qid(3), true));
            g.q->report(qrep(x2, qid(2), true));
            const auto t0 = QClock::now();
            g.start();
            const auto s1 = g.wait_seg(x1, 20000), s2 = g.wait_seg(x2, 20000);
            const auto spent = QClock::now() - t0;
            rs_expect("[23e] 3 busy tries: the tracker is read 4 times, 3 retries apart",
                      g.node.reads.load() == 4 && g.node.busy_reads.load() == 4
                        && g.q->stats().busy_retries == 3 && g.q->stats().busy_exhausted == 1
                        && spent >= milliseconds(3 * 200));
            rs_expect("[23e] then every pending report gets an empty segment, with the tracker still busy",
                      empty_row(s1) && empty_row(s2) && !g.rec->walker().mark().set && g.q->pending() == 0);
            rs_expect("[23e] the IO context is free afterwards", g.io_free());
        }
        g.q->report(qrep(x3, qid(3), true));
        const auto s3 = g.wait_seg(x3);
        rs_expect("[23e] a later report is walked as usual", s3 && close_to(s3->total, 3 * w1));
    }

    {   // e: a tracker read that succeeds gives the next busy episode its full tries
        QRig g(db, "QR", qtiming(100, 600, 300, 4));
        g.line(1, 3);
        const std::string r1 = qblock(0x108), r2 = qblock(0x109);
        {
            std::unique_lock<std::shared_mutex> hold(g.node.mtx);
            g.q->report(qrep(r1, qid(2), true));
            g.start();
            const bool tried = g.wait_for([&] { return g.q->stats().busy_retries >= 1; });
            rs_expect("[23e] a first busy episode spends a busy try", tried);
        }
        const auto s1 = g.wait_seg(r1);
        rs_expect("[23e] and ends with the walk once the tracker is free",
                  s1 && close_to(s1->total, 2 * w1) && g.q->stats().busy_exhausted == 0);
        const uint64_t retries_before = g.q->stats().busy_retries;
        {
            std::unique_lock<std::shared_mutex> hold(g.node.mtx);
            g.q->report(qrep(r2, qid(3), true));
            const auto s2 = g.wait_seg(r2, 20000);
            rs_expect("[23e] the next busy episode has all 4 tries again before its empty segment",
                      empty_row(s2) && g.q->stats().busy_retries == retries_before + 4
                        && g.q->stats().busy_exhausted == 1);
        }
    }

    {   // f: the settle delay follows the latest report
        QRig g(db, "QF", qtiming(600, 5000, 100, 3));
        g.line(1, 2);
        auto first_write = std::make_shared<std::atomic<int64_t>>(0);
        g.rec->before_write_for_test = [first_write] {
            int64_t none = 0;
            first_write->compare_exchange_strong(none, QClock::now().time_since_epoch().count());
        };
        g.start();
        const std::string a = qblock(0x111), b = qblock(0x112);
        const auto t_a = QClock::now();
        g.q->report(qrep(a, qid(1), true));
        std::this_thread::sleep_for(milliseconds(300));
        const auto t_b = QClock::now();
        // A reporter held up for a settle delay has its first report drained alone: not judged then.
        const bool held_up = t_b - t_a >= milliseconds(550);
        g.q->report(qrep(b, qid(2), true));
        const auto sa = g.wait_seg(a), sb = g.wait_seg(b);
        const QClock::time_point wrote{QClock::duration(first_write->load())};
        rs_expect("[23f] the drain runs a full settle delay after the latest report",
                  first_write->load() != 0
                    && (held_up || (wrote - t_b >= milliseconds(600) && wrote - t_b < milliseconds(600 + 2000))));
        rs_expect("[23f] and takes both reports in one drain",
                  sa && sb && close_to(sa->total, w1) && close_to(sb->total, w1)
                    && (held_up || g.q->stats().drains == 1));
        g.stop();
        g.rec->before_write_for_test = nullptr;
    }
    {   // f: at most the settle maximum after the first pending report
        QRig g(db, "QM", qtiming(400, 1200, 100, 3));
        constexpr unsigned kStream = 32;
        g.line(1, kStream);
        auto first_write = std::make_shared<std::atomic<int64_t>>(0);
        g.rec->before_write_for_test = [first_write] {
            int64_t none = 0;
            first_write->compare_exchange_strong(none, QClock::now().time_since_epoch().count());
        };
        g.start();
        // 32 reports, 150 ms apart (4.65 s): each arrives inside the settle delay of the one before.
        const auto t0 = QClock::now();
        auto last = t0;
        QClock::duration max_gap{};
        for (unsigned i = 1; i <= kStream; ++i) {
            const auto now = QClock::now();
            max_gap = std::max(max_gap, now - last);
            last = now;
            g.q->report(qrep(qblock(0x120 + i), qid(i), true));
            if (i < kStream) std::this_thread::sleep_for(milliseconds(150));
        }
        bool all = true;
        for (unsigned i = 1; i <= kStream; ++i) {
            const auto s = g.wait_seg(qblock(0x120 + i));
            all = all && s && close_to(s->total, w1) && s->finder_script == qscript(i);
        }
        const QClock::time_point wrote{QClock::duration(first_write->load())};
        rs_expect("[23f] the first drain runs while reports still arrive: by the settle maximum",
                  first_write->load() != 0 && wrote < last && wrote - t0 < milliseconds(4000));
        // A reporter held up for a settle delay lets the drain run earlier: not judged then.
        rs_expect("[23f] and not before the settle maximum after the first report",
                  max_gap >= milliseconds(350) || wrote - t0 >= milliseconds(1200));
        rs_expect("[23f] every report of the stream has its own round", all && g.q->stats().drains >= 2);
        g.stop();
        g.rec->before_write_for_test = nullptr;
    }

    {   // h: nothing thrown leaves a drain
        QRig g(db, "QH", qtiming(100, 600, 100, 30));
        g.line(1, 3);
        g.share(12, 1, 2, 0xee);   // a fork share off share 1
        g.set_best(3);
        g.start();
        // A share script that throws: the fork share's.
        g.hooks->throw_fill.store(0xee);
        const std::string u1 = qblock(0x141), u2 = qblock(0x142);
        g.burst({qrep(u1, qid(12), true), qrep(u2, qid(3), true)});
        const auto su1 = g.wait_seg(u1), su2 = g.wait_seg(u2);
        rs_expect("[23h] a report whose walk throws gets an empty segment",
                  empty_row(su1) && g.io_free());
        rs_expect("[23h] and the report after it in the same drain has its walk (shares 3, 2, 1)",
                  su2 && close_to(su2->total, 3 * w1) && su2->finder_script == qscript(3)
                    && g.q->stats().drains == 1);
        // A best-share read that throws.
        g.share(4, 3, 4, 4);
        g.hooks->best_throws.store(true);
        const std::string v1 = qblock(0x143), v2 = qblock(0x144);
        g.burst({qrep(v1, uint256::ZERO, false), qrep(v2, qid(4), true)});
        const auto sv1 = g.wait_seg(v1), sv2 = g.wait_seg(v2);
        rs_expect("[23h] a best-share read that throws: an empty segment for that report, the other is walked",
                  empty_row(sv1) && sv2 && close_to(sv2->total, w1) && sv2->finder_script == qscript(4)
                    && g.io_free());
        g.hooks->best_throws.store(false);
        // A tracker read that throws.
        g.share(5, 4, 5, 5);
        g.node.read_throws.store(true);
        const std::string w = qblock(0x145);
        g.q->report(qrep(w, qid(5), true));
        const auto sw = g.wait_seg(w);
        rs_expect("[23h] a tracker read that throws: the report still gets its (empty) segment",
                  empty_row(sw) && g.io_free() && g.rec->walker().mark().share == qid(4).GetHex());
        g.node.read_throws.store(false);
        // A retried drain whose walk throws.
        const std::string r1 = qblock(0x146), n1 = qblock(0x147);
        {
            std::unique_lock<std::shared_mutex> hold(g.node.mtx);
            const int before = g.node.busy_reads.load();
            g.q->report(qrep(r1, qid(12), true));
            g.wait_for([&] { return g.node.busy_reads.load() > before; });
        }
        const auto sr1 = g.wait_seg(r1);
        rs_expect("[23h] a retried drain whose walk throws: an empty segment, the IO context runs on",
                  empty_row(sr1) && g.q->stats().busy_retries >= 1 && g.io_free());
        g.hooks->throw_fill.store(-1);
        g.q->report(qrep(n1, qid(5), true));
        const auto sn1 = g.wait_seg(n1);
        rs_expect("[23h] the queue records the next block as usual",
                  sn1 && close_to(sn1->total, w1) && sn1->finder_script == qscript(5));
    }

    {   // i: drain_now
        QRig g(db, "QI", qtiming(60000, 600000, 60000, 3));   // no timer fires in this case
        g.line(1, 6);
        g.set_best(6);
        const std::string i1 = qblock(0x151), i2 = qblock(0x152), i3 = qblock(0x153), i4 = qblock(0x154);
        g.q->report(qrep(i2, qid(6), true));
        g.q->report(qrep(i1, qid(3), true));
        g.q->report(qrep(i3, qid(77), true, /*tries=*/50, /*from_best=*/false));
        g.q->report(qrep(i4, qid(78), true, /*tries=*/50, /*from_best=*/true));
        g.io.poll();
        rs_expect("[23i] four reports pending, nothing stored before the settle delay",
                  g.q->pending() == 4 && g.q->stats().drains == 0 && !g.seg(i1).has_value());
        g.q->drain_now();
        const auto s1 = g.seg(i1), s2 = g.seg(i2), s3 = g.seg(i3), s4 = g.seg(i4);
        rs_expect("[23i] drain_now() records everything pending, oldest first, under one guard",
                  g.q->pending() == 0 && s1 && s2 && close_to(s1->total, 3 * w1) && close_to(s2->total, 3 * w1)
                    && s1->finder_script == qscript(3) && s2->finder_script == qscript(6)
                    && g.node.reads.load() == 1);
        rs_expect("[23i] a waiting report is out of tries: its empty segment, or the best share's (recorded already)",
                  empty_row(s3) && empty_row(s4) && g.q->stats().share_waits == 0);
        const std::string i5 = qblock(0x155);
        g.q->report(qrep(i5, qid(6), true));
        g.io.restart();
        g.io.poll();
        {
            std::unique_lock<std::shared_mutex> hold(g.node.mtx);
            const auto t0 = QClock::now();
            g.q->drain_now();
            const auto spent = QClock::now() - t0;
            rs_expect("[23i] drain_now() tries a busy tracker 20 more times, 50 ms apart, then stores an empty segment",
                      spent >= milliseconds(20 * 50) && empty_row(g.seg(i5)) && g.q->pending() == 0
                        && g.q->stats().busy_retries == 20 && g.q->stats().busy_exhausted == 1
                        && g.node.reads.load() == 1 + 21);
        }
        // A tracker that frees within that wait.
        g.line(7, 7);
        const std::string i6 = qblock(0x156);
        g.q->report(qrep(i6, qid(7), true));
        g.io.restart();
        g.io.poll();
        {
            std::promise<void> locked;
            std::thread holder([&] {
                std::unique_lock<std::shared_mutex> hold(g.node.mtx);
                locked.set_value();
                std::this_thread::sleep_for(milliseconds(250));
            });
            locked.get_future().wait();
            g.q->drain_now();
            holder.join();
        }
        const auto s6 = g.seg(i6);
        rs_expect("[23i] a tracker that frees within drain_now()'s wait: the block's walk",
                  s6 && close_to(s6->total, w1) && s6->finder_script == qscript(7)
                    && g.q->stats().busy_exhausted == 1 && g.q->pending() == 0);
    }
    {   // i: drain_now with more pending than one drain walks
        constexpr unsigned kPending = 40;
        QRig g(db, "QN", qtiming(60000, 600000, 60000, 3));   // no timer fires in this case
        g.line(1, kPending);
        for (unsigned i = kPending; i >= 1; --i) g.q->report(qrep(qblock(0x400 + i), qid(i), true));
        g.io.poll();
        rs_expect("[23i] 40 reports pending", g.q->pending() == kPending && g.q->stats().drains == 0);
        g.q->drain_now();
        unsigned own = 0;
        for (unsigned i = 1; i <= kPending; ++i) {
            const auto s = g.seg(qblock(0x400 + i));
            if (s && close_to(s->total, w1) && s->finder_script == qscript(i)) ++own;
        }
        rs_expect("[23i] drain_now() drains until nothing is pending: 40 rows, each its own round",
                  own == kPending && g.q->pending() == 0 && g.q->stats().drains == 2
                    && g.q->stats().walked == kPending);
    }

    {   // j: every reported block gets a row
        constexpr unsigned kBlocks = 70;   // more than the recorder keeps between a walk and its write
        QRig g(db, "QJ", qtiming(150, 600, 100, 3));
        g.line(1, kBlocks);
        for (unsigned i = kBlocks; i >= 1; --i) g.q->report(qrep(qblock(0x200 + i), qid(i), true));
        g.start();
        unsigned rows = 0, own = 0;
        for (unsigned i = 1; i <= kBlocks; ++i) {
            const auto s = g.wait_seg(qblock(0x200 + i), 10000);
            if (s) ++rows;
            if (s && close_to(s->total, w1) && s->finder_script == qscript(i) && s->work.size() == 1) ++own;
        }
        rs_expect("[23j] 70 blocks reported newest first in one burst: 70 segment rows", rows == kBlocks);
        rs_expect("[23j] each its own round of one share, with its finder",
                  own == kBlocks && g.q->stats().walked == kBlocks && g.q->pending() == 0);
        rs_expect("[23j] a drain walks 32 reports at most",
                  Queue::kMaxPerDrain == 32 && g.q->stats().drains >= 3);
    }

    {   // m: the stop's close of the round stores, a compute cycle past its deadline
        QRig g(db, "QCL", qtiming(150, 600, 100, 3));   // a label of its own: no stored mark
        g.line(1, 3);
        const std::string bm = qblock(0x1a0);
        g.q->report(qrep(bm, qid(3), true));
        QClock::duration spent{};
        {
            std::unique_lock<std::shared_mutex> cycle(g.node.mtx);   // held throughout
            const auto t0 = QClock::now();
            bip110::stratum::close_round_stores(g.q.get(), g.rec.get());
            spent = QClock::now() - t0;
        }
        rs_expect("[23m] the close returns after drain_now()'s wait while the cycle holds the tracker",
                  spent >= milliseconds(20 * 50) && spent < milliseconds(5000));
        rs_expect("[23m] the pending report's row is on disk, an empty segment",
                  empty_row(g.seg(bm)) && g.q->pending() == 0);

        // An accumulator not yet saved: the tail's child of a real chain, removed.
        bip110::pool::ShareChain chain;
        for (unsigned n = 1; n <= 3; ++n) {
            auto* sh = new bip110::pool::MergedMiningShare(qid(0x300 + n), n > 1 ? qid(0x300 + n - 1) : uint256::ZERO);
            sh->m_bits = kQBits;
            sh->m_max_bits = kQBits;
            sh->m_absheight = n;
            sh->m_pubkey_type = 1;
            std::memset(sh->m_pubkey_hash.data(), static_cast<int>(0xd0 + n), 20);
            chain.add(sh);
        }
        chain.on_removed([&](const uint256& h) {
            g.rec->on_removed(chain, h, bip110::stratum::RoundShareScript{});
        });
        rs_expect("[23m] an accumulated share, not yet saved",
                  chain.remove(qid(0x301)) && g.rec->walker().accumulated_shares() == 1 && g.rec->walker().dirty());
        {
            std::unique_lock<std::shared_mutex> cycle(g.node.mtx);
            bip110::stratum::close_round_stores(g.q.get(), g.rec.get());
        }
        qst::RoundSplitRecorder reread(db, g.label);
        rs_expect("[23m] the close saves it: a recorder over the same store reads it back",
                  !g.rec->walker().dirty() && reread.walker().accumulated_shares() == 1);
    }

    db.reset();
    std::filesystem::remove_all(dir, ec);
}

} // namespace

int run_round_split_kat()
{
    walker_rules();
    recorder_rules();
    queue_rules();
    return g_rs_fail;
}
