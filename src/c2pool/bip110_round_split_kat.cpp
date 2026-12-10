// SPDX-License-Identifier: AGPL-3.0-or-later
//
// (22) round segments (#1830): the walk of sharechain/round_split_walk.hpp
// against a fake lookup, and c2pool/storage/round_split_recorder.hpp against
// a fake chain and a LevelDB in a temporary directory. Part of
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

#include <c2pool/storage/found_block_store.hpp>
#include <c2pool/storage/round_split_recorder.hpp>
#include <core/leveldb_store.hpp>
#include <core/round_split.hpp>
#include <core/uint256.hpp>
#include <sharechain/round_split_walk.hpp>
#include <btclibs/util/strencodings.h>
#include <impl/bip110/pool/share.hpp>                  // (22s) a real ShareChain
#include <impl/bip110/stratum/sharechain_wiring.hpp>   // (22s) RoundShareScript

#include <unistd.h>

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <set>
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

} // namespace

int run_round_split_kat()
{
    walker_rules();
    recorder_rules();
    return g_rs_fail;
}
