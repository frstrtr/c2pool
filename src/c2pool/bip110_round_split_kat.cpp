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
//   n  removals on one thread and saves on another lose nothing.

#include <c2pool/storage/found_block_store.hpp>
#include <c2pool/storage/round_split_recorder.hpp>
#include <core/leveldb_store.hpp>
#include <core/round_split.hpp>
#include <core/uint256.hpp>
#include <sharechain/round_split_walk.hpp>
#include <btclibs/util/strencodings.h>

#include <unistd.h>

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <map>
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
        core::LevelDBStore db(dir.string(), core::LevelDBOptions{});
        rs_expect("[22l] the temporary LevelDB opens", db.open());
        st::RoundSplitRecorder rec(db, "BIP110");
        st::RoundSplitStore store(db);

        auto pend = rec.prepare(fc, id_of(4), /*start_is_finder=*/true, block1, script_of);
        rs_expect("[22m] a prepared walk has written nothing",
                  pend && !store.load_segment("BIP110", block1).has_value() && rec.walker().dirty());
        rs_expect("[22m] the commit stores it", pend && rec.commit(*pend) && !rec.walker().dirty());
        const core::luck::RoundSegment* seg = pend ? &pend->segment : nullptr;
        rs_expect("[22l] the segment's finder is the finding share's script (A)",
                  seg && seg->finder_script == hexA);
        rs_expect("[22l] its work is the shares' work by script: A three, B one",
                  seg && close_to(work_of(*seg, hexA), 3 * w1) && close_to(work_of(*seg, hexB), w1)
                    && close_to(seg->total, 4 * w1));
        const auto stored = store.load_segment("BIP110", block1);
        rs_expect("[22l] the segment is stored under the block hash",
                  stored && seg && stored->finder_script == seg->finder_script
                    && stored->work == seg->work && stored->total == seg->total);
        rs_expect("[22g] the same finder under another block hash gives nothing to store",
                  !rec.prepare(fc, id_of(4), true, block3, script_of).has_value()
                    && !store.load_segment("BIP110", block3).has_value());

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
        core::LevelDBStore db(dir.string(), core::LevelDBOptions{});
        rs_expect("[22k] the LevelDB reopens", db.open());
        st::RoundSplitRecorder rec(db, "BIP110");
        st::RoundSplitStore store(db);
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
        const core::luck::RoundSegment* seg = pend ? &pend->segment : nullptr;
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
        rs_expect("[22m] the older walk's commit stores its segment", pend && rec.commit(*pend));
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
        core::LevelDBStore db(dir.string(), core::LevelDBOptions{});
        rs_expect("[22n] the LevelDB reopens", db.open());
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
    std::filesystem::remove_all(dir, ec);
}

} // namespace

int run_round_split_kat()
{
    walker_rules();
    recorder_rules();
    return g_rs_fail;
}
