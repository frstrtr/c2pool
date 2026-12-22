// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// #2250: the DGB node reports its own orphan and DOA shares in the
// stale_info byte of the shares it mints (rides dgb_work_source_test).
//
// Oracle: p2pool-dgb-scrypt work.py (22761e7). get_stale_counts (:138-151)
// counts the node's shares not on the best chain; get_work (:373-377)
// announces 'orphan' if orphans > orphans_recorded_in_chain, else 'doa' if
// doas > doas_recorded_in_chain, else none; a solve is dead on arrival when
// a new-work event came since its job (:454, :517; the events :125-133).
//
// The oracle's answers are in this file as constants. They were printed by
// scripts/dgb_oracle_harness/stale_vectors.py, which runs the oracle's own
// WorkerBridge (get_stale_counts, the removed_unstales watcher, the
// new_work_event wiring) over the oracle's forest.Tracker:
//   - the ledger scenarios: the byte of a job after each step, replayed here
//     on the c2pool ledger (job_stale_info, as main_dgb's producer calls it);
//   - the new-work events: whether a solve after each kind of change is on
//     time, against solve_is_doa (the three events c2pool-dgb reads no
//     state for are documented in stale_report.hpp and run through the work
//     source in mint_round_trip_test.cpp).
// Also pinned: the get_work table by hand, the merged commitment read from
// a scriptSig, placement above the best share, no best share as no
// evidence, a pick and a settle that throw (the job announces none, the
// timer stays armed), the bound and the once-per-hash record, the same walk
// on a real dgb::ShareTracker, and the wiring as source (main_dgb's
// producer, mint and settle timer; the work source's freeze and DOA read;
// the core hops of the byte).
// The work-source round trip (the byte in the ref, the share, the DOA
// verdict mining_submit hands the mint) is in mint_round_trip_test.cpp.
// ---------------------------------------------------------------------------

#include <impl/dgb/coin/aux_doge_mm_commitment.hpp>
#include <impl/dgb/share.hpp>
#include <impl/dgb/share_tracker.hpp>
#include <impl/dgb/stale_report.hpp>
#include <impl/dgb/stratum_work_gate.hpp>   // dgb::start_periodic (the settle timer)

#include <core/uint256.hpp>

#include <boost/asio/io_context.hpp>

#include <gtest/gtest.h>

#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <functional>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#ifndef DGB_MAIN_SRC
#error "DGB_MAIN_SRC must name src/c2pool/main_dgb.cpp"
#endif

namespace {

using dgb::StaleInfo;
using dgb::mint::LocalStaleLedger;
using dgb::mint::NewWorkState;
using dgb::mint::StaleTally;
using dgb::mint::next_stale_info;
using dgb::mint::solve_is_doa;
using dgb::mint::stale_counts;

StaleTally tally(uint64_t mine, uint64_t mine_doa, uint64_t in_chain, uint64_t doa_in_chain,
                 uint64_t orphans_recorded, uint64_t doas_recorded)
{
    StaleTally t;
    t.my_shares = mine;
    t.my_doa_shares = mine_doa;
    t.my_shares_in_chain = in_chain;
    t.my_doa_shares_in_chain = doa_in_chain;
    t.orphans_recorded_in_chain = orphans_recorded;
    t.doas_recorded_in_chain = doas_recorded;
    return t;
}

// The three sharechain primitives the ledger uses, over an explicit parent
// map, plus removal (a pruned share). A share's height is its parent's plus
// one (1 without a parent in the map).
class FakeChain {
public:
    void add(const uint256& h, const uint256& parent)
    {
        const auto p = m_height.find(parent);
        m_parent[h] = parent;
        m_height[h] = p == m_height.end() ? 1 : p->second + 1;
    }
    void remove(const uint256& h) { m_parent.erase(h); m_height.erase(h); }
    bool contains(const uint256& h) const { return m_height.count(h) != 0; }
    bool throws = false;   // the height lookup throws (a sharechain error)
    int32_t get_acc_height(const uint256& h)
    {
        if (throws)
            throw std::runtime_error("height lookup failed");
        auto it = m_height.find(h);
        return it == m_height.end() ? 0 : it->second;
    }
    bool walk_throws = false;   // the ancestor walk throws (a sharechain error)
    uint256 get_nth_parent_via_skip(const uint256& h, int32_t n) const
    {
        if (walk_throws)
            throw std::runtime_error("ancestor walk failed");
        uint256 cur = h;
        for (int32_t i = 0; i < n; ++i) {
            auto it = m_parent.find(cur);
            if (it == m_parent.end()) return uint256();
            cur = it->second;
        }
        return cur;
    }
private:
    std::map<uint256, uint256> m_parent;
    std::map<uint256, int32_t> m_height;
};

// The scenario hashes (the oracle's small integers); 0 is no share.
uint256 H(uint64_t n)
{
    if (n == 0)
        return uint256();
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%llx", static_cast<unsigned long long>(0x5a1e000000ULL + n));
    const std::string t(buf);
    uint256 v;
    v.SetHex(std::string(64 - t.size(), '0') + t);
    return v;
}

// One step of stale_vectors.py's ledger scenarios.
struct Op {
    char kind;          // 'a' add, 'm' mint (ours), 'b' best, 'p' prune, 'q' query
    uint64_t h = 0;
    uint64_t prev = 0;
    int si = 0;         // the byte the share carries (0, 253, 254)
    bool doa = false;   // a mint solved after new work
};

Op add(uint64_t h, uint64_t prev) { return Op{'a', h, prev}; }
Op mint(uint64_t h, uint64_t prev, int si, bool doa) { return Op{'m', h, prev, si, doa}; }
Op best(uint64_t h) { return Op{'b', h}; }
Op prune(uint64_t h) { return Op{'p', h}; }
Op query() { return Op{'q'}; }

// The byte a job announces after each query, replayed on the c2pool ledger.
std::vector<StaleInfo> replay(const std::vector<Op>& ops)
{
    FakeChain c;
    LocalStaleLedger L;
    uint256 best_hash;
    std::vector<StaleInfo> out;
    for (const Op& op : ops) {
        switch (op.kind) {
        case 'a':
            c.add(H(op.h), H(op.prev));
            break;
        case 'm':
            c.add(H(op.h), H(op.prev));
            L.record_mint(H(op.h), op.doa, static_cast<StaleInfo>(op.si));
            break;
        case 'b':
            best_hash = H(op.h);
            break;
        case 'p':
            c.remove(H(op.h));
            break;
        case 'q':
            out.push_back(dgb::mint::job_stale_info(L, c, best_hash));
            break;
        }
    }
    return out;
}

const StaleInfo N = StaleInfo::none, O = StaleInfo::orphan, D = StaleInfo::doa;

} // namespace

// ── The oracle formula ──────────────────────────────────────────────────────

TEST(DgbStaleReport, NextStaleInfoMatchesTheOracleTable)
{
    // (orphans, doas) = (not_in_chain - doa_not_in_chain, doa_not_in_chain)
    using Counts = std::pair<uint64_t, uint64_t>;
    EXPECT_EQ(stale_counts(tally(0, 0, 0, 0, 0, 0)), Counts(0, 0));
    EXPECT_EQ(stale_counts(tally(5, 2, 3, 1, 0, 0)), Counts(1, 1));

    struct Row { StaleTally t; StaleInfo want; const char* what; };
    const Row rows[] = {
        {tally(0, 0, 0, 0, 0, 0), N, "nothing minted"},
        {tally(3, 0, 3, 0, 0, 0), N, "every share on the chain"},
        {tally(3, 0, 2, 0, 0, 0), O, "one orphan, unannounced"},
        {tally(4, 0, 3, 0, 1, 0), N, "the orphan is announced by an on-chain share"},
        {tally(5, 0, 3, 0, 1, 0), O, "two orphans, one announced"},
        {tally(3, 1, 2, 0, 0, 0), D, "the off-chain share is DOA: doa, not orphan"},
        {tally(3, 1, 3, 1, 0, 0), N, "a DOA share that is on the chain is not stale"},
        {tally(4, 1, 2, 0, 0, 0), O, "orphan + doa: orphan first"},
        {tally(5, 1, 3, 0, 1, 0), D, "orphan announced, doa pending"},
        {tally(5, 1, 3, 0, 1, 1), N, "both announced"},
        {tally(2, 0, 3, 0, 0, 0), N, "saturating (never underflows)"},
    };
    for (const auto& r : rows)
        EXPECT_EQ(next_stale_info(r.t), r.want) << r.what;

    // The wire values of the oracle's EnumType (data.py:121: 0 None, 253
    // orphan, 254 doa).
    EXPECT_EQ(static_cast<uint8_t>(StaleInfo::none), 0);
    EXPECT_EQ(static_cast<uint8_t>(StaleInfo::orphan), 253);
    EXPECT_EQ(static_cast<uint8_t>(StaleInfo::doa), 254);
}

// ── The oracle's ledger scenarios (stale_vectors.py "ledger") ───────────────

TEST(DgbStaleReport, LedgerFollowsTheOracleWalk)
{
    // g <- a1 (ours) | g <- b1 <- b2 <- a3 (ours, announces orphan)
    //   <- a4 (ours, DOA) <- p5 <- p6 <- a7 (ours) ; c4 <- c5 on a3; p37 on p6;
    // a7 pruned; 22 shares on p37; a_next (ours, announces orphan).
    std::vector<Op> ops = {
        add(1, 0), best(1), query(),
        mint(2, 1, 0, false), best(2), query(),
        add(11, 1), add(12, 11), best(12), query(),
        mint(3, 12, 253, false), best(3), query(),
        mint(4, 3, 0, true), best(4), query(),
        add(24, 3), add(25, 24), best(25), query(),
        add(5, 4), add(6, 5), best(6), query(),
        mint(7, 6, 0, false), best(7), query(),
        add(37, 6), best(37), query(),
        prune(7), query(),
    };
    uint64_t prev = 37;
    for (uint64_t i = 0; i < 22; ++i) {
        ops.push_back(add(100 + i, prev));
        prev = 100 + i;
    }
    ops.insert(ops.end(), {best(prev), query(), mint(200, prev, 253, false), best(200), query()});
    // python2 stale_vectors.py ~/dgb-oracle-src -> ledger.walk.stale_info
    const std::vector<StaleInfo> oracle = {N, N, O, N, N, D, N, N, O, O, O, N};
    EXPECT_EQ(replay(ops), oracle);
}

TEST(DgbStaleReport, LedgerFollowsTheOracleOnPrunedShares)
{
    // Pruned while on the best chain: the oracle's removed_unstales, no orphan.
    const std::vector<Op> on_chain = {
        add(1, 0), mint(2, 1, 0, false), add(3, 2), best(3), query(),
        add(4, 3), best(4), prune(1), prune(2), query(),
    };
    EXPECT_EQ(replay(on_chain), (std::vector<StaleInfo>{N, N})) << "ledger.pruned_on_chain";

    // Pruned while off it: an orphan.
    const std::vector<Op> off_chain = {
        add(1, 0), mint(2, 1, 0, false), add(21, 1), add(22, 21), best(22), query(),
        prune(2), query(),
    };
    EXPECT_EQ(replay(off_chain), (std::vector<StaleInfo>{O, O})) << "ledger.pruned_off_chain";

    // A DOA mint pruned on the chain (removed_doa_unstales), a DOA mint that
    // loses and is announced, an orphan announced.
    const std::vector<Op> doa = {
        add(1, 0), mint(2, 1, 0, true), add(3, 2), best(3), query(),
        prune(1), prune(2), query(),
        mint(4, 3, 0, true), add(14, 3), add(15, 14), best(15), query(),
        mint(5, 15, 254, false), best(5), query(),
        mint(6, 5, 0, false), add(16, 5), add(17, 16), best(17), query(),
        mint(8, 17, 253, false), best(8), query(),
    };
    EXPECT_EQ(replay(doa), (std::vector<StaleInfo>{N, N, D, N, O, N})) << "ledger.doa_pruned_and_announced";
}

// work.py:580-581: a DOA share is not elected at its mint. Minted on the
// current best share (only the DGB block or the DOGE work changed), it is
// announced as doa until it, or a share on it, becomes the best.
TEST(DgbStaleReport, LedgerFollowsTheOracleOnADoaMintOnTheCurrentBest)
{
    const std::vector<Op> ops = {
        add(1, 0), best(1), query(),
        mint(2, 1, 0, true), query(),
        best(2), query(),
        mint(3, 2, 0, false), best(3), query(),
        mint(4, 3, 0, true), query(),
        mint(5, 3, 254, false), best(5), query(),
        mint(6, 5, 0, true), query(),
        add(7, 6), best(7), query(),
    };
    // python2 stale_vectors.py ~/dgb-oracle-src -> ledger.doa_on_the_current_best.stale_info
    EXPECT_EQ(replay(ops), (std::vector<StaleInfo>{N, D, N, N, D, N, D, N}));
}

// ── The oracle's new-work events (stale_vectors.py "on_time") ───────────────

TEST(DgbStaleReport, DoaFollowsTheOracleNewWorkEvents)
{
    std::vector<unsigned char> c1(44, 0x11), c2(44, 0x22);
    c1[0] = c2[0] = 0xfa;
    NewWorkState job;
    job.best_share = H(1);
    job.prev_block_hex = std::string(60, '0') + "b10c";
    job.merged_commitment = c1;

    struct Row {
        const char* event;
        bool oracle_on_time;   // python2 stale_vectors.py -> on_time.<event>
        NewWorkState now;
        bool on_time;          // c2pool-dgb's verdict
    };
    NewWorkState best_moved = job, new_block = job, new_merged = job;
    best_moved.best_share = H(2);
    new_block.prev_block_hex = std::string(60, '0') + "b10d";
    new_merged.merged_commitment = c2;
    const Row rows[] = {
        {"nothing",                true,  job,        true},
        {"best_share",             false, best_moved, false},
        {"previous_block",         false, new_block,  false},
        {"merged_work",            false, new_merged, false},
        {"transactions_changed",   true,  job,        true},
        {"time",                   true,  job,        true},
    };
    // The oracle's bits, version and transactions_from_none events (not on
    // time there) have no state of their own here: see stale_report.hpp, and
    // DgbMintRoundTrip.ASolveAfterNewWorkIsDeadOnArrival for the work source.
    for (const auto& r : rows) {
        EXPECT_EQ(solve_is_doa(job, r.now), !r.on_time) << r.event;
        EXPECT_EQ(r.on_time, r.oracle_on_time) << r.event << ": not the oracle's verdict";
    }

    // A term the node cannot read at solve time is no evidence.
    NewWorkState unknown;
    EXPECT_FALSE(solve_is_doa(job, unknown)) << "no best share, no template, merged off";
    NewWorkState no_template = best_moved;
    no_template.best_share = job.best_share;
    no_template.prev_block_hex.clear();
    EXPECT_FALSE(solve_is_doa(job, no_template));
    // The hex is compared as a hash (case does not matter).
    NewWorkState upper = job;
    upper.prev_block_hex = std::string(60, '0') + "B10C";
    EXPECT_FALSE(solve_is_doa(job, upper));
    // A job built with no DOGE commitment, served with one now.
    NewWorkState job_no_merged = job;
    job_no_merged.merged_commitment.clear();
    EXPECT_TRUE(solve_is_doa(job_no_merged, job)) << "the merged work appeared since the job";
}

TEST(DgbStaleReport, MergedCommitmentIsReadFromTheScriptSig)
{
    static_assert(dgb::mint::kMergedCommitmentSize == dgb::coin::AUX_MM_COMMITMENT_SIZE);
    for (int i = 0; i < 4; ++i)
        EXPECT_EQ(dgb::mint::kMergedMagic[i], dgb::coin::AUX_MM_MAGIC[i]);

    // [BIP34 height][tag][0x2c][44-byte commitment], as the producer builds it.
    std::vector<unsigned char> commitment(dgb::coin::AUX_MM_MAGIC, dgb::coin::AUX_MM_MAGIC + 4);
    for (int i = 0; i < 40; ++i)
        commitment.push_back(static_cast<unsigned char>(0x30 + i));
    std::vector<unsigned char> script_sig = {0x04, 0x00, 0x2d, 0x31, 0x01, '/', 'c', '2', 'p', '/', 0x2c};
    script_sig.insert(script_sig.end(), commitment.begin(), commitment.end());
    EXPECT_EQ(dgb::mint::merged_commitment_in(script_sig), commitment);
    EXPECT_TRUE(dgb::mint::merged_commitment_in({0x04, 0x00, 0x2d, 0x31, 0x01}).empty()) << "merged mining off";
    script_sig.pop_back();
    EXPECT_TRUE(dgb::mint::merged_commitment_in(script_sig).empty()) << "a truncated commitment is none";
}

// ── The ledger ──────────────────────────────────────────────────────────────

// A share above the best share is on the chain only while the best share is
// its ancestor (minted on top of it, election pending); above it on another
// branch it is off the chain.
TEST(DgbStaleReport, AShareAboveTheBestOnAnotherBranchIsOffTheChain)
{
    FakeChain c;
    c.add(H(1), uint256());
    c.add(H(2), H(1));
    c.add(H(3), H(2));
    c.add(H(4), H(3));    // ours, above best H(11)
    c.add(H(11), H(1));   // best: another branch, lower
    int32_t depth = -1;
    using dgb::mint::StalePlacement;
    EXPECT_EQ(dgb::mint::place_minted_share(c, H(11), H(4), depth), StalePlacement::off_chain);
    EXPECT_EQ(depth, 0);
    EXPECT_EQ(dgb::mint::place_minted_share(c, H(2), H(4), depth), StalePlacement::in_chain)
        << "best H(2) is its ancestor";
    EXPECT_EQ(dgb::mint::place_minted_share(c, H(2), H(4), depth, /*doa=*/true), StalePlacement::off_chain)
        << "a DOA share is not elected at its mint";
    EXPECT_EQ(dgb::mint::place_minted_share(c, H(4), H(4), depth, /*doa=*/true), StalePlacement::in_chain)
        << "elected";
    EXPECT_EQ(dgb::mint::place_minted_share(c, H(4), H(2), depth, /*doa=*/true), StalePlacement::in_chain)
        << "below the best share the rule is the same for a DOA share";
    EXPECT_EQ(dgb::mint::place_minted_share(c, H(4), H(2), depth), StalePlacement::in_chain);
    EXPECT_EQ(depth, 2);
    EXPECT_EQ(dgb::mint::place_minted_share(c, H(11), H(99), depth), StalePlacement::gone);
    EXPECT_EQ(dgb::mint::place_minted_share(c, uint256(), H(4), depth), StalePlacement::unknown);
    EXPECT_EQ(dgb::mint::place_minted_share(c, H(98), H(4), depth), StalePlacement::unknown);
    LocalStaleLedger L;
    L.record_mint(H(4), false, N);
    EXPECT_EQ(next_stale_info(L.tally(c, H(11))), O);
    EXPECT_EQ(next_stale_info(L.tally(c, H(2))), N);
}

// No best share in the tracker (none yet, or not there) is no evidence: a
// share keeps the placement it had, in the tally and in settle, and a share
// pruned meanwhile folds by that placement.
TEST(DgbStaleReport, NoBestShareIsNoEvidence)
{
    for (const uint256& no_best : {uint256(), H(98)}) {
        SCOPED_TRACE(no_best.IsNull() ? "null best" : "best not in the tracker");
        FakeChain c;
        c.add(H(1), uint256());
        c.add(H(2), H(1));    // ours, loses
        c.add(H(21), H(1));
        c.add(H(22), H(21));  // best
        LocalStaleLedger L;
        L.record_mint(H(2), false, N);
        EXPECT_EQ(dgb::mint::job_stale_info(L, c, H(22)), O);
        EXPECT_EQ(dgb::mint::job_stale_info(L, c, no_best), O) << "placed off the chain last";
        L.settle(c, no_best);
        EXPECT_EQ(L.pending_count(), 1u);
        c.remove(H(2));
        EXPECT_EQ(dgb::mint::job_stale_info(L, c, no_best), O) << "pruned off the chain: an orphan for good";
        EXPECT_EQ(L.pending_count(), 0u);

        // A new mint: on chain when on time, off it when DOA.
        FakeChain d;
        d.add(H(1), uint256());
        d.add(H(2), H(1));
        d.add(H(3), H(1));
        LocalStaleLedger M;
        M.record_mint(H(2), false, N);
        EXPECT_EQ(dgb::mint::job_stale_info(M, d, no_best), N);
        M.record_mint(H(3), true, N);
        EXPECT_EQ(dgb::mint::job_stale_info(M, d, no_best), D);
    }
}

// A sharechain lookup that throws in the job's pick gives a job that
// announces none (main_dgb's producer still builds it); the ledger keeps
// its entries and the next pick on a sane chain announces them.
TEST(DgbStaleReport, APickThatThrowsAnnouncesNoneAndKeepsTheLedger)
{
    FakeChain c;
    c.add(H(1), uint256());
    c.add(H(2), H(1));    // ours, loses
    c.add(H(21), H(1));
    c.add(H(22), H(21));
    LocalStaleLedger L;
    L.record_mint(H(2), false, N);
    c.throws = true;
    StaleInfo got = O;
    EXPECT_NO_THROW(got = dgb::mint::job_stale_info(L, c, H(22)));
    EXPECT_EQ(got, N) << "a pick that throws announces none";
    EXPECT_EQ(L.pending_count(), 1u);
    EXPECT_EQ(L.my_shares(), 1u);
    c.throws = false;
    EXPECT_EQ(dgb::mint::job_stale_info(L, c, H(22)), O);
}

// An ancestor walk that throws is no evidence, like no best share: the share
// keeps the placement it had and stays pending. It is not placed off the
// chain (a false orphan in the job), and settle does not fold it for good
// as not on the chain once it is kSettleDepth deep; once the walk works the
// share settles where it really is.
TEST(DgbStaleReport, AWalkThatThrowsIsNoEvidence)
{
    FakeChain c;
    c.add(H(1), uint256());
    c.add(H(2), H(1));    // ours, on the best chain
    c.add(H(3), H(2));    // best
    LocalStaleLedger L;
    L.record_mint(H(2), false, N);
    EXPECT_EQ(dgb::mint::job_stale_info(L, c, H(3)), N) << "placed on the chain";

    c.walk_throws = true;
    int32_t depth = -1;
    using dgb::mint::StalePlacement;
    EXPECT_EQ(dgb::mint::place_minted_share(c, H(3), H(2), depth), StalePlacement::unknown);
    EXPECT_EQ(depth, 0);
    EXPECT_EQ(dgb::mint::job_stale_info(L, c, H(3)), N) << "a walk that throws announced a false orphan";

    uint256 tip = H(3);
    for (int i = 0; i < LocalStaleLedger::kSettleDepth; ++i) {
        c.add(H(100 + i), tip);
        tip = H(100 + i);
    }
    L.settle(c, tip);
    EXPECT_EQ(L.pending_count(), 1u) << "settle folded a share it could not place";
    EXPECT_EQ(dgb::mint::job_stale_info(L, c, tip), N);

    c.walk_throws = false;
    EXPECT_EQ(dgb::mint::job_stale_info(L, c, tip), N);
    EXPECT_EQ(L.pending_count(), 0u) << "the sane walk settles it";
    EXPECT_EQ(L.tally(c, tip).my_shares_in_chain, 1u);
}

// The settle timer's body does not throw: a settle that throws is logged and
// start_periodic re-arms the timer (ioc.run() sees no exception); once the
// chain is sane the next tick settles.
TEST(DgbStaleReport, ASettleThatThrowsKeepsTheTimerArmed)
{
    FakeChain c;
    c.add(H(1), uint256());
    c.add(H(2), H(1));    // ours, pruned off the chain below
    c.add(H(21), H(1));
    c.add(H(22), H(21));
    LocalStaleLedger L;
    L.record_mint(H(2), false, N);
    EXPECT_EQ(dgb::mint::job_stale_info(L, c, H(22)), O) << "placed off the chain";
    c.throws = true;
    // The tracker guard settle_tick takes: tests true, gives ->chain.
    struct ChainHolder { FakeChain& chain; };
    ChainHolder holder{c};
    struct HolderGuard {
        ChainHolder* h;
        explicit operator bool() const { return true; }
        ChainHolder* operator->() const { return h; }
    };
    boost::asio::io_context ioc;
    int ticks = 0, failed = 0;
    std::function<void()> stop;
    stop = dgb::start_periodic(ioc, std::chrono::milliseconds(1), [&]() {
        ++ticks;
        if (!dgb::mint::settle_tick(L, [] { return H(22); }, [&holder] { return HolderGuard{&holder}; }))
            ++failed;
        if (ticks == 3) {
            c.throws = false;   // the chain is sane again
            c.remove(H(2));
        }
        if (ticks == 4)
            stop();
    });
    EXPECT_NO_THROW(ioc.run_for(std::chrono::seconds(5)));
    EXPECT_EQ(ticks, 4) << "the timer did not survive a settle that throws";
    EXPECT_EQ(failed, 3);
    EXPECT_EQ(L.pending_count(), 0u) << "the tick after the error settled";
    EXPECT_EQ(next_stale_info(L.tally(c, H(22))), O);

    // A best-share read or a tracker guard that throws is contained too.
    bool boom = true;
    EXPECT_FALSE(dgb::mint::settle_tick(
        L, [&boom]() { if (boom) throw std::runtime_error("best"); return H(22); },
        [&holder] { return HolderGuard{&holder}; }));
    EXPECT_FALSE(dgb::mint::settle_tick(
        L, [] { return H(22); },
        [&boom, &holder]() { if (boom) throw std::runtime_error("guard"); return HolderGuard{&holder}; }));
    boom = false;
    EXPECT_TRUE(dgb::mint::settle_tick(L, [] { return H(22); }, [&holder] { return HolderGuard{&holder}; }));
}

// Verdicts kSettleDepth deep fold into the permanent counters: the tally is
// the same before and after, and nothing is left pending.
TEST(DgbStaleReport, DeepVerdictsSettle)
{
    FakeChain c;
    LocalStaleLedger L;
    c.add(H(1), uint256());
    c.add(H(2), H(1));    // ours, wins
    c.add(H(3), H(1));    // ours, loses
    L.record_mint(H(2), false, N);
    L.record_mint(H(3), true, N);
    uint256 tip = H(2);
    for (int i = 0; i < LocalStaleLedger::kSettleDepth - 1; ++i) {
        c.add(H(100 + i), tip);
        tip = H(100 + i);
    }
    L.settle(c, tip);
    EXPECT_EQ(L.pending_count(), 2u) << "not yet kSettleDepth deep";
    c.add(H(200), tip);
    tip = H(200);
    const auto before = L.tally(c, tip);
    L.settle(c, tip);
    EXPECT_EQ(L.pending_count(), 0u) << "every verdict is final";
    const auto after = L.tally(c, tip);
    EXPECT_EQ(after.my_shares, 2u);
    EXPECT_EQ(after.my_shares_in_chain, 1u);
    EXPECT_EQ(after.my_doa_shares, 1u);
    EXPECT_EQ(after.my_doa_shares_in_chain, 0u);
    EXPECT_EQ(after.my_shares_in_chain, before.my_shares_in_chain);
    EXPECT_EQ(after.my_doa_shares_in_chain, before.my_doa_shares_in_chain);
    EXPECT_EQ(next_stale_info(after), D);
}

TEST(DgbStaleReport, LedgerIsBoundedAndCountsAHashOnce)
{
    FakeChain c;
    c.add(H(1), uint256());
    LocalStaleLedger L;
    for (uint32_t i = 0; i < LocalStaleLedger::kMaxPending + 5; ++i)
        L.record_mint(H(1000 + i), (i % 2) == 0, N);
    EXPECT_EQ(L.pending_count(), LocalStaleLedger::kMaxPending);
    EXPECT_EQ(L.my_shares(), LocalStaleLedger::kMaxPending) << "a forgotten share counts neither way";
    EXPECT_EQ(L.my_doa_shares(), LocalStaleLedger::kMaxPending / 2);
    L.record_mint(uint256(), false, N);
    EXPECT_EQ(L.my_shares(), LocalStaleLedger::kMaxPending) << "a null hash is no mint";

    // The oracle's my_share_hashes is a set: the same share recorded twice
    // (a mint that returns a share already in the tracker) counts once.
    LocalStaleLedger M;
    M.record_mint(H(7), true, N);
    M.record_mint(H(7), true, N);
    EXPECT_EQ(M.my_shares(), 1u);
    EXPECT_EQ(M.my_doa_shares(), 1u);
    EXPECT_EQ(M.pending_count(), 1u);
}

// ── On a real DGB sharechain ────────────────────────────────────────────────

namespace {

void add_share(dgb::ShareTracker& tracker, const uint256& h, const uint256& prev, StaleInfo si, uint32_t ts)
{
    auto* s = new dgb::PaddingBugfixShare();
    s->m_hash = h;
    s->m_prev_hash = prev;
    s->m_bits = 0x1e0fffff;
    s->m_max_bits = 0x1e0fffff;
    s->m_timestamp = ts;
    s->m_min_header.m_timestamp = ts;
    s->m_min_header.m_bits = 0x1b0404cb;
    s->m_desired_version = 35;
    s->m_stale_info = si;
    const std::string addr = "DQ8AwqR2XJE9G5dSEfspJYH7Spre85dj6L";
    s->m_address.m_data.assign(addr.begin(), addr.end());
    dgb::ShareType st;
    st = s;
    tracker.add(st);
}

} // namespace

// The oracle walk's first steps on a dgb::ShareTracker chain: the byte a job
// built on the winning head announces (job_stale_info, as main_dgb's
// producer asks it).
TEST(DgbStaleReport, RealChainJobAnnouncesTheOrphanThenTheDoa)
{
    dgb::ShareTracker tracker;
    auto& chain = tracker.chain;
    LocalStaleLedger L;
    uint32_t ts = 1800000000;

    // g <- p1 <- p2 (peers'), our a1 on p1 loses to p2 <- p3.
    add_share(tracker, H(1), uint256(), N, ts);
    add_share(tracker, H(2), H(1), N, ts += 15);
    add_share(tracker, H(3), H(2), N, ts += 15);
    add_share(tracker, H(51), H(2), N, ts);   // a1 (ours)
    L.record_mint(H(51), /*doa=*/false, N);
    EXPECT_EQ(dgb::mint::job_stale_info(L, chain, H(51)), N) << "a1 is the best share";
    add_share(tracker, H(4), H(3), N, ts += 15);
    EXPECT_EQ(dgb::mint::job_stale_info(L, chain, H(4)), O) << "a job on the winning head announces our orphan";

    // a2 (ours) on p4 carries 253: the next job announces nothing.
    add_share(tracker, H(52), H(4), O, ts += 15);
    L.record_mint(H(52), false, O);
    EXPECT_EQ(dgb::mint::job_stale_info(L, chain, H(52)), N);

    // a3 (ours, solved after new work) loses to p5 <- p6: a doa.
    add_share(tracker, H(53), H(52), N, ts += 15);
    L.record_mint(H(53), /*doa=*/true, N);
    add_share(tracker, H(5), H(52), N, ts);
    add_share(tracker, H(6), H(5), N, ts += 15);
    EXPECT_EQ(dgb::mint::job_stale_info(L, chain, H(6)), D);
    add_share(tracker, H(54), H(6), D, ts += 15);
    L.record_mint(H(54), false, D);
    EXPECT_EQ(dgb::mint::job_stale_info(L, chain, H(54)), N);
}

// ── The wiring (source) ─────────────────────────────────────────────────────
//
// The lambdas run over the live node, so their code is pinned: comments
// removed and whitespace dropped, each expression present exactly once.

namespace {

std::string strip_comments_and_space(const std::string& in)
{
    std::string out;
    enum class St { code, line, block, str, chr } st = St::code;
    for (size_t i = 0; i < in.size(); ++i) {
        const char c = in[i];
        const char n = i + 1 < in.size() ? in[i + 1] : '\0';
        switch (st) {
        case St::code:
            if (c == '/' && n == '/') { st = St::line; ++i; }
            else if (c == '/' && n == '*') { st = St::block; ++i; }
            else {
                const bool separator = c == '\'' && i > 0 && std::isalnum(static_cast<unsigned char>(in[i - 1]))
                                       && std::isalnum(static_cast<unsigned char>(n));
                if (c == '"') st = St::str;
                else if (c == '\'' && !separator) st = St::chr;
                if (!std::isspace(static_cast<unsigned char>(c))) out += c;
            }
            break;
        case St::line:
            if (c == '\n') st = St::code;
            break;
        case St::block:
            if (c == '*' && n == '/') { st = St::code; ++i; }
            break;
        case St::str:
            out += c;
            if (c == '\\' && n) { out += n; ++i; }
            else if (c == '"') st = St::code;
            break;
        case St::chr:
            out += c;
            if (c == '\\' && n) { out += n; ++i; }
            else if (c == '\'') st = St::code;
            break;
        }
    }
    return out;
}

size_t count_of(const std::string& hay, const std::string& needle)
{
    size_t n = 0;
    for (size_t p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + needle.size()))
        ++n;
    return n;
}

// A source file under src/, by its path from src/ (DGB_MAIN_SRC names
// src/c2pool/main_dgb.cpp).
std::string read_src(const std::string& rel)
{
    std::string path = DGB_MAIN_SRC;
    const std::string tail = "c2pool/main_dgb.cpp";
    const auto at = path.rfind(tail);
    EXPECT_NE(at, std::string::npos);
    path = path.substr(0, at) + rel;
    std::ifstream in(path);
    EXPECT_TRUE(in.good()) << path;
    std::stringstream ss;
    ss << in.rdbuf();
    return strip_comments_and_space(ss.str());
}

} // namespace

TEST(DgbStaleReport, MainDgbPicksTheJobsByteRecordsEveryMintAndSettles)
{
    const std::string src = read_src("c2pool/main_dgb.cpp");
    ASSERT_FALSE(src.empty());

    // The producer: the job's byte against its previous share, under the
    // guard, before the job inputs (and so the ref_hash) are built.
    const std::string pick =
        "req.stale_info=static_cast<uint8_t>(dgb::mint::job_stale_info(*stale_ledger,guard->chain,prev_share_hash));";
    EXPECT_EQ(count_of(src, pick), 1u) << "the producer does not commit job_stale_info's byte";
    const auto at_fn = src.find("work_source->set_pplns_inputs_fn(");
    const auto at_guard = src.find("autoguard=p2p_node.read_tracker();", at_fn);
    const auto at_pick = src.find(pick);
    const auto at_build = src.find("returndgb::build_conn_job_inputs(", at_fn);
    ASSERT_NE(at_fn, std::string::npos);
    ASSERT_NE(at_guard, std::string::npos);
    ASSERT_NE(at_pick, std::string::npos);
    ASSERT_NE(at_build, std::string::npos);
    EXPECT_LT(at_guard, at_pick);
    EXPECT_LT(at_pick, at_build);

    // The mint: every minted share recorded with the DOA verdict and the
    // byte, under the tracker lock, before the broadcast.
    const std::string rec =
        "if(!share_hash.IsNull())stale_ledger->record_mint(share_hash,in.solve_doa,static_cast<dgb::StaleInfo>(in.stale_info));";
    EXPECT_EQ(count_of(src, rec), 1u) << "the mint does not record the share";
    EXPECT_EQ(count_of(src, "record_mint("), 1u);
    const auto at_mint = src.find("share_hash=dgb::mint_local_share_at_frozen_version(");
    const auto at_rec = src.find(rec);
    const auto at_unlock = src.find("lk.unlock();", at_rec);
    const auto at_bcast = src.find("p2p_node.broadcast_share(share_hash);", at_rec);
    ASSERT_NE(at_mint, std::string::npos);
    ASSERT_NE(at_rec, std::string::npos);
    EXPECT_LT(at_mint, at_rec);
    EXPECT_NE(at_unlock, std::string::npos) << "the record is under the tracker lock";
    EXPECT_NE(at_bcast, std::string::npos) << "the record precedes the broadcast";

    // The once-a-minute settle (the best share read before the guard), and
    // its stop at shutdown.
    EXPECT_EQ(count_of(src, "stop_stale_settle=dgb::start_periodic(ioc,std::chrono::seconds(60),"), 1u);
    EXPECT_EQ(count_of(src, "dgb::mint::settle_tick(*stale_ledger,[&cell](){returncell->get();},"
                            "[&p2p_node](){returnp2p_node.read_tracker();});"), 1u)
        << "the settle timer's body is not settle_tick (a throw would stop the timer)";
    EXPECT_EQ(count_of(src, "stale_ledger->settle("), 0u) << "a settle outside settle_tick";
    EXPECT_EQ(count_of(src, "if(stop_stale_settle)stop_stale_settle();"), 1u);
    EXPECT_EQ(count_of(src, "autostale_ledger=std::make_shared<dgb::mint::LocalStaleLedger>();"), 1u);
}

TEST(DgbStaleReport, WorkSourceFreezesTheByteAndReadsTheDoaBeforeTheMint)
{
    const std::string ws = read_src("impl/dgb/stratum/work_source.cpp");
    ASSERT_FALSE(ws.empty());
    EXPECT_EQ(count_of(ws, "out.snapshot.frozen_ref.stale_info=inputs->frozen_stale_info;"), 1u);
    EXPECT_EQ(count_of(ws, "in.stale_info=job->frozen_ref.stale_info;"), 1u);
    const std::string doa = "in.solve_doa=dgb::mint::solve_is_doa(at_job,new_work_state());";
    EXPECT_EQ(count_of(ws, doa), 1u);
    const auto at_doa = ws.find(doa);
    const auto at_mint = ws.find("share_hash=try_mint_share(in);", at_doa);
    EXPECT_NE(at_mint, std::string::npos) << "the DOA verdict is read before the mint (and its tracker lock)";
    EXPECT_EQ(count_of(ws, "at_job.best_share=job->prev_share_hash;"), 1u);
    EXPECT_EQ(count_of(ws, "at_job.prev_block_hex=job->gbt_prevhash;"), 1u);
    EXPECT_EQ(count_of(ws, "at_job.merged_commitment=dgb::mint::merged_commitment_in(in.coinbase_bytes);"), 1u);

    // The core hops of the byte (shared code, unchanged here): the job entry
    // freezes it from the coinbase result, the submit hands it back.
    const std::string core = read_src("core/stratum_server.cpp");
    EXPECT_EQ(count_of(core, "je.frozen_stale_info=cbr.snapshot.frozen_ref.stale_info;"), 1u);
    EXPECT_EQ(count_of(core, "snapshot.frozen_ref.stale_info=job.frozen_stale_info;"), 1u);
}
