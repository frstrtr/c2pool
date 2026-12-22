// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// #2250: the BCH node reports its own orphan and DOA shares in the
// stale_info byte of the shares it mints. Port of the LTC KAT (#2396).
//
// Oracle: p2poolBCH@6603b79 work.py. get_stale_counts counts the node's
// shares not on the best chain; get_work announces 'orphan' if orphans >
// orphans_recorded_in_chain, else 'doa' if doas > doas_recorded_in_chain,
// else none. DOA rule: the oracle's on_time (work.py:730): dead on arrival
// when new_work_event fired between the job and the solve, i.e. the best
// share or the BCH block changed (work.py:294-302); see stale_report.hpp.
//
// Pinned:
//   - next_stale_info over a hand table of get_stale_counts inputs (DOA
//     shares out of the orphan count, orphan before doa, saturating);
//   - solve_is_doa: DOA iff the job's previous share is no longer the best
//     share (a peer share became best after the job: doa, not orphan) or the
//     work source's tip is not the block the solved header builds on, with
//     the header's previous-block bytes copied as create_share_fn copies them
//     (bytes 4..36 of the header mining_submit builds);
//   - job_stale_info does not throw: a chain whose height lookup throws
//     gives none, and the ledger is unchanged for the next job;
//   - LocalStaleLedger over a parent map: a mint that loses the head race is
//     an orphan until an on-chain share of ours announces it; an off-chain
//     DOA mint is a doa; a reorg back flips it; a share that leaves the
//     tracker counts as it was last placed; a share above the best share on
//     another branch is off the chain; settled verdicts are permanent;
//     bounded;
//   - the same over a REAL bch::ShareTracker chain: the byte a job built on
//     the winning head announces (job_stale_info, ref_hash_fn's step);
//   - pool_entrypoint.hpp wires the ledger in (source pins): ref_hash_fn
//     commits job_stale_info's byte and returns it; create_share_fn reads the
//     best share and the DOA verdict before the tracker try-lock, mints with
//     the job's frozen byte and records every minted share; a timer reads the
//     best share, then settles the ledger once a minute with a non-blocking
//     tracker lock;
//   - work_source.cpp copies the byte into the job's frozen fields;
//   - stale_report.hpp: job_stale_info's fallback to none (source pin).
// The verify side (a minted share's byte is committed: another byte fails
// verify_share) is BchV35Gentx.LocalShareCommitsItsStaleInfo. The path from
// the job to the minted share, through the real BCHWorkSource, is
// BchV35Gentx.JobStaleInfoReachesTheMintedShare.
//
// Rides bch_embedded_block_broadcast_test; its main() calls
// run_stale_report_checks().
// ---------------------------------------------------------------------------

#include <impl/bch/share.hpp>
#include <impl/bch/share_tracker.hpp>
#include <impl/bch/stale_report.hpp>

#include <core/uint256.hpp>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#ifndef BCH_POOL_ENTRYPOINT_SRC
#error "BCH_POOL_ENTRYPOINT_SRC must point at src/impl/bch/pool_entrypoint.hpp"
#endif
#ifndef BCH_WORK_SOURCE_SRC
#error "BCH_WORK_SOURCE_SRC must point at src/impl/bch/stratum/work_source.cpp"
#endif
#ifndef BCH_STALE_REPORT_SRC
#error "BCH_STALE_REPORT_SRC must point at src/impl/bch/stale_report.hpp"
#endif

namespace {

using bch::StaleInfo;
using bch::mint::LocalStaleLedger;
using bch::mint::StaleTally;
using bch::mint::next_stale_info;
using bch::mint::solve_is_doa;
using bch::mint::stale_counts;

int g_fail = 0;
#define SCHECK(cond, what) do { if (!(cond)) { \
    std::cerr << "  FAIL: " #cond " @ line " << __LINE__ << ": " << what << "\n"; \
    ++g_fail; } } while (0)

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
// map (heights given), plus removal (a pruned share) and a height lookup
// that throws for one share (throw_on_height_of; null: none throws).
class FakeChain {
public:
    void add(const uint256& h, const uint256& parent, int32_t height)
    {
        m_parent[h] = parent;
        m_height[h] = height;
    }
    void remove(const uint256& h) { m_parent.erase(h); m_height.erase(h); }
    void throw_on_height_of(const uint256& h) { m_throw_on = h; }
    bool contains(const uint256& h) const { return m_height.count(h) != 0; }
    int32_t get_acc_height(const uint256& h)
    {
        if (!m_throw_on.IsNull() && h == m_throw_on)
            throw std::runtime_error("height lookup failed");
        auto it = m_height.find(h);
        return it == m_height.end() ? 0 : it->second;
    }
    uint256 get_nth_parent_via_skip(const uint256& h, int32_t n) const
    {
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
    uint256 m_throw_on;
};

uint256 H(uint64_t n)
{
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%llx", static_cast<unsigned long long>(0x5a1e000000ULL + n));
    const std::string t(buf);
    uint256 v;
    v.SetHex(std::string(64 - t.size(), '0') + t);
    return v;
}

std::string read_file(const char* path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// An 80-byte header as BCHWorkSource::mining_submit builds it, but only the
// previous-block field set: bytes 4..36 are `prev_hex` (display hex, 64
// digits) byte-reversed.
std::vector<unsigned char> header_on(const std::string& prev_hex)
{
    std::vector<unsigned char> h(80, 0);
    for (size_t i = 0; i < 32; ++i)
        h[4 + i] = static_cast<unsigned char>(std::stoul(prev_hex.substr(62 - 2 * i, 2), nullptr, 16));
    return h;
}

// ── The oracle formula ──────────────────────────────────────────────────────

void next_stale_info_matches_the_oracle_table()
{
    using Counts = std::pair<uint64_t, uint64_t>;
    SCHECK(stale_counts(tally(0, 0, 0, 0, 0, 0)) == Counts(0, 0), "empty counts");
    SCHECK(stale_counts(tally(5, 2, 3, 1, 0, 0)) == Counts(1, 1), "DOA shares out of the orphan count");

    struct Row { StaleTally t; StaleInfo want; const char* what; };
    const Row rows[] = {
        {tally(0, 0, 0, 0, 0, 0), StaleInfo::none,   "nothing minted"},
        {tally(3, 0, 3, 0, 0, 0), StaleInfo::none,   "every share on the chain"},
        {tally(3, 0, 2, 0, 0, 0), StaleInfo::orphan, "one orphan, unannounced"},
        {tally(4, 0, 3, 0, 1, 0), StaleInfo::none,   "the orphan is announced by an on-chain share"},
        {tally(5, 0, 3, 0, 1, 0), StaleInfo::orphan, "two orphans, one announced"},
        {tally(3, 1, 2, 0, 0, 0), StaleInfo::doa,    "the off-chain share is DOA: doa, not orphan"},
        {tally(3, 1, 3, 1, 0, 0), StaleInfo::none,   "a DOA share that is on the chain is not stale"},
        {tally(4, 1, 2, 0, 0, 0), StaleInfo::orphan, "orphan + doa: orphan first"},
        {tally(5, 1, 3, 0, 1, 0), StaleInfo::doa,    "orphan announced, doa pending"},
        {tally(5, 1, 3, 0, 1, 1), StaleInfo::none,   "both announced"},
        {tally(2, 0, 3, 0, 0, 0), StaleInfo::none,   "saturating (never underflows)"},
    };
    for (const auto& r : rows)
        SCHECK(next_stale_info(r.t) == r.want, r.what);

    // The wire values of the oracle's EnumType (none 0, orphan 253, doa 254).
    SCHECK(static_cast<uint8_t>(StaleInfo::none) == 0, "none = 0");
    SCHECK(static_cast<uint8_t>(StaleInfo::orphan) == 253, "orphan = 253");
    SCHECK(static_cast<uint8_t>(StaleInfo::doa) == 254, "doa = 254");
}

void doa_is_new_work_since_the_job()
{
    // The job's previous share against the best share now; the solved
    // header's previous block (internal order, as read from header bytes
    // 4..36) against the work source's tip (display hex).
    const uint256 job_share = H(100);
    const uint256 peer_share = H(101);
    const std::string job_hex = "00000000000000000154ae9d0cb9b7b1f3cdc4b2e33a7d4f8b0e2c46d1a39f70";
    const std::string new_hex = "000000000000000001a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708";
    uint256 job_prev;
    job_prev.SetHex(job_hex);
    SCHECK(!solve_is_doa(job_share, job_share, job_prev, job_hex),
           "same best share, same BCH block: on time");
    SCHECK(solve_is_doa(job_share, job_share, job_prev, new_hex),
           "a new BCH block since the job: dead on arrival");
    SCHECK(solve_is_doa(job_share, peer_share, job_prev, job_hex),
           "a peer share became best since the job, same BCH block: dead on arrival");
    SCHECK(solve_is_doa(job_share, peer_share, job_prev, new_hex), "both changed: dead on arrival");
    SCHECK(solve_is_doa(uint256(), peer_share, job_prev, job_hex),
           "a job on no share, a best share now: dead on arrival");
    SCHECK(!solve_is_doa(uint256(), uint256(), job_prev, job_hex), "no share then or now: on time");
    SCHECK(!solve_is_doa(job_share, uint256(), job_prev, job_hex), "no best share read: no evidence");
    SCHECK(!solve_is_doa(job_share, job_share, job_prev, ""), "no tip: no evidence");
    SCHECK(solve_is_doa(job_share, peer_share, job_prev, ""), "no tip, a new best share: dead on arrival");
    SCHECK(solve_is_doa(job_share, job_share, uint256(), new_hex), "a job with no block against a live tip");

    // As the code reads it: BCHWorkSource::mining_submit writes the job's
    // gbt_prevhash (display hex) into header bytes 4..36 reversed, and
    // create_share_fn copies those bytes into m_previous_block as they are.
    const auto header = header_on(job_hex);
    uint256 from_header;
    std::memcpy(from_header.data(), header.data() + 4, 32);
    SCHECK(from_header == job_prev, "header bytes 4..36 give the job's block");
    SCHECK(!solve_is_doa(job_share, job_share, from_header, job_hex), "header bytes, same BCH block: on time");
    SCHECK(solve_is_doa(job_share, job_share, from_header, new_hex),
           "header bytes, a new BCH block: dead on arrival");
}

// ── The ledger ──────────────────────────────────────────────────────────────

void ledger_tally_follows_the_best_chain_and_settles()
{
    // g <- a1 (ours)
    //   <- b1 <- b2 <- a3 (ours, announces orphan) <- a4 (ours, DOA)
    //                                               <- c4 <- c5
    FakeChain c;
    c.add(H(0), uint256(), 1);
    c.add(H(1), H(0), 2);   // a1
    c.add(H(11), H(0), 2);  // b1
    c.add(H(12), H(11), 3); // b2
    LocalStaleLedger L;

    SCHECK(next_stale_info(L.tally(c, uint256())) == StaleInfo::none, "no best share yet");

    L.record_mint(H(1), /*doa=*/false, StaleInfo::none);
    SCHECK(next_stale_info(L.tally(c, H(1))) == StaleInfo::none, "a1 is the best share");
    SCHECK(next_stale_info(L.tally(c, H(0))) == StaleInfo::none,
           "a1 minted on top of the best share, election pending: not an orphan");
    SCHECK(next_stale_info(L.tally(c, H(12))) == StaleInfo::orphan, "b2 won: a1 is an orphan");

    // Our next share on b2 carries the orphan byte; once it is on the chain
    // the orphan is announced.
    c.add(H(3), H(12), 4);
    L.record_mint(H(3), false, StaleInfo::orphan);
    auto t = L.tally(c, H(3));
    SCHECK(t.my_shares == 2u, "two mints");
    SCHECK(t.my_shares_in_chain == 1u, "a3 on the chain");
    SCHECK(t.orphans_recorded_in_chain == 1u, "a3 announces the orphan");
    SCHECK(next_stale_info(t) == StaleInfo::none, "nothing left to announce");

    // A DOA mint that also loses: reported as doa (not a second orphan).
    c.add(H(4), H(3), 5);   // a4 (ours, DOA)
    c.add(H(24), H(3), 5);  // c4
    c.add(H(25), H(24), 6); // c5
    L.record_mint(H(4), /*doa=*/true, StaleInfo::none);
    SCHECK(next_stale_info(L.tally(c, H(4))) == StaleInfo::none, "a DOA share on the chain");
    SCHECK(next_stale_info(L.tally(c, H(25))) == StaleInfo::doa, "a4 lost: doa");

    // Reorg back onto a4 (within the settle depth): the verdict flips back.
    c.add(H(5), H(4), 6);
    c.add(H(6), H(5), 7);
    SCHECK(next_stale_info(L.tally(c, H(6))) == StaleInfo::none, "reorg back onto a4");

    // A share of ours that lost the head race and was then pruned before it
    // settled stays off the chain.
    c.add(H(7), H(6), 8);
    L.record_mint(H(7), false, StaleInfo::none);
    c.add(H(37), H(6), 8);
    SCHECK(next_stale_info(L.tally(c, H(37))) == StaleInfo::orphan, "a7 lost the head race");
    c.remove(H(7));
    SCHECK(next_stale_info(L.tally(c, H(37))) == StaleInfo::orphan, "a7 pruned: still an orphan");
    L.settle(c, H(37));   // gone, last placed off chain -> folded as not in chain
    SCHECK(L.pending_count() == 3u, "only the pruned entry settled");
    SCHECK(next_stale_info(L.tally(c, H(37))) == StaleInfo::orphan, "the settled orphan stays");

    // Bury everything kSettleDepth deep: the verdicts fold into the permanent
    // counters and the tally is unchanged.
    uint256 tip = H(37);
    int32_t height = 8;
    for (int i = 0; i < LocalStaleLedger::kSettleDepth + 2; ++i) {
        const uint256 n = H(100 + i);
        c.add(n, tip, ++height);
        tip = n;
    }
    const auto before = L.tally(c, tip);
    L.settle(c, tip);
    SCHECK(L.pending_count() == 0u, "every verdict is final");
    const auto after = L.tally(c, tip);
    SCHECK(after.my_shares == before.my_shares, "settle keeps my_shares");
    SCHECK(after.my_shares_in_chain == before.my_shares_in_chain, "settle keeps in_chain");
    SCHECK(after.my_doa_shares_in_chain == before.my_doa_shares_in_chain, "settle keeps doa in_chain");
    SCHECK(after.orphans_recorded_in_chain == before.orphans_recorded_in_chain, "settle keeps recorded");
    SCHECK(after.my_shares == 4u, "four mints");
    SCHECK(after.my_shares_in_chain == 2u, "a3 and a4 are on the chain; a1 and the pruned one are not");
    SCHECK(after.my_doa_shares_in_chain == 1u, "a4 is the DOA on the chain");
    SCHECK(after.orphans_recorded_in_chain == 1u, "a3 announced one orphan");
    SCHECK(next_stale_info(after) == StaleInfo::orphan, "one orphan still unannounced");

    // A later share announcing it pays that one too.
    const uint256 a_next = H(200);
    c.add(a_next, tip, ++height);
    L.record_mint(a_next, false, StaleInfo::orphan);
    SCHECK(next_stale_info(L.tally(c, a_next)) == StaleInfo::none, "the second orphan announced");
}

// removed_unstales: a share pruned while on the best chain stays counted on
// the chain; placed off the chain before it left, it is an orphan.
void a_share_that_left_the_tracker_while_on_the_chain_is_no_orphan()
{
    FakeChain c;
    c.add(H(0), uint256(), 1);
    c.add(H(1), H(0), 2);   // ours
    c.add(H(2), H(1), 3);
    LocalStaleLedger L;
    L.record_mint(H(1), false, StaleInfo::none);
    SCHECK(next_stale_info(L.tally(c, H(2))) == StaleInfo::none, "placed on the chain");
    c.add(H(3), H(2), 4);
    c.remove(H(0));
    c.remove(H(1));
    L.settle(c, H(3));
    SCHECK(L.pending_count() == 0u, "settled");
    const auto t = L.tally(c, H(3));
    SCHECK(t.my_shares == 1u, "one mint");
    SCHECK(t.my_shares_in_chain == 1u, "removed while on the best chain: counted on it");
    SCHECK(next_stale_info(t) == StaleInfo::none, "no false orphan after an idle stretch");

    FakeChain d;
    d.add(H(0), uint256(), 1);
    d.add(H(1), H(0), 2);   // ours
    d.add(H(21), H(0), 2);
    d.add(H(22), H(21), 3);
    LocalStaleLedger M;
    M.record_mint(H(1), false, StaleInfo::none);
    SCHECK(next_stale_info(M.tally(d, H(22))) == StaleInfo::orphan, "placed off the chain");
    d.remove(H(1));
    M.settle(d, H(22));
    SCHECK(M.pending_count() == 0u, "settled");
    SCHECK(M.tally(d, H(22)).my_shares_in_chain == 0u, "removed while off the chain: not on it");
    SCHECK(next_stale_info(M.tally(d, H(22))) == StaleInfo::orphan, "an orphan");
}

void a_share_above_the_best_on_another_branch_is_off_the_chain()
{
    FakeChain c;
    c.add(H(0), uint256(), 1);
    c.add(H(1), H(0), 2);
    c.add(H(2), H(1), 3);
    c.add(H(3), H(2), 4);   // ours, above best H(11)
    c.add(H(11), H(0), 2);  // best: another branch, lower
    int32_t depth = -1;
    using bch::mint::StalePlacement;
    SCHECK(bch::mint::place_minted_share(c, H(11), H(3), depth) == StalePlacement::off_chain,
           "above the best on another branch");
    SCHECK(depth == 0, "no depth above the best");
    SCHECK(bch::mint::place_minted_share(c, H(1), H(3), depth) == StalePlacement::in_chain,
           "best H(1) is its ancestor");
    SCHECK(bch::mint::place_minted_share(c, H(3), H(1), depth) == StalePlacement::in_chain,
           "an ancestor of the best");
    SCHECK(depth == 2, "depth below the best");
    SCHECK(bch::mint::place_minted_share(c, H(11), H(99), depth) == StalePlacement::gone,
           "not in the chain");
    LocalStaleLedger L;
    L.record_mint(H(3), false, StaleInfo::none);
    SCHECK(next_stale_info(L.tally(c, H(11))) == StaleInfo::orphan, "an orphan");
}

void ledger_is_bounded_and_forgets_the_oldest()
{
    LocalStaleLedger L;
    for (uint32_t i = 0; i < LocalStaleLedger::kMaxPending + 5; ++i)
        L.record_mint(H(1000 + i), (i % 2) == 0, StaleInfo::none);
    SCHECK(L.pending_count() == LocalStaleLedger::kMaxPending, "bounded");
    SCHECK(L.my_shares() == LocalStaleLedger::kMaxPending, "a forgotten share counts neither way");
    SCHECK(L.my_doa_shares() == LocalStaleLedger::kMaxPending / 2, "forgotten DOA shares too");
    L.record_mint(uint256(), false, StaleInfo::none);
    SCHECK(L.my_shares() == LocalStaleLedger::kMaxPending, "a null hash is no mint");
}

// ref_hash_fn's pick never fails the job. place_minted_share calls
// get_acc_height outside its try, so a chain whose height lookup of the tip
// throws would throw out of the pick; job_stale_info gives none instead.
void a_pick_that_throws_announces_none()
{
    FakeChain c;
    c.add(H(0), uint256(), 1);
    c.add(H(1), H(0), 2);   // ours
    c.add(H(11), H(0), 2);
    c.add(H(12), H(11), 3); // best: our H(1) lost
    LocalStaleLedger L;
    L.record_mint(H(1), false, StaleInfo::none);
    SCHECK(bch::mint::job_stale_info(L, c, H(12)) == StaleInfo::orphan, "a sane chain: the orphan");

    c.throw_on_height_of(H(12));   // the tip's height lookup throws
    StaleInfo got = StaleInfo::doa;
    bool threw = false;
    try {
        got = bch::mint::job_stale_info(L, c, H(12));
    } catch (...) {
        threw = true;
    }
    SCHECK(!threw, "the pick does not throw out of ref_hash_fn");
    SCHECK(got == StaleInfo::none, "a failed pick announces none");
    SCHECK(L.pending_count() == 1u, "the ledger keeps its entry");
    SCHECK(L.my_shares() == 1u, "and its count");

    c.throw_on_height_of(uint256());
    SCHECK(bch::mint::job_stale_info(L, c, H(12)) == StaleInfo::orphan,
           "the next pick on a sane chain is unchanged");
}

// ── On a real BCH sharechain ────────────────────────────────────────────────

void add_share(bch::ShareTracker& tracker, const uint256& h, const uint256& prev, StaleInfo si)
{
    auto* sh = new bch::MergedMiningShare();
    sh->m_hash = h;
    sh->m_prev_hash = prev;
    sh->m_desired_version = 36;
    sh->m_bits = 0x1e0fffff;
    sh->m_max_bits = 0x1e0fffff;
    sh->m_stale_info = si;
    bch::ShareType st;
    st = sh;
    tracker.add(st);
}

void real_chain_job_announces_the_orphan_then_the_doa()
{
    bch::ShareTracker tracker;
    auto& chain = tracker.chain;
    LocalStaleLedger L;

    // g <- p1 <- p2 (peers'), our a1 on p1 loses to p2.
    add_share(tracker, H(0), uint256(), StaleInfo::none);
    add_share(tracker, H(1), H(0), StaleInfo::none);
    add_share(tracker, H(2), H(1), StaleInfo::none);
    add_share(tracker, H(51), H(1), StaleInfo::none);   // a1 (ours)
    L.record_mint(H(51), /*doa=*/false, StaleInfo::none);
    SCHECK(bch::mint::job_stale_info(L, chain, H(51)) == StaleInfo::none, "a1 is the best share");
    add_share(tracker, H(3), H(2), StaleInfo::none);
    SCHECK(bch::mint::job_stale_info(L, chain, H(3)) == StaleInfo::orphan,
           "a job on the winning head announces our orphan");

    // a2 (ours) on p3 carries 253: the next job announces nothing.
    add_share(tracker, H(52), H(3), StaleInfo::orphan);
    L.record_mint(H(52), false, StaleInfo::orphan);
    SCHECK(bch::mint::job_stale_info(L, chain, H(52)) == StaleInfo::none, "the orphan is announced");

    // a3 (ours, solved after new work: not on time) loses to p4: a doa.
    add_share(tracker, H(53), H(52), StaleInfo::none);
    L.record_mint(H(53), /*doa=*/true, StaleInfo::none);
    add_share(tracker, H(4), H(52), StaleInfo::none);
    add_share(tracker, H(5), H(4), StaleInfo::none);
    SCHECK(bch::mint::job_stale_info(L, chain, H(5)) == StaleInfo::doa, "a job on p5 announces the doa");
    add_share(tracker, H(54), H(5), StaleInfo::doa);
    L.record_mint(H(54), false, StaleInfo::doa);
    SCHECK(bch::mint::job_stale_info(L, chain, H(54)) == StaleInfo::none, "the doa is announced");
}

// ── The wiring (source pins) ────────────────────────────────────────────────

std::string squeeze(const std::string& s)
{
    std::string out;
    for (char c : s)
        if (c != ' ' && c != '\n' && c != '\t' && c != '\r')
            out += c;
    return out;
}

void the_pool_entrypoint_wires_the_ledger()
{
    const std::string src = squeeze(read_file(BCH_POOL_ENTRYPOINT_SRC));
    SCHECK(!src.empty(), "pool_entrypoint.hpp readable");

    // ref_hash_fn: the byte is chosen inside the tracker read block, against
    // the job's previous share, and returned with the frozen fields.
    const auto ref = src.find("work_source->set_ref_hash_fn(");
    const auto create = src.find("work_source->set_create_share_fn(");
    SCHECK(ref != std::string::npos && create != std::string::npos && ref < create, "both hooks present");
    const std::string ref_body = (ref != std::string::npos && create != std::string::npos && ref < create)
        ? src.substr(ref, create - ref) : std::string();
    const auto rlock = ref_body.find("std::shared_lock<std::shared_mutex>lk(node.tracker_mutex());");
    const auto pick = ref_body.find(
        "p.stale_info=static_cast<uint8_t>(bch::mint::job_stale_info(*stale_ledger,tracker.chain,prev_share_hash));");
    const auto ret = ref_body.find("result.stale_info=p.stale_info;");
    const auto rh = ref_body.find("bch::compute_ref_hash_for_work(p);");
    SCHECK(rlock != std::string::npos && pick != std::string::npos && rlock < pick,
           "ref_hash_fn picks the byte under the tracker read lock");
    SCHECK(rh != std::string::npos && pick < rh, "the byte is set before the ref_hash is computed");
    SCHECK(ret != std::string::npos, "ref_hash_fn returns the byte with the frozen fields");

    // create_share_fn: the best share and the DOA verdict before the
    // try-lock, the frozen byte into the mint, record_mint after a successful
    // mint.
    const auto end = src.find("std::unique_ptr<core::StratumServer>stratum_server;", create);
    SCHECK(end != std::string::npos, "create_share_fn bounded");
    const std::string cbody = (create != std::string::npos && end != std::string::npos)
        ? src.substr(create, end - create) : std::string();
    const std::string best_read = "constuint256best_now=node.best_share_hash();";
    const auto best = cbody.find(best_read);
    const auto doa = cbody.find(
        "constboolsolve_doa=bch::mint::solve_is_doa(job.prev_share_hash,best_now,"
        "min_header.m_previous_block,stale_work_source->get_current_gbt_prevhash());");
    const auto byte = cbody.find("constautojob_stale=static_cast<StaleInfo>(job.frozen_ref.stale_info);");
    const auto trylock = cbody.find("std::unique_lock<std::shared_mutex>lk(node.tracker_mutex(),std::try_to_lock);");
    const auto mint = cbody.find("/*stale_info*/job_stale,");
    const auto ok = cbody.find("if(!share_hash.IsNull()){");
    const auto rec = cbody.find("stale_ledger->record_mint(share_hash,solve_doa,job_stale);");
    SCHECK(doa != std::string::npos && trylock != std::string::npos && doa < trylock,
           "the DOA verdict is read before the tracker try-lock");
    SCHECK(best != std::string::npos && best < doa,
           "the best share is read before the verdict, with no tracker lock held");
    SCHECK(best != std::string::npos
           && cbody.find("best_share_hash()", best + best_read.size()) == std::string::npos,
           "create_share_fn reads the best share once, before the lock");
    SCHECK(byte != std::string::npos && byte < trylock, "the job's frozen byte is read");
    SCHECK(mint != std::string::npos && mint > trylock, "the share is minted with the job's byte");
    SCHECK(cbody.find("/*stale_info*/StaleInfo::none,") == std::string::npos, "no hard-coded none");
    SCHECK(ok != std::string::npos && rec != std::string::npos && rec > ok,
           "every successful mint is recorded");

    // The once-a-minute settle, with a non-blocking tracker lock.
    const auto timer = src.find("autosettle_timer=std::make_shared<boost::asio::steady_timer>(ioc);");
    SCHECK(timer != std::string::npos && timer < ref, "a settle timer, set up before ref_hash_fn");
    const std::string tbody = (timer != std::string::npos && ref != std::string::npos && timer < ref)
        ? src.substr(timer, ref - timer) : std::string();
    SCHECK(tbody.find("settle_timer->expires_after(std::chrono::seconds(60));") != std::string::npos,
           "once a minute");
    const auto tbest = tbody.find("constuint256best=node.best_share_hash();");
    const auto tlock = tbody.find("std::shared_lock<std::shared_mutex>lk(node.tracker_mutex(),std::try_to_lock);");
    const auto tskip = tbody.find("if(!lk.owns_lock())return;");
    const auto tsettle = tbody.find("stale_ledger->settle(node.tracker().chain,best);");
    SCHECK(tbest != std::string::npos && tlock != std::string::npos && tskip != std::string::npos
           && tsettle != std::string::npos && tbest < tlock && tlock < tskip && tskip < tsettle,
           "the timer reads the best share, then tries the tracker lock, skips when busy, then settles");
}

void the_work_source_freezes_the_byte()
{
    const std::string src = squeeze(read_file(BCH_WORK_SOURCE_SRC));
    SCHECK(!src.empty(), "work_source.cpp readable");
    SCHECK(src.find("snap.frozen_ref.stale_info=rh_result.stale_info;") != std::string::npos,
           "the job's frozen fields carry the byte ref_hash_fn chose");
}

// ref_hash_fn's pick is job_stale_info (pinned above); its body catches every
// throw, logs it and falls back to none.
void the_pick_falls_back_to_none()
{
    const std::string src = squeeze(read_file(BCH_STALE_REPORT_SRC));
    SCHECK(!src.empty(), "stale_report.hpp readable");
    const auto fn = src.find(
        "inlineStaleInfojob_stale_info(LocalStaleLedger&ledger,ChainT&chain,constuint256&best)");
    SCHECK(fn != std::string::npos, "job_stale_info present");
    const std::string body = fn != std::string::npos ? src.substr(fn) : std::string();
    const auto guarded = body.find(
        "try{ledger.settle(chain,best);returnnext_stale_info(ledger.tally(chain,best));}");
    const auto std_catch = body.find("catch(conststd::exception&e){LOG_WARNING<<");
    const auto any_catch = body.find("catch(...){LOG_WARNING<<");
    const auto fallback = body.find("returnStaleInfo::none;}");
    SCHECK(guarded != std::string::npos && std_catch != std::string::npos
           && any_catch != std::string::npos && fallback != std::string::npos
           && guarded < std_catch && std_catch < any_catch && any_catch < fallback,
           "the settle and the tally run in a try; every throw logs a warning and gives none");
}

void run_case(const char* name, void (*fn)())
{
    const int before = g_fail;
    try {
        fn();
    } catch (const std::exception& e) {
        std::cerr << "  FAIL: threw: " << e.what() << "\n";
        ++g_fail;
    }
    std::cout << "[" << (g_fail == before ? "PASS" : "FAIL") << "] BchStaleReport." << name << "\n";
}

} // namespace

int run_stale_report_checks()
{
    g_fail = 0;
    run_case("NextStaleInfoMatchesTheOracleTable", next_stale_info_matches_the_oracle_table);
    run_case("DoaIsNewWorkSinceTheJob", doa_is_new_work_since_the_job);
    run_case("LedgerTallyFollowsTheBestChainAndSettles", ledger_tally_follows_the_best_chain_and_settles);
    run_case("AShareThatLeftTheTrackerWhileOnTheChainIsNoOrphan",
             a_share_that_left_the_tracker_while_on_the_chain_is_no_orphan);
    run_case("AShareAboveTheBestOnAnotherBranchIsOffTheChain",
             a_share_above_the_best_on_another_branch_is_off_the_chain);
    run_case("LedgerIsBoundedAndForgetsTheOldest", ledger_is_bounded_and_forgets_the_oldest);
    run_case("APickThatThrowsAnnouncesNone", a_pick_that_throws_announces_none);
    run_case("RealChainJobAnnouncesTheOrphanThenTheDoa", real_chain_job_announces_the_orphan_then_the_doa);
    run_case("ThePoolEntrypointWiresTheLedger", the_pool_entrypoint_wires_the_ledger);
    run_case("TheWorkSourceFreezesTheByte", the_work_source_freezes_the_byte);
    run_case("ThePickFallsBackToNone", the_pick_falls_back_to_none);
    return g_fail;
}
