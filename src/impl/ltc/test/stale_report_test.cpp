// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// #2250: the LTC node reports its own orphan and DOA shares in the
// stale_info byte of the shares it mints (rides share_test).
//
// Oracle: p2pool-merged-v36 work.py. get_stale_counts (:1152-1165) counts
// the node's shares not on the best chain; get_work (:3096-3100) announces
// 'orphan' if orphans > orphans_recorded_in_chain, else 'doa' if
// doas > doas_recorded_in_chain, else none; a solve is dead on arrival when
// the LTC block changed since its job (:3504, PERSIST).
//
// Pinned:
//   - next_stale_info over a hand table of get_stale_counts inputs (DOA
//     shares out of the orphan count, orphan before doa, saturating);
//   - solve_is_doa: DOA iff the template's previous block is not the job's
//     (the stratum server's own DOA comparison), in the hex form
//     mining_submit hands the job's block over;
//   - LocalStaleLedger over a parent map: a mint that loses the head race is
//     an orphan until an on-chain share of ours announces it; an off-chain
//     DOA mint is a doa; a reorg back flips it; a share that leaves the
//     tracker counts as it was last placed (on the chain: in chain, the
//     oracle's removed_unstales; off it: an orphan); a share above the best
//     share on another branch is off the chain; settled verdicts are
//     permanent; bounded;
//   - the same over a REAL ltc::ShareTracker chain: the byte a job built on
//     the winning head announces (job_stale_info, main_ltc's ref_hash_fn
//     step), and the pool stale count of the /global_stats provider
//     (count_announced_stales) moving with it;
//   - a job's ref_hash commits to its byte: the share minted from the job
//     with the same byte is one every peer rebuilds (share_init_verify), a
//     share minted with another byte is not (the 253 and 254 cases);
//   - main_ltc.cpp wires the ledger in (source pin): ref_hash_fn commits
//     job_stale_info's byte and returns it with the frozen fields;
//     create_share_fn reads the DOA verdict before the tracker try-lock and
//     the mint (deferred_mint_ltc.hpp) records every share with it; a timer
//     settles the ledger once a minute;
//   - the core hops (source pin): job entry, submit snapshot, mining_submit.
// The stratum side (the byte frozen with the job, handed back at submit) is
// pinned over TCP in MergedAuxStratumSession.SubmitCarriesTheStaleInfoItsJobCommittedTo.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include <boost/log/core.hpp>

#include <core/target_utils.hpp>
#include <core/uint256.hpp>
#include <impl/ltc/config_pool.hpp>
#include <impl/ltc/params.hpp>
#include <impl/ltc/share.hpp>
#include <impl/ltc/share_check.hpp>
#include <impl/ltc/share_tracker.hpp>
#include <impl/ltc/stale_report.hpp>
#include <sharechain/pool_rate_head_select.hpp>

#ifndef C2POOL_IMPL_DIR
#error "C2POOL_IMPL_DIR must be defined by CMake to the path of src/impl"
#endif

namespace {

using ltc::StaleInfo;
using ltc::mint::LocalStaleLedger;
using ltc::mint::StaleTally;
using ltc::mint::next_stale_info;
using ltc::mint::solve_is_doa;
using ltc::mint::stale_counts;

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
// map (heights given), plus removal (a pruned share).
class FakeChain {
public:
    void add(const uint256& h, const uint256& parent, int32_t height)
    {
        m_parent[h] = parent;
        m_height[h] = height;
    }
    void remove(const uint256& h) { m_parent.erase(h); m_height.erase(h); }
    bool contains(const uint256& h) const { return m_height.count(h) != 0; }
    int32_t get_acc_height(const uint256& h)
    {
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

uint160 key(unsigned char b)
{
    uint160 h;
    for (int i = 0; i < 20; ++i)
        h.data()[i] = b;
    return h;
}

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

// Testnet share targets (1 in ~20 hashes is a share); PoolConfig is global.
struct TestnetScope {
    bool was;
    TestnetScope() : was(ltc::PoolConfig::is_testnet) { ltc::PoolConfig::is_testnet = true; }
    ~TestnetScope() { ltc::PoolConfig::is_testnet = was; }
};

} // namespace

// ── The oracle formula ──────────────────────────────────────────────────────

TEST(LtcStaleReport, NextStaleInfoMatchesTheOracleTable)
{
    // (orphans, doas) = (not_in_chain - doa_not_in_chain, doa_not_in_chain)
    using Counts = std::pair<uint64_t, uint64_t>;
    EXPECT_EQ(stale_counts(tally(0, 0, 0, 0, 0, 0)), Counts(0, 0));
    EXPECT_EQ(stale_counts(tally(5, 2, 3, 1, 0, 0)), Counts(1, 1));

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
        EXPECT_EQ(next_stale_info(r.t), r.want) << r.what;

    // The wire values of the oracle's EnumType (none 0, orphan 253, doa 254).
    EXPECT_EQ(static_cast<uint8_t>(StaleInfo::none), 0);
    EXPECT_EQ(static_cast<uint8_t>(StaleInfo::orphan), 253);
    EXPECT_EQ(static_cast<uint8_t>(StaleInfo::doa), 254);
}

TEST(LtcStaleReport, DoaIsTheParentBlockChange)
{
    // mining_submit hands the job's block over as SetHex(job->gbt_prevhash);
    // the template's is get_current_gbt_prevhash() (the same display hex).
    const std::string job_hex = "e0f3e111020aaf4d8ec5c9f42ac89ec67a907fc44d7a62b78c67f260e3a4702f";
    const std::string new_hex = "09f26fcf5d4e411085c010cb0b30abc0e40d09c5ac7ddbd579e7c3288814f344";
    uint256 job_prev;
    job_prev.SetHex(job_hex);
    EXPECT_FALSE(solve_is_doa(job_prev, job_hex)) << "same LTC block: on time";
    EXPECT_TRUE(solve_is_doa(job_prev, new_hex)) << "a new LTC block since the job: dead on arrival";
    EXPECT_FALSE(solve_is_doa(job_prev, "")) << "no template: no evidence";
    EXPECT_TRUE(solve_is_doa(uint256(), new_hex)) << "a job with no block against a live template";
}

// ── The ledger ──────────────────────────────────────────────────────────────

TEST(LtcStaleReport, LedgerTallyFollowsTheBestChainAndSettles)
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

    EXPECT_EQ(next_stale_info(L.tally(c, uint256())), StaleInfo::none) << "no best share yet";

    L.record_mint(H(1), /*doa=*/false, StaleInfo::none);
    EXPECT_EQ(next_stale_info(L.tally(c, H(1))), StaleInfo::none) << "a1 is the best share";
    EXPECT_EQ(next_stale_info(L.tally(c, H(0))), StaleInfo::none)
        << "a1 minted on top of the best share, election pending: not an orphan";
    EXPECT_EQ(next_stale_info(L.tally(c, H(12))), StaleInfo::orphan) << "b2 won: a1 is an orphan";

    // Our next share on b2 carries the orphan byte; once it is on the chain
    // the orphan is announced.
    c.add(H(3), H(12), 4);
    L.record_mint(H(3), false, StaleInfo::orphan);
    auto t = L.tally(c, H(3));
    EXPECT_EQ(t.my_shares, 2u);
    EXPECT_EQ(t.my_shares_in_chain, 1u);
    EXPECT_EQ(t.orphans_recorded_in_chain, 1u);
    EXPECT_EQ(next_stale_info(t), StaleInfo::none);

    // A DOA mint that also loses: reported as doa (not a second orphan).
    c.add(H(4), H(3), 5);   // a4 (ours, DOA)
    c.add(H(24), H(3), 5);  // c4
    c.add(H(25), H(24), 6); // c5
    L.record_mint(H(4), /*doa=*/true, StaleInfo::none);
    EXPECT_EQ(next_stale_info(L.tally(c, H(4))), StaleInfo::none) << "a DOA share on the chain";
    EXPECT_EQ(next_stale_info(L.tally(c, H(25))), StaleInfo::doa);

    // Reorg back onto a4 (within the settle depth): the verdict flips back.
    c.add(H(5), H(4), 6);
    c.add(H(6), H(5), 7);
    EXPECT_EQ(next_stale_info(L.tally(c, H(6))), StaleInfo::none);

    // A share of ours that lost the head race and was then pruned before it
    // settled stays off the chain (a job on the winner placed it off chain
    // first: every share arrival re-notifies).
    c.add(H(7), H(6), 8);
    L.record_mint(H(7), false, StaleInfo::none);
    c.add(H(37), H(6), 8);
    EXPECT_EQ(next_stale_info(L.tally(c, H(37))), StaleInfo::orphan);
    c.remove(H(7));
    EXPECT_EQ(next_stale_info(L.tally(c, H(37))), StaleInfo::orphan);
    L.settle(c, H(37));   // gone, last placed off chain -> folded as not in chain
    EXPECT_EQ(L.pending_count(), 3u) << "only the pruned entry settled";
    EXPECT_EQ(next_stale_info(L.tally(c, H(37))), StaleInfo::orphan);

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
    EXPECT_EQ(L.pending_count(), 0u) << "every verdict is final";
    const auto after = L.tally(c, tip);
    EXPECT_EQ(after.my_shares, before.my_shares);
    EXPECT_EQ(after.my_shares_in_chain, before.my_shares_in_chain);
    EXPECT_EQ(after.my_doa_shares_in_chain, before.my_doa_shares_in_chain);
    EXPECT_EQ(after.orphans_recorded_in_chain, before.orphans_recorded_in_chain);
    EXPECT_EQ(after.my_shares, 4u);
    EXPECT_EQ(after.my_shares_in_chain, 2u) << "a3 and a4 are on the chain; a1 and the pruned one are not";
    EXPECT_EQ(after.my_doa_shares_in_chain, 1u);
    EXPECT_EQ(after.orphans_recorded_in_chain, 1u);
    EXPECT_EQ(next_stale_info(after), StaleInfo::orphan) << "one orphan still unannounced";

    // A later share announcing it pays that one too.
    const uint256 a_next = H(200);
    c.add(a_next, tip, ++height);
    L.record_mint(a_next, false, StaleInfo::orphan);
    EXPECT_EQ(next_stale_info(L.tally(c, a_next)), StaleInfo::none);
}

// The oracle's removed_unstales (work.py:357-367): a share pruned while on
// the best chain stays counted on the chain. Here: a pending share placed on
// the chain (by a tally or a settle) that leaves the tracker before it is
// kSettleDepth deep -- e.g. no job built for a long time (no miner), so the
// entries settle only when the next job comes -- is folded as in chain, not
// announced as an orphan.
TEST(LtcStaleReport, AShareThatLeftTheTrackerWhileOnTheChainIsNoOrphan)
{
    FakeChain c;
    c.add(H(0), uint256(), 1);
    c.add(H(1), H(0), 2);   // ours
    c.add(H(2), H(1), 3);
    LocalStaleLedger L;
    L.record_mint(H(1), false, StaleInfo::none);
    EXPECT_EQ(next_stale_info(L.tally(c, H(2))), StaleInfo::none) << "placed on the chain";
    // The chain moves on; the bottom (with our share) is pruned before any
    // settle saw it kSettleDepth deep.
    c.add(H(3), H(2), 4);
    c.remove(H(0));
    c.remove(H(1));
    L.settle(c, H(3));
    EXPECT_EQ(L.pending_count(), 0u);
    const auto t = L.tally(c, H(3));
    EXPECT_EQ(t.my_shares, 1u);
    EXPECT_EQ(t.my_shares_in_chain, 1u) << "removed while on the best chain: counted on it";
    EXPECT_EQ(next_stale_info(t), StaleInfo::none) << "no false orphan after an idle stretch";

    // The same share, placed off the chain before it left: an orphan.
    FakeChain d;
    d.add(H(0), uint256(), 1);
    d.add(H(1), H(0), 2);   // ours
    d.add(H(21), H(0), 2);
    d.add(H(22), H(21), 3);
    LocalStaleLedger M;
    M.record_mint(H(1), false, StaleInfo::none);
    EXPECT_EQ(next_stale_info(M.tally(d, H(22))), StaleInfo::orphan);
    d.remove(H(1));
    M.settle(d, H(22));
    EXPECT_EQ(M.pending_count(), 0u);
    EXPECT_EQ(M.tally(d, H(22)).my_shares_in_chain, 0u);
    EXPECT_EQ(next_stale_info(M.tally(d, H(22))), StaleInfo::orphan);
}

// A share above the best share is on the chain only while the best share is
// its ancestor (minted on top of it, election pending); above it on another
// branch it is off the chain.
TEST(LtcStaleReport, AShareAboveTheBestOnAnotherBranchIsOffTheChain)
{
    FakeChain c;
    c.add(H(0), uint256(), 1);
    c.add(H(1), H(0), 2);
    c.add(H(2), H(1), 3);
    c.add(H(3), H(2), 4);   // ours, above best H(11)
    c.add(H(11), H(0), 2);  // best: another branch, lower
    int32_t depth = -1;
    EXPECT_EQ(ltc::mint::place_minted_share(c, H(11), H(3), depth), ltc::mint::StalePlacement::off_chain);
    EXPECT_EQ(depth, 0);
    EXPECT_EQ(ltc::mint::place_minted_share(c, H(1), H(3), depth), ltc::mint::StalePlacement::in_chain)
        << "best H(1) is its ancestor";
    EXPECT_EQ(ltc::mint::place_minted_share(c, H(3), H(1), depth), ltc::mint::StalePlacement::in_chain);
    EXPECT_EQ(depth, 2);
    EXPECT_EQ(ltc::mint::place_minted_share(c, H(11), H(99), depth), ltc::mint::StalePlacement::gone);
    LocalStaleLedger L;
    L.record_mint(H(3), false, StaleInfo::none);
    EXPECT_EQ(next_stale_info(L.tally(c, H(11))), StaleInfo::orphan);
}

TEST(LtcStaleReport, LedgerIsBoundedAndForgetsTheOldest)
{
    FakeChain c;
    c.add(H(0), uint256(), 1);
    LocalStaleLedger L;
    for (uint32_t i = 0; i < LocalStaleLedger::kMaxPending + 5; ++i)
        L.record_mint(H(1000 + i), (i % 2) == 0, StaleInfo::none);
    EXPECT_EQ(L.pending_count(), LocalStaleLedger::kMaxPending);
    EXPECT_EQ(L.my_shares(), LocalStaleLedger::kMaxPending) << "a forgotten share counts neither way";
    EXPECT_EQ(L.my_doa_shares(), LocalStaleLedger::kMaxPending / 2);
    L.record_mint(uint256(), false, StaleInfo::none);
    EXPECT_EQ(L.my_shares(), LocalStaleLedger::kMaxPending) << "a null hash is no mint";
}

// ── On a real LTC sharechain ────────────────────────────────────────────────

namespace {

// A V36 share at `h` on `prev` carrying `si`, added to the tracker's chain.
void add_share(ltc::ShareTracker& tracker, const uint256& h, const uint256& prev, StaleInfo si, uint32_t ts)
{
    auto* sh = new ltc::MergedMiningShare();
    sh->m_hash = h;
    sh->m_prev_hash = prev;
    sh->m_bits = 0x1e0fffff;
    sh->m_max_bits = 0x1e0fffff;
    sh->m_timestamp = ts;
    sh->m_min_header.m_timestamp = ts;
    sh->m_min_header.m_bits = 0x1a0fffff;
    sh->m_pubkey_hash = key(0x0a);
    sh->m_stale_info = si;
    tracker.add(ltc::ShareType(sh));
}

} // namespace

TEST(LtcStaleReport, RealChainJobAnnouncesTheOrphanThenTheDoaAndThePoolCountMoves)
{
    QuietLog quiet;
    ltc::ShareTracker tracker;
    auto& chain = tracker.chain;
    LocalStaleLedger L;
    uint32_t ts = 1800000000;

    // g <- p1 <- p2 (peers'), our a1 on p1 loses to p2.
    add_share(tracker, H(0), uint256(), StaleInfo::none, ts);
    add_share(tracker, H(1), H(0), StaleInfo::none, ts += 15);
    add_share(tracker, H(2), H(1), StaleInfo::none, ts += 15);
    add_share(tracker, H(51), H(1), StaleInfo::none, ts);   // a1 (ours)
    L.record_mint(H(51), /*doa=*/false, StaleInfo::none);
    EXPECT_EQ(ltc::mint::job_stale_info(L, chain, H(51)), StaleInfo::none) << "a1 is the best share";
    add_share(tracker, H(3), H(2), StaleInfo::none, ts += 15);
    EXPECT_EQ(ltc::mint::job_stale_info(L, chain, H(3)), StaleInfo::orphan)
        << "a job on the winning head announces our orphan";

    // a2 (ours) on p3 carries 253: the next job announces nothing.
    add_share(tracker, H(52), H(3), StaleInfo::orphan, ts += 15);
    L.record_mint(H(52), false, StaleInfo::orphan);
    EXPECT_EQ(ltc::mint::job_stale_info(L, chain, H(52)), StaleInfo::none);

    // a3 (ours, solved after a new LTC block) loses to p4: a doa.
    add_share(tracker, H(53), H(52), StaleInfo::none, ts += 15);
    L.record_mint(H(53), /*doa=*/true, StaleInfo::none);
    add_share(tracker, H(4), H(52), StaleInfo::none, ts);
    add_share(tracker, H(5), H(4), StaleInfo::none, ts += 15);
    EXPECT_EQ(ltc::mint::job_stale_info(L, chain, H(5)), StaleInfo::doa);
    add_share(tracker, H(54), H(5), StaleInfo::doa, ts += 15);
    L.record_mint(H(54), false, StaleInfo::doa);
    EXPECT_EQ(ltc::mint::job_stale_info(L, chain, H(54)), StaleInfo::none);

    // The /global_stats provider's pool stale count over the lookbehind from
    // the best share: a2 (253) and a4 (254) on g-p1-p2-p3-a2-p4-p5-a4.
    const int lb = 8;
    const int stales = ltc::mint::count_announced_stales(chain, H(54), lb);
    EXPECT_EQ(stales, 2);
    EXPECT_DOUBLE_EQ(sharechain::average_stale_prop(stales, lb), 2.0 / 10.0)
        << "data.py get_average_stale_prop: stales / (lookbehind + stales)";
    EXPECT_EQ(ltc::mint::count_announced_stales(chain, H(5), lb), 1) << "only a2 below p5";
    EXPECT_EQ(ltc::mint::count_announced_stales(chain, H(54), 0), 0);
    EXPECT_EQ(ltc::mint::count_announced_stales(chain, uint256(), lb), 0);
}

// ── The job's ref_hash commits to the byte the share carries ────────────────

namespace {

template <class T>
void put_le(std::vector<unsigned char>& out, T v)
{
    for (size_t i = 0; i < sizeof(T); ++i)
        out.push_back(static_cast<unsigned char>(static_cast<uint64_t>(v) >> (8 * i)));
}

void put_varstr(std::vector<unsigned char>& out, const std::vector<unsigned char>& b)
{
    out.push_back(static_cast<unsigned char>(b.size()));   // < 0xfd here
    out.insert(out.end(), b.begin(), b.end());
}

// A genesis share's coinbase as the miner hashes it: the subsidy to the
// donation, then the OP_RETURN carrying the job's ref_hash and
// last_txout_nonce (generate_share_transaction's order).
std::vector<unsigned char> job_coinbase(const std::vector<unsigned char>& script_sig, uint64_t subsidy,
                                        const std::vector<unsigned char>& donation_script, const uint256& ref,
                                        uint64_t nonce)
{
    std::vector<unsigned char> cb;
    put_le<uint32_t>(cb, 1);
    cb.push_back(1);
    cb.insert(cb.end(), 32, 0x00);
    put_le<uint32_t>(cb, 0xffffffffu);
    put_varstr(cb, script_sig);
    put_le<uint32_t>(cb, 0xffffffffu);
    cb.push_back(2);
    put_le<uint64_t>(cb, subsidy);
    put_varstr(cb, donation_script);
    put_le<uint64_t>(cb, 0);
    std::vector<unsigned char> op{0x6a, 0x28};
    op.insert(op.end(), ref.data(), ref.data() + 32);
    put_le<uint64_t>(op, nonce);
    put_varstr(cb, op);
    put_le<uint32_t>(cb, 0);
    return cb;
}

struct JobMint {
    uint256 share;                 // minted share hash (null: none in the nonce range)
    uint8_t carried{0};            // the minted share's m_stale_info
    bool peers_rebuild{false};     // share_init_verify lands on the share's hash
};

// The job (ref_hash_fn: compute_ref_hash_for_work with `job_byte`), then the
// share minted from it with `mint_byte`, as create_share_fn does.
JobMint mint_from_job(uint8_t job_byte, StaleInfo mint_byte)
{
    const auto params = ltc::make_coin_params(true);
    ltc::ShareTracker tracker;
    const uint32_t ts = static_cast<uint32_t>(std::time(nullptr));
    const int64_t ver = ltc::flag_day_share_version(36, ts);
    const uint64_t subsidy = 625000000;
    const uint16_t donation = 66;
    const std::vector<unsigned char> script_sig{0x03, 0x2a, 0x00, 0x00, 'c', '2', 'p', 'o', 'o', 'l'};
    const uint160 owner = key(0x0a);
    const auto owner_script = ltc::pubkey_hash_to_script(owner, 0);
    const auto [max_bits, bits] = tracker.compute_share_target(uint256(), ts, chain::bits_to_target(0x207fffff));
    const uint128 abswork(chain::target_to_average_attempts(chain::bits_to_target(bits)).GetLow64());

    ltc::RefHashParams p;
    p.share_version = ver;
    p.prev_share = uint256();
    p.coinbase_scriptSig = script_sig;
    p.share_nonce = 0;
    p.pubkey_hash = owner;
    p.pubkey_type = 0;
    p.subsidy = subsidy;
    p.donation = donation;
    p.stale_info = job_byte;
    p.desired_version = 36;
    p.has_segwit = true;
    p.segwit_data.m_txid_merkle_link.m_index = 0;
    p.max_bits = max_bits;
    p.bits = bits;
    p.timestamp = ts;
    p.absheight = 1;
    p.abswork = abswork;
    const auto [job_ref, nonce] = ltc::compute_ref_hash_for_work(p, params);
    const auto cb = job_coinbase(script_sig, subsidy, params.donation_script_func(36), job_ref, nonce);

    JobMint out;
    ltc::coin::SmallBlockHeaderType hdr;
    hdr.m_version = 0x20000000;
    hdr.m_previous_block = uint256(0xb10cULL);
    hdr.m_timestamp = ts;
    hdr.m_bits = 0x207fffff;
    BaseScript coinbase;
    coinbase.m_data = script_sig;
    for (uint32_t n = 0; n < 5000 && out.share.IsNull(); ++n) {
        hdr.m_nonce = n;
        out.share = ltc::create_local_share(
            tracker, params, hdr, coinbase, subsidy, uint256(), /*merkle_branches=*/{}, owner_script,
            donation, /*merged_addrs=*/{}, mint_byte, /*segwit_active=*/true,
            /*witness_commitment_hex=*/"aa", /*message_data=*/{}, cb, /*witness_root=*/uint256(), max_bits, bits,
            /*frozen_absheight=*/1, abswork, /*frozen_far_share_hash=*/uint256(), ts,
            /*frozen_merged_payout_hash=*/uint256(), /*has_frozen=*/true, /*frozen_merkle_branches=*/{},
            /*frozen_witness_root=*/uint256(), /*frozen_merged_coinbase_info=*/{}, ver, 36);
    }
    if (out.share.IsNull() || !tracker.chain.contains(out.share))
        return out;
    tracker.chain.get_share(out.share).invoke([&](auto* obj) {
        out.carried = static_cast<uint8_t>(obj->m_stale_info);
        try {
            out.peers_rebuild = ltc::share_init_verify(*obj, params) == out.share;
        } catch (const std::exception&) {
            out.peers_rebuild = false;
        }
    });
    return out;
}

} // namespace

TEST(LtcStaleReport, TheMintedShareRevealsTheByteItsJobCommittedTo)
{
    QuietLog quiet;
    TestnetScope testnet;
    struct Case { uint8_t job; StaleInfo mint; const char* what; };
    for (const Case c : {Case{253, StaleInfo::orphan, "orphan"}, Case{254, StaleInfo::doa, "doa"},
                         Case{0, StaleInfo::none, "none"}}) {
        const auto m = mint_from_job(c.job, c.mint);
        ASSERT_FALSE(m.share.IsNull()) << c.what << ": no share minted in 5000 nonces";
        EXPECT_EQ(m.carried, c.job) << c.what;
        EXPECT_TRUE(m.peers_rebuild)
            << c.what << ": the minted share's ref_hash is the job's: peers rebuild the coinbase the header commits to";
    }
    // A share minted with another byte than its job committed to (a byte
    // chosen at submit time): a PoW is found, but no peer can rebuild it.
    for (const Case c : {Case{253, StaleInfo::none, "job 253, share 0"}, Case{0, StaleInfo::orphan, "job 0, share 253"},
                         Case{254, StaleInfo::orphan, "job 254, share 253"}}) {
        const auto m = mint_from_job(c.job, c.mint);
        ASSERT_FALSE(m.share.IsNull()) << c.what;
        EXPECT_FALSE(m.peers_rebuild) << c.what;
    }
}

// ── main_ltc.cpp wires it in ────────────────────────────────────────────────
//
// The two lambdas run over the live node, so their code is pinned: comments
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

} // namespace

TEST(LtcStaleReport, MainLtcCommitsTheJobsByteAndRecordsEveryMint)
{
    std::ifstream in(std::string(C2POOL_IMPL_DIR) + "/../c2pool/main_ltc.cpp");
    ASSERT_TRUE(in.good()) << "main_ltc.cpp not found";
    std::stringstream ss;
    ss << in.rdbuf();
    const std::string src = strip_comments_and_space(ss.str());

    const std::string pick = "params.stale_info=static_cast<uint8_t>(ltc::mint::job_stale_info(*stale_ledger,guard->chain,frozen_prev_share));";
    const std::string ret = "result.stale_info=params.stale_info;";
    const std::string doa = "constboolsolve_doa=ltc::mint::solve_is_doa(p.prev_block_hash,mi_for_share_bits->get_current_gbt_prevhash());";
    // The mint itself: impl/ltc/deferred_mint_ltc.hpp, over the solve's own
    // copy of the verdict.
    std::ifstream mint_in(std::string(C2POOL_IMPL_DIR) + "/ltc/deferred_mint_ltc.hpp");
    ASSERT_TRUE(mint_in.good()) << "deferred_mint_ltc.hpp not found";
    std::stringstream mint_ss;
    mint_ss << mint_in.rdbuf();
    const std::string mint = strip_comments_and_space(mint_ss.str());
    const std::string rec = "deps.ledger->record_mint(share_hash,s.doa,stale);";
    EXPECT_EQ(count_of(src, pick), 1u) << "ref_hash_fn commits job_stale_info's byte, against the job's previous share";
    EXPECT_EQ(count_of(src, ret), 1u) << "ref_hash_fn returns the byte with the frozen fields";
    EXPECT_EQ(count_of(src, doa), 1u) << "create_share_fn: DOA iff the LTC block changed since the job";
    EXPECT_EQ(count_of(mint, rec), 1u) << "the mint is recorded";
    EXPECT_EQ(count_of(src, "record_mint("), 0u);
    EXPECT_EQ(count_of(src, "mint_deps.ledger=stale_ledger;"), 1u) << "in the ledger the job's byte is picked from";
    EXPECT_EQ(count_of(src, "params.stale_info="), 1u) << "no other site sets the job's byte";
    EXPECT_EQ(count_of(src, "result.stale_info="), 1u);
    // Order: the pick precedes the ref_hash computation; the record follows
    // the null-hash return of a failed mint and precedes the broadcast.
    const auto at_pick = src.find(pick), at_ref = src.find("ltc::compute_ref_hash_for_work(params,");
    ASSERT_NE(at_pick, std::string::npos);
    ASSERT_NE(at_ref, std::string::npos);
    EXPECT_LT(at_pick, at_ref);
    const auto at_rec = mint.find(rec);
    const auto at_fail = mint.rfind("if(share_hash.IsNull())returndropped(MintDropReason::other);", at_rec);
    const auto at_bcast = mint.find("node.post_broadcast_share(share_hash);", at_rec);
    ASSERT_NE(at_rec, std::string::npos);
    EXPECT_NE(at_fail, std::string::npos) << "the record follows the failed-mint return";
    EXPECT_NE(at_bcast, std::string::npos) << "the record precedes the broadcast";
    // The /global_stats provider counts the announced stales with the lifted walk.
    EXPECT_EQ(count_of(src, "constintstale_ct=ltc::mint::count_announced_stales(chain,best,lb_actual);"), 1u);
    // create_share_fn reads the template (its own mutex) BEFORE the first try
    // for the tracker lock, never while holding it, and hands the verdict over
    // with the solve.
    const auto at_fn = src.find("set_create_share_fn(");
    ASSERT_NE(at_fn, std::string::npos);
    const auto at_doa = src.find(doa, at_fn);
    const auto at_solve = src.find("returnshare_mints->on_solve(ltc::mint::DeferredSolve{p,solve_doa});", at_fn);
    ASSERT_NE(at_doa, std::string::npos);
    ASSERT_NE(at_solve, std::string::npos);
    EXPECT_LT(at_doa, at_solve) << "solve_doa is read before the tracker try-lock";
    EXPECT_EQ(count_of(mint, "get_current_gbt_prevhash"), 0u) << "a later try reads no template";
    // The ledger also settles once a minute without jobs (best read before
    // the tracker guard is taken: best_share_hash takes its own try-lock).
    const std::string periodic = "constuint256best=p2p_node->best_share_hash();autoguard=p2p_node->read_tracker();if(guard)stale_ledger->settle(guard->chain,best);";
    EXPECT_EQ(count_of(src, periodic), 1u);
}

// The core hops of the byte (they run over the live stratum server, pinned
// here as source): the job entry freezes it from the ref_hash result, the
// submit hands it back in the snapshot, mining_submit gives it to the share.
TEST(LtcStaleReport, CoreCarriesTheJobsByteToTheShare)
{
    auto read = [](const std::string& rel) {
        std::ifstream in(std::string(C2POOL_IMPL_DIR) + "/../core/" + rel);
        EXPECT_TRUE(in.good()) << rel;
        std::stringstream ss;
        ss << in.rdbuf();
        return strip_comments_and_space(ss.str());
    };
    const std::string stratum = read("stratum_server.cpp");
    const std::string web = read("web_server.cpp");
    EXPECT_EQ(count_of(stratum, "je.frozen_stale_info=cbr.snapshot.frozen_ref.stale_info;"), 1u);
    EXPECT_EQ(count_of(stratum, "snapshot.frozen_ref.stale_info=job.frozen_stale_info;"), 1u);
    EXPECT_EQ(count_of(stratum, "snapshot.stale_info=job.frozen_stale_info;"), 1u);
    EXPECT_EQ(count_of(stratum, "boolis_dead=(job.stale_info!=0);"), 1u) << "the dead flag reads the job's own field";
    EXPECT_EQ(count_of(web, "params.stale_info=job->stale_info;"), 1u) << "mining_submit: snapshot -> ShareCreationParams";
}
