// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// One share-version pair per job (MiningInterface::set_pair_hooks; rides
// core_test).
//
// With the three pair hooks set, a job's share version, vote and donation
// script are taken once, at the start of the job build (job_pair_fn), and the
// job's PPLNS split (pplns_job_fn), its V35 finder fee and its ref_hash
// (ref_hash_job_fn) all use that one pair, even when the pair the hooks would
// give changes during the build. No pair (the sharechain is busy): the job is
// held. A cached split is reused only for the same prev share, coinbase
// value, bits AND pair, at all three places that compare it. refresh_work
// takes its own pair and is the one writer of the node's donation script and
// cached share version. One or two of the three hooks: every job is held and
// refresh_work builds no split.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <atomic>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include <core/coin/node_iface.hpp>
#include <core/coin/work_view.hpp>
#include <core/uint256.hpp>
#include <core/web_server.hpp>

namespace {

using core::MiningInterface;
using Pair = MiningInterface::JobSharePair;
using Split = std::map<std::vector<unsigned char>, double>;

struct LtcNode : public core::coin::ICoinNode {
    nlohmann::json work_data = {
        {"previousblockhash", std::string(62, '0') + "ab"}, {"version", 0x20000000},
        {"height", 100}, {"bits", "207fffff"}, {"curtime", 1600000000},
        {"coinbasevalue", 5000000000LL}, {"transactions", nlohmann::json::array()},
        {"rules", nlohmann::json::array({"csv", "!segwit", "taproot"})},
    };
    core::coin::WorkView get_work_view() override
    {
        core::coin::WorkView v;
        v.m_data = work_data;
        return v;
    }
    bool submit_block_hex(const std::string&, bool) override { return true; }
    bool is_embedded() const override { return false; }
    bool has_rpc() const override { return true; }
};

std::vector<unsigned char> script(unsigned char b)
{
    std::vector<unsigned char> s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, b);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

std::string hex(const std::vector<unsigned char>& v)
{
    static const char* H = "0123456789abcdef";
    std::string s;
    for (unsigned char b : v) {
        s += H[b >> 4];
        s += H[b & 0x0f];
    }
    return s;
}

uint256 h(const char* x)
{
    uint256 v;
    v.SetHex(x);
    return v;
}

const Pair V35{35, 36, script(0xd5)};
const Pair V36{36, 36, script(0xd6)};
const Pair V36_SAME_DONATION{36, 36, script(0xd5)};   // V35's donation script, another version

struct Rig {
    LtcNode ltc;
    MiningInterface mi{/*testnet=*/true};
    // What job_pair_fn returns next; nullopt: the sharechain is busy.
    std::optional<Pair> next{V35};
    bool pplns_busy = false;
    // A pair change in the middle of a job build (the ratchet moved).
    std::optional<Pair> switch_to_during_pplns;
    int pair_calls = 0, pplns_calls = 0, ref_calls = 0;
    std::vector<Pair> pplns_saw, ref_saw;
    std::vector<uint32_t> pair_timestamps, ref_timestamps;

    MiningInterface::job_pair_fn_t job_pair_fn = [this](const uint256&, uint32_t ts) -> std::optional<Pair> {
        ++pair_calls;
        pair_timestamps.push_back(ts);
        return next;
    };
    MiningInterface::pplns_job_fn_t pplns_job_fn = [this](const Pair& p, const uint256&, const uint256&,
                                                          uint64_t subsidy) -> Split {
        ++pplns_calls;
        pplns_saw.push_back(p);
        if (switch_to_during_pplns)
            next = *switch_to_during_pplns;
        if (pplns_busy)
            return {};
        return {{script(0x11), subsidy * 0.6}, {script(0x22), subsidy * 0.395},
                {p.donation_script, subsidy * 0.005}};
    };
    MiningInterface::ref_hash_job_fn_t ref_hash_job_fn =
        [this](const Pair& p, const uint256&, const std::vector<unsigned char>&, const std::vector<unsigned char>&,
               const core::stratum::PayoutKey&, uint64_t, uint32_t, uint32_t ts, bool, const std::string&,
               const uint256&, const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>&,
               const std::vector<uint256>&, const std::optional<uint16_t>&, const std::optional<double>&) {
            ++ref_calls;
            ref_saw.push_back(p);
            ref_timestamps.push_back(ts);
            MiningInterface::RefHashResult r;
            r.ref_hash.SetHex(std::string(64, '5'));
            r.bits = 0x207fffff;
            r.share_version = p.share_version;
            r.desired_version = p.desired_version;
            return r;
        };

    explicit Rig(bool install = true)
    {
        mi.set_coin_node(&ltc);
        mi.set_best_share_hash_fn([] { return h("0b"); });
        if (install)
            mi.set_pair_hooks(job_pair_fn, pplns_job_fn, ref_hash_job_fn);
    }
    MiningInterface::CoinbaseResult job(const uint256& prev)
    {
        return mi.build_connection_coinbase(prev, "aabbccdd", script(0x77), {});
    }
};

bool has_output(const MiningInterface::CoinbaseResult& r, const std::vector<unsigned char>& s)
{
    return (r.coinb1 + r.coinb2).find(hex(s)) != std::string::npos;
}

} // namespace

// K16: within a job the split, the finder fee and the ref_hash see the job's
// one pair, even when the pair changes during the build; job_pair_fn is
// called once per job; the next job takes the new pair.
TEST(StratumJobPair, TheJobsPplnsOutputsAndFrozenPairAgreeAcrossATransition)
{
    Rig r;
    r.mi.refresh_work();   // refresh_work takes its own pair and split
    r.pair_calls = 0;
    r.pplns_saw.clear();
    r.ref_saw.clear();
    r.switch_to_during_pplns = V36;   // VOTING -> ACTIVATED in the middle of job 1
    const auto j1 = r.job(h("01"));
    ASSERT_FALSE(j1.held);
    EXPECT_EQ(r.pair_calls, 1);
    ASSERT_EQ(r.pplns_saw.size(), 1u);
    ASSERT_EQ(r.ref_saw.size(), 1u);
    EXPECT_EQ(r.pplns_saw.back(), V35);
    EXPECT_EQ(r.ref_saw.back(), V35);
    EXPECT_EQ(j1.snapshot.frozen_ref.share_version, 35);
    EXPECT_TRUE(has_output(j1, V35.donation_script));
    EXPECT_FALSE(has_output(j1, V36.donation_script));
    // The V35 finder fee: the job's own payout script gets subsidy/200.
    EXPECT_TRUE(has_output(j1, script(0x77)));

    r.switch_to_during_pplns.reset();
    const auto j2 = r.job(h("02"));
    ASSERT_FALSE(j2.held);
    EXPECT_EQ(r.pair_calls, 2);
    EXPECT_EQ(r.pplns_saw.back(), V36);
    EXPECT_EQ(r.ref_saw.back(), V36);
    EXPECT_EQ(j2.snapshot.frozen_ref.share_version, 36);
    EXPECT_TRUE(has_output(j2, V36.donation_script));
    EXPECT_FALSE(has_output(j2, script(0x77))) << "no V35 finder fee in a V36 job";
}

// K17 (Phase 2 decision): a split cached for another pair at the same prev,
// value and bits is not reused.
TEST(StratumJobPair, ACachedSplitFromAnotherPairIsNotReusedByAJob)
{
    Rig r;
    r.mi.refresh_work();
    r.next = V35;
    ASSERT_FALSE(r.job(h("03")).held);
    const int after_first = r.pplns_calls;
    ASSERT_FALSE(r.job(h("03")).held);
    EXPECT_EQ(r.pplns_calls, after_first) << "same prev, same pair: the cached split";
    r.next = V36_SAME_DONATION;   // same donation script, another version
    ASSERT_FALSE(r.job(h("03")).held);
    EXPECT_EQ(r.pplns_calls, after_first + 1) << "another pair: recomputed";
}

// K17 (write guard): a split recomputed for a new pair at the same prev is
// cached for that pair.
TEST(StratumJobPair, ASplitForANewPairIsCached)
{
    Rig r;
    r.mi.refresh_work();
    r.next = V35;
    ASSERT_FALSE(r.job(h("04")).held);
    r.next = V36_SAME_DONATION;
    ASSERT_FALSE(r.job(h("04")).held);
    const int calls = r.pplns_calls;
    ASSERT_FALSE(r.job(h("04")).held);
    EXPECT_EQ(r.pplns_calls, calls) << "the new pair's split was cached";
}

// K17 (refresh_work, busy tracker): the cached split is reused only for the
// pair it was computed for; with no pair (the step found the tracker busy)
// only for the last pair a refresh took.
TEST(StratumJobPair, RefreshWorkReusesASplitOnlyForItsPair)
{
    Rig r;
    r.next = V35;
    r.mi.refresh_work();
    ASSERT_TRUE(r.mi.cached_pplns_valid());
    r.pplns_busy = true;
    r.next = V36_SAME_DONATION;
    r.mi.refresh_work();
    EXPECT_FALSE(r.mi.cached_pplns_valid()) << "a split for another pair is not reused";
    r.pplns_busy = false;
    r.next = V35;
    r.mi.refresh_work();
    ASSERT_TRUE(r.mi.cached_pplns_valid());
    r.pplns_busy = true;
    r.next.reset();   // no pair: the last refresh's pair (V35) keys the reuse
    r.mi.refresh_work();
    EXPECT_TRUE(r.mi.cached_pplns_valid());
}

// K15 (core): no pair, no job: held, no split and no ref_hash asked.
TEST(StratumJobPair, AJobWithNoPairIsHeld)
{
    Rig r;
    r.mi.refresh_work();
    r.next.reset();
    const int pplns = r.pplns_calls, ref = r.ref_calls;
    const auto j = r.job(h("05"));
    EXPECT_TRUE(j.held);
    EXPECT_TRUE(j.coinb1.empty());
    EXPECT_EQ(r.pplns_calls, pplns);
    EXPECT_EQ(r.ref_calls, ref);
    EXPECT_GE(r.mi.jobs_held(), 1u);
}

// The job's pair gets the ref_hash's timestamp (the template's curtime).
TEST(StratumJobPair, ThePairAndTheRefHashGetOneTimestamp)
{
    Rig r;
    r.mi.refresh_work();
    r.pair_timestamps.clear();
    ASSERT_FALSE(r.job(h("06")).held);
    ASSERT_EQ(r.pair_timestamps.size(), 1u);
    ASSERT_EQ(r.ref_timestamps.size(), 1u);
    EXPECT_EQ(r.pair_timestamps[0], 1600000000u);
    EXPECT_EQ(r.ref_timestamps[0], r.pair_timestamps[0]);
}

// refresh_work is the one writer of the donation script and the cached share
// version in pair mode; a job build writes neither.
TEST(StratumJobPair, RefreshWorkWritesTheDonationAndVersion)
{
    Rig r;
    r.next = V36;
    r.mi.refresh_work();
    EXPECT_EQ(r.mi.get_cached_share_version(), 36);
    EXPECT_EQ(r.mi.get_donation_script(), V36.donation_script);
    r.next = V35;
    ASSERT_FALSE(r.job(h("07")).held);
    EXPECT_EQ(r.mi.get_cached_share_version(), 36) << "a job wrote the global";
    EXPECT_EQ(r.mi.get_donation_script(), V36.donation_script);
    r.mi.refresh_work();
    EXPECT_EQ(r.mi.get_cached_share_version(), 35);
    EXPECT_EQ(r.mi.get_donation_script(), V35.donation_script);
}

// K22: one or two of the three hooks: every job is held and no hook is
// called; refresh_work builds no split.
TEST(StratumJobPair, APartialPairModeHoldsEveryJob)
{
    for (int mask = 1; mask < 7; ++mask) {
        Rig r(/*install=*/false);
        r.mi.set_pair_hooks((mask & 1) ? r.job_pair_fn : MiningInterface::job_pair_fn_t{},
                            (mask & 2) ? r.pplns_job_fn : MiningInterface::pplns_job_fn_t{},
                            (mask & 4) ? r.ref_hash_job_fn : MiningInterface::ref_hash_job_fn_t{});
        ASSERT_NE(r.mi.pair_hook_count(), 0);
        ASSERT_NE(r.mi.pair_hook_count(), 3);
        r.mi.refresh_work();
        EXPECT_FALSE(r.mi.cached_pplns_valid()) << "mask " << mask;
        const auto j = r.job(h("08"));
        EXPECT_TRUE(j.held) << "mask " << mask;
        EXPECT_TRUE(j.coinb1.empty()) << "mask " << mask;
        EXPECT_EQ(r.pair_calls + r.pplns_calls + r.ref_calls, 0) << "mask " << mask;
    }
}
