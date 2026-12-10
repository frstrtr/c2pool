// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// --fee pays the node operator the fee: a node-fee job's share target is its
// miner's (p2pool get_work sizes desired_share_target by the local rate of
// the miner the work is for), so the operator's PPLNS weight is the fee.
//
// decide_job_payout gives a job to the operator by replacing its payout. The
// job's share target used to be sized by the local hash rate of that payout's
// key: the operator's, which has none here (pseudoshares are recorded under
// the connection's login key). A fee job then got the easiest target the
// band allows (pre_target3) while its miner's jobs sat at the hard edge
// (pre_target3/30): its shares weighed 1/30 of the work behind them, and it
// ended at its first, quick share. Field (c2pool 0.2.12.x, --fee 1, one miner
// address on ~15 connections, the node most of its sharechain): owner shares
// 2.35% of the window by count, 0.08% by weight, against ~1% due.
//
// The stratum server then judged whether a submission makes a share by the
// share bits of the last job built for ANY connection, not by its own job's:
// on a node whose miners sit at the hard edge, a fee job's easy shares were
// dropped unless its connection's job was the last one built, and those it
// made (PoW at the hard bits) weighed 1/30. Both together give the field's
// numbers: modelled with the field's 14 connections, its tx refresh rate and
// each connection in turn as the last one built, 2.36% by count, 0.081% by
// weight. Fixed: a job's own frozen bits judge its submissions
// (core::stratum::pool_share_bits); a smaller miner on a node of bigger ones
// keeps its weight too.
//
// Pinned on the real pieces of a job: MiningInterface::decide_job_payout (the
// fee draw), MiningInterface::build_connection_coinbase_for (the rate key:
// the connection's login key), ltc::stratum::job_local_hash_rate and
// job_desired_share_target (as main_ltc's ref_hash_fn applies them),
// ltc::ShareTracker::compute_share_target (the band clip) and
// core::stratum::pool_share_bits (the share gate).
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <optional>

#include <algorithm>
#include <cmath>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include <core/coin/node_iface.hpp>
#include <core/coin/work_view.hpp>
#include <core/log.hpp>
#include <core/random.hpp>
#include <core/stratum_types.hpp>
#include <core/target_utils.hpp>
#include <core/uint256.hpp>
#include <core/web_server.hpp>
#include <impl/ltc/config_pool.hpp>
#include <impl/ltc/share.hpp>
#include <impl/ltc/share_tracker.hpp>
#include <impl/ltc/work_target.hpp>

namespace {

using core::MiningInterface;
using core::stratum::PayoutKey;
using Merged = std::vector<std::pair<uint32_t, std::vector<unsigned char>>>;

constexpr uint32_t kSeed = 0xfee51234u;

std::vector<unsigned char> p2pkh(unsigned char b)
{
    std::vector<unsigned char> s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, b);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

PayoutKey key_of(unsigned char b)
{
    PayoutKey k;
    k.fill(b);
    return k;
}

// Each coinbase build logs several lines at trace level: quiet them while a
// KAT builds thousands (as web_server_pplns_no_burn_test does).
struct QuietLog {
    QuietLog() { core::log::Logger::set_severity_level(boost::log::trivial::warning); }
    ~QuietLog() { core::log::Logger::set_severity_level(boost::log::trivial::trace); }
};

double attempts(uint32_t bits)
{
    return static_cast<double>(chain::target_to_average_attempts(chain::bits_to_target(bits)).GetLow64());
}

// The node's local rates by key (StratumServer::get_local_addr_rates) and a
// sharechain; a job's share bits as ref_hash_fn computes them: the rate of
// its rate key -> Cap 1 -> the band clip. No prev share in the tracker: the
// band is [MAX_TARGET/30, MAX_TARGET].
struct Node {
    ltc::ShareTracker tracker;
    std::map<PayoutKey, double> rates;
    uint32_t share_bits(const PayoutKey& rate_key, const std::optional<double>& share_difficulty = std::nullopt)
    {
        ltc::stratum::JobTargetInputs in;
        in.local_hash_rate = ltc::stratum::job_local_hash_rate(rates, rate_key);
        in.share_period = ltc::PoolConfig::share_period();
        in.share_difficulty = share_difficulty;
        const auto desired = ltc::stratum::job_desired_share_target(in);
        return tracker.compute_share_target(uint256(), 1600000000u, desired).bits;
    }
    uint32_t easiest() { return tracker.compute_share_target(uint256(), 1600000000u, max256()).bits; }
    static uint256 max256()
    {
        uint256 t;
        t.SetHex(std::string(64, 'f'));
        return t;
    }
};

// One round of jobs (every connection's job, built in order, until the first
// share or a template refresh: competing exponentials). A submission makes a
// share when its PoW meets the bits the stratum gate judges it by
// (pool_share_bits: its job's own, else the last job built) AND its job's own
// (share creation's PoW check); the share weighs its job's own attempts.
// Returns each job's expected weight: P(its share ends the round) x its
// share's attempts.
std::vector<double> round_weights(const std::vector<uint32_t>& job_bits, const std::vector<double>& conn_rate,
                                  double refresh_rate)
{
    const uint32_t live_bits = job_bits.back();   // the last job built
    std::vector<double> own(job_bits.size()), rate(job_bits.size()), weight(job_bits.size());
    double end_rate = refresh_rate;
    for (size_t c = 0; c < job_bits.size(); ++c) {
        own[c] = attempts(job_bits[c]);
        const double gate = attempts(core::stratum::pool_share_bits(job_bits[c], live_bits));
        rate[c] = conn_rate[c] / std::max(own[c], gate);
        end_rate += rate[c];
    }
    for (size_t c = 0; c < job_bits.size(); ++c)
        weight[c] = rate[c] / end_rate * own[c];
    return weight;
}

struct LtcCoin : public core::coin::ICoinNode {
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

// The stratum path of a job: decide_job_payout, then build_connection_coinbase_for
// the connection's login key, through a ref_hash_fn that sizes the share as
// main_ltc's does.
struct Rig {
    LtcCoin coin;
    Node node;
    MiningInterface mi{/*testnet=*/true};
    Rig()
    {
        mi.set_coin_node(&coin);
        mi.set_pplns_fn([](const uint256&, const uint256&, uint64_t subsidy, const std::vector<unsigned char>& don)
                            -> std::map<std::vector<unsigned char>, double> {
            return {{don, static_cast<double>(subsidy)}};
        });
        mi.set_ref_hash_fn([this](const uint256&, const std::vector<unsigned char>&,
                                  const std::vector<unsigned char>&, const PayoutKey& rate_key,
                                  uint64_t, uint32_t, uint32_t, bool, const std::string&, const uint256&,
                                  const Merged&, const std::vector<uint256>&,
                                  const std::optional<uint16_t>&,
                                  const std::optional<double>& share_difficulty) {
            MiningInterface::RefHashResult r;
            r.ref_hash.SetHex(std::string(64, '5'));
            r.bits = node.share_bits(rate_key, share_difficulty);
            return r;
        });
        mi.refresh_work();
    }
    // (the job's payout, its frozen share bits)
    std::pair<std::vector<unsigned char>, uint32_t> job(const PayoutKey& login, const std::vector<unsigned char>& script,
                                                        const std::optional<double>& share_difficulty = std::nullopt)
    {
        auto payout = script;
        Merged merged;
        mi.decide_job_payout(payout, merged);
        uint256 prev;
        prev.SetHex("01");
        const auto cbr = mi.build_connection_coinbase_for(login, prev, "aabbccdd", payout, merged, std::nullopt,
                                                          share_difficulty);
        EXPECT_FALSE(cbr.coinb1.empty());
        return {payout, cbr.snapshot.frozen_ref.bits};
    }
};

} // namespace

// A miner at the hard edge of the band (its rate wants a far harder share):
// its fee job has its share bits, not the easiest the band allows.
TEST(NodeFeeJobTarget, FeeJobHasItsMinersShareBits)
{
    Rig r;
    const auto miner = p2pkh(0x0a);
    const auto op = p2pkh(0x0e);
    const double a_easy = attempts(r.node.easiest());
    r.node.rates[key_of(0x0a)] = a_easy * 100.0;   // H/s: Cap 1 wants ~1e5 x the easiest share

    r.mi.set_node_fee(0.0, op);
    const auto [normal_payout, normal_bits] = r.job(key_of(0x0a), miner);
    ASSERT_EQ(normal_payout, miner);
    EXPECT_NEAR(attempts(normal_bits) / a_easy, 30.0, 0.1) << "the miner's jobs sit at the hard edge";

    r.mi.set_node_fee(100.0, op);
    const auto [fee_payout, fee_bits] = r.job(key_of(0x0a), miner);
    ASSERT_EQ(fee_payout, op) << "the fee draw gave the job to the operator";
    EXPECT_EQ(fee_bits, normal_bits) << "a fee job is its miner's job but for the payout; was the easiest share "
                                     << "(30x easier: 1/30 of the weight per share)";
}

// The operator mining on its own node to its own address: its own jobs are
// sized by its own rate, as any miner's.
TEST(NodeFeeJobTarget, OperatorsOwnJobsAreSizedByItsRate)
{
    Rig r;
    const auto op = p2pkh(0x0e);
    const double a_easy = attempts(r.node.easiest());
    r.node.rates[key_of(0x0e)] = a_easy * 100.0;
    r.mi.set_node_fee(100.0, op);
    const auto [payout, bits] = r.job(key_of(0x0e), op);
    EXPECT_EQ(payout, op);
    EXPECT_NEAR(attempts(bits) / a_easy, 30.0, 0.1);
}

// The operator's expected PPLNS weight over many jobs is the fee.
//
// A node like the field one: one miner address on 10 connections, its rate at
// the hard edge of the band, an easy (pre_target3) share every ~5.8 s per
// connection, all jobs rebuilt on every new share and on a template refresh
// (~every 4.2 s). Each round every connection gets a job (the fee draw is the
// real decide_job_payout, seeded), the round lasts until the first share or a
// refresh (competing exponentials), and each job is credited its expected
// weight: P(its share ends the round) x its share's attempts (round_weights).
//
// A fee job sized by the operator's key (rate 0 -> pre_target3) is 30x
// likelier to end its round early: the operator's weight came out at ~0.64 of
// the draws with each job judged by its own bits, and at ~0.1 judged by the
// last job built (here a normal job: the fee job's easy shares dropped, those
// at the hard bits weighing 1/30). Sized by its miner, it equals the draws.
TEST(NodeFeeJobTarget, OperatorsWeightIsTheFee)
{
    const QuietLog quiet;
    core::random::seed(kSeed);
    Rig r;   // each job: decide_job_payout + build_connection_coinbase_for, as the session builds it
    const auto miner = p2pkh(0x0a);
    const auto op = p2pkh(0x0e);
    const double fee = 1.0;   // percent
    r.mi.set_node_fee(fee, op);

    constexpr int kConnections = 10;
    constexpr int kRounds = 20000;
    const double a_easy = attempts(r.node.easiest());
    const double conn_rate = a_easy / 5.8;          // H/s per connection
    const double refresh_rate = 1.0 / 4.17;         // template refreshes / s
    r.node.rates[key_of(0x0a)] = conn_rate * kConnections;

    const std::vector<double> conn_rates(kConnections, conn_rate);
    double owner = 0.0, total = 0.0;
    long draws = 0;
    for (int round = 0; round < kRounds; ++round) {
        std::vector<uint32_t> bits(kConnections);
        std::vector<bool> is_fee(kConnections);
        for (int c = 0; c < kConnections; ++c) {
            const auto [payout, job_bits] = r.job(key_of(0x0a), miner);
            is_fee[c] = payout == op;
            draws += is_fee[c];
            bits[c] = job_bits;
        }
        const auto weight = round_weights(bits, conn_rates, refresh_rate);
        for (int c = 0; c < kConnections; ++c) {
            total += weight[c];
            if (is_fee[c])
                owner += weight[c];
        }
    }
    const double draw_rate = double(draws) / (double(kConnections) * kRounds);
    const double owner_fraction = owner / total;
    EXPECT_NEAR(draw_rate, fee / 100.0, 0.0015) << "the fee draw itself (random_uniform_test pins it)";
    EXPECT_NEAR(owner_fraction / draw_rate, 1.0, 0.01)
        << "the operator's weight is the jobs the fee drew: owner " << owner_fraction * 100.0
        << "% of the weight for " << draw_rate * 100.0 << "% of the jobs";
}

// A node of a big miner (9 connections, its rate at the hard edge) and a
// small one (1 connection, its rate below the band: the easiest share), the
// big miner's job built last. The small miner's expected weight is its share
// of the hash rate. Judged by the last job built (the big miner's hard bits),
// its easy shares were dropped and those it made weighed 1/30: 1/30 of it.
TEST(NodeFeeJobTarget, SmallMinerKeepsItsWeightBesideABigOne)
{
    Node node;
    const double a_easy = attempts(node.easiest());
    const double big_conn = a_easy / 5.8, small_conn = a_easy / 5000.0;   // H/s
    node.rates[key_of(0x0b)] = big_conn * 9;
    node.rates[key_of(0x05)] = small_conn;   // Cap 1 wants an easier share than the band's easiest

    std::vector<uint32_t> bits;
    std::vector<double> rates;
    bits.push_back(node.share_bits(key_of(0x05)));
    rates.push_back(small_conn);
    for (int c = 0; c < 9; ++c) {
        bits.push_back(node.share_bits(key_of(0x0b)));
        rates.push_back(big_conn);
    }
    ASSERT_EQ(bits.front(), node.easiest()) << "the small miner's jobs are the easiest share";
    ASSERT_NEAR(attempts(bits.back()) / a_easy, 30.0, 0.1) << "the big miner's, the hardest";

    const auto weight = round_weights(bits, rates, 1.0 / 4.17);
    double total = 0.0;
    for (double w : weight)
        total += w;
    const double due = small_conn / (small_conn + 9 * big_conn);
    EXPECT_NEAR(weight.front() / total / due, 1.0, 1e-9)
        << "the small miner's weight is its hash rate (was 1/30 of it)";
}

// ---------------------------------------------------------------------------
// The login's "/N" (p2pool desired_share_target from get_user_details): the
// job's desired target is difficulty_to_target(N) in place of both caps,
// then the same band clip [pre_target3/30, pre_target3]. Without one the job
// is sized exactly as before.
// ---------------------------------------------------------------------------

namespace {

// The band of a job with no prev share in the tracker: [MAX_TARGET/30, MAX_TARGET].
uint256 band_hi() { return ltc::PoolConfig::max_target(); }
uint256 band_lo() { return ltc::PoolConfig::max_target() / 30; }

// The difficulty (p2pool units: difficulty 1 = 0x00000000ffff0000...) of a target.
double difficulty_of(const uint256& t) { return chain::target_to_difficulty(t); }

} // namespace

TEST(ShareDifficultySuffix, SlashNInTheBandIsTheJobsShareTarget)
{
    Rig r;
    // A difficulty in the middle of the band (geometric mean of its edges).
    const double n = std::sqrt(difficulty_of(band_hi()) * difficulty_of(band_lo()));
    const auto want = chain::difficulty_to_target(n);
    ASSERT_TRUE(want.has_value());
    ASSERT_TRUE(*want > band_lo() && *want < band_hi());

    const auto [payout, bits] = r.job(key_of(0x0a), p2pkh(0x0a), n);
    EXPECT_EQ(payout, p2pkh(0x0a));
    EXPECT_EQ(bits, chain::target_to_bits_upper_bound(*want)) << "the job's share target is difficulty_to_target(N)";
    EXPECT_NE(bits, r.job(key_of(0x0a), p2pkh(0x0a)).second) << "without \"/N\" the job had the band's easiest";
}

TEST(ShareDifficultySuffix, SlashNIsClippedIntoTheBand)
{
    Rig r;
    const uint32_t easiest = r.node.easiest();
    const uint32_t hardest = chain::target_to_bits_upper_bound(band_lo());
    EXPECT_EQ(r.job(key_of(0x0a), p2pkh(0x0a), 1e-6).second, easiest) << "an easier N: the band's easy edge";
    EXPECT_EQ(r.job(key_of(0x0a), p2pkh(0x0a), 1e12).second, hardest) << "a harder N: the band's hard edge";
}

// "/N" replaces the per-miner caps (p2pool get_work runs them only when the
// login gave none): a miner at the hard edge asking for an easy share gets it.
TEST(ShareDifficultySuffix, SlashNReplacesTheRateCap)
{
    Rig r;
    const double a_easy = attempts(r.node.easiest());
    r.node.rates[key_of(0x0a)] = a_easy * 100.0;   // Cap 1 wants ~1e5 x the easiest share
    const uint32_t capped = r.job(key_of(0x0a), p2pkh(0x0a)).second;
    ASSERT_NEAR(attempts(capped) / a_easy, 30.0, 0.1) << "the rate cap: the hard edge";
    const double easy_n = difficulty_of(band_hi()) / 2.0;   // easier than the band: clipped to its easy edge
    EXPECT_EQ(r.job(key_of(0x0a), p2pkh(0x0a), easy_n).second, r.node.easiest())
        << "\"/N\" in place of the cap, then the band clip";
}

// Without "/N" the desired target is the caps' exactly, whatever the inputs
// (the master formula, byte for byte).
TEST(ShareDifficultySuffix, NoSlashNIsTheCapsUnchanged)
{
    for (double rate : {0.0, 1.0, 1e6, 1e12, 1e18}) {
        for (double pool_aps : {0.0, 1e9, 1e15}) {
            ltc::stratum::JobTargetInputs in;
            in.local_hash_rate = rate;
            in.share_period = ltc::PoolConfig::share_period();
            in.pool_aps = pool_aps;
            in.subsidy = 625000000;
            in.dust_threshold = ltc::PoolConfig::dust_threshold();
            in.spread = ltc::PoolConfig::SPREAD;
            in.block_bits = 0x1a01cd2d;
            const auto without = ltc::stratum::job_desired_share_target(in);
            // The caps as they were computed before "/N" (Cap 1, then Cap 2).
            uint256 want;
            want.SetHex(std::string(64, 'f'));
            if (rate > 0.0 && rate * in.share_period / 0.0167 > 1.0) {
                const auto cap = ltc::stratum::average_attempts_to_target(rate * in.share_period / 0.0167);
                if (cap < want) want = cap;
            }
            if (pool_aps > 0.0) {
                const double payout = (rate / pool_aps) * static_cast<double>(in.subsidy);
                if (payout < static_cast<double>(in.dust_threshold)) {
                    const uint288 block_aps = chain::target_to_average_attempts(chain::bits_to_target(in.block_bits));
                    const double dust_avg = static_cast<double>(block_aps.GetLow64()) * in.spread
                        * static_cast<double>(in.dust_threshold) / static_cast<double>(in.subsidy);
                    if (dust_avg > 1.0) {
                        const auto d = ltc::stratum::average_attempts_to_target(dust_avg);
                        if (d < want) want = d;
                    }
                }
            }
            EXPECT_EQ(without.GetHex(), want.GetHex()) << "rate " << rate << " pool_aps " << pool_aps;
            in.share_difficulty = 512.0;
            EXPECT_EQ(ltc::stratum::job_desired_share_target(in).GetHex(),
                      "00000000007fff80000000000000000000000000000000000000000000000000")
                << "\"/512\": difficulty_to_target(512), no cap (p2pool)";
        }
    }
}

// ---- Stale-tip serve clamp on a real sharechain ----------------------------
// p2pool-merged-v36 work.py get_work :3077 (_clamp_stale_tip_serve_target
// :2157, _tip_is_stale :2112): a job built on a prev share whose timestamp is
// more than 600 s behind the clock asks for at most 4x that share's target.
// The band clip (the REAL ShareTracker::compute_share_target) is unchanged.
// A one-share chain: the band at its tip is [MAX_TARGET/30, MAX_TARGET].
namespace {

constexpr uint32_t kTipTs = 1765280000u;

uint256 stale_tip_hash()
{
    uint256 h;
    h.SetHex("7a");
    return h;
}

// The tip: a V36 share with `bits`, timestamp kTipTs, alone in the chain.
uint32_t add_stale_tip(ltc::ShareTracker& t, const uint256& tip_target)
{
    const uint32_t bits = chain::target_to_bits_upper_bound(tip_target);
    auto* sh = new ltc::MergedMiningShare();
    sh->m_hash = stale_tip_hash();
    sh->m_prev_hash = uint256();
    sh->m_bits = bits;
    sh->m_max_bits = chain::target_to_bits_upper_bound(ltc::PoolConfig::max_target());
    sh->m_timestamp = kTipTs;
    sh->m_min_header.m_timestamp = kTipTs;
    sh->m_min_header.m_bits = 0x1a0fffff;
    t.add(ltc::ShareType(sh));
    return bits;
}

// A job's share bits on `prev` as ref_hash_fn computes them: the rate cap,
// the stale-tip clamp at `now` (clamped) or none (the path before it), the
// band clip.
uint32_t stale_tip_job_bits(ltc::ShareTracker& t, const uint256& prev, double local_hash_rate, double now,
                            bool clamped = true)
{
    ltc::stratum::JobTargetInputs in;
    in.local_hash_rate = local_hash_rate;
    in.share_period = ltc::PoolConfig::share_period();
    uint256 desired = ltc::stratum::job_desired_share_target(in);
    if (clamped)
        desired = ltc::stratum::clamp_stale_tip_serve_target(desired, ltc::stratum::serve_tip(t.chain, prev), now);
    return t.compute_share_target(prev, kTipTs + 1, desired).bits;
}

std::string collapsed_main_ltc()
{
    std::ifstream f(std::string(C2POOL_IMPL_DIR) + "/../c2pool/main_ltc.cpp");
    std::stringstream ss;
    ss << f.rdbuf();
    std::string out;
    bool space = false;
    for (const char c : ss.str()) {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            space = true;
            continue;
        }
        if (space && !out.empty())
            out += ' ';
        space = false;
        out += c;
    }
    return out;
}

} // namespace

// 601 s without a share: a job with no rate (the easiest the band allows,
// MAX_TARGET) asks for 4x the tip's target, 5x harder than before.
TEST(LtcStaleTipServeClamp, StaleTipCapsTheJobAtFourTimesTheTipsTarget)
{
    ltc::ShareTracker t;
    const uint32_t tip_bits = add_stale_tip(t, ltc::PoolConfig::max_target() / 20);
    const uint32_t before = stale_tip_job_bits(t, stale_tip_hash(), 0.0, kTipTs + 601.0, /*clamped=*/false);
    ASSERT_EQ(before, stale_tip_job_bits(t, uint256(), 0.0, kTipTs + 601.0, false)) << "no rate: the band top";
    const uint32_t served = stale_tip_job_bits(t, stale_tip_hash(), 0.0, kTipTs + 601.0);
    EXPECT_NEAR(attempts(tip_bits) / attempts(served), 4.0, 0.05) << "4x the tip's target";
    EXPECT_NEAR(attempts(served) / attempts(before), 5.0, 0.05) << "was the band top, MAX_TARGET";
}

// A tip 30 s and exactly 600 s behind the clock is fresh; past 600 s it is stale.
TEST(LtcStaleTipServeClamp, AFreshTipLeavesTheJobAsItWas)
{
    ltc::ShareTracker t;
    add_stale_tip(t, ltc::PoolConfig::max_target() / 20);
    const uint32_t before = stale_tip_job_bits(t, stale_tip_hash(), 0.0, kTipTs + 30.0, false);
    EXPECT_EQ(stale_tip_job_bits(t, stale_tip_hash(), 0.0, kTipTs + 30.0), before);
    EXPECT_EQ(stale_tip_job_bits(t, stale_tip_hash(), 0.0, kTipTs + 600.0), before);
    EXPECT_NE(stale_tip_job_bits(t, stale_tip_hash(), 0.0, kTipTs + 600.5), before);
}

// A job its miner's rate already makes harder than the cap keeps its target.
TEST(LtcStaleTipServeClamp, AHarderJobIsKept)
{
    ltc::ShareTracker t;
    add_stale_tip(t, ltc::PoolConfig::max_target() / 20);
    const double a_easy = attempts(stale_tip_job_bits(t, stale_tip_hash(), 0.0, kTipTs, false));
    const double rate = a_easy * 100.0;   // Cap 1 wants far harder: the band's hard edge
    const uint32_t before = stale_tip_job_bits(t, stale_tip_hash(), rate, kTipTs + 3600.0, false);
    EXPECT_NEAR(attempts(before) / a_easy, 30.0, 0.1) << "the hard edge";
    EXPECT_EQ(stale_tip_job_bits(t, stale_tip_hash(), rate, kTipTs + 3600.0), before);
}

// A prev share the chain does not hold is not stale (work.py: a failed read).
TEST(LtcStaleTipServeClamp, AnUnknownPrevShareIsNotStale)
{
    ltc::ShareTracker t;
    add_stale_tip(t, ltc::PoolConfig::max_target() / 20);
    uint256 other;
    other.SetHex("7b");
    EXPECT_FALSE(ltc::stratum::serve_tip(t.chain, other).has_value());
    EXPECT_FALSE(ltc::stratum::serve_tip(t.chain, uint256()).has_value());
    EXPECT_EQ(stale_tip_job_bits(t, other, 0.0, kTipTs + 3600.0),
              stale_tip_job_bits(t, other, 0.0, kTipTs + 3600.0, false));
}

// main_ltc's ref_hash_fn serves the clamped target: the job's previous share
// and the clock feed the clamp after the rate caps, and that one target goes
// to both compute_share_target calls (the job's bits and the chain-position
// recompute). No other job path sizes a share.
TEST(LtcStaleTipServeClamp, RefHashFnServesTheClampedTarget)
{
    const std::string src = collapsed_main_ltc();
    ASSERT_FALSE(src.empty());
    const auto at = [&](const std::string& s) { return src.find(s); };
    const auto rate = at("const uint256 rate_desired_target = ltc::stratum::job_desired_share_target(target_in);");
    const auto tip = at("const auto job_tip = ltc::stratum::serve_tip(guard->chain, frozen_prev_share);");
    const auto now = at("const double serve_now = ltc::stratum::serve_clock_now();");
    const auto clamp = at("const uint256 desired_target = ltc::stratum::clamp_stale_tip_serve_target( "
                          "rate_desired_target, job_tip, serve_now);");
    const auto bits = at("guard->compute_share_target( frozen_prev_share, timestamp, desired_target);");
    const auto pos = at("ltc::ref_hash_chain_position(*guard, params, desired_target, bits, share_version);");
    for (const auto p : {rate, tip, now, clamp, bits, pos})
        ASSERT_NE(p, std::string::npos);
    EXPECT_LT(rate, clamp);
    EXPECT_LT(tip, clamp);
    EXPECT_LT(now, clamp);
    EXPECT_LT(clamp, bits);
    EXPECT_LT(bits, pos);
    size_t n = 0;
    for (auto p = src.find("job_desired_share_target("); p != std::string::npos;
         p = src.find("job_desired_share_target(", p + 1))
        ++n;
    EXPECT_EQ(n, 1u) << "one job target path in main_ltc.cpp";
}
