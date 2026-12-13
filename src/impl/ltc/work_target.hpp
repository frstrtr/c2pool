#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <limits>
#include <optional>
#include <core/target_utils.hpp>
#include <core/uint256.hpp>

// LTC producer-target modulation helpers.
//
// This is the LTC sibling of src/impl/dash/stratum/work_target.hpp. The mint
// path in main_ltc.cpp (ref_hash_fn) applies the same two oracle caps DASH
// does -- Cap 1 (1.67% pool-share) and Cap 2 (dust ease) -- and both convert a
// double "average attempts" figure into a target via the inverse below. The
// arithmetic used to be inlined twice; it is factored here so it is unit
// testable and shared with the KAT (test_ltc_work_target.cpp). Behaviour is
// byte-identical to the previous inline for every avg_attempts < 2**64.
//
// Bucket-2 (v36-native shared structure): this converges the LTC shape toward
// the DASH one for a clean v37 fold; it is NOT an isolation primitive.
namespace ltc::stratum {

// average_attempts_to_target(n) -- inverse of target_to_average_attempts.
//   p2pool data.average_attempts_to_target: 2**256 // n - 1, clamped to
//   [1, 2**256-1]. avg_attempts is a double (hashrate*time arithmetic);
//   values <= 1.0 mean "no meaningful cap" and yield the maximum target.
//
// SATURATION (#859, mirrors DASH #858): the uint64 narrowing below is
// UNDEFINED BEHAVIOUR once avg_attempts >= 2**64, and on x86-64 it yields 0 ->
// two_256 / 0 THROWS "Division by zero" out of the caller. Cap 1 multiplies the
// miner rate by SHARE_PERIOD/0.0167 (~1198x), putting that boundary at only
// ~1.5e16 H/s of measured local rate -- reachable by a large aggregator. A
// throw on the producer-job path is caught by work_source and degrades to the
// non-producer coinbase, i.e. minting SILENTLY STOPS on LTC production. Clamp
// the divisor at UINT64_MAX -> 2**256//2**64 - 1: a target far harder than any
// chain band, which the subsequent band clip pins to the hard edge -- the same
// answer the unbounded oracle integer would clip to. The oracle's exact value
// is only ever observable INSIDE the band, where no saturation occurs.
inline uint256 average_attempts_to_target(double avg_attempts)
{
    uint256 max_t;
    max_t.SetHex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    if (!(avg_attempts > 1.0))
        return max_t;

    // 2**64 exactly, as a double: any avg_attempts at or above it cannot be
    // narrowed to uint64. (NaN falls out through the !(>1.0) guard above.)
    constexpr double kTwo64 = 18446744073709551616.0;
    const uint64_t avg_u64 = (avg_attempts >= kTwo64)
        ? std::numeric_limits<uint64_t>::max()
        : static_cast<uint64_t>(avg_attempts);

    uint288 two_256;
    two_256.SetHex("10000000000000000000000000000000000000000000000000000000000000000");
    uint288 avg_288(avg_u64);
    uint288 t_288 = two_256 / avg_288;
    if (t_288 > uint288(1))
        t_288 = t_288 - uint288(1);

    uint256 out;
    out.SetHex(t_288.GetHex());
    return out;
}

// The local hash rate a job's share target is sized by: the rate of
// `rate_key` (ref_hash_fn's: the stratum connection's login key, never the key
// of a payout decide_job_payout substituted) in the node's per-address rates
// (StratumServer::get_local_addr_rates); 0 when it has none.
template <class AddrRates, class Key>
double job_local_hash_rate(const AddrRates& rates, const Key& rate_key)
{
    const auto it = rates.find(rate_key);
    return it == rates.end() ? 0.0 : it->second;
}

// What a job's desired share target is computed from (ref_hash_fn, at job
// time). local_hash_rate is the local rate of the miner the job is for
// (job_local_hash_rate).
struct JobTargetInputs
{
    double   local_hash_rate{0.0};   // H/s
    uint32_t share_period{0};        // PoolConfig::share_period()
    // Cap 2 (dust); pool_aps <= 0: not applied (no prev share past the
    // one-hour lookbehind).
    double   pool_aps{0.0};          // pool attempts/s over the lookbehind at the prev share
    uint64_t subsidy{0};
    double   donation_percent{0.0};
    uint64_t dust_threshold{0};      // PoolConfig::dust_threshold()
    uint32_t spread{0};              // PoolConfig::SPREAD
    uint32_t block_bits{0};
    // The login's "/N" (IWorkSource::build_connection_coinbase_for
    // desired_share_difficulty), internal units as p2pool's; none: no "/N".
    std::optional<double> share_difficulty;
};

// The desired share target of a job, before compute_share_target clips it
// into the chain's band [pre_target3/30, pre_target3] (p2pool-merged-v36
// work.py get_work, desired_share_target):
//   Cap 1: limit the miner to 1.67% of pool shares,
//          average_attempts_to_target(local_hash_rate * SHARE_PERIOD / 0.0167);
//   Cap 2: when its expected payout per block is below DUST,
//          average_attempts_to_target(block attempts * SPREAD * DUST / subsidy).
// Both only ever lower (harden) the target. Cap 1 needs a rate (p2pool:
// `if local_hash_rate > 0.0`); Cap 2 does not: at no rate the expected payout
// is 0, below DUST, and the dust target applies (p2pool work.py 3020-3028
// runs it whatever the rate). No rate and no chain an hour deep: the easiest
// target (2**256-1, clipped to pre_target3).
// A login "/N" (share_difficulty) is p2pool's desired_share_target from
// get_user_details, difficulty_to_target(N): get_work runs neither cap then
// (both sit under `if desired_share_target is None`), so it is the desired
// target as it is, clipped into the band like any other. N is in p2pool's
// units, the same as "+N": difficulty 1 is 0x00000000ffff0000..., not scaled
// by DUMB_SCRYPT_DIFF (p2pool multiplies only the set_difficulty it sends).
// An N p2pool's difficulty_to_target raises on (below ~1e-241) sets no
// target there, so the caps apply.
inline uint256 job_desired_share_target(const JobTargetInputs& in)
{
    if (in.share_difficulty) {
        if (const auto t = chain::difficulty_to_target(*in.share_difficulty))
            return *t;
    }

    uint256 desired;
    desired.SetHex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");

    if (in.local_hash_rate > 0.0) {
        const double avg_attempts = in.local_hash_rate * in.share_period / 0.0167;
        if (avg_attempts > 1.0) {
            const uint256 cap = average_attempts_to_target(avg_attempts);
            if (cap < desired)
                desired = cap;
        }
    }

    if (in.pool_aps > 0.0) {
        const double expected_payout = (std::max(in.local_hash_rate, 0.0) / in.pool_aps)
            * static_cast<double>(in.subsidy) * (1.0 - in.donation_percent / 100.0);
        if (expected_payout < static_cast<double>(in.dust_threshold)) {
            // Double arithmetic (no uint288 overflow), the block's attempts
            // read as their low 64 bits.
            const uint288 block_aps = chain::target_to_average_attempts(chain::bits_to_target(in.block_bits));
            const double dust_avg = static_cast<double>(block_aps.GetLow64()) * in.spread
                * static_cast<double>(in.dust_threshold) / static_cast<double>(in.subsidy);
            if (dust_avg > 1.0) {
                const uint256 dust_target = average_attempts_to_target(dust_avg);
                if (dust_target < desired)
                    desired = dust_target;
            }
        }
    }
    return desired;
}

// ---- Stale-tip serve clamp ------------------------------------------------
// Port of p2pool-merged-v36 work.py (3c96a793): while the job's previous share
// (the sharechain tip) has a timestamp more than 600 s behind the wall clock,
// the job's desired share target is capped at 4x that share's own target
// (get_work :3077, after the caps above and a login "/N"). It only ever lowers
// (hardens) what a job asks for: compute_share_target, its band and its
// emergency decay, and every share check are unchanged. With the tip fresh,
// or no tip, the desired target is as it was.

// work.py:2110 _serve_stale_tip_max_age (seconds).
inline constexpr double SERVE_STALE_TIP_MAX_AGE = 600.0;
// work.py:2155 _stale_tip_serve_max_easing.
inline constexpr uint32_t STALE_TIP_SERVE_MAX_EASING = 4;

// The job's previous share as the clamp reads it: its own target (from its
// bits) and its timestamp.
struct ServeTip
{
    uint256  target;
    uint32_t timestamp{0};
};

// work.py:2112 _tip_is_stale: time.time() - tip.timestamp > 600.0, strictly.
// No tip (none, or not in the chain): not stale.
inline bool tip_is_stale(const std::optional<ServeTip>& tip, double now)
{
    return tip && (now - static_cast<double>(tip->timestamp)) > SERVE_STALE_TIP_MAX_AGE;
}

// work.py:2157 _clamp_stale_tip_serve_target: min(desired, tip.target * 4)
// while the tip is stale, else desired. The product is taken in 288 bits (the
// oracle's integers are unbounded): a cap above 2**256-1 leaves desired.
inline uint256 clamp_stale_tip_serve_target(const uint256& desired, const std::optional<ServeTip>& tip, double now)
{
    if (!tip_is_stale(tip, now))
        return desired;
    const uint288 cap = uint288(tip->target) * STALE_TIP_SERVE_MAX_EASING;
    if (!(cap < uint288(desired)))
        return desired;
    uint256 out;
    out.SetHex(cap.GetHex());
    return out;
}

// The job's previous share as a ServeTip; none when it is null or not in the
// chain (work.py: no best share, or a failed read, is "not stale").
template <class ShareChain>
std::optional<ServeTip> serve_tip(ShareChain& share_chain, const uint256& prev_share)
{
    std::optional<ServeTip> tip;
    if (prev_share.IsNull() || !share_chain.contains(prev_share))
        return tip;
    share_chain.get(prev_share).share.invoke([&](auto* s) {
        tip = ServeTip{chain::bits_to_target(s->m_bits), s->m_timestamp};
    });
    return tip;
}

// The clock the clamp reads (work.py: time.time()), in seconds.
inline double serve_clock_now()
{
    return std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count();
}

} // namespace ltc::stratum
