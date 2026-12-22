// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// DGB header-chain validation. Mirrors src/impl/btc/coin/header_chain.hpp,
// shares the Scrypt PoW path with src/impl/ltc (identical Scrypt to LTC).
//
// >>> EVERY ALGO VALIDATED (DigiByte Core v9.26.7's header checks, HeaderPolicy) <<<
// DGB is a 5-algo chain (SHA256d, Scrypt, Skein, Qubit, Odocrypt; GROESTL
// inactive since the Odo fork). The chain validates every active algo:
//   - bad-algo: from the network's algo-lock height (mainnet 23,808,000,
//     nGroestlDeactivationHeight; regtest 0) a header of an unknown algo or
//     of one not active at its height (IsAlgoActive: GROESTL after the Odo
//     fork) is refused;
//   - its PoW digest (make_header_sample: dgb_pow's GetPoWAlgoHash, the Odo
//     key from the network's shapechange interval) meets its nBits, a target
//     at most pow_limit (CheckProofOfWork);
//   - its nTime is above the median of the 11 before it (time-too-old) and
//     at most 2 hours ahead of the clock (time-too-new, when a clock is set);
//   - bad-version: nVersion below 2, 3, 4 from the BIP34, BIP66, BIP65
//     heights (mainnet 4,394,880);
//   - once the MultiShield V4 window below it is full, its nBits are the V4
//     next bits for its algo (bad-diffbits; mainnet: HeaderPolicy::v4_bits);
//   - below the algo-lock height GROESTL is validated too (consensus took a
//     valid one after the Odo fork; mainnet has them at 23,751,096..
//     23,807,999); unknown algo bits are refused, that header only.
// Every header is credited the multi-algo work DigiByte Core's chain
// selection sums (GetBlockProof, multialgo_block_proof: the geometric mean
// of the five algos' next targets after its parent); the tip follows the
// branch with the most of it, a fork's headers credited in the fork's own
// context (credit_on). While the V4 window below a parent is short a header
// is credited its own target's work. The mainnet chain starts on a trusted
// checkpoint (dgb_checkpoint.hpp, seed_trusted): the window is full from its
// first synced header and a fork from below the checkpoint is refused.
// Limits (HeaderPolicy): these rules start at the network's Odo activation
// (below it, the Scrypt-only rules; testnet and regtest sync from genesis);
// on testnet and regtest a header is credited its own target's work and the
// nBits check is off (their V4 rules are not ported): the testnet
// multi-algo credit is not Core-exact.
//
// HeaderPolicy{all_algos=false} keeps the earlier Scrypt-only chain, which
// synthetic test chains use: Scrypt headers validated and credited, the
// other algos appended by continuity, unchecked and work-neutral (they never
// move the tip), so their cheap headers cannot add work.
//
// >>> DIGISHIELD / MULTISHIELD <<<
// DGB uses MultiShield V4 per-algo retargeting over a global 5-algo window
// (dgb_multishield.hpp), NOT BTC's 2016-block retarget. The Scrypt-only
// DigiShield window helpers (next_retarget_window, dgb_digishield.hpp)
// remain as test scaffolding; the served template's bits and the ingest's
// nBits check are the V4 walk.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <limits>
#include <optional>
#include <unordered_map>
#include <vector>

#include <impl/dgb/coin/dgb_arith256.hpp>
#include <impl/dgb/coin/dgb_block_algo.hpp>
#include <impl/dgb/coin/dgb_digishield.hpp>
#include <impl/dgb/coin/dgb_multishield.hpp>

namespace c2pool::dgb {

using ::dgb::coin::DgbAlgo;
using ::dgb::coin::HeaderDisposition;
using ::dgb::coin::dgb_header_disposition;
using ::dgb::coin::header_credits_work;
using ::dgb::coin::is_scrypt_header;
using ::dgb::coin::mul_div_u256;
using ::dgb::coin::scrypt_window_ancestors;
using ::dgb::coin::u256;
using ::dgb::coin::MsHeader;
using ::dgb::coin::MsAccessor;
using ::dgb::coin::MultiShieldV4Params;
using ::dgb::coin::multishield_v4_next_bits;

// Minimal header sample the Scrypt-only retarget body consumes. The embedded
// DigiByte Core port (M3+) carries the full CBlockHeader; the validate() +
// retarget path needs only the algo bits (disposition + work-credit), the
// timestamp (timespan), the expanded difficulty target (averaging), and the
// scrypt(header) PoW digest (`pow_hash`, the CheckProofOfWork hash <= target
// check). `target` and `pow_hash` are full 256-bit (coin/dgb_arith256.hpp u256)
// as of the field-shape swap: the implicit uint64 widening keeps every
// uint64-range vector byte-identical while the ingest PoW/ceiling checks and the
// DigiShield averaging now run at true arith_uint256 width, so the embedded
// daemon port drops real digests into this SAME field with no reshape. pow_hash
// == 0 is the default for "scrypt(header) not evaluated here" (trivially
// satisfies any target); the daemon port fills it.
struct HeaderSample {
    int32_t  n_version  = 0;
    int64_t  n_time     = 0;
    u256     target     = 0;   // expanded PoW target (smaller == more work)
    u256     pow_hash    = 0;  // scrypt(header) digest; hash <= target == valid PoW
    u256     block_hash  = 0;  // sha256d(header) block id; 0 == not populated here
    // Raw compact nBits, carried verbatim for the MultiShield V4 next-target walk
    // (next_scrypt_bits() -> SetCompact(prevAlgo.nBits)). LAST field so the
    // 19-field positional brace-inits in the tests stay valid (each just omits
    // it, defaulting to 0). make_header_sample fills it from the wire header.
    uint32_t n_bits     = 0;
    // The parent's block id (hashPrevBlock), little-endian as block_hash; 0 ==
    // not populated. The ingest links on it (header_ingest.hpp): a header is
    // appended only onto its parent. LAST field, for the positional inits.
    u256     prev_hash  = 0;
    // The work the chain credited this header with when it appended it (its
    // multi-algo proof, or its own target's work): restored as it was when a
    // fork's switch is undone. Set by the chain, not by the caller.
    u256     credit     = 0;
    // Whether the chain verified this header's own PoW when it appended it
    // (validated, or a trusted checkpoint header); a continuity header (the
    // Scrypt-only policy's unchecked non-Scrypt) is not. Set by the chain.
    bool     verified   = false;
};

// Why a header was refused (DigiByte Core's BlockValidationResult reasons
// the header checks give; the ingest maps them to a peer's misbehaviour).
enum class HeaderRefusal {
    NONE,
    BAD_VERSION_OR_ALGO,    // bad-version, bad-algo, unknown algo bits
    BAD_TARGET,             // nBits zero, negative, overflowing or above powLimit
    BAD_POW,                // the PoW digest above the target
    TIME_TOO_OLD,           // nTime at or below the median of the 11 before it
    BAD_DIFFBITS,           // nBits not the V4 next bits
    TIME_TOO_NEW,           // nTime more than 2 hours ahead of the clock
    FORK_BELOW_CHECKPOINT,  // a fork from below the trusted checkpoint
};

// What the network asks of a Scrypt block whose parent is `parent` (a block id).
struct ScryptRules {
    u256                    parent;
    std::optional<uint32_t> bits;          // its nBits (MultiShield V4), none while the window below is short
    std::optional<int64_t>  median_time;   // its time must be later, none while the window below is short
};

// Outcome of validating + ingesting one header.
enum class IngestResult {
    VALIDATED_SCRYPT,       // Scrypt header, PoW-validated, work credited
    ACCEPTED_CONTINUITY,    // known non-Scrypt, appended, ZERO work credited (Scrypt-only policy)
    REJECTED,               // inactive or unknown algo bits, or a header failing a check
    VALIDATED,              // SHA256D / Skein / Qubit / Odo header, PoW-validated, work credited
};

/// What the header chain validates. The defaults are DigiByte Core's
/// header checks, and production runs them:
///  - all_algos: every active algo's PoW is checked against the header's
///    nBits and every header is credited the multi-algo work
///    (multialgo_block_proof); off, the earlier Scrypt-only chain (other
///    algos appended work-neutral, unchecked), which synthetic test chains
///    use;
///  - v4_bits: once the MultiShield V4 window below a header is full, its
///    nBits must be the V4 next bits for its algo; while it fills the
///    header is accepted (counted in bits_unchecked()).
///  - all_algos_from_height: the first height the all-algos rules apply
///    at, the network's Odo activation (DigiByte Core IsAlgoActive: the five
///    algos above, GROESTL below; the multi-algo work and V4 below differ
///    too). Below it the chain runs the Scrypt-only rules, so a sync from
///    genesis passes the GROESTL era.
inline constexpr uint32_t kDgbMainnetOdoHeight = 9'112'320;   // chainparams.cpp OdoHeight (mainnet)
inline constexpr uint32_t kDgbTestnetOdoHeight = 600;         // testnet / regtest OdoHeight
/// The mainnet algo-lock height (v9.26.7 chainparams.cpp:139
/// nGroestlDeactivationHeight; ALGOLOCK, buried at 23,869,440, is the same
/// rule later).
inline constexpr uint32_t kDgbMainnetAlgoLockHeight = 23'808'000;
inline constexpr uint32_t kDgbNoAlgoLock = std::numeric_limits<uint32_t>::max();
///  - multi_algo_credit: credit the multi-algo work (mainnet); off, a
///    header's own target's work. Testnet's V4 (its max timespan and
///    min-difficulty rule) and regtest's fixed difficulty are not ported,
///    so their multi-algo credit would not be Core's: they run with it off
///    (the testnet multi-algo credit is not Core-exact; the nBits gate is
///    off there too).
///  - algo_lock_from_height: from it a header of an unknown algo or of one
///    not active at its height is refused (v9.26.7 ContextualCheckBlockHeader
///    "bad-algo": ALGOLOCK active or nHeight >= nGroestlDeactivationHeight);
///    the active set follows IsAlgoActive's heights (multi_algo_change,
///    algo_swap_change, odo_height: multiAlgoDiffChangeTarget,
///    algoSwapChangeTarget, OdoHeight).
///  - bip34_height, bip66_height, bip65_height: from them a header's
///    nVersion must be at least 2, 3, 4 (ContextualCheckBlockHeader
///    "bad-version").
struct HeaderPolicy {
    bool all_algos = true;
    bool v4_bits = true;
    uint32_t all_algos_from_height = kDgbMainnetOdoHeight;
    bool multi_algo_credit = true;
    uint32_t algo_lock_from_height = kDgbMainnetAlgoLockHeight;
    uint32_t multi_algo_change = 145'000;
    uint32_t algo_swap_change = 9'100'000;
    uint32_t odo_height = kDgbMainnetOdoHeight;
    uint32_t bip34_height = 4'394'880;
    uint32_t bip66_height = 4'394'880;
    uint32_t bip65_height = 4'394'880;
};

/// Whether `algo` is active for a block at `height` (DigiByte Core v9.26.7
/// validation.cpp:2476 IsAlgoActive(pprev), pprev at height - 1): Scrypt
/// only while pprev is below multiAlgoDiffChangeTarget; SHA256D, Scrypt,
/// Groestl, Skein, Qubit while pprev is below algoSwapChangeTarget or the
/// block below OdoHeight; then SHA256D, Scrypt, Skein, Qubit, Odo.
inline bool dgb_algo_active(const HeaderPolicy& p, uint32_t height, DgbAlgo algo)
{
    if (height == 0)
        return algo == DgbAlgo::SCRYPT;   // no pprev
    const uint32_t prev = height - 1;
    if (prev < p.multi_algo_change)
        return algo == DgbAlgo::SCRYPT;
    const bool known = algo == DgbAlgo::SHA256D || algo == DgbAlgo::SCRYPT || algo == DgbAlgo::SKEIN ||
                       algo == DgbAlgo::QUBIT;
    if (prev < p.algo_swap_change || height < p.odo_height)
        return known || algo == DgbAlgo::GROESTL;
    return known || algo == DgbAlgo::ODO;
}

/// The networks the header chain runs on.
enum class DgbNetwork { MAINNET, TESTNET, REGTEST };

/// The live header chain's policy for a network (main_dgb):
///  - mainnet: DigiByte Core v9.26.7's rules (the defaults);
///  - testnet: the testnet c2pool connects to (genesis 308ea071, v8's
///    params: Odo 600, algoSwapChangeTarget 20,000, no algo lock, BIP34 500,
///    BIP66 1,251, BIP65 1,351; v9's testnet is a different chain): all
///    algos from 600, the nBits check and the multi-algo credit off;
///  - regtest: v9's (Odo 600, algoSwapChangeTarget 600,
///    multiAlgoDiffChangeTarget 100, the algo lock from 0, BIP34/66/65 at
///    1), the nBits check and the multi-algo credit off.
inline HeaderPolicy dgb_header_policy(DgbNetwork net)
{
    HeaderPolicy p;
    if (net == DgbNetwork::MAINNET)
        return p;
    p.v4_bits = false;
    p.multi_algo_credit = false;
    p.all_algos_from_height = kDgbTestnetOdoHeight;
    p.odo_height = kDgbTestnetOdoHeight;
    p.multi_algo_change = 100;
    if (net == DgbNetwork::TESTNET) {
        p.algo_swap_change = 20'000;
        p.algo_lock_from_height = kDgbNoAlgoLock;
        p.bip34_height = 500;
        p.bip66_height = 1'251;
        p.bip65_height = 1'351;
    } else {
        p.algo_swap_change = 600;
        p.algo_lock_from_height = 0;
        p.bip34_height = p.bip66_height = p.bip65_height = 1;
    }
    return p;
}

// Inputs of the Scrypt-only DigiShield window helper (test scaffolding, see
// the DIGISHIELD / MULTISHIELD note above): assembled over Scrypt ancestors
// only.
struct RetargetWindow {
    std::size_t scrypt_samples  = 0;     // Scrypt headers folded in (<= window)
    u256        avg_target      = 0;     // mean expanded target over samples
    int64_t     actual_timespan = 0;     // newest - oldest Scrypt sample time
    bool        sufficient      = false; // true iff the full window was found
};

// DigiShield/MultiShield retarget parameters (per-algo). `target_timespan` is
// the nominal per-block Scrypt solve time the damped filter pulls toward;
// `pow_limit` is the easiest (largest) admissible target -- bnNew is capped to
// it so a long stall can never relax difficulty past the network minimum.
struct DigiShieldParams {
    int64_t  target_timespan = 0;   // nominal solve time the filter centers on
    u256     pow_limit       = 0;   // max (easiest) target; result never exceeds
};

// Per-algo DigiShield/MultiShield damped retarget multiply (M3 7b).
//
// Consumes the Scrypt-only RetargetWindow (averaged target + actual timespan,
// both assembled over SCRYPT ancestors EXCLUSIVELY in next_retarget_window) and
// produces the next block's expanded target. Pins DigiByte Core's DigiShield v3
// amplitude filter:
//
//   damped = target_timespan + (actual_timespan - target_timespan) / 8
//   clamp damped into [target_timespan*3/4, target_timespan*3/2]
//   bnNew  = avg_target * damped / target_timespan
//   bnNew  = min(bnNew, pow_limit)
//
// The /8 filter damps a single block's deviation; the clamp rails bound the
// per-step move so a manipulated (or non-monotonic) timestamp run cannot swing
// difficulty arbitrarily in one retarget. The lower rail is reachable only when
// actual_timespan goes sharply negative (out-of-order block times); the upper
// rail trips once actual_timespan exceeds ~5x nominal.
//
// The damped-multiply intermediate runs at TRUE 256-bit width via mul_div_u256
// (coin/dgb_arith256.hpp): arith_uint256 multiply-then-divide with 256-bit
// overflow truncation -- the consensus behaviour DigiByte Core exhibits near
// pow_limit, which an __int128 proxy could NOT reproduce (it would compute a
// wider, divergent next target). With the field-shape swap the target/avg_target
// fields ARE arith_uint256 (u256); for any uint64-range avg_target the result is
// bit-identical to the prior __int128 proxy, so existing vectors are unchanged,
// while a >2^64 avg now retargets at full width. The embedded-daemon port reuses
// this exact multiply/clamp ordering with real arith_uint256.
//
// Returns 0 when the window carries no Scrypt samples -- the caller MUST keep
// the prior target rather than retarget off an empty window (early/genesis).
inline u256 digishield_next_target(const RetargetWindow& rw,
                                   const DigiShieldParams& params)
{
    if (rw.scrypt_samples == 0 || params.target_timespan <= 0)
        return u256{};

    const int64_t nominal = params.target_timespan;

    // Amplitude filter: pull the observed timespan 1/8 of the way off nominal.
    int64_t damped = nominal + (rw.actual_timespan - nominal) / 8;

    // Per-step clamp rails: [3/4 nominal, 3/2 nominal].
    const int64_t floor_ts = nominal - nominal / 4;
    const int64_t ceil_ts  = nominal + nominal / 2;
    if (damped < floor_ts) damped = floor_ts;
    if (damped > ceil_ts)  damped = ceil_ts;

    // bnNew = avg_target * damped / nominal at full 256-bit width. damped is
    // strictly positive after the clamp (floor_ts > 0 for nominal > 0). The
    // multiply truncates at 256 bits exactly as arith_uint256 does, so a target
    // near pow_limit retargets to the SAME value DigiByte Core computes.
    const u256 bn_new = mul_div_u256(rw.avg_target,
                                     static_cast<uint64_t>(damped),
                                     static_cast<uint64_t>(nominal));

    // Difficulty floor: never relax past the network's easiest target. The cap
    // compare runs at full 256-bit width, so a pow_limit in the high limbs is
    // honoured exactly (a uint64 proxy would mis-decide near 2^64).
    if (!params.pow_limit.is_zero() && bn_new > params.pow_limit)
        return params.pow_limit;

    // Full-width next target (uint64-range inputs leave the high limbs zero, so
    // this is bit-identical to the prior low64() return for existing vectors).
    return bn_new;
}

// ── Header work (DigiByte Core GetBlockProof) ───────────────────────────────
namespace work_detail {
inline u256 bit_not(const u256& a)
{
    u256 r;
    for (int i = 0; i < 4; ++i)
        r.limb[i] = ~a.limb[i];
    return r;
}
// a - b modulo 2^256.
inline u256 sub(const u256& a, const u256& b)
{
    u256 r;
    uint64_t borrow = 0;
    for (int i = 0; i < 4; ++i) {
        const uint64_t x = a.limb[i], y = b.limb[i];
        r.limb[i] = x - y - borrow;
        borrow = (x < y || (x == y && borrow)) ? 1 : 0;
    }
    return r;
}
// floor(n / d), d != 0: bitwise long division, the remainder carried at 257
// bits (a remainder shifted past 2^256 is above d, so d is taken off).
inline u256 div(const u256& n, const u256& d)
{
    u256 q, r;
    for (int bit = 255; bit >= 0; --bit) {
        const bool carry = (r.limb[3] >> 63) != 0;
        for (int i = 3; i > 0; --i)
            r.limb[i] = (r.limb[i] << 1) | (r.limb[i - 1] >> 63);
        r.limb[0] = (r.limb[0] << 1) | ((n.limb[bit / 64] >> (bit % 64)) & 1u);
        if (carry || !(r < d)) {
            r = sub(r, d);
            q.limb[bit / 64] |= uint64_t(1) << (bit % 64);
        }
    }
    return q;
}
} // namespace work_detail

/// The work of a header of `target`: floor(2^256 / (target + 1)), as
/// DigiByte Core's GetBlockProof computes it ((~target / (target + 1)) + 1).
/// 0 for a zero target (never credited).
inline u256 header_work(const u256& target)
{
    if (target.is_zero())
        return u256{};
    u256 plus_one = target;
    plus_one += u256(1);
    if (plus_one.is_zero())   // target == 2^256 - 1
        return u256(1);
    u256 w = work_detail::div(work_detail::bit_not(target), plus_one);
    w += u256(1);
    return w;
}

/// Whether a compact nBits is one DigiByte Core's SetCompact marks negative
/// (the sign bit with a non-zero mantissa) or overflowing (a mantissa that
/// does not fit 256 bits at its exponent): CheckProofOfWork refuses both.
inline bool compact_negative_or_overflow(uint32_t bits)
{
    const uint32_t size = bits >> 24;
    const uint32_t word = bits & 0x007fffffu;
    if (word == 0)
        return false;
    if (bits & 0x00800000u)
        return true;
    return size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32);
}

namespace work_detail {
// a << n modulo 2^256 (arith_uint256::operator<<=).
inline u256 shl(const u256& a, unsigned int n)
{
    u256 r;
    if (n >= 256)
        return r;
    const unsigned int word = n / 64, bit = n % 64;
    for (int i = 3; i >= 0; --i) {
        const int src = i - static_cast<int>(word);
        if (src >= 0) {
            uint64_t v = a.limb[src] << bit;
            if (bit != 0 && src - 1 >= 0)
                v |= a.limb[src - 1] >> (64 - bit);
            r.limb[i] = v;
        }
    }
    return r;
}
// a * b modulo 2^256 (arith_uint256::operator*=).
inline u256 mul(const u256& a, const u256& b)
{
    u256 r;
    for (int j = 0; j < 4; ++j) {
        if (b.limb[j] == 0)
            continue;
        u256 part = a.mul_u64(b.limb[j]);
        r += shl(part, static_cast<unsigned int>(64 * j));
    }
    return r;
}
} // namespace work_detail

/// arith_uint256::ApproxNthRoot (DigiByte Core arith_uint256.cpp:202-225):
/// the n-th root of the top 64 bits, binary-searched, shifted back.
inline u256 approx_nth_root(const u256& x, int n)
{
    if (!(1 < n && n < 64))
        return u256{};
    const int length = static_cast<int>(x.bits());
    const int shifts = std::max(0, ((length - 1) / n) + 1 - (64 / n));
    const uint64_t head = x.shr_bits(static_cast<unsigned int>(n * shifts)).low64();
    uint64_t root = 0;
    for (int i = 64 / n - 1; i >= 0; --i) {
        const uint64_t next = root | (uint64_t(1) << i);
        uint64_t power = next;
        for (int j = 1; j < n; ++j)
            power *= next;
        if (power <= head)
            root = next;
    }
    return work_detail::shl(u256::from_u64(root), static_cast<unsigned int>(shifts));
}

/// The algos the work of a header is averaged over: the five active since the
/// Odo fork (validation.cpp IsAlgoActive; GROESTL is not).
inline constexpr DgbAlgo kActiveAlgos[] = {DgbAlgo::SHA256D, DgbAlgo::SCRYPT, DgbAlgo::SKEIN, DgbAlgo::QUBIT,
                                           DgbAlgo::ODO};

/// The work of a header, DigiByte Core GetBlockProof (chain.cpp:261-295) at
/// heights >= workComputationChangeTarget: the geometric mean of the five
/// active algos' next targets after the header's parent (GetNextWorkRequired
/// (pprev, algo), here MultiShield V4), each root taken first
/// (ApproxNthRoot(5)) and multiplied, as work (~t / (t + 1)) + 1, shifted
/// left 7. The same for a header of any algo. `prev_at` is nearest-first from
/// the parent. None while the V4 window below the parent is short; 0 when a
/// next target is negative, overflowing or zero.
inline std::optional<u256> multialgo_block_proof(const MsAccessor& prev_at, std::size_t depth,
                                                 const MultiShieldV4Params& params)
{
    u256 avg = u256(1);
    for (const DgbAlgo algo : kActiveAlgos) {
        const auto bits = multishield_v4_next_bits(prev_at, depth, params, algo);
        if (!bits)
            return std::nullopt;
        const u256 target = ::dgb::coin::compact_to_target(*bits);
        if (compact_negative_or_overflow(*bits) || target.is_zero())
            return u256{};
        avg = work_detail::mul(avg, approx_nth_root(target, params.num_algos));
    }
    u256 plus_one = avg;
    plus_one += u256(1);
    u256 res = work_detail::div(work_detail::bit_not(avg), plus_one);
    res += u256(1);
    return work_detail::shl(res, 7);
}

/// a + b, saturating at 2^256 - 1.
inline u256 saturating_add(const u256& a, const u256& b)
{
    u256 r = a;
    r += b;
    if (r < a)
        return work_detail::bit_not(u256{});
    return r;
}

// Work-neutral header chain with a Scrypt-only DigiShield retarget body.
// Append order is oldest..newest; the retarget walk reads nearest-first.
class HeaderChain {
public:
    HeaderChain() = default;

    // Configure the consensus retarget gate: the DigiShield params + the
    // Scrypt-only window depth validate_and_append enforces declared targets
    // against. Default-constructed chains leave target_timespan == 0, which
    // makes digishield_next_target() return 0 and the gate a no-op -- the
    // retarget-window/work-accounting tests run unconstrained, exactly as
    // before this slice.
    HeaderChain(DigiShieldParams ds, std::size_t retarget_window)
        : m_ds_params(ds), m_retarget_window(retarget_window) {}

    // Validate one header and, unless rejected, append it to the chain.
    // Work-neutrality SSOT: cumulative work advances iff header_credits_work()
    // — the SAME predicate scrypt_window_ancestors() consults for the retarget
    // window (header_credits_work forwards to is_scrypt_header). The two paths
    // cannot drift: a header either credits work AND enters the window, or
    // does neither.
    IngestResult validate_and_append(const HeaderSample& h)
    {
        const uint32_t height = next_block_height();
        m_last_refusal = HeaderRefusal::NONE;
        const HeaderDisposition d = disposition(h.n_version, height);
        if (d == HeaderDisposition::REJECT) {
            m_last_refusal = HeaderRefusal::BAD_VERSION_OR_ALGO;
            return IngestResult::REJECTED;
        }
        if (d == HeaderDisposition::ACCEPT_BY_CONTINUITY) {
            // Scrypt-only policy: extends the header chain, work-neutral
            // (NO m_cumulative_work change), unchecked.
            push_header(h, u256{}, /*verified=*/false);
            trim_to_window();
            return IngestResult::ACCEPTED_CONTINUITY;
        }

        // DigiByte Core CheckProofOfWork: a well-formed target at most
        // pow_limit (when set), met by the header's PoW digest for its algo
        // (make_header_sample: dgb_pow's hash of the header). pow_hash == 0
        // is the standalone proxy for "not evaluated here" and meets any
        // target, so chain-helper tests stay unconstrained.
        if (!pow_ok(h, height)) {
            m_last_refusal = target_ok(h) ? HeaderRefusal::BAD_POW : HeaderRefusal::BAD_TARGET;
            return IngestResult::REJECTED;
        }

        // MTP monotonicity (ContextualCheckBlockHeader "time-too-old"): the
        // header's nTime must be STRICTLY GREATER than the median of the tip
        // and its 10 nearest ancestors. Genesis (empty chain) is
        // unconstrained: median_time_past() returns INT64_MIN. A chain holding
        // genesis (base height 0) checks every header; one without it (the
        // ingest's chain on genesis's child, base 1, or a checkpoint start)
        // checks once 11 headers are retained: fewer are not the real
        // ancestors' median (Core's includes genesis), and a block may be
        // older than its parent. A rejection never mutates the chain (checked
        // before push_back).
        if (time_too_old(h)) {
            m_last_refusal = HeaderRefusal::TIME_TOO_OLD;
            return IngestResult::REJECTED;
        }

        // ContextualCheckBlockHeader "bad-diffbits": once the V4 window below
        // the header is full, its nBits are the MultiShield V4 next bits for
        // its algo (GetNextWorkRequired). While the window fills (after a
        // checkpoint start) the header is accepted and counted.
        if (m_policy.v4_bits && all_algos_at(height)) {
            const auto expected = next_bits(::dgb::coin::dgb_block_algo(h.n_version));
            if (expected) {
                if (*expected != h.n_bits) {
                    m_last_refusal = HeaderRefusal::BAD_DIFFBITS;
                    return IngestResult::REJECTED;
                }
            } else {
                ++m_bits_unchecked;
            }
        }

        // The work credited: the multi-algo proof (GetBlockProof) once the
        // window below the parent is full, else the header's own target's
        // work; Scrypt-only policy: the header's own target's work.
        push_header(h, append_credit(h), /*verified=*/true);
        m_cumulative_work += work_from_target(h.target);  // credited
        trim_to_window();
        return d == HeaderDisposition::VALIDATE_SCRYPT ? IngestResult::VALIDATED_SCRYPT : IngestResult::VALIDATED;
    }

    /// The policy (HeaderPolicy); production keeps the defaults.
    void set_policy(const HeaderPolicy& p) { m_policy = p; }
    const HeaderPolicy& policy() const { return m_policy; }
    /// Headers accepted while the V4 window below them was not yet full (no
    /// nBits check possible).
    uint64_t bits_unchecked() const { return m_bits_unchecked; }

    /// Whether the all-algos rules apply to a header at `height`.
    bool all_algos_at(uint32_t height) const
    {
        return m_policy.all_algos && height >= m_policy.all_algos_from_height;
    }

    /// A header's disposition under the policy, at `height` (default: the
    /// next height on the tip).
    HeaderDisposition disposition(int32_t n_version, std::optional<uint32_t> height = std::nullopt) const
    {
        const uint32_t at = height ? *height : next_block_height();
        if (algo_locked(n_version, at) || version_outdated(n_version, at))
            return HeaderDisposition::REJECT;
        return all_algos_at(at) ? ::dgb::coin::dgb_header_disposition_all_algos(n_version)
                                : dgb_header_disposition(n_version);
    }

    /// "bad-algo" (v9.26.7 ContextualCheckBlockHeader): from the policy's
    /// algo-lock height, an unknown algo or one not active at `height`.
    bool algo_locked(int32_t n_version, uint32_t height) const
    {
        if (height < m_policy.algo_lock_from_height)
            return false;
        const DgbAlgo algo = ::dgb::coin::dgb_block_algo(n_version);
        return algo == DgbAlgo::UNKNOWN || !dgb_algo_active(m_policy, height, algo);
    }

    /// "bad-version" (ContextualCheckBlockHeader): nVersion below 2, 3, 4
    /// at or above the BIP34, BIP66, BIP65 heights.
    bool version_outdated(int32_t n_version, uint32_t height) const
    {
        return (n_version < 2 && height >= m_policy.bip34_height) ||
               (n_version < 3 && height >= m_policy.bip66_height) ||
               (n_version < 4 && height >= m_policy.bip65_height);
    }

    /// The clock "time-too-new" reads (seconds since the epoch); none: not
    /// checked (the default; main_dgb sets the system clock).
    void set_clock(std::function<int64_t()> now) { m_now = std::move(now); }

    /// "time-too-new" (ContextualCheckBlockHeader): nTime more than
    /// MAX_FUTURE_BLOCK_TIME (2 hours) ahead of the clock. Not a permanent
    /// refusal in Core: the header is taken once the clock reaches it.
    static constexpr int64_t MAX_FUTURE_BLOCK_TIME = 2 * 60 * 60;
    bool time_too_new(const HeaderSample& h) const
    {
        return m_now && h.n_time > m_now() + MAX_FUTURE_BLOCK_TIME;
    }

    /// The context-free checks (CheckProofOfWork): a validated disposition,
    /// a target neither zero, negative nor overflowing, at most pow_limit
    /// (when set), and met by the header's PoW digest.
    bool pow_ok(const HeaderSample& h, std::optional<uint32_t> height = std::nullopt) const
    {
        const HeaderDisposition d = disposition(h.n_version, height);
        if (d != HeaderDisposition::VALIDATE_SCRYPT && d != HeaderDisposition::VALIDATE_ALGO)
            return false;
        if (!target_ok(h))
            return false;
        return !(h.pow_hash > h.target);
    }

    /// CheckProofOfWork's range check: a target neither zero, negative nor
    /// overflowing, at most pow_limit (when set).
    bool target_ok(const HeaderSample& h) const
    {
        if (h.target.is_zero() || compact_negative_or_overflow(h.n_bits))
            return false;
        return m_ds_params.pow_limit.is_zero() || !(h.target > m_ds_params.pow_limit);
    }

    /// time-too-old for a header on the tip (the MTP rule of
    /// validate_and_append).
    bool time_too_old(const HeaderSample& h) const
    {
        return (m_base_height == 0 || m_chain.size() >= MEDIAN_TIME_SPAN) && h.n_time <= median_time_past();
    }

    /// The refusal of the last validate_and_append (NONE when it took the
    /// header).
    HeaderRefusal last_refusal() const { return m_last_refusal; }

    /// The checks that need no PoW digest, for a header at `height`
    /// (`on_tip`: on the tip, height == next_block_height(), so the median
    /// time and the V4 next bits are known): time-too-new, bad-version and
    /// bad-algo, the target's range; on the tip also time-too-old and
    /// bad-diffbits. What validate_and_append would refuse it for before
    /// the digest, or NONE. A continuity header (Scrypt-only rules) passes.
    HeaderRefusal cheap_refusal(const HeaderSample& h, uint32_t height, bool on_tip) const
    {
        if (time_too_new(h))
            return HeaderRefusal::TIME_TOO_NEW;
        const HeaderDisposition d = disposition(h.n_version, height);
        if (d == HeaderDisposition::REJECT)
            return HeaderRefusal::BAD_VERSION_OR_ALGO;
        if (d == HeaderDisposition::ACCEPT_BY_CONTINUITY)
            return HeaderRefusal::NONE;
        if (!target_ok(h))
            return HeaderRefusal::BAD_TARGET;
        if (!on_tip || height != next_block_height())
            return HeaderRefusal::NONE;
        if (time_too_old(h))
            return HeaderRefusal::TIME_TOO_OLD;
        if (m_policy.v4_bits && all_algos_at(height)) {
            const auto expected = next_bits(::dgb::coin::dgb_block_algo(h.n_version));
            if (expected && *expected != h.n_bits)
                return HeaderRefusal::BAD_DIFFBITS;
        }
        return HeaderRefusal::NONE;
    }

    /// The MultiShield V4 next bits for `algo` after the tip (none while the
    /// window is short or holds no header of that algo).
    std::optional<uint32_t> next_bits(::dgb::coin::DgbAlgo algo) const
    {
        const std::size_t depth = m_chain.size();
        if (depth == 0)
            return std::nullopt;
        const MsAccessor at = [this, depth](std::size_t k) -> MsHeader {
            const HeaderSample& s = m_chain[depth - 1 - k];
            return MsHeader{ s.n_version, s.n_bits, s.n_time };
        };
        return multishield_v4_next_bits(at, depth, v4_params(), algo);
    }

    /// The V4 params for this chain's window: an algo absent from it gets
    /// InitialDifficulty only when no block of it can sit below the window:
    /// the chain's history (from its first header) reaches back to where the
    /// algo began (ODO: the Odo activation; the others: genesis, or block 1,
    /// the ingest's genesis sync: only genesis, a Scrypt block, sits below
    /// that) and no header of it has left the window since. Else PowLimit
    /// once the window is kMultiShieldEasedDepth deep, none before. Trimming
    /// the window front does not turn a never-mined algo's absence unknown.
    MultiShieldV4Params v4_params() const
    {
        MultiShieldV4Params p;
        p.absent_known_mask = 0;
        const uint32_t start = m_first_height.value_or(m_base_height);
        for (int k = 0; k < 8; ++k) {
            const bool from_start =
                k == static_cast<int>(DgbAlgo::ODO) ? start <= m_policy.all_algos_from_height : start <= 1;
            if (from_start && ((m_algos_trimmed >> k) & 1u) == 0)
                p.absent_known_mask |= 1u << k;
        }
        return p;
    }

    /// The contextual checks of a header on top of the header at
    /// `parent_index` followed by `before` (a fork's earlier headers, oldest
    /// first), as validate_and_append would run them there: time-too-old
    /// over that context's median time, and bad-diffbits against its V4 next
    /// bits for the header's algo. NONE for a continuity header (Scrypt-only
    /// rules) or an unretained parent.
    HeaderRefusal context_refusal(std::size_t parent_index, const std::vector<HeaderSample>& before,
                                  const HeaderSample& h) const
    {
        if (parent_index >= m_chain.size())
            return HeaderRefusal::NONE;
        const uint32_t height = static_cast<uint32_t>(m_base_height + parent_index + 1 + before.size());
        if (disposition(h.n_version, height) == HeaderDisposition::ACCEPT_BY_CONTINUITY)
            return HeaderRefusal::NONE;
        const std::size_t depth = parent_index + 1 + before.size();
        const MsAccessor at = [this, parent_index, &before](std::size_t k) -> MsHeader {
            const HeaderSample& s =
                k < before.size() ? before[before.size() - 1 - k] : m_chain[parent_index - (k - before.size())];
            return MsHeader{ s.n_version, s.n_bits, s.n_time };
        };
        if (m_base_height == 0 || depth >= MEDIAN_TIME_SPAN) {
            const std::size_t n = std::min(depth, MEDIAN_TIME_SPAN);
            std::vector<int64_t> times;
            times.reserve(n);
            for (std::size_t k = 0; k < n; ++k)
                times.push_back(at(k).n_time);
            std::sort(times.begin(), times.end());
            if (h.n_time <= times[times.size() / 2])
                return HeaderRefusal::TIME_TOO_OLD;
        }
        if (m_policy.v4_bits && all_algos_at(height)) {
            const auto expected =
                multishield_v4_next_bits(at, depth, v4_params(), ::dgb::coin::dgb_block_algo(h.n_version));
            if (expected && *expected != h.n_bits)
                return HeaderRefusal::BAD_DIFFBITS;
        }
        return HeaderRefusal::NONE;
    }

    /// What the network asks of a Scrypt block on top of the header at
    /// `parent_index` followed by `before` (a fork's headers, oldest first):
    /// the rules context_refusal applies there. `parent_index` is in range.
    ScryptRules scrypt_rules_on(std::size_t parent_index, const std::vector<HeaderSample>& before = {}) const
    {
        const std::size_t depth = parent_index + 1 + before.size();
        const MsAccessor at = [this, parent_index, &before](std::size_t k) -> MsHeader {
            const HeaderSample& s =
                k < before.size() ? before[before.size() - 1 - k] : m_chain[parent_index - (k - before.size())];
            return MsHeader{ s.n_version, s.n_bits, s.n_time };
        };
        ScryptRules r;
        r.parent = before.empty() ? m_chain[parent_index].block_hash : before.back().block_hash;
        r.bits = multishield_v4_next_bits(at, depth, v4_params(), ::dgb::coin::DgbAlgo::SCRYPT);
        if (m_base_height == 0 || depth >= MEDIAN_TIME_SPAN) {
            const std::size_t n = std::min(depth, MEDIAN_TIME_SPAN);
            std::vector<int64_t> times;
            times.reserve(n);
            for (std::size_t k = 0; k < n; ++k)
                times.push_back(at(k).n_time);
            std::sort(times.begin(), times.end());
            r.median_time = times[times.size() / 2];
        }
        return r;
    }

    /// The work a header passing pow_ok would be credited with on top of the
    /// header at `parent_index` followed by `before` (a fork's earlier
    /// headers, oldest first): the multi-algo proof for that parent once its
    /// window is full, else its own target's work; Scrypt-only policy: its
    /// own target's work. 0 for a header failing pow_ok.
    u256 credit_on(std::size_t parent_index, const std::vector<HeaderSample>& before, const HeaderSample& h) const
    {
        const uint32_t height = static_cast<uint32_t>(m_base_height + parent_index + 1 + before.size());
        if (!pow_ok(h, height))
            return u256{};   // also a work-neutral continuity header (Scrypt-only rules)
        if (!all_algos_at(height) || !m_policy.multi_algo_credit || parent_index >= m_chain.size())
            return header_work(h.target);
        const std::size_t depth = parent_index + 1 + before.size();
        const MsAccessor at = [this, parent_index, &before](std::size_t k) -> MsHeader {
            const HeaderSample& s =
                k < before.size() ? before[before.size() - 1 - k] : m_chain[parent_index - (k - before.size())];
            return MsHeader{ s.n_version, s.n_bits, s.n_time };
        };
        const auto proof = multialgo_block_proof(at, depth, v4_params());
        return proof ? *proof : header_work(h.target);
    }

    // Assemble the Scrypt-only retarget window for the next block. Walks the
    // SCRYPT ancestors of the tip (skipping continuity headers via the shared
    // helper) and returns the averaged target + actual timespan the DigiShield
    // multiply needs. `actual_timespan` spans the newest and oldest Scrypt
    // samples only — continuity headers between them never widen it.
    RetargetWindow next_retarget_window(std::size_t window) const
    {
        RetargetWindow rw;
        if (window == 0 || m_chain.empty())
            return rw;

        const std::size_t depth = m_chain.size();
        // nearest-first view: k == 0 is the tip.
        const auto version_at = [&](std::size_t k) {
            return m_chain[depth - 1 - k].n_version;
        };
        const std::vector<std::size_t> idx =
            scrypt_window_ancestors(version_at, depth, window);
        if (idx.empty())
            return rw;

        u256 target_sum;
        for (std::size_t k : idx)
            target_sum += m_chain[depth - 1 - k].target;

        rw.scrypt_samples  = idx.size();
        rw.avg_target      = target_sum.div_u64(static_cast<uint64_t>(idx.size()));
        // idx is nearest-first: front() == newest Scrypt sample (smallest k),
        // back() == oldest. Timespan is over Scrypt samples exclusively.
        rw.actual_timespan = m_chain[depth - 1 - idx.front()].n_time
                           - m_chain[depth - 1 - idx.back()].n_time;
        rw.sufficient      = (idx.size() == window);
        return rw;
    }

    uint64_t    cumulative_work() const { return m_cumulative_work; }
    std::size_t size()            const { return m_chain.size(); }

    // ── Absolute block-height tracking (M3 §4c prerequisite) ────────────────
    // DGB block height counts EVERY block of EVERY algo: one block == one
    // height regardless of Scrypt / SHA256d / Skein / Qubit / Odocrypt. The
    // Scrypt-only HeaderChain still appends non-Scrypt headers via
    // accept-by-continuity (work-neutral but chain-extending), so block height
    // advances on BOTH VALIDATED_SCRYPT and ACCEPTED_CONTINUITY ingests and
    // ONLY those -- a REJECTED header never push_back()s and never advances
    // height (rejection is checked before every push_back above). Height is
    // therefore a pure function of the seed height + appended-header count:
    // index i holds absolute height (m_base_height + i), with no separate
    // mutable counter that could drift from m_chain.
    //
    // The embedded TemplateBuilder port (mirror of btc build_template) reads
    // next_block_height() for the coinbase BIP34 height push and the
    // subsidy_func(height) lookup that feeds embedded_coinbase_value (#207).
    // External-daemon GBT still carries its own authoritative "height"; this
    // accessor is the embedded-path source for the SAME field.

    // Absolute height assigned to m_chain[0] (the seed/genesis or checkpoint
    // header). Default 0 == sync-from-genesis; set_base_height() seeds a
    // fast-start checkpoint before the first append.
    uint32_t base_height() const { return m_base_height; }

    // Seed the absolute height of the FIRST appended header. Must be called
    // while the chain is still empty (a checkpoint fast-start); a no-op call
    // order otherwise would silently mis-number live headers.
    void set_base_height(uint32_t h) { m_base_height = h; }

    // Starts an empty chain on trusted headers (a hard-coded checkpoint, as
    // DigiByte Core's checkpoints; dgb_checkpoint.hpp), oldest first, the
    // first at `first_height`: appended unchecked, each its own target's
    // work, each linked to the one before. A fork from below the last of
    // them is refused (fork_allowed_from). False, nothing changed, for a
    // non-empty chain, no headers or a broken link.
    bool seed_trusted(const std::vector<HeaderSample>& headers, uint32_t first_height)
    {
        if (!m_chain.empty() || headers.empty())
            return false;
        for (std::size_t i = 0; i < headers.size(); ++i)
            if (headers[i].block_hash.is_zero() || (i > 0 && !(headers[i].prev_hash == headers[i - 1].block_hash)))
                return false;
        m_base_height = first_height;
        for (const auto& h : headers)
            push_header(h, header_work(h.target), /*verified=*/true);
        m_trusted_height = first_height + static_cast<uint32_t>(headers.size() - 1);
        trim_to_window();
        return true;
    }

    // The height of the last trusted header (seed_trusted), if any.
    std::optional<uint32_t> trusted_height() const { return m_trusted_height; }

    // Whether a fork may branch off the header at position `parent_index`:
    // not from below the last trusted header (DigiByte Core
    // "bad-fork-prior-to-checkpoint").
    bool fork_allowed_from(std::size_t parent_index) const
    {
        return !m_trusted_height || uint64_t(m_base_height) + parent_index >= *m_trusted_height;
    }

    // Absolute height of the newest header, or nullopt for an empty chain.
    std::optional<uint32_t> tip_height() const
    {
        if (m_chain.empty())
            return std::nullopt;
        return static_cast<uint32_t>(m_base_height + (m_chain.size() - 1));
    }

    // Block hash of the newest header, or nullopt when the chain is empty OR
    // the tip carries no hash. DGB's block id is sha256d over the 80-byte
    // header (params.hpp block_hash_func == sha256d) -- distinct from pow_hash,
    // which is the scrypt(header) PoW digest. HeaderSample stores it as a u256
    // and the work-template emitter renders the GBT-conventional big-endian
    // display hex. block_hash == 0 is the "not populated here" sentinel (the
    // SAME convention pow_hash uses): the embedded-daemon header-ingest port
    // fills it at the validate_and_append boundary, so until that lands this
    // returns nullopt and get_current_work_template holds previousblockhash
    // back -- a truthful absence, never a fabricated hash.
    // The position (0 == oldest retained) of the header with block id `hash`
    // in the retained window, searched from the tip back; none if not there.
    // O(1) through the block-id index (every retained header with an id).
    std::optional<std::size_t> find_index(const u256& hash) const
    {
        if (hash.is_zero())
            return std::nullopt;
        const auto range = m_index.equal_range(hash.limb[0]);
        for (auto it = range.first; it != range.second; ++it) {
            const uint64_t pos = it->second - m_front_seq;
            if (pos < m_chain.size() && m_chain[pos].block_hash == hash)
                return static_cast<std::size_t>(pos);
        }
        return std::nullopt;
    }

    // The header at absolute height `height`, if the retained window holds it
    // (the explorer's getblockhash / getblock; display only).
    std::optional<HeaderSample> at_height(uint32_t height) const
    {
        if (height < m_base_height)
            return std::nullopt;
        const uint64_t pos = uint64_t(height) - m_base_height;
        if (pos >= m_chain.size())
            return std::nullopt;
        return m_chain[static_cast<std::size_t>(pos)];
    }

    // Drops every header after position `index` (a reorg onto a fork from
    // m_chain[index]): the header there becomes the tip. Heights stay
    // positional (tip_height() == base + index). cumulative_work is the
    // monotone proxy of credited work (see trim_to_window) and is not
    // decremented (no production path reads it).
    void truncate_after(std::size_t index)
    {
        while (m_chain.size() > index + 1)
            pop_back_header();
    }

    // The headers after position `index`, oldest first (what truncate_after
    // would drop), and their restore: appended back as they were, without
    // validating again (they were validated in this same context).
    std::vector<HeaderSample> tail_after(std::size_t index) const
    {
        std::vector<HeaderSample> out;
        for (std::size_t i = index + 1; i < m_chain.size(); ++i)
            out.push_back(m_chain[i]);
        return out;
    }
    void restore_tail(const std::vector<HeaderSample>& tail)
    {
        for (const auto& h : tail)
            push_header(h, h.credit, h.verified);   // the credit and the check it had
        trim_to_window();
    }

    // The Scrypt work `h` is credited with when it is appended: its
    // header_work when it is a Scrypt header whose nBits is neither negative
    // nor overflowing and whose target is non-zero, at most pow_limit (when
    // set) and met by its scrypt hash; else 0 (a non-Scrypt header carries
    // no work here). The context-free half of
    // validate_and_append: the MTP check can still refuse it.
    u256 header_credit(const HeaderSample& h) const
    {
        return pow_ok(h) ? header_work(h.target) : u256{};
    }

    // The credit a header appended on the tip gets (validate_and_append).
    u256 append_credit(const HeaderSample& h) const
    {
        if (m_chain.empty())
            return header_credit(h);
        return credit_on(m_chain.size() - 1, {}, h);
    }

    // The Scrypt work credited to the headers after position `index` (the
    // branch a fork from m_chain[index] would replace).
    u256 work_after(std::size_t index) const
    {
        if (index + 1 >= m_chain_work.size())
            return u256{};
        return work_detail::sub(m_chain_work.back(), m_chain_work[index]);
    }

    // A getheaders block locator (DigiByte Core CChain::GetLocator shape):
    // the tip, the 10 headers below it one by one, then steps doubling back
    // to the oldest retained header. Only headers with a populated id. Empty
    // for an empty chain. The coin node finds the fork point from it, so a tip it
    // does not have (a stale block) no longer makes it answer from genesis.
    std::vector<u256> locator() const
    {
        std::vector<u256> out;
        if (m_chain.empty())
            return out;
        // Core: push, step back by nStep, and double nStep once more than
        // 10 are in.
        std::size_t step = 1;
        for (std::size_t i = m_chain.size() - 1;;) {
            if (!m_chain[i].block_hash.is_zero())
                out.push_back(m_chain[i].block_hash);
            if (i == 0)
                break;
            i = i >= step ? i - step : 0;
            if (out.size() > 10)
                step *= 2;
        }
        return out;
    }

    std::optional<u256> tip_hash() const
    {
        if (m_chain.empty() || m_chain.back().block_hash.is_zero())
            return std::nullopt;
        return m_chain.back().block_hash;
    }

    // Whether the tip's own PoW was verified when it was appended (validated,
    // or a trusted checkpoint header). A continuity header (unchecked) is not.
    bool tip_verified() const { return !m_chain.empty() && m_chain.back().verified; }

    // The tip a block template builds on: the tip, when its own PoW was
    // verified; none while the tip is a header whose PoW was not checked, so
    // no work is served on a parent no proof backs (the template waits for a
    // verified tip, or takes digibyted's).
    std::optional<u256> template_tip_hash() const
    {
        if (!tip_verified())
            return std::nullopt;
        return tip_hash();
    }

    // Absolute height of the block the next template builds on top of the tip
    // == tip_height()+1, or m_base_height for an empty chain. This is the
    // template builder's `next_h` (btc template_builder.hpp: tip.height + 1).
    uint32_t next_block_height() const
    {
        return static_cast<uint32_t>(m_base_height + m_chain.size());
    }

    // Bitcoin/DigiByte median-time-past span (ContextualCheckBlockHeader uses
    // the tip + its 10 nearest ancestors == 11 timestamps).
    static constexpr std::size_t MEDIAN_TIME_SPAN = 11;

    // ── Rolling in-memory window bound (RSS plateau) ────────────────────────
    // DigiByte's ~15 s block time makes this the fastest-growing embedded
    // HeaderChain in the fleet: sync-from-genesis accumulates the ENTIRE ~24 M
    // header history in RAM (~112 B/HeaderSample × 24.1 M ≈ 2.7 GB resident,
    // the single largest memory consumer on the voidbind host and an OOM on a
    // no-swap box). Nothing in this class needs the full history: the only
    // consumers that index into m_chain read the TAIL —
    //   * median_time_past()      -> last MEDIAN_TIME_SPAN (11) headers,
    //   * next_retarget_window(w)  -> last `w` SCRYPT ancestors (retarget
    //                                 scaffolding; w == 0 / disabled on the live
    //                                 default-constructed chain),
    //   * tip_hash() / tip_height() / next_block_height() -> back()/size().
    // Absolute height is a pure function of base + index, and cumulative_work is
    // a running scalar, so the chain can drop headers OLDER than a bounded
    // window without changing ANY observable value: on eviction we pop_front()
    // and bump m_base_height by the same count, leaving tip_height(),
    // next_block_height() and cumulative_work() bit-identical while RAM
    // plateaus. This mirrors the BTC lane's bounded working set
    // (src/impl/btc/coin/header_chain.hpp HEADER_CACHE_CAP LRU) adapted to DGB's
    // positional, hash-keyless, reorg-free structure — a rolling tail window is
    // the DGB-appropriate form of the same "bounded RAM + trusted checkpoint of
    // older headers" bound.
    //
    // The cap must comfortably exceed every tail consumer AND any legal reorg
    // depth. 16384 headers ≈ 2.8 days of DGB blocks — vastly beyond the 11-wide
    // MTP window, beyond any DigiShield retarget window, and beyond the minutes-
    // scale finality a legal reorg could reach; the daemon-independent PoW/MTP
    // gates a header ingest runs are all context-free or tail-local, so a header
    // dropped below the window is never needed to validate the tip or a
    // fork the chain could switch to. At 16384 × 112 B ≈ 1.8 MB the header
    // subsystem's RSS is bounded regardless of chain height. Retained headers
    // never exceed CAP + 1 transiently (one push_back before one pop_front).
    static constexpr std::size_t HEADER_WINDOW_CAP = 16384;

    // MedianTimePast: median nTime over the tip and its (up to) MEDIAN_TIME_SPAN
    // nearest ancestors. Walks ALL appended headers regardless of algo --
    // DigiByte Core's GetMedianTimePast walks the block index, which interleaves
    // every algo, so continuity (non-Scrypt) headers DO contribute their
    // timestamps to the median even though their PoW is never validated. Sorts a
    // small fixed-size (<= 11) window and returns the upper-middle element
    // (sorted[n/2]), matching DGB Core. Returns INT64_MIN for an empty chain so
    // the genesis header is unconstrained.
    int64_t median_time_past() const
    {
        if (m_chain.empty())
            return std::numeric_limits<int64_t>::min();
        const std::size_t n = std::min(m_chain.size(), MEDIAN_TIME_SPAN);
        std::vector<int64_t> times;
        times.reserve(n);
        for (std::size_t i = 0; i < n; ++i)
            times.push_back(m_chain[m_chain.size() - 1 - i].n_time);
        std::sort(times.begin(), times.end());
        return times[times.size() / 2];
    }

    // Next block's Scrypt nBits via DigiByte-Core MultiShield V4, derived from
    // the synced header window (coin/dgb_multishield.hpp). This is the SERVED
    // target the daemonless work source stamps into the block-template `bits`
    // field, replacing the fabricated diff-1 (0x1d00ffff) that made every won
    // block INVALID (#179). It reconstructs the GLOBAL 5-algo V4 window the
    // header chain now carries in full -- continuity (non-Scrypt) headers are
    // appended with their target + timestamp + nBits, so the 50-block averaging
    // window and the nearest-Scrypt-ancestor base target are both present.
    //
    // Returns nullopt when the local window is too shallow (< 61 headers: the
    // 50-back pindexFirst plus its 10-ancestor MedianTimePast) -- a TRUTHFUL
    // absence the caller turns into "hold work / wait for sync", never a
    // fabricated target. A full window with no Scrypt header: as for any
    // algo (v4_params): InitialDifficulty from genesis, PowLimit from a
    // window kMultiShieldEasedDepth deep, else none. Distinct from the demoted parent-difficulty
    // INGEST gate above (which stays a no-op, per p2pool-merged-v36 compat): this
    // is the forward, template-emit direction, not a per-header validation.
    std::optional<uint32_t> next_scrypt_bits() const
    {
        const std::size_t depth = m_chain.size();
        if (depth == 0)
            return std::nullopt;
        // Nearest-first accessor into the rolling window: k == 0 is the tip.
        const MsAccessor at = [this, depth](std::size_t k) -> MsHeader {
            const HeaderSample& s = m_chain[depth - 1 - k];
            return MsHeader{ s.n_version, s.n_bits, s.n_time };
        };
        return multishield_v4_next_bits(at, depth, v4_params(), ::dgb::coin::DgbAlgo::SCRYPT);
    }

private:
    // Drop headers older than HEADER_WINDOW_CAP so RAM plateaus regardless of
    // chain height. Popping the front and advancing m_base_height by the same
    // count is height-neutral: tip_height() == m_base_height + size() - 1 and
    // next_block_height() == m_base_height + size() are both invariant across a
    // pop_front()+(++m_base_height). cumulative_work is a monotone running
    // scalar (total work ever credited, never consumed by a V36 consensus
    // path), so it is deliberately NOT decremented for an evicted header. Called
    // after every push_back, so at most one eviction fires per append; the while
    // loop is defensive should the cap ever be lowered at runtime.
    void trim_to_window()
    {
        while (m_chain.size() > HEADER_WINDOW_CAP) {
            pop_front_header();
            ++m_base_height;
        }
    }

    // Work proxy: inversely proportional to the target. The full-width field
    // narrows to low64() for the proxy, keeping cumulative_work byte-identical
    // for every uint64-range vector; the embedded port swaps in arith_uint256
    // work() (2^256 / (target+1)) over the same Scrypt-only credit path.
    static uint64_t work_from_target(const u256& target)
    {
        // Crude uint64 work proxy: UINT64_MAX / low64(target). DELIBERATELY a
        // proxy -- cumulative_work is internal bookkeeping NOT consumed by any
        // V36 consensus path (the parent-difficulty retarget gate is demoted to
        // a no-op; PPLNS scores shares, not header work). A REAL difficulty
        // header has its significant bits high in the 256-bit word, so its low
        // 64 bits are ZERO (e.g. genesis target ~2^224, low64()==0) -- dividing
        // by that is an integer div-by-zero (SIGFPE). Guard it: an
        // unrepresentable-in-uint64 target credits 0 proxy work rather than
        // crashing the live ingest path. The true 2^256/(target+1) work
        // computation lands at the embedded-daemon work-accounting boundary
        // alongside the scrypt(header)->pow_hash fill (same V37 deferral).
        if (target.is_zero() || target.low64() == 0)
            return 0;
        return UINT64_MAX / target.low64();
    }

    DigiShieldParams          m_ds_params{};        // retarget gate params
    HeaderPolicy              m_policy{};           // what is validated (defaults: DigiByte Core's)
    uint64_t                  m_bits_unchecked = 0; // headers accepted while the V4 window filled
    uint32_t                  m_base_height = 0;   // abs height of m_chain[0]
    std::optional<uint32_t>   m_trusted_height;    // the last trusted header's height (seed_trusted)
    std::function<int64_t()>  m_now;               // time-too-new's clock (none: unchecked)
    HeaderRefusal             m_last_refusal = HeaderRefusal::NONE;   // validate_and_append's last
    std::optional<uint32_t>   m_first_height;      // m_base_height at the first header (history start)
    uint32_t                  m_algos_trimmed = 0; // algos (bit: DgbAlgo value) with a header trimmed off the front
    std::size_t               m_retarget_window = 0; // Scrypt window depth
    // Bounded rolling window, oldest .. newest (front == m_base_height). A
    // std::deque gives O(1) pop_front() for eviction (trim_to_window); every
    // access here is positional / back() / size(), all O(1) on a deque, so the
    // container swap from std::vector is behaviour-preserving for consumers.
    std::deque<HeaderSample>  m_chain;          // oldest .. newest (<= CAP)
    // Block id (low limb) -> the header's sequence number; position ==
    // sequence - m_front_seq. Every push / pop keeps it in step.
    std::unordered_multimap<uint64_t, uint64_t> m_index;
    uint64_t                  m_front_seq = 0;    // sequence number of m_chain.front()
    // The Scrypt work credited through each retained header (a running sum
    // from the chain's start, saturating; in step with m_chain): the work of
    // a range is a difference.
    std::deque<u256>          m_chain_work;

    void push_header(const HeaderSample& h, const u256& credit, bool verified)
    {
        if (!m_first_height)
            m_first_height = m_base_height;   // where the chain's history starts
        const uint64_t seq = m_front_seq + m_chain.size();
        const u256 before = m_chain_work.empty() ? m_work_floor : m_chain_work.back();
        m_chain.push_back(h);
        m_chain.back().credit = credit;
        m_chain.back().verified = verified;
        m_chain_work.push_back(saturating_add(before, credit));
        if (!h.block_hash.is_zero())
            m_index.emplace(h.block_hash.limb[0], seq);
    }
    void unindex(const HeaderSample& h, uint64_t seq)
    {
        if (h.block_hash.is_zero())
            return;
        const auto range = m_index.equal_range(h.block_hash.limb[0]);
        for (auto it = range.first; it != range.second; ++it)
            if (it->second == seq) {
                m_index.erase(it);
                return;
            }
    }
    void pop_front_header()
    {
        if (const int k = static_cast<int>(::dgb::coin::dgb_block_algo(m_chain.front().n_version)); k >= 0 && k < 32)
            m_algos_trimmed |= 1u << k;   // a block of it is below the window now
        unindex(m_chain.front(), m_front_seq);
        m_chain.pop_front();
        m_work_floor = m_chain_work.front();
        m_chain_work.pop_front();
        ++m_front_seq;
    }
    void pop_back_header()
    {
        unindex(m_chain.back(), m_front_seq + m_chain.size() - 1);
        m_chain.pop_back();
        m_chain_work.pop_back();
    }
    u256                      m_work_floor{};   // the running sum below m_chain_work.front()
    uint64_t                  m_cumulative_work = 0;
};

/// The live header chain's parameters (main_dgb): DigiByte's Scrypt
/// powLimit, ~uint256(0) >> 20 (compact 0x1e0fffff) on mainnet and testnet,
/// 0x207fffff on regtest. No retarget window (the served bits come from the
/// MultiShield V4 walk).
inline DigiShieldParams dgb_live_header_params(bool regtest)
{
    DigiShieldParams p;
    p.pow_limit = regtest ? ::dgb::coin::compact_to_target(0x207fffffu) : ::dgb::coin::multishield_pow_limit();
    return p;
}

} // namespace c2pool::dgb