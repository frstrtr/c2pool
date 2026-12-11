// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// A DGB job body from the embedded mempool: select_mempool_body takes a
// snapshot of every pool entry (Mempool::snapshot_entries at
// params.min_feerate_sat_per_kvb) and the UTXO view at the tip, and returns a
// TemplateBody whose every transaction carries its known fee and its exact
// sigop cost, the sum of those fees, and a named reason for every entry left
// out. A stub of the snapshot is left out as "fee-unknown" (fee not known) or
// "below-min-feerate" (priced).
//
// Per candidate, in this order (DigiByte Core BlockAssembler and ConnectBlock;
// each rule a block must meet):
//   (a) the fee is known (Σin − Σout from the view or an in-pool parent);
//   (b) CheckTransaction: vin and vout non-empty, base size x 4 within
//       MAX_BLOCK_WEIGHT, every output value and the running sum in
//       MoneyRange, no outpoint twice within the tx, no null prevout, not a
//       coinbase;
//   (c) feerate fee * 1000 / vsize >= min_feerate_sat_per_kvb;
//   (d) no witness when the coinbase carries no witness commitment;
//   (e) IsFinalTx at height h with the tip's median time past (BIP113);
//   (e2) params.tx_eligible accepts the wtxid of the pool's copy (the
//       announce quorum: a tx announced by at least 2 peers in distinct
//       netgroups, keyed by wtxid); refused or no hook: "not-quorum",
//       counted in MempoolBody::quorum_refused;
//   (f) every input is a coin of the view below height h, or an output of a
//       tx selected earlier in this body; an input of an in-pool parent that
//       is unpriced or not selected excludes the tx; an outpoint spent by an
//       earlier body tx excludes it; Σin − Σout equals the known fee;
//   (g) a coinbase coin is mature at height h (dgb_coinbase_maturity);
//   (h) BIP68 relative lock-times (tx version >= 2) are met in block h; a
//       time-based lock on a coin of the view is excluded (its block's median
//       time past is not known here); an output of an earlier body tx is a
//       coin at height h, its coin time the tip's median time past;
//   (i) the exact sigop cost: legacy x 4 + P2SH x 4 + witness v0
//       (GetTransactionSigOpCost under DGB_SIGOP_RULES);
//   (j) the running weight and sigop cost stay within `room` (block_room
//       beside the real coinbase).
// Order: parents first. A candidate is ready once every candidate it spends
// from is decided; of the ready candidates the highest feerate goes first,
// txid ascending on a tie. Each candidate is checked against the body once
// (MempoolBody::evaluations counts the checks); a candidate whose candidate
// parent is left out is left out unchecked ("parent-not-selected"). No
// ancestor-package (CPFP) scoring.
// A final pass re-checks the chosen order: every input resolves (the view or
// an earlier body tx), no outpoint twice, parents before children; the first
// tx that fails and every tx after it are dropped ("verify-cut").
// Each JobTx is built by make_job_tx from the tx's with-witness bytes, as the
// GBT path builds it, so job_tx_set / fitting_prefix / serialize_won_block
// take the body unchanged.
// ---------------------------------------------------------------------------

#include "job_tx_set.hpp"   // JobTx, TemplateBody, BlockRoom, make_job_tx, tx_weight
#include "mempool.hpp"      // MempoolEntry, MempoolEntryStub, MempoolSnapshot
#include "transaction.hpp"

#include <core/coin/sigop_cost.hpp>
#include <core/coin/utxo.hpp>
#include <core/coin/utxo_view_cache.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <btclibs/span.h>
#include <btclibs/util/strencodings.h>   // HexStr

#if !defined(__SIZEOF_INT128__)
#include <boost/multiprecision/cpp_int.hpp>   // MSVC: the 128-bit products below
#endif

#include <algorithm>
#include <cstdint>
#include <exception>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <queue>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace dgb {
namespace coin {

// ─── Lock-time rules (ported from ltc::coin, no MWEB) ───────────────────────

/// The block a tx must be final in: its height and the lock-time cutoff, the
/// median time past of its parent (BIP113).
// a * b against c * d, exact for any uint64_t operands (the product needs up to
// 128 bits). The core is a template on the 128-bit type so a test can run both
// types and compare them. GCC and Clang use the native unsigned __int128; MSVC
// has no __int128 (error C4235) and uses boost::multiprecision::uint128_t, the
// same fallback as amount_of_pct (payout_manager.cpp) and
// bch::coin::abla::muldiv. Both products are exact, so the result is the same.
template <typename U128>
inline int cmp_mul_u64_as(uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
    const U128 lhs = U128(a) * U128(b);
    const U128 rhs = U128(c) * U128(d);
    return lhs < rhs ? -1 : (rhs < lhs ? 1 : 0);
}

#if defined(__SIZEOF_INT128__)
using mul_u64_wide = unsigned __int128;
#else
using mul_u64_wide = boost::multiprecision::uint128_t;
#endif

/// -1, 0 or 1 as a * b is below, equal to or above c * d.
inline int cmp_mul_u64(uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
    return cmp_mul_u64_as<mul_u64_wide>(a, b, c, d);
}

/// a * b < c * d.
inline bool mul_u64_less(uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
    return cmp_mul_u64(a, b, c, d) < 0;
}

struct LockTimeCutoff {
    uint32_t height{0};  // the block's height (tip + 1)
    int64_t  mtp{0};     // the median time past of its parent (the tip)
    /// The median time past of the block at a height below the parent's on
    /// this block's chain; nullopt: unknown. Time-based relative lock-times
    /// (BIP68) need it; without it they are not satisfied.
    std::function<std::optional<int64_t>(uint32_t)> mtp_at;

    /// CalculateSequenceLocks' coin time: the median time past of the block
    /// before the one holding a coin at `coin_height`
    /// (GetAncestor(max(coin_height - 1, 0))).
    std::optional<int64_t> coin_time(uint32_t coin_height) const {
        const uint32_t h = coin_height > 0 ? coin_height - 1 : 0;
        if (height != 0 && h + 1 == height)
            return mtp;
        if (mtp_at)
            return mtp_at(h);
        return std::nullopt;
    }
};

/// IsFinalTx (consensus/tx_verify.cpp): a tx with nLockTime 0 is final; one
/// whose nLockTime (a height below LOCKTIME_THRESHOLD, else a time) is below
/// the block's height / cutoff time is final; otherwise it is final only when
/// every input's nSequence is SEQUENCE_FINAL.
inline bool is_final_tx(const MutableTransaction& tx, uint32_t block_height, int64_t block_time)
{
    constexpr int64_t  LOCKTIME_THRESHOLD = 500000000;   // script.h
    constexpr uint32_t SEQUENCE_FINAL     = 0xffffffff;  // CTxIn::SEQUENCE_FINAL
    if (tx.locktime == 0)
        return true;
    const int64_t lt = static_cast<int64_t>(tx.locktime);
    if (lt < (lt < LOCKTIME_THRESHOLD ? static_cast<int64_t>(block_height) : block_time))
        return true;
    for (const auto& in : tx.vin)
        if (in.sequence != SEQUENCE_FINAL)
            return false;
    return true;
}

/// BIP68 relative lock-times (consensus/tx_verify.cpp CalculateSequenceLocks /
/// EvaluateSequenceLocks, primitives/transaction.h). For a tx of version >= 2
/// (compared unsigned) each input whose nSequence has the disable flag
/// (bit 31) clear locks the tx until its coin is `value` (the low 16 bits)
/// blocks old, or with the type flag (bit 22) value x 512 seconds past the
/// median time past of the block before the coin's block.
inline constexpr uint32_t SEQUENCE_LOCKTIME_DISABLE_FLAG = 1u << 31;
inline constexpr uint32_t SEQUENCE_LOCKTIME_TYPE_FLAG    = 1u << 22;
inline constexpr uint32_t SEQUENCE_LOCKTIME_MASK         = 0x0000ffff;
inline constexpr int      SEQUENCE_LOCKTIME_GRANULARITY  = 9;  // 512 s

/// The last height and time at which the tx is not yet valid (nLockTime
/// semantics: -1, any).
struct SequenceLocks {
    int64_t height{-1};
    int64_t time{-1};
};

/// Whether BIP68 locks anything in `tx`: version >= 2 and an input with the
/// disable flag clear.
inline bool has_sequence_locks(const MutableTransaction& tx)
{
    if (static_cast<uint32_t>(tx.version) < 2)
        return false;
    for (const auto& in : tx.vin)
        if (!(in.sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG))
            return true;
    return false;
}

/// CalculateSequenceLocks with LOCKTIME_VERIFY_SEQUENCE in `block`.
/// `coin_height(i)` is input i's coin's height (nullopt: unknown); the coin
/// time is block.coin_time. nullopt when a locking input's height or time
/// is unknown.
template <typename CoinHeight>
inline std::optional<SequenceLocks> calculate_sequence_locks(const MutableTransaction& tx,
                                                             CoinHeight&& coin_height,
                                                             const LockTimeCutoff& block)
{
    SequenceLocks l;
    if (static_cast<uint32_t>(tx.version) < 2)
        return l;
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const uint32_t seq = tx.vin[i].sequence;
        if (seq & SEQUENCE_LOCKTIME_DISABLE_FLAG)
            continue;
        const std::optional<uint32_t> h = coin_height(i);
        if (!h)
            return std::nullopt;
        const int64_t value = static_cast<int64_t>(seq & SEQUENCE_LOCKTIME_MASK);
        if (seq & SEQUENCE_LOCKTIME_TYPE_FLAG) {
            const std::optional<int64_t> t = block.coin_time(*h);
            if (!t)
                return std::nullopt;
            l.time = std::max(l.time, *t + (value << SEQUENCE_LOCKTIME_GRANULARITY) - 1);
        } else {
            l.height = std::max(l.height, static_cast<int64_t>(*h) + value - 1);
        }
    }
    return l;
}

/// EvaluateSequenceLocks: the block at block.height, whose parent's median
/// time past is block.mtp, satisfies `l`.
inline bool evaluate_sequence_locks(const LockTimeCutoff& block, const SequenceLocks& l)
{
    return !(l.height >= static_cast<int64_t>(block.height) || l.time >= block.mtp);
}

// ─── Coinbase maturity and sigop cost (DGB) ─────────────────────────────────

/// The coinbase maturity of a coin created at `coin_height`. DigiByte Core
/// v8.22.2 (cc529634484591e1ceb57b6168b93c3671e27335) src/consensus/tx_verify.cpp
/// Consensus::CheckTxInputs: `coin.IsCoinBase() && nSpendHeight - coin.nHeight <
/// (coin.nHeight < 145000 ? COINBASE_MATURITY : COINBASE_MATURITY_2)` is
/// "bad-txns-premature-spend-of-coinbase"; consensus.h COINBASE_MATURITY = 8,
/// COINBASE_MATURITY_2 = 100. 145000 is the same on every network and compares
/// the coin's own height.
constexpr int dgb_coinbase_maturity(uint32_t coin_height)
{
    return coin_height < 145000 ? 8 : 100;
}

/// DigiByte's block sigop rules: P2SH and segwit counted, WITNESS_SCALE_FACTOR
/// 4, MAX_BLOCK_SIGOPS_COST 80,000 (kDgbMaxBlockSigopsCost).
inline constexpr core::coin::sigops::SigopRules DGB_SIGOP_RULES{
    true, true, 4, static_cast<int64_t>(kDgbMaxBlockSigopsCost)};

/// GetTransactionSigOpCost (consensus/tx_verify.cpp) of `tx` under `rules`:
/// the legacy sigops of every scriptSig and scriptPubKey x scale; for a
/// non-coinbase tx also the P2SH sigops x scale and the witness sigops, as
/// `rules` enables them. `prevout_spk(i)` is the scriptPubKey of input i's
/// coin (nullptr: unknown, and so is the cost).
template <typename PrevoutSpk>
inline std::optional<int64_t> tx_sigop_cost(const MutableTransaction& tx,
                                             const core::coin::sigops::SigopRules& rules,
                                             PrevoutSpk&& prevout_spk)
{
    namespace sg = core::coin::sigops;
    auto bytes = [](const std::vector<unsigned char>& v) { return sg::Bytes(v.data(), v.size()); };
    int64_t legacy = 0;
    for (const auto& in : tx.vin)
        legacy += sg::script_sigops(bytes(in.scriptSig.m_data), false);
    for (const auto& out : tx.vout)
        legacy += sg::script_sigops(bytes(out.scriptPubKey.m_data), false);
    int64_t cost = legacy * rules.scale;
    const bool coinbase = tx.vin.size() == 1 && tx.vin[0].prevout.hash.IsNull()
                       && tx.vin[0].prevout.index == 0xffffffff;
    if (coinbase)
        return cost;
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const std::vector<unsigned char>* spk = prevout_spk(i);
        if (!spk)
            return std::nullopt;
        const auto& in = tx.vin[i];
        if (rules.p2sh && sg::is_p2sh(bytes(*spk)))
            cost += static_cast<int64_t>(sg::p2sh_sigops(bytes(*spk), bytes(in.scriptSig.m_data))) * rules.scale;
        if (rules.witness)
            cost += sg::witness_sigops(bytes(in.scriptSig.m_data), bytes(*spk), in.scriptWitness.stack);
    }
    return cost;
}

// ─── The selector ───────────────────────────────────────────────────────────

/// Whether a tx may enter the body: the announce quorum (the tx was announced
/// by at least 2 peers in distinct netgroups), keyed by wtxid. Its argument
/// is the wtxid of the copy the pool holds (the txid when it carries no
/// witness). False: the tx is left out as "not-quorum".
using MempoolTxEligibleFn = std::function<bool(const uint256& wtxid)>;

/// The eligibility hook until the announce-quorum helper is wired: it refuses
/// every tx; a body built with it holds none.
inline MempoolTxEligibleFn announce_quorum_unwired()
{
    return [](const uint256&) { return false; };
}

struct MempoolBodyParams {
    uint32_t  height = 0;          // the block's height h (tip + 1)
    int64_t   tip_mtp = 0;         // median time past of the tip: the BIP113 lock-time cutoff
    BlockRoom room;                // weight and sigop cost left beside the coinbase (block_room)
    bool      allow_witness = false;  // the coinbase carries the witness commitment
    /// DigiByte Core v8.22.2 (cc529634484591e1ceb57b6168b93c3671e27335)
    /// src/policy/policy.h: `static const unsigned int DEFAULT_BLOCK_MIN_TX_FEE
    /// = 100000;` (sat/kvB), BlockAssembler's blockMinFeeRate.
    uint64_t  min_feerate_sat_per_kvb = 100000;
    /// Check (e2), asked once per candidate that passed (a)-(e), with the
    /// pool copy's wtxid; empty: every tx is refused ("not-quorum").
    MempoolTxEligibleFn tx_eligible;
};

struct MempoolBodyExclusion {
    uint256     txid;
    std::string reason;
};

struct MempoolBody {
    TemplateBody body;                            // block order; hex filled
    uint64_t total_fees = 0;                      // Σ JobTx.fee over body.txs
    std::vector<MempoolBodyExclusion> excluded;   // every snapshot entry and stub not in the body
    uint64_t evaluations = 0;                     // candidates checked against the body, each at most once
    uint64_t quorum_refused = 0;                  // candidates tx_eligible refused ("not-quorum")
};

/// The coin an outpoint holds in the view at the tip (value, scriptPubKey,
/// height, coinbase flag); nullopt when the view does not hold it.
using MempoolCoinLookup = std::function<std::optional<core::coin::Coin>(const core::coin::Outpoint&)>;

/// A MempoolCoinLookup over a UTXOViewCache (get_coin). `view` must outlive it.
inline MempoolCoinLookup view_coin_lookup(core::coin::UTXOViewCache& view)
{
    return [&view](const core::coin::Outpoint& op) -> std::optional<core::coin::Coin> {
        core::coin::Coin coin;
        if (!view.get_coin(op, coin))
            return std::nullopt;
        return coin;
    };
}

/// Every transaction of `body` carries its fee.
inline bool body_fees_all_known(const TemplateBody& body)
{
    return std::all_of(body.txs.begin(), body.txs.end(),
                       [](const JobTx& t) { return t.fee.has_value(); });
}

inline MempoolBody select_mempool_body(const MempoolSnapshot& snapshot,
                                       const MempoolCoinLookup& coin_of,
                                       const MempoolBodyParams& params)
{
    using core::coin::Coin;
    using core::coin::Outpoint;
    using OutKey = std::pair<uint256, uint32_t>;

    MempoolBody out;
    const std::vector<MempoolEntry>& entries = snapshot.entries;
    const size_t n = entries.size();
    const core::coin::ChainLimits& lim = core::coin::DGB_LIMITS;
    const LockTimeCutoff block{params.height, params.tip_mtp, {}};

    auto lookup = [&](const Outpoint& op) -> std::optional<Coin> {
        if (!coin_of)
            return std::nullopt;
        return coin_of(op);
    };
    auto exclude = [&](size_t i, std::string reason) {
        out.excluded.push_back({entries[i].txid, std::move(reason)});
    };

    // Every pool txid (an entry or a stub) to its fee status, its output
    // count and its first entry index (kStub: a stub).
    constexpr size_t kStub = static_cast<size_t>(-1);
    struct PoolTx {
        bool   fee_known;
        size_t n_vout;
        size_t entry;
    };
    std::map<uint256, PoolTx> pool_index;
    for (size_t i = 0; i < n; ++i)
        pool_index.emplace(entries[i].txid, PoolTx{entries[i].fee_known, entries[i].tx.vout.size(), i});
    for (const MempoolEntryStub& s : snapshot.stubs) {
        pool_index.emplace(s.txid, PoolTx{s.fee_known, s.n_vout, kStub});
        out.excluded.push_back({s.txid, s.fee_known ? "below-min-feerate" : "fee-unknown"});
    }

    enum class State : unsigned char { Excluded, Pending, Selected };
    std::vector<State> state(n, State::Excluded);
    std::vector<size_t> cands;
    cands.reserve(n);

    // (a)-(e): the checks that need no selection state.
    for (size_t i = 0; i < n; ++i) {
        const MempoolEntry& e = entries[i];
        if (!e.fee_known) { exclude(i, "fee-unknown"); continue; }

        // (b) CheckTransaction (consensus/tx_check.cpp).
        const MutableTransaction& tx = e.tx;
        if (tx.vin.empty()) { exclude(i, "vin-empty"); continue; }
        if (tx.vout.empty()) { exclude(i, "vout-empty"); continue; }
        if (static_cast<uint64_t>(pack(TX_NO_WITNESS(tx)).size()) * 4 > kDgbMaxBlockWeight) {
            exclude(i, "oversize");
            continue;
        }
        std::string bad;
        int64_t value_out = 0;
        for (const auto& o : tx.vout) {
            if (!core::coin::money_range(o.value, lim)) { bad = "vout-out-of-range"; break; }
            value_out += o.value;
            if (!core::coin::money_range(value_out, lim)) { bad = "vout-total-out-of-range"; break; }
        }
        if (bad.empty()) {
            std::set<OutKey> own;
            for (const auto& in : tx.vin) {
                if (!own.insert({in.prevout.hash, in.prevout.index}).second) { bad = "duplicate-input"; break; }
                if (in.prevout.hash.IsNull() && in.prevout.index == 0xffffffffu) { bad = "prevout-null"; break; }
            }
        }
        if (!bad.empty()) { exclude(i, bad); continue; }
        if (pool_index.at(e.txid).entry != i) { exclude(i, "duplicate-txid"); continue; }

        // (c) BlockAssembler blockMinFeeRate: fee * 1000 / vsize >= min.
        const uint64_t vsize = (static_cast<uint64_t>(e.weight) + 3) / 4;
        if (mul_u64_less(e.fee, 1000, params.min_feerate_sat_per_kvb, vsize)) {
            exclude(i, "below-min-feerate");
            continue;
        }

        // (d) No witness without the coinbase's witness commitment.
        if (!params.allow_witness && tx.HasWitness()) { exclude(i, "witness-not-allowed"); continue; }

        // (e) IsFinalTx at h with the tip's median time past.
        if (!is_final_tx(tx, block.height, block.mtp)) { exclude(i, "non-final"); continue; }

        // (e2) The announce quorum, keyed by the pool copy's wtxid; no hook
        // refuses.
        uint256 wtxid = e.txid;
        if (tx.HasWitness()) {
            auto packed = pack(TX_WITH_WITNESS(tx));
            wtxid = Hash(packed.get_span());
        }
        if (!params.tx_eligible || !params.tx_eligible(wtxid)) {
            ++out.quorum_refused;
            exclude(i, "not-quorum");
            continue;
        }

        state[i] = State::Pending;
        cands.push_back(i);
    }

    // Feerate descending (exact: fee_a * vsize_b vs fee_b * vsize_a), txid ascending on a tie.
    auto better = [&](size_t a, size_t b) {
        const auto& ea = entries[a];
        const auto& eb = entries[b];
        const int c = cmp_mul_u64(ea.fee, (static_cast<uint64_t>(eb.weight) + 3) / 4,
                                  eb.fee, (static_cast<uint64_t>(ea.weight) + 3) / 4);
        if (c != 0)
            return c > 0;
        return ea.txid < eb.txid;
    };

    // Parent edges between candidates: `waiting[i]` counts the distinct
    // candidates i spends an output of; `children[p]` lists the candidates
    // spending an output of p.
    std::vector<size_t> waiting(n, 0);
    std::vector<std::vector<size_t>> children(n);
    for (size_t i : cands) {
        std::vector<size_t> ps;
        for (const auto& in : entries[i].tx.vin) {
            const auto p = pool_index.find(in.prevout.hash);
            if (p == pool_index.end() || p->second.entry == kStub)
                continue;
            if (in.prevout.index >= p->second.n_vout || state[p->second.entry] != State::Pending)
                continue;
            ps.push_back(p->second.entry);
        }
        std::sort(ps.begin(), ps.end());
        ps.erase(std::unique(ps.begin(), ps.end()), ps.end());
        for (size_t p : ps)
            children[p].push_back(i);
        waiting[i] = ps.size();
    }

    std::vector<size_t> chosen;                 // entry indices, block order
    std::vector<JobTx> jobs;                    // chosen's JobTx, block order
    std::set<OutKey> consumed;                  // outpoints spent by chosen txs
    uint64_t used_weight = 0, used_sigops = 0;

    enum class Verdict { Select, Exclude };
    struct Outcome {
        Verdict verdict = Verdict::Exclude;
        std::string reason;
        JobTx job;
    };

    // (f)-(j): the checks against the txs already chosen for the body. Every
    // candidate parent of i is decided before i is checked.
    auto evaluate = [&](size_t i) -> Outcome {
        ++out.evaluations;
        const MempoolEntry& e = entries[i];
        const MutableTransaction& tx = e.tx;
        Outcome r;
        auto fail = [&r](const char* reason) { r.verdict = Verdict::Exclude; r.reason = reason; return r; };

        // (f) Inputs: the view below h, or an output of an earlier body tx.
        std::vector<Coin> coins(tx.vin.size());
        for (size_t k = 0; k < tx.vin.size(); ++k) {
            const auto& prev = tx.vin[k].prevout;
            if (consumed.count({prev.hash, prev.index}))
                return fail("double-spend");
            const auto p = pool_index.find(prev.hash);
            if (p != pool_index.end()) {
                const PoolTx& parent = p->second;
                if (!parent.fee_known)
                    return fail("unpriced-parent");
                if (prev.index >= parent.n_vout)
                    return fail("input-missing");
                if (parent.entry == kStub || state[parent.entry] != State::Selected)
                    return fail("parent-not-selected");
                const auto& o = entries[parent.entry].tx.vout[prev.index];
                coins[k] = Coin(o.value, o.scriptPubKey, params.height, false);
                continue;
            }
            std::optional<Coin> c = lookup(Outpoint(prev.hash, prev.index));
            if (!c)
                return fail("input-missing");
            if (c->height >= params.height)
                return fail("coin-not-below-height");
            coins[k] = std::move(*c);
        }

        // (g) Coinbase maturity at h.
        for (const auto& c : coins)
            if (c.coinbase && static_cast<int64_t>(params.height) - static_cast<int64_t>(c.height)
                                  < dgb_coinbase_maturity(c.height))
                return fail("immature-coinbase");

        // Σin − Σout from the resolved coins equals the known fee.
        int64_t value_in = 0;
        for (const auto& c : coins) {
            if (!core::coin::money_range(c.value, lim))
                return fail("input-out-of-range");
            value_in += c.value;
            if (!core::coin::money_range(value_in, lim))
                return fail("input-out-of-range");
        }
        int64_t value_out = 0;
        for (const auto& o : tx.vout)
            value_out += o.value;
        if (value_in < value_out || static_cast<uint64_t>(value_in - value_out) != e.fee)
            return fail("fee-mismatch");

        // (h) BIP68 relative lock-times in block h, as digibyted v8.22.2
        // (cc529634) CalculateSequenceLocks / EvaluateSequenceLocks: a coin
        // created earlier in this body has nCoinTime = the tip's MTP, so its
        // time lock nMinTime = tipMTP + (v << 9) - 1 passes only for v = 0. A
        // time lock on a coin from the view is excluded ("bip68-time-unknown"):
        // the view carries no per-height MTP. TODO: when the view carries the
        // coin block's MTP, evaluate those locks too (fees left out today).
        if (has_sequence_locks(tx)) {
            const auto locks = calculate_sequence_locks(tx, [&](size_t k) -> std::optional<uint32_t> {
                return coins[k].height;
            }, block);
            if (!locks)
                return fail("bip68-time-unknown");
            if (!evaluate_sequence_locks(block, *locks))
                return fail("bip68-locked");
        }

        // (i) Exact sigop cost with the spent scripts.
        const auto cost = tx_sigop_cost(tx, DGB_SIGOP_RULES, [&](size_t k) -> const std::vector<unsigned char>* {
            return &coins[k].scriptPubKey.m_data;
        });
        if (!cost || *cost < 0)
            return fail("sigops-unknown");

        // The JobTx, as the GBT path builds it.
        try {
            auto packed = pack(TX_WITH_WITNESS(tx));
            const auto sp = packed.get_span();
            const auto* b = reinterpret_cast<const unsigned char*>(sp.data());
            r.job = make_job_tx(std::vector<unsigned char>(b, b + sp.size()), e.fee,
                                static_cast<uint64_t>(*cost));
        } catch (const std::exception&) {
            return fail("unserializable");
        }
        if (r.job.txid != e.txid)
            return fail("txid-mismatch");

        // (j) Weight and sigop room.
        if (used_weight + tx_weight(r.job) > params.room.weight)
            return fail("weight-room");
        if (used_sigops + r.job.sigops > params.room.sigops)
            return fail("sigop-room");

        r.verdict = Verdict::Select;
        return r;
    };

    // The ready set, best first (`better`). A candidate enters it once its
    // `waiting` count is 0 and leaves it once, chosen or excluded; deciding
    // it lowers each child's count. A child of an excluded candidate is
    // excluded unchecked ("parent-not-selected").
    auto worse = [&](size_t a, size_t b) { return better(b, a); };
    std::priority_queue<size_t, std::vector<size_t>, decltype(worse)> ready(worse);
    std::vector<char> parent_out(n, 0);   // a candidate parent was excluded
    auto decide = [&](size_t i, bool selected) {
        state[i] = selected ? State::Selected : State::Excluded;
        for (size_t c : children[i]) {
            if (!selected)
                parent_out[c] = 1;
            if (--waiting[c] == 0)
                ready.push(c);
        }
    };
    for (size_t i : cands)
        if (waiting[i] == 0)
            ready.push(i);
    while (!ready.empty()) {
        const size_t i = ready.top();
        ready.pop();
        if (parent_out[i]) {
            exclude(i, "parent-not-selected");
            decide(i, false);
            continue;
        }
        Outcome r = evaluate(i);
        if (r.verdict == Verdict::Exclude) {
            exclude(i, std::move(r.reason));
            decide(i, false);
            continue;
        }
        for (const auto& in : entries[i].tx.vin)
            consumed.insert({in.prevout.hash, in.prevout.index});
        used_weight += tx_weight(r.job);
        used_sigops += r.job.sigops;
        chosen.push_back(i);
        jobs.push_back(std::move(r.job));
        decide(i, true);
    }
    for (size_t i : cands) {
        if (state[i] == State::Pending) {
            state[i] = State::Excluded;
            exclude(i, "parent-not-selected");
        }
    }

    // Verify the chosen order: every input resolves (the view, or an earlier
    // body tx), no outpoint twice, parents before children.
    size_t good = chosen.size();
    {
        std::map<uint256, size_t> pos;   // txid -> body position
        std::set<OutKey> seen;
        for (size_t k = 0; k < chosen.size() && good == chosen.size(); ++k) {
            const MutableTransaction& tx = entries[chosen[k]].tx;
            for (const auto& in : tx.vin) {
                const auto& prev = in.prevout;
                if (!seen.insert({prev.hash, prev.index}).second) { good = k; break; }
                const auto p = pos.find(prev.hash);
                if (p != pos.end()) {
                    if (prev.index >= entries[chosen[p->second]].tx.vout.size()) { good = k; break; }
                    continue;
                }
                if (pool_index.count(prev.hash)) { good = k; break; }   // in-pool parent not earlier in the body
                if (!lookup(Outpoint(prev.hash, prev.index))) { good = k; break; }
            }
            if (good == chosen.size())
                pos.emplace(entries[chosen[k]].txid, k);
        }
    }
    for (size_t k = good; k < chosen.size(); ++k)
        exclude(chosen[k], "verify-cut");
    chosen.resize(good);
    jobs.resize(good);

    auto hex = std::make_shared<std::vector<std::string>>();
    hex->reserve(jobs.size());
    for (const auto& t : jobs) {
        out.total_fees += *t.fee;
        hex->push_back(HexStr(Span<const unsigned char>(t.data.data(), t.data.size())));
    }
    out.body.txs = std::move(jobs);
    out.body.hex = std::move(hex);
    return out;
}

} // namespace coin
} // namespace dgb
