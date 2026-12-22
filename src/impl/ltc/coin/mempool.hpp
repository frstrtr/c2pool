// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// LTC Mempool — Phase 2 + UTXO fee computation
///
/// In-memory transaction pool receiving transactions from P2P peers.
/// When a UTXOViewCache is available, computes per-transaction fees
/// (sum_inputs - sum_outputs) and maintains a feerate-sorted index
/// for optimal block template building.
///
/// Thread-safe via internal mutex.
///
/// Admission (Mempool::admit) keeps out every tx an embedded LTC template
/// can never carry. Embedded c2pool emits an empty-body mw::Block and a
/// one-in/one-out HogEx, so its blocks hold no pegin output, no pegout and no
/// kernel, and no block tx may carry an mw::Transaction (litecoind
/// mweb_node.cpp CheckBlock / ContextualCheckBlock / ValidateMWEBBlock):
///   - a tx with an MWEB part (peg-in, peg-out, MWEB-to-MWEB or mixed);
///   - a pegin output without its kernel (mweb_policy.cpp kernel-mismatch);
///   - empty vin or vout, unless MWEB-only (consensus/tx_check.cpp);
///   - a HogEx (valid only in a block; validation.cpp PreChecks);
///   - a tx not final in the next block (CheckFinalTx: IsFinalTx at the
///     tip's height + 1 and the tip's median time past), once the caller set
///     that block (set_lock_time_cutoff);
///   - on a chain that enforces BIP68 (Mempool::bip68_for), a tx whose
///     relative lock-times (nSequence) the next block does not satisfy
///     (CheckSequenceLocks: an input's coin at its height in the view, an
///     in-pool parent's at the next block's height).
/// Children of a refused tx need no rule: their input is in neither the UTXO
/// set nor the pool, so their fee stays unknown and they are never selected.
///
/// Inputs (Dogecoin/Litecoin Core AcceptToMemoryPool):
///   - an input the view holds that is a premature coinbase (or pegout)
///     spend, a value out of money range, or outputs above inputs: refused
///     (Reject::inputs_invalid, Core CheckTxInputs);
///   - with a set built from genesis (anchor 0, UTXOViewCache::sync_state),
///     an input in neither the set nor the pool makes the tx an orphan
///     (Reject::missing_inputs): it waits in a bounded orphan set (100 txs,
///     20 minutes: Core DEFAULT_MAX_ORPHAN_TRANSACTIONS, ORPHAN_TX_EXPIRE_TIME)
///     and is admitted when its parent is admitted or confirmed. A partial
///     (accrual) view cannot tell an unknown coin from a spent one: there the
///     tx is admitted fee-unknown as before.
/// Selection takes only priced txs, and nothing without a view.
///
/// Entries with an MWEB part (#2137, P3a). admit() refuses such a tx; the
/// pool holds one only through add_mweb_tx(), with the facts Litecoin Core's
/// code computed for exactly these bytes (mweb_pool_facts.hpp):
///   - its fee is set once: no pass here prices it, unprices it or queues a
///     script check for it;
///   - no other entry spends a coin it spends, ordinary or MWEB, and none has
///     one of its kernels or created outputs: the first one stays;
///   - it never leaves without its in-pool descendants, over ordinary and
///     MWEB links, unless a block mined it;
///   - its outputs are not spendable in the pool when it has a peg-out
///     (Litecoin Core v0.21.5.8 txmempool.cpp:1172: the coin has the peg-out
///     flag at MEMPOOL_HEIGHT);
///   - no template takes it, or a child of it;
///   - remove_for_block() leaves it and its descendants to
///     remove_for_mweb_block(), which needs the ids in the block's MWEB part.

#include "block.hpp"
#include "mweb_pool_facts.hpp"
#include "transaction.hpp"

#include <core/uint256.hpp>
#include <core/pack.hpp>
#include <core/hash.hpp>
#include <core/log.hpp>
#include <core/coin/check_transaction.hpp>
#include <core/coin/script_verify.hpp>
#include <core/coin/sigop_cost.hpp>
#include <core/coin/tx_announce_quorum.hpp>
#include <core/coin/utxo_view_cache.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <span>
#include <thread>
#include <deque>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <vector>
#include <ctime>
#include <cstdint>
#include <optional>
#include <random>

namespace ltc {
namespace coin {

// ─── MempoolEntry ────────────────────────────────────────────────────────────

struct MempoolEntry {
    MutableTransaction tx;
    uint256  txid;
    uint256  wtxid;             // the stored copy's, witness included (relay eligibility)
    uint32_t base_size{0};      // legacy serialized bytes (no witness)
    uint32_t witness_size{0};   // extra bytes for witness data
    uint32_t weight{0};         // base_size*4 + witness_size  (BIP 141)
    uint64_t fee{0};            // satoshi (computed from UTXO when available)
    bool     fee_known{false};  // true when fee was computed from UTXO lookups
    time_t   time_added{0};
    int64_t  sigop_cost{-1};    // GetTransactionSigOpCost under the pool's rules (-1: not known yet)
    bool     dup_inputs{false}; // an outpoint spent twice within it (set at insertion)
    bool     scripts_ok{false};  // its scripts passed under verified_flags (set_script_flags)
    uint32_t verified_flags{0};  // the script flags they passed under
    uint64_t generation{0};      // the pool's insertion count when it entered (a script result names it)
    bool     check_queued{false}; // a script check for it waits or runs
    std::string from_peer;        // its sender at admission (empty: none); a check queued later names it
    bool     unanchored{false};   // in the unanchored class: admitted fee-unknown with a view, or an in-pool parent is in it
    std::shared_ptr<const MwebPart> mweb;  // the MWEB part's facts (add_mweb_tx); null for every other tx

    /// What the pool's byte totals count: base + witness, and what it holds
    /// for an MWEB part.
    size_t pool_bytes() const { return size_t{base_size} + witness_size + (mweb ? mweb->held_bytes : 0); }
    /// The key of its relay record (compute_tx_key).
    const uint256& relay_key() const { return mweb ? mweb->key : wtxid; }

    double feerate() const {
        if (mweb)
            return static_cast<double>(mweb->facts.fee_per_kb) / 1000;
        uint32_t vsize = (weight + 3) / 4;  // ceil(weight/4)
        return (fee_known && vsize > 0) ? static_cast<double>(fee) / vsize : 0.0;
    }
};

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Compute the txid as litecoind does (CTransaction::ComputeHash): an
/// MWEB-only tx is identified by its first kernel id; any other tx by the
/// SHA256d of its serialization without witness and MWEB data.
inline uint256 compute_txid(const MutableTransaction& tx) {
    if (tx.IsMWEBOnly()) {
        auto mw = mweb_wire::summarize_mw_transaction(tx.mweb_tx_raw);
        if (mw && !mw->kernels.empty())
            return mw->kernels.front().kernel_id;
    }
    auto packed = pack(TX_NO_WITNESS(tx));
    return Hash(packed.get_span());
}

/// Compute the wtxid as litecoind does (CTransaction::ComputeWitnessHash):
/// the txid when there is no witness, else the SHA256d of the serialization
/// with witness and without MWEB data.
inline uint256 compute_wtxid(const MutableTransaction& tx) {
    if (!tx.HasWitness())
        return compute_txid(tx);
    auto packed = pack(TX_WTXID(tx));
    return Hash(packed.get_span());
}

/// The key of one tx's bytes as a peer sent them: its wtxid, or with an MWEB
/// part the SHA256d of all its bytes. Neither the txid nor the wtxid commits
/// to the MWEB part, so a copy with another one has both of them.
inline uint256 compute_tx_key(const MutableTransaction& tx) {
    if (!tx.HasMWEBTx())
        return compute_wtxid(tx);
    auto packed = pack(TX_WITH_WITNESS(tx));
    return Hash(packed.get_span());
}

/// Compute BIP 141 weight: base_size*4 + witness_size.
/// base_size = legacy serialized bytes; full_size = with-witness bytes; both
/// without MWEB data (litecoind GetTransactionWeight).
inline void compute_tx_weight(const MutableTransaction& tx,
                               uint32_t& base_size,
                               uint32_t& witness_size,
                               uint32_t& weight)
{
    auto legacy = pack(TX_NO_WITNESS(tx));
    auto full   = pack(TX_WTXID(tx));
    base_size    = static_cast<uint32_t>(legacy.size());
    uint32_t full_sz = static_cast<uint32_t>(full.size());
    witness_size = full_sz > base_size ? full_sz - base_size : 0;
    weight = base_size * 4 + witness_size;
}

/// The block a tx must be final in: its height and the lock-time cutoff, the
/// median time past of its parent (litecoind uses MTP for both relay,
/// CheckFinalTx with STANDARD_LOCKTIME_VERIFY_FLAGS, and its own templates,
/// BlockAssembler's nLockTimeCutoff; BIP113).
struct LockTimeCutoff {
    uint32_t height{0};  // the block's height (tip + 1)
    int64_t  mtp{0};     // the median time past of its parent (the tip)
    /// The median time past of the block at a height below the parent's on
    /// this block's chain, or a value no lower than it; nullopt: unknown.
    /// Time-based relative lock-times (BIP68) need it; without it they are
    /// not satisfied.
    std::function<std::optional<int64_t>(uint32_t)> mtp_at;

    /// litecoind CalculateSequenceLocks' coin time: the median time past of
    /// the block before the one holding a coin at `coin_height`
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

/// litecoind IsFinalTx (consensus/tx_verify.cpp): a tx with nLockTime 0 is
/// final; one whose nLockTime (a height below LOCKTIME_THRESHOLD, else a
/// time) is below the block's height / cutoff time is final; otherwise it is
/// final only when every input's nSequence is SEQUENCE_FINAL. litecoind also
/// refuses an MWEB part whose kernel lock height is above the block's: not
/// checked here, since admission refuses every tx with an MWEB part first and
/// no block tx may carry one.
inline bool is_final_tx(const MutableTransaction& tx, uint32_t block_height, int64_t block_time)
{
    constexpr int64_t  LOCKTIME_THRESHOLD = 500000000;   // script.h (Tue Nov  5 00:53:20 1985 UTC)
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

/// GetTransactionSigOpCost (Litecoin Core 0.21.4 / Dogecoin Core 1.14.9
/// consensus/tx_verify.cpp) of `tx` under `rules`: the legacy sigops of every
/// scriptSig and scriptPubKey (GetLegacySigOpCount) x scale; for a non-coinbase
/// tx also the P2SH sigops (GetP2SHSigOpCount) x scale and the witness sigops
/// (CountWitnessSigOps), as `rules` enables them. `prevout_spk(i)` is the
/// scriptPubKey of input i's coin (nullptr: unknown, and so is the cost). A
/// block tx carries no MWEB data, so litecoind's extra count of an MWEB part's
/// peg-out scripts never applies.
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

/// BIP68 relative lock-times (litecoind consensus/tx_verify.cpp
/// CalculateSequenceLocks / EvaluateSequenceLocks, primitives/transaction.h).
/// For a tx of version >= 2 (compared unsigned) each input whose nSequence
/// has the disable flag (bit 31) clear locks the tx until its coin is
/// `value` (the low 16 bits) blocks old, or with the type flag (bit 22)
/// value x 512 seconds past the median time past of the block before the
/// coin's block.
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

// ─── PrefetchedCoins ─────────────────────────────────────────────────────────

/// The view's answers for a set of outpoints (a coin, or absent), looked up
/// without the pool's lock and read back under it: the pool's helpers take
/// it in place of the live view, so no view call runs under the pool lock.
/// An outpoint it was not given reads as absent and sets missed(); the
/// caller then leaves the entry it was deciding about undecided.
class PrefetchedCoins {
public:
    void put(const core::coin::Outpoint& op, std::optional<core::coin::Coin> coin) {
        m_coins.emplace(op, std::move(coin));
    }
    /// The answer held for `op`: true (a coin), false (absent), nullopt (not looked up).
    std::optional<bool> present(const core::coin::Outpoint& op) const {
        auto it = m_coins.find(op);
        if (it == m_coins.end())
            return std::nullopt;
        return it->second.has_value();
    }
    bool get_coin(const core::coin::Outpoint& op, core::coin::Coin& coin) const {
        auto it = m_coins.find(op);
        if (it == m_coins.end()) {
            m_missed = true;
            return false;
        }
        if (!it->second)
            return false;
        coin = *it->second;
        return true;
    }
    bool missed() const { return m_missed; }
    void reset_missed() const { m_missed = false; }
    size_t size() const { return m_coins.size(); }
    void clear() {
        m_coins.clear();
        m_missed = false;
    }

private:
    std::unordered_map<core::coin::Outpoint, std::optional<core::coin::Coin>, core::coin::OutpointHasher> m_coins;
    mutable bool m_missed{false};
};

// ─── Mempool ─────────────────────────────────────────────────────────────────

class Mempool {
public:
    /// Maximum total bytes (legacy serialized) in the pool.
    static constexpr size_t DEFAULT_MAX_BYTES = 300ULL * 1024 * 1024;  // 300 MB

    /// Transaction expiry window.
    static constexpr time_t DEFAULT_EXPIRY_SECS = 14 * 24 * 3600;  // 14 days

    /// Maximum entries in the pool: the value the BTC pool takes
    /// (core::coin::TxAnnounceQuorum::max_entries, tx_announce_quorum.hpp:55).
    /// Litecoin Core and Dogecoin Core bound their pools by bytes only.
    static constexpr size_t DEFAULT_MAX_TXS = 200'000;

    /// The block sigop rules of the chain these limits are: DOGE (no
    /// segwit, 20,000 sigops) for DOGE_LIMITS, else Litecoin's.
    static core::coin::sigops::SigopRules sigop_rules_for(const core::coin::ChainLimits& l) {
        const auto& d = core::coin::DOGE_LIMITS;
        if (l.max_money == d.max_money && l.coinbase_maturity == d.coinbase_maturity
            && l.pegout_maturity == d.pegout_maturity)
            return core::coin::sigops::DOGE_SIGOP_RULES;
        return core::coin::sigops::LTC_SIGOP_RULES;
    }

    /// Whether these limits are Dogecoin's (DOGE_LIMITS); any other are
    /// Litecoin's.
    static bool is_dogecoin(const core::coin::ChainLimits& l) {
        const auto& d = core::coin::DOGE_LIMITS;
        return l.max_money == d.max_money && l.coinbase_maturity == d.coinbase_maturity
            && l.pegout_maturity == d.pegout_maturity;
    }

    /// Whether the chain these limits are enforces BIP68. Litecoin: yes
    /// (CSV active since 1,201,536 on mainnet, 6,048 on testnet; litecoind's
    /// mempool applies it at every height, STANDARD_LOCKTIME_VERIFY_FLAGS).
    /// Dogecoin: no (its CSV deployment failed: BIP9 bit 0, May 2016 to May
    /// 2017, status "failed" since 1,703,520; the condition needs block
    /// versions with top bits 001, and Dogecoin Core mines version 4 with
    /// the AuxPoW chain id).
    static bool bip68_for(const core::coin::ChainLimits& l) {
        return !is_dogecoin(l);
    }

    /// Whether the chain these limits are accepts witness data in a block.
    /// Litecoin: yes. Dogecoin: no (no segwit; ContextualCheckBlock:
    /// unexpected-witness).
    static bool witness_for(const core::coin::ChainLimits& l) {
        return !is_dogecoin(l);
    }

    explicit Mempool(core::coin::ChainLimits limits = core::coin::LTC_LIMITS,
                     size_t max_bytes  = DEFAULT_MAX_BYTES,
                     time_t expiry_sec = DEFAULT_EXPIRY_SECS,
                     std::optional<core::coin::sigops::SigopRules> sigop_rules = std::nullopt)
        : m_limits(limits)
        , m_sigop_rules(sigop_rules.value_or(sigop_rules_for(limits)))
        , m_bip68(bip68_for(limits))
        , m_witness(witness_for(limits))
        , m_max_bytes(max_bytes)
        , m_expiry_sec(expiry_sec)
    {}

    /// The block sigop rules the selection keeps to.
    const core::coin::sigops::SigopRules& sigop_rules() const { return m_sigop_rules; }

    /// Whether admission and the selection check BIP68 (bip68_for).
    bool bip68() const { return m_bip68; }

    /// Update the current chain tip height (for coinbase maturity checks).
    /// Call after each block connection.
    /// A height of 0 is ignored: it never means the tip, and a tip of 0
    /// turns the maturity checks off (a body the caller could not place must
    /// not make every coinbase spendable).
    void set_tip_height(uint32_t h) {
        if (h != 0)
            m_tip_height = h;
    }
    uint32_t tip_height() const { return m_tip_height; }
    void set_utxo(core::coin::UTXOViewCache* u) { m_utxo.store(u); }

    /// The block-path passes (revalidate_inputs, recompute_unknown_fees,
    /// retry_orphans) look their coins up without the pool lock: T0 read the
    /// view's generation(), T1 copy the work under the lock, T2 look up,
    /// read generation() again, T3 decide under the lock. A test hook runs
    /// at these points, never under the pool lock (nullptr: none, the
    /// production case: one atomic load per point): after T0, before T1;
    /// after T1, before the first lookup; after the first lookup; after
    /// the stamps matched, before T3. The caller keeps the function alive
    /// until it removes the hook.
    enum class LookupPass { Revalidate, Recompute, RetryOrphans };
    enum class LookupPoint { BeforeSnapshot, BeforeLookups, AfterFirstLookup, BeforeDecide };
    using LookupHook = std::function<void(LookupPass, LookupPoint)>;
    void set_lookup_hook_for_test(const LookupHook* hook) { m_lookup_hook.store(hook, std::memory_order_release); }

    /// Passes left to the next one: the view changed during their lookups,
    /// and again during the one re-run.
    uint64_t lookups_view_moved() const { return m_stats.lookups_view_moved.load(std::memory_order_relaxed); }

    /// The next block relayed txs must be final in (litecoind CheckFinalTx:
    /// the header tip's height + 1 and the tip's median time past) and whose
    /// relative lock-times they must satisfy (CheckSequenceLocks; `mtp_at`
    /// as LockTimeCutoff::mtp_at). Set on every tip change; until it is set
    /// (height 0) admission checks neither.
    void set_lock_time_cutoff(uint32_t next_height, int64_t median_time_past,
                              std::function<std::optional<int64_t>(uint32_t)> mtp_at = {}) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_lock_time_cutoff = LockTimeCutoff{next_height, median_time_past, std::move(mtp_at)};
    }
    LockTimeCutoff lock_time_cutoff() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_lock_time_cutoff;
    }

    // ─── Script checks ───────────────────────────────────────────────────

    /// The consensus script flags of the block at a height (ltc_script_flags
    /// / doge_script_flags with the network's heights).
    using ScriptFlagsFn = std::function<uint32_t(uint32_t height)>;
    /// The script check: core::coin::verify_tx_scripts.
    using ScriptVerifyFn = std::function<core::coin::ScriptVerdict(
        std::span<const uint8_t>, const std::vector<core::coin::SpentOutput>&, uint32_t)>;
    /// Drops a peer whose tx fails under the mandatory flags (called on the
    /// pool's worker thread).
    using DropPeerFn = std::function<void(const std::string& peer)>;

    /// Templates take no tx from this pool until set_script_flags: every
    /// selection is empty (template_scripts_unset). One WARNING line while
    /// the pool holds no tx (no feed yet), one ERROR line once it holds some.
    void require_script_flags() { m_require_script_flags.store(true); }

    /// Script checks on. A tx admitted with every input known is checked on
    /// the pool's own worker thread, against the coins it spends (the view's,
    /// or an in-pool parent's outputs) under `flags(h)` for h the block being
    /// built, with `verify`. Until its scripts pass under the flags of the
    /// block a selection builds, the selection leaves it out. Set once,
    /// before txs arrive.
    void set_script_flags(ScriptFlagsFn flags, ScriptVerifyFn verify) {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_script_flags = std::move(flags);
            m_script_verify = std::move(verify);
        }
        start_script_worker();
    }
    bool script_checks_on() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return static_cast<bool>(m_script_flags);
    }
    void set_on_drop_peer(DropPeerFn fn) {
        std::lock_guard<std::mutex> lock(m_job_mu);
        m_on_drop_peer = std::move(fn);
    }

    /// The tip the next block builds on. A new one forgets every wtxid
    /// refused so far (Core resets recentRejects on a tip change).
    void set_tip_hash(const uint256& tip) {
        std::lock_guard<std::mutex> lock(m_recent_mu);
        if (tip == m_recent_tip)
            return;
        m_recent_tip = tip;
        m_recent_rejects.clear();
        m_recent_order.clear();
    }
    bool recently_refused(const uint256& wtxid) const {
        std::lock_guard<std::mutex> lock(m_recent_mu);
        return m_recent_rejects.count(wtxid) != 0;
    }

    /// Blocks until no script check waits or runs.
    void wait_scripts_idle() const {
        std::unique_lock<std::mutex> lock(m_job_mu);
        m_idle_cv.wait(lock, [this] { return (m_jobs.empty() && !m_job_running) || m_worker_stop.load(); });
    }

    /// Stops the worker: no check starts, those waiting are dropped (their
    /// txs stay unverified), the one running finishes and its result is not
    /// applied. Idempotent; the destructor calls it first.
    void stop_script_worker() {
        request_stop_script_worker();
        if (m_worker.joinable() && m_worker.get_id() != std::this_thread::get_id())
            m_worker.join();
    }
    /// The first half of stop_script_worker(): returns at once.
    void request_stop_script_worker() {
        {
            std::lock_guard<std::mutex> lock(m_job_mu);
            m_worker_stop.store(true);
            m_jobs.clear();
            m_jobs_per_peer.clear();
            m_job_bytes = 0;
            note_job_room_locked();
        }
        m_job_cv.notify_all();
        m_idle_cv.notify_all();
    }
    /// stop_script_worker() with a limit: false when the check that runs is not
    /// done by `until`. The worker still runs then, and only the end of the
    /// process ends it: the destructor would wait for it. A worker that runs no
    /// check starts none after the request, so it is joined whatever `until` is.
    bool stop_script_worker_until(std::chrono::steady_clock::time_point until) {
        request_stop_script_worker();
        if (!m_worker.joinable() || m_worker.get_id() == std::this_thread::get_id())
            return true;
        {
            std::unique_lock<std::mutex> lock(m_job_mu);
            if (!m_idle_cv.wait_until(lock, until, [this] { return !m_job_running; }))
                return false;
        }
        m_worker.join();
        return true;
    }
    std::thread::id script_worker_id() const { return m_worker_id.load(); }
    bool script_worker_stopping() const { return m_worker_stop.load(); }
    /// The check queue's bounds (MAX_SCRIPT_JOBS, MAX_SCRIPT_JOBS_PER_PEER,
    /// MAX_SCRIPT_JOB_BYTES, MAX_SCRIPT_JOB_BYTES_PER_PEER by default; tests
    /// set smaller ones).
    void set_script_job_limits(size_t total, size_t per_peer, size_t bytes,
                               size_t per_peer_bytes = std::numeric_limits<size_t>::max()) {
        std::lock_guard<std::mutex> lock(m_job_mu);
        m_max_jobs = total;
        m_max_jobs_per_peer = per_peer;
        m_max_job_bytes = bytes;
        m_max_job_bytes_per_peer = per_peer_bytes;
        note_job_room_locked();
    }

    ~Mempool() { stop_script_worker(); }

    /// Counts every time an entry became priced (admitted priced, a child or
    /// an orphan priced by its parent, a fee recomputed after a block, a fee
    /// set): a caller compares it before and after admit() to learn whether
    /// the selectable set grew (the transaction-triggered template refresh).
    uint64_t priced_changes() const { return m_priced_seq.load(std::memory_order_relaxed); }

    // Disable copy
    Mempool(const Mempool&) = delete;

    /// Relay eligibility (core::coin::TxAnnounceQuorum). When on, a relayed
    /// tx joins a template only once its senders qualify: the protected
    /// peer (the node's own daemon of this chain, set while its slot is
    /// handshaked) sent it, or peers in 2 distinct network groups did. Keyed
    /// by wtxid: what qualifies is the stored copy, witness included; a copy
    /// with other witness data under the same txid does not. Its in-pool
    /// descendants wait with it. Admission is unchanged. Off by default (a
    /// pool fed directly, as in tests, has no senders). A backlog of
    /// ineligible txs is not selected, so an UNDERFILL warning can fire
    /// while the pool holds them.
    void enable_relay_quorum(bool on) { m_relay_quorum_on.store(on); }
    bool relay_quorum_enabled() const { return m_relay_quorum_on.load(); }
    /// A peer (PeerEndpoint::to_string()) sent the tx whose wtxid this is.
    /// The record is marked pooled when the pool holds that copy.
    void note_relay(const uint256& wtxid, const std::string& peer_key) {
        m_relay_quorum.note(wtxid, peer_key);
        bool pooled = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            pooled = m_pool_wtxids.count(wtxid) > 0;
        }
        if (pooled)
            m_relay_quorum.set_pooled(wtxid, true);
    }
    /// The protected peer (the live local daemon's key, nullopt: none). Its
    /// script checks are bounded by the queue's totals only, not per sender.
    void set_relay_protected(std::optional<std::string> peer_key) {
        {
            std::lock_guard<std::mutex> lock(m_job_mu);
            m_daemon_key = peer_key.value_or(std::string());
        }
        m_relay_quorum.set_protected(std::move(peer_key));
    }
    const core::coin::TxAnnounceQuorum& relay_quorum() const { return m_relay_quorum; }
    Mempool& operator=(const Mempool&) = delete;

    // ─── Admission ───────────────────────────────────────────────────────

    /// Why admit() refused a transaction.
    struct Reject {
        enum Code {
            mweb_only,               // MWEB-to-MWEB (no canonical data, no peg kernel)
            mweb_pegin,              // a PEGIN kernel or a pegin output
            mweb_pegout,             // a PEGOUT kernel
            mweb_mixed,              // canonical data and an MWEB part, no peg
            pegin_output_no_kernel,  // a pegin output (OP_9 PUSH32) without an MWEB part
            vin_empty,
            vout_empty,
            hogex,                   // a HogEx outside a block
            malformed,               // an MWEB part that does not walk
            duplicate,               // already in the pool
            inputs_invalid,          // premature coinbase/pegout spend, money range, outputs above inputs
            missing_inputs,          // an input in neither the set nor the pool: parked as an orphan
            non_final,               // not final in the next block (CheckFinalTx)
            hogaddr_spend,           // spends a HogAddr (a HogEx output 0), which only the next HogEx spends
            non_bip68_final,         // its relative lock-times are not satisfied in the next block (CheckSequenceLocks)
            unexpected_witness,      // witness data on a chain without segwit (Dogecoin; ContextualCheckBlock: unexpected-witness)
            // Core CheckTransaction (check_transaction) and the mempool
            // coinbase rule; vin_empty and vout_empty above are its first two.
            oversize,                // bad-txns-oversize: its size without witness above MAX_TX_BASE_SIZE
            vout_negative,           // bad-txns-vout-negative
            vout_toolarge,           // bad-txns-vout-toolarge: an output above MAX_MONEY
            txouttotal_toolarge,     // bad-txns-txouttotal-toolarge: the outputs' sum above MAX_MONEY
            inputs_duplicate,        // bad-txns-inputs-duplicate: an outpoint spent twice within the tx
            cb_length,               // bad-cb-length
            prevout_null,            // bad-txns-prevout-null
            coinbase,                // a coinbase, never a mempool tx
            // Core relay policy bounds (policy/policy.h) and the script
            // checks (set_script_flags).
            tx_size,                 // tx-size: weight above MAX_STANDARD_TX_WEIGHT (Dogecoin: at it or above)
            too_many_sigops,         // bad-txns-too-many-sigops: sigop cost above MAX_STANDARD_TX_SIGOPS_COST
            recent_reject,           // its wtxid was refused since the tip last changed (Core recentRejects)
            verify_backlog,          // a bound of the script check queue is reached (MAX_SCRIPT_JOBS, MAX_SCRIPT_JOB_BYTES; its sender's MAX_SCRIPT_JOBS_PER_PEER, MAX_SCRIPT_JOB_BYTES_PER_PEER)
            mandatory_script_verify_flag_failed,      // its scripts fail under the mandatory flags (P2SH): its sender is dropped
            non_mandatory_script_verify_flag_failed,  // its scripts pass under P2SH alone, fail under the block's flags
            mempool_full,            // mempool full: making room for it took an in-pool parent of it (its count, size or class cap), or a tx with an MWEB part pays no more than what would leave for it
            // Txs with an MWEB part and what meets them in the pool.
            mempool_conflict,        // txn-mempool-conflict: a coin of it is spent by an entry, and one of the two has an MWEB part
            too_long_mempool_chain,  // too-long-mempool-chain: a tx with an MWEB part past Core's ancestor and descendant limits
            mweb_kernel_in_mempool,  // an entry has one of its kernels
            mweb_output_in_mempool,  // an entry creates one of its MWEB outputs
            count
        };
        Code     code{malformed};
        uint256  txid;               // litecoind's txid (an MWEB-only tx: its kernel id)
        uint256  kernel_id;          // first kernel of the MWEB part (raw bytes), if any
        int64_t  mweb_fee{0};        // kernel fees of the MWEB part
        size_t   n_pegins{0};
    };

    /// The bound on a tx's size without witness (or MWEB) data: Litecoin
    /// Core MAX_BLOCK_WEIGHT / 4 (4,000,000 / 4), Dogecoin Core 1.14
    /// MAX_BLOCK_BASE_SIZE: 1,000,000 bytes on both.
    static constexpr uint64_t MAX_TX_BASE_SIZE = 1'000'000;

    /// Core relay policy bounds, the same values on both chains. Weight
    /// MAX_STANDARD_TX_WEIGHT: Litecoin Core 0.21.4 policy/policy.h:24, a tx
    /// above it is refused (policy.cpp:89); Dogecoin Core 1.14.9
    /// policy/policy.h:34, a tx at it or above (policy.cpp:72). Sigop cost
    /// MAX_STANDARD_TX_SIGOPS_COST = MAX_BLOCK_SIGOPS_COST / 5 = 80,000 / 5
    /// (0.21.4 policy/policy.h:30, consensus/consensus.h:20, validation.cpp:748;
    /// 1.14.9 policy/policy.h:38, consensus/consensus.h:19,
    /// validation.cpp:784), counted under STANDARD_SCRIPT_VERIFY_FLAGS: P2SH
    /// and witness sigops, legacy and P2SH ones at scale 4.
    static constexpr uint32_t MAX_STANDARD_TX_WEIGHT = 400'000;
    static constexpr int64_t  MAX_STANDARD_TX_SIGOPS_COST = 80'000 / 5;
    static constexpr core::coin::sigops::SigopRules STANDARD_SIGOP_RULES{true, true, 4, 80'000};

    /// Whether a tx of `weight` is refused as tx-size on this pool's chain.
    bool tx_size_refused(uint32_t weight) const {
        return is_dogecoin(m_limits) ? weight >= MAX_STANDARD_TX_WEIGHT : weight > MAX_STANDARD_TX_WEIGHT;
    }

    /// Script checks waiting for the worker (verify_backlog past a bound): at
    /// most MAX_SCRIPT_JOBS (5,000) and MAX_SCRIPT_JOB_BYTES (32 MiB) in all;
    /// from one sender at most MAX_SCRIPT_JOBS_PER_PEER (1,000) and
    /// MAX_SCRIPT_JOB_BYTES_PER_PEER (8 MiB). Bytes are the tx's vsize: its
    /// weight / 4, rounded up. The protected peer (the live local daemon,
    /// set_relay_protected) and checks with no sender are bounded by the
    /// totals only.
    static constexpr size_t MAX_SCRIPT_JOBS = 5'000;
    static constexpr size_t MAX_SCRIPT_JOBS_PER_PEER = 1'000;
    static constexpr size_t MAX_SCRIPT_JOB_BYTES = 32ULL * 1024 * 1024;
    static constexpr size_t MAX_SCRIPT_JOB_BYTES_PER_PEER = 8ULL * 1024 * 1024;
    /// Wtxids refused since the tip last changed, at most (Core keeps 120,000
    /// in a rolling filter); the oldest is forgotten first.
    static constexpr size_t MAX_RECENT_REJECTS = 50'000;
    /// Mandatory script flags (Litecoin Core 0.21.4 script/standard.h:121,
    /// Dogecoin Core 1.14.9 script/standard.h:43: SCRIPT_VERIFY_P2SH).
    static constexpr uint32_t MANDATORY_SCRIPT_FLAGS = core::coin::script_flags::P2SH;

    /// The Reject code of a core::coin::check_transaction reason.
    static Reject::Code check_transaction_code(const std::string& why) {
        if (why == "bad-txns-vin-empty")           return Reject::vin_empty;
        if (why == "bad-txns-vout-empty")          return Reject::vout_empty;
        if (why == "bad-txns-oversize")            return Reject::oversize;
        if (why == "bad-txns-vout-negative")       return Reject::vout_negative;
        if (why == "bad-txns-vout-toolarge")       return Reject::vout_toolarge;
        if (why == "bad-txns-txouttotal-toolarge") return Reject::txouttotal_toolarge;
        if (why == "bad-txns-inputs-duplicate")    return Reject::inputs_duplicate;
        if (why == "bad-cb-length")                return Reject::cb_length;
        if (why == "bad-txns-prevout-null")        return Reject::prevout_null;
        if (why == "coinbase")                     return Reject::coinbase;
        return Reject::malformed;
    }

    static const char* reject_code_name(Reject::Code c) {
        switch (c) {
            case Reject::mweb_only:              return "mweb_only";
            case Reject::mweb_pegin:             return "mweb_pegin";
            case Reject::mweb_pegout:            return "mweb_pegout";
            case Reject::mweb_mixed:             return "mweb_mixed";
            case Reject::pegin_output_no_kernel: return "pegin_output_no_kernel";
            case Reject::vin_empty:              return "vin_empty";
            case Reject::vout_empty:             return "vout_empty";
            case Reject::hogex:                  return "hogex";
            case Reject::malformed:              return "malformed";
            case Reject::duplicate:              return "duplicate";
            case Reject::inputs_invalid:         return "inputs_invalid";
            case Reject::missing_inputs:         return "missing_inputs";
            case Reject::non_final:              return "non_final";
            case Reject::hogaddr_spend:          return "hogaddr_spend";
            case Reject::unexpected_witness:     return "unexpected_witness";
            case Reject::oversize:               return "oversize";
            case Reject::vout_negative:          return "vout_negative";
            case Reject::vout_toolarge:          return "vout_toolarge";
            case Reject::txouttotal_toolarge:    return "txouttotal_toolarge";
            case Reject::inputs_duplicate:       return "inputs_duplicate";
            case Reject::cb_length:              return "cb_length";
            case Reject::prevout_null:           return "prevout_null";
            case Reject::coinbase:               return "coinbase";
            case Reject::non_bip68_final:        return "non_bip68_final";
            case Reject::tx_size:                return "tx_size";
            case Reject::too_many_sigops:        return "too_many_sigops";
            case Reject::recent_reject:          return "recent_reject";
            case Reject::verify_backlog:         return "verify_backlog";
            case Reject::mandatory_script_verify_flag_failed:     return "mandatory_script_verify_flag_failed";
            case Reject::non_mandatory_script_verify_flag_failed: return "non_mandatory_script_verify_flag_failed";
            case Reject::mempool_full:           return "mempool_full";
            case Reject::mempool_conflict:       return "mempool_conflict";
            case Reject::too_long_mempool_chain: return "too_long_mempool_chain";
            case Reject::mweb_kernel_in_mempool: return "mweb_kernel_in_mempool";
            case Reject::mweb_output_in_mempool: return "mweb_output_in_mempool";
            case Reject::count:                  break;
        }
        return "unknown";
    }

    /// Admission counters (lock-free reads for the stats endpoint).
    struct RejectStats {
        std::atomic<uint64_t> by_code[Reject::count] = {};
        std::atomic<uint64_t> admitted{0};
        std::atomic<uint64_t> mweb_txs_seen{0};         // deliveries of txs with an MWEB part
        std::atomic<uint64_t> mweb_fee_skipped_sat{0};  // their kernel fees
        // The same, once per MWEB tx: a refused tx is fetched again from
        // every peer that announces it, so the delivery counts above repeat
        // it. Keyed by its first kernel id over the last
        // MWEB_SEEN_DISTINCT_KEPT distinct txs (DESIGN 9.3: class C per block).
        std::atomic<uint64_t> mweb_txs_seen_distinct{0};
        std::atomic<uint64_t> mweb_fee_skipped_distinct_sat{0};
        std::atomic<uint64_t> pegins_seen{0};           // peg-in kernels among them
        std::atomic<uint64_t> pegouts_seen{0};          // peg-out coins among them
        std::atomic<uint64_t> template_tx_dropped{0};   // admitted txs a template still refused
        std::atomic<uint64_t> template_sigop_skipped{0}; // selections that left a tx out: its sigop cost would pass the block limit
        std::atomic<int64_t>  template_sigop_cost{0};    // the last selection's block sigop cost (the seed's included)
        std::atomic<uint64_t> template_bip68_skipped{0}; // selections that left a tx out: its relative lock-times are not satisfied in the template's block
        std::atomic<uint64_t> orphans_promoted{0};      // orphans admitted once their parent was
        std::atomic<uint64_t> orphans_dropped{0};       // orphans expired, evicted or too large
        std::atomic<uint64_t> admitted_unpriced{0};     // admitted with a view but fee unknown (an input the partial view lacks)
        std::atomic<uint64_t> relay_ineligible_skipped{0}; // selections that left a tx out: its announcers do not qualify yet (enable_relay_quorum)
        std::atomic<uint64_t> scripts_verified{0};       // txs whose scripts passed (set_script_flags)
        std::atomic<uint64_t> script_verify_us_total{0}; // time the worker spent checking scripts
        std::atomic<uint64_t> script_verify_us_max{0};   // the longest check of one tx
        std::atomic<uint64_t> script_results_stale{0};   // results for a tx no longer in the pool as checked
        std::atomic<uint64_t> script_peers_dropped{0};   // senders dropped for a mandatory failure
        std::atomic<uint64_t> template_unverified_left_out{0}; // txs selections left out: scripts not passed under the block's flags
        std::atomic<uint64_t> template_scripts_unset{0}; // selections that took no tx: script checks required, not set
        // The last selection's priced txs no block on this view can carry yet
        // (SelectionLeftOut): txs, wire bytes, fees.
        std::atomic<uint64_t> left_parent_txs{0}, left_parent_bytes{0}, left_parent_fee{0};
        std::atomic<uint64_t> left_coin_txs{0}, left_coin_bytes{0}, left_coin_fee{0};
        std::atomic<uint64_t> left_relay_txs{0}, left_relay_bytes{0}, left_relay_fee{0};
        std::atomic<uint64_t> left_script_txs{0}, left_script_bytes{0}, left_script_fee{0};
        std::atomic<bool>     left_scanned{false}, left_capped{false};
        std::atomic<uint64_t> left_coin_lookups{0};
        // Entries the memory bounds removed, descendants included.
        std::atomic<uint64_t> unanchored_expired{0};  // the class's 20-min expiry
        std::atomic<uint64_t> unanchored_evicted{0};  // the class's entry cap
        std::atomic<uint64_t> count_cap_evicted{0};   // the pool's entry cap (set_max_txs)
        std::atomic<uint64_t> total_cap_evicted{0};   // the pool's size cap (base + witness bytes)
        std::atomic<uint64_t> lookups_view_moved{0};  // block-path passes deferred: the view moved during their lookups twice
    };

    /// Orphan set bounds (Dogecoin Core 1.14 net_processing.cpp / net_processing.h).
    static constexpr size_t   MAX_ORPHANS = 100;              // DEFAULT_MAX_ORPHAN_TRANSACTIONS
    static constexpr time_t   ORPHAN_EXPIRE_SECS = 20 * 60;   // ORPHAN_TX_EXPIRE_TIME
    static constexpr uint32_t MAX_ORPHAN_WEIGHT = 400'000;    // MAX_STANDARD_TX_WEIGHT
    /// Kernel ids remembered for mweb_txs_seen_distinct.
    static constexpr size_t   MWEB_SEEN_DISTINCT_KEPT = 4096;

    /// The unanchored class: an entry admitted fee-unknown with a view (an
    /// input neither the view nor the pool holds; its sender picks what that
    /// input is worth), or one with an in-pool parent in the class. It takes
    /// Core's orphan bounds (Litecoin Core v0.21.5.8 net_processing.h:27
    /// DEFAULT_MAX_ORPHAN_TRANSACTIONS, net_processing.cpp:39
    /// ORPHAN_TX_EXPIRE_TIME); each entry is at most MAX_ORPHAN_WEIGHT
    /// already, the bound admission refuses above (tx_size). Past the entry
    /// cap a class entry picked at random leaves (net_processing.cpp:1101,
    /// "Evict a random orphan"), never an entry outside the class; an entry
    /// leaves with its in-pool descendants. An entry the node unprices
    /// itself later (a block's conflict, revalidation, a rebuilt set) does
    /// not join: that is the node's own event, not its sender's choice.
    static constexpr size_t   UNANCHORED_MAX_ENTRIES = 100;
    static constexpr time_t   UNANCHORED_EXPIRE_SECS = 20 * 60;
    /// Class entries the expiry or a cap removed, kept for compact-block
    /// reconstruction only (Litecoin Core v0.21.5.8 net_processing.h:29
    /// DEFAULT_BLOCK_RECONSTRUCTION_EXTRA_TXN): all_txs_map_wtxid() serves
    /// them after the pool's. At most EXTRA_TXN_KEPT x MAX_ORPHAN_WEIGHT.
    static constexpr size_t   EXTRA_TXN_KEPT = 100;

    /// Admit `tx` (nullopt) or say why not, checking in this order: Core
    /// CheckTransaction (core::coin::check_transaction: empty vin or vout
    /// unless MWEB-only, size without witness above MAX_TX_BASE_SIZE, an
    /// output negative or above MAX_MONEY, outputs summing above it, an
    /// outpoint spent twice, a coinbase scriptSig outside 2..100 bytes, a
    /// null prevout) and the mempool rule that no coinbase is admitted; a
    /// HogEx; witness data on a chain without segwit; an MWEB part, a pegin
    /// output without one (litecoind PreChecks refuses each of these); not
    /// final in the next block (CheckFinalTx, once set_lock_time_cutoff
    /// named it); then the pool's own duplicate check; then, with a view, the
    /// inputs: a HogAddr input (hogaddr_spend: a HogEx output 0, which the
    /// next block's HogEx spends as its vin[0]), then inputs_invalid;
    /// missing_inputs parks the tx as an orphan when the view is built from
    /// genesis; with every input known, a tx whose relative lock-times the
    /// next block does not satisfy is refused before inputs_invalid
    /// (non_bip68_final, litecoind PreChecks: CheckSequenceLocks before
    /// CheckTxInputs). Fees are computed as add_tx does. An
    /// admitted tx admits the orphans waiting for it.
    /// Core relay policy bounds: weight (tx_size) right after
    /// CheckTransaction, sigop cost (too_many_sigops) once every input is
    /// known. A wtxid refused since the tip last changed is refused at once
    /// (recent_reject). With script checks on (set_script_flags), a tx whose
    /// every input is known is admitted unverified and checked on the pool's
    /// worker; `from_peer` (its sender) is dropped if its scripts fail under
    /// the mandatory flags.
    std::optional<Reject> admit(const MutableTransaction& tx, core::coin::UTXOViewCache* utxo,
                                const std::string& from_peer = std::string()) {
        auto r = admit_one(tx, utxo, /*count=*/true, from_peer);
        if (!r && utxo)
            promote_orphans_of(compute_txid(tx), utxo);
        return r;
    }

private:
    std::optional<Reject> admit_one(const MutableTransaction& tx, core::coin::UTXOViewCache* utxo,
                                    bool count, const std::string& from_peer = std::string()) {
        Reject r;
        r.txid = compute_txid(tx);
        const uint256 key = compute_tx_key(tx);   // the wtxid of every tx that gets past the MWEB rules below
        // A refused tx keeps no relay record, but for a duplicate (the
        // notes qualify the stored copy), a parked orphan (they wait with
        // it) and verify_backlog (a promoted orphan is parked again and a
        // relayed tx may be admitted later; the record is bounded and
        // expires).
        auto refuse = [&](Reject::Code c) -> std::optional<Reject> {
            r.code = c;
            if (count)
                m_stats.by_code[c].fetch_add(1, std::memory_order_relaxed);
            if (c != Reject::duplicate && c != Reject::missing_inputs && c != Reject::verify_backlog)
                m_relay_quorum.forget(key);
            return r;
        };

        // Refused since the tip last changed: not looked at again (Core
        // AlreadyHaveTx, recentRejects; keyed by compute_tx_key).
        if (recently_refused(key))
            return refuse(Reject::recent_reject);

        // Core CheckTransaction first (Litecoin Core consensus/tx_check.cpp,
        // Dogecoin Core 1.14 validation.cpp), then the mempool coinbase rule;
        // an MWEB-only tx has no canonical inputs or outputs.
        {
            std::string why;
            if (!core::coin::check_transaction(
                    tx, m_limits, MAX_TX_BASE_SIZE,
                    [](const MutableTransaction& t) { return pack(TX_NO_WITNESS(t)).size(); }, why,
                    tx.IsMWEBOnly()))
                return refuse(check_transaction_code(why));
        }
        // Core IsStandardTx: tx-size (Dogecoin refuses at the bound too).
        size_t job_bytes = 0;
        {
            uint32_t base_size = 0, witness_size = 0, weight = 0;
            compute_tx_weight(tx, base_size, witness_size, weight);
            if (tx_size_refused(weight)) {
                if (!tx.HasMWEBTx())
                    note_recent_reject(key);
                return refuse(Reject::tx_size);
            }
            job_bytes = (static_cast<size_t>(weight) + 3) / 4;
        }
        if (tx.m_hogEx)
            return refuse(Reject::hogex);
        if (!m_witness && tx.HasWitness())
            return refuse(Reject::unexpected_witness);

        bool pegin_output = false;
        for (const auto& out : tx.vout)
            pegin_output = pegin_output || mweb_wire::pegin_kernel_of(out.scriptPubKey).has_value();

        if (tx.HasMWEBTx()) {
            m_stats.mweb_txs_seen.fetch_add(1, std::memory_order_relaxed);
            auto mw = mweb_wire::summarize_mw_transaction(tx.mweb_tx_raw);
            if (!mw)
                return refuse(Reject::malformed);
            r.kernel_id = mw->kernels.front().kernel_id;
            r.mweb_fee = mw->total_fee();
            r.n_pegins = mw->n_pegins();
            m_stats.mweb_fee_skipped_sat.fetch_add(static_cast<uint64_t>(r.mweb_fee),
                                                   std::memory_order_relaxed);
            if (note_mweb_kernel_seen(r.kernel_id)) {
                m_stats.mweb_txs_seen_distinct.fetch_add(1, std::memory_order_relaxed);
                m_stats.mweb_fee_skipped_distinct_sat.fetch_add(static_cast<uint64_t>(r.mweb_fee),
                                                                std::memory_order_relaxed);
            }
            m_stats.pegins_seen.fetch_add(r.n_pegins, std::memory_order_relaxed);
            m_stats.pegouts_seen.fetch_add(mw->n_pegouts(), std::memory_order_relaxed);
            if (mw->has_pegin() || pegin_output)
                return refuse(Reject::mweb_pegin);
            if (mw->has_pegout())
                return refuse(Reject::mweb_pegout);
            return refuse(tx.IsMWEBOnly() ? Reject::mweb_only : Reject::mweb_mixed);
        }
        if (pegin_output)
            return refuse(Reject::pegin_output_no_kernel);

        // litecoind PreChecks: CheckFinalTx(tx, STANDARD_LOCKTIME_VERIFY_FLAGS)
        // -- IsFinalTx at the tip's height + 1 and the tip's median time past.
        const LockTimeCutoff cut = lock_time_cutoff();
        if (cut.height != 0 && !is_final_tx(tx, cut.height, cut.mtp))
            return refuse(Reject::non_final);

        std::optional<std::vector<core::coin::SpentOutput>> spent;
        bool queue_job = false;
        uint32_t job_flags = 0;
        if (utxo) {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (m_pool.count(r.txid))
                return refuse(Reject::duplicate);
            if (const auto why = against_mweb_entries_locked(tx)) {
                erase_orphan_locked(r.txid);
                return refuse(*why);
            }
            if (spends_hogaddr(tx, utxo)) {
                erase_orphan_locked(r.txid);
                return refuse(Reject::hogaddr_spend);
            }
            std::vector<uint256> missing;
            const Inputs inputs = check_inputs_locked(tx, utxo, missing);
            // litecoind PreChecks: CheckSequenceLocks(STANDARD_LOCKTIME_VERIFY_FLAGS)
            // once every input is found, before CheckTxInputs: the next block
            // (the tip's height + 1, the tip's median time past), an in-pool
            // parent's coin at that height.
            if (inputs != Inputs::Missing && m_bip68 && cut.height != 0
                && sequence_locks_ok_locked(tx, utxo, cut) == std::optional<bool>(false)) {
                erase_orphan_locked(r.txid);
                return refuse(Reject::non_bip68_final);
            }
            switch (inputs) {
            case Inputs::Ok:
                break;
            case Inputs::Invalid:
                erase_orphan_locked(r.txid);
                return refuse(Reject::inputs_invalid);
            case Inputs::Missing:
                // Only a set built from genesis knows the input is not there:
                // a partial view admits the tx fee-unknown, as before.
                if (utxo->anchor_height() == 0) {
                    park_orphan_locked(tx, r.txid, missing, from_peer);
                    return refuse(Reject::missing_inputs);
                }
                break;
            }
            // Every input known: the coins it spends (the view's, or an
            // in-pool parent's outputs, never anything a peer sends), its
            // sigop cost under the standard flags, and its script check.
            if (inputs == Inputs::Ok) {
                spent = spent_outputs_locked(tx, utxo);
                if (spent) {
                    const auto cost = tx_sigop_cost(tx, STANDARD_SIGOP_RULES,
                        [&](size_t i) -> const std::vector<unsigned char>* { return &(*spent)[i].script_pubkey; });
                    if (cost && *cost > MAX_STANDARD_TX_SIGOPS_COST) {
                        erase_orphan_locked(r.txid);
                        note_recent_reject(key);
                        return refuse(Reject::too_many_sigops);
                    }
                    const uint32_t h = spend_height_locked();
                    if (m_script_flags && h != 0) {
                        job_flags = m_script_flags(h);
                        queue_job = true;
                    }
                }
            }
        }

        if (queue_job && !script_job_fits(from_peer, job_bytes))
            return refuse(Reject::verify_backlog);
        const uint64_t priced_before = m_priced_seq.load(std::memory_order_relaxed);
        uint64_t generation = 0;
        Reject::Code why = Reject::duplicate;
        if (!add_tx_impl(tx, utxo, &generation, queue_job, from_peer, &why))
            return refuse(why);
        if (queue_job && !enqueue_script_job(ScriptJob{r.txid, key, generation, tx, std::move(*spent), job_flags,
                                                       from_peer, job_bytes}))
            unmark_check_queued(r.txid, generation);   // collected again at the next block (collect_checks_locked)
        if (count) {
            m_stats.admitted.fetch_add(1, std::memory_order_relaxed);
            if (utxo && m_priced_seq.load(std::memory_order_relaxed) == priced_before)
                m_stats.admitted_unpriced.fetch_add(1, std::memory_order_relaxed);
        }
        if (utxo)
            reprice_children(r.txid, utxo);
        return std::nullopt;
    }

    /// True the first time `kernel_id` is seen among the last
    /// MWEB_SEEN_DISTINCT_KEPT distinct ones (the oldest is forgotten).
    bool note_mweb_kernel_seen(const uint256& kernel_id) {
        std::lock_guard<std::mutex> lock(m_mweb_seen_mutex);
        if (!m_mweb_seen.insert(kernel_id).second)
            return false;
        m_mweb_seen_order.push_back(kernel_id);
        if (m_mweb_seen_order.size() > MWEB_SEEN_DISTINCT_KEPT) {
            m_mweb_seen.erase(m_mweb_seen_order.front());
            m_mweb_seen_order.pop_front();
        }
        return true;
    }

    /// The pool's unpriced children of `parent` (admitted before it) are
    /// priced now, and theirs in turn, instead of at the next block.
    void reprice_children(const uint256& parent, core::coin::UTXOViewCache* utxo) {
        std::unique_lock<std::mutex> lock(m_mutex);
        std::vector<uint256> priced;   // children priced now: their script checks
        std::deque<uint256> work{parent};
        while (!work.empty()) {
            const uint256 p = work.front();
            work.pop_front();
            auto pit = m_pool.find(p);
            if (pit == m_pool.end())
                continue;
            const auto n_out = static_cast<uint32_t>(pit->second.tx.vout.size());
            for (uint32_t i = 0; i < n_out; ++i) {
                auto so = m_spent_outputs.find(std::make_pair(p, i));
                if (so == m_spent_outputs.end())
                    continue;
                auto cit = m_pool.find(so->second);
                if (cit == m_pool.end() || cit->second.fee_known)
                    continue;
                if (compute_fee_locked(cit->second, utxo)) {
                    m_feerate_index.emplace(cit->second.feerate(), cit->first);
                    m_priced_seq.fetch_add(1, std::memory_order_relaxed);
                    work.push_back(cit->first);
                    priced.push_back(cit->first);
                }
            }
        }
        settle_class_locked(std::deque<uint256>(priced.begin(), priced.end()));
        auto jobs = collect_checks_locked(utxo, &priced);
        lock.unlock();
        enqueue_collected(jobs);
    }

public:
    const RejectStats& reject_stats() const { return m_stats; }

    /// A template built on this pool and served: nullptr = it took the
    /// pool's priced txs; else its degraded code (core::coin::
    /// kTemplateDegradedKey; it took nothing from the pool). Counted for
    /// /local_stats ("templates_built", "template_degraded": code -> n).
    void note_template(const char* degraded) const {
        std::lock_guard<std::mutex> lock(m_template_mu);
        ++m_templates_built;
        if (degraded)
            ++m_template_degraded[degraded];
    }

    /// Orphans waiting for a parent.
    size_t orphan_count() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_orphans.size();
    }

    bool is_orphan(const uint256& txid) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_orphans.count(txid) > 0;
    }

    /// The view the template prices against (null: none; nothing is selected).
    core::coin::UTXOViewCache* utxo() const { return m_utxo.load(); }

    /// Admit the orphans whose missing parents are now in the view or the
    /// pool (a block confirmed them); drop the expired ones. An orphan still
    /// missing an input keeps its place and its expiry. Returns how many were
    /// admitted. recompute_unknown_fees runs it after every block.
    /// The orphans' coins are looked up without the pool lock (see
    /// set_lookup_hook_for_test); admit_one then checks each one it takes
    /// against the live view.
    int retry_orphans(core::coin::UTXOViewCache* utxo) {
        if (!utxo)
            return 0;
        std::vector<ResolvedOrphan> ready;
        bool decided = false;
        for (int round = 0; round < 2 && !decided; ++round) {
            const uint64_t g0 = utxo->generation();                               // T0
            lookup_hook(LookupPass::RetryOrphans, LookupPoint::BeforeSnapshot);
            std::vector<uint256> candidates;
            std::vector<core::coin::Outpoint> ops;
            uint32_t spend_height = 0;
            {                                                                     // T1
                std::lock_guard<std::mutex> lock(m_mutex);
                expire_orphans_locked(now_locked());
                spend_height = spend_height_locked();
                candidates = all_orphans_locked();
                for (const auto& txid : candidates)
                    for (const auto& vin : m_orphans.at(txid).tx.vin)
                        ops.emplace_back(vin.prevout.hash, vin.prevout.index);
            }
            lookup_hook(LookupPass::RetryOrphans, LookupPoint::BeforeLookups);
            PrefetchedCoins coins;                                                // T2
            bool first = true;
            for (const auto& op : ops)
                prefetch(utxo, coins, op, LookupPass::RetryOrphans, first);
            if (utxo->generation() != g0)
                continue;   // the view moved during the lookups: once more
            lookup_hook(LookupPass::RetryOrphans, LookupPoint::BeforeDecide);
            std::lock_guard<std::mutex> lock(m_mutex);                            // T3
            ready = take_resolved_orphans_locked(candidates, &coins, spend_height);
            decided = true;
        }
        if (!decided) {
            m_stats.lookups_view_moved.fetch_add(1, std::memory_order_relaxed);
            return 0;
        }
        int admitted = 0;
        for (const auto& [txid, tx, from_peer] : ready) {
            const auto rr = admit_one(tx, utxo, /*count=*/false, from_peer);
            if (rr && rr->code == Reject::verify_backlog) {
                std::lock_guard<std::mutex> lock(m_mutex);
                park_orphan_locked(tx, txid, {}, from_peer);   // the next block's retry takes it again
                continue;
            }
            if (!rr) {
                ++admitted;
                m_stats.orphans_promoted.fetch_add(1, std::memory_order_relaxed);
                admitted += promote_orphans_of(txid, utxo);
            }
        }
        return admitted;
    }

    /// {"templates_built", "template_degraded": {code: n},
    ///  "admitted", "rejected": {code: n}, "mweb_txs_seen", "mweb_fee_skipped_sat",
    ///  "mweb_txs_seen_distinct", "mweb_fee_skipped_distinct_sat",
    ///  "pegins_seen", "pegouts_seen", "template_tx_dropped",
    ///  "template_sigop_skipped", "template_sigop_cost", "template_bip68_skipped",
    ///  "sigop_limit", "orphans",
    ///  "orphans_promoted", "orphans_dropped", "admitted_unpriced",
    ///  "still_unknown", "template_left_out": {"parent_unselected",
    ///  "coin_absent", "relay_waiting", "scripts_pending"}: {"txs", "bytes",
    ///  "fee_sat"} of the last selection, "memory": memory_stats_json()}
    nlohmann::json reject_stats_json() const {
        nlohmann::json rejected = nlohmann::json::object();
        for (int c = 0; c < Reject::count; ++c)
            rejected[reject_code_name(static_cast<Reject::Code>(c))] =
                m_stats.by_code[c].load(std::memory_order_relaxed);
        nlohmann::json degraded = nlohmann::json::object();
        uint64_t templates_built = 0;
        {
            std::lock_guard<std::mutex> lock(m_template_mu);
            templates_built = m_templates_built;
            for (const auto& [code, n] : m_template_degraded)
                degraded[code] = n;
        }
        return {
            {"templates_built", templates_built},
            {"template_degraded", std::move(degraded)},
            {"admitted", m_stats.admitted.load(std::memory_order_relaxed)},
            {"relay_ineligible_skipped", m_stats.relay_ineligible_skipped.load(std::memory_order_relaxed)},
            {"relay_quorum_size", m_relay_quorum.size()},
            {"rejected", std::move(rejected)},
            {"mweb_txs_seen", m_stats.mweb_txs_seen.load(std::memory_order_relaxed)},
            {"mweb_fee_skipped_sat", m_stats.mweb_fee_skipped_sat.load(std::memory_order_relaxed)},
            {"mweb_txs_seen_distinct", m_stats.mweb_txs_seen_distinct.load(std::memory_order_relaxed)},
            {"mweb_fee_skipped_distinct_sat", m_stats.mweb_fee_skipped_distinct_sat.load(std::memory_order_relaxed)},
            {"pegins_seen", m_stats.pegins_seen.load(std::memory_order_relaxed)},
            {"pegouts_seen", m_stats.pegouts_seen.load(std::memory_order_relaxed)},
            {"template_tx_dropped", m_stats.template_tx_dropped.load(std::memory_order_relaxed)},
            {"template_sigop_skipped", m_stats.template_sigop_skipped.load(std::memory_order_relaxed)},
            {"template_sigop_cost", m_stats.template_sigop_cost.load(std::memory_order_relaxed)},
            {"template_bip68_skipped", m_stats.template_bip68_skipped.load(std::memory_order_relaxed)},
            {"sigop_limit", m_sigop_rules.max_block_cost},
            {"orphans", orphan_count()},
            {"orphans_promoted", m_stats.orphans_promoted.load(std::memory_order_relaxed)},
            {"orphans_dropped", m_stats.orphans_dropped.load(std::memory_order_relaxed)},
            {"admitted_unpriced", m_stats.admitted_unpriced.load(std::memory_order_relaxed)},
            {"still_unknown", unpriced_count()},
            {"lookups_view_moved", m_stats.lookups_view_moved.load(std::memory_order_relaxed)},
            {"memory", memory_stats_json()},
            {"scripts_verified", m_stats.scripts_verified.load(std::memory_order_relaxed)},
            {"script_verify_us_total", m_stats.script_verify_us_total.load(std::memory_order_relaxed)},
            {"script_verify_us_max", m_stats.script_verify_us_max.load(std::memory_order_relaxed)},
            {"script_results_stale", m_stats.script_results_stale.load(std::memory_order_relaxed)},
            {"script_peers_dropped", m_stats.script_peers_dropped.load(std::memory_order_relaxed)},
            {"template_unverified_left_out", m_stats.template_unverified_left_out.load(std::memory_order_relaxed)},
            {"template_scripts_unset", m_stats.template_scripts_unset.load(std::memory_order_relaxed)},
            {"template_left_out", {
                {"parent_unselected", {
                    {"txs", m_stats.left_parent_txs.load(std::memory_order_relaxed)},
                    {"bytes", m_stats.left_parent_bytes.load(std::memory_order_relaxed)},
                    {"fee_sat", m_stats.left_parent_fee.load(std::memory_order_relaxed)}}},
                {"coin_absent", {
                    {"txs", m_stats.left_coin_txs.load(std::memory_order_relaxed)},
                    {"bytes", m_stats.left_coin_bytes.load(std::memory_order_relaxed)},
                    {"fee_sat", m_stats.left_coin_fee.load(std::memory_order_relaxed)}}},
                {"relay_waiting", {
                    {"txs", m_stats.left_relay_txs.load(std::memory_order_relaxed)},
                    {"bytes", m_stats.left_relay_bytes.load(std::memory_order_relaxed)},
                    {"fee_sat", m_stats.left_relay_fee.load(std::memory_order_relaxed)}}},
                {"scripts_pending", {
                    {"txs", m_stats.left_script_txs.load(std::memory_order_relaxed)},
                    {"bytes", m_stats.left_script_bytes.load(std::memory_order_relaxed)},
                    {"fee_sat", m_stats.left_script_fee.load(std::memory_order_relaxed)}}},
                {"scanned", m_stats.left_scanned.load(std::memory_order_relaxed)},
                {"coin_lookups", m_stats.left_coin_lookups.load(std::memory_order_relaxed)},
                {"capped", m_stats.left_capped.load(std::memory_order_relaxed)}}},
        };
    }

    /// Pool entries whose fee is unknown (never selected): with a partial
    /// view, the txs spending a coin older than the view.
    size_t unpriced_count() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        size_t n = 0;
        for (const auto& [txid, entry] : m_pool)
            if (!entry.fee_known)
                ++n;
        return n;
    }

    // ─── Mutation ────────────────────────────────────────────────────────

    /// Add a transaction to the pool (no fee computation).
    /// Returns false if refused (admit) or already known.
    bool add_tx(const MutableTransaction& tx) {
        return add_tx(tx, nullptr);
    }

    /// Add a transaction to the pool with optional UTXO-based fee computation
    /// (admit() without the reason).
    bool add_tx(const MutableTransaction& tx, core::coin::UTXOViewCache* utxo) {
        return !admit(tx, utxo);
    }

    /// Add a transaction WITHOUT the admission rules (tests of the template
    /// side's own checks; production code uses add_tx / admit).
    /// When utxo is non-null, computes fee = sum(input_values) - sum(output_values).
    /// Falls back to fee_known=false if any input is missing from the UTXO set
    /// or from a parent mempool transaction (chain-of-unconfirmed / CPFP).
    /// Returns false if the txid is already in the pool.
    bool add_tx_unchecked(const MutableTransaction& tx, core::coin::UTXOViewCache* utxo = nullptr) {
        return add_tx_impl(tx, utxo, nullptr, false, std::string());
    }

private:
    bool add_tx_impl(const MutableTransaction& tx, core::coin::UTXOViewCache* utxo, uint64_t* generation,
                     bool check_queued, const std::string& from_peer, Reject::Code* why = nullptr) {
        auto no = [why](Reject::Code c) {
            if (why)
                *why = c;
            return false;
        };
        uint256 txid = compute_txid(tx);
        const bool dup_inputs = core::coin::has_duplicate_inputs(tx);   // once, outside the lock

        std::lock_guard<std::mutex> lock(m_mutex);

        // Reject duplicates
        if (m_pool.count(txid))
            return no(Reject::duplicate);
        if (const auto against = against_mweb_entries_locked(tx))
            return no(*against);

        const time_t now = now_locked();
        expire_unanchored_locked(now);

        MempoolEntry entry;
        entry.tx    = tx;
        entry.txid  = txid;
        entry.wtxid = compute_wtxid(tx);
        compute_tx_weight(tx, entry.base_size, entry.witness_size, entry.weight);
        entry.time_added  = now;
        entry.dup_inputs  = dup_inputs;
        entry.check_queued = check_queued;
        entry.from_peer   = from_peer;

        // Compute fee from UTXO + mempool parent lookups
        compute_fee_locked(entry, utxo);
        // The class is keyed on ancestry: a fee priced from an in-pool
        // parent's outputs is only as good as that parent's.
        entry.unanchored = (utxo && !entry.fee_known) || has_unanchored_parent_locked(entry);

        size_t evicted = 0;
        if (!make_room_locked(entry, evicted))
            return no(Reject::mempool_full);
        const uint64_t g = insert_locked(std::move(entry), evicted);
        if (generation)
            *generation = g;
        return true;
    }

    /// Make room for `entry`, not in the pool yet: the entry cap, the size
    /// cap (pool_bytes), then the class cap for a class entry. A victim
    /// leaves with its in-pool descendants (cap_victim_locked). False when
    /// the entry stays out: a parent of it left, or it has an MWEB part and
    /// the priced entry that would leave pays no less (Core adds the tx,
    /// trims, and refuses it when the trim took it: validation.cpp
    /// LimitMempoolSize, "mempool full").
    bool make_room_locked(const MempoolEntry& entry, size_t& evicted) {
        std::vector<uint256> pool_parents;
        for_each_parent_locked(entry, [&](const uint256& p) { pool_parents.push_back(p); });
        const size_t entry_bytes = entry.pool_bytes();
        auto outranked = [&] {
            return entry.mweb && m_unanchored.empty() && !m_feerate_index.empty()
                && std::prev(m_feerate_index.end())->first >= entry.feerate();
        };
        while (!m_pool.empty() && m_pool.size() >= m_max_txs) {
            if (outranked())
                return false;
            const size_t n = evict_for_room_locked();
            m_stats.count_cap_evicted.fetch_add(n, std::memory_order_relaxed);
            evicted += n;
        }
        while (!m_pool.empty() && m_total_bytes + entry_bytes > m_max_bytes) {
            if (outranked())
                return false;
            const size_t n = evict_for_room_locked();
            m_stats.total_cap_evicted.fetch_add(n, std::memory_order_relaxed);
            evicted += n;
        }
        while (entry.unanchored && m_unanchored.size() >= UNANCHORED_MAX_ENTRIES) {
            const size_t n = remove_with_descendants_locked(random_unanchored_locked(), /*keep_extra=*/true);
            m_stats.unanchored_evicted.fetch_add(n, std::memory_order_relaxed);
            evicted += n;
        }
        // Inserted first, it would have left with that parent.
        return std::all_of(pool_parents.begin(), pool_parents.end(),
                           [&](const uint256& p) { return m_pool.count(p) > 0; });
    }

    /// Into the pool and every index of it. Returns its generation.
    uint64_t insert_locked(MempoolEntry entry, size_t evicted) {
        const uint256 txid = entry.txid;
        entry.generation = ++m_generation;
        m_pool[txid] = std::move(entry);
        auto& stored = m_pool[txid];
        m_time_index.emplace(stored.time_added, txid);
        account_add_locked(stored);
        m_pool_wtxids.insert(stored.relay_key());
        m_relay_quorum.set_pooled(stored.relay_key(), true);

        // Track spent outputs for conflict detection
        for (const auto& vin : stored.tx.vin) {
            const auto op = std::make_pair(vin.prevout.hash, vin.prevout.index);
            auto named = m_spent_outputs.find(op);
            if (named == m_spent_outputs.end()) {
                m_spent_outputs.emplace(op, txid);
            } else if (named->second != txid) {
                m_other_spenders.emplace(op, named->second);
                named->second = txid;
            }
        }
        if (stored.mweb) {
            const MwebFacts& f = stored.mweb->facts;
            m_mweb_txids.insert(txid);
            m_mweb_bytes += stored.mweb->held_bytes;
            for (const auto& id : f.kernel_ids)
                m_mweb_kernels.emplace(id, txid);
            for (const auto& id : f.spent_ids)
                m_mweb_spent.emplace(id, txid);
            for (const auto& o : f.outputs)
                m_mweb_outputs.emplace(o.id, txid);
        }

        // Add to feerate index if fee is known
        if (stored.fee_known) {
            m_feerate_index.emplace(stored.feerate(), txid);
            m_priced_seq.fetch_add(1, std::memory_order_relaxed);
        }

        // Periodic mempool stats (every 100 txs)
        if (m_pool.size() % 100 == 0 || m_pool.size() <= 5) {
            LOG_INFO << "[EMB] Mempool: size=" << m_pool.size() << "/" << m_max_txs
                     << " total=" << m_total_bytes << "/" << m_max_bytes
                     << " base=" << m_base_bytes
                     << " unanchored=" << m_unanchored.size()
                     << " txid=" << txid.GetHex().substr(0, 16)
                     << " w=" << stored.weight
                     << " fee=" << (stored.fee_known ? std::to_string(stored.fee) : "?")
                     << (evicted > 0 ? " evict=" + std::to_string(evicted) : "");
        }
        return stored.generation;
    }

public:
    /// Core's limits for a chain of unmined txs (Litecoin Core v0.21.5.8
    /// validation.h:58-64, policy/policy.h EXTRA_DESCENDANT_TX_SIZE_LIMIT):
    /// counts and virtual bytes, the tx itself included. Applied to txs with
    /// an MWEB part only.
    static constexpr size_t  MAX_CHAIN_TXS = 25;
    static constexpr int64_t MAX_CHAIN_VSIZE = 101'000;
    static constexpr int64_t EXTRA_DESCENDANT_VSIZE = 10'000;

    /// Add a tx with an MWEB part, every check of which has passed but the
    /// pool's own: `facts` are Litecoin Core's numbers for exactly these
    /// bytes, its inputs exist unspent on the chain or in this pool, and its
    /// scripts passed under the standard flags. Refused, in this order, when
    /// its txid is in the pool (duplicate), an entry spends one of its coins
    /// (mempool_conflict), an input is the output of a pool tx with a
    /// peg-out (inputs_invalid), an entry has one of its kernels or creates
    /// one of its outputs, its chain of unmined txs is too long
    /// (too_long_mempool_chain), or there is no room for it (mempool_full).
    /// No production caller yet: admit() refuses these txs.
    std::optional<Reject> add_mweb_tx(const MutableTransaction& tx, MwebFacts facts, core::coin::UTXOViewCache* utxo,
                                      const std::string& from_peer = std::string()) {
        Reject r;
        r.txid = compute_txid(tx);
        r.mweb_fee = facts.mweb_fee;
        if (!facts.kernel_ids.empty())
            r.kernel_id = facts.kernel_ids.front();
        auto part = std::make_shared<MwebPart>();
        part->key = compute_tx_key(tx);
        part->held_bytes = MwebPart::bytes_held(facts, tx.mweb_tx_raw.size());
        part->facts = std::move(facts);
        auto refuse = [&](Reject::Code c) -> std::optional<Reject> {
            r.code = c;
            m_stats.by_code[c].fetch_add(1, std::memory_order_relaxed);
            if (c != Reject::duplicate)
                m_relay_quorum.forget(part->key);
            return r;
        };
        if (!tx.HasMWEBTx() || !facts_are_usable(part->facts))
            return refuse(Reject::malformed);
        const MwebFacts& f = part->facts;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (m_pool.count(r.txid))
                return refuse(Reject::duplicate);
            if (coin_is_spent_locked(tx, f))
                return refuse(Reject::mempool_conflict);
            if (spends_pegout_entry_locked(tx))
                return refuse(Reject::inputs_invalid);
            for (const auto& id : f.kernel_ids)
                if (m_mweb_kernels.count(id))
                    return refuse(Reject::mweb_kernel_in_mempool);
            for (const auto& o : f.outputs)
                if (m_mweb_outputs.count(o.id))
                    return refuse(Reject::mweb_output_in_mempool);

            const time_t now = now_locked();
            expire_unanchored_locked(now);
            MempoolEntry entry;
            entry.tx = tx;
            entry.txid = r.txid;
            entry.wtxid = compute_wtxid(tx);
            compute_tx_weight(tx, entry.base_size, entry.witness_size, entry.weight);
            entry.time_added = now;
            entry.from_peer = from_peer;
            entry.fee = static_cast<uint64_t>(f.fee);
            entry.fee_known = true;
            entry.sigop_cost = f.sigop_cost;
            entry.scripts_ok = true;
            entry.verified_flags = ~uint32_t{0};   // the standard flags hold every flag of a block
            entry.mweb = part;
            entry.unanchored = has_unanchored_parent_locked(entry);
            if (!chain_fits_locked(entry))
                return refuse(Reject::too_long_mempool_chain);
            size_t evicted = 0;
            if (!make_room_locked(entry, evicted))
                return refuse(Reject::mempool_full);
            insert_locked(std::move(entry), evicted);
            // A child that came first (its fee unknown) spends an output no
            // pool tx may spend.
            if (f.has_pegout) {
                std::vector<uint256> children;
                for_each_child_locked(m_pool.at(r.txid), [&](const uint256& c) { children.push_back(c); });
                for (const auto& c : children)
                    remove_with_descendants_locked(c);
            }
        }
        m_stats.admitted.fetch_add(1, std::memory_order_relaxed);
        if (utxo) {
            reprice_children(r.txid, utxo);
            promote_orphans_of(r.txid, utxo);
        }
        return std::nullopt;
    }

    /// What a block did to the entries remove_for_block() left: the entries
    /// with an MWEB part and their descendants. Litecoin Core v0.21.5.8
    /// CTxMemPool::removeForBlock (txmempool.cpp:615-778) for them, from the
    /// ids in the block's MWEB part and what remove_for_block() kept of the
    /// block:
    ///   mined: every kernel is in the block, and so is the txid, unless the
    ///     tx is MWEB-only;
    ///   in conflict: not mined, but a kernel of it is in the block or the
    ///     block spends an MWEB output it spends; or it spends an output of a
    ///     mined tx that did not survive the block. It leaves with those
    ///     children whose parent output did not survive. An output survives
    ///     when the block has it and does not spend it.
    ///   then what spends a coin the block spends leaves with all its
    ///     descendants.
    /// Call it once the block is connected to the MWEB state and is on the
    /// best chain. With no record of the block (remove_for_block() did not
    /// run for it, or too long ago) every one of them leaves, and so it is
    /// when a record is lost (lose_oldest_record_locked). Returns how many
    /// left the pool.
    size_t remove_for_mweb_block(const MwebBlockIds& block) {
        std::lock_guard<std::mutex> lock(m_mutex);
        const size_t before = m_pool.size();
        drop_expired_records_locked();
        auto at = std::find_if(m_mweb_records.begin(), m_mweb_records.end(),
                               [&](const MwebBlockRecord& r) { return r.block_hash == block.block_hash; });
        if (at == m_mweb_records.end()) {
            remove_all_mweb_locked("no record of block " + block.block_hash.GetHex().substr(0, 16));
            return before - m_pool.size();
        }
        const MwebBlockRecord record = std::move(*at);
        m_mweb_records.erase(at);

        const std::set<uint256> kernels(block.kernel_ids.begin(), block.kernel_ids.end());
        const std::set<uint256> spent(block.spent_ids.begin(), block.spent_ids.end());
        const std::set<uint256> created(block.created_ids.begin(), block.created_ids.end());
        std::set<uint256> block_txids, mined;
        std::set<std::pair<uint256, uint32_t>> block_spends;
        for (const auto& t : record.txs) {
            block_txids.insert(t.txid);
            block_spends.insert(t.spends.begin(), t.spends.end());
            if (t.ordinary_in_pool)
                mined.insert(t.txid);
        }

        std::vector<uint256> conflicts, mined_mweb;
        for (const auto& txid : m_mweb_txids) {
            const MempoolEntry& e = m_pool.at(txid);
            const MwebFacts& f = e.mweb->facts;
            const auto in_block = [&](const uint256& id) { return kernels.count(id) > 0; };
            const bool ordinary_side_mined = e.tx.IsMWEBOnly() || block_txids.count(txid);
            if (ordinary_side_mined && std::all_of(f.kernel_ids.begin(), f.kernel_ids.end(), in_block)) {
                mined.insert(txid);
                mined_mweb.push_back(txid);
            } else if (std::any_of(f.kernel_ids.begin(), f.kernel_ids.end(), in_block)
                       || std::any_of(f.spent_ids.begin(), f.spent_ids.end(),
                                      [&](const uint256& id) { return spent.count(id) > 0; })) {
                conflicts.push_back(txid);
            }
        }
        // The children of `txid` (in the pool or not) over outputs that did
        // not survive the block.
        const auto add_lost_children = [&](const uint256& txid) {
            const bool in_block = block_txids.count(txid) > 0;
            for_each_spend_locked(txid, /*every_spender=*/true, [&](uint32_t n, const uint256& child) {
                if (!(in_block && !block_spends.count({txid, n})) && !mined.count(child))
                    conflicts.push_back(child);
            });
            auto it = m_pool.find(txid);
            if (it == m_pool.end() || !it->second.mweb)
                return;
            for (const auto& o : it->second.mweb->facts.outputs) {
                if (created.count(o.id) && !spent.count(o.id))
                    continue;
                auto child = m_mweb_spent.find(o.id);
                if (child != m_mweb_spent.end() && !mined.count(child->second))
                    conflicts.push_back(child->second);
            }
        };
        for (const auto& txid : mined)
            add_lost_children(txid);
        std::set<uint256> in_conflict;
        for (size_t i = 0; i < conflicts.size(); ++i) {
            const uint256 txid = conflicts[i];   // a copy: the vector grows
            if (in_conflict.insert(txid).second)
                add_lost_children(txid);
        }

        for (const auto& txid : in_conflict)
            remove_tx_locked(txid);
        clean_for_record_locked(record);
        for (const auto& txid : mined_mweb)
            remove_tx_locked(txid);
        const size_t left = before - m_pool.size();
        if (left > 0)
            LOG_INFO << "[EMB] Mempool: MWEB block cleanup removed=" << left << " (mined " << mined_mweb.size()
                     << ", in conflict " << in_conflict.size() << ") remaining=" << m_pool.size()
                     << " with an MWEB part=" << m_mweb_txids.size();
        return left;
    }

    /// Every entry with an MWEB part leaves with its descendants (there is
    /// no MWEB state to check them against). Returns how many left.
    size_t remove_all_mweb() {
        std::lock_guard<std::mutex> lock(m_mutex);
        const size_t before = m_pool.size();
        remove_all_mweb_locked("no MWEB state");
        while (!m_mweb_records.empty())
            lose_oldest_record_locked();
        return before - m_pool.size();
    }

    /// Entries with an MWEB part, the bytes counted for those parts, and the
    /// blocks remove_for_mweb_block() is still expected for.
    size_t mweb_entries() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_mweb_txids.size();
    }
    size_t mweb_bytes() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_mweb_bytes;
    }
    size_t mweb_block_records() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_mweb_records.size();
    }

    /// The first inconsistency between the entries and the pool's indexes,
    /// sums and rules, or an empty string (Core CTxMemPool::check). Looks at
    /// every entry under the lock: for tests and for the second pool of P3a.
    std::string self_check() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return self_check_locked();
    }

    /// What remove_for_block() keeps of a block for remove_for_mweb_block():
    /// at most this many blocks, for this long.
    static constexpr size_t MWEB_BLOCK_RECORDS_KEPT = 16;
    static constexpr time_t MWEB_BLOCK_RECORD_SECS = 10 * 60;

    /// Remove a single transaction by txid (remove_alone_locked).
    void remove_tx(const uint256& txid) {
        std::lock_guard<std::mutex> lock(m_mutex);
        remove_alone_locked(txid);
    }

    /// Manually set a transaction's fee (for testing without a UTXO set).
    void set_tx_fee(const uint256& txid, uint64_t fee) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_pool.find(txid);
        if (it == m_pool.end() || it->second.mweb) return;   // an MWEB tx's fee is set once
        it->second.fee = fee;
        it->second.fee_known = true;
        m_feerate_index.emplace(it->second.feerate(), txid);
        m_priced_seq.fetch_add(1, std::memory_order_relaxed);
    }

    /// Remove confirmed txs + double-spend conflicts from mempool.
    /// Called from the full_block callback when a new block arrives via P2P.
    ///
    /// Phase 1: remove txs whose txid appears in the block.
    /// Phase 2: remove mempool txs that spend the same outputs as block txs
    ///          (double-spend / conflict detection via m_spent_outputs).
    ///
    /// Entries with an MWEB part and their descendants stay: what the block
    /// did to them depends on its MWEB part too. A record of the block is
    /// kept for remove_for_mweb_block(), unless it was cleaned before.
    void remove_for_block(const BlockType& block) {
        const uint256 block_hash = Hash(pack(static_cast<const BlockHeaderType&>(block)).get_span());
        std::lock_guard<std::mutex> lock(m_mutex);
        int removed = 0, conflicts = 0;
        const bool cleaned_before = std::find(m_cleaned_blocks.begin(), m_cleaned_blocks.end(), block_hash)
                                    != m_cleaned_blocks.end();
        note_block_cleaned_locked(block_hash);
        erase_orphans_for_block_locked(block);
        drop_expired_records_locked();
        const std::set<uint256> held = mweb_family_locked();   // empty without MWEB entries
        MwebBlockRecord* record = nullptr;
        if (!held.empty() && !cleaned_before)
            record = &add_record_locked(block_hash, block);

        // Phase 1: remove confirmed txs by txid
        for (const auto& mtx : block.m_txs) {
            uint256 txid = compute_txid(mtx);
            if (held.count(txid)) continue;
            if (m_pool.count(txid)) ++removed;
            remove_tx_locked(txid);
        }

        // Phase 2: remove mempool txs that conflict with block txs
        // (spend the same input as a confirmed tx)
        for (size_t i = 0; i < block.m_txs.size(); ++i) {
            const auto& mtx = block.m_txs[i];
            for (const auto& vin : mtx.vin) {
                auto key = std::make_pair(vin.prevout.hash, vin.prevout.index);
                auto it = m_spent_outputs.find(key);
                if (it != m_spent_outputs.end()) {
                    // A mempool tx spends the same output — it's now invalid
                    auto conflict_txid = it->second;
                    if (held.count(conflict_txid))
                        continue;
                    if (m_pool.count(conflict_txid)) {
                        LOG_INFO << "[EMB-LTC] Mempool: removing conflict tx "
                                 << conflict_txid.GetHex().substr(0, 16)
                                 << " (spends same input as confirmed tx)";
                    }
                    // With its in-pool descendants (Core removeRecursive):
                    // they spend an output the block spent.
                    conflicts += static_cast<int>(remove_with_descendants_locked(
                        conflict_txid, /*keep_extra=*/false, &held, record ? &record->txs[i].cut : nullptr));
                }
            }
        }

        // Phase 3: remove orphaned children of conflict-removed txs.
        // When a mempool tx is removed due to double-spend conflict (Phase 2),
        // any child mempool tx that spends its outputs becomes orphaned.
        // Reference: LTC txmempool.cpp removeRecursive()
        int orphans = 0;
        if (conflicts > 0) {
            // Collect orphaned children: mempool txs whose inputs reference
            // a txid that was just removed (no longer in m_pool).
            std::vector<uint256> orphan_txids;
            for (auto& [txid, entry] : m_pool) {
                if (held.count(txid)) continue;
                for (const auto& vin : entry.tx.vin) {
                    // If input references a tx NOT in UTXO and NOT in mempool,
                    // then this tx is orphaned (parent was conflict-removed).
                    // Quick check: if prevout.hash was a conflict victim.
                    if (!m_pool.count(vin.prevout.hash)) {
                        // Parent not in mempool — check if it was a removed conflict
                        // by testing if this output is in m_spent_outputs
                        // (it won't be, since the parent was erased from m_spent_outputs
                        // during Phase 2). So just check: is the parent hash absent?
                        // This is conservative — could false-positive for confirmed txs,
                        // but those are fine (child remains valid, input is in UTXO).
                        // We only mark as orphan if fee computation would fail.
                        if (entry.fee_known) {
                            // Fee was known → inputs were valid before this block.
                            // Re-check by attempting fee recompute next cycle;
                            // unprice_locked takes it out of the feerate index
                            // too (a direct write left the index node behind).
                            unprice_locked(txid);
                        }
                    }
                }
            }
        }

        if (removed > 0 || conflicts > 0) {
            LOG_INFO << "[EMB] Mempool: block cleanup removed=" << removed
                     << " conflicts=" << conflicts
                     << " remaining=" << m_pool.size();
        }
    }

    /// Evict entries older than expiry_sec, and class entries older than
    /// UNANCHORED_EXPIRE_SECS; each with its in-pool descendants. The
    /// 5-minute timer runs it (admission and every block run the class's).
    void evict_expired() {
        std::lock_guard<std::mutex> lock(m_mutex);
        const time_t now = now_locked();
        expire_unanchored_locked(now);
        const time_t cutoff = now - m_expiry_sec;
        while (!m_time_index.empty() && m_time_index.begin()->first < cutoff)
            remove_with_descendants_locked(m_time_index.begin()->second, /*keep_extra=*/true);
        log_memory_locked();
    }

    /// Drop the class entries aged UNANCHORED_EXPIRE_SECS or more.
    void expire_unanchored() {
        std::lock_guard<std::mutex> lock(m_mutex);
        expire_unanchored_locked(now_locked());
    }

    /// The pool's clock (seconds; std::time when unset). For tests.
    void set_clock(std::function<time_t()> clock) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_clock = std::move(clock);
    }

    /// What picks a class entry to evict (uniform: value % size). For tests.
    void set_rng(std::function<uint64_t()> rng) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_rng = std::move(rng);
    }

    /// The entry cap (DEFAULT_MAX_TXS). Applies from the next admission.
    void set_max_txs(size_t n) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_max_txs = n;
    }

    /// Clear the entire mempool.
    void clear() {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_pool.clear();
        m_time_index.clear();
        m_feerate_index.clear();
        m_spent_outputs.clear();
        m_total_bytes = 0;
        m_base_bytes = 0;
        m_unanchored.clear();
        m_unanchored_bytes = 0;
        m_peer_held.clear();
        m_extra_txn.clear();
        m_extra_txn_bytes = 0;
        m_orphans.clear();
        m_orphans_by_parent.clear();
        m_relay_quorum.clear();
        m_pool_wtxids.clear();
        m_other_spenders.clear();
        m_mweb_txids.clear();
        m_mweb_bytes = 0;
        m_mweb_kernels.clear();
        m_mweb_spent.clear();
        m_mweb_outputs.clear();
        m_mweb_records.clear();
    }

    // ─── Queries ─────────────────────────────────────────────────────────

    bool contains(const uint256& txid) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_pool.count(txid) > 0;
    }

    size_t size() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_pool.size();
    }

    /// Base (no-witness) bytes of every entry (base_bytes()). Not
    /// comparable with priced_bytes() (wire bytes).
    size_t byte_size() const {
        return base_bytes();
    }

    /// Base (no-witness) bytes of every entry.
    size_t base_bytes() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_base_bytes;
    }

    /// Base + witness bytes of every entry, and what is held for MWEB parts
    /// (MempoolEntry::pool_bytes): the unit of the pool's size cap.
    size_t total_bytes() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_total_bytes;
    }

    size_t max_txs() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_max_txs;
    }

    /// Entries in the unanchored class, and their base + witness bytes.
    size_t unanchored_entries() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_unanchored.size();
    }
    size_t unanchored_bytes() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_unanchored_bytes;
    }
    bool is_unanchored(const uint256& txid) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_pool.find(txid);
        return it != m_pool.end() && it->second.unanchored;
    }

    /// Transactions in the extra-txn ring (EXTRA_TXN_KEPT).
    size_t extra_txn_size() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_extra_txn.size();
    }

    /// Wire bytes (base + witness) of the priced (fee_known) transactions:
    /// what a selection can take, in the unit TemplateBuilder counts a
    /// selected tx. An unpriced (quarantined) tx enters no template, nor
    /// does one with an MWEB part. The pool's cap counts every entry
    /// (total_bytes()).
    uint64_t priced_bytes() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        uint64_t sum = 0;
        for (const auto& [txid, entry] : m_pool) {
            if (entry.fee_known && !entry.mweb)
                sum += uint64_t{entry.base_size} + entry.witness_size;
        }
        return sum;
    }

    /// Sum of all known fees across mempool transactions.
    uint64_t total_fees() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        uint64_t sum = 0;
        for (const auto& [txid, entry] : m_pool) {
            if (entry.fee_known)
                sum += entry.fee;
        }
        return sum;
    }

    /// Nodes in the feerate index: one per priced entry (priced_count()).
    size_t feerate_index_size() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_feerate_index.size();
    }

    /// Entries whose fee is known.
    size_t priced_count() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        size_t n = 0;
        for (const auto& [txid, entry] : m_pool)
            n += entry.fee_known ? 1 : 0;
        return n;
    }

    /// The memory bounds: {"entries", "max_txs", "total_bytes" (base +
    /// witness, the size cap's unit), "base_bytes", "max_bytes",
    /// "unanchored": {"entries", "bytes", "max_entries", "expire_secs"},
    /// "unanchored_expired", "unanchored_evicted", "count_cap_evicted",
    /// "total_cap_evicted" (entries removed, descendants included),
    /// "extra_txn": {"entries", "bytes"}, "mweb": {"entries", "bytes" (held
    /// for their MWEB parts), "block_records"}, "peers_top3": [{"txs", "bytes",
    /// "unanchored"}] (the senders holding the most bytes; their addresses
    /// are in the log line only)}.
    nlohmann::json memory_stats_json() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        nlohmann::json top = nlohmann::json::array();
        for (const auto& [peer, held] : peers_top_locked(3))
            top.push_back({{"txs", held.txs}, {"bytes", held.bytes}, {"unanchored", held.unanchored}});
        return {
            {"entries", m_pool.size()},
            {"max_txs", m_max_txs},
            {"total_bytes", m_total_bytes},
            {"base_bytes", m_base_bytes},
            {"max_bytes", m_max_bytes},
            {"unanchored", {{"entries", m_unanchored.size()}, {"bytes", m_unanchored_bytes},
                            {"max_entries", UNANCHORED_MAX_ENTRIES}, {"expire_secs", UNANCHORED_EXPIRE_SECS}}},
            {"unanchored_expired", m_stats.unanchored_expired.load(std::memory_order_relaxed)},
            {"unanchored_evicted", m_stats.unanchored_evicted.load(std::memory_order_relaxed)},
            {"count_cap_evicted", m_stats.count_cap_evicted.load(std::memory_order_relaxed)},
            {"total_cap_evicted", m_stats.total_cap_evicted.load(std::memory_order_relaxed)},
            {"extra_txn", {{"entries", m_extra_txn.size()}, {"bytes", m_extra_txn_bytes}}},
            {"mweb", {{"entries", m_mweb_txids.size()}, {"bytes", m_mweb_bytes},
                      {"block_records", m_mweb_records.size()}}},
            {"peers_top3", std::move(top)},
        };
    }

    /// Header hash of the last block remove_for_block() ran for (null = none).
    uint256 last_block_hash() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_last_block_hash;
    }

    /// How many cleaned blocks cleaned_for() remembers: late copies of older
    /// blocks and stale siblings' bodies are cleaned after the tip's too, so
    /// the tip's entry must outlive a burst of them (#2136).
    static constexpr size_t CLEANED_BLOCKS_KEPT = 32;

    /// True when remove_for_block() ran for `block_hash` (one of the last
    /// CLEANED_BLOCKS_KEPT blocks it saw): the txs that block confirmed are
    /// gone. Late copies of an older block or a stale sibling's body also run
    /// through remove_for_block after the tip's, so the tip need not be the
    /// last one.
    bool cleaned_for(const uint256& block_hash) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return std::find(m_cleaned_blocks.begin(), m_cleaned_blocks.end(), block_hash)
            != m_cleaned_blocks.end();
    }

    /// Unix time of the last remove_for_block() (0 = never).
    time_t last_cleaned_time() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_last_cleaned_time;
    }

    /// What a block transaction may be: inputs and outputs, no MWEB part,
    /// not a HogEx, no pegin output (the template side of admit()'s rules).
    static bool block_can_carry(const MutableTransaction& tx) {
        if (tx.vin.empty() || tx.vout.empty() || tx.HasMWEBTx() || tx.m_hogEx)
            return false;
        for (const auto& out : tx.vout)
            if (mweb_wire::pegin_kernel_of(out.scriptPubKey))
                return false;
        return true;
    }

    std::optional<MempoolEntry> get_entry(const uint256& txid) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_pool.find(txid);
        if (it == m_pool.end()) return std::nullopt;
        return it->second;
    }

    /// Up to max_weight BIP141 weight units of transactions in arrival order
    /// (oldest first), without feerates (the test/ suites). The selection's
    /// belt holds here too: no tx no block can carry (an MWEB part, witness
    /// data on a chain without segwit, an outpoint spent twice within it),
    /// and with script checks on, none whose scripts have not passed under
    /// the next block's flags (and none at all while they are required and
    /// not set). No production caller: templates use get_sorted_txs_with_fees.
    std::vector<MutableTransaction> get_sorted_txs(uint32_t max_weight) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<MutableTransaction> result;
        uint32_t total_weight = 0;
        if (m_require_script_flags.load() && !m_script_flags)
            return result;
        const uint32_t need = m_script_flags ? m_script_flags(spend_height_locked()) : 0;
        for (const auto& [ts, txid] : m_time_index) {
            auto it = m_pool.find(txid);
            if (it == m_pool.end())
                continue;
            const auto& entry = it->second;
            if (entry.dup_inputs || !block_can_carry(entry.tx) || (!m_witness && entry.tx.HasWitness()))
                continue;
            if (m_script_flags && (!entry.scripts_ok || (entry.verified_flags & need) != need))
                continue;
            if (total_weight + entry.weight > max_weight)
                continue;
            total_weight += entry.weight;
            result.push_back(entry.tx);
        }
        return result;
    }

    /// Result struct for fee-aware transaction selection.
    struct SelectedTx {
        MutableTransaction tx;
        uint64_t fee{0};
        bool     fee_known{false};
    };

    /// What a template already holds before the selection runs: the
    /// outpoints it spends (no selected tx spends one again: the HogEx's own
    /// inputs) and the txids it carries (never selected again; a pool tx
    /// that spends one of their outputs may follow them).
    /// Priced txs a selection left out because no block on this view can
    /// carry them yet (UNDERFILL split): `relay_waiting`, its senders do not
    /// qualify yet (enable_relay_quorum); `scripts_pending`, its scripts have
    /// not passed under the flags of the block being built (set_script_flags,
    /// or every priced tx while require_script_flags holds and none are set);
    /// `parent_unselected`, an input's parent is in the pool but not in the
    /// template (an unpriced parent, or one left out itself); `coin_absent`,
    /// an input in neither the pool nor the view (nor the template's seed).
    /// A tx counts in the first of these that applies. Counted after the
    /// selection; the selection is unchanged.
    struct LeftOut {
        uint64_t txs{0};
        uint64_t bytes{0};   // wire bytes (base + witness), as priced_bytes counts them
        uint64_t fee{0};
    };
    struct SelectionLeftOut {
        LeftOut parent_unselected;
        LeftOut coin_absent;
        LeftOut relay_waiting;
        LeftOut scripts_pending;
        // The split is scanned only for a selection the UNDERFILL guard could
        // warn on (under LEFT_OUT_SCAN_BELOW_BYTES); a full block skips it.
        bool scanned{false};
        // View lookups the scan made (each may read LevelDB on a cache miss):
        // at most LEFT_OUT_MAX_COIN_LOOKUPS. Past the cap a tx is checked for
        // an unselected parent only, and `capped` is set.
        uint64_t coin_lookups{0};
        bool capped{false};
    };
    // The left-out split's only reader is the UNDERFILL guard, which warns on
    // a near-empty template only (TemplateBuilder::UNDERFILL_MIN_FILL_BYTES,
    // static_asserted equal there). A selection at or over this many wire
    // bytes is not scanned: master skipped those txs once the block was full.
    static constexpr uint64_t LEFT_OUT_SCAN_BELOW_BYTES = 50'000;
    static constexpr uint64_t LEFT_OUT_MAX_COIN_LOOKUPS = 2'048;

    struct SelectionSeed {
        std::set<std::pair<uint256, uint32_t>> consumed;
        std::set<uint256> in_template;
        // Sigop cost the block already has outside the selection (the
        // coinbase, the HogEx, txs already in the template), under the
        // pool's rules: the selection keeps the total within the limit.
        int64_t sigop_cost{0};
    };

    /// A coin with the HogAddr script (OP_8 PUSH32, a HogEx output 0): the
    /// next block's HogEx spends it as its vin[0], and no other tx of a
    /// valid block can.
    static bool is_hogaddr_coin(const core::coin::Coin& coin) {
        return mweb_wire::is_hogaddr(coin.scriptPubKey);
    }

    /// True when an input of `tx` is a HogAddr coin in `utxo`.
    static bool spends_hogaddr(const MutableTransaction& tx, core::coin::UTXOViewCache* utxo) {
        if (!utxo)
            return false;
        for (const auto& vin : tx.vin) {
            core::coin::Coin coin;
            if (utxo->get_coin(core::coin::Outpoint(vin.prevout.hash, vin.prevout.index), coin)
                && is_hogaddr_coin(coin))
                return true;
        }
        return false;
    }

    /// Return transactions sorted by feerate (highest first), up to max_weight.
    /// Only priced (fee_known) transactions are selected: with a view built
    /// from genesis an unpriced tx is an orphan, a premature spend or a
    /// money-range failure, none of which may enter a block. No view, no
    /// selection: nothing can be shown to spend an unspent coin.
    /// Returns total_fees across all selected transactions.
    ///
    /// #1437 — template validity: the selected set MUST be a self-consistent
    /// block body or the daemon rejects the whole template
    /// (bad-txns-inputs-missingorspent) and the found block is LOST. Two hazards
    /// the naive highest-feerate-first pass admits:
    ///   (a) child-without-parent — an input funded by another MEMPOOL tx (the
    ///       parent) selected AFTER the child, or not selected at all. A block
    ///       must place every parent before its children; a CPFP child normally
    ///       out-feerates its parent, so pure feerate order emits the child
    ///       first. Fix: a tx is admissible only once every one of its in-
    ///       mempool parents is already selected (parents-before-children), and
    ///       a fixed-point re-scan lets the high-feerate child still land in a
    ///       later pass — never dropped, never mis-ordered.
    ///   (b) intra-template double-spend — m_spent_outputs keeps only the LAST
    ///       writer per outpoint, so two mempool txs spending the same outpoint
    ///       both stay selectable. An outpoint may be spent by at most one tx in
    ///       a block. Fix: a per-template consumed-outpoint set (shared across
    ///       both passes) refuses the second spender.
    /// Reward-neutral: total_fees sums only INCLUDED txs' known fees, so
    /// coinbasevalue tracks exactly the txs that ship.
    /// With `final_at` (the template's height and its parent's median time
    /// past) a tx not final in that block is not selected (litecoind
    /// BlockAssembler::TestPackageTransactions, IsFinalTx): a no-op while
    /// admission checks finality, but a reorg can lower the next height.
    /// On a chain that enforces BIP68 it also leaves out a tx whose relative
    /// lock-times that block does not satisfy (ConnectBlock's SequenceLocks;
    /// litecoind's mempool keeps only txs that satisfy them at the next
    /// block): a coin from the view at its height, one of a parent in the
    /// template at the template's height, times from final_at's mtp_at.
    /// With `seed` the selection starts from what the template already holds
    /// (SelectionSeed: at least the HogEx's inputs); those txs are not in the
    /// result, nor in total_fees. A HogAddr coin is never spent by a
    /// selected tx.
    /// With `left_out` it also receives the selection's SelectionLeftOut (the
    /// stats keep the last one).
    std::pair<std::vector<SelectedTx>, uint64_t>
    get_sorted_txs_with_fees(uint32_t max_weight,
                             std::optional<LockTimeCutoff> final_at = std::nullopt,
                             const SelectionSeed* seed = nullptr,
                             SelectionLeftOut* left_out = nullptr) const {
        std::lock_guard<std::mutex> lock(m_mutex);

        std::vector<SelectedTx> result;
        uint64_t total_fees = 0;
        uint32_t total_weight = 0;
        // Script checks required (require_script_flags) and not set: no tx.
        if (m_require_script_flags.load() && !m_script_flags) {
            m_stats.template_scripts_unset.fetch_add(1, std::memory_order_relaxed);
            // Once each: a WARNING while the pool holds no tx (no feed yet),
            // an ERROR once it holds txs its templates leave out.
            if (m_pool.empty()) {
                if (!m_scripts_unset_warned.exchange(true))
                    LOG_WARNING << "[EMB-" << (is_dogecoin(m_limits) ? "DOGE" : "LTC")
                                << "] Mempool: script checks are required and not set"
                                << " (set_script_flags): its templates carry no transactions"
                                << " (the pool holds none)";
            } else if (!m_scripts_unset_logged.exchange(true)) {
                LOG_ERROR << "[EMB-" << (is_dogecoin(m_limits) ? "DOGE" : "LTC")
                          << "] Mempool: script checks are required and not set"
                          << " (set_script_flags): its templates carry no transactions";
            }
            // Every priced tx waits for its scripts (the UNDERFILL split).
            SelectionLeftOut lo;
            lo.scanned = true;
            for (const auto& [txid, entry] : m_pool)
                if (entry.fee_known && !entry.mweb)
                    count_left_out(lo.scripts_pending, entry);
            publish_left_out(lo, left_out);
            return {std::move(result), total_fees};
        }
        std::set<uint256> selected;
        // Per-template consumed outpoints: one entry per input of every
        // selected tx, so no outpoint is spent twice.
        std::set<std::pair<uint256, uint32_t>> consumed;
        // The block's sigop cost so far (what the template holds outside the
        // selection) and its limit under the pool's rules.
        int64_t sigop_used = 0;
        if (seed) {
            selected = seed->in_template;
            consumed = seed->consumed;
            sigop_used = std::max<int64_t>(seed->sigop_cost, 0);
        }
        const int64_t sigop_limit = m_sigop_rules.max_block_cost;
        std::set<uint256> sigop_left_out;  // txs the sigop limit kept out of this selection
        uint64_t selected_wire_bytes = 0;   // base + witness of the txs this selection takes

        // The template's block for BIP68, its median times past looked up
        // once per height.
        std::map<uint32_t, std::optional<int64_t>> mtp_memo;
        std::optional<LockTimeCutoff> bip68_block;
        if (m_bip68 && final_at && final_at->height != 0) {
            bip68_block = LockTimeCutoff{final_at->height, final_at->mtp, {}};
            if (final_at->mtp_at)
                bip68_block->mtp_at = [&mtp_memo, f = final_at->mtp_at](uint32_t h) -> std::optional<int64_t> {
                    auto it = mtp_memo.find(h);
                    if (it == mtp_memo.end())
                        it = mtp_memo.emplace(h, f(h)).first;
                    return it->second;
                };
        }
        std::set<uint256> bip68_left_out;  // txs their relative lock-times kept out of this selection

        auto* utxo = m_utxo.load();
        if (!utxo)
            return {std::move(result), total_fees};  // no view, no selection

        // The height of the block being built (Core GetSpendHeight): the
        // template's own when given, else the pool's height + 1 (0: unknown,
        // maturity unchecked). The pool's height follows the UTXO view and
        // can be above the template's after a reorg onto a lower branch.
        const uint32_t spend_height = (final_at && final_at->height != 0) ? final_at->height
                                    : (m_tip_height > 0 ? m_tip_height + 1 : 0);

        // Belt under admit(): a tx no block can carry (an MWEB part, witness
        // data on a chain without segwit, an outpoint spent twice within it,
        // MempoolEntry::dup_inputs) never joins a template, however it
        // reached the pool. Counted per template; expected 0.
        std::set<uint256> barred;
        for (const auto& [txid, entry] : m_pool)
            if (!entry.mweb && (!block_can_carry(entry.tx) || (!m_witness && entry.tx.HasWitness())
                || entry.dup_inputs))
                barred.insert(txid);
        if (!barred.empty()) {
            m_stats.template_tx_dropped.fetch_add(barred.size(), std::memory_order_relaxed);
            LOG_WARNING << "[EMB] Mempool: " << barred.size()
                        << " tx(s) no block can carry kept out of the template";
        }
        // Entries with an MWEB part: these templates hold no MWEB data, so
        // they and their children wait in the pool. In no left-out count.
        barred.insert(m_mweb_txids.begin(), m_mweb_txids.end());
        // Relay eligibility (enable_relay_quorum): a tx whose senders do not
        // qualify is kept out, judged by the stored copy's wtxid; its
        // descendants wait (parents before children below).
        std::set<uint256> relay_held, scripts_held;   // the UNDERFILL split's first buckets
        if (m_relay_quorum_on.load()) {
            uint64_t ineligible = 0;
            for (const auto& [txid, entry] : m_pool)
                if (!barred.count(txid) && !m_relay_quorum.eligible(entry.wtxid)) {
                    barred.insert(txid);
                    relay_held.insert(txid);
                    ++ineligible;
                }
            if (ineligible)
                m_stats.relay_ineligible_skipped.fetch_add(ineligible, std::memory_order_relaxed);
        }
        // Script checks (set_script_flags): a tx is taken only once its
        // scripts passed under the flags of the block being built; its
        // descendants wait (parents before children below).
        if (m_script_flags) {
            const uint32_t need = m_script_flags(spend_height);
            uint64_t unverified = 0;
            for (const auto& [txid, entry] : m_pool)
                if (!barred.count(txid) && (!entry.scripts_ok || (entry.verified_flags & need) != need)) {
                    barred.insert(txid);
                    scripts_held.insert(txid);
                    ++unverified;
                }
            if (unverified)
                m_stats.template_unverified_left_out.fetch_add(unverified, std::memory_order_relaxed);
        }

        // Can `entry` join the template given the current selection state?
        //   - refuse if any input outpoint is already consumed (double-spend)
        //   - if an input is funded by another MEMPOOL tx (parent), that parent
        //     must already be selected (topological: parents before children);
        //     otherwise defer — a later fixed-point pass admits it once the
        //     parent lands.
        //   - an input in neither the UTXO set nor a mempool parent is
        //     stale/orphan — refuse.
        auto admissible = [&](const MempoolEntry& entry) -> bool {
            if (barred.count(entry.txid))
                return false;
            if (final_at && final_at->height != 0
                && !is_final_tx(entry.tx, final_at->height, final_at->mtp))
                return false;
            for (const auto& vin : entry.tx.vin) {
                std::pair<uint256, uint32_t> op(vin.prevout.hash, vin.prevout.index);
                if (consumed.count(op)) return false;  // intra-template double-spend

                auto parent = m_pool.find(vin.prevout.hash);
                const bool has_mempool_parent =
                    parent != m_pool.end() &&
                    vin.prevout.index < parent->second.tx.vout.size();

                if (has_mempool_parent) {
                    if (!selected.count(vin.prevout.hash))
                        return false;  // parent not yet in template — defer
                } else {
                    core::coin::Outpoint uop(vin.prevout.hash, vin.prevout.index);
                    core::coin::Coin coin;
                    if (!utxo->get_coin(uop, coin))
                        return false;  // absent from UTXO and mempool — stale
                    if (is_hogaddr_coin(coin))
                        return false;  // only the HogEx spends a HogAddr
                    // Not spendable in the block being built.
                    if (spend_height != 0 && !coin.is_mature(spend_height, m_limits))
                        return false;
                }
            }
            if (bip68_block && has_sequence_locks(entry.tx)) {
                const auto l = calculate_sequence_locks(entry.tx, [&](size_t i) -> std::optional<uint32_t> {
                    const auto& prevout = entry.tx.vin[i].prevout;
                    if (m_pool.count(prevout.hash))
                        return bip68_block->height;  // a parent in this template
                    core::coin::Coin coin;
                    if (utxo->get_coin(core::coin::Outpoint(prevout.hash, prevout.index), coin))
                        return coin.height;
                    return std::nullopt;
                }, *bip68_block);
                if (!l || !evaluate_sequence_locks(*bip68_block, *l)) {
                    bip68_left_out.insert(entry.txid);
                    return false;
                }
            }
            return true;
        };

        // Pass 1: fixed-point selection over the feerate index (highest first).
        // Each pass admits every currently-admissible fee-known tx; passes
        // repeat until one adds nothing, so a high-feerate CPFP child admitted
        // only after its lower-feerate parent still lands — parent first, never
        // dropped. Bounded by the tx count (each pass adds ≥1 or terminates).
        bool progress = true;
        while (progress) {
            progress = false;
            for (auto it = m_feerate_index.begin(); it != m_feerate_index.end(); ++it) {
                if (selected.count(it->second)) continue;  // already in template
                auto pit = m_pool.find(it->second);
                if (pit == m_pool.end()) continue;
                const auto& entry = pit->second;
                if (!entry.fee_known) continue;
                if (total_weight + entry.weight > max_weight) continue;
                if (!admissible(entry)) continue;
                // The block's sigop cost stays within the chain's limit
                // (litecoind / dogecoind ConnectBlock: bad-blk-sigops); a tx
                // whose cost is not known is left out.
                const std::optional<int64_t> cost = entry.sigop_cost >= 0
                    ? std::optional<int64_t>(entry.sigop_cost) : entry_sigop_cost_locked(entry, utxo);
                if (!cost || sigop_used + *cost > sigop_limit) {
                    sigop_left_out.insert(entry.txid);
                    continue;
                }

                sigop_used += *cost;
                sigop_left_out.erase(entry.txid);
                total_weight += entry.weight;
                total_fees += entry.fee;
                selected_wire_bytes += uint64_t{entry.base_size} + entry.witness_size;
                result.push_back({entry.tx, entry.fee, true});
                selected.insert(entry.txid);
                for (const auto& vin : entry.tx.vin)
                    consumed.emplace(vin.prevout.hash, vin.prevout.index);
                progress = true;
            }
        }
        if (!sigop_left_out.empty())
            m_stats.template_sigop_skipped.fetch_add(sigop_left_out.size(), std::memory_order_relaxed);
        if (!bip68_left_out.empty())
            m_stats.template_bip68_skipped.fetch_add(bip68_left_out.size(), std::memory_order_relaxed);
        m_stats.template_sigop_cost.store(sigop_used, std::memory_order_relaxed);

        // UNDERFILL split: priced txs this selection left out, by why it
        // cannot take them here (counted, not selected differently):
        //   relay_waiting / scripts_pending: the pool's own gates above held
        //     the tx itself (its senders, its scripts);
        //   parent_unselected: an input from a pool tx the selection did not
        //     take: an unpriced parent, or a priced parent itself left out
        //     (weight, sigops, BIP68, finality);
        //   coin_absent: a confirmed input the view does not hold.
        // Scanned only when the selection is under LEFT_OUT_SCAN_BELOW_BYTES
        // (the guard reads it only then), with at most
        // LEFT_OUT_MAX_COIN_LOOKUPS view lookups: this runs under the pool
        // mutex on every rebuild.
        SelectionLeftOut lo;
        if (selected_wire_bytes < LEFT_OUT_SCAN_BELOW_BYTES) {
            lo.scanned = true;
            for (const auto& [txid, entry] : m_pool) {
                if (!entry.fee_known || entry.mweb || selected.count(txid))
                    continue;
                if (relay_held.count(txid)) {
                    count_left_out(lo.relay_waiting, entry);
                    continue;
                }
                if (scripts_held.count(txid)) {
                    count_left_out(lo.scripts_pending, entry);
                    continue;
                }
                bool parent_out = false, coin_out = false;
                for (const auto& vin : entry.tx.vin) {
                    auto parent = m_pool.find(vin.prevout.hash);
                    if (parent != m_pool.end() && vin.prevout.index < parent->second.tx.vout.size()) {
                        if (!selected.count(vin.prevout.hash)) {
                            parent_out = true;   // the first bucket: decided
                            break;
                        }
                    } else if (!coin_out && !selected.count(vin.prevout.hash)) {
                        if (lo.coin_lookups >= LEFT_OUT_MAX_COIN_LOOKUPS) {
                            lo.capped = true;
                            continue;
                        }
                        ++lo.coin_lookups;
                        core::coin::Coin coin;
                        if (!utxo->get_coin(core::coin::Outpoint(vin.prevout.hash, vin.prevout.index), coin))
                            coin_out = true;
                    }
                }
                LeftOut* bucket = parent_out ? &lo.parent_unselected : coin_out ? &lo.coin_absent : nullptr;
                if (bucket)
                    count_left_out(*bucket, entry);
            }
        }
        publish_left_out(lo, left_out);

        return {std::move(result), total_fees};
    }

    /// One priced tx into a bucket of the UNDERFILL split.
    static void count_left_out(LeftOut& bucket, const MempoolEntry& entry) {
        ++bucket.txs;
        bucket.bytes += uint64_t{entry.base_size} + entry.witness_size;
        bucket.fee += entry.fee;
    }

    /// The split of the last selection: into the stats, and to `out` if given.
    void publish_left_out(const SelectionLeftOut& lo, SelectionLeftOut* out) const {
        m_stats.left_parent_txs.store(lo.parent_unselected.txs, std::memory_order_relaxed);
        m_stats.left_parent_bytes.store(lo.parent_unselected.bytes, std::memory_order_relaxed);
        m_stats.left_parent_fee.store(lo.parent_unselected.fee, std::memory_order_relaxed);
        m_stats.left_coin_txs.store(lo.coin_absent.txs, std::memory_order_relaxed);
        m_stats.left_coin_bytes.store(lo.coin_absent.bytes, std::memory_order_relaxed);
        m_stats.left_coin_fee.store(lo.coin_absent.fee, std::memory_order_relaxed);
        m_stats.left_relay_txs.store(lo.relay_waiting.txs, std::memory_order_relaxed);
        m_stats.left_relay_bytes.store(lo.relay_waiting.bytes, std::memory_order_relaxed);
        m_stats.left_relay_fee.store(lo.relay_waiting.fee, std::memory_order_relaxed);
        m_stats.left_script_txs.store(lo.scripts_pending.txs, std::memory_order_relaxed);
        m_stats.left_script_bytes.store(lo.scripts_pending.bytes, std::memory_order_relaxed);
        m_stats.left_script_fee.store(lo.scripts_pending.fee, std::memory_order_relaxed);
        m_stats.left_scanned.store(lo.scanned, std::memory_order_relaxed);
        m_stats.left_coin_lookups.store(lo.coin_lookups, std::memory_order_relaxed);
        m_stats.left_capped.store(lo.capped, std::memory_order_relaxed);
        if (out)
            *out = lo;
    }

    /// The selection without a finality cutoff, from `seed`.
    std::pair<std::vector<SelectedTx>, uint64_t>
    get_sorted_txs_with_fees(uint32_t max_weight, const SelectionSeed* seed) const {
        return get_sorted_txs_with_fees(max_weight, std::nullopt, seed);
    }

    /// Re-attempt fee computation for all transactions with fee_known=false,
    /// then admit the orphans whose parents a block confirmed.
    /// With a set built from genesis (anchor 0) an entry that still cannot
    /// be priced leaves the pool as admit() would treat it now: an input in
    /// neither the set nor the pool -> the orphan set; an invalid input
    /// (premature spend, money range) -> dropped. The pool then holds priced
    /// txs only (the one exception: a coinbase spend mature at the next
    /// height but not at the tip, priced at the next block).
    /// Call after a new block is connected (new UTXOs may resolve missing inputs).
    /// Returns the number of transactions whose fees were successfully computed.
    int recompute_unknown_fees(core::coin::UTXOViewCache* utxo) {
        if (!utxo) return 0;
        const int promoted = retry_orphans(utxo);
        for (int round = 0; round < 2; ++round) {
            const uint64_t g0 = utxo->generation();                               // T0
            const bool full_view = utxo->anchor_height() == 0;   // a view read: between the two stamps
            lookup_hook(LookupPass::Recompute, LookupPoint::BeforeSnapshot);
            RecomputeSnapshot snap;
            {                                                                     // T1
                std::lock_guard<std::mutex> lock(m_mutex);
                expire_unanchored_locked(now_locked());
                snap.tip_height = m_tip_height;
                snap.spend_height = spend_height_locked();
                const bool checks = m_script_flags && snap.spend_height != 0;
                const uint32_t need = checks ? m_script_flags(snap.spend_height) : 0;
                for (const auto& [txid, entry] : m_pool) {
                    if (!entry.fee_known)
                        snap.unpriced.push_back(SnapEntry{txid, entry.generation, snap_inputs_locked(entry.tx)});
                    else if (checks && needs_check(entry, need))
                        snap.checks.push_back(SnapEntry{txid, entry.generation, snap_inputs_locked(entry.tx)});
                }
            }
            lookup_hook(LookupPass::Recompute, LookupPoint::BeforeLookups);
            PrefetchedCoins coins;                                                // T2
            bool first = true;
            auto fetch = [&](const SnapEntry& e) {
                for (const auto& in : e.inputs) {
                    // A partial view: stop at the first input it lacks that
                    // no pool parent funds (pricing stops there too).
                    if (!prefetch(utxo, coins, in.op, LookupPass::Recompute, first) && !full_view && !in.pool_parent)
                        break;
                }
            };
            for (const auto& e : snap.unpriced)
                fetch(e);
            for (const auto& e : snap.checks)
                fetch(e);
            if (utxo->generation() != g0)
                continue;   // the view moved during the lookups: once more
            lookup_hook(LookupPass::Recompute, LookupPoint::BeforeDecide);
            std::unique_lock<std::mutex> lock(m_mutex);                           // T3
            int resolved = 0;
            auto jobs = recompute_apply_locked(snap, coins, full_view, promoted, resolved);
            lock.unlock();
            enqueue_collected(jobs);
            return resolved;
        }
        m_stats.lookups_view_moved.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }

    /// Mark every transaction fee-unknown (quarantined): revalidate_inputs
    /// skips it and recompute_unknown_fees prices it again from the UTXO set.
    /// For a UTXO set that was wiped and is being rebuilt: an input missing
    /// from the refilling set is not yet reconnected, not spent, so a priced
    /// transaction must not be evicted for it. Same as BIP110's
    /// Mempool::requarantine_all after a reorg. Returns how many were priced.
    /// An entry with an MWEB part keeps its fee (a coin's value follows from
    /// its outpoint) and is not counted; no pass here judges its inputs.
    int requarantine_all() {
        std::lock_guard<std::mutex> lock(m_mutex);
        int n = 0;
        m_feerate_index.clear();
        for (auto& [txid, entry] : m_pool) {
            if (entry.mweb) {
                m_feerate_index.emplace(entry.feerate(), txid);
                continue;
            }
            if (entry.fee_known)
                ++n;
            entry.fee_known = false;
            entry.fee = 0;
        }
        return n;
    }

    /// Re-validate all fee-known mempool transactions against the UTXO set.
    /// Evicts any transaction whose inputs are no longer in the UTXO set
    /// (i.e., were spent by a confirmed block but not caught by remove_for_block's
    /// conflict detection — e.g., when the spending tx wasn't tracked in m_spent_outputs).
    /// Call after remove_for_block() + UTXO connect to catch stale transactions.
    /// The coins are looked up without the pool lock (set_lookup_hook_for_test);
    /// a round the view moved under twice is left to the next call (0).
    /// Returns the number of evicted transactions.
    int revalidate_inputs(core::coin::UTXOViewCache* utxo) {
        if (!utxo) return 0;
        for (int round = 0; round < 2; ++round) {
            const uint64_t g0 = utxo->generation();                               // T0
            lookup_hook(LookupPass::Revalidate, LookupPoint::BeforeSnapshot);
            std::vector<SnapEntry> snap;
            uint32_t tip_height = 0;
            {                                                                     // T1
                std::lock_guard<std::mutex> lock(m_mutex);
                tip_height = m_tip_height;
                for (const auto& [txid, entry] : m_pool) {
                    if (!entry.fee_known) continue;  // already quarantined
                    if (entry.mweb) continue;        // its inputs: remove_for_mweb_block, the MWEB state
                    snap.push_back(SnapEntry{txid, entry.generation, snap_inputs_locked(entry.tx)});
                }
            }
            lookup_hook(LookupPass::Revalidate, LookupPoint::BeforeLookups);
            PrefetchedCoins coins;                                                // T2
            bool first = true;
            for (const auto& e : snap)
                for (const auto& in : e.inputs)
                    if (!in.pool_parent)
                        prefetch(utxo, coins, in.op, LookupPass::Revalidate, first);
            if (utxo->generation() != g0)
                continue;   // the view moved during the lookups: once more
            lookup_hook(LookupPass::Revalidate, LookupPoint::BeforeDecide);
            std::lock_guard<std::mutex> lock(m_mutex);                            // T3
            return revalidate_apply_locked(snap, coins, tip_height);
        }
        m_stats.lookups_view_moved.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }

    /// Snapshot of all txids currently in the pool.
    std::vector<uint256> all_txids() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<uint256> out;
        out.reserve(m_pool.size());
        for (auto& [txid, _] : m_pool)
            out.push_back(txid);
        return out;
    }

    /// Snapshot of all transactions as a txid→tx map (for compact block
    /// reconstruction): each as a block holds it, without its MWEB part; an
    /// MWEB-only tx is left out.
    std::map<uint256, MutableTransaction> all_txs_map() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::map<uint256, MutableTransaction> out;
        for (const auto& [txid, entry] : m_pool)
            if (auto tx = as_in_a_block(entry))
                out[txid] = std::move(*tx);
        return out;
    }

    /// Return all transactions keyed by wtxid (BIP 152 v2 compact block
    /// reconstruction; its one reader): the pool's, then the extra-txn
    /// ring's (class entries dropped lately, EXTRA_TXN_KEPT), as all_txs_map
    /// gives them.
    std::map<uint256, MutableTransaction> all_txs_map_wtxid() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::map<uint256, MutableTransaction> out;
        for (const auto& [txid, entry] : m_pool)
            if (auto tx = as_in_a_block(entry))
                out[compute_wtxid(*tx)] = std::move(*tx);
        for (const auto& x : m_extra_txn)
            out.emplace(x.wtxid, x.tx);
        return out;
    }

    // ─── Lightweight snapshot for explorer API ───────────────────────────

    /// Lightweight entry metadata (no MutableTransaction copy).
    struct MempoolEntrySummary {
        uint256  txid;
        uint32_t base_size{0};
        uint32_t weight{0};
        uint64_t fee{0};
        bool     fee_known{false};
        time_t   time_added{0};
        uint32_t n_vin{0};
        uint32_t n_vout{0};
        std::optional<double> mweb_feerate;  // of an entry with an MWEB part (MempoolEntry::feerate)
        double feerate() const {
            if (mweb_feerate)
                return *mweb_feerate;
            uint32_t vsize = (weight + 3) / 4;
            return (fee_known && vsize > 0) ? static_cast<double>(fee) / vsize : 0.0;
        }
    };

    /// Aggregate mempool statistics + sorted entry list.
    struct MempoolSummary {
        size_t   tx_count{0};
        size_t   total_bytes{0};
        uint64_t total_fees{0};
        uint32_t total_weight{0};
        size_t   fee_known_count{0};
        double   min_feerate{0};
        double   max_feerate{0};
        double   median_feerate{0};
        double   avg_feerate{0};
        time_t   oldest_time{0};
        std::vector<MempoolEntrySummary> entries;  // sorted by feerate descending
    };

    /// Build a lightweight snapshot: copies only metadata (no tx bodies),
    /// computes aggregates, sorts by feerate descending.  Single lock hold.
    MempoolSummary get_summary() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        MempoolSummary s;
        s.tx_count = m_pool.size();
        s.total_bytes = m_total_bytes;
        s.entries.reserve(m_pool.size());

        std::vector<double> feerates;  // for median computation
        double feerate_sum = 0;
        s.oldest_time = std::numeric_limits<time_t>::max();

        for (const auto& [id, e] : m_pool) {
            MempoolEntrySummary es;
            es.txid       = e.txid;
            es.base_size  = e.base_size;
            es.weight     = e.weight;
            es.fee        = e.fee;
            es.fee_known  = e.fee_known;
            es.time_added = e.time_added;
            es.n_vin      = static_cast<uint32_t>(e.tx.vin.size());
            es.n_vout     = static_cast<uint32_t>(e.tx.vout.size());
            if (e.mweb)
                es.mweb_feerate = e.feerate();
            s.total_weight += e.weight;
            if (e.fee_known) {
                s.total_fees += e.fee;
                ++s.fee_known_count;
                double fr = es.feerate();
                feerates.push_back(fr);
                feerate_sum += fr;
                if (fr < s.min_feerate || s.min_feerate == 0) s.min_feerate = fr;
                if (fr > s.max_feerate) s.max_feerate = fr;
            }
            if (e.time_added < s.oldest_time) s.oldest_time = e.time_added;
            s.entries.push_back(std::move(es));
        }

        // Sort by feerate descending
        std::sort(s.entries.begin(), s.entries.end(),
            [](const MempoolEntrySummary& a, const MempoolEntrySummary& b) {
                return a.feerate() > b.feerate();
            });

        // Median + average feerate
        if (!feerates.empty()) {
            std::sort(feerates.begin(), feerates.end());
            s.median_feerate = feerates[feerates.size() / 2];
            s.avg_feerate = feerate_sum / feerates.size();
        }
        if (s.tx_count == 0) s.oldest_time = 0;

        return s;
    }

private:
    // ─── Internal (caller holds mutex) ───────────────────────────────────

    /// What check_inputs_locked found.
    enum class Inputs { Ok, Missing, Invalid };

    /// Whether `block` satisfies the relative lock-times of `tx`
    /// (CheckSequenceLocks): an input's coin at its height in the view, an
    /// in-pool parent's at block.height (litecoind: an in-mempool coin
    /// confirms in the next block). nullopt when an input or a needed median
    /// time past is unknown.
    std::optional<bool> sequence_locks_ok_locked(const MutableTransaction& tx, core::coin::UTXOViewCache* utxo,
                                                 const LockTimeCutoff& block) const {
        if (!has_sequence_locks(tx))
            return true;
        const auto l = calculate_sequence_locks(tx, [&](size_t i) -> std::optional<uint32_t> {
            const auto& prevout = tx.vin[i].prevout;
            auto parent = m_pool.find(prevout.hash);
            if (parent != m_pool.end() && prevout.index < parent->second.tx.vout.size())
                return block.height;
            core::coin::Coin coin;
            if (utxo && utxo->get_coin(core::coin::Outpoint(prevout.hash, prevout.index), coin))
                return coin.height;
            return std::nullopt;
        }, block);
        if (!l)
            return std::nullopt;
        return evaluate_sequence_locks(block, *l);
    }

    /// The next block's height, at which admission judges coinbase / pegout
    /// maturity (Core GetSpendHeight = tip + 1): the header tip's next block
    /// once set_lock_time_cutoff named it, else the pool's height + 1 (0:
    /// unknown). Not the UTXO view's height + 1: during a fill the view lags
    /// the tip, and a spend maturing in between would be refused for good.
    uint32_t spend_height_locked() const {
        if (m_lock_time_cutoff.height != 0)
            return m_lock_time_cutoff.height;
        return m_tip_height > 0 ? m_tip_height + 1 : 0;
    }

    /// Core HaveInputs + CheckTxInputs against the view and the pool: every
    /// input in the view or an in-pool parent (else Missing, with the missing
    /// parents' txids); a view coin mature at the next block's height
    /// (spend_height_locked) and in money range; inputs cover outputs.
    /// `View`: the live view, or the coins a block-path pass looked up
    /// (PrefetchedCoins). `spend_height`: the height a pass read at its
    /// snapshot (the other overload reads it now).
    template <class View>
    Inputs check_inputs_locked(const MutableTransaction& tx, View* utxo, std::vector<uint256>& missing) const {
        return check_inputs_locked(tx, utxo, missing, spend_height_locked());
    }
    template <class View>
    Inputs check_inputs_locked(const MutableTransaction& tx, View* utxo, std::vector<uint256>& missing,
                               uint32_t spend_height) const {
        int64_t value_in = 0;
        for (const auto& vin : tx.vin) {
            core::coin::Outpoint op(vin.prevout.hash, vin.prevout.index);
            core::coin::Coin coin;
            int64_t v = 0;
            if (utxo->get_coin(op, coin)) {
                if (spend_height != 0 && !coin.is_mature(spend_height, m_limits))
                    return Inputs::Invalid;  // bad-txns-premature-spend-of-coinbase
                v = coin.value;
            } else {
                auto parent = m_pool.find(vin.prevout.hash);
                if (parent == m_pool.end() || vin.prevout.index >= parent->second.tx.vout.size()) {
                    if (std::find(missing.begin(), missing.end(), vin.prevout.hash) == missing.end())
                        missing.push_back(vin.prevout.hash);
                    continue;
                }
                v = parent->second.tx.vout[vin.prevout.index].value;
            }
            if (!core::coin::money_range(v, m_limits))
                return Inputs::Invalid;  // bad-txns-inputvalues-outofrange
            value_in += v;
            if (!core::coin::money_range(value_in, m_limits))
                return Inputs::Invalid;
        }
        if (!missing.empty())
            return Inputs::Missing;
        int64_t value_out = 0;
        for (const auto& vout : tx.vout) {
            if (!core::coin::money_range(vout.value, m_limits))
                return Inputs::Invalid;  // bad-txns-vout-toolarge / negative
            value_out += vout.value;
            if (!core::coin::money_range(value_out, m_limits))
                return Inputs::Invalid;
        }
        if (value_in < value_out)
            return Inputs::Invalid;  // bad-txns-in-belowout
        return Inputs::Ok;
    }

    struct Orphan {
        MutableTransaction   tx;
        time_t               time_added{0};
        std::vector<uint256> parents;  // the missing parents' txids
        std::string          from_peer; // its sender (Core: COrphanTx::fromPeer)
    };

    /// An orphan whose inputs are all known now, taken out to be admitted.
    struct ResolvedOrphan {
        uint256            txid;
        MutableTransaction tx;
        std::string        from_peer;
    };

    void park_orphan_locked(const MutableTransaction& tx, const uint256& txid,
                            const std::vector<uint256>& parents,
                            const std::string& from_peer = std::string()) {
        if (m_orphans.count(txid))
            return;
        uint32_t base_size = 0, witness_size = 0, weight = 0;
        compute_tx_weight(tx, base_size, witness_size, weight);
        if (weight >= MAX_ORPHAN_WEIGHT) {
            m_stats.orphans_dropped.fetch_add(1, std::memory_order_relaxed);
            m_relay_quorum.forget(compute_wtxid(tx));
            return;  // Core AddOrphanTx: ignoring large orphan
        }
        const time_t now = now_locked();
        expire_orphans_locked(now);
        while (m_orphans.size() >= MAX_ORPHANS) {
            // Core evicts a random orphan; the oldest goes here.
            auto oldest = m_orphans.begin();
            for (auto it = m_orphans.begin(); it != m_orphans.end(); ++it)
                if (it->second.time_added < oldest->second.time_added)
                    oldest = it;
            drop_orphan_locked(oldest->first);
            m_stats.orphans_dropped.fetch_add(1, std::memory_order_relaxed);
        }
        Orphan o;
        o.tx = tx;
        o.time_added = now;
        o.parents = parents;
        o.from_peer = from_peer;
        for (const auto& p : parents)
            m_orphans_by_parent.emplace(p, txid);
        m_orphans.emplace(txid, std::move(o));
    }

    /// An orphan that leaves for good (expired, evicted, confirmed or
    /// precluded by a block): its relay record goes with it. A promoted
    /// orphan keeps its record (erase_orphan_locked).
    void drop_orphan_locked(const uint256 txid) {
        auto it = m_orphans.find(txid);
        if (it == m_orphans.end())
            return;
        m_relay_quorum.forget(compute_wtxid(it->second.tx));
        erase_orphan_locked(txid);
    }

    void erase_orphan_locked(const uint256& txid) {
        auto it = m_orphans.find(txid);
        if (it == m_orphans.end())
            return;
        for (const auto& p : it->second.parents) {
            auto range = m_orphans_by_parent.equal_range(p);
            for (auto b = range.first; b != range.second;) {
                if (b->second == txid)
                    b = m_orphans_by_parent.erase(b);
                else
                    ++b;
            }
        }
        m_orphans.erase(it);
    }

    void expire_orphans_locked(time_t now) {
        std::vector<uint256> old;
        for (const auto& [txid, o] : m_orphans)
            if (o.time_added + ORPHAN_EXPIRE_SECS <= now)
                old.push_back(txid);
        for (const auto& txid : old) {
            drop_orphan_locked(txid);
            m_stats.orphans_dropped.fetch_add(1, std::memory_order_relaxed);
        }
    }

    /// A block confirmed or spent what an orphan would: drop it (Core
    /// erases the orphans a block includes or precludes).
    void erase_orphans_for_block_locked(const BlockType& block) {
        if (m_orphans.empty())
            return;
        std::set<std::pair<uint256, uint32_t>> spent;
        std::set<uint256> in_block;
        for (const auto& mtx : block.m_txs) {
            in_block.insert(compute_txid(mtx));
            for (const auto& vin : mtx.vin)
                spent.emplace(vin.prevout.hash, vin.prevout.index);
        }
        std::vector<uint256> gone;
        for (const auto& [txid, o] : m_orphans) {
            bool drop = in_block.count(txid) > 0;
            for (const auto& vin : o.tx.vin)
                drop = drop || spent.count({vin.prevout.hash, vin.prevout.index}) > 0;
            if (drop)
                gone.push_back(txid);
        }
        for (const auto& txid : gone)
            drop_orphan_locked(txid);
    }

    /// Every orphan's txid (caller holds the mutex).
    std::vector<uint256> all_orphans_locked() const {
        std::vector<uint256> all;
        all.reserve(m_orphans.size());
        for (const auto& [txid, o] : m_orphans)
            all.push_back(txid);
        return all;
    }

    /// Of `candidates`, take out of the orphan set those whose inputs now
    /// resolve (view or pool) or are invalid: admit_one decides about them.
    /// One still missing an input stays, with its expiry.
    /// With PrefetchedCoins, an orphan whose check needed a coin that was
    /// not looked up stays, as one still missing an input does.
    template <class View>
    std::vector<ResolvedOrphan>
    take_resolved_orphans_locked(const std::vector<uint256>& candidates, View* utxo) {
        return take_resolved_orphans_locked(candidates, utxo, spend_height_locked());
    }
    template <class View>
    std::vector<ResolvedOrphan>
    take_resolved_orphans_locked(const std::vector<uint256>& candidates, View* utxo, uint32_t spend_height) {
        std::vector<ResolvedOrphan> out;
        for (const auto& txid : candidates) {
            auto o = m_orphans.find(txid);
            if (o == m_orphans.end())
                continue;
            std::vector<uint256> missing;
            if constexpr (std::is_same_v<std::remove_const_t<View>, PrefetchedCoins>)
                utxo->reset_missed();
            const Inputs in = check_inputs_locked(o->second.tx, utxo, missing, spend_height);
            if constexpr (std::is_same_v<std::remove_const_t<View>, PrefetchedCoins>) {
                if (utxo->missed())
                    continue;   // undecided this round
            }
            if (in == Inputs::Missing)
                continue;
            out.push_back(ResolvedOrphan{txid, o->second.tx, o->second.from_peer});
            erase_orphan_locked(txid);
        }
        return out;
    }

    /// Admit the orphans waiting for `parent` (and theirs, in turn).
    /// Returns how many were admitted.
    int promote_orphans_of(const uint256& parent, core::coin::UTXOViewCache* utxo) {
        int admitted = 0;
        std::deque<uint256> work{parent};
        while (!work.empty()) {
            const uint256 p = work.front();
            work.pop_front();
            std::vector<ResolvedOrphan> waiting;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                std::vector<uint256> candidates;
                auto range = m_orphans_by_parent.equal_range(p);
                for (auto it = range.first; it != range.second; ++it)
                    candidates.push_back(it->second);
                waiting = take_resolved_orphans_locked(candidates, utxo);
            }
            for (const auto& [txid, tx, from_peer] : waiting) {
                const auto rr = admit_one(tx, utxo, /*count=*/false, from_peer);
                if (rr && rr->code == Reject::verify_backlog) {
                    std::lock_guard<std::mutex> lock(m_mutex);
                    park_orphan_locked(tx, txid, {}, from_peer);   // the next block's retry takes it again
                    continue;
                }
                if (!rr) {
                    ++admitted;
                    m_stats.orphans_promoted.fetch_add(1, std::memory_order_relaxed);
                    work.push_back(txid);
                }
            }
        }
        return admitted;
    }

    /// An entry's price: its fee and its sigop cost (-1: not known).
    struct Price {
        uint64_t fee{0};
        int64_t  sigop_cost{-1};
    };

    /// The price of a mempool entry from the view and in-pool parents, with
    /// MoneyRange checks and coinbase/pegout maturity at `tip_height`
    /// (0: not checked); nullopt when an input is in neither or a check
    /// fails. Writes nothing: a block-path pass commits a price only when
    /// its evaluation used looked-up coins alone (PrefetchedCoins::missed).
    /// Reference: LTC consensus/tx_verify.cpp CheckTxInputs()
    template <class View>
    std::optional<Price> price_of_locked(const MempoolEntry& entry, View* utxo, uint32_t tip_height) const {
        if (!utxo)
            return std::nullopt;
        int64_t value_in = 0;
        for (const auto& vin : entry.tx.vin) {
            core::coin::Outpoint op(vin.prevout.hash, vin.prevout.index);
            core::coin::Coin coin;
            if (utxo->get_coin(op, coin)) {
                // MoneyRange check on individual coin value
                if (!core::coin::money_range(coin.value, m_limits))
                    return std::nullopt;
                // Coinbase/pegout maturity check
                if (tip_height > 0 && !coin.is_mature(tip_height, m_limits))
                    return std::nullopt;  // premature spend
                value_in += coin.value;
                // MoneyRange check on accumulated value_in
                if (!core::coin::money_range(value_in, m_limits))
                    return std::nullopt;
            } else {
                // Not in UTXO — check parent mempool tx (CPFP)
                auto parent_it = m_pool.find(vin.prevout.hash);
                if (parent_it == m_pool.end() || vin.prevout.index >= parent_it->second.tx.vout.size())
                    return std::nullopt;  // in neither
                int64_t parent_val = parent_it->second.tx.vout[vin.prevout.index].value;
                if (!core::coin::money_range(parent_val, m_limits))
                    return std::nullopt;
                value_in += parent_val;
                if (!core::coin::money_range(value_in, m_limits))
                    return std::nullopt;
            }
        }

        // Sum outputs with overflow check
        int64_t value_out = 0;
        for (const auto& vout : entry.tx.vout) {
            value_out += vout.value;
            if (!core::coin::money_range(value_out, m_limits))
                return std::nullopt;
        }

        int64_t fee = value_in - value_out;
        if (fee < 0 || !core::coin::money_range(fee, m_limits))
            return std::nullopt;
        // Every prevout is known now: the sigop cost under the pool's rules.
        return Price{static_cast<uint64_t>(fee), entry_sigop_cost_locked(entry, utxo).value_or(-1)};
    }

    /// Compute fee for a mempool entry using UTXO + parent mempool lookups
    /// (price_of_locked at the pool's tip height) and write it: fee,
    /// fee_known, sigop_cost; fee 0 and fee_known false when it cannot.
    /// Returns true if fee was successfully computed.
    template <class View>
    bool compute_fee_locked(MempoolEntry& entry, View* utxo) {
        const auto price = price_of_locked(entry, utxo, m_tip_height);
        if (!price) {
            entry.fee = 0;
            entry.fee_known = false;
            return false;
        }
        entry.fee = price->fee;
        entry.fee_known = true;
        entry.sigop_cost = price->sigop_cost;
        return true;
    }

    /// The sigop cost of `entry` under the pool's rules, its prevout scripts
    /// from the view or from in-pool parents (nullopt: one is in neither).
    template <class View>
    std::optional<int64_t> entry_sigop_cost_locked(const MempoolEntry& entry, View* utxo) const {
        std::vector<std::vector<unsigned char>> spks(entry.tx.vin.size());
        std::vector<bool> found(entry.tx.vin.size(), false);
        for (size_t i = 0; i < entry.tx.vin.size(); ++i) {
            const auto& vin = entry.tx.vin[i];
            core::coin::Coin coin;
            if (utxo && utxo->get_coin(core::coin::Outpoint(vin.prevout.hash, vin.prevout.index), coin)) {
                spks[i] = coin.scriptPubKey.m_data;
                found[i] = true;
                continue;
            }
            auto parent = m_pool.find(vin.prevout.hash);
            if (parent != m_pool.end() && vin.prevout.index < parent->second.tx.vout.size()) {
                spks[i] = parent->second.tx.vout[vin.prevout.index].scriptPubKey.m_data;
                found[i] = true;
            }
        }
        return tx_sigop_cost(entry.tx, m_sigop_rules, [&](size_t i) -> const std::vector<unsigned char>* {
            return found[i] ? &spks[i] : nullptr;
        });
    }

    void remove_tx_locked(const uint256& txid) {
        auto it = m_pool.find(txid);
        if (it == m_pool.end()) return;
        m_relay_quorum.forget(it->second.relay_key());   // every removal path (confirm, conflict, evict, expire) ends here
        m_pool_wtxids.erase(it->second.relay_key());

        account_erase_locked(it->second);

        // Clean up spent outputs index
        for (const auto& vin : it->second.tx.vin) {
            auto key = std::make_pair(vin.prevout.hash, vin.prevout.index);
            auto so = m_spent_outputs.find(key);
            if (so != m_spent_outputs.end() && so->second == txid) {
                m_spent_outputs.erase(so);
                continue;
            }
            auto others = m_other_spenders.equal_range(key);
            for (auto o = others.first; o != others.second; ++o) {
                if (o->second == txid) {
                    m_other_spenders.erase(o);
                    break;
                }
            }
        }
        if (it->second.mweb) {
            const MwebFacts& f = it->second.mweb->facts;
            m_mweb_txids.erase(txid);
            m_mweb_bytes -= it->second.mweb->held_bytes;
            for (const auto& id : f.kernel_ids)
                m_mweb_kernels.erase(id);
            for (const auto& id : f.spent_ids)
                m_mweb_spent.erase(id);
            for (const auto& o : f.outputs)
                m_mweb_outputs.erase(o.id);
        }

        // Remove from time index
        auto range = m_time_index.equal_range(it->second.time_added);
        for (auto ti = range.first; ti != range.second; ++ti) {
            if (ti->second == txid) {
                m_time_index.erase(ti);
                break;
            }
        }

        // Remove from feerate index
        if (it->second.fee_known) {
            auto fr_range = m_feerate_index.equal_range(it->second.feerate());
            for (auto fi = fr_range.first; fi != fr_range.second; ++fi) {
                if (fi->second == txid) {
                    m_feerate_index.erase(fi);
                    break;
                }
            }
        }

        m_pool.erase(it);
    }

    /// Fee unknown again (out of the feerate index): never selected until
    /// recompute_unknown_fees prices it.
    void unprice_locked(const uint256& txid) {
        auto it = m_pool.find(txid);
        if (it == m_pool.end() || !it->second.fee_known || it->second.mweb)
            return;
        auto fr_range = m_feerate_index.equal_range(it->second.feerate());
        for (auto fi = fr_range.first; fi != fr_range.second; ++fi) {
            if (fi->second == txid) {
                m_feerate_index.erase(fi);
                break;
            }
        }
        it->second.fee_known = false;
        it->second.fee = 0;
    }

    // What each sender's entries hold (empty key: none), for the gauges.
    struct PeerHeld {
        uint64_t txs{0};
        uint64_t bytes{0};
        uint64_t unanchored{0};
    };

    time_t now_locked() const {
        return m_clock ? m_clock() : std::time(nullptr);
    }

    /// Counted in, by sender: an entry's bytes, and its class membership.
    void account_add_locked(const MempoolEntry& e) {
        const size_t bytes = e.pool_bytes();
        m_total_bytes += bytes;
        m_base_bytes += e.base_size;
        auto& held = m_peer_held[e.from_peer];
        ++held.txs;
        held.bytes += bytes;
        if (e.unanchored) {
            m_unanchored.insert(e.txid);
            m_unanchored_bytes += bytes;
            ++held.unanchored;
        }
    }

    void account_erase_locked(const MempoolEntry& e) {
        const size_t bytes = e.pool_bytes();
        m_total_bytes -= bytes;
        m_base_bytes -= e.base_size;
        auto held = m_peer_held.find(e.from_peer);
        if (held != m_peer_held.end()) {
            --held->second.txs;
            held->second.bytes -= bytes;
            if (e.unanchored)
                --held->second.unanchored;
            if (held->second.txs == 0)
                m_peer_held.erase(held);
        }
        if (e.unanchored) {
            m_unanchored.erase(e.txid);
            m_unanchored_bytes -= bytes;
        }
    }

    /// Out of the class (priced, no in-pool parent in it).
    void class_leave_locked(MempoolEntry& e) {
        if (!e.unanchored)
            return;
        const size_t bytes = e.pool_bytes();
        e.unanchored = false;
        m_unanchored.erase(e.txid);
        m_unanchored_bytes -= bytes;
        auto held = m_peer_held.find(e.from_peer);
        if (held != m_peer_held.end())
            --held->second.unanchored;
    }

    bool has_unanchored_parent_locked(const MempoolEntry& e) const {
        bool found = false;
        for_each_parent_locked(e, [&](const uint256& p) { found = found || m_pool.at(p).unanchored; });
        return found;
    }

    // ── Links between entries: ordinary coins and MWEB outputs ─────────────

    /// Every in-pool tx an input of `e` names (`e` itself need not be in the
    /// pool); one that funds several inputs comes several times.
    template <class F>
    void for_each_parent_locked(const MempoolEntry& e, F&& f) const {
        for (const auto& vin : e.tx.vin)
            if (m_pool.count(vin.prevout.hash))
                f(vin.prevout.hash);
        if (!e.mweb)
            return;
        for (const auto& id : e.mweb->facts.spent_ids) {
            auto p = m_mweb_outputs.find(id);
            if (p != m_mweb_outputs.end())
                f(p->second);
        }
    }

    /// f(n, spender) for the entries that spend the ordinary output `n` of
    /// `txid`, n ascending: the one m_spent_outputs names, and with
    /// every_spender those it does not name.
    template <class F>
    void for_each_spend_locked(const uint256& txid, bool every_spender, F&& f) const {
        for (auto so = m_spent_outputs.lower_bound({txid, 0}); so != m_spent_outputs.end() && so->first.first == txid; ++so)
            f(so->first.second, so->second);
        if (!every_spender)
            return;
        for (auto o = m_other_spenders.lower_bound({txid, 0}); o != m_other_spenders.end() && o->first.first == txid; ++o)
            f(o->first.second, o->second);
    }

    /// Every entry that spends the ordinary coin `op`.
    std::vector<uint256> spenders_locked(const std::pair<uint256, uint32_t>& op) const {
        std::vector<uint256> out;
        auto so = m_spent_outputs.find(op);
        if (so != m_spent_outputs.end())
            out.push_back(so->second);
        auto others = m_other_spenders.equal_range(op);
        for (auto o = others.first; o != others.second; ++o)
            out.push_back(o->second);
        return out;
    }

    /// The in-pool children of `e`: what spends its ordinary outputs (of an
    /// entry without an MWEB part the spender m_spent_outputs names) and its
    /// MWEB outputs.
    template <class F>
    void for_each_child_locked(const MempoolEntry& e, F&& f) const {
        const auto n_out = e.tx.vout.size();
        for_each_spend_locked(e.txid, e.mweb != nullptr, [&](uint32_t n, const uint256& child) {
            if (n < n_out)
                f(child);
        });
        if (!e.mweb)
            return;
        for (const auto& o : e.mweb->facts.outputs) {
            auto child = m_mweb_spent.find(o.id);
            if (child != m_mweb_spent.end())
                f(child->second);
        }
    }

    // ── Entries with an MWEB part ──────────────────────────────────────────

    static bool has_pegout(const MempoolEntry& e) { return e.mweb && e.mweb->facts.has_pegout; }

    /// A kernel, no id twice, and a fee in the money range: what the pool's
    /// maps and sums rely on.
    static bool facts_are_usable(const MwebFacts& f) {
        const auto distinct = [](std::vector<uint256> ids) {
            std::sort(ids.begin(), ids.end());
            return std::adjacent_find(ids.begin(), ids.end()) == ids.end();
        };
        std::vector<uint256> created;
        for (const auto& o : f.outputs)
            created.push_back(o.id);
        return !f.kernel_ids.empty() && distinct(f.kernel_ids) && distinct(f.spent_ids) && distinct(std::move(created))
            && f.fee >= 0 && f.vsize >= 0 && f.fee_per_kb >= 0;
    }

    /// Why the entries with an MWEB part keep a tx without one out: it
    /// spends a coin one of them spends (Core txn-mempool-conflict), or an
    /// output of one with a peg-out (immature, as in a block).
    std::optional<Reject::Code> against_mweb_entries_locked(const MutableTransaction& tx) const {
        if (m_mweb_txids.empty())
            return std::nullopt;
        for (const auto& vin : tx.vin) {
            auto so = m_spent_outputs.find({vin.prevout.hash, vin.prevout.index});
            if (so != m_spent_outputs.end() && m_mweb_txids.count(so->second))
                return Reject::mempool_conflict;
        }
        if (spends_pegout_entry_locked(tx))
            return Reject::inputs_invalid;
        return std::nullopt;
    }

    /// Whether an input of `tx` is an output of an entry with a peg-out.
    bool spends_pegout_entry_locked(const MutableTransaction& tx) const {
        return std::any_of(tx.vin.begin(), tx.vin.end(), [&](const auto& vin) {
            auto p = m_pool.find(vin.prevout.hash);
            return p != m_pool.end() && has_pegout(p->second);
        });
    }

    /// Whether any entry spends a coin, ordinary or MWEB, that `tx` spends.
    bool coin_is_spent_locked(const MutableTransaction& tx, const MwebFacts& f) const {
        return std::any_of(tx.vin.begin(), tx.vin.end(), [&](const auto& vin) {
                   return !spenders_locked({vin.prevout.hash, vin.prevout.index}).empty();
               })
            || std::any_of(f.spent_ids.begin(), f.spent_ids.end(),
                           [&](const uint256& id) { return m_mweb_spent.count(id) > 0; });
    }

    /// Core GetVirtualTransactionSize(weight, sigop cost) of an entry.
    static int64_t vsize_of(const MempoolEntry& e) {
        if (e.mweb)
            return e.mweb->facts.vsize;
        constexpr int64_t BYTES_PER_SIGOP = 20;   // policy/policy.h DEFAULT_BYTES_PER_SIGOP
        return (std::max<int64_t>(e.weight, std::max<int64_t>(e.sigop_cost, 0) * BYTES_PER_SIGOP) + 3) / 4;
    }

    /// Core MemPoolAccept::PreChecks' two tries (validation.cpp:806-828) with
    /// CTxMemPool::CalculateMemPoolAncestors (txmempool.cpp:158-222): the
    /// default limits; then, for a tx of at most EXTRA_DESCENDANT_VSIZE with
    /// one ancestor, one more descendant and that size more.
    bool chain_fits_locked(const MempoolEntry& entry) const {
        return ancestors_fit_locked(entry, MAX_CHAIN_TXS, MAX_CHAIN_TXS, MAX_CHAIN_VSIZE)
            || (vsize_of(entry) <= EXTRA_DESCENDANT_VSIZE
                && ancestors_fit_locked(entry, 2, MAX_CHAIN_TXS + 1, MAX_CHAIN_VSIZE + EXTRA_DESCENDANT_VSIZE));
    }
    bool ancestors_fit_locked(const MempoolEntry& entry, size_t max_ancestors, size_t max_descendants,
                              int64_t max_descendants_vsize) const {
        const int64_t own = vsize_of(entry);
        int64_t total = own;
        std::set<uint256> staged, ancestors;
        for_each_parent_locked(entry, [&](const uint256& p) { staged.insert(p); });
        if (staged.size() + 1 > max_ancestors)
            return false;
        while (!staged.empty()) {
            const uint256 txid = *staged.begin();
            staged.erase(staged.begin());
            ancestors.insert(txid);
            const MempoolEntry& e = m_pool.at(txid);
            total += vsize_of(e);
            if (total > MAX_CHAIN_VSIZE || !descendants_fit_locked(e, own, max_descendants, max_descendants_vsize))
                return false;
            for_each_parent_locked(e, [&](const uint256& p) {
                if (!ancestors.count(p))
                    staged.insert(p);
            });
            if (staged.size() + ancestors.size() + 1 > max_ancestors)
                return false;
        }
        return true;
    }
    /// `e` and its descendants, with one more of `added` virtual bytes.
    bool descendants_fit_locked(const MempoolEntry& e, int64_t added, size_t max_count, int64_t max_vsize) const {
        std::set<uint256> seen{e.txid};
        std::vector<uint256> work{e.txid};
        int64_t total = added;
        while (!work.empty()) {
            const MempoolEntry& d = m_pool.at(work.back());
            work.pop_back();
            total += vsize_of(d);
            for_each_child_locked(d, [&](const uint256& c) {
                if (seen.insert(c).second)
                    work.push_back(c);
            });
            if (total > max_vsize || seen.size() + 1 > max_count)
                return false;
        }
        return true;
    }

    /// The entries with an MWEB part and all their in-pool descendants.
    std::set<uint256> mweb_family_locked() const {
        std::set<uint256> family;
        std::vector<uint256> work(m_mweb_txids.begin(), m_mweb_txids.end());
        while (!work.empty()) {
            const uint256 txid = work.back();
            work.pop_back();
            if (family.insert(txid).second)
                for_each_child_locked(m_pool.at(txid), [&](const uint256& c) { work.push_back(c); });
        }
        return family;
    }

    /// What remove_for_block() keeps of a block.
    struct MwebBlockRecord {
        struct Tx {
            uint256 txid;
            std::vector<std::pair<uint256, uint32_t>> spends;
            bool ordinary_in_pool{false};   // it was in the pool, with no MWEB part
            std::vector<uint256> cut;       // held entries whose parent left as a conflict with this tx
        };
        uint256         block_hash;
        time_t          time{0};
        std::vector<Tx> txs;                // in the block's order
    };

    MwebBlockRecord& add_record_locked(const uint256& block_hash, const BlockType& block) {
        MwebBlockRecord r;
        r.block_hash = block_hash;
        r.time = now_locked();
        r.txs.reserve(block.m_txs.size());
        for (const auto& mtx : block.m_txs) {
            MwebBlockRecord::Tx t;
            t.txid = compute_txid(mtx);
            for (const auto& vin : mtx.vin)
                t.spends.emplace_back(vin.prevout.hash, vin.prevout.index);
            auto it = m_pool.find(t.txid);
            t.ordinary_in_pool = it != m_pool.end() && !it->second.mweb;
            r.txs.push_back(std::move(t));
        }
        m_mweb_records.push_back(std::move(r));
        if (m_mweb_records.size() > MWEB_BLOCK_RECORDS_KEPT)
            lose_oldest_record_locked();
        return m_mweb_records.back();
    }
    bool record_expired_locked(const MwebBlockRecord& r) const {
        return now_locked() - r.time >= MWEB_BLOCK_RECORD_SECS;
    }
    void drop_expired_records_locked() {
        while (!m_mweb_records.empty() && record_expired_locked(m_mweb_records.front()))
            lose_oldest_record_locked();
    }
    /// A block nobody will hear of again: the entries with an MWEB part and
    /// their descendants leave, and what the block's ordinary txs did to the
    /// rest is done.
    void lose_oldest_record_locked() {
        const MwebBlockRecord record = std::move(m_mweb_records.front());
        m_mweb_records.pop_front();
        remove_all_mweb_locked("no word on block " + record.block_hash.GetHex().substr(0, 16));
        clean_for_record_locked(record);
    }
    /// The block's ordinary txs leave, and what spends a coin the block
    /// spends, with all its descendants.
    void clean_for_record_locked(const MwebBlockRecord& record) {
        for (const auto& t : record.txs) {
            remove_tx_locked(t.txid);
            for (const auto& op : t.spends)
                for (const auto& spender : spenders_locked(op))
                    remove_with_descendants_locked(spender);
            for (const auto& child : t.cut)
                remove_with_descendants_locked(child);
        }
    }

    /// The entries the block-path passes leave alone now: mweb_family_locked()
    /// while a block waits for remove_for_mweb_block(), else none.
    std::set<uint256> held_for_mweb_block_locked() const {
        if (m_mweb_txids.empty() || m_mweb_records.empty() || record_expired_locked(m_mweb_records.back()))
            return {};
        return mweb_family_locked();
    }

    std::string self_check_locked() const {
        const auto at = [](const char* what, const uint256& txid) {
            return std::string(what) + " " + txid.GetHex().substr(0, 16);
        };
        size_t total = 0, base = 0, class_bytes = 0, held = 0, priced = 0, inputs = 0;
        size_t kernels = 0, spent = 0, created = 0, n_mweb = 0, n_class = 0;
        std::map<std::string, PeerHeld> peers;
        for (const auto& [txid, e] : m_pool) {
            if (e.txid != txid)
                return at("txid", txid);
            const size_t bytes = e.pool_bytes();
            total += bytes;
            base += e.base_size;
            auto& peer = peers[e.from_peer];
            ++peer.txs;
            peer.bytes += bytes;
            if (e.unanchored) {
                ++n_class;
                ++peer.unanchored;
                class_bytes += bytes;
                if (!m_unanchored.count(txid))
                    return at("class member not listed", txid);
            }
            if (!m_pool_wtxids.count(e.relay_key()))
                return at("relay key", txid);
            const auto listed = [&](const auto& index, const auto& key) {
                const auto range = index.equal_range(key);
                return std::count_if(range.first, range.second, [&](const auto& node) { return node.second == txid; });
            };
            if (listed(m_time_index, e.time_added) != 1)
                return at("time index", txid);
            if (listed(m_feerate_index, e.feerate()) != (e.fee_known ? 1 : 0))
                return at("feerate index", txid);
            priced += e.fee_known ? 1 : 0;

            std::set<std::pair<uint256, uint32_t>> ops;
            for (const auto& vin : e.tx.vin)
                ops.emplace(vin.prevout.hash, vin.prevout.index);
            inputs += ops.size();
            for (const auto& op : ops) {
                const auto by = spenders_locked(op);
                if (std::count(by.begin(), by.end(), txid) != 1)
                    return at("spent coin not listed", txid);
                if (e.mweb && by.size() != 1)
                    return at("a coin with two spenders, one with an MWEB part", txid);
                auto parent = m_pool.find(op.first);
                if (parent != m_pool.end() && has_pegout(parent->second))
                    return at("child of a tx with a peg-out", txid);
            }
            if (!e.mweb) {
                if (m_mweb_txids.count(txid))
                    return at("listed with an MWEB part", txid);
                continue;
            }
            ++n_mweb;
            const MwebFacts& f = e.mweb->facts;
            held += e.mweb->held_bytes;
            if (!m_mweb_txids.count(txid) || e.mweb->key != compute_tx_key(e.tx)
                || e.mweb->held_bytes != MwebPart::bytes_held(f, e.tx.mweb_tx_raw.size()))
                return at("MWEB part", txid);
            if (!e.fee_known || e.fee != static_cast<uint64_t>(f.fee) || !e.scripts_ok || e.check_queued)
                return at("MWEB fee or scripts", txid);
            const auto owns = [&](const std::map<uint256, uint256>& index, const uint256& id) {
                auto it = index.find(id);
                return it != index.end() && it->second == txid;
            };
            kernels += f.kernel_ids.size();
            spent += f.spent_ids.size();
            created += f.outputs.size();
            if (!std::all_of(f.kernel_ids.begin(), f.kernel_ids.end(), [&](const uint256& id) { return owns(m_mweb_kernels, id); })
                || !std::all_of(f.spent_ids.begin(), f.spent_ids.end(), [&](const uint256& id) { return owns(m_mweb_spent, id); })
                || !std::all_of(f.outputs.begin(), f.outputs.end(), [&](const MwebOutputPlace& o) { return owns(m_mweb_outputs, o.id); }))
                return at("MWEB index", txid);
            bool older = true;
            for_each_parent_locked(e, [&](const uint256& p) { older = older && m_pool.at(p).generation < e.generation; });
            if (!older)
                return at("parent added after its MWEB child", txid);
        }
        if (total != m_total_bytes || base != m_base_bytes || class_bytes != m_unanchored_bytes || held != m_mweb_bytes)
            return "byte sums";
        if (m_time_index.size() != m_pool.size() || m_feerate_index.size() != priced || m_pool_wtxids.size() != m_pool.size()
            || m_unanchored.size() != n_class || m_mweb_txids.size() != n_mweb)
            return "index sizes";
        if (m_spent_outputs.size() + m_other_spenders.size() != inputs || m_mweb_kernels.size() != kernels
            || m_mweb_spent.size() != spent || m_mweb_outputs.size() != created)
            return "coin and id maps";
        const bool same_peers = peers.size() == m_peer_held.size()
            && std::all_of(peers.begin(), peers.end(), [&](const auto& p) {
                   auto it = m_peer_held.find(p.first);
                   return it != m_peer_held.end() && it->second.txs == p.second.txs && it->second.bytes == p.second.bytes
                       && it->second.unanchored == p.second.unanchored;
               });
        return same_peers ? std::string() : "per-peer numbers";
    }

    size_t remove_all_mweb_locked(const std::string& why) {
        const size_t before = m_pool.size();
        while (!m_mweb_txids.empty()) {
            const uint256 txid = *m_mweb_txids.begin();
            remove_with_descendants_locked(txid);
        }
        const size_t left = before - m_pool.size();
        if (left > 0)
            LOG_WARNING << "[EMB] Mempool: every tx with an MWEB part left with its descendants (" << left << "): " << why;
        return left;
    }

    /// `e`'s tx as a block holds it: without its MWEB part; nullopt: MWEB-only.
    static std::optional<MutableTransaction> as_in_a_block(const MempoolEntry& e) {
        if (e.tx.IsMWEBOnly())
            return std::nullopt;
        MutableTransaction tx = e.tx;
        tx.mweb_tx_raw.clear();
        return tx;
    }

    /// The class entries in `work` that are priced and have no in-pool
    /// parent in the class leave it; then their children are looked at.
    /// Each entry leaves once, so the walk is bounded by the class.
    size_t settle_class_locked(std::deque<uint256> work) {
        size_t left = 0;
        while (!work.empty()) {
            const uint256 t = work.front();
            work.pop_front();
            auto it = m_pool.find(t);
            if (it == m_pool.end() || !it->second.unanchored || !it->second.fee_known
                || has_unanchored_parent_locked(it->second))
                continue;
            class_leave_locked(it->second);
            ++left;
            for_each_child_locked(it->second, [&](const uint256& c) { work.push_back(c); });
        }
        return left;
    }

    /// A class entry picked by the RNG (the class is not empty).
    uint256 random_unanchored_locked() {
        const uint64_t r = m_rng ? m_rng() : m_default_rng();
        auto it = m_unanchored.begin();
        std::advance(it, static_cast<std::ptrdiff_t>(r % m_unanchored.size()));
        return *it;
    }

    /// The pool caps' victim (the pool is not empty): a class entry picked
    /// by the RNG while there is one; else the priced entry with the lowest
    /// feerate, the one priced last among equals (the index sorts highest
    /// first and keeps equal keys in insertion order); else the oldest
    /// entry (left: entries the node unpriced itself).
    uint256 cap_victim_locked() {
        if (!m_unanchored.empty())
            return random_unanchored_locked();
        if (!m_feerate_index.empty())
            return std::prev(m_feerate_index.end())->second;
        return m_time_index.begin()->second;
    }

    /// Remove the caps' victim with its in-pool descendants; the oldest
    /// entry if that removed nothing. Returns how many left.
    size_t evict_for_room_locked() {
        size_t n = remove_with_descendants_locked(cap_victim_locked(), /*keep_extra=*/true);
        if (n == 0 && !m_time_index.empty())
            n = remove_with_descendants_locked(m_time_index.begin()->second, /*keep_extra=*/true);
        return n;
    }

    /// Class entries aged UNANCHORED_EXPIRE_SECS or more at that time
    /// leave with their in-pool descendants.
    void expire_unanchored_locked(time_t now) {
        std::vector<uint256> due;
        for (const auto& t : m_unanchored) {
            auto it = m_pool.find(t);
            if (it != m_pool.end() && now - it->second.time_added >= UNANCHORED_EXPIRE_SECS)
                due.push_back(t);
        }
        for (const auto& t : due) {
            if (!m_pool.count(t))
                continue;   // a descendant of one dropped before it
            const size_t n = remove_with_descendants_locked(t, /*keep_extra=*/true);
            m_stats.unanchored_expired.fetch_add(n, std::memory_order_relaxed);
        }
    }

    /// Into the extra-txn ring (EXTRA_TXN_KEPT, oldest out first), as
    /// all_txs_map gives it.
    void keep_extra_locked(const MempoolEntry& e) {
        auto tx = as_in_a_block(e);
        if (!tx)
            return;
        const size_t bytes = size_t{e.base_size} + e.witness_size;
        m_extra_txn.push_back(ExtraTxn{e.wtxid, std::move(*tx), bytes});
        m_extra_txn_bytes += bytes;
        while (m_extra_txn.size() > EXTRA_TXN_KEPT) {
            m_extra_txn_bytes -= m_extra_txn.front().bytes;
            m_extra_txn.pop_front();
        }
    }

    /// The senders holding the most bytes in the pool, most first.
    std::vector<std::pair<std::string, PeerHeld>> peers_top_locked(size_t n) const {
        std::vector<std::pair<std::string, PeerHeld>> v(m_peer_held.begin(), m_peer_held.end());
        const size_t k = std::min(n, v.size());
        std::partial_sort(v.begin(), v.begin() + static_cast<std::ptrdiff_t>(k), v.end(),
                          [](const auto& a, const auto& b) { return a.second.bytes > b.second.bytes; });
        v.resize(k);
        return v;
    }

    /// The memory bounds' line (the 5-minute timer), senders by address.
    void log_memory_locked() const {
        if (m_pool.empty())
            return;
        std::string top;
        for (const auto& [peer, held] : peers_top_locked(3))
            top += " " + (peer.empty() ? std::string("local") : peer) + "(" + std::to_string(held.txs)
                 + "," + std::to_string(held.bytes) + "," + std::to_string(held.unanchored) + ")";
        LOG_INFO << "[EMB-" << (is_dogecoin(m_limits) ? "DOGE" : "LTC") << "] Mempool memory:"
                 << " entries=" << m_pool.size() << "/" << m_max_txs
                 << " total=" << m_total_bytes << "/" << m_max_bytes
                 << " base=" << m_base_bytes
                 << " unanchored=" << m_unanchored.size() << "/" << m_unanchored_bytes
                 << " unanchored_expired=" << m_stats.unanchored_expired.load(std::memory_order_relaxed)
                 << " unanchored_evicted=" << m_stats.unanchored_evicted.load(std::memory_order_relaxed)
                 << " extra_txn=" << m_extra_txn.size()
                 << " top(txs,bytes,unanchored):" << top;
    }

    void note_block_cleaned_locked(const uint256& block_hash) {
        m_last_block_hash = block_hash;
        m_last_cleaned_time = now_locked();
        if (std::find(m_cleaned_blocks.begin(), m_cleaned_blocks.end(), block_hash)
                == m_cleaned_blocks.end()) {
            m_cleaned_blocks.push_back(block_hash);
            if (m_cleaned_blocks.size() > CLEANED_BLOCKS_KEPT)
                m_cleaned_blocks.pop_front();
        }
    }

    // ─── Script checks: the worker ─────────────────────────────────────────

    /// One tx's script check: what it spends (copied when admitted) and the
    /// pool entry it was admitted as (txid, wtxid, generation).
    struct ScriptJob {
        uint256                              txid;
        uint256                              wtxid;
        uint64_t                             generation{0};
        MutableTransaction                   tx;
        std::vector<core::coin::SpentOutput> spent;
        uint32_t                             flags{0};
        std::string                          from_peer;   // the tx's sender (empty: none)
        size_t                               bytes{0};    // its vsize, counted against MAX_SCRIPT_JOB_BYTES
    };

    /// The coin each input spends: the view's, else an in-pool parent's
    /// output. nullopt when one is not found (the view moved meanwhile).
    template <class View>
    std::optional<std::vector<core::coin::SpentOutput>>
    spent_outputs_locked(const MutableTransaction& tx, View* utxo) const {
        std::vector<core::coin::SpentOutput> out;
        out.reserve(tx.vin.size());
        for (const auto& vin : tx.vin) {
            core::coin::Coin coin;
            if (utxo->get_coin(core::coin::Outpoint(vin.prevout.hash, vin.prevout.index), coin)) {
                out.push_back(core::coin::SpentOutput{coin.scriptPubKey.m_data, coin.value});
                continue;
            }
            auto parent = m_pool.find(vin.prevout.hash);
            if (parent == m_pool.end() || vin.prevout.index >= parent->second.tx.vout.size())
                return std::nullopt;
            const auto& o = parent->second.tx.vout[vin.prevout.index];
            out.push_back(core::coin::SpentOutput{o.scriptPubKey.m_data, o.value});
        }
        return out;
    }

    void note_recent_reject(const uint256& wtxid) {
        std::lock_guard<std::mutex> lock(m_recent_mu);
        if (!m_recent_rejects.insert(wtxid).second)
            return;
        m_recent_order.push_back(wtxid);
        if (m_recent_order.size() > MAX_RECENT_REJECTS) {
            m_recent_rejects.erase(m_recent_order.front());
            m_recent_order.pop_front();
        }
    }

    /// Whether a check from `peer` of `bytes` fits the queue's bounds: the
    /// totals (checks, bytes), then this sender's (checks, bytes). A check
    /// with no sender, or from the protected peer (the live local daemon),
    /// is bounded by the totals only.
    bool script_job_fits_locked(const std::string& peer, size_t bytes) const {
        if (m_jobs.size() >= m_max_jobs || m_job_bytes + bytes > m_max_job_bytes)
            return false;
        if (peer.empty() || peer == m_daemon_key)
            return true;
        static const PeerJobs none{};
        auto it = m_jobs_per_peer.find(peer);
        const PeerJobs& pj = it != m_jobs_per_peer.end() ? it->second : none;
        return pj.n < m_max_jobs_per_peer && pj.bytes + bytes <= m_max_job_bytes_per_peer;
    }

    /// The checks the queue can still take in all (read without m_job_mu:
    /// collect_checks_locked runs under m_mutex and copies no more).
    void note_job_room_locked() {
        m_job_room.store(m_jobs.size() < m_max_jobs ? m_max_jobs - m_jobs.size() : 0, std::memory_order_relaxed);
    }
    bool script_job_fits(const std::string& peer, size_t bytes) const {
        std::lock_guard<std::mutex> lock(m_job_mu);
        return script_job_fits_locked(peer, bytes);
    }

    /// Queue a check; false when stopped or past a bound (the tx stays
    /// unchecked; collect_checks_locked takes it again at the next block).
    bool enqueue_script_job(ScriptJob job) {
        {
            std::lock_guard<std::mutex> lock(m_job_mu);
            if (m_worker_stop.load() || !script_job_fits_locked(job.from_peer, job.bytes))
                return false;
            m_job_bytes += job.bytes;
            if (!job.from_peer.empty()) {
                auto& pj = m_jobs_per_peer[job.from_peer];
                ++pj.n;
                pj.bytes += job.bytes;
            }
            m_jobs.push_back(std::move(job));
            note_job_room_locked();
        }
        m_job_cv.notify_one();
        return true;
    }

    /// A job taken off the queue (or dropped): its counts go.
    void forget_job_locked(const ScriptJob& job) {
        m_job_bytes -= std::min(m_job_bytes, job.bytes);
        if (!job.from_peer.empty()) {
            auto it = m_jobs_per_peer.find(job.from_peer);
            if (it != m_jobs_per_peer.end()) {
                it->second.bytes -= std::min(it->second.bytes, job.bytes);
                if (--it->second.n == 0)
                    m_jobs_per_peer.erase(it);
            }
        }
    }

    void unmark_check_queued(const uint256& txid, uint64_t generation) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_pool.find(txid);
        if (it != m_pool.end() && it->second.generation == generation)
            it->second.check_queued = false;
    }

    /// Checks for the pool's txs that need one now: priced since they
    /// were admitted (every input known), admitted while the next block's
    /// height was unknown, or verified under flags the next block now
    /// exceeds (an activation height passed). Only txs with no check
    /// pending and every coin known (view or in-pool parent); a tx above
    /// the standard sigop cost leaves the pool with its descendants. `only`
    /// limits the scan to those txids (a parent's children); else the
    /// whole pool. Each check names the tx's sender (MempoolEntry::from_peer:
    /// its bounds, and dropped on a failure under the mandatory flags). No
    /// more are copied than the queue can take now; the rest are taken at
    /// the next block.
    /// With PrefetchedCoins, an input that was not looked up falls back to
    /// an in-pool parent (the same coin) or leaves the tx for the next block.
    /// `h`: the next block's height a pass read at its snapshot (the other
    /// overload reads it now).
    template <class View>
    std::vector<ScriptJob> collect_checks_locked(View* utxo, const std::vector<uint256>* only) {
        return collect_checks_locked(utxo, only, spend_height_locked());
    }
    template <class View>
    std::vector<ScriptJob> collect_checks_locked(View* utxo, const std::vector<uint256>* only, uint32_t h) {
        std::vector<ScriptJob> jobs;
        if (!utxo || !m_script_flags || h == 0)
            return jobs;
        const uint32_t need = m_script_flags(h);
        const size_t room = m_job_room.load(std::memory_order_relaxed);
        std::vector<std::pair<uint256, uint256>> too_costly;   // (txid, wtxid)
        auto consider = [&](const uint256& txid, MempoolEntry& e) {
            if (jobs.size() >= room || !needs_check(e, need))
                return;
            auto spent = spent_outputs_locked(e.tx, utxo);
            if (!spent)
                return;
            const auto cost = tx_sigop_cost(e.tx, STANDARD_SIGOP_RULES,
                [&](size_t i) -> const std::vector<unsigned char>* { return &(*spent)[i].script_pubkey; });
            if (cost && *cost > MAX_STANDARD_TX_SIGOPS_COST) {
                too_costly.emplace_back(txid, e.wtxid);
                return;
            }
            e.check_queued = true;
            jobs.push_back(ScriptJob{txid, e.wtxid, e.generation, e.tx, std::move(*spent), need, e.from_peer,
                                     (static_cast<size_t>(e.weight) + 3) / 4});
        };
        if (only) {
            for (const auto& txid : *only) {
                auto it = m_pool.find(txid);
                if (it != m_pool.end())
                    consider(it->first, it->second);
            }
        } else {
            for (auto& [txid, e] : m_pool)
                consider(txid, e);
        }
        for (const auto& [txid, wtxid] : too_costly) {
            if (!m_pool.count(txid))
                continue;
            m_stats.by_code[Reject::too_many_sigops].fetch_add(1, std::memory_order_relaxed);
            note_recent_reject(wtxid);
            remove_with_descendants_locked(txid);
        }
        return jobs;
    }

    /// Queue checks collected under the lock; one that does not fit stays
    /// unchecked and is collected again at the next block.
    void enqueue_collected(std::vector<ScriptJob>& jobs) {
        for (auto& job : jobs) {
            const uint256 txid = job.txid;
            const uint64_t generation = job.generation;
            if (!enqueue_script_job(std::move(job)))
                unmark_check_queued(txid, generation);
        }
    }

    // ── Block-path passes: no pool lock across a view lookup ───────────────
    //
    // revalidate_inputs, recompute_unknown_fees and retry_orphans run in
    // four steps. T0: read the view's generation() (g0), no lock. T1, under
    // m_mutex: copy the work (txid, generation, the ordered inputs, each
    // with whether its parent was in the pool then); no view call. T2, no
    // lock: look every needed outpoint up once into PrefetchedCoins, then
    // read generation() again (g1). T3, under m_mutex: decide from those
    // coins; no view call. g0 != g1: T0-T2 once more, then the round is
    // left to the next pass (lookups_view_moved). An entry is acted on at T3
    // only if it is the one copied at T1 (txid and generation). An entry
    // whose evaluation needed a coin that was not looked up is undecided:
    // nothing is written to it this round.

    void lookup_hook(LookupPass pass, LookupPoint point) const {
        if (const LookupHook* hook = m_lookup_hook.load(std::memory_order_acquire))
            (*hook)(pass, point);
    }

    /// An input as T1 saw it: a pool-parent input's parent tx was in the
    /// pool with that output.
    struct SnapInput {
        core::coin::Outpoint op;
        bool                 pool_parent{false};
    };
    /// An entry as T1 saw it (a copy: used after the lock is released).
    struct SnapEntry {
        uint256                txid;
        uint64_t               generation{0};
        std::vector<SnapInput> inputs;   // in the tx's order
    };
    struct RecomputeSnapshot {
        uint32_t               tip_height{0};     // maturity of a price (the locked pass: the tip)
        uint32_t               spend_height{0};   // the next block: input checks, script flags
        std::vector<SnapEntry> unpriced;          // entries to price
        std::vector<SnapEntry> checks;            // priced entries that need a script check
    };

    std::vector<SnapInput> snap_inputs_locked(const MutableTransaction& tx) const {
        std::vector<SnapInput> out;
        out.reserve(tx.vin.size());
        for (const auto& vin : tx.vin) {
            auto parent = m_pool.find(vin.prevout.hash);
            out.push_back(SnapInput{core::coin::Outpoint(vin.prevout.hash, vin.prevout.index),
                                    parent != m_pool.end() && vin.prevout.index < parent->second.tx.vout.size()});
        }
        return out;
    }

    /// T2, no pool lock: `op` from the view into `coins`, once per round.
    /// Returns whether the view holds it.
    bool prefetch(core::coin::UTXOViewCache* utxo, PrefetchedCoins& coins, const core::coin::Outpoint& op,
                  LookupPass pass, bool& first) const {
        if (const auto held = coins.present(op))
            return *held;
        core::coin::Coin coin;
        const bool found = utxo->get_coin(op, coin);
        coins.put(op, found ? std::optional<core::coin::Coin>(std::move(coin)) : std::nullopt);
        if (first) {
            first = false;
            lookup_hook(pass, LookupPoint::AfterFirstLookup);
        }
        return found;
    }

    /// Whether `e` needs a script check under the flags `need`: none
    /// pending, and none passed under flags that cover `need`. Never one
    /// with an MWEB part: its scripts passed before it was added.
    static bool needs_check(const MempoolEntry& e, uint32_t need) {
        return !e.mweb && !e.check_queued && !(e.scripts_ok && (e.verified_flags & need) == need);
    }

    /// The T1 entry still in the pool: same txid and generation.
    MempoolEntry* snapped_entry_locked(const SnapEntry& e) {
        auto it = m_pool.find(e.txid);
        return it != m_pool.end() && it->second.generation == e.generation ? &it->second : nullptr;
    }

    /// revalidate_inputs at T3. Per entry still priced, inputs in order,
    /// the first that decides wins: a pool-parent input at T1 is passed
    /// (no lookup, never evicts); a coin the view lacked evicts unless a
    /// parent in the pool now funds it; a coin not mature at the tip T1
    /// read unprices. An entry held for remove_for_mweb_block() is passed.
    int revalidate_apply_locked(const std::vector<SnapEntry>& snap, PrefetchedCoins& coins, uint32_t tip_height) {
        std::vector<uint256> to_remove;
        std::vector<uint256> to_unprice;
        const std::set<uint256> held = held_for_mweb_block_locked();
        for (const auto& e : snap) {
            const MempoolEntry* entry = snapped_entry_locked(e);
            if (!entry || !entry->fee_known || held.count(e.txid))
                continue;
            coins.reset_missed();
            for (const auto& in : e.inputs) {
                if (in.pool_parent)
                    continue;
                core::coin::Coin coin;
                if (!coins.get_coin(in.op, coin)) {
                    if (coins.missed())
                        break;   // undecided
                    // Input not in UTXO — check if parent is in mempool (CPFP)
                    auto parent = m_pool.find(in.op.txid);
                    if (parent != m_pool.end() && in.op.index < parent->second.tx.vout.size())
                        continue;  // parent still in mempool, tx is valid
                    to_remove.push_back(e.txid);
                    break;
                }
                // Priced while the tip height was wrong: a coinbase (pegout)
                // spend not mature at the tip loses its price until it is.
                if (tip_height > 0 && !coin.is_mature(tip_height, m_limits)) {
                    to_unprice.push_back(e.txid);
                    break;
                }
            }
        }

        for (const auto& txid : to_remove)
            remove_alone_locked(txid);
        for (const auto& txid : to_unprice)
            unprice_locked(txid);
        if (!to_unprice.empty()) {
            LOG_WARNING << "[EMB] Mempool revalidate: " << to_unprice.size()
                        << " priced tx(s) spend a coinbase not mature at h=" << tip_height << ": unpriced";
        }

        if (!to_remove.empty()) {
            LOG_INFO << "[EMB] Mempool revalidate: evicted " << to_remove.size()
                     << " stale txs (inputs spent), remaining=" << m_pool.size();
        }
        return static_cast<int>(to_remove.size());
    }

    /// recompute_unknown_fees at T3: price, park or drop the entries T1
    /// copied, settle the class, log, and collect the script checks.
    /// An entry with a T1 pool parent that left the pool since is
    /// undecided (its block may not be in the view yet), and so is an entry
    /// held for remove_for_mweb_block().
    std::vector<ScriptJob> recompute_apply_locked(const RecomputeSnapshot& snap, PrefetchedCoins& coins,
                                                  bool full_view, int promoted, int& resolved) {
        resolved = 0;
        int still_unknown = 0;
        int parked = 0;
        int dropped = 0;
        uint64_t resolved_total_fee = 0;
        std::vector<std::pair<uint256, Inputs>> unpriced;
        std::vector<std::vector<uint256>> missing_of;
        const std::set<uint256> held = held_for_mweb_block_locked();
        for (const auto& e : snap.unpriced) {
            MempoolEntry* entry = snapped_entry_locked(e);
            if (!entry || entry->fee_known)
                continue;
            if (held.count(e.txid)) {
                ++still_unknown;
                continue;
            }
            const bool parents_kept = std::all_of(e.inputs.begin(), e.inputs.end(), [&](const SnapInput& in) {
                return !in.pool_parent || m_pool.count(in.op.txid);
            });
            if (!parents_kept) {
                ++still_unknown;
                continue;
            }
            coins.reset_missed();
            const auto price = price_of_locked(*entry, &coins, snap.tip_height);
            if (coins.missed()) {
                ++still_unknown;
                continue;
            }
            if (price) {
                entry->fee = price->fee;
                entry->fee_known = true;
                entry->sigop_cost = price->sigop_cost;
                m_feerate_index.emplace(entry->feerate(), e.txid);
                m_priced_seq.fetch_add(1, std::memory_order_relaxed);
                resolved_total_fee += entry->fee;
                ++resolved;
                continue;
            }
            if (full_view) {
                std::vector<uint256> missing;
                coins.reset_missed();
                const Inputs in = check_inputs_locked(entry->tx, &coins, missing, snap.spend_height);
                if (coins.missed()) {
                    ++still_unknown;
                    continue;
                }
                if (in != Inputs::Ok) {
                    unpriced.emplace_back(e.txid, in);
                    missing_of.push_back(std::move(missing));
                    continue;
                }
            }
            ++still_unknown;
        }
        for (size_t i = 0; i < unpriced.size(); ++i) {
            const auto& [txid, in] = unpriced[i];
            auto it = m_pool.find(txid);
            if (it == m_pool.end())
                continue;
            const MutableTransaction tx = it->second.tx;
            remove_alone_locked(txid);
            if (in == Inputs::Missing) {
                park_orphan_locked(tx, txid, missing_of[i]);
                ++parked;
            } else {
                ++dropped;
            }
        }
        // Priced class entries with no in-pool parent in the class leave it.
        settle_class_locked(std::deque<uint256>(m_unanchored.begin(), m_unanchored.end()));
        // Every block runs this (and every copy of a body did): log when
        // something moved or the counts changed, not the same line again.
        const bool moved = resolved > 0 || promoted > 0 || parked > 0 || dropped > 0;
        const bool changed = still_unknown != m_last_logged_unknown
                          || m_orphans.size() != m_last_logged_orphans;
        m_last_logged_unknown = still_unknown;
        m_last_logged_orphans = m_orphans.size();
        if (moved || changed) {
            LOG_INFO << "[EMB] Mempool fee revalidation: resolved=" << resolved
                     << " still_unknown=" << still_unknown
                     << " resolved_fees=" << resolved_total_fee << " sat"
                     << " pool_size=" << m_pool.size()
                     << " orphans=" << m_orphans.size()
                     << " orphans_promoted=" << promoted
                     << (parked > 0 ? " parked=" + std::to_string(parked) : std::string())
                     << (dropped > 0 ? " dropped_invalid=" + std::to_string(dropped) : std::string());
        }
        // Script checks for what needs one now: txs priced here, txs
        // admitted while the next height was unknown, and txs verified under
        // flags the next block now exceeds.
        return collect_checks_locked(&coins, nullptr, snap.spend_height);
    }

    void start_script_worker() {
        std::lock_guard<std::mutex> lock(m_job_mu);
        if (m_worker.joinable() || m_worker_stop.load())
            return;
        m_worker = std::thread([this] { script_worker_loop(); });
    }

    void script_worker_loop() {
        m_worker_id.store(std::this_thread::get_id());
        for (;;) {
            ScriptJob job;
            {
                std::unique_lock<std::mutex> lock(m_job_mu);
                m_job_cv.wait(lock, [this] { return m_worker_stop.load() || !m_jobs.empty(); });
                if (m_worker_stop.load()) {
                    m_job_running = false;
                    m_idle_cv.notify_all();
                    return;
                }
                job = std::move(m_jobs.front());
                m_jobs.pop_front();
                forget_job_locked(job);
                note_job_room_locked();
                m_job_running = true;
            }
            try {
                run_script_job(job);
            } catch (const std::exception& e) {
                LOG_WARNING << "[EMB] Mempool: script check of " << job.txid.GetHex().substr(0, 16)
                            << " did not run: " << e.what() << " (the tx stays unverified)";
                unmark_check_queued(job.txid, job.generation);
            }
            {
                std::lock_guard<std::mutex> lock(m_job_mu);
                m_job_running = false;
            }
            m_idle_cv.notify_all();
        }
    }

    /// Core CheckInputScripts with the block's flags; a failure is checked
    /// again under the mandatory flags alone (P2SH): passing them, it is
    /// non-mandatory (TX_NOT_STANDARD, its sender kept), else mandatory
    /// (TX_CONSENSUS, its sender dropped: MaybePunishNodeForTx). Litecoin
    /// Core 0.21.4 validation.cpp:1620-1643, net_processing.cpp:1171-1180;
    /// Dogecoin Core 1.14.9 validation.cpp:1495-1512. The library refuses
    /// witness data without the witness flag, so the second check reads the
    /// tx without it: without the witness flag the interpreter never reads a
    /// witness. A check that could not run refuses the tx and keeps its sender.
    void run_script_job(const ScriptJob& job) {
        ScriptVerifyFn verify;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            verify = m_script_verify;
        }
        if (!verify)
            return;
        auto bytes_of = [](auto& stream) {
            const auto sp = stream.get_span();
            return std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(sp.data()), sp.size());
        };
        const auto t0 = std::chrono::steady_clock::now();
        auto full = pack(TX_WTXID(job.tx));
        const core::coin::ScriptVerdict v = verify(bytes_of(full), job.spent, job.flags);
        Reject::Code fail = Reject::count;   // none: the scripts pass
        if (!v.ok) {
            fail = Reject::mandatory_script_verify_flag_failed;
            if (v.request != core::coin::RequestError::none) {
                fail = Reject::non_mandatory_script_verify_flag_failed;
            } else if (job.flags & ~MANDATORY_SCRIPT_FLAGS) {
                auto bare = pack(TX_NO_WITNESS(job.tx));
                if (verify(bytes_of(bare), job.spent, job.flags & MANDATORY_SCRIPT_FLAGS).ok)
                    fail = Reject::non_mandatory_script_verify_flag_failed;
            }
        }
        const uint64_t us = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - t0).count());
        m_stats.script_verify_us_total.fetch_add(us, std::memory_order_relaxed);
        uint64_t prev_max = m_stats.script_verify_us_max.load(std::memory_order_relaxed);
        while (us > prev_max && !m_stats.script_verify_us_max.compare_exchange_weak(prev_max, us)) {}
        if (m_worker_stop.load())
            return;   // stopped meanwhile: the result is not applied
        apply_script_result(job, fail);
    }

    /// The result for the entry the job was admitted as (txid, wtxid and
    /// generation): a pass marks it, a failure removes it and its in-pool
    /// descendants. A tx no longer in the pool as checked (a block, a
    /// conflict, an eviction; or another copy since) is left as it is.
    void apply_script_result(const ScriptJob& job, Reject::Code fail) {
        const bool passed = fail == Reject::count;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            auto it = m_pool.find(job.txid);
            const bool current = it != m_pool.end() && it->second.wtxid == job.wtxid
                              && it->second.generation == job.generation;
            if (!current)
                m_stats.script_results_stale.fetch_add(1, std::memory_order_relaxed);
            if (passed) {
                if (current) {
                    it->second.check_queued = false;
                    it->second.scripts_ok = true;
                    it->second.verified_flags = job.flags;
                    m_stats.scripts_verified.fetch_add(1, std::memory_order_relaxed);
                }
            } else {
                m_stats.by_code[fail].fetch_add(1, std::memory_order_relaxed);
                if (current)
                    remove_with_descendants_locked(job.txid);
            }
        }
        if (passed)
            return;
        note_recent_reject(job.wtxid);
        if (fail != Reject::mandatory_script_verify_flag_failed || job.from_peer.empty())
            return;
        DropPeerFn drop;
        {
            std::lock_guard<std::mutex> lock(m_job_mu);
            drop = m_on_drop_peer;
        }
        if (drop && !m_worker_stop.load()) {
            m_stats.script_peers_dropped.fetch_add(1, std::memory_order_relaxed);
            drop(job.from_peer);
        }
    }

    /// Remove `txid`, and leave its children that have no MWEB part in the
    /// pool (the next revalidate_inputs looks at them). One that has an MWEB
    /// part leaves with its descendants, and so does `txid` if it has one.
    void remove_alone_locked(const uint256& txid) {
        auto it = m_pool.find(txid);
        if (it == m_pool.end())
            return;
        if (it->second.mweb) {
            remove_with_descendants_locked(txid);
            return;
        }
        std::vector<uint256> with_mweb;
        for_each_child_locked(it->second, [&](const uint256& c) {
            if (m_mweb_txids.count(c))
                with_mweb.push_back(c);
        });
        remove_tx_locked(txid);
        for (const auto& c : with_mweb)
            remove_with_descendants_locked(c);
    }

    /// Remove `txid` and every in-pool tx spending its outputs, in turn.
    /// keep_extra: the class entries among them go to the extra-txn ring.
    /// A descendant in `held` stays, with those below it, and goes to `cut`.
    /// Returns how many left the pool.
    size_t remove_with_descendants_locked(const uint256& txid, bool keep_extra = false,
                                          const std::set<uint256>* held = nullptr,
                                          std::vector<uint256>* cut = nullptr) {
        size_t removed = 0;
        std::deque<uint256> work{txid};
        while (!work.empty()) {
            const uint256 t = work.front();
            work.pop_front();
            auto it = m_pool.find(t);
            if (it == m_pool.end())
                continue;
            for_each_child_locked(it->second, [&](const uint256& c) {
                if (!held || !held->count(c))
                    work.push_back(c);
                else if (cut)
                    cut->push_back(c);
            });
            if (keep_extra && it->second.unanchored)
                keep_extra_locked(it->second);
            remove_tx_locked(t);
            ++removed;
        }
        return removed;
    }

    // ─── State ───────────────────────────────────────────────────────────

    mutable std::mutex m_mutex;

    std::map<uint256, MempoolEntry>  m_pool;        // txid → entry
    std::multimap<time_t, uint256>   m_time_index;  // arrival time → txid (FIFO)

    /// Feerate index: feerate (sat/vbyte, descending) → txid.
    /// Only contains entries with fee_known=true.
    /// Used by get_sorted_txs_with_fees() for optimal block template building.
    std::multimap<double, uint256, std::greater<double>> m_feerate_index;

    /// Conflict detection: (prev_txid, prev_n) → spending mempool txid.
    /// Mirrors Litecoin Core's mapNextTx for O(1) double-spend detection.
    std::map<std::pair<uint256, uint32_t>, uint256> m_spent_outputs;
    /// The spenders it does not name: of two ordinary txs that spend one
    /// coin, the one that came first.
    std::multimap<std::pair<uint256, uint32_t>, uint256> m_other_spenders;

    /// The entries with an MWEB part, the bytes held for those parts, and by
    /// id: who has a kernel, spends an MWEB output, creates one. One owner
    /// per id (add_mweb_tx).
    std::set<uint256>          m_mweb_txids;
    size_t                     m_mweb_bytes{0};
    std::map<uint256, uint256> m_mweb_kernels;
    std::map<uint256, uint256> m_mweb_spent;
    std::map<uint256, uint256> m_mweb_outputs;
    std::deque<MwebBlockRecord> m_mweb_records;   // blocks remove_for_mweb_block() is expected for, oldest first

    /// Orphans (txid -> tx) and the parents they wait for (parent -> orphan).
    std::map<uint256, Orphan>        m_orphans;
    std::multimap<uint256, uint256>  m_orphans_by_parent;

    // The last "[EMB] Mempool fee revalidation" counts logged.
    int    m_last_logged_unknown{-1};
    size_t m_last_logged_orphans{0};

    size_t m_total_bytes{0};    // sum of pool_bytes() across all entries (the size cap's unit)
    size_t m_base_bytes{0};     // sum of base_size across all entries
    size_t m_max_bytes;
    size_t m_max_txs{DEFAULT_MAX_TXS};

    // The unanchored class (MempoolEntry::unanchored) and its bytes.
    std::set<uint256> m_unanchored;
    size_t m_unanchored_bytes{0};

    std::map<std::string, PeerHeld> m_peer_held;

    // The extra-txn ring (EXTRA_TXN_KEPT): class entries dropped lately.
    struct ExtraTxn {
        uint256 wtxid;
        MutableTransaction tx;
        size_t bytes{0};
    };
    std::deque<ExtraTxn> m_extra_txn;
    size_t m_extra_txn_bytes{0};

    std::function<time_t()> m_clock;       // set_clock (std::time when unset)
    std::function<uint64_t()> m_rng;       // set_rng (m_default_rng when unset)
    std::mt19937_64 m_default_rng{std::random_device{}()};
    time_t m_expiry_sec;
    core::coin::ChainLimits m_limits;   // MoneyRange + maturity constants
    core::coin::sigops::SigopRules m_sigop_rules;  // the block sigop limit and what counts towards it
    bool m_bip68;                                  // BIP68 checked at admission and selection (bip68_for)
    bool m_witness;                                // the chain accepts witness data (witness_for)
    core::coin::TxAnnounceQuorum m_relay_quorum;   // relay eligibility (enable_relay_quorum)
    std::set<uint256> m_pool_wtxids;               // the stored copies' relay keys (the quorum's pooled marks)
    std::atomic<bool> m_relay_quorum_on{false};
    std::atomic<uint32_t> m_tip_height{0};  // current chain tip (maturity); set from the io_context and the DOGE full set's thread
    std::atomic<core::coin::UTXOViewCache*> m_utxo{nullptr};  // for template-time input validation
    std::atomic<const LookupHook*> m_lookup_hook{nullptr};    // set_lookup_hook_for_test
    LockTimeCutoff m_lock_time_cutoff;          // the next block, for admission's finality check (m_mutex)
    std::atomic<uint64_t> m_priced_seq{0};      // see priced_changes()

    // Blocks remove_for_block() ran for (most recent last), for cleaned_for().
    std::deque<uint256> m_cleaned_blocks;
    uint256 m_last_block_hash;
    time_t  m_last_cleaned_time{0};

    mutable RejectStats m_stats;   // template_tx_dropped counts in const selection

    // Templates built on this pool and their degraded codes (note_template).
    mutable std::mutex m_template_mu;
    mutable uint64_t m_templates_built{0};
    mutable std::map<std::string, uint64_t> m_template_degraded;

    // Kernel ids of the MWEB txs refused lately (note_mweb_kernel_seen).
    std::mutex m_mweb_seen_mutex;
    std::set<uint256> m_mweb_seen;
    std::deque<uint256> m_mweb_seen_order;

    // Script checks (set_script_flags): the block's flags by height and the
    // check (m_mutex), the worker's queue (m_job_mu) and thread.
    ScriptFlagsFn  m_script_flags;
    ScriptVerifyFn m_script_verify;
    std::atomic<bool> m_require_script_flags{false};
    mutable std::atomic<bool> m_scripts_unset_logged{false};
    mutable std::atomic<bool> m_scripts_unset_warned{false};
    uint64_t m_generation{0};                      // insertions so far (m_mutex)
    mutable std::mutex m_job_mu;
    std::condition_variable m_job_cv;
    mutable std::condition_variable m_idle_cv;
    std::deque<ScriptJob> m_jobs;
    struct PeerJobs { size_t n{0}; size_t bytes{0}; };
    std::map<std::string, PeerJobs> m_jobs_per_peer; // waiting checks by sender, their vsize (m_job_mu)
    size_t m_job_bytes{0};                           // their vsize in all (m_job_mu)
    size_t m_max_jobs{MAX_SCRIPT_JOBS};
    size_t m_max_jobs_per_peer{MAX_SCRIPT_JOBS_PER_PEER};
    size_t m_max_job_bytes{MAX_SCRIPT_JOB_BYTES};
    size_t m_max_job_bytes_per_peer{MAX_SCRIPT_JOB_BYTES_PER_PEER};
    std::string m_daemon_key;                        // the protected peer (m_job_mu); empty: none
    std::atomic<size_t> m_job_room{MAX_SCRIPT_JOBS}; // m_max_jobs - m_jobs.size() (note_job_room_locked)
    bool m_job_running{false};
    std::atomic<bool> m_worker_stop{false};
    std::atomic<std::thread::id> m_worker_id{};
    DropPeerFn m_on_drop_peer;                      // (m_job_mu)
    std::thread m_worker;

    // Wtxids refused since the tip last changed (Core recentRejects).
    mutable std::mutex m_recent_mu;
    std::set<uint256> m_recent_rejects;
    std::deque<uint256> m_recent_order;
    uint256 m_recent_tip;
};

} // namespace coin
} // namespace ltc