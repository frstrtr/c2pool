// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ============================================================================
// stale_report.hpp -- the node's own orphan/DOA report in the shares it mints
// (share_data stale_info), for every DGB share version (V35 and V36 both
// carry the byte; p2pool-dgb-scrypt data.py:121).
//
// ORACLE: p2pool-dgb-scrypt work.py (22761e7).
//   - Every share the node mints is remembered (my_share_hashes, :49,
//     :569). A share solved after the node's work changed since its job was
//     handed out is dead on arrival (on_time = new_work_event.times ==
//     lp_count, :454, :517) and is also remembered in my_doa_share_hashes
//     (:50, :570-571).
//   - At job time (get_work, :373-377) the node counts how many of its
//     shares are NOT on the best chain (get_stale_counts, :138-151) and
//     compares that with how many of its on-chain shares already announced a
//     stale event:
//
//       stale_info = 'orphan' if orphans > orphans_recorded_in_chain else
//                    'doa'    if doas    > doas_recorded_in_chain    else None
//
// The byte is share content: it is committed in the job's ref_hash (frozen
// at job time, exactly like the oracle's get_work) and the share minted from
// the job carries the same byte. Every node's pool stale proportion counts it
// (data.py:877-879 get_average_stale_prop), and the gross pool rate follows.
//
// DOA (where the DGB oracle differs from the LTC lane's): the LTC oracle
// (p2pool-merged-v36) counts a solve dead only when the parent block changed
// (its PERSIST rule). The DGB oracle counts it dead after ANY new-work event
// (work.py:125-133): the best share changed, the merged work changed, or the
// block template's version / previous_block / bits changed or its
// transactions went from none to some. solve_is_doa below compares the job's
// state with the state at solve for the events c2pool-dgb pushes new jobs
// for (stratum_job_push.hpp: a new DGB tip, a new best share, a new DOGE
// commitment):
//   - the best share (the stratum best-share cell the job was built on);
//   - the template's previous block (version and bits of a DGB template
//     follow from it: MultiShield retargets every block, and the version is
//     the tip's deployment state);
//   - the merged work, as the DOGE commitment in the coinbase scriptSig.
// Not counted: transactions going from none to some. c2pool-dgb sends no new
// job on that transition (the embedded mempool never bumps the work
// generation; digibyted's template bumps it at most every kGbtTxRefreshSec),
// so the old job is the only work its miners have, where the oracle's event
// is also its long-poll push of the new work. A state comparison also does
// not see a change that was undone before the solve (A -> B -> A).
//
// "On the best chain" is the oracle predicate tracker.is_child_of(h, best)
// (work.py:63, :70). The oracle keeps the counts over the whole tracker view
// plus the shares pruned while on chain (removed_unstales, :45-71). Here the
// same split is a small pending set checked live against the best share,
// folded into permanent counters once a verdict is deep enough
// (kSettleDepth) or the share left the tracker. A share that left the
// tracker counts as on chain when it was on the best chain the last time the
// ledger placed it (each tally and settle places every pending share), the
// oracle's removed_unstales; otherwise as off chain. A pending share that is
// a DESCENDANT of the best share (minted on top of it, not yet elected)
// counts as on chain when it was solved on time: the oracle makes such a
// share best synchronously (:578-579), and a job built before c2pool elects
// it must not announce a false orphan. A DOA share is not elected at its
// mint (:580-581, 'Not considering work switching to DOA share'): until a
// later election makes it (or a share on it) the best, the oracle counts it
// off the chain and its jobs announce doa. So does the ledger: the
// descendant rule is for on-time shares only. With no best share in the
// tracker there is no evidence either way: a share keeps the placement it
// had (a new mint: on chain when on time, off it when DOA); so does a share
// whose ancestor walk throws. The oracle's sets make a mint recorded twice
// count once; record_mint ignores a hash already pending.
//
// Neither the job's pick (job_stale_info) nor the settle timer's body
// (settle_tick) throws: a sharechain lookup that throws gives a job that
// announces none (the job is still built), and a settle that throws is
// retried on the next tick. The ledger is folded one entry at a time, so a
// throw leaves it consistent.
//
// Port of ltc::mint (src/impl/ltc/stale_report.hpp, #2396); the DOA rule is
// the DGB oracle's. Header-only; KAT: test/stale_report_test.cpp (rides
// dgb_work_source_test).
// ============================================================================

#include "share_types.hpp"   // dgb::StaleInfo

#include <core/log.hpp>
#include <core/uint256.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <iterator>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace dgb::mint {

/// The six inputs of the oracle get_stale_counts (work.py:140-146).
struct StaleTally
{
    uint64_t my_shares{0};                  ///< len(my_share_hashes)
    uint64_t my_doa_shares{0};              ///< len(my_doa_share_hashes)
    uint64_t my_shares_in_chain{0};         ///< my shares on the best chain
    uint64_t my_doa_shares_in_chain{0};     ///< my DOA shares on the best chain
    uint64_t orphans_recorded_in_chain{0};  ///< my on-chain shares announcing orphan
    uint64_t doas_recorded_in_chain{0};     ///< my on-chain shares announcing doa
};

namespace detail {
inline uint64_t sat_sub(uint64_t a, uint64_t b) { return a > b ? a - b : 0; }
}

/// (orphans, doas), work.py:148-151. DOA shares are also in my_shares, so
/// the orphan count excludes the DOA shares that are off the chain.
inline std::pair<uint64_t, uint64_t> stale_counts(const StaleTally& t)
{
    const uint64_t not_in_chain     = detail::sat_sub(t.my_shares, t.my_shares_in_chain);
    const uint64_t doa_not_in_chain = detail::sat_sub(t.my_doa_shares, t.my_doa_shares_in_chain);
    return {detail::sat_sub(not_in_chain, doa_not_in_chain), doa_not_in_chain};
}

/// The stale_info byte of the next job, work.py:373-377: an unannounced
/// orphan wins over an unannounced DOA; none when every stale event is
/// already announced by an on-chain share.
inline StaleInfo next_stale_info(const StaleTally& t)
{
    const auto [orphans, doas] = stale_counts(t);
    if (orphans > t.orphans_recorded_in_chain)
        return StaleInfo::orphan;
    if (doas > t.doas_recorded_in_chain)
        return StaleInfo::doa;
    return StaleInfo::none;
}

/// The DOGE merged-mining commitment layout (coin/aux_doge_mm_commitment.hpp
/// AUX_MM_MAGIC / AUX_MM_COMMITMENT_SIZE; the KAT pins they agree): magic,
/// aux merkle root, size, nonce.
inline constexpr unsigned char kMergedMagic[4] = {0xfa, 0xbe, 0x6d, 0x6d};
inline constexpr std::size_t kMergedCommitmentSize = 44;

/// The merged commitment a coinbase scriptSig carries (the 44 bytes from the
/// first magic on), empty when it carries none.
inline std::vector<unsigned char> merged_commitment_in(const std::vector<unsigned char>& script_sig)
{
    const auto it = std::search(script_sig.begin(), script_sig.end(), std::begin(kMergedMagic),
                                std::end(kMergedMagic));
    if (it == script_sig.end() || static_cast<std::size_t>(script_sig.end() - it) < kMergedCommitmentSize)
        return {};
    return std::vector<unsigned char>(it, it + static_cast<std::ptrdiff_t>(kMergedCommitmentSize));
}

/// The node's work, for the DOA rule: what a job was built on, or what the
/// node serves when the solve comes in.
struct NewWorkState
{
    uint256 best_share;                            ///< best_share_var (null: unknown)
    std::string prev_block_hex;                    ///< the template's previous block, display hex (empty: no template)
    std::vector<unsigned char> merged_commitment;  ///< merged_work, as the DOGE commitment (empty: none)
};

/// work.py:517 on_time, as a state comparison (see the header): a solve is
/// dead on arrival when the best share, the template's previous block or the
/// merged work is not the job's. A term the node cannot read now (no best
/// share, no template, merged mining off) is no evidence.
inline bool solve_is_doa(const NewWorkState& job, const NewWorkState& now)
{
    if (!now.best_share.IsNull() && now.best_share != job.best_share)
        return true;
    if (!now.prev_block_hex.empty()) {
        uint256 at_job, current;
        at_job.SetHex(job.prev_block_hex);
        current.SetHex(now.prev_block_hex);
        if (current != at_job)
            return true;
    }
    if (!now.merged_commitment.empty() && now.merged_commitment != job.merged_commitment)
        return true;
    return false;
}

/// Where one minted share sits relative to the best share.
enum class StalePlacement {
    in_chain,   ///< ancestor of (or equal to) best, or minted on time on top of best
    off_chain,  ///< not on the best chain
    gone,       ///< no longer in the tracker
    unknown     ///< no best share in the tracker, or the walk failed: no evidence
};

/// `depth` receives best_height - minted_height when the share is at or
/// below the best share's height (0 otherwise). `doa`: the share was solved
/// after new work (the oracle does not elect it at its mint, see the
/// header). The caller holds the tracker guard (shared is enough):
/// get_acc_height and get_nth_parent_via_skip guard their caches with their
/// own mutexes, which take no other lock. A height lookup that throws is not
/// caught here: job_stale_info and settle_tick contain it. A walk
/// (get_nth_parent_via_skip) that throws is no evidence either way: it gives
/// unknown, so the share keeps its last placement and stays pending, never a
/// false orphan that settle would fold for good.
template <typename ChainT>
inline StalePlacement place_minted_share(ChainT& chain, const uint256& best,
                                         const uint256& minted, int32_t& depth, bool doa = false)
{
    depth = 0;
    if (!chain.contains(minted))
        return StalePlacement::gone;
    if (best.IsNull() || !chain.contains(best))
        return StalePlacement::unknown;
    if (minted == best)
        return StalePlacement::in_chain;
    const int32_t hm = chain.get_acc_height(minted);
    const int32_t hb = chain.get_acc_height(best);
    try {
        if (hm <= hb) {
            depth = hb - hm;
            return chain.get_nth_parent_via_skip(best, hb - hm) == minted
                ? StalePlacement::in_chain : StalePlacement::off_chain;
        }
        // Above the best share: an on-time share is on chain while best is
        // its ancestor (minted on top of best, election pending); a DOA
        // share is off it until it or a share on it is elected
        // (work.py:580-581).
        if (doa)
            return StalePlacement::off_chain;
        return chain.get_nth_parent_via_skip(minted, hm - hb) == best
            ? StalePlacement::in_chain : StalePlacement::off_chain;
    } catch (const std::exception&) {
        depth = 0;
        return StalePlacement::unknown;
    }
}

/// The node's own minted shares and their fate, for the stale_info byte.
/// Thread-safe (its own mutex, taken under the tracker lock and never around
/// it); bounded.
class LocalStaleLedger
{
public:
    /// Best-chain depth after which a verdict is folded into the permanent
    /// counters (a reorg deeper than this is not re-counted).
    static constexpr int32_t kSettleDepth = 20;
    /// Bound on the unsettled set; the oldest entries are forgotten (removed
    /// from every counter, so they count neither way).
    static constexpr std::size_t kMaxPending = 1024;

    /// work.py:569-571: every local mint; `doa` = solved after new work
    /// (solve_is_doa); `announced` = the stale_info byte the share carries.
    /// A hash already pending is not counted again (the oracle's sets).
    void record_mint(const uint256& hash, bool doa, StaleInfo announced)
    {
        if (hash.IsNull())
            return;
        std::lock_guard<std::mutex> lk(m_mutex);
        for (const auto& e : m_pending)
            if (e.hash == hash)
                return;
        ++m_my_shares;
        if (doa)
            ++m_my_doa_shares;
        // Placed at its mint: on chain when on time (on top of the best
        // share), off it when DOA (not elected, work.py:580-581).
        m_pending.push_back(Entry{hash, doa, announced, !doa});
        while (m_pending.size() > kMaxPending) {
            const Entry& e = m_pending.front();
            --m_my_shares;
            if (e.doa)
                --m_my_doa_shares;
            m_pending.pop_front();
        }
    }

    /// The oracle tally against `best`: the settled counters plus a live pass
    /// over the unsettled shares. With no best share in the tracker a share
    /// counts where it was last placed.
    template <typename ChainT>
    StaleTally tally(ChainT& chain, const uint256& best) const
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        StaleTally t;
        t.my_shares                 = m_my_shares;
        t.my_doa_shares             = m_my_doa_shares;
        t.my_shares_in_chain        = m_in_chain;
        t.my_doa_shares_in_chain    = m_doa_in_chain;
        t.orphans_recorded_in_chain = m_orphans_recorded;
        t.doas_recorded_in_chain    = m_doas_recorded;
        for (const auto& e : m_pending) {
            int32_t depth = 0;
            const auto where = place_minted_share(chain, best, e.hash, depth, e.doa);
            if (where == StalePlacement::in_chain || where == StalePlacement::off_chain)
                e.last_in_chain = where == StalePlacement::in_chain;
            const bool in_chain = where == StalePlacement::in_chain
                || (where == StalePlacement::unknown && e.last_in_chain);
            if (in_chain)
                add_in_chain(t, e);
        }
        return t;
    }

    /// Fold every unsettled share whose verdict is final into the counters:
    /// on chain at depth >= kSettleDepth -> in chain for good; off chain with
    /// the best chain kSettleDepth past its height -> not in chain for good;
    /// gone -> in chain if it was on the best chain when last placed (the
    /// oracle's removed_unstales: pruned while is_child_of the best share),
    /// else not in chain. With no best share in the tracker a share stays
    /// pending as it was (no evidence). May throw (a sharechain lookup); the
    /// entries folded before the throw are folded whole.
    template <typename ChainT>
    void settle(ChainT& chain, const uint256& best)
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        for (auto it = m_pending.begin(); it != m_pending.end();) {
            int32_t depth = 0;
            const auto where = place_minted_share(chain, best, it->hash, depth, it->doa);
            bool done = false;
            if (where == StalePlacement::gone) {
                if (it->last_in_chain)
                    fold_in_chain(*it);
                done = true;
            } else if (where == StalePlacement::unknown) {
                // no evidence: left as it was
            } else if (depth >= kSettleDepth) {
                if (where == StalePlacement::in_chain)
                    fold_in_chain(*it);
                done = true;
            } else {
                it->last_in_chain = where == StalePlacement::in_chain;
            }
            it = done ? m_pending.erase(it) : std::next(it);
        }
    }

    uint64_t my_shares() const { std::lock_guard<std::mutex> lk(m_mutex); return m_my_shares; }
    uint64_t my_doa_shares() const { std::lock_guard<std::mutex> lk(m_mutex); return m_my_doa_shares; }
    std::size_t pending_count() const { std::lock_guard<std::mutex> lk(m_mutex); return m_pending.size(); }

private:
    struct Entry {
        uint256 hash;
        bool doa{false};
        StaleInfo announced{StaleInfo::none};
        // Where the last tally or settle placed it (record_mint: on chain
        // when on time, off it when DOA).
        mutable bool last_in_chain{true};
    };

    void fold_in_chain(const Entry& e)
    {
        ++m_in_chain;
        if (e.doa) ++m_doa_in_chain;
        if (e.announced == StaleInfo::orphan) ++m_orphans_recorded;
        if (e.announced == StaleInfo::doa) ++m_doas_recorded;
    }

    static void add_in_chain(StaleTally& t, const Entry& e)
    {
        ++t.my_shares_in_chain;
        if (e.doa) ++t.my_doa_shares_in_chain;
        if (e.announced == StaleInfo::orphan) ++t.orphans_recorded_in_chain;
        if (e.announced == StaleInfo::doa) ++t.doas_recorded_in_chain;
    }

    mutable std::mutex m_mutex;
    std::deque<Entry> m_pending;
    uint64_t m_my_shares{0};
    uint64_t m_my_doa_shares{0};
    uint64_t m_in_chain{0};
    uint64_t m_doa_in_chain{0};
    uint64_t m_orphans_recorded{0};
    uint64_t m_doas_recorded{0};
};

namespace detail {
/// One warning a minute per call site: a job is built per miner and per new
/// work, so a pick that keeps throwing must not flood the log.
inline bool warn_once_a_minute(std::atomic<int64_t>& last)
{
    const int64_t now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    int64_t prev = last.load(std::memory_order_relaxed);
    return (prev == 0 || now - prev >= 60) && last.compare_exchange_strong(prev, now);
}
inline std::atomic<int64_t> g_pick_warned{0};
inline std::atomic<int64_t> g_settle_warned{0};
} // namespace detail

/// The job producer's step (main_dgb.cpp set_pplns_inputs_fn): the
/// stale_info byte a job built on `best` (its previous share, the oracle's
/// best_share_var at get_work) announces. Settles the deep verdicts first, so
/// the live pass stays short. The caller holds the tracker guard.
///
/// Does not throw: a throw would fail the whole job build (the work source
/// holds the job: its miners would get no work over a stats byte). On any
/// exception from the ledger the job announces none and a warning is logged
/// (at most once a minute); the ledger keeps its entries and the next job
/// tries again.
template <typename ChainT>
inline StaleInfo job_stale_info(LocalStaleLedger& ledger, ChainT& chain, const uint256& best)
{
    try {
        ledger.settle(chain, best);
        return next_stale_info(ledger.tally(chain, best));
    } catch (const std::exception& e) {
        if (detail::warn_once_a_minute(detail::g_pick_warned))
            LOG_WARNING << "[DGB-STRATUM] stale_info pick failed: " << e.what() << " -- the job announces none";
    } catch (...) {
        if (detail::warn_once_a_minute(detail::g_pick_warned))
            LOG_WARNING << "[DGB-STRATUM] stale_info pick failed (unknown exception) -- the job announces none";
    }
    return StaleInfo::none;
}

/// The once-a-minute settle (main_dgb.cpp, on dgb::start_periodic): reads
/// the best share, then takes the tracker guard (`read_tracker` returns a
/// guard that tests false when the tracker is busy, and gives ->chain), then
/// settles. Does not throw: a throw would skip start_periodic's re-arm and
/// escape into ioc.run(). On any exception it logs a warning (at most once a
/// minute) and returns false; the timer stays armed and the next tick tries
/// again.
template <typename BestFn, typename ReadTrackerFn>
inline bool settle_tick(LocalStaleLedger& ledger, BestFn&& best_of, ReadTrackerFn&& read_tracker)
{
    try {
        const uint256 best = best_of();
        auto guard = read_tracker();
        if (guard)
            ledger.settle(guard->chain, best);
        return true;
    } catch (const std::exception& e) {
        if (detail::warn_once_a_minute(detail::g_settle_warned))
            LOG_WARNING << "[DGB-STRATUM] stale ledger settle failed: " << e.what() << " -- retried next minute";
    } catch (...) {
        if (detail::warn_once_a_minute(detail::g_settle_warned))
            LOG_WARNING << "[DGB-STRATUM] stale ledger settle failed (unknown exception) -- retried next minute";
    }
    return false;
}

} // namespace dgb::mint
