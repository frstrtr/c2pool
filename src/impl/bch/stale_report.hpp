// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ============================================================================
// stale_report.hpp -- the node's own orphan/DOA report in the shares it mints
// (share_info stale_info), for every BCH share version. Port of the LTC
// ledger (src/impl/ltc/stale_report.hpp, #2396); issue #2250.
//
// ORACLE: p2poolBCH@6603b79 work.py (my_share_hashes, get_stale_counts,
// get_work, got_response).
//   - Every share the node mints is remembered (my_share_hashes). A share
//     whose solve was not on time (dead on arrival) is also remembered in
//     my_doa_share_hashes.
//   - DOA rule, the BCH oracle's: on_time = new_work_event.times == lp_count
//     (work.py:730; lp_count is read when the job is built, :657). A solve is
//     dead on arrival when new_work_event fired between the job and the
//     solve. It fires (:294-302) when:
//       * the best share changes (best_share_var, :302). node.py:325-331
//         set_best_share re-elects it on every new share (node.py:47), on
//         every new BCH work (node.py:252) and after each tracker clean
//         (node.py:395);
//       * the work's previous_block, version or bits change, or its
//         transaction list stops being empty (:296-300). A new BCH block alone
//         counts: compute_work (:268-291) gives it a new previous_block;
//       * merged work changes (:301; BCH has no merged work).
//     The rule (solve_is_doa) compares what those events track: the job's
//     previous share against the best share now, and the solved header's
//     previous block against the work source's tip now.
//   - A share that loses because a peer share became best after its job is
//     therefore doa (254), not orphan (253).
//   - At job time (get_work) the node counts how many of its shares are NOT
//     on the best chain (get_stale_counts) and compares that with how many of
//     its on-chain shares already announced a stale event:
//
//       stale_info = 'orphan' if orphans > orphans_recorded_in_chain else
//                    'doa'    if doas    > doas_recorded_in_chain    else None
//
// The byte is share content: it is committed in the job's ref_hash (frozen at
// job time, exactly like the oracle's get_work) and the share minted from the
// job carries the same byte. Every node's pool stale proportion counts it.
//
// "On the best chain" is the oracle predicate tracker.is_child_of(h, best).
// The oracle keeps the counts over the whole tracker view plus the shares
// pruned while on chain (removed_unstales). Here the same split is a small
// pending set checked live against the best share, folded into permanent
// counters once a verdict is deep enough (kSettleDepth) or the share left the
// tracker. A share that left the tracker counts as on chain when it was on
// the best chain the last time the ledger placed it (each tally and settle
// places every pending share), the oracle's removed_unstales; otherwise as
// off chain. A pending share that is a DESCENDANT of the best share (minted
// on top of it, not yet elected) counts as on chain: the oracle makes its own
// share best synchronously, and a job built before c2pool elects it must not
// announce a false orphan.
//
// Header-only. KAT: test/stale_report_kat_test.cpp; end to end through
// BCHWorkSource: BchV35Gentx.JobStaleInfoReachesTheMintedShare in
// test/v35_gentx_kat_test.cpp. Both ride bch_embedded_block_broadcast_test.
// ============================================================================

#include "share_types.hpp"   // bch::StaleInfo

#include <core/log.hpp>
#include <core/uint256.hpp>

#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <iterator>
#include <mutex>
#include <string>
#include <utility>

namespace bch::mint {

/// The six inputs of the oracle get_stale_counts.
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

/// (orphans, doas), get_stale_counts. DOA shares are also in my_shares, so
/// the orphan count excludes the DOA shares that are off the chain.
inline std::pair<uint64_t, uint64_t> stale_counts(const StaleTally& t)
{
    const uint64_t not_in_chain     = detail::sat_sub(t.my_shares, t.my_shares_in_chain);
    const uint64_t doa_not_in_chain = detail::sat_sub(t.my_doa_shares, t.my_doa_shares_in_chain);
    return {detail::sat_sub(not_in_chain, doa_not_in_chain), doa_not_in_chain};
}

/// The stale_info byte of the next job, get_work: an unannounced orphan wins
/// over an unannounced DOA; none when every stale event is already announced
/// by an on-chain share.
inline StaleInfo next_stale_info(const StaleTally& t)
{
    const auto [orphans, doas] = stale_counts(t);
    if (orphans > t.orphans_recorded_in_chain)
        return StaleInfo::orphan;
    if (doas > t.doas_recorded_in_chain)
        return StaleInfo::doa;
    return StaleInfo::none;
}

/// The BCH oracle's on_time, negated (p2poolBCH@6603b79 work.py:730): a solve
/// is dead on arrival when there is new work since its job. c2pool keeps no
/// count of new_work_event, so the rule compares the two values whose changes
/// fire it (work.py:296-302):
///   - `job_prev_share`, the job's previous share (the best share when the
///     job was built), against `best_share`, the node's best share now
///     (node.best_share_hash(), read with no tracker lock held);
///   - `job_prev_block`, the previous block of the header the miner solved
///     (header bytes 4..36, copied as they are: create_share_fn's memcpy),
///     against `current_prev_block_hex`, the work source's tip now
///     (get_current_gbt_prevhash, display hex).
/// The job's version, bits and transactions change only with its previous
/// block: BCHWorkSource rebuilds the template when the tip moves (nothing
/// bumps its work generation on BCH). If a mempool roll is ever wired to
/// rebuild it, the oracle's "transactions stop being empty" event
/// (work.py:299) is not counted here.
///
/// Differences from the oracle's count:
///   - A change that comes back before the solve (best share A -> B -> A, or
///     the BCH tip X -> Y -> X) is two events there, so dead on arrival; here
///     it is on time.
///   - The oracle's punish re-fire (node.py:328-329, an event with the best
///     share unchanged) has no counterpart: c2pool's think does not re-issue
///     work on it.
///   - A null `best_share` or an empty tip is no evidence (on time).
///     best_share_hash() may answer ZERO while the tracker is busy and no
///     verified best share is known, and the share chain does not go from
///     shares back to none.
inline bool solve_is_doa(const uint256& job_prev_share, const uint256& best_share,
                         const uint256& job_prev_block, const std::string& current_prev_block_hex)
{
    // The best share changed (work.py:302).
    if (!best_share.IsNull() && best_share != job_prev_share)
        return true;
    // The BCH block changed (work.py:296-300).
    if (current_prev_block_hex.empty())
        return false;
    uint256 current;
    current.SetHex(current_prev_block_hex);
    return current != job_prev_block;
}

/// Where one minted share sits relative to the best share.
enum class StalePlacement {
    in_chain,   ///< ancestor of (or equal to) best, or minted on top of best
    off_chain,  ///< not on the best chain
    gone        ///< no longer in the tracker
};

/// `depth` receives best_height - minted_height when the share is at or
/// below the best share's height (0 otherwise). The caller holds the tracker
/// guard (shared is enough): get_acc_height and get_nth_parent_via_skip guard
/// their caches with their own mutexes, which take no other lock.
template <typename ChainT>
inline StalePlacement place_minted_share(ChainT& chain, const uint256& best,
                                         const uint256& minted, int32_t& depth)
{
    depth = 0;
    if (!chain.contains(minted))
        return StalePlacement::gone;
    if (best.IsNull() || !chain.contains(best))
        return StalePlacement::in_chain;       // no best chain yet: no evidence of a loss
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
        // Above the best share: on chain only while best is its ancestor
        // (minted on top of best, election pending).
        return chain.get_nth_parent_via_skip(minted, hm - hb) == best
            ? StalePlacement::in_chain : StalePlacement::off_chain;
    } catch (const std::exception&) {
        return StalePlacement::off_chain;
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

    /// Every local mint; `doa` = the solve was not on time (solve_is_doa);
    /// `announced` = the stale_info byte the share carries.
    void record_mint(const uint256& hash, bool doa, StaleInfo announced)
    {
        if (hash.IsNull())
            return;
        std::lock_guard<std::mutex> lk(m_mutex);
        ++m_my_shares;
        if (doa)
            ++m_my_doa_shares;
        m_pending.push_back(Entry{hash, doa, announced});
        while (m_pending.size() > kMaxPending) {
            const Entry& e = m_pending.front();
            --m_my_shares;
            if (e.doa)
                --m_my_doa_shares;
            m_pending.pop_front();
        }
    }

    /// The oracle tally against `best`: the settled counters plus a live pass
    /// over the unsettled shares.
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
            const auto where = place_minted_share(chain, best, e.hash, depth);
            if (where != StalePlacement::gone)
                e.last_in_chain = where == StalePlacement::in_chain;
            if (where != StalePlacement::in_chain)
                continue;
            add_in_chain(t, e);
        }
        return t;
    }

    /// Fold every unsettled share whose verdict is final into the counters:
    /// on chain at depth >= kSettleDepth -> in chain for good; off chain with
    /// the best chain kSettleDepth past its height -> not in chain for good;
    /// gone -> in chain if it was on the best chain when last placed (the
    /// oracle's removed_unstales: pruned while is_child_of the best share),
    /// else not in chain.
    template <typename ChainT>
    void settle(ChainT& chain, const uint256& best)
    {
        std::lock_guard<std::mutex> lk(m_mutex);
        for (auto it = m_pending.begin(); it != m_pending.end();) {
            int32_t depth = 0;
            const auto where = place_minted_share(chain, best, it->hash, depth);
            bool done = false;
            if (where == StalePlacement::gone) {
                if (it->last_in_chain)
                    fold_in_chain(*it);
                done = true;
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
        // Where the last tally or settle placed it (a mint is on top of the
        // best share: on chain).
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

/// ref_hash_fn's step (pool_entrypoint.hpp): the stale_info byte a job built
/// on `best` (its previous share, the oracle's best_share_var at get_work)
/// announces. Settles the deep verdicts first, so the live pass stays short.
/// The caller holds the tracker guard.
///
/// Does not throw. place_minted_share calls get_acc_height outside its try,
/// and a throw here would fail the whole ref_hash_fn: the job would get a null
/// ref_hash. On a throw the job announces none and one warning is logged. The
/// ledger stays consistent (an entry is folded whole or not at all) and the
/// next job tries again.
template <typename ChainT>
inline StaleInfo job_stale_info(LocalStaleLedger& ledger, ChainT& chain, const uint256& best)
{
    try {
        ledger.settle(chain, best);
        return next_stale_info(ledger.tally(chain, best));
    } catch (const std::exception& e) {
        LOG_WARNING << "[BCH-STRATUM] stale_info pick failed: " << e.what()
                    << " -- the job announces none";
    } catch (...) {
        LOG_WARNING << "[BCH-STRATUM] stale_info pick failed (unknown exception)"
                       " -- the job announces none";
    }
    return StaleInfo::none;
}

} // namespace bch::mint
