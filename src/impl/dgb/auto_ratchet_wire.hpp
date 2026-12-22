// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// auto_ratchet_wire.hpp — DGB production wire-in for the AutoRatchet mint-side
// share-version ratchet.
//
// This is the run-loop seam that turns the (otherwise compile-default)
// AutoRatchet into a node that mints the CORRECT DGB baseline share version
// while voting for the V36 target. It exists as a separate translation unit
// from auto_ratchet.hpp so the consensus-bearing baseline constant lives in
// exactly one production location and can be tap-reviewed on its own.
//
// BASELINE RESOLVED (was a [decision-needed]; closed 2026-06-21):
//   Oracle = frstrtr/p2pool-dgb-scrypt @ 22761e7 (2026-06-17).
//     data.py:636                  Share.VERSION = 35, VOTING_VERSION = 35,
//                                  SUCCESSOR = None, share_versions = {35: Share}
//     networks/digibyte.py:26      SEGWIT_ACTIVATION_VERSION = 35
//   SUCCESSOR=None => 35 is the format the live node currently mints, so the
//   VOTING-state output (base_version) is unambiguously 35. DGB's "older than
//   LTC" axis is the P2P PROTOCOL version (p2p.py VERSION = 3501 vs LTC 3503),
//   NOT the share version — both share versions are 35. base_version=35
//   therefore coincides with LTC's target-1, but stays an explicit constant
//   here because the v37 unified shape wants it explicit and the protocol-gap
//   is real elsewhere.
//
// Bucket-2 (v36-native shared structure): the ratchet SHAPE is standardized
// cross-coin toward the v37 unified form; only the per-coin baseline constant
// below is DGB-specific. The work-weighted tail guard inside
// AutoRatchet::get_share_version keeps mint activation subordinate to the
// 60%-by-work accept gate (#249/#289) — this seam adds no new policy, it only
// pins the constants and hands callers the {mint, vote} version pair.

#include <atomic>
#include "auto_ratchet.hpp"
#include <utility>
#include <system_error>
#include <string>
#include <mutex>
#include <memory>
#include <filesystem>
#include <functional>
#include <cstdint>

namespace dgb
{

// DGB live-baseline share version minted while VOTING (oracle 22761e7).
inline constexpr int64_t DGB_BASE_VERSION   = 35;
// V36 crossing target.
inline constexpr int64_t DGB_TARGET_VERSION = 36;

// Production factory: construct the DGB AutoRatchet with the oracle-confirmed
// baseline. state_file_path persists VOTING/ACTIVATED/CONFIRMED across restarts
// so a crossed node never regresses. This is THE place base_version=35 enters
// production code.
inline AutoRatchet make_dgb_ratchet(const std::string& state_file_path = "")
{
    return AutoRatchet(state_file_path, DGB_TARGET_VERSION, DGB_BASE_VERSION);
}

// Pass-through over the state machine for a bare AutoRatchet (tests and the
// test-only adapter mint_local_share_with_ratchet). A running node never
// calls it: c2pool-dgb steps its ratchet only through
// DgbVersionPolicy::step_at_best below.
inline std::pair<int64_t, int64_t> dgb_select_mint_versions(
    AutoRatchet& ratchet, ShareTracker& tracker, const uint256& best_share_hash)
{
    return ratchet.get_share_version(tracker, best_share_hash);
}

// The share version policy of c2pool-dgb. Operator decision (2026-11-27):
// hold DGB at V35 until a flag day. The live DGB network is python V35 only
// (SUCCESSOR None): a V36 share there "can't follow" a V35 one
// (PeerMisbehavingError, data.py), so the ratchet must never switch by itself
// once c2pool shares reach its 95% window.
//   Held (the default): mint V35 and vote 35, as python does (VOTING_VERSION
//     35, so its peers log no "unsupported share implementation" majority);
//     no AutoRatchet, so no v36_ratchet.json is read or written. A file left
//     by an earlier build is logged and ignored.
//   Opt-in (--v36-ratchet / sharechain.v36_ratchet): the AutoRatchet, as
//     before (mint the baseline, vote 36, switch at the activation window).
//
// Stepping rule (p2pool-merged-v36 work.py:1122, :2893, :2983: every call of
// get_share_version passes the node's current best). The ratchet's count
// while ACTIVATED adds each rise of the chain depth between two calls and
// follows the depth down (data.py:3267-3270), so a call at a share behind
// the node's best, or on a fork the best left, counts heights twice. So:
//   - step_at_best is the one stepping entry. It takes no hash: under the
//     tracker guard its caller holds it reads the node's best
//     (NodeT::best_share_hash(guard)), then takes mu_ and steps there. A
//     failed guard steps nothing and returns the last step's pair.
//   - The samples: every job build (main_dgb's producer, under the job's
//     guard; the job takes the returned pair, whatever its own prev), every
//     best change (tick) and every clean pass that dropped tails
//     (after_clean_pass), which lowers the depth of an unchanged best. No
//     other sample is taken.
//   - A tick finds the tracker busy (non-blocking read_tracker()): it is
//     skipped and counted, and a sample is left pending; the next step (a
//     job build, a tick, or the next clean pass) takes it. A skipped sample
//     can only count less, never more.
//   - Lock order: tracker guard, then mu_. Nothing under mu_ takes the
//     tracker lock.
//   - The mint at submit never steps: it stamps the pair the job froze.
// NodeT (dgb::NodeImpl in production): read_tracker() -> a guard G (truthy
// when held, *G the ShareTracker), best_share_hash(const G&), and
// set_on_clean_pass(std::function<void(bool)>).
class DgbVersionPolicy
{
public:
    DgbVersionPolicy(bool v36_ratchet, const std::string& state_file_path)
        : state_file_(state_file_path)
    {
        if (v36_ratchet) {
            ratchet_ = std::make_unique<AutoRatchet>(state_file_path, DGB_TARGET_VERSION, DGB_BASE_VERSION);
            // Before the first step: the ratchet's own answer with no chain
            // (auto_ratchet.hpp), its target once CONFIRMED, else its base.
            last_pair_ = {ratchet_->state() == RatchetState::CONFIRMED ? DGB_TARGET_VERSION : DGB_BASE_VERSION,
                          DGB_TARGET_VERSION};
            return;
        }
        std::error_code ec;
        stale_state_file_ = !state_file_path.empty() && std::filesystem::exists(state_file_path, ec);
    }

    bool ratchet_enabled() const { return ratchet_ != nullptr; }
    /// Held, and a persisted ratchet state file exists (ignored).
    bool stale_state_file_ignored() const { return stale_state_file_; }
    const std::string& state_file() const { return state_file_; }
    AutoRatchet* ratchet() { return ratchet_.get(); }

    /// The share version the node mints now, without stepping the ratchet:
    /// held, V35; with the ratchet, the version the last step at a best in
    /// the chain minted (a CONFIRMED ratchet the network votes below 50% for
    /// still mints its base), and before such a step its target once
    /// ACTIVATED / CONFIRMED, else its base. The V35 parent-key DOGE rule is
    /// on only while this is below 36.
    int64_t mint_version_peek()
    {
        if (!ratchet_)
            return DGB_BASE_VERSION;
        if (const int64_t minted = last_minted_.load(); minted > 0)
            return minted;
        std::lock_guard<std::mutex> l(mu_);
        const auto st = ratchet_->state();
        return (st == RatchetState::ACTIVATED || st == RatchetState::CONFIRMED) ? DGB_TARGET_VERSION
                                                                                 : DGB_BASE_VERSION;
    }

    /// THE stepping entry: one step of the ratchet at the node's best, read
    /// under `held`, the tracker guard the caller holds. Returns the {mint,
    /// vote} pair of this step and keeps it as the last pair. A failed guard
    /// steps nothing and returns the last pair.
    template <typename NodeT, typename GuardT>
    std::pair<int64_t, int64_t> step_at_best(NodeT& node, GuardT& held)
    {
        if (!ratchet_)
            return {DGB_BASE_VERSION, DGB_BASE_VERSION};
        if (!held) {
            refused_.fetch_add(1, std::memory_order_relaxed);
            std::lock_guard<std::mutex> l(mu_);
            return last_pair_;
        }
        const uint256 best = node.best_share_hash(held);
        ShareTracker& tracker = *held;
        std::lock_guard<std::mutex> l(mu_);
        const auto versions = ratchet_->get_share_version(tracker, best);
        last_pair_ = versions;
        steps_.fetch_add(1, std::memory_order_relaxed);
        // Only a step at a best in the chain sets the peek and takes a
        // pending sample: a call with no best (the ratchet's bootstrap
        // answer) leaves the peek on the state, so an ACTIVATED node is never
        // read as minting V35 before its first step.
        if (!best.IsNull() && tracker.chain.contains(best)) {
            last_minted_.store(versions.first);
            sample_pending_.store(false);
        }
        return versions;
    }

    /// A sample at a best change: a step under a non-blocking guard. False
    /// when the tracker is busy: skipped, counted, and left pending.
    template <typename NodeT>
    bool tick(NodeT& node)
    {
        if (!ratchet_)
            return true;
        auto guard = node.read_tracker();
        if (!guard) {
            sample_pending_.store(true);
            const uint64_t n = skipped_.fetch_add(1, std::memory_order_relaxed) + 1;
            if (n == 1 || n % 100 == 0)
                LOG_INFO << "[AutoRatchet] sample skipped, tracker busy (" << n
                         << " in all); the next step takes it";
            return false;
        }
        step_at_best(node, guard);
        return true;
    }

    /// The node's clean-pass hook: a sample when the pass dropped tails (the
    /// depth of the best fell, the best did not change), or when a sample is
    /// pending.
    template <typename NodeT>
    void after_clean_pass(NodeT& node, bool tails_dropped)
    {
        if (!ratchet_)
            return;
        if (tails_dropped || sample_pending_.load())
            tick(node);
    }

    /// The last step's {mint, vote} pair (before any: the no-chain answer).
    std::pair<int64_t, int64_t> last_pair()
    {
        if (!ratchet_)
            return {DGB_BASE_VERSION, DGB_BASE_VERSION};
        std::lock_guard<std::mutex> l(mu_);
        return last_pair_;
    }

    struct Progress {
        RatchetState state = RatchetState::VOTING;
        int32_t confirm_count = 0;
        int32_t last_seen_height = 0;
    };
    Progress progress()
    {
        if (!ratchet_)
            return {};
        std::lock_guard<std::mutex> l(mu_);
        return {ratchet_->state(), ratchet_->confirm_count(), ratchet_->last_seen_height()};
    }

    uint64_t steps() const { return steps_.load(std::memory_order_relaxed); }
    /// Ticks skipped on a busy tracker.
    uint64_t samples_skipped() const { return skipped_.load(std::memory_order_relaxed); }
    /// Entry calls refused for a failed guard.
    uint64_t refused() const { return refused_.load(std::memory_order_relaxed); }
    bool sample_pending() const { return sample_pending_.load(); }

private:
    std::string state_file_;
    std::unique_ptr<AutoRatchet> ratchet_;
    std::atomic<int64_t> last_minted_{0};   // the last step's mint version at a best in the chain (0: none yet)
    std::pair<int64_t, int64_t> last_pair_{DGB_BASE_VERSION, DGB_BASE_VERSION};   // under mu_
    std::atomic<uint64_t> steps_{0};
    std::atomic<uint64_t> skipped_{0};
    std::atomic<uint64_t> refused_{0};
    std::atomic<bool> sample_pending_{false};
    std::mutex mu_;
    bool stale_state_file_ = false;
};

// Binds the ratchet's samples on `node` and returns the best-change hook with
// a tick chained after `also_on_best` (main_dgb: the DOGE payouts' dirty mark,
// or empty), for wire_best_share. The node's clean-pass hook calls
// after_clean_pass. Held (no ratchet): nothing is bound and `also_on_best` is
// returned as it is.
template <typename NodeT>
std::function<void()> chain_ratchet_samples(NodeT& node, const std::shared_ptr<DgbVersionPolicy>& policy,
                                            std::function<void()> also_on_best)
{
    if (!policy || !policy->ratchet_enabled())
        return also_on_best;
    node.set_on_clean_pass([&node, policy](bool tails_dropped) { policy->after_clean_pass(node, tails_dropped); });
    std::function<void()> on_best = [&node, policy, also_on_best = std::move(also_on_best)]() {
        if (also_on_best)
            also_on_best();
        policy->tick(node);
    };
    return on_best;
}

} // namespace dgb