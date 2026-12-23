// ---------------------------------------------------------------------------
// pathb_own_share.hpp -- the own share path of the pool node (W-E5, W-E5b)
// ---------------------------------------------------------------------------
// A share this node's stratum or its in-process miner found goes to
// PathbNode::on_own_share (the caller runs it under the node lock). A
// RandomX failure there (RandomxFailure: node-internal) keeps the share, its
// job, nonce and pow hash, and runs it again until it is placed or its job is
// stale (own_share_waits): a local alarm, no process end, nothing re-hashed by
// the share's own PoW.
//
// Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "pathb_job_source.hpp"
#include "pathb_node.hpp"
#include "pathb_waiting_shares.hpp"

namespace c2pool::xmr::pathb {

struct OwnShare {
    std::uint32_t template_id = 0;
    std::uint32_t extra_nonce = 0;
    PathbJob job;
    std::uint32_t nonce = 0;
    Hash32 pow_hash{};
    std::uint64_t arrival = 0;  // its number in the job source's order (PathbJobSource::arrival; 0: none)
    std::uint64_t client = 0;   // the miner's connection (0: the node's own miner)
};

// The own share of a share accepted on an issued job: the job as it was issued (its seed included). Main's share sink
// and the KATs' serve-pass rig build it here; it builds the share only and compares nothing.
inline OwnShare own_share_of(std::uint32_t template_id, std::uint32_t extra_nonce, const IssuedJob& issued,
                             std::uint32_t nonce, const Hash32& pow_hash, std::uint64_t arrival = 0,
                             std::uint64_t client = 0) {
    return OwnShare{template_id, extra_nonce, issued.job, nonce, pow_hash, arrival, client};
}

// A kept own share still waits to be run: it counts by the arrival rule, and its bin is open at the best chain's record
// `best` (none: not known, it waits). It keeps its job, so it waits on when the job source has dropped that job. The
// kept ones are bounded as the pending own ones are (PendingReceipt::own): each cost this node a hash, its bin ends.
// `can_judge` false (PathbNode::can_judge_own): the late rule's "no" can be this node's own state, which is no end.
inline bool own_share_waits(const PathbJobSource& jobs, const OwnShare& s, const std::optional<std::uint64_t>& best,
                            std::uint64_t open_bins, bool can_judge = true) {
    if (best && !open_at(*best, s.job.h, open_bins)) return false;
    return !can_judge || jobs.share_counts(s.template_id, s.job.body.blob.prev_id, s.arrival);
}
// Why a share answered OK does not count when the job source names no job for it (PathbJobSource::issued). `node_why`:
// PathbNode::cannot_judge when the node cannot judge it now, else empty: the node's own flags come first.
inline std::string job_refusal(const PathbJobSource& jobs, std::uint32_t template_id, std::uint32_t extra_nonce,
                               const std::string& node_why) {
    if (!node_why.empty()) return node_why;
    return jobs.network_job(template_id, extra_nonce) ? "its job was withdrawn" : "its job is not kept any more";
}
// ... and why a kept one no longer waits (own_share_waits false).
inline std::string kept_refusal(const PathbJobSource& jobs, const OwnShare& s, const std::optional<std::uint64_t>& best,
                                std::uint64_t open_bins, const std::string& node_why) {
    if (best && !open_at(*best, s.job.h, open_bins)) return PathbNode::kOwnSealed;
    return job_refusal(jobs, s.template_id, s.extra_nonce, node_why);
}

class OwnShareRunner {
public:
    using Run = std::function<NodeEventResult(const OwnShare&)>;  // on_own_share, under the node lock
    using Live = std::function<bool(const OwnShare&)>;            // the share still waits (own_share_waits)
    using Log = std::function<void(const std::string&)>;
    using Gone = std::function<void(const OwnShare&)>;            // a kept share that no longer waits, as it leaves

    struct Stats {
        std::uint64_t rx_failures = 0;  // RandomX failures of an own share (the first try or a re-run)
        std::uint64_t reruns = 0;       // re-runs of a kept share
        std::uint64_t rerun_done = 0;   // kept shares run to their end (placed, pending or another action)
        std::uint64_t stale = 0;        // kept shares that no longer waited (Live)
        std::uint64_t seed_differs = 0; // own shares checked under a seed other than their job's (own_seed_differs)
    };

    OwnShareRunner(Run run, Live live, Log log = {}, Gone gone = {})
        : run_(std::move(run)), live_(std::move(live)), log_(std::move(log)), gone_(std::move(gone)) {}

    // Runs one share. nullopt: a RandomX failure, the share kept for run_kept().
    std::optional<NodeEventResult> submit(OwnShare s) {
        try {
            NodeEventResult r = run_(s);
            {
                std::lock_guard<std::mutex> lk(m_);
                seed_locked(r);
            }
            return r;
        } catch (const RandomxFailure& e) {
            std::lock_guard<std::mutex> lk(m_);
            failed_locked(e.what());
            kept_.push_back(std::move(s));
            return std::nullopt;
        }
    }

    // Runs the kept shares again, oldest first: every share whose job is stale leaves first (the kept list is bounded
    // by what Live says); a share run to its end leaves; a RandomX failure keeps it (and the ones after it,
    // untried, for the next call).
    std::vector<NodeEventResult> run_kept() {
        std::deque<OwnShare> q;
        {
            std::lock_guard<std::mutex> lk(m_);
            q.swap(kept_);
        }
        for (auto it = q.begin(); it != q.end();) {
            if (live_(*it)) {
                ++it;
                continue;
            }
            if (gone_) gone_(*it);
            it = q.erase(it);
            std::lock_guard<std::mutex> lk(m_);
            ++st_.stale;
        }
        std::vector<NodeEventResult> out;
        while (!q.empty()) {
            OwnShare& s = q.front();
            try {
                {
                    std::lock_guard<std::mutex> lk(m_);
                    ++st_.reruns;
                }
                out.push_back(run_(s));
                q.pop_front();
                std::lock_guard<std::mutex> lk(m_);
                ++st_.rerun_done;
                seed_locked(out.back());
                if (failing_ && kept_.empty() && q.empty()) {
                    failing_ = false;
                    say("own share: RandomX hashes again; the kept shares ran");
                }
            } catch (const RandomxFailure& e) {
                std::lock_guard<std::mutex> lk(m_);
                failed_locked(e.what());
                while (!q.empty()) {  // kept in their order, before any share kept meanwhile
                    kept_.push_front(std::move(q.back()));
                    q.pop_back();
                }
                break;
            }
        }
        return out;
    }

    std::size_t kept() const {
        std::lock_guard<std::mutex> lk(m_);
        return kept_.size();
    }
    std::vector<OwnShare> kept_shares() const {
        std::lock_guard<std::mutex> lk(m_);
        return {kept_.begin(), kept_.end()};
    }
    Stats stats() const {
        std::lock_guard<std::mutex> lk(m_);
        return st_;
    }

private:
    void failed_locked(const std::string& what) {
        ++st_.rx_failures;
        if (!failing_) {
            failing_ = true;
            say("own share: RandomX failing (" + what + "): the share kept and run again");
        }
    }
    // An own share's seed marks: the count, and one line when shares start to be checked under a seed other than
    // their job's and one when a share is checked under its job's seed again (a result with neither changes nothing).
    void seed_locked(const NodeEventResult& r) {
        if (r.own_seed_differs) {
            ++st_.seed_differs;
            if (!seed_alarm_) {
                seed_alarm_ = true;
                say("own share: the job's RandomX seed is not its Monero parent's seed; the share's own hash is not used");
            }
        } else if (r.own_seed_matched && seed_alarm_) {
            seed_alarm_ = false;
            say("own share: job seeds match their Monero parents' seeds again");
        }
    }
    void say(const std::string& l) {
        if (log_) log_(l);
    }

    Run run_;
    Live live_;
    Log log_;
    Gone gone_;
    mutable std::mutex m_;
    std::deque<OwnShare> kept_;
    Stats st_;
    bool failing_ = false;
    bool seed_alarm_ = false;  // the first seed line said, the second not yet
};

// EVERY OWN SHARE THAT HAS NO END YET as the node stops, a row each and each once (WaitingSharesFile::write):
//   submits   the queued submits that no hash was made for, or that are proven and were called stale here
//             (StratumListener::take_over): the job by the arrival rule. When the node cannot judge an own share now, that is
//             no reason to leave one out: its job is enough then. A job is read once, and the late rule, which may wait for
//             the node, is asked once for a Monero parent, however many submits stand on it
//   kept      the shares that a RandomX failure keeps (OwnShareRunner)
//   relay     what waits for an input, for the node or for a place in a list (PathbRelayNode::own_unplaced)
// `no_job`: the submits whose job is not held any more, or was taken back for good before they came: they are stale, as a
// miner would have been told.
struct StopShares {
    std::vector<WaitingShare> rows;
    std::size_t no_job = 0;
};
template <class Relay, class Submits>
StopShares waiting_at_stop(Relay& relay, const OwnShareRunner& runner, const PathbJobSource& jobs, const Submits& submits) {
    StopShares out;
    std::uint32_t chain_id = 0;
    LaneParams p = kRuledLaneParams;
    const bool can_judge = relay.with_node([&](PathbNode& n) {
        chain_id = n.config().identity.chain_id;
        p = n.config().p;
        return n.can_judge_own();
    });
    std::map<Hash32, WaitingShare> rows;
    const auto add = [&](std::optional<WaitingShare> w) {
        if (w) rows.insert_or_assign(w->id, std::move(*w));
    };
    const auto share = [&](ReceiptBodyV3 r, std::uint64_t h, std::uint32_t nonce) {
        r.blob.nonce = nonce;
        add(waiting_share(chain_id, p, r, h));
    };
    struct JobOf {  // what a row takes of a job
        ReceiptBodyV3 body;
        std::uint64_t h = 0;
    };
    std::map<std::pair<std::uint32_t, std::uint32_t>, std::optional<JobOf>> held;  // by template id and extra nonce
    std::map<Hash32, bool> late;  // the late rule's answer by the job's Monero parent
    for (const auto& s : submits) {
        const auto [it, first] = held.try_emplace(std::make_pair(s.template_id, s.extra_nonce));
        if (first)
            if (const std::optional<IssuedJob> j = jobs.network_job(s.template_id, s.extra_nonce))
                it->second = JobOf{j->job.body, j->job.h};
        const std::optional<JobOf>& job = it->second;
        std::optional<bool> counts = job ? jobs.counts_by_order(s.template_id, s.arrival) : std::optional<bool>(false);
        if (job && !can_judge) counts = true;
        if (!counts) {
            const auto [a, ask] = late.try_emplace(job->body.blob.prev_id, false);
            if (ask) a->second = jobs.share_counts(s.template_id, a->first, s.arrival);
            counts = a->second;
        }
        if (*counts)
            share(job->body, job->h, s.nonce);
        else
            ++out.no_job;
    }
    for (const OwnShare& o : runner.kept_shares()) share(o.job.body, o.job.h, o.nonce);
    for (WaitingShare& w : relay.own_unplaced()) add(std::move(w));
    for (auto& [id, w] : rows) out.rows.push_back(std::move(w));
    return out;
}

}  // namespace c2pool::xmr::pathb
