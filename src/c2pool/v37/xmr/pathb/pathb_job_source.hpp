// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/c2pool/v37/xmr/pathb/pathb_job_source.hpp
// The stratum template source of a Path B node (strat::ITemplateSource):
//   set_template  the shared template of the best tip (one template id per
//                 template), with the Monero network difficulty and the RandomX
//                 seeds of its height; clear(): no template
//   reissue       the current template with a new carried list under a new
//                 template id (the issued jobs of the earlier ids are kept)
//   bind          the session of one job's extra_nonce (payee and stated vote;
//                 the listener's session binder): taken by the next get_job of
//                 that extra_nonce on every return path
//   bind_own      the CPU miner's own slot: kept for every template
//   get_job       PathbNode::make_job for the extra_nonce's session, from the
//                 template alone: no turn at the node lock; the job's hashing
//                 blob (nonce 0) and its block blob; an extra_nonce with no
//                 session gets the template's values and no blob (a peek)
//                 no job and no peek while the template's network values
//                 hold no seed (its Monero parent's seed not held), nor of a
//                 template whose work mark is not the node's any more
//                 (set_work_mark); a job given before is given again
//   mark_moved    the held template is such a one: a new one is due
//                 (serve_due)
//   ballot, work  what a job of the last template writes for a miner's stated
//                 vote (the login's reply), and what its jobs were made from
//                 (its output keys go to the node's cache with the tick)
//   marks         the two marks that mark_moved compares; work_line, the
//                 status block's last line, shows them
//   give_seed     the seed of a held template that has none, found later:
//                 written under the template's own id (no new id); the
//                 template's time is not below the median that came with it
//   rebuild_blob  the issued job's hashing blob, and whether its template is
//                 withdrawn; under this source's own lock only
//   network_job   an issued job for a Monero block (the exact gate, the
//                 publish arms' candidate, the found line)
//   issued        an issued job for the node's own share: none when the share
//                 does not count by the arrival rule
//   clear()       the template withdrawn; the issued jobs stay for a Monero
//                 block found on them, for own shares by the arrival rule
//   pause()       the template set aside while the node compares (LateCheck): no
//                 new job; the issued jobs are not withdrawn
// THE ARRIVAL RULE (share_counts, its one place; asked by the stratum after a
// submit's hash and after its Monero block went out, by main's share sink and
// by the runner of the kept own shares):
//   * one counter orders the submits (arrival(): the listener takes a number
//     when it has read a submit's whole line) and the withdrawals (clear());
//     no clock;
//   * a share that came before its job was withdrawn counts, whenever it is
//     checked;
//   * one that came after it counts too while the late rule says so (main's:
//     late_share_counts: a Monero block on that job is still possible and the
//     node can judge now);
//   * a job set aside (pause) is not withdrawn: every share on it counts, whenever
//     it came, and the late rule is not asked. A later clear() withdraws it as any;
//   * neither counts once the job was withdrawn for good (TakenBack::Final: the
//     node's data is broken, its state rests on claims, the launch order's
//     jobs), and of a launch order that is over (Over) the jobs themselves go.
// THE LIFE OF A JOB. An issued job is kept for a share and for a found block
// until both have come about (set_job_life; unset: the first alone):
//   * kKeptTemplates newer ids have each given a job or stand at a higher Monero
//     height. An id counts from its first job, not from the moment it is taken,
//     so a template that gives no job (no seed, a build that fails) pushes no
//     good job out while Monero is not past that job;
//   * the time since the first of them reached job_life_ms: what those ids took
//     at the least while one pass a --poll-ms made them. A new share of the pool
//     makes a new id at once, so in a fast pool four of them pass in less time
//     than a share needs on its way.
// The lowest id goes, whichever build ended first: two builds can run at once
// (the listener's and the CPU miner's). A stratum session keeps a job's wire id
// for as long as the job is held here (holds_job). The bound: job_ids_most ids;
// past it the oldest of those that only their time still keeps goes (cut_early
// counts them), and a share on one is answered as stale, as on any job that has
// gone.
// A submit that waits in the stratum's queue HOLDS its job (hold_job): the end
// of the job's time and the bound of ids take it from everybody else, and it
// goes when the last such submit lets it go. The withdrawals that it can meet
// are kept as long. Memory: at most one job for each submit that waits, with
// one set of an id's shared parts for each id among them. A launch order that
// is over takes a held job too.
// WHAT A KEPT JOB IS. Only what is a job's own is kept with it (kept_bytes):
// the receipt body, the hashing blob, the miner tx's keys, hashes and extra.
// What all jobs of an id share is held once an id: the transactions' ids, the
// carried list, the outputs of the miner tx. The block blob and the miner tx's
// prefix are written anew when a share or a found block asks for the job
// (whole). A part that is not the shared one, or is not written anew the same,
// is kept as it is.
// The sessions held are the binds whose get_job has not run yet (a bind and its
// get_job run in one make_job) and the own slot.
// MinerSlot: the CPU miner's job per template; a template the miner got no job
// for is counted once and named.
//
// Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "c2pool/v37/xmr/pathb/pathb_node.hpp"
#include "c2pool/v37/xmr/xmr_live_submit.hpp"   // BlockCandidate
#include "impl/xmr/stratum/xmr_stratum.hpp"
#include "impl/xmr/template/xmr_block_assembly.hpp"   // pathb_block_blob

namespace c2pool::xmr::pathb {

// Why a template is withdrawn: what becomes of a share on the jobs given out until then.
enum class TakenBack : std::uint8_t {
    Passing,  // the reason passes by itself: by the order of the share and the withdrawal, and by the late rule
    Final,    // none counts any more; a Monero block found on one of the jobs still goes out
    Over,     // the launch order cannot count again: the jobs go, no Monero block on one is taken either
};
// The kind of a template status that withdraws the template. `first_position`: the node's best tip is the first position,
// so the jobs given out are the launch order's.
inline TakenBack taken_back(TemplateStatus s, bool first_position = false) noexcept {
    switch (s) {
        case TemplateStatus::Hold:         // rules this build does not have: a job of before is right at its own tip
        case TemplateStatus::ForkFuse:     // the same for Monero's rules
        case TemplateStatus::NoPathbPeer:
        case TemplateStatus::CatchingUp:
        case TemplateStatus::NoRoom:       // it ends when the owner makes room
        case TemplateStatus::Defer: return TakenBack::Passing;
        // the node waits for a pool with the new rules: a job of before is right at its own tip, and the node keeps a share
        // on it as a receipt (PathbNode::own_share_in). At the first position the job was the launch order's, and another
        // pool has begun. The same for a program without the new rules: every job given out is right at its own tip
        case TemplateStatus::Outdated:
        case TemplateStatus::LateWait: return first_position ? TakenBack::Final : TakenBack::Passing;
        case TemplateStatus::LateCheck: return TakenBack::Passing;  // it only sets the template aside (pause)
        // broken data; a state that rests on claims (a share whose tip the taken over chain does not hold would be
        // deferred, not judged); the first position without an order that counts; the program ends
        case TemplateStatus::Poisoned:
        case TemplateStatus::RestsOnClaims:
        case TemplateStatus::WaitingForChain:
        case TemplateStatus::SignRefused:
        // these two withdraw nothing
        case TemplateStatus::Ok:
        case TemplateStatus::NoTemplate: break;
    }
    return TakenBack::Final;
}

// THE LATE RULE of a node over its Monero index: may a share count now that came after its job was withdrawn for a
// passing reason. It may while a Monero block on that job is still possible and the node can judge the share: the job's
// parent `p_r` passes the test that a found block meets, the index knows of no chain that one block on it could not
// reach by work, and `can_judge` says yes. The node is asked last: it may have to be waited for.
template <class Index, class Judge>
bool late_share_counts(const Index& index, const Hash32& p_r, Judge&& can_judge) {
    return index.network_parent_publishable(p_r) && index.one_block_can_win(p_r) && can_judge();
}

// The Monero values of a template's height (from the native source when its
// parent is the template's P_r).
struct JobNetwork {
    bool known = false;                  // false: no network block is attempted
    std::uint64_t difficulty_lo = 0;
    std::uint64_t difficulty_hi = 0;
    std::optional<Hash32> seed;          // none: the parent's seed is not held (get_job: no job)
    std::optional<Hash32> next_seed;
};

// The seed a template works with can come after its builder asked, and with it the median by which a share on the
// template's Monero parent is judged where that parent's rows give none. The template's time is then raised to that
// median, as the builder does with a seed it knows (PathbNode::make_template); where the builder had it, nothing moves.
// A seed that the node's own source gives for its tip has no median with it: the time stays the builder's.
// Only before the template's first job: a job is built with the time, and nothing else of a template is made from it.
inline void time_with_seed(PathbTemplate& t, const SeedAnswer& s) {
    t.timestamp = std::max(t.timestamp, s.median60.value_or(0));
}

struct IssuedJob {
    std::uint32_t template_id = 0;
    std::uint32_t extra_nonce = 0;
    PathbJob job;
    std::vector<std::uint8_t> hashing_blob;  // nonce 0
    std::vector<std::uint8_t> block_blob;    // nonce 0
    std::size_t nonce_offset = 0;
    Hash32 tip{};
    Hash32 p_r{};
    Hash32 window_root{};
    std::uint64_t h = 0;
    std::uint64_t d = 0;
    std::uint64_t reward = 0;                // R
    std::size_t n_outputs = 0;
    std::uint8_t hf = 0;
    JobNetwork net;
    // the template's window values (logs only): N(B), f_spend, B(A_t), Z(A_t)
    std::uint64_t n_rule = 0;
    std::uint64_t f_spend = 0;
    std::uint64_t base = 0;
    std::uint64_t zone = 0;
};

// The lane target of difficulty d (the u64 target of the stratum dialect).
inline std::uint64_t stratum_target_of(std::uint64_t d) noexcept {
    return d ? UINT64_MAX / d : UINT64_MAX;
}

// The hashing blob's nonce offset: varint major, minor, timestamp, prev_id.
inline std::size_t hashing_nonce_offset(const HashingBlob& b) noexcept {
    return varint_len(b.major) + varint_len(b.minor) + varint_len(b.timestamp) + kHashBytes;
}

// The block blob of a job: the Path B miner tx and the template's transactions through the block assembly
// (impl/xmr/template/xmr_block_assembly.hpp).
inline std::vector<std::uint8_t> job_block_blob(const PathbJob& j, const std::vector<std::uint8_t>& hashing_blob,
                                                std::size_t nonce_offset, const std::vector<TemplateTx>& txs) {
    std::vector<Hash32> ids;
    ids.reserve(txs.size());
    for (const TemplateTx& t : txs) ids.push_back(t.hash);
    return ::c2pool::xmr::assembly::pathb_block_blob(hashing_blob, nonce_offset, j.miner_tx.prefix, ids);
}

class PathbJobSource final : public ::v37::xmr::stratum::ITemplateSource {
public:
    static constexpr std::size_t kKeptTemplates = ::v37::xmr::stratum::XmrStratumSession::JOBS_RING;
    using MakeJob = std::function<std::optional<PathbJob>(const PathbTemplate&, const PathbSession&)>;
    // The late rule: may a share count now that came after its job was withdrawn for a passing reason; `p_r`: the job's
    // Monero parent. Unset: it never counts. Called without this source's lock.
    using LateRule = std::function<bool(const Hash32& p_r)>;

    explicit PathbJobSource(MakeJob make) : make_(std::move(make)) {}
    void set_late_rule(LateRule f) { late_ = std::move(f); }  // before the first submit
    // The open rule: is a share at Monero height `h` still open at the best chain. Unset: a share that this node could not
    // hash is not tried again. Called without this source's lock.
    using OpenRule = std::function<bool(std::uint64_t h)>;
    void set_open_rule(OpenRule f) { open_ = std::move(f); }  // before the first submit
    // The node's work mark now (PathbNode::work_mark), before the first template. It is read under this source's lock
    // and takes none. Unset: every template stands.
    void set_work_mark(std::function<std::uint64_t()> now) {
        std::lock_guard<std::mutex> lk(mu_);
        mark_now_ = std::move(now);
    }
    // The time an issued job is kept at the least once a newer id has given one: what kKeptTemplates ids take from that
    // one on when there is one a `poll_ms`.
    static constexpr std::uint64_t job_life_ms(std::uint32_t poll_ms) noexcept {
        return (kKeptTemplates - 1) * std::uint64_t{poll_ms};
    }
    // The most ids kept: the newest kKeptTemplates and as many as the loop can make in the life of a job at the default
    // --poll-ms, one a least rest. So up to the default the bound takes nothing, and with a longer --poll-ms a job is
    // kept for the default's time at the least, at any pace.
    static constexpr std::size_t job_ids_most(std::uint32_t default_poll_ms, std::uint32_t least_rest_ms) noexcept {
        return kKeptTemplates + static_cast<std::size_t>(job_life_ms(default_poll_ms) / least_rest_ms);
    }
    // The life of an issued job in time, and the most ids kept for it, before the first template. `now_ms`: a monotonic
    // clock; it is read under this source's lock and takes none.
    void set_job_life(std::uint64_t life_ms, std::size_t most_ids, std::function<std::uint64_t()> now_ms) {
        std::lock_guard<std::mutex> lk(mu_);
        life_ms_ = life_ms;
        most_ids_ = std::max(most_ids, kKeptTemplates);
        now_ms_ = std::move(now_ms);
    }
    // The issued jobs kept now, and those that the bound of ids took before their time was over.
    std::size_t jobs_kept() const {
        std::lock_guard<std::mutex> lk(mu_);
        return jobs_.size();
    }
    std::uint64_t cut_early() const {
        std::lock_guard<std::mutex> lk(mu_);
        return cut_early_;
    }
    std::uint64_t arrival() override {
        std::lock_guard<std::mutex> lk(mu_);
        return ++order_;
    }

    // A new template (a new template id); returns the id.
    std::uint32_t set_template(const PathbTemplate& t, const JobNetwork& net) {
        std::lock_guard<std::mutex> lk(mu_);
        tpl_ = t;
        work_ = t.work;
        net_ = net;
        return next_id_locked();
    }
    // The current template with the carried list `set` (every other field and the network values kept) under a new
    // template id; returns the id, 0 with no template.
    std::uint32_t reissue(const std::shared_ptr<const CarriedSet>& set) {
        std::lock_guard<std::mutex> lk(mu_);
        if (!tpl_) return 0;
        tpl_->carried = set;
        return next_id_locked();
    }
    // The template withdrawn: no new job; the issued jobs of the kept templates stay for a Monero block found on
    // them (network_job, rebuild_blob, candidate), and an own share on one counts by the arrival rule. One mark, the
    // newest id and its number in the order, withdraws every id up to it, a job in the making included.
    void clear(TakenBack why = TakenBack::Passing) {
        std::lock_guard<std::mutex> lk(mu_);
        tpl_.reset();
        if (tid_ != 0 && (marks_.empty() || marks_.back().upto < tid_)) marks_.push_back(Mark{tid_, ++order_});
        if (why != TakenBack::Passing) final_ = tid_;
        if (why == TakenBack::Over) {
            ids_.clear();
            jobs_.clear();
        }
    }
    // THE ARRIVAL RULE: a share that came as number `arrival` (0: no number, as one that came after) on a job of
    // `template_id` with the Monero parent `p_r` counts now.
    bool share_counts(std::uint32_t template_id, const Hash32& p_r, std::uint64_t arrival) const {
        if (const std::optional<bool> by = counts_by_order(template_id, arrival)) return *by;
        return late_ && late_(p_r);
    }
    // ... as far as the order of the two and the withdrawal's kind decide it, with no question to the node. None: the late
    // rule decides, by the job's Monero parent alone.
    std::optional<bool> counts_by_order(std::uint32_t template_id, std::uint64_t arrival) const {
        std::lock_guard<std::mutex> lk(mu_);
        if (template_id <= final_) return false;
        const std::uint64_t at = withdrawn_at_locked(template_id);
        if (at == 0 || (arrival != 0 && arrival < at)) return true;
        return std::nullopt;
    }
    // The same for a submit on an issued job: false when the job is not held any more. The late rule may wait for the
    // node, so the stratum asks after the hash and after the job's Monero block went out.
    bool share_counts(const ::v37::xmr::stratum::TemplateJob& job, std::uint32_t extra_nonce,
                      std::uint64_t arrival) override {
        Hash32 p_r{};
        {
            std::lock_guard<std::mutex> lk(mu_);
            const auto it = jobs_.find({job.template_id, extra_nonce});
            if (it == jobs_.end()) return false;
            p_r = it->second.job.p_r;
        }
        return share_counts(job.template_id, p_r, arrival);
    }
    // The template set aside: no new job. The issued jobs of the kept templates stay good for own shares and for a
    // Monero block; the node judges such a share when it comes (on_own_share). A later clear() withdraws them as ever.
    void pause() {
        std::lock_guard<std::mutex> lk(mu_);
        tpl_.reset();
    }
    bool has_template() const {
        std::lock_guard<std::mutex> lk(mu_);
        return tpl_.has_value();
    }
    // A template is held and its network values hold a seed (with none, get_job answers no job).
    bool has_template_seed() const {
        std::lock_guard<std::mutex> lk(mu_);
        return tpl_.has_value() && net_.seed.has_value();
    }
    // The seed of the held template when it has none (its parent's seed found after the set): written under the
    // template's own id; no new id is taken. The template's time goes with it (time_with_seed): without a seed get_job
    // gave no job of it. False: no template held, or it holds a seed already.
    bool give_seed(const SeedAnswer& s) {
        std::lock_guard<std::mutex> lk(mu_);
        if (!tpl_ || net_.seed) return false;
        net_.seed = s.id;
        time_with_seed(*tpl_, s);
        return true;
    }
    std::uint32_t template_id() const {
        std::lock_guard<std::mutex> lk(mu_);
        return tpl_ ? tid_ : 0;
    }
    std::optional<PathbTemplate> current() const {
        std::lock_guard<std::mutex> lk(mu_);
        return tpl_;
    }
    // The held template's work mark is not the node's: it gives no job any more, and a new one is due.
    bool mark_moved() const {
        std::lock_guard<std::mutex> lk(mu_);
        return outlived_locked();
    }
    // The two marks that it compares, for the status block: the node's as this source reads it (none: set_work_mark was
    // not called) and the held template's (none: no template is held).
    struct Marks {
        std::optional<std::uint64_t> node;
        std::optional<std::uint64_t> held;
    };
    Marks marks() const {
        std::lock_guard<std::mutex> lk(mu_);
        Marks m;
        if (mark_now_) m.node = mark_now_();
        if (tpl_) m.held = tpl_->mark;
        return m;
    }
    // What the jobs of the last template set were made from; it stays when that template is withdrawn.
    std::shared_ptr<const TemplateWork> work() const {
        std::lock_guard<std::mutex> lk(mu_);
        return work_;
    }
    // The ballot that a job of the last template set carries for a miner who stated `vote`. None: no template was set.
    std::optional<BallotChoice> ballot(const std::optional<std::uint32_t>& vote) const {
        const std::shared_ptr<const TemplateWork> w = work();
        if (!w) return std::nullopt;
        return ballot_to_write(w->ballot, vote);
    }

    // The session of one job's extra_nonce: the next get_job of that extra_nonce takes it.
    void bind(std::uint32_t extra_nonce, const PathbSession& s) {
        std::lock_guard<std::mutex> lk(mu_);
        if (own_ && own_->first == extra_nonce) return;
        sessions_[extra_nonce] = s;
    }
    // The CPU miner's own slot: its session stays for every template.
    void bind_own(std::uint32_t extra_nonce, const PathbSession& s) {
        std::lock_guard<std::mutex> lk(mu_);
        sessions_.erase(extra_nonce);
        own_ = std::make_pair(extra_nonce, s);
    }
    // The sessions held now (the binds not yet taken by a get_job, and the own slot).
    std::size_t sessions_held() const {
        std::lock_guard<std::mutex> lk(mu_);
        return sessions_.size() + (own_ ? 1 : 0);
    }

    bool get_job(std::uint32_t extra_nonce, ::v37::xmr::stratum::TemplateJob& out) override {
        PathbTemplate t;
        JobNetwork net;
        std::uint32_t tid = 0;
        std::optional<PathbSession> s;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (own_ && own_->first == extra_nonce) {
                s = own_->second;
            } else if (auto node = sessions_.extract(extra_nonce)) {
                s = std::move(node.mapped());
            }
            if (!tpl_ || !net_.seed) return false;  // no template, or its parent's seed not held: no job
            t = *tpl_;
            net = net_;
            tid = tid_;
            const auto j = jobs_.find({tid, extra_nonce});
            if (j != jobs_.end()) {
                fill(j->second.job, out);
                return true;
            }
            if (outlived_locked()) return false;  // what its jobs rest on changed: the next template gives one
            if (s) ++ids_[tid].building;
        }
        if (!s) {
            fill_peek(t, net, tid, out);
            return true;
        }
        const BuildEnd build_end{*this, tid};  // on every exit from here, after the lock below is let go
        PathbSession session = *s;
        for (std::size_t i = 0; i < kExtraNonceBytes; ++i)
            session.extra_nonce[i] = static_cast<std::uint8_t>(extra_nonce >> (8 * i));
        const std::optional<PathbJob> job = make_ ? make_(t, session) : std::nullopt;
        if (!job) {
            std::lock_guard<std::mutex> lk(mu_);
            ++make_failed_;
            return false;
        }
        IssuedJob ij;
        ij.template_id = tid;
        ij.extra_nonce = extra_nonce;
        ij.job = *job;
        ij.job.seed = net.seed;  // the seed the miner hashes under (fill: seed_hash); the own share is checked by it
        encode_hashing_blob(job->body.blob, ij.hashing_blob);
        ij.nonce_offset = hashing_nonce_offset(job->body.blob);
        ij.tip = t.tip;
        ij.p_r = t.p_r;
        ij.window_root = t.window.window_root;
        ij.h = t.h;
        ij.d = t.d;
        ij.reward = t.reward;
        ij.n_outputs = job->miner_tx.outs.size();
        ij.hf = t.hf;
        ij.net = net;
        const WindowParams wp = window_params(t.window.inputs, t.window.v, Hash32{});  // N, f_spend, B: no author read
        ij.n_rule = wp.N;
        ij.f_spend = wp.f_spend;
        ij.base = wp.B;
        ij.zone = t.window.inputs.weights.zone;
        KeptJob kj = kept_of(std::move(ij), t);
        std::lock_guard<std::mutex> lk(mu_);
        fill(kj.job, out);
        if (Id* id = gave_job_locked(tid)) {
            share_locked(kj, id->parts, t);
            jobs_[{tid, extra_nonce}] = std::move(kj);
        }
        ++issued_;
        return true;
    }

    // An issued job for a submit, while it is held; withdrawn: its template is. No late rule here: nothing but this
    // source's own lock stands before the hash and before a Monero block found on the job.
    bool rebuild_blob(std::uint32_t template_id, std::uint32_t extra_nonce,
                      ::v37::xmr::stratum::TemplateJob& out) override {
        std::lock_guard<std::mutex> lk(mu_);
        const auto it = jobs_.find({template_id, extra_nonce});
        if (it == jobs_.end()) return false;
        fill(it->second.job, out);
        out.withdrawn = template_id <= final_ || withdrawn_at_locked(template_id) != 0;
        return true;
    }

    // A session keeps the wire id of a job for as long. A job that only submits hold is over for a session.
    bool holds_job(std::uint32_t template_id, std::uint32_t extra_nonce) override {
        std::lock_guard<std::mutex> lk(mu_);
        return ids_.count(template_id) != 0 && jobs_.count({template_id, extra_nonce}) != 0;
    }

    // One more submit that waits for its hash holds the job until its handle goes, on whatever thread; the handles go
    // before this source does. None: the job is not kept.
    std::shared_ptr<const void> hold_job(std::uint32_t template_id, std::uint32_t extra_nonce) override {
        {
            std::lock_guard<std::mutex> lk(mu_);
            const auto it = jobs_.find({template_id, extra_nonce});
            if (it == jobs_.end()) return nullptr;
            ++it->second.holds;
        }
        return std::shared_ptr<const void>(this, [this, template_id, extra_nonce](const void*) {
            let_go(template_id, extra_nonce);
        });
    }

    // A share that this node could not hash can still count: its job is not withdrawn for good, and its height is open.
    bool hash_may_wait(const ::v37::xmr::stratum::TemplateJob& job) override {
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (job.template_id <= final_) return false;
        }
        return open_ && open_(job.height);
    }

    std::uint32_t max_extra_nonces() const override { return UINT32_MAX; }

    // An issued job for the node's own share that came as number `arrival` (0: no number): none when it is not held or
    // the share does not count by the arrival rule.
    std::optional<IssuedJob> issued(std::uint32_t template_id, std::uint32_t extra_nonce, std::uint64_t arrival = 0) const {
        std::optional<IssuedJob> j = network_job(template_id, extra_nonce);
        if (j && !share_counts(template_id, j->p_r, arrival)) j.reset();
        return j;
    }
    // An issued job for a Monero block found on it: while its template is kept, withdrawn or not.
    std::optional<IssuedJob> network_job(std::uint32_t template_id, std::uint32_t extra_nonce) const {
        KeptJob k;
        {
            std::lock_guard<std::mutex> lk(mu_);
            const auto it = jobs_.find({template_id, extra_nonce});
            if (it == jobs_.end()) return std::nullopt;
            k = it->second;
        }
        return whole(std::move(k));
    }

    // The publish arms' candidate of an issued job.
    bool candidate(std::uint32_t template_id, std::uint32_t extra_nonce,
                   ::c2pool::v37n::xmr::submit::BlockCandidate& c) const {
        const std::optional<IssuedJob> j = network_job(template_id, extra_nonce);
        if (!j) return false;
        c.template_id = template_id;
        c.height = j->h;
        c.full_blob = j->block_blob;
        c.hashing_blob = j->hashing_blob;
        c.nonce_offset = j->nonce_offset;
        c.reserved_offset = 0;
        c.reserved_size = 0;
        c.prev_id = j->p_r;
        c.expected_reward = j->reward;
        c.major_version = j->hf;
        return true;
    }

    std::uint64_t issued_count() const {
        std::lock_guard<std::mutex> lk(mu_);
        return issued_;
    }
    std::uint64_t make_failed() const {
        std::lock_guard<std::mutex> lk(mu_);
        return make_failed_;
    }
    // The bytes one kept job holds of its own; its id's shared parts are left out.
    std::size_t kept_bytes(std::uint32_t template_id, std::uint32_t extra_nonce) const {
        std::lock_guard<std::mutex> lk(mu_);
        const auto it = jobs_.find({template_id, extra_nonce});
        if (it == jobs_.end()) return 0;
        const KeptJob& k = it->second;
        const PathbJob& j = k.job.job;
        return sizeof(KeptJob) + j.body.branch.capacity() * sizeof(Hash32) + j.carried.capacity() * sizeof(ReceiptBodyV3) +
               j.miner_tx.extra.capacity() + j.miner_tx.outs.capacity() * sizeof(MinerOut) + j.miner_tx.prefix.capacity() +
               k.job.hashing_blob.capacity() + k.job.block_blob.capacity();
    }

private:
    // The held template was made before the node's work mark went up.
    bool outlived_locked() const { return mark_now_ && tpl_ && tpl_->mark != mark_now_(); }
    // What the jobs of one id share, held once: set by its first job.
    struct Parts {
        std::shared_ptr<const std::vector<TemplateTx>> txs;
        std::shared_ptr<const CarriedSet> carried;
        std::shared_ptr<const std::vector<MinerOut>> outs;
    };
    // An issued job as it is kept: `job` with no block blob (whole writes it) and without what one of `parts` holds or
    // `prefix` says is written anew.
    struct KeptJob {
        IssuedJob job;
        Parts parts;
        bool prefix = false;  // the miner tx's prefix is what serialize_miner_tx_prefix writes
        std::size_t holds = 0;  // the submits that wait for their hash on it (hold_job)
    };
    // The job, and without its miner tx's prefix when that is written anew the same.
    static KeptJob kept_of(IssuedJob&& j, const PathbTemplate& t) {
        KeptJob k;
        k.job = std::move(j);
        MinerTx& tx = k.job.job.miner_tx;
        if (!tx.outs.empty() && tx.prefix == serialize_miner_tx_prefix(t.h, tx.outs, tx.extra)) {
            k.prefix = true;
            tx.prefix = std::vector<std::uint8_t>();
        }
        return k;
    }
    // The job's parts that its id's jobs share go to the id; one that differs stays with the job.
    static void share_locked(KeptJob& k, Parts& id, const PathbTemplate& t) {
        PathbJob& j = k.job.job;
        if (!id.txs) id.txs = std::make_shared<const std::vector<TemplateTx>>(t.txs);
        k.parts.txs = id.txs;
        if (!id.carried) id.carried = t.carried;
        if (id.carried && id.carried->bodies == j.carried) {
            k.parts.carried = id.carried;
            j.carried = std::vector<ReceiptBodyV3>();
        }
        if (!id.outs) id.outs = std::make_shared<const std::vector<MinerOut>>(j.miner_tx.outs);
        if (*id.outs == j.miner_tx.outs) {
            k.parts.outs = id.outs;
            j.miner_tx.outs = std::vector<MinerOut>();
        }
        j.body.branch.shrink_to_fit();
        j.miner_tx.extra.shrink_to_fit();
        k.job.hashing_blob.shrink_to_fit();
    }
    // The job as it was issued.
    static IssuedJob whole(KeptJob&& k) {
        IssuedJob out = std::move(k.job);
        PathbJob& j = out.job;
        if (k.parts.carried) j.carried = k.parts.carried->bodies;
        if (k.parts.outs) j.miner_tx.outs = *k.parts.outs;
        if (k.prefix) j.miner_tx.prefix = serialize_miner_tx_prefix(out.h, j.miner_tx.outs, j.miner_tx.extra);
        out.block_blob = job_block_blob(j, out.hashing_blob, out.nonce_offset, *k.parts.txs);
        return out;
    }

    // An id whose jobs' lives are followed: every id with jobs, every id a job is being built for, and the newest id.
    struct Id {
        std::uint64_t h = 0;        // its template's Monero height
        std::size_t passed = 0;     // the newer ids that gave a job or stand at a higher Monero height
        std::uint64_t old_ms = 0;   // when the first of them did
        std::size_t building = 0;   // the builds under way
        bool jobs = false;          // it gave a job
        Parts parts;
    };
    std::uint64_t now_locked() const { return now_ms_ ? now_ms_() : 0; }
    static void pass(Id& k, std::uint64_t now) {
        if (k.passed++ == 0) k.old_ms = now;
    }
    // The next template id for the current template.
    std::uint32_t next_id_locked() {
        ++next_tid_;
        if (next_tid_ == 0) ++next_tid_;
        const std::uint32_t before = tid_;
        tid_ = next_tid_;
        forget_locked(before);
        const std::uint64_t now = now_locked();
        for (auto& [id, k] : ids_)
            if (k.h < tpl_->h) pass(k, now);
        ids_[tid_].h = tpl_->h;
        drop_passed_locked();
        // the oldest id that a share can still come on: a held job can be older than the ids followed
        std::uint32_t oldest = ids_.begin()->first;
        if (!jobs_.empty()) oldest = std::min(oldest, jobs_.begin()->first.first);
        while (!marks_.empty() && marks_.front().upto < oldest) marks_.pop_front();
        return tid_;
    }
    // A job was built for `id`: the id, none when it is not followed any more. Its first job counts for every older id
    // that its height did not count for already.
    Id* gave_job_locked(std::uint32_t id) {
        const auto it = ids_.find(id);
        if (it == ids_.end()) return nullptr;  // its life ended while it was built, or the jobs are gone
        if (!it->second.jobs) {
            it->second.jobs = true;
            const std::uint64_t now = now_locked();
            for (auto k = ids_.begin(); k != it; ++k)
                if (k->second.h >= it->second.h) pass(k->second, now);
            drop_passed_locked();
        }
        const auto left = ids_.find(id);  // a slow build's own life can have ended here
        return left == ids_.end() ? nullptr : &left->second;
    }
    void drop_passed_locked() {
        const std::uint64_t now = now_locked();
        for (auto it = ids_.begin(); it != ids_.end();) {
            if (it->second.passed < kKeptTemplates || now - it->second.old_ms < life_ms_) {
                ++it;
                continue;
            }
            it = drop_locked(it);
        }
        // the bound: the oldest of the ids that only their time keeps
        for (auto it = ids_.begin(); ids_.size() > most_ids_ && it != ids_.end();) {
            if (it->second.passed < kKeptTemplates) {
                ++it;
                continue;
            }
            const std::size_t before = jobs_.size();
            it = drop_locked(it);
            cut_early_ += before - jobs_.size();
        }
    }
    std::map<std::uint32_t, Id>::iterator drop_locked(std::map<std::uint32_t, Id>::iterator it) {
        for (auto j = jobs_.lower_bound({it->first, 0}); j != jobs_.end() && j->first.first == it->first;)
            j = j->second.holds != 0 ? std::next(j) : jobs_.erase(j);
        return ids_.erase(it);
    }
    // A submit lets its job go: the last one takes it, when the job's own time is over.
    void let_go(std::uint32_t template_id, std::uint32_t extra_nonce) {
        std::lock_guard<std::mutex> lk(mu_);
        const auto it = jobs_.find({template_id, extra_nonce});
        if (it == jobs_.end() || it->second.holds == 0) return;  // the launch order was over: the job went
        if (--it->second.holds == 0 && ids_.count(template_id) == 0) jobs_.erase(it);
    }
    // An id that gave no job, builds none and is not the newest can give none any more.
    void forget_locked(std::uint32_t id) {
        const auto it = ids_.find(id);
        if (it != ids_.end() && id != tid_ && !it->second.jobs && it->second.building == 0) ids_.erase(it);
    }
    struct BuildEnd {
        PathbJobSource& s;
        std::uint32_t id;
        ~BuildEnd() {
            std::lock_guard<std::mutex> lk(s.mu_);
            const auto it = s.ids_.find(id);
            if (it == s.ids_.end()) return;
            if (it->second.building != 0) --it->second.building;
            s.forget_locked(id);
        }
    };
    // The withdrawal's number of an id (the first mark at or above it); 0: not withdrawn.
    std::uint64_t withdrawn_at_locked(std::uint32_t template_id) const {
        for (const Mark& m : marks_)
            if (m.upto >= template_id) return m.at;
        return 0;
    }
    static void fill(const IssuedJob& j, ::v37::xmr::stratum::TemplateJob& out) {
        out.blob = j.hashing_blob;
        out.nonce_offset = j.nonce_offset;
        out.template_id = j.template_id;
        out.height = j.h;
        out.lane_target = stratum_target_of(j.d);
        out.mainchain_target = network_target(j.net);
        out.seed_hash = *j.net.seed;  // an issued job holds a seed (get_job issues none without one)
        out.next_seed_hash = j.net.next_seed;
        out.monero_major_version = j.hf;
    }
    static void fill_peek(const PathbTemplate& t, const JobNetwork& net, std::uint32_t tid,
                          ::v37::xmr::stratum::TemplateJob& out) {
        out.blob.clear();
        out.template_id = tid;
        out.height = t.h;
        out.lane_target = stratum_target_of(t.d);
        out.mainchain_target = network_target(net);
        out.seed_hash = *net.seed;  // a peek is answered only with a seed held
        out.next_seed_hash = net.next_seed;
        out.monero_major_version = t.hf;
    }
    // The stratum dialect's u64 network target (0: no network block).
    static std::uint64_t network_target(const JobNetwork& n) noexcept {
        if (!n.known || n.difficulty_hi != 0 || n.difficulty_lo == 0) return 0;
        return UINT64_MAX / n.difficulty_lo;
    }

    // One withdrawal: every id up to `upto` that no earlier mark withdrew, at number `at` of the order.
    struct Mark {
        std::uint32_t upto = 0;
        std::uint64_t at = 0;
    };

    MakeJob make_;
    mutable std::mutex mu_;
    std::optional<PathbTemplate> tpl_;
    std::shared_ptr<const TemplateWork> work_;     // the last template's
    std::function<std::uint64_t()> mark_now_;      // set_work_mark
    JobNetwork net_;
    std::uint32_t tid_ = 0;
    std::uint32_t next_tid_ = 0;
    std::map<std::uint32_t, Id> ids_;    // the ids whose jobs are kept, and the newest
    std::uint64_t life_ms_ = 0;          // set_job_life
    std::size_t most_ids_ = SIZE_MAX;
    std::function<std::uint64_t()> now_ms_;
    std::uint64_t cut_early_ = 0;
    std::uint64_t order_ = 0;            // the arrival rule's counter: submits and withdrawals
    std::deque<Mark> marks_;             // the withdrawals the followed ids can meet, the oldest first
    std::uint32_t final_ = 0;            // every id up to it is withdrawn for good
    LateRule late_;                      // set before the first submit
    OpenRule open_;                      // set before the first submit
    std::map<std::pair<std::uint32_t, std::uint32_t>, KeptJob> jobs_;
    std::map<std::uint32_t, PathbSession> sessions_;
    std::optional<std::pair<std::uint32_t, PathbSession>> own_;  // the CPU miner's slot
    std::uint64_t issued_ = 0;
    std::uint64_t make_failed_ = 0;
};

// The last line of serve_pathb's status block: the templates' work, each figure counted where the thing happens.
//   node-mark, held-mark   PathbJobSource::marks (`-`: none)
//   asked-by-mark          the passes that were to make a template because the held one's mark was not the node's any more
//   keys-by-pass, keys-by-job, keys-longest-ms   KeySets
// None while it is the line given last: it is printed when something in it changed. Nothing decides by it.
struct WorkLineState {
    std::uint64_t asked = 0;  // the serve loop counts them
    std::string last;         // the line given last
};
inline std::optional<std::string> work_line(WorkLineState& st, const PathbJobSource::Marks& marks, const KeySets& keys) {
    const auto mark = [](const std::optional<std::uint64_t>& m) { return m ? std::to_string(*m) : std::string("-"); };
    std::string line = "  template work: node-mark=" + mark(marks.node);
    line += " held-mark=" + mark(marks.held);
    line += " asked-by-mark=" + std::to_string(st.asked);
    line += " keys-by-pass=" + std::to_string(keys.by_pass);
    line += " keys-by-job=" + std::to_string(keys.by_job);
    line += " keys-longest-ms=" + std::to_string(keys.longest_ms);
    if (line == st.last) return std::nullopt;
    st.last = line;
    return line;
}

// The CPU miner's job per template (W-E5b): next() gives the own slot's job of the current template while the miner
// holds no job of it; the caller reports pushed() or refused(); settle() counts a template the miner holds no job
// for once and returns its line (no template: nothing counted).
// The withdraw of the CPU miner's job (the source has no template): the miner stops and hands back its queued hits.
// Each goes to `hit`, the lane gate open or closed: a share counts by the job source's arrival rule, and a Monero block
// goes to the publish arms, whose candidate lookup finds no job once the launch order is over and refuses an abandoned
// or unheld parent.
struct MinerWithdraw {
    std::size_t submitted = 0;   // hits handed to `hit`
    std::size_t network   = 0;   // of which Monero blocks
};
template <class Miner, class HitFn>
MinerWithdraw withdraw_miner_job(Miner& miner, HitFn&& hit) {
    MinerWithdraw w;
    auto hits = miner.clear_job();
    for (const auto& h : hits) {
        if (h.network) ++w.network;
        hit(h);
        ++w.submitted;
    }
    return w;
}

// One CPU-miner hit to the share sink, as the serve loop and the ordered stop hand it on (main's on_hit): a Monero
// block first to the exact gate (submit_network_block), then a share or a block to the own-share hook
// (on_accepted_share, worker "cpu-miner", the node's payout address). `blocks` and `hits` count them.
template <class Hit>
void miner_hit_to_sink(::v37::xmr::stratum::IShareSink& sink, const Hit& h, const std::string& address,
                       std::uint64_t& blocks, std::uint64_t& hits, std::uint64_t arrival = 0) {
    if (h.network) {
        ++blocks;
        sink.submit_network_block(h.template_id, h.nonce, h.extra_nonce);
    }
    if (h.share || h.network) {
        ++hits;
        ::v37::xmr::stratum::AcceptedShare acc;
        acc.template_id = h.template_id;
        acc.extra_nonce = h.extra_nonce;
        acc.nonce = h.nonce;
        acc.pow_hash = h.pow_hash;
        acc.achieved_target = h.achieved_target;
        acc.height = h.height;
        acc.is_network_block = h.network;
        acc.worker = "cpu-miner";
        acc.address = address;
        acc.arrival = arrival;
        sink.on_accepted_share(acc);
    }
}

// The publish arms' candidate lookup: the job source's candidate, published only when `parent_ok` admits its parent
// (the native index: held verified and not abandoned). A refusal is counted and logged with its reason.
class GatedCandidateLookup {
public:
    using Candidate = ::c2pool::v37n::xmr::submit::BlockCandidate;
    using ParentOk  = std::function<bool(const Candidate&, std::string*)>;
    using Log       = std::function<void(const std::string&)>;

    GatedCandidateLookup(const PathbJobSource& jobs, ParentOk ok, Log log)
        : jobs_(&jobs), ok_(std::move(ok)), log_(std::move(log)),
          refused_(std::make_shared<std::atomic<std::uint64_t>>(0)) {}

    bool operator()(std::uint32_t template_id, std::uint32_t extra_nonce, Candidate& c) const {
        if (!jobs_->candidate(template_id, extra_nonce, c)) return false;
        std::string why;
        if (!ok_(c, &why)) {
            refused_->fetch_add(1);
            if (log_) log_("NOT PUBLISHED: template " + std::to_string(template_id) + " h=" + std::to_string(c.height) +
                           ": " + why);
            return false;
        }
        return true;
    }
    std::uint64_t refused() const { return refused_->load(); }

private:
    const PathbJobSource*                         jobs_;
    ParentOk                                      ok_;
    Log                                           log_;
    std::shared_ptr<std::atomic<std::uint64_t>>   refused_;
};

class MinerSlot {
public:
    explicit MinerSlot(std::uint32_t extra_nonce) : en_(extra_nonce) {}

    std::optional<::v37::xmr::stratum::TemplateJob> next(PathbJobSource& jobs) {
        cur_ = jobs.template_id();
        if (cur_ == 0 || cur_ == job_tid_) return std::nullopt;
        ::v37::xmr::stratum::TemplateJob tj;
        if (!jobs.get_job(en_, tj)) {
            no_seed_ = !jobs.has_template_seed();
            why_ = no_seed_            ? "no job (no RandomX seed for the template's Monero parent)"
                   : jobs.mark_moved() ? "no job (what the template rests on changed: a new one is due)"
                                       : "no job (make_job failed)";
            return std::nullopt;
        }
        if (tj.blob.empty()) {
            no_seed_ = false;
            why_ = "no blob (the slot has no session)";
            return std::nullopt;
        }
        return tj;
    }
    void pushed(std::uint32_t template_id) { job_tid_ = template_id; }
    // True once when the source has no template while the miner holds a job (a
    // withdrawn template: no job is current): the caller withdraws the miner's job.
    // The next template is pushed as a new job.
    bool withdraw_due(const PathbJobSource& jobs) {
        if (job_tid_ == 0 || jobs.template_id() != 0) return false;
        job_tid_ = 0;
        ++withdrawn_;
        return true;
    }
    std::uint64_t withdrawn() const noexcept { return withdrawn_; }
    void refused(const std::string& why) {
        no_seed_ = false;
        why_ = "refused: " + why;
    }
    // Once per template id the miner got no job of. A template whose Monero parent's seed is not held yet: a wait line
    // (the seed can still come under the same id), not counted as a skip. Any other reason: a skip line, counted.
    std::optional<std::string> settle() {
        if (cur_ == 0 || cur_ == job_tid_ || cur_ == skipped_tid_) return std::nullopt;
        skipped_tid_ = cur_;
        if (no_seed_)
            return "template " + std::to_string(cur_) + ": waiting for the RandomX seed of the template's Monero parent (" +
                   (job_tid_ != 0 ? "the miner stays on template " + std::to_string(job_tid_)
                                  : std::string("the miner holds no job")) +
                   ")";
        ++skipped_;
        return "template " + std::to_string(cur_) + " skipped (miner job of template " + std::to_string(job_tid_) +
               "): " + why_;
    }
    std::uint32_t job_template() const noexcept { return job_tid_; }
    std::uint64_t skipped() const noexcept { return skipped_; }
    std::uint32_t extra_nonce() const noexcept { return en_; }

private:
    std::uint32_t en_ = 0;
    std::uint32_t cur_ = 0;
    std::uint32_t job_tid_ = 0;
    std::uint32_t skipped_tid_ = 0;
    std::uint64_t skipped_ = 0;
    std::uint64_t withdrawn_ = 0;
    std::string why_;
    bool no_seed_ = false;  // why_ is the no-seed reason: settle reports a seed wait, not a skip
};

}  // namespace c2pool::xmr::pathb
