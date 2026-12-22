// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/c2pool/v37/xmr/pathb/pathb_template_network.hpp
// The network values of a Path B template's jobs, the counts of their seed and
// the template line, as functions the serve loop and the KATs both call:
//   template_network         the writer's decision for a template with status
//                            Ok: the source's values when the source's parent
//                            is the template's Monero parent; else the seed of
//                            that parent's branch (seed_of), or no seed: the
//                            template is set and no job is built from it
//   template_network_reason  the status reason of that decision
//   TemplateSeedCounts       templates set with no seed; templates set on a
//                            branch's seed (stepped at a set)
//   template_seeds_line      the status block's line of the two counts
//   template_change_line     the template line: once per change of the status
//                            or its reason
//   template_late_seed       for a template already held with no seed: its
//                            parent's seed, when seed_of answers, given to it
//                            (the branch-seed count and the reason with it)
//
// Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "c2pool/v37/xmr/pathb/pathb_job_source.hpp"
#include "impl/xmr/node/xmr_node_types.hpp"   // MinerData

namespace c2pool::xmr::pathb {

// The status reasons (the text after the status word).
inline constexpr const char* kTemplateNoSeedReason =
        "no job: the RandomX seed of the template's Monero parent is not held";
inline constexpr const char* kTemplateBranchSeedReason =
        "jobs use the seed of the Monero parent's branch, not this node's main-chain seed";

// The writer's decision: the jobs' network values and two facts (the counts and the status reason read them).
struct TemplateNetwork {
    JobNetwork net;
    bool no_seed = false;      // the parent's seed is not held: the template is set and no job is built from it
    bool branch_seed = false;  // the seed is seed_of's and not the index's by-height value for the template's height
};

// For a template with status Ok. source: the source's snapshot (none: the else-branch). seed_of(p_r): the seed of
// p_r's branch as the admission reads it. main_seed_at(h): the index's seed for height h (the by-height read): it
// sets the branch-seed fact only and is never written into a job.
template <class SeedOf, class MainSeedAt>
TemplateNetwork template_network(const PathbTemplate& t, const ::c2pool::xmr::node::MinerData* source,
                                 SeedOf&& seed_of, MainSeedAt&& main_seed_at) {
    TemplateNetwork r;
    if (source != nullptr && source->prev_id == t.p_r && source->height == t.h) {
        r.net.known = true;
        r.net.difficulty_lo = source->difficulty.lo;
        r.net.difficulty_hi = source->difficulty.hi;
        r.net.seed = source->seed_hash;
        r.net.next_seed = source->next_seed_hash;
        return r;
    }
    // The else-branch: the seed of the parent's branch. The walk behind seed_of reads named values; none is written
    // here:
    //   1,441 rows (derived: (720 + 1) + 720, kept_rows_cap at the code's defaults; main passes kept_rows_cap of the
    //     operator's alt_max_blocks when it is set): the most rows one seed walk reads below a template's Monero
    //     parent; it bounds the work of one seed_of miss, and with it which parents can have a seed at all.
    //   720 (policy: k_alt, kAltDepth and the index's max_reorg_depth): the depth below its tip to which this node
    //     keeps and follows alternative Monero blocks; it bounds which side-branch parents have rows for a seed walk.
    //     Node-local.
    //   2,048 (policy: the index's row_retention): the least main rows the index keeps; it bounds how far down a seed walk
    //     reads a main row before it reads the seed table (not the epoch length 2,048, a different number of the
    //     same value).
    const std::optional<Hash32> s = seed_of(t.p_r);
    if (!s) {
        r.no_seed = true;
        return r;
    }
    r.net.seed = *s;
    // Two reads, two holds of the index: a rows event between them can set the branch-seed fact for values read in
    // two states. It steps a count only; the job's seed is seed_of's.
    const std::optional<Hash32> m = main_seed_at(t.h);
    r.branch_seed = !m || *m != *s;
    return r;
}

inline std::string template_network_reason(const TemplateNetwork& r) {
    if (r.no_seed) return kTemplateNoSeedReason;
    if (r.branch_seed) return kTemplateBranchSeedReason;
    return std::string();
}

// The two counts, stepped at a template's set (a re-issue is the same template and is not counted).
struct TemplateSeedCounts {
    std::uint64_t no_seed = 0;      // templates set with no seed
    std::uint64_t branch_seed = 0;  // templates set on a branch's seed
    void on_set(const TemplateNetwork& r) {
        if (r.no_seed) ++no_seed;
        if (r.branch_seed) ++branch_seed;
    }
};

// The status block's counts line; none while both counts are 0.
inline std::optional<std::string> template_seeds_line(const TemplateSeedCounts& c) {
    if (c.no_seed == 0 && c.branch_seed == 0) return std::nullopt;
    return "  template seeds: no-seed=" + std::to_string(c.no_seed) + " branch-seed=" + std::to_string(c.branch_seed);
}

// A template already held with no seed (no job is built from it): the else-branch's rule for it. An answer of
// seed_of is given to the held template under its own id; no answer changes nothing; the by-height value is compared
// for the branch-seed count and never given. At a give the branch-seed count steps when the seed is not the by-height
// value, and the no-seed reason (status Ok) is cleared, or becomes the branch-seed reason. True: a seed given.
template <class SeedOf, class MainSeedAt>
bool template_late_seed(PathbJobSource& jobs, const PathbTemplate& held, SeedOf&& seed_of, MainSeedAt&& main_seed_at,
                        TemplateSeedCounts& counts, TemplateStatus status, std::string& reason) {
    if (!jobs.has_template() || jobs.has_template_seed()) return false;
    const std::optional<Hash32> s = seed_of(held.p_r);
    if (!s) return false;
    const std::optional<Hash32> m = main_seed_at(held.h);
    if (!jobs.give_seed(*s)) return false;
    const bool branch = !m || *m != *s;
    if (branch) ++counts.branch_seed;
    if (status == TemplateStatus::Ok && reason == kTemplateNoSeedReason)
        reason = branch ? kTemplateBranchSeedReason : "";
    return true;
}

// The status and reason the template line last changed to.
struct TemplateLineState {
    TemplateStatus status = TemplateStatus::Ok;
    std::string reason;
};

// The template line, once per change of (status, reason), never once per pass: a status other than Ok gives
// "template: none -- <status>[: <reason>]"; Ok with a reason gives "template: built -- <reason>"; Ok with no reason
// gives no line. status_name: the caller's word for the status.
inline std::optional<std::string> template_change_line(TemplateLineState& last, TemplateStatus status,
                                                       const std::string& reason, const char* status_name) {
    if (status == last.status && reason == last.reason) return std::nullopt;
    last.status = status;
    last.reason = reason;
    if (status != TemplateStatus::Ok)
        return std::string("template: none -- ") + status_name + (reason.empty() ? "" : ": ") + reason;
    if (!reason.empty()) return "template: built -- " + reason;
    return std::nullopt;
}

}  // namespace c2pool::xmr::pathb
