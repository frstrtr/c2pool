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
//                            that parent's branch (seed_of), the template's time
//                            not below the median that came with it, or no seed:
//                            the template is set and no job is built from it
//   template_network_reason  the status reason of that decision
//   template_rows_reason     the status reason of a template deferred because
//                            this node does not hold the Monero rows under the
//                            pool's newest share, and what its owner can do
//   TemplateSeedCounts       templates set with no seed; templates set on a
//                            branch's seed (stepped at a set)
//   template_seeds_line      the status block's line of the two counts
//   template_change_line     the template line: once per change of the status
//                            or its reason
//   template_late_seed       for a template already held with no seed: its
//                            parent's seed, when seed_of answers, given to it,
//                            with the median that came with it for its time
//                            (the branch-seed count and the reason with it)
//
// Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <algorithm>
#include <bit>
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
// p_r's branch as the admission reads it, and the median read with it: asked again here, after the builder, that can have
// had no answer yet, so the template's time is raised to that median where it is below it (time_with_seed).
// main_seed_at(h): the index's seed for height h (the by-height read): it sets the branch-seed fact only and is never
// written into a job.
template <class SeedOf, class MainSeedAt>
TemplateNetwork template_network(PathbTemplate& t, const ::c2pool::xmr::node::MinerData* source,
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
    const std::optional<SeedAnswer> s = seed_of(t.p_r);
    if (!s) {
        r.no_seed = true;
        return r;
    }
    r.net.seed = s->id;
    time_with_seed(t, *s);
    // Two reads, two holds of the index: a rows event between them can set the branch-seed fact for values read in
    // two states. It steps a count only; the job's seed is seed_of's.
    const std::optional<Hash32> m = main_seed_at(t.h);
    r.branch_seed = !m || *m != s->id;
    return r;
}

inline std::string template_network_reason(const TemplateNetwork& r) {
    if (r.no_seed) return kTemplateNoSeedReason;
    if (r.branch_seed) return kTemplateBranchSeedReason;
    return std::string();
}

// The Monero side of a node as template_rows_reason reads it.
struct RowsHeld {
    std::uint64_t share_on = 0;  // the height of the Monero block the newest share held here was made on
    std::uint64_t oldest = 0;    // of the oldest main-chain row held
    std::uint64_t anchor = 0;    // of the block this node's walk begins at when it starts without its chain snapshot
    std::string snapshot;        // the chain snapshot's file (empty: the node keeps none)
    std::optional<std::uint64_t> tip{};  // the height of this node's own Monero tip
};

// The lines about the pool's shares of the time before a node's own first one, which only its disk and its peers' disks
// have. The first is said at every start of a program that keeps them, whatever its store holds (`apart`: rows on the disk
// that this chain does not prove); the others by a node that asks for them, or serves them.
inline std::string old_shares_line(const BinStore& s, std::uint64_t apart) {
    return "old shares: at this start: those of " + std::to_string(s.first_leaf()) + " Monero block(s) are older than this "
           "node's first one: " + std::to_string(s.below_count()) + " read from its disk, " + std::to_string(apart) +
           " there without a proof, " + std::to_string(s.first_leaf() - s.below_count()) + " to ask for when a window reads them";
}
// Where a template is deferred for them, the status word is this one: not the one for a missing Monero block.
inline constexpr const char* kTemplateOldSharesWord = "waiting for old shares of the pool";
inline bool waits_for_old_shares(const PathbTemplate& t) {
    return t.status == TemplateStatus::Defer && t.window.defer == WindowDefer::MissingBucket && t.fetch != Hash32{};
}

// Why a synced node defers the template on the newest share it holds: Monero rows that share's window or the next share's
// own parent needs are not here, or their weights are not. Two of these end by themselves, and the owner has nothing to do:
// a block of a Monero branch that this node's own chain does not go through is not held (the node asks its peers for it),
// or it is held, and has no weights here while that chain is lower than the block: the next share's parent is that very
// block then, and only this node's own Monero view records weights. The others stay for ever. A pool node keeps its rows
// for as long as the pool stands; they can be gone when the chain snapshot was used for another pool or by a follow-only
// node, when the snapshot on the disk is newer than the row weights beside it, or when the node walked from an anchor that
// is too new. Empty: the template is not deferred, or for another reason.
// Or no row is missing, but shares of the pool that the next share's window reads: a node that joined later, and whose
// store does not have them (template_bins). It asks its peers; the text changes with every doubling of what came, not with
// every bin, for each change of it is a line of the log.
inline std::string template_rows_reason(const PathbTemplate& t, const RowsHeld& r) {
    if (t.status != TemplateStatus::Defer) return std::string();
    const WindowDefer w = t.window.defer;
    if (waits_for_old_shares(t)) {
        std::string l = "the pay window of the next share reads the pool's shares of Monero block " + std::to_string(t.bins_first) +
                        " and of older ones, and this node does not hold them: it asks every peer it is linked to for them";
        if (t.bins_got > 0) l += " (those of " + std::to_string(std::bit_floor(t.bins_got)) + " blocks or more came so far)";
        return l + ". Its miners get work when the last ones are here; only a node that holds the pool's older shares can "
                   "give them";
    }
    // make_template looks the next share's own parent up before the window, and that parent's weights after it: its block
    // can be one this node does not hold (named) or its row gone, and it can stand without weights while the window is whole
    const bool before = w == WindowDefer::None && !t.window.ok();
    const bool parent_asked = before && t.fetch != Hash32{};
    const bool parent_gone = before && !parent_asked && r.oldest > r.share_on + kFreshMax;
    const bool weights_gone = w == WindowDefer::MissingWeights || t.window.ok();
    if (!parent_asked && !parent_gone && !weights_gone && w != WindowDefer::MissingBlock) return std::string();
    const auto s = [](std::uint64_t v) { return std::to_string(v); };
    const std::uint64_t need = r.share_on > kRowsWindowDelta ? r.share_on - kRowsWindowDelta : 0;
    std::string l = "the newest share this node holds is on Monero block " + s(r.share_on);
    const auto below = [&r](std::uint64_t height) { return r.tip && *r.tip < height; };  // its own Monero chain is lower
    if (parent_asked || (w == WindowDefer::MissingBlock && r.oldest <= need)) {
        l += "; that block or one under it is not on this node's Monero chain, and this node does not hold it: it asks its "
             "peers for that block";
        if (below(r.share_on))
            return l + ". There is nothing to do: it goes on when it holds the block and its own Monero chain, lower now, is "
                       "as high as that block";
        return l + " and goes on when it holds it; a pool node that holds it goes on now";
    }
    // the weights are those of the next share's parent, or of the block that lies 60 under the newest share's
    const std::uint64_t under = std::min(r.share_on, CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW);
    if (weights_gone && below(t.window.ok() ? r.share_on : r.share_on - under))
        return l + "; this node holds that block, and its own Monero chain is lower. There is nothing to do: it goes on when "
                   "that chain is as high as the block";
    if (weights_gone)
        l += ", and this node does not have the weights recorded with the Monero rows the next share needs";
    else
        l += ", the next one needs the rows from " + s(need) + " up, and this node has them from " + s(r.oldest) + " up";
    // a walk brings back every row from its first block up, with its weights; the window's weights lie 60 blocks under the
    // share's parent, and below an anchor its bundle has the rest
    if (r.anchor + CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW > r.share_on)
        // its own store keeps it from joining anew: it asks its peers only for what follows its newest share, and that
        // stays deferred here for as long as a peer still has that share
        return l + ". Its Monero walk begins at block " + s(r.anchor) + ", too late for that share: stop it and start it "
                   "again with the anchor of the release before this one and that anchor's output-set file (--native-anchor, "
                   "--native-output-set), here and on every other node that says the same. Left as it is it gives no work for "
                   "thousands of the pool's shares";
    l += r.snapshot.empty() ? std::string(". Stop it and start it again")
                            : ". Stop it, move the chain snapshot " + r.snapshot + " aside and start it again";
    return l + ": it walks from block " + s(r.anchor) + ", gives no work meanwhile, and keeps what the pool needs";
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
// seed_of is given to the held template under its own id, the median in it for the template's time (give_seed); no answer
// changes nothing; the by-height value is compared for the branch-seed count and never given. At a give the branch-seed
// count steps when the seed is not the by-height value, and the no-seed reason (status Ok) is cleared, or becomes the
// branch-seed reason. True: a seed given.
template <class SeedOf, class MainSeedAt>
bool template_late_seed(PathbJobSource& jobs, const PathbTemplate& held, SeedOf&& seed_of, MainSeedAt&& main_seed_at,
                        TemplateSeedCounts& counts, TemplateStatus status, std::string& reason) {
    if (!jobs.has_template() || jobs.has_template_seed()) return false;
    const std::optional<SeedAnswer> s = seed_of(held.p_r);
    if (!s) return false;
    const std::optional<Hash32> m = main_seed_at(held.h);
    if (!jobs.give_seed(*s)) return false;
    const bool branch = !m || *m != s->id;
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
