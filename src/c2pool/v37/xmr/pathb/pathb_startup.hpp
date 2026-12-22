// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/c2pool/v37/xmr/pathb/pathb_startup.hpp
// Path B start-up refusals, in this order (E1):
//   1  the configured sum: node-owner fee + give-author <= 10000 bp
//   2  --journal-depth below J_0 = 1,152
//   3  merge_configured_deployments (--pathb-deployments; test networks)
//   4  deployment_table_valid (its first check is K30's W_R <= 4, on every
//      network, regtest included)
//   5  lane_rules_valid
//   6  check_relay_buffers
//   7  the pool identity: the headline, the raw form on mainnet, a raw form
//      without its height
//   8  the block hash at H on the node's own chain (genesis_chain_refusal); a
//      starting block on that chain that is not deep enough yet is no refusal:
//      the start waits for it (start_when_deep: the checks again until they
//      pass or refuse, or the caller stops)
// then the store (load_store_for_start over the caller's pathb_load; an empty
// store starts from position 0; a store that carries less than the
// --journal-depth asked is loaded once more at the largest depth it carries;
// any other load failure takes the joiner path), and the lines the start and
// the status block print about it.
// The Path B policy flags not named by their own modules.
//
// Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <algorithm>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "impl/xmr/pathb/pathb_caps.hpp"
#include "impl/xmr/pathb/pathb_joiner.hpp"
#include "impl/xmr/pathb/pathb_pool_identity.hpp"
#include "impl/xmr/pathb/pathb_ratchet_activation.hpp"
#include "impl/xmr/pathb/pathb_store.hpp"

#include "c2pool/v37/xmr/pathb/pathb_launch.hpp"

namespace c2pool::xmr::pathb {

// P-51 (policy; Appendix P P-51 as corrected): the serving retention of a
// join, from join_serve_floors; none below the node's own horizon.
inline constexpr std::string_view kBodyKeepFlag = "--pathb-body-keep";
inline constexpr std::string_view kHeaderKeepFlag = "--pathb-header-keep";
inline constexpr std::string_view kSideKeepFlag = "--pathb-side-keep";
// Kind-2 descriptors (test networks only).
inline constexpr std::string_view kDeploymentsFlag = "--pathb-deployments";
// The regtest rig's K30 set (ruling 36 DC-9, E-43): L, GRACE, TIMEOUT (regtest only; a test-network rig input).
inline constexpr std::string_view kRegtestK30Flag = "--pathb-regtest-k30";

// The epoch-0 lane rules of a regtest rig: the network's list with K30 L, GRACE and TIMEOUT from the rig; its G is
// genesis_digest_for of it (the default set gives the golden regtest G). nullopt: not regtest.
inline std::optional<PathbLaneRules> regtest_k30_rules(LaneNet n, const RatchetParams& k30) {
    if (n != LaneNet::Regtest) return std::nullopt;
    PathbLaneRules r = epoch0_lane_rules(n);
    r.vote_window = k30.window;
    r.grace = k30.grace;
    r.timeout = k30.timeout;
    return r;
}

enum class StartupStep : std::uint8_t {
    Ok = 0,
    FeeSum = 1,
    JournalDepth = 2,
    Deployments = 3,
    DeploymentTable = 4,
    LaneRules = 5,
    RelayBuffers = 6,
    Identity = 7,
    GenesisChain = 8,
};

struct StartupInputs {
    LaneNet net = LaneNet::Regtest;
    std::uint32_t chain_id = 0;
    std::uint32_t owner_fee_bp = 0;    // --node-owner-fee-pct
    std::uint32_t give_author_bp = 0;  // --give-author-pct
    std::uint64_t journal_depth = 0;   // --journal-depth (P-01)
    LaneParams p = kRuledLaneParams;
    RatchetParams rp = kRuledRatchetParams;
    EpochTable T;                         // the compiled table
    std::vector<Deployment> deployments;  // --pathb-deployments FILE (empty: none)
    std::uint8_t hf = 16;                 // the follower view's hf and Z_lt
    std::uint64_t z_lt_view = 0;
    RelayBuffers buffers{};                         // P-10, P-11 as configured
    std::optional<std::string> genesis_from;        // --pool-genesis-from
    RawStartInputs raw;                             // --pool-genesis / --pool-genesis-height
    std::function<std::optional<Hash32>(std::uint64_t)> hash_at;  // the follower's block id at a height
    std::uint64_t monero_tip = 0;
};

struct StartupResult {
    StartupStep refused = StartupStep::Ok;
    std::string why;
    EpochTable T;           // the merged table
    PoolIdentity identity;  // when ok, and while the start waits
    bool raw_warning = false;  // print kRawGenesisWarning (testnet / stagenet raw form)
    std::uint64_t wait_blocks = 0;  // not refused, and the starting block needs this many more Monero blocks above it

    bool waits() const noexcept { return refused == StartupStep::Ok && wait_blocks != 0; }
    bool ok() const noexcept { return refused == StartupStep::Ok && wait_blocks == 0; }
};

// Step 1 alone (the daemon runs it first, before anything starts): the configured sum.
inline std::optional<std::string> fee_sum_refusal(std::uint32_t owner_fee_bp, std::uint32_t give_author_bp) {
    const std::uint64_t fee_sum = std::uint64_t{owner_fee_bp} + give_author_bp;
    if (fee_sum <= 10000u) return std::nullopt;
    return "--node-owner-fee-pct + --give-author-pct = " + std::to_string(fee_sum) + " bp, above 10000 bp";
}

inline StartupResult startup_checks(const StartupInputs& in) {
    StartupResult out;
    const auto refuse = [&](StartupStep s, std::string why) {
        out.refused = s;
        out.why = std::move(why);
        return out;
    };
    // 1
    if (const std::optional<std::string> r = fee_sum_refusal(in.owner_fee_bp, in.give_author_bp))
        return refuse(StartupStep::FeeSum, *r);
    // 2
    if (const std::optional<std::string> r = journal_depth_refusal(in.p, in.journal_depth))
        return refuse(StartupStep::JournalDepth, *r);
    // 3, 4, 5
    out.T = in.T;
    if (const StartupCheck c = merge_configured_deployments(in.net, out.T, in.deployments); !c.ok)
        return refuse(StartupStep::Deployments, c.why);
    if (const StartupCheck c = deployment_table_valid(in.rp, in.net, out.T); !c.ok)
        return refuse(StartupStep::DeploymentTable, c.why);
    if (const StartupCheck c = lane_rules_valid(in.net, out.T); !c.ok) return refuse(StartupStep::LaneRules, c.why);
    // 6
    switch (check_relay_buffers(in.hf, in.z_lt_view, in.p.r_max, in.buffers)) {
        case BufferCheck::Ok: break;
        case BufferCheck::ReceiptBelowMinimum: return refuse(StartupStep::RelayBuffers, "the receipt buffer is below the default");
        case BufferCheck::FrameBelowMinimum: return refuse(StartupStep::RelayBuffers, "the frame buffer is below the default");
        case BufferCheck::ViewOutOfDomain: return refuse(StartupStep::RelayBuffers, "the view's hf or Z_lt is out of the buffers' domain");
    }
    // 7: one form only (one identity input; two forms are ambiguous)
    if (in.genesis_from && (in.raw.pool_genesis || in.raw.pool_genesis_height))
        return refuse(StartupStep::Identity, "genesis: --pool-genesis-from with a raw genesis flag");
    if (in.genesis_from) {
        GenesisSpec g;
        if (std::string r = parse_genesis_from(*in.genesis_from, g); !r.empty())
            return refuse(StartupStep::Identity, r);  // the headline grammar first (parse_genesis_from runs it)
        // 8
        const std::optional<Hash32> at = in.hash_at ? in.hash_at(g.height) : std::nullopt;
        // the block itself first: one this chain does not hold at H refuses whatever its depth; then its depth
        if (std::string r = genesis_chain_refusal(g, at, in.monero_tip, 0); !r.empty())
            return refuse(StartupStep::GenesisChain, r);
        const std::uint64_t depth = starting_block_depth(in.monero_tip, g.height);
        if (depth < kGenesisMinDepth) out.wait_blocks = kGenesisMinDepth - depth;
        out.identity = identity_derived(in.net, in.chain_id, g);
        return out;
    }
    const RawIdentity ri = raw_identity_from(in.net, in.chain_id, in.raw);
    if (!ri.refusal.empty()) return refuse(StartupStep::Identity, ri.refusal);
    out.identity = ri.identity;
    out.raw_warning = in.net == LaneNet::Testnet || in.net == LaneNet::Stagenet;
    return out;
}

// The line of a start that waits for its starting block's depth.
inline std::string start_wait_line(const StartupResult& r) {
    return "start: waiting for the starting block: H=" + std::to_string(r.identity.height) + " is " +
           std::to_string(kGenesisMinDepth - r.wait_blocks) + " blocks deep, the node starts at " +
           std::to_string(kGenesisMinDepth) + " (" + std::to_string(r.wait_blocks) +
           " Monero blocks to go; no store, no relay and no miners' port before that)";
}

// The line of a start that waits for its Monero tip's weights: no check can run without them.
inline std::string start_weights_line() {
    return "start: waiting for the weights of the newest Monero block (no store, no relay and no miners' port before that)";
}

struct StartOutcome {
    bool stopped = false;  // the caller stopped while the start waited
    StartupResult result;  // the last checks
};

// The checks of a start, again while its starting block is not deep enough: `check` runs them at the Monero tip of the
// moment (none: the tip's weights are not recorded yet), `line` is called at each check that waits (first: the wait's
// first) and, with no result, at each moment without the weights, `pause` between two checks (false: the caller stops).
// Ends when the checks pass, when they refuse (the starting block left the chain), or at the caller's stop.
inline StartOutcome start_when_deep(const std::function<std::optional<StartupResult>()>& check,
                                    const std::function<bool()>& pause,
                                    const std::function<void(const StartupResult*, bool first)>& line) {
    StartOutcome out;
    for (bool first = true;;) {
        if (std::optional<StartupResult> r = check()) {
            out.result = std::move(*r);
            if (!out.result.waits()) return out;
            line(&out.result, first);
            first = false;
        } else {
            line(nullptr, false);
        }
        if (!pause()) {
            out.stopped = true;
            return out;
        }
    }
}

// ---------------------------------------------------------------------------
// The store at the start
// ---------------------------------------------------------------------------
enum class StoreStart : std::uint8_t {
    Run,        // the store loaded, or it is empty (position 0)
    LoadAgain,  // the store carries less than the depth asked: one more load, at the depth it carries
    NoDepth,    // its tree root lies too high for every lawful depth: the joiner path
    Failed,     // any other fault: the joiner path
};
struct StoreStartChoice {
    StoreStart what = StoreStart::Failed;
    std::uint64_t depth = 0;  // LoadAgain: the depth of that load; else the depth asked

    friend bool operator==(const StoreStartChoice&, const StoreStartChoice&) = default;
};

// What a start does with a load at the depth `asked`: its fault, its check and the largest depth it names (LoadResult),
// `j0` the floor of --journal-depth.
inline StoreStartChoice choose_store_start(StoreFault fault, std::uint8_t check, const std::optional<std::uint64_t>& depth_max,
                                           std::uint64_t j0, std::uint64_t asked) noexcept {
    if (fault == StoreFault::None || fault == StoreFault::NoHead) return {StoreStart::Run, asked};
    if (fault != StoreFault::Phase1 || check != kPhase1Root) return {StoreStart::Failed, asked};
    if (!depth_max || *depth_max < j0) return {StoreStart::NoDepth, asked};
    if (*depth_max >= asked) return {StoreStart::Failed, asked};  // not below the depth that just failed
    return {StoreStart::LoadAgain, *depth_max};
}

struct StoreForStart {
    LoadResult lr;                        // the last load; the first one where the second found no head
    StoreStart what = StoreStart::Failed; // Run, NoDepth or Failed
    std::uint64_t depth = 0;              // the journal depth the node runs with: the one that loaded, else the one asked
};

// The loads of a start: `load` (the caller's pathb_load at a journal depth, each time on the same open store) at the
// depth asked and, for LoadAgain, once more at the depth the store carries. A second load that fails is Failed. One
// that finds no head is Failed with the first load's fault: the first load read a head, so this is not the empty store a
// caller takes NoHead for.
inline StoreForStart load_store_for_start(const std::function<LoadResult(std::uint64_t)>& load, std::uint64_t j0,
                                          std::uint64_t asked) {
    LoadResult first = load(asked);
    const StoreStartChoice c = choose_store_start(first.fault, first.check, first.depth_max, j0, asked);
    if (c.what != StoreStart::LoadAgain) return StoreForStart{std::move(first), c.what, asked};
    LoadResult second = load(c.depth);
    if (second.fault == StoreFault::NoHead) return StoreForStart{std::move(first), StoreStart::Failed, asked};
    const bool loaded = second.fault == StoreFault::None;
    return StoreForStart{std::move(second), loaded ? StoreStart::Run : StoreStart::Failed, loaded ? c.depth : asked};
}

// The two depths of the node's configuration after its start (Config: PathbNodeConfig): journal_depth, the one the node
// runs with, is the start's; prune_for_depth, the one its prune keeps for, is the one asked. With no lawful depth and
// after a failed load both are the one asked (StoreForStart::depth).
template <class Config>
inline void configure_depths(Config& c, const StoreForStart& st, std::uint64_t asked) {
    c.journal_depth = st.depth;
    c.prune_for_depth = asked;
}

// ---- the lines ----
// --help.
inline std::string journal_depth_help() {
    return "  --journal-depth <n>          positions rewound by the journal (default and floor 1152; raise only; a store\n"
           "                               cut for less needs one later restart for a raise, the start line says when)\n";
}

// The start, a store loaded at a depth below the one asked (depth < asked); `j0`: the floor of --journal-depth.
// While the tree root stands the store carries one position more with each one its best position rises, and a root the
// prune moves leaves what the depth asked needs (PathbNodeConfig::prune_for_depth): from asked - depth positions above
// this start's best one on, the next start at or above that position runs at the depth asked.
inline std::string store_carries_line(const std::string& dir, std::uint64_t depth, std::uint64_t asked, std::uint64_t j0) {
    const auto s = [](std::uint64_t v) { return std::to_string(v); };
    return "store: " + dir + " carries --journal-depth up to " + s(depth) + "; " + s(asked) + " was asked. Running at " +
           s(depth) + ". Once the best position is " + s(asked - depth) + " higher than now, one restart runs at " + s(asked) +
           ". Before going back to an older version, stop the node, copy " + dir + ", and set --journal-depth to " + s(j0) +
           ".";
}

// The start after a load failure (StoreStart::NoDepth or Failed), two lines: why, and what the node does now (an
// adoption clears the store it is written into).
inline std::string store_failed_lines(const std::string& dir, const StoreForStart& st, std::uint64_t j0) {
    std::string s = "store: " + dir;
    if (st.what == StoreStart::NoDepth)
        s += " load failed: cut too high for any --journal-depth from " + std::to_string(j0) + " up (root " +
             std::to_string(st.lr.at) + "): another version or a deep fall of the chain.";
    else if (st.lr.fault == StoreFault::Poisoned)
        s += ": a write into it failed in an earlier run.";
    else
        s += " load failed (fault " + std::to_string(static_cast<unsigned>(st.lr.fault)) + " at " + std::to_string(st.lr.at) +
             ", check " + std::to_string(static_cast<unsigned>(st.lr.check)) + "): damaged, or written by another version.";
    return s + "\nThe node waits for a Path B peer and gives out no work until it has joined. Joining replaces this store: to "
               "keep it, stop the node and copy " + dir + " before it joins.";
}

// The status block: the positions the node can rewind now (its best position less `base`, the lowest fork its own switch
// rewinds to: PathbNode::rewind_base), while they are fewer than the depth asked, for whatever reason; none otherwise.
inline std::optional<std::string> journal_depth_line(std::uint64_t tip, std::uint64_t base, std::uint64_t asked) {
    const std::uint64_t has = tip > base ? tip - base : 0;
    if (has >= asked) return std::nullopt;
    return "  journal depth " + std::to_string(has) + " of " + std::to_string(asked);
}

}  // namespace c2pool::xmr::pathb
