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
//   8  the starting block at H, by the first of these that can speak:
//        the node's own store of this pool, wherever it has a head, began at
//          this height (store_height_refusal);
//        the node's Monero rows hold H: its row is the block named
//          (genesis_chain_refusal), and deep enough;
//        the rows do not hold H and the own store has a chain: that chain
//          began on this block. The node read the block's row then, or its
//          Monero peers confirmed the block. A store begun with a raw identity
//          was never held against a block hash: its pool id and its height are
//          all it vouches for;
//        H is above the rows: the start waits for the node's own walk;
//        H is below the rows: a derived identity names the block, so Monero
//          peers are asked for it by its id; a raw one names none: refused.
//      A starting block that is not deep enough yet, or not reached yet, is no
//      refusal: the start waits for it (start_when_ready: the checks again
//      until they pass or refuse, or the caller stops). A start that waits for
//      its walk asks the peers too, so that a wrong height or hash shows at
//      once and not at the walk's end.
// All of it is a node's own start: no frame, file format, digest or verdict
// reads any of it.
// then the store (load_store_for_start over the caller's pathb_load; an empty
// store starts from position 0; a store that carries less than the
// --journal-depth asked is loaded once more at the largest depth it carries;
// any other load failure takes the joiner path), and the lines the start and
// the status block print about it.
// The Monero rows of a pool: how far down the native node keeps them. The
// first floor from the identity as typed, before that node reads its snapshot
// or walks (first_rows_floor); then the node's own at every pass of the serve
// loop (pool_rows_pass). A node's own policy: no frame, digest or verdict
// reads it.
// The Path B policy flags not named by their own modules.
//
// Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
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
    std::function<std::optional<std::uint64_t>()> oldest_row;     // the height of its oldest row (none: no row)
    std::uint64_t monero_tip = 0;
    std::uint64_t peers_tip = 0;    // the Monero peers' height (0: none is known)
    bool monero_synced = false;     // the follower is level with its Monero peers
    // the head of the node's own store of this pool (own_store_head); asked for once every check above step 8 passed
    std::function<std::optional<StoreHead>(const PoolIdentity&)> store_head;
    bool block_confirmed = false;   // Monero peers served the starting block, at its height (start_when_ready)
};

// What a start waits for.
enum class StartWait : std::uint8_t {
    None,
    Depth,  // the starting block is there and not deep enough yet
    Walk,   // the node's own Monero rows have not come to it yet
    Peers,  // it is older than those rows and no store of this pool is here: the Monero peers' answer
};

struct StartupResult {
    StartupStep refused = StartupStep::Ok;
    std::string why;
    EpochTable T;           // the merged table
    PoolIdentity identity;  // when ok, and while the start waits
    bool raw_warning = false;  // print kRawGenesisWarning (testnet / stagenet raw form)
    StartWait wait = StartWait::None;  // not refused, and the start waits for this
    std::uint64_t wait_blocks = 0;     // Depth: the starting block needs this many more Monero blocks above it
    // the Monero block at H, from the one read of its row that the checks made, or, with no row there, from the derived
    // identity; all zero for a raw identity with no row there (read for position 0 alone, which its store has left)
    Hash32 genesis_prev{};
    std::vector<std::string> notes;  // lines of a start that goes on: said once, when it does
    StartRow row = StartRow::Held;   // where the starting block lay on the node's Monero rows at these checks
    // for the lines of a wait
    std::uint64_t monero_tip = 0, peers_tip = 0;
    std::optional<std::uint64_t> oldest;
    bool synced = false;
    bool port_later = false;  // the miners' port opens later than the start (MinersPort)

    bool waits() const noexcept { return refused == StartupStep::Ok && wait != StartWait::None; }
    bool ok() const noexcept { return refused == StartupStep::Ok && wait == StartWait::None; }
};

// Step 1 alone (the daemon runs it first, before anything starts): the configured sum.
inline std::optional<std::string> fee_sum_refusal(std::uint32_t owner_fee_bp, std::uint32_t give_author_bp) {
    const std::uint64_t fee_sum = std::uint64_t{owner_fee_bp} + give_author_bp;
    if (fee_sum <= 10000u) return std::nullopt;
    return "--node-owner-fee-pct + --give-author-pct = " + std::to_string(fee_sum) + " bp, above 10000 bp";
}

// One port given for the relay and for the miners: "" or the refusal, before anything starts: the second of the two could
// never be opened. Two addresses may share a port number; 0.0.0.0 takes it on every address, and port 0 is any free one.
// Hosts given by name are compared as they are written. Both listeners open IPv4 addresses only; what this does not see,
// the bind decides later.
inline std::string one_port_refusal(const std::string& relay_host, std::uint16_t relay_port, const std::string& miners_host,
                                    std::uint16_t miners_port) {
    if (relay_port == 0 || relay_port != miners_port) return {};
    const auto every = [](const std::string& h) { return h == "0.0.0.0"; };
    if (relay_host != miners_host && !every(relay_host) && !every(miners_host)) return {};
    const std::string p = ":" + std::to_string(relay_port);
    return "--relay-listen " + relay_host + p + " and the miners' port " + miners_host + p +
           " (--stratum-bind-host, --stratum-port) are one port: the relay and the miners each need their own";
}

// A start whose own store vouches for a starting block that its Monero rows do not hold.
inline std::string start_vouched_line(const StartupResult& r) {
    return "start: this node's Monero rows (" + (r.oldest ? std::to_string(*r.oldest) : std::string("none")) + " to " +
           std::to_string(r.monero_tip) + ") do not hold the starting block at H=" + std::to_string(r.identity.height) +
           "; this node's own store of this pool began there: the start goes on";
}

// The rows of a raw identity are trimmed and no store vouches: no id to ask for.
inline std::string start_raw_trimmed_refusal(const StartupResult& r) {
    return "genesis: the starting block at H=" + std::to_string(r.identity.height) +
           " is older than the Monero rows this node keeps (from " + std::to_string(r.oldest.value_or(0)) +
           " up), and this node has no store of this pool: a raw pool genesis names no block that the Monero peers "
           "could be asked for. Start with the --data-dir that holds this pool's store";
}

// Step 8, over the identity step 7 left in `out`.
inline StartupResult start_block_checks(const StartupInputs& in, StartupResult out) {
    const PoolIdentity& id = out.identity;
    const bool derived = id.form == GenesisForm::Derived;
    const auto refuse = [&out](std::string why) {
        out.refused = StartupStep::GenesisChain;
        out.why = std::move(why);
        return std::move(out);
    };
    out.monero_tip = in.monero_tip;
    out.peers_tip = in.peers_tip;
    out.synced = in.monero_synced;
    // the node's own store of this pool, whatever the rows hold
    const std::optional<StoreHead> head = in.store_head ? in.store_head(id) : std::nullopt;
    if (head) {
        if (std::string r = store_height_refusal(*head, id); !r.empty()) return refuse(std::move(r));
        if (std::optional<std::string> l = store_form_line(*head, id)) out.notes.push_back(std::move(*l));
    }
    // one read of the row at H: the id it gives is the one the node starts with
    const std::optional<Hash32> at = in.hash_at ? in.hash_at(id.height) : std::nullopt;
    out.oldest = in.oldest_row ? in.oldest_row() : std::nullopt;
    const StartRow row = start_row_of(at.has_value(), id.height, out.oldest);
    out.row = row;
    if (row == StartRow::Held) {
        // the block itself first: another one at H refuses whatever its depth; then its depth
        if (derived)
            if (std::string r = genesis_chain_refusal(id.spec, *at, in.monero_tip, 0); !r.empty()) return refuse(std::move(r));
        out.genesis_prev = *at;
    } else if (head && head->best_pos > 0) {
        // its chain began on this block: this node read the block's row then, or its Monero peers confirmed the block (a
        // store begun with a raw identity was never held against a block hash)
        if (derived) out.genesis_prev = id.spec.block_hash;
        out.notes.push_back(start_vouched_line(out));
        return out;
    } else if (row == StartRow::Above) {
        out.wait = StartWait::Walk;
        return out;
    } else if (!derived) {
        return refuse(start_raw_trimmed_refusal(out));
    } else if (!in.block_confirmed) {
        out.wait = StartWait::Peers;
        return out;
    } else {
        out.genesis_prev = id.spec.block_hash;
    }
    if (!derived) return out;
    const std::uint64_t depth = starting_block_depth(in.monero_tip, id.height);
    if (depth < kGenesisMinDepth) {
        out.wait = StartWait::Depth;
        out.wait_blocks = kGenesisMinDepth - depth;
    }
    return out;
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
        out.identity = identity_derived(in.net, in.chain_id, g);
    } else {
        const RawIdentity ri = raw_identity_from(in.net, in.chain_id, in.raw);
        if (!ri.refusal.empty()) return refuse(StartupStep::Identity, ri.refusal);
        out.identity = ri.identity;
        out.raw_warning = in.net == LaneNet::Testnet || in.net == LaneNet::Stagenet;
    }
    // 8
    return start_block_checks(in, std::move(out));
}

// The head of the node's own store of this pool, before anything is opened or made for the start: `dir` its directory,
// `open` the caller's store binding. No directory: none, and none is made (a refused start leaves nothing behind). The
// store is closed again here; a store that does not open, or whose head cannot be read, is none too, and the load says
// why later.
inline std::optional<StoreHead> own_store_head(const std::filesystem::path& dir,
                                               const std::function<std::unique_ptr<PathbKv>(const std::string&)>& open,
                                               const Hash32& pool_id, const Hash32& rules_g) {
    std::error_code ec;
    if (!std::filesystem::is_directory(dir, ec)) return std::nullopt;
    const std::unique_ptr<PathbKv> kv = open(dir.string());
    if (!kv) return std::nullopt;
    return read_store_head(*kv, pool_id, rules_g);
}

// ---------------------------------------------------------------------------
// The start's wait
// ---------------------------------------------------------------------------
inline std::string start_port_words(const StartupResult& r) {
    return r.port_later ? "; the miners' port opens once this node is level with its Monero peers and has work to give"
                        : "";
}

// The line of a start that waits for its starting block's depth.
inline std::string start_wait_line(const StartupResult& r) {
    return "start: waiting for the starting block: H=" + std::to_string(r.identity.height) + " is " +
           std::to_string(kGenesisMinDepth - r.wait_blocks) + " blocks deep, the node starts at " +
           std::to_string(kGenesisMinDepth) + " (" + std::to_string(r.wait_blocks) +
           " Monero blocks to go; no store, no relay and no miners' port before that)" + start_port_words(r);
}

// The line of a start that waits for its Monero tip's weights: no check can run without them.
inline std::string start_weights_line() {
    return "start: waiting for the weights of the newest Monero block (no store, no relay and no miners' port before that)";
}

// The line of a start that waits for its own walk: where the node is, where the starting block and the Monero peers are.
inline std::string start_walk_line(const StartupResult& r) {
    const auto s = [](std::uint64_t v) { return std::to_string(v); };
    const std::uint64_t h = r.identity.height;
    std::string l = "start: waiting for this node's own Monero walk to reach the starting block: this node is at " +
                    s(r.monero_tip) + ", H=" + s(h) + " (" + s(h > r.monero_tip ? h - r.monero_tip : 0) +
                    " blocks to go), its Monero peers are at " +
                    (r.peers_tip != 0 ? s(r.peers_tip) : std::string("a height not known yet"));
    l += r.synced ? ". This node is level with its peers, so their chain has no block there yet: check H, and that the "
                    "monerod it connects to is itself synced"
                  : ". Let it run; if H is wrong, stop it and correct the pool identity";
    return l + " (no store, no relay and no miners' port before that)" + start_port_words(r);
}

// The line of a start that asks its Monero peers.
inline std::string start_ask_line(const StartupResult& r) {
    return "start: the starting block at H=" + std::to_string(r.identity.height) +
           " is older than the Monero rows this node keeps (from " + std::to_string(r.oldest.value_or(0)) +
           " up), and this node has no store of this pool: asking the Monero peers for block " +
           pid_detail::hex(r.identity.spec.block_hash) +
           " (no store, no relay and no miners' port before their answer)" + start_port_words(r);
}

// The line of a wait, for the checks that ended in it (none: the tip's weights are not recorded yet).
inline std::string start_line(const StartupResult* r) {
    if (r == nullptr) return start_weights_line();
    switch (r->wait) {
        case StartWait::Walk: return start_walk_line(*r);
        case StartWait::Peers: return start_ask_line(*r);
        case StartWait::Depth:
        case StartWait::None: break;
    }
    return start_wait_line(*r);
}

// The Monero peers' answer about the starting block, asked for by its id, so far.
enum class StartAnswer : std::uint8_t {
    Pending,
    Confirmed,    // a peer served the block with this id, and the block names the height asked
    OtherHeight,  // a peer served the block with this id, and the block names StartAsk::height
    NoAnswer,     // the peers asked went without it, or the ask's time is up
};
struct StartAsk {
    StartAnswer answer = StartAnswer::Pending;
    std::uint64_t height = 0;  // the served block's own height
    std::uint64_t asked = 0;   // peers asked so far
};

// The native node's answer (rt::BlockAsk) as the start reads it.
template <class Ask>
inline StartAsk start_ask_of(const Ask& a) {
    using State = decltype(a.state);
    StartAsk out;
    out.height = a.height;
    out.asked = a.asked;
    switch (a.state) {
        case State::Pending: out.answer = StartAnswer::Pending; break;
        case State::Confirmed: out.answer = StartAnswer::Confirmed; break;
        case State::OtherHeight: out.answer = StartAnswer::OtherHeight; break;
        case State::NoAnswer: out.answer = StartAnswer::NoAnswer; break;
    }
    return out;
}

// The answers in words. `a.asked` counts the peers asked; none: no peer was there, or none could take the request.
inline std::string asked_words(const StartAsk& a) {
    return a.asked == 0 ? "no Monero peer could be asked" : "asked " + std::to_string(a.asked) + " Monero peers";
}
inline std::string start_confirmed_line(const StartupResult& r, const StartAsk& a) {
    const std::string h = "H=" + std::to_string(r.identity.height);
    if (r.wait == StartWait::Peers)
        return "start: the starting block at " + h + " is below this node's rows; " + asked_words(a) + ": confirmed";
    return "start: " + asked_words(a) + " for the starting block: it is at " + h + "; the walk to it goes on";
}
inline std::string start_unserved_line(const StartupResult& r, const StartAsk& a) {
    return "start: " + asked_words(a) + " for the starting block " + pid_detail::hex(r.identity.spec.block_hash) +
           ": none served it. The walk goes on; a wrong height or hash is refused only when it reaches H=" +
           std::to_string(r.identity.height);
}
inline std::string start_unserved_refusal(const StartupResult& r, const StartAsk& a) {
    return "genesis: the starting block at H=" + std::to_string(r.identity.height) +
           " is older than the Monero rows this node keeps, and " + asked_words(a) + " for block " +
           pid_detail::hex(r.identity.spec.block_hash) +
           ": none served it. Check the height and the hash; if they are right, start again: other peers may serve it";
}
inline std::string start_other_height_refusal(const StartupResult& r, const StartAsk& a) {
    return "genesis: block " + pid_detail::hex(r.identity.spec.block_hash) + " is at height " + std::to_string(a.height) +
           ", the pool identity given says H=" + std::to_string(r.identity.height);
}

// What a start that waits works with, all of it on the caller's thread.
struct StartIo {
    // at each pass, before the checks: the follower's pump of the serve loop (follower_pump). The node's own walk stands
    // still without it
    std::function<void()> drain;
    // the checks at the Monero tip of the moment (startup_checks with block_confirmed = the argument); none: the tip's
    // weights are not recorded yet
    std::function<std::optional<StartupResult>(bool confirmed)> check;
    // the Monero peers' answer about a block, so far: `begin` starts a new ask, every later call goes on with it
    std::function<StartAsk(const GenesisSpec&, bool begin)> ask;
    std::function<bool()> pause;  // between two passes; false: the caller stops
    // at each pass that waits (first: the first one of this wait); no result: at each pass without the weights
    std::function<void(const StartupResult*, bool first)> line;
    std::function<void(const std::string&)> say;  // a line of its own, said once
    // nobody reads the answer of an ask that is still open: the row is held now, or the wait has ended (unset: nothing to end)
    std::function<void()> end_ask = {};
};

struct StartOutcome {
    bool stopped = false;      // the caller stopped while the start waited
    bool without_row = false;  // the node's Monero rows did not hold the starting block at the first look (MinersPort)
    StartupResult result;  // the last checks
};

// The checks of a start, again and again while they wait: for the starting block's depth, for the node's own walk to it,
// for the Monero peers' answer about it. Ends when the checks pass, when they or the peers' answer refuse, or at the
// caller's stop, at any pass of any wait.
//   A derived identity names its block, so the peers are asked for it as soon as a walk is waited for: one that is at
// another height refuses at once; an ask nobody answers is a line there, and the walk decides. For a block below the
// rows no walk will decide: an ask nobody answers refuses.
inline StartOutcome start_when_ready(const StartIo& io) {
    StartOutcome out;
    const auto refuse = [&out](std::string why) {
        out.result.refused = StartupStep::GenesisChain;
        out.result.why = std::move(why);
        return std::move(out);
    };
    StartWait told = StartWait::None;    // the wait the last line was about
    bool asked = false, asking = false;  // an ask was begun; it is open
    bool confirmed = false;
    const auto end = [&] {
        if (asking && io.end_ask) io.end_ask();
        asking = false;
    };
    for (;;) {
        io.drain();
        if (std::optional<StartupResult> r = io.check(confirmed)) {
            out.result = std::move(*r);
            StartupResult& s = out.result;
            if (told == StartWait::None) out.without_row = s.row != StartRow::Held;  // the first look
            s.port_later = out.without_row;
            if (!s.waits()) {
                end();
                return out;
            }
            io.line(&s, s.wait != told);
            told = s.wait;
            const bool below = s.wait == StartWait::Peers;
            const bool walk = s.wait == StartWait::Walk && s.identity.form == GenesisForm::Derived;
            if (s.row == StartRow::Held) end();  // the walk is over: the row itself has answered, the depth is what is left
            if (!confirmed && (below || (walk && (asking || !asked)))) {
                const StartAsk a = io.ask(s.identity.spec, !asking);
                asked = true;
                asking = a.answer == StartAnswer::Pending;
                if (a.answer == StartAnswer::OtherHeight) return refuse(start_other_height_refusal(s, a));
                if (a.answer == StartAnswer::NoAnswer) {
                    if (below) return refuse(start_unserved_refusal(s, a));
                    io.say(start_unserved_line(s, a));
                }
                if (a.answer == StartAnswer::Confirmed) {
                    confirmed = true;
                    io.say(start_confirmed_line(s, a));
                    if (below) continue;  // the checks again, with that answer
                }
            }
        } else {
            io.line(nullptr, false);
        }
        if (!io.pause()) {
            end();
            out.stopped = true;
            return out;
        }
    }
}

// One pass of the follower's pump, as the serve loop runs it: the consumer frontier (the last row whose RowWeights record
// is written) and the queued chain events. The download waits for both: at a window above the frontier, and while the
// queue is half full. `chain`: the native chain source; `rows`: the follower rows.
template <class Chain, class Rows>
inline void follower_pump(const Chain& chain, const Rows& rows) {
    if (chain.set_booking_frontier)
        if (const auto f = rows.frontier()) chain.set_booking_frontier(*f);
    if (chain.drain) (void)chain.drain();
}

// ---------------------------------------------------------------------------
// The Monero rows of the pool
// ---------------------------------------------------------------------------
// The first floor of a pool node's Monero rows (ChainIndexOptions::rows_floor), from the identity as given: the native
// node reads its snapshot and walks before the pool's store is opened, and a row it lets go there does not come back. No
// record of a pool lies below its position 0, H + 1, so no window of any of its tips reads below rows_floor of that
// record. The node's first report raises it (pool_rows_pass).
//   An identity that does not parse gives 0: every row stays until the checks refuse the start, so that a typing error
// costs no row.
inline std::uint64_t first_rows_floor(const LaneParams& p, LaneNet net, std::uint32_t chain_id,
                                      const std::optional<std::string>& genesis_from, const RawStartInputs& raw) {
    std::optional<std::uint64_t> height;
    if (genesis_from) {
        GenesisSpec g;
        if (parse_genesis_from(*genesis_from, g).empty()) height = g.height;
    } else if (const RawIdentity ri = raw_identity_from(net, chain_id, raw); ri.refusal.empty()) {
        height = ri.identity.height;
    }
    if (!height) return 0;
    const std::uint64_t record = *height < UINT64_MAX ? *height + 1 : *height;
    return rows_floor(p, record, record);
}

// One pass of the pool's rows, in the serve loop beside follower_pump: the node's floor of this pass
// (PathbNode::monero_rows_floor) to the index that keeps the main chain's rows, then the floor the index has in force,
// with the Monero parent of the pool's newest share (PathbNode::best_monero_parent), to the follower rows, which keep the
// ones off the main chain. No floor of this pass: what is in force stays.
template <class Index, class Rows>
inline void pool_rows_pass(Index& index, Rows& rows, const std::optional<std::uint64_t>& floor,
                           const std::optional<Hash32>& parent) {
    if (!floor) return;
    index.set_rows_floor(*floor);
    rows.keep_for_pool(index.rows_floor(), parent);
}

// When the miners' port of a start opens. A start whose Monero rows did not hold the starting block at the first look goes
// on all the same: at the end of its walk to it, on the node's own store, or on the Monero peers' answer. It has no work to
// give then as a rule: its Monero view is behind the network, and a node with no chain of the pool has to take that chain
// from its peers first, or to wait for its launch order to count. A miner that logs in meanwhile gets no job and does not
// leave a node that is up. So that port opens at the end of the first pass of the serve loop that has both:
//   - a job to give: the job source holds a template and the RandomX seed of its Monero parent, whatever the template came
//     from. Without the seed a login gets no job;
//   - a Monero view that is level with its peers. The node's own template source has no template before that. A monerod's
//     template can come earlier, on an old Monero block: a share on it could find no Monero block.
// Until then the port is closed and the miners work at their next pool. Once open it stays open, with a job or without one.
// A start whose row was held at the first look opens it at once.
class MinersPort {
public:
    explicit MinersPort(const StartOutcome& start) noexcept : later_(start.without_row) {}
    // The port is still to be opened by the serve loop.
    bool later() const noexcept { return later_; }
    // Open it at the end of this pass? True once. `jobs`: the job source (PathbJobSource); `synced`: the Monero view is
    // level with its peers.
    template <class Jobs>
    bool due(const Jobs& jobs, bool synced) {
        if (!later_ || !synced || !jobs.has_template_seed()) return false;
        later_ = false;
        return true;
    }

private:
    bool later_;
};

// The line of a port that opens later: at the start in place of the listener's, and in each status block until it opens. It
// names what is missing: the level Monero view, or (`synced`) the job.
inline std::string miners_port_later_line(const std::string& host, std::uint32_t port, bool synced) {
    return "stratum: " + host + ":" + std::to_string(port) +
           " is not open yet: this node's Monero rows did not hold the pool's starting block when it started, and " +
           (synced ? "it has no job to give yet: it is level with its Monero peers and waits for the pool's chain, for its "
                     "launch order to count, or for what template= in the status names"
                   : "it is not level with its Monero peers yet") +
           "; the port opens once this node is level with them and has a job to give, the miners work at their next pool "
           "until then";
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

// The three keep flags as given into the node's configuration. --pathb-body-keep and --pathb-header-keep raise what the
// node keeps by itself and never lower it: a node that kept less could not join the other side of a split.
template <class Config>
inline void configure_keeps(Config& c, const std::optional<std::uint64_t>& body, const std::optional<std::uint64_t>& header,
                            const std::optional<std::uint64_t>& side) {
    c.body_keep = body;
    c.header_keep = header;
    c.side_keep = side;
    c.keep_raises_only = true;
}

// ---- the lines ----
// The start, with one of the two given: a smaller number changes nothing.
inline std::string keep_flags_line(const std::optional<std::uint64_t>& body, const std::optional<std::uint64_t>& header) {
    if (!body && !header) return {};
    std::string s = "store:";
    if (body) s += " " + std::string(kBodyKeepFlag) + " " + std::to_string(*body);
    if (header) s += std::string(body ? "," : "") + " " + std::string(kHeaderKeepFlag) + " " + std::to_string(*header);
    return s + ": raise only: a number below what the node keeps by itself changes nothing and saves no disk (with less the "
               "node could not join the other side of a split)";
}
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
