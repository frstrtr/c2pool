// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/impl/xmr/pathb/test/v37_xmr_pathb_node_join_kat.cpp
// The joiner wired into PathbNode (E15; 3.3, 3.3a): PathbNode servers built
// from honest chains, a joining PathbNode over the family-C frames
// (PathbJoinLink over a KAT transport).
//   loadfail   a store that fails to load (its poison mark) starts empty and
//              rests on claims (no template, nothing relayed); a server's HELLO
//              tail is a candidate; the attempt completes; the node runs on the
//              adopted state (templates from L + 1); the adoption batch into an
//              empty store reloads at its base with no re-join (F-5: base at
//              lc(H(x0 - 1)), its peaks), the poison mark and the old
//              records deleted; resting on claims nothing is relayed;
//   young      a young chain joined in full (an adoption, no joiner-path
//              switch counted); its store (root 0, the genesis AR) reloads;
//   heldadopt  a share found held at the first half of its admission, a chain
//              taken over by a join between the halves: not on that chain, it
//              is judged and placed; on it, it is held (DUPLICATE);
//   scope      a joined node offered an unheld tip forking above its x1 and
//              at or above its base: OutOfScope at the first reply (R46B-3);
//   scopepow   a top page failing its PoW at a joined node, its fork above x1:
//              the attempt ends at (5), the server excluded (not OutOfScope);
//   tokens     a disconnect drops the server's pairs; an undecodable
//              FC_HEADERS: 1 strike, NotServed; a short reply: NotServed;
//   fetchahead requests chained from the first reply (C-10) keep a pruning
//              server's hold while every RandomX check takes 2 x P-53;
//   deep       a full node's own chain as A (JC-6 / B-1): headers first from a
//              fork below the journal base -> the joiner path (D37); A builds
//              templates, judges and relays while the attempt runs (3.3a);
//              rule (4) replaces A, the lost count; the adoption clears
//              the re-pend watch;
//   omitownspan a copy of a carrier's own receipt with a tip below x1 (no
//              #12 there, D35): refused by freshness; held pending, it is
//              not counted against the carrier;
//   partition  a fork below the server's header floor (a server at its P-51
//              floors): in scope without a header below x0(L') - N_rt (E-82);
//   splitrows  a pool that climbed back from a pause, then a split deeper than
//              the journal: over the Monero rows its floor keeps the node joins
//              the heavier branch; over the rows of its root's window alone the
//              attempt ends on the block of a header;
//   shutout    a new node joins the lighter side of a split first: over the
//              rows it keeps from before that join it takes the heavier side,
//              over those of its chain alone it cannot; they go by themselves
//              after 1,152 shares
//   joinagain  over the Monero rows that a joined node's chain asks for by
//              itself (chain_rows_floor), a new node makes the same join again;
//              with the lowest of them gone it cannot: the chain asks for no
//              row more than that join reads. For its first 1,152 shares the
//              node keeps the rows of before too (shutout);
//   x1         a joined node: a fork at or below x1 (above the journal base)
//              takes the joiner path by a body and by headers;
//   twogroups  a pool parted for some nine hours: full and joined nodes on both
//              sides, one restarted, all end at the tip with more work above
//              the fork, though the other side counts more at the heights that
//              both count; none turns back;
//   reask      E-72: claimed leaves, from the first leaf on, asked again after
//              a switch by the journal, rebound to a carrier of the new chain;
//   adoptbelow a bucket below the joined MMR adopted after L enters the
//              claimed leaves; on_hello compares no claimed node; a #13
//              mismatch above L is ClaimLeaf (alarm + DEFER), never BAN;
//   bwjoin     a joined node's bound work (rule (4)) counts from x1 + 1 in its
//              session, after a restart of its unpruned store, and after a
//              prune and a restart (K_BLO, K_BWORK): the same profile, the same
//              verdict on a candidate bound from below the prune root;
//   bwkeep     two joined nodes on one chain with different
//              --pathb-body-keep (6,000 and 10), pruned at different roots and
//              restarted: the same profile and the same verdict;
//   ebjoined   a joined node restarted from its unpruned store (the P-37
//              floor at or below its adopt bound): a receipt whose tip lies
//              below the restart root carried on the best tip is placed as
//              at the session's node, the same lane digest; started with a
//              larger --journal-depth it loads at once and rewinds to its
//              own root at most;
//   youngr     a young joined node and its restart (a plain full node): the
//              same carrier, corrupted carrier and HELLO give the same
//              verdicts, tokens and bans; the session's candidate attempt
//              ends with 0 tokens, the restart makes none;
//   bwyoung    a young joined node pruned and restarted: its session's
//              profile, from position 1;
//   bwrr       a joined node restarted, pruned, restarted again: the same
//              profile, from x1 + 1;
//   reaskr     reask after a restart (the claimed leaves kept, K_BCLAIM);
//   adoptbelowr adoptbelow, HELLO's bound tips and claimleaf after a restart;
//   prunedj    a pruned joined store restarted: the session's adopt bound
//              with its P-01; with P-01 4,000 a load failure, never a BAN of
//              an honest heavier branch;
//   reaskrelay reask after a restart through the relay node;
//   reaskreleased the same by a share released from its wait;
//   joinedpeer a full node behind a joined node by less than the joined node's
//              root work: its catch-up starts toward the unheld HELLO tip and
//              reaches it (the HELLO best_cum_work is not read);
//   joinedstall only a joined node holds the heavier chain, forked more than
//              J_0 below its tip: the full node still catches up;
//   joinedfresh a fresh store whose only servers are joined nodes: its
//              catch-up from position 0 gets no header, the tip is offered to
//              the joiner, the attempt is adopted: caught up, templates;
//   base_in    a node 1,200 positions past the fork on a chain of its own, the
//              fork in its tree but below its journal's base, gets two new
//              links to the pool's chain: a whole node, then a joined one, goes
//              over to it by the headers;
//   base_under_full the fork below the tree too: a whole node that pruned goes
//              over by root evidence;
//   base_under_joined the same at a joined node: by the greeting's pair;
//   joinedlag  the same with the servers 6 past their own join: attempts
//              NotServed; once the servers pass one Monero height (12 more,
//              the same links) an attempt completes; K_NCU ends;
//   joinedlagold  the same in a pool whose windows go back to its first bin:
//              the servers hold the bins below their own first leaf and serve
//              the one the joiner starts from: it joins at once and follows;
//   joinrx     a RandomX failure in a join attempt: NodeInternal, an alarm,
//              no token, the pair kept; the next attempt joins;
//   joinnohash the same through the binary's verify (no hash computed);
//              a hash computed not meeting d: Header, the server excluded;
//   keycache   --pathb-key-cache-mb reaches a joined state's key cache;
//   sidekeep   a server's side branch across a restart (K_PSIDE): moved at
//              the switch, reloaded under its parents, walked by a joiner
//              that completes; the joined node's side branch kept by its
//              adoption batch;
//   sideempty  a server answering a walked side id with no header: the
//              attempt NotServed, no strike, not excluded; the pair waits for a
//              new candidate of the server: no further attempt;
//   sideoffer  then the server offers a new candidate: attempted, then the
//              waiting pair once, then nothing;
//   sidedeep   a side branch whose bins the BinStore no longer holds at the
//              restart: reloaded in the tree only, served, the join completes;
//   x1r        a joined node (P-01 4,000: its journal base below x1)
//              restarted: the journal base the session's; a heavier branch
//              forking in (base, x1] takes the joiner path by its headers,
//              before and after the restart (no BAN of its server); its share
//              at x1 sent again is judged, the one at x1 + 1 is held
//              (DUPLICATE), before and after the restart too;
//   x1l        the same node offered a heavier tip forking in (x1, L): the
//              attempt ends OutOfScope before and after the restart;
//   x8claim    a header of that branch whose t_origin is not the window's d
//              at a position whose window reads a claim: ClaimLeaf (alarm,
//              DEFER, no BAN), before and after the restart;
//   oldbins    a joined node whose windows read the bins below its first
//              leaf, in its session: two switches by one share ask nobody for
//              such a bin and leave the joiner path shut; work all the while;
//   oldbinsr   the same node started again from its store: with no peer the
//              work it had before; it goes over to the chain that grew on, from
//              a tip that the pool left, and to a branch heavier by one share;
//   oldwant    the same node with a store written before there were rows of the
//              old bins: it asks for them by itself, in runs, at a share its
//              peers have too; past a slow peer, a used-up minute of bytes, a
//              peer without the older ones; no strike;
//   oldserve   the pool's first node gone: a joined node serves the bins below
//              its first leaf as that one did, a newcomer joins with it alone,
//              and the next one with the newcomer, started again;
//   oldkept    a whole node that takes the joiner path keeps its bodies below
//              the adopted chain's first leaf, over a failed write as well.
// Shards and their gather: pathb_kat_shard.hpp.
// ---------------------------------------------------------------------------
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <tuple>
#include <cstdio>
#include <deque>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "c2pool/v37/xmr/pathb/pathb_relay_node.hpp"
#include "c2pool/v37/xmr/pathb/pathb_startup.hpp"
#include "c2pool/v37/xmr/pathb/pathb_status.hpp"

#include "pathb_kat_join.hpp"
#include "pathb_kat_node.hpp"
#include "pathb_kat_shard.hpp"

// The KAT's view of a node's private state.
namespace c2pool::xmr::pathb {
struct PathbNodeTestAccess {
    static bool knows(const PathbNode& n, const Hash32& key) { return n.refs_->count(key) != 0; }  // a payee's payout key
    static void add_pending(PathbNode& n, PendingReceipt r) { n.pending_.add(std::move(r)); }
    static AttemptQueue& queue(PathbNode& n) { return const_cast<AttemptQueue&>(n.joiner_->queue()); }
};
}  // namespace c2pool::xmr::pathb

using namespace pathb_kat;
namespace pb = ::c2pool::xmr::pathb;

namespace {

constexpr std::uint64_t kJ = 1152;

double secs_since(std::chrono::steady_clock::time_point t0) {
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
}

// The Monero rows as one node's index keeps them: the net's, and after from(floor) none below `floor`. A block under
// them is on the main chain and no peer brings it back.
struct KeptRows {
    KatMoneroRows rows;
    pb::FollowerBranchView view{rows};

    explicit KeptRows(const KatNet& net) : rows(net.rows) {}
    KeptRows(const KeptRows&) = delete;
    KeptRows& operator=(const KeptRows&) = delete;

    void from(std::uint64_t floor) {
        rows.anchor_row = rows.rows.at(mon_block(floor));
        rows.below.clear();
        for (auto it = rows.rows.begin(); it != rows.rows.end();) {
            if (it->second.height >= floor) {
                ++it;
                continue;
            }
            rows.w.erase(it->first);
            it = rows.rows.erase(it);
        }
    }
    // The harness's io of node `self`, over these rows.
    pb::PathbNodeIo io(Harness& h, std::size_t self) const {
        pb::PathbNodeIo o = h.io(self);
        const pb::FollowerBranchView* mon = &view;
        const Harness* at = &h;
        o.monero = mon;
        o.resolve_pr = [at, mon](const pb::Hash32& p_r) { return at->resolve(*mon, p_r); };
        return o;
    }
};

// A PathbNode serving a KatNode's chain (its tree, store, AR and bodies); `kept`: the Monero rows it has, if not all.
std::unique_ptr<pb::PathbNode> server_from(Harness& h, const KatNode& n, std::uint64_t J, std::size_t self,
                                           const KeptRows* kept = nullptr) {
    pb::LoadedState st{kat_head(*n.net), n.tree, n.store, n.ar, n.bodies, 0, 0, {}};
    st.caught_up = true;
    for (const auto& [id, ref] : n.net->book.refs) st.refs[id] = ref;
    st.refs[n.net->author_id] = n.net->author;
    return std::make_unique<pb::PathbNode>(h.config(n.T, true, J), kept ? kept->io(h, self) : h.io(self), std::move(st),
                                           nullptr);
}

// A lane digest without its cum_work and AR fields (a joined tree counts work from its root; its AR starts at the
// joiner's seed row).
std::string digest_wo_work(const std::string& d) {
    std::vector<std::string> f;
    std::size_t a = 0;
    for (std::size_t b = d.find(';'); b != std::string::npos; a = b + 1, b = d.find(';', a)) f.push_back(d.substr(a, b - a));
    f.push_back(d.substr(a));
    if (f.empty()) return d;
    const std::size_t c3 = f[0].rfind(':');
    std::string out = c3 == std::string::npos ? f[0] : f[0].substr(0, c3);
    for (std::size_t i = 1; i < f.size(); ++i)
        if (i != 2) out += ";" + f[i];
    return out;
}

pb::LoadInputs load_inputs(const KatNet& net, std::uint64_t J) {
    pb::LoadInputs in;
    in.T = kat_table(net);
    in.journal_depth = J;
    return in;
}

// ---------------------------------------------------------------------------
void loadfail() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    const std::uint64_t L = 4704;  // a bin seals at L (12 positions per Monero height)
    KatNode a(net, kJ);
    grow(a, L);
    Harness h(net);
    const std::size_t s = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, s));
    // the joining node's store: a written store with its poison mark -> the load fails
    h.kvs.push_back(std::make_unique<MemoryKv>());
    MemoryKv& kv = *h.kvs.back();
    kv.data[pb::store_keys::poison(0)] = std::string(1, '\x01');
    kv.data[pb::store_keys::pcarrier(0, 3)] = "stale";
    const pb::LoadResult lr = pb::pathb_load(kv, net.pool_id, net.rules_g, load_inputs(net, kJ));
    check(lr.fault == pb::StoreFault::Poisoned, "loadfail: the poison mark: a load failure");
    const std::size_t j = h.nodes.size();
    pb::PathbNodeIo io = h.io(j);  // with the launch sign's write: when it is asked for, and what the store holds then
    std::size_t signs = 0;
    bool adopted_then = false;
    io.sign_chain = [&] {
        ++signs;
        const auto head = kv.data.find(pb::store_keys::phead(0));
        const std::optional<pb::StoreHead> ph = head == kv.data.end() ? std::nullopt : pb::decode_phead(head->second);
        adopted_then = kv.data.count(pb::store_keys::poison(0)) == 0 && ph && ph->root_pos > 0;
        return true;
    };
    h.nodes.push_back(std::make_unique<pb::PathbNode>(h.config(kat_table(net), false, kJ), std::move(io), &kv, pb::PathbNode::LoadFailed{}));
    KatTransport tr(h, j);
    h[j].set_join_transport(&tr);
    const pb::LaneKv failed = kv.data;
    check(h[j].rests_on_claims() && h[j].make_template(h.now).status == pb::TemplateStatus::RestsOnClaims
                  && kv.data == failed,
          "loadfail: started at position 0 in memory, resting on claims (no template); the failed store kept as it is");
    // resting on claims: a carrier placed and a receipt pending are not relayed (3.3a (2)); both from a peer that is
    // not the server, so a relay would reach the server
    h.q.clear();
    const std::uint64_t other = 77;
    const pb::NodeEventResult r1 =
            h[j].on_carrier(other, *pb::encode_fc_carrier(0, *a.bodies.get(at_pos(a, 1)), pb::kRuledLaneParams.r_max));
    const std::vector<pb::ReceiptBodyV3> one{body_on(a, at_pos(a, 1), h_pos(2), 2, 880001)};
    const std::vector<pb::NodeEventResult> rr = h[j].on_receipts(other, *pb::encode_fb_receipts(0, one, pb::kRuledLaneParams));
    bool relayed = false;
    for (const Msg& m : h.q) relayed = relayed || (m.from == j && m.to == s);
    h.q.clear();
    check(r1.action == pb::NodeAction::Placed && rr.size() == 1 && rr[0].action == pb::NodeAction::Pending && !relayed
                  && h[j].rests_on_claims(),
          "loadfail: resting on claims, a placed carrier and a pending receipt are not relayed (actions "
                  + std::to_string(static_cast<int>(r1.action)) + ", "
                  + std::to_string(static_cast<int>(rr.empty() ? pb::NodeAction::None : rr[0].action)) + ")");
    check(kv.data == failed && signs == 0,
          "loadfail: nothing written while the store is the failed one (a placement, a pending receipt; no launch sign)");
    // a record above L left in the store too: the adoption deletes it with the failed store
    kv.data[pb::store_keys::pcarrier(0, L + 7)] = "stale";
    const pb::HelloCheck hc = h.hello(j, s);
    check(hc.verdict == pb::HelloVerdict::Accept && h[j].joiner().queue().size() == 1,
          "loadfail: the server's HELLO accepted; its tail is a candidate (one pair queued)");
    bool idle = false;  // a frame received and not judged while the attempt adopts, at a tip too old by then
    h.mon_tip = h_pos(L) + pb::kRuledLaneParams.fresh_max;
    h[j].set_inbound_idle([&idle] { return idle; });
    const pb::JoinStep st = h[j].run_join();
    check(st.report && st.report->end == pb::AttemptEnd::Completed && st.sw.adopted && st.switched && st.batch_written,
          "loadfail: the attempt completes and is adopted; the adoption batch written" +
                  (st.report ? std::string(": ") + rep_desc(*st.report) : std::string()));
    check(signs == 1 && adopted_then,
          "loadfail: the launch sign is written once, at the adoption, after its batch (" + std::to_string(signs) + ")");
    if (!st.switched || h[j].joined() == nullptr) return;
    // the adoption's batch cleared the store's mark that it caught up: it stands again when the drain is done
    const std::string mark = pb::store_keys::caught(0);
    const bool owed = kv.data.count(mark) == 0 && h[j].adopt_due() && h[j].caught_up() && !h[j].finish_adopted();
    const pb::LoadResult cut = pb::pathb_load(kv, net.pool_id, net.rules_g, load_inputs(net, kJ));
    check(owed && !st.adopt_caught_up && cut.state && !cut.state->caught_up,
          "loadfail: adopted with a frame in hand: no mark in the store; a stop here: the next start is not caught up");
    idle = true;
    const bool ends = h[j].finish_adopted();
    const pb::LoadResult after = pb::pathb_load(kv, net.pool_id, net.rules_g, load_inputs(net, kJ));
    check(!ends && !h[j].adopt_due() && kv.data.count(mark) != 0 && after.state && after.state->caught_up
                  && !h[j].finish_adopted(),
          "loadfail: the drain done: the mark written once, a later start is caught up; no state ended in memory");
    const pb::JoinedState& js = *h[j].joined();
    check(h[j].tree().best().id == at_pos(a, L) && !h[j].rests_on_claims() && digest_wo_work(h[j].lane_digest()) == digest_wo_work(h[s].lane_digest()),
          "loadfail: the node runs on the adopted state at L (lane digest == the server's, work from its root), no longer resting on claims");
    check(h[j].ar().rows().size() == 1 && h[j].ar().rows()[0].h_act == js.x0 - 1, "loadfail: AR = the joiner's seed row at x0 - 1");
    h.mon_tip = h_pos(L) + 1;
    check(h[j].make_template(h.now).status != pb::TemplateStatus::RestsOnClaims, "loadfail: templates from L + 1");
    // the store: reloads at its base (tip == base_pos = L) with no re-join (F-5)
    const std::uint64_t lc_x0 = pb::bin_leaf_count(a.node(at_pos(a, js.x0 - 1)).H, kLaneB0, pb::kRuledLaneParams.open_bins);
    const std::uint64_t lc_l1 = pb::bin_leaf_count(a.node(at_pos(a, L - 1)).H, kLaneB0, pb::kRuledLaneParams.open_bins);
    const std::uint64_t lc_l = pb::bin_leaf_count(a.node(at_pos(a, L)).H, kLaneB0, pb::kRuledLaneParams.open_bins);
    check(lc_l > lc_l1 && lc_x0 < lc_l1, "loadfail: a bin sealed at L (lc " + std::to_string(lc_x0) + " / " +
                                                 std::to_string(lc_l1) + " / " + std::to_string(lc_l) + ")");
    const pb::StoreHead hd = *pb::decode_phead(kv.data[pb::store_keys::phead(0)]);
    check(hd.base_pos == js.x0 - 1 && hd.root_pos == js.x0 - 1 && hd.base_leaf_count == lc_x0 && hd.first_pos == js.store->first_record_pos()
                  && !kv.data.count(pb::store_keys::poison(0)) && !kv.data.count(pb::store_keys::pcarrier(0, L + 7)),
          "loadfail: K_PHEAD base_pos = root_pos = x0 - 1, base_leaf_count = lc(H(x0 - 1)) = " + std::to_string(hd.base_leaf_count)
                  + ", root_pos = x0 - 1; no poison mark");
    pb::LoadResult rl = pb::pathb_load(kv, net.pool_id, net.rules_g, load_inputs(net, kJ));
    check(rl.fault == pb::StoreFault::None && rl.state && rl.state->tree.best().id == at_pos(a, L)
                  && rl.state->store.first_leaf() == lc_x0 && rl.state->store.head().root == js.store->head().root,
          "loadfail: the store reloads at its base with no re-join; first_leaf() == lc(H(x0 - 1)); the MMR head equal");
    if (rl.state) {
        const std::size_t r = h.nodes.size();
        h.nodes.push_back(std::make_unique<pb::PathbNode>(h.config(kat_table(net), false, kJ), h.io(r), std::move(*rl.state), nullptr));
        check(h[r].lane_digest() == h[j].lane_digest(), "loadfail: the reloaded node's lane digest == the adopted state's");
    }
    std::printf("  loadfail: %.1f s\n", secs_since(t0));
}

// A joining node after a load failure (persisted store), its transport, the server node index.
struct Joining {
    std::size_t j = 0;
    std::unique_ptr<KatTransport> tr;
};
Joining joining_node(Harness& h, const KatNet& net, std::uint64_t J, const KeptRows* kept = nullptr) {
    Joining o;
    h.kvs.push_back(std::make_unique<MemoryKv>());
    o.j = h.nodes.size();
    h.nodes.push_back(std::make_unique<pb::PathbNode>(h.config(kat_table(net), false, J),
                                                      kept ? kept->io(h, o.j) : h.io(o.j), h.kvs.back().get(),
                                                      pb::PathbNode::LoadFailed{}));
    o.tr = std::make_unique<KatTransport>(h, o.j);
    h[o.j].set_join_transport(o.tr.get());
    return o;
}

// ---------------------------------------------------------------------------
// young: a young chain (L < N_rt + 1,176) joined in full (an adoption, no joiner-path switch); the adoption's store
// (root at 0, the genesis AR) reloads.
void young() {
    JoinNet net(900);
    KatNode a(net, kJ);
    grow(a, 600);
    Harness h(net);
    const std::size_t s = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, s));
    Joining jn = joining_node(h, net, kJ);
    const std::size_t j = jn.j;
    h.hello(j, s);
    const pb::JoinStep st = h[j].run_join();
    check(st.switched && h[j].joined() && h[j].joined()->young && h[j].tree().best().id == at_pos(a, 600),
          "young: the young chain [1, L] joined in full" + (st.report ? std::string(": ") + rep_desc(*st.report) : std::string()));
    check(st.sw.adopted && h[j].switch_counts().joiner_switches == 0 && h[j].switch_counts().joiner_adopted == 1,
          "young: an adoption at a fresh start is no joiner-path switch (switches " +
                  std::to_string(h[j].switch_counts().joiner_switches) + ", adoptions " +
                  std::to_string(h[j].switch_counts().joiner_adopted) + ")");
    if (!st.switched) return;
    MemoryKv& kv = *h.kvs.back();
    const pb::StoreHead hd = *pb::decode_phead(kv.data[pb::store_keys::phead(0)]);
    const pb::LoadResult rl = pb::pathb_load(kv, net.pool_id, net.rules_g, load_inputs(net, kJ));
    check(hd.root_pos == 0 && hd.base_pos == 0 && hd.base_leaf_count == 0 && h[j].ar().rows().empty()
                  && rl.fault == pb::StoreFault::None && rl.state && rl.state->tree.best().id == at_pos(a, 600),
          "young: the young adoption's store (root 0, base 0, no base leaves, the genesis AR) reloads with no re-join");
}

// A carrier frame's answer where the node holds the carrier and judged it itself.
bool held_word(const pb::AdmitResult& r) {
    return r.verdict == pb::AdmitVerdict::Duplicate && r.row == pb::RowId::R13;
}

// ---------------------------------------------------------------------------
// heldadopt: a chain taken over between the two halves of an admission. J starts after a load failure and gets the first
// shares of two chains from a peer that is not the server (as in loadfail): a1 of the server's chain (young's 600 shares)
// and b1 of another one (x1r's nonces). Copies of both come: at the first half both are held. J joins the server's chain
// then: it has a1 and not b1. The second halves: b1 is judged and placed (a side branch), a1 is held (DUPLICATE).
void heldadopt() {
    JoinNet net(900);
    ChainShape sb;
    sb.nonce0 = 7150000;
    KatNode a(net, kJ), b(net, kJ);
    grow(a, 600);
    grow(b, 1, sb);
    Harness h(net);
    const std::size_t s = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, s));
    Joining jn = joining_node(h, net, kJ);
    const std::size_t j = jn.j;
    const std::uint64_t other = 77;
    const pb::Hash32 a1 = at_pos(a, 1), b1 = at_pos(b, 1);
    const std::vector<std::uint8_t> fa = *pb::encode_fc_carrier(0, *a.bodies.get(a1), pb::kRuledLaneParams.r_max);
    const std::vector<std::uint8_t> fb = *pb::encode_fc_carrier(0, *b.bodies.get(b1), pb::kRuledLaneParams.r_max);
    const bool a_first = a1 < b1;  // equal work: the lower id is the best tip, the other one a side branch
    const pb::NodeAction p1 = h[j].on_carrier(other, a_first ? fa : fb).action;
    const pb::NodeAction p2 = h[j].on_carrier(other, a_first ? fb : fa).action;
    pb::PathbNode::CarrierTicket ta = h[j].begin_carrier(other, fa), tb = h[j].begin_carrier(other, fb);
    const pb::AdmitResult wa = ta.admit, wb = tb.admit;
    h.q.clear();
    h.hello(j, s);
    const pb::JoinStep st = h[j].run_join();
    const bool joined = st.switched && h[j].joined() != nullptr && h[j].tree().best().id == at_pos(a, 600);
    check(p1 == pb::NodeAction::Placed && p2 == pb::NodeAction::SideBranch && joined && h[j].tree().find(a1) != nullptr
                  && h[j].tree().find(b1) == nullptr && ta.generation != h[j].best_changes(),
          "heldadopt: setup (J placed a1 and b1; it joined the server's chain, with a1 and without b1)");
    if (!joined) return;
    check(held_word(wa) && held_word(wb), "heldadopt: the first half: both shares are held: DUPLICATE at R13 (" + desc(wa) +
                                                  ", " + desc(wb) + ")");
    const pb::NodeEventResult rb = h[j].complete_carrier(std::move(tb));
    check(rb.action == pb::NodeAction::SideBranch && h[j].tree().find(b1) != nullptr,
          "heldadopt: the second half of the share that the new chain has not: judged and placed (" + desc(rb.admit) + ")");
    const pb::NodeEventResult ra = h[j].complete_carrier(std::move(ta));
    check(ra.action == pb::NodeAction::Verdict && held_word(ra.admit),
          "heldadopt: the second half of the share that the new chain has: held: DUPLICATE at R13 (" + desc(ra.admit) + ")");
    h.q.clear();
}

// ---------------------------------------------------------------------------
// scope: a joined node offered a tip it does not hold on a chain forking above its x1 and at or above its base: the
// attempt ends at its first reply (R46B-3), 0 tokens, the pair dropped; nothing of A changes.
void scope() {
    JoinNet net(900);
    const std::uint64_t L = 4704;
    KatNode a(net, kJ);
    grow(a, L);
    Harness h(net);
    const std::size_t s = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, s));
    Joining jn = joining_node(h, net, kJ);
    const std::size_t j = jn.j;
    h.hello(j, s);
    const pb::JoinStep st = h[j].run_join();
    check(st.switched, "scope: joined at L");
    if (!st.switched) return;
    // the server's chain grows 5 more: its tip is not held by A, its fork with A is L (above x1, at or above the base)
    grow(a, 5);
    const std::size_t s2 = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, s2));
    const std::string before = h[j].lane_digest();
    h.hello(j, s2);
    check(h[j].joiner().queue().size() == 1, "scope: the unheld tip of a peer is a candidate at a joined A");
    const std::size_t reqs0 = jn.tr->log.size();
    const pb::JoinStep o = h[j].run_join();
    check(o.report && o.report->end == pb::AttemptEnd::OutOfScope && o.report->strike == 0 && !o.switched
                  && h[j].join_link(s2)->strikes() == 0 && h[j].joiner().queue().size() == 0
                  && jn.tr->requests_of(pb::kOpFcGetHeaders) - 0 >= 1 && h[j].lane_digest() == before,
          "scope: OutOfScope at the first reply, 0 tokens, the pair dropped, A unchanged" +
                  (o.report ? std::string(": ") + rep_desc(*o.report) : std::string()));
    std::size_t carriers = 0;
    for (std::size_t k = reqs0; k < jn.tr->log.size(); ++k) carriers += jn.tr->log[k].op == pb::kOpFcGetCarrier ? 1 : 0;
    check(carriers == 0, "scope: no body fetched before the fork with A is known");
}

// ---------------------------------------------------------------------------
// tokens: an undecodable FC_HEADERS reply: 1 strike for the server, the attempt ends NotServed (re-queued);
// a short FC_HEADERS reply: NotServed (ruling 46 S4wa-2 (a)), 0 tokens.
void tokens() {
    JoinNet net(900);
    KatNode a(net, kJ);
    grow(a, 600);
    Harness h(net);
    const std::size_t s = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, s));
    {
        // a disconnect drops the server's pairs and its link (Joiner::disconnect)
        Joining jn = joining_node(h, net, kJ);
        h.hello(jn.j, s);
        const std::size_t q0 = h[jn.j].joiner().queue().size();
        h[jn.j].disconnect(s);
        check(q0 == 1 && h[jn.j].joiner().queue().size() == 0 && h[jn.j].join_link(s) == nullptr,
              "tokens: a disconnect drops the server's queued pair and its link");
    }
    {
        Joining jn = joining_node(h, net, kJ);
        const std::size_t j = jn.j;
        bool done = false;
        jn.tr->edit = [&](std::uint64_t, std::uint8_t op, std::vector<std::vector<std::uint8_t>>& reply) {
            if (op != pb::kOpFcGetHeaders || done || reply.empty()) return;
            done = true;
            reply[0][2] ^= 0x01;  // another chain_id: the frame does not decode
        };
        h.hello(j, s);
        const pb::JoinStep o = h[j].run_join();
        check(o.report && o.report->end == pb::AttemptEnd::NotServed && h[j].join_link(s)->strikes() == 1
                      && h[j].joiner().queue().size() == 1,
              "tokens: an undecodable FC_HEADERS from the attempt's server: 1 strike, NotServed, the pair re-queued");
    }
    {
        Joining jn = joining_node(h, net, kJ);
        const std::size_t j = jn.j;
        jn.tr->edit = [&](std::uint64_t, std::uint8_t op, std::vector<std::vector<std::uint8_t>>& reply) {
            if (op != pb::kOpFcGetHeaders || reply.empty()) return;
            pb::HeadersReply rep;
            if (!pb::decode_fc_headers(reply[0], 0, 1u << 22, pb::kRuledLaneParams, rep).ok() || rep.headers.size() < 2) return;
            rep.first_pos += rep.headers.size() - 1;
            rep.headers.erase(rep.headers.begin(), rep.headers.end() - 1);  // one header per reply
            reply[0] = *pb::encode_fc_headers(rep, 1u << 22);
        };
        h.hello(j, s);
        const pb::JoinStep o = h[j].run_join();
        check(o.report && o.report->end == pb::AttemptEnd::NotServed && h[j].join_link(s)->strikes() == 0
                      && o.report->what.find("short") != std::string::npos,
              "tokens: one header per reply: the attempt ends at its first short reply, 0 tokens" +
                      (o.report ? std::string(": ") + o.report->what : std::string()));
    }
}

// ---------------------------------------------------------------------------
// fetchahead: one request outstanding while the attempt checks the reply it holds. Replies arrive 8 s after their
// request; a header page's checks take about 6 s; the server keeps only from its floors, ends a hold at P-53 and its
// tip moves on while it serves. The next page goes out before the page held is checked, so the gap between two
// requests is the latency, the server's hold stands and the attempt completes; the transport never holds more than one
// reply nobody asked for yet.
void fetchahead() {
    JoinNet net(900);
    const std::uint64_t L = 6000, moved = 24;  // a span whose floors are above position 1
    KatNode a(net, kJ);
    grow(a, L);
    Harness h(net);
    const std::size_t s = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, s));
    const std::vector<pb::Hash32> more = grow(a, moved);  // the server's next carriers (its tip moves while it serves)
    // a header page's size at this server: its checks take about 6 s
    std::uint64_t page_n = 0;
    {
        const std::vector<std::vector<std::uint8_t>> top = h[s].serve_getheaders(
                9999, pb::encode_fc_getheaders(pb::GetHeaders{0, pb::Hash32{}, pb::Hash32{}, 1152}), h.now).frames;
        pb::HeadersReply rep;
        if (!top.empty() && pb::decode_fc_headers(top[0], 0, 1u << 22, pb::kRuledLaneParams, rep).ok()) page_n = rep.headers.size();
        h[s].disconnect(9999);
    }
    Joining jn = joining_node(h, net, kJ);
    const std::size_t j = jn.j;
    jn.tr->prune = true;
    jn.tr->rtt_s = 8;
    const pb::JoinServeFloors f_L = h[s].serve_floors_now();
    bool grown = false;
    jn.tr->on_request = [&]() {
        if (grown || jn.tr->log.size() != 2) return;
        grown = true;
        const std::uint64_t per = h.verify_per_s;
        h.verify_per_s = 0;
        h.mon_tip = h_pos(L + moved) + 1;
        for (const pb::Hash32& id : more)
            (void)h[s].on_carrier(99, *pb::encode_fc_carrier(0, *a.bodies.get(id), pb::kRuledLaneParams.r_max));
        h.q.clear();
        h.verify_per_s = per;
    };
    h.verify_per_s = std::max<std::uint64_t>(1, page_n / 6);
    h.hello(j, s);
    const std::uint64_t t0 = h.now;
    const pb::JoinStep st = h[j].run_join();
    const pb::JoinServeFloors f_now = h[s].serve_floors_now();
    check(page_n >= 10 && grown && h[s].tree().best().pos == L + moved && f_now.headers > f_L.headers,
          "fetchahead: the server's tip moved to L + 24 while it served (header floor " + std::to_string(f_L.headers) + " -> "
                  + std::to_string(f_now.headers) + "; pages of " + std::to_string(page_n) + " headers)");
    check(st.report && st.report->end == pb::AttemptEnd::Completed && st.switched && h[j].tree().best().id == at_pos(a, L),
          "fetchahead: the attempt completes at L against the pruning server (" + std::to_string(h.now - t0) + " s)"
                  + (st.report ? std::string(": ") + rep_desc(*st.report) : std::string()));
    // the next FC_GETHEADERS went out before the page held was checked: two consecutive sends with no check between
    std::vector<std::uint64_t> hdr_rx;
    for (const KatTransport::Logged& l : jn.tr->log)
        if (l.op == pb::kOpFcGetHeaders) hdr_rx.push_back(l.rx);
    std::size_t unchecked = 0;
    for (std::size_t i = 2; i < hdr_rx.size(); ++i) unchecked += hdr_rx[i] == hdr_rx[i - 1] ? 1 : 0;
    check(hdr_rx.size() >= 3 && unchecked >= 1 && jn.tr->peak_pending <= 1,
          "fetchahead: a header page named ahead went out before the page held was checked (" + std::to_string(unchecked)
                  + " of " + std::to_string(hdr_rx.size()) + "); at most one reply outstanding (peak "
                  + std::to_string(jn.tr->peak_pending) + ")");
    const std::size_t car = jn.tr->requests_of(pb::kOpFcGetCarrier);
    const std::uint64_t named = h[j].join_link(s) != nullptr ? h[j].join_link(s)->ahead_carriers_taken() : 0;
    check(car >= 3 && named + 3 >= car,
          "fetchahead: every FC_GETCARRIER batch of the replay after the first named before the batch held was placed ("
                  + std::to_string(named) + " of " + std::to_string(car) + ")");
}

// Headers first at node `to` from server `from`: FC_GETHEADERS(from the held fork, stop) and the server's pages until
// the node decides.
pb::PathbNode::HeadersOutcome headers_first(Harness& h, std::size_t to, std::size_t from, const pb::Hash32& fork,
                                            const pb::Hash32& stop) {
    pb::PathbNode::HeadersOutcome o;
    h.q.clear();
    if (!h[to].request_headers(from, fork, stop, 8000, h.now)) return o;
    for (int page = 0; page < 1000 && !h.q.empty(); ++page) {
        const Msg req = h.q.front();
        h.q.pop_front();
        if (req.frame.empty() || req.frame[0] != pb::kOpFcGetHeaders) continue;
        const std::vector<std::vector<std::uint8_t>> r = h[from].serve_getheaders(to, req.frame, h.now).frames;
        if (r.empty()) break;
        o = h[to].on_headers(from, r.at(0), h.now);
        if (o.kind != pb::PathbNode::HeadersOutcome::Kind::Continue) break;
    }
    return o;
}

// ---------------------------------------------------------------------------
// deep (D37; JC-6 / B-1; 3.3a): a full node whose own chain is A. b forks from a at 3,000; a holds b's carriers to
// 3,560 as a side branch at or above its base, then a's base passes 3,000; b heavier. Headers first from b's server:
// the fork below the journal base -> the joiner path, b's tip with that server a candidate; the attempt runs while A
// builds templates, judges and relays a carrier (a switch by its journal from A's own carrier, its receipt re-pended
// and watched); the fork with A's BEST chain (not the held side top) decides: in scope, rule (4) replaces A, the lost
// count = A's open-bin placements; the adoption clears the re-pend watch.
void deep() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    ChainShape sb;
    sb.nonce0 = 7000000;
    KatNode a(net, kJ);
    grow(a, 3000);
    const pb::Hash32 fork = at_pos(a, 3000);
    KatNode b(a);
    std::uint64_t placed = 0;
    for (int i = 0; i < 560; ++i) {
        grow(a, 2);
        const std::vector<pb::Hash32> ids = grow(b, 1, sb);
        if (!ids.empty() && admit_place(a, *b.bodies.get(ids.back())).placed) ++placed;
    }
    const pb::Hash32 q = b.store.best_tip();  // the held side top
    grow(a, 4200 - a.store.tip_pos());
    grow(b, 4700 - b.store.tip_pos(), sb);
    Harness h(net);
    const std::size_t fa = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, fa));
    const std::size_t fb = h.nodes.size();
    h.nodes.push_back(server_from(h, b, kJ, fb));
    const std::vector<pb::Hash32> a_next = grow(a, 1);  // a's next carrier, relayed to A while the attempt runs
    h.mon_tip = h_pos(4201) + 1;
    KatTransport tr(h, fa);
    h[fa].set_join_transport(&tr);
    // an own carrier of A at a_next's position with a higher id: a_next's placement while the attempt runs switches A
    // by its journal, A's own receipt re-pended and watched; the adoption clears the watch
    std::optional<pb::PathbJob> oj;
    std::uint32_t on = 0;
    for (std::uint32_t n = 40; n < 400 && !oj; ++n) {
        std::optional<pb::PathbJob> j = h.job(fa, 0, n);
        if (!j) break;
        pb::ReceiptBodyV3 rb = j->body;
        rb.blob.nonce = n;
        if (a_next.at(0) < pb::receipt_id(rb)) {
            oj = j;
            on = n;
        }
    }
    const bool own_placed = oj && h[fa].on_own_share(*oj, on, pb::Hash32{}).action == pb::NodeAction::Placed;
    h.q.clear();
    const pb::CarrierNode* qn = h[fa].tree().find(q);
    const std::uint64_t base = h[fa].store().base_pos();
    check(placed == 560 && qn != nullptr && h[fa].store().best_at(qn->pos) != q && base > 3000 && qn->pos >= base,
          "deep: A holds b's carriers to " + std::to_string(qn ? qn->pos : 0) + " as a side branch at or above its base "
                  + std::to_string(base) + "; the fork 3,000 lies below it");
    const pb::HelloCheck hc = h.hello(fa, fb);
    check(hc.verdict == pb::HelloVerdict::Accept && h[fa].joiner().queue().size() == 0 && h[fa].join_link(fb) != nullptr,
          "deep: B's HELLO accepted; a full node offers no candidate on a HELLO (headers first decide)");
    const pb::PathbNode::HeadersOutcome o = headers_first(h, fa, fb, fork, b.store.best_tip());
    check(o.kind == pb::PathbNode::HeadersOutcome::Kind::JoinerPath && o.fork_pos == 3000 && h[fa].joiner().queue().size() == 1,
          "deep: heavier by its headers, forked below the journal base: the joiner path; b's tip with B a candidate "
          "(kind " + std::to_string(static_cast<int>(o.kind)) + ", queued " + std::to_string(h[fa].joiner().queue().size()) + ")");
    // 3.3a: while the attempt runs A builds templates, places a relayed carrier and floods it
    bool during = false, attempting = false, flooded = false;
    pb::TemplateStatus tst = pb::TemplateStatus::RestsOnClaims;
    pb::NodeAction placed_action = pb::NodeAction::None;
    std::uint64_t lost_expected = 0;
    std::size_t watched = 0;
    tr.on_request = [&]() {
        if (during || tr.log.size() != 3) return;
        during = true;
        attempting = h[fa].attempting();
        tst = h[fa].make_template(h.now).status;
        h.q.clear();
        placed_action = h[fa].on_carrier(99, *pb::encode_fc_carrier(0, *a.bodies.get(a_next.at(0)), pb::kRuledLaneParams.r_max)).action;
        placed_action = h[fa].tree().best().id == a_next.at(0) ? placed_action : pb::NodeAction::None;
        for (const Msg& m : h.q) flooded = flooded || (m.from == fa && !m.frame.empty() && m.frame[0] == pb::kOpFcCarrier);
        h.q.clear();
        lost_expected = pb::open_bin_placements(h[fa].store());
        watched = h[fa].repend_watch_size();
    };
    const pb::U128 ours = h[fa].tree().best().cum_work, theirs = b.tree.best().cum_work;  // both from position 1
    const pb::JoinStep st = h[fa].run_join();
    check(during && attempting && tst == pb::TemplateStatus::Ok && own_placed && placed_action == pb::NodeAction::Switched
                  && flooded && watched == 1,
          "deep: while the attempt runs A builds a template, places a relayed carrier (a switch by its journal from its own "
          "carrier, the own receipt re-pended and watched) and relays it (template "
                  + std::to_string(static_cast<int>(tst)) + ", action " + std::to_string(static_cast<int>(placed_action)) +
                  ", watched " + std::to_string(watched) + ")");
    check(st.report && st.report->end == pb::AttemptEnd::Completed && st.sw.replaced && st.switched,
          "deep: the fork with A's best chain, not the held side top, decides: below A's base, in scope; rule "
          "(4) replaces A" + (st.report ? std::string(": ") + rep_desc(*st.report) : std::string()));
    check(st.sw.weighed.by == pb::WeighedBy::Fork && st.sw.weighed.theirs == theirs && st.sw.weighed.ours == ours
                  && h[fa].switch_counts().weighed == pb::WeighedBy::Fork
                  && pb::weighed_line(st.sw.weighed) == "relay: two chains weighed by their work above the last share they have "
                                                        "in common (weighed=fork): this node's " + std::to_string(ours.lo) +
                                                                ", the peer's " + std::to_string(theirs.lo) +
                                                                ": the peer's is taken",
          "deep: the fork stands in both trees: the work above it decides, in the measure of a tree that holds both, A's best "
          "that of the moment the attempt took its L: " + pb::weighed_line(st.sw.weighed));
    check(pb::weighed_line(pb::Weighed{pb::WeighedBy::Height, pb::U128{7, 1}, pb::U128{0, 0}, false}) ==
                  "relay: two chains weighed by their work at the Monero heights that both count (weighed=height): this node's "
                  "0, the peer's 18446744073709551623: this node's stays",
          "deep: the log line of rule (4), a sum above 64 bits and one of nothing");
    check(lost_expected > 0 && st.sw.lost == lost_expected,
          "deep: the lost count = the replaced own chain's open-bin placements (" + std::to_string(st.sw.lost) + " of "
                  + std::to_string(lost_expected) + ")");
    check(h[fa].repend_watch_size() == 0,
          "deep: the adoption cleared the re-pend watch (" + std::to_string(h[fa].repend_watch_size()) + ")");
    check(h[fa].switch_counts().joiner_switches == 1 && h[fa].switch_counts().joiner_adopted == 0
                  && h[fa].switch_counts().joiner_lost == lost_expected,
          "deep: the node counts the joiner-path switch (" + std::to_string(h[fa].switch_counts().joiner_switches) +
                  ") and its lost placements (" + std::to_string(h[fa].switch_counts().joiner_lost) + ")");
    check(h[fa].joined() != nullptr && h[fa].tree().best().id == b.store.best_tip()
                  && digest_wo_work(h[fa].lane_digest()) == digest_wo_work(h[fb].lane_digest()) && !h[fa].attempting(),
          "deep: the node runs on the adopted state at b's tip (lane digest == B's, work from its root)");
    std::printf("  deep: %.1f s\n", secs_since(t0));
}

// ---------------------------------------------------------------------------
// partition (C-23; ruling 47 (a), E-82): the full node's own chain as A, a fork at 2,000 below A's base and below the
// server's header floor (a server keeping only from its P-51 floors). The scope scan asks no header below
// x0(L') - N_rt; the candidate is in scope and rule (4) replaces A.
void partition() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    KatNode a(net, kJ);
    grow(a, 2000);
    KatNode b(a);
    grow(a, 2000);
    ChainShape sb;
    sb.nonce0 = 6000000;
    grow(b, 7000, sb);
    Harness h(net);
    const std::size_t fa = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, fa));
    const std::size_t fb = h.nodes.size();
    h.nodes.push_back(server_from(h, b, kJ, fb));
    KatTransport tr(h, fa);
    tr.prune = true;
    h[fa].set_join_transport(&tr);
    h.mon_tip = h_pos(9000) + 1;
    (void)h.hello(fa, fb);
    const pb::NodeEventResult own = h.mine(fa, 0, 31, false);  // an own carrier on A (watched; orphaned by rule (4))
    const pb::JoinServeFloors f = h[fb].serve_floors_now();
    const std::uint64_t base = h[fa].store().base_pos();
    check(f.headers > base && base > 2000,
          "partition: the fork 2,000 lies below A's base " + std::to_string(base) + " and below the server's header floor "
                  + std::to_string(f.headers));
    const pb::PathbNode::HeadersOutcome o = headers_first(h, fa, fb, at_pos(a, 2000), b.store.best_tip());
    h.q.clear();
    const pb::JoinStep st = h[fa].run_join();
    check(o.kind == pb::PathbNode::HeadersOutcome::Kind::JoinerPath && st.report && st.report->end == pb::AttemptEnd::Completed
                  && st.sw.replaced && h[fa].tree().best().id == b.store.best_tip(),
          "partition: the scan asks no header below x0(L') - N_rt; the fork below it, in scope; rule (4) replaces A (kind "
                  + std::to_string(static_cast<int>(o.kind)) + ")"
                  + (st.report ? std::string(": ") + rep_desc(*st.report) : std::string(": no attempt")));
    check(own.action == pb::NodeAction::Placed && h[fa].own_carriers() == 1 && h[fa].own_orphaned() == 1
                  && h[fa].own_watch_size() == 0,
          "partition: A's own carrier was watched and the joiner switch orphaned it (" +
                  std::to_string(h[fa].own_orphaned()) + "); the watch is empty (" + std::to_string(h[fa].own_watch_size()) +
                  ")");
    std::printf("  partition: %.1f s\n", secs_since(t0));
}

// A node joined at L from a server holding a's chain (J: the joining node's P-01).
struct Joined {
    std::size_t s = 0;  // the server
    Joining jn;
    bool ok = false;
};
Joined join_at(Harness& h, const JoinNet& net, KatNode& a, std::uint64_t J) {
    Joined o;
    o.s = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, o.s));
    o.jn = joining_node(h, net, J);
    h.hello(o.jn.j, o.s);
    const pb::JoinStep st = h[o.jn.j].run_join();
    o.ok = st.switched && h[o.jn.j].joined() != nullptr && h[o.jn.j].tree().best().id == a.store.best_tip();
    return o;
}

// omitownspan: a copy of a carrier's own receipt with another tip is never counted against the carrier. A node joined
// at L does not run #12 for a tip below x1 (D35), so the copy's id does not bind its tip there. The server mines c on L;
// copies of c's own body with the tip moved into the claimed span (and one near L) are refused at admission by the
// freshness row (the span lies more than F + Fresh Monero heights below L). Held pending anyway (put in the pending set),
// the copy is not counted when c reaches the joined node with room: 0 omissions.
void omitownspan() {
    JoinNet net(900);
    const std::uint64_t L = 4704;
    KatNode a(net, kJ);
    grow(a, L);
    Harness h(net);
    Joined jd = join_at(h, net, a, kJ);
    check(jd.ok && !h[jd.jn.j].joined()->young, "omitownspan: joined at L (not young)");
    if (!jd.ok) return;
    const std::size_t j = jd.jn.j, s = jd.s;
    const pb::JoinedState& js = *h[j].joined();
    h.mon_tip = h_pos(L) + 1;
    const pb::NodeEventResult rc = h.mine(s, 1, 77, false);  // c on L at the server
    h.q.clear();
    const pb::CarrierBodyV3 cb = *h[s].bodies().get(h[s].tree().best().id);
    bool refused = rc.action == pb::NodeAction::Placed;
    for (const std::uint64_t tp : {js.x1 - 1, js.x0, L - 20}) {
        pb::ReceiptBodyV3 copy = cb.own;
        copy.side.tip = at_pos(a, tp);
        const std::vector<pb::NodeEventResult> rr =
                h[j].on_receipts(s, *pb::encode_fb_receipts(0, std::vector<pb::ReceiptBodyV3>{copy}, pb::kRuledLaneParams));
        refused = refused && pb::receipt_id(copy) == pb::receipt_id(cb.own) && rr.size() == 1 &&
                  rr[0].admit.verdict == pb::AdmitVerdict::Refuse && rr[0].admit.row == pb::RowId::R20;
    }
    check(refused && h[j].pending().size() == 0,
          "omitownspan: copies of c's own body with a tip in the claimed span (below x1 " + std::to_string(js.x1) +
                  ") or near L are refused by the freshness row");
    pb::ReceiptBodyV3 copy = cb.own;
    copy.side.tip = at_pos(a, js.x1 - 1);
    pb::PathbNodeTestAccess::add_pending(h[j], pb::PendingReceipt{pb::receipt_id(copy), copy,
                                                                  h[j].receipt_origin(cb.own).value_or(0), js.x1 - 1, 0});
    const bool held = h[j].pending().size() == 1;
    const pb::NodeEventResult r = h[j].on_carrier(s, *pb::encode_fc_carrier(0, cb, pb::kRuledLaneParams.r_max));
    check(held && r.admit.verdict == pb::AdmitVerdict::AdmitCarrier && cb.carried.empty() && r.omitted == 0,
          "omitownspan: a pending copy of c's own receipt with a tip below x1: c is not charged for it (" +
                  std::to_string(r.omitted) + ")");
}

// ---------------------------------------------------------------------------
// splitrows: 1,000 shares two Monero blocks apart (the way back from a pause), then 4,000 level ones; the node prunes at
// the default depth, and Monero is so far ahead that its index holds no row but those from the node's floor up
// (monero_rows_floor). The heavier branch forks one position below its journal's base, so the node has to join it. The
// join asks for the headers down to position 1, and for the Monero block of each. The rows of the root's window alone
// begin above them.
void splitrows() {
    const auto t0 = std::chrono::steady_clock::now();
    constexpr std::uint64_t CLIMB = 1000, L = CLIMB + 4000, FORK = L - kJ - 1, TOP = L + 120;
    ChainShape sa, sb;
    sa.hof = sb.hof = climb_shape(0, CLIMB);
    sb.nonce0 = 7400000;
    const JoinNet net(rows_for(sa.hof, TOP));
    KatNode a(net, kJ);
    grow(a, FORK, sa);
    KatNode b(a);
    grow(a, L - FORK, sa);
    grow(b, TOP - FORK, sb);
    struct Went {
        std::uint64_t root = 0, floor = 0;
        bool joiner = false, followed = false;
        std::string text = "no attempt";
        std::optional<pb::Hash32> waits_on;
    };
    // `whole`: the rows of the node's floor; else those of its root's window alone
    const auto went = [&](bool whole) {
        Went o;
        KeptRows kept(net);
        Harness h(net);
        h.nodes.push_back(server_from(h, a, kJ, 0, &kept));
        h.nodes.push_back(server_from(h, b, kJ, 1));
        KatTransport tr(h, 0);
        tr.prune = true;
        h[0].set_join_transport(&tr);
        h.mon_tip = sa.hof(TOP) + 1;
        o.root = h[0].prune(h.now).root;
        o.floor = whole ? h[0].monero_rows_floor().value_or(0) : sa.hof(o.root) - pb::DIFFICULTY_BLOCKS_COUNT;
        kept.from(o.floor);
        (void)h.hello(0, 1);
        o.joiner = headers_first(h, 0, 1, at_pos(a, FORK), b.store.best_tip()).kind ==
                   pb::PathbNode::HeadersOutcome::Kind::JoinerPath;
        h.q.clear();
        const pb::JoinStep st = h[0].run_join();
        if (st.report) {
            o.text = rep_desc(*st.report);
            o.waits_on = st.report->unresolved_pr;
            o.followed = st.report->end == pb::AttemptEnd::Completed && st.sw.replaced &&
                         h[0].tree().best().id == b.store.best_tip();
        }
        return o;
    };
    const Went all = went(true);
    check(all.root > 0 && all.floor < sa.hof(1) && all.joiner && all.followed,
          "splitrows: after a climb of 1,000 shares and 4,000 level ones the node joins the heavier branch over the rows it "
          "keeps (root " + std::to_string(all.root) + ", rows from b0 - " + std::to_string(kLaneB0 - all.floor) + "): " + all.text);
    const Went window = went(false);
    check(window.root == all.root && window.floor > sa.hof(1) && window.joiner && !window.followed &&
                  window.text.find("a header's P_r not resolved") != std::string::npos && window.waits_on &&
                  net.rows.block(*window.waits_on) && net.rows.block(*window.waits_on)->height < window.floor,
          "splitrows: the control: over the rows of its root's window alone (from b0 + " +
                  std::to_string(window.floor - kLaneB0) + ") the attempt ends on a header's Monero block under them: " + window.text);
    std::printf("  splitrows: %.1f s\n", secs_since(t0));
}

// ---------------------------------------------------------------------------
// joinagain: a node joined at 6,000 in a pool that climbed from its share 1,512 to its share 2,664, so that the claimed
// prefix lies under the climb and the root on top of it. Its first record is the prefix's start; the join read one header
// more, two blocks lower. A new node over the rows the joined one keeps makes the same join; without the lowest of them it
// does not.
void joinagain() {
    const auto t0 = std::chrono::steady_clock::now();
    constexpr std::uint64_t L = 6000, FROM = 1512;
    ChainShape sa;
    sa.hof = climb_shape(FROM, kJ);
    const JoinNet net(rows_for(sa.hof, L));
    KatNode a(net, kJ);
    grow(a, L, sa);
    KeptRows whole(net), less(net);  // they outlive the nodes that read them
    std::vector<std::unique_ptr<KatTransport>> links;
    Harness h(net);
    const Joined jd = join_at(h, net, a, kJ);
    check(jd.ok && !h[jd.jn.j].joined()->young, "joinagain: joined at 6,000 (not young)");
    if (!jd.ok) return;
    const pb::PathbNode& n = h[jd.jn.j];
    const std::uint64_t first = n.store().first_record_pos(), root = n.tree().genesis().pos;
    const std::uint64_t floor = n.chain_rows_floor().value_or(0);  // its chain's own (after a first join: shutout)
    check(first == 360 && sa.hof(first - 1) + pb::kFreshMax == sa.hof(first) && floor == sa.hof(first - 1) - 1 &&
                  floor < sa.hof(root) - pb::DIFFICULTY_BLOCKS_COUNT,
          "joinagain: the joined node keeps the rows from the Monero block of the header below its first record (position " +
                  std::to_string(first) + ", rows from b0 + " + std::to_string(floor - kLaneB0) + ", the root " +
                  std::to_string(root) + ")");
    const auto again = [&](const KeptRows& kept, std::string& text) {
        Joining jn = joining_node(h, net, kJ, &kept);
        h.hello(jn.j, jd.s);
        const pb::JoinStep st = h[jn.j].run_join();
        text = st.report ? rep_desc(*st.report) : std::string("no attempt");
        links.push_back(std::move(jn.tr));
        return st.switched && h[jn.j].tree().best().id == a.store.best_tip();
    };
    std::string with, without;
    whole.from(floor);
    less.from(floor + 1);
    const bool made = again(whole, with), short_of_one = again(less, without);
    check(made, "joinagain: a new node over those rows makes the same join: " + with);
    check(!short_of_one && without.find("a header's P_r not resolved") != std::string::npos,
          "joinagain: with the lowest of them gone it does not: " + (short_of_one ? std::string("it did") : without));
    std::printf("  joinagain: %.1f s\n", secs_since(t0));
}

// ---------------------------------------------------------------------------
// shutout: a new node in a split. The two sides part at 4,700, after a climb. The lighter side a goes on level to 6,000; the
// heavier one b finds its shares faster, a Monero block for 96 of them: its shares weigh more, and it stands lower and on
// older blocks. The node joins a first. The headers of b reach under the rows that a's chain asks for: over those alone the
// second join ends on a missing Monero block and the node stays on the lighter side; over the rows it keeps after a first
// join (PathbNode::monero_rows_floor) it takes b. The floor of before ends by itself 1,152 shares above the tip it joined.
void shutout() {
    constexpr std::uint64_t L = 6000, FROM = 1512, FORK = 4700, TOP = 5880;
    ChainShape sa, sb;
    sa.hof = climb_shape(FROM, kJ);
    sb.hof = [level = sa.hof](std::uint64_t x) { return x <= FORK ? level(x) : level(FORK) + (x - FORK) / 96; };
    sb.nonce0 = 7600000;
    const JoinNet net(rows_for(sa.hof, L + kJ));
    KatNode a(net, kJ);
    grow(a, FORK, sa);
    KatNode b(a);
    grow(a, L - FORK, sa);
    grow(b, TOP - FORK, sb);
    KatNode later(a);
    grow(later, kJ, sa);
    struct Went {
        std::uint64_t before = 0, held = 0, own = 0;
        bool joined = false, joiner = false, followed = false;
        std::string text = "no attempt";
    };
    // `whole`: the rows of the node's floor; else those its chain asks for by itself
    const auto went = [&](bool whole) {
        Went o;
        KeptRows kept(net);
        Harness h(net);
        h.nodes.push_back(server_from(h, a, kJ, 0));
        h.nodes.push_back(server_from(h, b, kJ, 1));
        h.mon_tip = sa.hof(L) + 1;
        const Joining jn = joining_node(h, net, kJ, &kept);
        pb::PathbNode& n = h[jn.j];
        o.before = n.monero_rows_floor().value_or(0);
        h.hello(jn.j, 0);
        const pb::JoinStep one = n.run_join();
        o.joined = one.switched && n.tree().best().id == a.store.best_tip();
        o.held = n.monero_rows_floor().value_or(0);
        o.own = n.chain_rows_floor().value_or(0);
        const std::uint64_t floor = whole ? o.held : o.own;
        if (kept.rows.rows.count(mon_block(floor)) != 0) kept.from(floor);
        (void)h.hello(jn.j, 1);
        o.joiner = headers_first(h, jn.j, 1, at_pos(a, FORK), b.store.best_tip()).kind ==
                   pb::PathbNode::HeadersOutcome::Kind::JoinerPath;
        h.q.clear();
        const pb::JoinStep two = n.run_join();
        if (two.report) {
            o.text = rep_desc(*two.report);
            o.followed = two.report->end == pb::AttemptEnd::Completed && two.sw.replaced && n.tree().best().id == b.store.best_tip();
        }
        return o;
    };
    const Went all = went(true), alone = went(false);
    check(all.joined && all.held == all.before && all.held < all.own && all.joiner && all.followed,
          "shutout: after its first join the node keeps the rows of before (from b0 - " + std::to_string(kLaneB0 - all.held) +
                  ", its chain alone from b0 + " + std::to_string(all.own - kLaneB0) + ") and joins the heavier side: " + all.text);
    check(alone.joined && alone.joiner && !alone.followed && alone.text.find("a header's P_r not resolved") != std::string::npos,
          "shutout: the control: over the rows its chain asks for by itself it cannot: " + alone.text);

    Harness h(net);
    Joined jd = join_at(h, net, a, kJ);
    pb::PathbNode& n = h[jd.jn.j];
    const std::uint64_t held = n.monero_rows_floor().value_or(0), own = n.chain_rows_floor().value_or(0);
    h.mon_tip = sa.hof(L + kJ) + 1;
    const auto feed = [&](std::uint64_t from, std::uint64_t to) {
        for (std::uint64_t x = from; x <= to; ++x)
            (void)n.on_carrier(jd.s, *pb::encode_fc_carrier(0, *later.bodies.get(at_pos(later, x)), pb::kRuledLaneParams.r_max));
        h.q.clear();
        return n.tree().best().pos == to;
    };
    const bool near = jd.ok && feed(L + 1, L + kJ - 1);
    const bool stands = held < own && n.monero_rows_floor().value_or(0) == held;
    const bool there = near && feed(L + kJ, L + kJ);
    check(near && stands && there && n.monero_rows_floor() == n.chain_rows_floor() && n.monero_rows_floor().value_or(0) >= own,
          "shutout: the floor of before stands for 1,151 shares and ends by itself at the next one");
}

// ---------------------------------------------------------------------------
// x1 (3.3a after a join): a joined node (P-01 4,000: its journal base below its x1) and a heavier branch forking at
// 2,400, at or below x1 and above the base: headers first take the joiner path, no body fetched; rule (4) replaces A.
void x1() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    const std::uint64_t L = 4704, f = 2400;
    ChainShape sb;
    sb.nonce0 = 7100000;
    KatNode a(net, kJ);
    grow(a, f);
    KatNode b(a);
    grow(a, L - f);
    grow(b, L + 120 - f, sb);
    Harness h(net);
    Joined jd = join_at(h, net, a, 4000);
    check(jd.ok, "x1: joined at L with P-01 4,000");
    if (!jd.ok) return;
    const std::size_t j = jd.jn.j;
    const pb::JoinedState& js = *h[j].joined();
    const std::uint64_t base = h[j].store().base_pos();
    check(!js.young && f <= js.x1 && base < f,
          "x1: the fork 2,400 at or below x1 " + std::to_string(js.x1) + " and above the journal base " + std::to_string(base));
    const std::size_t sb_ = h.nodes.size();
    h.nodes.push_back(server_from(h, b, kJ, sb_));
    (void)h.hello(j, sb_);
    const std::size_t q_hello = h[j].joiner().queue().size();  // b's tip with B (a tip A does not hold)
    const pb::PathbNode::HeadersOutcome o = headers_first(h, j, sb_, at_pos(a, f), b.store.best_tip());
    bool bodies = false;
    for (const Msg& m : h.q) bodies = bodies || (!m.frame.empty() && m.frame[0] == pb::kOpFcGetCarrier);
    check(o.kind == pb::PathbNode::HeadersOutcome::Kind::JoinerPath && o.fork_pos == f && !bodies && q_hello == 1 && h[j].joiner().queue().size() == 1,
          "x1: heavier by its headers, forked at or below x1: the joiner path whatever its P-01, no body fetched (kind "
                  + std::to_string(static_cast<int>(o.kind)) + ", fork " + std::to_string(o.fork_pos) + ", queued "
                  + std::to_string(q_hello) + " / " + std::to_string(h[j].joiner().queue().size()) + ")");
    // by its bodies: placed as a side branch until heavier, then the joiner path (b's tip there with B a candidate)
    h.mon_tip = h_pos(b.store.tip_pos()) + 1;
    pb::NodeAction act = pb::NodeAction::None;
    std::uint64_t sent = 0;
    for (std::uint64_t x = f + 1; x <= b.store.tip_pos(); ++x) {
        act = h[j].on_carrier(sb_, *pb::encode_fc_carrier(0, *b.bodies.get(at_pos(b, x)), pb::kRuledLaneParams.r_max)).action;
        ++sent;
        if (act != pb::NodeAction::SideBranch) break;
    }
    h.q.clear();
    check(act == pb::NodeAction::JoinerPath && h[j].joiner().queue().size() == 2
                  && h[j].store().best_tip() == at_pos(a, L),
          "x1: by its bodies (" + std::to_string(sent) + "), heavier with its fork at or below x1: the joiner path, its tip "
          "with B a candidate; the store kept (action " + std::to_string(static_cast<int>(act)) + ", queued "
                  + std::to_string(h[j].joiner().queue().size()) + ")");
    h.q.clear();
    const pb::JoinStep st = h[j].run_join();
    check(st.report && st.report->end == pb::AttemptEnd::Completed && st.sw.replaced && h[j].tree().best().id == b.store.best_tip(),
          "x1: in scope (the fork at or below x1); rule (4) replaces A" + (st.report ? std::string(": ") + rep_desc(*st.report) : std::string()));
    std::printf("  x1: %.1f s\n", secs_since(t0));
}

// ---------------------------------------------------------------------------
// twogroups: the feed of the joiner KAT's `weighing`: 2,400 common shares, twelve a height; then A: 80 heights of two
// shares, 230 of twelve; B: 80 of twelve, 237 of ten and six on the next. B has more work above the fork, A more at the
// heights that both count. The fork is the lowest share of the tree that a node joined at B has. A full node and a joined
// one on each side; the one joined at B is restarted from its store. B's two stay and A's two come over, once each.
std::size_t restarted(Harness& h, const KatNet& net, MemoryKv& kv, const std::function<void(pb::PathbNodeConfig&)>& tweak,
                      pb::StoreFault& fault, bool writes = false);
void twogroups() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    const std::uint64_t f = 2400, La = f + 80 * 2 + 230 * 12, Lb = 5736;
    ChainShape sa, sb;
    sa.nonce0 = 7300000;
    sa.hof = phases(f, {{80, 2}, {230, 12}});
    sb.nonce0 = 7400000;
    sb.hof = phases(f, {{80, 12}, {238, 10}});
    KatNode a(net, kJ);
    grow(a, f);
    KatNode b(a);
    grow(a, La - f, sa);
    grow(b, Lb - f, sb);
    const pb::Hash32 fork = at_pos(a, f), tip_a = a.store.best_tip(), tip_b = b.store.best_tip();
    const auto above = [&](KatNode& n) { return pb::bound_work_minus(n.tree.best().cum_work, n.node(fork).cum_work); };
    Harness h(net);
    h.mon_tip = sb.hof(Lb) + 1;
    Joined ja = join_at(h, net, a, kJ), jb = join_at(h, net, b, kJ);
    pb::StoreFault fault = pb::StoreFault::None;
    const std::size_t rb = jb.ok ? restarted(h, net, *h.kvs.back(), {}, fault) : SIZE_MAX;
    check(ja.ok && jb.ok && rb != SIZE_MAX && h[jb.jn.j].joined()->x0 - 1 == f && h[rb].tree().genesis().pos == f
                  && h[rb].tree().best().id == tip_b && ::c2pool::xmr::native::u128_greater(above(b), above(a)),
          "twogroups: setup (a full node and a joined one at A, the same at B, the joined one at B restarted)");
    if (!ja.ok || !jb.ok || rb == SIZE_MAX) return;
    KatTransport t_full_a(h, ja.s), t_rb(h, rb);
    h[ja.s].set_join_transport(&t_full_a);
    h[rb].set_join_transport(&t_rb);
    const auto weighed = [](const pb::JoinStep& st, bool taken, const pb::U128& theirs, const pb::U128& ours) {
        return st.report && st.report->end == pb::AttemptEnd::Completed && st.sw.weighed.by == pb::WeighedBy::Fork
               && st.sw.weighed.theirs == theirs && st.sw.weighed.ours == ours && st.sw.replaced == taken && st.sw.kept != taken;
    };
    const auto tail = [](const pb::JoinStep& st) {
        return ": " + pb::weighed_line(st.sw.weighed) + (st.report ? "; " + rep_desc(*st.report) : std::string("; no attempt"));
    };
    // B's side hears A: the full node by A's headers, the joined one by A's greeting, whose tip it does not hold
    (void)h.hello(jb.s, ja.s);
    const pb::PathbNode::HeadersOutcome kb = headers_first(h, jb.s, ja.s, fork, tip_a);
    check(kb.kind == pb::PathbNode::HeadersOutcome::Kind::Keep && h[jb.s].joiner().queue().size() == 0,
          "twogroups: a full node at B keeps its chain on A's headers (kind " + std::to_string(static_cast<int>(kb.kind)) + ")");
    (void)h.hello(rb, ja.s);
    const std::size_t asked = h[rb].joiner().queue().size();
    const pb::JoinStep sb_ = h[rb].run_join();
    check(asked == 1 && weighed(sb_, false, above(a), above(b)) && h[rb].tree().best().id == tip_b,
          "twogroups: a node joined at B and restarted, offered A's tip, stays at B" + tail(sb_));
    // A's side hears B: the joined node first, then the full one
    (void)h.hello(ja.jn.j, jb.s);
    const pb::JoinStep s1 = h[ja.jn.j].run_join();
    check(s1.sw.replaced && s1.sw.weighed.by == pb::WeighedBy::Fork && s1.switched && h[ja.jn.j].tree().best().id == tip_b
                  && pb::bound_work_minus(s1.sw.weighed.theirs, s1.sw.weighed.ours) == pb::bound_work_minus(above(b), above(a)),
          "twogroups: a node joined at A goes to B" + tail(s1));
    (void)h.hello(ja.s, jb.s);
    const pb::PathbNode::HeadersOutcome ka = headers_first(h, ja.s, jb.s, fork, tip_b);
    const pb::JoinStep s2 = h[ja.s].run_join();
    check(ka.kind == pb::PathbNode::HeadersOutcome::Kind::JoinerPath && ka.fork_pos == f
                  && weighed(s2, true, b.tree.best().cum_work, a.tree.best().cum_work),
          "twogroups: a full node at A goes to B: the attempt's end says what the headers said" + tail(s2));
    bool one = true;
    for (const std::size_t i : {ja.s, ja.jn.j, jb.s, jb.jn.j, rb}) one = one && h[i].tree().best().id == tip_b;
    check(one && h[ja.s].switch_counts().joiner_switches == 1 && h[ja.jn.j].switch_counts().joiner_switches == 1
                  && h[jb.s].switch_counts().joiner_switches == 0 && h[jb.jn.j].switch_counts().joiner_switches == 0
                  && h[rb].switch_counts().joiner_switches == 0,
          "twogroups: one tip at all of them; A's two switched once each, B's never");
    std::printf("  twogroups: %.1f s\n", secs_since(t0));
}

// ---------------------------------------------------------------------------
// reask (E-72, 3.4): a joined node switches by its journal to a branch forking at L - 1 (c_L off its best chain); its
// claimed leaves (at c_L) are asked again at a carrier of the new chain and, equal, rebound to it. Those of the bins below
// its first leaf (at c_x0) are not: its own peaks prove these bins, on every branch it can switch to (this rig claims none; oldbins and oldbinsr do).
void reask() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    const std::uint64_t L = 4704;
    ChainShape sb;
    sb.nonce0 = 7200000;
    KatNode a(net, kJ);
    grow(a, L - 1);
    KatNode b(a);
    grow(a, 1);
    const std::vector<pb::Hash32> bb = grow(b, 3, sb);
    Harness h(net);
    Joined jd = join_at(h, net, a, kJ);
    check(jd.ok, "reask: joined at L");
    if (!jd.ok) return;
    const std::size_t j = jd.jn.j;
    const pb::JoinedState& js = *h[j].joined();
    const std::size_t claimed = js.claimed.size();
    const pb::Hash32 cL = at_pos(a, L);
    std::size_t at_cl = 0;
    for (const auto& [bin, at] : js.claimed) at_cl += at.id == cL ? 1 : 0;
    std::size_t above = 0;  // the claimed leaves in the store's own tree
    for (const auto& [bin, at] : js.claimed) above += h[j].store().below_first_leaf(bin) ? 0 : 1;
    h.mon_tip = h_pos(L + 2) + 1;
    bool switched = false;
    for (const pb::Hash32& id : bb)
        switched = h[j].on_carrier(77, *pb::encode_fc_carrier(0, *b.bodies.get(id), pb::kRuledLaneParams.r_max)).action
                           == pb::NodeAction::Switched
                   || switched;
    h.q.clear();
    check(claimed > 0 && at_cl > 0 && switched && h[j].store().best_tip() == bb.back(),
          "reask: a switch by the journal at L - 1 (c_L off the best chain; " + std::to_string(claimed) + " claimed leaves, "
                  + std::to_string(at_cl) + " at c_L)");
    const pb::JoinStep st = h[j].run_join();
    std::size_t rebound = 0;
    for (const auto& [bin, at] : js.claimed) {
        const pb::CarrierNode* n = h[j].tree().find(at.id);
        if (n != nullptr && n->pos > js.x1 && h[j].store().best_at(n->pos) == at.id) ++rebound;
    }
    check(above > 0 && st.reasked == above && rebound == above && !st.reask_joiner && js.claimed.size() == claimed,
          "reask: every claimed leaf from the first leaf on asked again at a carrier of the new chain, equal, rebound to it "
          "(asked " + std::to_string(st.reasked) + ", rebound " + std::to_string(rebound) + " of " + std::to_string(above) + ")");
    std::printf("  reask: %.1f s\n", secs_since(t0));
}

// ---------------------------------------------------------------------------
// adoptbelow (3.7a; RV87 N-7 (i)): a bucket below the joined MMR's start adopted after L outside an attempt enters
// the claimed leaves at its at header. claimleaf (C-23): a #13 mismatch (mmr_root) on a carrier above L at a joined
// node: ClaimLeaf, alarm + DEFER, 0 tokens, never BAN.
void adoptbelow() {
    JoinNet net(900);
    const std::uint64_t L = 4704;
    KatNode a(net, kJ);
    grow(a, L);
    Harness h(net);
    Joined jd = join_at(h, net, a, kJ);
    check(jd.ok, "adoptbelow: joined at L");
    if (!jd.ok) return;
    const std::size_t j = jd.jn.j;
    const pb::JoinedState& js = *h[j].joined();
    const std::uint64_t fl = h[j].store().first_leaf();
    const std::uint64_t bin = kLaneB0 + fl - 2;
    const pb::Hash32 cL = at_pos(a, L);
    check(fl >= 3 && js.claimed.count(bin) == 0 && js.claimed.count(bin - 1) == 0,
          "adoptbelow: two bins below the joined MMR's start, not claimed");
    h.q.clear();
    MemoryKv& kv = *h.kvs.back();
    const std::uint64_t commits = kv.commits;
    const auto on_disk = [&kv](std::uint64_t b) {
        return kv.data.count(pb::lane_keys::bbelow(0, b)) == 1 && kv.data.count(pb::store_keys::bclaim(0, b)) == 1;
    };
    const bool sent = h[j].request_buckets(jd.s, cL, bin, bin, h.now);
    h.pump();
    const auto it = js.claimed.find(bin);
    check(sent && it != js.claimed.end() && it->second.id == cL,
          "adoptbelow: the bucket adopted after L (FC_BUCKETS at c_L) enters the claimed leaves at c_L");
    check(on_disk(bin) && kv.commits == commits + 1 && kv.batch_sizes.back() == 2,
          "adoptbelow: the bin and its claim stand on the disk, by one batch (" + std::to_string(kv.commits - commits) + ")");
    const bool again = h[j].request_buckets(jd.s, cL, bin - 1, bin, h.now);
    h.pump();
    check(again && on_disk(bin - 1) && kv.commits == commits + 2 && kv.batch_sizes.back() == 2,
          "adoptbelow: a reply with a bin the node holds and one it does not writes the second only");
    // on_hello: a best tip that is a claimed node here (a prefix node below the root, a span carrier at or below x1) is
    // not bound: its leaf count is not compared; a carrier above x1 is
    {
        const pb::PathbHello ours = h[j].our_hello(1000 + j, 0);
        const auto hello_at = [&](const pb::Hash32& tip, std::uint64_t lc) {
            pb::PathbHello t = h[jd.s].our_hello(1000 + jd.s, 0);
            t.tail.best_tip = tip;
            t.tail.mmr_leaf_count = lc;
            return h[j].on_hello(jd.s, *pb::encode_pathb_hello(t), ours).verdict;
        };
        const auto lc_at = [&](std::uint64_t x) {
            return pb::bin_leaf_count(a.node(at_pos(a, x)).H, kLaneB0, pb::kRuledLaneParams.open_bins);
        };
        const pb::Hash32 pre = at_pos(a, js.x0 - 2), span = at_pos(a, js.x1), above = at_pos(a, js.x1 + 1);
        const bool held = h[j].tree().find(pre) != nullptr && h[j].tree().find(span) != nullptr;
        const pb::HelloVerdict v_pre = hello_at(pre, lc_at(js.x0 - 2) + 3);
        const pb::HelloVerdict v_span = hello_at(span, lc_at(js.x1) + 3);
        const pb::HelloVerdict v_above = hello_at(above, lc_at(js.x1 + 1) + 3);
        check(held && v_pre == pb::HelloVerdict::Accept && v_span == pb::HelloVerdict::Accept && v_above == pb::HelloVerdict::Close,
              "hello: a claimed prefix node and a span carrier at x1 are not bound (no leaf-count comparison); a carrier "
              "above x1 is (another leaf count: closed)");
    }
    // claimleaf
    h.mon_tip = h_pos(L + 1) + 1;
    const pb::CarrierBodyV3 c = carrier_on(a, cL, h_pos(L + 1), {}, 1, 4242, {},
                                           [](pb::ReceiptBodyV3& r) { r.side.mmr_root[0] ^= 1; });
    const pb::NodeEventResult r = h[j].on_carrier(jd.s, *pb::encode_fc_carrier(0, c, pb::kRuledLaneParams.r_max));
    check(r.admit.missing == pb::Missing::ClaimAlarm && r.admit.strike == 0 && r.admit.verdict != pb::AdmitVerdict::Ban
                  && r.action == pb::NodeAction::Parked && h[j].tree().best().id == cL,
          "claimleaf: a #13 mismatch above L at a joined node: ClaimLeaf, alarm + DEFER, 0 tokens, no BAN (action "
                  + std::to_string(static_cast<int>(r.action)) + ", strike " + std::to_string(r.admit.strike) + ")");
}

// ---------------------------------------------------------------------------
// e81: the header phase through PathbJoinLink against a server of our own (E-81, RULED 47 (a)): the checks on
// arrival end the attempt at the first bad page, with bounded requests and one reply outstanding; the honest pair
// queued behind completes. (5) flat unique blobs with no PoW at top position 10^12; (2) two alternating blobs (real
// PoW); flood: every FC_GETHEADERS answered with one real page, its first_pos claimed below the last, top at 10^12.
std::vector<pb::CarrierHeader> fake_chain(const KatNet& net, std::uint64_t n, int mode) {
    std::vector<pb::CarrierHeader> chain;
    pb::Hash32 parent = seq32(0x33);
    for (std::uint64_t k = 0; k < n; ++k) {
        pb::CarrierHeader h;
        pb::ReceiptBodyV3& r = h.own;
        r.blob.major = 16;
        r.blob.minor = 16;
        r.blob.timestamp = mon_ts(kAnchorH + 500) + 1;
        r.blob.prev_id = mon_block(kAnchorH + 500);
        const std::uint64_t b = mode == 1 ? k % 2 : k;
        r.blob.nonce = static_cast<std::uint32_t>(b);
        for (int i = 0; i < 8; ++i) r.blob.tree_root[i] = static_cast<std::uint8_t>(b >> (8 * i));
        r.payee = net.refs[0];
        r.side.pool_id = net.pool_id;
        r.side.payee = net.ids[0];
        r.side.t_origin = pb::kRuledLaneParams.d_min;
        r.side.tip = parent;
        r.side.give_author_bp = 10;
        r.reward_total = kReward;
        r.side.ballot = static_cast<std::uint16_t>(k);
        chain.push_back(h);
        parent = pb::receipt_id(r);
    }
    return chain;
}
struct FakeWire {
    std::vector<pb::CarrierHeader> chain;  // oldest first
    std::uint64_t top_pos = 1000000000000ull;
    std::uint64_t limit = 100;  // pages, then empty replies (a mutant without the checks ends, not at timeout)
    bool flood = false;         // every reply the top page, first_pos claimed lower each time
    std::uint64_t pages = 0;
    std::size_t served_lo = 0;
    std::uint64_t frame = 1u << 14;
    std::vector<std::vector<std::uint8_t>> answer(const std::vector<std::uint8_t>& req) {
        pb::GetHeaders q;
        if (req.empty() || req[0] != pb::kOpFcGetHeaders || !pb::decode_fc_getheaders(req, 0, q).ok()) return {};
        ++pages;
        pb::HeadersReply rep{0, 0, {}};
        if (pages <= limit) {
            std::size_t end = chain.size() - 1;
            if (!flood && q.stop != pb::Hash32{}) {
                if (served_lo == 0 || pb::receipt_id(chain[served_lo - 1].own) != q.stop) return {};
                end = served_lo - 1;
            }
            const std::size_t n = std::min<std::size_t>(q.max, end + 1);
            const std::size_t lo = end + 1 - n;
            for (std::size_t i = lo; i <= end; ++i) rep.headers.push_back(chain[i]);
            std::size_t packed = 0;
            (void)pb::encode_fc_headers(rep, frame, &packed);
            rep.headers.erase(rep.headers.begin(), rep.headers.end() - static_cast<std::ptrdiff_t>(packed));
            served_lo = end + 1 - packed;
            rep.first_pos = flood ? top_pos - pages * 1000 : top_pos - (chain.size() - 1 - served_lo);
        }
        return {*pb::encode_fc_headers(rep, frame)};
    }
};
void e81() {
    JoinNet net(900);
    KatNode a(net, kJ);
    grow(a, 600);
    struct Case {
        const char* name;
        int mode;
        bool flood;
        pb::AttemptEnd end;
    };
    for (const Case& c : {Case{"(5) no PoW", 0, false, pb::AttemptEnd::Header},
                          Case{"(2) alternating blobs", 1, false, pb::AttemptEnd::Contradiction},
                          Case{"flood", 2, true, pb::AttemptEnd::NotServed}}) {
        Harness h(net);
        const std::size_t s = h.nodes.size();
        h.nodes.push_back(server_from(h, a, kJ, s));
        Joining jn = joining_node(h, net, kJ);
        const std::size_t j = jn.j;
        const std::uint64_t fake_peer = 500;
        FakeWire fw;
        fw.frame = h.config(kat_table(net), false, kJ).headers_frame_bytes;
        if (c.flood) {
            for (std::uint64_t x = 600 - 40; x <= 600; ++x) fw.chain.push_back(pb::header_of(*a.bodies.get(at_pos(a, x))));
            fw.flood = true;
        } else {
            fw.chain = fake_chain(net, 600, c.mode);
            if (c.mode == 0)
                for (const pb::CarrierHeader& hd : fw.chain) h.bad_pow.insert(pb::receipt_id(hd.own));
        }
        std::uint64_t fake_requests = 0;
        jn.tr->fake = [&](std::uint64_t peer, const std::vector<std::uint8_t>& req) -> std::vector<std::vector<std::uint8_t>> {
            if (peer == fake_peer) {
                ++fake_requests;
                return fw.answer(req);
            }
            pb::PathbNode& sv = *h.nodes[peer];
            const std::uint8_t op = req.empty() ? 0 : req[0];
            if (op == pb::kOpFcGetHeaders) return sv.serve_getheaders(j, req, h.now).frames;
            if (op == pb::kOpFcGetCarrier) return sv.serve_getcarrier(j, req, h.now).frames;
            if (op == pb::kOpFcGetBuckets) return sv.serve_getbuckets(j, req, h.now).frames;
            return {};
        };
        // the fake server's HELLO (a server's HELLO from another peer id), then the honest server's
        const pb::PathbHello theirs = h[s].our_hello(4242, 0);
        (void)h[j].on_hello(fake_peer, *pb::encode_pathb_hello(theirs), h[j].our_hello(1000 + j, 0));
        (void)h.hello(j, s);
        const pb::JoinStep st = h[j].run_join();
        const std::string tag = std::string("e81 ") + c.name + ": ";
        check(st.report && st.report->server == fake_peer && st.report->end == c.end && st.report->strike == 0
                      && fake_requests <= 3 && jn.tr->peak_pending <= 1,
              tag + "the attempt ends at the first bad page with " + std::to_string(fake_requests)
                      + " requests and at most one reply outstanding" + (st.report ? std::string(": ") + rep_desc(*st.report) : std::string()));
        pb::JoinStep st2 = h[j].run_join();
        if (st2.report && st2.report->server == fake_peer) st2 = h[j].run_join();  // a re-queued (non-service) pair first
        check(st2.switched && h[j].tree().best().id == at_pos(a, 600), tag + "the honest pair behind it completes");
    }
}

// ---------------------------------------------------------------------------
// caps: a reply carries what was asked: FC_GETCARRIER at most n frames read and only the asked ids kept; FC_HEADERS
// one frame.
void caps() {
    JoinNet net(900);
    KatNode a(net, kJ);
    grow(a, 120);
    Harness h(net);
    const std::size_t s = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, s));
    const pb::PathbNodeConfig cfg = h.config(kat_table(net), false, kJ);
    KatTransport tr(h, 77);
    pb::BucketWindow window(cfg.bucket_policy);
    pb::PathbJoinLink link(s, tr, 0, cfg.p, cfg.buffers, cfg.headers_frame_bytes, window);
    const std::vector<pb::Hash32> ids{at_pos(a, 10), at_pos(a, 11), at_pos(a, 12)};
    tr.edit = [&](std::uint64_t, std::uint8_t op, std::vector<std::vector<std::uint8_t>>& reply) {
        if (op == pb::kOpFcGetCarrier) {
            // a body nobody asked for in place of the second frame, the asked one after it, then a garbage frame
            const std::vector<std::uint8_t> extra = *pb::encode_fc_carrier(0, *a.bodies.get(at_pos(a, 50)), pb::kRuledLaneParams.r_max);
            reply.insert(reply.begin() + 1, extra);
            reply.push_back(std::vector<std::uint8_t>{0x50, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13});
        }
        if (op == pb::kOpFcGetHeaders) reply.push_back(std::vector<std::uint8_t>{0x53, 0x02, 0x00, 0x00, 0x00, 0x00, 0x13});
    };
    const pb::CarrierFrames cf = link.carriers(ids, true, 11);
    bool asked = true;
    for (const pb::CarrierBodyV3& b : cf.bodies) asked = asked && std::find(ids.begin(), ids.end(), pb::receipt_id(b.own)) != ids.end();
    check(cf.status == pb::LinkStatus::Served && cf.bodies.size() == 2 && asked && link.strikes() == 0,
          "caps: an FC_GETCARRIER of 3 ids answered with an unasked body among 4 frames and a garbage frame after them: 3 "
          "frames read, the unasked body not kept, nothing struck (" + std::to_string(cf.bodies.size()) + " kept)");
    const pb::ChainHeaders ch = link.headers(at_pos(a, 100), 20, 11);
    check(ch.status == pb::LinkStatus::Served && ch.headers.size() == 20 && link.strikes() == 0,
          "caps: an FC_HEADERS reply with a second (garbage) frame: the first read, nothing struck");
}

// ---------------------------------------------------------------------------
// disconnect: the attempt's server disconnects while the attempt runs (an owner event between its requests): the link
// stays alive to the attempt's end, answers nothing more, the attempt ends as non-service and the pair is dropped.
void disconnect() {
    JoinNet net(900);
    KatNode a(net, kJ);
    grow(a, 4704);
    Harness h(net);
    const std::size_t s = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, s));
    Joining jn = joining_node(h, net, kJ);
    const std::size_t j = jn.j;
    bool gone = false;
    jn.tr->on_request = [&]() {
        if (gone || jn.tr->log.size() != 3) return;
        gone = true;
        h[j].disconnect(s);
    };
    h.hello(j, s);
    const pb::JoinStep st = h[j].run_join();
    check(gone && st.report && st.report->end == pb::AttemptEnd::NotServed && !st.switched && h[j].join_link(s) == nullptr
                  && h[j].joiner().queue().size() == 0 && jn.tr->log.size() <= 4,
          "disconnect: the server gone mid-attempt: its link answers nothing more, the attempt ends non-service, the "
          "pair dropped (" + std::to_string(jn.tr->log.size()) + " requests)" + (st.report ? std::string(": ") + rep_desc(*st.report) : std::string()));
}

// ---------------------------------------------------------------------------
// floors: a server keeping only from its P-51 floors at L 6,000 / 6,010 / 6,020 / 6,030 (its floor page cut at its
// header floor): the attempt asks no header below its own prefix start and completes. archival: an archival server
// (nothing pruned): the lowest header asked is the prefix start's lowest read record; the header requests one per page.
void floors() {
    JoinNet net(900);
    KatNode a(net, kJ);
    grow(a, 6000);
    for (const std::uint64_t L : {6000ull, 6010ull, 6020ull, 6030ull}) {
        if (a.store.tip_pos() < L) grow(a, L - a.store.tip_pos());
        for (const bool prune : {true, false}) {
            Harness h(net);
            const std::size_t s = h.nodes.size();
            h.nodes.push_back(server_from(h, a, kJ, s));
            Joining jn = joining_node(h, net, kJ);
            jn.tr->prune = prune;
            std::uint64_t lowest = UINT64_MAX;
            std::uint64_t pages = 0;
            jn.tr->edit = [&](std::uint64_t, std::uint8_t op, std::vector<std::vector<std::uint8_t>>& reply) {
                if (op != pb::kOpFcGetHeaders || reply.empty()) return;
                pb::HeadersReply rep;
                if (pb::decode_fc_headers(reply[0], 0, 1u << 22, pb::kRuledLaneParams, rep).ok() && !rep.headers.empty()) {
                    lowest = std::min(lowest, rep.first_pos);
                    ++pages;
                }
            };
            h.hello(jn.j, s);
            const pb::JoinStep st = h[jn.j].run_join();
            const auto rec = [&](std::uint64_t x) -> std::optional<std::uint64_t> {
                const std::optional<pb::Hash32> id = a.store.best_at(x);
                if (!id) return std::nullopt;
                return a.node(*id).H;
            };
            const pb::SpanResult sp = pb::span_bounds(pb::kRuledLaneParams, L, rec, kLaneB0);
            const pb::PreStart ps = pb::pre_start(pb::kRuledLaneParams, sp.bounds.x0, rec);
            const std::string tag = std::string(prune ? "floors" : "archival") + " at L " + std::to_string(L) + ": ";
            check(st.report && st.report->end == pb::AttemptEnd::Completed && st.switched && lowest >= ps.read_lo,
                  tag + "completes; the lowest header asked " + std::to_string(lowest) + " >= the prefix start's lowest read "
                          "record " + std::to_string(ps.read_lo) + " (" + std::to_string(pages) + " pages)"
                          + (st.report ? std::string(": ") + rep_desc(*st.report) : std::string()));
        }
    }
}

// ---------------------------------------------------------------------------
// emptystore (ruling 39 P-S4w-6): an empty store at position 0 (no load failure) queues no pair on a HELLO; it
// catches up headers first from position 0 against a server that keeps everything.
void emptystore() {
    JoinNet net(900);
    KatNode a(net, kJ);
    grow(a, 600);
    Harness h(net);
    const std::size_t s = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, s));
    const std::size_t e = h.add(kat_table(net), false, kJ);
    KatTransport tr(h, e);
    h[e].set_join_transport(&tr);
    const pb::HelloCheck hc = h.hello(e, s);
    const std::size_t queued = h[e].joiner().queue().size();
    h.mon_tip = h_pos(600) + 1;
    h.q.clear();
    // the relay node's catch-up (S4w-bc): headers first from the node's tip, the bodies of a heavier branch, again
    bool asked = true;
    for (int round = 0; round < 100 && asked && h[e].tree().best().id != a.store.best_tip(); ++round) {
        asked = h[e].request_headers(s, h[e].tree().best().id, a.store.best_tip(), 8000, h.now);
        h.pump();
    }
    check(hc.verdict == pb::HelloVerdict::Accept && queued == 0 && asked && h[e].tree().best().id == at_pos(a, 600)
                  && h[e].joiner().queue().size() == 0 && !h[e].rests_on_claims(),
          "emptystore: an empty store queues no pair on a HELLO and catches up headers first from position 0 to the "
          "server's tip (" + std::to_string(h[e].tree().best().pos) + ")");
}

// ---------------------------------------------------------------------------
// split (C-10): the attempt (attempt_join) changes nothing of the node; its outcome is applied by apply_join.
void split() {
    JoinNet net(900);
    KatNode a(net, kJ);
    grow(a, 600);
    Harness h(net);
    const std::size_t s = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, s));
    Joining jn = joining_node(h, net, kJ);
    const std::size_t j = jn.j;
    MemoryKv& kv = *h.kvs.back();
    const pb::LaneKv before = kv.data;
    h.hello(j, s);
    pb::JoinAttempted t = h[j].attempt_join();
    const bool unchanged = h[j].joined() == nullptr && h[j].rests_on_claims() && h[j].tree().best().pos == 0
                           && kv.data == before && t.attempt && t.attempt->report.end == pb::AttemptEnd::Completed;
    const pb::JoinStep st = h[j].apply_join(std::move(t));
    check(unchanged && st.switched && st.batch_written && h[j].joined() != nullptr && h[j].tree().best().id == at_pos(a, 600),
          "split: the completed attempt changes nothing of the node; apply_join adopts it and writes the batch");
}

// ---------------------------------------------------------------------------
// restart (E-38): a load failure survives a restart: the failed store is kept until an adoption, so a second start
// with --pathb-launch and no peer is a load failure again (no relaunch from genesis).
void restart() {
    JoinNet net(900);
    KatNode a(net, kJ);
    grow(a, 30);
    Harness h(net);
    for (const int failure : {0, 1}) {
        h.kvs.push_back(std::make_unique<MemoryKv>());
        MemoryKv& kv = *h.kvs.back();
        // a written store (genesis) with its failure: the poison mark, or an unreadable head
        {
            const std::size_t w = h.nodes.size();
            h.nodes.push_back(std::make_unique<pb::PathbNode>(h.config(kat_table(net), true, kJ), h.io(w), &kv));
        }
        if (failure == 0) kv.data[pb::store_keys::poison(0)] = std::string(1, '\x01');
        else kv.read_error.insert(pb::store_keys::phead(0));
        const pb::StoreFault f1 = pb::pathb_load(kv, net.pool_id, net.rules_g, load_inputs(net, kJ)).fault;
        const std::size_t n1 = h.nodes.size();
        h.nodes.push_back(std::make_unique<pb::PathbNode>(h.config(kat_table(net), true, kJ), h.io(n1), &kv, pb::PathbNode::LoadFailed{}));
        h.mon_tip = h_pos(1) + 1;
        (void)h[n1].on_carrier(77, *pb::encode_fc_carrier(0, *a.bodies.get(at_pos(a, 1)), pb::kRuledLaneParams.r_max));
        h.q.clear();
        // the restart
        const pb::LoadResult l2 = pb::pathb_load(kv, net.pool_id, net.rules_g, load_inputs(net, kJ));
        const std::size_t n2 = h.nodes.size();
        h.nodes.push_back(std::make_unique<pb::PathbNode>(h.config(kat_table(net), true, kJ), h.io(n2), &kv, pb::PathbNode::LoadFailed{}));
        check(f1 != pb::StoreFault::None && f1 != pb::StoreFault::NoHead && l2.fault == f1
                      && h[n2].make_template(h.now).status == pb::TemplateStatus::RestsOnClaims,
              std::string("restart (") + (failure == 0 ? "the poison mark" : "an unreadable head")
                      + "): the second start is the same load failure; with --pathb-launch and no peer no template (no "
                        "relaunch from genesis)");
    }
}

// ---------------------------------------------------------------------------
// j2: a node that joined and followed its chain on serves a later join: its claimed prefix headers down to E-102's
// floor, its span bodies and buckets (from memory, and from its store after a restart).
void j2() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    const std::uint64_t L = 6000, more = 120;
    KatNode a(net, kJ);
    grow(a, L);
    Harness h(net);
    Joined jd = join_at(h, net, a, kJ);
    check(jd.ok, "j2: the first node joined at L");
    if (!jd.ok) return;
    const std::size_t j = jd.jn.j;
    const std::vector<pb::Hash32> next = grow(a, more);
    h.mon_tip = h_pos(L + more) + 1;
    for (const pb::Hash32& id : next)
        (void)h[j].on_carrier(jd.s, *pb::encode_fc_carrier(0, *a.bodies.get(id), pb::kRuledLaneParams.r_max));
    h.q.clear();
    check(h[j].tree().best().id == a.store.best_tip(), "j2: the joined node followed its chain to L + 120");
    Joining k = joining_node(h, net, kJ);
    h.hello(k.j, j);
    const pb::JoinStep st = h[k.j].run_join();
    check(st.report && st.report->end == pb::AttemptEnd::Completed && st.switched && h[k.j].tree().best().id == a.store.best_tip(),
          "j2: a second node joins from the joined node" + (st.report ? std::string(": ") + rep_desc(*st.report) : std::string()));
    // the joined node restarted from its store
    MemoryKv& kv = *h.kvs[h.kvs.size() - 2];
    pb::LoadResult rl = pb::pathb_load(kv, net.pool_id, net.rules_g, load_inputs(net, kJ));
    check(rl.fault == pb::StoreFault::None && rl.state && !rl.state->prefix_headers.empty(),
          "j2: the joined store reloads with its claimed prefix headers (" + std::to_string(rl.state ? rl.state->prefix_headers.size() : 0) + ")");
    if (!rl.state) return;
    check(rl.state->caught_up, "j2: an adoption with nothing in hand writes the store's mark: caught up after the restart");
    const std::size_t r = h.nodes.size();
    h.nodes.push_back(std::make_unique<pb::PathbNode>(h.config(kat_table(net), false, kJ), h.io(r), std::move(*rl.state), nullptr));
    Joining k2 = joining_node(h, net, kJ);
    h.hello(k2.j, r);
    const pb::JoinStep st2 = h[k2.j].run_join();
    check(st2.report && st2.report->end == pb::AttemptEnd::Completed && st2.switched,
          "j2: a third node joins from the joined node restarted from its store" + (st2.report ? std::string(": ") + rep_desc(*st2.report) : std::string()));
    std::printf("  j2: %.1f s\n", secs_since(t0));
}

// ---------------------------------------------------------------------------
// below (RULED 46 S4wa-1 (b)): a joined node whose fork with a heavier chain lies below its first record (below what
// it holds): the peer's HELLO tip is a candidate, the attempt completes and rule (4) replaces A.
void below() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    const std::uint64_t L = 6000, f = 200;
    ChainShape sb;
    sb.nonce0 = 7300000;
    KatNode a(net, kJ);
    grow(a, f);
    KatNode b(a);
    grow(a, L - f);
    grow(b, L + 200 - f, sb);
    Harness h(net);
    Joined jd = join_at(h, net, a, kJ);
    check(jd.ok, "below: joined at L");
    if (!jd.ok) return;
    const std::size_t j = jd.jn.j;
    const std::uint64_t first = h[j].store().first_record_pos();
    const std::size_t sb_ = h.nodes.size();
    h.nodes.push_back(server_from(h, b, kJ, sb_));
    (void)h.hello(j, sb_);
    h.mon_tip = h_pos(L + 200) + 1;
    const pb::JoinStep st = h[j].run_join();
    check(f < first && st.report && st.report->end == pb::AttemptEnd::Completed && st.sw.replaced
                  && h[j].tree().best().id == b.store.best_tip(),
          "below: the fork " + std::to_string(f) + " below the first record " + std::to_string(first)
                  + ": a candidate; rule (4) replaces A" + (st.report ? std::string(": ") + rep_desc(*st.report) : std::string()));
    std::printf("  below: %.1f s\n", secs_since(t0));
}

// ---------------------------------------------------------------------------
// scopepow: a joined node offered a server 5 positions ahead whose new top header fails its PoW, the fork with A above
// x1 and at or above A's base: (5) on the top page runs before A's checks and the scope, so the attempt ends Header,
// the server excluded with its pairs, 0 tokens (not OutOfScope).
void scopepow() {
    JoinNet net(900);
    const std::uint64_t L = 4704;
    KatNode a(net, kJ);
    grow(a, L);
    Harness h(net);
    Joined jd = join_at(h, net, a, kJ);
    check(jd.ok, "scopepow: joined at L");
    if (!jd.ok) return;
    const std::size_t j = jd.jn.j;
    const std::vector<pb::Hash32> more = grow(a, 5);
    const std::size_t s2 = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, s2));
    h.bad_pow.insert(more.back());
    h.hello(j, s2);
    const std::size_t q0 = h[j].joiner().queue().size();
    const pb::JoinStep o = h[j].run_join();
    check(q0 == 1 && o.report && o.report->end == pb::AttemptEnd::Header && o.report->strike == 0
                  && h[j].joiner().queue().excluded(s2),
          "scopepow: a top page failing its PoW at a joined node (fork above x1): the attempt ends at (5), the server "
          "excluded, 0 tokens" + (o.report ? std::string(": ") + rep_desc(*o.report) : std::string()));
}


// ---------------------------------------------------------------------------
// The bound-work lower edge of a joined node (K_BLO = x1 + 1) and its work below a prune floor (K_BWORK).

// The keys of `kv` under `prefix`.
std::size_t count_prefix(const MemoryKv& kv, const std::string& prefix) {
    std::size_t n = 0;
    for (auto it = kv.data.lower_bound(prefix); it != kv.data.end() && it->first.compare(0, prefix.size(), prefix) == 0; ++it) ++n;
    return n;
}

// A joining node whose configuration `tweak` changes.
Joining joining_node_cfg(Harness& h, const KatNet& net, std::uint64_t J, const std::function<void(pb::PathbNodeConfig&)>& tweak) {
    Joining o;
    h.kvs.push_back(std::make_unique<MemoryKv>());
    o.j = h.nodes.size();
    pb::PathbNodeConfig c = h.config(kat_table(net), false, J);
    if (tweak) tweak(c);
    h.nodes.push_back(std::make_unique<pb::PathbNode>(c, h.io(o.j), h.kvs.back().get(), pb::PathbNode::LoadFailed{}));
    o.tr = std::make_unique<KatTransport>(h, o.j);
    h[o.j].set_join_transport(o.tr.get());
    return o;
}

// The node of `kv` restarted (its configuration from `tweak`; `writes`: it writes to kv); SIZE_MAX: a load failure.
std::size_t restarted(Harness& h, const KatNet& net, MemoryKv& kv, const std::function<void(pb::PathbNodeConfig&)>& tweak,
                      pb::StoreFault& fault, bool writes) {
    pb::LoadResult rl = pb::pathb_load(kv, net.pool_id, net.rules_g, load_inputs(net, kJ));
    fault = rl.fault;
    if (!rl.state) return SIZE_MAX;
    const std::size_t r = h.nodes.size();
    pb::PathbNodeConfig c = h.config(kat_table(net), false, kJ);
    if (tweak) tweak(c);
    h.nodes.push_back(std::make_unique<pb::PathbNode>(c, h.io(r), std::move(*rl.state), writes ? &kv : nullptr));
    return r;
}

// The daemon's start over a copy of `from` with --journal-depth `asked`: the depths it loaded at, the node it builds
// (launched: it builds templates with no peer) and that node's status line ("": none).
struct RaisedStart {
    pb::StoreStart what = pb::StoreStart::Failed;
    std::uint64_t depth = 0;
    std::vector<std::uint64_t> loads;
    std::size_t r = SIZE_MAX;
    std::string line;
};
RaisedStart raised_start(Harness& h, const KatNet& net, const MemoryKv& from, std::uint64_t asked) {
    RaisedStart o;
    h.kvs.push_back(std::make_unique<MemoryKv>(from));
    MemoryKv& kv = *h.kvs.back();
    pb::StoreForStart st = pb::load_store_for_start(
            [&](std::uint64_t depth) {
                o.loads.push_back(depth);
                return pb::pathb_load(kv, net.pool_id, net.rules_g, load_inputs(net, depth));
            },
            pb::journal_j0(pb::kRuledLaneParams, pb::kSealDepth), asked);
    o.what = st.what;
    o.depth = st.depth;
    if (!st.lr.state) return o;
    o.r = h.nodes.size();
    pb::PathbNodeConfig cfg = h.config(kat_table(net), true, asked);
    pb::configure_depths(cfg, st, asked);
    h.nodes.push_back(std::make_unique<pb::PathbNode>(cfg, h.io(o.r), std::move(*st.lr.state), &kv));
    o.line = pb::journal_depth_line(h[o.r].store().tip_pos(), h[o.r].rewind_base(), asked).value_or("");
    return o;
}

// The started node r against the session's node j and the node `s` that holds the whole chain a: the lane digest and
// the window at the best tip of j, the next block's coinbase outputs of s.
bool same_next(Harness& h, std::size_t r, std::size_t j, std::size_t s, const KatNode& a) {
    if (r == SIZE_MAX) return false;
    const pb::Hash32 tip = a.tree.best().id;
    const pb::FollowerBranchView mon(a.net->rows);
    const auto window = [&](std::size_t i) {
        return pb::evaluate_window_at(h[i].store(), tip, a.prev_of(tip), mon, 16, a.net->author_id);
    };
    const pb::TipWindow wr = window(r), wj = window(j);
    const std::optional<pb::PathbJob> jr = h.job(r, 1, 8800), js = h.job(s, 1, 8800);
    return h[r].lane_digest() == h[j].lane_digest() && wr.ok() && wj.ok() && wr.window_root == wj.window_root
           && wr.mmr_root == wj.mmr_root && jr && js && jr->tip == tip && !jr->miner_tx.outs.empty()
           && jr->miner_tx.outs == js->miner_tx.outs;
}

// F-6's shape against a node whose prune root is `root` (store `kv`): A's work from a height `h_c` below the root,
// w + 2 more there and w + 1 less at the root's next height, w = the work below the floor at the root's height.
// Counted from x1 + 1 it replaces A; counted from the root's height it would not.
pb::BoundWork candidate_below(const pb::BoundWork& a, MemoryKv& kv, std::uint64_t h_root, std::uint64_t h_c, bool& shaped) {
    pb::U128 w{};
    if (const auto it = kv.data.find(pb::store_keys::bwork(0, h_root)); it != kv.data.end())
        if (const auto e = pb::decode_bwork(it->second)) w = e->second;
    const pb::U128 less = ::c2pool::xmr::native::u128_add(w, pb::U128{1, 0});
    const pb::U128 more = ::c2pool::xmr::native::u128_add(less, pb::U128{1, 0});
    pb::BoundWork c;
    for (auto it = a.at.lower_bound(h_c); it != a.at.end(); ++it) c.at[it->first] = it->second;
    shaped = c.at.count(h_root + 1) != 0 && !::c2pool::xmr::native::u128_less(c.at[h_root + 1], less) && h_c < h_root;
    c.at[h_c] = ::c2pool::xmr::native::u128_add(c.at[h_c], more);
    if (shaped) c.at[h_root + 1] = pb::bound_work_minus(c.at[h_root + 1], less);
    return c;
}

// The joined node j follows a's chain from its tip to a's tip.
void follow(Harness& h, std::size_t j, std::size_t s, const KatNode& a) {
    for (std::uint64_t x = h[j].store().tip_pos() + 1; x <= a.store.tip_pos(); ++x) {
        h.mon_tip = std::max<std::uint64_t>(h.mon_tip, h_pos(x) + 1);
        (void)h[j].on_carrier(s, *pb::encode_fc_carrier(0, *a.bodies.get(at_pos(a, x)), pb::kRuledLaneParams.r_max));
    }
    h.q.clear();
}

void bwjoin() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(1000);
    const std::uint64_t L = 6000;
    KatNode a(net, kJ);
    grow(a, L);
    Harness h(net);
    // --pathb-body-keep 10: the prune root rises above x1 + 1
    const std::function<void(pb::PathbNodeConfig&)> keep10 = [](pb::PathbNodeConfig& c) { c.body_keep = 10; };
    Joined jd;
    jd.s = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, jd.s));
    jd.jn = joining_node_cfg(h, net, kJ, keep10);
    h.hello(jd.jn.j, jd.s);
    const pb::JoinStep js0 = h[jd.jn.j].run_join();
    jd.ok = js0.switched && h[jd.jn.j].joined() != nullptr && h[jd.jn.j].tree().best().id == a.store.best_tip();
    check(jd.ok, "bwjoin: joined at L");
    if (!jd.ok) return;
    const std::size_t j = jd.jn.j;
    MemoryKv& kv = *h.kvs.back();
    const pb::JoinedState& js = *h[j].joined();
    const std::uint64_t x0 = js.x0, x1 = js.x1;
    const auto p0 = h[j].bound_work_a();
    std::printf("  bwjoin: x0 %llu x1 %llu base %llu root %llu tip %llu floors %llu\n", (unsigned long long)x0,
                (unsigned long long)x1, (unsigned long long)h[j].store().base_pos(), (unsigned long long)h[j].tree().genesis().pos,
                (unsigned long long)h[j].store().tip_pos(), (unsigned long long)h[j].prune_floors(h.now).bodies);
    // (c) the unpruned joined store restarted: from x1 + 1
    pb::StoreFault f1 = pb::StoreFault::None;
    const std::size_t r1 = restarted(h, net, kv, keep10, f1);
    const auto q1 = r1 == SIZE_MAX ? nullptr : h[r1].bound_work_a();
    check(!js.young && p0 && q1 && p0->lowest() == h_pos(x1 + 1) && q1->lowest() == h_pos(x1 + 1) && q1->at == p0->at,
          "bwjoin: an unpruned joined store restarted counts from x1 + 1 (" + std::to_string(x1 + 1) + "), the profile of its "
          "session (lowest height " + std::to_string(q1 && q1->lowest() ? *q1->lowest() : 0) + ", x0 - 1 at "
                  + std::to_string(h_pos(x0 - 1)) + ")");
    check(p0 && q1 && !p0->from_start && !q1->from_start,
          "bwjoin: a joined node's count is not from position 1, in its session and after the restart");
    // follow the chain to 10,000, prune above x1 + 1, restart
    grow(a, 4000);
    follow(h, j, jd.s, a);
    const pb::PathbNode::PruneReport pr = h[j].prune(h.now);
    const auto pj = h[j].bound_work_a();
    std::printf("  bwjoin: tip %llu prune root %llu written %d floors %llu bwork records %zu\n",
                (unsigned long long)h[j].store().tip_pos(), (unsigned long long)pr.root, pr.written,
                (unsigned long long)pr.floors.bodies, count_prefix(kv, pb::store_keys::bwork_prefix(0)));
    pb::StoreFault f2 = pb::StoreFault::None;
    const std::size_t r2 = restarted(h, net, kv, keep10, f2);
    const auto q2 = r2 == SIZE_MAX ? nullptr : h[r2].bound_work_a();
    check(pr.written && pr.root > x1 + 1 && pj && q2 && q2->at == pj->at && q2->lowest() == h_pos(x1 + 1),
          "bwjoin: pruned at root " + std::to_string(pr.root) + " (above x1 + 1) and restarted: the profile of its session "
          "(from x1 + 1)");
    if (!pj || !q2 || r2 == SIZE_MAX) return;
    bool shaped = false;
    const std::uint64_t h_root = h_pos(pr.root);
    const pb::BoundWork cand = candidate_below(*pj, kv, h_root, h_pos((x1 + 1 + pr.root) / 2), shaped);
    pb::Hash32 c_tip{};
    c_tip.fill(0xff);
    const bool before = pb::candidate_replaces(cand, c_tip, *pj, h[j].store().best_tip());
    const bool after = pb::candidate_replaces(cand, c_tip, *q2, h[r2].store().best_tip());
    check(shaped && before && after, std::string("bwjoin: rule (4) on a candidate bound from below the prune root: replaces "
                                                 "before the restart ") + (before ? "yes" : "no") + ", after " + (after ? "yes" : "no"));
    std::printf("  bwjoin: %.1f s\n", secs_since(t0));
}

void bwkeep() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(1000);
    const std::uint64_t L = 6000;
    KatNode a(net, kJ);
    grow(a, L);
    Harness h(net);
    const std::size_t s = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, s));
    const auto keep = [](std::uint64_t n) { return [n](pb::PathbNodeConfig& c) { c.body_keep = n; }; };
    // at the tip 10,000: --pathb-body-keep 6,000 roots the tree at 4,001, 10 at the own body horizon above it
    const std::function<void(pb::PathbNodeConfig&)> k1 = keep(6000), k2 = keep(10);
    std::vector<std::size_t> js;
    std::vector<std::unique_ptr<KatTransport>> trs;  // the nodes keep a pointer to theirs
    std::vector<MemoryKv*> kvs;
    for (const auto& k : {k1, k2}) {
        Joining jn = joining_node_cfg(h, net, kJ, k);
        h.hello(jn.j, s);
        const pb::JoinStep st = h[jn.j].run_join();
        if (!st.switched || h[jn.j].joined() == nullptr) {
            check(false, "bwkeep: joined");
            return;
        }
        js.push_back(jn.j);
        trs.push_back(std::move(jn.tr));
        kvs.push_back(h.kvs.back().get());
    }
    const std::uint64_t x1a = h[js[0]].joined()->x1, x1b = h[js[1]].joined()->x1;
    grow(a, 4000);
    std::vector<std::uint64_t> roots;
    std::vector<std::shared_ptr<const pb::BoundWork>> session, after;
    std::vector<std::size_t> rs;
    for (std::size_t i = 0; i < 2; ++i) {
        follow(h, js[i], s, a);
        const pb::PathbNode::PruneReport pr = h[js[i]].prune(h.now);
        roots.push_back(pr.root);
        session.push_back(h[js[i]].bound_work_a());
        pb::StoreFault f = pb::StoreFault::None;
        const std::size_t r = restarted(h, net, *kvs[i], i == 0 ? k1 : k2, f);
        rs.push_back(r);
        after.push_back(r == SIZE_MAX ? nullptr : h[r].bound_work_a());
    }
    std::printf("  bwkeep: x1 %llu / %llu, roots %llu / %llu\n", (unsigned long long)x1a, (unsigned long long)x1b,
                (unsigned long long)roots[0], (unsigned long long)roots[1]);
    const bool loaded = after[0] && after[1] && session[0] && session[1];
    check(loaded && x1a == x1b && roots[0] != roots[1] && std::max(roots[0], roots[1]) > x1a + 1
                  && after[0]->at == after[1]->at && after[0]->at == session[0]->at,
          "bwkeep: two joined nodes, prune roots " + std::to_string(roots[0]) + " and " + std::to_string(roots[1])
                  + ", restarted: the same profile (from x1 + 1)");
    if (!loaded) return;
    // the candidate shaped against the higher root
    const std::size_t hi = roots[1] > roots[0] ? 1 : 0;
    bool shaped = false;
    const pb::BoundWork cand = candidate_below(*session[hi], *kvs[hi], h_pos(roots[hi]), h_pos((x1a + 1 + roots[hi]) / 2), shaped);
    pb::Hash32 c_tip{};
    c_tip.fill(0xff);
    const bool v0 = pb::candidate_replaces(cand, c_tip, *after[0], h[rs[0]].store().best_tip());
    const bool v1 = pb::candidate_replaces(cand, c_tip, *after[1], h[rs[1]].store().best_tip());
    const bool vs = pb::candidate_replaces(cand, c_tip, *session[0], h[js[0]].store().best_tip());
    check(shaped && v0 == v1 && v0 == vs && vs,
          std::string("bwkeep: rule (4) on a candidate bound from below the higher root: the same verdict (") + (v0 ? "yes" : "no")
                  + " / " + (v1 ? "yes" : "no") + ", in the session " + (vs ? "yes" : "no") + ")");
    std::printf("  bwkeep: %.1f s\n", secs_since(t0));
}


// ---------------------------------------------------------------------------
// ebjoined (a restarted joined node and the restart's P-37 floor): a node joined at 6,000 (J_0) follows the chain to
// 7,000 and restarts from its unpruned store (the floor at or below its adopt bound: no completeness fault below x0);
// a carrier on the best tip carrying a receipt whose tip t lies on the best chain below the restart root R = L - J,
// H(t) = H(L) - 97 < H(R), h(r) = h(t) + 2 open at L (window(t) reads bins placed at positions the adoption batch
// wrote): the restarted node places it as the session's node (no BAN at row 26), the same lane digest.
// The start at the depth it ran with, at 4,000 and at L: one load each; the session's digest and window, the whole
// chain's node's next coinbase; the journal base goes down to the join's root x0 - 1, the node's own switch only to
// x1 + 1, and the status line counts from there while the depth asked reaches below it.
void ebjoined() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    KatNode a(net, kJ);
    grow(a, 6000);
    Harness h(net);
    const Joined jd = join_at(h, net, a, kJ);
    check(jd.ok, "ebjoined: joined at 6,000");
    if (!jd.ok) return;
    const std::size_t j = jd.jn.j;
    MemoryKv& kv = *h.kvs.back();
    grow(a, 1000);
    follow(h, j, jd.s, a);
    const std::uint64_t L = a.store.tip_pos(), R = L - kJ;
    pb::StoreFault f = pb::StoreFault::None;
    const std::size_t r = restarted(h, net, kv, nullptr, f);
    const pb::JoinedState& js = *h[j].joined();
    std::printf("  ebjoined: x0 %llu x1 %llu L %llu R %llu; restart fault %d, entry_floor b0 + %llu, adopt bound b0 + %llu\n",
                (unsigned long long)js.x0, (unsigned long long)js.x1, (unsigned long long)L, (unsigned long long)R,
                static_cast<int>(f), (unsigned long long)(r == SIZE_MAX ? 0 : h[r].store().entry_floor() - kLaneB0),
                (unsigned long long)(h[j].store().adopt_bound().value_or(kLaneB0) - kLaneB0));
    check(r != SIZE_MAX && h[r].lane_digest() == h[j].lane_digest(),
          "ebjoined: the unpruned joined store restarted at " + std::to_string(L) + " loads, live-equal");
    if (r == SIZE_MAX) return;
    {
        const std::size_t whole = h.nodes.size();
        h.nodes.push_back(server_from(h, a, kJ, whole));
        for (const std::uint64_t asked : {kJ, std::uint64_t{4000}, L}) {
            const RaisedStart s = raised_start(h, net, kv, asked);
            const std::uint64_t has = std::min(asked, L - (js.x1 + 1));
            const std::string want = has < asked ? "  journal depth " + std::to_string(has) + " of " + std::to_string(asked) : "";
            check(s.what == pb::StoreStart::Run && s.depth == asked && s.loads == std::vector<std::uint64_t>{asked}
                          && s.line == want,
                  "ebjoined: started with " + std::to_string(asked) + ": one load, the depth asked; the status line \"" + s.line
                          + "\"");
            check(same_next(h, s.r, j, whole, a),
                  "ebjoined: started with " + std::to_string(asked) + ": the session's lane digest and window, the whole "
                  "chain's node's next coinbase");
        }
        h.q.clear();
    }
    const std::uint64_t HL = a.tree.best().H;
    std::uint64_t tpos = 1;
    while (a.node(at_pos(a, tpos)).H + 97 < HL) ++tpos;
    const pb::Hash32 tid = at_pos(a, tpos);
    const pb::ReceiptBodyV3 rr = body_on(a, tid, a.node(tid).h + 2, 1, 990001);
    const pb::CarrierBodyV3 c = carrier_on(a, a.tree.best().id, h_pos(L + 1), {rr}, 2, 990002);
    h.mon_tip = std::max<std::uint64_t>(h.mon_tip, h_pos(L + 1) + 1);
    const std::vector<std::uint8_t> frame = *pb::encode_fc_carrier(0, c, pb::kRuledLaneParams.r_max);
    const pb::NodeEventResult ej = h[j].on_carrier(jd.s, frame);
    const pb::NodeEventResult er = h[r].on_carrier(jd.s, frame);
    h.q.clear();
    check(tpos < R && a.node(tid).H < a.node(at_pos(a, R)).H && ej.action == pb::NodeAction::Placed
                  && er.action == pb::NodeAction::Placed && er.admit.verdict == ej.admit.verdict
                  && h[r].lane_digest() == h[j].lane_digest(),
          "ebjoined: a receipt on t at " + std::to_string(tpos) + " (below R, H(t) < H(R)) carried on the best tip: placed "
          "at the restarted node as at the session's node (" + desc(er.admit) + " / " + desc(ej.admit) + "), the same lane "
          "digest");
    std::printf("  ebjoined: %.1f s\n", secs_since(t0));
}


// ---------------------------------------------------------------------------
// x1r: a joined node with P-01 4,000 (its journal base below its x1) and a heavier branch forking at 2,400, in
// (base, x1]: headers first take the joiner path in its session and after a restart of its store (the journal base
// the session's, x1 from K_BLO); the server is not banned (the window reads the root's claimed d as in the session).
// The shares of its chain at x1 and at x1 + 1 come again, in the session and after the restart: the node did not judge
// the first one itself and does so now (admitted, or a DEFER where a claim leaves a row open); the second one is held.
void x1r() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    const std::uint64_t L = 4704, f = 2400, J = 4000;
    ChainShape sb;
    sb.nonce0 = 7150000;
    KatNode a(net, kJ);
    grow(a, f);
    KatNode b(a);
    grow(a, L - f);
    grow(b, L + 120 - f, sb);
    Harness h(net);
    Joined jd = join_at(h, net, a, J);
    check(jd.ok, "x1r: joined at L with P-01 4,000");
    if (!jd.ok) return;
    const std::size_t j = jd.jn.j;
    MemoryKv& kv = *h.kvs.back();
    const std::uint64_t x1 = h[j].joined()->x1, base = h[j].store().base_pos();
    const auto again = [&](std::size_t n, std::uint64_t x) {
        const pb::CarrierBodyV3& c = *a.bodies.get(at_pos(a, x));
        return h[n].on_carrier(jd.s, *pb::encode_fc_carrier(0, c, pb::kRuledLaneParams.r_max)).admit;
    };
    const auto judged = [](const pb::AdmitResult& w) {
        return w.verdict == pb::AdmitVerdict::AdmitCarrier || w.verdict == pb::AdmitVerdict::Defer;
    };
    const bool bodies = h[j].bodies().get(at_pos(a, x1)) != nullptr;
    const pb::AdmitResult s0 = again(j, x1), s1 = again(j, x1 + 1);
    const std::size_t sb_ = h.nodes.size();
    h.nodes.push_back(server_from(h, b, kJ, sb_));
    (void)h.hello(j, sb_);
    const pb::PathbNode::HeadersOutcome o1 = headers_first(h, j, sb_, at_pos(a, f), b.store.best_tip());
    // the restart (P-01 4,000)
    pb::LoadResult rl = pb::pathb_load(kv, net.pool_id, net.rules_g, load_inputs(net, J));
    if (!rl.state) {
        check(false, "x1r: the joined store reloads");
        return;
    }
    const std::size_t r = h.nodes.size();
    h.nodes.push_back(std::make_unique<pb::PathbNode>(h.config(kat_table(net), false, J), h.io(r), std::move(*rl.state), &kv));
    const std::uint64_t base_r = h[r].store().base_pos();
    const bool bodies_r = h[r].bodies().get(at_pos(a, x1)) != nullptr;
    const pb::AdmitResult r0 = again(r, x1), r1 = again(r, x1 + 1);
    check(bodies && judged(s0) && held_word(s1),
          "x1r: in its session the share at x1 sent again is judged (" + desc(s0) + "), the one at x1 + 1 is held: DUPLICATE (" +
                  desc(s1) + ")");
    check(bodies_r && judged(r0) && held_word(r1),
          "x1r: after the restart the share at x1 sent again is judged (" + desc(r0) +
                  "), the one at x1 + 1 is held: DUPLICATE (" + desc(r1) + ")");
    (void)h.hello(r, sb_);
    const pb::PathbNode::HeadersOutcome o2 = headers_first(h, r, sb_, at_pos(a, f), b.store.best_tip());
    h.q.clear();
    using K = pb::PathbNode::HeadersOutcome::Kind;
    check(base < f && base_r == base && f <= x1 && o1.kind == K::JoinerPath && o1.fork_pos == f && o2.kind == K::JoinerPath
                  && o2.fork_pos == f,
          "x1r: the fork " + std::to_string(f) + " in (base " + std::to_string(base) + " / " + std::to_string(base_r) + ", x1 "
                  + std::to_string(x1) + "]: the joiner path in the session (kind " + std::to_string(static_cast<int>(o1.kind))
                  + ") and after the restart (kind " + std::to_string(static_cast<int>(o2.kind)) + ")");
    std::printf("  x1r: %.1f s\n", secs_since(t0));
}


// ---------------------------------------------------------------------------
// x1l: a joined node (P-01 4,000) offered a heavier tip forking at 3,600, in (x1, L): the attempt ends OutOfScope (the
// fork lies above x1 and at or above the journal base) in the session and after a restart (the journal base kept).
void x1l() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    const std::uint64_t L = 4704, f = 3600, J = 4000;
    ChainShape sb;
    sb.nonce0 = 7160000;
    KatNode a(net, kJ);
    grow(a, f);
    KatNode b(a);
    grow(a, L - f);
    grow(b, L + 120 - f, sb);
    Harness h(net);
    Joined jd = join_at(h, net, a, J);
    check(jd.ok, "x1l: joined at L with P-01 4,000");
    if (!jd.ok) return;
    const std::size_t j = jd.jn.j;
    MemoryKv& kv = *h.kvs.back();
    const std::uint64_t x1 = h[j].joined()->x1, base = h[j].store().base_pos();
    const std::size_t sb_ = h.nodes.size();
    h.nodes.push_back(server_from(h, b, kJ, sb_));
    h.hello(j, sb_);
    const pb::JoinStep o1 = h[j].run_join();
    h.q.clear();
    pb::LoadResult rl = pb::pathb_load(kv, net.pool_id, net.rules_g, load_inputs(net, J));
    if (!rl.state) {
        check(false, "x1l: the joined store reloads");
        return;
    }
    const std::size_t r = h.nodes.size();
    h.nodes.push_back(std::make_unique<pb::PathbNode>(h.config(kat_table(net), false, J), h.io(r), std::move(*rl.state), &kv));
    KatTransport tr(h, r);
    h[r].set_join_transport(&tr);
    const std::uint64_t base_r = h[r].store().base_pos();
    h.hello(r, sb_);
    const std::size_t queued = h[r].joiner().queue().size();
    const pb::JoinStep o2 = h[r].run_join();
    h.q.clear();
    const auto end = [](const pb::JoinStep& o) { return o.report ? static_cast<int>(o.report->end) : -1; };
    check(x1 < f && base < f && base_r == base && queued == 1 && o1.report && o2.report
                  && o1.report->end == pb::AttemptEnd::OutOfScope && o2.report->end == pb::AttemptEnd::OutOfScope,
          "x1l: the fork " + std::to_string(f) + " in (x1 " + std::to_string(x1) + ", L " + std::to_string(L)
                  + "), base " + std::to_string(base) + " / " + std::to_string(base_r) + ": the attempt ends "
                  + std::to_string(end(o1)) + " in the session and " + std::to_string(end(o2)) + " after the restart");
    std::printf("  x1l: %.1f s\n", secs_since(t0));
}

// ---------------------------------------------------------------------------
// x8claim: a header whose t_origin is not the d of its window, at a position whose window reads the claimed prefix
// (x <= x1 + N_rt): ClaimLeaf (alarm + DEFER: no token, nothing indexed, no BAN) in the session and after a restart.
// S1.3 #6 (per operator ruling): a header whose h is below the fork's record H only, the fork at x <= x1 (its record
// a claim): ClaimLeaf, no STRIKE, in the session and after a restart; the fork in (x1, x1 + N_rt - 1]: STRIKE; at a
// full node: STRIKE. The edges: a fork at x1 (ClaimLeaf) and at x1 + 1 (STRIKE), served by A's full store.
void x8claim() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    const std::uint64_t L = 4704, f = 2400, f2 = 3000, J = 4000;
    ChainShape sb, sb2;
    sb.nonce0 = 7170000;
    sb2.nonce0 = 7180000;
    KatNode a(net, kJ);
    grow(a, f);
    KatNode b(a);
    grow(a, f2 - f);
    KatNode b2(a);
    grow(a, L - f2);
    grow(b, L + 120 - f, sb);
    grow(b2, 60, sb2);
    Harness h(net);
    Joined jd = join_at(h, net, a, J);
    check(jd.ok, "x8claim: joined at L with P-01 4,000");
    if (!jd.ok) return;
    const std::size_t j = jd.jn.j;
    MemoryKv& kv = *h.kvs.back();
    const std::size_t sb_ = h.nodes.size();
    h.nodes.push_back(server_from(h, b, kJ, sb_));
    const std::size_t sb2_ = h.nodes.size();
    h.nodes.push_back(server_from(h, b2, kJ, sb2_));
    const std::uint64_t x1 = h[j].joined()->x1, n_rt = pb::kRuledLaneParams.retarget_span;
    // one header of b above the fork, edited: its t_origin changed (#8), or its P_r an early block of a (#6: its h below
    // the fork's record H)
    const pb::CarrierBodyV3* early = a.bodies.get(at_pos(a, 10));
    const auto t_origin = [](pb::ReceiptBodyV3& b) { b.side.t_origin += 1; };
    const auto low_h = [&early](pb::ReceiptBodyV3& b) { b.blob.prev_id = early->own.blob.prev_id; };
    const auto tampered_at = [&](std::size_t to, std::size_t srv, std::uint64_t fork, const pb::Hash32& stop,
                                 const std::function<void(pb::ReceiptBodyV3&)>& edit) {
        h.q.clear();
        std::vector<std::uint8_t> out;
        if (!h[to].request_headers(srv, at_pos(a, fork), stop, 1, h.now)) return out;
        for (const Msg& m : h.q) {
            if (m.frame.empty() || m.frame[0] != pb::kOpFcGetHeaders) continue;
            const std::vector<std::vector<std::uint8_t>> r = h[srv].serve_getheaders(to, m.frame, h.now).frames;
            pb::HeadersReply rep;
            if (r.empty() || !pb::decode_fc_headers(r[0], 0, 1u << 22, pb::kRuledLaneParams, rep).ok() || rep.headers.empty()) break;
            rep.headers.resize(1);
            edit(rep.headers[0].own);
            out = *pb::encode_fc_headers(rep, 1u << 22);
            break;
        }
        h.q.clear();
        return out;
    };
    const auto tampered = [&](std::size_t to, const std::function<void(pb::ReceiptBodyV3&)>& edit) {
        return tampered_at(to, sb_, f, b.store.best_tip(), edit);
    };
    using K = pb::PathbNode::HeadersOutcome::Kind;
    (void)h.hello(j, sb_);
    (void)h.hello(j, sb2_);
    const std::vector<std::uint8_t> t1 = tampered(j, t_origin);
    const std::size_t a1 = h[j].alarms().count();
    const pb::PathbNode::HeadersOutcome o1 = t1.empty() ? pb::PathbNode::HeadersOutcome{} : h[j].on_headers(sb_, t1, h.now);
    const std::size_t a1b = h[j].alarms().count();
    pb::LoadResult rl = pb::pathb_load(kv, net.pool_id, net.rules_g, load_inputs(net, J));
    if (!rl.state) {
        check(false, "x8claim: the joined store reloads");
        return;
    }
    const std::size_t r = h.nodes.size();
    h.nodes.push_back(std::make_unique<pb::PathbNode>(h.config(kat_table(net), false, J), h.io(r), std::move(*rl.state), &kv));
    (void)h.hello(r, sb_);
    (void)h.hello(r, sb2_);
    const std::vector<std::uint8_t> t2 = tampered(r, t_origin);
    const std::size_t a2 = h[r].alarms().count();
    const pb::PathbNode::HeadersOutcome o2 = t2.empty() ? pb::PathbNode::HeadersOutcome{} : h[r].on_headers(sb_, t2, h.now);
    const std::size_t a2b = h[r].alarms().count();
    check(!t1.empty() && !t2.empty() && o1.kind == K::Defer && o2.kind == K::Defer && o1.indexed == 0 && o2.indexed == 0
                  && a1b == a1 + 1 && a2b == a2 + 1,
          "x8claim: #8 on a claimed window: ClaimLeaf, no BAN (kind " + std::to_string(static_cast<int>(o1.kind))
                  + " in the session, " + std::to_string(static_cast<int>(o2.kind)) + " after the restart; alarms +"
                  + std::to_string(a1b - a1) + " / +" + std::to_string(a2b - a2) + ")");
    // #6 on the record H of a fork at x <= x1 (a claim): the same (the joined node in its session and after the
    // restart); a full node (A's own store) computes that H: STRIKE
    const std::size_t full = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, full));
    (void)h.hello(full, sb_);
    std::vector<pb::PathbNode::HeadersOutcome> o6;
    std::vector<std::size_t> al;
    for (const std::size_t to : {j, r, full}) {
        const std::vector<std::uint8_t> t6 = early != nullptr ? tampered(to, low_h) : std::vector<std::uint8_t>{};
        const std::size_t a0 = h[to].alarms().count();
        o6.push_back(t6.empty() ? pb::PathbNode::HeadersOutcome{} : h[to].on_headers(sb_, t6, h.now));
        al.push_back(h[to].alarms().count() - a0);
    }
    check(early != nullptr && o6[0].kind == K::Defer && o6[1].kind == K::Defer && o6[0].indexed == 0 && o6[1].indexed == 0
                  && al[0] == 1 && al[1] == 1,
          "x8claim (#6): h below the fork's claimed record H: ClaimLeaf, no STRIKE (kind " +
                  std::to_string(static_cast<int>(o6[0].kind)) + " in the session, " +
                  std::to_string(static_cast<int>(o6[1].kind)) + " after the restart; alarms +" + std::to_string(al[0]) +
                  " / +" + std::to_string(al[1]) + ")");
    check(o6[2].kind == K::Strike && al[2] == 0,
          "x8claim (#6): at a full node the same header: STRIKE (kind " + std::to_string(static_cast<int>(o6[2].kind)) + ")");
    // #6 on a fork in (x1, x1 + N_rt - 1]: its record H computed from the replay: STRIKE in the session and after the
    // restart, no alarm
    std::vector<pb::PathbNode::HeadersOutcome> o7;
    std::vector<std::size_t> al7;
    for (const std::size_t to : {j, r}) {
        const std::vector<std::uint8_t> t7 =
                early != nullptr ? tampered_at(to, sb2_, f2, b2.store.best_tip(), low_h) : std::vector<std::uint8_t>{};
        const std::size_t a0 = h[to].alarms().count();
        o7.push_back(t7.empty() ? pb::PathbNode::HeadersOutcome{} : h[to].on_headers(sb2_, t7, h.now));
        al7.push_back(h[to].alarms().count() - a0);
    }
    std::printf("  x8claim: x1 %llu, forks at %llu and %llu (N_rt %llu)\n", (unsigned long long)x1, (unsigned long long)f,
                (unsigned long long)f2, (unsigned long long)n_rt);
    check(f <= x1 && x1 < f2 && f2 <= x1 + n_rt - 1 && o7[0].kind == K::Strike && o7[1].kind == K::Strike && al7[0] == 0
                  && al7[1] == 0,
          "x8claim (#6): a fork in (x1, x1 + N_rt - 1]: STRIKE, no alarm (kind " + std::to_string(static_cast<int>(o7[0].kind))
                  + " in the session, " + std::to_string(static_cast<int>(o7[1].kind)) + " after the restart)");
    // the edges of x <= x1: forks at x1 and x1 + 1, one header of A's chain above each, served by A's full store
    (void)h.hello(j, full);
    (void)h.hello(r, full);
    for (const std::uint64_t fe : {x1, x1 + 1}) {
        for (const std::size_t to : {j, r}) {
            const std::vector<std::uint8_t> te =
                    early != nullptr ? tampered_at(to, full, fe, a.store.best_tip(), low_h) : std::vector<std::uint8_t>{};
            const std::size_t a0 = h[to].alarms().count();
            const pb::PathbNode::HeadersOutcome oe = te.empty() ? pb::PathbNode::HeadersOutcome{} : h[to].on_headers(full, te, h.now);
            const std::size_t ae = h[to].alarms().count() - a0;
            const bool claim = fe <= x1;
            check(!te.empty() && oe.indexed == 0 && (claim ? (oe.kind == K::Defer && ae == 1) : (oe.kind == K::Strike && ae == 0)),
                  std::string("x8claim (#6): the fork at x1") + (claim ? ": ClaimLeaf, no STRIKE" : " + 1: STRIKE, no alarm") +
                          (to == j ? " (the session; kind " : " (after the restart; kind ") +
                          std::to_string(static_cast<int>(oe.kind)) + ")");
        }
    }
    std::printf("  x8claim: %.1f s\n", secs_since(t0));
}


// ---------------------------------------------------------------------------
// r60seed (ruling 60 at the comparison's seed; "alone" across pages): a joined node, the seed (B's fork, f) at x <= x1.
//   (a) the comparison's first header with its h below the seed's claimed record: ClaimLeaf (alarm + DEFER), 0 tokens;
//   (b) a comparison at max 2: page 1, B's next two headers (they raise the record); page 2's first header with its h
//       below the seed's record: STRIKE (the record it fails is not the seed's alone).
void r60seed() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    const std::uint64_t L = 4704, f = 2400, J = 4000;
    ChainShape sb;
    sb.nonce0 = 7270000;
    KatNode a(net, kJ);
    grow(a, f);
    KatNode b(a);
    grow(a, L - f);
    grow(b, L + 120 - f, sb);
    Harness h(net);
    Joined jd = join_at(h, net, a, J);
    check(jd.ok, "r60seed: joined at L with P-01 4,000");
    if (!jd.ok) return;
    const std::size_t j = jd.jn.j;
    const std::size_t sb_ = h.nodes.size();
    h.nodes.push_back(server_from(h, b, kJ, sb_));
    const std::uint64_t x1 = h[j].joined()->x1;
    const pb::CarrierBodyV3* early = a.bodies.get(at_pos(a, 10));
    (void)h.hello(j, sb_);
    using K = pb::PathbNode::HeadersOutcome::Kind;
    // the request at the head of the queue served by B: its first frame decoded
    const auto serve = [&](pb::HeadersReply& rep) {
        for (auto it = h.q.begin(); it != h.q.end(); ++it)
            if (!it->frame.empty() && it->frame[0] == pb::kOpFcGetHeaders) {
                const std::vector<std::vector<std::uint8_t>> r = h[sb_].serve_getheaders(j, it->frame, h.now).frames;
                h.q.erase(it);
                return !r.empty() && pb::decode_fc_headers(r[0], 0, 1u << 22, pb::kRuledLaneParams, rep).ok() &&
                       !rep.headers.empty();
            }
        return false;
    };
    // (a)
    h.q.clear();
    pb::HeadersReply ra;
    const bool asked_a = h[j].request_headers(sb_, at_pos(a, f), b.store.best_tip(), 1, h.now) && serve(ra);
    if (asked_a) ra.headers[0].own.blob.prev_id = early->own.blob.prev_id;
    const std::size_t al0 = h[j].alarms().count();
    const pb::PathbNode::HeadersOutcome oa =
            asked_a ? h[j].on_headers(sb_, *pb::encode_fc_headers(ra, 1u << 22), h.now) : pb::PathbNode::HeadersOutcome{};
    const std::size_t al_a = h[j].alarms().count() - al0;
    // (b)
    h.q.clear();
    pb::HeadersReply r1, r2;
    const bool asked_b = h[j].request_headers(sb_, at_pos(a, f), b.store.best_tip(), 2, h.now) && serve(r1);
    const pb::PathbNode::HeadersOutcome o1 =
            asked_b ? h[j].on_headers(sb_, *pb::encode_fc_headers(r1, 1u << 22), h.now) : pb::PathbNode::HeadersOutcome{};
    const bool cont = o1.kind == K::Continue && serve(r2);
    if (cont) {
        r2.headers.resize(1);
        r2.headers[0].own.blob.prev_id = early->own.blob.prev_id;
    }
    const std::size_t al1 = h[j].alarms().count();
    const pb::PathbNode::HeadersOutcome o2 =
            cont ? h[j].on_headers(sb_, *pb::encode_fc_headers(r2, 1u << 22), h.now) : pb::PathbNode::HeadersOutcome{};
    const std::size_t al_b = h[j].alarms().count() - al1;
    std::printf("  r60seed: x1 %llu, the seed %llu; (a) kind %d, alarms +%zu; (b) page 1 kind %d, page 2 kind %d, alarms +%zu; "
                "%.1f s\n",
                (unsigned long long)x1, (unsigned long long)f, static_cast<int>(oa.kind), al_a, static_cast<int>(o1.kind),
                static_cast<int>(o2.kind), al_b, secs_since(t0));
    check(f <= x1 && asked_a && oa.kind == K::Defer && oa.indexed == 0 && al_a == 1,
          "r60seed (a): the comparison's first header below the seed's claimed record: ClaimLeaf, no STRIKE");
    check(asked_b && cont && o2.kind == K::Strike && al_b == 0,
          "r60seed (b): page 1 raised the record; page 2's header below the seed's record: STRIKE, no alarm");
}

// ---------------------------------------------------------------------------
// bwyoung: a young chain joined in full, pruned (--pathb-body-keep 10) and restarted: A's bound work counts from
// position 1 (K_BWORK below the root, written from 1), the profile of its session.
void bwyoung() {
    JoinNet net(900);
    KatNode a(net, kJ);
    grow(a, 600);
    Harness h(net);
    const std::size_t s = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, s));
    const std::function<void(pb::PathbNodeConfig&)> keep10 = [](pb::PathbNodeConfig& c) { c.body_keep = 10; };
    Joining jn = joining_node_cfg(h, net, kJ, keep10);
    h.hello(jn.j, s);
    const pb::JoinStep st = h[jn.j].run_join();
    if (!st.switched || h[jn.j].joined() == nullptr || !h[jn.j].joined()->young) {
        check(false, "bwyoung: the young chain joined in full");
        return;
    }
    MemoryKv& kv = *h.kvs.back();
    grow(a, 5400);  // the tip 6,000: the own body horizon above position 1
    follow(h, jn.j, s, a);
    const pb::PathbNode::PruneReport pr = h[jn.j].prune(h.now);
    const auto pj = h[jn.j].bound_work_a();
    pb::StoreFault f = pb::StoreFault::None;
    const std::size_t r = restarted(h, net, kv, keep10, f);
    const auto pr2 = r == SIZE_MAX ? nullptr : h[r].bound_work_a();
    check(pr.written && pr.root > 1 && count_prefix(kv, pb::store_keys::bwork_prefix(0)) > 0 && pj && pr2 && pr2->at == pj->at
                  && pj->lowest() == h_pos(1),
          "bwyoung: a young joined node pruned at root " + std::to_string(pr.root)
                  + " and restarted: the profile of its session, from position 1");
}

// ---------------------------------------------------------------------------
// youngr: a young chain joined in full (its store: root 0, no K_BLO) and the same store restarted (a plain full node).
// The same events reach both: a carrier extending the chain, a corrupted carrier, a HELLO of a peer whose tip neither
// holds (the session queues it as a candidate; the restarted node, not pruned and not after a load failure, does not)
// and the session's attempt on it. Every verdict, token and ban is the same: the attempt ends OutOfScope at its first
// reply with 0 tokens, which is what the restarted node's no-attempt amounts to.
void youngr() {
    JoinNet net(900);
    KatNode a(net, kJ);
    grow(a, 600);
    Harness h(net);
    const std::size_t s = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, s));
    Joining jn = joining_node(h, net, kJ);
    const std::size_t j = jn.j;
    h.hello(j, s);
    const pb::JoinStep st = h[j].run_join();
    if (!st.switched || h[j].joined() == nullptr || !h[j].joined()->young) {
        check(false, "youngr: the young chain joined in full");
        return;
    }
    MemoryKv& kv = *h.kvs.back();
    pb::StoreFault f = pb::StoreFault::None;
    const std::size_t r = restarted(h, net, kv, nullptr, f);
    if (r == SIZE_MAX) {
        check(false, "youngr: the young store reloads");
        return;
    }
    KatTransport tr2(h, r);
    h[r].set_join_transport(&tr2);
    grow(a, 5);
    const std::size_t s2 = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, s2));
    struct Seen {
        std::vector<std::tuple<int, int, std::uint32_t, std::size_t>> results;  // action, verdict, strike, peer tokens
        int hello = -1;
        std::size_t queued = 0;
        std::uint32_t attempt_strike = 0;
        std::uint32_t link_strikes = 0;
    };
    const auto run = [&](std::size_t n) {
        Seen o;
        const auto keep = [&o](const pb::NodeEventResult& e) {
            o.results.emplace_back(static_cast<int>(e.action), static_cast<int>(e.admit.verdict), e.admit.strike,
                                   e.admit.peer_tokens.size());
        };
        h.mon_tip = std::max<std::uint64_t>(h.mon_tip, h_pos(602) + 1);
        keep(h[n].on_carrier(s2, *pb::encode_fc_carrier(0, *a.bodies.get(at_pos(a, 601)), pb::kRuledLaneParams.r_max)));
        std::vector<std::uint8_t> bad = *pb::encode_fc_carrier(0, *a.bodies.get(at_pos(a, 602)), pb::kRuledLaneParams.r_max);
        bad[bad.size() / 2] ^= 0x5a;
        keep(h[n].on_carrier(s2, bad));
        h.q.clear();
        o.hello = static_cast<int>(h.hello(n, s2).verdict);
        o.queued = h[n].joiner().queue().size();
        if (o.queued > 0) {
            const pb::JoinStep js = h[n].run_join();
            o.attempt_strike = js.report ? js.report->strike : 0;
            if (h[n].join_link(s2)) o.link_strikes = h[n].join_link(s2)->strikes();
        }
        h.q.clear();
        return o;
    };
    const Seen sj = run(j);
    const Seen sr = run(r);
    std::printf("  youngr: session queued %zu attempt strike %u link strikes %u; restarted queued %zu\n", sj.queued,
                sj.attempt_strike, sj.link_strikes, sr.queued);
    check(sj.results == sr.results && sj.hello == sr.hello && sj.results.size() == 2,
          "youngr: the carrier and the corrupted carrier: the same action, verdict, strike and tokens in the session and "
          "after the restart; the HELLO the same verdict");
    check(sj.queued == 1 && sr.queued == 0 && sj.attempt_strike == 0 && sj.link_strikes == 0,
          "youngr: the peer's unheld tip: a candidate in the session (its attempt: 0 tokens), none after the restart -- "
          "no verdict, token or ban differs");
}

// ---------------------------------------------------------------------------
// bwrr: a joined node restarted, then following its chain and pruning as a restarted node (K_BWORK from x1 + 1),
// restarted again: the same profile both times.
void bwrr() {
    JoinNet net(1000);
    const std::uint64_t L = 6000;
    KatNode a(net, kJ);
    grow(a, L);
    Harness h(net);
    const std::size_t s = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, s));
    const std::function<void(pb::PathbNodeConfig&)> keep10 = [](pb::PathbNodeConfig& c) { c.body_keep = 10; };
    Joining jn = joining_node_cfg(h, net, kJ, keep10);
    h.hello(jn.j, s);
    const pb::JoinStep st = h[jn.j].run_join();
    if (!st.switched || h[jn.j].joined() == nullptr) {
        check(false, "bwrr: joined");
        return;
    }
    const std::uint64_t x1 = h[jn.j].joined()->x1;
    MemoryKv& kv = *h.kvs.back();
    pb::StoreFault f = pb::StoreFault::None;
    const std::size_t r1 = restarted(h, net, kv, keep10, f, true);
    if (r1 == SIZE_MAX) {
        check(false, "bwrr: the first restart");
        return;
    }
    grow(a, 4000);
    follow(h, r1, s, a);
    const pb::PathbNode::PruneReport pr = h[r1].prune(h.now);
    const auto p1 = h[r1].bound_work_a();
    const std::size_t r2 = restarted(h, net, kv, keep10, f);
    const auto p2 = r2 == SIZE_MAX ? nullptr : h[r2].bound_work_a();
    check(pr.written && pr.root > x1 + 1 && p1 && p2 && p2->at == p1->at && p1->lowest() == h_pos(x1 + 1),
          "bwrr: a joined node restarted, pruned at root " + std::to_string(pr.root) + " (above x1 + 1) and restarted again: "
          "the same profile, from x1 + 1");
}


// ---------------------------------------------------------------------------
// The claimed leaves (3.7a, E-72) and the claim view after a restart: as in the session.

// The K_BCLAIM records of `kv`: bin -> at id.
std::map<std::uint64_t, pb::Hash32> bclaims(const MemoryKv& kv) {
    std::map<std::uint64_t, pb::Hash32> out;
    const std::string pre = pb::store_keys::bclaim_prefix(0);
    for (auto it = kv.data.lower_bound(pre); it != kv.data.end() && it->first.compare(0, pre.size(), pre) == 0; ++it)
        if (const auto c = pb::decode_bclaim(it->second)) out[c->bin] = c->at_id;
    return out;
}

// reaskr: reask after a restart: the claimed leaves kept (K_BCLAIM); a switch by the journal at L - 1; every claimed leaf
// from the first leaf on asked again at a carrier of the new chain and rebound to it, as in the session.
void reaskr() {
    JoinNet net(900);
    const std::uint64_t L = 4704;
    ChainShape sb;
    sb.nonce0 = 7210000;
    KatNode a(net, kJ);
    grow(a, L - 1);
    KatNode b(a);
    grow(a, 1);
    const std::vector<pb::Hash32> bb = grow(b, 3, sb);
    Harness h(net);
    Joined jd = join_at(h, net, a, kJ);
    check(jd.ok, "reaskr: joined at L");
    if (!jd.ok) return;
    MemoryKv& kv = *h.kvs.back();
    const std::uint64_t x1 = h[jd.jn.j].joined()->x1;
    const std::size_t claimed = h[jd.jn.j].joined()->claimed.size();
    const std::map<std::uint64_t, pb::Hash32> k0 = bclaims(kv);
    pb::StoreFault f = pb::StoreFault::None;
    const std::size_t r = restarted(h, net, kv, nullptr, f, true);
    if (r == SIZE_MAX) {
        check(false, "reaskr: the restart");
        return;
    }
    KatTransport tr(h, r);
    h[r].set_join_transport(&tr);
    (void)h.hello(r, jd.s);
    h.q.clear();
    h.mon_tip = h_pos(L + 2) + 1;
    bool switched = false;
    for (const pb::Hash32& id : bb)
        switched = h[r].on_carrier(77, *pb::encode_fc_carrier(0, *b.bodies.get(id), pb::kRuledLaneParams.r_max)).action
                           == pb::NodeAction::Switched
                   || switched;
    h.q.clear();
    const bool due = h[r].reask_pending();  // the flag a relay reads to run the re-ask (no queued pair needed)
    const pb::JoinStep st = h[r].run_join();
    h.q.clear();
    std::size_t rebound = 0;
    const std::map<std::uint64_t, pb::Hash32> k1 = bclaims(kv);
    for (const auto& [bin, at] : k1) {
        const pb::CarrierNode* n = h[r].tree().find(at);
        if (n != nullptr && n->pos > x1 && h[r].store().best_at(n->pos) == at) ++rebound;
    }
    std::size_t above = 0;
    for (const auto& [bin, at] : k0) above += h[r].store().below_first_leaf(bin) ? 0 : 1;
    check(above > 0 && k0.size() == claimed && switched && due && st.reasked == above && rebound == above
                  && !st.reask_joiner && !h[r].reask_pending(),
          "reaskr: after a restart (" + std::to_string(k0.size()) + " claimed leaves kept) a switch by the journal: every "
          "claimed leaf from the first leaf on (" + std::to_string(above) + ") asked again (" + std::to_string(st.reasked) + ") and rebound (" + std::to_string(rebound) + ")");
}

// adoptbelowr: adoptbelow after a restart: a bucket below the joined MMR adopted after L enters the claimed leaves
// (K_BCLAIM); HELLO's bound-tip check as in the session (a prefix node and a span carrier at x1 not bound, a carrier
// above x1 bound); a #13 mismatch above L: ClaimLeaf, never BAN.
void adoptbelowr() {
    JoinNet net(900);
    const std::uint64_t L = 4704;
    KatNode a(net, kJ);
    grow(a, L);
    Harness h(net);
    Joined jd = join_at(h, net, a, kJ);
    check(jd.ok, "adoptbelowr: joined at L");
    if (!jd.ok) return;
    MemoryKv& kv = *h.kvs.back();
    const std::uint64_t x0 = h[jd.jn.j].joined()->x0, x1 = h[jd.jn.j].joined()->x1;
    pb::StoreFault f = pb::StoreFault::None;
    const std::size_t r = restarted(h, net, kv, nullptr, f, true);
    if (r == SIZE_MAX) {
        check(false, "adoptbelowr: the restart");
        return;
    }
    KatTransport tr(h, r);
    h[r].set_join_transport(&tr);
    (void)h.hello(r, jd.s);
    h.q.clear();
    const std::uint64_t fl = h[r].store().first_leaf();
    const std::uint64_t bin = kLaneB0 + fl - 2;
    const pb::Hash32 cL = at_pos(a, L);
    const bool before = bclaims(kv).count(bin) == 0;
    const bool sent = h[r].request_buckets(jd.s, cL, bin, bin, h.now);
    h.pump();
    const std::map<std::uint64_t, pb::Hash32> k1 = bclaims(kv);
    check(fl >= 2 && before && sent && k1.count(bin) == 1 && k1.at(bin) == cL,
          "adoptbelowr: after a restart a bucket below the joined MMR adopted at c_L enters the claimed leaves (K_BCLAIM)");
    {
        const std::size_t r2 = restarted(h, net, kv, nullptr, f, false);
        const pb::SealedBin* sb = r2 != SIZE_MAX ? h[r2].store().below(bin) : nullptr;
        check(sb != nullptr && a.store.best_mmr().leaf(bin - kLaneB0) == sb->leaf,
              "adoptbelowr: the next start holds the bin from its own disk");
    }
    {
        const pb::PathbHello ours = h[r].our_hello(1000 + r, 0);
        const auto hello_at = [&](const pb::Hash32& tip, std::uint64_t lc) {
            pb::PathbHello t = h[jd.s].our_hello(1000 + jd.s, 0);
            t.tail.best_tip = tip;
            t.tail.mmr_leaf_count = lc;
            return h[r].on_hello(jd.s, *pb::encode_pathb_hello(t), ours).verdict;
        };
        const auto lc_at = [&](std::uint64_t x) {
            return pb::bin_leaf_count(a.node(at_pos(a, x)).H, kLaneB0, pb::kRuledLaneParams.open_bins);
        };
        const pb::Hash32 pre = at_pos(a, x0 - 2), span = at_pos(a, x1), above = at_pos(a, x1 + 1);
        const bool held = h[r].tree().find(pre) != nullptr && h[r].tree().find(span) != nullptr;
        const pb::HelloVerdict v_pre = hello_at(pre, lc_at(x0 - 2) + 3);
        const pb::HelloVerdict v_span = hello_at(span, lc_at(x1) + 3);
        const pb::HelloVerdict v_above = hello_at(above, lc_at(x1 + 1) + 3);
        check(held && v_pre == pb::HelloVerdict::Accept && v_span == pb::HelloVerdict::Accept && v_above == pb::HelloVerdict::Close,
              "adoptbelowr: after a restart a claimed prefix node and a span carrier at x1 are not bound; a carrier above x1 "
              "is (another leaf count: closed)");
    }
    h.q.clear();
    h.mon_tip = h_pos(L + 1) + 1;
    const pb::CarrierBodyV3 c = carrier_on(a, cL, h_pos(L + 1), {}, 1, 4243, {},
                                           [](pb::ReceiptBodyV3& rr) { rr.side.mmr_root[0] ^= 1; });
    const pb::NodeEventResult rc = h[r].on_carrier(jd.s, *pb::encode_fc_carrier(0, c, pb::kRuledLaneParams.r_max));
    h.q.clear();
    check(rc.admit.missing == pb::Missing::ClaimAlarm && rc.admit.strike == 0 && rc.admit.verdict != pb::AdmitVerdict::Ban
                  && rc.action == pb::NodeAction::Parked && h[r].tree().best().id == cL,
          "adoptbelowr: after a restart a #13 mismatch above L: ClaimLeaf, alarm + DEFER, 0 tokens, no BAN (action "
                  + std::to_string(static_cast<int>(rc.action)) + ")");
}


// ---------------------------------------------------------------------------
// prunedj: a joined node pruned (--pathb-body-keep 10) and restarted. With its P-01 its store reloads with the
// session's adopt bound H(x0 - 1) + Fresh (from base_leaf_count, pruned or not). With P-01 raised to 4,000 its replay
// would start at the prune root: the load fails, as a pruned full node's does (the joiner path); an honest heavier
// branch forking at 5,490 is never answered by a BAN. The start with --journal-depth 4,000 loads it once more at the
// largest depth it carries: the session's digest and window, the whole chain's node's next coinbase, the status line
// with both depths; with its P-01 one load and no line.
void prunedj() {
    JoinNet net(900);
    const std::uint64_t L = 6000, J2 = 4000, f = 5490;
    KatNode a(net, kJ);
    grow(a, f);
    KatNode b(a);
    grow(a, L - f);
    Harness h(net);
    const std::size_t s = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, s));
    const std::function<void(pb::PathbNodeConfig&)> keep10 = [](pb::PathbNodeConfig& c) { c.body_keep = 10; };
    Joining jn = joining_node_cfg(h, net, kJ, keep10);
    h.hello(jn.j, s);
    const pb::JoinStep st = h[jn.j].run_join();
    if (!st.switched || h[jn.j].joined() == nullptr) {
        check(false, "prunedj: joined at L");
        return;
    }
    const std::size_t j = jn.j;
    MemoryKv& kv = *h.kvs.back();
    const std::uint64_t x0 = h[j].joined()->x0;
    const std::optional<std::uint64_t> ab_session = h[j].store().adopt_bound();
    grow(a, 3000);  // the tip 9,000: the own body horizon above x0
    follow(h, j, s, a);
    const pb::PathbNode::PruneReport pr = h[j].prune(h.now);
    MemoryKv kvq = kv, kvp = kv;
    // the session's P-01
    pb::LoadResult lq = pb::pathb_load(kvq, net.pool_id, net.rules_g, load_inputs(net, kJ));
    const std::optional<std::uint64_t> ab_restart = lq.state ? lq.state->store.adopt_bound() : std::nullopt;
    check(pr.written && pr.root > x0 && lq.fault == pb::StoreFault::None && ab_session && ab_restart == ab_session
                  && h[j].store().adopt_bound() == ab_session,
          "prunedj: pruned at root " + std::to_string(pr.root) + " and restarted with its P-01: the session's adopt bound ("
                  + std::to_string(ab_session.value_or(0)) + ", restart " + std::to_string(ab_restart.value_or(0)) + ")");
    {
        // the largest depth whose floor lies above every bin the prune root can hold
        const pb::LaneParams& p = pb::kRuledLaneParams;
        const std::uint64_t tip = a.store.tip_pos(), j0 = pb::journal_j0(p, pb::kSealDepth);
        std::uint64_t carries = 0;
        while (carries + 1 + j0 < tip
               && h_pos(tip - (carries + 1) - j0) >= h_pos(pr.root) + p.fresh_max + 2 * (p.open_bins + p.fresh_max))
            ++carries;
        const std::size_t whole = h.nodes.size();
        h.nodes.push_back(server_from(h, a, kJ, whole));
        const RaisedStart s0 = raised_start(h, net, kv, kJ), s1 = raised_start(h, net, kv, J2);
        using Loads = std::vector<std::uint64_t>;
        check(s0.what == pb::StoreStart::Run && s0.depth == kJ && s0.loads == Loads{kJ} && s0.line.empty()
                      && same_next(h, s0.r, j, whole, a),
              "prunedj: started with its P-01: one load, no status line; the session's digest and window, the whole chain's "
              "node's next coinbase");
        check(carries > kJ && carries < J2 && s1.what == pb::StoreStart::Run && s1.depth == carries
                      && s1.loads == Loads({J2, carries})
                      && s1.line == "  journal depth " + std::to_string(carries) + " of " + std::to_string(J2)
                      && same_next(h, s1.r, j, whole, a),
              "prunedj: started with 4,000: loaded again at " + std::to_string(carries) + ", the same digest, window and "
              "coinbase; the status line \"" + s1.line + "\"");
        h.q.clear();
    }
    // P-01 4,000
    pb::LoadResult lp = pb::pathb_load(kvp, net.pool_id, net.rules_g, load_inputs(net, J2));
    std::string seen = "load fault " + std::to_string(static_cast<int>(lp.fault));
    bool no_ban = lp.fault != pb::StoreFault::None;
    if (lp.state) {
        const std::size_t rp = h.nodes.size();
        pb::PathbNodeConfig c = h.config(kat_table(net), false, J2);
        c.body_keep = 10;
        h.nodes.push_back(std::make_unique<pb::PathbNode>(c, h.io(rp), std::move(*lp.state), &kvp));
        ChainShape sb;
        sb.nonce0 = 7460000;
        grow(b, a.store.tip_pos() + 120 - f, sb);
        h.mon_tip = std::max<std::uint64_t>(h.mon_tip, h_pos(f + 1) + 1);
        const pb::NodeEventResult e =
                h[rp].on_carrier(s, *pb::encode_fc_carrier(0, *b.bodies.get(at_pos(b, f + 1)), pb::kRuledLaneParams.r_max));
        h.q.clear();
        no_ban = e.admit.verdict != pb::AdmitVerdict::Ban;
        seen = "loaded; the branch's first carrier: verdict " + std::to_string(static_cast<int>(e.admit.verdict)) + " row "
               + std::to_string(static_cast<int>(e.admit.row));
    }
    check(no_ban, "prunedj: the pruned store with P-01 4,000 fails its load or judges an honest heavier branch without a "
                  "BAN (" + seen + ")");
}

// ---------------------------------------------------------------------------
// A relay link to a harness node (the relay's peer 1): the relay's requests are answered in this thread by that node's
// serve_* and its HELLO answers the relay's; the replies wait for step().
struct ServerLinks final : pb::RelayLinks {
    Harness* h = nullptr;
    std::size_t server = 0;  // the harness node behind peer 1
    std::size_t self = 0;    // the relayed node (its peer id at the server)
    pb::PathbRelayNode* relay = nullptr;
    FrameFn frame;
    FrameFn control;
    EventFn event;
    bool up = false;
    std::deque<std::vector<std::uint8_t>> inbox;
    void bind(FrameFn f, FrameFn c, EventFn e) override {
        frame = std::move(f);
        control = std::move(c);
        event = std::move(e);
    }
    void configure(const pb::PathbRelayOptions&) override {}
    bool listen(const std::string&, std::uint16_t) override { return true; }
    std::uint16_t listen_port() const override { return 0; }
    std::uint64_t dial(const std::string&, std::uint16_t) override { return 0; }
    bool send_to(std::uint64_t p, const std::vector<std::uint8_t>& f) override {
        if (p != 1 || !up) return false;
        if (f.empty()) return true;
        pb::PathbNode& sv = *h->nodes[server];
        std::vector<std::vector<std::uint8_t>> out;
        if (f[0] == pb::kOpFbHello) out.push_back(*pb::encode_pathb_hello(sv.our_hello(5000 + server, 0)));
        if (f[0] == pb::kOpFcGetHeaders) out = sv.serve_getheaders(self, f, h->now).frames;
        if (f[0] == pb::kOpFcGetCarrier) out = sv.serve_getcarrier(self, f, h->now).frames;
        if (f[0] == pb::kOpFcGetBuckets) out = sv.serve_getbuckets(self, f, h->now).frames;
        for (std::vector<std::uint8_t>& x : out) inbox.push_back(std::move(x));
        return true;
    }
    void disconnect(std::uint64_t p) override {
        if (p != 1 || !up) return;
        up = false;
        event(1, false);
    }
    void ban_key(std::uint64_t, std::uint32_t) override {}
    bool is_banned_key(std::uint64_t) override { return false; }
    std::uint64_t addr_key(std::uint64_t) const override { return 0; }
    bool is_inbound(std::uint64_t) const override { return false; }
    bool has_peer(std::uint64_t p) const override { return p == 1 && up; }
    std::vector<std::uint64_t> peer_ids() const override {
        return up ? std::vector<std::uint64_t>{1} : std::vector<std::uint64_t>{};
    }
    std::size_t conns_from(std::uint64_t) const override { return 0; }
    std::string remote_ip(std::uint64_t) const override { return {}; }
    std::size_t n_peers() const override { return up ? 1 : 0; }
    void stop() override {}
    void connect() {
        up = true;
        event(1, true);
    }
    bool step() {
        if (inbox.empty()) return false;
        const std::vector<std::uint8_t> f = std::move(inbox.front());
        inbox.pop_front();
        frame(1, f);
        relay->pump();
        return true;
    }
    void run() {
        relay->pump();
        while (step()) {
        }
    }
};

// reaskrelay: reask after a restart through the relay node (manual mode, the server behind its one link): a switch by
// the journal arriving over the link sets the re-ask from the node's own flag (no session joined state, no queued
// pair); the join step runs it: every claimed leaf asked again and rebound.
// back: the branch forks so many positions below L. released: its first share, too low to be the best, comes last, and the
// switch is made by a share that waited for it.
void reask_over_relay(const std::string& leg, std::uint64_t back, bool released) {
    JoinNet net(900);
    const std::uint64_t L = 4704;
    ChainShape sb;
    sb.nonce0 = 7230000;
    KatNode a(net, kJ);
    grow(a, L - back);
    KatNode b(a);
    grow(a, back);
    std::vector<pb::Hash32> bb = grow(b, 3, sb);
    Harness h(net);
    Joined jd = join_at(h, net, a, kJ);
    check(jd.ok, leg + ": joined at L");
    if (!jd.ok) return;
    MemoryKv& kv = *h.kvs.back();
    const std::uint64_t x1 = h[jd.jn.j].joined()->x1;
    const std::size_t claimed = h[jd.jn.j].joined()->claimed.size();
    h.q.clear();
    pb::LoadResult rl = pb::pathb_load(kv, net.pool_id, net.rules_g, load_inputs(net, kJ));
    if (!rl.state) {
        check(false, leg + ": the restart");
        return;
    }
    ServerLinks links;
    links.h = &h;
    links.server = jd.s;
    pb::PathbRelayOptions o;
    o.threads = false;
    o.keepalive_ms = 0;
    pb::RelayClock clock;
    clock.mono_ms = [&h] { return h.now * 1000; };
    clock.wall_s = [&h] { return h.now; };
    pb::PathbRelayNode relay(o, links, clock);
    links.relay = &relay;
    const std::size_t r = h.nodes.size();
    links.self = r;
    h.nodes.push_back(std::make_unique<pb::PathbNode>(h.config(kat_table(net), false, kJ), relay.bind_io(h.io(r)),
                                                      std::move(*rl.state), &kv));
    relay.attach(*h.nodes[r]);
    relay.set_drive([&links] { return links.step(); });
    std::string why;
    const bool started = relay.start(why);
    links.connect();
    links.run();
    const bool hello = relay.hello_ok(1) && h[r].joined() == nullptr;
    h.mon_tip = h_pos(L + 2) + 1;
    const pb::Hash32 top = bb.back();
    if (released) std::rotate(bb.begin(), bb.begin() + 1, bb.end());  // the second, the third, the first
    std::size_t waited = 0;  // before the last one comes
    for (const pb::Hash32& id : bb) {
        waited = h[r].deferred().size();
        relay.receive(1, *pb::encode_fc_carrier(0, *b.bodies.get(id), pb::kRuledLaneParams.r_max));
        links.run();
    }
    const bool switched = h[r].store().best_tip() == top;
    if (released)
        check(switched && waited == 2 && h[r].switch_counts().switches == 1,
              leg + ": the branch's first share comes last: the two on it waited, and one of them makes the switch");
    const bool none_queued = h[r].joiner().queue().size() == 0;
    const std::optional<pb::JoinStep> st = relay.join_step();
    links.run();
    std::size_t rebound = 0;
    for (const auto& [bin, at] : bclaims(kv)) {
        const pb::CarrierNode* n = h[r].tree().find(at);
        if (n != nullptr && n->pos > x1 && h[r].store().best_at(n->pos) == at) ++rebound;
    }
    std::size_t above = 0;
    for (const auto& [bin, at] : bclaims(kv)) above += h[r].store().below_first_leaf(bin) ? 0 : 1;
    check(started && hello && switched && none_queued && st && above > 0 && st->reasked == above && rebound == above
                  && bclaims(kv).size() == claimed && !st->reask_joiner && relay.stats().bans.load() == 0,
          leg + ": after a restart a switch by the journal over the relay: the join step re-asks every claimed leaf from "
          "the first leaf on (" + std::to_string(st ? st->reasked : 0) + " of " + std::to_string(above) + ", rebound "
                  + std::to_string(rebound) + ")" + (why.empty() ? "" : "; " + why));
    relay.stop();
}
void reaskrelay() { reask_over_relay("reaskrelay", 1, false); }
void reaskreleased() { reask_over_relay("reaskreleased", 2, true); }

// ---------------------------------------------------------------------------
// The catch-up trigger toward a joined peer: a joined node counts cum_work from its joined root, so its HELLO
// best_cum_work lies below the chain's work from position 0; a full node's trigger reads whether that HELLO tip is held.
// F: a full node over n's chain (launched) behind the relay node in manual mode, its one peer (peer 1) the harness node
// `server` over ServerLinks.
struct RelayedFull {
    ServerLinks links;
    std::unique_ptr<pb::PathbRelayNode> relay;
    std::size_t node = 0;
    bool started = false;
};
std::unique_ptr<RelayedFull> relayed_full(Harness& h, const KatNode& n, std::size_t server) {
    auto r = std::make_unique<RelayedFull>();
    r->links.h = &h;
    r->links.server = server;
    pb::PathbRelayOptions o;
    o.threads = false;
    o.keepalive_ms = 0;
    pb::RelayClock clock;
    clock.mono_ms = [&h] { return h.now * 1000; };
    clock.wall_s = [&h] { return h.now; };
    r->relay = std::make_unique<pb::PathbRelayNode>(o, r->links, clock);
    r->links.relay = r->relay.get();
    r->node = h.nodes.size();
    r->links.self = r->node;
    pb::LoadedState st{kat_head(*n.net), n.tree, n.store, n.ar, n.bodies, 0, 0, {}};
    st.caught_up = true;
    for (const auto& [id, ref] : n.net->book.refs) st.refs[id] = ref;
    st.refs[n.net->author_id] = n.net->author;
    h.nodes.push_back(std::make_unique<pb::PathbNode>(h.config(n.T, true, kJ), r->relay->bind_io(h.io(r->node)),
                                                      std::move(st), nullptr));
    r->relay->attach(*h.nodes.back());
    ServerLinks* lp = &r->links;
    r->relay->set_drive([lp] { return lp->step(); });
    std::string why;
    r->started = r->relay->start(why);
    return r;
}

// The relay's ticks, one second each, until F holds `tip` or `secs` pass; the seconds taken.
int tick_to(Harness& h, RelayedFull& f, const pb::Hash32& tip, int secs) {
    int k = 0;
    for (; k < secs && h[f.node].tree().best().id != tip; ++k) {
        h.now += 1;
        f.relay->tick();
        f.links.run();
    }
    return k;
}

// A chain grown to `L`, a node J joined at L from a server over it, then J following `k` more carriers of that chain.
struct JoinedAhead {
    Joined jd;
    pb::Hash32 tip{};
};
JoinedAhead joined_ahead(Harness& h, const JoinNet& net, KatNode& a, std::uint64_t L, std::uint64_t k) {
    JoinedAhead o;
    o.jd = join_at(h, net, a, kJ);
    if (!o.jd.ok) return o;
    const std::size_t j = o.jd.jn.j;
    const std::vector<pb::Hash32> next = grow(a, k);
    h.mon_tip = h_pos(L + k) + 1;
    for (const pb::Hash32& id : next)
        (void)h[j].on_carrier(o.jd.s, *pb::encode_fc_carrier(0, *a.bodies.get(id), pb::kRuledLaneParams.r_max));
    h.q.clear();
    o.tip = a.store.best_tip();
    return o;
}

// joinedpeer: a full node F behind a joined node J by less than J's root work (F at L = 4,704, J at L + 6): J's HELLO
// best_cum_work (counted from its root) is below F's own, and J's tip is not held at F: F starts headers first toward J
// and reaches its tip; no token.
void joinedpeer() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    const std::uint64_t L = 4704, k = 6;
    KatNode a(net, kJ);
    grow(a, L);
    const KatNode fc(a);  // F's chain: A's to L
    Harness h(net);
    const JoinedAhead ja = joined_ahead(h, net, a, L, k);
    check(ja.jd.ok, "joinedpeer: J joined at L");
    if (!ja.jd.ok) return;
    const std::size_t j = ja.jd.jn.j;
    const auto claim = h[j].tree().best().cum_work;  // J's HELLO best_cum_work
    const auto own = fc.tree.best().cum_work;         // F's at L
    const auto chain = a.tree.best().cum_work;        // the chain's work at L + 6 from position 0
    const bool pre = h[j].tree().best().id == ja.tip && h[j].joined() != nullptr
                     && ::c2pool::xmr::native::u128_greater(own, claim) && ::c2pool::xmr::native::u128_greater(chain, own);
    std::unique_ptr<RelayedFull> f = relayed_full(h, fc, j);
    f->links.connect();
    f->links.run();
    const bool hello = f->relay->hello_ok(1);
    const int secs = tick_to(h, *f, ja.tip, 60);
    const std::uint64_t asks = f->relay->stats().catchup_requests.load();
    std::printf("  joinedpeer: J at %llu (cum_work %llu from its root), F at %llu after %d s (cum_work %llu); catch-up "
                "asks %llu\n",
                (unsigned long long)h[j].tree().best().pos, (unsigned long long)claim.lo,
                (unsigned long long)h[f->node].tree().best().pos, secs, (unsigned long long)own.lo,
                (unsigned long long)asks);
    check(pre, "joinedpeer: setup (J at L + 6; J's best_cum_work below F's own at L; the chain's work above it)");
    check(f->started && hello && h[f->node].tree().best().id == ja.tip && asks >= 1
                  && f->relay->stats().bans.load() == 0 && f->relay->stats().strikes.load() == 0,
          "joinedpeer: F starts headers first toward the joined node's unheld tip and reaches it (asks " +
                  std::to_string(asks) + ")");
    f->relay->stop();
    std::printf("  joinedpeer: %.1f s\n", secs_since(t0));
}

// joinedstall: only a joined node holds the heavier chain. F holds A's chain to f = L - 1,180 and three carriers of its
// own (lighter); J, joined at L = 4,704, is at L + 6: its tip 1,186 positions past the fork (more than J_0 = 1,152),
// its HELLO best_cum_work below F's own. F's one peer is J and no carrier is relayed to F: the catch-up toward J's unheld
// tip steps down F's chain to the fork, fetches J's chain page by page, switches and reaches J's tip; no token.
void joinedstall() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    const std::uint64_t L = 4704, k = 6, f_pos = L - 1180;
    KatNode a(net, kJ);
    grow(a, f_pos);
    KatNode fc(a);  // F's chain: A's to f, then its own branch
    grow(a, L - f_pos);
    ChainShape sb;
    sb.nonce0 = 7480000;
    const std::vector<pb::Hash32> own_branch = grow(fc, 3, sb);
    Harness h(net);
    const JoinedAhead ja = joined_ahead(h, net, a, L, k);
    check(ja.jd.ok, "joinedstall: J joined at L");
    if (!ja.jd.ok) return;
    const std::size_t j = ja.jd.jn.j;
    const auto claim = h[j].tree().best().cum_work;
    const auto own = fc.tree.best().cum_work;
    const auto chain = a.tree.best().cum_work;
    const bool pre = own_branch.size() == 3 && h[j].tree().best().id == ja.tip && h[j].joined() != nullptr
                     && h[j].tree().best().pos - f_pos > kJ && !h[j].holds_tip(own_branch.back())
                     && ::c2pool::xmr::native::u128_greater(own, claim) && ::c2pool::xmr::native::u128_greater(chain, own);
    std::unique_ptr<RelayedFull> f = relayed_full(h, fc, j);
    f->links.connect();
    f->links.run();
    const bool hello = f->relay->hello_ok(1);
    const int secs = tick_to(h, *f, ja.tip, 600);
    const auto& st = f->relay->stats();
    std::printf("  joinedstall: fork at %llu; J at %llu (cum_work %llu from its root); F from %llu (cum_work %llu) at "
                "%llu after %d s; catch-up asks %llu, steps %llu\n",
                (unsigned long long)f_pos, (unsigned long long)h[j].tree().best().pos, (unsigned long long)claim.lo,
                (unsigned long long)(f_pos + 3), (unsigned long long)own.lo,
                (unsigned long long)h[f->node].tree().best().pos, secs, (unsigned long long)st.catchup_requests.load(),
                (unsigned long long)st.catchup_steps.load());
    check(pre, "joinedstall: setup (the fork more than J_0 below J's tip; J's best_cum_work below F's own; the chain's "
               "work above it)");
    check(f->started && hello && h[f->node].tree().best().id == ja.tip && st.catchup_steps.load() >= 1
                  && st.bans.load() == 0 && st.strikes.load() == 0,
          "joinedstall: F, whose only peer holding the heavier chain is a joined node, catches up to its tip (steps " +
                  std::to_string(st.catchup_steps.load()) + ")");
    f->relay->stop();
    std::printf("  joinedstall: %.1f s\n", secs_since(t0));
}

// ---------------------------------------------------------------------------
// Relay links to several harness nodes: peer i + 1 is the harness node servers[i]; each request is answered in this
// thread by that node's serve_* and its HELLO answers the relay's; the replies wait for step(), in arrival order.
struct MultiServerLinks : pb::RelayLinks {
    Harness* h = nullptr;
    std::vector<std::size_t> servers;  // the harness node behind peer i + 1
    std::size_t self = 0;              // the relayed node (its peer id at every server)
    pb::PathbRelayNode* relay = nullptr;
    FrameFn frame;
    FrameFn control;
    EventFn event;
    std::set<std::uint64_t> up;
    std::deque<std::pair<std::uint64_t, std::vector<std::uint8_t>>> inbox;
    // A request's reply frames edited before they reach the inbox (unset: none).
    std::function<void(std::uint64_t, const std::vector<std::uint8_t>&, std::vector<std::vector<std::uint8_t>>&)> on_reply;
    void bind(FrameFn f, FrameFn c, EventFn e) override {
        frame = std::move(f);
        control = std::move(c);
        event = std::move(e);
    }
    void configure(const pb::PathbRelayOptions&) override {}
    bool listen(const std::string&, std::uint16_t) override { return true; }
    std::uint16_t listen_port() const override { return 0; }
    std::uint64_t dial(const std::string&, std::uint16_t) override { return 0; }
    bool send_to(std::uint64_t p, const std::vector<std::uint8_t>& f) override {
        if (up.count(p) == 0) return false;
        if (f.empty()) return true;
        const std::size_t server = servers[p - 1];
        pb::PathbNode& sv = *h->nodes[server];
        std::vector<std::vector<std::uint8_t>> out;
        if (f[0] == pb::kOpFbHello) out.push_back(*pb::encode_pathb_hello(sv.our_hello(5000 + server, 0)));
        if (f[0] == pb::kOpFcGetHeaders) out = sv.serve_getheaders(self, f, h->now).frames;
        if (f[0] == pb::kOpFcGetCarrier) out = sv.serve_getcarrier(self, f, h->now).frames;
        if (f[0] == pb::kOpFcGetBuckets) out = sv.serve_getbuckets(self, f, h->now).frames;
        if (on_reply) on_reply(p, f, out);
        for (std::vector<std::uint8_t>& x : out) inbox.emplace_back(p, std::move(x));
        return true;
    }
    void disconnect(std::uint64_t p) override {
        if (up.erase(p) == 0) return;
        event(p, false);
    }
    void ban_key(std::uint64_t, std::uint32_t) override {}
    bool is_banned_key(std::uint64_t) override { return false; }
    std::uint64_t addr_key(std::uint64_t) const override { return 0; }
    bool is_inbound(std::uint64_t) const override { return false; }
    bool has_peer(std::uint64_t p) const override { return up.count(p) != 0; }
    std::vector<std::uint64_t> peer_ids() const override { return {up.begin(), up.end()}; }
    std::size_t conns_from(std::uint64_t) const override { return 0; }
    std::string remote_ip(std::uint64_t) const override { return {}; }
    std::size_t n_peers() const override { return up.size(); }
    void stop() override {}
    void connect_all() {
        for (std::size_t i = 0; i < servers.size(); ++i) {
            up.insert(i + 1);
            event(i + 1, true);
        }
    }
    bool step() {
        if (inbox.empty()) return false;
        const auto [p, f] = std::move(inbox.front());
        inbox.pop_front();
        if (up.count(p) != 0) frame(p, f);
        relay->pump();
        return true;
    }
    void run() {
        relay->pump();
        while (step()) {
        }
    }
};

// joinedfresh: a fresh store (started empty, not launched: no mark in it) whose only servers are two nodes joined at
// L = 4,704 and at L + 120: the catch-up from position 0 gets no header (a joined server holds nothing at position 0),
// the HELLO tip is offered to the joiner, the attempt completes and is adopted: the store at the servers' tip, caught
// up (no record), building templates.
void joinedfresh() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    const std::uint64_t L = 4704, k = 120;
    KatNode a(net, kJ);
    grow(a, L);
    Harness h(net);
    Joined j1 = join_at(h, net, a, kJ);
    Joining j2 = joining_node(h, net, kJ);
    h.hello(j2.j, j1.s);
    const pb::JoinStep st2 = h[j2.j].run_join();
    const bool joined = j1.ok && st2.switched && h[j2.j].joined() != nullptr;
    check(joined, "joinedfresh: two nodes joined at L");
    if (!joined) return;
    const std::vector<pb::Hash32> next = grow(a, k);
    h.mon_tip = h_pos(L + k) + 1;
    for (const std::size_t j : {j1.jn.j, j2.j})
        for (const pb::Hash32& id : next)
            (void)h[j].on_carrier(j1.s, *pb::encode_fc_carrier(0, *a.bodies.get(id), pb::kRuledLaneParams.r_max));
    h.q.clear();
    const pb::Hash32 tip = a.store.best_tip();
    const bool ahead = h[j1.jn.j].tree().best().id == tip && h[j2.j].tree().best().id == tip
                       && h[j1.jn.j].tree().genesis().pos > 0 && h[j2.j].tree().genesis().pos > 0;
    MultiServerLinks links;
    links.h = &h;
    links.servers = {j1.jn.j, j2.j};
    pb::PathbRelayOptions o;
    o.threads = false;
    o.keepalive_ms = 0;
    pb::RelayClock clock;
    clock.mono_ms = [&h] { return h.now * 1000; };
    clock.wall_s = [&h] { return h.now; };
    pb::PathbRelayNode relay(o, links, clock);
    links.relay = &relay;
    const std::size_t r = h.nodes.size();
    links.self = r;
    h.kvs.push_back(std::make_unique<MemoryKv>());
    MemoryKv& kv = *h.kvs.back();
    h.nodes.push_back(std::make_unique<pb::PathbNode>(h.config(kat_table(net), false, kJ), relay.bind_io(h.io(r)), &kv));
    relay.attach(*h.nodes[r]);
    relay.set_drive([&links] { return links.step(); });
    std::string why;
    const bool started = relay.start(why);
    const std::string mark = pb::store_keys::caught(0);
    const bool fresh = h[r].tree().best().pos == 0 && !h[r].caught_up() && kv.data.count(mark) == 0;
    const pb::TemplateStatus s0 = h[r].make_template(h.now).status;
    links.connect_all();
    links.run();
    const bool hellos = relay.hello_ok(1) && relay.hello_ok(2);
    const std::uint64_t offers = relay.stats().empty_store_offers.load();
    int k_steps = 0;
    std::string last;
    for (; k_steps < 20 && h[r].tree().best().id != tip; ++k_steps) {
        if (const std::optional<pb::JoinStep> st = relay.join_step(); st && st->report) last = rep_desc(*st->report);
        links.run();
        h.now += 1;
        relay.tick();
        links.run();
    }
    const pb::TemplateStatus s1 = h[r].make_template(h.now).status;
    std::printf("  joinedfresh: servers at %llu (joined); the fresh store at %llu after %d steps; empty-store offers "
                "%llu; join attempts %llu; caught up %d; templates %d -> %d\n",
                (unsigned long long)h[j1.jn.j].tree().best().pos, (unsigned long long)h[r].tree().best().pos, k_steps,
                (unsigned long long)offers, (unsigned long long)relay.stats().join_attempts.load(),
                h[r].caught_up() ? 1 : 0, static_cast<int>(s0), static_cast<int>(s1));
    std::printf("  joinedfresh: the last attempt: %s\n", last.c_str());
    check(ahead && started && fresh && s0 == pb::TemplateStatus::WaitingForChain && hellos,
          "joinedfresh: setup (two joined servers at L + 120; a fresh store at position 0, no mark in it)" +
                  (why.empty() ? "" : "; " + why));
    check(offers >= 1 && h[r].tree().best().id == tip && h[r].caught_up() && kv.data.count(mark) != 0
                  && h[r].joined() != nullptr && relay.stats().bans.load() == 0 && relay.stats().strikes.load() == 0
                  && s1 != pb::TemplateStatus::NoPathbPeer && s1 != pb::TemplateStatus::CatchingUp
                  && s1 != pb::TemplateStatus::WaitingForChain
                  && s1 != pb::TemplateStatus::RestsOnClaims,
          "joinedfresh: the fresh store whose only servers are joined nodes joins at their tip and is caught up "
          "(offers " + std::to_string(offers) + ")");
    relay.stop();
    std::printf("  joinedfresh: %.1f s\n", secs_since(t0));
}

// A node on a chain of its own behind the relay in manual mode (the legs base_*), and the links it gets afterwards. What
// each of these does is read off its frames and off the relay's own log.
struct NewLinks {
    // The way over one link.
    struct Way {
        std::string asker = "nobody";  // who asked this server for headers first: the own comparison or a join attempt
        bool greeted = false;          // its (tip, server) pair was queued by then: the greeting offered it
        // the comparison's requests from the own chain until a header comes: the first and the last position, how many
        std::uint64_t first = 0, last = 0, asked = 0;
        std::uint64_t pages = 0, headers = 0, top = 0;  // its replies with headers; the last header's position
        std::string end = "none";                       // the end of this server's join attempt
        bool took = false;                              // the node went over by it
    };
    Harness& h;
    MultiServerLinks links;
    std::vector<std::string> lines;  // the relay's log
    std::unique_ptr<pb::PathbRelayNode> relay;
    std::size_t r = 0;               // the node
    std::optional<pb::Hash32> goal;  // the tip that the new links name; unset until they are made
    std::map<std::uint64_t, Way> ways;
    std::uint64_t attempts = 0;  // the join attempts since then, and the end of the last one
    std::string last = "none";
    pb::Weighed weighed;  // what the attempt weighed that the node went over by

    NewLinks(Harness& hh, std::vector<std::size_t> servers) : h(hh) {
        links.h = &h;
        links.servers = std::move(servers);
        links.on_reply = [this](std::uint64_t p, const std::vector<std::uint8_t>& req,
                                std::vector<std::vector<std::uint8_t>>& out) { note(p, req, out); };
        pb::PathbRelayOptions o;
        o.threads = false;
        o.keepalive_ms = 0;
        pb::RelayClock clock;
        clock.mono_ms = [this] { return h.now * 1000; };
        clock.wall_s = [this] { return h.now; };
        relay = std::make_unique<pb::PathbRelayNode>(o, links, clock, [this](const std::string& s) { lines.push_back(s); });
        links.relay = relay.get();
        r = h.nodes.size();
        links.self = r;
    }
    NewLinks(const NewLinks&) = delete;
    NewLinks& operator=(const NewLinks&) = delete;
    ~NewLinks() { relay->stop(); }

    pb::PathbNode& node() { return *h.nodes[r]; }
    bool start(std::unique_ptr<pb::PathbNode> n) {
        h.nodes.push_back(std::move(n));
        relay->attach(node());
        relay->set_drive([this] { return links.step(); });
        std::string why;
        return relay->start(why);
    }
    // A whole node at the tip of c, started from a store of its own (written as in oldkept).
    bool full(const KatNode& c) {
        h.kvs.push_back(std::make_unique<MemoryKv>());
        MemoryKv& kv = *h.kvs.back();
        pb::StoreHead head = kat_head(*c.net);
        std::optional<pb::LaneBatch> w = pb::adoption_batch(0, head, c.tree, c.store, c.bodies, c.ar, 0);
        if (w) w->put(pb::store_keys::caught(0), pb::encode_caught());
        if (!w || !pb::commit_lane_batch(kv, *w)) return false;
        pb::LoadResult rl = pb::pathb_load(kv, c.net->pool_id, c.net->rules_g, load_inputs(*c.net, kJ));
        return rl.state && start(std::make_unique<pb::PathbNode>(h.config(kat_table(*c.net), false, kJ),
                                                                 relay->bind_io(h.io(r)), std::move(*rl.state), &kv));
    }
    // A node that joined at the tip of c from peers 1 and 2; both links have ended since.
    bool joined(const KatNode& c) {
        h.kvs.push_back(std::make_unique<MemoryKv>());
        if (!start(std::make_unique<pb::PathbNode>(h.config(kat_table(*c.net), false, kJ), relay->bind_io(h.io(r)),
                                                   h.kvs.back().get(), pb::PathbNode::LoadFailed{})))
            return false;
        connect(1);
        connect(2);
        links.run();
        for (int i = 0; i < 20 && node().tree().best().id != c.store.best_tip(); ++i) turn();  // 20 as in joinedfresh
        links.disconnect(1);
        links.disconnect(2);
        links.run();
        return node().joined() != nullptr && node().tree().best().id == c.store.best_tip();
    }
    void connect(std::uint64_t p) {
        links.up.insert(p);
        links.event(p, true);
    }
    // A join step, then a second.
    void turn() {
        if (const std::optional<pb::JoinStep> st = relay->join_step(); st && st->report && goal) {
            Way& w = ways[st->report->server];
            ++attempts;
            last = w.end = rep_desc(*st->report);
            w.took = st->switched;
            if (st->switched) weighed = st->sw.weighed;
        }
        links.run();
        h.now += 1;
        relay->tick();
        links.run();
    }
    void note(std::uint64_t p, const std::vector<std::uint8_t>& req, const std::vector<std::vector<std::uint8_t>>& out) {
        pb::GetHeaders q;
        if (!goal || req[0] != pb::kOpFcGetHeaders || !pb::decode_fc_getheaders(req, 0, q).ok()) return;
        const bool attempt = q.from == pb::Hash32{};  // a join attempt names no share of the own chain
        const auto [at, fresh] = ways.try_emplace(p);
        Way& w = at->second;
        if (fresh) {
            w.asker = attempt ? "a join attempt" : "the comparison";
            w.greeted = node().pair_lives(*goal, p);
        }
        if (attempt) return;
        if (const pb::CarrierNode* from = node().tree().find(q.from); from != nullptr && w.pages == 0) {
            if (w.asked++ == 0) w.first = from->pos;
            w.last = from->pos;
        }
        pb::HeadersReply rep;
        if (out.empty() || !pb::decode_fc_headers(out[0], 0, 1u << 22, pb::kRuledLaneParams, rep).ok()) return;
        if (rep.headers.empty()) return;
        ++w.pages;
        w.headers += rep.headers.size();
        w.top = rep.first_pos + rep.headers.size() - 1;
    }
    // The relay's lines that gave the tip of p to the joiner: one ("": none).
    std::string handed(std::uint64_t p) const {
        std::string out;
        for (const std::string& l : lines)
            if (l.find(" peer " + std::to_string(p)) != std::string::npos
                && l.find("offered to the joiner") != std::string::npos)
                out += (out.empty() ? "" : " | ") + l;
        return out;
    }
};

// One node of the legs base_*: n stands alone at the tip of a, its journal's base above the share `fork`, the last one that
// a and b have in common; b has more work. The last two servers of n hold b: links to both are made at once, then come 120
// turns at most, a join step and a second each (two are needed: the first attempt takes the chain, the other link's finds
// the tip held). `under`: the fork lies below the node's tree as well.
// The node asks a new link for the headers after its own tip, then after the share 1, 2, 4 ... positions below it, down to
// the lowest one it holds. Each link's way is asked for by itself: its first request, the share where the comparison ended,
// the line that gave its tip to the joiner. So no other thing that moves a node can turn a leg green.
void back_by_new_links(const std::string& tag, NewLinks& n, bool started, const KatNode& a, const KatNode& b,
                       const pb::Hash32& fork, bool under) {
    if (!started) {
        check(false, tag + ": the node's start");
        return;
    }
    const auto num = [](std::uint64_t v) { return std::to_string(v); };
    pb::PathbNode& node = n.node();
    (void)node.prune(n.h.now);  // the step that the program runs by a timer
    n.turn();
    const std::uint64_t f = b.node(fork).pos, own = a.store.tip_pos(), top = b.store.tip_pos();
    const std::uint64_t base = node.store().base_pos(), low = node.tree().genesis().pos;
    const bool joined = node.joined() != nullptr, held = node.tree().find(fork) != nullptr;
    const pb::TemplateStatus alone = node.make_template(n.h.now).status;
    const std::string start = "links " + num(n.links.up.size()) + ", best " + num(node.tree().best().pos) + ", " +
                              num(own - f) + " past the fork at " + num(f) + "; journal base " + num(base) +
                              ", lowest share held " + num(low) + ", the fork held " + num(held) + ", caught up " +
                              num(node.caught_up()) + ", template " + num(static_cast<std::uint64_t>(alone));
    std::printf("  %s: alone: %s\n", tag.c_str(), start.c_str());
    const bool setup = n.links.up.empty() && node.caught_up() && node.tree().best().id == a.store.best_tip() && f < base
                       && held != under && (low > f) == under && node.pruned_full_node() == (under && !joined)
                       && alone == pb::TemplateStatus::Ok;
    check(setup, tag + ": setup (alone on a chain of its own, the fork below its journal's base): " + start);
    if (!setup) return;

    n.goal = b.store.best_tip();
    const std::uint64_t p2 = n.links.servers.size(), p1 = p2 - 1;
    n.connect(p1);
    n.connect(p2);
    n.links.run();
    // both greetings and both comparisons are over, no attempt has run
    const bool still = node.tree().best().id == a.store.best_tip();
    std::size_t queued = 0, marked = 0;
    for (const pb::AttemptQueue::Pair& q : node.joiner().queue().pairs()) {
        queued += q.candidate == *n.goal ? 1 : 0;
        marked += q.root_evidence ? 1 : 0;
    }
    int turns = 0;
    for (; turns < 120 && (node.tree().best().id != *n.goal || node.joiner().queue().size() != 0); ++turns) n.turn();

    std::uint64_t steps = 0, greeted = 0;
    for (const std::uint64_t p : {p1, p2}) {
        const NewLinks::Way& w = n.ways[p];
        const std::string line = n.handed(p);
        const std::uint64_t down = w.asked - std::min<std::uint64_t>(w.asked, 1);
        steps += down;
        greeted += w.greeted ? 1 : 0;
        std::string want;  // under a joined node's tree: none, the pair of the greeting is all there is
        if (!under)
            want = "relay: headers from peer " + num(p) + " win; fork at " + num(f) + " below the journal base " + num(base) +
                   ": offered to the joiner";
        else if (!joined)
            want = "relay: catch-up from peer " + num(p) + ": no header from the lowest held position " + num(low) +
                   ": its tip offered to the joiner (root evidence)";
        const std::string way = "asked first by " + w.asker + " from " + num(w.first) +
                                (w.greeted ? ", its pair queued by the greeting" : ", no pair queued by the greeting") +
                                "; steps down " + num(down) + ", the last from " + num(w.last) + "; pages up " +
                                num(w.pages) + " (" + num(w.headers) + " headers, to " + num(w.top) + "); " +
                                (line.empty() ? "no line gives its tip to the joiner" : line) + "; attempt: " + w.end +
                                (w.took ? "; taken; " + pb::weighed_line(n.weighed) : std::string());
        std::printf("  %s: new link %llu: %s\n", tag.c_str(), (unsigned long long)(p - p1 + 1), way.c_str());
        check(n.relay->hello_ok(p) && w.asker == "the comparison" && w.first == own && w.greeted == joined && line == want
                      && (under ? w.last == low && w.pages == 0 : w.last <= f && w.pages > 0 && w.top > own),
              tag + ": new link " + num(p - p1 + 1) + " is compared from the own tip down, and its tip goes to the joiner: " +
                      way);
    }
    const pb::PathbRelayStats& st = n.relay->stats();
    const pb::TemplateStatus after = node.make_template(n.h.now).status;
    check(node.tree().best().id == *n.goal && n.attempts >= 1 && st.strikes.load() == 0 && st.bans.load() == 0
                  && after == pb::TemplateStatus::Ok,
          tag + ": a new link brings a node " + num(own - f) + " past the fork to the pool's chain (lowest held " + num(low) +
                  ", best " + num(node.tree().best().pos) + ", asked " + num(top) + "; steps " + num(steps) +
                  ", pairs at the greeting " + num(greeted) + ", root-evidence offers " +
                  num(st.root_evidence_offers.load()) + ", attempts " + num(n.attempts) + ", last attempt " + n.last +
                  "; strikes " + num(st.strikes.load()) + ", bans " + num(st.bans.load()) + ", template " +
                  num(static_cast<std::uint64_t>(after)) + ", turns " + num(turns) + ")");
    // the shares in common are weighed too where both trees hold the fork: the two sums differ by what lies above it
    const bool weighs = under ? n.weighed.by == pb::WeighedBy::Height
                              : n.weighed.by == pb::WeighedBy::Fork
                                        && pb::bound_work_minus(n.weighed.theirs, n.weighed.ours) ==
                                                   pb::bound_work_minus(b.tree.best().cum_work, a.tree.best().cum_work);
    const std::size_t evidence = under && !joined ? 2 : 0;
    const pb::PathbNode::SwitchCounts& c = node.switch_counts();
    check(still && queued == 2 && marked == evidence && n.ways[p1].took != n.ways[p2].took && c.joiner_switches == 1
                  && c.switches == 0 && n.weighed.takes && weighs,
          tag + ": one join attempt over one of the two links did it, and nothing else (moved before it " + num(!still) +
                  "; pairs queued " + num(queued) + ", by root evidence " + num(marked) + "; switches by the joiner " +
                  num(c.joiner_switches) + ", by the journal " + num(c.switches) + "; weighed=" +
                  pb::weighed_by_name(n.weighed.by) + ")");
}

// base_in: the node still holds the fork, 1,200 positions below its tip and so below the journal's base: the comparison
// finds it, and the headers above it win. The two chains go on from the fork by 1,200 and 1,700 shares, as in deep. First a
// whole node, then one that joined at the same tip.
void base_in() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    const std::uint64_t L = 4704;  // a bin seals at L (12 positions per Monero height)
    ChainShape sb;
    sb.nonce0 = 7000000;
    KatNode a(net, kJ);
    grow(a, L - 1200);
    const pb::Hash32 fork = a.store.best_tip();
    KatNode b(a);
    grow(a, 1200);
    grow(b, 1700, sb);
    Harness h(net);
    h.program_headers_frame();
    h.mon_tip = h_pos(b.store.tip_pos()) + 1;
    const std::size_t s = h.nodes.size();
    for (const KatNode* c : {&a, &a, &b, &b}) h.nodes.push_back(server_from(h, *c, kJ, h.nodes.size()));
    {
        NewLinks n(h, {s + 2, s + 3});
        back_by_new_links("base_in full", n, n.full(a), a, b, fork, false);
    }
    {
        NewLinks n(h, {s, s + 1, s + 2, s + 3});
        back_by_new_links("base_in joined", n, n.joined(a), a, b, fork, false);
    }
    std::printf("  base_in: %llu RandomX checks, %.1f s\n", (unsigned long long)h.rx_calls, secs_since(t0));
}

// base_under_full, base_under_joined: the fork, share 100, lies below the node's tree as well: at 6,500 a whole node has
// pruned it, and the tree of a node that joined there never held it. No share that the node can name is in the other chain,
// so no header comes. The whole node offers the tip once the lowest share it holds is answered by none (root evidence);
// the joined one offered it at the greeting. Then the work at the heights that both count decides: over the heights of
// the own chain, twelve shares each, the other one has thirteen.
void base_under(bool joined) {
    const auto t0 = std::chrono::steady_clock::now();
    const std::string tag = joined ? "base_under joined" : "base_under full";
    JoinNet net(900);
    const std::uint64_t L = 6500, f = 100, heights = pb::ceil_div(L - f, 12);
    ChainShape sb;
    sb.nonce0 = 7000000;
    sb.hof = phases(f, {{heights, 13}});
    KatNode a(net, kJ);
    grow(a, f);
    const pb::Hash32 fork = a.store.best_tip();
    KatNode b(a);
    grow(a, L - f);
    grow(b, heights * 13, sb);
    Harness h(net);
    h.program_headers_frame();
    h.mon_tip = sb.hof(b.store.tip_pos()) + 1;
    const std::size_t s = h.nodes.size();
    std::vector<std::size_t> servers = {s, s + 1};
    if (joined) servers.insert(servers.end(), {s + 2, s + 3});
    for (std::size_t i = 0; i < servers.size(); ++i)
        h.nodes.push_back(server_from(h, joined && i < 2 ? a : b, kJ, h.nodes.size()));
    NewLinks n(h, servers);
    back_by_new_links(tag, n, joined ? n.joined(a) : n.full(a), a, b, fork, true);
    std::printf("  %s: %llu RandomX checks, %.1f s\n", tag.c_str(), (unsigned long long)h.rx_calls, secs_since(t0));
}
void base_under_full() { base_under(false); }
void base_under_joined() { base_under(true); }

// ---------------------------------------------------------------------------
// The legs look_*: a node on a chain of its own whose links stay up. Each link greets at a share that the node holds, then
// its server stands on another chain and sends that chain's shares unasked. NewLinks, with the node's own header requests
// written down one by one, and with servers that answer in part. A server answers no ask for a parent unless `parents`.
struct LookRig : NewLinks {
    struct Ask {  // one header request of the node's own comparison (a join attempt's names no share)
        std::uint64_t at = 0, peer = 0, max = 0, headers = 0;  // headers: those of the reply
        pb::Hash32 from{}, stop{};
    };
    std::vector<Ask> asks;
    std::uint64_t body_asks = 0;     // its asks for more than one share at once (a comparison's bodies)
    std::set<std::uint64_t> silent;  // these links answer no request for headers
    std::map<std::uint64_t, std::uint64_t> answers;  // ... so many of the comparison's requests, then none
    std::set<std::uint64_t> bare;    // ... the comparison's requests with no header, an attempt's with one header alone
    std::set<std::uint64_t> mute;    // ... the comparison's requests, an attempt's with one header alone
    std::set<std::uint64_t> above;   // ... the comparison's requests with no header (their tree begins above the fork)
    std::set<std::uint64_t> astray;  // ... the comparison's requests with their server's own chain, whatever share they name
    std::map<std::uint64_t, std::uint64_t> breaks;  // ... each fourth page with headers comes with none
    std::set<std::uint64_t> forms;   // ... each page's headers claim another sum than before (a header's hash binds no claim)
    std::uint64_t told = 0;
    bool parents = false;
    std::set<pb::Hash32> hidden;           // Monero blocks that the node does not hold
    std::optional<pb::RatchetParams> rp;   // the node's, if not the ruled ones
    std::uint64_t J = kJ;                  // the node's journal depth
    std::map<std::uint64_t, std::function<void()>> during;  // done once, at the first request of an attempt over that link

    LookRig(Harness& hh, std::vector<std::size_t> servers) : NewLinks(hh, std::move(servers)) {
        links.on_reply = [this](std::uint64_t p, const std::vector<std::uint8_t>& req,
                                std::vector<std::vector<std::uint8_t>>& out) { seen(p, req, out); };
    }
    pb::PathbNodeConfig conf(const pb::EpochTable& T, bool launch) const {
        pb::PathbNodeConfig c = h.config(T, launch, J);
        if (rp) c.rp = *rp;
        return c;
    }
    pb::PathbNodeIo io() {
        pb::PathbNodeIo o = h.io(r);
        o.resolve_pr = [this, inner = o.resolve_pr](const pb::Hash32& p) {
            return hidden.count(p) != 0 ? pb::PrInfo{} : inner(p);
        };
        return o;
    }
    // The node at the tip of c, a whole one that has caught up and has not pruned.
    bool whole(const KatNode& c) {
        pb::LoadedState st{kat_head(*c.net), c.tree, c.store, c.ar, c.bodies, 0, 0, {}};
        st.caught_up = true;
        for (const auto& [id, ref] : c.net->book.refs) st.refs[id] = ref;
        st.refs[c.net->author_id] = c.net->author;
        return start(std::make_unique<pb::PathbNode>(conf(c.T, true), relay->bind_io(io()), std::move(st), nullptr));
    }
    // NewLinks::joined with this rig's rules and blocks.
    bool joined(const KatNode& c) {
        h.kvs.push_back(std::make_unique<MemoryKv>());
        if (!start(std::make_unique<pb::PathbNode>(conf(kat_table(*c.net), false), relay->bind_io(io()), h.kvs.back().get(),
                                                   pb::PathbNode::LoadFailed{})))
            return false;
        for (const std::uint64_t p : {1, 2}) connect(p);
        links.run();
        for (int i = 0; i < 20 && node().tree().best().id != c.store.best_tip(); ++i) turn();  // 20 as in joinedfresh
        for (const std::uint64_t p : {1, 2}) links.disconnect(p);
        links.run();
        return node().joined() != nullptr && node().tree().best().id == c.store.best_tip();
    }
    void seen(std::uint64_t p, const std::vector<std::uint8_t>& req, std::vector<std::vector<std::uint8_t>>& out) {
        if (req[0] == pb::kOpFcGetCarrier && !node().attempting()) {
            pb::GetCarrier c;
            if (pb::decode_fc_getcarrier(req, 0, pb::kRuledLaneParams, c).ok() && c.ids.size() > 1) ++body_asks;
            if (!parents) out.clear();
            return;
        }
        pb::GetHeaders q;
        if (req[0] != pb::kOpFcGetHeaders || !pb::decode_fc_getheaders(req, 0, q).ok()) return;
        const bool attempt = q.from == pb::Hash32{};
        if (attempt) {
            if (silent.count(p) != 0) out.clear();
            if (bare.count(p) != 0 || mute.count(p) != 0) cut_short(out);
            if (const auto d = during.find(p); d != during.end()) {
                const std::function<void()> f = std::move(d->second);
                during.erase(d);
                f();
            }
            return;
        }
        if (astray.count(p) != 0) {
            pb::GetHeaders its = q;
            its.stop = h[links.servers[p - 1]].tree().best().id;
            out = h[links.servers[p - 1]].serve_getheaders(links.self, pb::encode_fc_getheaders(its), h.now).frames;
        }
        std::uint64_t n = in_reply(out);
        const auto br = breaks.find(p);
        if (bare.count(p) != 0 || above.count(p) != 0 || (n > 0 && br != breaks.end() && ++br->second % 4 == 0)) {
            pb::GetHeaders none = q;  // from a share that no server holds: the reply has no header
            none.from = pb::Hash32{};
            none.from[0] = 1;
            out = h[links.servers[p - 1]].serve_getheaders(links.self, pb::encode_fc_getheaders(none), h.now).frames;
            n = 0;
        }
        if (n > 0 && forms.count(p) != 0) other_form(out);
        if (silent.count(p) != 0) out.clear();
        if (const auto w = answers.find(p); w != answers.end() && asked(p) >= w->second) {
            out.clear();
            n = 0;
        }
        asks.push_back(Ask{h.now, p, q.max, n, q.from, q.stop});
    }
    // Of an attempt's page the newest header alone: the attempt ends there, before a hash. A link's replies are read in the
    // order of its requests, so a request left without one would take the reply of the next.
    static void cut_short(std::vector<std::vector<std::uint8_t>>& out) {
        pb::HeadersReply rep;
        if (out.empty() || !pb::decode_fc_headers(out[0], 0, 1u << 22, pb::kRuledLaneParams, rep).ok() || rep.headers.empty())
            return;
        rep.first_pos += rep.headers.size() - 1;
        rep.headers.erase(rep.headers.begin(), rep.headers.end() - 1);
        if (std::optional<std::vector<std::uint8_t>> f = pb::encode_fc_headers(rep, 1u << 22)) out[0] = std::move(*f);
    }
    void other_form(std::vector<std::vector<std::uint8_t>>& out) {
        pb::HeadersReply rep;
        if (!pb::decode_fc_headers(out[0], 0, 1u << 22, pb::kRuledLaneParams, rep).ok()) return;
        ++told;
        for (pb::CarrierHeader& x : rep.headers)
            x.cum_work_claim = ::c2pool::xmr::native::u128_add(x.cum_work_claim, ::c2pool::xmr::native::U128{told, 0});
        if (std::optional<std::vector<std::uint8_t>> f = pb::encode_fc_headers(rep, 1u << 22)) out[0] = std::move(*f);
    }
    static std::uint64_t in_reply(const std::vector<std::vector<std::uint8_t>>& out) {
        pb::HeadersReply rep;
        if (out.empty() || !pb::decode_fc_headers(out[0], 0, 1u << 22, pb::kRuledLaneParams, rep).ok()) return 0;
        return rep.headers.size();
    }
    // The share at position x of c, sent unasked over link p.
    void share(std::uint64_t p, const KatNode& c, std::uint64_t x) {
        links.inbox.emplace_back(p, frame_of(*c.bodies.get(at_pos(c, x))));
        links.run();
    }
    // Those of the positions x to last, that came from p before: given to the node itself, for the relay's frame meter takes no
    // such number at once. They wait here (or have their place); none is the link's sign.
    void before(std::uint64_t p, const KatNode& c, std::uint64_t x, std::uint64_t last) {
        for (; x <= last; ++x) (void)node().on_carrier(p, frame_of(*c.bodies.get(at_pos(c, x))));
        links.run();
    }
    static std::vector<std::uint8_t> frame_of(const pb::CarrierBodyV3& b) {
        return *pb::encode_fc_carrier(0, b, pb::kRuledLaneParams.r_max);
    }
    bool on(const KatNode& c) { return node().tree().best().id == c.store.best_tip(); }
    std::uint64_t asked(std::uint64_t p, std::uint64_t since = 0) const {
        return static_cast<std::uint64_t>(
                std::count_if(asks.begin(), asks.end(), [&](const Ask& a) { return a.peer == p && a.at >= since; }));
    }
    std::uint64_t read(std::uint64_t p, std::uint64_t since = 0) const {
        std::uint64_t n = 0;
        for (const Ask& a : asks) n += a.peer == p && a.at >= since ? a.headers : 0;
        return n;
    }
    // The most headers that one request asked for.
    std::uint64_t widest() const {
        std::uint64_t m = 0;
        for (const Ask& a : asks) m = std::max(m, a.max);
        return m;
    }
    bool ok_job() { return node().make_template(h.now).status == pb::TemplateStatus::Ok; }
    bool clean() const { return relay->stats().strikes.load() == 0 && relay->stats().bans.load() == 0; }
    // The owner's lines of a split, as the log has them.
    std::vector<std::string> told_split() const {
        std::vector<std::string> out;
        for (const std::string& l : lines)
            if (l.find("split:") == 0 || l.find("the split is over:") == 0) out.push_back(l);
        return out;
    }
    static std::string row(const std::vector<std::string>& v) {
        std::string out;
        for (const std::string& l : v) out += (out.empty() ? "" : " | ") + l;
        return out;
    }
    std::string status() const { return row(relay->link_lines()); }
};
std::string str(std::uint64_t v) { return std::to_string(v); }
// The most headers of a look's request: the receipts of one frame, 1 + R_MAX = 17.
const std::uint64_t kLookPage = pb::max_receipts_per_frame(pb::kRuledLaneParams.r_max);
// The abandon timeout of the harness's nodes, the program's 11 s: how old a sign is when a look opens, and the shortest rest.
constexpr std::uint64_t kLookWait = pb::kAbandonTimeoutDefault;
// The own chain of look_right and look_ends above the fork: thirteen shares a height, so its 1,200 shares there stand 93
// heights above the fork. The heights of a branch from that fork are open to shares yet (96 heights are): its shares wait at
// the node, and lead from the newest one down to the fork. With twelve a height, 100 heights, the lowest ones are let go.
ChainShape near_above(std::uint64_t fork) {
    ChainShape s;
    s.hof = phases(fork, {{pb::kRuledLaneParams.open_bins, 13}});
    return s;
}

// look_living: a node 1,200 past the fork at 3,000 (the journal reaches 1,152), two links that greeted at the fork; both send
// only the newest share of the pool's chain, a newer one every 5 s from 4,680 to 4,700, so no share has a parent here. The
// look opens 11 s after the first one, from the own tip down (1, 2, 4 ... 2,048 below it), then up in pages of 17, and the
// joiner takes the chain. No second greeting, no new link.
void look_living() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    ChainShape sb;
    sb.nonce0 = 7000000;
    KatNode a(net, kJ);
    grow(a, 3000);
    KatNode f(a);
    KatNode b(a);
    grow(a, 1200);
    grow(b, 1700, sb);
    Harness h(net);
    h.program_headers_frame();
    h.mon_tip = h_pos(4700) + 1;
    const std::size_t s = h.nodes.size();
    for (const KatNode* c : {&f, &b}) h.nodes.push_back(server_from(h, *c, kJ, h.nodes.size()));
    LookRig n(h, {s, s});
    const bool started = n.whole(a);
    n.connect(1);
    n.connect(2);
    n.links.run();
    const bool setup = started && n.relay->hello_ok(1) && n.relay->hello_ok(2) && n.asks.empty() && n.ok_job();
    check(setup, "look_living: setup (two links that greeted at a share held here)");
    if (!setup) return;
    n.links.servers = {s + 1, s + 1};
    n.goal = b.store.best_tip();
    const std::uint64_t from = h.now;
    std::uint64_t x = 4680, jobs = 0, turns = 0;
    for (; turns < 120 && n.node().tree().best().id != *n.goal; ++turns) {
        if (turns % 5 == 0 && x <= 4700) {
            n.share(1, b, x);
            n.share(2, b, x++);
        }
        jobs += n.ok_job() ? 1 : 0;
        n.turn();
    }
    const std::uint64_t first = n.asks.empty() ? 0 : n.asks.front().at - from;
    const std::string way = "best " + str(n.node().tree().best().pos) + ", asked 4700; first request after " + str(first) +
                            " s, header requests " + str(n.asks.size()) + ", the widest " + str(n.widest()) + ", headers " +
                            str(n.read(1) + n.read(2)) + ", attempts " + str(n.attempts) + ", last " + n.last + ", turns " +
                            str(turns);
    std::printf("  look_living: %s\n", way.c_str());
    check(!n.asks.empty() && first >= kLookWait && first <= kLookWait + 1 && n.asks.front().from == a.store.best_tip(),
          "look_living: the look opens when the sign is 11 s old, a newer share starts no new clock: " + way);
    check(n.widest() == kLookPage && n.body_asks == 0, "look_living: a look asks for 17 headers at most and for no body: " + way);
    check(n.on(b) && n.attempts >= 1 && jobs == turns && n.clean() && n.links.up.size() == 2 && n.node().caught_up()
                  && n.ok_job(),
          "look_living: a node past its journal goes over to the pool's chain on the links it has: " + way);
    std::printf("  look_living: %llu RandomX checks, %.1f s\n", (unsigned long long)h.rx_calls, secs_since(t0));
}

// look_right: the node (4,200, fork at 3,000) has the heavier chain. Links 1 and 2 stand on the lighter one at 3,900 and send
// its newest share; the 899 below wait here: the lowest has its parent held, so the look starts at the fork itself. Then a
// newer share every 11 s on both for 600 s (54), none for 300 s, then the newest one is replaced by another at its place.
// 900 + 54 < 1,200: never heavier. A look reads what is new, at most 17 a request, and nothing twice; no attempt, and a job
// at any time. The log says of each of the two links once that this node's chain counts more.
// Then link 3 comes with the chain of 4,700: it has its turn beside the two.
void look_right() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    ChainShape sa = near_above(3000), sb, sc;
    sb.nonce0 = 7000000;
    sc.nonce0 = 8000000;
    KatNode a(net, kJ);
    grow(a, 3000);
    KatNode f(a);
    KatNode b(a);
    grow(a, 1200, sa);
    grow(b, 900, sb);
    KatNode b0(b);
    grow(b, 53, sb);
    KatNode c(b);
    grow(b, 1, sb);     // 3,954
    grow(c, 747, sc);   // another share at 3,954, and up to 4,700
    Harness h(net);
    h.program_headers_frame();
    h.mon_tip = h_pos(4700) + 1;
    const std::size_t s = h.nodes.size();
    for (const KatNode* k : {&f, &b0, &c}) h.nodes.push_back(server_from(h, *k, kJ, h.nodes.size()));
    LookRig n(h, {s, s, s});
    const bool started = n.whole(a);
    for (const std::uint64_t p : {1, 2, 3}) n.connect(p);
    n.links.run();
    const bool setup = started && n.relay->hello_ok(3) && n.asks.empty();
    check(setup, "look_right: setup (three links that greeted at a share held here)");
    if (!setup) return;
    n.goal = b.store.best_tip();
    n.links.servers = {s + 1, s + 1, s};
    n.before(1, b, 3001, 3899);
    for (const std::uint64_t p : {1, 2}) n.share(p, b, 3900);
    std::uint64_t jobs = 0, held = 0, x = 3900;
    const std::uint64_t start = h.now;
    const auto turn = [&] {
        n.turn();
        held += n.node().tree().best().id == a.store.best_tip() ? 1 : 0;
        jobs += h.now % 10 != 0 || n.ok_job() ? 1 : 0;
    };
    std::uint64_t first_end = 0;
    bool aimed = false;  // a look goes to the newest share of its link, not to that of the look before
    for (int t = 0; t < 900; ++t) {
        if (t < 594 && t % 11 == 10) {
            ++x;
            (void)h[s + 1].on_carrier(9, LookRig::frame_of(*b.bodies.get(at_pos(b, x))));
            for (const std::uint64_t p : {1, 2}) n.share(p, b, x);
        }
        if (t == 850) {  // the share read last has lost its place at both neighbours
            aimed = !n.asks.empty() && n.asks.back().stop == at_pos(b, x);
            n.links.servers = {s + 2, s + 2, s};
            for (const std::uint64_t p : {1, 2}) n.share(p, c, 3954);
        }
        turn();
        if (t == 60) first_end = h.now;
    }
    const std::uint64_t whole = n.read(1) + n.read(2), later = n.read(1, first_end) + n.read(2, first_end);
    const std::uint64_t looks = n.asked(1, first_end) + n.asked(2, first_end), hashes = h.rx_calls;
    std::uint64_t most = 0;
    for (const LookRig::Ask& k : n.asks)
        if (k.at >= first_end) most = std::max(most, k.headers);
    const std::string way = "shares to " + str(x) + "; headers " + str(whole) + ", of them " + str(later) + " in " + str(looks) +
                            " requests after the first minute, " + str(most) + " at most in one; the widest request " +
                            str(n.widest()) + "; hashes " + str(hashes) + "; attempts " + str(n.attempts) + "; seconds on the own chain " +
                            str(held) + ", with a job " + str(jobs) + "; first request after " +
                            str(n.asks.empty() ? 0 : n.asks.front().at - start) + " s";
    std::printf("  look_right: %s\n", way.c_str());
    check(!n.asks.empty() && n.asks.front().from == f.store.best_tip() && n.widest() == kLookPage,
          "look_right: the look starts at the newest share of that chain held here, 17 headers a request: " + way);
    check(looks > 0 && aimed && most <= 2 * (kLookWait + 11) / 11 && whole <= 2 * 955 + 2 * looks,
          "look_right: each link's branch is read once, then the new shares alone, also after its newest one changed: " + way);
    check(held == 900 && jobs == 900 && n.attempts == 0 && n.clean() && n.body_asks == 0,
          "look_right: the heavier chain stays, with a job at any time and no join attempt: " + way);
    const std::vector<std::string> told = n.told_split();
    const auto said = [&](std::uint64_t p) {
        return std::count(told.begin(), told.end(),
                          "split: this node's chain counts more than that of peer " + str(p) + "; nothing to do");
    };
    check(said(1) == 1 && said(2) == 1 && n.status().empty(),
          "look_right: the owner reads once of each link that the own chain counts more, and then nothing: " +
                  LookRig::row(told));
    // two links that are ready again and again, and a younger one
    n.links.servers = {s + 2, s + 2, s + 2};
    n.goal = c.store.best_tip();
    n.share(3, c, 4700);
    const std::uint64_t young = h.now;
    int k = 0;
    for (; k < 60 && n.node().tree().best().id != *n.goal; ++k) n.turn();
    const std::string turns = "first request to link 3 " +
                              (n.asked(3) == 0 ? std::string("never")
                                               : "after " + str(std::find_if(n.asks.begin(), n.asks.end(), [](const LookRig::Ask& q) {
                                                                    return q.peer == 3; })->at - young) + " s") +
                              ", best " + str(n.node().tree().best().pos) + ", asked 4700, after " + str(k) + " s";
    std::printf("  look_right: %s\n", turns.c_str());
    check(n.node().tree().best().id == *n.goal, "look_right: a younger link has its turn beside two that are always ready: " + turns);
    std::printf("  look_right: %llu RandomX checks before link 3, %.1f s\n", (unsigned long long)hashes, secs_since(t0));
}

// look_ends: the node (4,200, fork at 3,000; journal base 3,048) and six links, each with an end of its own. Link 1 stands
// on a heavier chain that left at 3,100, within the journal: one page above the fork, then nothing. Link 2 answers every
// request with no header: 15 (the own tip, 1, 2, 4 ... 4,096 below it, position 0). Link 3 serves the chain of 4,700, of which
// 3,001 to 3,900 wait here, and breaks off at each fourth page: 4 requests a look, 3 with headers, new ones at its first look
// alone, though each time in another form. Link 4 answers nothing. Link 6 has sent a share of the chain of 4,700, but answers
// with headers of the own chain alone, whatever share is named: none from the own tip, that tip from one below it, then none
// again. 900 s, more than the rest that link 1 has from its 12 steps and 55 pages of common headers (67 x 11 = 737 s). Then
// a share of link 1's chain gets its place here, and the link's next look opens. Then link 5: its server's tree begins above
// the fork, so the comparison gets no header, but it serves its chain to an attempt.
void look_ends() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    ChainShape sa = near_above(3000), sb, sc;
    sb.nonce0 = 7000000;
    sc.nonce0 = 8000000;
    KatNode a(net, kJ);
    grow(a, 3000);
    KatNode f(a);
    KatNode b(a);
    grow(a, 100, sa);
    KatNode c(a);
    grow(a, 1100, sa);
    grow(b, 1700, sb);
    grow(c, 1300, sc);
    Harness h(net);
    h.program_headers_frame();
    h.mon_tip = h_pos(4700) + 1;
    const std::size_t s = h.nodes.size();
    for (const KatNode* k : {&f, &c, &b, &a}) h.nodes.push_back(server_from(h, *k, kJ, h.nodes.size()));
    LookRig n(h, {s, s, s, s, s, s});
    const bool started = n.whole(a);
    for (const std::uint64_t p : {1, 2, 3, 4, 5, 6}) n.connect(p);
    n.links.run();
    const bool setup = started && n.relay->hello_ok(6) && n.asks.empty();
    check(setup, "look_ends: setup (six links that greeted at a share held here)");
    if (!setup) return;
    n.goal = b.store.best_tip();
    n.links.servers = {s + 1, s + 2, s + 2, s + 2, s + 2, s + 3};
    n.bare = {2};
    n.breaks[3] = 0;
    n.forms = {3};
    n.silent = {4};
    n.above = {5};
    n.astray = {6};
    n.before(3, b, 3001, 3899);
    n.share(1, c, 4400);
    n.share(3, b, 3900);
    for (const std::uint64_t p : {2, 4, 6}) n.share(p, b, 4690);
    std::uint64_t held = 0, jobs = 0, near_end = 0;
    bool open4 = false;
    const std::uint64_t hashed = h.rx_calls;
    for (int t = 0; t < 900; ++t) {
        n.turn();
        held += n.node().tree().best().id == a.store.best_tip() ? 1 : 0;
        jobs += t % 10 != 0 || n.ok_job() ? 1 : 0;
        if (near_end == 0 && n.asked(1) != 0 && !n.relay->catchup_view(1)) near_end = h.now;
        if (n.asked(4) != 0 && n.asked(4, h.now - kLookWait - 1) == 0 && n.relay->catchup_view(4)) open4 = true;
    }
    const std::uint64_t pairs = static_cast<std::uint64_t>(std::count_if(n.lines.begin(), n.lines.end(), [](const std::string& l) {
        return l.find("offered to the joiner") != std::string::npos; }));
    std::uint64_t anew = 0;  // link 3's looks, each from the fork: its place went with each broken answer
    for (const LookRig::Ask& q : n.asks) anew += q.peer == 3 && q.from == f.store.best_tip() ? 1 : 0;
    const std::uint64_t hashes = h.rx_calls - hashed;
    const std::string way = "requests " + str(n.asked(1)) + ", " + str(n.asked(2)) + ", " + str(n.asked(3)) + ", " + str(n.asked(4)) +
                            ", link 6 " + str(n.asked(6)) + "; link 1: headers " + str(n.read(1)) + ", requests after its look " +
                            str(n.asked(1, near_end + 1)) + "; body asks " + str(n.body_asks) + "; link 3: looks from the fork " +
                            str(anew) + "; pairs without a proof " + str(pairs) + "; hashes " + str(hashes) +
                            "; seconds on the own chain " + str(held) + ", with a job " + str(jobs);
    std::printf("  look_ends: %s\n", way.c_str());
    check(near_end != 0 && n.read(1) <= 3100 - 2152 + kLookPage && n.asked(1, near_end + 1) == 0 && n.body_asks == 0,
          "look_ends: a fork within the journal ends the look at its page, and no other one opens on that link: " + way);
    check(pairs == 1 && n.asked(2) == 15 && held == 900 && jobs == 900 && n.clean(),
          "look_ends: a link that shows no header gets one pair and no second look while that pair is tried: " + way);
    check(anew > 2 && anew <= 900 / (4 * kLookWait) + 2,
          "look_ends: an answer that breaks off ends the look; the next one, after a rest for each request that showed no more "
          "work, starts anew: " + way);
    check(n.asked(4) == 1 && !open4, "look_ends: a silent link's look ends by the clock of its request: " + way);
    // at most: the page of link 1 with its fork, the three pages of link 3 above its own
    check(n.asked(6) > 0 && hashes <= 4 * kLookPage, "look_ends: a header of the own chain is not hashed again: " + way);
    n.share(1, c, 3101);
    const bool placed = n.node().tree().find(at_pos(c, 3101)) != nullptr;
    n.share(1, c, 4400);
    const std::uint64_t again = h.now;
    for (std::uint64_t t = 0; t < 3 * kLookWait; ++t) n.turn();
    check(placed && n.asked(1, again) > 0 && n.on(a),
          "look_ends: once a share of the link has its place here, the fork that its look found says nothing more (requests " +
                  str(n.asked(1, again)) + ")");
    n.links.disconnect(2);
    n.share(5, b, 4700);
    int k = 0;
    for (; k < 120 && n.node().tree().best().id != *n.goal; ++k) n.turn();
    const std::string over = "best " + str(n.node().tree().best().pos) + ", asked 4700, after " + str(k) + " s; attempts " +
                             str(n.attempts) + ", last " + n.last;
    std::printf("  look_ends: %s\n", over.c_str());
    check(n.on(b) && n.read(5) == 0,
          "look_ends: a server whose tree begins above the fork: its chain comes by the pair without a proof: " + over);
    std::printf("  look_ends: %llu RandomX checks, %.1f s\n", (unsigned long long)h.rx_calls, secs_since(t0));
}

// look_sign: what the kept share of a link is and when it goes. The node and its two links stand on one chain at 300; both
// send a share of another chain (left at 290, 20 shares) whose parent nobody gives. Then the pool goes on: the next share of
// the chain on both links every 5 s for 60 s, link 1 first, so on link 2 each is one that has its place already. The one that
// never gets a place is no sign any more, on either link: no request. Then link 2 sends it again and nothing after it. Its
// server stands on the node's own chain, at 300: no header comes, and the attempt at it ends at the tip it names.
void look_sign() {
    JoinNet net(900);
    ChainShape se;
    se.nonce0 = 7000000;
    KatNode a(net, kJ);
    grow(a, 290);
    KatNode e(a);
    grow(a, 10);
    KatNode f(a);
    grow(a, 60 / 5);
    grow(e, 20, se);
    Harness h(net);
    h.program_headers_frame();
    h.mon_tip = h_pos(312) + 1;
    const std::size_t s = h.nodes.size();
    h.nodes.push_back(server_from(h, f, kJ, s));
    LookRig n(h, {s, s});
    const bool started = n.whole(f);
    for (const std::uint64_t p : {1, 2}) n.connect(p);
    n.links.run();
    n.goal = a.store.best_tip();
    for (const std::uint64_t p : {1, 2}) n.share(p, e, 310);
    std::uint64_t x = 300;
    for (int t = 0; t < 60; ++t) {
        if (t % 5 == 0) {
            ++x;
            for (const std::uint64_t p : {1, 2}) n.share(p, a, x);
        }
        n.turn();
    }
    const std::size_t quiet = n.asks.size();
    const bool waits = n.node().tree().find(at_pos(e, 310)) == nullptr;
    check(started && n.relay->hello_ok(2) && waits && quiet == 0 && n.on(a),
          "look_sign: a share that gets no place is no sign once a newer one of its link has its place (requests " + str(quiet) +
                  ", best " + str(n.node().tree().best().pos) + ")");
    n.share(2, e, 310);
    const std::uint64_t hashed = h.rx_calls;
    for (std::uint64_t t = 0; t <= kLookWait + 1; ++t) n.turn();
    check(n.asked(2) > 0 && n.asked(1) == 0 && n.on(a),
          "look_sign: with nothing newer after it, it is one (requests " + str(n.asked(1)) + " and " + str(n.asked(2)) + ")");
    for (std::uint64_t t = 0; t < kLookWait && n.attempts == 0; ++t) n.turn();
    check(n.attempts > 0 && n.last.find("L held by A") != std::string::npos && h.rx_calls == hashed && n.on(a),
          "look_sign: an attempt at a server on the own chain ends before a header is hashed (hashes " +
                  str(h.rx_calls - hashed) + ", attempts " + str(n.attempts) + ", last " + n.last + ")");
}

// look_near: more shares wait than the store holds (1,300; it holds 1,152 and lets the oldest go), so nothing here shows where
// their chain left the own one: at 3,000, 120 positions below the tip. The Monero block of the share at 3,001 is not held.
// The steps from 3,120 down end at 128 below, 2,992; the page from there, 2,993 to 3,009, has that share: it is put off.
// Link 2 looks: its look ends by the clock of what it waits for. Then link 1 looks, and after half a minute the block comes:
// the page is asked again as what it was, 17 headers for a look, and the fork within the journal ends it.
void look_near() {
    JoinNet net(900);
    ChainShape sd;
    sd.nonce0 = 7000000;
    KatNode a(net, kJ);
    grow(a, 3000);
    KatNode f(a);
    KatNode d(a);
    grow(a, 120);
    grow(d, 1300, sd);
    Harness h(net);
    h.program_headers_frame();
    h.mon_tip = h_pos(4300) + 1;
    const std::size_t s = h.nodes.size();
    for (const KatNode* k : {&f, &d}) h.nodes.push_back(server_from(h, *k, kJ, h.nodes.size()));
    LookRig n(h, {s, s});
    const bool started = n.whole(a);
    for (const std::uint64_t p : {1, 2}) n.connect(p);
    n.links.run();
    n.goal = d.store.best_tip();
    n.links.servers = {s + 1, s + 1};
    n.hidden = {d.bodies.get(at_pos(d, 3001))->own.blob.prev_id};
    n.before(2, d, 3001, 4299);
    n.share(2, d, 4300);
    const std::size_t stored = n.node().deferred().size();
    int t = 0;
    for (; t < 900 && (n.asks.empty() || n.relay->catchup_view(2)); ++t) n.turn();
    const std::uint64_t first = n.asked(2);
    check(started && stored == kJ && first == 9 && t > 60 && t < 900,
          "look_near: a look whose page waits for a Monero block is over by the clock of that wait (requests " + str(first) +
                  ", over after " + str(static_cast<std::uint64_t>(t)) + " s, shares waiting " + str(stored) + ")");
    n.share(1, d, 4300);
    for (t = 0; t < 30; ++t) n.turn();
    const bool waits = n.asked(1) == 9 && n.relay->catchup_view(1).has_value();
    n.hidden.clear();
    n.relay->on_monero_tip();
    n.links.run();
    n.turn();
    const std::uint64_t at = n.asks.size(), again = n.asked(1);
    const bool over = !n.relay->catchup_view(1);
    for (t = 0; t < 60; ++t) n.turn();
    const std::string way = "requests of link 1 " + str(again) + ", the widest " + str(n.widest()) + ", body asks " +
                            str(n.body_asks) + ", requests of either in the minute after " + str(n.asks.size() - at) + ", best " +
                            str(n.node().tree().best().pos);
    std::printf("  look_near: %s\n", way.c_str());
    check(waits && again == 10 && over && n.widest() == kLookPage && n.body_asks == 0 && n.on(a) && n.clean(),
          "look_near: a page put off is asked again as a look's, and the fork within the journal ends it: " + way);
}

// look_ruled: how far a branch may run beside the own chain before its next share waits: the ruled GRACE, 120,960 positions,
// is 1,151 here, one less than the journal's depth. The own chain runs 1,152 positions past the fork at 3,552, to 4,704 (a bin
// seals there); the branch's first 1,151 have their place beside it, the next ones, to 4,710, wait: heavier, and not weighed.
// The fork lies at the journal's base, so nothing is asked for a minute. One own share more: the look starts at the branch's
// highest held share, reads the few above it, and the node goes over. A whole node, then one that joined at 4,704.
void look_ruled() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    const std::uint64_t L = 4704, fork = L - kJ;
    const pb::RatchetParams rp{pb::kRuledRatchetParams.window, kJ - 1, pb::kRuledRatchetParams.timeout};
    ChainShape sb;
    sb.nonce0 = 7000000;
    KatNode a(net, kJ, rp);
    grow(a, fork);
    KatNode b(a);
    grow(a, kJ);
    grow(b, 1700, sb);
    KatNode a1(a);
    grow(a1, 1);
    Harness h(net);
    h.program_headers_frame();
    h.mon_tip = h_pos(b.store.tip_pos()) + 1;
    const std::size_t s = h.nodes.size();
    for (const KatNode* k : {&a, &b}) h.nodes.push_back(server_from(h, *k, kJ, h.nodes.size()));
    for (const bool joined : {false, true}) {
        const std::string tag = joined ? "look_ruled joined" : "look_ruled full";
        LookRig n(h, {s, s, s, s});
        n.rp = rp;
        const bool started = joined ? n.joined(a) : n.whole(a);
        for (const std::uint64_t p : {3, 4}) n.connect(p);
        n.links.run();
        n.asks.clear();
        n.goal = b.store.best_tip();
        n.links.servers = {s, s, s + 1, s + 1};
        n.before(3, b, fork + 1, L + 5);
        for (const std::uint64_t p : {3, 4}) n.share(p, b, L + 6);
        const bool beside = n.node().tree().find(at_pos(b, L - 1)) != nullptr && n.node().tree().find(at_pos(b, L)) == nullptr;
        const std::uint64_t base = n.node().store().base_pos();
        for (int t = 0; t < 60; ++t) n.turn();
        const std::size_t quiet = n.asks.size();
        check(started && beside && base == fork && quiet == 0 && n.on(a) && n.ok_job(),
              tag + ": 1,152 past the fork the node stays on its chain and asks nothing (requests " + str(quiet) +
                      ", journal base " + str(base) + ", the branch beside it " + str(beside) + ")");
        (void)n.node().on_carrier(9, LookRig::frame_of(*a1.bodies.get(a1.store.best_tip())));
        const bool more = n.on(a1);
        int t = 0;
        for (; t < 120 && !n.on(b); ++t) n.turn();
        const std::string way = "best " + str(n.node().tree().best().pos) + ", asked " + str(b.store.tip_pos()) + ", after " +
                                str(static_cast<std::uint64_t>(t)) + " s; requests " + str(n.asks.size()) + ", headers " +
                                str(n.read(3) + n.read(4)) + "; attempts " + str(n.attempts) + ", last " + n.last;
        std::printf("  %s: %s\n", tag.c_str(), way.c_str());
        check(more && n.on(b) && n.asks.front().from == at_pos(b, L - 1) && n.read(3) + n.read(4) <= 2 * kLookPage
                      && n.widest() == kLookPage && n.ok_job() && n.clean(),
              tag + ": 1,153 past the fork it goes over by itself, from the headers above the branch's held shares: " + way);
    }
    std::printf("  look_ruled: %llu RandomX checks, %.1f s\n", (unsigned long long)h.rx_calls, secs_since(t0));
}

// look_turns: one link cannot keep the node from another. The node (4,200, fork at 3,000) and the pool's chain (4,700) both
// grow, a share every 5 s. Link 1 shows the pool's chain by headers and serves no attempt. Link 2 stands on a third chain, as
// many shares as bring it, at the most a share climbs, above the heights that a job on the pool's tip can take: the block of
// its newest share, the one after the last such parent, is not held: its look waits. Link 3 answers nothing; its last two
// shares each state the other as their parent, so the walk down from them ends nowhere, as from a share whose parent is not
// seen. Link 4 has the pool's chain and serves it. The four looks open 11 s or more apart. An own share is found while the
// attempt at link 4 runs.
void look_turns() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    const std::uint64_t fresh = pb::kRuledLaneParams.fresh_max, H = h_pos(3000), up = h_pos(4700) + fresh + 1 - H;
    ChainShape sb, sc;
    sb.nonce0 = 7000000;
    sc.nonce0 = 8000000;
    sc.hof = [H, up, fresh](std::uint64_t x) { return x <= 3000 ? h_pos(x) : H + std::min(fresh * (x - 3000), up); };
    KatNode a(net, kJ);
    grow(a, 3000);
    KatNode f(a);
    KatNode b(a), c(a);
    grow(a, 1200);
    KatNode own(a);
    grow(own, 120 / 5);
    grow(b, 1700, sb);
    const std::uint64_t top = 3000 + pb::ceil_div(up, fresh);
    grow(c, top - 3000, sc);
    Harness h(net);
    h.program_headers_frame();
    h.mon_tip = H + up + 1;
    const std::size_t s = h.nodes.size();
    for (const KatNode* k : {&f, &b, &c}) h.nodes.push_back(server_from(h, *k, kJ, h.nodes.size()));
    LookRig n(h, {s, s, s, s});
    const bool started = n.whole(a);
    for (const std::uint64_t p : {1, 2, 3, 4}) n.connect(p);
    n.links.run();
    const bool setup = started && n.relay->hello_ok(4) && n.asks.empty();
    check(setup, "look_turns: setup (four links that greeted at a share held here)");
    if (!setup) return;
    n.goal = b.store.best_tip();
    n.links.servers = {s + 1, s + 2, s + 2, s + 1};
    n.mute = {1};
    n.silent = {3};
    n.hidden = {c.bodies.get(at_pos(c, top))->own.blob.prev_id};
    pb::NodeEventResult mined;
    n.during[4] = [&] { mined = h.mine(n.r, 1, 77, false); };
    pb::CarrierBodyV3 c1 = *c.bodies.get(at_pos(c, top - 4)), c2 = *c.bodies.get(at_pos(c, top - 3));
    c1.own.side.tip = at_pos(c, top - 3);
    c2.own.side.tip = at_pos(c, top - 4);
    n.share(2, c, top);
    for (const pb::CarrierBodyV3* x : {&c1, &c2}) n.links.inbox.emplace_back(3, LookRig::frame_of(*x));
    n.links.run();
    std::uint64_t jobs = 0, turns = 0;
    bool waits = false;
    for (; turns < 120 && n.node().tree().best().id != *n.goal; ++turns) {
        if (turns % 5 == 0) {
            for (const std::uint64_t p : {1, 4}) n.share(p, b, 4676 + turns / 5);
            (void)n.node().on_carrier(9, LookRig::frame_of(*own.bodies.get(at_pos(own, 4201 + turns / 5))));
        }
        jobs += n.ok_job() ? 1 : 0;
        waits = n.asked(2) != 0 && n.relay->catchup_view(2).has_value();
        n.turn();
    }
    const std::string way = "requests " + str(n.asked(1)) + ", " + str(n.asked(2)) + ", " + str(n.asked(3)) + ", " +
                            str(n.asked(4)) + "; best " + str(n.node().tree().best().pos) + ", asked 4700, after " + str(turns) +
                            " s; attempts " + str(n.attempts) + ", last " + n.last + "; own shares that lost their place " +
                            str(n.node().own_orphaned());
    std::printf("  look_turns: %s\n", way.c_str());
    check(n.asked(3) == 1, "look_turns: two shares that state each other as parent lead nowhere, and the look opens: " + way);
    std::vector<std::uint64_t> begun;  // the first request over each link
    for (const std::uint64_t p : {1, 2, 3, 4})
        if (const auto q = std::find_if(n.asks.begin(), n.asks.end(), [&](const LookRig::Ask& x) { return x.peer == p; });
            q != n.asks.end())
            begun.push_back(q->at);
    std::sort(begun.begin(), begun.end());
    bool paced = begun.size() == 4;
    for (std::size_t i = 1; i < begun.size(); ++i) paced = paced && begun[i] - begun[i - 1] >= kLookWait;
    check(paced, "look_turns: the node opens one look in 11 s, however many links wait for theirs (looks opened " +
                         str(begun.size()) + ")");
    check(waits && n.asked(1) > 0 && n.on(b) && jobs == turns && n.clean(),
          "look_turns: a server that serves no attempt, a page that waits and a silent link do not keep the node: " + way);
    check(mined.action == pb::NodeAction::Placed && n.node().own_orphaned() == 1 && n.node().own_watch_size() == 0,
          "look_turns: an own share found while the attempt runs ends as one that lost its place: " + way);
    const std::size_t at = n.asks.size();
    for (std::uint64_t t = 0; t < 2 * kLookWait; ++t) n.turn();
    check(n.node().caught_up() && n.ok_job() && n.asks.size() == at && n.on(b) && n.status().empty(),
          "look_turns: after it nothing that a link sent before makes the node look or wait, or say so (requests " +
                  str(n.asks.size() - at) + ", status: " + n.status() + ")");
    std::printf("  look_turns: %llu RandomX checks, %.1f s\n", (unsigned long long)h.rx_calls, secs_since(t0));
}

// look_under_full, look_under_joined: the fork (100) under the node's tree, as in base_under_*, on two living links. The other
// chain has twelve shares a height for one retarget window, as the own one, and thirteen from there on: with each window the
// shares of a faster chain are worth more, and 1,152 shares below its tip this one is to count less than the own one yet.
// Both greet at a share six positions above the node's tip, not held yet: the node reads those six, and at the joined one
// the greeting is a pair as well, whose attempt finds its tip held by then: the link keeps its one pair without a proof. Then
// link 3 stands 1,152 shares below the tip of the other chain, where that one has less work, and sends a newer share every
// 11 s: no header comes, its pair is weighed once and lost, and the line says that this link compares no more. Twice the rest
// of a first look, 15 requests of 11 s. Then link 4
// stands at that chain's tip, and it is the node's one link: its pair has no proof, so it waits. A second link, to a node on
// the own chain: the pair is tried.
void look_under(bool joined) {
    const auto t0 = std::chrono::steady_clock::now();
    const std::string tag = joined ? "look_under joined" : "look_under full";
    JoinNet net(900);
    const std::uint64_t L = 6500, f = 100, heights = pb::ceil_div(L - f, 12), slow = pb::kRuledLaneParams.retarget_span / 12;
    const std::uint64_t top = f + slow * 12 + (heights - slow) * 13;
    ChainShape sb;
    sb.nonce0 = 7000000;
    sb.hof = phases(f, {{slow, 12}, {heights - slow, 13}});
    KatNode a(net, kJ);
    grow(a, f);
    KatNode b(a);
    grow(a, L - f);
    KatNode a6(a);
    grow(a6, 6);
    grow(b, top - f - kJ, sb);
    KatNode b0(b);
    grow(b, kJ, sb);
    Harness h(net);
    h.program_headers_frame();
    h.mon_tip = sb.hof(top) + 1;
    const std::size_t s = h.nodes.size();
    for (const KatNode* k : {&a, &a6, &b0, &b}) h.nodes.push_back(server_from(h, *k, kJ, h.nodes.size()));
    LookRig n(h, {s, s, s + 1, s + 1, s + 1});
    const bool started = joined ? n.joined(a) : n.full(a);
    if (started) (void)n.node().prune(h.now);
    n.parents = true;
    n.goal = b.store.best_tip();
    for (const std::uint64_t p : {3, 4}) n.connect(p);
    n.links.run();
    for (int t = 0; t < 20 && (!n.on(a6) || n.node().joiner().queue().size() != 0); ++t) n.turn();
    const std::uint64_t greeted = n.attempts;
    const bool setup = started && n.on(a6) && n.node().tree().genesis().pos > f && n.node().caught_up() && n.ok_job()
                       && n.node().joiner().queue().size() == 0 && (greeted != 0) == joined;
    check(setup, tag + ": setup (the fork below its tree, two links; attempts at the greeting " + str(greeted) + ", last " +
                         n.last + ")");
    if (!setup) return;
    n.parents = false;
    n.asks.clear();
    n.lines.clear();
    n.links.servers = {s, s, s + 2, s + 3, s + 1};
    std::uint64_t held = 0, jobs = 0, turns = 0;
    for (; turns < 2 * 15 * kLookWait; ++turns) {
        if (turns % kLookWait == 0) n.share(3, b, top - kJ + 1 + turns / kLookWait);
        n.turn();
        held += n.on(a6) ? 1 : 0;
        jobs += n.ok_job() ? 1 : 0;
    }
    const auto offers = [&] {
        return static_cast<std::uint64_t>(std::count_if(n.lines.begin(), n.lines.end(), [](const std::string& l) {
            return l.find("no header from the lowest held position") != std::string::npos; }));
    };
    const std::string lost = "requests " + str(n.asked(3)) + ", pairs " + str(offers()) + ", attempts " +
                             str(n.attempts - greeted) + ", last " + n.last + "; seconds on the own chain " + str(held) +
                             ", with a job " + str(jobs) + " of " + str(turns);
    std::printf("  %s: %s\n", tag.c_str(), lost.c_str());
    check(n.asked(3) > 15 && n.read(3) == 0 && offers() == 1 && n.attempts == greeted + 1 && held == turns && jobs == turns,
          tag + ": a chain that shows no header is weighed once on its link, and lost: " + lost);
    const std::vector<std::string> over = {
            "split: this node's chain left the chain of peer 3; how many positions ago is not known yet",
            "split: this node's chain left the chain of peer 3; this node's chain counted more when they were compared; this link "
            "does not compare them again, a new link does"};
    check(n.told_split() == over && n.status() == over[1],
          tag + ": the owner reads that this link compares no more and that a new one does, as long as that lasts: " +
                  LookRig::row(n.told_split()) + " | " + n.status());
    n.links.disconnect(3);
    n.share(4, b, top);
    int t = 0;
    for (; t < 60; ++t) n.turn();
    const std::uint64_t waits = n.relay->stats().join_waits.load();
    check(n.on(a6) && offers() == 2 && n.attempts == greeted + 1 && waits > 0 && n.node().joiner().queue().size() == 1
                  && n.node().joiner().queue().pairs().front().root_evidence == !joined,
          tag + ": with one link a pair without a proof waits for a second one (pairs " + str(offers()) + ", attempts " +
                  str(n.attempts - greeted) + ", join steps that waited " + str(waits) + ", best " +
                  str(n.node().tree().best().pos) + ")");
    n.connect(5);
    n.links.run();
    for (t = 0; t < 120 && !n.on(b); ++t) n.turn();
    const std::string way = "best " + str(n.node().tree().best().pos) + ", asked " + str(top) + ", after " +
                            str(static_cast<std::uint64_t>(t)) + " s; pairs " + str(offers()) + ", attempts " +
                            str(n.attempts - greeted) + ", last " + n.last;
    std::printf("  %s: %s\n", tag.c_str(), way.c_str());
    check(n.on(b) && offers() == 2 && n.attempts == greeted + 2 && n.ok_job() && n.clean(),
          tag + ": the heavier chain comes by the one pair of its link: " + way);
    std::printf("  %s: %llu RandomX checks, %.1f s\n", tag.c_str(), (unsigned long long)h.rx_calls, secs_since(t0));
}
void look_under_full() { look_under(false); }
void look_under_joined() { look_under(true); }

// look_onelink: a node with one linked pool node, where an attempt needs two. The node (4,200, fork at 3,000), the pool's
// chain (4,700) and a third one that leaves the pool's at 4,000 and has 4,600 shares: more work than the node's as well.
void look_onelink() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    ChainShape sb, sx;
    sb.nonce0 = 7000000;
    sx.nonce0 = 8000000;
    KatNode a(net, kJ);
    grow(a, 3000);
    KatNode f(a), b(a);
    grow(a, 1200);
    grow(b, 1000, sb);
    KatNode x(b);
    grow(b, 700, sb);
    grow(x, 600, sx);
    Harness h(net);
    h.program_headers_frame();
    h.mon_tip = h_pos(4700) + 1;
    const std::size_t s = h.nodes.size();
    for (const KatNode* k : {&f, &b, &x}) h.nodes.push_back(server_from(h, *k, kJ, h.nodes.size()));
    const auto state = [&](LookRig& n) {
        return "best " + str(n.node().tree().best().pos) + ", attempts " + str(n.attempts) + ", last " + n.last + ", pairs " +
               str(n.node().joiner().queue().size()) + ", of them proved and ready " +
               str(n.node().joiner().queue().ready(true));
    };
    {  // the living link. Its first look gets no header, so a pair without a proof stands first in the queue
        LookRig n(h, {s});
        const bool started = n.whole(a);
        n.connect(1);
        n.links.run();
        n.goal = b.store.best_tip();
        n.links.servers = {s + 1};
        n.above = {1};
        pb::Hash32 tried{};
        n.during[1] = [&] { tried = n.node().open_attempt()->candidate; };
        n.share(1, b, 4690);
        std::uint64_t t = 0;
        for (; t < 2 * kLookWait; ++t) n.turn();
        check(started && n.on(a) && n.attempts == 0 && n.node().joiner().queue().size() == 1 && n.ok_job(),
              "look_onelink: with one link a pair without a proof waits: " + state(n));
        n.above.clear();
        n.share(1, b, 4700);
        for (t = 0; t < 2 * 15 * kLookWait && !n.on(b); ++t) n.turn();
        check(n.on(b) && n.attempts == 1 && tried == b.store.best_tip() && n.ok_job() && n.clean(),
              "look_onelink: the chain that the node's own comparison proved is tried with that one link, the pair before it "
              "is not: " + state(n));
    }
    {  // a node that starts with its chain: the comparison of the greeting
        LookRig n(h, {s + 1});
        const bool started = n.whole(a);
        n.goal = b.store.best_tip();
        n.connect(1);
        n.links.run();
        for (int t = 0; t < 120 && !n.on(b); ++t) n.turn();
        check(started && n.on(b) && n.attempts == 1, "look_onelink: the same after a start, by the greeting: " + state(n));
    }
    {  // a node with no chain, whose server has not position 0 any more, knows its chain by its word alone
        LookRig n(h, {s + 1});
        n.above = {1};
        h.kvs.push_back(std::make_unique<MemoryKv>());
        const bool started = n.start(std::make_unique<pb::PathbNode>(n.conf(kat_table(net), false), n.relay->bind_io(n.io()),
                                                                     h.kvs.back().get(), pb::PathbNode::LoadFailed{}));
        n.goal = b.store.best_tip();
        n.connect(1);
        n.links.run();
        for (std::uint64_t t = 0; t < 2 * kLookWait; ++t) n.turn();
        check(started && n.node().tree().best().pos == 0 && n.attempts == 0 && n.node().joiner().queue().size() == 1,
              "look_onelink: a node without a chain waits for a second link as before: " + state(n));
    }
    {  // the server stands on the third chain when the attempt asks for its best one
        LookRig n(h, {s + 1});
        const bool started = n.whole(a);
        n.goal = b.store.best_tip();
        n.connect(1);
        n.links.run();
        const std::size_t proved = n.node().joiner().queue().ready(true);
        n.links.servers = {s + 2};
        for (std::uint64_t t = 0; t < 2 * kLookWait; ++t) n.turn();
        check(started && proved == 1 && n.on(a) && n.attempts == 1 && n.node().joiner().queue().size() == 1
                      && n.node().joiner().queue().ready(true) == 0
                      && n.last.find("not among the headers read") != std::string::npos,
              "look_onelink: a server that stands on another chain by then is not followed on its word: " + state(n));
        n.links.servers.push_back(s + 2);
        n.connect(2);
        n.links.run();
        for (int t = 0; t < 120 && !n.on(x); ++t) n.turn();
        check(n.on(x) && n.ok_job() && n.clean(), "look_onelink: with a second link it is tried as any: " + state(n));
    }
    std::printf("  look_onelink: %llu RandomX checks, %.1f s\n", (unsigned long long)h.rx_calls, secs_since(t0));
}

// look_lines: what the owner reads. The node's chain stands 1,100 positions past the fork at 3,000, the pool's (4,700) is on
// both links, and neither serves an attempt at first. The first look steps down 12 times (the last to 2,052) and reads 56
// pages, the last with the fork: within the journal. Then 52 own shares (1,152 past it: the journal's depth) and one more. The
// next look comes after the rest of the first one, 67 requests of 11 s, 737 s, and reads to the end. Then the attempts are
// served. Each state of the split is in the log once, and in the status as long as it lasts, with the number of the moment.
// Then a node with one link whose pair has no proof, one without a chain, and one that has the order to begin the pool's
// chain and so waits for no link.
void look_lines() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    ChainShape sb;
    sb.nonce0 = 7000000;
    KatNode a(net, kJ);
    grow(a, 3000);
    KatNode f(a), b(a);
    grow(a, 1100);
    KatNode own(a);
    grow(own, kJ + 1 - 1100);
    grow(b, 1700, sb);
    Harness h(net);
    h.program_headers_frame();
    h.mon_tip = h_pos(4700) + 1;
    const std::size_t s = h.nodes.size();
    for (const KatNode* k : {&f, &b}) h.nodes.push_back(server_from(h, *k, kJ, h.nodes.size()));
    const std::string left = "split: this node's chain left the chain of peer 1";
    const std::string lost = "; the shares above the fork will not come back if this node goes over";
    {
        LookRig n(h, {s, s});
        const bool started = n.whole(a);
        for (const std::uint64_t p : {1, 2}) n.connect(p);
        n.links.run();
        n.goal = b.store.best_tip();
        n.links.servers = {s + 1, s + 1};
        n.mute = {1, 2};
        for (std::uint64_t t = 0; t < kLookWait; ++t) n.turn();
        const bool quiet = n.told_split().empty() && n.status().empty();
        n.share(1, b, 4680);
        for (std::uint64_t t = 0; t <= kLookWait + 1; ++t) n.turn();
        const auto give = [&](std::uint64_t x, std::uint64_t last) {
            for (; x <= last; ++x) (void)n.node().on_carrier(9, LookRig::frame_of(*own.bodies.get(at_pos(own, x))));
            n.turn();
        };
        give(4101, 4100 + kJ - 1100);
        const std::string at_depth = n.status();
        const std::size_t lines_then = n.told_split().size();
        give(4101 + kJ - 1100, own.store.tip_pos());
        int t = 0;
        const std::string win = left + " 1153 positions ago; that chain is heavier" + lost;
        for (; t < 900 && n.status() != win; ++t) n.turn();
        const std::string standing = n.status();
        for (int i = 0; i < 20; ++i) n.turn();
        n.mute.clear();
        for (t = 0; t < 120 && !n.on(b); ++t) n.turn();
        n.turn();
        const std::vector<std::string> want = {
                left + "; how many positions ago is not known yet",
                left + " 1100 positions ago; which of the two is heavier is not known yet",
                left + " 1153 positions ago; which of the two is heavier is not known yet" + lost,
                win,
                "the split is over: this node went over to the other chain"};
        std::printf("  look_lines: %s\n", LookRig::row(n.told_split()).c_str());
        check(started && quiet && n.told_split() == want,
              "look_lines: each state of a split is told once: " + LookRig::row(n.told_split()));
        check(at_depth == left + " 1152 positions ago; which of the two is heavier is not known yet" && lines_then == 2
                      && standing == win && n.on(b) && n.status().empty(),
              "look_lines: the status has the split as long as it lasts, with the number of the moment: " + at_depth + " | " +
                      standing);
    }
    {
        LookRig n(h, {s});
        const bool started = n.whole(a);
        n.connect(1);
        n.links.run();
        n.above = {1};
        n.share(1, b, 4680);
        for (std::uint64_t t = 0; t < 2 * kLookWait; ++t) n.turn();
        const std::string now = n.status();
        check(started && now == left + "; how many positions ago is not known yet; waits for a second pool node (--join-min-peers)",
              "look_lines: a pair without a proof waits for a second link, and the line says so: " + now);
    }
    for (const bool failed : {true, false}) {  // its store did not load, or began empty
        LookRig n(h, {s + 1, s + 1});
        n.above = {1, 2};
        h.kvs.push_back(std::make_unique<MemoryKv>());
        const pb::PathbNodeConfig conf = n.conf(kat_table(net), false);
        const bool started =
                n.start(failed ? std::make_unique<pb::PathbNode>(conf, n.relay->bind_io(n.io()), h.kvs.back().get(),
                                                                 pb::PathbNode::LoadFailed{})
                               : std::make_unique<pb::PathbNode>(conf, n.relay->bind_io(n.io()), h.kvs.back().get()));
        n.turn();
        const std::string none = n.status();
        n.connect(1);
        n.links.run();
        n.turn();
        const std::string one = n.status();
        check(started && none == "linked to 0 pool nodes, begins at 2 (--join-min-peers)"
                      && one == "linked to 1 pool node, begins at 2 (--join-min-peers)" && n.told_split().empty(),
              "look_lines: a node without a chain says how many links it has and needs, its store " +
                      std::string(failed ? "not loaded: " : "empty: ") + none + " | " + one);
    }
    {
        LookRig n(h, {s + 1, s + 1});
        n.above = {1, 2};
        h.kvs.push_back(std::make_unique<MemoryKv>());
        const bool started = n.start(std::make_unique<pb::PathbNode>(n.conf(kat_table(net), true), n.relay->bind_io(n.io()),
                                                                     h.kvs.back().get()));
        n.turn();
        const std::string none = n.status();
        n.connect(1);
        n.links.run();
        n.turn();
        const std::string one = n.status();
        check(started && pb::launch_can_count_again(n.node().launch_reason()) && none.empty() && one.empty(),
              "look_lines: a node that begins by its launch order does not say that it waits for links: " + none + " | " + one);
    }
    std::printf("  look_lines: %llu RandomX checks, %.1f s\n", (unsigned long long)h.rx_calls, secs_since(t0));
}

// look_vote: a passed vote, and one linked pool node where an attempt needs two. The own chain (4,600, fork at 3,000) voted for
// epoch 1 in the window 3,000 to 3,999 of 1,000 positions, and runs it from 4,499 on. The pool's chain (4,700) has twice as
// many shares a height, and counts more from about its share 4,300 on, below that position. The window, the grace and the
// timeout are those of the joiner KAT.
//   It did not vote: the look goes on to the position, sees the old epoch there, and the one link's word is not enough.
//   The same, but the own chain reaches the position only while the attempt runs: the pair waits for a second link as well.
//   It voted as the own chain did: the look goes on to the position, sees the same epoch, and the one link is enough.
void look_vote() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    const pb::RatchetParams rp{1000, 500, 26000};
    pb::PathbLaneRules r1 = pb::epoch0_lane_rules(pb::LaneNet::Regtest);
    r1.coverage = static_cast<std::uint8_t>(r1.coverage + 1);  // epoch 1's list, as in the node KAT
    const pb::Hash32 d1 = pb::rules_digest(r1);
    pb::EpochTable T = kat_table(net);
    T.compiled.push_back(pb::CompiledEpoch{1, d1, r1});
    T.attempts.push_back(pb::Deployment{1, d1, pb::kKindVote, 0, rp.timeout, 0});
    const std::uint64_t h_act = pb::window_h_act(rp, 3);
    const auto voted = [&](pb::ReceiptBodyV3& r, std::uint64_t x) {
        r.side.ballot = pb::make_ballot(x / rp.window == 3 ? 1 : 0, false);
        if (x >= h_act) r.side.rules_epoch = 1;
    };
    ChainShape sa, sb, sc;
    sa.tweak = sc.tweak = voted;
    sb.nonce0 = 7000000;
    sc.nonce0 = 8000000;
    sb.hof = sc.hof = phases(3000, {{pb::kRuledLaneParams.open_bins, 2 * 12}});
    KatNode a(net, kJ, rp, T);
    grow(a, 3000);
    KatNode f(a), b(a), c(a);
    grow(a, h_act - 1 - 3000, sa);
    KatNode low(a);
    grow(a, 4600 - (h_act - 1), sa);
    grow(b, 1700, sb);
    grow(c, 1700, sc);
    const auto rows = [](const KatNode& k) { return k.ar.rows().empty() ? 0 : k.ar.rows().back().h_act; };
    Harness h(net);
    h.program_headers_frame();
    h.mon_tip = h_pos(4600) + 1;
    const std::size_t s = h.nodes.size();
    for (const KatNode* k : {&f, &b, &c}) {  // server_from with the rules of this leg
        pb::LoadedState st{kat_head(net), k->tree, k->store, k->ar, k->bodies, 0, 0, {}};
        st.caught_up = true;
        for (const auto& [id, ref] : net.book.refs) st.refs[id] = ref;
        st.refs[net.author_id] = net.author;
        pb::PathbNodeConfig conf = h.config(T, true, kJ);
        conf.rp = rp;
        h.nodes.push_back(std::make_unique<pb::PathbNode>(conf, h.io(h.nodes.size()), std::move(st), nullptr));
    }
    check(rows(a) == h_act && rows(c) == h_act && rows(b) == 0 && rows(low) == 0 && low.store.tip_pos() == h_act - 1,
          "look_vote: setup (epoch 1 from " + str(h_act) + " on the own chain and on the one that voted too)");
    // the node at the tip of `own` with one link, which greeted at the fork and then sends the newest share of `its`
    const auto begin = [&](LookRig& n, const KatNode& own, const KatNode& its, std::size_t server) {
        n.rp = rp;
        const bool started = n.whole(own);
        n.connect(1);
        n.links.run();
        n.goal = its.store.best_tip();
        n.links.servers = {server};
        n.share(1, its, 4700);
        return started;
    };
    const auto second = [&](LookRig& n, const KatNode& its) {
        n.links.servers.push_back(n.links.servers.front());
        n.connect(2);
        n.links.run();
        for (int t = 0; t < 120 && !n.on(its); ++t) n.turn();
        return n.on(its) && n.ok_job() && n.clean();
    };
    const auto state = [&](LookRig& n) {
        const auto q = std::find_if(n.asks.begin(), n.asks.end(), [](const LookRig::Ask& k) { return k.headers != 0; });
        const pb::CarrierNode* from = q == n.asks.end() ? nullptr : n.node().tree().find(q->from);
        return "best " + str(n.node().tree().best().pos) + ", requests " + str(n.asked(1)) + ", headers " + str(n.read(1)) +
               " from " + str(from ? from->pos + 1 : 0) + ", attempts " + str(n.attempts) + ", last " + n.last + ", pairs " +
               str(n.node().joiner().queue().size()) + ", status: " + n.status();
    };
    {
        LookRig n(h, {s});
        const bool started = begin(n, a, b, s + 1);
        for (std::uint64_t t = 0; t < 3 * kLookWait; ++t) n.turn();
        const std::string now = state(n);
        std::printf("  look_vote: %s\n", now.c_str());
        const std::string wait = "split: this node's chain left the chain of peer 1 1600 positions ago; that chain is heavier; the "
                                 "shares above the fork will not come back if this node goes over; waits for a second pool node "
                                 "(--join-min-peers)";
        // the first request with headers starts 2,048 below the own tip
        const std::uint64_t read = 4600 - 2048 + n.read(1);
        check(started && n.on(a) && n.attempts == 0 && n.node().joiner().queue().size() == 1 && n.status() == wait && n.ok_job(),
              "look_vote: across a passed vote one server is not enough, the pair waits and the line says so: " + now);
        check(read >= h_act && read < h_act + kLookPage,
              "look_vote: the look goes on to the position of the vote, and no further: " + now);
        check(!n.asks.empty() && n.asked(1, n.asks.front().at + kLookWait) == 0,
              "look_vote: after a look that found more work the link rests as after any: " + now);
        const bool over = second(n, b);
        check(over, "look_vote: with a second link it goes over: " + state(n));
    }
    {
        LookRig n(h, {s});
        n.during[1] = [&] { (void)n.node().on_carrier(9, LookRig::frame_of(*a.bodies.get(at_pos(a, h_act)))); };
        const bool started = begin(n, low, b, s + 1);
        for (std::uint64_t t = 0; t < 3 * kLookWait; ++t) n.turn();
        const std::string now = state(n);
        std::printf("  look_vote: %s\n", now.c_str());
        check(started && n.node().tree().best().id == at_pos(a, h_act) && n.attempts == 1
                      && n.node().joiner().queue().size() == 1 && n.node().joiner().queue().ready(true) == 0
                      && n.last.find("different sides of a passed vote") != std::string::npos,
              "look_vote: a vote that takes effect while the attempt runs: the proof from before it is not enough: " + now);
        const bool over = second(n, b);
        check(over, "look_vote: the same pair with a second link: " + state(n));
    }
    {
        LookRig n(h, {s});
        const bool started = begin(n, a, c, s + 2);
        for (std::uint64_t t = 0; t < 3 * kLookWait && !n.on(c); ++t) n.turn();
        const std::string now = state(n);
        std::printf("  look_vote: %s\n", now.c_str());
        check(started && n.on(c) && n.attempts == 1 && n.ok_job() && n.clean(),
              "look_vote: a chain that voted as the own one is taken with the one link, at the first look: " + now);
    }
    std::printf("  look_vote: %llu RandomX checks, %.1f s\n", (unsigned long long)h.rx_calls, secs_since(t0));
}

// look_late: a neighbour answers two pages of a look (300 to 334) and then nothing: the look ends by the clock of its third
// request, and its place stays. The reply that comes after that is dropped, and the link can be asked again. Then its newest
// share is the very one that was read last: the answer has no header, and the place stays. Then a newer one: the comparison
// goes on from the place. The own chain (1,500, fork at 300) has the more work.
void look_late() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    ChainShape sa = near_above(300), sb;
    sb.nonce0 = 7000000;
    KatNode a(net, kJ);
    grow(a, 300);
    KatNode f(a), b(a);
    grow(a, 1200, sa);
    grow(b, 600, sb);
    Harness h(net);
    h.program_headers_frame();
    h.mon_tip = sa.hof(a.store.tip_pos()) + 1;
    const std::size_t s = h.nodes.size();
    for (const KatNode* k : {&f, &b}) h.nodes.push_back(server_from(h, *k, kJ, h.nodes.size()));
    LookRig n(h, {s});
    const bool started = n.whole(a);
    n.connect(1);
    n.links.run();
    n.goal = b.store.best_tip();
    n.links.servers = {s + 1};
    n.answers[1] = 2;
    n.before(1, b, 301, 899);
    n.share(1, b, 900);
    const auto turns = [&](std::size_t requests) {
        for (std::uint64_t t = 0; t < 3 * kLookWait && n.asks.size() < requests; ++t) n.turn();
        return n.asks.size() >= requests;
    };
    const pb::Hash32 read = at_pos(b, 300 + 2 * kLookPage);
    const bool asked = turns(3) && n.asks[2].from == read;
    for (std::uint64_t t = 0; t < 2 * kLookWait && n.relay->catchup_view(1); ++t) n.turn();
    const bool ended = !n.relay->catchup_view(1) && n.node().header_slot(1) && n.asks.size() == 3;
    n.answers.clear();
    n.links.inbox.emplace_back(1, *pb::encode_fc_headers(pb::HeadersReply{0, 0, {}}, 1u << 22));
    n.links.run();
    const bool freed = !n.node().header_slot(1);
    n.share(1, b, 300 + 2 * kLookPage);
    const bool again = turns(4);
    check(started && asked && ended && freed && again,
          "look_late: a look without a reply ends by its clock, and the late reply frees the link for the next one (asked " +
                  str(asked) + ", ended " + str(ended) + ", freed " + str(freed) + ", asked again " + str(again) + ")");
    if (!again) return;
    n.share(1, b, 900);
    const bool more = turns(5);
    n.turn();
    const std::string way = "requests " + str(n.asks.size()) + ", headers " + str(n.read(1)) + ", best " +
                            str(n.node().tree().best().pos) + ", attempts " + str(n.attempts);
    check(n.asks[3].from == read && n.asks[3].stop == read && n.asks[3].headers == 0 && more && n.asks[4].from == read
                  && n.asks[4].stop == b.store.best_tip() && n.read(1) == 600 && n.on(a) && n.attempts == 0 && n.clean(),
          "look_late: the place stays, also after an answer without a header to the share read last, and nothing is read twice: " +
                  way);
    std::printf("  look_late: %s; %.1f s\n", way.c_str(), secs_since(t0));
}

// look_walk: both links send shares of a chain that is held beside the own one, 1,252 above the fork at 300, more than the
// 1,152 steps down that one pass takes. Link 2's walk has begun from the share 1,551; then its newest share stands on 1,552,
// and a pass comes in which the older link 1 takes every step. In the next one link 2's walk goes on where it stood, and its
// look opens. The node's journal reaches 1,302, so that the whole of that chain could be placed beside the own one.
void look_walk() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    const std::uint64_t f = 300, side = kJ + 100, J = side + 50;
    ChainShape sb, sc;
    sb.nonce0 = 7000000;
    sc.nonce0 = 8000000;
    KatNode a(net, J);
    grow(a, f);
    KatNode g(a), b(a);
    grow(b, side - 1, sb);
    KatNode c(b);
    grow(b, 2, sb);
    grow(c, 1, sc);  // another share at the position f + side
    grow(a, J);
    bool beside = true;
    for (std::uint64_t x = f + 1; x <= f + side; ++x)
        beside = beside && place_direct(a, *b.bodies.get(at_pos(b, x))).outcome == pb::WriteOutcome::SideBranch;
    grow(a, 1);
    Harness h(net);
    h.program_headers_frame();
    h.mon_tip = h_pos(a.store.tip_pos()) + 1;
    const std::size_t s = h.nodes.size();
    h.nodes.push_back(server_from(h, g, J, s));
    LookRig n(h, {s, s});
    n.J = J;
    const bool started = n.whole(a);
    for (const std::uint64_t p : {1, 2}) n.connect(p);
    n.links.run();
    n.share(1, b, f + side + 1);
    h.now += 1;
    n.share(2, c, f + side);
    const auto pass = [&](std::uint64_t held_off) {  // as at a tick; the caller has a catch-up open on that link
        h.now += kLookWait;
        (void)n.node().tick(h.now);
        return n.node().next_look(true, [&](std::uint64_t p) { return p == held_off; });
    };
    const bool one = pass(1).has_value();
    n.share(2, b, f + side + 1);
    const bool two = pass(0).has_value();
    const std::optional<pb::PathbNode::Look> three = pass(1);
    check(started && n.relay->hello_ok(2) && beside && n.node().store().base_pos() == f + 1 && !one && !two,
          "look_walk: setup (a way down that takes more than one pass)");
    check(three && three->peer == 2 && three->from == at_pos(b, f + side) && three->tip == at_pos(b, f + side + 1),
          "look_walk: a link's walk keeps its place while another one uses up a pass");
    std::printf("  look_walk: %.1f s\n", secs_since(t0));
}

// joinedlag: joinedfresh with the two joined servers only 6 positions past their own join (L + 6): the bin with the peaks
// that the joiner starts from is older than the servers' own first leaf. This pool's windows end above that leaf, so a
// joined node never asked for such a bin and has none to serve: the fresh store's attempts end NotServed (fetch A). The
// servers then follow 12 more carriers (past L + 12, one Monero height), relayed to the store as floods on the same links:
// an attempt completes at the servers' tip and K_NCU ends.
// joinedlagold: the same in a pool whose windows go back to its first bin: the servers hold these bins and serve the one
// that is asked, so the attempt completes at L + 6, and the store follows them on, with no other attempt.
struct LagPhase {
    std::uint64_t offers = 0, attempts = 0, pos = 0;
    int secs = 0;
    bool caught = false, ncu = false, at_tip = false;
    std::string last;
};
void lag(const std::string& leg, std::uint64_t mon_diff, bool old_bins) {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900, mon_diff);
    const std::uint64_t L = 4704, k = 6, more = 12;
    KatNode a(net, kJ);
    grow(a, L);
    Harness h(net);
    Joined j1 = join_at(h, net, a, kJ);
    Joining j2 = joining_node(h, net, kJ);
    h.hello(j2.j, j1.s);
    const pb::JoinStep st2 = h[j2.j].run_join();
    const bool joined = j1.ok && st2.switched && h[j2.j].joined() != nullptr;
    check(joined, leg + ": two nodes joined at L");
    if (!joined) return;
    const auto follow_k = [&](std::uint64_t n) {
        const std::vector<pb::Hash32> next = grow(a, n);
        h.mon_tip = h_pos(a.store.tip_pos()) + 1;
        for (const std::size_t j : {j1.jn.j, j2.j})
            for (const pb::Hash32& id : next)
                (void)h[j].on_carrier(j1.s, *pb::encode_fc_carrier(0, *a.bodies.get(id), pb::kRuledLaneParams.r_max));
        h.q.clear();
        return next;
    };
    (void)follow_k(k);
    std::size_t older = 0, all = 0;  // the bins below their own first leaf that the two servers hold
    for (const std::size_t j : {j1.jn.j, j2.j}) {
        older += h[j].store().below_count();
        all += static_cast<std::size_t>(h[j].store().first_leaf());
    }
    MultiServerLinks links;
    links.h = &h;
    links.servers = {j1.jn.j, j2.j};
    pb::PathbRelayOptions o;
    o.threads = false;
    o.keepalive_ms = 0;
    pb::RelayClock clock;
    clock.mono_ms = [&h] { return h.now * 1000; };
    clock.wall_s = [&h] { return h.now; };
    pb::PathbRelayNode relay(o, links, clock);
    links.relay = &relay;
    const std::size_t r = h.nodes.size();
    links.self = r;
    h.kvs.push_back(std::make_unique<MemoryKv>());
    MemoryKv& kv = *h.kvs.back();
    h.nodes.push_back(std::make_unique<pb::PathbNode>(h.config(kat_table(net), false, kJ), relay.bind_io(h.io(r)), &kv));
    relay.attach(*h.nodes[r]);
    relay.set_drive([&links] { return links.step(); });
    std::string why;
    const bool started = relay.start(why);
    const std::string mark = pb::store_keys::caught(0);
    const bool fresh = h[r].tree().best().pos == 0 && kv.data.count(mark) == 0;
    const std::uint64_t p53 = h[r].config().abandon_timeout_s;
    const auto phase = [&](int secs) {
        LagPhase ph;
        for (; ph.secs < secs && h[r].tree().best().id != a.store.best_tip(); ++ph.secs) {
            if (const std::optional<pb::JoinStep> st = relay.join_step(); st && st->report) ph.last = rep_desc(*st->report);
            links.run();
            h.now += 1;
            relay.tick();
            links.run();
        }
        ph.offers = relay.stats().empty_store_offers.load();
        ph.attempts = relay.stats().join_attempts.load();
        ph.pos = h[r].tree().best().pos;
        ph.caught = h[r].caught_up();
        ph.ncu = kv.data.count(mark) == 0;
        ph.at_tip = h[r].tree().best().id == a.store.best_tip();
        return ph;
    };
    const auto show = [&](const char* name, const LagPhase& ph) {
        std::printf("  %s %s: servers at %llu; after %d s the store at %llu (at the tip %d); empty-store offers %llu; "
                    "join attempts %llu; caught up %d; K_NCU %d; last attempt: %s\n",
                    leg.c_str(), name, (unsigned long long)h[j1.jn.j].tree().best().pos, ph.secs, (unsigned long long)ph.pos,
                    ph.at_tip ? 1 : 0,
                    (unsigned long long)ph.offers, (unsigned long long)ph.attempts, ph.caught ? 1 : 0, ph.ncu ? 1 : 0,
                    ph.last.c_str());
    };
    links.connect_all();
    links.run();
    const LagPhase p1 = phase(static_cast<int>(2 * p53));
    show("(L + 6)", p1);
    // the servers pass one Monero height: 12 more carriers, relayed to the store as floods on the same links
    const std::vector<pb::Hash32> next = follow_k(more);
    for (const pb::Hash32& id : next)
        for (std::uint64_t p : {std::uint64_t{1}, std::uint64_t{2}})
            links.inbox.emplace_back(p, *pb::encode_fc_carrier(0, *a.bodies.get(id), pb::kRuledLaneParams.r_max));
    links.run();
    const LagPhase p2 = phase(static_cast<int>(6 * p53));
    show("(L + 18, the same links)", p2);
    if (old_bins) {
        check(started && fresh && older == all && all > 0,
              leg + ": setup (servers at L + 6 that hold " + std::to_string(older) + " of " + std::to_string(all) +
                      " older bins, a fresh store with K_NCU)" + (why.empty() ? "" : "; " + why));
        check(p1.at_tip && p1.attempts >= 1 && p1.last.rfind("Completed", 0) == 0,
              leg + ": at L + 6 the servers serve the bin that is older than their own first leaf: the attempt completes (" +
                      std::to_string(p1.secs) + " s, attempts " + std::to_string(p1.attempts) + ")" +
                      (p1.last.empty() ? "" : ": " + p1.last));
        check(p2.attempts == p1.attempts && p2.offers == p1.offers,
              leg + ": past one Monero height it needs no other attempt (offers " + std::to_string(p1.offers) + " -> " +
                      std::to_string(p2.offers) + ", attempts " + std::to_string(p1.attempts) + " -> " +
                      std::to_string(p2.attempts) + ")");
        check(p2.at_tip && p2.caught && !p2.ncu && h[r].joined() != nullptr && relay.stats().bans.load() == 0,
              leg + ": the store follows them past one Monero height on the same links and K_NCU is ended (" +
                      std::to_string(p2.secs) + " s)");
    } else {
        check(older == 0, leg + ": the servers hold none of the older bins (" + std::to_string(older) + " of " +
                                  std::to_string(all) + ")");
        check(started && !p1.at_tip && p1.ncu, leg + ": setup (servers at L + 6: the store not at their tip, K_NCU)" +
                                                       (why.empty() ? "" : "; " + why));
        check(p1.attempts >= 2 && p1.last.rfind("NotServed", 0) == 0 && p1.last.find("fetch A not served") != std::string::npos,
              leg + ": at L + 6 the attempts end NotServed at fetch A (" + std::to_string(p1.attempts) + " attempts)");
        check(p2.attempts == p1.attempts + 1 && p2.last.rfind("Completed", 0) == 0 && p2.offers == p1.offers,
              leg + ": past one Monero height one attempt completes; no new pair (offers " + std::to_string(p1.offers) +
                      " -> " + std::to_string(p2.offers) + ", attempts " + std::to_string(p2.attempts - p1.attempts) + ")");
        check(p2.at_tip && p2.caught && !p2.ncu && h[r].joined() != nullptr && relay.stats().bans.load() == 0,
              leg + ": once the servers pass one Monero height the join completes on the same links and K_NCU ends (" +
                      std::to_string(p2.secs) + " s, attempts " + std::to_string(p2.attempts - p1.attempts) + ")");
    }
    relay.stop();
    std::printf("  %s: %.1f s\n", leg.c_str(), secs_since(t0));
}
void joinedlag() { lag("joinedlag", kMonDiff, false); }

// ---------------------------------------------------------------------------
// joinrx: a RandomX failure inside a join attempt (a header's PoW of the server's chain): the attempt ends
// NodeInternal with a local alarm, no token; the pair stays queued, the node not attempting; the next attempt joins.
void joinrx() {
    JoinNet net(900);
    const std::uint64_t L = 4704;
    KatNode a(net, kJ);
    grow(a, L);
    Harness h(net);
    const std::size_t s = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, s));
    Joining jn = joining_node(h, net, kJ);
    h.hello(jn.j, s);
    const std::size_t queued = h[jn.j].joiner().queue().size();
    const pb::Hash32 cL = at_pos(a, L);
    h.throw_pow.insert(cL);
    std::string esc;
    pb::JoinStep st1;
    try {
        st1 = h[jn.j].run_join();
    } catch (const std::exception& e) {
        esc = e.what();
    }
    h.q.clear();
    const bool thrown = h.throw_pow.count(cL) == 0;
    const bool ended = st1.report && st1.report->end == pb::AttemptEnd::NodeInternal && st1.report->strike == 0
                       && st1.report->server == s && st1.report->alarms >= 1;
    const std::size_t after = h[jn.j].joiner().queue().size();
    check(esc.empty() && thrown && ended && !st1.switched && after == queued && queued > 0 && !h[jn.j].attempting()
                  && h[jn.j].joined() == nullptr,
          "joinrx: a RandomX failure in the attempt: NodeInternal, an alarm, 0 tokens; the pair still queued (" +
                  std::to_string(after) + " of " + std::to_string(queued) + ")" + (esc.empty() ? "" : "; escaped: " + esc)
                  + (st1.report ? std::string(": ") + rep_desc(*st1.report) : std::string(": no attempt")));
    const pb::JoinStep st2 = h[jn.j].run_join();
    h.q.clear();
    check(st2.report && st2.report->end == pb::AttemptEnd::Completed && st2.switched && h[jn.j].tree().best().id == cL,
          "joinrx: the next attempt of the same pair joins at L" +
                  (st2.report ? std::string(": ") + rep_desc(*st2.report) : std::string(": no attempt")));
}

// ---------------------------------------------------------------------------
// joinnohash: joinrx through the binary's verify (verify_rx_at_d). RandomX computes no hash on a header of the
// server's chain inside a join attempt: NodeInternal with its reason, no token, the pair kept; the next attempt joins.
// A hash computed that does not meet d on that header: the attempt ends Header, the server excluded, no token.
void joinnohash() {
    for (const bool low : {false, true}) {
        JoinNet net(900);
        const std::uint64_t L = 4704;
        KatNode a(net, kJ);
        grow(a, L);
        Harness h(net);
        const std::size_t s = h.nodes.size();
        h.nodes.push_back(server_from(h, a, kJ, s));
        Joining jn = joining_node(h, net, kJ);
        h.hello(jn.j, s);
        const std::size_t queued = h[jn.j].joiner().queue().size();
        const pb::Hash32 cL = at_pos(a, L);
        (low ? h.low_pow : h.nohash_pow).insert(cL);
        std::string esc;
        pb::JoinStep st1;
        try {
            st1 = h[jn.j].run_join();
        } catch (const std::exception& e) {
            esc = e.what();
        }
        h.q.clear();
        const std::size_t after = h[jn.j].joiner().queue().size();
        const std::string desc = (st1.report ? std::string(": ") + rep_desc(*st1.report) : std::string(": no attempt")) +
                                 (esc.empty() ? "" : "; escaped: " + esc);
        if (!low) {
            const bool ended =
                    st1.report && st1.report->end == pb::AttemptEnd::NodeInternal && st1.report->strike == 0
                    && st1.report->server == s && st1.report->alarms >= 1
                    && st1.report->what.find("RandomX computed no hash: kat: the seed cache could not be built")
                               != std::string::npos;
            check(esc.empty() && h.nohash_calls == 1 && ended && !st1.switched && after == queued && queued > 0
                          && !h[jn.j].attempting() && h[jn.j].joined() == nullptr,
                  "joinnohash: RandomX computed no hash in the attempt: NodeInternal with its reason, 0 tokens; the "
                  "pair still queued (" + std::to_string(after) + " of " + std::to_string(queued) + ")" + desc);
            const pb::JoinStep st2 = h[jn.j].run_join();
            h.q.clear();
            check(st2.report && st2.report->end == pb::AttemptEnd::Completed && st2.switched
                          && h[jn.j].tree().best().id == cL,
                  "joinnohash: the next attempt of the same pair joins at L" +
                          (st2.report ? std::string(": ") + rep_desc(*st2.report) : std::string(": no attempt")));
        } else {
            check(esc.empty() && h.nohash_calls == 0 && st1.report && st1.report->end == pb::AttemptEnd::Header
                          && st1.report->strike == 0 && !st1.switched && after == 0 && h[jn.j].joined() == nullptr,
                  "joinnohash: a hash computed not meeting d on that header: the attempt ends Header, the server "
                  "excluded (" + std::to_string(after) + " pairs left), 0 tokens" + desc);
        }
    }
}


// ---------------------------------------------------------------------------
// keycache: --pathb-key-cache-mb reaches the joined state's key cache (the cache a joined node builds templates and
// judges with).
void keycache() {
    JoinNet net(900);
    KatNode a(net, kJ);
    grow(a, 2400);
    Harness h(net);
    const std::size_t s = h.nodes.size();
    h.nodes.push_back(server_from(h, a, kJ, s));
    const std::size_t want = std::size_t{3} << 20;
    Joining jn = joining_node_cfg(h, net, kJ, [want](pb::PathbNodeConfig& c) { c.key_cache_bytes = want; });
    h.hello(jn.j, s);
    const pb::JoinStep st = h[jn.j].run_join();
    h.q.clear();
    const pb::JoinedState* js = h[jn.j].joined();
    check(st.switched && js != nullptr && js->keys().budget() == want,
          "keycache: the joined state's key cache holds the configured budget (" +
                  std::to_string(js ? js->keys().budget() : 0) + " B, configured " + std::to_string(want) + ")");
}


// ---------------------------------------------------------------------------
// sidekeep: a server's side branch across a restart (K_PSIDE). A (a written store) mines s1, s2 while cut from B;
// B's heavier branch reaches A: A switches, s1 and s2 move to K_PSIDE; A's next carrier carries s2's own receipt (its
// tip s1, a side carrier). A restarted from its store holds s1 and s2; a node joining from it walks the side branch
// and completes; that joined node, restarted, holds the walked side branch and serves a second join.
void sidekeep() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    Harness h(net);
    const std::size_t a = h.add(kat_table(net), true, kJ, true);
    MemoryKv& akv = *h.kvs.back();
    const std::size_t b = h.add(kat_table(net), true);
    for (int i = 0; i < 6; ++i) {
        h.tick_monero();
        h.mine(a, 1, 10 + i);
    }
    h.cut = {{a, b}, {b, a}};
    h.tick_monero();
    h.mine(a, 2, 900);
    const pb::Hash32 s1 = h[a].tree().best().id;
    h.tick_monero();
    h.mine(a, 2, 901);
    const pb::Hash32 s2 = h[a].tree().best().id;
    std::vector<pb::Hash32> bb;
    for (int i = 0; i < 3; ++i) {
        h.tick_monero();
        h.mine(b, 3, 950 + i);
        bb.push_back(h[b].tree().best().id);
    }
    h.cut.clear();
    h.q.clear();
    for (const pb::Hash32& id : bb)
        (void)h[a].on_carrier(b, *pb::encode_fc_carrier(0, *h[b].bodies().get(id), pb::kRuledLaneParams.r_max));
    h.pump();
    check(h[a].tree().best().id == bb.back() && h[a].tree().find(s1) != nullptr && h[a].tree().find(s2) != nullptr,
          "sidekeep: A switched to B's heavier branch; s1, s2 held as side carriers");
    check(akv.data.count(pb::store_keys::pside(0, s1)) == 1 && akv.data.count(pb::store_keys::pside(0, s2)) == 1
                  && akv.data.count(pb::store_keys::pside(0, bb[0])) == 0 && akv.data.count(pb::store_keys::pside(0, bb[1])) == 0,
          "sidekeep: the switch moved s1, s2 to K_PSIDE; the new branch holds no K_PSIDE row");
    h.tick_monero();
    h.mine(a, 4, 77);
    const pb::Hash32 c = h[a].tree().best().id;
    const pb::CarrierBodyV3* cb = h[a].bodies().get(c);
    bool carries = false;
    for (const pb::ReceiptBodyV3& r : cb ? cb->carried : std::vector<pb::ReceiptBodyV3>{})
        carries = carries || (pb::receipt_id(r) == s2 && r.side.tip == s1);
    check(h[a].tree().find(c) != nullptr && h[a].tree().best().pos == 10 && carries,
          "sidekeep: A's next carrier (position 10) carries s2's own receipt, its tip s1 a side carrier");
    // A restarted from its store
    pb::LoadResult rl = pb::pathb_load(akv, net.pool_id, net.rules_g, load_inputs(net, kJ));
    check(rl.fault == pb::StoreFault::None && rl.state && rl.state->side_loaded == 2 && rl.state->tree.find(s1) != nullptr
                  && rl.state->bodies.get(s2) != nullptr,
          "sidekeep: A's store reloads s1 and s2 under their parents (" +
                  std::to_string(rl.state ? rl.state->side_loaded : 0) + " placed, " +
                  std::to_string(rl.state ? rl.state->side_skipped : 0) + " skipped)");
    if (!rl.state) return;
    const std::size_t r = h.nodes.size();
    h.nodes.push_back(std::make_unique<pb::PathbNode>(h.config(kat_table(net), true, kJ), h.io(r), std::move(*rl.state), nullptr));
    Joining k = joining_node(h, net, kJ);
    MemoryKv& jkv = *h.kvs.back();
    h.hello(k.j, r);
    const pb::JoinStep st = h[k.j].run_join();
    h.q.clear();
    check(st.report && st.report->end == pb::AttemptEnd::Completed && st.switched && h[k.j].tree().best().id == c
                  && h[k.j].tree().find(s1) != nullptr,
          "sidekeep: a node joining from A restarted walks the side branch to s1 and completes" +
                  (st.report ? std::string(": ") + rep_desc(*st.report) : std::string(": no attempt")));
    // the joined node restarted: the walked side branch from its adoption batch
    pb::LoadResult rj = pb::pathb_load(jkv, net.pool_id, net.rules_g, load_inputs(net, kJ));
    check(rj.fault == pb::StoreFault::None && rj.state && rj.state->tree.find(s1) != nullptr,
          "sidekeep: the joined node's store holds the walked side branch (" +
                  std::to_string(rj.state ? rj.state->side_loaded : 0) + " placed)");
    if (rj.state) {
        const std::size_t r2 = h.nodes.size();
        h.nodes.push_back(std::make_unique<pb::PathbNode>(h.config(kat_table(net), false, kJ), h.io(r2), std::move(*rj.state), nullptr));
        Joining k2 = joining_node(h, net, kJ);
        h.hello(k2.j, r2);
        const pb::JoinStep st2 = h[k2.j].run_join();
        h.q.clear();
        check(st2.report && st2.report->end == pb::AttemptEnd::Completed && st2.switched && h[k2.j].tree().best().id == c,
              "sidekeep: a second node joins from the joined node restarted" +
                      (st2.report ? std::string(": ") + rep_desc(*st2.report) : std::string(": no attempt")));
    }
    std::printf("  sidekeep: %.1f s\n", secs_since(t0));
}

// ---------------------------------------------------------------------------
// sidedeep: a side branch whose bins the BinStore no longer holds at the restart. As sidekeep after 150 positions (one
// Monero height each: s1 and s2 seal bins), then A mines 1,300 positions more (past P-01 = 1,152), one Monero height
// per four. Restarted from its store, A holds s1 and s2 in the tree only (the BinStore cannot seal them again:
// no delta), with their bodies; a node joining from it walks the side branch and completes.
void sidedeep() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    Harness h(net);
    const std::size_t a = h.add(kat_table(net), true, kJ, true);
    MemoryKv& akv = *h.kvs.back();
    const std::size_t b = h.add(kat_table(net), true);
    for (int i = 0; i < 150; ++i) {
        h.tick_monero();
        h.mine(a, 1, 10 + static_cast<std::uint32_t>(i));
    }
    h.cut = {{a, b}, {b, a}};
    h.tick_monero();
    h.mine(a, 2, 900);
    const pb::Hash32 s1 = h[a].tree().best().id;
    h.tick_monero();
    h.mine(a, 2, 901);
    const pb::Hash32 s2 = h[a].tree().best().id;
    std::vector<pb::Hash32> bb;
    for (int i = 0; i < 3; ++i) {
        h.tick_monero();
        h.mine(b, 3, 950 + i);
        bb.push_back(h[b].tree().best().id);
    }
    h.cut.clear();
    h.q.clear();
    for (const pb::Hash32& id : bb)
        (void)h[a].on_carrier(b, *pb::encode_fc_carrier(0, *h[b].bodies().get(id), pb::kRuledLaneParams.r_max));
    h.pump();
    h.cut = {{a, b}, {b, a}};
    for (int i = 0; i < 1300; ++i) {
        if (i % 4 == 0) h.tick_monero();
        h.mine(a, 4 + static_cast<std::size_t>(i % 3), 2000 + static_cast<std::uint32_t>(i));
    }
    h.cut.clear();
    h.q.clear();
    const pb::Hash32 tip = h[a].tree().best().id;
    check(h[a].tree().best().pos == 1453 && h[a].tree().find(s1) != nullptr && akv.data.count(pb::store_keys::pside(0, s1)) == 1,
          "sidedeep: A at position 1,453 (past P-01), s1 and s2 side carriers in K_PSIDE (A at " +
                  std::to_string(h[a].tree().best().pos) + ")");
    pb::LoadResult rl = pb::pathb_load(akv, net.pool_id, net.rules_g, load_inputs(net, kJ));
    check(rl.fault == pb::StoreFault::None && rl.state && rl.state->side_loaded == 2 && rl.state->tree.find(s1) != nullptr
                  && rl.state->tree.find(s2) != nullptr && rl.state->bodies.get(s2) != nullptr
                  && rl.state->store.delta(s1) == nullptr && rl.state->store.delta(s2) == nullptr,
          "sidedeep: A's store reloads s1 and s2 in the tree only, with their bodies (" +
                  std::to_string(rl.state ? rl.state->side_loaded : 0) + " placed, " +
                  std::to_string(rl.state ? rl.state->side_skipped : 0) + " skipped)");
    if (!rl.state) return;
    const std::size_t r = h.nodes.size();
    h.nodes.push_back(std::make_unique<pb::PathbNode>(h.config(kat_table(net), true, kJ), h.io(r), std::move(*rl.state), nullptr));
    Joining k = joining_node(h, net, kJ);
    h.hello(k.j, r);
    const pb::JoinStep st = h[k.j].run_join();
    h.q.clear();
    check(st.report && st.report->end == pb::AttemptEnd::Completed && st.switched && h[k.j].tree().best().id == tip
                  && h[k.j].tree().find(s1) != nullptr,
          "sidedeep: a node joining from A restarted walks the side branch to s1 and completes" +
                  (st.report ? std::string(": ") + rep_desc(*st.report) : std::string(": no attempt")));
    std::printf("  sidedeep: %.1f s\n", secs_since(t0));
}

// ---------------------------------------------------------------------------
// The sidekeep chain at A (s1, s2 switched away by B's heavier branch, A's carrier at position 10 carrying s2's own
// receipt, tip s1) and a server of A's store without its K_PSIDE rows (it answers s1's side headers empty).
struct SideBare {
    pb::Hash32 s1{}, s2{}, tip{};
    std::size_t server = SIZE_MAX;
};
SideBare side_bare(Harness& h, const JoinNet& net) {
    SideBare o;
    const std::size_t a = h.add(kat_table(net), true, kJ, true);
    MemoryKv& akv = *h.kvs.back();
    const std::size_t b = h.add(kat_table(net), true);
    for (int i = 0; i < 6; ++i) {
        h.tick_monero();
        h.mine(a, 1, 10 + static_cast<std::uint32_t>(i));
    }
    h.cut = {{a, b}, {b, a}};
    h.tick_monero();
    h.mine(a, 2, 900);
    o.s1 = h[a].tree().best().id;
    h.tick_monero();
    h.mine(a, 2, 901);
    o.s2 = h[a].tree().best().id;
    std::vector<pb::Hash32> bb;
    for (int i = 0; i < 3; ++i) {
        h.tick_monero();
        h.mine(b, 3, 950 + static_cast<std::uint32_t>(i));
        bb.push_back(h[b].tree().best().id);
    }
    h.cut.clear();
    h.q.clear();
    for (const pb::Hash32& id : bb)
        (void)h[a].on_carrier(b, *pb::encode_fc_carrier(0, *h[b].bodies().get(id), pb::kRuledLaneParams.r_max));
    h.pump();
    h.tick_monero();
    h.mine(a, 4, 77);
    h.q.clear();
    o.tip = h[a].tree().best().id;
    MemoryKv bare = akv;
    for (auto it = bare.data.begin(); it != bare.data.end();)
        it = it->first.rfind(pb::store_keys::pside_prefix(0), 0) == 0 ? bare.data.erase(it) : std::next(it);
    pb::LoadResult l = pb::pathb_load(bare, net.pool_id, net.rules_g, load_inputs(net, kJ));
    if (!l.state || l.state->tree.find(o.s1) != nullptr) return o;
    o.server = h.nodes.size();
    h.nodes.push_back(std::make_unique<pb::PathbNode>(h.config(kat_table(net), true, kJ), h.io(o.server), std::move(*l.state), nullptr));
    return o;
}

// sideempty: a server answers a walked side id's FC_GETHEADERS with no header: the attempt ends NotServed (no strike,
// the server not excluded); the pair waits for a new candidate of that server: no further attempt, also after the
// same HELLO again.
void sideempty() {
    JoinNet net(900);
    Harness h(net);
    const SideBare sb = side_bare(h, net);
    check(sb.server != SIZE_MAX, "sideempty: a server of A's store without its K_PSIDE rows (s1 not held)");
    if (sb.server == SIZE_MAX) return;
    Joining k = joining_node(h, net, kJ);
    h.hello(k.j, sb.server);
    const pb::JoinStep st = h[k.j].run_join();
    h.q.clear();
    const pb::AttemptQueue& q = h[k.j].joiner().queue();
    check(st.report && st.report->end == pb::AttemptEnd::NotServed && st.report->strike == 0 && !q.excluded(sb.server)
                  && q.size() == 1 && q.ready() == 0,
          "sideempty: no side header served: NotServed, no strike, the server not excluded, its pair waiting" +
                  (st.report ? std::string(": ") + rep_desc(*st.report) : std::string(": no attempt")));
    const pb::JoinStep st2 = h[k.j].run_join();
    h.hello(k.j, sb.server);
    const pb::JoinStep st3 = h[k.j].run_join();
    h.q.clear();
    check(!st2.report && !st3.report && q.size() == 1,
          "sideempty: with no new candidate of the server no further attempt (also after the same HELLO again)");
}

// sideoffer: after the NotServed of sideempty the server mines a carrier and offers it: the joiner attempts the new
// candidate first, then the waiting pair once; then no further attempt.
void sideoffer() {
    JoinNet net(900);
    Harness h(net);
    const SideBare sb = side_bare(h, net);
    check(sb.server != SIZE_MAX, "sideoffer: a server of A's store without its K_PSIDE rows (s1 not held)");
    if (sb.server == SIZE_MAX) return;
    Joining k = joining_node(h, net, kJ);
    h.hello(k.j, sb.server);
    const pb::JoinStep st = h[k.j].run_join();
    h.q.clear();
    check(st.report && st.report->end == pb::AttemptEnd::NotServed && st.report->candidate == sb.tip,
          "sideoffer: the first candidate ends NotServed" +
                  (st.report ? std::string(": ") + rep_desc(*st.report) : std::string(": no attempt")));
    h.tick_monero();
    h.mine(sb.server, 5, 4242, false);
    h.q.clear();
    const pb::Hash32 fresh = h[sb.server].tree().best().id;
    h.hello(k.j, sb.server);
    const pb::JoinStep st2 = h[k.j].run_join();
    const pb::JoinStep st3 = h[k.j].run_join();
    const pb::JoinStep st4 = h[k.j].run_join();
    h.q.clear();
    check(fresh != sb.tip && st2.report && st2.report->candidate == fresh,
          "sideoffer: the server's new candidate is attempted" +
                  (st2.report ? std::string(": ") + rep_desc(*st2.report) : std::string(": no attempt")));
    check(st3.report && st3.report->candidate == sb.tip && !st4.report,
          "sideoffer: then the waiting pair once, then no further attempt");
}

// ---------------------------------------------------------------------------
// E-194 (vii) in a relay section. A read of the fresh store's template gate: open, or held; by its comparison alone when no
// other clause of the gate holds at that read (nothing in hand, the first round ended, no header-path delivery, no kept
// attempt or adoption due).
struct NjViiReads {
    int open = 0, held = 0, alone = 0;
    void read(Harness& h, std::size_t n) {
        pb::PathbNode& x = h[n];
        const pb::TemplateStatus s = x.make_template(h.now).status;
        // at the first position no template is built whatever the gate says: the gate's own state
        const bool attempts = x.at_first_position() ? x.has_pathb_peer() && !x.gate_held()
                                                    : s != pb::TemplateStatus::CatchingUp && s != pb::TemplateStatus::NoPathbPeer;
        if (attempts) {
            ++open;
            return;
        }
        ++held;
        if (x.nothing_in_hand() && !x.first_round_open() && !x.delivering() && !x.kept_due() && !x.adopt_due()) ++alone;
    }
    bool held_alone(int at_least) const { return open == 0 && alone == held && held >= at_least; }
    bool all_open(int at_least) const { return held == 0 && open >= at_least; }
    std::string str() const {
        return "open " + std::to_string(open) + ", held " + std::to_string(held) + " (alone " + std::to_string(alone) + ")";
    }
};
bool nj_vii_end(const std::optional<pb::JoinStep>& st, pb::AttemptEnd e, const std::string& what) {
    return st && st->report && st->report->end == e && st->report->what == what;
}

// joinedfresh's setup: two nodes joined at L = 4,704 and at L + 120 (both at L + 120); a fresh store (K_NCU) behind a
// relay node in manual mode whose servers are the first `n_servers` of them (peer 1: the node joined at L); `min_peers`:
// P-40's join_min_peers (0: the default). The catch-up from position 0 gets no header: the HELLO tips offered to the
// joiner.
struct ViiFresh {
    JoinNet net{900};
    KatNode a{net, kJ};
    Harness h{net};
    MultiServerLinks links;
    std::unique_ptr<pb::PathbRelayNode> relay;
    std::size_t r = 0;
    pb::Hash32 tip{};
    ~ViiFresh() {
        if (relay) relay->stop();
    }
};
bool vii_fresh(ViiFresh& f, std::size_t n_servers, std::size_t min_peers) {
    const std::uint64_t L = 4704, k = 120;
    grow(f.a, L);
    Joined j1 = join_at(f.h, f.net, f.a, kJ);
    Joining j2 = joining_node(f.h, f.net, kJ);
    f.h.hello(j2.j, j1.s);
    const pb::JoinStep st2 = f.h[j2.j].run_join();
    if (!j1.ok || !st2.switched || f.h[j2.j].joined() == nullptr) return false;
    const std::vector<pb::Hash32> next = grow(f.a, k);
    f.h.mon_tip = h_pos(L + k) + 1;
    for (const std::size_t j : {j1.jn.j, j2.j})
        for (const pb::Hash32& id : next)
            (void)f.h[j].on_carrier(j1.s, *pb::encode_fc_carrier(0, *f.a.bodies.get(id), pb::kRuledLaneParams.r_max));
    f.h.q.clear();
    f.tip = f.a.store.best_tip();
    f.links.h = &f.h;
    f.links.servers = {j1.jn.j, j2.j};
    f.links.servers.resize(n_servers);
    pb::PathbRelayOptions o;
    o.threads = false;
    o.keepalive_ms = 0;
    if (min_peers != 0) o.join_min_peers = min_peers;
    pb::RelayClock clock;
    Harness* hp = &f.h;
    clock.mono_ms = [hp] { return hp->now * 1000; };
    clock.wall_s = [hp] { return hp->now; };
    f.relay = std::make_unique<pb::PathbRelayNode>(o, f.links, clock);
    f.links.relay = f.relay.get();
    f.r = f.h.nodes.size();
    f.links.self = f.r;
    f.h.kvs.push_back(std::make_unique<MemoryKv>());
    MemoryKv& kv = *f.h.kvs.back();
    f.h.nodes.push_back(
            std::make_unique<pb::PathbNode>(f.h.config(kat_table(f.net), false, kJ), f.relay->bind_io(f.h.io(f.r)), &kv));
    f.relay->attach(*f.h.nodes[f.r]);
    MultiServerLinks* lp = &f.links;
    f.relay->set_drive([lp] { return lp->step(); });
    std::string why;
    if (!f.relay->start(why)) return false;
    f.links.connect_all();
    f.links.run();
    return f.h[f.r].tree().best().pos == 0 && !f.h[f.r].caught_up() && f.h[f.r].joiner().queue().size() >= 1;
}

// viiwait g1 (RC 11.6 item 4): joinedfresh's setup; the attempt (not young: x0 > 1) reaches fetch A (FC_GETBUCKETS at
// c_x0). Once the bucket stream's frames are delivered, the clock is driven 1 s at a time with the relay's tick and a
// read until the collect's own deadline (P-53 after the last bucket frame) ends it; then, at the first drive call after
// the next request is sent, the tick and a read before its reply.
void viiwaitg1() {
    ViiFresh f;
    if (!vii_fresh(f, 2, 0)) {
        check(false, "viiwait g1: setup (two joined servers; a fresh store with a join pair)");
        return;
    }
    pb::PathbNode& n = f.h[f.r];
    const std::uint64_t p53 = n.config().abandon_timeout_s;
    const bool round_over = !n.first_round_open();
    bool in_att = false, bucket_open = false, bucket_done = false, post_pending = false;
    std::uint64_t bucket_t = 0, next_t = 0;
    std::size_t bucket_frames = 0;
    std::uint8_t next_op = 0;
    int late = 0;
    NjViiReads in, post;
    f.links.on_reply = [&](std::uint64_t, const std::vector<std::uint8_t>& req, std::vector<std::vector<std::uint8_t>>& out) {
        if (!in_att || req.empty() || bucket_done) return;
        if (!bucket_open && req[0] == pb::kOpFcGetBuckets) {
            bucket_open = true;
            bucket_t = f.h.now;
            bucket_frames = out.size();
            return;
        }
        if (bucket_open) {  // the attempt's next request after fetch A's stream ended
            bucket_open = false;
            bucket_done = true;
            post_pending = true;
            next_t = f.h.now;
            next_op = req[0];
        }
    };
    f.relay->set_drive([&] {
        if (post_pending) {
            post_pending = false;
            f.relay->tick();
            post.read(f.h, f.r);
        }
        if (f.links.step()) return true;
        if (!in_att || f.relay->open_tickets() == 0) return false;
        f.h.now += 1;  // the request's own P-53 runs; the collect's deadline ends it
        f.relay->tick();
        if (bucket_open) {
            in.read(f.h, f.r);
            if (f.h.now >= bucket_t + p53) ++late;
        }
        return true;
    });
    in_att = true;
    const std::optional<pb::JoinStep> st = f.relay->join_step();
    in_att = false;
    MultiServerLinks* lp = &f.links;
    f.relay->set_drive([lp] { return lp->step(); });
    f.links.run();
    std::printf("  viiwait g1: first round ended %d; fetch A sent at %llu with %zu frames; the next request (op 0x%02x) "
                "%llu s after it; in fetch A's end-of-stream: %s (at or past P-53 %d); before the next reply: %s; the "
                "attempt %s\n",
                round_over ? 1 : 0, (unsigned long long)bucket_t, bucket_frames, next_op,
                (unsigned long long)(next_t - bucket_t), in.str().c_str(), late, post.str().c_str(),
                st && st->report ? pb::attempt_end_name(st->report->end) : "none");
    check(round_over && bucket_t != 0 && bucket_frames >= 1 && next_t == bucket_t + p53 && post.held + post.open == 1,
          "viiwait g1: setup (fetch A sent; its collect ended P-53 after its last frame; the next request in the same "
          "attempt)");
    check(in.held_alone(static_cast<int>(p53)) && post.held_alone(1) && late >= 1,
          "viiwait g1: held by the comparison alone across the bucket end-of-stream (" + in.str() + "; then " + post.str() + ")");
}

// viialarm (RC 11.6 item 5): joinedfresh's setup; the attempt's server answers fetch A with its S_parent changed (one
// bit, re-encoded): AttemptEnd::Alarm, the server excluded with all its pairs (P-52). Read inside the attempt after its
// first frame. Two servers: the other server's pair stays; between attempts the gate holds, since the comparison goes on
// with that server; K_NCU set. One server (join_min_peers 1): no pair is left; K_NCU's end stays due at the first position;
// the gate holds.
struct ViiAlarm {
    bool setup = false, edited = false, alarm = false, excluded = false, ncu = false, open_after = false;
    std::size_t pairs = 0, pairs_after = 0;
    std::string end;
    NjViiReads in, between;
};
ViiAlarm vii_alarm(bool two) {
    ViiAlarm o;
    ViiFresh f;
    if (!vii_fresh(f, two ? 2 : 1, two ? 0 : 1)) return o;
    pb::PathbNode& n = f.h[f.r];
    const std::uint64_t p53 = n.config().abandon_timeout_s;
    o.pairs = n.joiner().queue().size();
    bool in_att = false;
    std::uint64_t server = 0;
    f.links.on_reply = [&](std::uint64_t p, const std::vector<std::uint8_t>& req, std::vector<std::vector<std::uint8_t>>& out) {
        if (!in_att || req.empty() || o.edited || req[0] != pb::kOpFcGetBuckets) return;
        o.edited = true;
        server = p;
        for (std::vector<std::uint8_t>& fr : out) {
            pb::BucketsReply br;
            if (pb::decode_buckets(fr, 0, br) != pb::BucketsWireError::None) continue;
            br.s_parent[2] ^= 1;
            if (std::optional<std::vector<std::uint8_t>> e = pb::encode_buckets(br)) fr = std::move(*e);
        }
    };
    f.relay->set_drive([&] {
        if (!f.links.step()) return false;
        if (in_att && f.relay->open_tickets() > 0) o.in.read(f.h, f.r);
        return true;
    });
    in_att = true;
    const std::optional<pb::JoinStep> st = f.relay->join_step();
    in_att = false;
    MultiServerLinks* lp = &f.links;
    f.relay->set_drive([lp] { return lp->step(); });
    f.links.run();
    o.end = st && st->report ? std::string(pb::attempt_end_name(st->report->end)) + " (" + st->report->what + ")" : "none";
    o.alarm = nj_vii_end(st, pb::AttemptEnd::Alarm, "a bucket reply against a claimed at header");
    o.excluded = server != 0 && n.joiner().queue().excluded(server);
    o.pairs_after = n.joiner().queue().size();
    if (two)
        for (std::uint64_t k = 0; k < p53; ++k) {  // between attempts (an Alarm end does not pace; no join step here)
            f.h.now += 1;
            f.relay->tick();
            o.between.read(f.h, f.r);
            f.links.run();
        }
    o.ncu = !n.caught_up();
    o.open_after = n.has_pathb_peer() && !n.gate_held();
    o.setup = o.edited && o.alarm;
    return o;
}
void viialarm() {
    const ViiAlarm t = vii_alarm(true);
    std::printf("  viialarm (two servers): pairs %zu; edited %d; the attempt %s; excluded %d; pairs after %zu; in the "
                "attempt: %s; between attempts: %s; K_NCU %d\n",
                t.pairs, t.edited ? 1 : 0, t.end.c_str(), t.excluded ? 1 : 0, t.pairs_after, t.in.str().c_str(),
                t.between.str().c_str(), t.ncu ? 1 : 0);
    check(t.setup && t.pairs == 2, "viialarm: setup (two servers; fetch A's S_parent changed: Alarm, a bucket reply "
                                   "against a claimed at header)");
    check(t.in.held_alone(1), "viialarm: held by the comparison alone (" + t.in.str() + ")");
    check(t.excluded && t.pairs_after == 1 && t.between.open == 0 && t.between.held >= 10 && t.ncu,
          "viialarm: after the end the gate holds for the server still to be compared (" + t.between.str() +
                  "); its pair queued; K_NCU set");
    const ViiAlarm one = vii_alarm(false);
    std::printf("  viialarm (one server): pairs %zu; edited %d; the attempt %s; excluded %d; pairs after %zu; in the "
                "attempt: %s; K_NCU %d; the gate open %d\n",
                one.pairs, one.edited ? 1 : 0, one.end.c_str(), one.excluded ? 1 : 0, one.pairs_after, one.in.str().c_str(),
                one.ncu ? 1 : 0, one.open_after ? 1 : 0);
    check(one.setup && one.pairs == 1, "viialarm: setup (one server; Alarm)");
    check(one.in.held_alone(1), "viialarm: held by the comparison alone, one server (" + one.in.str() + ")");
    check(one.excluded && one.pairs_after == 0 && one.ncu && !one.open_after,
          "viialarm: one server: excluded, no pair left; at the first position the store is not caught up; the gate held");
}

// ---------------------------------------------------------------------------
// A relayed node with no chain of its own (a load failure, or an empty store) behind a relay in manual mode, and servers
// that hold young chains, a few body batches long.
constexpr std::uint64_t kBatch = 1 + pb::kRuledLaneParams.r_max;  // one FC_GETCARRIER

// MultiServerLinks with addresses: a dial to the address of peer p opens its link; a server can hold back its HELLO, and
// say a port in it.
struct WaitLinks final : MultiServerLinks {
    std::map<std::string, std::uint64_t> at;    // dialled: "host:port" -> the peer
    std::map<std::uint64_t, std::string> from;  // accepted: the peer's host
    std::map<std::uint64_t, std::uint16_t> port;  // the port a peer's HELLO announces
    std::set<std::uint64_t> mute;  // peers whose HELLO is held back
    std::vector<std::string> dials;
    std::uint64_t dial(const std::string& host, std::uint16_t p) override {
        dials.push_back(host + ":" + std::to_string(p));
        const auto it = at.find(dials.back());
        if (it == at.end() || up.count(it->second) != 0) return 0;
        connect(it->second);
        return it->second;
    }
    std::string remote_ip(std::uint64_t p) const override {
        const auto it = from.find(p);
        return it == from.end() ? std::string() : it->second;
    }
    void connect(std::uint64_t p) {
        up.insert(p);
        event(p, true);
    }
    // The HELLO of the server behind `p`, as it says it now; said after it was held back.
    std::vector<std::uint8_t> hello_of(std::uint64_t p) const {
        const std::size_t s = servers[p - 1];
        const auto it = port.find(p);
        return *pb::encode_pathb_hello(h->nodes[s]->our_hello(5000 + s, it != port.end() ? it->second : std::uint16_t{0}));
    }
    void say_hello(std::uint64_t p) {
        mute.erase(p);
        inbox.emplace_back(p, hello_of(p));
    }
};

struct WaitRig {
    JoinNet net{900};
    Harness h{net};
    WaitLinks links;
    // a request's reply frames edited, after the links' own part (unset: none)
    std::function<void(std::uint64_t, const std::vector<std::uint8_t>&, std::vector<std::vector<std::uint8_t>>&)> edit;
    std::unique_ptr<pb::PathbRelayNode> relay;
    std::size_t r = 0;
    MemoryKv* kv = nullptr;
    std::vector<std::string> lines;  // the relay's log
    // The frames of a server that is late: its first reply held back, and every later frame of it behind that one, since a
    // link keeps their order. (The relay pairs the header replies of a link with its requests in order; a reply that never
    // came on a link that goes on would leave each later one to the request before.)
    std::map<std::uint64_t, std::vector<std::vector<std::uint8_t>>> late;

    WaitRig() { h.program_headers_frame(); }  // a silent server holds a comparison for 6 requests, 66 s
    ~WaitRig() {
        if (relay) relay->stop();
    }
    // A server that holds the chain of `a`; the peer id of its link.
    std::uint64_t serve(const KatNode& a) {
        const std::size_t s = h.nodes.size();
        h.nodes.push_back(server_from(h, a, kJ, s));
        links.servers.push_back(s);
        return links.servers.size();
    }
    // From the reply in the hands of `edit` on, the server behind `peer` is late; then its frames come.
    void hold_back(std::uint64_t peer) { late.try_emplace(peer); }
    void let_come(std::uint64_t peer) {
        due(peer);
        links.run();
    }
    // The same, not delivered yet.
    void due(std::uint64_t peer) {
        if (const auto l = late.find(peer); l != late.end()) {
            for (std::vector<std::uint8_t>& f : l->second) links.inbox.emplace_back(peer, std::move(f));
            late.erase(l);
        }
    }
    // The server behind `peer` places the carriers of `a` it does not hold.
    void follow(std::uint64_t peer, const KatNode& a) {
        pb::PathbNode& s = *h.nodes[links.servers[peer - 1]];
        for (std::uint64_t x = s.tree().best().pos + 1; x <= a.store.tip_pos(); ++x)
            (void)s.on_carrier(r, *pb::encode_fc_carrier(0, *a.bodies.get(at_pos(a, x)), pb::kRuledLaneParams.r_max));
        h.q.clear();
    }
    bool start(bool load_failed, const std::function<void(pb::PathbRelayOptions&)>& set = {}, bool launch = false) {
        links.h = &h;
        links.on_reply = [this](std::uint64_t p, const std::vector<std::uint8_t>& req,
                                std::vector<std::vector<std::uint8_t>>& out) {
            if (req[0] == pb::kOpFbHello) {
                out.clear();
                if (links.mute.count(p) == 0) out.push_back(links.hello_of(p));
            }
            if (edit) edit(p, req, out);
            if (const auto l = late.find(p); l != late.end()) {
                for (std::vector<std::uint8_t>& f : out) l->second.push_back(std::move(f));
                out.clear();
            }
        };
        pb::PathbRelayOptions o;
        o.threads = false;
        o.keepalive_ms = 0;
        if (set) set(o);
        pb::RelayClock clock;
        clock.mono_ms = [this] { return h.now * 1000; };
        clock.wall_s = [this] { return h.now; };
        relay = std::make_unique<pb::PathbRelayNode>(o, links, clock, [this](const std::string& s) { lines.push_back(s); });
        links.relay = relay.get();
        r = h.nodes.size();
        links.self = r;
        h.kvs.push_back(std::make_unique<MemoryKv>());
        kv = h.kvs.back().get();
        const pb::PathbNodeConfig c = h.config(kat_table(net), launch, kJ);
        pb::PathbNodeIo io = relay->bind_io(h.io(r));
        h.nodes.push_back(load_failed ? std::make_unique<pb::PathbNode>(c, std::move(io), kv, pb::PathbNode::LoadFailed{})
                                      : std::make_unique<pb::PathbNode>(c, std::move(io), kv));
        relay->attach(*h.nodes[r]);
        relay->set_drive([this] { return links.step(); });
        std::string why;
        return relay->start(why);
    }
    pb::PathbNode& node() { return *h.nodes[r]; }
    // One join step, then the wire; its end and its adoption noted.
    std::optional<pb::JoinStep> step() {
        std::optional<pb::JoinStep> st = relay->join_step();
        links.run();
        return st;
    }
    void second() {
        h.now += 1;
        relay->tick();
        links.run();
    }
    pb::TemplateStatus status() { return node().make_template(h.now).status; }
    bool said(const std::string& part) const {
        for (const std::string& l : lines)
            if (l.find(part) != std::string::npos) return true;
        return false;
    }
};

// secondhello: a server says HELLO again on its link and names another tip: the node keeps the tip of the first one, and
// the joiner its one pair.
void secondhello() {
    WaitRig w;
    KatNode a(w.net, kJ);
    grow(a, 2 * kBatch);
    const std::uint64_t p = w.serve(a);
    const bool started = w.start(true);
    w.links.connect_all();
    w.links.run();
    const pb::Hash32 first = a.store.best_tip();
    check(started && w.relay->hello_ok(p) && w.node().hello_tip(p) == first && w.node().joiner().queue().size() == 1,
          "secondhello: setup (a load failure; the server's HELLO tip is the joiner's one pair)");
    grow(a, kBatch);
    w.follow(p, a);
    const std::size_t s = w.links.servers[p - 1];
    w.links.frame(p, *pb::encode_pathb_hello(w.h[s].our_hello(5000 + s, 0)));
    w.links.run();
    check(w.h[s].tree().best().id != first && w.relay->hello_ok(p) && w.node().hello_tip(p) == first
                  && w.node().joiner().queue().size() == 1,
          "secondhello: the second HELLO names another tip: the first one's stands, no second pair (" +
                  std::to_string(w.node().joiner().queue().size()) + ")");
}

// bucketclock: only the abandon timeout shows the end of a bucket reply: that wait is on the clock of the server asked, with
// the reply's own time; a header page is the server's to its frame.
void bucketclock() {
    WaitRig w;
    KatNode a(w.net, kJ);
    grow(a, 2 * kBatch);
    const std::uint64_t p = w.serve(a);
    const bool started = w.start(true);
    w.links.connect_all();
    w.links.run();
    const std::uint64_t T = w.node().config().abandon_timeout_s;
    auto* l = const_cast<pb::PathbJoinLink*>(w.node().join_link(p));
    check(started && l != nullptr, "bucketclock: setup (a server past HELLO)");
    if (l == nullptr) return;
    (void)l->take_spent_ms();
    const pb::ChainHeaders h = l->headers(pb::Hash32{}, kBatch, T);
    const std::uint64_t page = l->take_spent_ms();
    const pb::BucketFrames b = l->buckets(pb::GetBuckets{0, a.store.best_tip(), kLaneB0, kLaneB0}, T);
    const std::uint64_t bucket = l->take_spent_ms();
    check(h.status == pb::LinkStatus::Served && page == 0 && b.frames.size() == 1 && bucket == T * 1000,
          "bucketclock: a bucket reply that came at once costs its server the abandon timeout, a header page nothing (" +
                  std::to_string(bucket) + ", " + std::to_string(page) + " ms)");
}

// bucketleft: a request that is still open counts on its server's clock: it ends where the clock does, with the frames that
// came, however they keep coming, and nothing is sent after it. A slow server inside its clock is heard to the end. The wait
// for the bucket window ends there too.
void bucketleft() {
    {
        WaitRig w;
        KatNode a(w.net, kJ);
        grow(a, 2 * kBatch);
        const std::uint64_t p = w.serve(a);
        std::vector<std::uint8_t> frame;  // the reply's one frame; `more` copies of it follow, `gap` s apart
        std::uint64_t more = 0;
        w.edit = [&](std::uint64_t, const std::vector<std::uint8_t>& req, std::vector<std::vector<std::uint8_t>>& out) {
            if (req[0] == pb::kOpFcGetBuckets && !out.empty()) frame = out.front();
        };
        const bool started = w.start(true);
        w.links.connect_all();
        w.links.run();
        const std::uint64_t T = w.node().config().abandon_timeout_s, gap = T - 1;
        auto* l = const_cast<pb::PathbJoinLink*>(w.node().join_link(p));
        check(started && l != nullptr, "bucketleft: setup (a server past HELLO)");
        if (l == nullptr) return;
        w.relay->set_drive([&] {
            if (w.links.step()) return true;
            if (more == 0) return false;
            --more;
            w.h.now += gap;
            w.links.inbox.emplace_back(p, frame);
            return true;
        });
        const pb::GetBuckets q{0, a.store.best_tip(), kLaneB0, kLaneB0};
        (void)l->take_spent_ms();
        const std::uint64_t slow = 3 * gap + T;  // four frames, then the silence that shows the end
        more = 3;
        l->set_left_ms((slow + 1) * 1000);
        const pb::BucketFrames whole = l->buckets(q, T);
        const std::uint64_t whole_ms = l->take_spent_ms();
        check(whole.frames.size() == 4 && whole_ms == slow * 1000,
              "bucketleft: a slow server with a second more than its reply takes is not cut (" +
                      std::to_string(whole.frames.size()) + " frames, " + std::to_string(whole_ms) + " ms)");
        const std::uint64_t left = 2 * gap + 1;
        more = 10 * left;
        l->set_left_ms(left * 1000);
        const pb::BucketFrames cut = l->buckets(q, T);
        const std::uint64_t asked = l->requests();
        const pb::BucketFrames next = l->buckets(q, T);
        const std::uint64_t cut_ms = l->take_spent_ms();
        check(cut.status == pb::LinkStatus::Served && cut.frames.size() == 3 && cut_ms == left * 1000,
              "bucketleft: frames that keep coming end with the clock; those that came are handed over (" +
                      std::to_string(cut.frames.size()) + " frames, " + std::to_string(cut_ms) + " ms)");
        check(next.status == pb::LinkStatus::NoReply && next.frames.empty() && l->requests() == asked,
              "bucketleft: nothing is sent to a server whose clock is spent");
        more = 0;
        const std::uint64_t drops = w.relay->stats().drops.load();
        w.links.run();
        check(w.relay->stats().drops.load() == drops + 1 && w.relay->stats().strikes.load() == 0,
              "bucketleft: a frame after that end is dropped, no strike");
    }
    WaitRig w;
    w.h.bucket_policy = pb::BucketWirePolicy{12000, 1, 12000};  // one frame closes the window
    KatNode a(w.net, kJ);
    grow(a, 2 * kBatch);
    const std::uint64_t p = w.serve(a);
    const bool started = w.start(true);
    w.links.connect_all();
    w.links.run();
    const std::uint64_t T = w.node().config().abandon_timeout_s;
    auto* l = const_cast<pb::PathbJoinLink*>(w.node().join_link(p));
    check(started && l != nullptr && T < pb::kSecondsPerMinute, "bucketleft: setup (a window of one frame)");
    if (l == nullptr) return;
    w.relay->set_drive([&] {
        if (!w.links.step()) w.h.now += 1;
        return true;
    });
    const pb::GetBuckets q{0, a.store.best_tip(), kLaneB0, kLaneB0};
    const pb::BucketFrames first = l->buckets(q, T);  // the window opens as this reply is read
    (void)l->take_spent_ms();
    const std::uint64_t asked = l->requests();
    l->set_left_ms(T * 1000);
    const pb::BucketFrames none = l->buckets(q, T);
    const std::uint64_t none_ms = l->take_spent_ms();
    check(first.frames.size() == 1 && none.frames.empty() && l->requests() == asked && none_ms == T * 1000,
          "bucketleft: the wait for the window ends with the clock, nothing is sent (" + std::to_string(none_ms) + " ms)");
    l->set_left_ms((pb::kSecondsPerMinute + T) * 1000);
    const pb::BucketFrames later = l->buckets(q, T);
    const std::uint64_t later_ms = l->take_spent_ms();
    check(later.frames.size() == 1 && later_ms == pb::kSecondsPerMinute * 1000,
          "bucketleft: a clock that outlasts the window is asked after it (" + std::to_string(later_ms) + " ms)");
}

// bodiesleft: a body reply has at most one frame an id asked, so it ends by itself: where its server's clock ends before it,
// it is heard to its last body. A frame that is no further body of it gives it no time.
void bodiesleft() {
    WaitRig w;
    KatNode a(w.net, kJ);
    grow(a, kBatch);
    const std::uint64_t p = w.serve(a);
    std::deque<std::vector<std::uint8_t>> held;  // the reply's frames; they come `gap` s apart
    std::size_t bodies = kBatch;                 // the bodies in it; copies of its first one stand for the rest
    w.edit = [&](std::uint64_t, const std::vector<std::uint8_t>& req, std::vector<std::vector<std::uint8_t>>& out) {
        if (req[0] != pb::kOpFcGetCarrier) return;
        for (std::size_t i = 0; i < out.size(); ++i) held.push_back(i < bodies ? out[i] : out[0]);
        out.clear();
    };
    const bool started = w.start(true);
    w.links.connect_all();
    w.links.run();
    held.clear();
    const std::uint64_t T = w.node().config().abandon_timeout_s, gap = T - 1;
    auto* l = const_cast<pb::PathbJoinLink*>(w.node().join_link(p));
    check(started && l != nullptr, "bodiesleft: setup (a server past HELLO)");
    if (l == nullptr) return;
    w.relay->set_drive([&] {
        if (w.links.step()) return true;
        if (held.empty()) return false;
        w.h.now += gap;
        w.links.inbox.emplace_back(p, std::move(held.front()));
        held.pop_front();
        return true;
    });
    std::vector<pb::Hash32> ids;
    for (std::uint64_t x = 1; x <= kBatch; ++x) ids.push_back(at_pos(a, x));
    (void)l->take_spent_ms();
    l->set_left_ms(1000);
    const pb::CarrierFrames whole = l->carriers(ids, true, T);
    const std::uint64_t whole_ms = l->take_spent_ms();
    check(whole.bodies.size() == kBatch && whole_ms == kBatch * gap * 1000,
          "bodiesleft: a slow server asked in time is heard to its last body (" + std::to_string(whole.bodies.size()) +
                  " bodies, " + std::to_string(whole_ms) + " ms)");
    bodies = 2;
    l->set_left_ms(1000);
    const pb::CarrierFrames part = l->carriers(ids, true, T);
    const std::uint64_t part_ms = l->take_spent_ms();
    check(part.bodies.size() == 2 && part_ms == (2 * gap + T) * 1000,
          "bodiesleft: copies of a body give the reply no time (" + std::to_string(part.bodies.size()) + " bodies, " +
                  std::to_string(part_ms) + " ms)");
}

// clockahead: a chain of two body requests at a server whose clock ends inside the reply to the first one. That reply is
// heard to its last body, and the second request, which goes out ahead of its use, is not sent.
void clockahead() {
    WaitRig w;
    KatNode a(w.net, kJ);
    grow(a, 2 * kBatch);
    const std::uint64_t p = w.serve(a);
    std::deque<std::vector<std::uint8_t>> held;  // the bodies not come yet; they come `gap` s apart
    bool turn = false;                           // the joiner's turn runs
    std::uint64_t asked = 0;                     // the body requests of that turn
    w.edit = [&](std::uint64_t, const std::vector<std::uint8_t>& req, std::vector<std::vector<std::uint8_t>>& out) {
        if (!turn || req[0] != pb::kOpFcGetCarrier) return;
        ++asked;
        for (std::vector<std::uint8_t>& f : out) held.push_back(std::move(f));
        out.clear();
    };
    const bool started = w.start(true, [](pb::PathbRelayOptions& o) { o.join_min_peers = 1; });
    w.links.connect(p);
    w.links.run();
    const std::uint64_t gap = w.node().config().abandon_timeout_s - 1, t0 = w.h.now;
    w.relay->set_drive([&] {
        if (w.links.step()) return true;
        if (held.empty()) return false;
        w.h.now += gap;
        w.links.inbox.emplace_back(p, std::move(held.front()));
        held.pop_front();
        return true;
    });
    turn = true;
    std::optional<pb::JoinStep> st;
    for (int i = 0; i < 4 && asked == 0; ++i) st = w.relay->join_step();  // to the end of the turn that asks bodies
    turn = false;
    check(started && st && st->report && st->report->end == pb::AttemptEnd::NotServed && st->report->clock_spent
                  && w.h.now - t0 == kBatch * gap,
          "clockahead: setup (the first body reply is heard to its end, and the server's clock is over by then: " +
                  std::to_string(w.h.now - t0) + " s)");
    check(asked == 1, "clockahead: no further request to a server whose clock is over (" + std::to_string(asked) +
                              " body requests)");
}

// ---------------------------------------------------------------------------
// waitnode: a node without a chain behind the relay compares its servers' chains before it takes one. F is a false chain
// of 2 k carriers, H the honest one of 3 k (k: one body batch).
// ---------------------------------------------------------------------------
std::unique_ptr<KatNode> chain_of(const JoinNet& net, std::uint64_t count, std::uint64_t nonce0) {
    auto n = std::make_unique<KatNode>(net, kJ);
    ChainShape s;
    s.nonce0 = nonce0;
    grow(*n, count, s);
    return n;
}
const char* kHostF = "10.0.4.1";
const char* kHostH = "10.0.4.2";
const char* kHostX = "10.0.4.3";
constexpr std::uint16_t kPort = 18;  // one port for every address here
std::string at_port(const char* host) { return std::string(host) + ":" + std::to_string(kPort); }
// The replies of a peer to the joiner's header requests go nowhere.
bool joiner_page(const std::vector<std::uint8_t>& req) {
    pb::GetHeaders q;
    return !req.empty() && req[0] == pb::kOpFcGetHeaders && pb::decode_fc_getheaders(req, 0, q).ok() && q.from == pb::Hash32{};
}

// The status block's line for a comparison, as the program builds it.
std::string status_line(const pb::PathbNode& n) {
    const pb::Joiner::WaitState w = n.comparison();
    return pb::status_comparison_line({w.stands, w.tries, w.level, w.servers, w.open, w.best_L, w.at_most_s, w.own_leads,
                                       w.own})
            .value_or("none");
}

// The owner lists F and H. H's link is up and its HELLO late: the first completed chain, F, waits in memory. Nothing of it
// is stored, named or signed, no job is given. Then H is compared and taken, and no work is lost.
void waitlisted() {
    WaitRig w;
    const std::unique_ptr<KatNode> F = chain_of(w.net, 2 * kBatch, 860000), H = chain_of(w.net, 3 * kBatch, 870000);
    const std::uint64_t f = w.serve(*F), hh = w.serve(*H);
    w.links.at = {{at_port(kHostF), f}, {at_port(kHostH), hh}};
    w.links.mute = {hh};
    const bool started = w.start(true, [](pb::PathbRelayOptions& o) {
        o.join_min_peers = 1;
        o.peers = {{kHostF, kPort}, {kHostH, kPort}};
    });
    const pb::LaneKv before = w.kv->data;
    w.second();
    check(started && w.relay->hello_ok(f) && !w.relay->hello_ok(hh) && w.links.dials.size() == 2,
          "waitlisted: setup (both listed addresses dialled, F past HELLO, H's HELLO late)");
    std::optional<pb::JoinStep> st = w.step();
    const bool kept = st && st->report && st->report->end == pb::AttemptEnd::Completed && st->report->server == f
                      && !st->switched && st->comparing;
    for (int i = 0; i < 3; ++i) {
        w.second();
        st = w.step();
    }
    const pb::PathbHello ours = w.node().our_hello(1, 0);
    check(kept && st && !st->switched && w.node().joined() == nullptr && w.node().tree().best().pos == 0
                  && w.kv->data == before && ours.tail.best_tip == w.net.pool_id && w.node().gate_held()
                  && w.status() == pb::TemplateStatus::RestsOnClaims,
          "waitlisted: the first completed chain is kept in memory: not stored, not named in HELLO, no job");
    check(w.said("it compares the chains of its servers before it takes one") && w.said("1 server(s) so far"),
          "waitlisted: the log says that the comparison begins");
    check(status_line(w.node()) == "  comparing: this node has not taken a chain of the pool yet and gives no job: it compares "
                                   "the chains of 1 server(s) first, 0 of them still to go; the greatest chain so far ends at "
                                   "position " + std::to_string(2 * kBatch) + "; an address of its lists is not tried yet",
          "waitlisted: the status says what it waits for: " + status_line(w.node()));
    w.links.say_hello(hh);
    w.links.run();
    const bool joins = w.node().joiner().servers().of(hh) != nullptr && w.node().joiner().servers().of(hh)->member;
    for (int i = 0; i < 6 && !(st && st->switched); ++i) st = w.step();
    check(joins && st && st->switched && st->sw.compared && st->sw.adopted && st->sw.lost == 0 && st->sw.servers == 2
                  && st->sw.uncompared == 0 && w.node().tree().best().id == H->store.best_tip() && w.kv->data != before,
          "waitlisted: an own dial past HELLO after the first completion is compared too, and its greater chain is taken");
    check(w.said("the comparison is over: 2 server(s), 0 of them without a verdict"), "waitlisted: the log says how it ended");
    check(status_line(w.node()) == "none", "waitlisted: no comparison, no status line");
    for (int i = 0; i < 40 && !w.node().caught_up(); ++i) w.second();
    check(w.node().caught_up() && w.kv->data.count(pb::store_keys::caught(0)) != 0
                  && w.node().tree().best().id == H->store.best_tip(),
          "waitlisted: the catch-up toward F's tip ends by F's own headers; the store is caught up on H");
}

// The pool moves on while the node compares: the best chain ends 3 k up, its server is at 4 k by then. After the hand-over
// the first round toward that tip is open. Where the chain taken is old by then, no job stands on it: the node catches up
// first. Where it is fresh, jobs at once and to the end: a frame in hand from the adoption on (parked, never run again) and
// the catch-up's page with its bodies to come hold none, no more than the round. Then the store gets its mark.
void wait_behind(bool old) {
    const std::string name = std::string("waitbehind, ") + (old ? "an old tip: " : "a fresh tip: ");
    WaitRig w;
    const std::unique_ptr<KatNode> F = chain_of(w.net, 2 * kBatch, 860000), H = chain_of(w.net, 3 * kBatch, 870000);
    const std::uint64_t hh = w.serve(*H), m = w.serve(*F);
    w.edit = [&w, m](std::uint64_t p, const std::vector<std::uint8_t>& req, std::vector<std::vector<std::uint8_t>>&) {
        if (p == m && joiner_page(req)) w.hold_back(m);  // this server answers no page of the joiner, and nothing after one
    };
    const bool started = w.start(true);
    w.h.mon_tip = h_pos(3 * kBatch) + 1 + (old ? pb::kRuledLaneParams.fresh_max - 1 : 0);
    w.links.connect_all();
    w.links.run();
    std::optional<pb::JoinStep> st;
    bool best = false;
    for (int i = 0; i < 4 && !best; ++i) {
        st = w.step();
        best = w.node().comparison().best_L == std::optional<std::uint64_t>(3 * kBatch);
    }
    ChainShape more;
    more.nonce0 = 870000;
    grow(*H, kBatch, more);
    w.follow(hh, *H);
    w.links.inbox.emplace_back(hh, *pb::encode_fc_carrier(0, *H->bodies.get(H->store.best_tip()), pb::kRuledLaneParams.r_max));
    w.links.run();
    for (int i = 0; i < 12 && !(st && st->switched); ++i) {
        w.h.now += w.node().config().abandon_timeout_s;
        st = w.relay->join_step();
    }
    const std::string mark = pb::store_keys::caught(0);
    const std::uint64_t at = w.node().tree().best().pos;
    const pb::TemplateStatus s0 = w.status();
    const bool behind = pb::catchup_template(w.node().tree().best().h, w.h.mon_tip, pb::kRuledLaneParams).parent
                        == pb::TemplateParent::MainChainAt;
    check(started && best && st && st->switched && st->sw.uncompared == 1 && at == 3 * kBatch && behind == old
                  && w.node().first_round_open(),
          name + "setup (a server silent to its limit; the best chain taken at its tip of before, the first round open)");
    check(s0 == (old ? pb::TemplateStatus::CatchingUp : pb::TemplateStatus::Ok) && !w.node().caught_up()
                  && w.kv->data.count(mark) == 0,
          name + (old ? "no job on the tip that is as old as the comparison" : "a job at once after the adoption") +
                  "; no mark in the adoption batch (status " + std::to_string(static_cast<int>(s0)) + ")");
    if (!old)
        w.relay->test_park(m, *pb::encode_fc_carrier(0, *F->bodies.get(F->store.best_tip()), pb::kRuledLaneParams.r_max));
    int reads = 0, shut = 0, coming = 0;  // until the mark, before each frame of the wire; `coming`: bodies still to come
    bool in_hand = true, page = false;    // a frame in hand at every read; a page of headers of the best chain's server came
    const auto deliver = [&] {
        w.relay->pump();
        do {
            const pb::PathbNode& n = w.node();
            if (!n.caught_up()) {
                ++reads;
                if (n.gate_held()) ++shut;
                if (page && !n.holds_tip(H->store.best_tip())) ++coming;
                in_hand = in_hand && !n.nothing_in_hand();
            }
            if (!w.links.inbox.empty()) {
                const auto& [p, f] = w.links.inbox.front();
                page = page || (p == hh && f.size() > 100 && f[0] == pb::kOpFcHeaders);
            }
        } while (w.links.step());
    };
    w.edit = nullptr;
    w.due(m);  // it answers after all: the joiner's pages, too late for their requests, then the catch-up's
    deliver();
    for (int i = 0; i < 60 && !w.node().caught_up(); ++i) {
        w.h.now += 1;
        w.relay->tick();
        deliver();
    }
    if (!old)
        check(coming >= 1 && in_hand && shut == 0,
              name + "a frame in hand and a page with its bodies to come hold no job after the adoption (reads " +
                      std::to_string(reads) + ", shut " + std::to_string(shut) + ", bodies to come at " +
                      std::to_string(coming) + ")");
    check(w.node().tree().best().id == H->store.best_tip() && w.node().caught_up() && w.kv->data.count(mark) != 0,
          name + "the node catches up to the tip its peers name now, then the store gets its mark (" +
                  std::to_string(w.node().tree().best().pos) + ")");
}
void waitbehind() {
    wait_behind(true);
    wait_behind(false);
}

// An empty store: A serves nothing from position 0, so its tip goes to the joiner, and it answers no page there. No job.
// B comes later with a chain that the catch-up places: a chain of the node's own, above the first position. From then on
// the comparison goes on beside the jobs, whether that chain's tip is old (Monero 4 heights past it) or fresh (2): while A
// shows nothing; with A's first page here and its turn open, one batch of headers a page; and while the bodies of A's
// chain come, whose checked headers count more. The store gets no mark. A share found then stands on the own chain. Only
// when the comparison has ended does A's chain replace that one, and the share is gone with it. Both chains began at
// position 0: a peer's receipt found there waits on, the own chain's first carrier waits again, and the log says so.
void wait_own(bool old) {
    const std::string name = std::string("waitown, ") + (old ? "an old tip: " : "a fresh tip: ");
    WaitRig w;
    w.h.headers_frame.reset();  // a frame of 16 headers at their greatest size: a page of one batch is not a short one
    const std::unique_ptr<KatNode> F = chain_of(w.net, 2 * kBatch, 860000), H = chain_of(w.net, 3 * kBatch, 870000);
    const std::uint64_t a = w.serve(*H), b = w.serve(*F);
    bool silent = true;
    int pages = 0;           // A's header pages asked since it answers
    bool page_due = false;   // its second page is on its way
    bool body_due = false, bodies = false;  // its first bodies are; they were asked
    w.edit = [&, a](std::uint64_t p, const std::vector<std::uint8_t>& req, std::vector<std::vector<std::uint8_t>>& out) {
        if (p == a && req[0] == pb::kOpFcGetCarrier && !silent && !bodies) body_due = bodies = true;
        if (p != a || req[0] != pb::kOpFcGetHeaders) return;
        if (joiner_page(req)) {
            if (silent) {
                w.hold_back(a);
                return;
            }
            for (std::vector<std::uint8_t>& f : out) {  // the newest batch of the page
                pb::HeadersReply r;
                if (!pb::decode_fc_headers(f, 0, 1u << 22, pb::kRuledLaneParams, r).ok() || r.headers.size() <= kBatch) continue;
                const std::size_t cut = r.headers.size() - kBatch;
                r.headers.erase(r.headers.begin(), r.headers.begin() + static_cast<std::ptrdiff_t>(cut));
                r.first_pos += cut;
                f = *pb::encode_fc_headers(r, 1u << 22);
            }
            page_due = ++pages == 2;
        } else {
            out = {*pb::encode_fc_headers(pb::HeadersReply{0, 0, {}}, 1u << 22)};  // nothing after position 0
        }
    };
    const bool started = w.start(false, [](pb::PathbRelayOptions& o) { o.join_min_peers = 1; });
    w.h.mon_tip = h_pos(3 * kBatch) + 1 - (old ? 0 : pb::kRuledLaneParams.fresh_max);
    w.links.connect(a);
    w.links.run();
    std::optional<pb::JoinStep> st = w.step();
    const bool begins = st && st->comparing;
    check(begins && w.node().at_first_position() && w.node().gate_held() && w.status() == pb::TemplateStatus::WaitingForChain,
          name + "without a chain the node gives no job while it compares (status " +
                  std::to_string(static_cast<int>(w.status())) + ")");
    w.links.connect(b);
    w.links.run();
    for (int i = 0; i < 8 && w.node().tree().best().pos == 0; ++i) w.second();
    std::uint64_t shut_s = 0;
    for (; shut_s < 30 && w.node().gate_held(); ++shut_s) w.second();
    const bool behind = pb::catchup_template(w.node().tree().best().h, w.h.mon_tip, pb::kRuledLaneParams).parent
                        == pb::TemplateParent::MainChainAt;
    check(started && w.node().tree().best().id == F->store.best_tip() && w.node().comparing() && behind == old,
          name + "setup (the comparison waits for A; B's chain is the node's own by the catch-up)");
    check(!w.node().gate_held() && shut_s <= w.node().config().abandon_timeout_s && w.status() == pb::TemplateStatus::Ok
                  && !w.node().caught_up() && w.kv->data.count(pb::store_keys::caught(0)) == 0
                  && status_line(w.node()).find("no server showed more so far") != std::string::npos,
          name + "jobs on the chain it verified itself while A shows nothing, and no mark in the store (status " +
                  std::to_string(static_cast<int>(w.status())) + ", after " + std::to_string(shut_s) + " s)");
    silent = false;
    w.let_come(a);  // the page of before, too late for its request
    bool leads = false, more = false, placed = false, own_tip = true, waits = false;
    const pb::ReceiptBodyV3 zero = body_on(*F, F->tree.genesis().id, h_pos(1), 3, 990100);
    pb::Hash32 share{};
    std::string line;
    NjViiReads in_turn, at_bodies;  // while A's second page is on its way; from its first body request to that turn's end
    w.relay->set_drive([&] {
        pb::PathbNode& n = w.node();
        if (std::exchange(page_due, false)) {
            leads = n.joiner().own_leads();
            in_turn.read(w.h, w.r);
        }
        if (bodies) {
            at_bodies.read(w.h, w.r);
            if (std::exchange(body_due, false)) {
                more = n.comparing() && n.comparison().bodies == 1 && !n.joiner().own_leads();
                line = status_line(n);
                placed = w.h.mine(w.r, 1, 990001, false).action == pb::NodeAction::Placed;
                share = n.tree().best().id;
                std::vector<pb::NodeEventResult> got;  // under the node lock: this thread is the join worker's, which let it go
                w.relay->test_hold_node([&] {
                    got = n.on_receipts(b, *pb::encode_fb_receipts(0, std::vector<pb::ReceiptBodyV3>{zero}, pb::kRuledLaneParams));
                });
                waits = got.size() == 1 && got[0].action == pb::NodeAction::Pending;
            }
            own_tip = own_tip && n.comparing() && n.tree().best().id == share;
        }
        return w.links.step();
    });
    for (int i = 0; i < 6 && !(st && st->switched); ++i) st = w.step();
    w.relay->set_drive([&w] { return w.links.step(); });
    std::printf("  waitown, %s tip: shut %llu s; in A's turn %s; while its bodies come %s; the share placed %d; lost %llu\n",
                old ? "an old" : "a fresh", (unsigned long long)shut_s, in_turn.str().c_str(), at_bodies.str().c_str(),
                placed ? 1 : 0, (unsigned long long)(st ? st->sw.lost : 0));
    check(leads && in_turn.all_open(1),
          name + "jobs go on while A's turn is open, its first page here (" + in_turn.str() + ")");
    check(more && at_bodies.all_open(1) && line.find("a server showed more") != std::string::npos,
          name + "jobs go on once A's headers count more, while its bodies come (" + at_bodies.str() + ")");
    check(placed && own_tip, name + "a share found then stands on the own chain as long as the comparison goes on");
    check(st && st->switched && st->sw.compared && st->sw.replaced && st->sw.lost >= 1
                  && w.node().tree().best().id == H->store.best_tip() && w.node().tree().find(share) == nullptr,
          name + "at the end the greater chain replaces that one, and the share is gone with it");
    check(waits && st && st->still_wait == 1 && st->put_back == 1 && w.node().pending().holds(pb::receipt_id(zero))
                  && w.node().pending().holds(at_pos(*F, 1)) && w.node().pending().size() == 2
                  && w.said("1 receipt(s) that waited here wait on, 1 that the old chain had placed wait again"),
          name + "what was found on position 0 counts on both chains: the receipt waits on, the first carrier waits again, the "
                 "log says so");
    check(st && st->sw.weighed.by == pb::WeighedBy::Start && st->sw.weighed.theirs == H->tree.best().cum_work
                  && w.node().switch_counts().weighed == pb::WeighedBy::Start
                  && w.said("two chains weighed by all their work (weighed=start): this node's " +
                            std::to_string(st->sw.weighed.ours.lo) + ", the peer's " + std::to_string(st->sw.weighed.theirs.lo) +
                            ": the peer's is taken"),
          name + "both chains count from their first share: all their work decides, and the log says so");
}
void waitown() {
    wait_own(true);
    wait_own(false);
}

// A launch order on an empty store: the best chain is kept while a silent server holds the comparison, then every server
// leaves. The order does not count: no first carrier of a second pool. The limits pass, and the kept chain is taken, in a
// step without an attempt; a frame the relay holds at that moment is judged later, and the store gets its mark then.
void waitlaunch() {
    WaitRig w;
    const std::unique_ptr<KatNode> F = chain_of(w.net, 2 * kBatch, 860000), H = chain_of(w.net, 3 * kBatch, 870000);
    const std::uint64_t a = w.serve(*H), m = w.serve(*F);
    w.edit = [m](std::uint64_t p, const std::vector<std::uint8_t>& req, std::vector<std::vector<std::uint8_t>>& out) {
        if (req[0] != pb::kOpFcGetHeaders) return;
        if (!joiner_page(req))
            out = {*pb::encode_fc_headers(pb::HeadersReply{0, 0, {}}, 1u << 22)};  // nothing after position 0
        else if (p == m)
            out.clear();
    };
    const bool started = w.start(false, {}, true);
    const bool counts = w.status() == pb::TemplateStatus::Ok;
    const pb::LaneKv before = w.kv->data;
    w.links.connect_all();
    w.links.run();
    std::optional<pb::JoinStep> st;
    bool best = false;
    for (int i = 0; i < 4 && !best; ++i) {
        st = w.step();
        best = w.node().comparison().best_L.has_value();
    }
    // the silent server used one reply's time and one pause; its need: the smallest span's headers, as nothing is known of it
    const pb::JoinInputs in = [&] {
        pb::JoinInputs x;
        x.journal_depth = w.node().config().journal_depth;
        x.buffers = w.node().config().buffers;
        x.headers_frame_bytes = w.node().frame_bytes_headers();
        return x;
    }();
    const std::uint64_t left = (pb::join_first_requests(in) - 2) * w.node().config().abandon_timeout_s;
    check(status_line(w.node()).find("the chains of 2 server(s) first, 1 of them still to go") != std::string::npos
                  && status_line(w.node()).find("; " + std::to_string(left) + " s more at most") != std::string::npos,
          "waitlaunch: the status gives the time left on the silent server's clock: " + status_line(w.node()));
    w.links.disconnect(a);
    w.links.disconnect(m);
    w.links.run();
    const pb::PathbTemplate t = w.node().make_template(w.h.now);
    check(started && counts && best && !w.node().has_pathb_peer(),
          "waitlaunch: setup (the order counts before any peer; then a chain is kept and every server is gone)");
    check(t.status == pb::TemplateStatus::WaitingForChain && t.launch == pb::LaunchReason::PeerTip
                  && w.node().joiner().servers().members() == 2 && w.kv->data == before,
          "waitlaunch: a kept chain stops the launch order with no peer left (status " +
                  std::to_string(static_cast<int>(t.status)) + "); nothing stored: a restart starts empty again");
    const pb::LoadResult l = pb::pathb_load(*w.kv, w.net.pool_id, w.net.rules_g, load_inputs(w.net, kJ));
    check(l.fault == pb::StoreFault::None && l.state && l.state->tree.best().pos == 0,
          "waitlaunch: the store of that moment loads as an empty one");
    // a copy of H's tip in the relay's hands until past the limit, Monero Fresh + 1 heights past that tip
    w.h.mon_tip = h_pos(3 * kBatch) + pb::kRuledLaneParams.fresh_max;
    w.relay->test_park(77, *pb::encode_fc_carrier(0, *H->bodies.get(H->store.best_tip()), pb::kRuledLaneParams.r_max));
    for (int i = 0; i < 80 && !(st && st->switched); ++i) {
        w.second();
        st = w.step();
    }
    const std::uint64_t judged_s = w.h.now + 8;
    check(st && st->switched && !st->report && st->sw.uncompared == 1 && w.relay->parked_size() == 1
                  && w.node().tree().best().id == H->store.best_tip(),
          "waitlaunch: the server that left holds the node to its limit, then the kept chain is taken");
    const bool marked = w.node().caught_up() || w.kv->data.count(pb::store_keys::caught(0)) != 0;
    w.relay->test_repark(judged_s * 1000);
    for (int i = 0; i < 80 && !w.node().caught_up(); ++i) w.second();
    check(!marked && w.node().caught_up() && w.h.now >= judged_s && w.h.now <= judged_s + 2
                  && w.kv->data.count(pb::store_keys::caught(0)) != 0,
          "waitlaunch: the store gets its mark when that frame is judged");
}

// The bootstrap list: its address is dialled when a comparison begins, also where the book has no place to dial it. It
// answers nobody: the server linked then is compared.
void waitboot() {
    WaitRig w;
    const std::unique_ptr<KatNode> H = chain_of(w.net, 3 * kBatch, 870000);
    const std::uint64_t hh = w.serve(*H);
    const bool started = w.start(true, [](pb::PathbRelayOptions& o) {
        o.join_min_peers = 1;
        o.discovery = true;
        o.max_outbound = 0;  // the book dials nobody
        o.seeds = {{kHostX, kPort}};
    });
    w.links.connect(hh);
    w.links.run();
    for (int i = 0; i < 3; ++i) w.second();
    const bool none = w.links.dials.empty();
    std::optional<pb::JoinStep> st = w.step();
    const bool waits = st && st->comparing && !st->report && w.node().joiner().servers().members() == 0;
    w.second();
    for (int i = 0; i < 3 && !(st && st->switched); ++i) st = w.step();
    check(started && none && waits, "waitboot: setup (the bootstrap address is not dialled before the comparison)");
    check(w.links.dials == std::vector<std::string>{at_port(kHostX)} && st && st->switched && st->sw.servers == 1
                  && w.node().tree().best().id == H->store.best_tip(),
          "waitboot: it is dialled once the comparison begins; nobody answers: the server linked then is compared");
}

// The set by address. The owner lists F, H and X; X answers nobody. H linked in by itself, with the port of its address in
// its HELLO: it is the listed server. A learned link is not in the set. The count of two is asked before the first chain
// completed only.
void waitset() {
    WaitRig w;
    const std::unique_ptr<KatNode> F = chain_of(w.net, 2 * kBatch, 860000), H = chain_of(w.net, 3 * kBatch, 870000);
    const std::uint64_t f = w.serve(*F), hh = w.serve(*H), learned = w.serve(*F);
    w.links.at = {{at_port(kHostF), f}};
    w.links.from = {{hh, kHostH}, {learned, "10.0.4.9"}};
    w.links.port = {{hh, kPort}, {learned, kPort}};
    const bool started = w.start(true, [](pb::PathbRelayOptions& o) {
        o.peers = {{kHostF, kPort}, {kHostH, kPort}, {kHostX, kPort}};
    });
    w.second();  // F dialled; the dials to H's and X's addresses fail
    w.links.connect(hh);
    w.links.connect(learned);
    w.links.run();
    std::optional<pb::JoinStep> st = w.step();
    const auto member = [&](std::uint64_t p) {
        const pb::JoinServers::Server* s = w.node().joiner().servers().of(p);
        return s != nullptr && s->member;
    };
    check(started && member(f) && member(hh) && !member(learned) && w.node().joiner().servers().closed(),
          "waitset: the listed servers, whoever dialled; not a learned one; the address nobody answers at was tried once");
    check(w.said("2 server(s), 1 of them known only by an incoming link"),
          "waitset: the line at the start counts the servers known only by an incoming link");
    // F completed. It and the learned one leave: one peer is left, below the count of two
    const bool first = st && st->report && st->report->end == pb::AttemptEnd::Completed && st->report->server == f;
    w.links.disconnect(f);
    w.links.disconnect(learned);
    w.links.run();
    for (int i = 0; i < 4 && !(st && st->switched); ++i) st = w.step();
    check(first && w.relay->ready_peers().size() == 1 && st && st->switched && w.node().tree().best().id == H->store.best_tip(),
          "waitset: with one peer left after the first completion the pair named before is still attempted");
}

// A list entry that is a name. Its node links in by itself, under its host's number: before this node dials the name (the
// second link is dropped), or after the dialled link ended (the name is not dialled again while the node is linked). Either
// way the link that is left is the listed server's: its chain is compared, not that of the other listed one alone.
void waitname() {
    const char* const name = "pool.name";
    for (const bool before : {true, false}) {
        WaitRig w;
        const std::unique_ptr<KatNode> F = chain_of(w.net, 2 * kBatch, 860000), H = chain_of(w.net, 3 * kBatch, 870000);
        const std::uint64_t f = w.serve(*F), in = w.serve(*H);
        w.links.servers.push_back(w.links.servers[in - 1]);  // a second link to H's node
        const std::uint64_t out = w.links.servers.size();
        w.links.at = {{at_port(kHostF), f}, {at_port(name), out}};
        w.links.from = {{in, kHostH}};
        w.links.port = {{in, kPort}, {out, kPort}};
        const bool started = w.start(true, [name](pb::PathbRelayOptions& o) {
            o.join_min_peers = 1;
            o.discovery = true;
            o.max_outbound = 0;  // the book dials nobody
            o.peers = {{kHostF, kPort}, {name, kPort}};
        });
        if (before) {
            w.links.connect(in);
            w.links.run();
        }
        w.second();
        const bool dialled = w.links.dials.size() == 2;
        if (!before) {
            w.links.disconnect(out);
            w.links.run();
            w.links.connect(in);
            w.links.run();
            for (int i = 0; i < 3; ++i) w.second();
        }
        check(started && dialled && w.links.dials.size() == 2 && w.relay->hello_ok(f) && w.relay->hello_ok(in)
                      && w.links.up.count(out) == 0,
              "waitname: setup (the name dialled once; H's node linked under its host's number alone)");
        std::optional<pb::JoinStep> st;
        for (int i = 0; i < 6 && !(st && st->switched); ++i) st = w.step();
        check(st && st->switched && st->sw.servers == 2 && st->sw.uncompared == 0
                      && w.node().tree().best().id == H->store.best_tip(),
              std::string("waitname: a listed name's node that linked in by itself ") + (before ? "before" : "after") +
                      " the dial is the listed server: its chain is compared and taken");
    }
}

// No listed address answers: the servers linked when the last one was tried are compared, and no later one. The same
// headers over two links are hashed once.
void waitfallback() {
    WaitRig w;
    const std::unique_ptr<KatNode> F = chain_of(w.net, 2 * kBatch, 860000), H = chain_of(w.net, 3 * kBatch, 870000);
    const std::uint64_t h1 = w.serve(*H), h2 = w.serve(*H), late = w.serve(*F);
    const bool started = w.start(true, [](pb::PathbRelayOptions& o) { o.peers = {{kHostX, kPort}}; });
    w.links.connect(h1);
    w.links.connect(h2);
    w.links.run();
    const std::uint64_t rx0 = w.h.rx_calls;
    std::optional<pb::JoinStep> st = w.step();
    const bool waits = st && st->comparing && !st->report && w.node().joiner().servers().members() == 0;
    w.links.connect(late);
    w.links.run();
    const std::size_t linked = w.relay->ready_peers().size();
    w.links.disconnect(late);
    w.links.run();
    w.second();  // the listed address is dialled, in vain
    std::uint64_t after = 0;
    w.edit = [&](std::uint64_t, const std::vector<std::uint8_t>& req, std::vector<std::vector<std::uint8_t>>&) {
        if (after == 0 && joiner_page(req)) {
            after = w.serve(*F);
            w.links.connect(after);
        }
    };
    std::uint64_t rx = 0;  // the comparison's hashes: after it the catch-up toward F's tip hashes F's headers
    for (int i = 0; i < 4 && !(st && st->switched); ++i) {
        st = w.relay->join_step();
        rx = w.h.rx_calls - rx0;
        w.links.run();
    }
    check(started && waits && linked == 3 && w.links.dials.size() == 1,
          "waitfallback: setup (two servers linked; while the listed address is not tried nobody is asked)");
    check(after != 0 && st && st->switched && st->sw.servers == 2 && w.node().tree().best().id == H->store.best_tip(),
          "waitfallback: no listed address answers: the servers linked then are compared, a later link is not waited for");
    // each blob once: H's carriers, and the receipts they carry
    std::set<pb::Hash32> blobs;
    for (std::uint64_t x = 1; x <= H->store.tip_pos(); ++x) {
        const pb::CarrierBodyV3* c = H->bodies.get(at_pos(*H, x));
        blobs.insert(pb::receipt_id(c->own));
        for (const pb::ReceiptBodyV3& rc : c->carried) blobs.insert(pb::receipt_id(rc));
    }
    check(rx <= blobs.size(), "waitfallback: the same headers over two links are hashed once (" + std::to_string(rx) + " of " +
                                      std::to_string(blobs.size()) + ")");
}

// bucketopen: two listed servers of one pool whose chain rests on claims. E's bucket reply goes on without an end, each frame
// inside the abandon timeout; S passes HELLO while that request is open. The request ends E's turn where E's clock ends; then
// S has its turn, slow at its buckets but inside its clock, its chain is taken, and the node gives jobs.
void bucketopen() {
    const auto t0 = std::chrono::steady_clock::now();
    WaitRig w;
    w.h.headers_frame.reset();
    const std::uint64_t L = 4704;
    KatNode a(w.net, kJ);
    grow(a, L);
    w.h.mon_tip = h_pos(L) + 1;
    const std::uint64_t e = w.serve(a), s = w.serve(a);
    w.links.at = {{at_port(kHostF), e}, {at_port(kHostH), s}};
    w.links.mute = {s};
    const auto clock_of = [&w](std::uint64_t p) {
        const pb::JoinServers::Server* v = w.node().joiner().servers().of(p);
        return v != nullptr ? v->clock : pb::ServerClock{};
    };
    std::uint64_t T = 0;
    std::vector<std::uint8_t> frame;  // E's: a bucket frame with no bin in it
    std::uint64_t sent = 0, left = 0, fed = 0, late = 0;
    bool wait = false;  // S's bucket reply is on its way
    w.edit = [&](std::uint64_t p, const std::vector<std::uint8_t>& req, std::vector<std::vector<std::uint8_t>>& out) {
        pb::GetBuckets q;
        if (req[0] != pb::kOpFcGetBuckets || pb::decode_getbuckets(req, 0, q) != pb::BucketsWireError::None) return;
        if (p == s) {
            wait = true;
            ++late;
            return;
        }
        out.clear();
        if (!frame.empty()) return;
        frame = pb::encode_buckets_not_served(0, q.at);
        const pb::ServerClock c = clock_of(e);
        sent = w.h.now * 1000;
        left = c.limit_ms(T) - c.spent_ms;
    };
    const bool started = w.start(true, [](pb::PathbRelayOptions& o) {
        o.join_min_peers = 1;
        o.peers = {{kHostF, kPort}, {kHostH, kPort}};
    });
    T = w.node().config().abandon_timeout_s;
    w.second();
    const bool ready = w.relay->hello_ok(e) && !w.relay->hello_ok(s);
    w.relay->set_drive([&] {
        if (std::exchange(wait, false)) w.h.now += T - 1;
        if (w.links.step()) return true;
        if (frame.empty() || fed * (T - 1) * 1000 >= 2 * left) return false;  // twice its time: it ends if nobody ends it
        w.h.now += T - 1;
        w.links.inbox.emplace_back(e, frame);
        if (++fed == 3) w.links.say_hello(s);
        return true;
    });
    std::optional<pb::JoinStep> st = w.step();
    const std::uint64_t took = w.h.now * 1000 - sent;
    const pb::ServerClock c = clock_of(e);
    const bool ends = st && st->report && st->report->server == e && st->report->end == pb::AttemptEnd::NotServed;
    check(started && ready && ends && fed > 3 && w.relay->hello_ok(s) && w.node().comparing() && w.node().gate_held(),
          "bucketopen: setup (E's bucket reply goes on; S past HELLO meanwhile; no job)" +
                  (st && st->report ? ": " + rep_desc(*st->report) : std::string()));
    check(took >= left && took < left + (T - 1) * 1000 && c.spent_ms == c.limit_ms(T) + T * 1000,
          "bucketopen: the open request ends where its server's clock ends, " + std::to_string(left) + " ms after its send (" +
                  std::to_string(took) + " ms; on the clock " + std::to_string(c.spent_ms) + " of " +
                  std::to_string(c.limit_ms(T)) + ", the pause included)");
    const std::uint64_t drops = w.relay->stats().drops.load();
    for (int i = 0; i < 6 && !(st && st->switched); ++i) st = w.step();
    check(st && st->switched && st->sw.compared && st->sw.adopted && st->sw.servers == 2 && st->sw.uncompared == 1 && late >= 1
                  && w.node().tree().best().id == a.store.best_tip(),
          "bucketopen: the next server has its turn; each of its bucket replies comes " + std::to_string(T - 1) +
                  " s late and is not cut (" + std::to_string(late) + "); its chain is taken" +
                  (st && st->report ? ": " + rep_desc(*st->report) : std::string()));
    check(w.relay->stats().drops.load() > drops && w.relay->stats().strikes.load() == 0 && w.relay->stats().bans.load() == 0,
          "bucketopen: E's frames after its turn are dropped, no strike");
    w.relay->set_drive([&w] { return w.links.step(); });
    for (int i = 0; i < 40 && !w.node().caught_up(); ++i) w.second();
    const pb::TemplateStatus s1 = w.status();
    check(w.node().caught_up() && !w.node().gate_held() && s1 != pb::TemplateStatus::CatchingUp
                  && s1 != pb::TemplateStatus::RestsOnClaims && s1 != pb::TemplateStatus::WaitingForChain
                  && s1 != pb::TemplateStatus::NoPathbPeer,
          "bucketopen: the node gives jobs (status " + std::to_string(static_cast<int>(s1)) + ")");
    std::printf("  bucketopen: %.1f s\n", secs_since(t0));
}

// ---------------------------------------------------------------------------
// The bins below a joined node's first leaf. The node holds the leaves there by their peaks alone, and the bins whole from
// its join: every window that reads so far back needs them. With a network difficulty far above the pool's work a pay
// window goes back to the pool's first bin, so here each window reads them.
constexpr std::uint64_t kDeepDiff = 1000000000000ull;
void joinedlagold() { lag("joinedlagold", kDeepDiff, true); }

std::vector<std::uint8_t> frame_of(const KatNode& a, const pb::Hash32& id) {
    return *pb::encode_fc_carrier(0, *a.bodies.get(id), pb::kRuledLaneParams.r_max);
}

// The bucket requests a node sent: those that name a bin below its first leaf, the bins they name, and the others.
struct OldAsks {
    std::uint64_t requests = 0;
    std::uint64_t others = 0;
    std::set<std::uint64_t> bins;
    void add(const std::vector<std::uint8_t>& req, std::uint64_t first_leaf) {
        pb::GetBuckets q;
        if (req.empty() || req[0] != pb::kOpFcGetBuckets || pb::decode_getbuckets(req, 0, q) != pb::BucketsWireError::None)
            return;
        if (q.bin_lo >= kLaneB0 + first_leaf) {
            ++others;
            return;
        }
        ++requests;
        for (std::uint64_t b = q.bin_lo; b <= q.bin_hi && b < kLaneB0 + first_leaf; ++b) bins.insert(b);
    }
    std::string text() const {
        return std::to_string(requests) + " request(s) for " + std::to_string(bins.size()) + " old bin(s), " +
               std::to_string(others) + " other(s)";
    }
};

// How many of the bins below its first leaf a node holds whole.
std::uint64_t old_bins_held(const pb::PathbNode& n) {
    const pb::LaneView v = n.store().view_at(n.store().best_tip());
    std::uint64_t held = 0;
    for (std::uint64_t i = 0; i < n.store().first_leaf(); ++i) held += v.bucket(kLaneB0 + i) != nullptr ? 1 : 0;
    return held;
}

// What a store serves of the pool's bins 0 .. hi at the carrier `at`.
std::vector<std::vector<std::uint8_t>> bins_served(const pb::BinStore& st, const pb::Hash32& at, std::uint64_t hi) {
    return pb::serve_buckets(st, pb::GetBuckets{0, at, kLaneB0, kLaneB0 + hi}, pb::RatchetStateBytes{}, std::uint64_t{1} << 20,
                             std::uint64_t{1} << 40);
}

// What a template says.
std::string template_says(const pb::PathbTemplate& t) {
    std::string s = "template status " + std::to_string(static_cast<int>(t.status)) + ", window " +
                    std::to_string(static_cast<int>(t.window.defer));
    if (t.window.defer == pb::WindowDefer::MissingBucket)
        s += ", the pool's bin " + std::to_string(t.window.missing_bin - kLaneB0) + " missing" +
             (t.fetch == pb::Hash32{} ? ", no carrier named to ask for it at" : ", a carrier named");
    return s;
}

// oldbins: a joined node in its session. Its chain moves twice to a branch that is one share heavier, the fork above what
// it joined at, so the old bins are the same on both branches and it holds them all. It should ask nobody for them, offer
// the joiner nothing, and have work all the while.
void oldbins() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900, kDeepDiff);
    const std::uint64_t L = 4704;
    ChainShape sb, sc;
    sb.nonce0 = 7400000;
    sc.nonce0 = 7410000;
    KatNode a(net, kJ);
    grow(a, L);
    Harness h(net);
    Joined jd = join_at(h, net, a, kJ);
    check(jd.ok, "oldbins: joined at L");
    if (!jd.ok) return;
    const std::size_t j = jd.jn.j, s = jd.s;
    grow(a, 5);
    KatNode b(a);
    grow(a, 1);
    const pb::Hash32 b1 = grow(b, 1, sb).back();
    KatNode c(b);
    const pb::Hash32 b2 = grow(b, 1, sb).back();
    const std::vector<pb::Hash32> cs = grow(c, 2, sc);
    follow(h, j, s, a);
    follow(h, s, j, a);
    (void)h.hello(j, s);  // the server names the tip it has now, as on a link made now
    h.mon_tip = h_pos(L + 8) + 1;
    const std::uint64_t fl = h[j].store().first_leaf();
    const std::uint64_t held = old_bins_held(h[j]);
    const pb::PathbTemplate t = h[j].make_template(h.now);
    check(h[j].tree().best().id == a.store.best_tip() && h[s].tree().best().id == a.store.best_tip() && fl > 0 && held > 0
                  && t.status == pb::TemplateStatus::Ok && t.window.oldest_read < kLaneB0 + fl
                  && h[j].joiner().queue().size() == 0,
          "oldbins: setup (six shares past the join; the window reads below the first leaf " + std::to_string(fl) + "; " +
                  std::to_string(held) + " old bins held; " + template_says(t) + ")");

    KatTransport& tr = *jd.jn.tr;
    std::uint64_t looks = 0, idle = 0, opened = 0, attempts = 0;
    std::string ends;
    const auto look = [&] {
        ++looks;
        if (h[j].make_template(h.now).status != pb::TemplateStatus::Ok) ++idle;
    };
    tr.on_request = look;  // while a request is out as well
    const auto go = [&](const KatNode& n, const std::vector<pb::Hash32>& ids) {
        OldAsks asks;
        const std::size_t from = tr.log.size();
        const std::uint64_t clock = h.now;
        bool switched = false;
        for (const pb::Hash32& id : ids) {
            (void)h[s].on_carrier(j, frame_of(n, id));
            switched = h[j].on_carrier(s, frame_of(n, id)).action == pb::NodeAction::Switched || switched;
            look();
        }
        for (int k = 0; k < 3; ++k) {  // the claims asked again, an attempt that opened, and once more
            const pb::JoinStep st = h[j].run_join();
            opened += st.reask_joiner ? 1 : 0;
            if (st.report) {
                ++attempts;
                ends += std::string(" ") + end_name(st.report->end);
            }
            look();
        }
        h.q.clear();
        for (std::size_t i = from; i < tr.log.size(); ++i) asks.add(tr.log[i].request, fl);
        check(switched && h[j].tree().best().id == ids.back() && h[s].tree().best().id == ids.back(),
              "oldbins: setup (the chain moved to a branch heavier by one share)");
        std::printf("  oldbins: a switch by one share: %s, %zu requests in all, %llu s\n", asks.text().c_str(),
                    tr.log.size() - from, (unsigned long long)(h.now - clock));
        return asks;
    };
    const OldAsks first = go(b, {b1, b2});
    const OldAsks second = go(c, cs);
    std::printf("  oldbins: joiner path opened %llu time(s), %llu attempt(s):%s; no template at %llu of %llu looks\n",
                (unsigned long long)opened, (unsigned long long)attempts, ends.c_str(), (unsigned long long)idle,
                (unsigned long long)looks);
    check(first.requests == 0, "oldbins: a switch asks nobody for a bin the node holds: " + first.text());
    check(second.requests == 0, "oldbins: nor does the next switch: " + second.text());
    check(opened == 0 && attempts == 0 && h[j].joiner().queue().size() == 0,
          "oldbins: the joiner path stays shut (opened " + std::to_string(opened) + ", attempts " +
                  std::to_string(attempts) + ends + ")");
    check(idle == 0,
          "oldbins: work all the while (none at " + std::to_string(idle) + " of " + std::to_string(looks) + " looks)");
    std::printf("  oldbins: %.1f s\n", secs_since(t0));
}

// A joined node started again from a copy of the store `from`, behind the relay in manual mode; its peers are the harness
// nodes `servers`. Where the relay waits and no frame is there, a second passes, as it does for a running node.
struct StartedJoined {
    Harness* h = nullptr;
    MultiServerLinks links;
    std::vector<std::pair<std::uint64_t, std::vector<std::uint8_t>>> bucket_asks;  // the bucket requests sent: peer, frame
    std::uint64_t slow_s = 0;  // peer 1 answers a bucket request so many seconds late
    std::optional<pb::Hash32> only_at;  // a peer serves buckets at this carrier only
    std::vector<std::string> lines;     // of the relay's log
    std::vector<std::string> said(const std::string& start) const {
        std::vector<std::string> v;
        for (const std::string& l : lines)
            if (l.compare(0, start.size(), start) == 0) v.push_back(l);
        return v;
    }
    std::deque<std::pair<std::uint64_t, std::vector<std::uint8_t>>> late;  // its replies on the way: when they come
    std::unique_ptr<pb::PathbRelayNode> relay;
    std::size_t node = 0;
    bool work = false;  // a template at the last look
    bool templates = true;  // a look makes a template
    std::uint64_t looks = 0, idle = 0;  // the looks at the template, one a tick; those without one
    std::uint64_t opened = 0, attempts = 0;
    std::string ends;
    StartedJoined() = default;
    StartedJoined(const StartedJoined&) = delete;
    StartedJoined& operator=(const StartedJoined&) = delete;
    ~StartedJoined() {
        if (relay) relay->stop();
    }
    pb::PathbNode& n() const { return *h->nodes[node]; }
    // One second: the relay's tick, its join worker's step, and whether there is work.
    void second() {
        h->now += 1;
        for (; !late.empty() && late.front().first <= h->now; late.pop_front())
            links.inbox.emplace_back(1, std::move(late.front().second));
        relay->tick();
        links.run();
        if (const std::optional<pb::JoinStep> st = relay->join_step()) {
            opened += st->reask_joiner ? 1 : 0;
            if (st->report) {
                ++attempts;
                ends += std::string(" ") + end_name(st->report->end);
            }
        }
        links.run();
        if (!templates) return;
        work = n().make_template(h->now).status == pb::TemplateStatus::Ok;
        ++looks;
        idle += work ? 0 : 1;
    }
    // Seconds pass until `done`, or `secs` of them have passed.
    bool until(const std::function<bool()>& done, std::uint64_t secs) {
        for (const std::uint64_t end = h->now + secs; h->now < end && !done();) second();
        return done();
    }
    void give(const std::vector<std::uint8_t>& frame) {
        relay->receive(1, frame);
        links.run();
    }
    OldAsks asks(std::uint64_t peer = 0) const {  // of one peer (0: of all)
        OldAsks o;
        for (const auto& [p, q] : bucket_asks)
            if (peer == 0 || p == peer) o.add(q, h->nodes[node]->store().first_leaf());
        return o;
    }
    bool clean() const { return relay->stats().strikes.load() == 0 && relay->stats().bans.load() == 0; }
    std::string text() const {
        return asks().text() + "; the joiner path opened " + std::to_string(opened) + " time(s), " +
               std::to_string(attempts) + " attempt(s)" + ends + "; no template at " + std::to_string(idle) + " of " +
               std::to_string(looks) + " looks; " + std::to_string(old_bins_held(n())) + " old bins held; " +
               template_says(n().make_template(h->now));
    }
};
std::unique_ptr<StartedJoined> started_joined(Harness& h, const JoinNet& net, const MemoryKv& from,
                                              std::vector<std::size_t> servers) {
    h.kvs.push_back(std::make_unique<MemoryKv>(from));
    MemoryKv& kv = *h.kvs.back();
    pb::LoadResult rl = pb::pathb_load(kv, net.pool_id, net.rules_g, load_inputs(net, kJ));
    if (!rl.state) return nullptr;
    auto o = std::make_unique<StartedJoined>();
    o->h = &h;
    o->links.h = &h;
    o->links.servers = std::move(servers);
    pb::PathbRelayOptions opt;
    opt.threads = false;
    opt.keepalive_ms = 0;
    opt.join_min_peers = 1;  // one peer is enough for an attempt
    pb::RelayClock clock;
    clock.mono_ms = [&h] { return h.now * 1000; };
    clock.wall_s = [&h] { return h.now; };
    o->relay = std::make_unique<pb::PathbRelayNode>(opt, o->links, clock,
                                                    [p = o.get()](const std::string& l) { p->lines.push_back(l); });
    o->links.relay = o->relay.get();
    o->node = h.nodes.size();
    o->links.self = o->node;
    h.nodes.push_back(std::make_unique<pb::PathbNode>(h.config(kat_table(net), false, kJ),
                                                      o->relay->bind_io(h.io(o->node)), std::move(*rl.state), &kv));
    o->relay->attach(*h.nodes.back());
    StartedJoined* const p = o.get();
    o->links.on_reply = [p](std::uint64_t peer, const std::vector<std::uint8_t>& req, std::vector<std::vector<std::uint8_t>>& out) {
        if (req[0] != pb::kOpFcGetBuckets) return;
        p->bucket_asks.emplace_back(peer, req);
        pb::GetBuckets q;
        if (p->only_at && pb::decode_getbuckets(req, 0, q) == pb::BucketsWireError::None && q.at != *p->only_at)
            out = {pb::encode_buckets_not_served(0, q.at)};
        if (peer != 1 || p->slow_s == 0) return;
        for (std::vector<std::uint8_t>& f : out) p->late.emplace_back(p->h->now + p->slow_s, std::move(f));
        out.clear();
    };
    o->relay->set_drive([p] {
        if (!p->links.step()) p->h->now += 1;
        return true;
    });
    std::string why;
    if (!o->relay->start(why)) return nullptr;
    o->links.connect_all();
    o->links.run();
    for (std::size_t i = 0; i < o->links.servers.size(); ++i)
        if (!o->relay->hello_ok(i + 1)) return nullptr;
    return o;
}

// oldbinsr: the node of oldbins started again from its store, six shares past its join. With no peer at all it should have
// the work it had before. Behind the relay it should go over to the chain that grew on meanwhile; from a tip that its one
// peer has left, to that peer's branch; and by one share to a branch that comes while it runs, with nobody asked for an old
// bin, the joiner path shut and work from its first second.
void oldbinsr() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900, kDeepDiff);
    const std::uint64_t L = 4704;
    const std::uint64_t kLong = 10 * pb::kSecondsPerMinute;  // ten windows of the bucket requests' minute
    ChainShape sb;
    sb.nonce0 = 7420000;
    KatNode a(net, kJ);
    grow(a, L);
    Harness h(net);
    Joined jd = join_at(h, net, a, kJ);
    check(jd.ok, "oldbinsr: joined at L");
    if (!jd.ok) return;
    MemoryKv& kv = *h.kvs.back();
    const std::size_t j = jd.jn.j, s = jd.s;
    grow(a, 5);
    KatNode b(a);
    grow(a, 1);
    follow(h, j, s, a);
    follow(h, s, j, a);
    MemoryKv saved = kv;  // the store as the node leaves it
    const pb::Hash32 left = a.store.best_tip();
    grow(a, 3);
    const std::vector<pb::Hash32> bb = grow(b, 3, sb);
    h.mon_tip = h_pos(L + 9) + 1;
    const std::uint64_t fl = h[j].store().first_leaf();
    const pb::PathbTemplate tj = h[j].make_template(h.now);
    check(h[j].tree().best().id == left && h[s].tree().best().id == left && fl > 0 && old_bins_held(h[j]) > 0
                  && tj.status == pb::TemplateStatus::Ok && tj.window.oldest_read < kLaneB0 + fl,
          "oldbinsr: setup (six shares past the join; the window reads below the first leaf " + std::to_string(fl) + "; " +
                  std::to_string(old_bins_held(h[j])) + " old bins held; " + template_says(tj) + ")");
    const auto serve = [&h](const KatNode& n) {
        const std::size_t i = h.nodes.size();
        h.nodes.push_back(server_from(h, n, kJ, i));
        return i;
    };

    {  // no peer
        pb::StoreFault f = pb::StoreFault::None;
        const std::size_t r = restarted(h, net, saved, nullptr, f, false);
        if (r == SIZE_MAX) {
            check(false, "oldbinsr: alone: the start");
            return;
        }
        const pb::PathbTemplate t = h[r].make_template(h.now);
        const std::optional<pb::PathbJob> jr = h.job(r, 1, 8800), js = h.job(j, 1, 8800);
        std::printf("  oldbinsr: alone: %s; %llu of %llu old bins held\n", template_says(t).c_str(),
                    (unsigned long long)old_bins_held(h[r]), (unsigned long long)old_bins_held(h[j]));
        check(h[r].tree().best().id == left && h[r].caught_up() && js && !js->miner_tx.outs.empty(),
              "oldbinsr: alone: setup (at the tip it left; the node that went on has a job)");
        check(t.status == pb::TemplateStatus::Ok && t.window.window_root == tj.window.window_root && jr && js
                      && jr->miner_tx.outs == js->miner_tx.outs,
              "oldbinsr: a joined node started with no peer has the work it had before: " + template_says(t));
        // a share of its own miner on that tip, waiting as the node stopped: the start judges it as any receipt
        if (!js) return;
        pb::ReceiptBodyV3 own = js->body;
        own.blob.nonce = 8800;
        h[r].note_own(pb::receipt_id(own), js->h);
        const std::vector<pb::NodeEventResult> got = h[r].on_receipts(
                pb::PathbNode::kOwnPeer, *pb::encode_fb_receipts(0, std::vector<pb::ReceiptBodyV3>{own}, pb::kRuledLaneParams));
        check(got.size() == 1 && got[0].action == pb::NodeAction::Pending && h[r].pending().holds(pb::receipt_id(own)),
              "oldbinsr: a share of its own that waited at the stop is judged at the start, with no peer (action " +
                      std::to_string(got.empty() ? -1 : static_cast<int>(got[0].action)) + ")");
    }
    {  // the chain it was on grew by three shares
        const std::unique_ptr<StartedJoined> o = started_joined(h, net, saved, {serve(a)});
        if (!o) {
            check(false, "oldbinsr: grew on: the start");
            return;
        }
        const std::uint64_t from = h.now;
        const bool over = o->until([&] { return o->work && o->n().tree().best().id == a.store.best_tip(); }, kLong);
        std::printf("  oldbinsr: grew on: %s after %llu s; %s\n", over ? "over" : "not over",
                    (unsigned long long)(h.now - from), o->text().c_str());
        check(over && o->clean(), "oldbinsr: its chain grew on while it was down: it goes over and has work (" +
                                          std::to_string(h.now - from) + " s)");
    }
    {  // its tip was left: the one peer is three shares up a branch that forks one share below it
        const std::unique_ptr<StartedJoined> o = started_joined(h, net, saved, {serve(b)});
        if (!o) {
            check(false, "oldbinsr: left: the start");
            return;
        }
        const std::uint64_t from = h.now;
        const bool over = o->until([&] { return o->work && o->n().tree().best().id == bb.back(); }, kLong);
        std::printf("  oldbinsr: left: %s after %llu s, at position %llu; %s\n", over ? "over" : "not over",
                    (unsigned long long)(h.now - from), (unsigned long long)o->n().tree().best().pos, o->text().c_str());
        check(o->clean(), "oldbinsr: left: no strike and no ban of the peer");
        check(over, "oldbinsr: started on a tip that the pool left, with a peer that has every bin: it goes over and has "
                    "work (" + std::to_string(h.now - from) + " s, " + o->text() + ")");
    }
    {  // it runs at the pool's tip, and the pool goes over to a branch heavier by one share
        const std::unique_ptr<StartedJoined> o = started_joined(h, net, saved, {s});
        if (!o) {
            check(false, "oldbinsr: one share: the start");
            return;
        }
        o->second();
        const bool at_once = o->work;
        const std::string first_says = template_says(o->n().make_template(h.now));
        o->give(frame_of(b, bb[0]));
        const bool placed = o->until([&] { return o->n().tree().find(bb[0]) != nullptr; }, kLong);
        const OldAsks before = o->asks();
        for (std::size_t i = 0; i < 2; ++i) (void)h[s].on_carrier(o->node, frame_of(b, bb[i]));
        h.q.clear();
        o->give(frame_of(b, bb[1]));
        const bool over = o->until([&] { return o->n().tree().best().id == bb[1]; }, kLong);
        for (std::uint64_t k = 0; k < pb::kSecondsPerMinute; ++k) o->second();  // the claims asked again, and what it opens
        std::printf("  oldbinsr: one share: before the switch %s; in all %s\n", before.text().c_str(), o->text().c_str());
        check(placed && over && o->clean(), "oldbinsr: one share: the node goes over, no strike and no ban");
        check(at_once, "oldbinsr: one share: work from the first second: " + first_says);
        check(o->asks().requests == 0, "oldbinsr: one share: nobody is asked for an old bin: " + o->asks().text());
        check(o->opened == 0 && o->attempts == 0,
              "oldbinsr: one share: the joiner path stays shut (opened " + std::to_string(o->opened) + ", attempts " +
                      std::to_string(o->attempts) + o->ends + ")");
    }
    std::printf("  oldbinsr: %.1f s\n", secs_since(t0));
}

// oldwant: the node of oldbinsr with a store written before there were rows of the old bins. At the pool's tip, with no
// event to wait for, it asks for the bins its own work needs: one, then twice as many each time, at a share its peers have
// too, and its work is there with the last one; the store has their rows then. From a tip that its peer left. With a slow
// peer first. With a peer whose minute of bytes holds a few bins. With a peer that has the newer ones only: it asks again
// once a minute, and goes on when that peer has them. No peer is at fault in any of it.
void oldwant() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900, kDeepDiff);
    const std::uint64_t L = 4704;
    const std::uint64_t kLong = 10 * pb::kSecondsPerMinute;
    ChainShape sb;
    sb.nonce0 = 7440000;
    KatNode a(net, kJ);
    grow(a, L);
    Harness h(net);
    Joined jd = join_at(h, net, a, kJ);
    check(jd.ok, "oldwant: joined at L");
    if (!jd.ok) return;
    const std::size_t s = jd.s;
    const std::uint64_t fl = h[jd.jn.j].store().first_leaf(), held = old_bins_held(h[jd.jn.j]);
    grow(a, 5);
    KatNode b(a);
    grow(a, 1);
    follow(h, jd.jn.j, s, a);
    follow(h, s, jd.jn.j, a);
    const MemoryKv& had = *h.kvs.back();
    MemoryKv bare = had;
    const pb::Hash32 left = a.store.best_tip();
    const std::string rows = pb::lane_keys::bbelow_prefix(0);
    for (auto it = bare.data.lower_bound(rows); it != bare.data.end() && it->first.compare(0, rows.size(), rows) == 0;)
        it = bare.data.erase(it);
    const std::vector<pb::Hash32> bb = grow(b, 3, sb);
    h.mon_tip = h_pos(L + 9) + 1;
    check(fl == 19 && held == fl && h[s].tree().best().id == left && count_prefix(bare, rows) == 0,
          "oldwant: setup (the window reads all " + std::to_string(fl) + " bins below the first leaf; the node held " +
                  std::to_string(held) + ")");
    const auto serve = [&h](const KatNode& n) {
        const std::size_t i = h.nodes.size();
        h.nodes.push_back(server_from(h, n, kJ, i));
        return i;
    };
    const auto wait = [&h](StartedJoined& o, const pb::Hash32& tip, std::uint64_t secs) {
        const std::uint64_t from = h.now;
        const bool over = o.until([&] { return o.work && o.n().tree().best().id == tip; }, secs);
        return std::pair{over, h.now - from};
    };
    {  // at the pool's tip
        const std::unique_ptr<StartedJoined> o = started_joined(h, net, bare, {s});
        if (!o) {
            check(false, "oldwant: the start");
            return;
        }
        MemoryKv& kv = *h.kvs.back();
        const pb::PathbTemplate t = o->n().make_template(h.now);
        const pb::CarrierNode* at = o->n().tree().find(t.fetch);
        check(t.status == pb::TemplateStatus::Defer && t.window.defer == pb::WindowDefer::MissingBucket && at != nullptr
                      && at->pos == o->n().store().base_pos() + 1 && t.bins_first == kLaneB0 + 18 && t.bins_got == 0
                      && !o->n().template_lacks(),
              "oldwant: with no old bin the template names the first one missing, and a share above the journal's base to ask "
              "it at: " + template_says(t));
        const auto [over, secs] = wait(*o, left, kLong);
        std::printf("  oldwant: at the tip: %s after %llu s; %s\n", over ? "work" : "no work", (unsigned long long)secs,
                    o->text().c_str());
        check(over && secs <= 5 && o->asks().bins.size() == 19, "oldwant: it asks for them by itself and has work (" +
                                                                       std::to_string(secs) + " s, " + o->text() + ")");
        check(o->asks().requests == 5, "oldwant: in runs of 1, 2, 4, 8 and the 4 left: " + o->asks().text());
        check(o->clean(), "oldwant: at the tip: no strike and no ban");
        const pb::LoadResult lr = pb::pathb_load(kv, net.pool_id, net.rules_g, load_inputs(net, kJ));
        check(count_prefix(kv, rows) == 19 && lr.state && lr.state->store.below_count() == 19,
              "oldwant: the store has their rows then, and the next start holds them");
        const std::vector<std::string> asked = o->said("relay: old shares: asked for"), came = o->said("relay: old shares: complete");
        const std::string want = "relay: old shares: asked for: those of Monero block " + std::to_string(kLaneB0 + 18) +
                                 " and of older ones, which the next pay window reads";
        check(asked == std::vector<std::string>{want} && came.size() == 1 &&
                      came[0].find("complete: those of 19 Monero block(s) came in ") != std::string::npos,
              "oldwant: the log says once what is asked for, and once that it is complete: \"" + (came.empty() ? "" : came[0]) + "\"");
        // what it gives to a peer that asks: a line at once, and what follows within the minute in one more
        const std::vector<std::uint8_t> ask = *pb::encode_getbuckets(pb::GetBuckets{0, left, kLaneB0, kLaneB0 + 3});
        for (int k = 0; k < 3; ++k) o->give(ask);
        const std::size_t one = o->said("relay: old shares: served").size();
        for (std::uint64_t k = 0; k <= pb::kSecondsPerMinute; ++k) o->second();
        const std::vector<std::string> served = o->said("relay: old shares: served");
        check(one == 1 && served.size() == 2 && served[0].find("those of 4 Monero") != std::string::npos
                      && served[1].find("those of 8 Monero") != std::string::npos,
              "oldwant: what it serves is said once a minute at most (" + std::to_string(one) + ", then " +
                      std::to_string(served.size()) + " lines)" + (served.empty() ? "" : ": \"" + served.back() + "\""));
    }
    {  // from a tip that the pool left
        const std::unique_ptr<StartedJoined> o = started_joined(h, net, bare, {serve(b)});
        if (!o) {
            check(false, "oldwant: a tip that was left: the start");
            return;
        }
        const auto [over, secs] = wait(*o, bb.back(), kLong);
        std::printf("  oldwant: a tip that was left: %s after %llu s; %s\n", over ? "over" : "not over",
                    (unsigned long long)secs, o->text().c_str());
        check(over && secs <= 30 && o->clean(), "oldwant: on a tip that its peer left it gets the bins, goes over and has work (" +
                                                        std::to_string(secs) + " s, " + o->text() + ")");
    }
    {  // the first peer answers after 8 seconds, within its time
        const std::unique_ptr<StartedJoined> o = started_joined(h, net, bare, {s, serve(a)});
        if (!o) {
            check(false, "oldwant: a slow peer: the start");
            return;
        }
        o->slow_s = 8;
        const auto [over, secs] = wait(*o, left, kLong);
        for (int k = 0; k < 10; ++k) o->second();
        std::printf("  oldwant: a slow peer: %s after %llu s; asked %s; the other %s\n", over ? "work" : "no work",
                    (unsigned long long)secs, o->asks(1).text().c_str(), o->asks(2).text().c_str());
        check(over && secs <= 6 && o->asks(1).requests == 1 && o->asks(2).requests == 5,
              "oldwant: a slow peer holds it for two seconds, once; the other peer is asked from then on (" + std::to_string(secs) +
                      " s; " + o->asks(1).text() + "; " + o->asks(2).text() + ")");
        check(o->late.empty() && o->clean(), "oldwant: a slow peer: its late answer is no fault");
    }
    {  // the peer has the newer nine only, and later all of them
        KatNode part(a);
        part.store.prune_buckets(kLaneB0 + 10);
        const std::unique_ptr<StartedJoined> o = started_joined(h, net, bare, {serve(part)});
        if (!o) {
            check(false, "oldwant: a peer with the newer ones: the start");
            return;
        }
        for (int k = 0; k < 5; ++k) o->second();
        const std::uint64_t first = o->asks().requests, got = old_bins_held(o->n());
        for (std::uint64_t k = 0; k < 2 * pb::kSecondsPerMinute; ++k) o->second();
        const std::uint64_t then = o->asks().requests - first;
        const pb::PathbTemplate t = o->n().make_template(h.now);
        std::printf("  oldwant: a peer with the newer ones: %llu request(s) at once, %llu in two minutes; %s\n",
                    (unsigned long long)first, (unsigned long long)then, o->text().c_str());
        check(got == 9 && first == 10, "oldwant: a peer that has the newer nine gives them, the runs halved to what it has (" +
                                              std::to_string(got) + " held, " + std::to_string(first) + " requests)");
        check(then == 4 && !o->work && o->clean() && t.bins_got == 9 && t.bins_first == kLaneB0 + 18,
              "oldwant: while nobody has the others it asks at each of the two carriers once a minute, and the template says "
              "what is missing (" +
                      std::to_string(then) + " in two minutes, " + std::to_string(t.bins_got) + " received)");
        o->links.servers[0] = s;
        const auto [over, secs] = wait(*o, left, kLong);
        check(over && secs <= pb::kSecondsPerMinute + 2 && o->clean(),
              "oldwant: a peer that has them later gives them within a minute (" + std::to_string(secs) + " s)");
    }
    {  // a peer that has the bins at its newest carrier only: it began to hold them long after the others
        const std::unique_ptr<StartedJoined> o = started_joined(h, net, bare, {s});
        if (!o) {
            check(false, "oldwant: a peer with them at its tip only: the start");
            return;
        }
        o->only_at = left;
        const auto [over, secs] = wait(*o, left, kLong);
        std::printf("  oldwant: a peer with them at its tip only: %s after %llu s; %s\n", over ? "work" : "no work",
                    (unsigned long long)secs, o->text().c_str());
        check(over && secs <= 5 && o->asks().bins.size() == 19 && o->asks().requests == 6 && o->clean(),
              "oldwant: a peer that does not serve them at the deep carrier is asked at the newest one, and gives them (" +
                      std::to_string(secs) + " s, " + o->text() + ")");
    }
    {  // one frame of 12,000 bytes a minute
        h.bucket_policy = pb::BucketWirePolicy{12000, 1, 12000};
        const std::unique_ptr<StartedJoined> o = started_joined(h, net, bare, {s});
        h.bucket_policy.reset();
        if (!o) {
            check(false, "oldwant: a used-up minute: the start");
            return;
        }
        const auto [over, secs] = wait(*o, left, 20 * pb::kSecondsPerMinute);
        const std::uint64_t n = o->asks().requests;
        std::printf("  oldwant: a used-up minute: %s after %llu s; %s\n", over ? "work" : "no work", (unsigned long long)secs,
                    o->text().c_str());
        check(over && n >= 5 && n <= 8 && secs >= (n - 1) * pb::kSecondsPerMinute && secs <= n * pb::kSecondsPerMinute,
              "oldwant: a used-up minute ends by itself: the want goes on with the next one (" + std::to_string(n) +
                      " requests, " + std::to_string(secs) + " s)");
        check(o->clean() && o->asks().others == 0, "oldwant: a used-up minute: no strike and no ban");
    }
    {  // a share waits for two old bins, no template is asked for, and its peer may give one frame a minute
        MemoryKv two = bare;
        for (std::uint64_t i = 2; i < fl; ++i) two.data[pb::lane_keys::bbelow(0, kLaneB0 + i)] = had.data.at(pb::lane_keys::bbelow(0, kLaneB0 + i));
        KatNode next(a);
        const pb::Hash32 id = grow(next, 1).back();
        h.bucket_policy = pb::BucketWirePolicy{12000, 1, 12000};
        const std::unique_ptr<StartedJoined> o = started_joined(h, net, two, {s});
        h.bucket_policy.reset();
        if (!o) {
            check(false, "oldwant: a share that waits: the start");
            return;
        }
        o->templates = false;
        const std::uint64_t from = h.now;
        o->give(frame_of(next, id));
        const std::uint64_t first = o->asks().requests;
        const bool parked = o->n().tree().best().id == left;
        const bool in = o->until([&] { return o->n().tree().best().id == id; }, 3 * pb::kSecondsPerMinute);
        const std::uint64_t secs = h.now - from, asks = o->asks().requests;
        check(parked && first == 1 && in && asks == 2 && secs >= pb::kSecondsPerMinute - 1 && secs <= pb::kSecondsPerMinute + 2 && o->clean(),
              "oldwant: a share that waits for old bins asks again by itself when its peer's minute is over (" + std::to_string(first) +
                      " request at once, " + std::to_string(asks) + " in all, " + (in ? "placed" : "not placed") + " after " +
                      std::to_string(secs) + " s)");
        // the same wait, and the peer has these bins at its newest carrier only
        const std::unique_ptr<StartedJoined> p = started_joined(h, net, two, {s});
        if (!p) {
            check(false, "oldwant: a share that waits, a peer with them at its tip only: the start");
            return;
        }
        p->templates = false;
        p->only_at = left;
        p->give(frame_of(next, id));
        const bool came = p->until([&] { return p->n().tree().best().id == id; }, 5);
        check(came && p->clean(), "oldwant: a share that waits for old bins is helped by a peer that has them at its newest carrier "
                                  "only (" + p->asks().text() + ")");
    }
    std::printf("  oldwant: %.1f s\n", secs_since(t0));
}

// oldserve: the pool's first node is gone; a joined node with every bin below its first leaf is there. What it serves of
// them is, at each of its carriers, what the first node would send, byte for byte. A newcomer joins with it alone, holds
// all the bins older than its own first leaf, and has work. It goes down with the first one gone, starts again, and is the
// one server of the next newcomer.
void oldserve() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900, kDeepDiff);
    const std::uint64_t L = 4704;
    KatNode a(net, kJ);
    grow(a, L);
    Harness h(net);
    Joined jd = join_at(h, net, a, kJ);
    check(jd.ok, "oldserve: joined at L");
    if (!jd.ok) return;
    const std::size_t j = jd.jn.j;
    grow(a, 24);
    follow(h, j, jd.s, a);
    {
        const pb::BinStore& st = h[j].store();
        const std::uint64_t fl = st.first_leaf(), x0 = h[j].joined()->x0;
        std::vector<std::uint64_t> at{x0, st.tip_pos()};
        for (std::uint64_t x = x0 + 97; x < st.tip_pos(); x += 97) at.push_back(x);
        std::uint64_t same = 0;
        for (const std::uint64_t x : at) {
            const pb::Hash32 c = at_pos(a, x);
            const std::vector<std::vector<std::uint8_t>> from = bins_served(a.store, c, fl);
            if (from.at(0) != pb::encode_buckets_not_served(0, c) && bins_served(st, c, fl) == from) ++same;
        }
        check(fl == 19 && same == at.size(), "oldserve: a joined node serves the bins below its first leaf byte for byte as "
                                             "the pool's first node (" + std::to_string(same) + " of " +
                                                     std::to_string(at.size()) + " carriers)");
    }
    // joins with `from` alone; the pool's next share, and the work on it
    std::deque<Joining> came;
    const auto newcomer = [&](std::size_t from, const std::string& who) -> std::size_t {
        const Joining& n = came.emplace_back(joining_node(h, net, kJ));
        h.hello(n.j, from);
        const pb::JoinStep st = h[n.j].run_join();
        const bool joined = st.switched && h[n.j].tree().best().id == a.store.best_tip();
        check(joined, "oldserve: " + who + (st.report ? ": " + rep_desc(*st.report) : std::string()));
        if (!joined) return SIZE_MAX;
        grow(a, 1);
        follow(h, from, jd.s, a);
        follow(h, n.j, from, a);
        const pb::PathbTemplate t = h[n.j].make_template(h.now);
        const std::uint64_t fl = h[n.j].store().first_leaf(), held = old_bins_held(h[n.j]);
        check(held == fl && fl > 19 && t.status == pb::TemplateStatus::Ok, "oldserve: ... it holds every older bin (" +
                      std::to_string(held) + " of " + std::to_string(fl) + ") and has work: " + template_says(t));
        return n.j;
    };
    const std::size_t n1 = newcomer(j, "a newcomer joins with the joined node alone");
    if (n1 == SIZE_MAX) return;
    MemoryKv saved = *h.kvs.back();
    pb::StoreFault f = pb::StoreFault::None;
    const std::size_t again = restarted(h, net, saved, nullptr, f);
    check(again != SIZE_MAX, "oldserve: the newcomer starts again: " + std::to_string(static_cast<int>(f)));
    if (again == SIZE_MAX) return;
    (void)newcomer(again, "the next one joins with that one alone, from its disk");
    std::printf("  oldserve: %.1f s\n", secs_since(t0));
}

// oldkept: a node that has the whole pool, from its first bin, finds itself on a chain forked below its journal base and
// takes the other by the joiner path (the chains of `deep`). The old bodies below the adopted chain's first leaf, which it
// may be the only one to hold, stay in its store with the siblings that prove them there; its next start holds them. The
// first write of that adoption fails: the store is as it was, but for the mark that a write failed, and the next join over
// it finds the same bodies.
void oldkept() {
    const auto t0 = std::chrono::steady_clock::now();
    JoinNet net(900);
    ChainShape sb;
    sb.nonce0 = 7430000;
    KatNode a(net, kJ);
    ChainShape many;  // the first 15 bins have shares of twenty payees, all later ones of four: none that the join fetches
    many.payees = 20;
    grow(a, 180, many);
    grow(a, 2820);
    const pb::Hash32 fork = at_pos(a, 3000);
    KatNode b(a);
    grow(a, 1200);
    grow(b, 1700, sb);
    Harness h(net);
    MemoryKv store;
    {
        pb::StoreHead head = kat_head(net);
        std::optional<pb::LaneBatch> w = pb::adoption_batch(0, head, a.tree, a.store, a.bodies, a.ar, 0);
        if (w) w->put(pb::store_keys::caught(0), pb::encode_caught());
        if (!w || !pb::commit_lane_batch(store, *w)) {
            check(false, "oldkept: the whole node's store");
            return;
        }
    }
    const std::string bodies = pb::lane_keys::bleaf_prefix(0), rows = pb::lane_keys::bbelow_prefix(0);
    const std::size_t s = h.nodes.size();
    h.nodes.push_back(server_from(h, b, kJ, s));
    h.mon_tip = h_pos(4201) + 1;
    const auto a_leaf_held = [&](const pb::BinStore& st) {  // a's own bodies below the first leaf that `st` holds
        std::uint64_t n = 0;
        for (std::uint64_t i = 0; i < st.first_leaf(); ++i)
            if (const pb::SealedBin* old = st.below(kLaneB0 + i); old != nullptr && a.store.best_mmr().leaf(i) == old->leaf) ++n;
        return n;
    };
    const auto over = [&](std::size_t r, KatTransport& tr, const std::function<void()>& before = {}) {
        h[r].set_join_transport(&tr);
        (void)h.hello(r, s);
        if (h[r].tree().best().pos > 0) (void)headers_first(h, r, s, fork, b.store.best_tip());
        h.q.clear();
        if (before) before();
        return h[r].run_join();
    };
    pb::StoreFault f = pb::StoreFault::None;
    {
        h.kvs.push_back(std::make_unique<MemoryKv>(store));
        MemoryKv& kv = *h.kvs.back();
        const std::size_t r = restarted(h, net, kv, nullptr, f, true);
        if (r == SIZE_MAX) {
            check(false, "oldkept: the whole node's start: " + std::to_string(static_cast<int>(f)));
            return;
        }
        const bool whole = h[r].tree().best().id == a.store.best_tip() && h[r].store().first_leaf() == 0
                           && h[r].store().base_pos() > 3000;
        KatTransport tr(h, r);
        const pb::JoinStep st = over(r, tr);
        const std::uint64_t fl = h[r].store().first_leaf();
        check(whole && st.switched && st.sw.replaced && h[r].tree().best().id == b.store.best_tip() && fl > 0,
              "oldkept: setup (a whole node takes a heavier chain by the joiner path; its first leaf there " + std::to_string(fl) +
                      ")" + (st.report ? ": " + rep_desc(*st.report) : std::string()));
        std::uint64_t claimed = 0;
        for (const auto& [bin, at] : bclaims(kv)) claimed += h[r].store().below_first_leaf(bin) ? 1 : 0;
        check(st.old_kept > 0 && st.old_left == 0 && a_leaf_held(h[r].store()) == fl && count_prefix(kv, rows) == fl,
              "oldkept: every old body below that leaf stays, in memory and on the disk (" + std::to_string(st.old_kept) +
                      " from the old store, " + std::to_string(st.old_left) + " not proved, " + std::to_string(count_prefix(kv, rows)) +
                      " rows of " + std::to_string(fl) + ")");
        check(claimed == fl, "oldkept: each is a claim there, as one from a peer is (" + std::to_string(claimed) + ")");
        std::uint64_t known = 0;
        for (std::size_t k = 4; k < 20; ++k) known += pb::PathbNodeTestAccess::knows(h[r], net.ids[k]) ? 1 : 0;
        check(known == 16, "oldkept: the payout keys of payees that have old shares alone are known at once, without a start (" +
                                   std::to_string(known) + " of 16)");
        const pb::Hash32 tip = b.store.best_tip();
        const std::vector<std::vector<std::uint8_t>> from = bins_served(b.store, tip, fl);
        check(from.at(0) != pb::encode_buckets_not_served(0, tip) && bins_served(h[r].store(), tip, fl) == from,
              "oldkept: and it serves them on the new chain as a node with that whole chain does");
        const pb::LoadResult lr = pb::pathb_load(kv, net.pool_id, net.rules_g, load_inputs(net, kJ));
        check(lr.state && lr.state->store.first_leaf() == fl && a_leaf_held(lr.state->store) == fl,
              "oldkept: and the next start holds them all");
    }
    {
        h.kvs.push_back(std::make_unique<MemoryKv>(store));
        MemoryKv& kv = *h.kvs.back();
        const std::size_t r = restarted(h, net, kv, nullptr, f, true);
        if (r == SIZE_MAX) return;
        KatTransport tr(h, r);
        h.will_stop(r, "fail_next: the first write of its change of chain fails");
        const pb::JoinStep st = over(r, tr, [&kv] { kv.fail_next = 1; });
        const pb::LoadResult lr = pb::pathb_load(kv, net.pool_id, net.rules_g, load_inputs(net, kJ));
        const std::size_t left = count_prefix(kv, bodies), had = count_prefix(store, bodies);
        check(st.switched && kv.fail_next == 0 && left == had && had > 0 && lr.fault == pb::StoreFault::Poisoned,
              "oldkept: a failed write leaves every old body in the store (" + std::to_string(left) + " of " +
                      std::to_string(had) + "), under the mark that a write failed");
        const std::string said = st.room ? pb::store_room_line(*st.room) : std::string();
        check(st.room && st.room->failed && h[r].store_room() && said.find(std::to_string(st.room->needs) + " bytes") != std::string::npos,
              "oldkept: a failed write: the owner is told the room that is needed: \"" + said + "\"");
        const std::size_t n = h.nodes.size();
        h.nodes.push_back(std::make_unique<pb::PathbNode>(h.config(kat_table(net), false, kJ), h.io(n), &kv,
                                                          pb::PathbNode::LoadFailed{}));
        KatTransport tn(h, n);
        const pb::JoinStep s1 = over(n, tn, [&kv] { kv.free = 1; });
        check(!s1.switched && s1.room && !s1.room->failed && count_prefix(kv, bodies) == had && count_prefix(kv, rows) == 0
                      && h[n].make_template(h.now).status == pb::TemplateStatus::NoRoom,
              "oldkept: a start without a chain and without room for the old bodies takes no chain and deletes nothing");
        kv.free.reset();
        const pb::JoinStep s2 = h[n].run_join();
        const std::uint64_t fl = h[n].store().first_leaf();
        check(s2.switched && fl > 0 && a_leaf_held(h[n].store()) == fl && count_prefix(kv, rows) == fl,
              "oldkept: the next start joins anew and keeps them then (" + std::to_string(s2.old_kept) + ")");
    }
    {  // too little free room for the rows of the old bodies
        h.kvs.push_back(std::make_unique<MemoryKv>(store));
        MemoryKv& kv = *h.kvs.back();
        const std::size_t r = restarted(h, net, kv, nullptr, f, true);
        if (r == SIZE_MAX) {
            check(false, "oldkept: no room: the start: " + std::to_string(static_cast<int>(f)));
            return;
        }
        const auto size_of = [&kv](const std::string& prefix) {
            std::uint64_t n = 0;
            for (auto it = kv.data.lower_bound(prefix); it != kv.data.end() && it->first.compare(0, prefix.size(), prefix) == 0; ++it)
                n += it->first.size() + it->second.size();
            return n;
        };
        KatTransport tr(h, r);
        const pb::Hash32 own = h[r].tree().best().id;
        pb::LaneKv was;
        std::uint64_t commits = 0;
        const pb::JoinStep st = over(r, tr, [&] {
            kv.free = 1;
            was = kv.data;
            commits = kv.commits;
        });
        const auto stands = [&] { return h[r].tree().best().id == own && kv.data == was && kv.commits == commits; };
        const std::string said = st.room ? pb::store_room_line(*st.room) : std::string();
        const std::uint64_t needs = st.room ? st.room->needs : 0;
        check(!st.switched && stands() && st.room && !st.room->failed && st.room->free == 1 && st.room->path == "the test's store",
              "oldkept: no room: the node stands, nothing is written and nothing deleted: \"" + said + "\"");
        check(h[r].make_template(h.now).status == pb::TemplateStatus::NoRoom && h[r].store_room(),
              "oldkept: no room: no template, and the reason stands for the status");
        kv.free = needs - 1;
        const pb::JoinStep s2 = h[r].run_join();
        check(!s2.switched && !s2.report && !s2.room && stands() && h[r].store_room() && h[r].store_room()->free == needs - 1,
              "oldkept: no room: one byte short: no peer is asked again, nothing is said again");
        // The one chain waits for an input: no change can be made now, so the node gives work. Tried again, it finds the
        // room short as before, and says so.
        pb::AttemptQueue& queue = pb::PathbNodeTestAccess::queue(h[r]);
        std::optional<pb::AttemptQueue::Pair> pair = queue.next();
        const bool alone = pair && queue.size() == 0 && !h[r].comparing();
        if (pair) {
            pair->waits_on = own;
            queue.requeue(*pair);
        }
        const pb::JoinStep w1 = h[r].run_join();
        const bool works = !w1.report && !h[r].store_room() && h[r].make_template(h.now).status != pb::TemplateStatus::NoRoom;
        const std::size_t freed = queue.release_waits(own);
        const pb::JoinStep w2 = h[r].run_join();
        check(alone && works && freed == 1 && !w2.switched && w2.room && w2.room->needs == needs && stands()
                      && h[r].make_template(h.now).status == pb::TemplateStatus::NoRoom,
              "oldkept: no room: a chain that cannot be tried now stops no work; tried again, it waits for the room again");
        kv.free = needs;
        const pb::JoinStep s3 = h[r].run_join();
        const std::uint64_t fl = h[r].store().first_leaf();
        check(s3.switched && h[r].tree().best().id == b.store.best_tip() && a_leaf_held(h[r].store()) == fl
                      && count_prefix(kv, rows) == fl && !h[r].store_room()
                      && h[r].make_template(h.now).status != pb::TemplateStatus::NoRoom,
              "oldkept: room made: the next step takes the chain by itself, without a restart, and keeps every old body" +
                      (s3.report ? ": " + rep_desc(*s3.report) : std::string()));
        check(needs > 0 && (s3.old_kept == fl ? needs == size_of(rows) : needs < size_of(rows)),
              "oldkept: the room asked for is that of the rows written (" + std::to_string(needs) + " of " +
                      std::to_string(size_of(rows)) + " bytes; " + std::to_string(s3.old_kept) + " of " + std::to_string(fl) + " bins)");
    }
    std::printf("  oldkept: %.1f s\n", secs_since(t0));
}

}  // namespace

int main(int argc, char** argv) {
    std::printf("v37_xmr_pathb_node_join_kat\n");
    return run_sections("v37_xmr_pathb_node_join_kat",
                        {
                                {"loadfail", loadfail, 39},
                                {"young", young, 4},
                                {"heldadopt", heldadopt, 4},  // an estimate: young's chain and join
                                {"scope", scope, 27},
                                {"scopepow", scopepow, 27},
                                {"tokens", tokens, 2},
                                {"fetchahead", fetchahead, 38},
                                {"deep", deep, 46},
                                {"partition", partition, 55},
                                {"omitownspan", omitownspan, 28},
                                {"splitrows", splitrows, 50},
                                {"joinagain", joinagain, 60},
                                {"shutout", shutout, 150},
                                {"x1", x1, 82},
                                {"reask", reask, 25},
                                {"adoptbelow", adoptbelow, 27},
                                {"e81", e81, 8},
                                {"caps", caps, 0},
                                {"disconnect", disconnect, 17},
                                {"floors", floors, 103},
                                {"emptystore", emptystore, 3},
                                {"split", split, 3},
                                {"restart", restart, 0},
                                {"j2", j2, 54},
                                {"below", below, 59},
                                {"bwjoin", bwjoin, 45},
                                {"twogroups", twogroups, 110},  // an estimate: 8,656 positions grown, five replays
                                {"bwkeep", bwkeep, 60},
                                {"ebjoined", ebjoined, 45},
                                {"bwyoung", bwyoung, 13},
                                {"youngr", youngr, 3},
                                {"bwrr", bwrr, 39},
                                {"reaskr", reaskr, 24},
                                {"adoptbelowr", adoptbelowr, 25},
                                {"x1r", x1r, 41},
                                {"x1l", x1l, 29},
                                {"x8claim", x8claim, 31},
                                {"r60seed", r60seed, 20},
                                {"prunedj", prunedj, 43},
                                {"reaskrelay", reaskrelay, 28},
                                {"reaskreleased", reaskreleased, 28},  // as reaskrelay
                                {"joinedpeer", joinedpeer, 45},
                                {"joinedstall", joinedstall, 60},
                                {"joinedfresh", joinedfresh, 60},
                                {"base_in", base_in, 95},  // estimates: 6,404 shares grown, three joins, a store's load
                                {"base_under_full", base_under_full, 90},      // 13,442 grown, one join, a store's load
                                {"base_under_joined", base_under_joined, 95},  // the same chains, two joins
                                {"look_living", look_living, 45},              // estimates: 5,900 shares grown, one join
                                {"look_right", look_right, 60},                // 5,901 grown, one join, 960 turns
                                {"look_ends", look_ends, 65},                  // 7,200 grown, one join, 1,020 turns
                                {"look_sign", look_sign, 3},
                                {"look_near", look_near, 30},                  // 4,420 grown, 750 turns
                                {"look_turns", look_turns, 45},                // 6,000 grown, one join
                                {"look_ruled", look_ruled, 110},               // 6,406 grown, 2,302 judged beside, three joins
                                {"look_under_full", look_under_full, 110},     // 13,340 grown, a prune, two attempts
                                {"look_under_joined", look_under_joined, 130}, // the same chains, one join more
                                {"look_onelink", look_onelink, 65},            // 6,500 grown, three joins
                                {"look_lines", look_lines, 50},                // 5,853 grown, one join, 950 turns
                                {"look_vote", look_vote, 80},                  // 8,000 grown, three joins
                                {"look_late", look_late, 10},                  // 2,100 grown, 50 turns
                                {"look_walk", look_walk, 15},                  // 2,857 grown, 1,252 placed beside
                                {"joinedlag", joinedlag, 90},
                                {"joinedlagold", joinedlagold, 90},  // as joinedlag
                                {"joinrx", joinrx, 27},
                                {"joinnohash", joinnohash, 45},
                                {"keycache", keycache, 17},
                                {"sidekeep", sidekeep, 1},
                                {"sidedeep", sidedeep, 40},
                                {"sideempty", sideempty, 1},
                                {"sideoffer", sideoffer, 1},
                                {"viiwaitg1", viiwaitg1, 30},
                                {"viialarm", viialarm, 45},
                                {"secondhello", secondhello, 1},  // an estimate: one young chain
                                {"bucketclock", bucketclock, 1},  // an estimate: one young chain
                                {"bucketleft", bucketleft, 1},    // an estimate: two young chains
                                {"bodiesleft", bodiesleft, 1},    // an estimate: one young chain
                                {"clockahead", clockahead, 1},    // an estimate: one young chain
                                {"bucketopen", bucketopen, 45},   // an estimate: one long chain, one join of it
                                {"waitlisted", waitlisted, 1},    // estimates: young chains, a few attempts each
                                {"waitbehind", waitbehind, 1},
                                {"waitown", waitown, 1},
                                {"waitlaunch", waitlaunch, 1},
                                {"waitboot", waitboot, 1},
                                {"waitset", waitset, 1},
                                {"waitname", waitname, 1},
                                {"waitfallback", waitfallback, 1},
                                {"oldbins", oldbins, 65},    // an estimate from the joiner KAT's jc5: one long chain, one join
                                {"oldbinsr", oldbinsr, 95},  // the same chain and join, four starts
                                {"oldwant", oldwant, 155},   // the same chain and join, eight starts
                                {"oldserve", oldserve, 110},  // the same chain, three joins
                                {"oldkept", oldkept, 156},   // two chains as in deep, six joins
                        },
                        argc, argv);
}
