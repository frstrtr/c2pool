// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/impl/xmr/pathb/test/pathb_kat_node.hpp
// Helpers for v37_xmr_pathb_node_kat: in-process PathbNodes over one scripted
// Monero chain (KatNet's rows; a moving main-chain tip), a RandomX stub, and a
// router that carries every frame between the nodes in order.
// ---------------------------------------------------------------------------
#pragma once

#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "c2pool/v37/xmr/pathb/pathb_node.hpp"
#include "pathb_kat_admit.hpp"
#include "pathb_kat_check.hpp"
#include "pathb_kat_store.hpp"

namespace pathb_kat {

namespace pb = ::c2pool::xmr::pathb;

struct Msg {
    std::size_t from = 0;
    std::size_t to = 0;
    std::vector<std::uint8_t> frame;
};

// A template as the serve pass sets it: an Ok template gets the carried list of the tick at its tip (carried_step:
// on the best tip one build; off it the list is voided and the template has none, so make_job gives no job). Its output
// keys are derived before the tick and given to the node's cache in it, as the serve loop does.
inline pb::PathbTemplate listed(pb::PathbNode& n, pb::PathbTemplate t) {
    if (t.status != pb::TemplateStatus::Ok) return t;
    if (t.work) {
        t.work->derive();
        n.hold_keys(*t.work);
    }
    const pb::PathbNode::CarriedStep st = n.carried_step(t.tip, t.h);
    if (st.tip_is_best) t.carried = st.set;
    return t;
}

// The seed the harness's seed_of answers for every parent (Harness::io); a KAT's job network takes it.
inline pb::Hash32 kat_seed() { return seq32(0x99); }
// The harness's seed_of as a function (every node built on Harness::io answers kat_seed for every parent). It reads no
// rows, so it has no median: a rig whose rows give one wires the walk or a function of its own.
inline std::optional<pb::SeedAnswer> kat_seed_of(const pb::Hash32&) {
    return pb::SeedAnswer(kat_seed(), std::nullopt);
}

using SeedOf = std::function<std::optional<pb::SeedAnswer>(const pb::Hash32&)>;  // a node's seed_of

// A job made outside a job source, given the seed its node's seed_of answers for the job's parent: the value a job
// source writes into the job at issue, which the node checks its own share against. No job or no seed_of: unchanged.
inline std::optional<pb::PathbJob> job_seeded(std::optional<pb::PathbJob> j, const SeedOf& seed_of) {
    if (j && seed_of) j->seed = pb::seed_id(seed_of(j->body.blob.prev_id));
    return j;
}

struct Harness {
    const KatNet& net;
    std::uint64_t mon_tip = kPoolH + 1;   // the follower's main-chain tip height
    std::uint64_t now = 1000;              // seconds (the glue's clock)
    std::set<pb::Hash32> bad_pow;
    std::set<pb::Hash32> bad_served;  // P_r ids whose served context fails (BadServed)
    std::uint64_t rx_calls = 0;
    std::uint64_t verify_cost_s = 0;  // seconds a RandomX call takes (the clock moves)
    std::optional<std::size_t> verify_cost_node;  // of this node alone: the clock is every node's (none: a call of any node)
    std::uint64_t verify_per_s = 0;   // or: this many RandomX calls take one second
    std::set<pb::Hash32> throw_pow;   // a RandomX call on one of these throws (once)
    // through verify_rx_at_d (the binary's verify): the hash function computes no hash on one of these (once)
    std::set<pb::Hash32> nohash_pow;
    // through verify_rx_at_d: a hash computed that does not meet d (0xff..ff)
    std::set<pb::Hash32> low_pow;
    std::uint64_t nohash_calls = 0;   // hashes not computed (nohash_pow)
    std::vector<pb::TemplateTx> txs;
    std::vector<std::unique_ptr<pb::FollowerBranchView>> views;
    std::vector<std::unique_ptr<pb::PathbNode>> nodes;
    std::vector<std::unique_ptr<MemoryKv>> kvs;
    std::deque<Msg> q;
    std::set<std::pair<std::size_t, std::size_t>> cut;  // links not delivered (from, to)
    std::uint64_t delivered = 0;
    std::optional<pb::BucketWirePolicy> bucket_policy;  // P-39, P-41, P-42 (default: the defaults)
    std::optional<std::uint64_t> headers_frame;         // P-14 (default: the frame buffer)
    // P-14 as the program sets it. In the default frame here, the carrier frame (16,073 B), a page holds 16 headers: a server
    // that shows nothing then holds a comparison for the smallest span at that page, 209 requests, where the program's
    // node waits for 6.
    void program_headers_frame() { headers_frame = pb::transport_ceiling(16, 300000); }
    std::uint64_t serve_cap = UINT64_MAX;               // P-48's lower fixed cap
    std::uint64_t pending_cap = 0;                      // P-09 (0: the default)
    // the author's share that the jobs of the nodes state (bp): the rig's own value, set by hand, not the program's
    // default. The recorded jobs, coinbases, blobs and stores of the legs hold it.
    std::uint16_t give_author_bp = 10;
    bool mon_synced = true;                             // the Monero view synced (the launch order's input)
    std::map<std::size_t, pb::LaunchSign> launch_signs;  // what a node's directory says of a chain it held (default: None)
    std::vector<SeedOf> seed_ofs;                       // each node's seed_of, kept beside the node (keep_seed_of)

    // A NODE THAT STOPPED ITSELF (its data counts as broken, or the launch sign was refused) judges and builds nothing
    // more, and a leg that does not ask can stay green over it. So a harness asks every node that it holds when the leg
    // ends. A leg that stops a node on purpose names the node beforehand, with the reason.
    std::map<const pb::PathbNode*, const char*> stops;  // the nodes named -> why
    void will_stop(std::size_t i, const char* why) { stops[nodes[i].get()] = why; }
    // The nodes held that have stopped themselves and were not named (none: empty).
    std::string stopped_unnamed() const {
        std::string out;
        for (std::size_t i = 0; i < nodes.size(); ++i) {
            const pb::PathbNode* n = nodes[i].get();
            if (n == nullptr || stops.count(n) != 0 || (!n->poisoned() && !n->sign_refused())) continue;
            out += (out.empty() ? "node " : ", node ") + std::to_string(i) +
                   (n->poisoned() ? " (its data counts as broken)" : " (the launch sign was refused)");
        }
        return out;
    }

    explicit Harness(const KatNet& n) : net(n) {}
    Harness(Harness&&) = default;  // as without the destructor: a rig that holds a harness can be returned
    ~Harness() {
        const std::string s = stopped_unnamed();
        check(s.empty(), "harness: at the end of the leg a node has stopped itself and the leg did not name it: " + s);
    }

    pb::PathbNodeConfig config(const pb::EpochTable& T, bool launch = false, std::uint64_t J = 1152) const {
        pb::PathbNodeConfig c;
        c.identity.network = pb::LaneNet::Regtest;
        c.identity.chain_id = 0;
        c.identity.form = pb::GenesisForm::Raw;
        c.identity.height = kPoolH;
        c.identity.pool_genesis = seq32(0x31);
        c.identity.pool_id = net.pool_id;
        c.genesis_prev = mon_block(kPoolH);
        c.rules_g = net.rules_g;
        c.T = T;
        c.journal_depth = J;
        c.buffers = pb::relay_buffers_default(16, 300000, c.p.r_max).value();
        c.headers_frame_bytes = headers_frame ? *headers_frame : c.buffers.frame;
        c.bucket_serve_cap = serve_cap;
        c.pending_cap = pending_cap;
        c.bucket_policy = bucket_policy ? *bucket_policy : pb::bucket_wire_policy_default(16, 300000).value();
        c.author = net.author;
        c.give_author_bp = give_author_bp;
        c.launch = launch;
        return c;
    }

    pb::PrInfo resolve(const pb::FollowerBranchView& mon, const pb::Hash32& p_r) const {
        pb::PrInfo out;
        if (bad_served.count(p_r) != 0) {
            out.status = pb::PrInfo::Status::BadServed;
            return out;
        }
        const std::optional<pb::BranchBlock> b = mon.block(p_r);
        if (!b) return out;
        out.status = pb::PrInfo::Status::Held;
        out.height = b->height;
        std::optional<std::uint64_t> m;
        const pb::BranchStatus st = pb::timestamp_median_for_child(mon, p_r, m);
        out.in = pb::HeaderInputs{16, st.selected() ? m : std::nullopt, 300000, 300000};
        return out;
    }

    pb::PathbNodeIo io(std::size_t self) {
        views.push_back(std::make_unique<pb::FollowerBranchView>(net.rows));
        const pb::FollowerBranchView* mon = views.back().get();
        pb::PathbNodeIo o;
        o.monero = mon;
        o.resolve_pr = [this, mon](const pb::Hash32& p_r) { return resolve(*mon, p_r); };
        o.seed_of = kat_seed_of;
        o.verify = [this, self](const pb::HashingBlob& b, std::uint64_t d, const pb::Hash32& seed) {
            ++rx_calls;
            if (!verify_cost_node || *verify_cost_node == self) now += verify_cost_s;
            if (verify_per_s != 0 && rx_calls % verify_per_s == 0) ++now;
            if (throw_pow.erase(pb::receipt_id(b)) != 0) throw std::runtime_error("kat: RandomX worker failed");
            const bool nohash = nohash_pow.erase(pb::receipt_id(b)) != 0;
            if (nohash || low_pow.count(pb::receipt_id(b)) != 0)
                return pb::verify_rx_at_d(
                        [this, nohash](const std::vector<std::uint8_t>&, const pb::Hash32&, pb::Hash32& pow, std::string& why) {
                            if (nohash) {
                                ++nohash_calls;
                                why = "kat: the seed cache could not be built";
                                return false;
                            }
                            pow.fill(0xff);
                            return true;
                        },
                        b, d, seed);
            return bad_pow.count(pb::receipt_id(b)) == 0;
        };
        o.monero_tip = [this]() -> std::optional<std::uint64_t> { return mon_tip; };
        o.monero_block_at = [](std::uint64_t h) -> std::optional<pb::Hash32> { return mon_block(h); };
        o.tx_source = [this]() { return txs; };
        o.send = [this, self](std::uint64_t peer, const std::vector<std::uint8_t>& f) {
            q.push_back(Msg{self, static_cast<std::size_t>(peer), f});
        };
        o.flood = [this, self](const std::vector<std::uint8_t>& f, std::optional<std::uint64_t> except) {
            for (std::size_t j = 0; j < nodes.size(); ++j)
                if (j != self && (!except || *except != j)) q.push_back(Msg{self, j, f});
        };
        o.monero_synced = [this] { return mon_synced; };
        o.launch_sign = [this, self] {
            const auto it = launch_signs.find(self);
            return it == launch_signs.end() ? pb::LaunchSign::None : it->second;
        };
        keep_seed_of(self, o.seed_of);
        return o;
    }
    // Node i's seed_of: io() keeps its own; a builder that changes a node's seed_of keeps the one the node gets.
    void keep_seed_of(std::size_t i, SeedOf f) {
        if (seed_ofs.size() <= i) seed_ofs.resize(i + 1);
        seed_ofs[i] = std::move(f);
    }
    // A job of node i made outside a job source, with the seed node i's seed_of answers for its parent.
    std::optional<pb::PathbJob> seeded(std::size_t i, std::optional<pb::PathbJob> j) const {
        return job_seeded(std::move(j), i < seed_ofs.size() ? seed_ofs[i] : SeedOf{});
    }

    std::size_t add(const pb::EpochTable& T, bool launch = false, std::uint64_t J = 1152, bool persist = false) {
        const std::size_t self = nodes.size();
        MemoryKv* kv = nullptr;
        if (persist) {
            kvs.push_back(std::make_unique<MemoryKv>());
            kv = kvs.back().get();
        }
        nodes.push_back(std::make_unique<pb::PathbNode>(config(T, launch, J), io(self), kv));
        return self;
    }

    pb::PathbNode& operator[](std::size_t i) { return *nodes[i]; }

    void dispatch(const Msg& m) {
        if (cut.count({m.from, m.to}) != 0 || m.to >= nodes.size() || nodes[m.to] == nullptr) return;
        ++delivered;
        pb::PathbNode& n = *nodes[m.to];
        const std::uint8_t op = m.frame.empty() ? 0 : m.frame[0];
        switch (op) {
            case pb::kOpFcCarrier: (void)n.on_carrier(m.from, m.frame); break;
            case pb::kOpFbReceipts: (void)n.on_receipts(m.from, m.frame); break;
            case pb::kOpFcGetCarrier:
                for (auto& f : n.serve_getcarrier(m.from, m.frame, now).frames) q.push_back(Msg{m.to, m.from, f});
                break;
            case pb::kOpFcGetHeaders:
                for (auto& f : n.serve_getheaders(m.from, m.frame, now).frames) q.push_back(Msg{m.to, m.from, f});
                break;
            case pb::kOpFcHeaders: (void)n.on_headers(m.from, m.frame, now); break;
            case pb::kOpFcGetBuckets:
                for (auto& f : n.serve_getbuckets(m.from, m.frame, now).frames) q.push_back(Msg{m.to, m.from, f});
                break;
            case pb::kOpFcBuckets: (void)n.on_buckets(m.from, m.frame, now); break;
            default: break;
        }
    }

    void pump(std::size_t limit = 1000000) {
        while (!q.empty() && limit-- > 0) {
            const Msg m = std::move(q.front());
            q.pop_front();
            dispatch(m);
        }
    }

    // A session of payee k (net.refs[k]).
    pb::PathbSession session(std::size_t k, std::uint32_t nonce = 0) const {
        pb::PathbSession s;
        s.payee = net.refs[k % net.refs.size()];
        for (int i = 0; i < 4; ++i) s.extra_nonce[i] = static_cast<std::uint8_t>(nonce >> (8 * i));
        return s;
    }

    std::optional<pb::PathbJob> job(std::size_t i, std::size_t payee, std::uint32_t en = 0) {
        const pb::PathbTemplate t = listed(*nodes[i], nodes[i]->make_template(now));
        if (t.status != pb::TemplateStatus::Ok) return std::nullopt;
        return seeded(i, nodes[i]->make_job(t, session(payee, en)));
    }

    // Node i mines one share on its best tip (its own hash: zero meets any d).
    pb::NodeEventResult mine(std::size_t i, std::size_t payee, std::uint32_t nonce, bool deliver = true) {
        pb::NodeEventResult r;
        const std::optional<pb::PathbJob> j = job(i, payee, nonce);
        if (!j) return r;
        r = nodes[i]->on_own_share(*j, nonce, pb::Hash32{});
        if (deliver) pump();
        return r;
    }

    // Node `to` receives node `from`'s Path B HELLO.
    pb::HelloCheck hello(std::size_t to, std::size_t from) {
        const pb::PathbHello theirs = nodes[from]->our_hello(1000 + from, 0);
        return nodes[to]->on_hello(from, *pb::encode_pathb_hello(theirs), nodes[to]->our_hello(1000 + to, 0));
    }

    // Advance the follower's tip so the next template's P_r moves on.
    void tick_monero(std::uint64_t by = 1) { mon_tip = std::min<std::uint64_t>(mon_tip + by, kMonTop); }
};

// The relay's transport of one node's join attempts in the KAT: a request goes
// to the server node's handler at once and its reply frames come back; the
// clock is the harness's; hooks edit a reply, observe a request, or do the
// caller's work while a request is out (3.3a).
struct KatTransport final : pb::JoinTransport {
    Harness* h;
    std::size_t self;
    struct Logged {
        std::uint64_t peer = 0;
        std::uint8_t op = 0;
        std::uint64_t t = 0;
        std::uint64_t rx = 0;  // the harness's RandomX calls at the send
        std::vector<std::uint8_t> request;
    };
    std::vector<Logged> log;
    std::function<void(std::uint64_t peer, std::uint8_t op, std::vector<std::vector<std::uint8_t>>& reply)> edit;
    std::function<void()> on_request;
    // A server that keeps only from its floors (P-51 as corrected, the prune step of S4w-bc): the open hold's floors
    // while the attempt's requests continue, else the floors at its best tip; FC_HEADERS and FC_CARRIER items below
    // them are not served.
    bool prune = false;
    std::uint64_t lapses = 0;  // requests that found the server's hold of this node ended
    std::uint64_t rtt_s = 0;   // a reply arrives this long after its request (the server answers at the send)
    // A server of our own (the E-81 vectors): answers a request in place of the node `peer`.
    std::function<std::vector<std::vector<std::uint8_t>>(std::uint64_t peer, const std::vector<std::uint8_t>& req)> fake;
    struct Pending {
        std::uint64_t at = 0;
        std::vector<std::vector<std::uint8_t>> frames;
    };
    std::map<std::uint64_t, Pending> pending;
    std::uint64_t next_ticket = 1;
    std::uint64_t dropped = 0;
    std::size_t peak_pending = 0;

    KatTransport(Harness& hh, std::size_t s) : h(&hh), self(s) {}
    std::uint64_t send(std::uint64_t peer, const std::vector<std::uint8_t>& req) override {
        const std::uint8_t op = req.empty() ? 0 : req[0];
        log.push_back(Logged{peer, op, h->now, h->rx_calls, req});
        if (on_request) on_request();
        std::vector<std::vector<std::uint8_t>> out;
        if (fake) {
            out = fake(peer, req);
        } else if (peer < h->nodes.size() && h->nodes[peer] != nullptr) {
            pb::PathbNode& s = *h->nodes[peer];
            const bool held = s.join_holding(self);
            if (op == pb::kOpFcGetHeaders) out = s.serve_getheaders(self, req, h->now).frames;
            if (op == pb::kOpFcGetCarrier) out = s.serve_getcarrier(self, req, h->now).frames;
            if (op == pb::kOpFcGetBuckets) out = s.serve_getbuckets(self, req, h->now).frames;
            if (prune && op != pb::kOpFcGetBuckets && log.size() > 1) {
                if (!held || !s.join_holding(self)) ++lapses;
                const pb::JoinServeFloors f = s.join_holding(self) ? s.retention_floors(h->now) : s.serve_floors_now();
                prune_reply(s, op, f, out);
            }
        }
        if (edit) edit(peer, op, out);
        const std::uint64_t t = next_ticket++;
        pending[t] = Pending{h->now + rtt_s, std::move(out)};
        peak_pending = std::max(peak_pending, pending.size());
        return t;
    }
    std::vector<std::vector<std::uint8_t>> collect(std::uint64_t ticket, std::uint64_t,
                                                   std::optional<std::uint64_t>) override {
        const auto it = pending.find(ticket);
        if (it == pending.end()) return {};
        h->now = std::max(h->now, it->second.at);
        std::vector<std::vector<std::uint8_t>> out = std::move(it->second.frames);
        pending.erase(it);
        return out;
    }
    void drop(std::uint64_t ticket) override { dropped += pending.erase(ticket); }
    void prune_reply(const pb::PathbNode& s, std::uint8_t op, const pb::JoinServeFloors& f,
                     std::vector<std::vector<std::uint8_t>>& out) const {
        if (op == pb::kOpFcGetHeaders) {
            for (std::vector<std::uint8_t>& fr : out) {
                pb::HeadersReply rep;
                if (!pb::decode_fc_headers(fr, 0, 1u << 22, pb::kRuledLaneParams, rep).ok() || rep.first_pos >= f.headers) continue;
                const std::uint64_t cut = std::min<std::uint64_t>(f.headers - rep.first_pos, rep.headers.size());
                rep.headers.erase(rep.headers.begin(), rep.headers.begin() + static_cast<std::ptrdiff_t>(cut));
                rep.first_pos += cut;
                fr = *pb::encode_fc_headers(rep, 1u << 22);
            }
            return;
        }
        std::vector<std::vector<std::uint8_t>> kept;
        for (std::vector<std::uint8_t>& fr : out) {
            pb::CarrierBodyV3 c;
            if (pb::decode_carrier_body_v3(fr.data() + pb::kFrameHeaderBytes, fr.size() - pb::kFrameHeaderBytes,
                                           pb::CarrierLimits{1u << 20, pb::kRuledLaneParams.r_max}, c) == pb::WireError::None) {
                const pb::CarrierNode* n = s.tree().find(pb::receipt_id(c.own));
                if (n != nullptr && n->pos < f.bodies) continue;
            }
            kept.push_back(std::move(fr));
        }
        out = std::move(kept);
    }
    std::uint64_t now_s() const override { return h->now; }
    void wait_until(std::uint64_t t) override { h->now = std::max(h->now, t); }
    std::size_t requests_of(std::uint8_t op) const {
        std::size_t n = 0;
        for (const Logged& l : log) n += l.op == op ? 1 : 0;
        return n;
    }
};

// The canonical miner tx bytes a node builds for its best tip and session k.
inline std::vector<std::uint8_t> coinbase_bytes(Harness& h, std::size_t i, std::size_t k) {
    const std::optional<pb::PathbJob> j = h.job(i, k, 7);
    if (!j) return {};
    return j->miner_tx.prefix;
}

inline std::uint64_t vout_sum(const pb::MinerTx& tx) {
    std::uint64_t s = 0;
    for (const pb::MinerOut& o : tx.outs) s += o.amount;
    return s;
}

}  // namespace pathb_kat
