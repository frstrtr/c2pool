// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// v37_xmr_relay_discovery_kat -- RELAY-DISCOVERY (FB_GETADDR 0x4c / FB_ADDR 0x4d)
// on the Path B relay node
//   D1 PeerBook: learn / good / failed-backoff / bad (never re-learned) /
//      cap (a good entry is never displaced by a candidate) / expiry / order;
//      refused for what an update ends: a good address stays, is asked again
//      up to once an hour and is not handed out; a stranger goes as a silent one
//   D2 five nodes, each knowing ONLY node 0: every node ends linked to >= 3
//      others, learned through FB_ADDR; each of the 6 pairs among n1..n4
//      holds exactly one link
//   D3 a node of ANOTHER pool (another pool identity) offered as a candidate is
//      refused at HELLO, never good, never re-learned from an ADDR
//   D4 restart with node 0 DOWN and no seed: the persisted book alone
//      reconnects the node to its stored peers
//   D5 abuse: an unsolicited FB_ADDR is ignored; a GETADDR flood is throttled;
//      a discovery-OFF node counts 0x4c/0x4d as unknown and keeps the socket
#include <algorithm>
#include <atomic>
#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <thread>

#include "xmr_pathb_relay_test_util.hpp"
#include <c2pool/v37/carrier_net.hpp>

using namespace pathb_relay_test;
using namespace std::chrono_literals;
using c2pool::v37n::CarrierPeerNode;

static pb::PathbRelayOptions dopts(std::vector<u16> dial, bool discovery = true) {
    pb::PathbRelayOptions o = Rig::opts(true, dial);
    o.discovery = discovery;
    o.max_outbound = 8;
    o.addr_reask_ms = 500;
    o.addr_answer_min_ms = 200;
    o.book_save_ms = 300;
    o.connect_timeout_ms = 1000;
    return o;
}

// A discovery node; another_pool: its pool identity differs from the rig's.
struct DNode {
    std::string name;
    std::mutex mtx;
    std::vector<PeerRecord> saved;
    std::unique_ptr<RNode> n;
    DNode(Rig& rig, std::string nm, pb::PathbRelayOptions o, bool another_pool = false) : name(std::move(nm)) {
        o.book_save = [this](const std::vector<PeerRecord>& v) { std::lock_guard<std::mutex> lk(mtx); saved = v; };
        n = rig.make(name, std::move(o), false, another_pool);
    }
    pb::PathbRelayNode& relay() { return n->r(); }
    bool start() { return n->start(); }
    u16 port() const { return n->port(); }
    std::string key() const { return peer_key("127.0.0.1", port()); }
    std::vector<PeerRecord> saved_book() { std::lock_guard<std::mutex> lk(mtx); return saved; }
    std::size_t links() { return n->r().ready_links().size(); }
    std::set<std::string> link_keys() {
        std::set<std::string> s; for (const auto& [k, o] : n->r().ready_links()) { (void)o; s.insert(k); } return s;
    }
};

// Per node of `ns`: the relay address of each HELLO-ok link (a duplicate shows twice).
using LinkRead = std::vector<std::vector<std::string>>;

static std::string graph_of(const std::vector<DNode*>& ns, const LinkRead& links) {
    std::map<std::string, std::string> nm;
    for (auto* n : ns) nm[n->key()] = n->name;
    std::string g;
    for (std::size_t i = 0; i < ns.size(); ++i) {
        g += "      " + ns[i]->name + " -> {";
        bool first = true;
        for (const auto& k : links[i]) { g += (first ? "" : ",") + (nm.count(k) ? nm[k] : k); first = false; }
        g += "}\n";
    }
    return g;
}

static std::string graph(const std::vector<DNode*>& ns) {
    LinkRead v;
    for (auto* n : ns) { const auto s = n->link_keys(); v.emplace_back(s.begin(), s.end()); }
    return graph_of(ns, v);
}

static void d1_book(Checker& C) {
    std::printf("-- D1 PeerBook policy\n");
    PeerBook::Limits L; L.max_entries = 4; L.candidate_ttl_s = 100; L.good_ttl_s = 1000; L.max_fails = 3; L.backoff_base_s = 5;
    PeerBook b(L);
    const u64 T = 1'000'000;
    C(b.learn("10.0.0.1", 1, T, T) && !b.learn("10.0.0.1", 1, T, T), "D1 learn is idempotent (second learn = not new)");
    C(!b.is_good("10.0.0.1", 1), "D1 a learned address is a candidate, NOT good");
    b.mark_good("10.0.0.1", 1, T);
    C(b.is_good("10.0.0.1", 1) && b.good() == 1, "D1 mark_good (HELLO ok, right pool id) -> good");
    C(b.learn("10.0.0.2", 2, T + 50, T), "D1 a future last_seen is clamped to now");
    b.mark_failed("10.0.0.2", 2, T);
    auto dc = b.dial_candidates(8, T + 1, {});
    C(dc.size() == 1 && dc[0].host == "10.0.0.1", "D1 a failed entry backs off (not a dial candidate at +1 s)");
    C(b.dial_candidates(8, T + 6, {}).size() == 2, "D1 ... and is again after the 5 s backoff");
    b.mark_failed("10.0.0.2", 2, T + 6); b.mark_failed("10.0.0.2", 2, T + 20);
    C(!b.contains("10.0.0.2", 2), "D1 max_fails consecutive failures drop the entry");
    b.learn("10.0.0.3", 3, T, T);
    b.mark_bad("10.0.0.3", 3);
    C(!b.contains("10.0.0.3", 3) && !b.learn("10.0.0.3", 3, T, T), "D1 mark_bad (refused at HELLO) erases and is never re-learned");
    b.mark_good("10.0.0.4", 4, T); b.mark_good("10.0.0.5", 5, T); b.mark_good("10.0.0.6", 6, T);
    C(b.size() == 4 && b.good() == 4, "D1 4 good entries fill the cap of 4");
    C(!b.learn("10.0.0.7", 7, T, T) && b.size() == 4, "D1 a full book of good peers is not displaced by a candidate");
    PeerBook c(L);
    for (int i = 0; i < 4; ++i) c.learn("10.1.0." + std::to_string(i), 9, T + i, T + 10);
    C(c.learn("10.1.0.9", 9, T + 9, T + 10) && !c.contains("10.1.0.0", 9) && c.size() == 4,
      "D1 at the cap a fresher candidate evicts the stalest candidate");
    auto s = b.sample_good(2, [](const PeerRecord& r) { return r.port != 4; });
    C(s.size() == 2 && s[0].port != 4 && s[1].port != 4, "D1 sample_good is bounded and honours the filter");
    dc = b.dial_candidates(8, T, {peer_key("10.0.0.5", 5)});
    bool skipped = true; for (const auto& r : dc) skipped = skipped && r.port != 5;
    C(skipped, "D1 dial_candidates skips linked / queued addresses");
    PeerBook e(L);
    e.learn("10.2.0.1", 1, T, T); e.mark_good("10.2.0.2", 2, T);
    C(e.expire(T + 101) == 1 && e.size() == 1 && e.is_good("10.2.0.2", 2), "D1 a stale candidate expires, a good one outlives it");
    C(e.expire(T + 1001) == 1 && e.size() == 0, "D1 a stale good entry expires too");
    PeerBook r(L);
    r.load({PeerRecord{"10.3.0.1", 7, T, T + 5, true, 0}, PeerRecord{"", 1, 0, 0, false, 0}}, T + 1);
    auto rec = r.records();
    C(rec.size() == 1 && rec[0].good && rec[0].last_seen == T + 1, "D1 load: invalid rows skipped, last_seen clamped, good kept");
}

// The book when an address answers with other rules (mark_refused), at the default limits. One round is one dial: the
// address as the HELLO finds it, then the refusal and the end of the dial, or, `end_first`, the other way round.
static void d1_refused(Checker& C) {
    std::printf("-- D1 PeerBook: refused for what an update ends\n");
    const u64 T = 1'000'000;
    const std::string A = "198.51.100.1";
    const PeerBook::Limits lim{};
    const auto any = [](const PeerRecord&) { return true; };
    const auto due = [](const PeerBook& b, const std::string& h, u64 now) {
        for (const auto& r : b.dial_candidates(1024, now, {})) if (r.host == h) return true;
        return false;
    };
    const auto refuse = [&](PeerBook& b, u64 t, bool end_first) {
        const auto was = b.answered(A, 1);
        if (end_first) b.mark_failed(A, 1, t);
        if (was) b.mark_refused(*was, t);
        if (!end_first) b.mark_failed(A, 1, t);
    };
    // the wait after `t` until A is dialed again (2 h: not before that)
    const auto wait = [&](const PeerBook& b, u64 t) {
        u64 n = t;
        while (n < t + 7200 && !due(b, A, n)) ++n;
        return n - t;
    };
    // refusedlate: good at T, then other rules for a day
    PeerBook b;
    b.mark_good(A, 1, T);
    std::vector<u64> dials;
    for (u64 t = T; t <= T + 86400; ++t)
        if (due(b, A, t)) {
            dials.push_back(t - T);
            refuse(b, t, false);
        }
    std::size_t hour = 0, last_hour = 0;
    for (const u64 d : dials) { hour += d <= 3600 ? 1 : 0; last_hour += d > 86400 - 3600 ? 1 : 0; }
    C(hour == 10 && last_hour == 1, "D1 refusedlate: a good address with other rules is dialed 10 times in the first hour (" +
                                        std::to_string(hour) + "), then once an hour (" + std::to_string(last_hour) +
                                        " in the last), " + std::to_string(dials.size()) + " in the day");
    C(b.is_good(A, 1) && !b.is_bad(A, 1) && b.sample_good(8, any).empty(),
      "D1 refusedlate: it stays good in the book and is not handed out while it refuses");
    PeerBook s;   // the book saved and loaded: a restart of this node
    s.load(b.records(), T + 86400);
    C(s.is_good(A, 1) && due(s, A, T + 86400), "D1 refusedlate: saved and loaded, it is dialed at once");
    b.mark_good(A, 1, T + 86401);
    C(b.sample_good(8, any).size() == 1, "D1 refusedlate: after the update it is handed out again");
    refuse(b, T + 86402, false);
    C(wait(b, T + 86402) == 5, "D1 refusedlate: ... and a later refusal waits 5 s again");
    // the same dial in the other order: its end is booked first
    PeerBook o1, o2;
    for (PeerBook* o : {&o1, &o2}) o->mark_good(A, 1, T);
    bool alike = true;
    u64 t9 = T;
    for (int k = 0; k < 9; ++k) {
        refuse(o1, t9, false);
        refuse(o2, t9, true);
        const u64 w1 = wait(o1, t9), w2 = wait(o2, t9);
        alike = alike && w1 == w2 && o1.records() == o2.records() && o1.is_good(A, 1);
        t9 += w1;
    }
    C(alike && t9 - T == 2555, "D1 refusedlate: nine dials, the refusal before or after their end: the same book and the same "
                               "next try (the tenth after " + std::to_string(t9 - T) + " s: 2555)");
    // an address that was silent before it refused (down for its update): one to seven failures are booked already
    std::string waits;
    bool kept = true;
    for (std::uint32_t before = 1; before < lim.max_fails; ++before) {
        PeerBook p1, p2;
        for (PeerBook* p : {&p1, &p2}) {
            p->mark_good(A, 1, T);
            for (std::uint32_t i = 0; i < before; ++i) p->mark_failed(A, 1, T);
        }
        refuse(p1, T, false);
        refuse(p2, T, true);
        const u64 w1 = wait(p1, T), w2 = wait(p2, T);
        kept = kept && p1.is_good(A, 1) && p1.records() == p2.records() && w1 == w2 && w1 == lim.backoff_base_s << before &&
               p1.sample_good(8, any).empty() && p2.sample_good(8, any).empty();
        waits += " " + std::to_string(w1) + "/" + std::to_string(w2);
    }
    C(kept, "D1 refusedlate: silent before it refused, up to seven times: kept in both orders, the later of the two next tries (" +
                waits + " )");
    // it goes silent afterwards: out after max_fails, at the pace of its last refusal (the ninth: 1,280 s)
    std::vector<u64> silent;
    for (u64 t = T + 3600; t <= T + 20 * 3600 && o1.contains(A, 1); ++t)
        if (due(o1, A, t)) { silent.push_back(t); o1.mark_failed(A, 1, t); }
    const u64 span = silent.empty() ? 0 : silent.back() - silent.front();
    C(silent.size() == 8 && span == 7 * 1280 && !o1.contains(A, 1),
      "D1 refusedlate: silent after it refused: out after 8 dials (" + std::to_string(silent.size()) + ") in " +
          std::to_string(span) + " s (8960)");
    // the order of the dials, and 30 days
    PeerBook q;
    q.mark_good(A, 1, T + 10);
    refuse(q, T + 10, false);
    q.learn("198.51.100.2", 2, T, T);
    const auto dc = q.dial_candidates(8, T + 3600, {});
    C(dc.size() == 2 && dc[0].host == "198.51.100.2" && dc[1].host == A, "D1 refusedlate: an address that refused is dialed after all others");
    C(q.expire(T + 11 + 30 * 86400) == 2 && q.size() == 0, "D1 refusedlate: unseen for 30 days it goes as any good address");
    // refusedstranger: never good: as a silent address
    PeerBook g;
    g.learn(A, 1, T, T);
    std::size_t n = 0;
    for (u64 t = T; t <= T + 3600 && g.contains(A, 1); ++t)
        if (due(g, A, t)) { ++n; refuse(g, t, n % 2 == 0); }
    C(n == 8 && !g.contains(A, 1) && g.learn(A, 1, T + 3600, T + 3600),
      "D1 refusedstranger: an address never good is out after 8 refused dials (" + std::to_string(n) + ") and may be learned again");
}

int main() {
    Checker C;
    std::printf("== v37_xmr_relay_discovery_kat ==\n");
    d1_book(C);
    d1_refused(C);

    Rig rig;
    std::printf("-- D2 five nodes, each knowing only node 0\n");
    auto n0 = std::make_unique<DNode>(rig, "n0", dopts({}));
    C(n0->start(), "D2 n0 starts (listens, dials nobody)");
    std::vector<std::unique_ptr<DNode>> ns;
    for (int i = 1; i <= 4; ++i) {
        ns.push_back(std::make_unique<DNode>(rig, "n" + std::to_string(i), dopts({n0->port()})));
        C(ns.back()->start(), "D2 n" + std::to_string(i) + " starts, --relay-peer = n0 only");
    }
    std::vector<DNode*> all{n0.get()};
    for (auto& n : ns) all.push_back(n.get());
    const auto t0 = std::chrono::steady_clock::now();
    const bool meshed = wait_until([&] { for (auto* n : all) if (n->links() < 3) return false; return true; }, 30000ms, 50ms);
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    std::printf("    graph after %lld ms:\n%s", (long long)ms, graph(all).c_str());
    C(meshed, "D2 every node linked to >= 3 others within 30 s");
    // Every link not to n0 exists because some node learned the other's address
    // from an FB_ADDR and dialed it (a node may end with only INBOUND learned
    // links: its peers dialed it first).
    // ">= 3 links each" holds once n1..n4 form a ring, before the last learned
    // dials finish; and two nodes that dial each other at once hold both links
    // until the dialer of the higher nonce closes its own (dup_link_rule). Both
    // finish asynchronously, so D2 polls, bounded, until ONE reading of every
    // node's HELLO-ok links shows each of the 6 pairs among n1..n4 joined by
    // exactly one link. The pairs are counted from that reading, not from
    // disc_dial_ok (a dial attempt, counted before the duplicate rule runs).
    // A duplicate still open at the bound fails D2 (#1885). The checks and
    // the printout use that same, last reading.
    auto read_links = [&] {
        LinkRead v;
        for (auto* n : all) {
            std::vector<std::string> k;
            for (const auto& [a, o] : n->relay().ready_links()) { (void)o; k.push_back(a); }
            v.push_back(std::move(k));
        }
        return v;
    };
    // links between all[i] and all[j] as each end sees them
    auto nlinks = [&](const LinkRead& r, std::size_t i, std::size_t j) {
        return (std::size_t)std::count(r[i].begin(), r[i].end(), all[j]->key());
    };
    LinkRead snap;
    int linked_pairs = 0, dup_pairs = 0;
    auto one_per_pair = [&] {
        snap = read_links();
        linked_pairs = 0; dup_pairs = 0;
        for (std::size_t i = 1; i < all.size(); ++i)
            for (std::size_t j = i + 1; j < all.size(); ++j) {
                const std::size_t a = nlinks(snap, i, j), b = nlinks(snap, j, i);
                if (a >= 1 && b >= 1) ++linked_pairs;
                if (a > 1 || b > 1) ++dup_pairs;
            }
        return dup_pairs == 0 && linked_pairs >= 6;
    };
    const auto t2 = std::chrono::steady_clock::now();
    (void)wait_until(one_per_pair, 15000ms, 50ms);
    std::printf("    D2 settle wait %lld ms\n",
                (long long)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t2).count());
    bool via_addr = true;
    for (auto& n : ns) via_addr = via_addr && n->relay().stats().addr_learned.load() >= 3;
    if (!(via_addr && linked_pairs >= 6 && dup_pairs == 0)) {
        std::printf("    D2 last reading (%d of 6 pairs linked, %d with a duplicate):\n%s", linked_pairs, dup_pairs,
                    graph_of(all, snap).c_str());
        for (std::size_t i = 1; i < all.size(); ++i)
            for (std::size_t j = i + 1; j < all.size(); ++j)
                std::printf("      %s-%s: %zu link(s) at %s, %zu at %s\n", all[i]->name.c_str(), all[j]->name.c_str(),
                            nlinks(snap, i, j), all[i]->name.c_str(), nlinks(snap, j, i), all[j]->name.c_str());
    }
    C(via_addr, "D2 n1..n4 each learned >= 3 addresses via FB_ADDR");
    C(linked_pairs >= 6, "D2 HELLO-ok links join all 6 pairs among n1..n4 (distinct pairs, one reading)");
    C(dup_pairs == 0, "D2 one link per node pair: no duplicate open at the 15 s bound (#1885)");
    for (auto* n : all) std::printf("    %s %s\n", n->name.c_str(), n->relay().disc_describe().c_str());

    std::printf("-- D3 another pool's node offered as a candidate\n");
    DNode X(rig, "X", dopts({}), /*another_pool=*/true);
    C(X.start(), "D3 X (another pool identity) starts");
    pb::PathbRelayOptions oy = dopts({n0->port()});
    oy.seeds.emplace_back("127.0.0.1", X.port());
    DNode Y(rig, "Y", oy);
    C(Y.start(), "D3 Y starts with X as a SEED candidate (the bootstrap seam)");
    // D3 waits up to 57 s for the bad mark.
    const auto d3_mark_wait = 57000ms;
    C(wait_until([&] { return Y.relay().book().is_bad("127.0.0.1", X.port()); }, d3_mark_wait, 50ms), "D3 Y dialed X, X refused at HELLO -> marked bad");
    C(!Y.relay().book().is_good("127.0.0.1", X.port()) && !Y.relay().book().contains("127.0.0.1", X.port()),
      "D3 X is never good and not in Y's book");
    C(!const_cast<PeerBook&>(Y.relay().book()).learn("127.0.0.1", X.port(), 1, 2), "D3 an FB_ADDR naming X cannot re-learn it");
    bool nobody = true;
    for (auto* n : all) nobody = nobody && !n->relay().book().is_good("127.0.0.1", X.port());
    C(nobody && X.links() == 0, "D3 no node of the pool holds X as good; X has no link");
    const auto t3 = std::chrono::steady_clock::now();
    const bool saved_clean = wait_until([&] {
        for (const auto& r : Y.saved_book()) if (r.port == X.port()) return false;
        return true;
    }, 1500ms, 50ms);
    std::printf("    D3 wait %lld ms\n",
                (long long)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t3).count());
    C(saved_clean, "D3 Y's persisted book does not contain X");

    std::printf("-- D4 restart n3 with n0 DOWN, no seed: the persisted book alone\n");
    std::vector<PeerRecord> stored;
    std::size_t good = 0;
    const auto t4 = std::chrono::steady_clock::now();
    (void)wait_until([&] {
        stored = ns[2]->saved_book();
        good = 0; for (const auto& r : stored) good += r.good ? 1 : 0;
        return good >= 3;
    }, 1500ms, 50ms);
    std::printf("    D4 wait %lld ms\n",
                (long long)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t4).count());
    std::printf("    n3 persisted %zu entries, %zu good\n", stored.size(), good);
    C(good >= 3, "D4 n3 persisted >= 3 good peers");
    n0->relay().stop();
    ns[2]->relay().stop();
    ns[2].reset();
    pb::PathbRelayOptions o3 = dopts({n0->port()});   // its --relay-peer (n0) is DOWN
    o3.book_load = stored;
    DNode n3b(rig, "n3'", o3);
    C(n3b.start(), "D4 n3' starts with the stored book, n0 down");
    C(wait_until([&] { return n3b.links() >= 2; }, 20000ms, 50ms), "D4 n3' reconnects to >= 2 stored peers without n0 / any seed");
    std::printf("    n3' links: "); for (const auto& k : n3b.link_keys()) std::printf("%s ", k.c_str()); std::printf("\n");
    C(!n3b.link_keys().count(n0->key()), "D4 n0 is not among them (it is down)");

    std::printf("-- D5 abuse limits + a discovery-OFF peer\n");
    pb::PathbRelayOptions oz = dopts({});
    oz.addr_reask_ms = 60000; oz.addr_answer_min_ms = 5000;
    DNode Z(rig, "Z", oz);
    C(Z.start(), "D5 Z starts (re-ask 60 s, one answer per 5 s)");
    DNode* tgt = &Z;
    CarrierPeerNode raw;
    std::atomic<int> addr_rx{0}, getaddr_rx{0};
    raw.set_inbound_from([&](CarrierPeerNode::PeerId, const std::vector<u8>& f) {
        if (!f.empty() && f[0] == FB_ADDR) addr_rx++;
        if (!f.empty() && f[0] == FB_GETADDR) getaddr_rx++;
    });
    const auto pid = raw.add_peer_id("127.0.0.1", tgt->port());
    C(pid != 0, "D5 a raw client connects to Z");
    raw.send_to(pid, tgt->n->hello_bytes(0x5eed, 0));
    C(wait_until([&] { return getaddr_rx.load() == 1; }, 3000ms), "D5 Z asks the new peer for addresses once (FB_GETADDR after HELLO ok)");
    raw.send_to(pid, encode_addr(0, {}));   // the solicited answer: nothing known
    std::this_thread::sleep_for(300ms);
    C(tgt->relay().stats().addr_rx.load() == 1, "D5 the solicited (empty) FB_ADDR is taken");
    const u64 before = tgt->relay().stats().addr_unsolicited.load();
    const std::size_t book_before = tgt->relay().book().size();
    AddrEntry e; addr_entry_of("127.0.0.1", 1, 0, e);
    std::vector<AddrEntry> flood;
    for (int i = 1; i <= 200; ++i) { e.port = static_cast<u16>(20000 + i); flood.push_back(e); }
    raw.send_to(pid, encode_addr(0, flood));
    std::this_thread::sleep_for(300ms);
    C(tgt->relay().stats().addr_unsolicited.load() == before + 1 && tgt->relay().book().size() == book_before,
      "D5 an unsolicited FB_ADDR (200 entries) is ignored: nothing learned");
    for (int i = 0; i < 5; ++i) raw.send_to(pid, encode_getaddr(0, 64));
    std::this_thread::sleep_for(400ms);
    C(addr_rx.load() == 1 && tgt->relay().stats().getaddr_throttled.load() >= 4, "D5 a GETADDR burst of 5 gets ONE answer (rest throttled)");
    raw.stop();
    DNode off(rig, "off", dopts({}, /*discovery=*/false));
    C(off.start(), "D5 a discovery-OFF node starts");
    CarrierPeerNode raw2;
    const auto p2 = raw2.add_peer_id("127.0.0.1", off.port());
    raw2.send_to(p2, off.n->hello_bytes(0x5eee, 0));
    std::this_thread::sleep_for(300ms);
    raw2.send_to(p2, encode_getaddr(0, 8));
    raw2.send_to(p2, encode_addr(0, {}));
    std::this_thread::sleep_for(300ms);
    C(off.relay().stats().unknown_opcodes.load() == 2 && off.relay().ready_peers().size() == 1,
      "D5 discovery OFF: 0x4c/0x4d counted unknown, socket kept");
    raw2.stop();
    return C.done("v37_xmr_relay_discovery_kat");
}
