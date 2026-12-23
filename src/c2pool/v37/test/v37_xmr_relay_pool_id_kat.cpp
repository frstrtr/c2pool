// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// v37_xmr_relay_pool_id_kat -- the C23 pool identity in the Path B HELLO head (impl/xmr/pathb/pathb_hello.hpp)
// and the Path B relay node's refusal of another pool:
//   P1  wire: the head carries pool_id = pool_id_of(network, chain_id, pool_genesis) at bytes [11, 43) and the
//       frame round-trips; the pool_id moves with the network, the chain_id, the derived genesis (block hash,
//       headline) and the raw genesis; pathb_hello_check refuses another network / chain_id / pool_id as
//       TAG_MISMATCH naming the field with both values, and accepts the same identity
//   P2  live: three loopback Path B relay nodes; A and B of one pool, X of another (B dials A, X dials A and B):
//       A and B link, X ends with no ready link; the refusal "TAG_MISMATCH field=pool_id" is logged by A, B and X
//       and counted (hello_tag_mismatch) on each
//   P3  nothing crosses: a carrier mined at X never reaches A or B; a carrier mined at A reaches B
//   P4  live: a program of the same pool whose list of rules lacks the first share's bounds: A refuses its HELLO and
//       it refuses A's, each with "LANE_RULES_MISMATCH refused field=fresh_max"; no strike, no ban
//   P5  live: the link of a refused HELLO ends before the node judges it (the other side refuses first and closes): the
//       refusal is logged and counted all the same, once; no strike, no ban; a link of A's own pool is not touched
#include <atomic>
#include <chrono>
#include <cstdio>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "xmr_pathb_relay_test_util.hpp"
#include "c2pool/v37/carrier_net.hpp"
#include "impl/xmr/pathb/pathb_pool_identity.hpp"
#include "impl/xmr/pathb/test/pathb_kat_old_rules.hpp"

using namespace pathb_relay_test;
using namespace std::chrono_literals;
using c2pool::v37n::CarrierPeerNode;

static void p1_wire(Checker& C) {
    std::printf("-- P1 the C23 pool identity in the Path B HELLO head\n");
    pb::GenesisSpec g;
    g.height = 3000000;
    g.block_hash = pk::seq32(0x21);
    g.headline = "pool one";
    const pb::PoolIdentity id = pb::identity_derived(pb::LaneNet::Stagenet, 0, g);
    C(id.pool_id == pb::pool_id_of(pb::LaneNet::Stagenet, 0, pb::pool_genesis_derived(g.block_hash, g.headline)),
      "P1 the derived identity's pool_id = pool_id_of(network, chain_id, pool_genesis_derived(hash, headline))");

    Rig rig;
    std::unique_ptr<RNode> a = rig.make("A", Rig::opts(false));
    pb::PathbHello h = a->r().with_node([](pb::PathbNode& n) { return n.our_hello(0x1111, 4242); });
    h.network = static_cast<std::uint8_t>(id.network);
    h.chain_id = id.chain_id;
    h.pool_id = id.pool_id;
    const std::optional<std::vector<u8>> f = pb::encode_pathb_hello(h);
    C(f && f->size() >= 43 && std::equal(id.pool_id.begin(), id.pool_id.end(), f->begin() + 11),
      "P1 the head carries the pool_id at bytes [11, 43)");
    const pb::PathbHelloDecode d = f ? pb::decode_pathb_hello(*f) : pb::PathbHelloDecode{};
    C(f && d.error == pb::HelloError::None && d.hello == h, "P1 the frame round-trips");
    const pb::Hash32 node_pool = a->r().with_node([](pb::PathbNode& n) { return n.our_hello(1, 0).pool_id; });
    C(node_pool == rig.net.pool_id, "P1 a node's HELLO carries its configured pool identity");

    pb::GenesisSpec g2 = g;
    g2.headline = "pool two";
    pb::GenesisSpec g3 = g;
    g3.block_hash[0] ^= 1;
    const pb::Hash32 raw = pb::identity_raw(pb::LaneNet::Stagenet, 0, pb::default_pool_genesis(pb::LaneNet::Stagenet), 1).pool_id;
    C(pb::identity_derived(pb::LaneNet::Testnet, 0, g).pool_id != id.pool_id &&
              pb::identity_derived(pb::LaneNet::Stagenet, 1, g).pool_id != id.pool_id &&
              pb::identity_derived(pb::LaneNet::Stagenet, 0, g2).pool_id != id.pool_id &&
              pb::identity_derived(pb::LaneNet::Stagenet, 0, g3).pool_id != id.pool_id && raw != id.pool_id,
      "P1 the pool_id moves with the network, the chain_id, the headline, the block hash and the raw genesis");

    const auto chk = [&](const pb::PathbHello& theirs) { return pb::pathb_hello_check(h, theirs, std::nullopt, 0, 0); };
    pb::PathbHello other = h;
    other.node_nonce = 0x2222;
    const pb::HelloCheck same = chk(other);
    C(same.verdict == pb::HelloVerdict::Accept, "P1 the same identity is accepted");
    other.pool_id = pb::identity_derived(pb::LaneNet::Stagenet, 0, g2).pool_id;
    const pb::HelloCheck cp = chk(other);
    C(cp.verdict == pb::HelloVerdict::Refuse && cp.reason == pb::HelloReason::PoolId &&
              cp.text == "TAG_MISMATCH field=pool_id ours=" + hex(h.pool_id) + " theirs=" + hex(other.pool_id),
      "P1 another pool_id: " + cp.text.substr(0, 40));
    other = h;
    other.node_nonce = 0x2222;
    other.chain_id = 9;
    const pb::HelloCheck cc = chk(other);
    C(cc.verdict == pb::HelloVerdict::Refuse && cc.reason == pb::HelloReason::ChainId &&
              cc.text == "TAG_MISMATCH field=chain_id ours=0 theirs=9",
      "P1 another chain_id: " + cc.text);
    other = h;
    other.node_nonce = 0x2222;
    other.network = static_cast<std::uint8_t>(pb::LaneNet::Testnet);
    const pb::HelloCheck cn = chk(other);
    C(cn.verdict == pb::HelloVerdict::Refuse && cn.reason == pb::HelloReason::Network &&
              cn.text == "TAG_MISMATCH field=network ours=2 theirs=1",
      "P1 another network: " + cn.text);
}

static void p2_p3_live(Checker& C) {
    std::printf("-- P2 live: another pool's node is refused at HELLO in both directions\n");
    Rig rig;
    std::unique_ptr<RNode> A = rig.make("A", Rig::opts(true), /*launch=*/true);
    C(A->start(), "P2 A starts");
    std::unique_ptr<RNode> B = rig.make("B", Rig::opts(true, {A->port()}));
    C(B->start(), "P2 B starts, dials A");
    std::unique_ptr<RNode> X = rig.make("X", Rig::opts(false, {A->port(), B->port()}), /*launch=*/true,
                                        /*another_pool=*/true);
    C(X->start(), "P2 X (another pool identity) starts, dials A and B");
    C(wait_until([&] { return A->r().ready_links().size() == 1 && B->r().ready_links().size() == 1; }, 15000ms),
      "P2 A and B link");
    const std::string tag = "TAG_MISMATCH field=pool_id";
    C(wait_until([&] { return A->count_logs(tag) >= 1 && B->count_logs(tag) >= 1 && X->count_logs(tag) >= 2; }, 15000ms),
      "P2 the refusal is logged by A, B and X (X: once per dial)");
    std::this_thread::sleep_for(300ms);
    C(X->r().ready_links().empty(), "P2 X has no ready link");
    C(A->st().hello_tag_mismatch.load() >= 1 && B->st().hello_tag_mismatch.load() >= 1 &&
              X->st().hello_tag_mismatch.load() >= 2,
      "P2 hello_tag_mismatch counted on A, B and X");
    std::printf("    %s\n", A->first_log(tag).substr(0, 140).c_str());
    std::printf("    %s\n", X->first_log(tag).substr(0, 140).c_str());

    std::printf("-- P3 nothing crosses\n");
    const pb::Hash32 a0 = A->best(), b0 = B->best();
    C(rig.mine(*X, 0, 0x9100).action == pb::NodeAction::Placed, "P3 X mines a carrier on its own pool");
    std::this_thread::sleep_for(500ms);
    C(A->best() == a0 && B->best() == b0 && A->best() != X->best(), "P3 X's carrier reaches neither A nor B");
    C(rig.mine(*A, 1, 0x9200).action == pb::NodeAction::Placed, "P3 A mines a carrier");
    C(wait_until([&] { return B->best() == A->best(); }, 10000ms), "P3 A's carrier reaches B");
    C(X->best() != A->best(), "P3 ... and not X");
}

static void p4_old_rules(Checker& C) {
    std::printf("-- P4 live: a program whose list of rules lacks the first share's bounds\n");
    Rig rig;
    std::unique_ptr<RNode> A = rig.make("A", Rig::opts(true), /*launch=*/true);
    C(A->start(), "P4 A starts");
    CarrierPeerNode raw;  // the other program
    std::mutex m;
    std::vector<u8> his;  // A's HELLO as it arrives there
    std::atomic<bool> got{false}, dropped{false};
    raw.set_on_peer_event([&](CarrierPeerNode::PeerId, bool up) { if (!up) dropped = true; });
    raw.set_inbound_from([&](CarrierPeerNode::PeerId, const std::vector<u8>& f) {
        if (f.empty() || f[0] != pb::kHelloOpcode) return;
        std::lock_guard<std::mutex> lk(m);
        his = f;
        got = true;
    });
    const auto pid = raw.add_peer_id("127.0.0.1", A->port());
    C(pid != 0 && wait_until([&] { return got.load(); }, 5000ms), "P4 the other program dials A and has A's HELLO");
    const std::uint64_t nonce = A->r().node_nonce() ^ 0x5151ull;
    pb::PathbHello h = A->r().with_node([&](pb::PathbNode& n) { return n.our_hello(nonce, 0); });
    h.tail.rules = pk::old_rules_block(h.tail.rules);
    const std::optional<std::vector<u8>> f = pb::encode_pathb_hello(h);
    C(f && raw.send_to(pid, *f), "P4 it sends its own HELLO: the same pool, its list without the bounds");
    const std::string text = "LANE_RULES_MISMATCH refused field=fresh_max";
    const std::string line = "HELLO REFUSED: " + text + " -> drop";
    const bool refused = wait_until([&] { return A->count_logs(line) == 1 && dropped.load(); }, 5000ms);
    C(refused, "P4 A refuses it and ends the link: " + A->first_log("HELLO REFUSED"));
    C(A->st().hello_rules_mismatch.load() == 1 && A->st().hello_ok.load() == 0 && A->st().strikes.load() == 0 &&
              A->st().bans.load() == 0,
      "P4 counted as a mismatch of the rules; no strike, no ban");
    std::vector<u8> seen;
    {
        std::lock_guard<std::mutex> lk(m);
        seen = his;
    }
    const pb::PathbHelloDecode d = pb::decode_pathb_hello(seen);
    const std::string back = pk::old_rules_answer(d.hello.tail.rules);
    C(d.error == pb::HelloError::None && back == text, "P4 the other program refuses A with the same line: " + back);
    raw.stop();
}

// Two pools refuse each other at once, and each closes the link after its refusal. A's reader posts X's HELLO to A's
// owner and then reads the link's end, which takes the link's record there and then: an owner that comes later finds
// the HELLO of a link that is gone. Here the end comes first by order: the test holds A's node lock, and the HELLO of a
// link of A's own pool, posted before X's, waits for it at the head of the owner's queue.
static void p5_link_gone_first(Checker& C) {
    std::printf("-- P5 live: the link of a refused HELLO ends before the node judges it\n");
    constexpr std::chrono::milliseconds kWait = 5000ms;
    Rig rig;
    pb::PathbRelayOptions o = Rig::opts(true);
    o.hello_timeout_ms = static_cast<std::uint32_t>(5 * kWait.count());  // a HELLO is judged after at most four waits
    std::unique_ptr<RNode> A = rig.make("A", o, /*launch=*/true);
    C(A->start(), "P5 A starts");
    std::atomic<int> got{0};
    CarrierPeerNode raw;  // the links' other end: X, of another pool, and a node of A's pool
    raw.set_inbound_from([&](CarrierPeerNode::PeerId, const std::vector<u8>& f) {
        if (!f.empty() && f[0] == pb::kHelloOpcode) ++got;
    });
    const auto other = raw.add_peer_id("127.0.0.1", A->port());
    const auto same = raw.add_peer_id("127.0.0.1", A->port());
    C(other != 0 && same != 0 && wait_until([&] { return got.load() == 2; }, kWait), "P5 two links have A's HELLO");
    const std::uint64_t nonce = A->r().node_nonce();
    const std::vector<u8> right = A->hello_bytes(nonce ^ 1, 0);
    pb::PathbHello h = A->r().with_node([&](pb::PathbNode& n) { return n.our_hello(nonce ^ 2, 0); });
    h.pool_id = rig.other_pool;
    const std::vector<u8> wrong = pb::encode_pathb_hello(h).value_or(std::vector<u8>{});
    const std::string refused = "HELLO REFUSED";
    bool ordered = false;
    std::size_t early = 0;
    A->r().with_node([&](pb::PathbNode&) {  // the owner waits in the first HELLO
        ordered = raw.send_to(same, right) &&
                  wait_until([&] { return A->links.handled(pb::kHelloOpcode) == 1; }, kWait) &&
                  raw.send_to(other, wrong) &&
                  wait_until([&] { return A->links.handled(pb::kHelloOpcode) == 2; }, kWait);
        raw.disconnect(other);
        ordered = ordered && wait_until([&] { return A->links.downs() == 1; }, kWait);
        early = A->count_logs(refused);
    });
    C(ordered && early == 0, "P5 X's HELLO waits at A, its link has ended, nothing is said yet");
    const auto third = raw.add_peer_id("127.0.0.1", A->port());  // A's HELLO to it stands behind X's in the queue
    C(third != 0 && wait_until([&] { return got.load() == 3; }, kWait), "P5 A's owner is past X's HELLO");
    C(A->count_logs(refused + " (link gone): TAG_MISMATCH field=pool_id") == 1,
      "P5 A says all the same that it refused X");
    C(A->count_logs(refused) == 1 && A->st().hello_tag_mismatch.load() == 1 && A->st().hello_rejected.load() == 1 &&
              A->st().strikes.load() == 0 && A->st().bans.load() == 0,
      "P5 one line, one count as another pool; no strike, no ban");
    C(A->r().ready_links().size() == 1 && A->st().hello_ok.load() == 1, "P5 the link of A's own pool is ready");
    std::printf("    %s\n", A->first_log(refused).substr(0, 140).c_str());
    raw.stop();
}

int main() {
    Checker C;
    std::printf("== v37_xmr_relay_pool_id_kat ==\n");
    p1_wire(C);
    p2_p3_live(C);
    p4_old_rules(C);
    p5_link_gone_first(C);
    return C.done("v37_xmr_relay_pool_id_kat");
}
