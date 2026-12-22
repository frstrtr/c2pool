// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Share relay of Dash Core v24 version 2 asset unlocks
// (src/impl/dash/tx_wire_identity.hpp, NodeImpl::send_shares).
//
// The rule: a share whose new-transaction list names a version 2 asset unlock
// by its stable txid is not pushed to peers whose subversion does not start
// with "c2pool"; they fetch it by sharereq.
//
// A version 2 unlock's txid (CTransaction::GetHash, dash_txid) zeroes its
// quorum signing info; the SHA256d of all of its bytes is its instance hash.
//
//   * on the real bytes of testnet block 1599900 (Dash Core 24.0.2, 11 version 2
//     unlocks): dashd's txid equals the instance hash for every tx but a
//     version 2 unlock; an instance-keyed peer finds every tx under its txid
//     except those unlocks, which it finds only under their instance hash;
//   * a real version 1 unlock payload is found under its txid, and the same
//     payload re-versioned to 2 is not;
//   * resolving a share's ids needs every id held and findable;
//   * only a subversion starting with "c2pool" keys by txid;
//   * the REAL NodeImpl::send_shares over a REAL loopback socket:
//       - an instance-keyed peer is not pushed a share that lists a version 2
//         unlock by its txid: no shares frame, remember_tx body or forget_tx
//         carries it. A share of ordinary txs in the same call still goes out
//         with its full remember/forget bracket;
//       - a c2pool peer is pushed both, with the unlock in the bracket;
//       - an instance-keyed peer is pushed a share that lists the unlock by
//         its instance hash (an id that peer derives from the body);
//   * the REAL broadcast_share with several loopback peers: a share listing a
//     version 2 unlock by its txid is counted as sent (marked) when a c2pool
//     peer is pushed it, and stays unmarked when every peer is non-c2pool;
//   * the REAL Legacy sharereq handler serves that withheld share to a
//     non-c2pool peer: a good sharereply that carries the share and no tx body.
//
// Folded into the existing `test_dash_node` target.

#include "dash_socket_harness.hpp"

#include <impl/dash/node.hpp>
#include <impl/dash/config.hpp>
#include <impl/dash/messages.hpp>
#include <impl/dash/share.hpp>
#include <impl/dash/tx_wire_identity.hpp>
#include <impl/dash/coin/block.hpp>
#include <impl/dash/coin/dash_txid.hpp>
#include <impl/dash/coin/transaction.hpp>

#include <btclibs/util/strencodings.h>

#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "data/dash_block_testnet_1599900.inc"
#include "data/dash_block_testnet_txids_1599900_1599924.inc"

namespace {

using namespace dash_socket_harness;
using dash::coin::MutableTransaction;

struct RealBlock {
    dash::coin::BlockType block;
    std::vector<uint256>  txids;   // dashd's, block order, coinbase first
};

const RealBlock& block_1599900()
{
    static const RealBlock b = [] {
        RealBlock r;
        std::string h;
        for (const char* p = kDashBlockTestnet1599900; *p; ++p)
            if (*p != '\n' && *p != '\r') h.push_back(*p);
        PackStream ps(ParseHex(h));
        ps >> r.block;
        for (const char* t : kDashBlockTestnet1599900Txids) r.txids.push_back(uint256S(t));
        return r;
    }();
    return b;
}

// The index (>= 1) of the first non-coinbase tx that is / is not a version 2 unlock.
size_t first_index(const RealBlock& b, bool v2_unlock)
{
    for (size_t i = 1; i < b.block.m_txs.size(); ++i)
        if (dash::coin::is_asset_unlock_with_stable_txid(b.block.m_txs[i]) == v2_unlock)
            return i;
    return 0;
}

std::vector<std::byte> tx_bytes(const MutableTransaction& tx)
{
    auto ps = ::pack(tx);
    auto sp = ps.get_span();
    return {sp.begin(), sp.end()};
}

bool payload_contains(const Frame& f, const std::byte* needle, std::size_t len)
{
    return std::search(f.payload.begin(), f.payload.end(), needle, needle + len)
           != f.payload.end();
}

bool payload_contains(const Frame& f, const std::vector<std::byte>& needle)
{
    return payload_contains(f, needle.data(), needle.size());
}

bool payload_contains(const Frame& f, const uint256& h)
{
    return payload_contains(f, reinterpret_cast<const std::byte*>(h.data()), 32);
}

// A real version 1 asset unlock payload (testnet tx cb39c385..., block
// 1,578,005; test_dash_v24_cbtx.cpp): 145 bytes, payload version 1.
MutableTransaction real_v1_unlock()
{
    MutableTransaction tx;
    tx.version = 3;
    tx.type = 9;
    tx.extra_payload = ParseHex(
        "016408000000000000be00000014141800863d622fc805c73f1dc89a18ab30ed04f736f4cd4b2328e460bd2ed7"
        "0501000084651a73098bbb4c45e978a284819bbe447d2cbd91780641017170216c7fa722467c29b14c0393e4"
        "8f3e3010d2ca0a9402b7a9bb736f4c399194e627687ff62c582769ae50076fde741c194932ff8f68d30621a4"
        "2db5f8bd2ee8182f68786357");
    return tx;
}

dash::ShareType make_share(const uint256& hash, std::vector<uint256> new_tx_hashes)
{
    auto* share = new dash::DashShare();
    share->m_hash = hash;
    share->m_new_transaction_hashes = std::move(new_tx_hashes);
    dash::ShareType st;
    st = share;
    return st;
}

// One node, one peer that completed the version handshake with `subversion`.
// Frames the handshake wrote are drained before the test registers templates,
// so the standing seed is empty and every referenced tx rides the bracket.
struct RelayRig {
    LoopbackPair pair;
    StubCommunicator stub;
    dash::Config cfg{"dash-stable-unlock-relay-kat"};
    std::unique_ptr<dash::NodeImpl> node;
    dash::NodeImpl::peer_ptr peer;
    std::unique_ptr<IoThread> io;

    RelayRig(std::uint64_t nonce, const std::string& subversion)
    {
        cfg.pool()->m_prefix = test_prefix();
        node = std::make_unique<dash::NodeImpl>(&pair.ioc_node, &cfg);
        peer = make_socket_peer(pair, stub);
        io = std::make_unique<IoThread>(pair.ioc_node);
        const auto type = node->handle_version(make_version(nonce, subversion), peer);
        EXPECT_TRUE(type.has_value()) << "handshake must be accepted at the cold floor";
        (void)read_frames(*pair.theirs, std::chrono::milliseconds(300));
    }

    std::vector<Frame> frames() { return read_frames(*pair.theirs, std::chrono::milliseconds(400)); }

    ~RelayRig() { io->stop(pair.ioc_node); }
};

} // namespace

// ── pure: tx_wire_identity.hpp on real bytes ────────────────────────────────

TEST(DashTxWireIdentity, RealBlockIdsDifferOnlyForVersion2Unlocks)
{
    const RealBlock& b = block_1599900();
    ASSERT_EQ(b.block.m_txs.size(), b.txids.size());
    size_t v2 = 0;
    for (size_t i = 0; i < b.block.m_txs.size(); ++i) {
        const auto& tx = b.block.m_txs[i];
        const uint256 txid = b.txids[i];
        const uint256 inst = dash::coin::dash_instance_hash(tx);
        ASSERT_EQ(dash::coin::dash_txid(tx), txid) << "tx " << i << ": dash_txid vs dashd";
        EXPECT_TRUE(dash::instance_keyed_peer_finds(inst, tx))
            << "tx " << i << ": every tx is found under the SHA256d of its bytes";
        if (dash::coin::is_asset_unlock_with_stable_txid(tx)) {
            ++v2;
            EXPECT_NE(txid, inst) << "tx " << i;
            EXPECT_FALSE(dash::instance_keyed_peer_finds(txid, tx))
                << "tx " << i << ": an instance-keyed peer cannot find a version 2 "
                                 "unlock under its stable txid";
            EXPECT_FALSE(dash::instance_keyed_peer_finds(txid, dash::coin::Transaction(tx)))
                << "tx " << i << ": the same through the immutable form m_known_txs holds";
        } else {
            EXPECT_EQ(txid, inst) << "tx " << i;
            EXPECT_TRUE(dash::instance_keyed_peer_finds(txid, tx)) << "tx " << i;
        }
    }
    EXPECT_EQ(v2, 11u);
}

TEST(DashTxWireIdentity, Version1UnlockIsFoundUnderItsTxid)
{
    const MutableTransaction v1 = real_v1_unlock();
    ASSERT_EQ(v1.extra_payload.size(), 145u);
    ASSERT_TRUE(dash::coin::is_asset_unlock_payload(v1));
    ASSERT_FALSE(dash::coin::is_asset_unlock_with_stable_txid(v1));
    ASSERT_EQ(dash::coin::dash_txid(v1), dash::coin::dash_instance_hash(v1));
    EXPECT_TRUE(dash::instance_keyed_peer_finds(dash::coin::dash_txid(v1), v1));

    // The same payload as version 2: now its txid hides the signing info.
    MutableTransaction v2 = v1;
    v2.extra_payload[0] = 2;
    ASSERT_TRUE(dash::coin::is_asset_unlock_with_stable_txid(v2));
    ASSERT_NE(dash::coin::dash_txid(v2), dash::coin::dash_instance_hash(v2));
    EXPECT_FALSE(dash::instance_keyed_peer_finds(dash::coin::dash_txid(v2), v2));
    EXPECT_TRUE(dash::instance_keyed_peer_finds(dash::coin::dash_instance_hash(v2), v2));
}

TEST(DashTxWireIdentity, ResolvesAllNeedsEveryIdHeldAndFindable)
{
    const RealBlock& b = block_1599900();
    std::map<uint256, dash::coin::Transaction> held;   // m_known_txs: keyed by txid
    std::vector<uint256> ordinary, all;
    for (size_t i = 1; i < b.block.m_txs.size(); ++i) {
        held.emplace(b.txids[i], dash::coin::Transaction(b.block.m_txs[i]));
        all.push_back(b.txids[i]);
        if (!dash::coin::is_asset_unlock_with_stable_txid(b.block.m_txs[i]))
            ordinary.push_back(b.txids[i]);
    }
    ASSERT_FALSE(ordinary.empty());
    ASSERT_GT(all.size(), ordinary.size());

    EXPECT_TRUE(dash::instance_keyed_peer_resolves_all({}, held));
    EXPECT_TRUE(dash::instance_keyed_peer_resolves_all(ordinary, held));
    EXPECT_FALSE(dash::instance_keyed_peer_resolves_all(all, held))
        << "a version 2 unlock listed by its txid";

    std::vector<uint256> with_missing = ordinary;
    with_missing.push_back(uint256S("00000000000000000000000000000000000000000000000000000000000c2c2c"));
    EXPECT_FALSE(dash::instance_keyed_peer_resolves_all(with_missing, held))
        << "an id with no body held is never resolvable";

    // A body held under its instance hash resolves under that id.
    const size_t u = first_index(b, true);
    ASSERT_NE(u, 0u);
    const uint256 inst = dash::coin::dash_instance_hash(b.block.m_txs[u]);
    std::map<uint256, dash::coin::Transaction> held_by_instance;
    held_by_instance.emplace(inst, dash::coin::Transaction(b.block.m_txs[u]));
    EXPECT_TRUE(dash::instance_keyed_peer_resolves_all({inst}, held_by_instance));
}

TEST(DashTxWireIdentity, OnlyC2poolSubversionsKeyByTxid)
{
    EXPECT_FALSE(dash::peer_keys_txs_by_instance_hash("c2pool"))
        << "the subversion every c2pool build sends (NodeImpl::send_version)";
    EXPECT_FALSE(dash::peer_keys_txs_by_instance_hash("c2pool-dash-kat"));
    EXPECT_TRUE(dash::peer_keys_txs_by_instance_hash(""));
    EXPECT_TRUE(dash::peer_keys_txs_by_instance_hash("17.0"));
    EXPECT_TRUE(dash::peer_keys_txs_by_instance_hash("v17.0-12-gabcdef0"));
    EXPECT_TRUE(dash::peer_keys_txs_by_instance_hash("p2pool-dash"));
    EXPECT_TRUE(dash::peer_keys_txs_by_instance_hash("c2poo"));
    EXPECT_TRUE(dash::peer_keys_txs_by_instance_hash(" c2pool"));
}

// ── node: the REAL send_shares over a loopback socket ────────────────────────

TEST(DashStableUnlockRelay, InstanceKeyedPeerIsNotPushedAShareListingAnUnlockByTxid)
{
    const RealBlock& b = block_1599900();
    const size_t iu = first_index(b, true), it = first_index(b, false);
    ASSERT_NE(iu, 0u);
    ASSERT_NE(it, 0u);
    const auto& unlock = b.block.m_txs[iu];
    const auto& plain  = b.block.m_txs[it];
    const uint256 h_unlock = b.txids[iu], h_plain = b.txids[it];

    // p2pool-dash sends p2pool.__version__ as its subversion.
    RelayRig rig(0x2c2c'0a6e'7000'0001ull, "17.0-kat");
    rig.node->register_template_txs(
        {dash::coin::Transaction(unlock), dash::coin::Transaction(plain)}, {h_unlock, h_plain});

    const uint256 s_unlock(0x9001u), s_plain(0x9002u);
    rig.node->tracker().add(make_share(s_unlock, {h_unlock}));
    rig.node->tracker().add(make_share(s_plain, {h_plain}));

    const auto sent = rig.node->send_shares(rig.peer, {s_unlock, s_plain});
    ASSERT_EQ(sent.size(), 1u) << "only the share of ordinary txs goes to this peer";
    EXPECT_EQ(sent[0], s_plain);

    const auto frames = rig.frames();
    const Frame* shares = find_frame(frames, "shares");
    ASSERT_NE(shares, nullptr) << "control: the ordinary share must still go out";
    EXPECT_TRUE(payload_contains(*shares, h_plain));
    EXPECT_FALSE(payload_contains(*shares, h_unlock))
        << "a share listing a version 2 unlock by its txid was pushed to a non-c2pool peer";

    // #950 standing set: both txs are in the current template, so the ordinary
    // tx reaches this peer in the standing remember_tx (register_template_txs)
    // and stays remembered; send_shares opens no remember/forget bracket for it.
    const Frame* remember = find_frame(frames, "remember_tx");
    ASSERT_NE(remember, nullptr) << "control: the ordinary tx is remembered first";
    EXPECT_TRUE(payload_contains(*remember, tx_bytes(plain)));
    for (const Frame& f : frames) {
        if (f.command == "remember_tx")
            EXPECT_FALSE(payload_contains(f, tx_bytes(unlock)))
                << "a version 2 unlock body was remembered to a non-c2pool peer";
        if (f.command == "forget_tx")
            EXPECT_FALSE(payload_contains(f, h_unlock))
                << "no forget_tx entry for a tx this peer was not sent";
    }
    EXPECT_EQ(find_frame(frames, "forget_tx"), nullptr)
        << "the ordinary tx is standing, so it is not forgotten after the send";
}

TEST(DashStableUnlockRelay, InstanceKeyedPeerIsNotForgottenAnUnlockItWasNeverSent)
{
    // The standing set's leaver forget_tx (template transition) must name only
    // ids this peer was sent: a non-c2pool peer never got the unlock body, so
    // forgetting its stable txid would name an id it never stored.
    const RealBlock& b = block_1599900();
    const size_t iu = first_index(b, true), it = first_index(b, false);
    ASSERT_NE(iu, 0u);
    ASSERT_NE(it, 0u);
    const auto& unlock = b.block.m_txs[iu];
    const auto& plain  = b.block.m_txs[it];
    const uint256 h_unlock = b.txids[iu], h_plain = b.txids[it];

    RelayRig rig(0x2c2c'0a6e'7000'000aull, "17.0-kat");
    rig.node->register_template_txs(
        {dash::coin::Transaction(unlock), dash::coin::Transaction(plain)}, {h_unlock, h_plain});
    rig.node->register_template_txs({}, {});  // the next template holds neither

    const auto frames = rig.frames();
    const Frame* remember = find_frame(frames, "remember_tx");
    ASSERT_NE(remember, nullptr) << "control: the ordinary tx was made standing";
    EXPECT_TRUE(payload_contains(*remember, tx_bytes(plain)));
    EXPECT_FALSE(payload_contains(*remember, tx_bytes(unlock)));
    const Frame* forget = find_frame(frames, "forget_tx");
    ASSERT_NE(forget, nullptr) << "control: the ordinary tx left the template and is forgotten";
    EXPECT_TRUE(payload_contains(*forget, h_plain));
    EXPECT_FALSE(payload_contains(*forget, h_unlock))
        << "forget_tx named a stable unlock txid this peer was never sent";
}

TEST(DashStableUnlockRelay, InstanceKeyedPeerGetsNothingWhenEveryShareListsAnUnlock)
{
    const RealBlock& b = block_1599900();
    const size_t iu = first_index(b, true);
    ASSERT_NE(iu, 0u);
    const auto& unlock = b.block.m_txs[iu];
    const uint256 h_unlock = b.txids[iu];

    RelayRig rig(0x2c2c'0a6e'7000'0002ull, "17.0-kat");
    rig.node->register_template_txs({dash::coin::Transaction(unlock)}, {h_unlock});
    const uint256 s_unlock(0x9101u);
    rig.node->tracker().add(make_share(s_unlock, {h_unlock}));

    EXPECT_TRUE(rig.node->send_shares(rig.peer, {s_unlock}).empty())
        << "withheld from this peer, so not reported as sent";
    const auto frames = rig.frames();
    EXPECT_EQ(find_frame(frames, "shares"), nullptr);
    EXPECT_EQ(find_frame(frames, "remember_tx"), nullptr);
    EXPECT_EQ(find_frame(frames, "forget_tx"), nullptr);
}

TEST(DashStableUnlockRelay, C2poolPeerIsPushedTheUnlockShare)
{
    const RealBlock& b = block_1599900();
    const size_t iu = first_index(b, true), it = first_index(b, false);
    ASSERT_NE(iu, 0u);
    ASSERT_NE(it, 0u);
    const auto& unlock = b.block.m_txs[iu];
    const auto& plain  = b.block.m_txs[it];
    const uint256 h_unlock = b.txids[iu], h_plain = b.txids[it];

    RelayRig rig(0x2c2c'0a6e'7000'0003ull, "c2pool");
    rig.node->register_template_txs(
        {dash::coin::Transaction(unlock), dash::coin::Transaction(plain)}, {h_unlock, h_plain});
    const uint256 s_unlock(0x9201u), s_plain(0x9202u);
    rig.node->tracker().add(make_share(s_unlock, {h_unlock}));
    rig.node->tracker().add(make_share(s_plain, {h_plain}));

    const auto sent = rig.node->send_shares(rig.peer, {s_unlock, s_plain});
    EXPECT_EQ(sent.size(), 2u) << "a c2pool peer keys txs by txid and gets every share";

    const auto frames = rig.frames();
    const Frame* shares = find_frame(frames, "shares");
    ASSERT_NE(shares, nullptr);
    EXPECT_TRUE(payload_contains(*shares, h_unlock));
    EXPECT_TRUE(payload_contains(*shares, h_plain));
    // #950 standing set: a c2pool peer keys by txid, so both template txs are
    // made standing (unlock included) and no send_shares bracket is needed.
    const Frame* remember = find_frame(frames, "remember_tx");
    ASSERT_NE(remember, nullptr);
    EXPECT_TRUE(payload_contains(*remember, tx_bytes(unlock)));
    EXPECT_TRUE(payload_contains(*remember, tx_bytes(plain)));
    EXPECT_EQ(find_frame(frames, "forget_tx"), nullptr)
        << "standing txs are not forgotten after the send";
}

TEST(DashStableUnlockRelay, InstanceKeyedPeerIsPushedAnUnlockListedByInstanceHash)
{
    // The gate is about the id, not the tx type: a share that lists the unlock
    // by the SHA256d of its bytes (what a p2pool-dash template lists) names an
    // id the peer derives from the forwarded body.
    const RealBlock& b = block_1599900();
    const size_t iu = first_index(b, true);
    ASSERT_NE(iu, 0u);
    const auto& unlock = b.block.m_txs[iu];
    const uint256 inst = dash::coin::dash_instance_hash(unlock);
    ASSERT_NE(inst, b.txids[iu]);

    RelayRig rig(0x2c2c'0a6e'7000'0004ull, "17.0-kat");
    rig.node->register_template_txs({dash::coin::Transaction(unlock)}, {inst});
    const uint256 s_inst(0x9301u);
    rig.node->tracker().add(make_share(s_inst, {inst}));

    const auto sent = rig.node->send_shares(rig.peer, {s_inst});
    ASSERT_EQ(sent.size(), 1u);
    const auto frames = rig.frames();
    const Frame* shares = find_frame(frames, "shares");
    ASSERT_NE(shares, nullptr);
    EXPECT_TRUE(payload_contains(*shares, inst));
    const Frame* remember = find_frame(frames, "remember_tx");
    ASSERT_NE(remember, nullptr);
    EXPECT_TRUE(payload_contains(*remember, tx_bytes(unlock)));
}

// ── node: broadcast_share and the sharereq handler, several loopback peers ───

namespace {

// dash::Node (NodeImpl plus the Legacy/Actual message handlers) with the
// broadcast mark set (m_shared_share_hashes) readable.
struct RelayNode : dash::Node {
    RelayNode(boost::asio::io_context* ctx, dash::Config* cfg)
        : dash::NodeImpl(ctx, cfg), dash::Node(ctx, cfg) {}
    bool marked_shared(const uint256& h) const { return m_shared_share_hashes.count(h) != 0; }
    dash::Legacy& legacy() { return *this; }
};

// One loopback connection to the node, its own io thread draining our writes.
struct PeerEnd {
    LoopbackPair pair;
    StubCommunicator stub;
    dash::NodeImpl::peer_ptr peer;
    std::unique_ptr<IoThread> io;
    std::optional<pool::PeerConnectionType> type;

    std::vector<Frame> frames() { return read_frames(*pair.theirs, std::chrono::milliseconds(400)); }
};

// One node and one handshaken peer per (nonce, subversion). The ends are
// declared first so they outlive the node, whose peers' sockets run on their
// io_contexts. Handshake frames are drained before the test starts.
struct MultiPeerRig {
    std::vector<std::unique_ptr<PeerEnd>> ends;
    dash::Config cfg{"dash-stable-unlock-relay-kat"};
    std::unique_ptr<RelayNode> node;

    explicit MultiPeerRig(const std::vector<std::pair<std::uint64_t, std::string>>& peers)
    {
        cfg.pool()->m_prefix = test_prefix();
        for (std::size_t i = 0; i < peers.size(); ++i)
            ends.push_back(std::make_unique<PeerEnd>());
        node = std::make_unique<RelayNode>(&ends.front()->pair.ioc_node, &cfg);
        for (std::size_t i = 0; i < peers.size(); ++i) {
            PeerEnd& e = *ends[i];
            e.peer = make_socket_peer(e.pair, e.stub);
            e.io = std::make_unique<IoThread>(e.pair.ioc_node);
            e.type = node->handle_version(make_version(peers[i].first, peers[i].second), e.peer);
            EXPECT_TRUE(e.type.has_value()) << "handshake " << i << " must be accepted at the cold floor";
        }
        for (auto& e : ends)
            (void)read_frames(*e->pair.theirs, std::chrono::milliseconds(300));
    }

    ~MultiPeerRig()
    {
        for (auto& e : ends)
            e->io->stop(e->pair.ioc_node);
        node.reset();
    }
};

struct UnlockShare {
    dash::coin::MutableTransaction unlock;
    uint256 txid;
};

// The first version 2 unlock of block 1599900, registered as a template tx
// under its stable txid, and a share listing it by that txid.
UnlockShare add_unlock_share(RelayNode& node, const uint256& share_hash)
{
    const RealBlock& b = block_1599900();
    const size_t iu = first_index(b, true);
    EXPECT_NE(iu, 0u);
    UnlockShare u{b.block.m_txs[iu], b.txids[iu]};
    node.register_template_txs({dash::coin::Transaction(u.unlock)}, {u.txid});
    node.tracker().add(make_share(share_hash, {u.txid}));
    return u;
}

} // namespace

TEST(DashStableUnlockRelay, BroadcastCountsAnUnlockShareSentWhenAC2poolPeerGetsIt)
{
    MultiPeerRig rig({{0x2c2c'0a6e'7000'0005ull, "17.0-kat"},
                      {0x2c2c'0a6e'7000'0006ull, "c2pool"}});
    const uint256 s(0x9401u);
    const UnlockShare u = add_unlock_share(*rig.node, s);
    ASSERT_FALSE(rig.node->marked_shared(s));

    rig.node->broadcast_share(s);
    EXPECT_TRUE(rig.node->marked_shared(s))
        << "pushed to the c2pool peer, so counted as sent";

    const auto other = rig.ends[0]->frames();
    EXPECT_EQ(find_frame(other, "shares"), nullptr) << "not pushed to the non-c2pool peer";
    EXPECT_EQ(find_frame(other, "remember_tx"), nullptr);
    EXPECT_EQ(find_frame(other, "forget_tx"), nullptr);

    const auto c2 = rig.ends[1]->frames();
    const Frame* shares = find_frame(c2, "shares");
    ASSERT_NE(shares, nullptr) << "the c2pool peer is pushed the share";
    EXPECT_TRUE(payload_contains(*shares, u.txid));
    const Frame* remember = find_frame(c2, "remember_tx");
    ASSERT_NE(remember, nullptr);
    EXPECT_TRUE(payload_contains(*remember, tx_bytes(u.unlock)));
}

TEST(DashStableUnlockRelay, BroadcastLeavesAnUnlockShareUnmarkedWithOnlyNonC2poolPeers)
{
    MultiPeerRig rig({{0x2c2c'0a6e'7000'0007ull, "17.0-kat"},
                      {0x2c2c'0a6e'7000'0008ull, "p2pool-dash"}});
    const uint256 s(0x9501u);
    (void)add_unlock_share(*rig.node, s);

    rig.node->broadcast_share(s);
    EXPECT_FALSE(rig.node->marked_shared(s))
        << "pushed to no peer, so not counted as sent (the next broadcast retries it)";
    for (std::size_t i = 0; i < rig.ends.size(); ++i) {
        const auto frames = rig.ends[i]->frames();
        EXPECT_EQ(find_frame(frames, "shares"), nullptr) << "peer " << i;
        EXPECT_EQ(find_frame(frames, "remember_tx"), nullptr) << "peer " << i;
        EXPECT_EQ(find_frame(frames, "forget_tx"), nullptr) << "peer " << i;
    }
}

TEST(DashStableUnlockRelay, NonC2poolPeerIsServedTheWithheldShareBySharereq)
{
    MultiPeerRig rig({{0x2c2c'0a6e'7000'0009ull, "17.0-kat"}});
    PeerEnd& e = *rig.ends[0];
    ASSERT_TRUE(e.type.has_value());
    ASSERT_EQ(*e.type, pool::PeerConnectionType::legacy)
        << "a non-c2pool peer at the cold floor speaks the legacy protocol";
    const uint256 s(0x9601u);
    const UnlockShare u = add_unlock_share(*rig.node, s);

    ASSERT_TRUE(rig.node->send_shares(e.peer, {s}).empty()) << "control: withheld from the push";

    const uint256 req_id(0x7701u);
    rig.node->legacy().handle_message(
        dash::message_sharereq::make_raw(req_id, std::vector<uint256>{s}, uint64_t{0},
                                         std::vector<uint256>{}),
        e.peer);

    const auto frames = e.frames();
    EXPECT_EQ(find_frame(frames, "shares"), nullptr);
    EXPECT_EQ(find_frame(frames, "remember_tx"), nullptr);
    EXPECT_EQ(find_frame(frames, "forget_tx"), nullptr);
    const Frame* reply = find_frame(frames, "sharereply");
    ASSERT_NE(reply, nullptr) << "the sharereq is answered";
    PackStream ps{std::span<const std::byte>(reply->payload)};
    const auto parsed = dash::message_sharereply::make(ps);
    EXPECT_EQ(parsed->m_id, req_id);
    EXPECT_EQ(parsed->m_result, dash::ShareReplyResult::good);
    ASSERT_EQ(parsed->m_shares.size(), 1u) << "the withheld share is served";
    EXPECT_TRUE(payload_contains(*reply, u.txid))
        << "the served share lists the unlock by its stable txid";
    EXPECT_FALSE(payload_contains(*reply, tx_bytes(u.unlock)))
        << "a share reply carries no tx body";
}
