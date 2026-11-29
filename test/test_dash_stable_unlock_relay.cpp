// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Share relay of Dash Core v24 version 2 asset unlocks to peers that key txs by
// instance hash (src/impl/dash/tx_wire_identity.hpp, NodeImpl::send_shares).
//
// A version 2 unlock's txid (CTransaction::GetHash, dash_txid) zeroes its
// quorum signing info; the SHA256d of all of its bytes is its instance hash.
// c2pool keys known and remembered txs by the txid. p2pool-dash keys them by
// the SHA256d of the bytes (p2p.py handle_remember_tx: hash256(tx_type.pack(tx))).
// A v16 share lists its new txs by the ids its merkle_link folds (the txids, or
// the block is bad-txnmrklroot), so a share that carries a version 2 unlock
// lists an id a p2pool-dash peer cannot find. That peer disconnects on the
// unknown transaction (p2p.py handle_shares), and the closing forget_tx raises
// KeyError (handle_forget_tx). So send_shares does not push such a share to a
// peer whose subversion is not "c2pool...".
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
//         its instance hash (an id that peer derives from the body).
//
// FOLDED into the EXISTING allowlisted `test_dash_node` target (the #769 rule).

#include "dash_socket_harness.hpp"

#include <impl/dash/node.hpp>
#include <impl/dash/config.hpp>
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
#include <string>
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
        << "a share listing a version 2 unlock by its txid reached an instance-keyed "
           "peer: it disconnects on the unknown transaction (p2p.py handle_shares)";

    const Frame* remember = find_frame(frames, "remember_tx");
    ASSERT_NE(remember, nullptr) << "control: the ordinary tx is remembered first";
    EXPECT_TRUE(payload_contains(*remember, tx_bytes(plain)));
    EXPECT_FALSE(payload_contains(*remember, tx_bytes(unlock)));

    const Frame* forget = find_frame(frames, "forget_tx");
    ASSERT_NE(forget, nullptr) << "control: the ordinary tx is forgotten after";
    EXPECT_TRUE(payload_contains(*forget, h_plain));
    EXPECT_FALSE(payload_contains(*forget, h_unlock))
        << "forget_tx of an id the peer never stored raises KeyError there "
           "(p2p.py handle_forget_tx), which disconnects";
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
    const Frame* remember = find_frame(frames, "remember_tx");
    ASSERT_NE(remember, nullptr);
    EXPECT_TRUE(payload_contains(*remember, tx_bytes(unlock)));
    const Frame* forget = find_frame(frames, "forget_tx");
    ASSERT_NE(forget, nullptr);
    EXPECT_TRUE(payload_contains(*forget, h_unlock));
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
