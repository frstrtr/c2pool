// SPDX-License-Identifier: AGPL-3.0-or-later
//
// remember_tx / forget_tx accounting (remembered_txs.hpp) through the real
// Legacy and Actual handlers, on a connection attached with connected() so a
// disconnect is visible in the node's connection table. Canonical reference:
// frstrtr/p2pool-dash@9a0a609 p2p.py.
//   - a peer's remembered set is capped at 2,500,000 bytes (p2p.py:30); a
//     remember_tx that brings it to the cap disconnects the peer (p2p.py:488,
//     `>=`), one byte below it does not, and the tx that reached the cap is
//     not added to the node's known txs;
//   - forget_tx refunds exactly what remember_tx charged;
//   - the largest standing set our sender keeps plus the largest share bracket
//     it sends on top stay below the cap of our receiver;
//   - transactions learned from peers stay within MAX_PEER_KNOWN_TXS_BYTES.

#include <gtest/gtest.h>

#include "dash_socket_harness.hpp"

#include <impl/dash/node.hpp>
#include <impl/dash/config.hpp>
#include <impl/dash/messages.hpp>
#include <impl/dash/remembered_txs.hpp>
#include <impl/dash/coin/dash_txid.hpp>
#include <impl/dash/coin/transaction.hpp>

#include <core/filesystem.hpp>
#include <core/uint256.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace {

using namespace dash_socket_harness;
using dash::coin::MutableTransaction;

// Per-test data dir (the process-wide --data-dir seam), so the node's addr
// store and config files never touch the real ~/.c2pool.
struct TmpDataDir {
    std::filesystem::path prev;
    std::filesystem::path root;
    explicit TmpDataDir(const std::string& tag) : prev(core::filesystem::data_dir_override())
    {
        root = std::filesystem::temp_directory_path()
            / (tag + "_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        std::error_code ec;
        std::filesystem::remove_all(root, ec);
        std::filesystem::create_directories(root);
        core::filesystem::set_data_dir(root);
    }
    ~TmpDataDir()
    {
        core::filesystem::set_data_dir(prev);
        std::error_code ec;
        std::filesystem::remove_all(root, ec);
    }
};

// A tx with one output script of `script_bytes` bytes, distinct per `tag`.
MutableTransaction script_tx(std::uint32_t tag, std::size_t script_bytes)
{
    MutableTransaction tx;
    tx.locktime = tag;
    dash::coin::TxIn in;
    in.prevout.hash = uint256(static_cast<uint64_t>(0x5eed0000ull + tag));
    in.prevout.index = tag;
    in.sequence = 0xFFFFFFFF;
    tx.vin.push_back(in);
    dash::coin::TxOut out;
    out.value = 1000 + tag;
    out.scriptPubKey.m_data.assign(script_bytes, static_cast<uint8_t>(0x51));
    tx.vout.push_back(out);
    return tx;
}

// Canonical per-entry charge, 100 + packed size (p2p.py:469/:485), computed
// here from the serialized bytes, independently of the node's sizer.
std::size_t charge_of(const MutableTransaction& tx)
{
    return 100 + ::pack(tx).get_span().size();
}

// A tx whose canonical charge is exactly `target`.
MutableTransaction tx_charged(std::uint32_t tag, std::size_t target)
{
    std::size_t len = target > 200 ? target - 200 : 0;
    for (int i = 0; i < 16; ++i) {
        auto tx = script_tx(tag, len);
        const std::size_t c = charge_of(tx);
        if (c == target)
            return tx;
        if (c < target)
            len += target - c;
        else
            len -= std::min(len, c - target);
    }
    ADD_FAILURE() << "fixture: could not size tx " << tag << " to a charge of " << target;
    return script_tx(tag, len);
}

// Txs whose charges add up to exactly `total` (100 KB each, the last two split
// the remainder).
std::vector<MutableTransaction> txs_totalling(std::uint32_t salt, std::size_t total)
{
    constexpr std::size_t kChunk = 100000;
    std::vector<MutableTransaction> out;
    std::size_t left = total;
    std::uint32_t tag = salt;
    while (left > 2 * kChunk) {
        out.push_back(tx_charged(tag++, kChunk));
        left -= kChunk;
    }
    const std::size_t a = left / 2;
    out.push_back(tx_charged(tag++, a));
    out.push_back(tx_charged(tag++, left - a));
    return out;
}

std::vector<uint256> ids(const std::vector<MutableTransaction>& txs)
{
    std::vector<uint256> out;
    for (const auto& t : txs)
        out.push_back(dash::coin::dash_txid(t));
    return out;
}

struct CapNode : dash::Node {
    CapNode(boost::asio::io_context* ctx, dash::Config* cfg)
        : dash::NodeImpl(ctx, cfg), dash::Node(ctx, cfg) {}
    dash::Legacy& legacy() { return *this; }
    dash::Actual& actual() { return *this; }
    bool has_connection(const NetService& a) const { return m_connections.contains(a); }
    dash::NodeImpl::peer_ptr connection(const NetService& a)
    {
        auto it = m_connections.find(a);
        return it == m_connections.end() ? nullptr : it->second;
    }
    std::size_t known() const { return m_known_txs.size(); }
    bool knows(const uint256& h) const { return m_known_txs.contains(h); }
    std::size_t peer_known_bytes() const { return m_peer_known_txs.bytes; }
    // A retained template that lists `hashes` (what retain_template_txs keeps).
    void hold_in_template(const std::vector<uint256>& hashes)
    {
        m_recent_template_tx_sets.emplace_back(hashes.begin(), hashes.end());
    }
    void drop_templates() { m_recent_template_tx_sets.clear(); }
    void close(const NetService& a) { close_connection(a); }
    static constexpr std::size_t kCap = MAX_REMEMBERED_TXS_SIZE;
    static constexpr std::size_t kStandingLimit = MAX_STANDING_REMEMBERED_SIZE;
    static constexpr std::size_t kHeadroom = STANDING_BRACKET_HEADROOM;
    static constexpr std::size_t kPeerKnownCap = MAX_PEER_KNOWN_TXS_BYTES;
};

// One node and one loopback connection attached through connected(), as an
// accepted socket is on the live path.
struct CapRig {
    TmpDataDir dir{"dash-remembered-cap-kat"};
    boost::asio::io_context ioc;
    dash::Config cfg{"dash-remembered-cap-kat"};
    StubCommunicator stub;
    LoopbackPair pair;   // outlives the node: the peer's socket runs on its context
    std::unique_ptr<CapNode> node;
    dash::NodeImpl::peer_ptr peer;
    NetService addr;
    bool actual_arm;

    explicit CapRig(bool actual) : actual_arm(actual)
    {
        cfg.pool()->m_prefix = test_prefix();
        node = std::make_unique<CapNode>(&ioc, &cfg);
        auto sock = std::make_shared<core::Socket>(
            std::move(pair.ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        addr = sock->get_addr();
        node->connected(sock);
        peer = node->connection(addr);
        EXPECT_TRUE(peer) << "fixture: the connection is attached";
        if (peer)
            peer->stable(actual ? pool::PeerConnectionType::actual
                                : pool::PeerConnectionType::legacy, 100);
    }
    ~CapRig()
    {
        peer.reset();
        node.reset();
        ioc.restart();
        ioc.poll();   // deferred peer releases, while the socket's context lives
    }

    bool connected() const { return node->has_connection(addr); }
    std::size_t total() const { return peer->m_remembered_ledger.total; }

    void remember(const std::vector<MutableTransaction>& bodies,
                  const std::vector<uint256>& by_hash = {})
    {
        auto msg = dash::message_remember_tx::make_raw(by_hash, bodies);
        if (actual_arm)
            node->actual().handle_message(std::move(msg), peer);
        else
            node->legacy().handle_message(std::move(msg), peer);
    }
    void forget(const std::vector<uint256>& hashes)
    {
        auto msg = dash::message_forget_tx::make_raw(hashes);
        if (actual_arm)
            node->actual().handle_message(std::move(msg), peer);
        else
            node->legacy().handle_message(std::move(msg), peer);
    }
};

void reaching_the_cap_disconnects(bool actual_arm)
{
    static_assert(CapNode::kCap == 2500000, "p2pool-dash p2p.py:30 max_remembered_txs_size");
    CapRig rig(actual_arm);
    ASSERT_TRUE(rig.connected());

    // One byte below the cap: kept (p2p.py:488 is `>=`).
    const auto below = txs_totalling(1000, CapNode::kCap - 1);
    ASSERT_EQ(dash::remembered_tx_size(dash::coin::Transaction(below.front())), charge_of(below.front()))
        << "fixture: the node bills the canonical charge";
    rig.remember(below);
    ASSERT_TRUE(rig.connected()) << "a remembered set one byte under the cap keeps the peer";
    EXPECT_EQ(rig.total(), CapNode::kCap - 1);
    rig.forget(ids(below));
    EXPECT_EQ(rig.total(), 0u);
    ASSERT_TRUE(rig.connected());

    // Exactly the cap: disconnected; the tx that reached it is not stored.
    const auto at = txs_totalling(2000, CapNode::kCap);
    rig.remember(at);
    EXPECT_FALSE(rig.connected())
        << "a remember_tx that brings the remembered set to 2,500,000 bytes disconnects the peer";
    const auto at_ids = ids(at);
    for (std::size_t i = 0; i + 1 < at_ids.size(); ++i)
        EXPECT_TRUE(rig.node->knows(at_ids[i])) << "tx " << i << " under the cap is learned";
    EXPECT_FALSE(rig.node->knows(at_ids.back())) << "the tx that reached the cap is not stored";
}

// The same rule for an entry remembered by hash (a tx the node already holds).
void by_hash_reaching_the_cap_disconnects(bool actual_arm)
{
    CapRig rig(actual_arm);
    const std::vector<MutableTransaction> seen{tx_charged(5000, 100000), tx_charged(5001, 100001)};
    rig.remember(seen);
    rig.forget(ids(seen));
    ASSERT_TRUE(rig.node->knows(ids(seen)[0]) && rig.node->knows(ids(seen)[1]))
        << "fixture: the node holds both txs, so a peer may name them by hash";
    rig.remember(txs_totalling(5100, CapNode::kCap - 100000 - 1));
    ASSERT_TRUE(rig.connected());

    rig.remember({}, {ids(seen)[0]});
    ASSERT_TRUE(rig.connected()) << "a hash-only entry that leaves the set one byte under the cap is kept";
    EXPECT_EQ(rig.total(), CapNode::kCap - 1);
    rig.forget({ids(seen)[0]});

    rig.remember({}, {ids(seen)[1]});
    EXPECT_FALSE(rig.connected())
        << "a hash-only entry that brings the set to 2,500,000 bytes disconnects the peer";
}

} // namespace

TEST(DashRememberedCap, LegacyPeerReachingTheCapIsDisconnected) { reaching_the_cap_disconnects(false); }
TEST(DashRememberedCap, ActualPeerReachingTheCapIsDisconnected) { reaching_the_cap_disconnects(true); }
TEST(DashRememberedCap, LegacyByHashEntryReachingTheCapIsDisconnected) { by_hash_reaching_the_cap_disconnects(false); }
TEST(DashRememberedCap, ActualByHashEntryReachingTheCapIsDisconnected) { by_hash_reaching_the_cap_disconnects(true); }

TEST(DashRememberedCap, ForgetRefundsTheChargeSoTheBudgetIsReused)
{
    CapRig rig(false);
    for (std::uint32_t round = 0; round < 4; ++round) {
        const auto txs = txs_totalling(3000 + round * 100, 2000000);
        rig.remember(txs);
        ASSERT_TRUE(rig.connected()) << "round " << round << " stays under the cap";
        EXPECT_EQ(rig.total(), 2000000u);
        rig.forget(ids(txs));
        EXPECT_EQ(rig.total(), 0u) << "forget_tx refunds every charge";
        EXPECT_TRUE(rig.peer->m_remembered_txs.empty());
    }
    EXPECT_TRUE(rig.connected())
        << "8 MB remembered over four rounds, never more than 2 MB at once";
}

// The largest standing set our sender keeps for a peer is kStandingLimit - 1
// bytes (an arrival is admitted only while the count stays strictly below the
// limit), and the largest share bracket it sends on top makes the count
// kCap - 1 (a bracket that would reach the cap is refused). Our receiver keeps
// that peer; one byte more, the bracket the sender refuses, disconnects it.
TEST(DashRememberedCap, LargestStandingSetPlusLargestBracketStaysUnderTheCap)
{
    static_assert(CapNode::kStandingLimit + CapNode::kHeadroom == CapNode::kCap,
                  "standing limit + bracket headroom = the receiver's cap");
    CapRig rig(true);
    const auto standing = txs_totalling(4000, CapNode::kStandingLimit - 1);
    rig.remember(standing);
    ASSERT_TRUE(rig.connected());
    ASSERT_EQ(rig.total(), CapNode::kStandingLimit - 1);

    const std::vector<MutableTransaction> bracket{tx_charged(4100, CapNode::kHeadroom)};
    rig.remember(bracket);
    EXPECT_TRUE(rig.connected())
        << "standing set + the largest bracket the sender sends peak one byte under the cap";
    EXPECT_EQ(rig.total(), CapNode::kCap - 1);
    rig.forget(ids(bracket));
    EXPECT_EQ(rig.total(), CapNode::kStandingLimit - 1) << "the bracket's forget_tx refunds it";

    const std::vector<MutableTransaction> refused{tx_charged(4200, CapNode::kHeadroom + 1)};
    rig.remember(refused);
    EXPECT_FALSE(rig.connected())
        << "a bracket one byte larger reaches the cap: the receiver disconnects, so the sender refuses it";
}

TEST(DashRememberedCap, PeerLearnedKnownTxsStayWithinTheirBudget)
{
    CapRig rig(false);
    // 30 rounds of 2 MB remembered then forgotten: 60 MB learned in total.
    for (std::uint32_t round = 0; round < 30; ++round) {
        const auto txs = txs_totalling(10000 + round * 100, 2000000);
        rig.remember(txs);
        rig.forget(ids(txs));
        ASSERT_TRUE(rig.connected());
        EXPECT_LE(rig.node->peer_known_bytes(), CapNode::kPeerKnownCap) << "round " << round;
    }
    EXPECT_LE(rig.node->known() * 100000u, CapNode::kPeerKnownCap + 200000u)
        << "known txs learned from peers stay within their byte budget";
}

TEST(DashRememberedCap, PeerKnownWindowKeepsHeldEntries)
{
    std::map<uint256, int> known;
    dash::PeerKnownTxs win;
    for (uint64_t i = 1; i <= 10; ++i) {
        known.emplace(uint256(i), 0);
        win.note(uint256(i), 100);
    }
    win.evict_to_cap(known, 500, [](const uint256& h) { return h == uint256(uint64_t{1}); });
    EXPECT_TRUE(known.contains(uint256(uint64_t{1}))) << "a held entry is never dropped";
    EXPECT_LE(win.bytes, 500u);
    EXPECT_FALSE(known.contains(uint256(uint64_t{2}))) << "the oldest unheld entries go first";
    EXPECT_TRUE(known.contains(uint256(uint64_t{10})));
}

// (#1948) Held entries keep the peer-learned window past its byte budget only
// while something holds them. Once the templates that listed them rotate out,
// the next peer removal brings the window back within the budget, with no
// further remember_tx. Both removal paths: close_connection and error().
namespace {
// 25 rounds of 2 MB remembered then forgotten, every tx listed by a retained
// template: 50 MB learned, all held, none dropped. Returns the known count.
std::size_t fill_held_window(CapRig& rig, std::uint32_t salt)
{
    for (std::uint32_t round = 0; round < 25; ++round) {
        const auto txs = txs_totalling(salt + round * 100, 2000000);
        const auto h = ids(txs);
        rig.node->hold_in_template(h);
        rig.remember(txs);
        rig.forget(h);
        EXPECT_TRUE(rig.connected()) << "round " << round;
    }
    EXPECT_GT(rig.node->peer_known_bytes(), CapNode::kPeerKnownCap)
        << "fixture: held entries keep the window past its budget";
    return rig.node->known();
}
} // namespace

TEST(DashRememberedCap, HeldWindowShrinksWhenThePeerCloses)
{
    CapRig rig(false);
    const std::size_t known_before = fill_held_window(rig, 20000);
    ASSERT_GT(rig.node->peer_known_bytes(), CapNode::kPeerKnownCap);

    rig.node->drop_templates();   // the templates rotate out; no remember_tx follows
    rig.node->close(rig.addr);
    ASSERT_FALSE(rig.connected());
    EXPECT_LE(rig.node->peer_known_bytes(), CapNode::kPeerKnownCap)
        << "the peer's removal brings the window back within its budget";
    EXPECT_LT(rig.node->known(), known_before);
}

TEST(DashRememberedCap, HeldWindowShrinksWhenThePeerErrors)
{
    CapRig rig(false);
    const std::size_t known_before = fill_held_window(rig, 30000);
    ASSERT_GT(rig.node->peer_known_bytes(), CapNode::kPeerKnownCap);

    rig.node->drop_templates();
    rig.node->error(std::string("test: peer error"), rig.addr);
    ASSERT_FALSE(rig.connected());
    EXPECT_LE(rig.node->peer_known_bytes(), CapNode::kPeerKnownCap)
        << "the peer's removal on error brings the window back within its budget";
    EXPECT_LT(rig.node->known(), known_before);
}

// (#1948) The clean cycle runs the same shrink in its IO phase (the IO thread
// owns m_known_txs), after drain_pending_adds and before the slot is released;
// never in the compute phase. Source guard over node.cpp.
TEST(DashRememberedCap, CleanCycleIoPhaseShrinksPeerKnownTxs)
{
    std::ifstream f(DASH_NODE_CPP_SRC);
    ASSERT_TRUE(f.good()) << DASH_NODE_CPP_SRC;
    const std::string src((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    const auto clean = src.find("void NodeImpl::clean_tracker()");
    ASSERT_NE(clean, std::string::npos);
    const auto io = src.find("boost::asio::post(*m_context, [this, clean_best_changed]()", clean);
    ASSERT_NE(io, std::string::npos);
    const auto drain = src.find("drain_pending_adds();", io);
    const auto release = src.find("io_slot.release()", io);
    ASSERT_NE(drain, std::string::npos);
    ASSERT_NE(release, std::string::npos);
    const auto shrink = src.find("shrink_peer_known_txs();", clean);
    ASSERT_NE(shrink, std::string::npos) << "the clean cycle shrinks the window";
    EXPECT_GT(shrink, drain) << "in the IO-phase post, after drain_pending_adds";
    EXPECT_LT(shrink, release) << "before the slot is released";
}
