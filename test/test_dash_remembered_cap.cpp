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
//   - transactions learned from peers stay within MAX_PEER_KNOWN_TXS_BYTES;
//   - past that budget, the oldest entries that no connected peer remembers
//     and no retained template lists go first, and eviction stops once the
//     window is within the budget. This runs on every remember_tx, after every
//     peer removal (close_connection, error) and in the clean cycle (#1948);
//   - the dashboard's peer snapshot reports what the peer has remembered, in
//     bytes, as txpool_size (#2601; p2pool web.py peer_txpool_sizes =
//     peer.remembered_txs_size).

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
    void close(const NetService& a) { close_connection(a); }
    // The shrink the clean cycle's IO phase runs (node.cpp clean_tracker).
    void shrink() { shrink_peer_known_txs(); }
    static constexpr std::size_t kCap = MAX_REMEMBERED_TXS_SIZE;
    static constexpr std::size_t kStandingLimit = MAX_STANDING_REMEMBERED_SIZE;
    static constexpr std::size_t kHeadroom = STANDING_BRACKET_HEADROOM;
    static constexpr std::size_t kPeerKnownCap = MAX_PEER_KNOWN_TXS_BYTES;

    // Hold `peer` as a handshaken peer, keyed by its nonce as the version
    // handler keys m_peers; the peer-info snapshot lists m_peers.
    void adopt(std::uint64_t nonce, const dash::NodeImpl::peer_ptr& peer)
    {
        m_peers[nonce] = peer;
    }
};

// One node and one loopback connection attached through connected(), as an
// accepted socket is on the live path (a second one on attach_second()).
struct CapRig {
    TmpDataDir dir{"dash-remembered-cap-kat"};
    boost::asio::io_context ioc;
    dash::Config cfg{"dash-remembered-cap-kat"};
    StubCommunicator stub;
    LoopbackPair pair;   // outlives the node: the peer's socket runs on its context
    std::unique_ptr<LoopbackPair> pair2;   // attach_second(); outlives the node too
    std::unique_ptr<CapNode> node;
    dash::NodeImpl::peer_ptr peer;
    dash::NodeImpl::peer_ptr peer2;
    NetService addr;
    NetService addr2;
    bool actual_arm;

    explicit CapRig(bool actual) : actual_arm(actual)
    {
        cfg.pool()->m_prefix = test_prefix();
        node = std::make_unique<CapNode>(&ioc, &cfg);
        peer = attach(pair, addr);
    }
    ~CapRig()
    {
        peer.reset();
        peer2.reset();
        node.reset();
        ioc.restart();
        ioc.poll();   // deferred peer releases, while the socket's context lives
    }

    // Attach the node end of `p` through connected() and mark it stable on
    // this rig's arm. Its address goes to `at`.
    dash::NodeImpl::peer_ptr attach(LoopbackPair& p, NetService& at)
    {
        auto sock = std::make_shared<core::Socket>(
            std::move(p.ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        at = sock->get_addr();
        node->connected(sock);
        auto attached = node->connection(at);
        EXPECT_TRUE(attached) << "fixture: the connection is attached";
        if (attached)
            attached->stable(actual_arm ? pool::PeerConnectionType::actual
                                        : pool::PeerConnectionType::legacy, 100);
        return attached;
    }
    // A second connection on the same node.
    void attach_second()
    {
        pair2 = std::make_unique<LoopbackPair>();
        peer2 = attach(*pair2, addr2);
    }

    bool connected() const { return node->has_connection(addr); }
    bool connected_second() const { return node->has_connection(addr2); }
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
    // A remember_tx of `bodies` from `from`, another connection on this node.
    void remember_from(const dash::NodeImpl::peer_ptr& from,
                       const std::vector<MutableTransaction>& bodies)
    {
        auto msg = dash::message_remember_tx::make_raw(std::vector<uint256>{}, bodies);
        if (actual_arm)
            node->actual().handle_message(std::move(msg), from);
        else
            node->legacy().handle_message(std::move(msg), from);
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

// What the dashboard reads for the one peer the node holds (#2601): -1 when
// the peer-info snapshot does not list it with an integer txpool_size.
long long reported_txpool_size(CapNode& node)
{
    node.publish_peer_info_snapshot();
    const auto snap = node.get_peer_info_json();
    if (!snap.is_array() || snap.size() != 1 || !snap[0].contains("txpool_size")
        || !snap[0]["txpool_size"].is_number_integer())
        return -1;
    return snap[0]["txpool_size"].get<long long>();
}

// The peer snapshot's txpool_size follows the handlers' account.
void snapshot_reports_remembered_bytes(bool actual_arm)
{
    CapRig rig(actual_arm);
    ASSERT_TRUE(rig.peer);
    rig.node->adopt(1, rig.peer);
    EXPECT_EQ(reported_txpool_size(*rig.node), 0) << "a peer that remembered nothing reports 0";

    const std::vector<MutableTransaction> txs{tx_charged(6001, 5000), tx_charged(6002, 6000),
                                              tx_charged(6003, 7000)};
    rig.remember(txs);
    ASSERT_TRUE(rig.connected());
    ASSERT_EQ(rig.total(), 18000u) << "harness: the handler charges packed + 100 each";
    EXPECT_EQ(reported_txpool_size(*rig.node), 18000) << "txpool_size is the bytes remembered";

    rig.forget({ids(txs)[0]});
    EXPECT_EQ(reported_txpool_size(*rig.node), 13000) << "forget_tx lowers it by what it gave back";
}

} // namespace

TEST(DashRememberedCap, LegacyPeerReachingTheCapIsDisconnected) { reaching_the_cap_disconnects(false); }
TEST(DashRememberedCap, ActualPeerReachingTheCapIsDisconnected) { reaching_the_cap_disconnects(true); }
TEST(DashRememberedCap, LegacyByHashEntryReachingTheCapIsDisconnected) { by_hash_reaching_the_cap_disconnects(false); }
TEST(DashRememberedCap, ActualByHashEntryReachingTheCapIsDisconnected) { by_hash_reaching_the_cap_disconnects(true); }
TEST(DashRememberedCap, LegacySnapshotReportsTheRememberedBytes) { snapshot_reports_remembered_bytes(false); }
TEST(DashRememberedCap, ActualSnapshotReportsTheRememberedBytes) { snapshot_reports_remembered_bytes(true); }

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

// (#1948) Peer-learned entries past the window's byte budget stay only while
// something holds them: a connected peer remembers them, or a retained
// template lists them. The shrink drops the oldest unheld entries and stops
// once the window is within MAX_PEER_KNOWN_TXS_BYTES. It runs after every peer
// removal (close_connection and error()) and in the clean cycle's IO phase.
namespace {

enum class Removal { close, error };

// The window, oldest first:
//   - one 100 kB tx a second connected peer remembers;
//   - 20 rounds of 1.95 MB (39 MB) that retained templates list, each
//     remembered by the first peer and then released again;
//   - one 2 MB round (20 txs of 100 kB) the first peer remembers and keeps.
// 41.1 MB learned, every entry held, none dropped. With the first peer's
// round unheld, 1.1 MB of it must go: its oldest 11 entries.
constexpr std::size_t kOtherBytes = 100000;
constexpr std::uint32_t kTemplateRounds = 20;
constexpr std::size_t kTemplateRoundBytes = 1950000;
constexpr std::size_t kOwnBytes = 2000000;
constexpr std::size_t kHeldBytes = kOtherBytes + kTemplateRounds * kTemplateRoundBytes + kOwnBytes;
static_assert(kHeldBytes > CapNode::kPeerKnownCap, "the held window is past its budget");
static_assert(kHeldBytes - kOwnBytes < CapNode::kPeerKnownCap - 100000,
              "the budget falls inside the first peer's round, more than one entry above "
              "what the templates and the second peer hold");

struct HeldWindow {
    std::vector<uint256> other;            // the second peer's entry
    std::vector<uint256> templated;        // listed by retained templates
    std::vector<uint256> own;              // the first peer's kept round, oldest first
    std::vector<std::size_t> own_charges;  // their charges, same order
};

HeldWindow fill_held_window(CapRig& rig, std::uint32_t salt)
{
    HeldWindow w;
    rig.attach_second();
    const std::vector<MutableTransaction> other{tx_charged(salt, kOtherBytes)};
    rig.remember_from(rig.peer2, other);
    w.other = ids(other);
    for (std::uint32_t round = 0; round < kTemplateRounds; ++round) {
        const auto txs = txs_totalling(salt + 100 + round * 100, kTemplateRoundBytes);
        const auto h = ids(txs);
        rig.node->hold_in_template(h);
        rig.remember(txs);
        rig.forget(h);
        w.templated.insert(w.templated.end(), h.begin(), h.end());
    }
    const auto own = txs_totalling(salt + 100 + kTemplateRounds * 100, kOwnBytes);
    rig.remember(own);
    w.own = ids(own);
    for (const auto& tx : own)
        w.own_charges.push_back(charge_of(tx));
    EXPECT_TRUE(rig.connected()) << "fixture: the first peer stays under its cap";
    EXPECT_TRUE(rig.connected_second()) << "fixture: the second peer is connected";
    EXPECT_EQ(rig.total(), kOwnBytes) << "fixture: the first peer remembers its last round";
    EXPECT_EQ(rig.node->peer_known_bytes(), kHeldBytes) << "fixture: every entry is held, none dropped";
    return w;
}

// After the shrink: exactly the oldest entries of the first peer's round that
// bring the window within its budget are gone. Its newer entries, every entry
// a template lists and the second peer's entry stay.
void expect_window_back_at_budget(CapRig& rig, const HeldWindow& w)
{
    std::size_t expected = kHeldBytes;
    std::size_t dropped = 0;
    while (expected > CapNode::kPeerKnownCap && dropped < w.own.size())
        expected -= w.own_charges[dropped++];
    ASSERT_GT(dropped, 0u);
    ASSERT_LT(dropped, w.own.size()) << "fixture: the budget falls inside the first peer's round";

    for (std::size_t i = 0; i < w.own.size(); ++i)
        EXPECT_EQ(rig.node->knows(w.own[i]), i >= dropped)
            << "first peer's entry " << i << ": the oldest " << dropped << " go, the rest stay";
    std::size_t templated_missing = 0;
    for (const auto& h : w.templated)
        templated_missing += rig.node->knows(h) ? 0u : 1u;
    EXPECT_EQ(templated_missing, 0u) << "an entry a retained template lists stays";
    EXPECT_TRUE(rig.node->knows(w.other.front())) << "an entry a connected peer remembers stays";

    EXPECT_EQ(rig.node->peer_known_bytes(), expected);
    EXPECT_LE(rig.node->peer_known_bytes(), CapNode::kPeerKnownCap)
        << "the window is back within its budget";
    EXPECT_GT(rig.node->peer_known_bytes(), CapNode::kPeerKnownCap - 100000)
        << "eviction stops at the budget and leaves the rest of the window";
}

// The first peer is removed while it still remembers its round; no remember_tx
// follows. The removal is what brings the window back to its budget.
void held_window_shrinks_on_removal(bool actual_arm, Removal how)
{
    CapRig rig(actual_arm);
    const HeldWindow w = fill_held_window(rig, 20000);
    ASSERT_GT(rig.node->peer_known_bytes(), CapNode::kPeerKnownCap);

    if (how == Removal::close)
        rig.node->close(rig.addr);
    else
        rig.node->error(std::string("test: peer error"), rig.addr);
    ASSERT_FALSE(rig.connected());
    ASSERT_TRUE(rig.connected_second()) << "the second peer stays connected";
    expect_window_back_at_budget(rig, w);
}

// Offset of the first `needle` at or after `from` that starts a code line:
// only blanks before it on its line, and not inside a /* */ block. A
// commented-out statement does not count.
std::size_t find_code_line(const std::string& src, const std::string& needle, std::size_t from)
{
    for (auto pos = src.find(needle, from); pos != std::string::npos; pos = src.find(needle, pos + 1)) {
        const auto nl = src.rfind('\n', pos);
        const std::size_t bol = nl == std::string::npos ? 0 : nl + 1;
        if (src.find_first_not_of(" \t", bol) != pos)
            continue;
        const auto block_open = src.rfind("/*", pos);
        const auto block_close = src.rfind("*/", pos);
        if (block_open != std::string::npos
            && (block_close == std::string::npos || block_close < block_open))
            continue;
        return pos;
    }
    return std::string::npos;
}
} // namespace

TEST(DashRememberedCap, LegacyHeldWindowShrinksWhenThePeerCloses) { held_window_shrinks_on_removal(false, Removal::close); }
TEST(DashRememberedCap, ActualHeldWindowShrinksWhenThePeerCloses) { held_window_shrinks_on_removal(true, Removal::close); }
TEST(DashRememberedCap, LegacyHeldWindowShrinksWhenThePeerErrors) { held_window_shrinks_on_removal(false, Removal::error); }
TEST(DashRememberedCap, ActualHeldWindowShrinksWhenThePeerErrors) { held_window_shrinks_on_removal(true, Removal::error); }

// (#1948) The clean cycle's IO phase runs the same shrink with no peer removed
// (CleanCycleIoPhaseShrinksPeerKnownTxs pins the call). Nothing goes while
// every entry is held. Once the first peer releases its round (it stays
// connected), the shrink drops the oldest of that round down to the budget;
// what the templates and the second peer hold stays.
TEST(DashRememberedCap, CleanCycleShrinkDropsOnlyUnheldEntriesDownToTheBudget)
{
    CapRig rig(false);
    const HeldWindow w = fill_held_window(rig, 40000);
    rig.node->shrink();
    EXPECT_EQ(rig.node->peer_known_bytes(), kHeldBytes) << "nothing goes while every entry is held";
    for (const auto& h : w.own)
        EXPECT_TRUE(rig.node->knows(h)) << "the connected first peer still remembers its round";

    rig.forget(w.own);
    ASSERT_TRUE(rig.connected());
    ASSERT_EQ(rig.total(), 0u);
    rig.node->shrink();   // what the clean cycle's IO phase runs
    expect_window_back_at_budget(rig, w);
}

// (#1948) The clean cycle runs the same shrink in its IO phase (the IO thread
// owns m_known_txs), after drain_pending_adds and before the slot is released;
// never in the compute phase. Source guard over node.cpp: every anchor must
// start a code line, so a commented-out call does not satisfy it.
TEST(DashRememberedCap, CleanCycleIoPhaseShrinksPeerKnownTxs)
{
    const std::string call = "shrink_peer_known_txs();";
    EXPECT_EQ(find_code_line("    // shrink_peer_known_txs();\n", call, 0), std::string::npos);
    EXPECT_EQ(find_code_line("    x(); // shrink_peer_known_txs();\n", call, 0), std::string::npos);
    EXPECT_EQ(find_code_line("    /* shrink_peer_known_txs(); */\n", call, 0), std::string::npos);
    EXPECT_EQ(find_code_line("/*\n    shrink_peer_known_txs();\n*/\n", call, 0), std::string::npos);
    EXPECT_EQ(find_code_line("    x();\n    shrink_peer_known_txs();\n", call, 0), 13u);

    std::ifstream f(DASH_NODE_CPP_SRC);
    ASSERT_TRUE(f.good()) << DASH_NODE_CPP_SRC;
    const std::string src((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    const auto clean = find_code_line(src, "void NodeImpl::clean_tracker()", 0);
    ASSERT_NE(clean, std::string::npos);
    const auto io = find_code_line(src, "boost::asio::post(*m_context, [this, clean_best_changed]()", clean);
    ASSERT_NE(io, std::string::npos);
    const auto drain = find_code_line(src, "drain_pending_adds();", io);
    const auto release = src.find("io_slot.release()", io);
    ASSERT_NE(drain, std::string::npos);
    ASSERT_NE(release, std::string::npos);
    const auto shrink = find_code_line(src, call, clean);
    ASSERT_NE(shrink, std::string::npos) << "the clean cycle shrinks the window";
    EXPECT_GT(shrink, drain) << "in the IO-phase post, after drain_pending_adds";
    EXPECT_LT(shrink, release) << "a code line before the slot is released";
}
