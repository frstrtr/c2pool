// SPDX-License-Identifier: AGPL-3.0-or-later
//
// DGB per-peer remembered-tx byte cap: port of the LTC rule (#1586,
// src/impl/ltc/peer.hpp + protocol_{actual,legacy}.cpp) to dgb::Peer and the
// dgb remember_tx / forget_tx handlers, plus the matching send-side rule.
//
// Rules pinned here (p2pool p2p.py handle_remember_tx, handle_forget_tx,
// sendShares):
//   * every tx a peer asks us to remember charges that peer its packed size
//     (with witness) plus REMEMBERED_TX_OVERHEAD, in phase 1 (hash of a tx we
//     know: the known tx's packed size) and in phase 2 (full body);
//   * once the peer's total passes MAX_REMEMBERED_TXS_SIZE the handler calls
//     close_connection(peer->addr()) and stops; no later tx of that message is
//     stored;
//   * forget_tx gives back exactly the stored charge;
//   * re-remembering a hash replaces its charge;
//   * send side: a remember_tx batch is sent only while the receiver's total
//     stays within the cap, charged with the same per-tx size the receiver
//     applies;
//   * the dashboard's peer snapshot reports what the peer has remembered, in
//     bytes, as txpool_size (#2601; p2pool web.py peer_txpool_sizes =
//     peer.remembered_txs_size).
//
// The handler cases drive the REAL dgb::Legacy and dgb::Actual handlers with a
// peer built on a real loopback socket. The probe records close_connection
// calls and leaves the socket up for the asserts. All sizes derive from
// dgb::Peer::MAX_REMEMBERED_TXS_SIZE.
//
// Folded into the allowlisted dgb_share_test target (the #769 trap).

#include <gtest/gtest.h>

#include <impl/dgb/node.hpp>
#include <impl/dgb/messages.hpp>
#include <impl/dgb/peer.hpp>

#include <core/filesystem.hpp>
#include <core/hash.hpp>
#include <core/netaddress.hpp>
#include <core/pack.hpp>
#include <core/socket.hpp>

#include <boost/asio.hpp>

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

#ifndef DGB_NODE_SRC
#error "DGB_NODE_SRC must be defined by CMake to the path of src/impl/dgb/node.cpp"
#endif

namespace {

using boost::asio::ip::tcp;
using dgb::coin::MutableTransaction;
using dgb::coin::Transaction;

constexpr std::int64_t kCap      = dgb::Peer::MAX_REMEMBERED_TXS_SIZE;
constexpr std::int64_t kOverhead = dgb::Peer::REMEMBERED_TX_OVERHEAD;

// ── tx builders ─────────────────────────────────────────────────────────────

// One-input, one-output tx. `tag` makes the hash unique; the output script is
// `script_len` bytes; `witness` adds a 72-byte input witness item.
MutableTransaction make_tx(std::uint32_t tag, std::size_t script_len, bool witness = false)
{
    MutableTransaction tx;
    tx.version = 2;
    tx.locktime = tag;
    dgb::coin::TxIn in;
    in.prevout.hash = uint256(static_cast<std::uint64_t>(tag) + 1);
    in.prevout.index = 0;
    in.sequence = 0xffffffff;
    if (witness)
        in.scriptWitness.stack = { std::vector<unsigned char>(72, 0x30) };
    tx.vin.push_back(in);
    dgb::coin::TxOut out;
    out.value = 1000;
    out.scriptPubKey.m_data.assign(script_len, 0x6a);
    tx.vout.push_back(out);
    return tx;
}

std::int64_t packed_size(const MutableTransaction& tx)
{
    return static_cast<std::int64_t>(pack(dgb::coin::TX_WITH_WITNESS(tx)).size());
}

// Same key the phase-2 handler computes: Hash(pack(TX_WITH_WITNESS(tx))).
uint256 body_hash(const MutableTransaction& tx)
{
    auto packed = pack(dgb::coin::TX_WITH_WITNESS(tx));
    return Hash(packed.get_span());
}

std::int64_t charge_of(const MutableTransaction& tx) { return packed_size(tx) + kOverhead; }

std::int64_t charge_of(const std::vector<MutableTransaction>& txs)
{
    std::int64_t total = 0;
    for (const auto& tx : txs)
        total += charge_of(tx);
    return total;
}

// `count` txs whose output scripts are kCap / `parts` bytes, tags from `first_tag`.
std::vector<MutableTransaction> big_txs(std::uint32_t first_tag, int count, std::int64_t parts)
{
    std::vector<MutableTransaction> txs;
    for (int i = 0; i < count; ++i)
        txs.push_back(make_tx(first_tag + static_cast<std::uint32_t>(i),
                              static_cast<std::size_t>(kCap / parts)));
    return txs;
}

std::vector<uint256> hashes_of(const std::vector<MutableTransaction>& txs)
{
    std::vector<uint256> out;
    for (const auto& tx : txs)
        out.push_back(body_hash(tx));
    return out;
}

// Index of the tx whose charge first takes the running total past kCap.
std::size_t crossing_index(const std::vector<MutableTransaction>& txs)
{
    std::int64_t running = 0;
    for (std::size_t i = 0; i < txs.size(); ++i)
    {
        running += charge_of(txs[i]);
        if (running > kCap)
            return i;
    }
    return txs.size();
}

std::unique_ptr<dgb::message_remember_tx> remember_msg(std::vector<uint256> hashes,
                                                       std::vector<MutableTransaction> txs)
{
    auto m = std::make_unique<dgb::message_remember_tx>();
    m->m_tx_hashes = std::move(hashes);
    m->m_txs = std::move(txs);
    return m;
}

std::unique_ptr<dgb::message_forget_tx> forget_msg(std::vector<uint256> hashes)
{
    auto m = std::make_unique<dgb::message_forget_tx>();
    m->m_tx_hashes = std::move(hashes);
    return m;
}

// ── socket peer (same construction as legacy_addrme_self_probe_test.cpp) ────

const std::vector<std::byte>& test_prefix()
{
    static const std::vector<std::byte> prefix{
        std::byte{0xfc}, std::byte{0xc1}, std::byte{0xb7}, std::byte{0xdc}};
    return prefix;
}

struct StubCommunicator : public core::ICommunicator
{
    std::atomic<int> error_count{0};

    void error(const message_error_type&, const NetService&,
               const std::source_location = std::source_location::current()) override
    {
        error_count.fetch_add(1, std::memory_order_relaxed);
    }
    void error(const boost::system::error_code&, const NetService&,
               const std::source_location = std::source_location::current()) override
    {
        error_count.fetch_add(1, std::memory_order_relaxed);
    }
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    const std::vector<std::byte>& get_prefix() const override { return test_prefix(); }
};

struct LoopbackPair
{
    boost::asio::io_context ioc_peer;
    boost::asio::io_context ioc_node;
    std::unique_ptr<tcp::acceptor> acceptor;
    std::unique_ptr<tcp::socket> theirs;
    std::unique_ptr<tcp::socket> ours;

    LoopbackPair()
    {
        acceptor = std::make_unique<tcp::acceptor>(
            ioc_peer, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
        acceptor->listen();
        ours = std::make_unique<tcp::socket>(ioc_node);
        ours->connect(acceptor->local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor->accept());
    }
};

dgb::NodeImpl::peer_ptr make_socket_peer(LoopbackPair& pair, StubCommunicator& stub)
{
    auto sock = std::make_shared<core::Socket>(
        std::move(pair.ours), core::outgoing, &stub,
        std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
    sock->init();
    return std::make_shared<dgb::NodeImpl::peer_t>(sock);
}

// dgb::Legacy / dgb::Actual with the raw-frame entry stubbed (pool::NodeBridge
// supplies it in production), close_connection recorded, and m_known_txs
// exposed. `using Generation::handle` keeps the real typed handlers visible.
template <typename Generation>
class RtxProbe : public Generation
{
public:
    using Generation::handle;
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    void close_connection(const NetService& service) override { closed.push_back(service); }

    std::map<uint256, Transaction>& known_txs() { return this->m_known_txs; }

    // Hold `peer` as a handshaken peer, keyed by its nonce as the IO thread
    // keys m_peers; the peer-info snapshot lists m_peers.
    void adopt(std::uint64_t nonce, const dgb::NodeImpl::peer_ptr& peer)
    {
        this->m_peers[nonce] = peer;
    }

    std::vector<NetService> closed;
};

using ProbeLegacy = RtxProbe<dgb::Legacy>;
using ProbeActual = RtxProbe<dgb::Actual>;

// One probe node plus one connected peer.
template <typename ProbeT>
struct Rig
{
    LoopbackPair pair;
    StubCommunicator stub;
    std::unique_ptr<ProbeT> node = std::make_unique<ProbeT>();
    dgb::NodeImpl::peer_ptr peer = make_socket_peer(pair, stub);

    void remember(std::vector<uint256> hashes, std::vector<MutableTransaction> txs)
    {
        node->handle(remember_msg(std::move(hashes), std::move(txs)), peer);
    }
    void forget(std::vector<uint256> hashes)
    {
        node->handle(forget_msg(std::move(hashes)), peer);
    }
    bool disconnected() const { return !node->closed.empty(); }
};

// The node's AddrStore is file-backed under the data dir; each case gets its
// own empty one.
class DgbRememberedTxCap : public ::testing::Test
{
protected:
    void SetUp() override
    {
        m_prev = core::filesystem::data_dir_override();
        static int seq = 0;
        m_dir = std::filesystem::temp_directory_path()
              / ("c2pool-dgb-rtx-cap-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
        std::filesystem::remove_all(m_dir);
        std::filesystem::create_directories(m_dir);
        core::filesystem::set_data_dir(m_dir);
    }
    void TearDown() override
    {
        core::filesystem::set_data_dir(m_prev);
        std::error_code ec;
        std::filesystem::remove_all(m_dir, ec);
    }

private:
    std::filesystem::path m_prev;
    std::filesystem::path m_dir;
};

// ── handler scenarios, run against both generations ─────────────────────────

// Phase 2: full bodies whose charges cross the cap in one message.
template <typename ProbeT>
void phase2_crossing_disconnects()
{
    Rig<ProbeT> rig;
    const auto txs = big_txs(1000, 12, 10);
    const auto hashes = hashes_of(txs);
    const std::size_t k = crossing_index(txs);
    ASSERT_LT(k + 1, txs.size()) << "the message must carry txs after the crossing one";

    rig.remember({}, txs);

    ASSERT_EQ(rig.node->closed.size(), 1u) << "crossing the cap must disconnect the peer once";
    EXPECT_EQ(rig.node->closed[0].to_string(), rig.peer->addr().to_string());

    std::int64_t expected = 0;
    for (std::size_t i = 0; i <= k; ++i)
        expected += charge_of(txs[i]);
    EXPECT_EQ(rig.peer->m_remembered_txs_size, expected);
    EXPECT_GT(rig.peer->m_remembered_txs_size, kCap);

    // Stored: up to and including the crossing tx. Not stored: anything after it.
    EXPECT_EQ(rig.peer->m_remembered_txs.size(), k + 1);
    for (std::size_t i = 0; i < txs.size(); ++i)
        EXPECT_EQ(rig.peer->m_remembered_txs.count(hashes[i]), i <= k ? 1u : 0u) << "tx " << i;

    // The shared known-tx pool takes only the txs admitted under the cap.
    for (std::size_t i = 0; i < txs.size(); ++i)
        EXPECT_EQ(rig.node->known_txs().count(hashes[i]), i < k ? 1u : 0u) << "tx " << i;
}

// Phase 1: one hash of a tx we know charges that tx's packed size; an unknown
// hash charges nothing; known hashes crossing the cap disconnect.
template <typename ProbeT>
void phase1_charges_known_tx_size()
{
    {
        Rig<ProbeT> rig;
        const auto tx = make_tx(7, 900, /*witness=*/true);
        const auto h = body_hash(tx);
        rig.node->known_txs().emplace(h, Transaction(tx));

        rig.remember({h, uint256(0xdead)}, {});

        EXPECT_FALSE(rig.disconnected());
        EXPECT_EQ(rig.peer->m_remembered_txs_size, packed_size(tx) + kOverhead);
        EXPECT_EQ(rig.peer->m_remembered_txs_size, charge_of(tx));
        EXPECT_EQ(rig.peer->m_remembered_txs.count(h), 1u);
        EXPECT_EQ(rig.peer->m_remembered_txs.count(uint256(0xdead)), 0u);
    }
    {
        Rig<ProbeT> rig;
        const auto txs = big_txs(2000, 12, 10);
        const auto hashes = hashes_of(txs);
        for (std::size_t i = 0; i < txs.size(); ++i)
            rig.node->known_txs().emplace(hashes[i], Transaction(txs[i]));
        const std::size_t k = crossing_index(txs);
        ASSERT_LT(k + 1, txs.size());

        rig.remember(hashes, {});

        ASSERT_EQ(rig.node->closed.size(), 1u) << "phase-1 hashes crossing the cap must disconnect";
        EXPECT_EQ(rig.node->closed[0].to_string(), rig.peer->addr().to_string());
        EXPECT_GT(rig.peer->m_remembered_txs_size, kCap);
        EXPECT_EQ(rig.peer->m_remembered_txs.size(), k + 1);
        for (std::size_t i = k + 1; i < txs.size(); ++i)
            EXPECT_EQ(rig.peer->m_remembered_txs.count(hashes[i]), 0u) << "tx " << i;
    }
}

// forget_tx frees budget: A + B fit, A + B + C does not, B + C fits.
template <typename ProbeT>
void forget_frees_budget()
{
    Rig<ProbeT> rig;
    const auto a = big_txs(3000, 5, 10);
    const auto b = big_txs(3100, 2, 10);
    const auto c = big_txs(3200, 5, 10);
    ASSERT_LE(charge_of(a) + charge_of(b), kCap);
    ASSERT_LE(charge_of(b) + charge_of(c), kCap);
    ASSERT_GT(charge_of(a) + charge_of(b) + charge_of(c), kCap)
        << "C must cross the cap unless A's charge is given back";

    rig.remember({}, a);
    rig.remember({}, b);
    ASSERT_FALSE(rig.disconnected());
    EXPECT_EQ(rig.peer->m_remembered_txs_size, charge_of(a) + charge_of(b));

    rig.forget(hashes_of(a));
    EXPECT_EQ(rig.peer->m_remembered_txs_size, charge_of(b));
    for (const auto& h : hashes_of(a))
        EXPECT_EQ(rig.peer->m_remembered_txs.count(h), 0u);

    rig.remember({}, c);
    EXPECT_FALSE(rig.disconnected()) << "forget_tx must give back A's charge";
    EXPECT_EQ(rig.peer->m_remembered_txs_size, charge_of(b) + charge_of(c));
    EXPECT_EQ(rig.peer->m_remembered_txs.size(), b.size() + c.size());

    rig.forget(hashes_of(b));
    rig.forget(hashes_of(c));
    EXPECT_EQ(rig.peer->m_remembered_txs_size, 0);
    EXPECT_TRUE(rig.peer->m_remembered_txs.empty());
}

// A hash the peer already holds is skipped, not charged again.
template <typename ProbeT>
void repeated_hash_charged_once()
{
    Rig<ProbeT> rig;
    const auto tx = make_tx(11, 5000);
    const auto h = body_hash(tx);
    rig.node->known_txs().emplace(h, Transaction(tx));

    rig.remember({}, {tx, tx});
    rig.remember({h}, {tx});
    EXPECT_FALSE(rig.disconnected());
    EXPECT_EQ(rig.peer->m_remembered_txs_size, charge_of(tx));
    EXPECT_EQ(rig.peer->m_remembered_txs.size(), 1u);
}

// What the dashboard reads for the one peer `node` holds (#2601): -1 when the
// peer-info snapshot does not list it with an integer txpool_size.
template <typename NodeT>
std::int64_t reported_txpool_size(NodeT& node)
{
    node.publish_peer_info_snapshot();
    const auto snap = node.get_peer_info_json();
    if (!snap.is_array() || snap.size() != 1 || !snap[0].contains("txpool_size")
        || !snap[0]["txpool_size"].is_number_integer())
        return -1;
    return snap[0]["txpool_size"].template get<std::int64_t>();
}

// The peer snapshot's txpool_size follows the handlers' account (#2601).
template <typename ProbeT>
void snapshot_reports_remembered_bytes()
{
    Rig<ProbeT> rig;
    rig.node->adopt(1, rig.peer);
    const std::vector<MutableTransaction> txs{make_tx(7001, 5000), make_tx(7002, 6000),
                                              make_tx(7003, 7000)};

    EXPECT_EQ(reported_txpool_size(*rig.node), 0) << "a peer that remembered nothing reports 0";

    rig.remember({}, txs);
    ASSERT_FALSE(rig.disconnected());
    ASSERT_EQ(rig.peer->m_remembered_txs_size, charge_of(txs))
        << "harness: the handler charges packed + 100 each";
    EXPECT_EQ(reported_txpool_size(*rig.node), charge_of(txs)) << "txpool_size is the bytes remembered";

    rig.forget({body_hash(txs[0])});
    EXPECT_EQ(reported_txpool_size(*rig.node), charge_of(txs[1]) + charge_of(txs[2]))
        << "forget_tx lowers it by what it gave back";
}

std::string read_node_src()
{
    std::ifstream in(DGB_NODE_SRC);
    EXPECT_TRUE(in.good()) << "cannot open " << DGB_NODE_SRC;
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// Body text of `<sig>...` up to the first column-0 closing brace.
std::string function_body(const std::string& src, const std::string& sig)
{
    const auto start = src.find(sig);
    if (start == std::string::npos)
        return "";
    auto end = src.find("\n}\n", start);
    if (end == std::string::npos)
        end = src.size();
    return src.substr(start, end - start);
}

} // namespace

// ── dgb::Peer account (port of LTC ingest_bounds_test LtcRememberedTxCap) ───

TEST_F(DgbRememberedTxCap, PeerChargesEachInsertAndTripsOverTheCap)
{
    dgb::Peer peer;
    MutableTransaction mtx;
    Transaction tx(mtx);
    EXPECT_FALSE(peer.remembered_txs_over_cap());
    EXPECT_EQ(peer.m_remembered_txs_size, 0);

    peer.remember_tx(uint256(1), tx, kCap - kOverhead);
    EXPECT_FALSE(peer.remembered_txs_over_cap()) << "a total equal to the cap is within it";
    EXPECT_EQ(peer.m_remembered_txs_size, kCap);

    peer.remember_tx(uint256(2), tx, 1);
    EXPECT_TRUE(peer.remembered_txs_over_cap());
    EXPECT_EQ(peer.m_remembered_txs.size(), 2u);
}

TEST_F(DgbRememberedTxCap, PeerForgetGivesBackExactlyWhatRememberCharged)
{
    dgb::Peer peer;
    MutableTransaction mtx;
    Transaction tx(mtx);
    peer.remember_tx(uint256(1), tx, 5000);
    peer.remember_tx(uint256(2), tx, 7000);
    EXPECT_EQ(peer.m_remembered_txs_size, 5000 + 7000 + 2 * kOverhead);

    peer.forget_tx(uint256(1));
    EXPECT_EQ(peer.m_remembered_txs_size, 7000 + kOverhead);
    EXPECT_EQ(peer.m_remembered_txs.count(uint256(1)), 0u);

    peer.forget_tx(uint256(999));   // never remembered: no change, never negative
    EXPECT_EQ(peer.m_remembered_txs_size, 7000 + kOverhead);
    peer.forget_tx(uint256(2));
    EXPECT_EQ(peer.m_remembered_txs_size, 0);
    EXPECT_TRUE(peer.m_remembered_txs.empty());
}

TEST_F(DgbRememberedTxCap, PeerOverwriteOfTheSameHashDoesNotDoubleCharge)
{
    dgb::Peer peer;
    MutableTransaction mtx;
    Transaction tx(mtx);
    peer.remember_tx(uint256(1), tx, 5000);
    peer.remember_tx(uint256(1), tx, 5000);   // insert_or_assign overwrite
    EXPECT_EQ(peer.m_remembered_txs_size, 5000 + kOverhead);
    EXPECT_EQ(peer.m_remembered_txs.size(), 1u);

    // An overwrite with a different size replaces the charge.
    peer.remember_tx(uint256(1), tx, 9000);
    EXPECT_EQ(peer.m_remembered_txs_size, 9000 + kOverhead);

    // Overwriting one hash any number of times never accumulates to the cap.
    const std::int64_t tenth = kCap / 10;
    for (int i = 0; i < 30; ++i)
        peer.remember_tx(uint256(1), tx, tenth);
    EXPECT_EQ(peer.m_remembered_txs_size, tenth + kOverhead);
    EXPECT_FALSE(peer.remembered_txs_over_cap());

    peer.forget_tx(uint256(1));
    EXPECT_EQ(peer.m_remembered_txs_size, 0);
}

// ── real remember_tx / forget_tx handlers ───────────────────────────────────

TEST_F(DgbRememberedTxCap, LegacyPhase2CrossingTheCapDisconnects)
{
    phase2_crossing_disconnects<ProbeLegacy>();
}

TEST_F(DgbRememberedTxCap, ActualPhase2CrossingTheCapDisconnects)
{
    phase2_crossing_disconnects<ProbeActual>();
}

TEST_F(DgbRememberedTxCap, LegacyPhase1ChargesTheKnownTxPackedSize)
{
    phase1_charges_known_tx_size<ProbeLegacy>();
}

TEST_F(DgbRememberedTxCap, ActualPhase1ChargesTheKnownTxPackedSize)
{
    phase1_charges_known_tx_size<ProbeActual>();
}

TEST_F(DgbRememberedTxCap, LegacyForgetTxFreesBudget)
{
    forget_frees_budget<ProbeLegacy>();
}

TEST_F(DgbRememberedTxCap, ActualForgetTxFreesBudget)
{
    forget_frees_budget<ProbeActual>();
}

TEST_F(DgbRememberedTxCap, LegacyRepeatedHashIsChargedOnce)
{
    repeated_hash_charged_once<ProbeLegacy>();
}

TEST_F(DgbRememberedTxCap, ActualRepeatedHashIsChargedOnce)
{
    repeated_hash_charged_once<ProbeActual>();
}

TEST_F(DgbRememberedTxCap, LegacySnapshotReportsTheRememberedBytes)
{
    snapshot_reports_remembered_bytes<ProbeLegacy>();
}

TEST_F(DgbRememberedTxCap, ActualSnapshotReportsTheRememberedBytes)
{
    snapshot_reports_remembered_bytes<ProbeActual>();
}

// ── send side ───────────────────────────────────────────────────────────────

// The sender's per-tx charge equals what the receiving handler books, for
// bodies (with and without witness) and for a phase-1 hash.
TEST_F(DgbRememberedTxCap, SenderChargeEqualsReceiverCharge)
{
    Rig<ProbeLegacy> rig;
    std::vector<MutableTransaction> batch = {
        make_tx(21, 40), make_tx(22, 3000, /*witness=*/true), make_tx(23, 70000),
        make_tx(24, 250, /*witness=*/true)};

    std::int64_t sender = 0;
    for (const auto& tx : batch)
        sender += dgb::remembered_tx_size(tx);
    EXPECT_EQ(sender, charge_of(batch));

    rig.remember({}, batch);
    EXPECT_FALSE(rig.disconnected());
    EXPECT_EQ(rig.peer->m_remembered_txs_size, sender);

    const auto known = make_tx(25, 1200, /*witness=*/true);
    const auto h = body_hash(known);
    rig.node->known_txs().emplace(h, Transaction(known));
    rig.remember({h}, {});
    EXPECT_EQ(rig.peer->m_remembered_txs_size,
              sender + dgb::remembered_tx_size(rig.node->known_txs().at(h)));
}

// A batch the sender admits never trips the receiver; the next tx makes a
// batch the sender refuses, and that batch does trip the receiver.
TEST_F(DgbRememberedTxCap, SenderAdmitsOnlyBatchesTheReceiverKeeps)
{
    std::vector<MutableTransaction> fit;
    std::uint32_t tag = 4000;
    std::int64_t fit_size = 0;
    for (;;)
    {
        auto tx = make_tx(tag++, static_cast<std::size_t>(kCap / 10));
        if (fit_size + dgb::remembered_tx_size(tx) >= kCap)
            break;
        fit_size += dgb::remembered_tx_size(tx);
        fit.push_back(std::move(tx));
    }
    auto over = fit;
    over.push_back(make_tx(tag++, static_cast<std::size_t>(kCap / 10)));
    const std::int64_t over_size = fit_size + dgb::remembered_tx_size(over.back());
    ASSERT_LT(fit_size, kCap);
    ASSERT_GT(over_size, kCap);

    dgb::Peer sender;
    EXPECT_FALSE(sender.reserve_remote_remembered(over_size));
    EXPECT_EQ(sender.m_remote_remembered_txs_size, 0) << "a refused batch books nothing";
    {
        Rig<ProbeLegacy> receiver;
        receiver.remember({}, over);
        EXPECT_TRUE(receiver.disconnected()) << "the refused batch is one the receiver rejects";
    }

    EXPECT_TRUE(sender.reserve_remote_remembered(fit_size));
    EXPECT_EQ(sender.m_remote_remembered_txs_size, fit_size);
    {
        Rig<ProbeLegacy> receiver;
        receiver.remember({}, fit);
        EXPECT_FALSE(receiver.disconnected());
        EXPECT_EQ(receiver.peer->m_remembered_txs_size, fit_size);
    }

    // The outstanding batch counts against the next one until released.
    EXPECT_FALSE(sender.reserve_remote_remembered(over_size - fit_size));
    sender.release_remote_remembered(fit_size);
    EXPECT_EQ(sender.m_remote_remembered_txs_size, 0);
    EXPECT_TRUE(sender.reserve_remote_remembered(over_size - fit_size));
    sender.release_remote_remembered(over_size - fit_size);
    EXPECT_EQ(sender.m_remote_remembered_txs_size, 0);
}

// The send-side total stays strictly below the cap: a batch to max - 1 is
// admitted, one to max is refused and books nothing.
TEST_F(DgbRememberedTxCap, SenderTotalStaysStrictlyBelowTheCap)
{
    dgb::Peer sender;
    EXPECT_TRUE(sender.reserve_remote_remembered(kCap - 1));
    EXPECT_EQ(sender.m_remote_remembered_txs_size, kCap - 1);
    sender.release_remote_remembered(kCap - 1);
    EXPECT_FALSE(sender.reserve_remote_remembered(kCap)) << "a batch to exactly the cap was admitted";
    EXPECT_EQ(sender.m_remote_remembered_txs_size, 0);

    EXPECT_TRUE(sender.reserve_remote_remembered(kCap - 2));
    EXPECT_TRUE(sender.reserve_remote_remembered(1));
    EXPECT_EQ(sender.m_remote_remembered_txs_size, kCap - 1);
    EXPECT_FALSE(sender.reserve_remote_remembered(1)) << "the total reached the cap";
    EXPECT_EQ(sender.m_remote_remembered_txs_size, kCap - 1);
}

// send_shares brackets every remember_tx batch with the send-side rule: the
// batch is charged with dgb::remembered_tx_size, reserved before the
// remember_tx frame (a refusal returns before any frame), and released with
// the closing forget_tx.
TEST_F(DgbRememberedTxCap, SendSharesBracketsEachBatchWithTheCap)
{
    const std::string body = function_body(read_node_src(),
                                           "std::vector<uint256> NodeImpl::send_shares(");
    ASSERT_FALSE(body.empty()) << "send_shares() not found in node.cpp";

    EXPECT_NE(body.find("remembered_batch_size += dgb::remembered_tx_size(it->second);"),
              std::string::npos) << "phase-1 hashes must be charged";
    EXPECT_NE(body.find("remembered_batch_size += dgb::remembered_tx_size(tx);"),
              std::string::npos) << "full bodies must be charged";

    const auto reserve = body.find("if (!peer->reserve_remote_remembered(remembered_batch_size))");
    const auto refusal = body.find("return {};", reserve == std::string::npos ? 0 : reserve);
    const auto rtx     = body.find("message_remember_tx::make_raw(");
    const auto shares  = body.find("message_shares::make_raw(");
    const auto ftx     = body.find("message_forget_tx::make_raw(");
    const auto release = body.find("peer->release_remote_remembered(remembered_batch_size);");

    ASSERT_NE(reserve, std::string::npos) << "send_shares never applies the send-side cap";
    ASSERT_NE(rtx, std::string::npos);
    ASSERT_NE(shares, std::string::npos);
    ASSERT_NE(ftx, std::string::npos);
    ASSERT_NE(release, std::string::npos) << "the batch is never released";
    EXPECT_LT(reserve, refusal);
    EXPECT_LT(refusal, rtx) << "a refused batch must return before the remember_tx frame";
    EXPECT_LT(rtx, shares);
    EXPECT_LT(shares, ftx);
    EXPECT_LT(ftx, release) << "release follows the forget_tx frame";
}
