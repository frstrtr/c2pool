// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Per-peer remembered-tx cap on the BCH sharechain. p2pool p2p.py
// max_remembered_txs_size, as the network's peers run it: a peer's remembered
// set is capped at 25,000,000 bytes, each tx charged its packed size plus 100
// bytes.
//
//   [1] a remember_tx whose bodies take the peer over the cap disconnects it;
//       nothing after the crossing tx is stored;
//   [2] a hash-only entry is charged the packed size of the known tx;
//   [3] the cap holds across messages; forget_tx gives back exactly what was
//       charged, and forgetting a hash never remembered gives back nothing;
//   [4] send side: remember_cap_prefix keeps one remember_tx strictly under
//       the cap, and a remember_tx it allows never trips the receiver.
//   [5] the dashboard's peer snapshot reports what the peer has remembered,
//       in bytes, as txpool_size (#2601; p2pool web.py peer_txpool_sizes =
//       peer.remembered_txs_size).
//
// [1]-[3] and [5] run against both handlers (bch::Legacy, bch::Actual), each with a
// real loopback socket peer and a private data dir.
//
// HARNESS: the bch test tree is plain int main()/CHECK (no GTest), so this TU
// exposes run_remembered_txs_cap_checks() and rides the already-allowlisted
// bch_embedded_block_broadcast_test executable, which compiles the real
// node.cpp TU.
// ---------------------------------------------------------------------------

#include <impl/bch/node.hpp>
#include <impl/bch/known_txs_retention.hpp>
#include <impl/bch/messages.hpp>

#include <core/filesystem.hpp>
#include <core/hash.hpp>
#include <core/netaddress.hpp>
#include <core/opscript.hpp>
#include <core/socket.hpp>

#include <boost/asio.hpp>

#include <cstdint>
#include <exception>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <system_error>
#include <unistd.h>
#include <vector>

namespace {

using boost::asio::ip::tcp;

constexpr std::int64_t kCap      = 25'000'000; // p2pool p2p.py max_remembered_txs_size
constexpr std::int64_t kOverhead = 100;        // p2pool per-entry charge
constexpr std::size_t kScript    = 990'000;     // ~990 kB packed per test tx

int g_failures = 0;
int g_case_failures = 0;

#define CHECK(cond, what) do { if (!(cond)) { \
    std::cerr << "  FAIL: " #cond " @ line " << __LINE__ << ": " << what << "\n"; \
    ++g_case_failures; } } while (0)
#define REQUIRE(cond, what) do { if (!(cond)) { \
    std::cerr << "  FAIL: " #cond " @ line " << __LINE__ << ": " << what << "\n"; \
    ++g_case_failures; return; } } while (0)

struct StubCommunicator : public core::ICommunicator
{
    void error(const message_error_type&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void error(const boost::system::error_code&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    const std::vector<std::byte>& get_prefix() const override
    {
        static const std::vector<std::byte> p{
            std::byte{0xe3}, std::byte{0xe1}, std::byte{0xf3}, std::byte{0xe8}};
        return p;
    }
};

struct SocketPeer
{
    boost::asio::io_context ioc;
    std::unique_ptr<tcp::acceptor> acceptor;
    std::unique_ptr<tcp::socket> theirs;
    StubCommunicator stub;
    bch::NodeImpl::peer_ptr peer;

    SocketPeer()
    {
        acceptor = std::make_unique<tcp::acceptor>(
            ioc, tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
        acceptor->listen();
        auto ours = std::make_unique<tcp::socket>(ioc);
        ours->connect(acceptor->local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor->accept());
        auto sock = std::make_shared<core::Socket>(
            std::move(ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        peer = std::make_shared<bch::NodeImpl::peer_t>(sock);
    }
};

// The real handlers of `Proto`; close_connection is recorded, not executed.
template <typename Proto>
class CapProbe : public Proto
{
public:
    using Proto::handle;
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    void close_connection(const NetService& addr) override { closed.push_back(addr); }

    void know(const bch::coin::MutableTransaction& tx, const uint256& hash)
    {
        this->m_known_txs.emplace(hash, bch::coin::Transaction(tx));
    }
    bool knows(const uint256& hash) const { return this->m_known_txs.contains(hash); }

    // Hold `peer` as a handshaken peer, keyed by its nonce as the IO thread
    // keys m_peers; the peer-info snapshot lists m_peers.
    void adopt(std::uint64_t nonce, const bch::NodeImpl::peer_ptr& peer)
    {
        this->m_peers[nonce] = peer;
    }

    std::vector<NetService> closed;
};

class PrivateDataDir
{
public:
    PrivateDataDir()
    {
        m_prev = core::filesystem::data_dir_override();
        static int seq = 0;
        m_dir = std::filesystem::temp_directory_path()
              / ("c2pool-bch-rtxcap-kat-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
        std::filesystem::remove_all(m_dir);
        std::filesystem::create_directories(m_dir);
        core::filesystem::set_data_dir(m_dir);
    }
    ~PrivateDataDir()
    {
        core::filesystem::set_data_dir(m_prev);
        std::error_code ec;
        std::filesystem::remove_all(m_dir, ec);
    }

private:
    std::filesystem::path m_prev;
    std::filesystem::path m_dir;
};

struct Tx
{
    bch::coin::MutableTransaction mtx;
    uint256 hash;
    std::int64_t charge;   // packed size + 100, as p2pool charges it
};

Tx make_tx(uint32_t seq)
{
    bch::coin::MutableTransaction mtx;
    mtx.version = 2;
    mtx.locktime = seq;
    bch::coin::TxIn in;
    in.prevout.hash = uint256();
    in.prevout.index = seq;
    in.sequence = 0xffffffff;
    mtx.vin.push_back(in);
    bch::coin::TxOut out;
    out.value = 1;
    const std::vector<unsigned char> script(kScript, 0x6a);
    out.scriptPubKey = OPScript(script.data(), script.data() + script.size());
    mtx.vout.push_back(out);
    auto packed = pack(mtx);
    const auto hash = Hash(packed.get_span());
    return Tx{mtx, hash, static_cast<std::int64_t>(packed.size()) + kOverhead};
}

std::vector<Tx> make_txs(uint32_t first, std::size_t n)
{
    std::vector<Tx> out;
    for (std::size_t i = 0; i < n; ++i)
        out.push_back(make_tx(first + static_cast<uint32_t>(i)));
    return out;
}

std::size_t crossing_index(const std::vector<Tx>& txs)
{
    std::int64_t total = 0;
    for (std::size_t i = 0; i < txs.size(); ++i)
        if ((total += txs[i].charge) > kCap)
            return i;
    return txs.size();
}

using It = std::vector<Tx>::const_iterator;

std::unique_ptr<bch::message_remember_tx> remember_bodies(It b, It e)
{
    auto m = std::make_unique<bch::message_remember_tx>();
    for (; b != e; ++b)
        m->m_txs.push_back(b->mtx);
    return m;
}

std::unique_ptr<bch::message_remember_tx> remember_hashes(const std::vector<Tx>& txs)
{
    auto m = std::make_unique<bch::message_remember_tx>();
    for (const auto& t : txs)
        m->m_tx_hashes.push_back(t.hash);
    return m;
}

std::unique_ptr<bch::message_forget_tx> forget(It b, It e)
{
    auto m = std::make_unique<bch::message_forget_tx>();
    for (; b != e; ++b)
        m->m_tx_hashes.push_back(b->hash);
    return m;
}

// [1]
template <typename Proto>
void BodiesOverTheCapDisconnectAndNothingPastTheCrossingIsStored()
{
    PrivateDataDir dir;
    CapProbe<Proto> node;
    SocketPeer p;
    const auto txs = make_txs(0, 30);
    const std::size_t k = crossing_index(txs);
    REQUIRE(k < txs.size(), "harness: 30 txs of ~990 kB cross 25,000,000 bytes");

    node.handle(remember_bodies(txs.begin(), txs.end()), p.peer);

    REQUIRE(node.closed.size() == 1, "the peer is disconnected");
    CHECK(node.closed[0] == p.peer->addr(), "the right peer is disconnected");
    CHECK(!node.knows(txs[k].hash), "the crossing tx is not added to the known txs");
    for (std::size_t i = k + 1; i < txs.size(); ++i)
    {
        CHECK(!p.peer->m_remembered_txs.contains(txs[i].hash), "tx " << i);
        CHECK(!node.knows(txs[i].hash), "tx " << i);
    }
    for (std::size_t i = 0; i < k; ++i)
        CHECK(p.peer->m_remembered_txs.contains(txs[i].hash), "tx " << i);
}

// [2]
template <typename Proto>
void HashOnlyEntriesAreChargedTheKnownTxSize()
{
    PrivateDataDir dir;
    CapProbe<Proto> node;
    SocketPeer p;
    const auto txs = make_txs(100, 30);
    for (const auto& t : txs)
        node.know(t.mtx, t.hash);
    const std::size_t k = crossing_index(txs);

    node.handle(remember_hashes(txs), p.peer);

    CHECK(node.closed.size() == 1, "the peer is disconnected");
    for (std::size_t i = k + 1; i < txs.size(); ++i)
        CHECK(!p.peer->m_remembered_txs.contains(txs[i].hash), "tx " << i);
}

// [3]
template <typename Proto>
void TheCapHoldsAcrossMessages()
{
    PrivateDataDir dir;
    CapProbe<Proto> node;
    SocketPeer p;
    const auto txs = make_txs(200, 30);

    node.handle(remember_bodies(txs.begin(), txs.begin() + 15), p.peer);
    CHECK(node.closed.empty(), "15 txs (~14.9 MB) are under the cap");

    node.handle(remember_bodies(txs.begin() + 15, txs.end()), p.peer);
    CHECK(node.closed.size() == 1, "30 txs over two messages (~29.7 MB) cross it");
}

template <typename Proto>
void ForgetGivesTheBudgetBack()
{
    PrivateDataDir dir;
    CapProbe<Proto> node;
    SocketPeer p;
    const auto txs = make_txs(300, 40);

    node.handle(remember_bodies(txs.begin(), txs.begin() + 20), p.peer);
    node.handle(forget(txs.begin(), txs.begin() + 20), p.peer);
    CHECK(p.peer->m_remembered_txs.empty(), "forget_tx empties the set");

    node.handle(remember_bodies(txs.begin() + 20, txs.end()), p.peer);
    CHECK(node.closed.empty(), "20 + 20 txs with a forget between stay under the cap");
    CHECK(p.peer->m_remembered_txs.size() == 20, "20 txs remembered");
}

template <typename Proto>
void ForgettingHashesNeverRememberedGivesNothingBack()
{
    PrivateDataDir dir;
    CapProbe<Proto> node;
    SocketPeer p;
    const auto txs = make_txs(400, 30);
    const auto strangers = make_txs(500, 20);

    node.handle(remember_bodies(txs.begin(), txs.begin() + 20), p.peer);
    node.handle(forget(strangers.begin(), strangers.end()), p.peer);
    node.handle(remember_bodies(txs.begin() + 20, txs.end()), p.peer);
    CHECK(node.closed.size() == 1, "30 remembered txs (~29.7 MB) cross the cap");
}

// [5]
template <typename Proto>
void TheSnapshotReportsTheRememberedBytes()
{
    PrivateDataDir dir;
    SocketPeer p;   // outlives the node, which holds the peer in m_peers
    CapProbe<Proto> node;
    node.adopt(1, p.peer);
    const auto txs = make_txs(700, 3);

    // What the dashboard reads for this peer: -1 when the snapshot does not
    // list it with an integer txpool_size.
    const auto reported = [&]() -> std::int64_t {
        node.publish_peer_info_snapshot();
        const auto snap = node.get_peer_info_json();
        if (!snap.is_array() || snap.size() != 1 || !snap[0].contains("txpool_size")
            || !snap[0]["txpool_size"].is_number_integer())
            return -1;
        return snap[0]["txpool_size"].template get<std::int64_t>();
    };

    CHECK(reported() == 0, "a peer that remembered nothing reports 0");

    node.handle(remember_bodies(txs.begin(), txs.end()), p.peer);
    REQUIRE(node.closed.empty(), "harness: 3 txs stay under the cap");
    const std::int64_t all = txs[0].charge + txs[1].charge + txs[2].charge;
    CHECK(p.peer->m_remembered_txs_size == all, "harness: the handler charged "
          << p.peer->m_remembered_txs_size << ", expected " << all);
    CHECK(reported() == all, "txpool_size is the bytes remembered (packed + 100 each): got "
          << reported() << ", expected " << all);

    node.handle(forget(txs.begin(), txs.begin() + 1), p.peer);
    const std::int64_t rest = txs[1].charge + txs[2].charge;
    CHECK(reported() == rest, "forget_tx lowers it by what it gave back: got "
          << reported() << ", expected " << rest);
}

// ---- send side ----------------------------------------------------------

// [4]
void SendKeepsTheLongestPrefixStrictlyUnderTheCap()
{
    static_assert(bch::Peer::MAX_REMEMBERED_TXS_SIZE == kCap);
    static_assert(bch::Peer::remembered_tx_charge(0) == kOverhead);

    const uint256 a(1), b(2), c(3), d(4), e(5);
    const std::map<uint256, std::int64_t> charge{
        {a, 10'000'000}, {b, 10'000'000}, {c, 10'000'000}, {d, 4'999'999}, {e, 5'000'000}};
    const auto ch = [&](const uint256& h) { return charge.at(h); };
    const auto all = [](const uint256&) { return true; };
    using Refs = std::vector<std::vector<uint256>>;
    const auto prefix = [&](const Refs& refs) {
        return bch::remember_cap_prefix(refs, kCap, all, ch);
    };

    CHECK(prefix(Refs{{a}, {b}, {c}}) == 2, "two 10,000,000-byte shares fit, three do not");
    CHECK(prefix(Refs{{a, b}, {a, b}, {b, a}}) == 3, "a tx in several shares is charged once");
    CHECK(bch::remember_cap_prefix(Refs{{a}, {b}, {c}}, kCap,
                                   [&](const uint256& h) { return h != c; }, ch) == 3,
          "a tx the peer already holds is not sent and not charged");
    CHECK(prefix(Refs{{a}, {b}, {d}}) == 3, "24,999,999 bytes fit");
    CHECK(prefix(Refs{{a}, {b}, {e}}) == 2, "25,000,000 bytes do not");
    CHECK(prefix(Refs{{a, b, c}, {d}}) == 0, "a share over the cap on its own is not sent");
    CHECK(prefix(Refs{}) == 0, "no shares, nothing sent");
}

void SendRememberTheSenderAllowsNeverTripsTheReceiver()
{
    PrivateDataDir dir;
    const auto txs = make_txs(600, 32);   // 8 shares of 4 txs, ~31.7 MB in all
    std::map<uint256, const Tx*> by_hash;
    for (const auto& t : txs)
        by_hash[t.hash] = &t;
    std::vector<std::vector<uint256>> refs(8);
    for (std::size_t s = 0; s < refs.size(); ++s)
        for (std::size_t j = 0; j < 4; ++j)
            refs[s].push_back(txs[s * 4 + j].hash);

    // send_shares' charge: packed size of the held tx, plus 100.
    const auto charge = [&](const uint256& h) -> std::int64_t {
        bch::coin::Transaction held(by_hash.at(h)->mtx);
        return bch::Peer::remembered_tx_charge(static_cast<std::int64_t>(pack(held).size()));
    };
    const std::size_t fits = bch::remember_cap_prefix(
        refs, bch::Peer::MAX_REMEMBERED_TXS_SIZE, [](const uint256&) { return true; }, charge);
    REQUIRE(fits > 0 && fits < refs.size(), "harness: part of the batch fits, got " << fits);
    const auto n = static_cast<std::ptrdiff_t>(fits * 4);

    {
        CapProbe<bch::Actual> node;
        SocketPeer p;
        node.handle(remember_bodies(txs.begin(), txs.begin() + n), p.peer);
        CHECK(node.closed.empty(), "the allowed remember_tx is accepted");
        CHECK(p.peer->m_remembered_txs_size < kCap, "the receiver stays under the cap");
        node.handle(forget(txs.begin(), txs.begin() + n), p.peer);
        CHECK(p.peer->m_remembered_txs_size == 0, "forget_tx gives it all back");
    }
    {
        CapProbe<bch::Actual> node;
        SocketPeer p;
        node.handle(remember_bodies(txs.begin(), txs.begin() + n + 4), p.peer);
        CHECK(node.closed.size() == 1, "one share more would have tripped it");
    }
}

void run_case(const std::string& name, void (*fn)())
{
    g_case_failures = 0;
    try {
        fn();
    } catch (const std::exception& e) {
        std::cerr << "  FAIL: threw: " << e.what() << "\n";
        ++g_case_failures;
    }
    std::cout << "[" << (g_case_failures == 0 ? "PASS" : "FAIL") << "] BchRememberedTxCap."
              << name << "\n";
    g_failures += g_case_failures;
}

template <typename Proto>
void run_handler_cases(const std::string& proto)
{
    run_case(proto + ".BodiesOverTheCapDisconnectAndNothingPastTheCrossingIsStored",
             BodiesOverTheCapDisconnectAndNothingPastTheCrossingIsStored<Proto>);
    run_case(proto + ".HashOnlyEntriesAreChargedTheKnownTxSize",
             HashOnlyEntriesAreChargedTheKnownTxSize<Proto>);
    run_case(proto + ".TheCapHoldsAcrossMessages", TheCapHoldsAcrossMessages<Proto>);
    run_case(proto + ".ForgetGivesTheBudgetBack", ForgetGivesTheBudgetBack<Proto>);
    run_case(proto + ".ForgettingHashesNeverRememberedGivesNothingBack",
             ForgettingHashesNeverRememberedGivesNothingBack<Proto>);
    run_case(proto + ".TheSnapshotReportsTheRememberedBytes",
             TheSnapshotReportsTheRememberedBytes<Proto>);
}

} // namespace

int run_remembered_txs_cap_checks()
{
    g_failures = 0;
    run_handler_cases<bch::Legacy>("Legacy");
    run_handler_cases<bch::Actual>("Actual");
    run_case("SendKeepsTheLongestPrefixStrictlyUnderTheCap",
             SendKeepsTheLongestPrefixStrictlyUnderTheCap);
    run_case("SendRememberTheSenderAllowsNeverTripsTheReceiver",
             SendRememberTheSenderAllowsNeverTripsTheReceiver);
    return g_failures;
}
