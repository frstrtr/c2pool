// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Sharechain duplicate-link rules (rides share_test). Ported from bip110
// (bip110_peer_info_snapshot_kat d-g, e3, m1a-m1c, m2, a2, s, s2), plus the
// python p2pool arm and a bootstrap configured as a name.
//
// Field (2026-11-29): two LTC nodes that list each other swapped their link
// every ~3 min, and links to the outside nodes every ~5 min. Each side dialed
// the other's listen port although it held the other's inbound link (the
// dialer skipped only the exact ip:port), and on the duplicate nonce
// REPLACE-OLD closed the live link; both sides did it.
//
// Pinned, on REAL ltc::Node instances over 127.0.0.1 (dial loop every 1 s;
// production 30 s) and raw wire peers:
//   - two nodes that dial each other settle on ONE link, never swapped, and
//     neither dials the other's listen address once linked;
//   - an opposite-direction duplicate on a live link keeps the one dialed by
//     the lower nonce on both sides; on a link quiet for DUP_STALE_AFTER the
//     newcomer replaces it;
//   - a duplicate of a nonce from another IP against a live link is dropped;
//   - peers without the token keep accepting the newest connection; a
//     tokenless duplicate against a token link is dropped;
//   - a python p2pool peer (it always drops the newcomer): in both dial orders
//     the first link survives, with no moment without a link, and our dial to
//     its listen port is learned, so it is not repeated;
//   - only a c2pool peer's FIRST addrme with a port is its listen address;
//   - our own listen address is dialed once, never again, also when it is
//     configured as a name;
//   - a bootstrap name whose connection is up is not dialed again, and a
//     second connection to an endpoint we hold is closed, not swapped in.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <core/filesystem.hpp>
#include <core/socket.hpp>
#include <impl/ltc/config.hpp>
#include <impl/ltc/messages.hpp>
#include <impl/ltc/node.hpp>

namespace {

using boost::asio::ip::tcp;
using namespace std::chrono_literals;

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

// A real node; the IO-owned maps are read and poked only on the IO thread.
struct LinkNode : public ltc::Node
{
    // NodeImpl is a VIRTUAL base of Node: the most-derived class constructs it.
    LinkNode(boost::asio::io_context* ctx, ltc::Config* cfg)
        : ltc::NodeImpl(ctx, cfg), ltc::Node(ctx, cfg) {}

    void set_connect_interval(time_t s) { this->m_connect_interval = s; }
    void set_dupkeep(bool on) { this->m_dupkeep_enabled = on; }
    uint64_t own_nonce() const { return this->m_nonce; }
    // Handshaken peers: nonce -> the address of the connection that carries it.
    std::map<uint64_t, std::string> links() const
    {
        std::map<uint64_t, std::string> out;
        for (const auto& [nonce, p] : this->m_peers)
            if (p) out[nonce] = p->addr().to_string();
        return out;
    }
    // A dial the way try_connect_peers makes one, past its skip rules.
    void dial(const NetService& a)
    {
        this->m_pending_outbound.insert(a);
        this->core::Client::connect(a);
    }
    std::map<std::string, int> dials;
    void on_dial_attempt(const NetService& a) override { ++dials[a.to_string()]; }
    int dials_to(const NetService& a) const
    {
        auto it = dials.find(a.to_string());
        return it == dials.end() ? 0 : it->second;
    }
    std::string dialed_of(uint64_t nonce) const
    {
        auto it = this->m_peers.find(nonce);
        if (it == this->m_peers.end() || !it->second || !it->second->m_dialed) return {};
        return it->second->m_dialed->to_string();
    }
    std::set<std::string> aliases_of(uint64_t nonce) const
    {
        std::set<std::string> out;
        auto it = this->m_peers.find(nonce);
        if (it != this->m_peers.end() && it->second)
            for (const auto& a : it->second->m_aliases) out.insert(a.to_string());
        return out;
    }
    std::string listen_of(uint64_t nonce) const
    {
        auto it = this->m_peers.find(nonce);
        if (it == this->m_peers.end() || !it->second || !it->second->m_listen_addr) return {};
        return it->second->m_listen_addr->to_string();
    }
    void quiet_for(uint64_t nonce, std::chrono::seconds s)
    {
        auto it = this->m_peers.find(nonce);
        if (it != this->m_peers.end() && it->second)
            it->second->m_last_recv = std::chrono::steady_clock::now() - s;
    }
    uint64_t self_connections() const { return this->m_self_connections; }
    size_t connection_count() const { return this->m_connections.size(); }
    // The held connections: endpoint -> the live peer object.
    // The live peer object held at `ep`, or nullptr.
    const void* conn_at(const NetService& ep) const
    {
        auto it = this->m_connections.find(ep);
        return it == this->m_connections.end() ? nullptr : it->second.get();
    }
    std::map<NetService, const void*> conn_objects() const
    {
        std::map<NetService, const void*> out;
        for (const auto& [ep, p] : this->m_connections) out[ep] = p.get();
        return out;
    }
    void close_all()
    {
        std::vector<NetService> eps;
        for (const auto& [ep, p] : this->m_connections) eps.push_back(ep);
        for (const auto& ep : eps) this->close_connection(ep);
    }
    void learn_addr(const NetService& a) { this->got_addr(a, 0, core::timestamp()); }
    void quiet_conn(const NetService& ep, std::chrono::seconds s)
    {
        auto it = this->m_connections.find(ep);
        if (it != this->m_connections.end() && it->second)
            it->second->m_last_recv = std::chrono::steady_clock::now() - s;
    }
    bool is_self_addr(const NetService& a) const { return this->m_self_addrs.contains(a); }
};

uint16_t free_port()
{
    boost::asio::io_context io;
    tcp::acceptor a(io, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
    return a.local_endpoint().port();
}

// True when `host` resolves to 127.0.0.1 here (a second loopback name such
// as a.localhost depends on the resolver: RFC 6761, nss-myhostname, resolved).
bool resolves_to_loopback_v4(const std::string& host)
{
    boost::asio::io_context io;
    tcp::resolver r(io);
    boost::system::error_code ec;
    const auto res = r.resolve(host, "0", ec);
    if (ec) return false;
    for (const auto& e : res)
        if (e.endpoint().address() == boost::asio::ip::make_address("127.0.0.1")) return true;
    return false;
}

std::string link_of(const std::map<uint64_t, std::string>& m, uint64_t nonce)
{
    auto it = m.find(nonce);
    return it == m.end() ? std::string{} : it->second;
}

// A communicator with the sharechain prefix, for a raw connection that speaks
// the wire itself. Incoming messages are ignored.
struct PrefixCommunicator : public core::ICommunicator
{
    std::vector<std::byte> prefix;
    explicit PrefixCommunicator(std::vector<std::byte> p) : prefix(std::move(p)) {}
    void error(const message_error_type&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void error(const boost::system::error_code&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    const std::vector<std::byte>& get_prefix() const override { return prefix; }
};

std::unique_ptr<RawMessage> version_msg(uint64_t nonce, const std::string& subver, uint16_t from_port)
{
    return ltc::message_version::make_raw(
        ltc::PoolConfig::ADVERTISED_PROTOCOL_VERSION, 1,
        addr_t{1, NetService{"127.0.0.1", 0}},
        addr_t{1, NetService{"0.0.0.0", from_port}},
        nonce, subver, 1, uint256{});
}

constexpr const char* kTokenSub = "c2pool/test dupkeep:1/";
constexpr const char* kTokenlessSub = "c2pool/test/";
constexpr const char* kPythonSub = "17.0-14-gdeadbee";

// Nodes on one io_context, each with its own data directory; torn down on
// the IO thread.
class LtcDupLink : public ::testing::Test
{
protected:
    void SetUp() override
    {
        m_prev = core::filesystem::data_dir_override();
        static int seq = 0;
        m_base = std::filesystem::temp_directory_path()
               / ("c2pool-ltc-duplink-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
        std::filesystem::remove_all(m_base);
        std::filesystem::create_directories(m_base);
        m_work.emplace(boost::asio::make_work_guard(m_ioc));
    }
    void TearDown() override
    {
        if (m_io.joinable()) {
            on_io([&] {
                for (auto& n : m_nodes) n->shutdown();
                for (auto& s : m_raw) s->close();
                return 0;
            });
            m_work.reset();
            m_ioc.stop();
            m_io.join();
        }
        m_raw.clear();
        m_nodes.clear();
        m_cfgs.clear();
        core::filesystem::set_data_dir(m_prev);
        std::error_code ec;
        std::filesystem::remove_all(m_base, ec);
    }

    std::shared_ptr<LinkNode> make_node(const std::string& name, uint16_t port,
                                        std::vector<NetService> bootstrap, size_t outbound,
                                        core::ListenFamily family = core::ListenFamily::Auto)
    {
        const auto dir = m_base / name;
        std::filesystem::create_directories(dir);
        core::filesystem::set_data_dir(dir);
        auto cfg = std::make_unique<ltc::Config>("ltc_duplink_" + name);
        cfg->m_testnet = false;
        cfg->pool()->m_bootstrap_addrs = std::move(bootstrap);
        auto n = std::make_shared<LinkNode>(&m_ioc, cfg.get());
        n->set_lifetime(n);
        n->set_target_outbound_peers(outbound);
        n->set_connect_interval(1);
        n->core::Server::listen(port, family);
        m_prefix = cfg->pool()->m_prefix;
        m_cfgs.push_back(std::move(cfg));
        m_nodes.push_back(n);
        return n;
    }

    void run() { m_io = std::thread([&] { m_ioc.run(); }); }

    template <typename F>
    auto on_io(F f) -> decltype(f())
    {
        std::promise<decltype(f())> p;
        auto fut = p.get_future();
        boost::asio::post(m_ioc, [&] { p.set_value(f()); });
        return fut.get();
    }

    // Polls `pred` on the IO thread until it holds or `limit` passes (the
    // sanitizer legs run slower than the fixed waits assume).
    template <typename P>
    bool wait_for(P pred, std::chrono::milliseconds limit = 8000ms)
    {
        const auto end = std::chrono::steady_clock::now() + limit;
        for (;;) {
            if (on_io([&] { return static_cast<bool>(pred()); })) return true;
            if (std::chrono::steady_clock::now() >= end) return false;
            std::this_thread::sleep_for(20ms);
        }
    }

    // A raw connection to 127.0.0.1:port (from src_ip when given) that sends a
    // version; it stays open until closed.
    std::shared_ptr<core::Socket> raw_peer(uint16_t port, uint64_t nonce, const std::string& subver,
                                           uint16_t from_port, const char* src_ip = nullptr)
    {
        auto raw = std::make_unique<tcp::socket>(m_ioc);
        boost::system::error_code ec;
        raw->open(tcp::v4(), ec);
        if (!ec && src_ip) raw->bind(tcp::endpoint(boost::asio::ip::make_address(src_ip), 0), ec);
        if (!ec) raw->connect(tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), port), ec);
        if (ec) return nullptr;
        m_comms.push_back(std::make_unique<PrefixCommunicator>(m_prefix));
        auto sock = std::make_shared<core::Socket>(std::move(raw), core::outgoing, m_comms.back().get(),
                                                   std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        on_io([&] { sock->write(version_msg(nonce, subver, from_port)); return 0; });
        m_raw.push_back(sock);
        return sock;
    }

    boost::asio::io_context m_ioc;
    std::optional<boost::asio::executor_work_guard<boost::asio::io_context::executor_type>> m_work;
    std::thread m_io;
    std::vector<std::unique_ptr<ltc::Config>> m_cfgs;
    std::vector<std::shared_ptr<LinkNode>> m_nodes;
    std::vector<std::unique_ptr<PrefixCommunicator>> m_comms;
    std::vector<std::shared_ptr<core::Socket>> m_raw;
    std::vector<std::byte> m_prefix;
    std::filesystem::path m_base, m_prev;
};

} // namespace

// (d, d', e1, e2) Two nodes, each one's bootstrap the other.
TEST_F(LtcDupLink, TwoNodesDialingEachOtherKeepOneLinkAndTheDuplicateRulesHold)
{
    QuietLog quiet;
    const uint16_t pA = free_port(), pB = free_port();
    auto A = make_node("a", pA, {NetService("127.0.0.1", pB)}, 1);
    auto B = make_node("b", pB, {NetService("127.0.0.1", pA)}, 1);
    run();
    on_io([&] { A->start_outbound_connections(); B->start_outbound_connections(); return 0; });
    const uint64_t nA = A->own_nonce(), nB = B->own_nonce();
    const NetService lA("127.0.0.1", pA), lB("127.0.0.1", pB);
    const std::string pA_addr = lA.to_string(), pB_addr = lB.to_string();
    auto one_connection = [&](const std::string& a_view, const std::string& b_view) {
        return !a_view.empty() && !b_view.empty() && ((a_view == pB_addr) != (b_view == pA_addr));
    };

    // 16 samples, 0.5 s apart (8 dial cycles per node).
    std::string a_prev, b_prev;
    int first = -1, a_changes = 0, b_changes = 0, a_dials0 = 0, b_dials0 = 0;
    for (int i = 0; i < 16; ++i) {
        std::this_thread::sleep_for(500ms);
        const auto la = on_io([&] { return A->links(); });
        const auto lb = on_io([&] { return B->links(); });
        const std::string a_now = link_of(la, nB), b_now = link_of(lb, nA);
        if (first < 0 && !a_now.empty() && !b_now.empty()) {
            first = i;
            a_dials0 = on_io([&] { return A->dials_to(lB); });
            b_dials0 = on_io([&] { return B->dials_to(lA); });
        }
        if (first >= 0 && i > first) {
            if (a_now != a_prev) ++a_changes;
            if (b_now != b_prev) ++b_changes;
        }
        a_prev = a_now;
        b_prev = b_now;
    }
    ASSERT_GE(first, 0) << "the two nodes never linked";
    EXPECT_LE(first, 5) << "they link within 3 s";
    EXPECT_EQ(a_changes, 0) << "A kept one link across 8 dial cycles";
    EXPECT_EQ(b_changes, 0) << "B kept one link across 8 dial cycles";
    EXPECT_EQ(on_io([&] { return A->dials_to(lB); }), a_dials0) << "once linked, A does not dial B again";
    EXPECT_EQ(on_io([&] { return B->dials_to(lA); }), b_dials0) << "once linked, B does not dial A again";
    EXPECT_EQ(on_io([&] { return A->links().size(); }), 1u);
    EXPECT_EQ(on_io([&] { return B->links().size(); }), 1u);
    EXPECT_TRUE(one_connection(a_prev, b_prev)) << "both nodes name the same connection";

    // L: the node with the lower nonce, H: the other. A connection was dialed
    // by A iff A names it by B's listen address.
    LinkNode* lo = nA < nB ? A.get() : B.get();
    LinkNode* hi = nA < nB ? B.get() : A.get();
    auto views = [&] {
        return std::pair{link_of(on_io([&] { return A->links(); }), nB),
                         link_of(on_io([&] { return B->links(); }), nA)};
    };
    auto dialed_by = [&](const std::string& a_view) { return a_view == pB_addr ? A.get() : B.get(); };
    // X dials the other's listen address.
    auto dial_from = [&](LinkNode* X) {
        on_io([&] {
            if (X == A.get()) A->dial(lB);
            else              B->dial(lA);
            return 0;
        });
        std::this_thread::sleep_for(1500ms);
    };
    auto expect_one_link_dialed_by = [&](LinkNode* X, const char* what) {
        // Poll for the expected state first (slow sanitizer legs), then check.
        wait_for([&] {
            const auto a = link_of(A->links(), nB), b = link_of(B->links(), nA);
            return A->links().size() == 1 && B->links().size() == 1 && one_connection(a, b)
                && (a == pB_addr ? A.get() : B.get()) == X;
        });
        const auto [a, b] = views();
        EXPECT_EQ(on_io([&] { return A->links().size(); }), 1u) << what;
        EXPECT_EQ(on_io([&] { return B->links().size(); }), 1u) << what;
        EXPECT_TRUE(one_connection(a, b)) << what << ": one link, named the same by both";
        EXPECT_EQ(dialed_by(a), X) << what;
        return std::pair{a, b};
    };

    // (e1) A live link dialed by H + L dials H's listen port (an
    // opposite-direction duplicate from the same IP): both sides keep the
    // connection dialed by the lower nonce, the new one.
    if (dialed_by(a_prev) == hi) {
        dial_from(lo);
        expect_one_link_dialed_by(lo, "e1 (the link was H's)");
    }
    // (e1') A live link dialed by L + H dials L's listen port: dropped on both
    // sides, the link stays, and no swap after.
    const auto before = views();
    dial_from(hi);
    EXPECT_EQ(expect_one_link_dialed_by(lo, "e1'"), before) << "e1': the same connection";
    std::this_thread::sleep_for(2000ms);
    EXPECT_EQ(views(), before) << "e1': no swap after";

    // (e2) The same duplicate on a link quiet past DUP_STALE_AFTER on both
    // sides: the newcomer, dialed by H, replaces it.
    on_io([&] { A->quiet_for(nB, 200s); B->quiet_for(nA, 200s); return 0; });
    dial_from(hi);
    expect_one_link_dialed_by(hi, "e2: the newcomer replaced the quiet link");

    // (e1) again, now deterministic: the live link is H's, L dials.
    dial_from(lo);
    expect_one_link_dialed_by(lo, "e1: the connection dialed by the lower nonce");
}

// (d'') The side holding a link inbound has the other's listen address in its
// candidates: it never dials it, not even once (Peer::m_listen_addr, from the
// version addr_from port). An alias would only stop the second dial.
TEST_F(LtcDupLink, TheInboundSideNeverDialsALinkedPeersListenAddress)
{
    QuietLog quiet;
    const uint16_t pA = free_port(), pB = free_port();
    const NetService lA("127.0.0.1", pA), lB("127.0.0.1", pB);
    auto A = make_node("a", pA, {lB}, 1);
    auto B = make_node("b", pB, {lA}, 2);   // wants more peers: its loop keeps running
    run();
    on_io([&] { A->start_outbound_connections(); return 0; });
    const uint64_t nA = A->own_nonce();
    ASSERT_TRUE(wait_for([&] { return !link_of(B->links(), nA).empty() && !B->listen_of(nA).empty(); }))
        << "A linked to B";
    const std::string b0 = link_of(on_io([&] { return B->links(); }), nA);
    ASSERT_EQ(on_io([&] { return B->listen_of(nA); }), lA.to_string());

    on_io([&] { B->start_outbound_connections(); return 0; });
    std::this_thread::sleep_for(5200ms);   // 5 dial cycles
    EXPECT_EQ(on_io([&] { return B->dials_to(lA); }), 0) << "B never dials A's listen address";
    EXPECT_EQ(link_of(on_io([&] { return B->links(); }), nA), b0);
}

// (f) A live link dialed by the node with the HIGHER nonce, then a version
// carrying the lower node's nonce from ANOTHER IP (127.0.0.2) to H: an
// opposite-direction duplicate whose IP differs from the link's. H drops it
// (the tie-break is for one IP only); the link stays on both sides.
TEST_F(LtcDupLink, DuplicateNonceFromAnotherIpIsDroppedAgainstALiveLink)
{
    QuietLog quiet;
    const uint16_t pC = free_port(), pD = free_port();
    auto C = make_node("c", pC, {}, 0);
    auto D = make_node("d", pD, {}, 0);
    run();
    const bool c_high = C->own_nonce() > D->own_nonce();
    auto H = c_high ? C : D;
    auto L = c_high ? D : C;
    const uint16_t pH = c_high ? pC : pD, pL = c_high ? pD : pC;
    const uint64_t nH = H->own_nonce(), nL = L->own_nonce();
    on_io([&] { H->dial(NetService("127.0.0.1", pL)); return 0; });
    ASSERT_TRUE(wait_for([&] { return !link_of(H->links(), nL).empty() && !link_of(L->links(), nH).empty(); }));
    const std::string h0 = link_of(on_io([&] { return H->links(); }), nL);
    const std::string l0 = link_of(on_io([&] { return L->links(); }), nH);
    ASSERT_EQ(h0, NetService("127.0.0.1", pL).to_string()) << "the link is H's outbound";
    ASSERT_FALSE(l0.empty());

    auto r = raw_peer(pH, nL, kTokenSub, pL, "127.0.0.2");
    if (!r) GTEST_SKIP() << "cannot bind 127.0.0.2";
    std::this_thread::sleep_for(1000ms);
    EXPECT_EQ(link_of(on_io([&] { return H->links(); }), nL), h0) << "H keeps the live link to L";
    EXPECT_EQ(link_of(on_io([&] { return L->links(); }), nH), l0) << "L keeps the live link to H";
    EXPECT_EQ(on_io([&] { return H->links().size(); }), 1u);
}

// (g) Half-open old link: a redial with the same nonce is dropped while the
// old one is fresh and accepted once it has been quiet for DUP_STALE_AFTER.
// A message on the quiet link makes it fresh again.
TEST_F(LtcDupLink, AStaleOldLinkIsReplacedAFreshOneIsKept)
{
    QuietLog quiet;
    const uint16_t pN = free_port();
    auto N = make_node("n", pN, {}, 0);
    run();
    const uint64_t kPeer = 0x7777'0000'3333'4444ull;
    auto r0 = raw_peer(pN, kPeer, kTokenSub, 9326);
    ASSERT_TRUE(r0);
    ASSERT_TRUE(wait_for([&] { return !link_of(N->links(), kPeer).empty(); }));
    const std::string l0 = link_of(on_io([&] { return N->links(); }), kPeer);
    ASSERT_TRUE(raw_peer(pN, kPeer, kTokenSub, 9326));
    std::this_thread::sleep_for(500ms);
    EXPECT_EQ(link_of(on_io([&] { return N->links(); }), kPeer), l0) << "fresh: the redial is dropped";

    // Any message received on the old link makes it live again
    // (pool::Node::handle stamps m_last_recv).
    on_io([&] { N->quiet_for(kPeer, 200s); return 0; });
    on_io([&] { r0->write(ltc::message_ping::make_raw()); return 0; });
    std::this_thread::sleep_for(400ms);
    ASSERT_TRUE(raw_peer(pN, kPeer, kTokenSub, 9326));
    std::this_thread::sleep_for(500ms);
    EXPECT_EQ(link_of(on_io([&] { return N->links(); }), kPeer), l0)
        << "a ping on the quiet link: the redial is dropped";

    on_io([&] { N->quiet_for(kPeer, 200s); return 0; });
    ASSERT_TRUE(raw_peer(pN, kPeer, kTokenSub, 9326));
    EXPECT_TRUE(wait_for([&] { const auto l = link_of(N->links(), kPeer); return !l.empty() && l != l0; }))
        << "stale: the redial replaces the old link";
    EXPECT_EQ(on_io([&] { return N->links().size(); }), 1u);
}

// (m1a, m1b) Tokenless c2pool peers keep accepting the newest connection; a
// tokenless duplicate against a token link is dropped.
TEST_F(LtcDupLink, TokenlessPeersAcceptTheNewestATokenLinkIsKept)
{
    QuietLog quiet;
    const uint16_t pN = free_port();
    auto N = make_node("n", pN, {}, 0);
    run();
    const uint64_t kOld = 0x7777'0000'5555'6666ull;
    ASSERT_TRUE(raw_peer(pN, kOld, kTokenlessSub, 9326));
    ASSERT_TRUE(wait_for([&] { return !link_of(N->links(), kOld).empty(); }));
    const std::string t0 = link_of(on_io([&] { return N->links(); }), kOld);
    ASSERT_TRUE(raw_peer(pN, kOld, kTokenlessSub, 9326));
    EXPECT_TRUE(wait_for([&] { const auto t = link_of(N->links(), kOld); return !t.empty() && t != t0; }))
        << "m1a: between tokenless peers the newest is accepted";

    const uint64_t kTok = 0x7777'0000'7777'8888ull;
    ASSERT_TRUE(raw_peer(pN, kTok, kTokenSub, 9326));
    ASSERT_TRUE(wait_for([&] { return !link_of(N->links(), kTok).empty(); }));
    const std::string k0 = link_of(on_io([&] { return N->links(); }), kTok);
    ASSERT_TRUE(raw_peer(pN, kTok, kTokenlessSub, 9326));
    std::this_thread::sleep_for(400ms);
    EXPECT_EQ(link_of(on_io([&] { return N->links(); }), kTok), k0)
        << "m1b: a tokenless duplicate against a live token link is dropped";

    const uint64_t kMix = 0x7777'0000'dddd'eeeeull;
    ASSERT_TRUE(raw_peer(pN, kMix, kTokenlessSub, 9326));
    ASSERT_TRUE(wait_for([&] { return !link_of(N->links(), kMix).empty(); }));
    const std::string v0 = link_of(on_io([&] { return N->links(); }), kMix);
    ASSERT_TRUE(raw_peer(pN, kMix, kTokenSub, 9326));
    std::this_thread::sleep_for(400ms);
    EXPECT_EQ(link_of(on_io([&] { return N->links(); }), kMix), v0)
        << "m1c: a token newcomer against a live tokenless link is dropped";
}

// (m2) A node with the token (Y) holds an outbound link to one without it (X,
// an earlier version: it accepts the newest); X then dials Y. Both end on X's
// connection, and neither side is ever without the link.
TEST_F(LtcDupLink, MixedVersionsSwapToTheNewestWithNoGap)
{
    QuietLog quiet;
    const uint16_t pY = free_port(), pX = free_port();
    auto Y = make_node("y", pY, {}, 0);
    auto X = make_node("x", pX, {}, 0);
    X->set_dupkeep(false);
    run();
    const uint64_t nY = Y->own_nonce(), nX = X->own_nonce();
    on_io([&] { Y->dial(NetService("127.0.0.1", pX)); return 0; });
    ASSERT_TRUE(wait_for([&] { return !link_of(Y->links(), nX).empty() && !link_of(X->links(), nY).empty(); }));
    const std::string y0 = link_of(on_io([&] { return Y->links(); }), nX);
    ASSERT_EQ(y0, NetService("127.0.0.1", pX).to_string()) << "Y holds the outbound link to X";

    on_io([&] { X->dial(NetService("127.0.0.1", pY)); return 0; });
    int gaps = 0;
    for (int i = 0; i < 200; ++i) {   // 2 s, every 10 ms
        std::this_thread::sleep_for(10ms);
        const bool y_has = on_io([&] { return Y->links().count(nX) == 1; });
        const bool x_has = on_io([&] { return X->links().count(nY) == 1; });
        if (!y_has || !x_has) ++gaps;
    }
    const std::string y1 = link_of(on_io([&] { return Y->links(); }), nX);
    const std::string x1 = link_of(on_io([&] { return X->links(); }), nY);
    EXPECT_EQ(gaps, 0) << "the link is never down across the swap";
    EXPECT_EQ(x1, NetService("127.0.0.1", pY).to_string()) << "X is on the connection it dialed";
    EXPECT_FALSE(y1.empty());
    EXPECT_NE(y1, y0) << "Y moved to X's connection";
}

// (python) A python p2pool peer: it always drops the newcomer. In both dial
// orders the first link survives with no moment without a link, and the
// node's dial to the stub's listen port is learned (no further dials).
namespace {
// The stub: a listener on `port` that answers each connection with a version
// carrying `nonce`; it keeps the first connection it has and closes every
// later one after 300 ms (python's "Detected duplicate connection").
struct PythonStub {
    boost::asio::io_context& ioc;
    tcp::acceptor acceptor;
    PrefixCommunicator comm;
    uint64_t nonce;
    uint16_t port;
    std::vector<std::shared_ptr<core::Socket>> socks;
    std::vector<std::unique_ptr<boost::asio::steady_timer>> timers;
    bool holds_one = false;
    PythonStub(boost::asio::io_context& io, std::vector<std::byte> prefix, uint64_t n, uint16_t p,
               const char* bind = "127.0.0.1")
        : ioc(io), acceptor(io, tcp::endpoint(boost::asio::ip::make_address(bind), p)),
          comm(std::move(prefix)), nonce(n), port(p) {}
    void adopt(std::unique_ptr<tcp::socket> raw, core::connection_type dir)
    {
        auto sock = std::make_shared<core::Socket>(std::move(raw), dir, &comm,
                                                   std::weak_ptr<core::INetwork>{}, false);
        sock->write(version_msg(nonce, kPythonSub, port));
        socks.push_back(sock);
        if (!holds_one) { holds_one = true; return; }
        auto t = std::make_unique<boost::asio::steady_timer>(ioc, 300ms);
        t->async_wait([sock](const boost::system::error_code&) { sock->close(); });
        timers.push_back(std::move(t));
    }
    void accept_loop()
    {
        acceptor.async_accept([this](const boost::system::error_code& ec, tcp::socket s) {
            if (ec) return;
            adopt(std::make_unique<tcp::socket>(std::move(s)), core::incoming);
            accept_loop();
        });
    }
    // The stub dials the node (call on the IO thread).
    void dial(uint16_t node_port)
    {
        auto raw = std::make_unique<tcp::socket>(ioc);
        raw->connect(tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), node_port));
        adopt(std::move(raw), core::outgoing);
    }
    void close()
    {
        boost::system::error_code ec;
        acceptor.close(ec);
        for (auto& s : socks) s->close();
    }
};
} // namespace

TEST_F(LtcDupLink, PythonPeerKeepsTheFirstLinkInBothDialOrders)
{
    QuietLog quiet;
    std::vector<std::unique_ptr<PythonStub>> stubs;   // outlive their IO handlers
    for (int order = 0; order < 2; ++order) {
        SCOPED_TRACE(order == 0 ? "the python stub dials first" : "the node dials first");
        const uint16_t pN = free_port(), pS = free_port();
        const uint64_t kPy = 0x9999'0000'0000'0001ull + static_cast<uint64_t>(order);
        const NetService lS("127.0.0.1", pS);
        auto N = make_node(order == 0 ? "py0" : "py1", pN, {lS}, 1);
        stubs.push_back(std::make_unique<PythonStub>(m_ioc, m_prefix, kPy, pS));
        PythonStub* stub = stubs.back().get();
        if (!m_io.joinable()) run();
        on_io([&] { stub->accept_loop(); return 0; });
        if (order == 0) {
            on_io([&] { stub->dial(pN); return 0; });        // the first link: the stub's
            std::this_thread::sleep_for(300ms);
            on_io([&] { N->start_outbound_connections(); return 0; });   // the node then dials the stub
        } else {
            on_io([&] { N->start_outbound_connections(); return 0; });   // the first link: the node's
            ASSERT_TRUE(wait_for([&] { return !link_of(N->links(), kPy).empty(); }));
            on_io([&] { stub->dial(pN); return 0; });        // the stub then dials the node
        }
        // 30 samples, 100 ms apart, then 3 more dial cycles.
        std::string first;
        bool gap = false;
        for (int i = 0; i < 30; ++i) {
            std::this_thread::sleep_for(100ms);
            const std::string now = link_of(on_io([&] { return N->links(); }), kPy);
            if (first.empty()) first = now;
            else if (now != first) gap = true;
        }
        ASSERT_FALSE(first.empty()) << "the node never linked to the python peer";
        EXPECT_FALSE(gap) << "the first link stays, with no moment without a link";
        const int dials = on_io([&] { return N->dials_to(lS); });
        std::this_thread::sleep_for(3000ms);
        EXPECT_EQ(link_of(on_io([&] { return N->links(); }), kPy), first);
        EXPECT_EQ(on_io([&] { return N->dials_to(lS); }), dials)
            << "the python peer's listen port is known: not dialed again";
        if (order == 0)
            EXPECT_TRUE(on_io([&] { return N->aliases_of(kPy).contains(lS.to_string()); }))
                << "the node's dropped dial is an alias of the stub's link";
        else
            EXPECT_EQ(on_io([&] { return N->listen_of(kPy); }), lS.to_string())
                << "a python peer we dialed listens where we dialed it";
        on_io([&] { stub->close(); return 0; });
    }
    // The nodes shut down in TearDown; let the stubs' cancelled handlers run
    // before the stubs go.
    std::this_thread::sleep_for(300ms);
}

// (a2) Only a c2pool peer's FIRST addrme with a port is its listen address.
TEST_F(LtcDupLink, OnlyTheFirstAddrmeWithAPortIsTheListenAddress)
{
    QuietLog quiet;
    const uint16_t pN = free_port();
    auto N = make_node("n", pN, {}, 0);
    run();
    const uint64_t kPeer = 0x7777'0000'9999'aaaaull;
    auto r = raw_peer(pN, kPeer, kTokenSub, 9326);
    ASSERT_TRUE(r);
    EXPECT_TRUE(wait_for([&] { return N->listen_of(kPeer) == NetService("127.0.0.1", 9326).to_string(); }))
        << "from the version addr_from";
    on_io([&] {
        r->write(ltc::message_addrme::make_raw(0));       // port 0: ignored
        r->write(ltc::message_addrme::make_raw(19326));   // the peer's own
        r->write(ltc::message_addrme::make_raw(29326));   // a forwarded one
        return 0;
    });
    EXPECT_TRUE(wait_for([&] { return N->listen_of(kPeer) == NetService("127.0.0.1", 19326).to_string(); }));
    std::this_thread::sleep_for(300ms);   // the forwarded addrme has arrived too
    EXPECT_EQ(on_io([&] { return N->listen_of(kPeer); }), NetService("127.0.0.1", 19326).to_string())
        << "a later addrme is a forwarded one";

    // A python peer's addrme is not taken; on an inbound link its listen
    // address stays unknown (its addr_from is the local end of that link).
    const uint64_t kPy = 0x7777'0000'bbbb'ccccull;
    auto p = raw_peer(pN, kPy, kPythonSub, 41234);
    ASSERT_TRUE(p);
    ASSERT_TRUE(wait_for([&] { return !link_of(N->links(), kPy).empty(); }));
    on_io([&] { p->write(ltc::message_addrme::make_raw(19327)); return 0; });
    std::this_thread::sleep_for(300ms);
    EXPECT_EQ(on_io([&] { return N->listen_of(kPy); }), std::string{});
}

// (s) Our own listen address is dialed once, never again.
TEST_F(LtcDupLink, OwnListenAddressIsDialedOnce)
{
    QuietLog quiet;
    const uint16_t pN = free_port();
    const NetService self("127.0.0.1", pN);
    auto N = make_node("self", pN, {self}, 1);
    run();
    on_io([&] { N->start_outbound_connections(); return 0; });
    std::this_thread::sleep_for(5000ms);   // 5 dial cycles
    EXPECT_EQ(on_io([&] { return N->dials_to(self); }), 1);
    EXPECT_GE(on_io([&] { return N->self_connections(); }), 1u);
    EXPECT_TRUE(on_io([&] { return N->is_self_addr(self); }));
    EXPECT_FALSE(on_io([&] { return N->is_banned(self); })) << "loopback is never banned";
}

// (s2) The same with our own address configured as a name (localhost:port):
// the name is remembered too, so it is not dialed again.
TEST_F(LtcDupLink, OwnListenAddressAsANameIsDialedOnce)
{
    QuietLog quiet;
    const uint16_t pN = free_port();
    const NetService self_name("localhost", pN);
    auto N = make_node("selfname", pN, {self_name}, 1);
    run();
    on_io([&] { N->start_outbound_connections(); return 0; });
    std::this_thread::sleep_for(5000ms);   // 5 dial cycles
    EXPECT_EQ(on_io([&] { return N->dials_to(self_name); }), 1);
    EXPECT_GE(on_io([&] { return N->self_connections(); }), 1u);
    EXPECT_TRUE(on_io([&] { return N->is_self_addr(self_name); }));
}

// A bootstrap configured as a name (localhost:port). The connection is keyed
// by the endpoint the name landed on.
//   (n1) once it is up, the name is not dialed again over 5 dial cycles, and
//        the held connection stays the same object;
//   (n3) when the link drops, the name is dialed again, once;
//   (n2) a link first made by the IP literal, then the name is learned: the
//        name lands on the held link, is closed, becomes that link's dial
//        target, and is not dialed again; the held connection stays.
TEST_F(LtcDupLink, ALinkedBootstrapNameIsNotRedialed)
{
    QuietLog quiet;
    const uint16_t pA = free_port(), pB = free_port();
    const NetService b_name("localhost", pB);
    // IPv4 listeners: the name's ::1 try is refused, so it lands on
    // 127.0.0.1 and each node is known under one address. (A dual-stack node
    // known as both ::1 and 127.0.0.1 is redialed under the other address and
    // dropped as a duplicate: that is a different case.)
    auto A = make_node("a", pA, {b_name}, 2, core::ListenFamily::V4);   // wants more peers: the loop keeps running
    auto B = make_node("b", pB, {}, 0, core::ListenFamily::V4);
    run();
    on_io([&] { A->start_outbound_connections(); return 0; });
    const uint64_t nB = B->own_nonce();
    ASSERT_TRUE(wait_for([&] { return A->dialed_of(nB) == b_name.to_string(); }))
        << "A never linked to B by name";
    const auto held = on_io([&] { return A->conn_objects(); });
    ASSERT_EQ(held.size(), 1u);
    const NetService e1 = held.begin()->first;
    const void* obj1 = held.begin()->second;
    const int d0 = on_io([&] { return A->dials_to(b_name); });
    EXPECT_EQ(d0, 1);
    std::this_thread::sleep_for(5200ms);
    EXPECT_EQ(on_io([&] { return A->dials_to(b_name); }), d0) << "n1: the name is not dialed again while linked";
    EXPECT_EQ(on_io([&] { return A->conn_at(e1); }), obj1) << "n1: the same live connection at the held endpoint";

    // (n3) B drops every link: A dials the name again, once.
    on_io([&] { B->close_all(); return 0; });
    EXPECT_TRUE(wait_for([&] { return A->dialed_of(nB) == b_name.to_string() && A->conn_at(e1) != obj1; }))
        << "n3: linked again by the name";
    std::this_thread::sleep_for(3200ms);   // 3 more dial cycles
    EXPECT_EQ(on_io([&] { return A->dials_to(b_name); }), d0 + 1) << "n3: one redial of the name after the drop";
    EXPECT_EQ(on_io([&] { return A->links().size(); }), 1u) << "n3: linked again";

    // (n2) A new pair: C's bootstrap is the IP literal the name resolved to.
    const std::string ip = e1.address();
    const uint16_t pC = free_port(), pD = free_port();
    const NetService d_ip(ip, pD), d_name("localhost", pD);
    auto C = make_node("c", pC, {d_ip}, 2, core::ListenFamily::V4);
    auto D = make_node("d", pD, {}, 0, core::ListenFamily::V4);
    on_io([&] { C->start_outbound_connections(); return 0; });
    const uint64_t nD = D->own_nonce();
    ASSERT_TRUE(wait_for([&] { return C->dialed_of(nD) == d_ip.to_string(); })) << "C never linked to D by IP";
    const auto held2 = on_io([&] { return C->conn_objects(); });
    ASSERT_EQ(held2.size(), 1u);
    const NetService e2 = held2.begin()->first;
    const void* obj2 = held2.begin()->second;
    on_io([&] { C->learn_addr(d_name); return 0; });
    EXPECT_TRUE(wait_for([&] { return C->dialed_of(nD) == d_name.to_string(); }))
        << "n2: the name's dial landed on the held link and became its dial target";
    std::this_thread::sleep_for(5200ms);
    EXPECT_EQ(on_io([&] { return C->dials_to(d_name); }), 1) << "n2: the name is dialed once, then skipped";
    EXPECT_EQ(on_io([&] { return C->conn_at(e2); }), obj2) << "n2: the held connection is not overwritten";
    EXPECT_EQ(on_io([&] { return C->links().size(); }), 1u);
}

// A second connection to an endpoint we already hold, while the held link is
// live: the new socket is closed and the held peer is not overwritten, so the
// link never drops on either side. Here the second dial is by name
// (localhost:port), so the held link records it (its dial target was the IP),
// which shows the dial landed. A second name that lands there becomes an
// alias. On a link quiet past DUP_STALE_AFTER the new connection replaces it
// and takes over the old dial target and aliases.
TEST_F(LtcDupLink, ASecondConnectionToAHeldEndpointIsClosed)
{
    QuietLog quiet;
    const uint16_t pA = free_port(), pB = free_port();
    auto A = make_node("a", pA, {}, 0);
    auto B = make_node("b", pB, {}, 0, core::ListenFamily::V4);   // names land on 127.0.0.1
    run();
    const NetService eB("127.0.0.1", pB), b_name("localhost", pB), b_name2("a.localhost", pB);
    const bool two_names = resolves_to_loopback_v4("a.localhost");
    const uint64_t nA = A->own_nonce(), nB = B->own_nonce();
    on_io([&] { A->dial(eB); return 0; });
    ASSERT_TRUE(wait_for([&] { return A->dialed_of(nB) == eB.to_string() && !link_of(B->links(), nA).empty(); }));
    const std::string a0 = link_of(on_io([&] { return A->links(); }), nB);
    const std::string b0 = link_of(on_io([&] { return B->links(); }), nA);
    const void* obj0 = on_io([&] { return A->conn_at(eB); });

    on_io([&] { A->dial(b_name); if (two_names) A->dial(b_name2); return 0; });
    bool gap = false;
    for (int i = 0; i < 30; ++i) {   // 1.5 s, every 50 ms
        std::this_thread::sleep_for(50ms);
        if (link_of(on_io([&] { return A->links(); }), nB) != a0
            || link_of(on_io([&] { return B->links(); }), nA) != b0)
            gap = true;
    }
    EXPECT_TRUE(wait_for([&] {
        return A->dialed_of(nB) == b_name.to_string() || A->aliases_of(nB).contains(b_name.to_string());
    })) << "the name's dial landed on the held link";
    if (two_names)
        EXPECT_TRUE(wait_for([&] {
            const auto al = A->aliases_of(nB);
            const auto d = A->dialed_of(nB);
            return (d == b_name.to_string() && al.contains(b_name2.to_string()))
                || (d == b_name2.to_string() && al.contains(b_name.to_string()));
        })) << "the second name is an alias of the held link";
    EXPECT_FALSE(gap) << "the live link is kept on both sides";
    EXPECT_EQ(on_io([&] { return A->conn_at(eB); }), obj0) << "the held peer is not overwritten";
    EXPECT_TRUE(wait_for([&] { return A->connection_count() == 1 && B->connection_count() == 1; }));

    // Quiet past DUP_STALE_AFTER on both sides: the new connection (by IP)
    // replaces it, and takes over the old dial target and aliases.
    on_io([&] {
        A->quiet_conn(eB, 200s);
        B->quiet_for(nA, 200s);
        A->dial(eB);
        return 0;
    });
    ASSERT_TRUE(wait_for([&] {
        return A->conn_at(eB) != obj0 && A->dialed_of(nB) == eB.to_string() && !link_of(B->links(), nA).empty();
    })) << "the quiet connection was replaced";
    const auto al = on_io([&] { return A->aliases_of(nB); });
    EXPECT_TRUE(al.contains(b_name.to_string())) << "the old dial target is an alias of the new connection";
    if (two_names) EXPECT_TRUE(al.contains(b_name2.to_string())) << "the old aliases are carried over";
    EXPECT_EQ(on_io([&] { return A->connection_count(); }), 1u);
    EXPECT_EQ(on_io([&] { return B->links().size(); }), 1u);
}

// Two names for one listener (the default list has p2p-spb.xyz and
// usa.p2p-spb.xyz): the first to land is the held link's dial target, the
// other an alias of it. Each is dialed once, then never again while linked.
TEST_F(LtcDupLink, TwoNamesForOneListenerAreEachDialedOnce)
{
    QuietLog quiet;
    if (!resolves_to_loopback_v4("a.localhost")) GTEST_SKIP() << "a.localhost does not resolve here";
    const uint16_t pA = free_port(), pB = free_port();
    const NetService n1("localhost", pB), n2("a.localhost", pB);
    auto A = make_node("a", pA, {n1, n2}, 3);   // wants more peers: the loop keeps running
    auto B = make_node("b", pB, {}, 0, core::ListenFamily::V4);
    run();
    on_io([&] { A->start_outbound_connections(); return 0; });
    const uint64_t nB = B->own_nonce();
    ASSERT_TRUE(wait_for([&] {
        const auto d = A->dialed_of(nB);
        const auto al = A->aliases_of(nB);
        return (d == n1.to_string() && al.contains(n2.to_string()))
            || (d == n2.to_string() && al.contains(n1.to_string()));
    })) << "one name is the dial target, the other an alias";
    const auto held = on_io([&] { return A->conn_objects(); });
    ASSERT_EQ(held.size(), 1u);
    std::this_thread::sleep_for(5200ms);   // 5 dial cycles
    EXPECT_EQ(on_io([&] { return A->dials_to(n1); }), 1);
    EXPECT_EQ(on_io([&] { return A->dials_to(n2); }), 1);
    EXPECT_EQ(on_io([&] { return A->conn_objects(); }), held) << "the same live connection";
}

// Our dial to ANOTHER address that reaches a peer we hold (a python peer,
// linked inbound from 127.0.0.1, then learned and dialed at 127.0.0.2): the
// newcomer is dropped, its address becomes an alias of the held peer (not its
// listen address), and it is not dialed again over 5 dial cycles.
TEST_F(LtcDupLink, ADuplicateDialToAnotherAddressBecomesAnAlias)
{
    QuietLog quiet;
    const uint16_t pN = free_port(), pS = free_port();
    const uint64_t kPy = 0x9999'0000'0000'0011ull;
    const NetService second("127.0.0.2", pS);
    auto N = make_node("alias", pN, {}, 2);
    auto stub = std::make_unique<PythonStub>(m_ioc, m_prefix, kPy, pS, "0.0.0.0");
    run();
    on_io([&] { stub->accept_loop(); stub->dial(pN); return 0; });
    ASSERT_TRUE(wait_for([&] { return !link_of(N->links(), kPy).empty(); }));
    const std::string l0 = link_of(on_io([&] { return N->links(); }), kPy);
    EXPECT_EQ(on_io([&] { return N->listen_of(kPy); }), std::string{}) << "inbound python: unknown";

    on_io([&] { N->learn_addr(second); N->start_outbound_connections(); return 0; });
    std::this_thread::sleep_for(5200ms);
    EXPECT_EQ(on_io([&] { return N->dials_to(second); }), 1) << "dialed once, then skipped as an alias";
    EXPECT_EQ(link_of(on_io([&] { return N->links(); }), kPy), l0) << "the live link stays";
    EXPECT_TRUE(on_io([&] { return N->aliases_of(kPy).contains(second.to_string()); }));
    EXPECT_EQ(on_io([&] { return N->listen_of(kPy); }), std::string{})
        << "an alias is not the listen address";
    on_io([&] { stub->close(); return 0; });
    std::this_thread::sleep_for(400ms);
}

// Dual stack: B listens on both families, so A reaches it as 127.0.0.1 and
// as ::1. Linked by IPv4, A learns the IPv6 address. Over 5 dial cycles each
// address is dialed once. Against a token peer the live IPv4 link stays (the
// IPs differ: no tie-break). Against a tokenless peer (every outside LTC
// build today: it accepts the newest) the link moves once to IPv6 and the
// IPv4 address is an alias of it, so it does not swap back. A replace of a
// peer that has aliases carries them over.
TEST_F(LtcDupLink, APeerUnderTwoAddressesIsDialedOncePerAddress)
{
    QuietLog quiet;
    {
        boost::asio::io_context probe;
        boost::system::error_code ec;
        tcp::acceptor a(probe);
        a.open(tcp::v6(), ec);
        if (!ec) a.bind(tcp::endpoint(boost::asio::ip::make_address("::1"), 0), ec);
        if (ec) GTEST_SKIP() << "no IPv6 loopback";
    }
    for (const bool tokenless : {false, true}) {
        SCOPED_TRACE(tokenless ? "tokenless peer" : "token peer");
        const uint16_t pA = free_port(), pB = free_port();
        const NetService v4("127.0.0.1", pB), v6("::1", pB);
        auto A = make_node(tokenless ? "a1" : "a0", pA, {v4}, 2);
        auto B = make_node(tokenless ? "b1" : "b0", pB, {}, 0);   // Auto: dual stack
        if (tokenless) B->set_dupkeep(false);
        if (!m_io.joinable()) run();
        on_io([&] { A->start_outbound_connections(); return 0; });
        const uint64_t nA = A->own_nonce(), nB = B->own_nonce();
        ASSERT_TRUE(wait_for([&] {
            return link_of(A->links(), nB) == v4.to_string() && !link_of(B->links(), nA).empty();
        })) << "linked by IPv4";

        on_io([&] { A->learn_addr(v6); return 0; });
        // The IPv6 dial and its duplicate: the held link, and the other
        // address as its alias.
        const NetService held = tokenless ? v6 : v4, other = tokenless ? v4 : v6;
        ASSERT_TRUE(wait_for([&] {
            return A->dials_to(v6) == 1 && link_of(A->links(), nB) == held.to_string()
                && A->aliases_of(nB).contains(other.to_string());
        })) << (tokenless ? "moved to IPv6 once, IPv4 an alias" : "the IPv4 link stays, IPv6 an alias");
        const void* obj = on_io([&] { return A->conn_at(held); });
        ASSERT_NE(obj, nullptr);

        bool changed = false;
        for (int i = 0; i < 21; ++i) {   // 5.2 s, every 250 ms
            std::this_thread::sleep_for(250ms);
            if (on_io([&] { return A->conn_at(held); }) != obj) changed = true;
        }
        EXPECT_FALSE(changed) << "the same live connection throughout";
        EXPECT_EQ(on_io([&] { return A->dials_to(v4); }), 1);
        EXPECT_EQ(on_io([&] { return A->dials_to(v6); }), 1);
        EXPECT_EQ(on_io([&] { return A->links().size(); }), 1u);
        EXPECT_EQ(on_io([&] { return B->links().size(); }), 1u);
        EXPECT_FALSE(link_of(on_io([&] { return B->links(); }), nA).empty());

        if (!tokenless) {
            // (carry) The held peer has the IPv6 alias. B dials A while the
            // link is quiet on both sides: B's connection replaces it on A,
            // inherits the alias, and the old outbound target becomes one.
            // Neither address is dialed again.
            on_io([&] {
                A->quiet_for(nB, 200s);
                B->quiet_for(nA, 200s);
                B->dial(NetService("127.0.0.1", pA));
                return 0;
            });
            ASSERT_TRUE(wait_for([&] {
                const auto l = link_of(A->links(), nB);
                return !l.empty() && l != v4.to_string();
            })) << "B's connection replaced the quiet one";
            const auto al = on_io([&] { return A->aliases_of(nB); });
            EXPECT_TRUE(al.contains(v6.to_string())) << "the old peer's alias is carried over";
            EXPECT_TRUE(al.contains(v4.to_string())) << "the old outbound target is an alias";
            std::this_thread::sleep_for(3200ms);   // 3 dial cycles with no outbound link
            EXPECT_EQ(on_io([&] { return A->dials_to(v4); }), 1);
            EXPECT_EQ(on_io([&] { return A->dials_to(v6); }), 1);
        }
    }
}

// Only c2pool's own subversion prefixes mark a c2pool peer.
TEST(LtcDupLinkRules, PythonSubversionMatchesOnlyC2poolPrefixes)
{
    EXPECT_FALSE(ltc::python_subversion("c2pool/0.2.12.18"));
    EXPECT_FALSE(ltc::python_subversion("c2pool/0.2.12.18dupkeep:1/"));
    EXPECT_FALSE(ltc::python_subversion("/c2pool:0.1/"));
    EXPECT_TRUE(ltc::python_subversion("17.0-14-gdeadbee"));
    EXPECT_TRUE(ltc::python_subversion("17.0-c2pool-compat")) << "a python fork naming c2pool";
    EXPECT_TRUE(ltc::python_subversion("p2pool/c2pool/1.0"));
    EXPECT_TRUE(ltc::python_subversion(""));
}
