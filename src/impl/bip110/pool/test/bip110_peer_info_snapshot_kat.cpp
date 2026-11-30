// SPDX-License-Identifier: AGPL-3.0-or-later
//
// bip110_peer_info_snapshot_kat — the 'c2pool Nodes' card / /peer_list feed KAT.
//
// LIVE BUG (contabo + federation node2, 2026-09-03): under M3 flag-ON the
// sharechain :9337 had 2 ESTABLISHED TCP connections actively syncing shares,
// yet the dashboard 'c2pool Nodes' card showed CONNECTIONS '-' / 'No peers
// connected' / badge 0 and Node Topology showed '0 peers'. Root cause: the web
// MI's /peer_list is fed by MiningInterface::m_peer_info_fn, and main_bip110.cpp
// wired only the COIN feed (set_coin_peer_info_fn) — set_peer_info_fn (the
// SHARECHAIN peer feed) was left UNWIRED, so rest_peer_list() fell through to an
// empty array. The producer already existed on the sharechain node:
// NodeImpl::get_peer_info_json() (node.hpp) returns the lock-free snapshot built
// by publish_peer_info_snapshot() at every peer add/remove + the think IO-phase.
// The fix wires set_peer_info_fn -> get_peer_info_json in main_bip110.cpp.
//
// THIS KAT proves the underlying producer is sound — i.e. that once wired, the
// feed returns the connected sharechain peers when peers exist and is empty ONLY
// when there are genuinely none (never faked, never stuck-empty):
//   (a) a fresh node -> get_peer_info_json() == []  (empty, honest)
//   (b) inject 1 OUTBOUND + 1 INBOUND peer, publish_peer_info_snapshot() ->
//       2 entries with correct address / version / incoming (direction) /
//       uptime>=0 / downtime==0 / web_port==0 — the exact frontend field shape
//       (dashboard.html loadPeers: p.address, p.version, p.incoming, p.uptime).
//   (c) erase one + republish -> back to the remaining peer only; erase all +
//       republish -> [] again (empty only when genuinely none).
//   (d) two REAL nodes on 127.0.0.1 whose bootstraps point at each other, dial
//       loop every 1 s: they settle on ONE link that no later dial cycle
//       replaces (no duplicate-nonce swap).
//   (e) the node holding the link inbound dials the other's listen port
//       anyway (the duplicate behind the live swap): on a live link both sides
//       keep one link, the one dialed by the lower nonce, and it stays (e1);
//       an old link quiet past DUP_STALE_AFTER is replaced by the new one (e2).
//   (f) a live link dialed by the higher nonce and a duplicate of the lower
//       node's nonce from another IP: dropped, the live link stays.
//   (g) a half-open old link (far side silent, no FIN): the peer's redials are
//       dropped while it is fresh, the next one is accepted once it is quiet
//       past DUP_STALE_AFTER (the peer timeout); one link afterwards, no later swap.
//   (d') once linked, neither node dials the other's listen address again.
//   (e3) the keep-newcomer arm: H's live outbound, then L (lower nonce) dials
//       H from the same IP: both sides move to L's connection.
//   (m) mixed versions: a tokenless peer gets accept-newest; a tokenless
//       duplicate against a token link is dropped; new Y and old X swap with
//       no gap. (a2) only the first addrme sets the listen address.
//   (s) a node whose bootstrap holds its own listen address: it dials itself
//       once and never again, and bans no host; (s2) the same with the address
//       configured as a name (localhost:port). (m1c) a newcomer with the token
//       against a tokenless live link is dropped. (a2b) a port-0 addrme is ignored.
//   (n1) a bootstrap given as a NAME (localhost:port), linked: over 5 dial
//       cycles it is dialed once, the same live connection throughout; (n3)
//       when that link drops, the name is redialed exactly once. (n2) a name
//       that leads to an endpoint already linked by its IP: dialed once, the
//       new connection closed, the live one kept, and not dialed again.
//
// direction: publish derives incoming = (m_outbound_addrs.find(addr) == end),
// so a peer whose addr is in m_outbound_addrs is OUTBOUND (incoming=false) and
// one absent is INBOUND (incoming=true) — the real dial-side bookkeeping.
//
// Read-only / display-only: get_peer_info_json is a const mutex-guarded copy of a
// display snapshot; the KAT never touches the tracker, PPLNS, rewards, or the
// wire. Same heavy node.cpp + protocol_actual.cpp link closure as
// bip110_persistence_roundtrip_kat (it drives a REAL Node). NOT a standalone
// unregistered add_executable in isolation — registered in CMakeLists +
// build.yml's target list (the #769 unregistered-KAT fake-green trap).

#include "../node.hpp"              // Node / NodeImpl / Config
#include "../config_pool.hpp"
#include "../peer.hpp"             // bip110::pool::Peer (PeerData)

#include <core/uint256.hpp>
#include <core/socket.hpp>         // core::Socket / core::ICommunicator
#include <core/netaddress.hpp>     // NetService
#include <core/filesystem.hpp>
#include <pool/peer.hpp>           // pool::Peer<Data>

#include <boost/asio.hpp>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <future>
#include <map>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

namespace {

int g_fail = 0;
void expect_true(const std::string& name, bool cond)
{
    if (cond) std::printf("  [ok]   %s\n", name.c_str());
    else { std::printf("  [FAIL] %s\n", name.c_str()); ++g_fail; }
}

using boost::asio::ip::tcp;

// Minimal ICommunicator: core::Socket::init() needs get_prefix() on the read
// path; the peer-info snapshot only ever reads Socket::get_addr(), so this stub
// is never actually driven. Empty weak_ptr<INetwork> + was_managed=false =>
// acquire_node() short-circuits and no INetwork is needed.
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
            std::byte{0xfc}, std::byte{0xc1}, std::byte{0xb7}, std::byte{0xdc}};
        return p;
    }
};

// A real loopback TCP pair. The ACCEPTED (server) socket's remote endpoint is the
// client's distinct ephemeral 127.0.0.1:<port>, so two pairs give two distinct
// peer addresses — exactly what m_outbound_addrs membership keys on. The
// io_context is never run: init() posts an async_read that never fires (harmless),
// and get_addr() only needs the endpoint init() already captured.
struct LoopbackPair
{
    boost::asio::io_context ioc;
    std::unique_ptr<tcp::acceptor> acceptor;
    std::unique_ptr<tcp::socket>   client;   // kept alive so the connection holds
    std::unique_ptr<tcp::socket>   server;   // moved into the core::Socket

    LoopbackPair()
    {
        acceptor = std::make_unique<tcp::acceptor>(
            ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
        acceptor->listen();
        client = std::make_unique<tcp::socket>(ioc);
        client->connect(acceptor->local_endpoint());
        server = std::make_unique<tcp::socket>(acceptor->accept());
    }
};

// Test subclass: injects display-only peers into the IO-owned maps and exposes
// the two production snapshot methods. Access to m_peers (pool::BaseNode) and
// m_outbound_addrs (bip110::pool::NodeImpl) is via protected inheritance — no
// production surface is widened.
struct TestNode : public bip110::pool::Node
{
    using PeerT = ::pool::Peer<bip110::pool::Peer>;

    TestNode(boost::asio::io_context* ctx, bip110::pool::Config* cfg)
        : bip110::pool::Node(ctx, cfg) {}

    // Build a peer over a real (init'd) socket; register it exactly as the IO
    // thread would (m_peers keyed by nonce; m_outbound_addrs holds outbound addrs).
    void inject(StubCommunicator* stub, LoopbackPair& pair, uint64_t nonce,
                const std::string& subver, long uptime_secs, bool outbound)
    {
        auto sock = std::make_shared<core::Socket>(
            std::move(pair.server),
            outbound ? core::outgoing : core::incoming,
            stub, std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();          // captures remote endpoint into m_addr
        sock->cancel();        // neutralize the pending async read (ioc never runs)

        auto peer = std::make_shared<PeerT>(sock);
        peer->m_nonce = nonce;
        peer->m_other_subversion = subver;
        peer->m_connected_at =
            std::chrono::steady_clock::now() - std::chrono::seconds(uptime_secs);

        this->m_peers[nonce] = peer;
        if (outbound)
            this->m_outbound_addrs.insert(peer->addr());
    }

    std::string addr_of(uint64_t nonce) const
    {
        auto it = this->m_peers.find(nonce);
        return it == this->m_peers.end() ? std::string{} : it->second->addr().to_string();
    }

    void erase_peer(uint64_t nonce)
    {
        auto it = this->m_peers.find(nonce);
        if (it == this->m_peers.end()) return;
        this->m_outbound_addrs.erase(it->second->addr());
        this->m_peers.erase(it);
    }

    using bip110::pool::NodeImpl::publish_peer_info_snapshot;
    using bip110::pool::NodeImpl::get_peer_info_json;
};

// Find the entry for a given address in the snapshot array; null json if absent.
nlohmann::json find_entry(const nlohmann::json& arr, const std::string& address)
{
    for (const auto& e : arr)
        if (e.contains("address") && e["address"].get<std::string>() == address)
            return e;
    return nlohmann::json();
}

// ── (d)/(e) helpers: two REAL nodes on 127.0.0.1 that dial each other ─────
// LinkNode reads and pokes the IO-owned maps only from the IO thread (on_io).
struct LinkNode : public bip110::pool::Node
{
    // NodeImpl is a VIRTUAL base of Node: the most-derived class constructs it,
    // so pass the io_context and config here too (else it is default-built:
    // no io_context, no config, no bootstrap addresses).
    LinkNode(boost::asio::io_context* ctx, bip110::pool::Config* cfg)
        : bip110::pool::NodeImpl(ctx, cfg), bip110::pool::Node(ctx, cfg) {}

    void set_connect_interval(time_t s) { this->m_connect_interval = s; }
    uint64_t own_nonce() const { return this->m_nonce; }
    // Handshaken peers: nonce -> the address of the connection that carries it.
    std::map<uint64_t, std::string> links() const
    {
        std::map<uint64_t, std::string> out;
        for (const auto& [nonce, p] : this->m_peers)
            if (p) out[nonce] = p->addr().to_string();
        return out;
    }
    size_t connection_count() const { return this->m_connections.size(); }
    // A dial the way try_connect_peers makes one, past its skip rules.
    void dial(const NetService& a)
    {
        this->m_pending_outbound.insert(a);
        this->core::Client::connect(a);
    }
    // Dials try_connect_peers made, per target (counted on the IO thread).
    std::map<std::string, int> dials;
    void on_dial_attempt(const NetService& a) override { ++dials[a.to_string()]; }
    int dials_to(const NetService& a) const
    {
        auto it = dials.find(a.to_string());
        return it == dials.end() ? 0 : it->second;
    }
    void set_dupkeep(bool on) { this->m_dupkeep_enabled = on; }
    std::string listen_of(uint64_t nonce) const
    {
        auto it = this->m_peers.find(nonce);
        if (it == this->m_peers.end() || !it->second || !it->second->m_listen_addr) return {};
        return it->second->m_listen_addr->to_string();
    }
    // Make the connection carrying `nonce` look quiet for `s`.
    // The connection objects we hold, by endpoint.
    std::map<NetService, const void*> conns() const
    {
        std::map<NetService, const void*> out;
        for (const auto& [a, p] : this->m_connections) out[a] = p.get();
        return out;
    }
    // The connection object held at `a` (nullptr: none).
    const void* conn_at(const NetService& a) const
    {
        auto it = this->m_connections.find(a);
        return it == this->m_connections.end() ? nullptr : it->second.get();
    }
    // Close every connection we hold (the link drops).
    void drop_all()
    {
        std::vector<NetService> all;
        for (const auto& [a, p] : this->m_connections) all.push_back(a);
        for (const auto& a : all) this->close_connection(a);
    }
    void quiet_for(uint64_t nonce, std::chrono::seconds s)
    {
        auto it = this->m_peers.find(nonce);
        if (it != this->m_peers.end() && it->second)
            it->second->m_last_recv = std::chrono::steady_clock::now() - s;
    }
};

// Run f on the IO thread and wait for its result.
template <typename F>
auto on_io(boost::asio::io_context& ioc, F f) -> decltype(f())
{
    std::promise<decltype(f())> p;
    auto fut = p.get_future();
    boost::asio::post(ioc, [&] { p.set_value(f()); });
    return fut.get();
}

uint16_t free_port()
{
    boost::asio::io_context io;
    tcp::acceptor a(io, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
    return a.local_endpoint().port();
}

// A communicator with the sharechain prefix, for a raw test connection that
// speaks the wire itself (section f). Incoming messages are ignored.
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

// A raw connection to 127.0.0.1:port (from src_ip when given), speaking the wire
// through `comm`. local_port receives its source port. Call from the main thread.
std::shared_ptr<core::Socket> raw_connect(boost::asio::io_context& ioc, PrefixCommunicator& comm, uint16_t port,
                                          const char* src_ip = nullptr, uint16_t* local_port = nullptr)
{
    auto raw = std::make_unique<tcp::socket>(ioc);
    boost::system::error_code ec;
    raw->open(tcp::v4(), ec);
    if (!ec && src_ip) raw->bind(tcp::endpoint(boost::asio::ip::make_address(src_ip), 0), ec);
    if (!ec) raw->connect(tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), port), ec);
    if (ec) return nullptr;
    if (local_port) *local_port = raw->local_endpoint().port();
    return std::make_shared<core::Socket>(std::move(raw), core::outgoing, &comm,
                                          std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
}

// A version claiming `nonce`, sent on a raw connection (run on the IO thread).
void raw_version(const std::shared_ptr<core::Socket>& sock, uint16_t port_to, uint64_t nonce,
                 const std::string& subver)
{
    sock->write(bip110::pool::message_version::make_raw(
        bip110::pool::PoolConfig::ADVERTISED_PROTOCOL_VERSION, 1,
        addr_t{1, NetService("127.0.0.1", port_to)}, addr_t{1, NetService("0.0.0.0", 9337)},
        nonce, subver, 1, uint256()));
}

std::string link_of(const std::map<uint64_t, std::string>& m, uint64_t nonce)
{
    auto it = m.find(nonce);
    return it == m.end() ? std::string{} : it->second;
}

// ── (s) self-dial helpers ──────────────────────────────────────────────
// SelfNode reads the IO-owned state only from the IO thread (self_on_io).
struct SelfNode : public bip110::pool::Node
{
    // NodeImpl is a VIRTUAL base of Node: the most-derived class constructs it.
    SelfNode(boost::asio::io_context* ctx, bip110::pool::Config* cfg)
        : bip110::pool::NodeImpl(ctx, cfg), bip110::pool::Node(ctx, cfg) {}
    void set_connect_interval(time_t s) { this->m_connect_interval = s; }
    uint64_t self_connections() const { return this->m_self_connections; }
    bool is_self_addr(const NetService& a) const { return this->m_self_addrs.contains(a); }
    bool any_ip_ban() const { return !this->m_ip_ban_list.empty(); }
};

template <typename F>
auto self_on_io(boost::asio::io_context& ioc, F f) -> decltype(f())
{
    std::promise<decltype(f())> p;
    auto fut = p.get_future();
    boost::asio::post(ioc, [&] { p.set_value(f()); });
    return fut.get();
}

uint16_t self_free_port()
{
    boost::asio::io_context io;
    tcp::acceptor a(io, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
    return a.local_endpoint().port();
}

} // namespace

int main()
{
    using namespace bip110::pool;

    std::printf("bip110_peer_info_snapshot_kat: /peer_list feed — live peers when "
                "connected, empty ONLY when genuinely none\n");

    // Isolated datadir so the real Node ctor (load_persisted_shares) never
    // touches a live c2pool datadir.
    auto tmp = std::filesystem::temp_directory_path()
             / ("bip110_peerinfo_kat_" + std::to_string(::getpid()));
    std::error_code ec;
    std::filesystem::remove_all(tmp, ec);
    std::filesystem::create_directories(tmp, ec);
    core::filesystem::set_data_dir(tmp);

    // Loopback pairs MUST outlive the node (the node owns the peers that own the
    // core::Sockets that own the moved boost sockets; the ioc lives here).
    LoopbackPair pairOut;   // -> OUTBOUND peer
    LoopbackPair pairIn;    // -> INBOUND peer
    StubCommunicator stub;

    boost::asio::io_context ioc;
    Config cfg;
    TestNode node(&ioc, &cfg);

    // (a) Fresh node: honest empty feed (the exact production symptom's correct
    //     baseline — empty because there really are no peers).
    {
        auto j = node.get_peer_info_json();
        expect_true("[a] fresh feed is a JSON array", j.is_array());
        expect_true("[a] fresh feed is EMPTY (no peers yet)", j.empty());
    }

    // (b) One outbound + one inbound peer, then publish.
    const std::string kOutVer = "/c2pool:0.1/bip110/nodeOUT/";
    const std::string kInVer  = "/c2pool:0.1/bip110/nodeIN/";
    node.inject(&stub, pairOut, /*nonce=*/1001, kOutVer, /*uptime=*/42, /*outbound=*/true);
    node.inject(&stub, pairIn,  /*nonce=*/2002, kInVer,  /*uptime=*/7,  /*outbound=*/false);

    const std::string addrOut = node.addr_of(1001);
    const std::string addrIn  = node.addr_of(2002);
    expect_true("[b] the two injected peers have distinct addresses",
                !addrOut.empty() && !addrIn.empty() && addrOut != addrIn);

    node.publish_peer_info_snapshot();
    {
        auto j = node.get_peer_info_json();
        std::printf("  [info] snapshot after 2 injects: %s\n", j.dump().c_str());
        expect_true("[b] feed is a JSON array", j.is_array());
        expect_true("[b] feed has exactly 2 peers", j.size() == 2);

        auto eOut = find_entry(j, addrOut);
        auto eIn  = find_entry(j, addrIn);
        expect_true("[b] outbound peer present by address", !eOut.is_null());
        expect_true("[b] inbound  peer present by address", !eIn.is_null());

        if (!eOut.is_null())
        {
            expect_true("[b] outbound version matches",
                        eOut.value("version", std::string{}) == kOutVer);
            expect_true("[b] outbound direction incoming==false",
                        eOut.value("incoming", true) == false);
            expect_true("[b] outbound uptime >= 0", eOut.value("uptime", -1) >= 0);
            expect_true("[b] outbound downtime == 0", eOut.value("downtime", -1) == 0);
            expect_true("[b] outbound web_port == 0", eOut.value("web_port", -1) == 0);
        }
        if (!eIn.is_null())
        {
            expect_true("[b] inbound version matches",
                        eIn.value("version", std::string{}) == kInVer);
            expect_true("[b] inbound direction incoming==true",
                        eIn.value("incoming", false) == true);
            expect_true("[b] inbound uptime >= 0", eIn.value("uptime", -1) >= 0);
        }
    }

    // (c) Erase the outbound peer + republish -> only the inbound remains.
    node.erase_peer(1001);
    node.publish_peer_info_snapshot();
    {
        auto j = node.get_peer_info_json();
        expect_true("[c] feed has exactly 1 peer after erase", j.size() == 1);
        auto eIn  = find_entry(j, addrIn);
        auto eOut = find_entry(j, addrOut);
        expect_true("[c] remaining peer is the inbound one", !eIn.is_null());
        expect_true("[c] erased outbound peer is GONE", eOut.is_null());
    }

    // (c) Erase the last peer + republish -> empty ONLY because genuinely none.
    node.erase_peer(2002);
    node.publish_peer_info_snapshot();
    {
        auto j = node.get_peer_info_json();
        expect_true("[c] feed is EMPTY again once all peers are gone", j.empty());
    }

    // (d) Two REAL nodes on 127.0.0.1, each one's bootstrap is the other, the
    //     dial loop every 1 s (production: 30 s): they settle on ONE link that
    //     no later dial cycle replaces. (The duplicate-nonce swap seen live:
    //     each side dials the other's listen port although linked inbound, and
    //     the duplicate replaced the live link every cycle.)
    {
        const uint16_t pA = free_port(), pB = free_port();
        const auto dirA = tmp / "node_a", dirB = tmp / "node_b";
        std::filesystem::create_directories(dirA, ec);
        std::filesystem::create_directories(dirB, ec);

        boost::asio::io_context lioc;
        auto work = boost::asio::make_work_guard(lioc);
        core::filesystem::set_data_dir(dirA);
        Config cfgA;
        cfgA.m_pool.m_bootstrap_addrs = {NetService("127.0.0.1", pB)};
        auto A = std::make_shared<LinkNode>(&lioc, &cfgA);
        core::filesystem::set_data_dir(dirB);
        Config cfgB;
        cfgB.m_pool.m_bootstrap_addrs = {NetService("127.0.0.1", pA)};
        auto B = std::make_shared<LinkNode>(&lioc, &cfgB);
        for (const auto& n : {A, B}) {
            n->set_lifetime(n);
            n->set_target_outbound_peers(1);
            n->set_seed_escalation_enabled(false);   // never public seeds
            n->set_connect_interval(1);
        }
        A->core::Server::listen(pA);
        B->core::Server::listen(pB);
        std::thread io([&] { lioc.run(); });
        on_io(lioc, [&] { A->start_outbound_connections(); B->start_outbound_connections(); return 0; });
        const uint64_t nA = A->own_nonce(), nB = B->own_nonce();

        // 24 samples, 0.5 s apart (12 dial cycles per node).
        std::string a_prev, b_prev;
        int first = -1, a_changes = 0, b_changes = 0;
        int a_dials0 = 0, b_dials0 = 0;   // dials to the other's listen address when the link formed
        const NetService lB("127.0.0.1", pB), lA("127.0.0.1", pA);
        for (int i = 0; i < 24; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            const auto la = on_io(lioc, [&] { return A->links(); });
            const auto lb = on_io(lioc, [&] { return B->links(); });
            const std::string a_now = link_of(la, nB), b_now = link_of(lb, nA);
            if (first < 0 && !a_now.empty() && !b_now.empty()) {
                first = i;
                a_dials0 = on_io(lioc, [&] { return A->dials_to(lB); });
                b_dials0 = on_io(lioc, [&] { return B->dials_to(lA); });
            }
            if (first >= 0 && i > first) {
                if (a_now != a_prev) ++a_changes;
                if (b_now != b_prev) ++b_changes;
            }
            a_prev = a_now;
            b_prev = b_now;
        }
        std::printf("  [info] (d) link formed at sample %d; changes after it: A=%d B=%d; "
                    "A->B via %s, B->A via %s\n", first, a_changes, b_changes, a_prev.c_str(), b_prev.c_str());
        expect_true("[d] the two nodes link within 3 s", first >= 0 && first <= 5);
        expect_true("[d] A keeps one link to B across 12 dial cycles (no swap)", first >= 0 && a_changes == 0);
        expect_true("[d] B keeps one link to A across 12 dial cycles (no swap)", first >= 0 && b_changes == 0);
        {
            const int a_more = on_io(lioc, [&] { return A->dials_to(lB); }) - a_dials0;
            const int b_more = on_io(lioc, [&] { return B->dials_to(lA); }) - b_dials0;
            std::printf("  [info] (d') dials to the other's listen address after the link formed: A=%d B=%d\n",
                        a_more, b_more);
            expect_true("[d'] once linked, neither node dials the other's listen address again",
                        first >= 0 && a_more == 0 && b_more == 0);
        }
        expect_true("[d] each node holds exactly one handshaken peer",
                    on_io(lioc, [&] { return A->links().size(); }) == 1 &&
                    on_io(lioc, [&] { return B->links().size(); }) == 1);

        // One TCP connection seen from both ends: exactly one side sees the
        // other's listen port (it dialed); the other sees an ephemeral port.
        const std::string pB_addr = NetService("127.0.0.1", pB).to_string();
        const std::string pA_addr = NetService("127.0.0.1", pA).to_string();
        auto one_connection = [&](const std::string& a_view, const std::string& b_view) {
            return !a_view.empty() && !b_view.empty() && ((a_view == pB_addr) != (b_view == pA_addr));
        };
        expect_true("[d] both nodes name the same connection", one_connection(a_prev, b_prev));
        // A connection's identity: the ephemeral port its accepting side sees
        // (the dialing side always sees the same listen port).
        auto conn_id = [&](const std::string& a_view, const std::string& b_view) {
            return a_view == pB_addr ? "B<-" + b_view : "A<-" + a_view;
        };

        // The duplicate the live swap came from: the node that holds the link
        // INBOUND dials the other's listen port (past the dialer's skip rules).
        auto dial_from_inbound_side = [&](const std::string& a_view) {
            if (a_view == pB_addr) B->dial(NetService("127.0.0.1", pA));   // A dialed; B holds it inbound
            else                   A->dial(NetService("127.0.0.1", pB));   // B dialed; A holds it inbound
            return 0;
        };
        // After a duplicate is settled while live, the link is the one dialed by
        // the lower nonce (the tie-break both sides apply to opposite directions).
        auto lower_nonce_dialed = [&](const std::string& a_view) {
            return nA < nB ? (a_view == pB_addr) : (a_view != pB_addr);
        };

        // (e1) LIVE link + a duplicate in the opposite direction: both sides keep
        //      ONE link, the same one, the one dialed by the lower nonce, and it
        //      stays put on the next dial cycles.
        const std::string a0 = a_prev;
        on_io(lioc, [&] { return dial_from_inbound_side(a0); });
        std::this_thread::sleep_for(std::chrono::milliseconds(1500));
        std::string a1, b1;
        {
            const auto la = on_io(lioc, [&] { return A->links(); });
            const auto lb = on_io(lioc, [&] { return B->links(); });
            a1 = link_of(la, nB);
            b1 = link_of(lb, nA);
            std::printf("  [info] (e1) after an opposite-direction duplicate on a live link: "
                        "A->B via %s, B->A via %s (nA<nB: %d)\n", a1.c_str(), b1.c_str(), nA < nB ? 1 : 0);
            expect_true("[e1] one link each way after the duplicate", la.size() == 1 && lb.size() == 1);
            expect_true("[e1] both nodes name the same connection", one_connection(a1, b1));
            expect_true("[e1] the link left is the one dialed by the lower nonce", lower_nonce_dialed(a1));
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(3000));   // 3 more dial cycles
        {
            const std::string a1b = link_of(on_io(lioc, [&] { return A->links(); }), nB);
            const std::string b1b = link_of(on_io(lioc, [&] { return B->links(); }), nA);
            expect_true("[e1] no further swap on the next dial cycles", a1b == a1 && b1b == b1);
        }

        // (e2) QUIET old link (past DUP_STALE_AFTER, the 100 s peer timeout, on both sides) + the same
        //      duplicate: both sides drop the old connection and settle on one
        //      new link. (If a dial tick lands before the new inbound peer's
        //      addrme, one more dial follows and the tie-break keeps the
        //      lower-nonce one: still one link, the same on both sides.)
        on_io(lioc, [&] {
            A->quiet_for(nB, std::chrono::seconds(200));
            B->quiet_for(nA, std::chrono::seconds(200));
            return dial_from_inbound_side(a1);
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(1500));
        {
            const auto la = on_io(lioc, [&] { return A->links(); });
            const auto lb = on_io(lioc, [&] { return B->links(); });
            const std::string a2 = link_of(la, nB), b2 = link_of(lb, nA);
            std::printf("  [info] (e2) after the duplicate on a quiet link: A->B via %s, B->A via %s\n",
                        a2.c_str(), b2.c_str());
            expect_true("[e2] one link each way", la.size() == 1 && lb.size() == 1);
            expect_true("[e2] both nodes name the same connection", one_connection(a2, b2));
            expect_true("[e2] the quiet connection is gone (a new one carries the link)",
                        one_connection(a2, b2) && conn_id(a2, b2) != conn_id(a1, b1));
            std::this_thread::sleep_for(std::chrono::milliseconds(3000));   // 3 more dial cycles
            const std::string a3 = link_of(on_io(lioc, [&] { return A->links(); }), nB);
            const std::string b3 = link_of(on_io(lioc, [&] { return B->links(); }), nA);
            expect_true("[e2] no further swap on the next dial cycles", a3 == a2 && b3 == b2);
        }

        on_io(lioc, [&] { A->shutdown(); B->shutdown(); return 0; });
        lioc.stop();
        io.join();
    }

    // (f) A live link dialed by the node with the HIGHER nonce (H dials L once;
    //     neither runs the dial loop), then a version carrying L's nonce from
    //     ANOTHER IP (127.0.0.2) to H: an opposite-direction duplicate whose IP
    //     differs from the link's. H drops it; the live link stays on both sides.
    {
        const uint16_t pC = free_port(), pD = free_port();
        const auto dirC = tmp / "node_c", dirD = tmp / "node_d";
        std::filesystem::create_directories(dirC, ec);
        std::filesystem::create_directories(dirD, ec);

        boost::asio::io_context fioc;
        auto work = boost::asio::make_work_guard(fioc);
        core::filesystem::set_data_dir(dirC);
        Config cfgC;
        auto C = std::make_shared<LinkNode>(&fioc, &cfgC);
        core::filesystem::set_data_dir(dirD);
        Config cfgD;
        auto D = std::make_shared<LinkNode>(&fioc, &cfgD);
        for (const auto& n : {C, D}) {
            n->set_lifetime(n);
            n->set_target_outbound_peers(0);          // no dial loop
            n->set_seed_escalation_enabled(false);
        }
        C->core::Server::listen(pC);
        D->core::Server::listen(pD);
        const bool c_high = C->own_nonce() > D->own_nonce();
        auto H = c_high ? C : D;
        auto L = c_high ? D : C;
        const uint16_t pH = c_high ? pC : pD, pL = c_high ? pD : pC;
        const uint64_t nH = H->own_nonce(), nL = L->own_nonce();
        std::thread io([&] { fioc.run(); });

        on_io(fioc, [&] { H->dial(NetService("127.0.0.1", pL)); return 0; });
        std::this_thread::sleep_for(std::chrono::milliseconds(1500));
        const std::string h0 = link_of(on_io(fioc, [&] { return H->links(); }), nL);
        const std::string l0 = link_of(on_io(fioc, [&] { return L->links(); }), nH);
        expect_true("[f] H (higher nonce) dialed L: the link is H's outbound",
                    h0 == NetService("127.0.0.1", pL).to_string() && !l0.empty());

        // The duplicate: a raw connection from 127.0.0.2 sends H a version with L's nonce.
        PrefixCommunicator comm(cfgC.m_pool.m_prefix);
        std::shared_ptr<core::Socket> stranger;
        bool bound = false;
        {
            auto raw = std::make_unique<tcp::socket>(fioc);
            boost::system::error_code bec;
            raw->open(tcp::v4(), bec);
            if (!bec) raw->bind(tcp::endpoint(boost::asio::ip::make_address("127.0.0.2"), 0), bec);
            if (!bec) raw->connect(tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), pH), bec);
            bound = !bec;
            if (bound)
                stranger = std::make_shared<core::Socket>(std::move(raw), core::outgoing, &comm,
                                                          std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        }
        expect_true("[f] a connection from 127.0.0.2 reached H", bound);
        if (bound) {
            on_io(fioc, [&] {
                stranger->init();
                stranger->write(bip110::pool::message_version::make_raw(
                    bip110::pool::PoolConfig::ADVERTISED_PROTOCOL_VERSION, 1,
                    addr_t{1, NetService("127.0.0.1", pH)}, addr_t{1, NetService("0.0.0.0", 9337)},
                    nL, std::string("/c2pool:0.1/"), 1, uint256()));
                return 0;
            });
            std::this_thread::sleep_for(std::chrono::milliseconds(1500));
            const auto lh = on_io(fioc, [&] { return H->links(); });
            const auto ll = on_io(fioc, [&] { return L->links(); });
            std::printf("  [info] (f) after a duplicate of L's nonce from 127.0.0.2: H->L via %s, L->H via %s\n",
                        link_of(lh, nL).c_str(), link_of(ll, nH).c_str());
            expect_true("[f] H keeps the live link to L", link_of(lh, nL) == h0 && lh.size() == 1);
            expect_true("[f] L keeps the live link to H", link_of(ll, nH) == l0 && ll.size() == 1);
            expect_true("[f] H dropped the connection from 127.0.0.2",
                        on_io(fioc, [&] { return H->connection_count(); }) == 1);

            // (e3) KEEP-NEWCOMER arm, deterministic: the live link is H's
            //      outbound (H has the higher nonce); L now dials H from the same
            //      IP: opposite directions, so both sides move to L's connection.
            on_io(fioc, [&] { L->dial(NetService("127.0.0.1", pH)); return 0; });
            std::this_thread::sleep_for(std::chrono::milliseconds(1500));
            const auto lh3 = on_io(fioc, [&] { return H->links(); });
            const auto ll3 = on_io(fioc, [&] { return L->links(); });
            const std::string h3 = link_of(lh3, nL), l3 = link_of(ll3, nH);
            std::printf("  [info] (e3) after L dials H: H->L via %s, L->H via %s\n", h3.c_str(), l3.c_str());
            expect_true("[e3] both sides move to the connection L (lower nonce) dialed",
                        l3 == NetService("127.0.0.1", pH).to_string() && !h3.empty() && h3 != h0
                        && lh3.size() == 1 && ll3.size() == 1);
        }

        on_io(fioc, [&] { C->shutdown(); D->shutdown(); return 0; });
        fioc.stop();
        io.join();
    }

    // (g) HALF-OPEN old link: Q holds a link for P's nonce whose far side went
    //     silent without a FIN (a raw connection that sends P's version once,
    //     then nothing). The real P's dial loop (1 s) redials Q: dropped while
    //     that link heard something within DUP_STALE_AFTER; once it is quiet
    //     past that, the next redial is accepted within one dial cycle: one
    //     link, no later swap.
    {
        const uint16_t pQ = free_port(), pP = free_port();
        const auto dirQ = tmp / "node_q", dirP = tmp / "node_p";
        std::filesystem::create_directories(dirQ, ec);
        std::filesystem::create_directories(dirP, ec);

        boost::asio::io_context gioc;
        auto work = boost::asio::make_work_guard(gioc);
        core::filesystem::set_data_dir(dirQ);
        Config cfgQ;
        auto Q = std::make_shared<LinkNode>(&gioc, &cfgQ);
        core::filesystem::set_data_dir(dirP);
        Config cfgP;
        cfgP.m_pool.m_bootstrap_addrs = {NetService("127.0.0.1", pQ)};
        auto P = std::make_shared<LinkNode>(&gioc, &cfgP);
        Q->set_lifetime(Q);
        Q->set_target_outbound_peers(0);              // Q never dials
        Q->set_seed_escalation_enabled(false);
        P->set_lifetime(P);
        P->set_target_outbound_peers(1);
        P->set_seed_escalation_enabled(false);
        P->set_connect_interval(1);
        Q->core::Server::listen(pQ);
        P->core::Server::listen(pP);
        const uint64_t nQ = Q->own_nonce(), nP = P->own_nonce();
        std::thread io([&] { gioc.run(); });

        // The old link: a raw connection that says it is P, then goes silent.
        PrefixCommunicator comm(cfgQ.m_pool.m_prefix);
        std::shared_ptr<core::Socket> ghost;
        {
            auto raw = std::make_unique<tcp::socket>(gioc);
            boost::system::error_code gec;
            raw->connect(tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), pQ), gec);
            if (!gec)
                ghost = std::make_shared<core::Socket>(std::move(raw), core::outgoing, &comm,
                                                       std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        }
        expect_true("[g] the silent old connection reached Q", static_cast<bool>(ghost));
        if (ghost) {
            on_io(gioc, [&] {
                ghost->init();
                ghost->write(bip110::pool::message_version::make_raw(
                    bip110::pool::PoolConfig::ADVERTISED_PROTOCOL_VERSION, 1,
                    addr_t{1, NetService("127.0.0.1", pQ)}, addr_t{1, NetService("0.0.0.0", 9337)},
                    nP, std::string("/c2pool:0.1/"), 1, uint256()));
                return 0;
            });
            std::this_thread::sleep_for(std::chrono::milliseconds(800));
            const std::string q0 = link_of(on_io(gioc, [&] { return Q->links(); }), nP);
            expect_true("[g] Q holds the old link for P's nonce", !q0.empty());

            // The real P starts its dial loop: while the old link is fresh, every redial is dropped.
            on_io(gioc, [&] { P->start_outbound_connections(); return 0; });
            std::this_thread::sleep_for(std::chrono::milliseconds(2500));   // >= 2 dial cycles
            {
                const std::string q1 = link_of(on_io(gioc, [&] { return Q->links(); }), nP);
                const auto lp = on_io(gioc, [&] { return P->links(); });
                std::printf("  [info] (g) old link fresh: Q->P via %s (old %s), P linked to Q: %d\n",
                            q1.c_str(), q0.c_str(), lp.count(nQ) ? 1 : 0);
                expect_true("[g] fresh old link: Q keeps it, P's redials are dropped",
                            q1 == q0 && lp.count(nQ) == 0);
            }

            // The old link goes quiet for 200 s, past DUP_STALE_AFTER (the 100 s peer
            // timeout): it is closed by the timeout or by the stale arm, whichever
            // fires first (here the stale arm: the timer runs on real time). The
            // assertion is one link, with no later swap.
            on_io(gioc, [&] { Q->quiet_for(nP, std::chrono::seconds(200)); return 0; });
            std::this_thread::sleep_for(std::chrono::milliseconds(1500));   // <= one dial cycle + handshake
            const auto lq = on_io(gioc, [&] { return Q->links(); });
            const auto lp = on_io(gioc, [&] { return P->links(); });
            const std::string q2 = link_of(lq, nP), p2 = link_of(lp, nQ);
            std::printf("  [info] (g) old link quiet: Q->P via %s, P->Q via %s\n", q2.c_str(), p2.c_str());
            expect_true("[g] quiet old link: P's next redial is accepted (one link each way)",
                        !q2.empty() && q2 != q0 && p2 == NetService("127.0.0.1", pQ).to_string()
                        && lq.size() == 1 && lp.size() == 1);
            std::this_thread::sleep_for(std::chrono::milliseconds(3000));   // 3 more dial cycles
            expect_true("[g] no further swap on the next dial cycles",
                        link_of(on_io(gioc, [&] { return Q->links(); }), nP) == q2 &&
                        link_of(on_io(gioc, [&] { return P->links(); }), nQ) == p2);
        }

        on_io(gioc, [&] { Q->shutdown(); P->shutdown(); return 0; });
        gioc.stop();
        io.join();
    }

    // (m) MIXED VERSIONS. (m1) Two tokenless connections with one nonce (a peer
    //     of an earlier version, which accepts the newest): Y accepts the newest
    //     too. A tokenless duplicate against a token-advertising live link is
    //     dropped. (m2) new Y holds an outbound link to old X (dupkeep off);
    //     X then dials Y: both end on X's connection, and neither side's
    //     link count is ever 0 across the swap.
    // (a2) FORWARDED addrme: only the first addrme on a connection sets the
    //     peer's listen address.
    {
        const uint16_t p1 = free_port(), p2 = free_port();
        const auto dir1 = tmp / "node_y", dir2 = tmp / "node_x";
        std::filesystem::create_directories(dir1, ec);
        std::filesystem::create_directories(dir2, ec);
        boost::asio::io_context mioc;
        auto work = boost::asio::make_work_guard(mioc);
        core::filesystem::set_data_dir(dir1);
        Config cfg1;
        auto N1 = std::make_shared<LinkNode>(&mioc, &cfg1);
        core::filesystem::set_data_dir(dir2);
        Config cfg2;
        auto N2 = std::make_shared<LinkNode>(&mioc, &cfg2);
        // Y (the rules) gets the LOWER nonce: without the token gating, Y's
        // tie-break would then keep its own outbound while old X closes it,
        // the case that left both sides without a link.
        const bool n1_low = N1->own_nonce() < N2->own_nonce();
        auto Y = n1_low ? N1 : N2;
        auto X = n1_low ? N2 : N1;
        const uint16_t pY = n1_low ? p1 : p2, pX = n1_low ? p2 : p1;
        Config& cfgY = n1_low ? cfg1 : cfg2;
        for (const auto& n : {Y, X}) {
            n->set_lifetime(n);
            n->set_target_outbound_peers(0);
            n->set_seed_escalation_enabled(false);
        }
        X->set_dupkeep(false);   // X: an earlier version (accept-newest, no token)
        Y->core::Server::listen(pY);
        X->core::Server::listen(pX);
        std::thread io([&] { mioc.run(); });
        PrefixCommunicator comm(cfgY.m_pool.m_prefix);
        std::vector<std::shared_ptr<core::Socket>> keep;   // raw sockets outlive the IO thread
        const std::string tokenless = "/c2pool:0.1/";
        const std::string with_token = std::string("/c2pool:0.1/") + bip110::pool::DUPKEEP_TOKEN;

        // (m1a) tokenless X1 then tokenless X2, same nonce: Y takes X2.
        {
            const uint64_t nZ = 0x1111222233334444ULL;
            uint16_t lp1 = 0, lp2 = 0;
            auto z1 = raw_connect(mioc, comm, pY, nullptr, &lp1);
            keep.push_back(z1);
            on_io(mioc, [&] { if (!z1) return 0; z1->init(); raw_version(z1, pY, nZ, tokenless); return 0; });
            std::this_thread::sleep_for(std::chrono::milliseconds(600));
            auto z2 = raw_connect(mioc, comm, pY, nullptr, &lp2);
            keep.push_back(z2);
            on_io(mioc, [&] { if (!z2) return 0; z2->init(); raw_version(z2, pY, nZ, tokenless); return 0; });
            std::this_thread::sleep_for(std::chrono::milliseconds(600));
            const std::string yz = link_of(on_io(mioc, [&] { return Y->links(); }), nZ);
            std::printf("  [info] (m1a) tokenless duplicate: Y->Z via %s (first :%u, second :%u)\n",
                        yz.c_str(), lp1, lp2);
            expect_true("[m1a] tokenless peer: Y accepts the newest connection",
                        yz == NetService("127.0.0.1", lp2).to_string());
        }
        // (m1b) X3 WITH the token, then a tokenless X4 with the same nonce: X4 dropped.
        {
            const uint64_t nW = 0x5555666677778888ULL;
            uint16_t lp3 = 0, lp4 = 0;
            auto w1 = raw_connect(mioc, comm, pY, nullptr, &lp3);
            keep.push_back(w1);
            on_io(mioc, [&] { if (!w1) return 0; w1->init(); raw_version(w1, pY, nW, with_token); return 0; });
            std::this_thread::sleep_for(std::chrono::milliseconds(600));
            auto w2 = raw_connect(mioc, comm, pY, nullptr, &lp4);
            keep.push_back(w2);
            on_io(mioc, [&] { if (!w2) return 0; w2->init(); raw_version(w2, pY, nW, tokenless); return 0; });
            std::this_thread::sleep_for(std::chrono::milliseconds(600));
            const std::string yw = link_of(on_io(mioc, [&] { return Y->links(); }), nW);
            expect_true("[m1b] tokenless duplicate against a token link: dropped, the live link stays",
                        yw == NetService("127.0.0.1", lp3).to_string());
        }
        // (m1c) a tokenless live link, then a newcomer WITH the token (same nonce):
        //       the newcomer is dropped, the live link stays.
        {
            const uint64_t nV = 0x1234123412341234ULL;
            uint16_t lp5 = 0, lp6 = 0;
            auto v1 = raw_connect(mioc, comm, pY, nullptr, &lp5);
            keep.push_back(v1);
            on_io(mioc, [&] { if (!v1) return 0; v1->init(); raw_version(v1, pY, nV, tokenless); return 0; });
            std::this_thread::sleep_for(std::chrono::milliseconds(600));
            auto v2 = raw_connect(mioc, comm, pY, nullptr, &lp6);
            keep.push_back(v2);
            on_io(mioc, [&] { if (!v2) return 0; v2->init(); raw_version(v2, pY, nV, with_token); return 0; });
            std::this_thread::sleep_for(std::chrono::milliseconds(600));
            const std::string yv = link_of(on_io(mioc, [&] { return Y->links(); }), nV);
            expect_true("[m1c] token newcomer against a tokenless live link: dropped, the live link stays",
                        yv == NetService("127.0.0.1", lp5).to_string());
        }
        // (a2) version + its own addrme(1111) + a forwarded addrme(2222).
        {
            const uint64_t nR = 0x9999aaaabbbbccccULL;
            auto r = raw_connect(mioc, comm, pY);
            keep.push_back(r);
            on_io(mioc, [&] {
                if (!r) return 0;
                r->init();
                raw_version(r, pY, nR, with_token);
                r->write(bip110::pool::message_addrme::make_raw(1111));
                r->write(bip110::pool::message_addrme::make_raw(2222));
                return 0;
            });
            std::this_thread::sleep_for(std::chrono::milliseconds(600));
            const std::string la = on_io(mioc, [&] { return Y->listen_of(nR); });
            std::printf("  [info] (a2) listen address after addrme 1111 then 2222: %s\n", la.c_str());
            expect_true("[a2] the first addrme sets the listen address; a forwarded one does not",
                        la == NetService("127.0.0.1", 1111).to_string());
        }
        // (a2b) an addrme with port 0 is ignored: the next one still sets the listen address.
        {
            const uint64_t nU = 0xddddeeeeffff0000ULL;
            auto u = raw_connect(mioc, comm, pY);
            keep.push_back(u);
            on_io(mioc, [&] {
                if (!u) return 0;
                u->init();
                raw_version(u, pY, nU, with_token);
                u->write(bip110::pool::message_addrme::make_raw(0));
                u->write(bip110::pool::message_addrme::make_raw(1111));
                return 0;
            });
            std::this_thread::sleep_for(std::chrono::milliseconds(600));
            const std::string lu = on_io(mioc, [&] { return Y->listen_of(nU); });
            expect_true("[a2b] a port-0 addrme is ignored; the next addrme sets the listen address",
                        lu == NetService("127.0.0.1", 1111).to_string());
        }
        // (m2) Y dials X (Y outbound), then X dials Y: no gap, both on X's connection.
        {
            const uint64_t nY = Y->own_nonce(), nX = X->own_nonce();
            on_io(mioc, [&] { Y->dial(NetService("127.0.0.1", pX)); return 0; });
            std::this_thread::sleep_for(std::chrono::milliseconds(1000));
            const std::string y0 = link_of(on_io(mioc, [&] { return Y->links(); }), nX);
            expect_true("[m2] Y holds the outbound link to X", y0 == NetService("127.0.0.1", pX).to_string());
            on_io(mioc, [&] { X->dial(NetService("127.0.0.1", pY)); return 0; });
            int gaps = 0;
            for (int i = 0; i < 200; ++i) {   // 2 s, every 10 ms
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
                const bool y_has = on_io(mioc, [&] { return Y->links().count(nX) == 1; });
                const bool x_has = on_io(mioc, [&] { return X->links().count(nY) == 1; });
                if (!y_has || !x_has) ++gaps;
            }
            const std::string y1 = link_of(on_io(mioc, [&] { return Y->links(); }), nX);
            const std::string x1 = link_of(on_io(mioc, [&] { return X->links(); }), nY);
            std::printf("  [info] (m2) after old X dials new Y: Y->X via %s, X->Y via %s, samples without a link: %d\n",
                        y1.c_str(), x1.c_str(), gaps);
            expect_true("[m2] the link is never down across the swap", gaps == 0);
            expect_true("[m2] both end on X's connection",
                        x1 == NetService("127.0.0.1", pY).to_string() && !y1.empty() && y1 != y0);
        }
        on_io(mioc, [&] { Y->shutdown(); X->shutdown(); return 0; });
        mioc.stop();
        io.join();
    }

    // (s) SELF-DIAL: a node whose bootstrap holds its own listen address, dial
    //     loop every 1 s (production: 30 s). The first dial finds out it is us
    //     (the version carries our nonce: one self-connection, two ends); the
    //     address is never dialed again.
    {
        const uint16_t pS = self_free_port();
        const auto dirS = tmp / "node_s";
        std::filesystem::create_directories(dirS, ec);
        boost::asio::io_context sioc;
        auto work = boost::asio::make_work_guard(sioc);
        core::filesystem::set_data_dir(dirS);
        Config cfgS;
        cfgS.m_pool.m_bootstrap_addrs = {NetService("127.0.0.1", pS)};
        auto S = std::make_shared<SelfNode>(&sioc, &cfgS);
        S->set_lifetime(S);
        S->set_target_outbound_peers(1);
        S->set_seed_escalation_enabled(false);
        S->set_connect_interval(1);
        S->core::Server::listen(pS);
        std::thread io([&] { sioc.run(); });
        self_on_io(sioc, [&] { S->start_outbound_connections(); return 0; });
        std::this_thread::sleep_for(std::chrono::milliseconds(5500));   // ~5 dial cycles
        const uint64_t n = self_on_io(sioc, [&] { return S->self_connections(); });
        std::printf("  [info] (s) self-connection handshakes in ~5 dial cycles: %llu\n",
                    static_cast<unsigned long long>(n));
        expect_true("[s] the node found it dialed itself", n >= 1);
        expect_true("[s] its own address is dialed once, not every cycle (<= 2 handshake ends)", n <= 2);
        expect_true("[s] its own address is remembered as ours",
                    self_on_io(sioc, [&] { return S->is_self_addr(NetService("127.0.0.1", pS)); }));
        expect_true("[s] a self-connection bans no host",
                    !self_on_io(sioc, [&] { return S->any_ip_ban(); }));
        self_on_io(sioc, [&] { S->shutdown(); return 0; });
        sioc.stop();
        io.join();
    }

    // (s2) The same with the own address configured as a NAME (localhost:port):
    //      the configured name is remembered too, so it is not redialed.
    {
        const uint16_t pN = self_free_port();
        const auto dirN = tmp / "node_sn";
        std::filesystem::create_directories(dirN, ec);
        boost::asio::io_context nioc;
        auto work = boost::asio::make_work_guard(nioc);
        core::filesystem::set_data_dir(dirN);
        Config cfgN;
        cfgN.m_pool.m_bootstrap_addrs = {NetService("localhost", pN)};
        auto SN = std::make_shared<SelfNode>(&nioc, &cfgN);
        SN->set_lifetime(SN);
        SN->set_target_outbound_peers(1);
        SN->set_seed_escalation_enabled(false);
        SN->set_connect_interval(1);
        SN->core::Server::listen(pN);
        std::thread io([&] { nioc.run(); });
        self_on_io(nioc, [&] { SN->start_outbound_connections(); return 0; });
        std::this_thread::sleep_for(std::chrono::milliseconds(5500));
        const uint64_t n = self_on_io(nioc, [&] { return SN->self_connections(); });
        std::printf("  [info] (s2) self-connection handshakes via localhost in ~5 dial cycles: %llu\n",
                    static_cast<unsigned long long>(n));
        expect_true("[s2] the name-configured own address is dialed once (<= 2 handshake ends)", n >= 1 && n <= 2);
        expect_true("[s2] the configured name is remembered as ours",
                    self_on_io(nioc, [&] { return SN->is_self_addr(NetService("localhost", pN)); }));
        self_on_io(nioc, [&] { SN->shutdown(); return 0; });
        nioc.stop();
        io.join();
    }

    // (n1)/(n3) A bootstrap given as a NAME: A dials B as localhost:<pB> and
    //      wants 2 outbound links (the default beacon list wants 4), so its
    //      dial loop keeps running while linked. The link is held under the
    //      endpoint the name resolved to, so only the dial target shows the
    //      name is linked. Then the link drops: one redial.
    std::string n_endpoint_ip;   // the address localhost resolves to here (n2 reuses it)
    {
        const uint16_t pA = free_port(), pB = free_port();
        const auto dirA = tmp / "node_na", dirB = tmp / "node_nb";
        std::filesystem::create_directories(dirA, ec);
        std::filesystem::create_directories(dirB, ec);
        boost::asio::io_context nioc;
        auto work = boost::asio::make_work_guard(nioc);
        core::filesystem::set_data_dir(dirA);
        Config cfgA;
        const NetService name("localhost", pB);
        cfgA.m_pool.m_bootstrap_addrs = {name};
        auto A = std::make_shared<LinkNode>(&nioc, &cfgA);
        core::filesystem::set_data_dir(dirB);
        Config cfgB;
        auto B = std::make_shared<LinkNode>(&nioc, &cfgB);
        A->set_lifetime(A);
        A->set_target_outbound_peers(2);
        A->set_seed_escalation_enabled(false);
        A->set_connect_interval(1);
        B->set_lifetime(B);
        B->set_target_outbound_peers(0);              // B never dials
        B->set_seed_escalation_enabled(false);
        // IPv4 listeners: the name lands on 127.0.0.1 (a ::1 try is refused),
        // so B has one address here (a dual-stack B is also reached as ::1, a
        // second address A dials as another node and drops as a duplicate).
        A->core::Server::listen(pA, core::ListenFamily::V4);
        B->core::Server::listen(pB, core::ListenFamily::V4);
        std::thread io([&] { nioc.run(); });
        on_io(nioc, [&] { A->start_outbound_connections(); B->start_outbound_connections(); return 0; });

        auto linked = [&] { return on_io(nioc, [&] { return A->links().size() == 1 ? A->conns() : decltype(A->conns()){}; }); };
        std::map<NetService, const void*> first;
        for (int i = 0; i < 30 && first.empty(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            first = linked();
        }
        expect_true("[n1] A links to B through the name", first.size() == 1);
        if (first.size() == 1)
            n_endpoint_ip = first.begin()->first.address();
        std::this_thread::sleep_for(std::chrono::milliseconds(5200));   // 5 dial cycles
        const int d1 = on_io(nioc, [&] { return A->dials_to(name); });
        // The connection held at the endpoint the name resolved to (another
        // address of B, if A learns one, is dialed and dropped as a duplicate
        // under its own key: not this one).
        const void* held_after = first.empty() ? nullptr
            : on_io(nioc, [&] { return A->conn_at(first.begin()->first); });
        const auto nlinks1 = on_io(nioc, [&] { return A->links().size(); });
        std::printf("  [info] (n1) dials of %s over 5 cycles while linked: %d; held %s\n",
                    name.to_string().c_str(), d1, first.empty() ? "-" : first.begin()->first.to_string().c_str());
        expect_true("[n1] the name is dialed once while linked", d1 == 1);
        expect_true("[n1] the same live connection throughout (one link)",
                    !first.empty() && held_after == first.begin()->second && nlinks1 == 1);

        // (n3) The link drops (B closes it): A redials the name exactly once.
        on_io(nioc, [&] { B->drop_all(); return 0; });
        std::this_thread::sleep_for(std::chrono::milliseconds(5200));
        const int d3 = on_io(nioc, [&] { return A->dials_to(name); });
        const auto relinked = on_io(nioc, [&] { return A->links().size(); });
        std::printf("  [info] (n3) dials of the name after the drop: %d; links: %zu\n", d3 - d1, relinked);
        expect_true("[n3] after the link drops the name is redialed exactly once", d3 - d1 == 1);
        expect_true("[n3] and the link is back", relinked == 1);
        on_io(nioc, [&] { A->shutdown(); B->shutdown(); return 0; });
        nioc.stop();
        io.join();
    }

    // (n2) A name that leads to an endpoint already linked by its IP: A links
    //      to B by IP, then learns the name. The name's one dial lands on the
    //      held endpoint: the new connection is closed, the live one kept, and
    //      the name is remembered on it, so it is not dialed again.
    if (!n_endpoint_ip.empty())
    {
        const uint16_t pA = free_port(), pB = free_port();
        const auto dirA = tmp / "node_n2a", dirB = tmp / "node_n2b";
        std::filesystem::create_directories(dirA, ec);
        std::filesystem::create_directories(dirB, ec);
        boost::asio::io_context nioc;
        auto work = boost::asio::make_work_guard(nioc);
        core::filesystem::set_data_dir(dirA);
        Config cfgA;
        const NetService ip(n_endpoint_ip, pB), name("localhost", pB);
        cfgA.m_pool.m_bootstrap_addrs = {ip};
        auto A = std::make_shared<LinkNode>(&nioc, &cfgA);
        core::filesystem::set_data_dir(dirB);
        Config cfgB;
        auto B = std::make_shared<LinkNode>(&nioc, &cfgB);
        A->set_lifetime(A);
        A->set_target_outbound_peers(2);
        A->set_seed_escalation_enabled(false);
        A->set_connect_interval(1);
        B->set_lifetime(B);
        B->set_target_outbound_peers(0);
        B->set_seed_escalation_enabled(false);
        // IPv4 listeners: the name lands on 127.0.0.1 (a ::1 try is refused),
        // so B has one address here (a dual-stack B is also reached as ::1, a
        // second address A dials as another node and drops as a duplicate).
        A->core::Server::listen(pA, core::ListenFamily::V4);
        B->core::Server::listen(pB, core::ListenFamily::V4);
        std::thread io([&] { nioc.run(); });
        on_io(nioc, [&] { A->start_outbound_connections(); B->start_outbound_connections(); return 0; });
        std::map<NetService, const void*> first;
        for (int i = 0; i < 30 && first.empty(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            first = on_io(nioc, [&] { return A->links().size() == 1 ? A->conns() : decltype(A->conns()){}; });
        }
        expect_true("[n2] A links to B by IP", first.size() == 1);
        on_io(nioc, [&] { A->got_addr(name, 0, core::timestamp()); return 0; });
        std::this_thread::sleep_for(std::chrono::milliseconds(5200));   // 5 dial cycles
        const int dn = on_io(nioc, [&] { return A->dials_to(name); });
        const void* held_after = first.empty() ? nullptr
            : on_io(nioc, [&] { return A->conn_at(first.begin()->first); });
        const auto nlinks = on_io(nioc, [&] { return A->links().size(); });
        std::printf("  [info] (n2) dials of %s over 5 cycles while linked by IP: %d; links: %zu\n",
                    name.to_string().c_str(), dn, nlinks);
        expect_true("[n2] the name is dialed once", dn == 1);
        expect_true("[n2] the live connection by IP is kept (same object, one link)",
                    !first.empty() && held_after == first.begin()->second && nlinks == 1);
        on_io(nioc, [&] { A->shutdown(); B->shutdown(); return 0; });
        nioc.stop();
        io.join();
    }
    else
        expect_true("[n2] an endpoint for localhost from (n1)", false);

    if (g_fail == 0) std::printf("RESULT: PASS — peer-info feed reflects live "
                                 "sharechain peers; empty only when genuinely none.\n");
    else             std::printf("RESULT: FAIL — %d check(s) failed.\n", g_fail);
    return g_fail == 0 ? 0 : 1;
}
