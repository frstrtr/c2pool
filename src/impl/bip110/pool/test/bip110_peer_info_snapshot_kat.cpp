// SPDX-License-Identifier: AGPL-3.0-or-later
//
// bip110_peer_info_snapshot_kat — the 'c2pool Nodes' card / /peer_list feed KAT.
//
// LIVE BUG (two federation nodes): under M3 flag-ON the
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
//       replaces. (d') once linked, neither dials the other's listen address.
//   (s) a node whose bootstrap holds its own listen address: it dials itself
//       once and never again, and bans no host; (s2) the same with the address
//       configured as a name (localhost:port).
//   (n1) a bootstrap given as a NAME (localhost:port), linked: over 5 dial
//       cycles it is dialed once, the same live connection throughout; (n3)
//       when that link drops, the name is redialed once or twice, then not
//       again while linked. (n2) a name that leads to an endpoint already
//       linked by its IP: dialed once, the IP connection kept.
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

// ── (d)/(n) helpers: two REAL nodes on 127.0.0.1 ───────────────────────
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
    // Dials try_connect_peers made, per target (counted on the IO thread).
    std::map<std::string, int> dials;
    void on_dial_attempt(const NetService& a) override { ++dials[a.to_string()]; }
    int dials_to(const NetService& a) const
    {
        auto it = dials.find(a.to_string());
        return it == dials.end() ? 0 : it->second;
    }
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

// Per-peer remembered-tx cap KAT (bip110_remembered_txs_cap_kat.cpp) rides
// this target, which compiles node.cpp + protocol_actual.cpp.
int run_bip110_remembered_txs_cap_checks();
int run_bip110_raw_share_bytes_checks();     // bip110_raw_share_bytes_kat.cpp
int run_bip110_ingest_ownership_checks();    // bip110_ingest_ownership_kat.cpp
int run_bip110_share_late_end_checks();      // bip110_share_late_end_kat.cpp
// The #925 (b) listen-port guard KAT (bip110_listen_port_guard_kat.cpp) too.
int run_bip110_listen_port_guard_checks();
int run_bip110_one_link_per_peer_checks();   // bip110_one_link_per_peer_kat.cpp
int run_bip110_known_txs_cap_checks();       // bip110_known_txs_cap_kat.cpp
int run_bip110_download_stops_lock_checks(); // bip110_download_stops_lock_kat.cpp
int run_bip110_version_gate_checks();        // bip110_version_gate_kat.cpp
int run_bip110_best_share_lock_checks();     // bip110_best_share_lock_kat.cpp
int run_bip110_think_slot_checks();          // bip110_think_slot_kat.cpp
int run_bip110_send_shares_lock_checks();    // bip110_send_shares_lock_kat.cpp
int run_bip110_share_gate_checks();          // bip110_share_gate_kat.cpp
int run_bip110_stop_for_teardown_checks();   // bip110_stop_for_teardown_kat.cpp
int run_bip110_won_block_hold_checks();      // bip110_won_block_hold_kat.cpp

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
    // Removed on exit, after every node below (declared later, destroyed
    // first) has closed its store; every per-node dir lies under it.
    struct RemoveOnExit {
        std::filesystem::path dir;
        ~RemoveOnExit()
        {
            std::error_code e;
            std::filesystem::remove_all(dir, e);
        }
    } remove_tmp{tmp};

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
        on_io(lioc, [&] { A->shutdown(); B->shutdown(); return 0; });
        lioc.stop();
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

        // (n3) The link drops (B closes it): A redials the name. When A dials
        //      B's IP in the same cycle and that dial wins, the name's dial
        //      lands on a link with no handshake yet and is dialed once more
        //      (pool/peer_link_rule.hpp landed_on_live_link). Then no further
        //      dial of the name while linked.
        on_io(nioc, [&] { B->drop_all(); return 0; });
        std::this_thread::sleep_for(std::chrono::milliseconds(5200));
        const int d3 = on_io(nioc, [&] { return A->dials_to(name); });
        const auto relinked = on_io(nioc, [&] { return A->links().size(); });
        std::this_thread::sleep_for(std::chrono::milliseconds(3100));   // 3 more dial cycles
        const int d4 = on_io(nioc, [&] { return A->dials_to(name); });
        std::printf("  [info] (n3) dials of the name after the drop: %d, in the 3 cycles after: %d; links: %zu\n",
                    d3 - d1, d4 - d3, relinked);
        expect_true("[n3] after the link drops the name is redialed, once or twice", d3 - d1 >= 1 && d3 - d1 <= 2);
        expect_true("[n3] and the link is back", relinked == 1);
        expect_true("[n3] then the name is not dialed while linked", d4 == d3);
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

    g_fail += run_bip110_remembered_txs_cap_checks();
    g_fail += run_bip110_raw_share_bytes_checks();
    g_fail += run_bip110_ingest_ownership_checks();
    g_fail += run_bip110_share_late_end_checks();
    g_fail += run_bip110_listen_port_guard_checks();
    g_fail += run_bip110_one_link_per_peer_checks();
    g_fail += run_bip110_known_txs_cap_checks();
    g_fail += run_bip110_download_stops_lock_checks();
    g_fail += run_bip110_version_gate_checks();
    g_fail += run_bip110_best_share_lock_checks();
    g_fail += run_bip110_think_slot_checks();
    g_fail += run_bip110_send_shares_lock_checks();
    g_fail += run_bip110_share_gate_checks();
    g_fail += run_bip110_stop_for_teardown_checks();
    g_fail += run_bip110_won_block_hold_checks();

    if (g_fail == 0) std::printf("RESULT: PASS — peer-info feed reflects live "
                                 "sharechain peers; empty only when genuinely none.\n");
    else             std::printf("RESULT: FAIL — %d check(s) failed.\n", g_fail);
    return g_fail == 0 ? 0 : 1;
}
