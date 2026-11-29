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
//       an old link quiet past PING_DELAY + 15 s is replaced by the new one (e2).
//   (f) a live link dialed by the higher nonce and a duplicate of the lower
//       node's nonce from another IP: dropped, the live link stays.
//   (g) a half-open old link (far side silent, no FIN): the peer's redials are
//       dropped while it is fresh, the next one is accepted once it is quiet
//       past PING_DELAY + 15 s; one link afterwards, no later swap.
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
    // Make the connection carrying `nonce` look quiet for `s`.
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

std::string link_of(const std::map<uint64_t, std::string>& m, uint64_t nonce)
{
    auto it = m.find(nonce);
    return it == m.end() ? std::string{} : it->second;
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
        for (int i = 0; i < 24; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            const auto la = on_io(lioc, [&] { return A->links(); });
            const auto lb = on_io(lioc, [&] { return B->links(); });
            const std::string a_now = link_of(la, nB), b_now = link_of(lb, nA);
            if (first < 0 && !a_now.empty() && !b_now.empty()) first = i;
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

        // (e2) QUIET old link (past PING_DELAY + 15 s on both sides) + the same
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
        }

        on_io(fioc, [&] { C->shutdown(); D->shutdown(); return 0; });
        fioc.stop();
        io.join();
    }

    // (g) HALF-OPEN old link: Q holds a link for P's nonce whose far side went
    //     silent without a FIN (a raw connection that sends P's version once,
    //     then nothing). The real P's dial loop (1 s) redials Q: dropped while
    //     that link heard something within PING_DELAY + 15 s; once it is quiet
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

            // The old link goes quiet past PING_DELAY + 15 s: the next redial is accepted.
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

    if (g_fail == 0) std::printf("RESULT: PASS — peer-info feed reflects live "
                                 "sharechain peers; empty only when genuinely none.\n");
    else             std::printf("RESULT: FAIL — %d check(s) failed.\n", g_fail);
    return g_fail == 0 ? 0 : 1;
}
