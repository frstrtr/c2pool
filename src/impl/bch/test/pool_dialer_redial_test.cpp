// SPDX-License-Identifier: AGPL-3.0-or-later
//
// BCH sharechain dialer KAT: connect_failed() handling (ported from the DASH
// node) and persistent --sharechain-addnode pins (python --p2pool-node).
//
// Before the fix bch::NodeImpl had no connect_failed() override and its Node
// was a stack object, so core::Factory dropped the failure signal: a dial that
// failed left the address in m_pending_outbound for the life of the process and
// it was never dialed again (an addnode peer of a live node).
//
//   ConnectFailedClearsPending          FAILS before the fix
//   PinIsDialedAtOnceAndBacksOff        FAILS before the fix (no pins)
//   HandshakeResetsDelayAndDropRedials  FAILS before the fix
//   BannedPinIsStillDialed              FAILS before the fix
//   FailedDialLogIsRateLimited          FAILS before the fix
//   UnmanagedNodeNeverHearsTheFailure   passes both: why standup_pool_run now
//                                       owns the node through make_shared
//   SharedNodeRedialsAfterRefusedDial   FAILS before the fix: a real io_context,
//                                       a real refused TCP dial through
//                                       core::Factory, the pin redialed by its
//                                       timer (condition waits, no fixed sleep)
//   HostnamePinLandsOnAnotherAddress    FAILS before the fix: a localhost:PORT pin
//                                       that connects on ::1 (not the first IPv4
//                                       the resolver memo keeps), drops, and must
//                                       still be redialed
//   ConfiguredNodeBindsTheBlockHook     the program's node (NodeImpl(ctx, config))
//                                       binds the tracker's block-found hook and
//                                       teardown drops it
//   TeardownJoinsComputeAndDetaches     FAILS before the fix: a won-block call in
//                                       flight finishes before teardown returns,
//                                       none can follow it
//   StandupTearsDownBeforeTheDaemon     FAILS before the fix (source order)
//   PinRefusedStillReachesAGossipedPeer a pin that closes at accept and a peer
//                                       gossiped before a restart (two real
//                                       nodes on 127.0.0.1): one peer is reached
//   ExplicitPeersKeepTheAddrBook        FAILS before the fix: run_pool cleared
//                                       bch/addrs.json when pins were given
//   OfflinePlan                         --offline (bch/network_plan.hpp): no
//                                       coin discovery, seed, store dial or
//                                       listener; without it nothing changes
//   OfflineDialsOnlyThePins             a real io_context: with the offline
//                                       plan the pin is dialed and an address
//                                       in the book is not; without it, both
//   OfflineWiring                       main_bch / standup_pool_run follow the
//                                       plan (source order)
//
// HARNESS: plain int main()/CHECK; runs from the already-allowlisted
// bch_embedded_block_broadcast_test executable (run_pool_dialer_redial_checks()).

#include <impl/bch/config.hpp>
#include <impl/bch/network_plan.hpp>
#include <impl/bch/node.hpp>

#include <core/filesystem.hpp>
#include <core/netaddress.hpp>

#include <boost/asio.hpp>

#include <atomic>
#include <chrono>
#include <cmath>
#include <exception>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#ifndef BCH_POOL_ENTRYPOINT_SRC
#error "BCH_POOL_ENTRYPOINT_SRC must point at src/impl/bch/pool_entrypoint.hpp"
#endif
#ifndef BCH_MAIN_BCH_SRC
#error "BCH_MAIN_BCH_SRC must point at src/c2pool/main_bch.cpp"
#endif

namespace {

using clock_t_ = std::chrono::steady_clock;

int g_failures = 0;
int g_case_failures = 0;

#define CHECK(cond, what) do { if (!(cond)) { \
    std::cerr << "  FAIL: " #cond " @ line " << __LINE__ << ": " << what << "\n"; \
    ++g_case_failures; } } while (0)
#define REQUIRE(cond, what) do { if (!(cond)) { \
    std::cerr << "  FAIL: " #cond " @ line " << __LINE__ << ": " << what << "\n"; \
    ++g_case_failures; return; } } while (0)

class PrivateDataDir
{
public:
    PrivateDataDir()
    {
        m_prev = core::filesystem::data_dir_override();
        static int seq = 0;
        m_dir = std::filesystem::temp_directory_path()
              / ("c2pool-bch-dialer-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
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

// Rig-free node (no io_context): begin_outbound_dial only records the dial and
// marks it pending, so the dial decisions are observable without a network.
class Probe : public bch::Legacy
{
public:
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    std::vector<NetService> dials;
    bool pending(const NetService& a) const { return this->m_pending_outbound.contains(a); }
    void mark_pending(const NetService& a) { this->m_pending_outbound.insert(a); }
    void mark_outbound(const NetService& a) { this->m_outbound_addrs.insert(a); }
    bool outbound(const NetService& a) const { return this->m_outbound_addrs.contains(a); }
    void handshake(const NetService& a) { this->note_pin_handshake(a); }
    void ban_host(const std::string& ip)
    {
        this->m_ip_ban_list[ip] = clock_t_::now() + std::chrono::hours(1);
    }
    const auto& fail_log(const NetService& a) { return this->m_failed_dial_log[a]; }
    void log_fail(const NetService& a, clock_t_::time_point t) { this->log_failed_dial(a, t); }
    void post_compute(std::function<void()> fn) { boost::asio::post(this->m_think_pool, std::move(fn)); }
    void fire_broadcaster()
    {
        if (this->m_block_broadcaster)
            this->m_block_broadcaster({}, std::string());
    }

protected:
    void begin_outbound_dial(const NetService& addr) override
    {
        dials.push_back(addr);
        this->m_pending_outbound.insert(addr);
    }
};

const double E = 2.7182818284590451;

bool near(double a, double b, double tol = 0.2) { return std::fabs(a - b) <= tol; }

void ConnectFailedClearsPending()
{
    PrivateDataDir dir;
    Probe node;
    const NetService peer{std::string("192.0.2.7"), 9349};
    node.mark_pending(peer);
    node.mark_outbound(peer);
    node.connect_failed(peer);
    CHECK(!node.pending(peer), "a failed dial must not stay pending (it is dialed again once its backoff runs out)");
    CHECK(!node.outbound(peer), "no live connection, so it is no longer an outbound peer");
    CHECK(node.pin_seconds_until_redial(peer, clock_t_::now()) < 0, "not a pin");
}

void PinIsDialedAtOnceAndBacksOff()
{
    PrivateDataDir dir;
    Probe node;
    const NetService pin{std::string("192.0.2.8"), 9349};
    node.add_pinned_peer(pin);

    auto t0 = clock_t_::now();
    CHECK(node.maintain_pinned_peers(t0) == 1, "a pin is dialed at once");
    CHECK(node.maintain_pinned_peers(t0) == 0, "not again while the dial is pending");
    REQUIRE(node.dials.size() == 1 && node.dials[0] == pin, "dialed the pin");

    // ReconnectingClientFactory: 1 s initial delay, x e per retry, 3600 s cap.
    double delay = 1.0;
    for (int k = 1; k <= 12; ++k)
    {
        node.connect_failed(pin);
        delay = std::min(delay * E, 3600.0);
        const auto t = clock_t_::now();
        CHECK(!node.pending(pin), "failed dial cleared");
        CHECK(near(node.pin_seconds_until_redial(pin, t), delay),
              "retry " << k << ": redial in " << node.pin_seconds_until_redial(pin, t) << " s, want " << delay);
        const size_t before = node.dials.size();
        CHECK(node.maintain_pinned_peers(t + std::chrono::duration_cast<clock_t_::duration>(
                  std::chrono::duration<double>(delay - 0.5))) == 0, "retry " << k << ": not before the delay");
        CHECK(node.maintain_pinned_peers(t + std::chrono::duration_cast<clock_t_::duration>(
                  std::chrono::duration<double>(delay + 0.5))) == 1, "retry " << k << ": redialed after the delay");
        CHECK(node.dials.size() == before + 1, "one dial per retry");
    }
    CHECK(near(delay, 3600.0, 1e-9), "the delay is capped at 3600 s");
}

void HandshakeResetsDelayAndDropRedials()
{
    PrivateDataDir dir;
    Probe node;
    const NetService pin{std::string("192.0.2.9"), 9349};
    node.add_pinned_peer(pin);
    node.maintain_pinned_peers(clock_t_::now());
    for (int k = 0; k < 5; ++k)
    {
        node.connect_failed(pin);
        node.mark_pending(pin);
    }
    // Connected and handshaken: the delay goes back to 1 s (resetDelay).
    node.handshake(pin);
    // The connection drops: redial e seconds later, not e^6.
    node.close_connection(pin);
    CHECK(near(node.pin_seconds_until_redial(pin, clock_t_::now()), E),
          "after a drop of a handshaken pin, redial in e s; got "
          << node.pin_seconds_until_redial(pin, clock_t_::now()));
    // Same through error() (socket error / peer timeout).
    node.handshake(pin);
    node.error("test drop", pin);
    CHECK(near(node.pin_seconds_until_redial(pin, clock_t_::now()), E), "error() drop redials too");
}

void BannedPinIsStillDialed()
{
    PrivateDataDir dir;
    Probe node;
    const NetService pin{std::string("192.0.2.10"), 9349};
    node.ban_host("192.0.2.10");
    CHECK(node.is_banned(pin), "precondition: the host is banned");
    node.add_pinned_peer(pin);
    CHECK(node.maintain_pinned_peers(clock_t_::now()) == 1,
          "python's --p2pool-node connection never consults the bans");
}

void FailedDialLogIsRateLimited()
{
    PrivateDataDir dir;
    Probe node;
    const NetService peer{std::string("192.0.2.11"), 9349};
    node.mark_pending(peer);
    node.connect_failed(peer);                 // logged
    CHECK(node.fail_log(peer).logged && node.fail_log(peer).suppressed == 0, "first failure logged");
    node.mark_pending(peer);
    node.connect_failed(peer);                 // within 600 s: counted, not logged
    CHECK(node.fail_log(peer).suppressed == 1, "second failure suppressed");
    const auto later = clock_t_::now() + std::chrono::seconds(601);
    node.log_fail(peer, later);                // past the interval: logged with the count
    CHECK(node.fail_log(peer).suppressed == 0 && node.fail_log(peer).last == later,
          "logged again after the interval");
}

// A real node on a real io_context. NodeImpl is a virtual base of bch::Node,
// so the most-derived class constructs it.
class LiveNode : public bch::Node
{
public:
    LiveNode(boost::asio::io_context* ctx, bch::Config* cfg)
        : bch::NodeImpl(ctx, cfg), bch::Node(ctx, cfg) {}
    int dials = 0;
    std::vector<NetService> dialed;   // every address dialed, in order
    bool pending(const NetService& a) const { return this->m_pending_outbound.contains(a); }
    size_t peer_count() const { return this->m_peers.size(); }
    bool knows(const NetService& a) const { return this->m_addrs.check(a); }

protected:
    void begin_outbound_dial(const NetService& addr) override
    {
        ++dials;
        dialed.push_back(addr);
        bch::NodeImpl::begin_outbound_dial(addr);
    }
};

// A 127.0.0.1 listener that accepts every connection and closes it at once.
struct CloseAtAccept
{
    boost::asio::ip::tcp::acceptor acc;
    boost::asio::ip::tcp::socket sock;
    int accepted = 0;
    explicit CloseAtAccept(boost::asio::io_context& io)
        : acc(io, {boost::asio::ip::make_address("127.0.0.1"), 0}), sock(io) { arm(); }
    void arm()
    {
        acc.async_accept(sock, [this](const boost::system::error_code& ec) {
            if (ec) return;
            ++accepted;
            boost::system::error_code ignored;
            sock.close(ignored);
            arm();
        });
    }
    uint16_t port() const { return acc.local_endpoint().port(); }
};

uint16_t closed_loopback_port()
{
    boost::asio::io_context io;
    boost::asio::ip::tcp::acceptor a(io, {boost::asio::ip::make_address("127.0.0.1"), 0});
    const uint16_t port = a.local_endpoint().port();
    a.close();
    return port;
}

// Run the io_context in short slices until pred() holds or the deadline passes.
// Waits on the condition, not on a fixed time, so a slow host only takes longer.
bool run_until(boost::asio::io_context& ioc, const std::function<bool()>& pred,
               std::chrono::milliseconds deadline)
{
    const auto end = clock_t_::now() + deadline;
    while (clock_t_::now() < end)
    {
        if (pred())
            return true;
        if (ioc.stopped())
            ioc.restart();
        ioc.run_for(std::chrono::milliseconds(20));
    }
    return pred();
}

void UnmanagedNodeNeverHearsTheFailure()
{
    PrivateDataDir dir;
    bch::Config config("bch");
    boost::asio::io_context ioc;
    const NetService pin{std::string("127.0.0.1"), closed_loopback_port()};
    {
        LiveNode node(&ioc, &config);        // stack object: no shared_ptr handle
        node.add_pinned_peer(pin);
        node.maintain_pinned_peers(clock_t_::now());
        ioc.run_for(std::chrono::milliseconds(1500));
        CHECK(node.dials == 1, "dials " << node.dials);
        CHECK(node.pending(pin), "the Factory drops connect_failed for an unmanaged node, so the "
                                 "dial stays pending: this is the leak make_shared ownership closes");
    }
    ioc.restart();
    ioc.poll();
}

void SharedNodeRedialsAfterRefusedDial()
{
    PrivateDataDir dir;
    bch::Config config("bch");
    boost::asio::io_context ioc;
    const NetService pin{std::string("127.0.0.1"), closed_loopback_port()};
    // As standup_pool_run: make_shared, no set_lifetime (nothing pins the node).
    auto node = std::make_shared<LiveNode>(&ioc, &config);
    REQUIRE(!static_cast<core::INetwork&>(*node).weak_from_this().expired(), "shared_ptr-managed");
    node->set_target_outbound_peers(8);
    node->add_pinned_peer(pin);
    node->start_outbound_connections();      // pins at once, then the 1 s pin timer

    CHECK(run_until(ioc, [&] { return node->dials >= 1 && !node->pending(pin); },
                    std::chrono::seconds(15)),
          "the refused first dial must reach connect_failed, dials " << node->dials);
    const double first = node->pin_seconds_until_redial(pin, clock_t_::now());
    CHECK(first > 0.0 && first <= E + 0.2, "first retry delay e, " << first << " s left");

    CHECK(run_until(ioc, [&] { return node->dials >= 2 && !node->pending(pin); },
                    std::chrono::seconds(30)),
          "the pin timer must redial and that dial fail too, dials " << node->dials);
    const double second = node->pin_seconds_until_redial(pin, clock_t_::now());
    CHECK(second > E && second <= E * E + 0.2, "second retry delay e^2, " << second << " s left");
    node->stop_for_teardown();
    node.reset();
}

void HostnamePinLandsOnAnotherAddress()
{
    using boost::asio::ip::tcp;
    // Needs "localhost" -> both 127.0.0.1 and ::1, and a bindable ::1.
    {
        boost::asio::io_context io;
        tcp::resolver r(io);
        boost::system::error_code ec;
        auto res = r.resolve("localhost", "0", ec);
        bool v4 = false, v6 = false;
        for (const auto& e : res)
        {
            v4 = v4 || e.endpoint().address().is_v4();
            v6 = v6 || e.endpoint().address().is_v6();
        }
        if (ec || !v4 || !v6)
        {
            std::cout << "  note: skipped, localhost does not resolve to both IPv4 and IPv6 here\n";
            return;
        }
    }
    PrivateDataDir dir;
    bch::Config config("bch");
    boost::asio::io_context ioc;
    tcp::acceptor acc(ioc);
    {
        boost::system::error_code ec;
        acc.open(tcp::v6(), ec);
        if (!ec) acc.set_option(boost::asio::ip::v6_only(true), ec);
        if (!ec) acc.bind({boost::asio::ip::make_address("::1"), 0}, ec);
        if (!ec) acc.listen(8, ec);
        if (ec)
        {
            std::cout << "  note: skipped, cannot listen on [::1]: " << ec.message() << "\n";
            return;
        }
    }
    // Listening on ::1 only: whatever order the resolver gives, the dial lands
    // on ::1, never on the 127.0.0.1 core::lookup_resolved_host remembers.
    const NetService pin{std::string("localhost"), acc.local_endpoint().port()};
    auto node = std::make_shared<LiveNode>(&ioc, &config);
    node->add_pinned_peer(pin);

    std::shared_ptr<tcp::socket> server;
    acc.async_accept([&](const boost::system::error_code& ec, tcp::socket sock) {
        if (!ec) server = std::make_shared<tcp::socket>(std::move(sock));
    });
    REQUIRE(node->maintain_pinned_peers(clock_t_::now()) == 1, "pin dialed");
    REQUIRE(run_until(ioc, [&] { return server && node->pin_connected(pin); }, std::chrono::seconds(15)),
            "the pin must connect on [::1]");
    CHECK(!node->pending(pin), "the name-keyed pending mark is cleared by the dial target");

    server->close();                         // the peer drops us
    CHECK(run_until(ioc, [&] { return !node->pin_connected(pin); }, std::chrono::seconds(15)),
          "the drop must be seen");
    CHECK(node->pin_seconds_until_redial(pin, clock_t_::now()) > 0.0,
          "the drop of a connection made for the pin schedules its redial");
    CHECK(node->maintain_pinned_peers(clock_t_::now() + std::chrono::hours(2)) == 1,
          "and the pin is dialed again (not stuck as pending or as connected)");
    run_until(ioc, [&] { return !node->pending(pin); }, std::chrono::seconds(5));
    node->stop_for_teardown();
    node.reset();
    acc.close();
    ioc.restart();
    ioc.poll();
}

// The program's node (NodeImpl(ctx, config)) binds the tracker's block-found
// hook (wire_block_found_hook) and drops it at teardown. Without the hook a
// won block is neither relayed nor shown in Recent Blocks.
void ConfiguredNodeBindsTheBlockHook()
{
    PrivateDataDir dir;
    bch::Config config("bch");
    boost::asio::io_context ioc;
    {
        LiveNode node(&ioc, &config);
        CHECK(static_cast<bool>(node.tracker().m_on_block_found),
              "the configured node binds the tracker's block-found hook");
        node.stop_for_teardown();
        CHECK(!node.tracker().m_on_block_found, "teardown drops the hook");
    }
    ioc.restart();
    ioc.poll();
}

void TeardownJoinsComputeAndDetaches()
{
    PrivateDataDir dir;
    Probe node;
    std::atomic<int> calls{0}, after{0};
    std::atomic<bool> torn{false};
    node.set_block_broadcaster([&](const std::vector<unsigned char>&, const std::string&) {
        ++calls;
        if (torn) ++after;
    });
    // A think() inside a won block when SIGTERM stops the run-loop.
    std::promise<void> started, release;
    auto released = release.get_future().share();
    node.post_compute([&node, &started, released] {
        started.set_value();
        released.wait();
        node.fire_broadcaster();
    });
    started.get_future().wait();
    CHECK(static_cast<bool>(node.tracker().m_on_block_found), "the node binds the tracker's block-found hook");
    std::thread releaser([&release] {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        release.set_value();
    });
    node.stop_for_teardown();                // waits for the running task
    torn = true;
    releaser.join();
    CHECK(calls == 1, "the in-flight won-block call completes before teardown returns, calls " << calls);
    node.post_compute([&node] { node.fire_broadcaster(); });   // after teardown: never runs
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CHECK(after == 0, "no won-block call after teardown, got " << after);
    CHECK(!node.has_block_broadcaster(), "the won-block sink is cleared");
    CHECK(!node.tracker().m_on_block_found, "the tracker's block-found hook is cleared");
    CHECK(node.torn_down(), "torn down");
    node.stop_for_teardown();                // idempotent
}

std::string slurp(const char* path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

void StandupTearsDownBeforeTheDaemon()
{
    const std::string ep = slurp(BCH_POOL_ENTRYPOINT_SRC);
    REQUIRE(!ep.empty(), "read " << BCH_POOL_ENTRYPOINT_SRC);
    const auto daemon_decl = ep.find("coin::EmbeddedDaemon<Config> daemon(");
    const auto node_decl = ep.find("std::make_shared<Node>(&ioc, &config)");
    const auto guard = ep.find("node_teardown{node}");
    const auto run = ep.find("ioc.run();");
    const auto stop = ep.find("node.stop_for_teardown();");
    REQUIRE(daemon_decl != std::string::npos && node_decl != std::string::npos, "declarations found");
    CHECK(daemon_decl < node_decl, "the daemon is declared before the node, so it outlives it");
    CHECK(guard != std::string::npos && guard > node_decl, "a teardown guard follows the node (exception path)");
    CHECK(run != std::string::npos && stop != std::string::npos && stop > run,
          "stop_for_teardown() runs right after ioc.run() returns");
    CHECK(ep.find("node_holder->set_lifetime") == std::string::npos,
          "set_lifetime would pin the node past the daemon (destroyed in ~io_context)");

    const std::string mb = slurp(BCH_MAIN_BCH_SRC);
    const auto run_pool = mb.find("int run_pool(");
    REQUIRE(run_pool != std::string::npos, "run_pool found");
    const auto cfg = mb.find("bch::Config config(\"bch\");", run_pool);
    const auto io = mb.find("boost::asio::io_context ioc;", run_pool);
    CHECK(cfg != std::string::npos && io != std::string::npos && cfg < io,
          "run_pool declares config before ioc, so config outlives the io_context");
}

// With --sharechain-addnode the addr book is kept: a pin that closes at
// accept, plus a peer gossiped before the restart, still reaches one peer.
void PinRefusedStillReachesAGossipedPeer()
{
    boost::asio::io_context ioc;
    PrivateDataDir dir_b;
    bch::Config config_b("bch");
    auto peer_b = std::make_shared<LiveNode>(&ioc, &config_b);
    REQUIRE(peer_b->core::Server::listen_on("127.0.0.1", 0), "peer B listens on 127.0.0.1");
    const NetService addr_b{std::string("127.0.0.1"), peer_b->core::Server::listen_port()};
    CloseAtAccept pin_listener(ioc);
    const NetService pin{std::string("127.0.0.1"), pin_listener.port()};
    {
        PrivateDataDir dir_a;
        {   // First run: peer B is learned by gossip (saved to bch/addrs.json).
            bch::Config config_a1("bch");
            auto first = std::make_shared<LiveNode>(&ioc, &config_a1);
            first->got_addr(addr_b, 0, core::timestamp());
            CHECK(first->knows(addr_b), "gossiped address recorded");
            first->stop_for_teardown();
        }
        ioc.restart();
        ioc.poll();   // the first run's node is gone before the restart opens its store
        // Restart with the pin, as run_pool seeds it.
        bch::Config config_a("bch");
        bch::seed_sharechain_bootstrap(*config_a.pool(), {{"127.0.0.1", pin_listener.port()}}, false);
        auto node = std::make_shared<LiveNode>(&ioc, &config_a);
        CHECK(node->knows(addr_b), "the addr book survives the restart");
        CHECK(node->knows(pin), "the pin is in the addr book");
        // As standup_pool_run, the node listens before it dials (its addrme
        // carries the bound port).
        REQUIRE(node->core::Server::listen_on("127.0.0.1", 0), "the node listens on 127.0.0.1");
        node->add_pinned_peer(pin);
        node->set_target_outbound_peers(8);
        node->start_outbound_connections();
        CHECK(run_until(ioc, [&] { return node->peer_count() >= 1 && pin_listener.accepted >= 1; },
                        std::chrono::seconds(20)),
              "peers " << node->peer_count() << ", pin accepts " << pin_listener.accepted);
        node->stop_for_teardown();
        node.reset();
        ioc.restart();
        ioc.poll();
    }
    peer_b->stop_for_teardown();
    peer_b.reset();
    ioc.restart();
    ioc.poll();
}

// run_pool does not clear bch/addrs.json when pins are given.
void ExplicitPeersKeepTheAddrBook()
{
    const std::string mb = slurp(BCH_MAIN_BCH_SRC);
    const auto run_pool = mb.find("int run_pool(");
    REQUIRE(run_pool != std::string::npos, "run_pool found");
    CHECK(mb.find("\"addrs.json\"", run_pool) == std::string::npos,
          "run_pool names no addrs.json path (nothing clears the addr book)");
    CHECK(mb.find("bch::seed_sharechain_bootstrap(", run_pool) != std::string::npos,
          "run_pool still seeds the bootstrap addresses");
}

// --offline: the plan (bch/network_plan.hpp).
void OfflinePlan()
{
    for (bool discover : {false, true}) {
        const auto on = bch::plan_network(bch::NetworkPlanInputs{discover, false});
        CHECK(on.coin_discover == discover && on.sharechain_default_seeds && on.sharechain_store_dials
                  && on.sharechain_listener && !on.discover_ignored,
              "without --offline nothing changes (discover=" << discover << ")");
        const auto off = bch::plan_network(bch::NetworkPlanInputs{discover, true});
        CHECK(!off.coin_discover && !off.sharechain_default_seeds && !off.sharechain_store_dials
                  && !off.sharechain_listener,
              "--offline: no coin discovery, default seed, store dial or listener");
        CHECK(off.discover_ignored == discover, "--coin-p2p-discover is reported as ignored");
    }
    // The default seed list is not used offline (run_pool passes isolated).
    using bch::build_sharechain_bootstrap;
    using bch::select_sharechain_bootstrap_mode;
    CHECK(build_sharechain_bootstrap(select_sharechain_bootstrap_mode(false, /*isolated=*/true), {}).empty(),
          "offline, no pin: no bootstrap address");
    CHECK(build_sharechain_bootstrap(select_sharechain_bootstrap_mode(true, true), {{"127.0.0.1", 19349}}).size() == 1,
          "offline: the pin only");
    CHECK(!build_sharechain_bootstrap(select_sharechain_bootstrap_mode(false, false), {}).empty(),
          "control: the default seeds without --offline");
}

// Run the node as standup_pool_run does with the plan of `offline`: one pin,
// one address already in the book. Returns the node after its first dials.
std::shared_ptr<LiveNode> stand_up(boost::asio::io_context& ioc, bch::Config& config, bool offline,
                                   const NetService& pin, const NetService& stored)
{
    const auto plan = bch::plan_network(bch::NetworkPlanInputs{false, offline});
    bch::seed_sharechain_bootstrap(*config.pool(), {{"127.0.0.1", pin.port()}},
                                   /*isolated=*/!plan.sharechain_default_seeds);
    auto node = std::make_shared<LiveNode>(&ioc, &config);
    node->got_addr(stored, 0, core::timestamp());   // saved or gossiped
    node->add_pinned_peer(pin);
    node->set_target_outbound_peers(8);
    if (!plan.sharechain_store_dials)
        node->set_target_outbound_peers(0);
    if (plan.sharechain_listener)
        node->core::Server::listen_on("127.0.0.1", 0);
    node->start_outbound_connections();
    run_until(ioc, [&] { return node->dials >= 1 && !node->pending(pin); }, std::chrono::seconds(15));
    return node;
}

void OfflineDialsOnlyThePins()
{
    const NetService pin{std::string("127.0.0.1"), closed_loopback_port()};
    uint16_t sport = closed_loopback_port();
    while (sport == pin.port()) sport = closed_loopback_port();
    const NetService stored{std::string("127.0.0.1"), sport};
    for (bool offline : {true, false}) {
        PrivateDataDir dir;
        bch::Config config("bch");
        boost::asio::io_context ioc;
        auto node = stand_up(ioc, config, offline, pin, stored);
        CHECK(node->knows(stored), "the address is in the book");
        size_t to_pin = 0, to_stored = 0;
        for (const auto& a : node->dialed) {
            to_pin += a == pin;
            to_stored += a == stored;
        }
        CHECK(to_pin >= 1, "the pin is dialed (offline=" << offline << ")");
        if (offline) {
            CHECK(to_stored == 0, "--offline: no dial to an address in the book, " << to_stored);
            CHECK(node->dialed.size() == to_pin, "--offline: the pin only, " << node->dialed.size() << " dial(s)");
            CHECK(!node->core::Server::listen_port_or_none(), "--offline: no listener");
        } else {
            CHECK(to_stored == 1, "without --offline the book is dialed, " << to_stored);
            CHECK(node->core::Server::listen_port_or_none().has_value(), "without --offline the node listens");
        }
        node->stop_for_teardown();
        node.reset();
        ioc.restart();
        ioc.poll();
    }
}

// main_bch and standup_pool_run follow the plan.
void OfflineWiring()
{
    const std::string mb = slurp(BCH_MAIN_BCH_SRC);
    REQUIRE(!mb.empty(), "read " << BCH_MAIN_BCH_SRC);
    CHECK(mb.find("else if (std::strcmp(argv[i], \"--offline\") == 0 || std::strcmp(argv[i], \"--no-discovery\") == 0) offline = true;")
              != std::string::npos, "both spellings parsed");
    const auto plan = mb.find("const bch::NetworkPlan net_plan = bch::plan_network(bch::NetworkPlanInputs{coin_p2p_discover, offline});\n"
                              "    if (net_plan.discover_ignored)");
    const auto planned = mb.find("coin_p2p_discover = net_plan.coin_discover;", plan);
    const auto gate = mb.find("if (want_pool && host.empty() && !coin_p2p_discover) {", plan);
    CHECK(plan != std::string::npos && planned != std::string::npos && gate != std::string::npos && planned < gate,
          "the coin-peer gate sees the planned discovery");
    const auto overlay = mb.find("if (rc.file_set(\"coin_p2p.offline\") && rc.get_string(\"coin_p2p.offline\").value_or(\"\") == \"true\") offline = true;");
    CHECK(overlay != std::string::npos && overlay < plan, "the settings-file key coin_p2p.offline is applied");
    const auto run_pool = mb.find("int run_pool(");
    REQUIRE(run_pool != std::string::npos, "run_pool found");
    CHECK(mb.find("/*isolated=*/regtest || !net_plan.sharechain_default_seeds);", run_pool) != std::string::npos,
          "run_pool: no default seed offline");
    CHECK(mb.find("[pool] offline: coin P2P discovery off, no coin inbound listener", run_pool) != std::string::npos,
          "the offline line");
    CHECK(mb.find("bch::standup_pool_run(ioc, config, anchor_height, /*offline=*/offline,", run_pool) != std::string::npos,
          "run_pool hands --offline to standup_pool_run");

    const std::string ep = slurp(BCH_POOL_ENTRYPOINT_SRC);
    REQUIRE(!ep.empty(), "read " << BCH_POOL_ENTRYPOINT_SRC);
    CHECK(ep.find("uint32_t anchor_height,") < ep.find("bool offline,") && ep.find("bool offline =") == std::string::npos,
          "standup_pool_run takes offline with no default");
    const auto ep_plan = ep.find("const NetworkPlan net_plan = plan_network(NetworkPlanInputs{coin_p2p_discover, offline});");
    const auto zero = ep.find("if (!net_plan.sharechain_store_dials)\n        node.set_target_outbound_peers(0);", ep_plan);
    const auto guard = ep.find("if (net_plan.sharechain_listener)\n        node.core::Server::listen(PoolConfig::P2P_PORT);", ep_plan);
    const auto start = ep.find("node.start_outbound_connections();");
    CHECK(ep_plan != std::string::npos && zero != std::string::npos && guard != std::string::npos,
          "standup_pool_run: store dials and the listener follow the plan");
    CHECK(zero < start && guard < start, "both before the first dial");
    const auto zero_call = ep.find("node.set_target_outbound_peers(0);", zero);
    CHECK(ep.find("node.set_target_outbound_peers(", zero_call + 1) == std::string::npos,
          "no target set after the offline zero");
    const auto bind = ep.find("node.core::Server::listen(PoolConfig::P2P_PORT);");
    CHECK(bind == ep.find("node.core::Server::listen(", guard)
              && ep.find("node.core::Server::listen(", bind + 1) == std::string::npos,
          "the one sharechain bind is the guarded one");
    CHECK(ep.find("mi->set_p2p_port(node.core::Server::listen_port_or_none().value_or(0));") != std::string::npos,
          "/node_info reports the bound sharechain port, 0 with none");
    CHECK(ep.find("if (!is_regtest && !offline)\n            mi->auto_detect_external_info();") != std::string::npos,
          "no public-IP probe under --offline (or --regtest)");
}

void run_case(const char* name, void (*fn)())
{
    g_case_failures = 0;
    try {
        fn();
    } catch (const std::exception& e) {
        std::cerr << "  FAIL: threw: " << e.what() << "\n";
        ++g_case_failures;
    }
    std::cout << "[" << (g_case_failures == 0 ? "PASS" : "FAIL") << "] BchPoolDialer."
              << name << "\n";
    g_failures += g_case_failures;
}

} // namespace

int run_pool_dialer_redial_checks()
{
    g_failures = 0;
    run_case("ConnectFailedClearsPending", ConnectFailedClearsPending);
    run_case("PinIsDialedAtOnceAndBacksOff", PinIsDialedAtOnceAndBacksOff);
    run_case("HandshakeResetsDelayAndDropRedials", HandshakeResetsDelayAndDropRedials);
    run_case("BannedPinIsStillDialed", BannedPinIsStillDialed);
    run_case("FailedDialLogIsRateLimited", FailedDialLogIsRateLimited);
    run_case("UnmanagedNodeNeverHearsTheFailure", UnmanagedNodeNeverHearsTheFailure);
    run_case("SharedNodeRedialsAfterRefusedDial", SharedNodeRedialsAfterRefusedDial);
    run_case("HostnamePinLandsOnAnotherAddress", HostnamePinLandsOnAnotherAddress);
    run_case("ConfiguredNodeBindsTheBlockHook", ConfiguredNodeBindsTheBlockHook);
    run_case("TeardownJoinsComputeAndDetaches", TeardownJoinsComputeAndDetaches);
    run_case("StandupTearsDownBeforeTheDaemon", StandupTearsDownBeforeTheDaemon);
    run_case("PinRefusedStillReachesAGossipedPeer", PinRefusedStillReachesAGossipedPeer);
    run_case("ExplicitPeersKeepTheAddrBook", ExplicitPeersKeepTheAddrBook);
    run_case("OfflinePlan", OfflinePlan);
    run_case("OfflineDialsOnlyThePins", OfflineDialsOnlyThePins);
    run_case("OfflineWiring", OfflineWiring);
    return g_failures;
}
