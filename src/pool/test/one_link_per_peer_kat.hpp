#pragma once

// One link per peer node: node-level KATs shared by every coin
// (rule: src/pool/peer_link_rule.hpp). Each check drives the coin's REAL
// NodeImpl::connected / handle_version / addrme handler / error / timeout /
// close_connection on real accepted TCP sockets (127.0.0.2), with a real Node
// built from the coin's Config, as listen_port_guard_test.cpp does.
//
// Framework-neutral: run<Traits>() returns the failed checks, so a gtest
// target and a main()-based KAT target both wrap it. Traits:
//
//   using Node    = <coin Node>;              // the bridge class
//   using Impl    = <coin NodeImpl>;
//   using Proto   = <class with the addrme handler>;   // Legacy, or Actual
//   using Config  = <coin Config>;
//   using Version = <coin message_version>;
//   using Addrme  = <coin message_addrme>;
//   static uint32_t version();                // advertised protocol version
//   static uint16_t p2p_port();
//   static std::unique_ptr<Config> make_config();
//   static const char* name();

#include <pool/peer_link_rule.hpp>

#include <core/filesystem.hpp>
#include <core/netaddress.hpp>
#include <core/socket.hpp>

#include <boost/asio.hpp>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

namespace pool::link::kat
{

using boost::asio::ip::tcp;

constexpr uint64_t kLow     = 0x1111'1111'1111'1111ull;
constexpr uint64_t kHigh    = 0x9999'9999'9999'9999ull;
constexpr uint64_t kPython  = 0;
constexpr uint64_t kLegacy  = 1;
constexpr uint64_t kRule    = 3;
constexpr uint16_t kAdvertisedPort = 5024;

inline const std::vector<std::byte>& test_prefix()
{
    static const std::vector<std::byte> prefix{
        std::byte{0xfc}, std::byte{0xc1}, std::byte{0xb7}, std::byte{0xdc}};
    return prefix;
}

struct StubCommunicator : public core::ICommunicator
{
    void error(const message_error_type&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void error(const boost::system::error_code&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    const std::vector<std::byte>& get_prefix() const override { return test_prefix(); }
};

// Real TCP pair on 127.0.0.2 (or `host`). `ours` goes into the node's
// core::Socket, so the link's address is the real remote endpoint.
struct SocketPair
{
    boost::asio::io_context ioc;
    std::unique_ptr<tcp::acceptor> acceptor;
    std::unique_ptr<tcp::socket> theirs;
    std::unique_ptr<tcp::socket> ours;

    explicit SocketPair(const std::string& host = "127.0.0.2")
    {
        acceptor = std::make_unique<tcp::acceptor>(
            ioc, tcp::endpoint(boost::asio::ip::make_address(host), 0));
        acceptor->listen();
        ours = std::make_unique<tcp::socket>(ioc);
        ours->connect(acceptor->local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor->accept());
    }

    // A new connection to the same acceptor: the node sees the same address.
    void reconnect()
    {
        ours = std::make_unique<tcp::socket>(ioc);
        ours->connect(acceptor->local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor->accept());
    }

    // True once the node closed its end of the last connection.
    bool closed_by_node()
    {
        for (int i = 0; i < 50; ++i) {
            ioc.poll();
            ioc.restart();
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        theirs->non_blocking(true);
        for (;;) {
            std::byte chunk[65536];
            boost::system::error_code ec;
            theirs->read_some(boost::asio::buffer(chunk), ec);
            if (ec == boost::asio::error::eof || ec == boost::asio::error::connection_reset)
                return true;
            if (ec)
                return false;   // would_block: still open
        }
    }

    // Everything the node has written to this link.
    std::vector<std::byte> drain()
    {
        for (int i = 0; i < 50; ++i) {
            ioc.poll();
            ioc.restart();
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        std::vector<std::byte> buf;
        theirs->non_blocking(true);
        for (;;) {
            std::byte chunk[65536];
            boost::system::error_code ec;
            const size_t n = theirs->read_some(boost::asio::buffer(chunk), ec);
            if (ec || n == 0)
                break;
            buf.insert(buf.end(), chunk, chunk + n);
        }
        return buf;
    }
};

// The services field of the first `version` frame in `buf`, if any.
inline std::optional<uint64_t> sent_version_services(const std::vector<std::byte>& buf)
{
    const size_t P = test_prefix().size();
    size_t off = 0;
    while (off + P + 12 + 4 + 4 <= buf.size()) {
        if (std::memcmp(buf.data() + off, test_prefix().data(), P) != 0)
            return std::nullopt;
        const char* cmd = reinterpret_cast<const char*>(buf.data() + off + P);
        uint32_t len = 0;
        std::memcpy(&len, buf.data() + off + P + 12, 4);
        const size_t body = off + P + 12 + 4 + 4;
        if (body + len > buf.size())
            return std::nullopt;
        if (std::string(cmd, strnlen(cmd, 12)) == "version" && len >= 12) {
            uint64_t services = 0;
            std::memcpy(&services, buf.data() + body + 4, 8);   // after uint32 version
            return services;
        }
        off = body + len;
    }
    return std::nullopt;
}

template <typename T>
class Probe : public T::Node
{
public:
    using Impl = typename T::Impl;
    using peer_ptr = typename Impl::peer_ptr;

    Probe(boost::asio::io_context* ctx, typename Impl::config_t* cfg)
        : Impl(ctx, cfg), T::Node(ctx, cfg) {}

    void set_nonce(uint64_t n) { this->m_nonce = n; }
    void expect_dial(const NetService& a) { this->m_pending_outbound.insert(a); }
    // As load_whitelist_from_disk / admin_whitelist_add file an entry.
    void whitelist(const NetService& a)
    {
        this->m_whitelist_ips.insert(a.address());
        this->m_whitelist_hosts.insert(a);
    }
    uint16_t bound_port() const { return this->core::Server::listen_port(); }
    void dial(const NetService& a)
    {
        expect_dial(a);
        this->core::Client::connect(a);
    }
    // The node `nonce` at `ip` has dropped its end of the link it lost. Nothing
    // changes for a node that lost none.
    void end_dropped(uint64_t nonce, const std::string& ip = "127.0.0.2")
    {
        if (this->m_link_records.dial_instead(nonce, ip))
            this->m_link_records.inbound_ended(nonce, ip, 0, [](uint64_t) { return false; });
    }
    bool is_pending(const NetService& a) const { return this->m_pending_outbound.contains(a); }
    bool is_outbound(const NetService& a) const { return this->m_outbound_addrs.contains(a); }

    peer_ptr peer_at(const NetService& a) const
    {
        auto it = this->m_connections.find(a);
        return it == this->m_connections.end() ? nullptr : it->second;
    }

    std::optional<NetService> link_of(uint64_t nonce) const
    {
        auto it = this->m_peers.find(nonce);
        if (it == this->m_peers.end() || !it->second)
            return std::nullopt;
        return it->second->addr();
    }

    bool dial_held(const NetService& a) const
    {
        return ::pool::link::dial_held(this->m_link_records, this->m_peers, a, std::time(nullptr));
    }

    // The two halves of dial_held: a record against a live (or held) nonce,
    // and an early-end backoff.
    bool recorded(const NetService& a) const
    {
        return this->m_link_records.held(a, std::time(nullptr),
                                         [&](uint64_t n) { return this->m_peers.contains(n); });
    }
    bool backed_off(const NetService& a) const
    {
        return this->m_link_records.backed_off(a, std::time(nullptr));
    }
    bool backed_off_at(const NetService& a, time_t t) const
    {
        return this->m_link_records.backed_off(a, t);
    }

    // Seconds left on `a`'s own ban entry (0 when none).
    double ban_left(const NetService& a) const
    {
        auto it = this->m_ban_list.find(a);
        if (it == this->m_ban_list.end())
            return 0.0;
        return std::chrono::duration<double>(it->second - std::chrono::steady_clock::now()).count();
    }

    void addrme(peer_ptr p, uint16_t port)
    {
        auto raw = T::Addrme::make_raw(port);
        static_cast<typename T::Proto&>(*this).handle(T::Addrme::make(raw->m_data), p);
    }
};

// A node on a running io_context that listens on 127.0.0.1, with its own data dir.
template <typename T>
class LiveNode
{
public:
    LiveNode(boost::asio::io_context& ioc, uint64_t nonce)
    {
        m_prev = core::filesystem::data_dir_override();
        static int seq = 0;
        m_dir = std::filesystem::temp_directory_path()
              / (std::string("c2pool-livelink-") + T::name() + "-" + std::to_string(::getpid())
                 + "-" + std::to_string(seq++));
        std::filesystem::remove_all(m_dir);
        std::filesystem::create_directories(m_dir);
        core::filesystem::set_data_dir(m_dir);
        m_config = T::make_config();
        m_config->pool()->m_prefix = test_prefix();
        m_node = std::make_unique<Probe<T>>(&ioc, m_config.get());
        m_node->set_nonce(nonce);
        if (!m_node->listen_on("127.0.0.1", 0))
            throw std::runtime_error("the live node could not listen on 127.0.0.1");
    }
    ~LiveNode()
    {
        m_node.reset();
        core::filesystem::set_data_dir(m_prev);
        std::error_code ec;
        std::filesystem::remove_all(m_dir, ec);
    }
    LiveNode(const LiveNode&) = delete;
    LiveNode& operator=(const LiveNode&) = delete;

    Probe<T>* operator->() const { return m_node.get(); }
    NetService at() const { return NetService{std::string("127.0.0.1"), m_node->bound_port()}; }

private:
    std::filesystem::path m_prev;
    std::filesystem::path m_dir;
    std::unique_ptr<typename T::Config> m_config;
    std::unique_ptr<Probe<T>> m_node;
};

// Runs `ioc` in slices until `done()` holds or 10 s pass.
template <typename Done>
bool pump(boost::asio::io_context& ioc, Done&& done)
{
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!done() && std::chrono::steady_clock::now() < end) {
        ioc.restart();
        ioc.run_for(std::chrono::milliseconds(20));
    }
    return done();
}

template <typename T>
class Rig
{
public:
    using peer_ptr = typename Probe<T>::peer_ptr;

    // `pin_first`: the first link's address is a bootstrap address in the
    // node's config (open(..., /*again=*/true) dials it).
    explicit Rig(bool pin_first = false)
    {
        m_prev = core::filesystem::data_dir_override();
        static int seq = 0;
        m_dir = std::filesystem::temp_directory_path()
              / (std::string("c2pool-onelink-") + T::name() + "-" + std::to_string(::getpid())
                 + "-" + std::to_string(seq++));
        std::filesystem::remove_all(m_dir);
        std::filesystem::create_directories(m_dir);
        core::filesystem::set_data_dir(m_dir);
        m_config = T::make_config();
        if (pin_first) {
            m_pairs.push_back(std::make_unique<SocketPair>());
            const auto ep = m_pairs.back()->acceptor->local_endpoint();
            m_config->pool()->m_bootstrap_addrs = {NetService{ep.address().to_string(), ep.port()}};
        }
        m_node = std::make_unique<Probe<T>>(&m_ioc, m_config.get());
        // A running node listens: the handshake's addrme reads our listen port,
        // through core::Server::listen_port() on bch, btc and bip110, which
        // throws on a node without a listener. Nothing is accepted here: the
        // node's io_context is not run.
        if (!m_node->listen_on("127.0.0.1", 0))
            throw std::runtime_error("the rig node could not listen on 127.0.0.1");
    }

    ~Rig()
    {
        m_node.reset();
        m_config.reset();
        core::filesystem::set_data_dir(m_prev);
        std::error_code ec;
        std::filesystem::remove_all(m_dir, ec);
    }

    Probe<T>& node() { return *m_node; }

    // New links come from `host` (127.0.0.2 by default).
    void set_host(const std::string& host) { m_host = host; }

    // A new link through the real connected(); `outbound` makes it our dial.
    // `again` reuses the last pair's acceptor, so the link has the same address.
    // `name`: our dial was made for this HOST:PORT name (the factory's dial
    // target), and is pending under it. `ip_dial_too`: a dial to the endpoint
    // itself is in flight as well.
    peer_ptr open(bool outbound, bool again = false, std::optional<NetService> name = std::nullopt,
                  bool ip_dial_too = false)
    {
        if (again)
            m_pairs.back()->reconnect();
        else
            m_pairs.push_back(std::make_unique<SocketPair>(m_host));
        auto sock = std::make_shared<core::Socket>(
            std::move(m_pairs.back()->ours), outbound ? core::outgoing : core::incoming, &m_stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        const NetService addr = sock->get_addr();
        if (name)
            sock->set_dial_target(*name);
        if (outbound)
            m_node->expect_dial(name.value_or(addr));
        if (ip_dial_too)
            m_node->expect_dial(addr);
        m_node->connected(sock);
        auto p = m_node->peer_at(addr);
        if (!p)
            throw std::runtime_error("connected() kept no peer for " + addr.to_string());
        return p;
    }

    // Our dial for HOST:PORT `name` lands on the last pair's endpoint. The node
    // itself hears the socket's errors, as for a real dial. Returns the socket
    // weakly: it lives on only if something still holds it.
    std::weak_ptr<core::Socket> land_on_last(const NetService& name)
    {
        m_pairs.back()->reconnect();
        auto sock = std::make_shared<core::Socket>(
            std::move(m_pairs.back()->ours), core::outgoing, static_cast<core::ICommunicator*>(m_node.get()),
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        sock->set_dial_target(name);
        m_node->expect_dial(name);
        m_node->connected(sock);
        return sock;
    }

    SocketPair& last_pair() { return *m_pairs.back(); }

    // The peer's version on `p`. A refused link is closed, as the bridge does.
    bool version(const peer_ptr& p, uint64_t nonce, uint64_t services)
    {
        auto rmsg = T::Version::make_raw(
            T::version(), services,
            addr_t{services, NetService{"0.0.0.0", 0}},
            addr_t{services, NetService{"0.0.0.0", T::p2p_port()}},
            nonce, std::string("/link-kat/"), 1, uint256{});
        const bool accepted = m_node->handle_version(std::move(rmsg), p).has_value();
        if (!accepted)
            m_node->close_connection(p->addr());
        return accepted;
    }

    // open() + version(): returns the link and whether it was kept.
    std::pair<peer_ptr, bool> link(uint64_t nonce, uint64_t services, bool outbound, bool again = false)
    {
        auto p = open(outbound, again);
        const bool ok = version(p, nonce, services);
        return {p, ok};
    }

private:
    StubCommunicator m_stub;                              // outlives every socket
    std::string m_host = "127.0.0.2";
    std::vector<std::unique_ptr<SocketPair>> m_pairs;     // outlive the node's io_context
    boost::asio::io_context m_ioc;
    std::unique_ptr<typename T::Config> m_config;
    std::unique_ptr<Probe<T>> m_node;
    std::filesystem::path m_prev;
    std::filesystem::path m_dir;
};

struct Report
{
    std::vector<std::string> failures;
    int checks = 0;

    void check(bool ok, const std::string& what)
    {
        ++checks;
        if (!ok)
            failures.push_back(what);
    }
};

template <typename T>
Report run()
{
    Report r;
    const std::string coin = T::name();
    auto at = [&](const std::string& what) { return coin + ": " + what; };

    // 1. The version we send carries the rule bit.
    {
        Rig<T> rig;
        rig.open(/*outbound=*/true);
        const auto services = sent_version_services(rig.last_pair().drain());
        r.check(services.has_value(), at("connected() sends a version"));
        r.check(services.value_or(0) == ::pool::link::OUR_SERVICES, at("version.services == 3"));
    }

    // 2. Python peer: we dial a node that holds an inbound link to us. The
    //    inbound link stays and the dial is not repeated while it lives.
    {
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        auto [in, in_ok] = rig.link(kHigh, kPython, /*outbound=*/false);
        auto [out, out_ok] = rig.link(kHigh, kPython, /*outbound=*/true);
        r.check(in_ok, at("python: first (inbound) link accepted"));
        r.check(!out_ok, at("python: the new (outbound) link is refused, as p2p.py handle_version"));
        r.check(rig.node().link_of(kHigh) == std::optional<NetService>{in->addr()},
                at("python: the inbound link survives"));
        r.check(rig.node().dial_held(out->addr()), at("python: the refused dial is held"));
    }

    // 3. Python peer, mirrored: it dials us while our outbound link lives.
    {
        Rig<T> rig;
        rig.node().set_nonce(kHigh);
        auto [out, out_ok] = rig.link(kLow, kPython, /*outbound=*/true);
        auto [in, in_ok] = rig.link(kLow, kPython, /*outbound=*/false);
        r.check(out_ok, at("python mirror: first (outbound) link accepted"));
        r.check(!in_ok, at("python mirror: the new (inbound) link is refused"));
        r.check(rig.node().link_of(kLow) == std::optional<NetService>{out->addr()},
                at("python mirror: the outbound link survives"));
    }

    // 4. c2pool with the rule, cross-dial: the link dialed by the lower nonce
    //    stays, in both nonce orders and both handshake orders.
    for (bool ours_lower : {true, false})
        for (bool outbound_first : {true, false}) {
            Rig<T> rig;
            const uint64_t ours = ours_lower ? kLow : kHigh;
            const uint64_t theirs = ours_lower ? kHigh : kLow;
            rig.node().set_nonce(ours);
            auto first = rig.link(theirs, kRule, outbound_first);
            auto second = rig.link(theirs, kRule, !outbound_first);
            const auto& our_dial = outbound_first ? first.first : second.first;
            const auto& their_dial = outbound_first ? second.first : first.first;
            const std::string tag = std::string(" (ours_lower=") + (ours_lower ? "1" : "0")
                                  + " outbound_first=" + (outbound_first ? "1" : "0") + ")";
            r.check(first.second, at("cross-dial: first link accepted" + tag));
            r.check(rig.node().link_of(theirs)
                        == std::optional<NetService>{ours_lower ? our_dial->addr() : their_dial->addr()},
                    at("cross-dial: the lower nonce's dial stays" + tag));
            r.check(second.second == (ours_lower != outbound_first),
                    at("cross-dial: the second link is kept iff it is the lower nonce's dial" + tag));
        }

    // 5. c2pool with the rule, same direction (the peer dialed us twice, or we
    //    dialed it twice via two of its addresses): the new link stays.
    for (bool outbound : {false, true}) {
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        const std::string tag = outbound ? " (outbound)" : " (inbound)";
        auto [a, a_ok] = rig.link(kHigh, kRule, outbound);
        auto [b, b_ok] = rig.link(kHigh, kRule, outbound);
        r.check(a_ok && b_ok, at("same direction: both links accepted in turn" + tag));
        r.check(rig.node().link_of(kHigh) == std::optional<NetService>{b->addr()},
                at("same direction: the new link stays" + tag));
        r.check(!rig.node().peer_at(a->addr()), at("same direction: the old link is closed" + tag));
    }

    // 6. c2pool without the rule (services 1): the new link stays, in both
    //    nonce orders (the rule would keep the inbound link when ours is higher).
    for (bool ours_lower : {true, false}) {
        Rig<T> rig;
        rig.node().set_nonce(ours_lower ? kLow : kHigh);
        const uint64_t theirs = ours_lower ? kHigh : kLow;
        const std::string tag = std::string(" (ours_lower=") + (ours_lower ? "1" : "0") + ")";
        auto [a, a_ok] = rig.link(theirs, kLegacy, /*outbound=*/false);
        auto [b, b_ok] = rig.link(theirs, kLegacy, /*outbound=*/true);
        r.check(a_ok && b_ok, at("services=1: both links accepted in turn" + tag));
        r.check(rig.node().link_of(theirs) == std::optional<NetService>{b->addr()},
                at("services=1: the new link stays" + tag));
    }

    // 7. Python half-dead link: the redial is refused until our peer timeout
    //    closes the old link, then accepted.
    {
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        auto [old_link, old_ok] = rig.link(kHigh, kPython, /*outbound=*/false);
        auto [redial, redial_ok] = rig.link(kHigh, kPython, /*outbound=*/false);
        r.check(old_ok && !redial_ok, at("half-dead: the redial is refused while the old link lives"));
        rig.node().timeout(old_link->addr());
        r.check(!rig.node().link_of(kHigh).has_value(), at("half-dead: the peer timeout clears the old link"));
        auto [next, next_ok] = rig.link(kHigh, kPython, /*outbound=*/false);
        r.check(next_ok && rig.node().link_of(kHigh) == std::optional<NetService>{next->addr()},
                at("half-dead: the next link is accepted"));
    }

    // 8. addrme: the advertised address of a held node is not dialed; a python
    //    link that ends unanswered keeps it held for python's own timeout.
    for (const char* err : {::pool::link::TIMED_OUT_TEXT, ::pool::link::WRITE_TIMED_OUT_TEXT,
                            ::pool::link::PEER_TIMEOUT_TEXT}) {
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        auto [in, ok] = rig.link(kHigh, kPython, /*outbound=*/false);
        const NetService advertised{in->addr().address(), kAdvertisedPort};
        r.check(ok && !rig.node().dial_held(advertised), at("addrme: nothing held before the addrme"));
        rig.node().addrme(in, kAdvertisedPort);
        r.check(rig.node().dial_held(advertised), at("addrme: the advertised address is held"));
        rig.node().error(std::string(err), in->addr());
        r.check(!rig.node().link_of(kHigh).has_value(), at(std::string("unanswered end: link gone (") + err + ")"));
        r.check(rig.node().dial_held(advertised),
                at(std::string("unanswered python end: the address stays held (") + err + ")"));
    }

    // 9. A reset, or a c2pool peer, releases the address with the link.
    for (auto [services, err] : {std::pair<uint64_t, std::string>{kPython, "Connection reset by peer"},
                                 std::pair<uint64_t, std::string>{kRule, ::pool::link::TIMED_OUT_TEXT}}) {
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        auto [in, ok] = rig.link(kHigh, services, /*outbound=*/false);
        const NetService advertised{in->addr().address(), kAdvertisedPort};
        rig.node().addrme(in, kAdvertisedPort);
        rig.node().error(err, in->addr());
        r.check(ok && !rig.node().dial_held(advertised),
                at("released after " + err + " (services=" + std::to_string(services) + ")"));
    }

    // 10. Our dial ends before the peer's version while an inbound link from
    //     the same IP lives: the address is recorded as that node, and backs
    //     off until that node's last link ends (R1: forget clears the backoff).
    {
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        auto [in, ok] = rig.link(kHigh, kPython, /*outbound=*/false);
        auto dial = rig.open(/*outbound=*/true);
        const NetService dial_addr = dial->addr();
        rig.node().error(std::string("Connection reset by peer"), dial_addr);
        r.check(ok && rig.node().recorded(dial_addr), at("early end: recorded against the inbound node"));
        r.check(rig.node().backed_off(dial_addr), at("early end: backed off"));
        rig.node().error(std::string("Connection reset by peer"), in->addr());
        r.check(!rig.node().recorded(dial_addr), at("early end: the record goes with the inbound link"));
        r.check(!rig.node().dial_held(dial_addr), at("early end: dialable once the inbound link ends"));
    }

    // 11. An early end with no other link only backs off; an inbound early end
    //     does nothing.
    {
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        auto dial = rig.open(/*outbound=*/true);
        const NetService dial_addr = dial->addr();
        rig.node().error(std::string("Connection reset by peer"), dial_addr);
        r.check(!rig.node().recorded(dial_addr) && rig.node().backed_off(dial_addr),
                at("early end alone: backed off, not recorded"));
        auto in = rig.open(/*outbound=*/false);
        const NetService in_addr = in->addr();
        rig.node().error(std::string("Connection reset by peer"), in_addr);
        r.check(!rig.node().dial_held(in_addr), at("inbound early end: not held"));
    }

    // 12. A completed outbound handshake clears the address's backoff.
    {
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        auto dial = rig.open(/*outbound=*/true);
        const NetService dial_addr = dial->addr();
        rig.node().error(std::string("Connection reset by peer"), dial_addr);
        r.check(rig.node().backed_off(dial_addr), at("backoff: the early end backs off"));
        auto [again, again_ok] = rig.link(kHigh, kRule, /*outbound=*/true, /*again=*/true);
        r.check(again_ok && again->addr() == dial_addr, at("backoff: the redial to the same address completes"));
        r.check(!rig.node().backed_off(dial_addr), at("backoff: cleared by the completed handshake"));
        r.check(rig.node().recorded(dial_addr), at("handshake: the dialed address is recorded while the link lives"));
        rig.node().error(std::string("Connection reset by peer"), dial_addr);
        r.check(!rig.node().dial_held(dial_addr), at("handshake: nothing held once the link ends"));
    }

    // 13. The backoff of a node's address goes with the node: python resets
    //     our redials while its inbound link lives, then the link ends.
    for (const char* end : {"Connection reset by peer", ::pool::link::TIMED_OUT_TEXT}) {
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        auto [in, ok] = rig.link(kHigh, kPython, /*outbound=*/false);
        auto dial = rig.open(/*outbound=*/true);
        const NetService dial_addr = dial->addr();
        rig.node().error(std::string("Connection reset by peer"), dial_addr);
        for (int i = 0; i < 5; ++i) {
            rig.open(/*outbound=*/true, /*again=*/true);
            rig.node().error(std::string("Connection reset by peer"), dial_addr);
        }
        const time_t t0 = std::time(nullptr);
        r.check(ok && rig.node().backed_off_at(dial_addr, t0 + 900), at("node backoff: climbs on repeated early ends"));
        rig.node().error(std::string(end), in->addr());
        r.check(!rig.node().backed_off(dial_addr), at(std::string("node backoff: cleared when the node's link ends (") + end + ")"));
        const bool unanswered = std::string(end) == ::pool::link::TIMED_OUT_TEXT;
        r.check(rig.node().dial_held(dial_addr) == unanswered,
                at(std::string("node backoff: then held only by the python hold (") + end + ")"));
    }

    // 14. A bootstrap / addnode address backs off to 120 s at most.
    {
        Rig<T> rig(/*pin_first=*/true);
        rig.node().set_nonce(kLow);
        const time_t t0 = std::time(nullptr);
        NetService pinned;
        for (int i = 0; i < 6; ++i) {
            auto dial = rig.open(/*outbound=*/true, /*again=*/true);
            pinned = dial->addr();
            rig.node().error(std::string("Connection reset by peer"), pinned);
        }
        r.check(rig.node().backed_off_at(pinned, t0 + ::pool::link::LinkRecords::BACKOFF_MAX_PINNED - 1),
                at("pinned: backed off"));
        r.check(!rig.node().backed_off_at(pinned, t0 + ::pool::link::LinkRecords::BACKOFF_MAX_PINNED + 5),
                at("pinned: the backoff stops at 120 s"));
    }

    // 15. A dial made for a HOST:PORT name lands on an endpoint: it is filed
    //     as our dial, the name leaves pending, a cross-dial over it keeps the
    //     lower nonce's dial, and the name is not dialed while the node is linked.
    for (bool ours_lower : {true, false}) {
        Rig<T> rig;
        const uint64_t ours = ours_lower ? kLow : kHigh;
        const uint64_t theirs = ours_lower ? kHigh : kLow;
        rig.node().set_nonce(ours);
        const NetService name{std::string("seed.link-kat.test"), kAdvertisedPort};
        const std::string tag = std::string(" (ours_lower=") + (ours_lower ? "1" : "0") + ")";
        auto [in, in_ok] = rig.link(theirs, kRule, /*outbound=*/false);
        auto out = rig.open(/*outbound=*/true, /*again=*/false, name);
        r.check(rig.node().is_outbound(out->addr()), at("name dial: filed as our dial" + tag));
        r.check(!rig.node().is_pending(name), at("name dial: the name leaves pending" + tag));
        const bool out_ok = rig.version(out, theirs, kRule);
        r.check(in_ok && out_ok == ours_lower, at("name dial: kept iff it is the lower nonce's dial" + tag));
        r.check(rig.node().link_of(theirs)
                    == std::optional<NetService>{ours_lower ? out->addr() : in->addr()},
                at("name dial: the lower nonce's dial stays" + tag));
        r.check(rig.node().dial_held(name), at("name dial: the name is held while the node is linked" + tag));
    }

    // 16. Our dial made for a HOST:PORT name lands on an endpoint we already
    //     hold a link on (made by IP): the live link keeps its slot and its
    //     node, the new socket is closed, and the name is held while the node
    //     is linked and dialable after its link ends.
    {
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        const NetService name{std::string("seed.link-kat.test"), kAdvertisedPort};
        auto [live, live_ok] = rig.link(kHigh, kRule, /*outbound=*/true);
        const NetService endpoint = live->addr();
        const auto landed = rig.land_on_last(name);
        r.check(live_ok, at("name on a live endpoint: the IP link is up"));
        r.check(rig.node().peer_at(endpoint) == live,
                at("name on a live endpoint: the endpoint keeps the live link"));
        r.check(rig.node().link_of(kHigh) == std::optional<NetService>{endpoint},
                at("name on a live endpoint: the node's link is unchanged"));
        r.check(rig.last_pair().closed_by_node(), at("name on a live endpoint: the new socket is closed"));
        // closed_by_node() ran the socket's aborted read: nothing holds it, and
        // its end reached the node as no error for the endpoint.
        r.check(landed.expired(), at("name on a live endpoint: the closed socket is released"));
        r.check(rig.node().peer_at(endpoint) == live && rig.node().link_of(kHigh).has_value(),
                at("name on a live endpoint: the closed socket's end leaves the live link"));
        r.check(!rig.node().is_pending(name), at("name on a live endpoint: the name leaves pending"));
        r.check(rig.node().dial_held(name), at("name on a live endpoint: the name is held while the node is linked"));
        rig.node().close_connection(endpoint);
        r.check(!rig.node().dial_held(name), at("name on a live endpoint: the name is dialable after the link ends"));
    }

    // 17. A name dial and an IP dial to the same endpoint are in flight
    //     together. The name lands first and is the link; the IP dial is
    //     still ours when it lands, so it is closed and the link stays.
    {
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        const NetService name{std::string("seed.link-kat.test"), kAdvertisedPort};
        auto first = rig.open(/*outbound=*/true, /*again=*/false, name, /*ip_dial_too=*/true);
        const NetService endpoint = first->addr();
        r.check(rig.node().is_pending(endpoint), at("name and IP dials: the IP dial stays pending"));
        const bool ok = rig.version(first, kHigh, kRule);
        // The rig adds no pending entry here: the node's own entry decides.
        auto second = rig.open(/*outbound=*/false, /*again=*/true);
        r.check(ok && second == first && rig.node().peer_at(endpoint) == first,
                at("name and IP dials: the IP dial that lands on the link does not replace it"));
        r.check(rig.last_pair().closed_by_node(), at("name and IP dials: the IP dial's socket is closed"));
        r.check(!rig.node().is_pending(endpoint), at("name and IP dials: the IP dial leaves pending"));
    }

    // 18. A name that resolves to this node is refused as a self-connection
    //     and banned at least SELF_NAME_BAN, so the dial loop (is_banned) does
    //     not dial it again. A name that lands on a banned endpoint takes the
    //     endpoint's ban.
    {
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        const NetService name{std::string("self.link-kat.test"), kAdvertisedPort};
        auto self = rig.open(/*outbound=*/true, /*again=*/false, name);
        r.check(!rig.version(self, kLow, kRule), at("self name: the self-connection is refused"));
        r.check(rig.node().is_banned(name), at("self name: the name is banned"));
        r.check(rig.node().ban_left(name) > ::pool::link::SELF_NAME_BAN.count() - 10,
                at("self name: held at least as long as python's first self ban"));
        rig.node().admin_unban_ip(self->addr().address());
        r.check(!rig.node().is_banned(name), at("self name: unbanning the host lifts the name's ban"));
    }
    {
        Rig<T> rig(/*pin_first=*/true);
        rig.node().set_nonce(kLow);
        const NetService name{std::string("banned.link-kat.test"), kAdvertisedPort};
        rig.node().admin_ban_ip("127.0.0.2", 600);
        (void)rig.land_on_last(name);
        r.check(rig.last_pair().closed_by_node(), at("banned endpoint: the name dial is closed"));
        r.check(rig.node().is_banned(name), at("banned endpoint: the name takes the endpoint's ban"));
        const double left = rig.node().ban_left(name);
        r.check(left > 590 && left <= 600, at("banned endpoint: with the endpoint's expiry"));
        rig.node().admin_unban_ip("127.0.0.2");
        r.check(!rig.node().is_banned(name), at("banned endpoint: unbanning the IP lifts the name's ban"));
    }

    // 19. Only a link's first addrme is its node's own: a later one may be a
    //     relayed loopback peer's (p2p.py:296-298) and is not recorded.
    {
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        auto [in, ok] = rig.link(kHigh, kRule, /*outbound=*/false);
        const uint16_t relayed_port = kAdvertisedPort + 1;
        const NetService own{in->addr().address(), kAdvertisedPort};
        const NetService relayed{in->addr().address(), relayed_port};
        rig.node().addrme(in, kAdvertisedPort);
        rig.node().addrme(in, relayed_port);
        r.check(ok && rig.node().dial_held(own), at("addrme: the link's first addrme is held"));
        r.check(!rig.node().dial_held(relayed), at("addrme: a later (relayed) addrme is not taken as the link's node"));
    }

    // 20. A name dial and an IP dial to one endpoint are in flight; the name
    //     lands first and its link ends (an error, or our close). The IP dial
    //     is still ours: it stays pending and is filed as our dial when it lands.
    for (bool by_error : {true, false}) {
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        const std::string tag = by_error ? " (error)" : " (close)";
        const NetService name{std::string("seed.link-kat.test"), kAdvertisedPort};
        auto first = rig.open(/*outbound=*/true, /*again=*/false, name, /*ip_dial_too=*/true);
        const NetService endpoint = first->addr();
        if (by_error)
            rig.node().error(std::string("Connection reset by peer"), endpoint);
        else
            rig.node().close_connection(endpoint);
        r.check(rig.node().is_pending(endpoint), at("in-flight IP dial: stays pending after the name's link ends" + tag));
        // The rig adds no pending entry here: the node's own entry decides.
        auto second = rig.open(/*outbound=*/false, /*again=*/true);
        r.check(second->addr() == endpoint && rig.node().is_outbound(endpoint),
                at("in-flight IP dial: filed as our dial when it lands" + tag));
        r.check(!rig.node().is_pending(endpoint), at("in-flight IP dial: leaves pending when it lands" + tag));
    }

    // 21. A dial that ends without a socket (refused, timed out, no route)
    //     leaves pending through connect_failed, under the address it was made
    //     for, and backs off as an early end: not dialed again before 30 s,
    //     dialable after. Another dial in flight stays pending.
    {
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        const NetService ip{std::string("127.0.0.3"), kAdvertisedPort};
        const NetService name{std::string("down.link-kat.test"), kAdvertisedPort};
        rig.node().expect_dial(ip);
        rig.node().expect_dial(name);
        const time_t t0 = std::time(nullptr);
        rig.node().connect_failed(ip);
        r.check(!rig.node().is_pending(ip) && rig.node().is_pending(name),
                at("failed dial: the address leaves pending, another dial stays"));
        r.check(rig.node().dial_held(ip), at("failed dial: not dialed again before its backoff"));
        r.check(!rig.node().backed_off_at(ip, t0 + ::pool::link::LinkRecords::BACKOFF_FIRST + 2),
                at("failed dial: dialable once the backoff runs out"));
        rig.node().connect_failed(ip);
        r.check(rig.node().backed_off_at(ip, t0 + ::pool::link::LinkRecords::BACKOFF_FIRST + 2),
                at("failed dial: a second failure doubles the backoff"));
        rig.node().connect_failed(name);
        r.check(!rig.node().is_pending(name) && rig.node().backed_off(name),
                at("failed dial: a name dial leaves pending and backs off under the name"));
    }

    // 22. A name that resolves to this node on 127.0.0.1 is refused but not
    //     banned: p2pool (p2p.py:113) and ban_self_connection never ban localhost.
    {
        Rig<T> rig;
        rig.set_host("127.0.0.1");
        rig.node().set_nonce(kLow);
        const NetService name{std::string("self.link-kat.test"), kAdvertisedPort};
        auto self = rig.open(/*outbound=*/true, /*again=*/false, name);
        r.check(!rig.version(self, kLow, kRule), at("self name on 127.0.0.1: the self-connection is refused"));
        r.check(!rig.node().is_banned(name), at("self name on 127.0.0.1: the name is not banned"));
    }

    // 23. An operator's peer backs off as a bootstrap / addnode address does,
    //     to 120 s at most: an address on its whitelist, and one it dialed by
    //     admin. Another address climbs past that, to 1800 s.
    {
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        const NetService white{std::string("127.0.0.5"), kAdvertisedPort};
        const NetService admin{std::string("127.0.0.6"), kAdvertisedPort};
        const NetService plain{std::string("127.0.0.7"), kAdvertisedPort};
        rig.node().whitelist(white);
        rig.node().admin_dial_peer(admin.address(), admin.port());
        const time_t t0 = std::time(nullptr);
        for (int k = 0; k < 8; ++k)
            for (const auto& a : {white, admin, plain})
                rig.node().connect_failed(a);
        const time_t after = t0 + ::pool::link::LinkRecords::BACKOFF_MAX_PINNED + 5;
        r.check(!rig.node().backed_off_at(white, after), at("operator peer: a whitelisted address backs off 120 s at most"));
        r.check(!rig.node().backed_off_at(admin, after), at("operator peer: an admin-dialed address backs off 120 s at most"));
        r.check(rig.node().backed_off_at(plain, after), at("operator peer: another address climbs past 120 s"));
    }

    // Groups 24-31: the links a node dials to us end unacknowledged.
    const std::string timed_out = ::pool::link::TIMED_OUT_TEXT;
    const auto version_sent = [](Rig<T>& rig) { return sent_version_services(rig.last_pair().drain()).has_value(); };
    // Our dial reached `nonce`, and then a link it dialed ended unacknowledged.
    // Returns the address our dial reached.
    const auto reached_then_lost = [&](Rig<T>& rig, uint64_t nonce, uint64_t services) {
        const NetService target = rig.link(nonce, services, /*outbound=*/true).first->addr();
        rig.node().close_connection(target);
        rig.node().error(timed_out, rig.link(nonce, services, /*outbound=*/false).first->addr());
        return target;
    };

    // 24. The next link it dials is closed before anything is sent on it, and we
    //     dial the node. p2pool keeps its end of the lost link and would refuse
    //     our dial, so we wait for that first. If our dial fails, the link it
    //     dials after that stays: one take-over per 30 minutes.
    for (const uint64_t services : {kPython, kLegacy, kRule}) {
        const std::string tag = " (services " + std::to_string(services) + ")";
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        const NetService target = reached_then_lost(rig, kHigh, services);
        if (services == kPython) {
            r.check(!rig.link(kHigh, services, /*outbound=*/false).second && !rig.node().is_pending(target),
                    at("lost links: p2pool still holds its end, so it is not dialed yet" + tag));
            rig.node().end_dropped(kHigh);
        }
        auto next = rig.open(/*outbound=*/false);
        next->write(T::Addrme::make_raw(kAdvertisedPort));   // a relay to any connection
        const bool refused = !rig.version(next, kHigh, services);
        r.check(refused && rig.node().is_pending(target) && !rig.node().link_of(kHigh),
                at("lost links: the next one is closed and we dial the node" + tag));
        r.check(rig.last_pair().drain().empty(), at("lost links: nothing was sent on the closed one" + tag));
        r.check(!rig.link(kHigh, services, /*outbound=*/false).second,
                at("lost links: closed as well while our dial is on its way" + tag));
        rig.node().connect_failed(target);
        auto [after, kept] = rig.link(kHigh, services, /*outbound=*/false);
        r.check(kept && rig.node().link_of(kHigh) == std::optional<NetService>{after->addr()}
                    && !rig.node().is_pending(target),
                at("lost links: our dial failed, so the node keeps its link" + tag));
        r.check(version_sent(rig), at("lost links: a kept link gets our version first" + tag));
    }

    // 25. While our own link lives, the node's dials do not replace it, whoever
    //     has the lower nonce. Once ours ends unacknowledged too, the node's
    //     links are taken as any other.
    for (const uint64_t services : {kPython, kLegacy, kRule})
        for (const auto& [ours, theirs] : {std::pair{kLow, kHigh}, std::pair{kHigh, kLow}}) {
            const std::string tag = " (services " + std::to_string(services)
                                  + (ours < theirs ? ", our nonce lower)" : ", our nonce higher)");
            Rig<T> rig;
            rig.node().set_nonce(ours);
            reached_then_lost(rig, theirs, services);
            auto [mine, mine_ok] = rig.link(theirs, services, /*outbound=*/true);
            auto in = rig.open(/*outbound=*/false);
            const bool refused = !rig.version(in, theirs, services);
            r.check(mine_ok && refused && rig.node().link_of(theirs) == std::optional<NetService>{mine->addr()},
                    at("lost links: our own link stays against the node's dial" + tag));
            r.check(rig.last_pair().drain().empty(), at("lost links: nothing was sent on that dial" + tag));
            rig.node().error(timed_out, mine->addr());
            auto open_now = rig.open(/*outbound=*/false);
            r.check(version_sent(rig) && rig.version(open_now, theirs, services),
                    at("lost links: ours ended too, the node's link is taken" + tag));
        }

    // 26. A node our dial never reached keeps its link.
    {
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        rig.node().error(timed_out, rig.link(kHigh, kPython, /*outbound=*/false).first->addr());
        auto next = rig.open(/*outbound=*/false);
        r.check(version_sent(rig) && rig.version(next, kHigh, kPython),
                at("lost links: a node we never reached keeps its link"));
    }

    // 27. So does a node that moved to another IP.
    {
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        reached_then_lost(rig, kHigh, kRule);
        rig.set_host("127.0.0.3");
        auto next = rig.open(/*outbound=*/false);
        r.check(version_sent(rig) && rig.version(next, kHigh, kRule),
                at("lost links: a node at another IP keeps its link"));
    }

    // 28. A dial of ours that was refused as a duplicate reached the node.
    {
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        auto [in, in_ok] = rig.link(kHigh, kPython, /*outbound=*/false);
        auto [out, out_ok] = rig.link(kHigh, kPython, /*outbound=*/true);
        rig.node().error(timed_out, in->addr());
        rig.node().end_dropped(kHigh);
        r.check(in_ok && !out_ok && !rig.link(kHigh, kPython, /*outbound=*/false).second
                    && rig.node().is_pending(out->addr()),
                at("lost links: a refused dial of ours counts as reached"));
    }

    // 29. A restarted node (new nonce, its addrme names the address we reached)
    //     is dialed too; another node behind the same IP, which advertises that
    //     address while the first one is linked, is not.
    for (const bool first_linked : {false, true}) {
        Rig<T> rig;
        rig.node().set_nonce(kLow);
        auto [out, out_ok] = rig.link(kHigh, kRule, /*outbound=*/true);
        const NetService target = out->addr();
        if (!first_linked)
            rig.node().close_connection(target);
        const uint64_t other = kHigh + 1;
        auto [in, in_ok] = rig.link(other, kRule, /*outbound=*/false);
        rig.node().addrme(in, target.port());
        rig.node().error(timed_out, in->addr());
        const bool kept = rig.link(other, kRule, /*outbound=*/false).second;
        r.check(out_ok && in_ok && kept == first_linked && rig.node().is_pending(target) == !first_linked,
                at(std::string("lost links: ") + (first_linked ? "another node at the IP keeps its link" : "a restarted node is dialed")));
    }

    // 30. Two nodes over TCP. After a link B dialed was lost at A, B's next dial
    //     ends in one link that A dialed, and so does another dial by B. Both
    //     ends agree, whoever has the lower nonce.
    for (const auto& [na, nb] : {std::pair{kLow, kHigh}, std::pair{kHigh, kLow}}) {
        const std::string tag = na < nb ? " (A lower)" : " (B lower)";
        boost::asio::io_context ioc;
        LiveNode<T> a(ioc, na);
        LiveNode<T> b(ioc, nb);
        const NetService a_at = a.at(), b_at = b.at();
        const auto linked = [&] { return a->link_of(nb).has_value() && b->link_of(na).has_value(); };
        const auto apart = [&] { return !a->link_of(nb) && !b->link_of(na); };
        a->dial(b_at);
        r.check(pump(ioc, linked), at("two nodes: A's dial reaches B" + tag));
        a->close_connection(b_at);
        r.check(pump(ioc, apart), at("two nodes: that link ends" + tag));
        b->dial(a_at);
        r.check(pump(ioc, linked), at("two nodes: B's dial reaches A" + tag));
        if (const auto lost = a->link_of(nb))
            a->error(timed_out, *lost);
        r.check(pump(ioc, apart), at("two nodes: B's link is lost" + tag));
        for (const std::string round : {"its next dial", "one more dial"}) {
            b->dial(a_at);
            const bool settled = pump(ioc, [&] { return linked() && !b->is_pending(a_at) && !b->peer_at(a_at); });
            r.check(settled && a->link_of(nb) == std::optional<NetService>{b_at},
                    at("two nodes: B's " + round + " leaves the one link A dialed" + tag));
        }
    }

    // 31. Both nodes lost a link the other dialed, and they dial each other at
    //     the same moment: each may refuse the other's link once. The next dial
    //     links them, with one link that both ends hold.
    for (const auto& [na, nb] : {std::pair{kLow, kHigh}, std::pair{kHigh, kLow}}) {
        const std::string tag = na < nb ? " (A lower)" : " (B lower)";
        boost::asio::io_context ioc;
        LiveNode<T> a(ioc, na);
        LiveNode<T> b(ioc, nb);
        const NetService a_at = a.at(), b_at = b.at();
        const auto linked = [&] { return a->link_of(nb).has_value() && b->link_of(na).has_value(); };
        const auto apart = [&] { return !a->link_of(nb) && !b->link_of(na); };
        const auto idle = [&] {
            return !a->is_pending(b_at) && !b->is_pending(a_at) && (linked() || (!a->peer_at(b_at) && !b->peer_at(a_at)));
        };
        a->dial(b_at);
        bool ok = pump(ioc, linked);
        a->close_connection(b_at);
        ok = pump(ioc, apart) && ok;
        b->dial(a_at);
        ok = pump(ioc, linked) && ok;
        if (const auto lost = a->link_of(nb))
            a->error(timed_out, *lost);
        ok = pump(ioc, apart) && ok;
        a->dial(b_at);
        ok = pump(ioc, linked) && ok;
        if (const auto lost = b->link_of(na))
            b->error(timed_out, *lost);
        ok = pump(ioc, apart) && ok;
        r.check(ok, at("two nodes: each lost a link the other dialed" + tag));
        a->dial(b_at);
        b->dial(a_at);
        ok = pump(ioc, idle);
        if (!linked())
            b->dial(a_at);
        ok = pump(ioc, [&] { return linked() && idle(); }) && ok;
        // One link: dialed by A (A holds B's listen address) or by B, not both.
        r.check(ok && (a->link_of(nb) == std::optional<NetService>{b_at}) != (b->link_of(na) == std::optional<NetService>{a_at}),
                at("two nodes: dials at the same moment end in one link" + tag));
    }

    return r;
}

// The dial loop consults the rule before it dials (source-structural: the
// loop runs on a timer against the address store). `loop_head` and `addr` are
// the loop's own text, for a coin whose loop is written differently.
inline Report check_dial_loop_source(const std::string& coin, const std::string& src,
                                     const std::string& loop_head = "for (auto& ap : good_peers)",
                                     const std::string& addr = "ap.addr")
{
    Report r;
    const auto dial = src.find("LOG_INFO << \"[Pool] Dialing outbound peer \" << " + addr + ".to_string();");
    r.check(dial != std::string::npos, coin + ": dial loop found");
    if (dial == std::string::npos)
        return r;
    const auto loop = src.rfind(loop_head, dial);
    const auto held = src.rfind(
        "if (::pool::link::dial_held(m_link_records, m_peers, " + addr + ", std::time(nullptr)))", dial);
    r.check(loop != std::string::npos && held != std::string::npos && held > loop,
            coin + ": the dial loop skips a held address before it dials");
    return r;
}

} // namespace pool::link::kat
