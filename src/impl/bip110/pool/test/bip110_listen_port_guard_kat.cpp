// SPDX-License-Identifier: AGPL-3.0-or-later
//
// bip110 addrme listen-port guard KAT, issue #925 part (b); the bip110 port of
// dgb/test/listen_port_guard_test.cpp.
//
// p2pool p2p.py sendAdvertisement advertises only `if
// self.node.serverfactory.listen_port is not None`. bip110's handle_version
// read core::Server::listen_port() unconditionally, and that accessor is
// m_acceptor->local_endpoint().port() with no guard (core/factory.hpp:359).
// main_bip110 keeps dialing out when the sharechain bind fails, so a failed
// bind made every handshake throw bad_descriptor and drop the peer.
//
// REAL types: a real bip110::pool::Node on a real io_context, the real
// core::Server::listen() bind-failure path on a taken port, and the real
// NodeImpl::handle_version over a real accepted TCP socket; the bytes the peer
// receives are read off the remote end and parsed frame by frame.
//
//   bind failure: the handshake completes, no addrme      FAILS without the fix
//   listening: addrme carries the bound port              positive control
//
// Rides the EXISTING bip110_peer_info_snapshot_kat executable: its main()
// calls run_bip110_listen_port_guard_checks().

#include "../node.hpp"
#include "../messages.hpp"

#include <core/filesystem.hpp>
#include <core/netaddress.hpp>
#include <core/socket.hpp>

#include <boost/asio.hpp>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

using boost::asio::ip::tcp;
namespace bp = bip110::pool;

int g_lpg_failures = 0;

void check(bool cond, const std::string& what)
{
    std::printf("  %s %s\n", cond ? "PASS" : "FAIL", what.c_str());
    if (!cond)
        ++g_lpg_failures;
}

const std::vector<std::byte>& test_prefix()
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

// Real TCP pair on a context the caller owns: the node keeps the peer (and its
// socket) in m_peers, so the context must outlive the node.
struct SocketPair
{
    boost::asio::io_context& ioc;
    std::unique_ptr<tcp::acceptor> acceptor;
    std::unique_ptr<tcp::socket> theirs;
    std::unique_ptr<tcp::socket> ours;

    explicit SocketPair(boost::asio::io_context& ctx) : ioc(ctx)
    {
        acceptor = std::make_unique<tcp::acceptor>(
            ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.2"), 0));
        acceptor->listen();
        ours = std::make_unique<tcp::socket>(ioc);
        ours->connect(acceptor->local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor->accept());
    }
};

struct Frame
{
    std::string command;
    std::vector<std::byte> payload;
};

std::vector<Frame> parse_frames(const std::vector<std::byte>& buf)
{
    std::vector<Frame> out;
    const size_t P = test_prefix().size();
    size_t off = 0;
    while (off + P + 12 + 4 + 4 <= buf.size()) {
        if (std::memcmp(buf.data() + off, test_prefix().data(), P) != 0)
            break;
        const char* cmd = reinterpret_cast<const char*>(buf.data() + off + P);
        Frame f;
        f.command.assign(cmd, strnlen(cmd, 12));
        uint32_t len = 0;
        std::memcpy(&len, buf.data() + off + P + 12, 4);
        const size_t body = off + P + 12 + 4 + 4;
        if (body + len > buf.size())
            break;
        f.payload.assign(buf.begin() + body, buf.begin() + body + len);
        out.push_back(std::move(f));
        off = body + len;
    }
    return out;
}

struct HandshakeResult
{
    bool threw = false;
    std::string what;
    std::optional<pool::PeerConnectionType> verdict;
    std::vector<Frame> frames;
};

HandshakeResult handshake(bp::Node& node, boost::asio::io_context& peer_ioc, StubCommunicator& stub)
{
    SocketPair pair(peer_ioc);
    auto sock = std::make_shared<core::Socket>(
        std::move(pair.ours), core::outgoing, &stub,
        std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
    sock->init();
    auto peer = std::make_shared<bp::NodeImpl::peer_t>(sock);

    // A foreign nonce at the advertised version passes the self check and the
    // version floor, so handle_version reaches the addrme write.
    auto rmsg = bp::message_version::make_raw(
        bp::PoolConfig::ADVERTISED_PROTOCOL_VERSION, 1,
        addr_t{1, NetService{"0.0.0.0", 0}},
        addr_t{1, NetService{"0.0.0.0", bp::PoolConfig::P2P_PORT}},
        /*nonce=*/0x0123'4567'89ab'cdefull, std::string("/c2pool:test/"), 1, uint256{});

    HandshakeResult r;
    try {
        r.verdict = node.handle_version(std::move(rmsg), peer);
    } catch (const std::exception& e) {
        r.threw = true;
        r.what = e.what();
    }

    for (int i = 0; i < 50; ++i) {
        pair.ioc.poll();
        pair.ioc.restart();
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    std::vector<std::byte> buf;
    pair.theirs->non_blocking(true);
    for (;;) {
        std::byte chunk[65536];
        boost::system::error_code ec;
        const size_t n = pair.theirs->read_some(boost::asio::buffer(chunk), ec);
        if (ec || n == 0)
            break;
        buf.insert(buf.end(), chunk, chunk + n);
    }
    r.frames = parse_frames(buf);
    return r;
}

const Frame* find(const std::vector<Frame>& fs, const std::string& cmd)
{
    for (const auto& f : fs)
        if (f.command == cmd)
            return &f;
    return nullptr;
}

// One real node in its own data dir; `listen` runs before the handshake.
template <typename ListenFn, typename CheckFn>
void with_node(const char* tag, ListenFn&& listen, CheckFn&& check_fn)
{
    const auto prev = core::filesystem::data_dir_override();
    const auto dir = std::filesystem::temp_directory_path()
                   / (std::string("bip110_925b_") + tag + "_" + std::to_string(::getpid()));
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir, ec);
    core::filesystem::set_data_dir(dir);
    {
        boost::asio::io_context ioc;
        boost::asio::io_context peer_ioc;   // outlives the node: it holds the peer sockets
        StubCommunicator stub;              // outlives the node's sockets too
        bp::Config cfg;
        cfg.pool()->m_bootstrap_addrs.clear();
        auto node = std::make_unique<bp::Node>(&ioc, &cfg);
        listen(*node);
        check_fn(*node, handshake(*node, peer_ioc, stub));
        node.reset();
    }
    core::filesystem::set_data_dir(prev);
    std::filesystem::remove_all(dir, ec);
}

} // namespace

int run_bip110_listen_port_guard_checks()
{
    std::printf("bip110 listen-port guard (#925 b): addrme only from a bound listener\n");
    g_lpg_failures = 0;
    try {
        // Bind failure: a port taken on the IPv4 and IPv6 wildcards.
        boost::asio::io_context squat_ioc;
        tcp::acceptor squat4(squat_ioc, tcp::endpoint(tcp::v4(), 0));
        squat4.listen();
        const uint16_t taken = squat4.local_endpoint().port();
        std::optional<tcp::acceptor> squat6;
        try {
            squat6.emplace(squat_ioc);
            squat6->open(tcp::v6());
            squat6->set_option(boost::asio::ip::v6_only(true));
            squat6->bind(tcp::endpoint(tcp::v6(), taken));
            squat6->listen();
        } catch (...) { squat6.reset(); }   // no IPv6 here: the v4 squat suffices

        with_node("bindfail",
            [&](bp::Node& n) { n.core::Server::listen(taken); },   // as main_bip110: logs, returns
            [&](bp::Node& n, const HandshakeResult& r) {
                check(!n.listen_port_or_none().has_value(), "bind failure: the node does not listen");
                check(!r.threw, "bind failure: handle_version does not throw (" + r.what + ")");
                check(r.verdict.has_value(), "bind failure: the handshake completes");
                check(find(r.frames, "addrme") == nullptr, "bind failure: no addrme is sent");
            });

        with_node("listening",
            [&](bp::Node& n) { n.core::Server::listen(0); },
            [&](bp::Node& n, const HandshakeResult& r) {
                const auto port = n.listen_port_or_none();
                check(port.has_value() && *port != 0, "listening: the node has a bound port");
                check(!r.threw && r.verdict.has_value(), "listening: the handshake completes (" + r.what + ")");
                const Frame* addrme = find(r.frames, "addrme");
                uint16_t advertised = 0;
                if (addrme && addrme->payload.size() == 2)
                    std::memcpy(&advertised, addrme->payload.data(), 2);   // little-endian on the wire
                check(addrme && port && advertised == *port, "listening: addrme carries the bound port");
            });
    } catch (const std::exception& e) {
        check(false, std::string("listen-port guard KAT threw: ") + e.what());
    }
    std::printf("bip110 listen-port guard: %s\n", g_lpg_failures == 0 ? "PASS" : "FAIL");
    return g_lpg_failures;
}
