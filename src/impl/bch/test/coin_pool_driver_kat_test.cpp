// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// coin_pool_driver_kat_test.cpp -- the BCH coin P2P driver
// (bch::coin::p2p::NodeP2P) as a pooled peer, over 127.0.0.1 against a test
// peer that frames its messages with the driver's own Packet::from_message.
//
//   HandshakeIsNotATcpConnect: on_handshake fires once the peer's version and
//     verack arrive, never on the TCP connect alone (the connected callback
//     fires at the connect).
//   PooledDriverFetchesWhatTheFilterWants: with a fetch filter, a headers
//     announcement of 2 is passed on (new_headers, headers_message(2)), only
//     the block the filter wants is asked for, and no getheaders follows; an
//     empty headers message reports 0 and fires no new_headers; an inv asks
//     only for the items the filter wants; a notfound reports each block hash
//     once and no transaction hash.
//   RelayReportsWhetherItWasSent: submit_block_raw is false with no
//     connection and true once the block is written; the peer receives it.
//     With compact blocks negotiated, the same block sent twice is parsed
//     once; another block is parsed again.
// Headers and blocks are synthetic; no chain data is read.
//
// Rides the allowlisted bch_embedded_block_broadcast_test executable (its
// main() calls run_coin_pool_driver_checks()).
// ---------------------------------------------------------------------------

#include <atomic>
#include <chrono>
#include <cstring>
#include <future>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include "../coin/header_chain.hpp"   // block_hash
#include "../coin/node_interface.hpp"
#include "../coin/p2p_node.hpp"

#include <core/socket.hpp>   // core::Packet (the wire framing)
#include <impl/bitcoin_family/test/relayed_block_answers.hpp>

namespace {

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " #cond " @ coin_pool_driver_kat_test.cpp:" << __LINE__ << "\n"; ++failures; } } while (0)

using boost::asio::ip::tcp;
using namespace std::chrono_literals;
namespace p2p = bch::coin::p2p;
using bch::coin::BlockType;
using bch::coin::BlockHeaderType;

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

const std::vector<std::byte> kMagic{std::byte{0xda}, std::byte{0xb5}, std::byte{0xbf},
                                    std::byte{0xfa}};

struct DriverConfig {
    bool m_testnet = false;
    bool m_testnet4 = false;
    struct P2P { std::vector<std::byte> prefix = kMagic; };
    struct Coin { P2P m_p2p; };
    Coin m_coin;
    Coin* coin() { return &m_coin; }
    const Coin* coin() const { return &m_coin; }
};
using Driver = p2p::NodeP2P<DriverConfig>;

struct IoRunner {
    boost::asio::io_context& ioc;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> guard;
    std::thread t;
    explicit IoRunner(boost::asio::io_context& c)
        : ioc(c), guard(boost::asio::make_work_guard(c)), t([&c] { c.run(); }) {}
    ~IoRunner() { guard.reset(); ioc.stop(); if (t.joinable()) t.join(); }
};

template <typename F>
void on_io(boost::asio::io_context& ioc, F f)
{
    std::promise<void> done;
    boost::asio::post(ioc, [&] { f(); done.set_value(); });
    done.get_future().wait();
}

template <typename P>
bool wait_for(P pred, std::chrono::milliseconds limit)
{
    const auto end = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < end) {
        if (pred())
            return true;
        std::this_thread::sleep_for(10ms);
    }
    return pred();
}

// The test peer: a blocking 127.0.0.1 socket read and written from the test
// thread, framed like the driver (magic, command, length, checksum).
struct Frame {
    std::string cmd;
    std::vector<unsigned char> payload;
};

struct TestPeer {
    boost::asio::io_context io;
    tcp::acceptor lis{io, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0)};
    tcp::socket s{io};
    uint16_t port() const { return lis.local_endpoint().port(); }

    bool accept_within(std::chrono::milliseconds limit)
    {
        boost::system::error_code ec;
        lis.non_blocking(true, ec);
        const auto end = std::chrono::steady_clock::now() + limit;
        while (std::chrono::steady_clock::now() < end) {
            lis.accept(s, ec);
            if (!ec) {
                s.non_blocking(true, ec);
                return true;
            }
            std::this_thread::sleep_for(10ms);
        }
        return false;
    }

    bool read_exact(unsigned char* out, size_t n, std::chrono::steady_clock::time_point end)
    {
        size_t got = 0;
        boost::system::error_code ec;
        while (got < n) {
            const size_t k = s.read_some(boost::asio::buffer(out + got, n - got), ec);
            if (ec == boost::asio::error::would_block || ec == boost::asio::error::try_again) {
                if (std::chrono::steady_clock::now() >= end)
                    return false;
                std::this_thread::sleep_for(5ms);
                continue;
            }
            if (ec)
                return false;
            got += k;
        }
        return true;
    }

    // The next frame within `limit`.
    bool read_frame(Frame& f, std::chrono::milliseconds limit)
    {
        const auto end = std::chrono::steady_clock::now() + limit;
        unsigned char hdr[24];
        if (!read_exact(hdr, sizeof hdr, end))
            return false;
        if (std::memcmp(hdr, kMagic.data(), 4) != 0)
            return false;
        f.cmd.assign(reinterpret_cast<const char*>(hdr + 4), 12);
        f.cmd.resize(std::strlen(f.cmd.c_str()));
        uint32_t len = 0;
        std::memcpy(&len, hdr + 16, 4);
        f.payload.resize(len);
        return len == 0 || read_exact(f.payload.data(), len, end + 2s);
    }

    // Every frame that arrives within `limit`.
    std::vector<Frame> drain(std::chrono::milliseconds limit)
    {
        std::vector<Frame> out;
        const auto end = std::chrono::steady_clock::now() + limit;
        while (std::chrono::steady_clock::now() < end) {
            Frame f;
            if (read_frame(f, std::chrono::duration_cast<std::chrono::milliseconds>(
                                  end - std::chrono::steady_clock::now())))
                out.push_back(std::move(f));
        }
        return out;
    }

    // The frames up to the n-th `cmd`, each within 5 s; then what else comes
    // within 200 ms.
    std::vector<Frame> read_until(const std::string& cmd, size_t n = 1)
    {
        std::vector<Frame> out;
        for (Frame f; n > 0 && read_frame(f, 5s); out.push_back(f))
            n -= f.cmd == cmd;
        for (auto& f : drain(200ms))
            out.push_back(std::move(f));
        return out;
    }

    void send(std::unique_ptr<RawMessage> msg)
    {
        auto packet = core::Packet::from_message(kMagic, msg);
        boost::system::error_code ec;
        s.non_blocking(false, ec);
        boost::asio::write(s, boost::asio::buffer(packet.data(), packet.size()), ec);
        s.non_blocking(true, ec);
    }

    void send_version_verack()
    {
        constexpr uint64_t services = 1 | (1 << 5);   // NODE_NETWORK | NODE_BITCOIN_CASH
        send(p2p::message_version::make_raw(
            70016, services, static_cast<uint64_t>(std::time(nullptr)),
            addr_t{services, NetService{"127.0.0.1", 8333}},
            addr_t{services, NetService{"127.0.0.1", 8333}}, 0x5eedf00dULL, "/test-peer:0.1/",
            100));
        send(p2p::message_verack::make_raw());
    }
};

template <typename M>
M parse(const Frame& f)
{
    PackStream ps(f.payload);
    M m;
    ps >> m;
    return m;
}

std::vector<uint256> block_requests(const std::vector<Frame>& frames)
{
    std::vector<uint256> out;
    for (const auto& f : frames)
        if (f.cmd == "getdata")
            for (const auto& inv : parse<p2p::message_getdata>(f).m_requests)
                if (inv.m_type == p2p::inventory_type::block)
                    out.push_back(inv.m_hash);
    return out;
}

std::vector<uint256> tx_requests(const std::vector<Frame>& frames)
{
    std::vector<uint256> out;
    for (const auto& f : frames)
        if (f.cmd == "getdata")
            for (const auto& inv : parse<p2p::message_getdata>(f).m_requests)
                if (inv.m_type == p2p::inventory_type::tx)
                    out.push_back(inv.m_hash);
    return out;
}

size_t count_cmd(const std::vector<Frame>& frames, const std::string& cmd)
{
    size_t n = 0;
    for (const auto& f : frames)
        n += f.cmd == cmd;
    return n;
}

BlockType synth_header(uint32_t salt)
{
    BlockType b;
    b.m_version = 0x20000000;
    b.m_previous_block = uint256S(std::to_string(11));   // built like the merkle root below
    b.m_merkle_root = uint256S(std::to_string(1000 + salt));
    b.m_timestamp = 1700000000 + salt;
    b.m_bits = 0x207fffff;
    b.m_nonce = salt;
    return b;
}

uint256 hash_of(const BlockType& b)
{
    return bch::coin::block_hash(static_cast<const BlockHeaderType&>(b));
}

std::shared_ptr<Driver> make_driver(boost::asio::io_context& ioc, DriverConfig& cfg,
                                    bch::interfaces::Node& coin)
{
    auto d = std::make_shared<Driver>(&ioc, &coin, &cfg, "BCH-KAT");
    d->set_lifetime(d);
    return d;
}

// The driver has read the peer's sendcmpct.
bool compact_blocks_negotiated(boost::asio::io_context& ioc, Driver& d)
{
    return wait_for([&] { bool c = false; on_io(ioc, [&] { c = d.supports_compact_blocks(); }); return c; }, 5s);
}

void HandshakeIsNotATcpConnect()
{
    boost::asio::io_context ioc;
    DriverConfig cfg;
    bch::interfaces::Node coin;
    auto d = make_driver(ioc, cfg, coin);
    std::atomic<int> tcp{0}, hs{0};
    d->set_peer_connected_callback([&] { ++tcp; });
    d->set_on_handshake([&] { ++hs; });
    TestPeer peer;
    IoRunner run(ioc);
    on_io(ioc, [&] { d->connect(NetService("127.0.0.1", peer.port())); });
    CHECK(peer.accept_within(3s));
    Frame f;
    CHECK(peer.read_frame(f, 3s) && f.cmd == "version");
    std::this_thread::sleep_for(300ms);
    CHECK(tcp.load() == 1);
    CHECK(hs.load() == 0);   // connected, no handshake yet
    peer.send_version_verack();
    CHECK(wait_for([&] { return hs.load() == 1; }, 3s));
    std::this_thread::sleep_for(200ms);
    CHECK(hs.load() == 1);
    on_io(ioc, [&] { d->stop(); d->disconnect(); });
}

void PooledDriverFetchesWhatTheFilterWants()
{
    boost::asio::io_context ioc;
    DriverConfig cfg;
    bch::interfaces::Node coin;
    auto d = make_driver(ioc, cfg, coin);
    const BlockType a = synth_header(1);
    const BlockType x = synth_header(2);
    const uint256 tx_wanted = uint256S("7701");
    const uint256 tx_other = uint256S("7702");
    std::atomic<int> filter_calls{0};
    d->set_fetch_filter([&](const uint256& h, bool is_block) {
        ++filter_calls;
        return is_block ? h == hash_of(x) : h == tx_wanted;
    });
    std::vector<size_t> counts;
    std::vector<size_t> announced;
    std::vector<uint256> not_found;
    std::mutex mu;
    d->set_on_headers_message([&](size_t n) { std::lock_guard<std::mutex> l(mu); counts.push_back(n); });
    d->set_on_not_found([&](const uint256& h) { std::lock_guard<std::mutex> l(mu); not_found.push_back(h); });
    coin.new_headers.subscribe([&](const std::vector<BlockHeaderType>& hs) {
        std::lock_guard<std::mutex> l(mu);
        announced.push_back(hs.size());
    });
    std::atomic<int> hs{0};
    d->set_on_handshake([&] { ++hs; });
    TestPeer peer;
    IoRunner run(ioc);
    on_io(ioc, [&] { d->connect(NetService("127.0.0.1", peer.port())); });
    CHECK(peer.accept_within(3s));
    Frame f;
    CHECK(peer.read_frame(f, 3s) && f.cmd == "version");
    peer.send_version_verack();
    CHECK(wait_for([&] { return hs.load() == 1; }, 3s));
    peer.drain(300ms);   // verack and anything else the handshake sends

    peer.send(p2p::message_headers::make_raw(std::vector<BlockType>{a, x}, std::vector<uint8_t>{}));
    auto frames = peer.read_until("getdata");
    const auto asked = block_requests(frames);
    CHECK(asked.size() == 1 && asked[0] == hash_of(x));
    CHECK(count_cmd(frames, "getheaders") == 0);   // the pool asks for headers
    {
        std::lock_guard<std::mutex> l(mu);
        CHECK(counts.size() == 1 && counts[0] == 2);
        CHECK(announced.size() == 1 && announced[0] == 2);
    }

    peer.send(p2p::message_headers::make_raw(std::vector<BlockType>{}, std::vector<uint8_t>{}));
    CHECK(wait_for([&] { std::lock_guard<std::mutex> l(mu); return counts.size() >= 2; }, 5s));
    frames = peer.drain(200ms);
    CHECK(count_cmd(frames, "getheaders") == 0);
    {
        std::lock_guard<std::mutex> l(mu);
        CHECK(counts.size() == 2 && counts[1] == 0);
        CHECK(announced.size() == 1);   // no new_headers for an empty message
    }

    peer.send(p2p::message_inv::make_raw(std::vector<p2p::inventory_type>{
        {p2p::inventory_type::block, hash_of(a)},
        {p2p::inventory_type::block, hash_of(x)},
        {p2p::inventory_type::tx, tx_wanted},
        {p2p::inventory_type::tx, tx_other}}));
    frames = peer.read_until("getdata");
    const auto inv_blocks = block_requests(frames);
    const auto inv_txs = tx_requests(frames);
    CHECK(inv_blocks.size() == 1 && inv_blocks[0] == hash_of(x));
    CHECK(inv_txs.size() == 1 && inv_txs[0] == tx_wanted);

    peer.send(p2p::message_notfound::make_raw(std::vector<p2p::inventory_type>{
        {p2p::inventory_type::block, hash_of(x)},
        {p2p::inventory_type::tx, tx_wanted}}));
    CHECK(wait_for([&] { std::lock_guard<std::mutex> l(mu); return !not_found.empty(); }, 2s));
    std::this_thread::sleep_for(200ms);
    {
        std::lock_guard<std::mutex> l(mu);
        CHECK(not_found.size() == 1 && not_found[0] == hash_of(x));
    }
    on_io(ioc, [&] { d->stop(); d->disconnect(); });
}

void RelayReportsWhetherItWasSent()
{
    boost::asio::io_context ioc;
    DriverConfig cfg;
    bch::interfaces::Node coin;
    auto d = make_driver(ioc, cfg, coin);
    BlockType blk = synth_header(9);
    bch::coin::MutableTransaction cb;
    cb.vin.resize(1);
    cb.vin[0].prevout.index = 0xffffffff;
    cb.vout.resize(1);
    cb.vout[0].value = 1;
    blk.m_txs.push_back(cb);
    blk.m_merkle_root = bch::coin::compute_merkle_root({bch::coin::compute_txid(blk.m_txs[0])});
    auto packed = pack(blk);
    const std::vector<unsigned char> bytes(reinterpret_cast<const unsigned char*>(packed.data()),
                                           reinterpret_cast<const unsigned char*>(packed.data())
                                               + packed.size());
    std::atomic<int> hs{0};
    d->set_on_handshake([&] { ++hs; });
    bool sent_offline = true;
    IoRunner run(ioc);
    on_io(ioc, [&] { sent_offline = d->submit_block_raw(bytes); });
    CHECK(!sent_offline);   // no connection: nothing written
    TestPeer peer;
    on_io(ioc, [&] { d->connect(NetService("127.0.0.1", peer.port())); });
    CHECK(peer.accept_within(3s));
    Frame f;
    CHECK(peer.read_frame(f, 3s) && f.cmd == "version");
    peer.send_version_verack();
    CHECK(wait_for([&] { return hs.load() == 1; }, 3s));
    peer.drain(300ms);
    bool sent = false;
    on_io(ioc, [&] { sent = d->submit_block_raw(bytes); });
    CHECK(sent);
    const auto frames = peer.read_until("block");
    CHECK(count_cmd(frames, "block") == 1);

    // Compact blocks negotiated: one parse per block.
    peer.send(p2p::message_sendcmpct::make_raw(false, uint64_t{1}));
    CHECK(compact_blocks_negotiated(ioc, *d));
    BlockType blk2 = blk;
    blk2.m_nonce += 1;
    auto packed2 = pack(blk2);
    const std::vector<unsigned char> bytes2(reinterpret_cast<const unsigned char*>(packed2.data()),
                                            reinterpret_cast<const unsigned char*>(packed2.data())
                                                + packed2.size());
    const uint64_t parses0 = Driver::relay_block_parses().load();
    on_io(ioc, [&] {
        d->submit_block_raw(bytes);
        d->submit_block_raw(bytes);
    });
    CHECK(Driver::relay_block_parses().load() == parses0 + 1);
    on_io(ioc, [&] { d->submit_block_raw(bytes2); });
    CHECK(Driver::relay_block_parses().load() == parses0 + 2);
    const auto cframes = peer.read_until("cmpctblock", 3);
    CHECK(count_cmd(cframes, "cmpctblock") == 3);
    on_io(ioc, [&] { d->stop(); d->disconnect(); });
}

// ── A won block at the stop (core/coin/won_block_drain.hpp) ──────────
// The driver sends a ping with its own nonce after a won block, and a new
// one after each answer to a request for the block's parts; the stop's drain
// ends when the pong of the last ping came back.

std::vector<unsigned char> one_tx_block_bytes(uint32_t salt, BlockType* out = nullptr)
{
    BlockType blk = synth_header(salt);
    bch::coin::MutableTransaction cb;
    cb.vin.resize(1);
    cb.vin[0].prevout.index = 0xffffffff;
    cb.vout.resize(1);
    cb.vout[0].value = 1;
    blk.m_txs.push_back(cb);
    blk.m_merkle_root = bch::coin::compute_merkle_root({bch::coin::compute_txid(blk.m_txs[0])});
    if (out)
        *out = blk;
    auto packed = pack(blk);
    return std::vector<unsigned char>(reinterpret_cast<const unsigned char*>(packed.data()),
                                      reinterpret_cast<const unsigned char*>(packed.data()) + packed.size());
}

uint64_t last_ping_nonce(const std::vector<Frame>& frames)
{
    uint64_t n = 0;
    for (const auto& f : frames)
        if (f.cmd == "ping")
            n = parse<p2p::message_ping>(f).m_nonce;
    return n;
}

// The driver connected to `peer` with compact blocks v1, the block relayed,
// and the run loop ended (the IO thread joined): the state at the drain.
struct WonBlockLeg {
    boost::asio::io_context ioc;
    DriverConfig cfg;
    bch::interfaces::Node coin;
    std::shared_ptr<Driver> d = make_driver(ioc, cfg, coin);
    TestPeer peer;
    BlockType blk;
    std::vector<unsigned char> bytes = one_tx_block_bytes(21, &blk);
    bool ready = false;

    WonBlockLeg()
    {
        std::atomic<int> hs{0};
        d->set_on_handshake([&] { ++hs; });
        {
            IoRunner run(ioc);
            on_io(ioc, [&] { d->connect(NetService("127.0.0.1", peer.port())); });
            if (!peer.accept_within(3s))
                return;
            Frame f;
            if (!peer.read_frame(f, 3s) || f.cmd != "version")
                return;
            peer.send_version_verack();
            if (!wait_for([&] { return hs.load() == 1; }, 3s))
                return;
            peer.send(p2p::message_sendcmpct::make_raw(false, uint64_t{1}));
            if (!compact_blocks_negotiated(ioc, *d))
                return;
            bool sent = false;
            on_io(ioc, [&] { sent = d->submit_block_raw(bytes); });
            if (!sent)
                return;
        }   // ioc stopped, IO thread joined
        d->set_on_handshake(nullptr);
        ready = true;
    }

    bool drain(std::chrono::milliseconds limit)
    {
        core::coin::WonBlockPosts posts;
        return core::coin::drain_won_block_posts(ioc, posts, [this] { return !d->won_block_waiting(); }, limit);
    }

    ~WonBlockLeg()
    {
        d->stop();
        d->disconnect();
        ioc.restart();
        ioc.run_for(100ms);
    }
};

using WonState = core::coin::WonBlockDelivery::State;
using Clock = std::chrono::steady_clock;

void AGetblocktxnIsAnsweredBeforeTheDrainEnds()
{
    WonBlockLeg leg;
    CHECK(leg.ready);
    if (!leg.ready)
        return;
    const uint256 h = hash_of(leg.blk);
    const auto t0 = Clock::now();
    std::atomic<long long> second_pong_at{-1};
    std::atomic<bool> got_blocktxn{false};
    std::thread script([&] {
        const auto first = leg.peer.read_until("ping");   // cmpctblock, ping
        if (count_cmd(first, "cmpctblock") != 1)
            return;
        bch::coin::BlockTransactionsRequest req;
        req.blockhash = h;
        req.indexes = {0};
        leg.peer.send(p2p::message_getblocktxn::make_raw(req));
        leg.peer.send(p2p::message_pong::make_raw(last_ping_nonce(first)));
        std::this_thread::sleep_for(300ms);   // the peer is busy
        const auto second = leg.peer.read_until("ping");   // blocktxn, ping
        got_blocktxn = count_cmd(second, "blocktxn") == 1;
        if (count_cmd(second, "ping") == 0)
            return;
        second_pong_at = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count();
        leg.peer.send(p2p::message_pong::make_raw(last_ping_nonce(second)));
    });
    const bool drained = leg.drain(5s);
    const long long end = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count();
    script.join();
    CHECK(drained);
    CHECK(got_blocktxn.load());
    CHECK(second_pong_at.load() >= 0);
    CHECK(end >= second_pong_at.load());   // not before the pong to the ping after the answer
    CHECK(leg.d->won_block_state() == WonState::Delivered);
}

// A getdata for the won block is answered from the bytes sent, once per
// connection; a getdata for another hash and a second one for the block are
// not (and get no ping).
void AGetdataForTheWonBlockIsAnsweredOnce()
{
    WonBlockLeg leg;
    CHECK(leg.ready);
    if (!leg.ready)
        return;
    const uint256 h = hash_of(leg.blk);
    std::atomic<long> other_blocks{-1}, other_pings{-1}, blocks{-1};
    std::thread script([&] {
        const auto first = leg.peer.read_until("ping");   // cmpctblock, ping
        const std::vector<p2p::inventory_type> other{
            p2p::inventory_type(p2p::inventory_type::block, uint256S("5151"))};
        leg.peer.send(p2p::message_getdata::make_raw(other));
        const auto ignored = leg.peer.drain(400ms);
        other_blocks = static_cast<long>(count_cmd(ignored, "block"));
        other_pings = static_cast<long>(count_cmd(ignored, "ping"));
        const std::vector<p2p::inventory_type> want{
            p2p::inventory_type(p2p::inventory_type::block, h)};
        leg.peer.send(p2p::message_getdata::make_raw(want));
        leg.peer.send(p2p::message_getdata::make_raw(want));
        leg.peer.send(p2p::message_pong::make_raw(last_ping_nonce(first)));
        const auto second = leg.peer.read_until("ping");
        blocks = static_cast<long>(count_cmd(second, "block"));
        if (count_cmd(second, "ping") > 0)
            leg.peer.send(p2p::message_pong::make_raw(last_ping_nonce(second)));
    });
    const bool drained = leg.drain(5s);
    script.join();
    CHECK(drained);
    CHECK(other_blocks.load() == 0);
    CHECK(other_pings.load() == 0);
    CHECK(blocks.load() == 1);
    CHECK(leg.d->won_block_state() == WonState::Delivered);
}

// Each relay of a block opens one answer to getblocktxn and one to getdata
// (relayed_block_answers.hpp).
void EachRelayOpensOneAnswerToEachRequest()
{
    WonBlockLeg leg;
    CHECK(leg.ready);
    if (!leg.ready)
        return;
    leg.ioc.restart();
    IoRunner run(leg.ioc);
    BlockType blocks[2];
    const std::vector<unsigned char> bytes[] = {one_tx_block_bytes(31, &blocks[0]), one_tx_block_bytes(32, &blocks[1])};
    bitcoin_family::test::RelayedBlockPeer p;
    p.relay = [&](int b) { on_io(leg.ioc, [&] { leg.d->submit_block_raw(bytes[b]); }); };
    p.relay_full = [&](int b) { on_io(leg.ioc, [&] { leg.d->submit_block_full(bytes[b]); }); };
    p.getblocktxn = [&](int b, std::vector<uint32_t> indexes) {
        bch::coin::BlockTransactionsRequest req;
        req.blockhash = hash_of(blocks[b]);
        req.indexes = std::move(indexes);
        leg.peer.send(p2p::message_getblocktxn::make_raw(req));
    };
    p.getdata = [&](int b, int times) {
        leg.peer.send(p2p::message_getdata::make_raw(std::vector<p2p::inventory_type>(
            static_cast<size_t>(times), p2p::inventory_type(p2p::inventory_type::block, hash_of(blocks[b])))));
    };
    uint64_t ping = 0, fence = 0;
    p.pong = [&] { leg.peer.send(p2p::message_pong::make_raw(ping)); };
    p.sent = [&] {
        leg.peer.send(p2p::message_ping::make_raw(++fence));
        bitcoin_family::test::Commands out;
        Frame f;
        while (leg.peer.read_frame(f, 30s)) {
            if (f.cmd == "pong")
                return out;
            if (f.cmd == "ping")
                ping = parse<p2p::message_ping>(f).m_nonce;
            out.push_back(f.cmd);
        }
        out.push_back("no answer to the ping");
        return out;
    };
    p.waiting = [&] {
        bool waits = false;
        on_io(leg.ioc, [&] { waits = leg.d->won_block_waiting(); });
        return waits;
    };
    for (const auto& c : bitcoin_family::test::relayed_block_answers(p))
        if (!c.ok) {
            std::cerr << "FAIL: " << c.what << "\n";
            ++failures;
        }
}

void APeerThatNeverAnswersEndsTheDrainAtTheLimit()
{
    WonBlockLeg leg;
    CHECK(leg.ready);
    if (!leg.ready)
        return;
    std::thread script([&] {
        const auto first = leg.peer.drain(200ms);
        // A pong, but to another ping (a keepalive): it does not count.
        leg.peer.send(p2p::message_pong::make_raw(last_ping_nonce(first) + 1));
    });
    const auto t0 = Clock::now();
    const bool drained = leg.drain(600ms);
    const auto took = Clock::now() - t0;
    script.join();
    CHECK(!drained);
    CHECK(took >= 600ms);
    CHECK(leg.d->won_block_waiting());
    const std::string line = leg.d->won_block_wait_text();
    CHECK(line.find(hash_of(leg.blk).GetHex()) != std::string::npos);
    CHECK(line.find("127.0.0.1:" + std::to_string(leg.peer.port())) != std::string::npos);
}

void ADisconnectIsNotADelivery()
{
    WonBlockLeg leg;
    CHECK(leg.ready);
    if (!leg.ready)
        return;
    std::thread script([&] {
        leg.peer.drain(200ms);
        boost::system::error_code ec;
        leg.peer.s.close(ec);   // gone before it answered
    });
    const auto t0 = Clock::now();
    const bool drained = leg.drain(5s);
    script.join();
    CHECK(drained);
    CHECK(Clock::now() - t0 < 4s);
    CHECK(leg.d->won_block_state() == WonState::NotDelivered);
}

} // namespace

int run_coin_pool_driver_checks()
{
    failures = 0;
    QuietLog quiet;
    HandshakeIsNotATcpConnect();
    PooledDriverFetchesWhatTheFilterWants();
    RelayReportsWhetherItWasSent();
    AGetblocktxnIsAnsweredBeforeTheDrainEnds();
    AGetdataForTheWonBlockIsAnsweredOnce();
    EachRelayOpensOneAnswerToEachRequest();
    APeerThatNeverAnswersEndsTheDrainAtTheLimit();
    ADisconnectIsNotADelivery();
    if (failures == 0)
        std::cout << "coin_pool_driver_kat_test: ALL PASS\n";
    else
        std::cerr << "coin_pool_driver_kat_test: " << failures << " FAILURE(S)\n";
    return failures;
}
