// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// won_block_stop_test.cpp -- a won block at the DGB stop
// (core/coin/won_block_drain.hpp; rides dgb_work_source_test).
//
//   (1) make_io_relay holds a count until its handler ran: a relay queued
//       from another thread when the run loop stopped runs in the drain; one
//       destroyed without running, or one that reached no coin peer, names
//       the block in an ERROR; the block is named by its header's SHA256d.
//   (2) The pooled coin driver (dgb::coin::DgbPoolPeer over the real NodeP2P)
//       relays a block to a peer on 127.0.0.1, and the drain waits for the
//       peer's answer to the ping after it (ported from BCH's WonBlockLeg):
//       a getblocktxn is answered and the drain ends only after the pong to
//       the ping after that answer; a getdata of MSG_WITNESS_BLOCK for the
//       block is answered once from the bytes sent, MSG_BLOCK or another hash
//       is ignored with no ping; a pong to another nonce ends the drain at the
//       limit with a line naming block and peer; a disconnect is
//       NotDelivered; a pin's full block is followed by the ping too.
//   (3) main_dgb's stop: the constants and the watch, the pools joined, then
//       the drain, then the flush, then the submitblock thread closed and the
//       coin peers dropped (code lines, not comments).
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <fstream>
#include <functional>
#include <future>
#include <memory>
#include <span>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>
#include <boost/log/expressions.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/make_shared.hpp>
#include <boost/shared_ptr.hpp>

#include <core/coin/won_block_drain.hpp>
#include <core/hash.hpp>
#include <core/pow.hpp>
#include <core/socket.hpp>   // core::Packet (the wire framing)
#include <impl/dgb/config_coin.hpp>
#include <impl/dgb/coin/coin_peer_pool_p2p.hpp>
#include <impl/dgb/coin/node_interface.hpp>
#include <impl/dgb/coin/p2p_node.hpp>
#include <impl/dgb/coin/stratum_won_block.hpp>
#include <impl/dgb/coin/won_block_hash.hpp>
#include <impl/bitcoin_family/test/relayed_block_answers.hpp>

#ifndef DGB_MAIN_SRC
#error "DGB_MAIN_SRC must be defined by CMake to the path of src/c2pool/main_dgb.cpp"
#endif

namespace {

using boost::asio::ip::tcp;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using WonState = core::coin::WonBlockDelivery::State;
namespace p2p = dgb::coin::p2p;
using dgb::coin::BlockHeaderType;
using dgb::coin::BlockType;
using dgb::coin::MutableTransaction;

const std::vector<std::byte> kMagic{std::byte{0xfa}, std::byte{0xc3}, std::byte{0xb6}, std::byte{0xda}};

// Every log line from construction on (logging on meanwhile).
class LogCapture {
public:
    LogCapture() : m_was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(true);
        auto backend = boost::make_shared<boost::log::sinks::text_ostream_backend>();
        backend->add_stream(m_os);
        backend->auto_flush(true);
        m_sink = boost::make_shared<Sink>(backend);
        m_sink->set_formatter(boost::log::expressions::stream << boost::log::expressions::smessage);
        boost::log::core::get()->add_sink(m_sink);
    }
    ~LogCapture()
    {
        boost::log::core::get()->remove_sink(m_sink);
        boost::log::core::get()->set_logging_enabled(m_was);
    }
    bool has(const std::string& needle)
    {
        auto backend = m_sink->locked_backend();
        return m_os->str().find(needle) != std::string::npos;
    }

private:
    using Sink = boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>;
    bool m_was;
    boost::shared_ptr<std::ostringstream> m_os = boost::make_shared<std::ostringstream>();
    boost::shared_ptr<Sink> m_sink;
};

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

/// A block of one coinbase that carries a witness, as a DGB won block does
/// (the P2Pool reserved value): its bytes are the witness serialization.
std::vector<unsigned char> witness_block_bytes(uint32_t salt, BlockType* out = nullptr)
{
    MutableTransaction cb;
    cb.vin.resize(1);
    cb.vin[0].prevout.hash.SetNull();
    cb.vin[0].prevout.index = 0xffffffffu;
    cb.vin[0].sequence = 0xffffffffu;
    cb.vin[0].scriptWitness.stack.assign(1, std::vector<unsigned char>(32, 0x50));
    cb.vout.resize(1);
    cb.vout[0].value = 72000000000;
    BlockType blk;
    blk.m_version = 0x20000202;
    blk.m_previous_block = uint256S("1111");
    blk.m_timestamp = 1790000000 + salt;
    blk.m_bits = 0x207fffff;
    blk.m_nonce = salt;
    blk.m_txs.push_back(cb);
    blk.m_merkle_root = dgb::coin::compute_txid(cb);
    if (out)
        *out = blk;
    auto packed = pack(blk);
    return std::vector<unsigned char>(reinterpret_cast<const unsigned char*>(packed.data()),
                                      reinterpret_cast<const unsigned char*>(packed.data()) + packed.size());
}

/// The block id NodeP2P gives a block it sends: SHA256d of the packed header.
uint256 hash_of(const BlockType& b)
{
    auto packed = pack(static_cast<const BlockHeaderType&>(b));
    return Hash(packed.get_span());
}

// ── (1) the relay's hold ───────────────────────────────────────────────

// CoinPool::submit_block_p2p_raw's shape: the coin peers the block was
// written to.
struct CountingDriver {
    std::atomic<int> calls{0};
    size_t peers = 1;
    size_t submit_block_p2p_raw(const std::vector<unsigned char>&)
    {
        ++calls;
        return peers;
    }
};

// ── (2) the scripted peer ──────────────────────────────────────────────

/// What NodeP2P<Config> needs of its config: coin()->m_p2p (the magic).
class TestConfig {
public:
    struct CoinPart {
        dgb::config::P2PData m_p2p;
        dgb::config::RPCData m_rpc;
    };
    TestConfig() { m_coin.m_p2p.prefix = kMagic; }
    CoinPart* coin() { return &m_coin; }
    const CoinPart* coin() const { return &m_coin; }

private:
    CoinPart m_coin;
};
using Driver = p2p::NodeP2P<TestConfig>;
using PooledPeer = dgb::coin::DgbPoolPeer<TestConfig>;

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
    const auto end = Clock::now() + limit;
    while (Clock::now() < end) {
        if (pred())
            return true;
        std::this_thread::sleep_for(10ms);
    }
    return pred();
}

struct Frame {
    std::string cmd;
    std::vector<unsigned char> payload;
};

// The coin peer: a 127.0.0.1 socket read and written synchronously, framed
// like the driver (magic, command, length, checksum).
struct TestPeer {
    boost::asio::io_context io;
    tcp::acceptor lis{io, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0)};
    tcp::socket s{io};
    uint16_t port() const { return lis.local_endpoint().port(); }

    bool accept_within(std::chrono::milliseconds limit)
    {
        boost::system::error_code ec;
        lis.non_blocking(true, ec);
        const auto end = Clock::now() + limit;
        while (Clock::now() < end) {
            lis.accept(s, ec);
            if (!ec) {
                s.non_blocking(true, ec);
                return true;
            }
            std::this_thread::sleep_for(10ms);
        }
        return false;
    }

    bool read_exact(unsigned char* out, size_t n, Clock::time_point end)
    {
        size_t got = 0;
        boost::system::error_code ec;
        while (got < n) {
            const size_t k = s.read_some(boost::asio::buffer(out + got, n - got), ec);
            if (ec == boost::asio::error::would_block || ec == boost::asio::error::try_again) {
                if (Clock::now() >= end)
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
        const auto end = Clock::now() + limit;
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
        const auto end = Clock::now() + limit;
        while (Clock::now() < end) {
            Frame f;
            if (read_frame(f, std::chrono::duration_cast<std::chrono::milliseconds>(end - Clock::now())))
                out.push_back(std::move(f));
        }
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
        constexpr uint64_t services = 1 | (1 << 3);   // NODE_NETWORK | NODE_WITNESS
        send(p2p::message_version::make_raw(
            70019, services, static_cast<uint64_t>(std::time(nullptr)),
            addr_t{services, NetService{"127.0.0.1", 12024}},
            addr_t{services, NetService{"127.0.0.1", 12024}}, 0x5eedf00dULL, "/test-peer:0.1/", 100));
        send(p2p::message_verack::make_raw());
    }
};

size_t count_cmd(const std::vector<Frame>& frames, const std::string& cmd)
{
    size_t n = 0;
    for (const auto& f : frames)
        n += f.cmd == cmd;
    return n;
}

uint64_t nonce_of(const Frame& f)
{
    uint64_t n = 0;
    if (f.payload.size() >= 8)
        std::memcpy(&n, f.payload.data(), 8);
    return n;
}

uint64_t last_ping_nonce(const std::vector<Frame>& frames)
{
    uint64_t n = 0;
    for (const auto& f : frames)
        if (f.cmd == "ping")
            n = nonce_of(f);
    return n;
}

const Frame* first_cmd(const std::vector<Frame>& frames, const std::string& cmd)
{
    for (const auto& f : frames)
        if (f.cmd == cmd)
            return &f;
    return nullptr;
}

// The pooled driver connected to `peer` (compact blocks v2 unless the pin's
// full-block relay), the block relayed, and the run loop ended (the io thread
// joined): the state at the drain.
struct WonBlockLeg {
    boost::asio::io_context ioc;
    TestConfig cfg;
    TestPeer peer;
    BlockType blk;
    std::vector<unsigned char> bytes = witness_block_bytes(21, &blk);
    std::unique_ptr<PooledPeer> pp;
    Driver* drv = nullptr;   // the slot's driver (set on the io thread)
    bool ready = false;

    explicit WonBlockLeg(bool full_block_relay = false)
    {
        IoRunner run(ioc);
        on_io(ioc, [&] {
            pp = std::make_unique<PooledPeer>(&ioc, &cfg, NetService("127.0.0.1", peer.port()),
                                            dgb::coin::PoolPeerHooks{}, "DGB-KAT",
                                            [this, full_block_relay](Driver& d) {
                                                drv = &d;
                                                if (full_block_relay)
                                                    d.set_full_block_relay(true);
                                            });
        });
        if (!peer.accept_within(3s))
            return;
        Frame f;
        if (!peer.read_frame(f, 3s) || f.cmd != "version")
            return;
        peer.send_version_verack();
        const bool hs = wait_for([&] {
            bool h = false;
            on_io(ioc, [&] { h = pp->handshaked(); });
            return h;
        }, 3s);
        if (!hs)
            return;
        if (!full_block_relay)
            peer.send(p2p::message_sendcmpct::make_raw(false, uint64_t{2}));
        peer.drain(300ms);   // verack, sendheaders, sendcmpct, feefilter
        bool sent = false;
        on_io(ioc, [&] { sent = pp->relay_block(bytes); });
        ready = sent;
    }   // ioc stopped, io thread joined

    bool drain(std::chrono::milliseconds limit)
    {
        core::coin::WonBlockPosts posts;
        return core::coin::drain_won_block_posts(ioc, posts, [this] { return !pp->won_block_waiting(); }, limit);
    }

    ~WonBlockLeg()
    {
        if (drv)
            drv->disconnect();   // the io thread is joined: called here directly
        pp.reset();   // the slot goes: the driver is stopped
        ioc.restart();
        ioc.run_for(100ms);
    }
};

// ── (3) main_dgb's source ──────────────────────────────────────────────

std::string read_file(const char* path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// The source without its comments (string and character literals kept
// whole), so a pin matches code only.
std::string code_only(const std::string& s)
{
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (c == '"' || c == '\'') {
            const size_t start = i;
            for (++i; i < s.size() && s[i] != c; ++i)
                if (s[i] == '\\')
                    ++i;
            out.append(s, start, i - start + 1);
            continue;
        }
        if (c == '/' && i + 1 < s.size() && s[i + 1] == '/') {
            while (i < s.size() && s[i] != '\n')
                ++i;
            out += '\n';
            continue;
        }
        if (c == '/' && i + 1 < s.size() && s[i + 1] == '*') {
            const size_t end = s.find("*/", i + 2);
            i = end == std::string::npos ? s.size() : end + 1;
            out += ' ';
            continue;
        }
        out += c;
    }
    return out;
}

size_t count_of(const std::string& hay, const std::string& needle)
{
    size_t n = 0;
    for (size_t at = hay.find(needle); at != std::string::npos; at = hay.find(needle, at + needle.size()))
        ++n;
    return n;
}

} // namespace

// (1) A relay queued from the think thread when the run loop had stopped:
// it runs in the drain, and the count is 0 after.
TEST(DgbWonBlockStop, ARelayQueuedAtTheStopRunsInTheDrain)
{
    boost::asio::io_context ioc;
    core::coin::WonBlockPosts posts;
    auto driver = std::make_shared<CountingDriver>();
    auto relay = dgb::coin::make_io_relay(ioc, driver, /*no_p2p_relay=*/false, posts);
    const auto block = witness_block_bytes(1);
    bool handed = false;
    std::thread([&] { handed = relay(block); }).join();
    ioc.stop();
    EXPECT_TRUE(handed);
    ASSERT_EQ(posts.pending(), 1);
    EXPECT_EQ(driver->calls.load(), 0);

    LogCapture log;
    EXPECT_TRUE(core::coin::drain_won_block_posts(ioc, posts, {}, 2s));
    EXPECT_EQ(driver->calls.load(), 1);
    EXPECT_EQ(posts.pending(), 0);
    EXPECT_FALSE(log.has("dropped without running"));
    EXPECT_FALSE(log.has("no coin peer took the block"));
}

// A relay that never runs (no drain: ~io_context destroys it) names the block.
TEST(DgbWonBlockStop, ARelayThatNeverRunsNamesTheBlock)
{
    core::coin::WonBlockPosts posts;
    auto driver = std::make_shared<CountingDriver>();
    const auto block = witness_block_bytes(2);
    LogCapture log;
    {
        boost::asio::io_context ioc;
        auto relay = dgb::coin::make_io_relay(ioc, driver, /*no_p2p_relay=*/false, posts);
        std::thread([&] { relay(block); }).join();
        ioc.stop();
        ASSERT_EQ(posts.pending(), 1);
    }
    EXPECT_EQ(driver->calls.load(), 0);
    EXPECT_EQ(posts.pending(), 0);
    EXPECT_TRUE(log.has("won-block relay of block " + dgb::coin::won_block_hash_hex(block)
                        + " dropped without running"));
}

// A relay that ran but whose pool had no coin peer for it names the block;
// --no-p2p-relay or no driver holds nothing.
TEST(DgbWonBlockStop, ARelayThatReachedNoPeerNamesTheBlock)
{
    boost::asio::io_context ioc;
    core::coin::WonBlockPosts posts;
    auto driver = std::make_shared<CountingDriver>();
    driver->peers = 0;
    std::shared_ptr<CountingDriver> none;
    const auto block = witness_block_bytes(3);
    LogCapture log;
    EXPECT_FALSE(dgb::coin::make_io_relay(ioc, driver, /*no_p2p_relay=*/true, posts)(block));
    EXPECT_FALSE(dgb::coin::make_io_relay(ioc, none, /*no_p2p_relay=*/false, posts)(block));
    EXPECT_EQ(posts.pending(), 0);
    std::thread([&] { dgb::coin::make_io_relay(ioc, driver, /*no_p2p_relay=*/false, posts)(block); }).join();
    ioc.stop();
    EXPECT_TRUE(core::coin::drain_won_block_posts(ioc, posts, {}, 2s));
    EXPECT_EQ(driver->calls.load(), 1);
    EXPECT_TRUE(log.has("won-block relay of block " + dgb::coin::won_block_hash_hex(block)
                        + " ran, but no coin peer took the block"));
}

// The name is the DGB block id: SHA256d of the 80-byte header (params.hpp
// block_hash_func), the hash the coin driver gives the block it sends.
TEST(DgbWonBlockStop, TheBlockIsNamedByItsHeaderHash)
{
    BlockType blk;
    const auto bytes = witness_block_bytes(4, &blk);
    ASSERT_GT(bytes.size(), 80u);
    EXPECT_EQ(dgb::coin::won_block_hash_hex(bytes), hash_of(blk).GetHex());
    EXPECT_EQ(dgb::coin::won_block_hash_hex(bytes),
              core::pow::sha256d(std::span<const unsigned char>(bytes.data(), 80)).GetHex());
    EXPECT_EQ(dgb::coin::won_block_hash_hex(std::vector<unsigned char>(79)), "?");
}

// (2) A peer that lacks a transaction asks getblocktxn before it answers the
// ping; the drain ends only after the pong to the ping after our answer.
TEST(DgbWonBlockDelivery, AGetblocktxnIsAnsweredBeforeTheDrainEnds)
{
    QuietLog quiet;
    WonBlockLeg leg;
    ASSERT_TRUE(leg.ready);
    const uint256 h = hash_of(leg.blk);
    const auto t0 = Clock::now();
    std::atomic<long long> second_pong_at{-1};
    std::atomic<bool> got_blocktxn{false};
    std::thread script([&] {
        const auto first = leg.peer.drain(300ms);   // cmpctblock, ping
        if (count_cmd(first, "cmpctblock") != 1)
            return;
        dgb::coin::BlockTransactionsRequest req;
        req.blockhash = h;
        req.indexes = {0};
        leg.peer.send(p2p::message_getblocktxn::make_raw(req));
        leg.peer.send(p2p::message_pong::make_raw(last_ping_nonce(first)));
        std::this_thread::sleep_for(300ms);   // the peer is busy
        const auto second = leg.peer.drain(300ms);   // blocktxn, ping
        got_blocktxn = count_cmd(second, "blocktxn") == 1;
        if (count_cmd(second, "ping") == 0)
            return;
        second_pong_at = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count();
        leg.peer.send(p2p::message_pong::make_raw(last_ping_nonce(second)));
    });
    const bool drained = leg.drain(5s);
    const long long end = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count();
    script.join();
    EXPECT_TRUE(drained);
    EXPECT_TRUE(got_blocktxn.load());
    ASSERT_GE(second_pong_at.load(), 0) << "the peer never saw the ping after our answer";
    EXPECT_GE(end, second_pong_at.load()) << "the drain ended before the pong to the ping after the answer";
    EXPECT_EQ(leg.pp->driver().won_block_state(), WonState::Delivered);
}

// A getdata of MSG_WITNESS_BLOCK for the won block is answered from the bytes
// sent, once per connection; MSG_BLOCK for it, another hash, and a second
// request are not, and get no ping.
TEST(DgbWonBlockDelivery, AWitnessGetdataForTheWonBlockIsAnsweredOnce)
{
    QuietLog quiet;
    WonBlockLeg leg;
    ASSERT_TRUE(leg.ready);
    const uint256 h = hash_of(leg.blk);
    std::atomic<long> other_blocks{-1}, other_pings{-1}, plain_blocks{-1}, plain_pings{-1}, blocks{-1};
    std::atomic<bool> same_bytes{false};
    std::thread script([&] {
        const auto first = leg.peer.drain(300ms);   // cmpctblock, ping
        leg.peer.send(p2p::message_getdata::make_raw(std::vector<p2p::inventory_type>{
            p2p::inventory_type(p2p::inventory_type::witness_block, uint256S("5151"))}));
        const auto other = leg.peer.drain(400ms);
        other_blocks = static_cast<long>(count_cmd(other, "block"));
        other_pings = static_cast<long>(count_cmd(other, "ping"));
        leg.peer.send(p2p::message_getdata::make_raw(std::vector<p2p::inventory_type>{
            p2p::inventory_type(p2p::inventory_type::block, h)}));
        const auto plain = leg.peer.drain(400ms);
        plain_blocks = static_cast<long>(count_cmd(plain, "block"));
        plain_pings = static_cast<long>(count_cmd(plain, "ping"));
        const std::vector<p2p::inventory_type> want{p2p::inventory_type(p2p::inventory_type::witness_block, h)};
        leg.peer.send(p2p::message_getdata::make_raw(want));
        leg.peer.send(p2p::message_getdata::make_raw(want));
        leg.peer.send(p2p::message_pong::make_raw(last_ping_nonce(first)));
        const auto second = leg.peer.drain(600ms);
        blocks = static_cast<long>(count_cmd(second, "block"));
        if (const Frame* b = first_cmd(second, "block"))
            same_bytes = b->payload == leg.bytes;
        if (count_cmd(second, "ping") > 0)
            leg.peer.send(p2p::message_pong::make_raw(last_ping_nonce(second)));
    });
    const bool drained = leg.drain(5s);
    script.join();
    EXPECT_TRUE(drained);
    EXPECT_EQ(other_blocks.load(), 0) << "another hash was served";
    EXPECT_EQ(other_pings.load(), 0);
    EXPECT_EQ(plain_blocks.load(), 0) << "MSG_BLOCK was served the witness bytes";
    EXPECT_EQ(plain_pings.load(), 0);
    EXPECT_EQ(blocks.load(), 1) << "the won block was not served exactly once";
    EXPECT_TRUE(same_bytes.load()) << "the served body is not the bytes sent";
    EXPECT_EQ(leg.pp->driver().won_block_state(), WonState::Delivered);
}

// A pong to another nonce (a keepalive) does not count: the drain ends at the
// limit, and the line main logs names the block and the peer.
TEST(DgbWonBlockDelivery, APeerThatNeverAnswersEndsTheDrainAtTheLimit)
{
    QuietLog quiet;
    WonBlockLeg leg;
    ASSERT_TRUE(leg.ready);
    std::thread script([&] {
        const auto first = leg.peer.drain(200ms);
        leg.peer.send(p2p::message_pong::make_raw(last_ping_nonce(first) + 1));
    });
    const auto t0 = Clock::now();
    const bool drained = leg.drain(600ms);
    const auto took = Clock::now() - t0;
    script.join();
    EXPECT_FALSE(drained);
    EXPECT_GE(took, 600ms);
    EXPECT_TRUE(leg.pp->won_block_waiting()) << "the pool's view of the driver";
    const std::string line = leg.pp->won_block_wait_text();
    EXPECT_NE(line.find(hash_of(leg.blk).GetHex()), std::string::npos) << line;
    EXPECT_NE(line.find("127.0.0.1:" + std::to_string(leg.peer.port())), std::string::npos) << line;
}

// A peer gone before it answered: NotDelivered, an ERROR names the block and
// the peer, and the drain does not wait for it.
TEST(DgbWonBlockDelivery, ADisconnectIsNotDelivered)
{
    LogCapture log;
    WonBlockLeg leg;
    ASSERT_TRUE(leg.ready);
    std::thread script([&] {
        leg.peer.drain(200ms);
        boost::system::error_code ec;
        leg.peer.s.close(ec);
    });
    const auto t0 = Clock::now();
    const bool drained = leg.drain(5s);
    script.join();
    EXPECT_TRUE(drained);
    EXPECT_LT(Clock::now() - t0, 4s);
    EXPECT_EQ(leg.pp->driver().won_block_state(), WonState::NotDelivered);
    EXPECT_TRUE(log.has("won block " + hash_of(leg.blk).GetHex() + " not delivered to 127.0.0.1:"
                        + std::to_string(leg.peer.port())));
}

// A pin gets the won block in full (set_full_block_relay); the ping follows it.
TEST(DgbWonBlockDelivery, APinsFullBlockIsFollowedByThePing)
{
    QuietLog quiet;
    WonBlockLeg leg(/*full_block_relay=*/true);
    ASSERT_TRUE(leg.ready);
    std::atomic<bool> got_block{false};
    std::atomic<bool> ping_after{false};
    std::thread script([&] {
        const auto first = leg.peer.drain(300ms);
        size_t block_at = first.size(), ping_at = first.size();
        for (size_t i = 0; i < first.size(); ++i) {
            if (first[i].cmd == "block" && block_at == first.size())
                block_at = i;
            if (first[i].cmd == "ping")
                ping_at = i;
        }
        got_block = block_at < first.size() && first[block_at].payload == leg.bytes;
        ping_after = block_at < ping_at && ping_at < first.size();
        if (ping_at < first.size())
            leg.peer.send(p2p::message_pong::make_raw(nonce_of(first[ping_at])));
    });
    const bool drained = leg.drain(5s);
    script.join();
    EXPECT_TRUE(drained);
    EXPECT_TRUE(got_block.load());
    EXPECT_TRUE(ping_after.load()) << "no ping after the block";
    EXPECT_EQ(leg.pp->driver().won_block_state(), WonState::Delivered);
}

// A compact block the peer rebuilds from its own mempool: it asks for
// nothing, and its pong to the ping after the compact block alone delivers
// the block.
TEST(DgbWonBlockDelivery, ACompactBlockRebuiltFromTheMempoolIsDeliveredByThePong)
{
    QuietLog quiet;
    WonBlockLeg leg;
    ASSERT_TRUE(leg.ready);
    std::atomic<bool> ping_after{false};
    std::thread script([&] {
        const auto first = leg.peer.drain(300ms);
        size_t cmpct_at = first.size(), ping_at = first.size();
        for (size_t i = 0; i < first.size(); ++i) {
            if (first[i].cmd == "cmpctblock" && cmpct_at == first.size())
                cmpct_at = i;
            if (first[i].cmd == "ping")
                ping_at = i;
        }
        ping_after = cmpct_at < ping_at && ping_at < first.size();
        if (ping_at < first.size())
            leg.peer.send(p2p::message_pong::make_raw(nonce_of(first[ping_at])));
    });
    const auto t0 = Clock::now();
    const bool drained = leg.drain(5s);
    const auto took = Clock::now() - t0;
    script.join();
    EXPECT_TRUE(drained);
    EXPECT_LT(took, 4s);
    EXPECT_TRUE(ping_after.load()) << "no ping after the compact block";
    EXPECT_EQ(leg.pp->driver().won_block_state(), WonState::Delivered);
}

// We drop the connection ourselves (the pool's disconnect) before the pong:
// NotDelivered, nothing waits on the peer, and the ERROR names the block and
// the peer.
TEST(DgbWonBlockDelivery, OurDisconnectIsNotDelivered)
{
    LogCapture log;
    WonBlockLeg leg;
    ASSERT_TRUE(leg.ready);
    ASSERT_NE(leg.drv, nullptr);
    EXPECT_TRUE(leg.pp->won_block_waiting()) << "the ping after the block is not answered yet";
    leg.drv->disconnect();   // the io thread is joined: called here directly
    EXPECT_EQ(leg.pp->driver().won_block_state(), WonState::NotDelivered);
    EXPECT_FALSE(leg.pp->won_block_waiting());
    EXPECT_TRUE(log.has("won block " + hash_of(leg.blk).GetHex() + " not delivered to 127.0.0.1:"
                        + std::to_string(leg.peer.port())));
    EXPECT_TRUE(log.has("(disconnected)"));
}

// A second won block on the same connection: its witness getdata is answered
// with its own bytes (the first block's answer does not use up the second's),
// and the pong to the ping after that answer delivers it.
TEST(DgbWonBlockDelivery, ASecondWonBlockOnTheConnectionIsServedToo)
{
    QuietLog quiet;
    WonBlockLeg leg;
    ASSERT_TRUE(leg.ready);
    BlockType blk2;
    const std::vector<unsigned char> bytes2 = witness_block_bytes(22, &blk2);
    const uint256 h1 = hash_of(leg.blk);
    const uint256 h2 = hash_of(blk2);
    ASSERT_NE(h1, h2);
    const auto serve = [&leg](const uint256& h, const std::vector<unsigned char>& want,
                              std::atomic<long>& blocks, std::atomic<bool>& same) {
        leg.peer.drain(300ms);   // cmpctblock, ping
        leg.peer.send(p2p::message_getdata::make_raw(std::vector<p2p::inventory_type>{
            p2p::inventory_type(p2p::inventory_type::witness_block, h)}));
        const auto answer = leg.peer.drain(400ms);   // block, ping
        blocks = static_cast<long>(count_cmd(answer, "block"));
        if (const Frame* b = first_cmd(answer, "block"))
            same = b->payload == want;
        if (count_cmd(answer, "ping") > 0)
            leg.peer.send(p2p::message_pong::make_raw(last_ping_nonce(answer)));
    };
    std::atomic<long> blocks1{-1}, blocks2{-1};
    std::atomic<bool> same1{false}, same2{false};
    std::thread first([&] { serve(h1, leg.bytes, blocks1, same1); });
    const bool drained1 = leg.drain(5s);
    first.join();
    EXPECT_TRUE(drained1);
    EXPECT_EQ(blocks1.load(), 1);
    EXPECT_TRUE(same1.load());
    EXPECT_EQ(leg.pp->driver().won_block_state(), WonState::Delivered);

    bool sent2 = false;
    leg.ioc.restart();
    {
        IoRunner run(leg.ioc);
        on_io(leg.ioc, [&] { sent2 = leg.pp->relay_block(bytes2); });
    }   // ioc stopped, io thread joined
    ASSERT_TRUE(sent2);
    EXPECT_TRUE(leg.pp->won_block_waiting()) << "the second block waits for its own pong";
    std::thread second([&] { serve(h2, bytes2, blocks2, same2); });
    const bool drained2 = leg.drain(5s);
    second.join();
    EXPECT_TRUE(drained2);
    EXPECT_EQ(blocks2.load(), 1) << "the second won block was not served";
    EXPECT_TRUE(same2.load()) << "the served body is not the second block's bytes";
    EXPECT_EQ(leg.pp->driver().won_block_state(), WonState::Delivered);
}

// Each relay of a block opens one answer to getblocktxn and one to getdata
// (relayed_block_answers.hpp).
TEST(DgbWonBlockDelivery, EachRelayOpensOneAnswerToEachRequest)
{
    QuietLog quiet;
    WonBlockLeg leg;
    ASSERT_TRUE(leg.ready);
    leg.ioc.restart();
    IoRunner run(leg.ioc);
    BlockType blocks[2];
    const std::vector<unsigned char> bytes[] = {witness_block_bytes(31, &blocks[0]),
                                                witness_block_bytes(32, &blocks[1])};
    bitcoin_family::test::RelayedBlockPeer p;
    p.relay = [&](int b) { on_io(leg.ioc, [&] { leg.drv->submit_block_raw(bytes[b]); }); };
    p.relay_full = [&](int b) { on_io(leg.ioc, [&] { leg.drv->submit_block_full(bytes[b]); }); };
    p.getblocktxn = [&](int b, std::vector<uint32_t> indexes) {
        dgb::coin::BlockTransactionsRequest req;
        req.blockhash = hash_of(blocks[b]);
        req.indexes = std::move(indexes);
        leg.peer.send(p2p::message_getblocktxn::make_raw(req));
    };
    p.getdata = [&](int b, int times) {
        leg.peer.send(p2p::message_getdata::make_raw(std::vector<p2p::inventory_type>(
            static_cast<size_t>(times), p2p::inventory_type(p2p::inventory_type::witness_block, hash_of(blocks[b])))));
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
                ping = nonce_of(f);
            out.push_back(f.cmd);
        }
        out.push_back("no answer to the ping");
        return out;
    };
    p.waiting = [&] {
        bool waits = false;
        on_io(leg.ioc, [&] { waits = leg.drv->won_block_waiting(); });
        return waits;
    };
    for (const auto& c : bitcoin_family::test::relayed_block_answers(p))
        EXPECT_TRUE(c.ok) << c.what;
}

// (3) main_dgb's stop: the order itself, not only that the steps exist.
TEST(DgbWonBlockStop, MainDgbStopsInThatOrder)
{
    const std::string m = code_only(read_file(DGB_MAIN_SRC));
    ASSERT_FALSE(m.empty()) << DGB_MAIN_SRC;

    // The bounds and the watch: main_btc's, with a 2 s margin.
    for (const char* c : {"static core::ShutdownWatch g_shutdown_watch;",
                          "static constexpr auto COMPUTE_DEADLINE = std::chrono::seconds(10);",
                          "static constexpr auto WON_BLOCK_DRAIN_LIMIT = std::chrono::seconds(5);",
                          "static constexpr auto STOP_STEPS_MARGIN = std::chrono::seconds(2);",
                          "static constexpr std::chrono::milliseconds STOPPING_LIMIT =\n"
                          "    COMPUTE_DEADLINE + WON_BLOCK_DRAIN_LIMIT + STOP_STEPS_MARGIN;",
                          "static_assert(STOPPING_LIMIT < std::chrono::seconds(30));",
                          "static constexpr auto TEARDOWN_LIMIT = std::chrono::seconds(20);"})
        EXPECT_NE(m.find(c), std::string::npos) << c;

    // The stores-closed mark is the statement right before ioc: it runs after
    // ~io_context, which the node (and its store) can live until.
    const std::string mark_end = "} stores_closed_mark;";
    const auto mark = m.find("~StoresClosedMark() { g_shutdown_watch.stores_closed(); }");
    const auto mark_at = m.find(mark_end);
    const auto ioc_decl = m.find("io::io_context ioc;");
    ASSERT_NE(mark, std::string::npos);
    ASSERT_NE(mark_at, std::string::npos);
    ASSERT_NE(ioc_decl, std::string::npos);
    EXPECT_LT(mark, mark_at);
    EXPECT_EQ(m.find_first_not_of(" \t\r\n", mark_at + mark_end.size()), ioc_decl)
        << "the mark is not declared right before ioc";

    // One count for the relays, given to both arms.
    const auto posts = m.find("core::coin::WonBlockPosts won_block_posts;");
    ASSERT_NE(posts, std::string::npos);
    const std::string relay = "make_io_relay(ioc, coin_p2p, no_p2p_relay, won_block_posts)";
    EXPECT_EQ(count_of(m, relay), 2u) << "both arms relay through the held relay";
    EXPECT_LT(posts, m.find(relay));

    // After the run loop: the watch, the pools joined (or the exit), the
    // drain, the stores closing and the flush; only then the submitblock
    // thread closed, the report unbound, the coin peers dropped, the servers.
    const auto run = m.find("    ioc.run();");
    ASSERT_NE(run, std::string::npos);
    const std::vector<std::string> steps = {
        "g_shutdown_watch.start({STOPPING_LIMIT, TEARDOWN_LIMIT});",
        "if (!p2p_node.stop_for_teardown(COMPUTE_DEADLINE)) {",
        "std::_Exit(1);",
        "core::coin::drain_won_block_posts(ioc, won_block_posts, won_blocks_settled, WON_BLOCK_DRAIN_LIMIT)",
        "g_shutdown_watch.stores_closing();",
        "p2p_node.shutdown();",
        "won_block_rpc->close();",
        "if (found_block_report) *found_block_report = nullptr;",
        "if (coin_p2p) coin_p2p->stop();",
        "stratum_server.reset();",
        "web_server.reset();",
    };
    size_t at = run;
    for (const auto& step : steps) {
        const auto next = m.find(step, at);
        ASSERT_NE(next, std::string::npos) << step << " is missing or comes before the step above it";
        at = next + step.size();
    }
    EXPECT_EQ(count_of(m, "stop_for_teardown("), 1u);
    EXPECT_EQ(count_of(m, "drain_won_block_posts("), 1u);
    EXPECT_EQ(count_of(m, ".shutdown();"), 1u) << "the node is flushed once, at the stop";

    // The drain asks the coin peer pool, and names each waiting peer at the
    // limit.
    const auto settled = m.find("const auto won_blocks_settled = [&coin_p2p]()");
    ASSERT_NE(settled, std::string::npos);
    const auto settled_end = m.find("};", settled);
    ASSERT_NE(settled_end, std::string::npos);
    EXPECT_NE(m.substr(settled, settled_end - settled).find("!coin_p2p || coin_p2p->won_blocks_settled()"),
              std::string::npos);
    const auto drain = m.find("core::coin::drain_won_block_posts(", settled);
    const auto texts = m.find("coin_p2p->won_block_wait_texts()", drain);
    ASSERT_NE(texts, std::string::npos);
    EXPECT_LT(texts, m.find("g_shutdown_watch.stores_closing();", drain));
}
