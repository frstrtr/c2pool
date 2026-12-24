// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// won_block_delivery_test.cpp -- a won LTC or DOGE block at the stop
// (core/coin/won_block_drain.hpp; rides share_test).
//
// The coin-daemon P2P driver (ltc::coin::p2p::NodeP2P: LTC, DOGE, and the
// merged CoinBroadcaster's slots) sends a ping with a nonce of its own right
// after a won block, and a new one after each answer to a request for the
// block: getblocktxn, or a getdata of the type whose answer is the bytes
// sent, from the peer's services (MSG_MWEB_BLOCK from litecoind,
// MSG_WITNESS_BLOCK from namecoind, MSG_BLOCK from dogecoind), once per
// connection.
// The stop's drain ends at the pong of the last ping.
//
// Pinned over real sockets on 127.0.0.1, the driver's run loop ended before
// the drain (as at the stop):
//   (A) a HogEx block to a compact-v2 MWEB peer goes out as a full block; a
//       getdata(MSG_MWEB_BLOCK) for it is answered once; a getdata(MSG_BLOCK)
//       for it and one for another hash are not (and get no ping); the
//       drain ends at the pong to the ping after the answer;
//   (B) a compact block: getblocktxn is answered before the drain ends, and
//       the drain does not end before the pong to the ping after the answer;
//   (C) a DOGE driver: a full block; getdata(MSG_BLOCK) is answered once,
//       getdata(MSG_MWEB_BLOCK) is not;
//   (D) a pong to another ping does not end the wait: the drain ends at its
//       limit, and the wait's line names the block and the peer;
//   (E) a peer that disconnects first: not delivered, and the drain ends;
//   (F) the merged CoinBroadcaster: won_blocks_settled() and
//       won_block_wait_texts() see a slot that waits, and not one whose
//       connection ended;
//   (G) the block's name in the stop's lines: SHA256d of its 80-byte header;
//   (H) main_ltc.cpp: the three relays send at once on their own thread and
//       name a block no coin peer took; the drain runs after the block
//       relays' join and before the coin peers stop, inside STOPPING_LIMIT;
//   (I) after the answer, the connection works as before: the peer's ping is
//       answered, a pong to a keepalive ping and a second pong to the won
//       block's ping change nothing, and the connection stays up. (The
//       keepalive's pong was never checked; the idle timeout restarts on
//       every message, this pong included.)
//   (K) NMC: an AuxPoW block to a compact-v2 witness peer goes out whole; a
//       getdata(MSG_WITNESS_BLOCK) for it is answered once, one of the
//       MWEB type is not;
//   (L) the type follows the peer's services, not the slot's label: a
//       dogecoind peer under the label "tDOGE" gets its MSG_BLOCK answered;
//   (J) a won block's send off ioc and the connection's changes on ioc take
//       the driver's one lock: with it held, a send from another thread,
//       disconnect() and error() all wait.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <future>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

// config_coin.hpp first: coin_broadcaster.hpp names ltc::config without
// including it (its mains include it earlier).
#include <impl/ltc/config_coin.hpp>
#include <impl/ltc/coin/block.hpp>
#include <impl/ltc/coin/compact_blocks.hpp>
#include <impl/ltc/coin/node_interface.hpp>
#include <impl/ltc/coin/p2p_messages.hpp>
#include <impl/ltc/coin/p2p_node.hpp>
#include <impl/ltc/coin/transaction.hpp>
#include <impl/ltc/coin/won_block_hash.hpp>
#include <impl/bitcoin_family/test/relayed_block_answers.hpp>
#include <c2pool/merged/coin_broadcaster.hpp>
#include <core/coin/won_block_drain.hpp>
#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/packet.hpp>

namespace {

using boost::asio::ip::tcp;
using namespace std::chrono_literals;
namespace p2p = ltc::coin::p2p;
using ltc::coin::BlockType;
using ltc::coin::BlockHeaderType;
using ltc::coin::MutableTransaction;
using WonState = core::coin::WonBlockDelivery::State;
using Clock = std::chrono::steady_clock;

const std::vector<std::byte> kPrefix{std::byte{0xfb}, std::byte{0xc0}, std::byte{0xb6}, std::byte{0xdb}};
constexpr uint32_t MSG_BLOCK = 2;
constexpr uint32_t MSG_MWEB_BLOCK = 0x60000002;   // MSG_BLOCK | witness | MWEB flags
constexpr uint32_t MSG_WITNESS_BLOCK = 0x40000002;   // MSG_BLOCK | witness flag
constexpr uint64_t NODE_NETWORK = 1;
constexpr uint64_t NODE_WITNESS = 1 << 3;

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

/// What NodeP2P<Config> needs of its config: coin()->m_p2p.
class TestConfig {
public:
    struct CoinPart {
        ltc::config::P2PData m_p2p;
        ltc::config::RPCData m_rpc;
    };
    TestConfig() { m_coin.m_p2p.prefix = kPrefix; }
    CoinPart* coin() { return &m_coin; }
    const CoinPart* coin() const { return &m_coin; }

private:
    CoinPart m_coin;
};
using Driver = p2p::NodeP2P<TestConfig>;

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

// The coin daemon's side of one connection: frames read and written by the
// test's thread.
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
        if (std::memcmp(hdr, kPrefix.data(), 4) != 0)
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
        auto packet = core::Packet::from_message(kPrefix, msg);
        const auto sp = packet.get_span();
        boost::system::error_code ec;
        s.non_blocking(false, ec);
        boost::asio::write(s, boost::asio::buffer(sp.data(), sp.size()), ec);
        s.non_blocking(true, ec);
    }

    void send_version_verack(uint32_t version, uint64_t services)
    {
        send(p2p::message_version::make_raw(
            version, services, static_cast<uint64_t>(std::time(nullptr)),
            addr_t{services, NetService{"127.0.0.1", 9333}}, addr_t{services, NetService{"127.0.0.1", 9333}},
            0x5eedf00dULL, "/test-peer:0.1/", 100));
        send(p2p::message_verack::make_raw());
    }

    void close()
    {
        boost::system::error_code ec;
        s.shutdown(tcp::socket::shutdown_both, ec);
        s.close(ec);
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

size_t count_cmd(const std::vector<Frame>& frames, const std::string& cmd)
{
    size_t n = 0;
    for (const auto& f : frames)
        n += f.cmd == cmd;
    return n;
}

uint64_t last_ping_nonce(const std::vector<Frame>& frames)
{
    uint64_t n = 0;
    for (const auto& f : frames)
        if (f.cmd == "ping")
            n = parse<p2p::message_ping>(f).m_nonce;
    return n;
}

std::vector<unsigned char> payload_of(const std::vector<Frame>& frames, const std::string& cmd)
{
    for (const auto& f : frames)
        if (f.cmd == cmd)
            return f.payload;
    return {};
}

MutableTransaction a_tx(int64_t value, uint32_t index, uint8_t tag)
{
    MutableTransaction tx;
    tx.version = 1;
    tx.locktime = 0;
    ltc::coin::TxIn in;
    in.prevout.hash.SetNull();
    in.prevout.index = index;
    in.sequence = 0xffffffff;
    tx.vin.push_back(in);
    ltc::coin::TxOut out;
    out.value = value;
    out.scriptPubKey.m_data = {0x51, tag};
    tx.vout.push_back(out);
    return tx;
}

MutableTransaction a_hogex()
{
    MutableTransaction tx;
    tx.version = 2;
    tx.locktime = 0;
    tx.m_hogEx = true;
    ltc::coin::TxIn in;
    in.prevout.hash.SetHex("2222222222222222222222222222222222222222222222222222222222222222");
    in.prevout.index = 0;
    in.sequence = 0xffffffff;
    tx.vin.push_back(in);
    ltc::coin::TxOut out;
    out.value = 1000;
    out.scriptPubKey.m_data.assign(34, 0x33);
    out.scriptPubKey.m_data[0] = 0x58;
    out.scriptPubKey.m_data[1] = 0x20;
    tx.vout.push_back(out);
    return tx;
}

// A two-tx block; with a HogEx third and an MWEB part when `hogex`; with
// the AuxPoW version bit (0x100) when `auxpow` (the proof itself is not
// needed: a block that goes whole is not parsed).
BlockType a_block(uint32_t salt, bool hogex, bool auxpow = false)
{
    BlockType b;
    b.m_version = auxpow ? 0x20000100 : 0x20000000;
    b.m_previous_block.SetHex("11");
    b.m_timestamp = 1700000000 + salt;
    b.m_bits = 0x207fffff;
    b.m_nonce = salt;
    b.m_txs = {a_tx(5000000000LL, 0xffffffff, static_cast<uint8_t>(salt)), a_tx(100000, 1, 0x77)};
    if (hogex) {
        b.m_txs.push_back(a_hogex());
        b.m_mweb_raw.assign(64, 0xab);
    }
    return b;
}

std::vector<unsigned char> bytes_of(const BlockType& b)
{
    PackStream ps;
    ps << b;
    const auto sp = ps.get_span();
    return {reinterpret_cast<const unsigned char*>(sp.data()),
            reinterpret_cast<const unsigned char*>(sp.data()) + sp.size()};
}

uint256 hash_of(const BlockType& b)
{
    auto hdr = pack(static_cast<const BlockHeaderType&>(b));
    return Hash(hdr.get_span());
}

std::unique_ptr<RawMessage> getdata(uint32_t type, const uint256& h)
{
    return p2p::message_getdata::make_raw(
        {p2p::inventory_type(static_cast<p2p::inventory_type::inv_type>(type), h)});
}

struct LegSpec {
    std::string label = "LTC";
    uint32_t version = 70017;
    uint64_t services = NODE_NETWORK | NODE_WITNESS | ltc::coin::NODE_MWEB_SERVICE;
    bool cmpct_v2 = true;   // the peer sends sendcmpct(false, 2)
    bool hogex = true;
    bool auxpow = false;
};

// The driver connected to `peer`, the block relayed, and the run loop ended
// (the IO thread joined): the state at the stop's drain.
struct WonBlockLeg {
    QuietLog quiet;
    boost::asio::io_context ioc;
    TestConfig cfg;
    ltc::interfaces::Node coin;
    std::shared_ptr<Driver> d;
    TestPeer peer;
    BlockType blk;
    std::vector<unsigned char> bytes;
    std::vector<Frame> first;   // what the peer read after the relay
    bool ready = false;

    explicit WonBlockLeg(const LegSpec& spec, uint32_t salt = 21)
        : blk(a_block(salt, spec.hogex, spec.auxpow)), bytes(bytes_of(blk))
    {
        d = std::make_shared<Driver>(&ioc, &coin, &cfg, spec.label);
        d->set_lifetime(d);
        {
            IoRunner run(ioc);
            on_io(ioc, [&] { d->connect(NetService("127.0.0.1", peer.port())); });
            if (!peer.accept_within(3s))
                return;
            Frame f;
            if (!peer.read_frame(f, 3s) || f.cmd != "version")
                return;
            peer.send_version_verack(spec.version, spec.services);
            if (!wait_for([&] {
                    bool hs = false;
                    on_io(ioc, [&] { hs = d->is_handshake_complete(); });
                    return hs;
                }, 3s))
                return;
            if (spec.cmpct_v2)
                peer.send(p2p::message_sendcmpct::make_raw(false, uint64_t{2}));
            peer.drain(300ms);   // verack, sendheaders, sendcmpct, feefilter
            bool sent = false;
            on_io(ioc, [&] { sent = d->submit_block_raw(bytes); });
            if (!sent)
                return;
        }   // ioc stopped, IO thread joined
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

} // namespace

// (A) The mainnet path: a HogEx block, a compact-v2 MWEB peer.
TEST(LtcWonBlockDelivery, AHogexBlockGoesFullAndGetdataOfTheMwebTypeIsAnsweredOnce)
{
    WonBlockLeg leg(LegSpec{});
    ASSERT_TRUE(leg.ready);
    const uint256 h = hash_of(leg.blk);
    std::atomic<long> first_blocks{-1}, first_cmpct{-1}, first_pings{-1};
    std::atomic<long> wrong_blocks{-1}, wrong_pings{-1}, blocks{-1};
    std::vector<unsigned char> served;
    std::thread script([&] {
        const auto first = leg.peer.drain(300ms);   // block, ping
        first_blocks = static_cast<long>(count_cmd(first, "block"));
        first_cmpct = static_cast<long>(count_cmd(first, "cmpctblock"));
        first_pings = static_cast<long>(count_cmd(first, "ping"));
        // The witness-only type, and the MWEB type for another hash: not ours.
        leg.peer.send(getdata(MSG_BLOCK, h));
        leg.peer.send(getdata(MSG_MWEB_BLOCK, uint256S("5151")));
        const auto ignored = leg.peer.drain(400ms);
        wrong_blocks = static_cast<long>(count_cmd(ignored, "block"));
        wrong_pings = static_cast<long>(count_cmd(ignored, "ping"));
        leg.peer.send(getdata(MSG_MWEB_BLOCK, h));
        leg.peer.send(getdata(MSG_MWEB_BLOCK, h));
        leg.peer.send(p2p::message_pong::make_raw(last_ping_nonce(first)));
        const auto second = leg.peer.drain(600ms);
        blocks = static_cast<long>(count_cmd(second, "block"));
        served = payload_of(second, "block");
        if (count_cmd(second, "ping") > 0)
            leg.peer.send(p2p::message_pong::make_raw(last_ping_nonce(second)));
    });
    const bool drained = leg.drain(5s);
    script.join();
    EXPECT_TRUE(drained);
    EXPECT_EQ(first_blocks.load(), 1);
    EXPECT_EQ(first_cmpct.load(), 0) << "a v2 compact block cannot carry the MWEB part";
    EXPECT_EQ(first_pings.load(), 1);
    EXPECT_EQ(wrong_blocks.load(), 0);
    EXPECT_EQ(wrong_pings.load(), 0);
    EXPECT_EQ(blocks.load(), 1) << "once per connection";
    EXPECT_EQ(served, leg.bytes) << "the bytes sent, MWEB part included";
    EXPECT_EQ(leg.d->won_block_state(), WonState::Delivered);
}

// (B) A compact block (no HogEx): the peer asks for a transaction it lacks.
TEST(LtcWonBlockDelivery, BGetblocktxnIsAnsweredBeforeTheDrainEnds)
{
    LegSpec spec;
    spec.hogex = false;
    spec.services = NODE_NETWORK | NODE_WITNESS;
    WonBlockLeg leg(spec);
    ASSERT_TRUE(leg.ready);
    const uint256 h = hash_of(leg.blk);
    const auto t0 = Clock::now();
    std::atomic<long long> second_pong_at{-1};
    std::atomic<bool> got_blocktxn{false};
    std::atomic<long> first_cmpct{-1};
    std::thread script([&] {
        const auto first = leg.peer.drain(300ms);   // cmpctblock, ping
        first_cmpct = static_cast<long>(count_cmd(first, "cmpctblock"));
        if (first_cmpct.load() != 1)
            return;
        ltc::coin::BlockTransactionsRequest req;
        req.blockhash = h;
        req.indexes = {1};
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
    EXPECT_EQ(first_cmpct.load(), 1);
    EXPECT_TRUE(got_blocktxn.load());
    ASSERT_GE(second_pong_at.load(), 0);
    EXPECT_GE(end, second_pong_at.load()) << "not before the pong to the ping after the answer";
    EXPECT_EQ(leg.d->won_block_state(), WonState::Delivered);
}

// (B2) Each relay of a block opens one answer to getblocktxn and one to getdata
// (relayed_block_answers.hpp). `services`: the peer's; they set `type`, the type
// of the getdata that is answered.
void each_relay_opens_one_answer_to_each_request(uint64_t services, uint32_t type)
{
    LegSpec spec;
    spec.hogex = false;
    spec.services = services;
    WonBlockLeg leg(spec);
    ASSERT_TRUE(leg.ready);
    leg.ioc.restart();
    IoRunner run(leg.ioc);
    const BlockType blocks[] = {a_block(31, false), a_block(32, false)};
    bitcoin_family::test::RelayedBlockPeer p;
    p.relay = [&](int b) { on_io(leg.ioc, [&] { leg.d->submit_block_raw(bytes_of(blocks[b])); }); };
    p.relay_full = [&](int b) { on_io(leg.ioc, [&] { leg.d->submit_block_full(bytes_of(blocks[b])); }); };
    p.getblocktxn = [&](int b, std::vector<uint32_t> indexes) {
        ltc::coin::BlockTransactionsRequest req;
        req.blockhash = hash_of(blocks[b]);
        req.indexes = std::move(indexes);
        leg.peer.send(p2p::message_getblocktxn::make_raw(req));
    };
    p.getdata = [&](int b, int times) {
        leg.peer.send(p2p::message_getdata::make_raw(std::vector<p2p::inventory_type>(
            static_cast<size_t>(times),
            p2p::inventory_type(static_cast<p2p::inventory_type::inv_type>(type), hash_of(blocks[b])))));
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
        EXPECT_TRUE(c.ok) << c.what;
}
TEST(LtcWonBlockDelivery, BEachRelayOpensOneAnswerToEachRequest)
{
    each_relay_opens_one_answer_to_each_request(LegSpec().services, MSG_MWEB_BLOCK);
}
TEST(LtcWonBlockDelivery, BEachRelayOpensOneAnswerToEachRequestOfAWitnessPeer)
{
    each_relay_opens_one_answer_to_each_request(NODE_NETWORK | NODE_WITNESS, MSG_WITNESS_BLOCK);
}

// (C) DOGE: no compact blocks, the block in the form it was sent (MSG_BLOCK).
TEST(LtcWonBlockDelivery, CDogeGetdataOfTheBlockTypeIsAnsweredOnce)
{
    LegSpec spec;
    spec.label = "DOGE";
    spec.version = 70015;
    spec.services = NODE_NETWORK;
    spec.cmpct_v2 = false;
    spec.hogex = false;
    WonBlockLeg leg(spec);
    ASSERT_TRUE(leg.ready);
    const uint256 h = hash_of(leg.blk);
    std::atomic<long> first_blocks{-1}, mweb_blocks{-1}, mweb_pings{-1}, blocks{-1};
    std::thread script([&] {
        const auto first = leg.peer.drain(300ms);   // block, ping
        first_blocks = static_cast<long>(count_cmd(first, "block"));
        leg.peer.send(getdata(MSG_MWEB_BLOCK, h));
        const auto ignored = leg.peer.drain(400ms);
        mweb_blocks = static_cast<long>(count_cmd(ignored, "block"));
        mweb_pings = static_cast<long>(count_cmd(ignored, "ping"));
        leg.peer.send(getdata(MSG_BLOCK, h));
        leg.peer.send(getdata(MSG_BLOCK, h));
        leg.peer.send(p2p::message_pong::make_raw(last_ping_nonce(first)));
        const auto second = leg.peer.drain(600ms);
        blocks = static_cast<long>(count_cmd(second, "block"));
        if (count_cmd(second, "ping") > 0)
            leg.peer.send(p2p::message_pong::make_raw(last_ping_nonce(second)));
    });
    const bool drained = leg.drain(5s);
    script.join();
    EXPECT_TRUE(drained);
    EXPECT_EQ(first_blocks.load(), 1);
    EXPECT_EQ(mweb_blocks.load(), 0);
    EXPECT_EQ(mweb_pings.load(), 0);
    EXPECT_EQ(blocks.load(), 1);
    EXPECT_EQ(leg.d->won_block_state(), WonState::Delivered);
}

// The peer's side of (K) and (L): after the relay, a getdata of `ignored`
// (no answer, no ping), then two of `asked` and the pong to the first ping;
// one answer, then the pong to the ping after it.
struct GetdataRun {
    long first_blocks = -1, first_cmpct = -1, first_pings = -1;
    long ignored_blocks = -1, ignored_pings = -1, blocks = -1;
    std::vector<unsigned char> served;
    bool drained = false;
};

GetdataRun run_getdata(WonBlockLeg& leg, uint32_t ignored, uint32_t asked)
{
    GetdataRun r;
    const uint256 h = hash_of(leg.blk);
    std::thread script([&] {
        const auto first = leg.peer.drain(300ms);   // block, ping
        r.first_blocks = static_cast<long>(count_cmd(first, "block"));
        r.first_cmpct = static_cast<long>(count_cmd(first, "cmpctblock"));
        r.first_pings = static_cast<long>(count_cmd(first, "ping"));
        leg.peer.send(getdata(ignored, h));
        const auto none = leg.peer.drain(400ms);
        r.ignored_blocks = static_cast<long>(count_cmd(none, "block"));
        r.ignored_pings = static_cast<long>(count_cmd(none, "ping"));
        leg.peer.send(getdata(asked, h));
        leg.peer.send(getdata(asked, h));
        leg.peer.send(p2p::message_pong::make_raw(last_ping_nonce(first)));
        const auto second = leg.peer.drain(600ms);
        r.blocks = static_cast<long>(count_cmd(second, "block"));
        r.served = payload_of(second, "block");
        if (count_cmd(second, "ping") > 0)
            leg.peer.send(p2p::message_pong::make_raw(last_ping_nonce(second)));
    });
    r.drained = leg.drain(5s);
    script.join();
    return r;
}

// (K) NMC (main_btc's merged slots): namecoind announces NODE_WITNESS and
// compact v2, and a won NMC block is an AuxPoW block.
TEST(LtcWonBlockDelivery, KAnAuxpowBlockGoesWholeAndAWitnessGetdataIsAnsweredOnce)
{
    LegSpec spec;
    spec.label = "NMC";
    spec.services = NODE_NETWORK | NODE_WITNESS;
    spec.hogex = false;
    spec.auxpow = true;
    WonBlockLeg leg(spec);
    ASSERT_TRUE(leg.ready);
    const GetdataRun r = run_getdata(leg, MSG_MWEB_BLOCK, MSG_WITNESS_BLOCK);
    EXPECT_TRUE(r.drained);
    EXPECT_EQ(r.first_blocks, 1);
    EXPECT_EQ(r.first_cmpct, 0) << "a compact block carries 80 header bytes, not the proof";
    EXPECT_EQ(r.first_pings, 1);
    EXPECT_EQ(r.ignored_blocks, 0);
    EXPECT_EQ(r.ignored_pings, 0);
    EXPECT_EQ(r.blocks, 1) << "once per connection";
    EXPECT_EQ(r.served, leg.bytes) << "the bytes sent";
    EXPECT_EQ(leg.d->won_block_state(), WonState::Delivered);
}

// (L) A label the driver has no rule for: the peer's services decide.
TEST(LtcWonBlockDelivery, LTheTypeFollowsThePeersServicesNotTheLabel)
{
    LegSpec spec;
    spec.label = "tDOGE";
    spec.version = 70015;
    spec.services = NODE_NETWORK;
    spec.cmpct_v2 = false;
    spec.hogex = false;
    spec.auxpow = true;
    WonBlockLeg leg(spec);
    ASSERT_TRUE(leg.ready);
    const GetdataRun r = run_getdata(leg, MSG_MWEB_BLOCK, MSG_BLOCK);
    EXPECT_TRUE(r.drained);
    EXPECT_EQ(r.first_blocks, 1);
    EXPECT_EQ(r.ignored_blocks, 0);
    EXPECT_EQ(r.ignored_pings, 0);
    EXPECT_EQ(r.blocks, 1) << "once per connection";
    EXPECT_EQ(r.served, leg.bytes);
    EXPECT_EQ(leg.d->won_block_state(), WonState::Delivered);
}

// (D) A pong to another ping (a keepalive) does not count.
TEST(LtcWonBlockDelivery, DAPeerThatNeverAnswersEndsTheDrainAtTheLimit)
{
    WonBlockLeg leg(LegSpec{});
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
    EXPECT_TRUE(leg.d->won_block_waiting());
    const std::string line = leg.d->won_block_wait_text();
    EXPECT_NE(line.find(hash_of(leg.blk).GetHex()), std::string::npos) << line;
    EXPECT_NE(line.find("127.0.0.1:" + std::to_string(leg.peer.port())), std::string::npos) << line;
}

// (I) The ping after the won block leaves the keepalive as it was.
TEST(LtcWonBlockDelivery, IAfterTheAnswerTheConnectionWorksAsBefore)
{
    WonBlockLeg leg(LegSpec{});
    ASSERT_TRUE(leg.ready);
    uint64_t won_nonce = 0;
    std::thread script([&] {
        const auto first = leg.peer.drain(300ms);
        won_nonce = last_ping_nonce(first);
        leg.peer.send(p2p::message_pong::make_raw(won_nonce));
    });
    const bool drained = leg.drain(5s);
    script.join();
    ASSERT_TRUE(drained);
    ASSERT_EQ(leg.d->won_block_state(), WonState::Delivered);

    leg.ioc.restart();
    std::vector<Frame> after;
    bool up = false, waiting = true;
    WonState state = WonState::None;
    {
        IoRunner run(leg.ioc);
        leg.peer.send(p2p::message_ping::make_raw(uint64_t{0x77}));
        leg.peer.send(p2p::message_pong::make_raw(won_nonce + 7));   // a keepalive's pong
        leg.peer.send(p2p::message_pong::make_raw(won_nonce));       // the same pong again
        after = leg.peer.drain(500ms);
        on_io(leg.ioc, [&] {
            up = leg.d->is_handshake_complete();
            waiting = leg.d->won_block_waiting();
            state = leg.d->won_block_state();
        });
    }
    bool answered = false;
    for (const auto& f : after)
        if (f.cmd == "pong" && parse<p2p::message_pong>(f).m_nonce == 0x77)
            answered = true;
    EXPECT_TRUE(answered) << "the peer's ping is answered";
    EXPECT_EQ(count_cmd(after, "ping"), 0u) << "no new ping without a new won block or answer";
    EXPECT_TRUE(up);
    EXPECT_FALSE(waiting);
    EXPECT_EQ(state, WonState::Delivered);
}

// (E) Gone before it answered: not delivered, and the drain does not wait.
TEST(LtcWonBlockDelivery, EADisconnectIsNotADelivery)
{
    WonBlockLeg leg(LegSpec{});
    ASSERT_TRUE(leg.ready);
    std::thread script([&] {
        leg.peer.drain(200ms);
        leg.peer.close();
    });
    const auto t0 = Clock::now();
    const bool drained = leg.drain(5s);
    script.join();
    EXPECT_TRUE(drained);
    EXPECT_LT(Clock::now() - t0, 4s);
    EXPECT_EQ(leg.d->won_block_state(), WonState::NotDelivered);
    EXPECT_FALSE(leg.d->won_block_waiting());
}

// (F) The merged broadcaster's view of its slots.
TEST(LtcWonBlockDelivery, FTheBroadcasterSeesASlotThatWaits)
{
    QuietLog quiet;
    TestPeer daemon;
    const auto dir = std::filesystem::temp_directory_path()
        / ("c2pool-ltc-wonblock-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    boost::asio::io_context ioc;
    auto guard = boost::asio::make_work_guard(ioc);
    std::thread io([&] { ioc.run(); });
    c2pool::merged::PeerManagerConfig pm;
    pm.max_peers = 1;
    pm.min_peers = 1;
    auto bc = std::make_unique<c2pool::merged::CoinBroadcaster>(
        ioc, "DOGE", kPrefix, PeerEndpoint::from("127.0.0.1", daemon.port()), dir.string(), pm);
    on_io(ioc, [&] { bc->start(); });

    bool settled_before = false;
    on_io(ioc, [&] { settled_before = bc->won_blocks_settled(); });
    EXPECT_TRUE(settled_before);

    ASSERT_TRUE(daemon.accept_within(3s));
    Frame f;
    ASSERT_TRUE(daemon.read_frame(f, 3s));
    ASSERT_EQ(f.cmd, "version");
    daemon.send_version_verack(70015, NODE_NETWORK);
    daemon.drain(300ms);

    const BlockType blk = a_block(31, false);
    const auto bytes = bytes_of(blk);
    size_t peers = 0;
    ASSERT_TRUE(wait_for([&] {
        on_io(ioc, [&] { peers = bc->submit_block_raw(bytes); });
        return peers == 1;
    }, 3s));
    const auto first = daemon.drain(300ms);
    EXPECT_EQ(count_cmd(first, "block"), 1u);
    EXPECT_EQ(count_cmd(first, "ping"), 1u);

    bool settled = true;
    std::vector<std::string> texts;
    on_io(ioc, [&] {
        settled = bc->won_blocks_settled();
        texts = bc->won_block_wait_texts();
    });
    EXPECT_FALSE(settled);
    ASSERT_EQ(texts.size(), 1u);
    EXPECT_NE(texts[0].find(hash_of(blk).GetHex()), std::string::npos) << texts[0];

    // The connection ends before the pong: nothing waits any more.
    daemon.close();
    EXPECT_TRUE(wait_for([&] {
        bool s = false;
        on_io(ioc, [&] { s = bc->won_blocks_settled() && bc->won_block_wait_texts().empty(); });
        return s;
    }, 3s));

    on_io(ioc, [&] { bc->stop(); });
    on_io(ioc, [&] { bc.reset(); });
    guard.reset();
    ioc.stop();
    io.join();
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// (G) The name in the stop's lines.
TEST(LtcWonBlockDelivery, GTheBlockIsNamedByItsHeaderHash)
{
    const BlockType blk = a_block(41, true);
    const auto bytes = bytes_of(blk);
    EXPECT_EQ(ltc::coin::won_block_hash_hex(bytes), hash_of(blk).GetHex());
    EXPECT_EQ(ltc::coin::won_block_hash_hex(std::vector<unsigned char>(79, 0)), "?");
}

// ── The driver's lock ───────────────────────────────────────────────────────

namespace {

// The driver connected to `peer`, its loop running.
struct LiveLeg {
    QuietLog quiet;
    boost::asio::io_context ioc;
    TestConfig cfg;
    ltc::interfaces::Node coin;
    std::shared_ptr<Driver> d;
    TestPeer peer;
    std::unique_ptr<IoRunner> run;
    bool ready = false;

    LiveLeg()
    {
        d = std::make_shared<Driver>(&ioc, &coin, &cfg, "LTC");
        d->set_lifetime(d);
        run = std::make_unique<IoRunner>(ioc);
        on_io(ioc, [&] { d->connect(NetService("127.0.0.1", peer.port())); });
        if (!peer.accept_within(3s))
            return;
        Frame f;
        if (!peer.read_frame(f, 3s) || f.cmd != "version")
            return;
        peer.send_version_verack(70017, NODE_NETWORK | NODE_WITNESS);
        if (!wait_for([&] { return d->is_handshake_complete(); }, 3s))
            return;
        peer.drain(200ms);
        ready = true;
    }

    ~LiveLeg()
    {
        on_io(ioc, [&] {
            d->stop();
            d->disconnect();
        });
        run.reset();
    }
};

} // namespace

// (J) The send from another thread waits while the lock is held.
TEST(LtcWonBlockDelivery, JASendOffIocWaitsForTheDriversLock)
{
    LiveLeg leg;
    ASSERT_TRUE(leg.ready);
    const auto bytes = bytes_of(a_block(51, false));
    std::atomic<int> sent{-1};
    std::thread relay;
    {
        auto lock = leg.d->relay_lock_for_test();
        relay = std::thread([&] { sent = leg.d->submit_block_raw(bytes) ? 1 : 0; });
        std::this_thread::sleep_for(300ms);
        EXPECT_EQ(sent.load(), -1) << "the send waits for the lock";
    }
    relay.join();
    EXPECT_EQ(sent.load(), 1);
    const auto got = leg.peer.drain(300ms);
    EXPECT_EQ(count_cmd(got, "block"), 1u);
    EXPECT_EQ(count_cmd(got, "ping"), 1u);
}

// (J) disconnect() on ioc waits while the lock is held.
TEST(LtcWonBlockDelivery, JDisconnectWaitsForTheDriversLock)
{
    LiveLeg leg;
    ASSERT_TRUE(leg.ready);
    std::atomic<bool> done{false};
    {
        auto lock = leg.d->relay_lock_for_test();
        boost::asio::post(leg.ioc, [&] {
            leg.d->disconnect();
            done = true;
        });
        std::this_thread::sleep_for(300ms);
        EXPECT_FALSE(done.load()) << "disconnect() waits for the lock";
        EXPECT_TRUE(leg.d->is_handshake_complete());
    }
    EXPECT_TRUE(wait_for([&] { return done.load(); }, 2s));
    EXPECT_FALSE(leg.d->is_handshake_complete());
}

// (J) error() (the peer closed the connection) waits while the lock is held.
TEST(LtcWonBlockDelivery, JErrorWaitsForTheDriversLock)
{
    LiveLeg leg;
    ASSERT_TRUE(leg.ready);
    {
        auto lock = leg.d->relay_lock_for_test();
        leg.peer.close();
        std::this_thread::sleep_for(300ms);
        EXPECT_TRUE(leg.d->is_handshake_complete()) << "error() waits for the lock";
    }
    EXPECT_TRUE(wait_for([&] { return !leg.d->is_handshake_complete(); }, 2s));
    const auto bytes = bytes_of(a_block(52, false));
    EXPECT_FALSE(leg.d->submit_block_raw(bytes)) << "no connection after error()";
}

// (J) Under the sanitizers: sends from another thread while the connection
// ends on ioc, by the peer (error()) or by disconnect(). Without the lock the
// send can write through a connection being freed.
TEST(LtcWonBlockDelivery, JSendsFromAnotherThreadWhileTheConnectionEnds)
{
    const auto bytes = bytes_of(a_block(53, false));
    int rounds_run = 0;
    for (int round = 0; round < 12; ++round) {
        LiveLeg leg;
        ASSERT_TRUE(leg.ready) << "round " << round;
        std::atomic<bool> go{false};
        std::atomic<int> sends{0};
        std::thread relay([&] {
            while (!go.load()) std::this_thread::yield();
            for (int k = 0; k < 400; ++k) {
                if (!leg.d->submit_block_raw(bytes))
                    break;
                ++sends;
            }
        });
        go = true;
        while (sends.load() < round % 4) std::this_thread::yield();
        if (round % 2 == 0)
            leg.peer.close();
        else
            boost::asio::post(leg.ioc, [&] { leg.d->disconnect(); });
        relay.join();
        EXPECT_TRUE(wait_for([&] { return !leg.d->is_handshake_complete(); }, 3s)) << "round " << round;
        EXPECT_FALSE(leg.d->submit_block_raw(bytes)) << "round " << round;
        EXPECT_NE(leg.d->won_block_state(), core::coin::WonBlockDelivery::State::Delivered) << "round " << round;
        // The log shows that each round ran (the run is probabilistic).
        std::printf("J4 round %d: %d sends before the end, by %s\n", round + 1, sends.load(),
                    round % 2 == 0 ? "error()" : "disconnect()");
        ++rounds_run;
    }
    std::printf("J4 rounds run: %d of 12\n", rounds_run);
    EXPECT_EQ(rounds_run, 12);
}

// ── main_ltc.cpp ────────────────────────────────────────────────────────────

namespace {

std::string main_ltc_source()   // without comments and white space
{
    std::ifstream in(std::string(C2POOL_IMPL_DIR) + "/../c2pool/main_ltc.cpp");
    std::string line, out;
    while (std::getline(in, line)) {
        if (const auto c = line.find("//"); c != std::string::npos && (c == 0 || line[c - 1] != ':'))
            line.resize(c);
        for (const char ch : line)
            if (!std::isspace(static_cast<unsigned char>(ch)))
                out += ch;
    }
    return out;
}

size_t count_of(const std::string& s, const std::string& what)
{
    size_t n = 0;
    for (size_t at = s.find(what); at != std::string::npos; at = s.find(what, at + 1))
        ++n;
    return n;
}

} // namespace

// (H) What no test above reaches: the node's wiring.
TEST(LtcWonBlockDelivery, HTheRelaysAreHeldAndTheDrainRunsBeforeTheCoinPeersStop)
{
    const std::string src = main_ltc_source();
    ASSERT_FALSE(src.empty());

    // The three relays (embedded LTC, RPC-mode LTC, the merged chains) send
    // at once on the thread that has the block, not through ioc, and name a
    // block no coin peer took.
    EXPECT_NE(src.find("constsize_tpeers=embedded_broadcaster->submit_block_raw(block_bytes);"), std::string::npos);
    EXPECT_NE(src.find("if(!coin_p2p->submit_block_raw(block_bytes))"), std::string::npos);
    EXPECT_NE(src.find("constsize_tpeers=it->second->submit_block_raw(block_bytes);"), std::string::npos);
    EXPECT_EQ(count_of(src, "<<ltc::coin::won_block_hash_hex(block_bytes)"), 3u);
    EXPECT_EQ(count_of(src, "reachednocoinpeer"), 3u);
    EXPECT_EQ(src.find("posts.hold("), std::string::npos);

    // The stop: the block relays' join, the drain, then the broadcasters stop.
    const auto shut = src.find("autoordered_shutdown=[&](){");
    ASSERT_NE(shut, std::string::npos);
    const auto join = src.find("drain_block_relays(", shut);
    const auto drain = src.find("core::coin::drain_won_block_posts(ioc,none_posted,won_blocks_settled,left)", shut);
    const auto emb_stop = src.find("embedded_broadcaster->stop();", shut);
    const auto merged_stop = src.find("shutdown_stop_merged(checks_until)", shut);
    ASSERT_NE(join, std::string::npos);
    ASSERT_NE(drain, std::string::npos);
    ASSERT_NE(emb_stop, std::string::npos);
    ASSERT_NE(merged_stop, std::string::npos);
    EXPECT_LT(join, drain);
    EXPECT_LT(drain, emb_stop);
    EXPECT_LT(drain, merged_stop);
    // It asks the RPC-mode peer and the merged broadcasters too.
    EXPECT_NE(src.find("&&(!shutdown_won_settled||shutdown_won_settled())", shut), std::string::npos);
    EXPECT_NE(src.find("shutdown_won_settled=[&coin_p2p,&merged_broadcasters]()"), std::string::npos);

    // One bound for the relays' join and the drain, counted in STOPPING_LIMIT.
    EXPECT_NE(src.find("constexprautoWON_BLOCK_RELAYS_LIMIT=std::chrono::seconds(4);"), std::string::npos);
    EXPECT_NE(src.find("MWEB_EXT_FETCH_TIMEOUT+WON_BLOCK_RELAYS_LIMIT+CHECKS_DEADLINE"), std::string::npos);
}
