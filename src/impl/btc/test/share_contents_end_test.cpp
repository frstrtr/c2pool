// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// A share's contents end where the share ends (btc::load_share, share.hpp).
//
// p2pool's unpack() refuses bytes left over after the share: util/pack.py
// Type._unpack raises LateEnd when the stream still holds data, and data.py
// load_share unpacks share['contents'] that way. btc::load_share(RawShare&)
// now refuses them too, so the raw copy the shares and sharereply handlers keep
// for relay and persist is exactly the share's bytes.
//
// Vector: the public v35 p2pool share the btc tests already carry
// (share_test.cpp, g0_share_wire_parity_test.cpp). Its share target (bits
// 0x1e012888) is above this pool's maximum target, so on this lane phase 1
// refuses it: through the shares handler the exact bytes load, reach phase 2
// and are freed there. The kept raw copy is read off a sharereply that
// answers a real request.
//
// For btc::Legacy and btc::Actual (the real handlers, on a default node with
// a connected loopback peer):
//   [1] load_share refuses the contents with one byte appended and loads the
//       exact contents;
//   [2] shares: the longer contents are refused at load: nothing reaches the
//       batch, nothing is adopted, no pending bytes;
//   [3] shares: the exact contents load and reach phase 2 (which frees them:
//       phase 1 refuses their target on this lane);
//   [4] sharereply for no request: the longer contents never reach the reply;
//       the exact contents do (the unclaimed reply frees them);
//   [5] sharereply answering a request: the callback gets nothing for the
//       longer contents, and for the exact contents one share whose kept raw
//       copy equals those bytes, byte for byte.
// ---------------------------------------------------------------------------
#include <gtest/gtest.h>

#include <impl/btc/node.hpp>
#include <impl/btc/messages.hpp>
#include <impl/btc/share.hpp>
#include <impl/btc/share_check.hpp>

#include <core/filesystem.hpp>
#include <core/netaddress.hpp>
#include <core/pack.hpp>
#include <core/socket.hpp>
#include <core/uint256.hpp>

#include <boost/asio.hpp>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <source_location>
#include <string>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

using boost::asio::ip::tcp;

// share_test.cpp / g0_share_wire_parity_test.cpp: VarInt type 35, then the
// VarStr contents (406 bytes).
constexpr const char* kShareHex =
    "23fd9601fe00000020654f11363698fc9a54e43f126f294bd1a33b650148e8b6bb532fc08500"
    "cb6966e8103066140b041db0022a77e3af9c1de80a16583bed2a6179b63ed410b890b113cfd0"
    "fcd68bafa4096779b90503fd823100731a92d3226d6839617a4b44785235374766374a575a75"
    "6e6e43324a7a37325351747746544b68dec14025000000000000fe2302a41fb37f52f6747afb"
    "beae61462feaa40b8b3655f8fb7af60843111101ec5f958e93b9a76bb46536bf807b1caef963"
    "5f432d982bd907eb5050130b6ec00aeabc2bb9ca34c5f1ba0bd332fc3d217d9853754fe42797"
    "e32cf9ddddcab6f66ab8056f1b64efa2157281c406fc6a5d9de6db5e2adf63c86646a4edc91c"
    "51f86d74c707c0221e8828011ef310306675b3210073990593df0d0000000000000000000000"
    "0100000000000000c357550d5a390b342f665a3d853c039a626b803bb37976c20ba0b5ee5a56"
    "fceedc0220e67c088987582af73218c99820276bbf0004c5c18f7dd691f9c4326bfd9930d556"
    "7a6d109fec00f4eca887c42e80ddaa57df9bda8db8b277110a50a9a268b6";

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

// One connected loopback peer, as the protocol handlers receive it (its
// socket has its own io_context, never run here).
struct SocketPeer
{
    boost::asio::io_context ioc;
    std::unique_ptr<tcp::acceptor> acceptor;
    std::unique_ptr<tcp::socket> theirs;
    StubCommunicator stub;
    btc::NodeImpl::peer_ptr peer;

    SocketPeer()
    {
        acceptor = std::make_unique<tcp::acceptor>(
            ioc, tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
        acceptor->listen();
        auto ours = std::make_unique<tcp::socket>(ioc);
        ours->connect(acceptor->local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor->accept());
        auto sock = std::make_shared<core::Socket>(
            std::move(ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        peer = std::make_shared<btc::NodeImpl::peer_t>(sock);
    }
};

// The real shares / sharereply handlers of `Proto` on a default node. `ioc`
// is the node's own: phase 2 is posted there and run by shares(); the share
// getter's request timers live there and are never run.
template <typename Proto>
class HandlerNode : public Proto
{
public:
    using Proto::handle;
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    explicit HandlerNode(boost::asio::io_context& ioc) : m_ioc(ioc)
    {
        this->m_chain = &this->m_tracker.chain;
        // Phase 2 ends with run_think() when it admitted a share; with the
        // slot held it returns at once.
        this->m_think_running.store(true);
        // Every request below is answered before the node goes.
        this->m_share_getter.m_context = &m_ioc;
    }

    // A shares message: phase 1 on the verify pool, phase 2 posted to m_ioc
    // and run here, when the handler handed anything on.
    void shares(const chain::RawShare& raw, btc::NodeImpl::peer_ptr peer)
    {
        this->m_context = &m_ioc;
        auto m = std::make_unique<btc::message_shares>();
        m->m_shares.push_back(raw);
        this->handle(std::move(m), peer);
        std::size_t ran = 0;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (ran == 0 && std::chrono::steady_clock::now() < deadline)
        {
            ran += m_ioc.run_for(std::chrono::milliseconds(10));
            m_ioc.restart();
        }
        this->m_context = nullptr;
    }

    // A good sharereply with id `id`.
    void sharereply(const uint256& id, const chain::RawShare& raw, btc::NodeImpl::peer_ptr peer)
    {
        auto m = std::make_unique<btc::message_sharereply>();
        m->m_id = id;
        m->m_result = btc::ShareReplyResult::good;
        m->m_shares.push_back(raw);
        this->handle(std::move(m), peer);
    }

    // A pending share request, answered by sharereply(id, ...).
    void request(const uint256& id, btc::NodeImpl::peer_ptr peer,
                 std::function<void(btc::ShareReplyData)> on_reply)
    {
        this->request_shares(id, peer, {}, 0, {}, std::move(on_reply));
    }

    std::size_t chain_size() { return this->m_tracker.chain.size(); }
    std::size_t pending_size() const { return this->m_raw_share_pending.size(); }

private:
    boost::asio::io_context& m_ioc;
};

// A default-constructed node's AddrStore is file-backed: private data dir.
class ContentsEndFixture : public ::testing::Test
{
protected:
    void SetUp() override
    {
        m_prev = core::filesystem::data_dir_override();
        static int seq = 0;
        m_dir = std::filesystem::temp_directory_path()
              / ("c2pool-contents-end-kat-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
        std::filesystem::remove_all(m_dir);
        std::filesystem::create_directories(m_dir);
        core::filesystem::set_data_dir(m_dir);

        PackStream in;
        in.from_hex(kShareHex);
        chain::RawShare raw;
        in >> raw;
        m_type = raw.type;
        m_exact = raw.contents.m_data;
        m_longer = m_exact;
        m_longer.push_back(0x00);
    }
    void TearDown() override
    {
        core::filesystem::set_data_dir(m_prev);
        std::error_code ec;
        std::filesystem::remove_all(m_dir, ec);
    }

    chain::RawShare exact() const { return chain::RawShare(m_type, BaseScript(m_exact)); }
    chain::RawShare longer() const { return chain::RawShare(m_type, BaseScript(m_longer)); }

    std::uint64_t m_type{0};
    std::vector<unsigned char> m_exact;
    std::vector<unsigned char> m_longer;

private:
    std::filesystem::path m_prev;
    std::filesystem::path m_dir;
};

template <typename Proto>
class BtcShareContentsEnd : public ContentsEndFixture {};

using Handlers = ::testing::Types<btc::Legacy, btc::Actual>;
TYPED_TEST_SUITE(BtcShareContentsEnd, Handlers);

std::uint64_t freed() { return btc::orphan_share_destroy_counter().load(); }
std::uint64_t adopted() { return btc::adopted_share_counter().load(); }

// The batch is freed when its last holder lets go: the phase-2 handler, or
// the verify-pool task that posted it, whichever finishes later.
std::uint64_t freed_since(std::uint64_t base, std::uint64_t want)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (freed() - base < want && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    return freed() - base;
}

} // namespace

// [1]
TYPED_TEST(BtcShareContentsEnd, LoadShareRefusesBytesAfterTheShare)
{
    ASSERT_EQ(this->m_type, 35u);
    ASSERT_EQ(this->m_exact.size(), 406u);

    auto longer = this->longer();
    EXPECT_THROW(btc::load_share(longer, NetService{"0.0.0.0", 0}), std::invalid_argument);

    auto exact = this->exact();
    btc::ShareType share;
    ASSERT_NO_THROW(share = btc::load_share(exact, NetService{"0.0.0.0", 0}));
    ASSERT_NE(btc::share_ptr_id(share), nullptr);
    EXPECT_EQ(share.version(), 35);
    // Why the handler cases below end in phase 1 on this lane: its share
    // target is above this pool's maximum target.
    share.invoke([](auto* obj) { EXPECT_THROW(btc::share_init_verify(*obj, true), std::exception); });
    share.destroy();
}

// [2] [3]
TYPED_TEST(BtcShareContentsEnd, SharesHandlerRefusesTheLongerContentsAtLoad)
{
    SocketPeer p;
    {
        boost::asio::io_context nioc;
        HandlerNode<TypeParam> node(nioc);
        const auto f0 = freed(), a0 = adopted();
        node.shares(this->longer(), p.peer);
        EXPECT_EQ(freed() - f0, 0u) << "[2] refused at load: nothing reaches the batch";
        EXPECT_EQ(adopted() - a0, 0u) << "[2] nothing adopted";
        EXPECT_EQ(node.chain_size(), 0u);
        EXPECT_EQ(node.pending_size(), 0u) << "[2] no pending bytes";
    }
    {
        boost::asio::io_context nioc;
        HandlerNode<TypeParam> node(nioc);
        const auto f0 = freed(), a0 = adopted();
        node.shares(this->exact(), p.peer);
        EXPECT_EQ(freed_since(f0, 1), 1u)
            << "[3] the exact contents load and reach phase 2, which frees the share phase 1 refused";
        EXPECT_EQ(adopted() - a0, 0u);
        EXPECT_EQ(node.chain_size(), 0u);
        EXPECT_EQ(node.pending_size(), 0u);
    }
}

// [4]
TYPED_TEST(BtcShareContentsEnd, SharereplyForNoRequestNeverCarriesTheLongerContents)
{
    SocketPeer p;
    boost::asio::io_context nioc;
    HandlerNode<TypeParam> node(nioc);
    {
        const auto f0 = freed();
        node.sharereply(uint256(0x7e57), this->longer(), p.peer);
        EXPECT_EQ(freed() - f0, 0u) << "the longer contents never reach the reply";
    }
    {
        const auto f0 = freed();
        node.sharereply(uint256(0x7e58), this->exact(), p.peer);
        EXPECT_EQ(freed() - f0, 1u) << "the exact contents load (the unclaimed reply frees them)";
    }
}

// [5]
TYPED_TEST(BtcShareContentsEnd, SharereplyHandsOnTheExactBytesOnly)
{
    SocketPeer p;
    boost::asio::io_context nioc;
    HandlerNode<TypeParam> node(nioc);
    {
        std::optional<std::size_t> got;
        node.request(uint256(0xa1), p.peer, [&](btc::ShareReplyData reply) { got = reply.size(); });
        node.sharereply(uint256(0xa1), this->longer(), p.peer);
        ASSERT_TRUE(got.has_value()) << "the request is answered";
        EXPECT_EQ(*got, 0u) << "the longer contents are not handed on";
    }
    {
        std::optional<std::size_t> got;
        std::vector<unsigned char> kept;
        std::uint64_t kept_type = 0;
        const auto f0 = freed();
        node.request(uint256(0xa2), p.peer, [&](btc::ShareReplyData reply) {
            got = reply.size();
            if (reply.m_owned && !reply.m_owned->m_raw_items.empty())
            {
                kept = reply.m_owned->m_raw_items.front().contents.m_data;
                kept_type = reply.m_owned->m_raw_items.front().type;
            }
        });
        node.sharereply(uint256(0xa2), this->exact(), p.peer);
        ASSERT_TRUE(got.has_value());
        EXPECT_EQ(*got, 1u) << "the exact contents are handed on";
        EXPECT_EQ(kept_type, 35u);
        EXPECT_EQ(kept, this->m_exact) << "the kept raw copy is the share's bytes, byte for byte";
        EXPECT_EQ(freed() - f0, 1u) << "nobody took the share out of the reply: freed with it";
    }
}
