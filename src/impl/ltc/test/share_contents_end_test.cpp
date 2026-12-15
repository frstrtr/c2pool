// SPDX-License-Identifier: AGPL-3.0-or-later
//
// A share's contents end where the share ends (share.hpp load_share).
//
// p2pool's unpack() refuses bytes left over after the object it reads
// (util/pack.py Type._unpack: LateEnd unless ignore_trailing), and data.py
// load_share calls it without ignore_trailing. load_share(RawShare&) does the
// same: it destroys the share and throws std::invalid_argument. The Actual
// shares handler keeps the received contents as the share's raw copy for
// relay and the store, so that copy is exactly the share's bytes.
//
// Fixture: the real v35 LTC testnet share (type 35) that share_test.cpp,
// wirecompat_runtime_test.cpp and found_block_peer_txid_test.cpp use. It
// passes share_init_verify, PoW included, under the testnet params.
//
// Cases:
//   [1] load_share refuses the contents with one byte appended; the exact
//       contents load
//   [2] the real shares handler (Legacy, Actual), phase 1 on the verify pool
//       and phase 2: the contents with one byte appended are not adopted and
//       leave no raw bytes; the exact contents are adopted, and the raw copy
//       Actual keeps equals them
//   [3] the real sharereply handler (Legacy, Actual): the contents with one
//       byte appended never reach the reply; the exact contents load (the
//       unclaimed reply frees them)

#include <gtest/gtest.h>

#include <impl/ltc/messages.hpp>
#include <impl/ltc/node.hpp>
#include <impl/ltc/params.hpp>
#include <impl/ltc/share.hpp>
#include <impl/ltc/share_check.hpp>

#include <core/netaddress.hpp>
#include <core/pack.hpp>
#include <core/socket.hpp>
#include <core/uint256.hpp>

#include <boost/asio.hpp>

#include <chrono>
#include <cstdint>
#include <memory>
#include <source_location>
#include <stdexcept>
#include <type_traits>
#include <vector>

namespace {

using boost::asio::ip::tcp;

// share_test.cpp LTC_share_test.Init: VarInt(type 35) || VarStr(contents).
const char* kType35Share =
    "23fd9601fe00000020654f11363698fc9a54e43f126f294bd1a33b650148e8b6bb532fc08500cb6966e8103066140b041db0022a77e3af9c1de80a16583bed2a6179b63ed410b890b113cfd0fcd68bafa4096779b90503fd823100731a92d3226d6839617a4b44785235374766374a575a756e6e43324a7a37325351747746544b68dec14025000000000000fe2302a41fb37f52f6747afbbeae61462feaa40b8b3655f8fb7af60843111101ec5f958e93b9a76bb46536bf807b1caef9635f432d982bd907eb5050130b6ec00aeabc2bb9ca34c5f1ba0bd332fc3d217d9853754fe42797e32cf9ddddcab6f66ab8056f1b64efa2157281c406fc6a5d9de6db5e2adf63c86646a4edc91c51f86d74c707c0221e8828011ef310306675b3210073990593df0d00000000000000000000000100000000000000c357550d5a390b342f665a3d853c039a626b803bb37976c20ba0b5ee5a56fceedc0220e67c088987582af73218c99820276bbf0004c5c18f7dd691f9c4326bfd9930d5567a6d109fec00f4eca887c42e80ddaa57df9bda8db8b277110a50a9a268b6";

struct Fixture
{
    uint64_t type{0};
    std::vector<unsigned char> exact;    // the share's contents
    std::vector<unsigned char> longer;   // the same with one byte appended
    uint256 hash;                        // share_init_verify, testnet params
};

const Fixture& fixture()
{
    static const Fixture f = [] {
        Fixture out;
        PackStream ps;
        ps.from_hex(kType35Share);
        chain::RawShare raw;
        ps >> raw;
        out.type = raw.type;
        out.exact = raw.contents.m_data;
        out.longer = out.exact;
        out.longer.push_back(0x00);
        const auto params = ltc::make_coin_params(/*testnet=*/true);
        auto share = ltc::load_share(raw, NetService{"kat", 0});
        share.ACTION({ out.hash = ltc::share_init_verify(*obj, params, true); });
        share.destroy();
        return out;
    }();
    return f;
}

chain::RawShare raw_of(const std::vector<unsigned char>& bytes)
{
    chain::RawShare r;
    r.type = fixture().type;
    r.contents.m_data = bytes;
    return r;
}

const std::vector<std::byte>& test_prefix()
{
    static const std::vector<std::byte> prefix{
        std::byte{0xfb}, std::byte{0xc0}, std::byte{0xb6}, std::byte{0xdb}};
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

// One connected loopback peer, as the protocol handlers receive it.
struct SocketPeer
{
    boost::asio::io_context ioc;
    std::unique_ptr<tcp::acceptor> acceptor;
    std::unique_ptr<tcp::socket> theirs;
    StubCommunicator stub;
    ltc::NodeImpl::peer_ptr peer;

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
        peer = std::make_shared<ltc::NodeImpl::peer_t>(sock);
    }
};

// The real shares / sharereply handlers of `Proto` on a default node (no
// io_context of its own, no LevelDB) with the testnet params, so phase 1
// verifies the fixture share. The think slot is held: phase 2 ends without
// a think cycle, as on a node whose compute thread is busy.
template <typename Proto>
class ContentsProbe : public Proto
{
public:
    using Proto::handle;
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    void close_connection(const NetService& addr) override { closed.push_back(addr); }

    ContentsProbe()
    {
        this->m_coin_params = ltc::make_coin_params(/*testnet=*/true);
        this->m_chain = &this->m_tracker.chain;
        this->m_think_running.store(true);
    }

    // A shares message: phase 1 on the verify pool, then phase 2 posted to a
    // local io_context and run here, when the handler handed anything on.
    // True when a posted handler ran within `wait`.
    bool shares(const chain::RawShare& raw, ltc::NodeImpl::peer_ptr peer, std::chrono::milliseconds wait)
    {
        boost::asio::io_context ioc;
        this->m_context = &ioc;
        auto m = std::make_unique<ltc::message_shares>();
        m->m_shares.push_back(raw);
        this->handle(std::move(m), peer);
        std::size_t ran = 0;
        const auto deadline = std::chrono::steady_clock::now() + wait;
        while (ran == 0 && std::chrono::steady_clock::now() < deadline)
        {
            ran += ioc.run_for(std::chrono::milliseconds(10));
            ioc.restart();
        }
        this->m_context = nullptr;
        return ran > 0;
    }

    // A good sharereply for a request this node never made.
    void sharereply(const chain::RawShare& raw, ltc::NodeImpl::peer_ptr peer)
    {
        auto m = std::make_unique<ltc::message_sharereply>();
        m->m_id = uint256(0x7e57);
        m->m_result = ltc::ShareReplyResult::good;
        m->m_shares.push_back(raw);
        this->handle(std::move(m), peer);
    }

    bool in_chain(const uint256& h) { return this->m_tracker.chain.contains(h); }
    std::size_t chain_size() { return this->m_tracker.chain.size(); }
    std::size_t raw_cache_size() const { return this->m_raw_share_cache.size(); }
    const chain::RawShare* raw_copy(const uint256& h) const
    {
        auto it = this->m_raw_share_cache.find(h);
        return it == this->m_raw_share_cache.end() ? nullptr : &it->second;
    }

    std::vector<NetService> closed;
};

std::uint64_t orphans_freed()
{
    return ltc::orphan_share_destroy_counter().load(std::memory_order_relaxed);
}

// [1]
TEST(LtcShareContentsEnd, LoadShareRefusesBytesAfterTheShare)
{
    const auto& f = fixture();
    ASSERT_EQ(f.type, 35u);
    ASSERT_EQ(f.exact.size(), 406u);
    ASSERT_FALSE(f.hash.IsNull()) << "the fixture share passes share_init_verify (testnet params)";

    auto longer = raw_of(f.longer);
    EXPECT_THROW(ltc::load_share(longer, NetService{"kat", 0}), std::invalid_argument)
        << "one byte after the share's end";

    auto exact = raw_of(f.exact);
    auto share = ltc::load_share(exact, NetService{"kat", 0});
    EXPECT_NE(ltc::share_ptr_id(share), nullptr) << "the exact contents load";
    EXPECT_EQ(share.version(), 35);
    share.destroy();
}

template <typename Proto>
class LtcShareContentsEndHandlers : public ::testing::Test {};

using Handlers = ::testing::Types<ltc::Legacy, ltc::Actual>;
TYPED_TEST_SUITE(LtcShareContentsEndHandlers, Handlers);

// [2]
TYPED_TEST(LtcShareContentsEndHandlers, SharesAdoptsOnlyTheExactContents)
{
    const auto& f = fixture();
    ASSERT_FALSE(f.hash.IsNull());
    SocketPeer p;
    {
        ContentsProbe<TypeParam> node;
        EXPECT_FALSE(node.shares(raw_of(f.longer), p.peer, std::chrono::milliseconds(500)))
            << "nothing is handed to phase 1, so nothing is posted";
        EXPECT_EQ(node.chain_size(), 0u) << "the longer contents are not adopted";
        EXPECT_EQ(node.raw_cache_size(), 0u) << "and leave no raw bytes";
        EXPECT_TRUE(node.closed.empty()) << "a refused share does not close the link";
    }
    {
        ContentsProbe<TypeParam> node;
        ASSERT_TRUE(node.shares(raw_of(f.exact), p.peer, std::chrono::seconds(30))) << "phase 2 ran";
        EXPECT_TRUE(node.in_chain(f.hash)) << "the exact contents are adopted";
        const auto* kept = node.raw_copy(f.hash);
        if constexpr (std::is_same_v<TypeParam, ltc::Actual>)
        {
            ASSERT_NE(kept, nullptr) << "Actual keeps the received bytes";
            EXPECT_EQ(kept->type, f.type);
            EXPECT_EQ(kept->contents.m_data, f.exact) << "the kept raw copy is the share's bytes";
        }
        else
        {
            EXPECT_EQ(kept, nullptr) << "Legacy keeps no received bytes (relay packs the share)";
        }
    }
}

// [3]
TYPED_TEST(LtcShareContentsEndHandlers, SharereplyHandsOnOnlyTheExactContents)
{
    const auto& f = fixture();
    SocketPeer p;
    {
        ContentsProbe<TypeParam> node;
        const auto before = orphans_freed();
        node.sharereply(raw_of(f.longer), p.peer);
        EXPECT_EQ(orphans_freed(), before) << "the longer contents never reach the reply";
        EXPECT_EQ(node.chain_size(), 0u);
    }
    {
        ContentsProbe<TypeParam> node;
        const auto before = orphans_freed();
        node.sharereply(raw_of(f.exact), p.peer);
        EXPECT_EQ(orphans_freed(), before + 1)
            << "the exact contents load (and the unclaimed reply frees them)";
    }
}

} // namespace
