// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// share_late_end_test.cpp -- a share's contents end where the share ends
// (rides dgb_share_test).
//
// p2pool's unpack() refuses bytes left over after the share it read
// (util/pack.py: LateEnd), and its load_share unpacks a share's contents that
// way. dgb::load_share(RawShare&) refuses them too, so the raw copy the node
// keeps for relay and persist is exactly the share it belongs to. Pinned
// through the real handlers of both generations (Legacy and Actual), with a
// packed V35 share and the same bytes plus one:
//   (1) load_share refuses the longer contents, freeing the share it read
//       (the live share count is the same before and after), and loads the
//       exact ones.
//       The share sets a last_txout_nonce and the loaded share must carry
//       it, so that field dropped from both the packer and the loader shows
//       (the packed object's memory is left with a different nonce, since
//       the next share may reuse it and the field has no initializer);
//   (2) the shares handler hands nothing on from the longer contents: no
//       share reaches a batch, the chain or the received-bytes maps. The exact
//       contents reach the batch (phase 1 then refuses this made-up share and
//       the batch frees it, which the destroy counter shows);
//   (3) the sharereply handler puts nothing in the reply from the longer
//       contents. The exact contents are loaded and freed with a reply
//       nobody asked for.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/dgb/messages.hpp>
#include <impl/dgb/node.hpp>
#include <impl/dgb/share.hpp>

#include <core/netaddress.hpp>
#include <core/pack.hpp>
#include <core/socket.hpp>
#include <core/uint256.hpp>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <chrono>
#include <cstdint>
#include <memory>
#include <source_location>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using boost::asio::ip::tcp;

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

std::uint64_t destroyed()
{
    return dgb::orphan_share_destroy_counter().load(std::memory_order_relaxed);
}

std::int64_t live()
{
    return dgb::live_share_count().load(std::memory_order_relaxed);
}

// Never run; outlives every node.
boost::asio::io_context& idle_context()
{
    static boost::asio::io_context ioc;
    return ioc;
}

constexpr std::uint64_t k_last_txout_nonce = 0x0123456789abcdefULL;

// A V35 share's contents, as a peer sends them. Its coinbase is empty, so
// phase 1 refuses it at its first check (share_init_verify: bad coinbase
// size) and the chain never takes it.
std::vector<unsigned char> packed_v35()
{
    dgb::PaddingBugfixShare v35;
    v35.m_hash_link.m_state.m_data.assign(32, 0x00);
    v35.m_last_txout_nonce = k_last_txout_nonce;
    dgb::ShareType st;
    st = new dgb::PaddingBugfixShare(v35);
    auto packed = pack(st);
    // The next share of this type may get this object's memory back, and a
    // BaseShare's m_last_txout_nonce has no initializer. Leave a different
    // value in it, so a loader that skips the field cannot read the packed
    // nonce back from reused memory.
    st.invoke([](auto* obj) { obj->m_last_txout_nonce = ~k_last_txout_nonce; });
    st.destroy();
    const auto* p = reinterpret_cast<const unsigned char*>(packed.data());
    return std::vector<unsigned char>(p, p + packed.size());
}

const std::vector<std::byte>& test_prefix()
{
    static const std::vector<std::byte> prefix{
        std::byte{0xfa}, std::byte{0xc3}, std::byte{0xb6}, std::byte{0xdb}};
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

// A peer on a real 127.0.0.1 TCP pair, as the handlers see one.
struct SocketPeer
{
    boost::asio::io_context ioc;
    tcp::acceptor acceptor{ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0)};
    std::unique_ptr<tcp::socket> theirs;
    StubCommunicator stub;
    dgb::NodeImpl::peer_ptr peer;

    SocketPeer()
    {
        acceptor.listen();
        auto ours = std::make_unique<tcp::socket>(ioc);
        ours->connect(acceptor.local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor.accept());
        auto sock = std::make_shared<core::Socket>(
            std::move(ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        peer = std::make_shared<dgb::NodeImpl::peer_t>(sock);
    }
};

// The real typed shares / sharereply handlers of `Generation`. The raw-frame
// entry is supplied by pool::NodeBridge in production and is stubbed here.
template <typename Generation>
class HandlerNode : public Generation
{
public:
    using Generation::handle;
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    HandlerNode()
    {
        this->m_chain = &this->m_tracker.chain;
        // processing_shares_phase2 ends with run_think(); the running flag
        // makes it return at once.
        this->m_think_running.store(true);
        this->m_context = &idle_context();
    }

    // A shares message through phase 1 (verify pool) and phase 2 (`ioc`).
    // Returns the number of share objects the batch freed.
    std::uint64_t shares(const std::vector<unsigned char>& contents, dgb::NodeImpl::peer_ptr peer)
    {
        boost::asio::io_context ioc;
        this->m_context = &ioc;
        const std::uint64_t before = destroyed();
        auto m = std::make_unique<dgb::message_shares>();
        m->m_shares.push_back(chain::RawShare(35, BaseScript(contents)));
        this->handle(std::move(m), peer);
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (destroyed() == before && std::chrono::steady_clock::now() < end) {
            ioc.run_for(std::chrono::milliseconds(5));
            if (ioc.stopped())
                ioc.restart();
        }
        ioc.run_for(std::chrono::milliseconds(20));
        this->m_context = &idle_context();
        return destroyed() - before;
    }

    // A good sharereply for a request this node never made. Returns the
    // number of share objects the dropped reply freed.
    std::uint64_t sharereply(const std::vector<unsigned char>& contents, dgb::NodeImpl::peer_ptr peer)
    {
        const std::uint64_t before = destroyed();
        auto m = std::make_unique<dgb::message_sharereply>();
        m->m_id = uint256(0x7e57);
        m->m_result = dgb::ShareReplyResult::good;
        m->m_shares.push_back(chain::RawShare(35, BaseScript(contents)));
        this->handle(std::move(m), peer);
        return destroyed() - before;
    }

    std::size_t chain_size() { return this->m_tracker.chain.size(); }
    std::size_t pending_adds() const { return this->m_pending_adds.size(); }
    std::size_t raw_bytes() const
    {
        return this->m_raw_share_pending.size() + this->m_raw_share_cache.size();
    }
};

template <typename Generation>
void the_handlers_refuse_contents_that_run_past_the_share(const char* gen)
{
    SCOPED_TRACE(gen);
    const auto exact = packed_v35();
    auto longer = exact;
    longer.push_back(0x00);

    SocketPeer sp;
    const std::int64_t live_before = live();
    {
        HandlerNode<Generation> node;
        EXPECT_EQ(node.shares(longer, sp.peer), 0u)
            << "shares: a share read from the longer contents reached a batch";
        EXPECT_EQ(node.chain_size(), 0u);
        EXPECT_EQ(node.pending_adds(), 0u);
        EXPECT_EQ(node.raw_bytes(), 0u) << "shares: bytes kept from the longer contents";
    }
    EXPECT_EQ(live(), live_before) << "shares: the share read from the longer contents was not freed";
    {
        HandlerNode<Generation> node;
        EXPECT_EQ(node.shares(exact, sp.peer), 1u)
            << "shares: the exact contents did not reach the batch";
        EXPECT_EQ(node.chain_size(), 0u);
        EXPECT_EQ(node.raw_bytes(), 0u);
    }
    {
        HandlerNode<Generation> node;
        EXPECT_EQ(node.sharereply(longer, sp.peer), 0u)
            << "sharereply: a share read from the longer contents reached the reply";
        EXPECT_EQ(node.chain_size(), 0u);
    }
    {
        HandlerNode<Generation> node;
        EXPECT_EQ(node.sharereply(exact, sp.peer), 1u)
            << "sharereply: the exact contents were not loaded into the reply";
    }
}

} // namespace

// (1) The loader: one byte after the share is refused; the exact bytes load.
TEST(DgbShareLateEnd, TheLoaderRefusesBytesAfterTheShare)
{
    const auto exact = packed_v35();
    auto longer = exact;
    longer.push_back(0x00);

    chain::RawShare raw(35, BaseScript(longer));
    const std::int64_t live_before = live();
    try {
        auto s = dgb::load_share(raw, NetService{"test", 0});
        s.destroy();
        ADD_FAILURE() << "load_share took contents with a byte after the share";
    } catch (const std::invalid_argument& e) {
        EXPECT_EQ(std::string(e.what()), "share contents run past the share's end");
    }
    EXPECT_EQ(live(), live_before) << "the loader did not free the share it refused";

    chain::RawShare ok(35, BaseScript(exact));
    auto s = dgb::load_share(ok, NetService{"test", 0});
    EXPECT_NE(dgb::share_ptr_id(s), static_cast<const void*>(nullptr)) << "the exact contents did not load";
    EXPECT_EQ(s.version(), 35);
    std::uint64_t nonce = 0;
    s.invoke([&](auto* obj) { nonce = obj->m_last_txout_nonce; });
    EXPECT_EQ(nonce, k_last_txout_nonce) << "the loaded share lost its last_txout_nonce";
    s.destroy();
}

// (2) + (3) Through the real handlers of the generation live on DGB today.
TEST(DgbShareLateEnd, LegacyHandlersRefuseContentsThatRunPastTheShare)
{
    QuietLog quiet;
    the_handlers_refuse_contents_that_run_past_the_share<dgb::Legacy>("Legacy");
}

// (2) + (3) Through the real handlers of the newer generation.
TEST(DgbShareLateEnd, ActualHandlersRefuseContentsThatRunPastTheShare)
{
    QuietLog quiet;
    the_handlers_refuse_contents_that_run_past_the_share<dgb::Actual>("Actual");
}
