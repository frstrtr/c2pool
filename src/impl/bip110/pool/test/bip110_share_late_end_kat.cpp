// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// A share's contents end where the share ends.
//
// p2pool's unpack() refuses bytes left over after the share it read
// (util/pack.py: LateEnd), and its load_share unpacks a share's contents that
// way. bip110::pool::load_share(RawShare&) refuses them too, so the raw copy
// the node keeps for relay and persist is exactly the share it belongs to.
// Pinned through the real handlers, with a packed V36 share and the same
// bytes plus one:
//
//   [1] load_share refuses the longer contents, freeing the share it read
//       (the live share count is the same before and after), and loads the
//       exact ones. The share sets a last_txout_nonce and the loaded share
//       must carry it, so that field dropped from both the packer and the
//       loader shows;
//   [2] the shares handler hands nothing on from the longer contents: no
//       share reaches a batch, the chain or the received-bytes maps. The
//       exact contents reach the batch (phase 1 then refuses this made-up
//       share and the batch frees it, which the destroy counter shows);
//   [3] the sharereply handler puts nothing in the reply from the longer
//       contents. The exact contents are loaded and freed with a reply
//       nobody asked for.
//
// Rides bip110_peer_info_snapshot_kat; its main() calls
// run_bip110_share_late_end_checks().
// ---------------------------------------------------------------------------

#include "../messages.hpp"
#include "../node.hpp"
#include "../peer.hpp"
#include "../share.hpp"

#include <core/netaddress.hpp>
#include <core/pack.hpp>
#include <core/socket.hpp>
#include <core/uint256.hpp>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <source_location>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

namespace bp = bip110::pool;

int g_lfail = 0;
void lexpect(const char* name, bool ok)
{
    std::printf("  [%s] %s\n", ok ? "ok" : "FAIL", name);
    if (!ok) ++g_lfail;
}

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
    return bp::orphan_share_destroy_counter().load(std::memory_order_relaxed);
}

std::int64_t live()
{
    return bp::live_share_count().load(std::memory_order_relaxed);
}

// The share getter's request timers wait here. Never run; outlives every node.
boost::asio::io_context& idle_context()
{
    static boost::asio::io_context ioc;
    return ioc;
}

// A V36 share's contents, as a peer sends them. Its coinbase is empty, so
// phase 1 refuses it at its first check (share_init_verify: bad coinbase
// size) and the chain never takes it.
// Not zero, so a field the packer and the loader both skip still shows.
constexpr std::uint64_t k_last_txout_nonce = 0x0123456789abcdefULL;

std::vector<unsigned char> packed_v36()
{
    bp::MergedMiningShare s;
    s.m_hash_link.m_state.m_data.assign(32, 0x00);
    s.m_last_txout_nonce = k_last_txout_nonce;
    bp::ShareType st;
    st = new bp::MergedMiningShare(s);
    auto packed = pack(st);
    st.destroy();
    const auto* p = reinterpret_cast<const unsigned char*>(packed.data());
    return std::vector<unsigned char>(p, p + packed.size());
}

const std::uint64_t kType = bp::MergedMiningShare::version;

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

// A peer over a loopback socket pair whose io_context never runs.
struct SocketPeer
{
    boost::asio::io_context ioc;
    std::unique_ptr<boost::asio::ip::tcp::acceptor> acceptor;
    std::unique_ptr<boost::asio::ip::tcp::socket> theirs;
    StubCommunicator stub;
    bp::NodeImpl::peer_ptr peer;

    SocketPeer()
    {
        using boost::asio::ip::tcp;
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
        peer = std::make_shared<bp::NodeImpl::peer_t>(sock);
    }
};

// The real typed shares / sharereply handlers. The raw-frame entry is
// supplied by pool::NodeBridge in production and is stubbed here. The
// io_context is declared before the node in every case, so the node goes
// first.
class HandlerNode : public bp::Actual
{
public:
    using bp::Actual::handle;
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    explicit HandlerNode(boost::asio::io_context& ioc) : m_ioc(ioc)
    {
        this->m_chain = &this->m_tracker.chain;
        // processing_shares_phase2 ends with run_think(); a held slot makes
        // it return at once.
        this->m_think_running.store(true);
        this->m_context = &ioc;
        this->m_share_getter.m_context = &idle_context();
    }

    // A shares message through phase 1 (verify pool) and phase 2 (the
    // io_context). Returns the number of share objects the batch freed.
    std::uint64_t shares(const std::vector<unsigned char>& contents, bp::NodeImpl::peer_ptr peer)
    {
        const std::uint64_t before = destroyed();
        auto m = std::make_unique<bp::message_shares>();
        m->m_shares.push_back(chain::RawShare(kType, BaseScript(contents)));
        this->handle(std::move(m), peer);
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (destroyed() == before && std::chrono::steady_clock::now() < end) {
            m_ioc.run_for(std::chrono::milliseconds(5));
            if (m_ioc.stopped())
                m_ioc.restart();
        }
        m_ioc.run_for(std::chrono::milliseconds(20));
        return destroyed() - before;
    }

    // A good sharereply for a request this node never made. Returns the
    // number of share objects the dropped reply freed.
    std::uint64_t sharereply(const std::vector<unsigned char>& contents, bp::NodeImpl::peer_ptr peer)
    {
        const std::uint64_t before = destroyed();
        auto m = std::make_unique<bp::message_sharereply>();
        m->m_id = uint256(0x7e57);
        m->m_result = bp::ShareReplyResult::good;
        m->m_shares.push_back(chain::RawShare(kType, BaseScript(contents)));
        this->handle(std::move(m), peer);
        return destroyed() - before;
    }

    std::size_t chain_size() { return this->m_tracker.chain.size(); }
    std::size_t pending_adds() const { return this->m_pending_adds.size(); }
    std::size_t raw_bytes() const
    {
        return this->m_raw_share_pending.size() + this->m_raw_share_cache.size();
    }

private:
    boost::asio::io_context& m_ioc;
};

} // namespace

int run_bip110_share_late_end_checks()
{
    std::printf("bip110 share late end: a share's contents end where the share ends\n");
    QuietLog quiet;
    const auto exact = packed_v36();
    auto longer = exact;
    longer.push_back(0x00);

    // [1] The loader.
    {
        bool refused = false;
        std::string why;
        chain::RawShare raw(kType, BaseScript(longer));
        const std::int64_t live_before = live();
        try {
            auto s = bp::load_share(raw, NetService{"kat", 0});
            s.destroy();
        } catch (const std::invalid_argument& e) {
            refused = true;
            why = e.what();
        }
        lexpect("[1] load_share refuses contents with a byte after the share",
                refused && why == "share contents run past the share's end");
        lexpect("[1] the share the loader refused is freed (live count unchanged)",
                live() == live_before);

        bool loaded = false;
        std::uint64_t nonce = 0;
        chain::RawShare ok(kType, BaseScript(exact));
        try {
            auto s = bp::load_share(ok, NetService{"kat", 0});
            loaded = bp::share_ptr_id(s) != nullptr;
            s.ACTION({ nonce = obj->m_last_txout_nonce; });
            s.destroy();
        } catch (const std::exception&) {
            loaded = false;
        }
        lexpect("[1] the exact contents load", loaded);
        lexpect("[1] the loaded share carries the packed last_txout_nonce",
                nonce == k_last_txout_nonce);
    }

    SocketPeer sp;
    // [2] The shares handler.
    {
        const std::int64_t live_before = live();
        {
            boost::asio::io_context ioc;
            HandlerNode node(ioc);
            const auto freed = node.shares(longer, sp.peer);
            lexpect("[2] shares: nothing read from the longer contents reaches a batch, the chain or the bytes maps",
                    freed == 0 && node.chain_size() == 0 && node.pending_adds() == 0 &&
                    node.raw_bytes() == 0);
        }
        lexpect("[2] shares: the share read from the longer contents is freed (live count unchanged)",
                live() == live_before);
    }
    {
        boost::asio::io_context ioc;
        HandlerNode node(ioc);
        const auto freed = node.shares(exact, sp.peer);
        lexpect("[2] shares: the exact contents reach the batch (and phase 1 refuses this share)",
                freed == 1 && node.chain_size() == 0 && node.raw_bytes() == 0);
    }
    // [3] The sharereply handler.
    {
        boost::asio::io_context ioc;
        HandlerNode node(ioc);
        lexpect("[3] sharereply: nothing read from the longer contents reaches the reply",
                node.sharereply(longer, sp.peer) == 0 && node.chain_size() == 0);
    }
    {
        boost::asio::io_context ioc;
        HandlerNode node(ioc);
        lexpect("[3] sharereply: the exact contents are loaded into the reply",
                node.sharereply(exact, sp.peer) == 1);
    }

    std::printf("bip110 share late end: %s (%d failed)\n",
                g_lfail == 0 ? "PASS" : "FAIL", g_lfail);
    return g_lfail;
}
