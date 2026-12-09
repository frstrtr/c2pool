// SPDX-License-Identifier: AGPL-3.0-or-later
//
// GAP5 step 2c: 'shares' handler on the ACTUAL arm (protocol_actual.cpp
// Actual::HANDLER(shares)), pinned against canonical p2pool-dash p2p.py
// (9a0a609) handle_shares :332-355.
//
// CURRENT BEHAVIOUR, PINNED:
//   tx-hash resolution runs for share version >= 13 && < 34
//     -> SharesTxResolutionVersionHandling
//   a wrapped share of type < 16 goes to load_share
//     -> SharesTypeBelowVersionHandling
//   an unknown new_transaction_hash: warning, share processed, peer kept
//     -> SharesUnknownTxHandling
//
// Every case drives dash::Actual::handle_message(message_shares::make_raw)
// on a real dash::Node with its own LevelDB and a real loopback socket peer.
//
// FOLDED into the EXISTING allowlisted test_dash_node target (#769 trap).

#include <gtest/gtest.h>

#include "dash_v36_mint_fixture.hpp"

#include <impl/dash/messages.hpp>
#include <impl/dash/peer_misbehaviour.hpp>

#include <boost/core/null_deleter.hpp>
#include <boost/log/core.hpp>
#include <boost/log/expressions.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/smart_ptr/make_shared_object.hpp>

#include <atomic>
#include <chrono>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

namespace {

// Collects every Boost.Log record emitted while it is alive.
struct LogCapture
{
    using backend_t = boost::log::sinks::text_ostream_backend;
    using sink_t = boost::log::sinks::synchronous_sink<backend_t>;

    std::ostringstream os;
    boost::shared_ptr<sink_t> sink;

    LogCapture()
    {
        auto be = boost::make_shared<backend_t>();
        be->add_stream(boost::shared_ptr<std::ostream>(&os, boost::null_deleter()));
        be->auto_flush(true);
        sink = boost::make_shared<sink_t>(be);
        sink->set_formatter(boost::log::expressions::stream << boost::log::expressions::smessage);
        boost::log::core::get()->add_sink(sink);
    }
    ~LogCapture() { boost::log::core::get()->remove_sink(sink); }

    std::string text()
    {
        sink->flush();
        return os.str();
    }
    bool contains(const std::string& s) { return text().find(s) != std::string::npos; }
};

struct CountingPow
{
    std::shared_ptr<std::atomic<int>> calls = std::make_shared<std::atomic<int>>(0);
    core::CoinParams wrap(core::CoinParams p) const
    {
        auto inner = p.pow_func;
        auto c = calls;
        p.pow_func = [inner, c](std::span<const unsigned char> h) {
            c->fetch_add(1);
            return inner(h);
        };
        return p;
    }
    int n() const { return calls->load(); }
};

struct SharesProbe : dash::Node
{
    SharesProbe(boost::asio::io_context* ctx, dash::Config* cfg)
        : dash::NodeImpl(ctx, cfg), dash::Node(ctx, cfg) {}
    void hold_think_slot(bool hold) { m_think_running.store(hold); if (!hold) m_rethink_pending.store(false); }
};

struct SharesRig
{
    boost::asio::io_context ioc;
    dash::Config cfg{"dash-actual-shares-kat"};
    LoopbackPair pair;
    StubCommunicator stub;
    CountingPow pow;
    std::unique_ptr<SharesProbe> node;
    std::shared_ptr<core::Socket> sock;
    dash::NodeImpl::peer_ptr peer;

    SharesRig(const core::CoinParams& p, const std::string& sub)
    {
        node = std::make_unique<SharesProbe>(&ioc, &cfg);
        node->tracker().m_coin_params = pow.wrap(p);
        fs::create_directories(core::filesystem::config_path() / sub);
        node->init_storage(sub);
        node->hold_think_slot(true);
        sock = std::make_shared<core::Socket>(
            std::move(pair.ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        peer = std::make_shared<dash::NodeImpl::peer_t>(sock);
    }
    ~SharesRig()
    {
        node->join_compute_pools();
        node->hold_think_slot(false);
        node->shutdown_persistence();
        peer.reset();
        sock.reset();
        node.reset();
    }

    dash::Actual& actual() { return static_cast<dash::Actual&>(*node); }
    bool open() const { return sock->status(); }

    void send(std::vector<chain::RawShare> shares)
    {
        actual().handle_message(dash::message_shares::make_raw(shares), peer);
    }

    void pump(int ms = 300)
    {
        const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        while (std::chrono::steady_clock::now() < end) {
            ioc.restart();
            ioc.run_for(std::chrono::milliseconds(10));
        }
    }

    bool inserted(const uint256& h)
    {
        for (int i = 0; i < 400; ++i) {
            ioc.restart();
            ioc.run_for(std::chrono::milliseconds(20));
            auto g = node->read_tracker();
            if (g && g->chain.contains(h))
                return true;
        }
        return false;
    }

    uint64_t parse_failures() const
    {
        return node->misbehaviour_notes(dash::misbehaviour::Offence::parse_failure);
    }
};

chain::RawShare raw(uint64_t type, const Bytes& wire) { return chain::RawShare(type, PackStream(wire)); }

const std::string kUnknownTx = "Peer referenced unknown transaction ";

} // namespace

// p2p.py:336 `if wrappedshare['type'] >= 13`. Current: version >= 13 && < 34.
// A type-36 share carries no new_transaction_hashes on the wire, so none is
// resolved; a type-16 share on the same network is resolved.
TEST(DashActualShares, SharesTxResolutionVersionHandling)
{
    IdentityGuard guard;
    DataDirGuard dd("c2pool_dash_actual_shares_d7");

    // type 16, mined on the public profile.
    const auto pub = public_params();
    dash::ShareChain scratch16;
    auto v16 = mine_v16(scratch16, pub, info(uint256(), 1, 0xaa, 16)).share;
    v16.m_new_transaction_hashes = {tag_hash(0xd7)};
    const Bytes w16 = wire_of(v16);

    const auto p = iso_params(36);
    ASSERT_TRUE(SharechainConfig::v36_network());
    const auto sh = [&] {
        dash::ShareChain scratch;
        return mine_v36(scratch, p, info(uint256(), 1, 0xa0, 36));
    }();
    auto v36 = sh.share;
    v36.m_new_transaction_hashes = {tag_hash(0xd7)};
    const Bytes w36 = wire_of(v36);

    // Wire: type 36 has no new_transaction_hashes field; type 16 has it.
    {
        auto r36 = raw(36, w36);
        auto loaded = dash::load_share(r36, NetService("127.0.0.1", 1));
        loaded.ACTION({ EXPECT_TRUE(obj->m_new_transaction_hashes.empty()); });
        loaded.ACTION({ EXPECT_EQ(share_t::version, 36u); });
        loaded.destroy();
        EXPECT_EQ(w36, wire_of(sh.share));
    }
    {
        auto r16 = raw(16, w16);
        auto loaded = dash::load_share(r16, NetService("127.0.0.1", 1));
        loaded.ACTION({ EXPECT_EQ(obj->m_new_transaction_hashes, std::vector<uint256>{tag_hash(0xd7)}); });
        loaded.destroy();
    }

    const std::string unknown = kUnknownTx + tag_hash(0xd7).ToString();
    {
        DataDirGuard sub("c2pool_dash_actual_shares_d7_36");
        SharesRig rig(p, SharechainConfig::data_subdir(false));
        LogCapture log;
        rig.send({raw(36, w36)});
        EXPECT_TRUE(rig.inserted(sh.share.m_hash));
        EXPECT_FALSE(log.contains(kUnknownTx)) << log.text();
        EXPECT_TRUE(rig.open());
    }
    {
        DataDirGuard sub("c2pool_dash_actual_shares_d7_16");
        SharesRig rig(p, SharechainConfig::data_subdir(false));
        LogCapture log;
        rig.send({raw(16, w16)});
        rig.pump();
        EXPECT_TRUE(log.contains(unknown)) << log.text();
        EXPECT_TRUE(rig.open());
    }
}

// p2p.py:334 `if wrappedshare['type'] < p2pool_data.Share.VERSION: continue`
// (Share.VERSION = 16, data.py:69). Current: no type check; type 15 goes to
// load_share, which throws; warning, parse_failure noted (v36 network only),
// next share in the message processed.
TEST(DashActualShares, SharesTypeBelowVersionHandling)
{
    IdentityGuard guard;
    DataDirGuard dd("c2pool_dash_actual_shares_d8");

    const auto pub = public_params();
    dash::ShareChain scratch16;
    const auto b16 = mine_v16(scratch16, pub, info(uint256(), 1, 0xaa, 16));
    const Bytes w16 = wire_of(b16.share);
    const std::string load_fail = "Failed to load share (type=15)";

    // Public profile.
    {
        ASSERT_FALSE(SharechainConfig::v36_network());
        SharesRig rig(pub, SharechainConfig::data_subdir(false));
        LogCapture log;
        rig.send({raw(15, w16), raw(16, w16)});
        EXPECT_TRUE(rig.inserted(b16.share.m_hash));
        EXPECT_TRUE(log.contains(load_fail)) << log.text();
        EXPECT_EQ(rig.parse_failures(), 0u);
        EXPECT_TRUE(rig.open());
        EXPECT_FALSE(rig.node->is_banned(rig.peer->addr()));
    }

    // Isolated v36 profile.
    const auto p = iso_params(36);
    ASSERT_TRUE(SharechainConfig::v36_network());
    const auto sh = [&] {
        dash::ShareChain scratch;
        return mine_v36(scratch, p, info(uint256(), 1, 0xa0, 36));
    }();
    {
        SharesRig rig(p, SharechainConfig::data_subdir(false));
        LogCapture log;
        rig.send({raw(15, w16), raw(36, wire_of(sh.share))});
        EXPECT_TRUE(rig.inserted(sh.share.m_hash));
        EXPECT_TRUE(log.contains(load_fail)) << log.text();
        EXPECT_EQ(rig.parse_failures(), 1u);
        EXPECT_TRUE(rig.open());
        EXPECT_FALSE(rig.node->is_banned(rig.peer->addr()));
    }
}

// p2p.py:338-350: unknown tx -> known_txs_cache lookup, else disconnect and
// return. Current: warning naming the hash; the share is processed; the
// connection stays open; no misbehaviour noted.
TEST(DashActualShares, SharesUnknownTxHandling)
{
    IdentityGuard guard;
    DataDirGuard dd("c2pool_dash_actual_shares_d9");

    const auto pub = public_params();
    dash::ShareChain chain;
    const auto refs = dash::producer::assemble_tx_refs(chain, uint256(), {tag_hash(0xd9)});
    ASSERT_EQ(refs.new_transaction_hashes, std::vector<uint256>{tag_hash(0xd9)});
    auto i = info(uint256(), 1, 0xbb, 16);
    i.new_transaction_hashes = refs.new_transaction_hashes;
    i.transaction_hash_refs = refs.transaction_hash_refs;
    const auto b = mine_v16(chain, pub, i);
    ASSERT_EQ(b.share.m_new_transaction_hashes, std::vector<uint256>{tag_hash(0xd9)});

    SharesRig rig(pub, SharechainConfig::data_subdir(false));
    LogCapture log;
    rig.send({raw(16, wire_of(b.share))});
    EXPECT_TRUE(rig.inserted(b.share.m_hash));
    EXPECT_EQ(rig.pow.n(), 1);
    EXPECT_TRUE(log.contains(kUnknownTx + tag_hash(0xd9).ToString())) << log.text();
    EXPECT_TRUE(rig.open());
    EXPECT_FALSE(rig.node->is_banned(rig.peer->addr()));
    EXPECT_EQ(rig.parse_failures(), 0u);
}
