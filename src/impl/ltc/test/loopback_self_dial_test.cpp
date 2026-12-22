// SPDX-License-Identifier: AGPL-3.0-or-later
//
// ltc_loopback_self_dial_test: a real ltc::Node on 127.0.0.1 dials its own
// listen address. Both ends of that link are this node, so the version from
// each end carries our own nonce: handle_version answers nullopt on both and
// both ends are closed, often in the same io_context slice. 127.0.0.1 is never
// banned (p2pool p2p.py:99), so the node may dial it again at once.
//
//   OneSelfDialEndsWithNoLink         both ends were linked, then neither: no
//                                     link, no nonce entry, nothing pending,
//                                     no ban
//   TwentySelfDialsInARow             the same, 20 times on one node
//   TwoSelfDialsAtOnce                two dials in flight to the same address
//   AnotherNodeLinksAfterSelfDials    the node still links to a second node
//
// The waits sample the link count after every handler: both ends of a self
// link can be linked and closed inside one 20 ms slice of the io_context.
//
// A case for AddressSanitizer: a closed link's memory used after its close
// is a report. The functional checks hold in every build.
//
// FOLDED into the EXISTING allowlisted share_test target.

#include <gtest/gtest.h>

#include <impl/ltc/config.hpp>
#include <impl/ltc/messages.hpp>
#include <impl/ltc/node.hpp>

#include <pool/node.hpp>
#include <pool/test/one_link_per_peer_kat.hpp>

#include <core/filesystem.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <unistd.h>

namespace {

namespace kat = pool::link::kat;

struct LtcSelf
{
    using Node    = ltc::Node;
    using Impl    = ltc::NodeImpl;
    using Proto   = ltc::Legacy;
    using Config  = ltc::Config;
    using Version = ltc::message_version;
    using Addrme  = ltc::message_addrme;
    static uint32_t version() { return ltc::PoolConfig::ADVERTISED_PROTOCOL_VERSION; }
    static uint16_t p2p_port() { return ltc::PoolConfig::P2P_PORT; }
    static const char* name() { return "ltc"; }
    static std::unique_ptr<Config> make_config()
    {
        auto c = std::make_unique<Config>("ltc_selfdial_test");
        c->m_testnet = false;
        c->pool()->m_bootstrap_addrs.clear();
        return c;
    }
};

// The link KAT's probe, plus the counts this case reads.
class SelfProbe : public kat::Probe<LtcSelf>
{
public:
    SelfProbe(boost::asio::io_context* ctx, ltc::NodeImpl::config_t* cfg)
        : ltc::NodeImpl(ctx, cfg), kat::Probe<LtcSelf>(ctx, cfg) {}

    size_t links() const { return this->m_connections.size(); }
    size_t peers() const { return this->m_peers.size(); }
    bool banned(const NetService& a) const { return this->is_banned(a); }
};

// A node on `ioc` that listens on 127.0.0.1, with its own data dir (as the
// link KAT's LiveNode).
class SelfNode
{
public:
    SelfNode(boost::asio::io_context& ioc, uint64_t nonce)
    {
        m_prev = core::filesystem::data_dir_override();
        static int seq = 0;
        m_dir = std::filesystem::temp_directory_path()
              / ("c2pool-ltc-selfdial-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
        std::filesystem::remove_all(m_dir);
        std::filesystem::create_directories(m_dir);
        core::filesystem::set_data_dir(m_dir);
        m_config = LtcSelf::make_config();
        m_config->pool()->m_prefix = kat::test_prefix();
        m_node = std::make_unique<SelfProbe>(&ioc, m_config.get());
        m_node->set_nonce(nonce);
        if (!m_node->listen_on("127.0.0.1", 0))
            throw std::runtime_error("the node could not listen on 127.0.0.1");
    }
    ~SelfNode()
    {
        m_node.reset();
        core::filesystem::set_data_dir(m_prev);
        std::error_code ec;
        std::filesystem::remove_all(m_dir, ec);
    }
    SelfNode(const SelfNode&) = delete;
    SelfNode& operator=(const SelfNode&) = delete;

    SelfProbe* operator->() const { return m_node.get(); }
    NetService at() const { return NetService{std::string("127.0.0.1"), m_node->bound_port()}; }

private:
    std::filesystem::path m_prev;
    std::filesystem::path m_dir;
    std::unique_ptr<ltc::Config> m_config;
    std::unique_ptr<SelfProbe> m_node;
};

constexpr uint64_t kSelf  = 0x5e1f'd1a1'5e1f'd1a1ull;
constexpr uint64_t kOther = 0x0123'4567'89ab'cdefull;

// Runs `ioc` in 20 ms slices, as the node's own loop runs it, until done()
// holds or 10 s pass. `most_links` keeps the largest link count seen after a
// slice.
template <typename Done>
bool run_until(boost::asio::io_context& ioc, const SelfNode& n, size_t& most_links, Done&& done)
{
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!done() && std::chrono::steady_clock::now() < end) {
        ioc.restart();
        ioc.run_for(std::chrono::milliseconds(20));
        most_links = std::max(most_links, n->links());
    }
    return done();
}

// Runs `ioc` one handler at a time until done() holds or 10 s pass, keeping
// the largest link count seen after any handler.
template <typename Done>
bool step_until(boost::asio::io_context& ioc, const SelfNode& n, size_t& most_links, Done&& done)
{
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!done() && std::chrono::steady_clock::now() < end) {
        ioc.restart();
        ioc.run_one_for(std::chrono::milliseconds(20));
        most_links = std::max(most_links, n->links());
    }
    return done();
}

// Lets the last handlers of closed links run (their reads end, their posted
// releases run).
void settle(boost::asio::io_context& ioc)
{
    for (int i = 0; i < 10; ++i) {
        ioc.restart();
        ioc.run_for(std::chrono::milliseconds(20));
    }
}

// The node holds nothing for its own address.
void expect_clear(const SelfNode& n, const std::string& tag)
{
    EXPECT_EQ(n->links(), 0u) << tag;
    EXPECT_EQ(n->peers(), 0u) << tag;
    EXPECT_FALSE(n->link_of(kSelf).has_value()) << tag;
    EXPECT_FALSE(n->is_pending(n.at())) << tag;
    EXPECT_FALSE(n->is_outbound(n.at())) << tag;
    EXPECT_FALSE(n->banned(n.at())) << tag << ": 127.0.0.1 is never banned";
}

} // namespace

TEST(LtcLoopbackSelfDial, OneSelfDialEndsWithNoLink)
{
    boost::asio::io_context ioc;
    SelfNode n(ioc, kSelf);
    const NetService self = n.at();

    size_t most = 0;
    n->dial(self);
    const bool both = step_until(ioc, n, most, [&] { return most >= 2; });
    const bool ended = step_until(ioc, n, most, [&] {
        return n->links() == 0 && n->peers() == 0 && !n->is_pending(self);
    });
    settle(ioc);

    EXPECT_TRUE(both) << "both ends of the self link were linked (most " << most << ")";
    EXPECT_TRUE(ended);
    expect_clear(n, "one self dial");
}

TEST(LtcLoopbackSelfDial, TwentySelfDialsInARow)
{
    boost::asio::io_context ioc;
    SelfNode n(ioc, kSelf);
    const NetService self = n.at();

    for (int round = 0; round < 20; ++round) {
        size_t most = 0;
        n->dial(self);
        const bool ended = step_until(ioc, n, most, [&] {
            return most >= 2 && n->links() == 0 && n->peers() == 0 && !n->is_pending(self);
        });
        ASSERT_TRUE(ended) << "round " << round << " (most " << most << ")";
    }
    settle(ioc);
    expect_clear(n, "20 self dials");
}

TEST(LtcLoopbackSelfDial, TwoSelfDialsAtOnce)
{
    boost::asio::io_context ioc;
    SelfNode n(ioc, kSelf);
    const NetService self = n.at();

    for (int round = 0; round < 10; ++round) {
        size_t most = 0;
        n->dial(self);
        n->dial(self);
        const bool ended = step_until(ioc, n, most, [&] {
            return most >= 2 && n->links() == 0 && n->peers() == 0 && !n->is_pending(self);
        });
        settle(ioc);
        ASSERT_TRUE(ended) << "round " << round << " (most " << most << ")";
        EXPECT_EQ(n->links(), 0u) << "round " << round;
    }
    expect_clear(n, "two self dials at once");
}

TEST(LtcLoopbackSelfDial, AnotherNodeLinksAfterSelfDials)
{
    boost::asio::io_context ioc;
    SelfNode a(ioc, kSelf);
    SelfNode b(ioc, kOther);
    const NetService a_at = a.at(), b_at = b.at();

    for (int round = 0; round < 3; ++round) {
        size_t most = 0;
        a->dial(a_at);
        ASSERT_TRUE(step_until(ioc, a, most, [&] {
            return most >= 2 && a->links() == 0 && a->peers() == 0 && !a->is_pending(a_at);
        })) << "round " << round;
    }

    size_t most = 0;
    a->dial(b_at);
    const bool linked = run_until(ioc, a, most, [&] {
        return a->link_of(kOther).has_value() && b->link_of(kSelf).has_value();
    });
    EXPECT_TRUE(linked) << "A links to B after its self dials";
    EXPECT_TRUE(a->link_of(kOther) == std::optional<NetService>{b_at});
    EXPECT_FALSE(a->banned(a_at));
    EXPECT_FALSE(a->link_of(kSelf).has_value());
}
