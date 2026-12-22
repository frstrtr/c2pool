// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// raw_share_bytes_test.cpp -- the received bytes of a share follow the chain
// (rides dgb_share_test).
//
// Pinned on the real dgb::NodeImpl (default ctor: no io_context, no LevelDB,
// no timers):
//   (1) phase 2 keeps a share's received bytes only for the object the chain
//       adopts, and only in m_raw_share_pending: the relay cache gets none
//       before attempt_verify() accepts the share;
//   (2) acceptance (m_on_share_verified) moves the exact bytes to the relay
//       cache;
//   (3) a share attempt_verify() refuses (any of its checks, the required
//       share target among them) keeps no bytes;
//   (4) a share leaving the chain, verified or not, keeps no bytes;
//   (5) a duplicate, a phase-1 failure and bytes under another type number
//       add none, and leave the adopted share's bytes as they were;
//   (6) clean_tracker() limits each map on its own, every cycle.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/dgb/node.hpp>
#include <impl/dgb/share.hpp>
#include <core/netaddress.hpp>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <chrono>
#include <cstdint>
#include <fstream>
#include <future>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

uint256 H(uint64_t n) { return uint256(n); }

// Never run; outlives every node.
boost::asio::io_context& idle_context()
{
    static boost::asio::io_context ioc;
    return ioc;
}

struct TestNode : public dgb::NodeImpl
{
    TestNode() : dgb::NodeImpl()
    {
        m_chain = &m_tracker.chain;
        // processing_shares_phase2 ends with run_think(); the running flag
        // makes it return at once.
        m_think_running.store(true);
        m_context = &idle_context();
    }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using dgb::NodeImpl::processing_shares_phase2;
    using dgb::NodeImpl::m_tracker;
    using dgb::NodeImpl::m_tracker_mutex;
    using dgb::NodeImpl::m_raw_share_cache;
    using dgb::NodeImpl::m_raw_share_pending;
    using dgb::NodeImpl::m_think_pool;
    using dgb::NodeImpl::m_think_running;
    using dgb::NodeImpl::m_clean_running;
    using dgb::NodeImpl::m_context;
    using dgb::NodeImpl::clean_tracker;
};

constexpr uint64_t kVersion = dgb::PaddingBugfixShare::version;

dgb::PaddingBugfixShare* mk(const uint256& hash, const uint256& prev)
{
    auto* s = new dgb::PaddingBugfixShare(hash, prev);
    s->m_bits = 0x1e0fffff;
    s->m_max_bits = 0x1e0fffff;
    s->m_absheight = 1;
    return s;
}

dgb::ShareType var(dgb::PaddingBugfixShare* s)
{
    dgb::ShareType v;
    v = s;
    return v;
}

// Bytes that name their share, so a swap shows.
chain::RawShare raw_of(uint64_t tag, uint64_t type = kVersion)
{
    std::vector<unsigned char> b(40, 0);
    for (int i = 0; i < 8; ++i)
        b[i] = static_cast<unsigned char>(tag >> (8 * i));
    return chain::RawShare(type, BaseScript(b));
}

bool same(const chain::RawShare& a, const chain::RawShare& b)
{
    return a.type == b.type && a.contents.m_data == b.contents.m_data;
}

// One share with its received bytes through phase 2 (the IO thread's step).
void ingest(TestNode& node, dgb::PaddingBugfixShare* s, const chain::RawShare& raw)
{
    dgb::HandleSharesData d;
    d.add(var(s), {}, raw);
    node.processing_shares_phase2(d, NetService{});
}

template <typename Done>
bool run_until(boost::asio::io_context& ioc, Done done, std::chrono::milliseconds limit)
{
    const auto end = std::chrono::steady_clock::now() + limit;
    while (!done() && std::chrono::steady_clock::now() < end) {
        ioc.run_for(std::chrono::milliseconds(5));
        if (ioc.stopped())
            ioc.restart();
    }
    return done();
}

// One clean_tracker() cycle: its compute phase on the compute thread, its IO
// phase on `ioc`. False if it did not end.
bool clean_cycle(TestNode& node, boost::asio::io_context& ioc)
{
    node.m_context = &ioc;
    node.m_think_running.store(false);
    node.m_clean_running.store(false);
    node.clean_tracker();
    std::promise<void> done;
    auto ran = done.get_future();
    boost::asio::post(node.m_think_pool, [&done] { done.set_value(); });
    ran.wait();
    const bool ended = run_until(ioc, [&] { return !node.m_clean_running.load(); },
                                 std::chrono::seconds(10));
    node.m_think_running.store(true);
    node.m_context = &idle_context();
    return ended;
}

std::string read_file(const std::string& path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

size_t count_of(const std::string& s, const std::string& what)
{
    size_t n = 0;
    for (size_t p = s.find(what); p != std::string::npos; p = s.find(what, p + what.size()))
        ++n;
    return n;
}

// Code lines only: block and line comments taken out, so a call or a check
// that is commented out does not count.
std::string code_only(const std::string& src)
{
    std::string out;
    out.reserve(src.size());
    for (size_t i = 0; i < src.size();) {
        if (src.compare(i, 2, "/*") == 0) {
            const size_t end = src.find("*/", i + 2);
            i = (end == std::string::npos) ? src.size() : end + 2;
        } else if (src.compare(i, 2, "//") == 0) {
            const size_t end = src.find('\n', i);
            i = (end == std::string::npos) ? src.size() : end;
        } else {
            out += src[i++];
        }
    }
    return out;
}

// node.hpp beside DGB_NODE_SRC (dgb/test/CMakeLists.txt).
std::string node_hpp_path()
{
    std::string f = DGB_NODE_SRC;
    return f.substr(0, f.size() - 3) + "hpp";
}

// (1) Adopted: the bytes wait outside the relay cache.
TEST(DgbRawShareBytes, AnAdoptedShareKeepsItsBytesOutOfTheRelayCacheUntilVerified)
{
    QuietLog quiet;
    TestNode node;
    ingest(node, mk(H(1), uint256()), raw_of(1));

    ASSERT_TRUE(node.m_tracker.chain.contains(H(1)));
    ASSERT_EQ(node.m_raw_share_pending.count(H(1)), 1u) << "the adopted share's bytes were not kept";
    EXPECT_TRUE(same(node.m_raw_share_pending.at(H(1)), raw_of(1)));
    EXPECT_EQ(node.m_raw_share_cache.count(H(1)), 0u)
        << "the relay cache holds the bytes of a share attempt_verify() has not accepted";
}

// (2) Accepted: the exact bytes move to the relay cache.
TEST(DgbRawShareBytes, AcceptanceMovesTheExactBytesToTheRelayCache)
{
    QuietLog quiet;
    TestNode node;
    ingest(node, mk(H(2), uint256()), raw_of(2));
    ASSERT_EQ(node.m_raw_share_pending.count(H(2)), 1u);

    // What attempt_verify() calls once every check passed.
    ASSERT_TRUE(node.m_tracker.m_on_share_verified);
    node.m_tracker.m_on_share_verified(H(2));

    ASSERT_EQ(node.m_raw_share_cache.count(H(2)), 1u) << "acceptance did not promote the bytes";
    EXPECT_TRUE(same(node.m_raw_share_cache.at(H(2)), raw_of(2)));
    EXPECT_EQ(node.m_raw_share_pending.count(H(2)), 0u);
}

// (3) Refused by attempt_verify(): no bytes anywhere. The share below has no
// coinbase, so the first check throws; every refusal (the required share
// target included) takes this same branch.
TEST(DgbRawShareBytes, AShareVerificationRefusesKeepsNoBytes)
{
    QuietLog quiet;
    TestNode node;
    ingest(node, mk(H(3), uint256()), raw_of(3));
    ASSERT_EQ(node.m_raw_share_pending.count(H(3)), 1u);

    bool ok = true;
    {
        std::unique_lock<std::shared_mutex> l(node.m_tracker_mutex);
        ok = node.m_tracker.attempt_verify(H(3));
    }
    EXPECT_FALSE(ok) << "a share with no coinbase was accepted";
    EXPECT_TRUE(node.m_tracker.chain.contains(H(3)));
    EXPECT_EQ(node.m_raw_share_pending.count(H(3)), 0u)
        << "a share attempt_verify() refused kept its bytes";
    EXPECT_EQ(node.m_raw_share_cache.count(H(3)), 0u);
}

// (4a) Removed before verification (pruned, dropped as a bad share): no bytes.
TEST(DgbRawShareBytes, AShareRemovedUnverifiedKeepsNoBytes)
{
    QuietLog quiet;
    TestNode node;
    ingest(node, mk(H(4), uint256()), raw_of(4));
    ASSERT_EQ(node.m_raw_share_pending.count(H(4)), 1u);

    ASSERT_TRUE(node.m_tracker.chain.remove(H(4)));
    EXPECT_EQ(node.m_raw_share_pending.count(H(4)), 0u)
        << "the bytes of a share the chain dropped unverified stayed";
}

// (4b) A verified share the chain drops leaves the relay cache.
TEST(DgbRawShareBytes, AShareTheChainDropsLeavesTheRelayCache)
{
    QuietLog quiet;
    TestNode node;
    ingest(node, mk(H(5), uint256()), raw_of(5));
    node.m_tracker.m_on_share_verified(H(5));
    ASSERT_EQ(node.m_raw_share_cache.count(H(5)), 1u);

    ASSERT_TRUE(node.m_tracker.chain.remove(H(5)));
    EXPECT_EQ(node.m_raw_share_cache.count(H(5)), 0u)
        << "the relay cache kept the bytes of a share the chain dropped";
}

// (5a) A duplicate (same hash, another object, other bytes) adds none and
// leaves the adopted share's bytes as they were, before and after acceptance.
TEST(DgbRawShareBytes, ADuplicateAddsNoBytes)
{
    QuietLog quiet;
    TestNode node;
    ingest(node, mk(H(6), uint256()), raw_of(6));
    ingest(node, mk(H(6), uint256()), raw_of(66));
    ASSERT_EQ(node.m_raw_share_pending.count(H(6)), 1u);
    EXPECT_TRUE(same(node.m_raw_share_pending.at(H(6)), raw_of(6)))
        << "a duplicate replaced the adopted share's bytes";
    EXPECT_EQ(node.m_raw_share_cache.count(H(6)), 0u) << "a duplicate's bytes reached the relay cache";

    node.m_tracker.m_on_share_verified(H(6));
    ingest(node, mk(H(6), uint256()), raw_of(67));
    ASSERT_EQ(node.m_raw_share_cache.count(H(6)), 1u);
    EXPECT_TRUE(same(node.m_raw_share_cache.at(H(6)), raw_of(6)))
        << "a duplicate replaced the relay bytes of the verified share";
    EXPECT_EQ(node.m_raw_share_pending.count(H(6)), 0u);
}

// (5b) A phase-1 failure (null hash) and bytes under another type number add
// none.
TEST(DgbRawShareBytes, APhaseOneFailureAndAForeignTypeAddNoBytes)
{
    QuietLog quiet;
    TestNode node;
    {
        dgb::HandleSharesData d;
        d.add(var(new dgb::PaddingBugfixShare()), {}, raw_of(7));
        node.processing_shares_phase2(d, NetService{});
    }
    EXPECT_TRUE(node.m_raw_share_pending.empty());
    EXPECT_TRUE(node.m_raw_share_cache.empty());

    ingest(node, mk(H(8), uint256()), raw_of(8, kVersion + 1));
    ASSERT_TRUE(node.m_tracker.chain.contains(H(8)));
    EXPECT_EQ(node.m_raw_share_pending.count(H(8)), 0u)
        << "bytes under another type number were kept for relay";
}

// (6) clean_tracker() limits each map on its own, every cycle: over the limit
// a map is cleared, the other one is left alone.
TEST(DgbRawShareBytes, TheCleanCycleLimitsEachMapOnItsOwn)
{
    QuietLog quiet;
    TestNode node;
    node.set_cache_limits(1000, 1000, 4);
    for (uint64_t i = 1; i <= 6; ++i)
        node.m_raw_share_pending[H(100 + i)] = raw_of(100 + i);
    for (uint64_t i = 1; i <= 3; ++i)
        node.m_raw_share_cache[H(200 + i)] = raw_of(200 + i);
    ASSERT_EQ(node.m_raw_share_pending.size(), 6u) << "control: over the limit before the pass";

    boost::asio::io_context ioc;
    ASSERT_TRUE(clean_cycle(node, ioc)) << "the clean cycle did not end";
    EXPECT_TRUE(node.m_raw_share_pending.empty()) << "6 unverified entries over a limit of 4 stayed";
    EXPECT_EQ(node.m_raw_share_cache.size(), 3u) << "the relay cache under its limit was touched";

    for (uint64_t i = 4; i <= 6; ++i)
        node.m_raw_share_cache[H(200 + i)] = raw_of(200 + i);
    node.m_raw_share_pending[H(301)] = raw_of(301);
    ASSERT_TRUE(clean_cycle(node, ioc)) << "the clean cycle did not end";
    EXPECT_TRUE(node.m_raw_share_cache.empty()) << "6 relay entries over a limit of 4 stayed";
    EXPECT_EQ(node.m_raw_share_pending.size(), 1u) << "the unverified map under its limit was touched";
}

// (6b) Through the live path: phase 2 adopts six shares with their bytes
// while the limit is 4. With no clean pass the unverified map holds all six
// (the control: nothing on the ingest path bounds it); after one real
// clean_tracker() pass it is at the limit or under. (That pass also runs
// think(), whose refusals drop unverified bytes too; the limit's own effect is
// pinned by (6) on entries the pass does not verify.)
TEST(DgbRawShareBytes, PhaseTwoGrowsTheUnverifiedBytesPastTheLimitUntilACleanPass)
{
    QuietLog quiet;
    TestNode node;
    node.set_cache_limits(1000, 1000, 4);
    for (uint64_t i = 1; i <= 6; ++i)
        ingest(node, mk(H(400 + i), uint256()), raw_of(400 + i));
    ASSERT_EQ(node.m_tracker.chain.size(), 6u);
    EXPECT_EQ(node.m_raw_share_pending.size(), 6u)
        << "control: phase 2 alone should keep every adopted share's bytes";

    boost::asio::io_context ioc;
    ASSERT_TRUE(clean_cycle(node, ioc)) << "the clean cycle did not end";
    EXPECT_LE(node.m_raw_share_pending.size(), 4u) << "unverified bytes over the limit after a clean pass";
    EXPECT_LE(node.m_raw_share_cache.size(), 4u);
}

// (6c) Source, code lines only: the live 5 s tick in main_dgb.cpp calls
// clean_tracker(), and clean_tracker() checks both maps against the limit and
// clears the one over it.
TEST(DgbRawShareBytes, TheLiveTickCallsTheCleanPassThatLimitsBothMaps)
{
    const std::string main_cpp = code_only(read_file(DGB_MAIN_SRC));
    const std::string node_cpp = code_only(read_file(DGB_NODE_SRC));
    ASSERT_FALSE(main_cpp.empty());
    ASSERT_FALSE(node_cpp.empty());
    EXPECT_EQ(count_of(main_cpp, "p2p_node.clean_tracker();"), 1u)
        << "the live tick does not call clean_tracker()";

    const auto begin = node_cpp.find("void NodeImpl::clean_tracker()");
    ASSERT_NE(begin, std::string::npos);
    const auto end = node_cpp.find("\nvoid NodeImpl::", begin + 1);
    const std::string body = node_cpp.substr(begin, end == std::string::npos ? std::string::npos : end - begin);
    EXPECT_EQ(count_of(body, "m_raw_share_pending.size() > m_max_raw_shares"), 1u);
    EXPECT_EQ(count_of(body, "m_raw_share_pending.clear()"), 1u);
    EXPECT_EQ(count_of(body, "m_raw_share_cache.size() > m_max_raw_shares"), 1u);
    EXPECT_EQ(count_of(body, "m_raw_share_cache.clear()"), 1u);
}

// Source: phase 2 writes no relay bytes itself (only the acceptance hook
// does), attempt_verify() reports an acceptance after verified.add() and a
// refusal from its catch only.
TEST(DgbRawShareBytes, OnlyAcceptanceWritesTheRelayCache)
{
    const std::string node_cpp = read_file(DGB_NODE_SRC);
    const std::string node_hpp = read_file(node_hpp_path());
    const std::string tracker = read_file(DGB_SHARE_TRACKER_SRC);
    ASSERT_FALSE(node_cpp.empty());
    ASSERT_FALSE(node_hpp.empty());
    ASSERT_FALSE(tracker.empty());
    EXPECT_EQ(count_of(node_cpp, "m_raw_share_cache["), 0u) << "node.cpp writes the relay cache";
    EXPECT_EQ(count_of(node_hpp, "m_raw_share_cache["), 1u) << "one writer expected: the acceptance hook";
    EXPECT_EQ(count_of(node_hpp, "m_raw_share_cache.erase("), 1u);
    for (const char* insert : {"m_raw_share_cache.emplace", "m_raw_share_cache.try_emplace",
                               "m_raw_share_cache.insert", "m_raw_share_cache.merge",
                               "m_raw_share_cache.swap", "m_raw_share_cache = "})
    {
        EXPECT_EQ(count_of(node_cpp, insert), 0u) << "node.cpp writes the relay cache: " << insert;
        EXPECT_EQ(count_of(node_hpp, insert), 0u) << "node.hpp writes the relay cache: " << insert;
    }
    EXPECT_EQ(count_of(tracker, "m_on_share_verify_failed(share_hash)"), 1u);
    EXPECT_EQ(count_of(tracker, "m_on_share_verified(share_hash)"), 1u);
    const auto added = tracker.find("verified.add(share_var)");
    const auto accepted = tracker.find("m_on_share_verified(share_hash)");
    ASSERT_NE(added, std::string::npos);
    ASSERT_NE(accepted, std::string::npos);
    EXPECT_LT(added, accepted) << "the acceptance hook fires before the share is in the verified chain";
}

} // namespace
