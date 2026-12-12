// SPDX-License-Identifier: AGPL-3.0-or-later
// Received shares that the sharechain never adopts are freed
// (src/impl/dash/unadopted_shares.hpp); adopted shares are not.
//
// What is pinned:
//   A. free_unadopted_shares frees every item exactly once and empties the
//      vector.
//   B. deliver_share_reply: a reply to a pending request goes to its handler
//      and nothing is freed; a reply with no pending request (never asked,
//      cancelled, timed out) has its shares freed.
//   C. Node: a share batch dropped at the deferred-add cap frees its shares.
//   D. Node: a sharereply with no pending request frees its shares.
//   E. Node: a share the sharechain adopted is not freed; it stays readable in
//      the chain, and a duplicate of it is freed without touching the chain's
//      copy.
//
// C, D and E also count live share objects (dash::live_share_objects()): the
// count after the dropped, unanswered or duplicate shares are gone equals the
// count before they arrived, so a path that keeps an object fails even when it
// reports the share as freed.
//
// Folded into test_dash_node (needs dash::NodeImpl + c2pool_storage).

#include <gtest/gtest.h>

#include "dash_v36_live_fixture.hpp"   // IdentityGuard, DataDirGuard, LiveNode, mine_v36, ...

#include <impl/dash/unadopted_shares.hpp>
#include <core/reply_matcher.hpp>
#include <sharechain/share.hpp>

#include <boost/asio/io_context.hpp>

#include <chrono>
#include <mutex>
#include <vector>

namespace {

// A share stand-in that counts its destructions.
struct Counted : chain::BaseShare<uint256, 1> {
    static inline int destroyed = 0;
    ~Counted() { ++destroyed; }
};
struct NoFormatter {};
using CountedVariant = chain::ShareVariants<NoFormatter, Counted>;

std::vector<CountedVariant> counted(int n)
{
    std::vector<CountedVariant> v;
    for (int i = 0; i < n; ++i) {
        CountedVariant s;
        s = new Counted();
        v.push_back(s);
    }
    return v;
}

struct CountedReply {
    std::vector<CountedVariant> m_items;
};
using CountedMatcher = ReplyMatcher::ID<uint256>::RESPONSE<CountedReply>::REQUEST<int>;

uint256 id_of(uint8_t b) { return uint256(Bytes(32, b)); }

} // namespace

// ── A ────────────────────────────────────────────────────────────────────────

TEST(DashUnadoptedShares, FreeUnadoptedFreesEachItemOnceAndEmptiesTheVector)
{
    Counted::destroyed = 0;
    auto items = counted(3);
    EXPECT_EQ(dash::free_unadopted_shares(items), 3u);
    EXPECT_EQ(Counted::destroyed, 3);
    EXPECT_TRUE(items.empty());

    // An empty batch frees nothing.
    EXPECT_EQ(dash::free_unadopted_shares(items), 0u);
    EXPECT_EQ(Counted::destroyed, 3);
}

// ── B ────────────────────────────────────────────────────────────────────────

TEST(DashUnadoptedShares, ReplyToAPendingRequestGoesToItsHandlerAndIsNotFreed)
{
    Counted::destroyed = 0;
    boost::asio::io_context ioc;
    CountedMatcher m(&ioc, [](int) {}, 5);

    std::vector<CountedVariant> handed;
    m.request(id_of(1), [&](CountedReply r) { handed = r.m_items; }, 0);

    CountedReply reply{counted(2)};
    const auto expect = reply.m_items;
    EXPECT_EQ(dash::deliver_share_reply(m, id_of(1), reply), 0u);
    ASSERT_EQ(Counted::destroyed, 0) << "a reply handed to a pending request must not be freed";
    ASSERT_EQ(handed.size(), 2u);
    EXPECT_TRUE(std::get<Counted*>(handed[0]) == std::get<Counted*>(expect[0]));
    EXPECT_TRUE(std::get<Counted*>(handed[1]) == std::get<Counted*>(expect[1]));
    EXPECT_FALSE(m.m_watchers.contains(id_of(1)));

    // The handler owns them now.
    dash::free_unadopted_shares(handed);
    EXPECT_EQ(Counted::destroyed, 2);
}

TEST(DashUnadoptedShares, ReplyWithNoPendingRequestIsFreed)
{
    Counted::destroyed = 0;
    boost::asio::io_context ioc;
    CountedMatcher m(&ioc, [](int) {}, 5);

    // Never asked.
    EXPECT_EQ(dash::deliver_share_reply(m, id_of(7), CountedReply{counted(3)}), 3u);
    EXPECT_EQ(Counted::destroyed, 3);

    // Cancelled: the handler got the empty reply; the late real reply is freed.
    int calls = 0;
    size_t handed = 99;
    m.request(id_of(8), [&](CountedReply r) { ++calls; handed = r.m_items.size(); }, 0);
    ASSERT_TRUE(m.cancel(id_of(8)));
    EXPECT_EQ(calls, 1);
    EXPECT_EQ(handed, 0u);
    EXPECT_EQ(dash::deliver_share_reply(m, id_of(8), CountedReply{counted(2)}), 2u);
    EXPECT_EQ(Counted::destroyed, 5);
    EXPECT_EQ(calls, 1);
}

TEST(DashUnadoptedShares, ReplyAfterTheRequestTimedOutIsFreed)
{
    Counted::destroyed = 0;
    boost::asio::io_context ioc;
    CountedMatcher m(&ioc, [](int) {}, 1);   // 1 s timeout

    int calls = 0;
    size_t handed = 99;
    m.request(id_of(9), [&](CountedReply r) { ++calls; handed = r.m_items.size(); }, 0);
    ioc.run_for(std::chrono::milliseconds(1600));
    ASSERT_EQ(calls, 1) << "the timeout must have completed the request";
    EXPECT_EQ(handed, 0u);
    EXPECT_FALSE(m.m_watchers.contains(id_of(9)));

    EXPECT_EQ(dash::deliver_share_reply(m, id_of(9), CountedReply{counted(4)}), 4u);
    EXPECT_EQ(Counted::destroyed, 4);
    EXPECT_EQ(calls, 1);
}

// ── C, D, E: the node's two drop paths and the adopted case ──────────────────

TEST(DashUnadoptedShares, NodeBatchDroppedAtTheDeferredAddCapFreesItsShares)
{
    IdentityGuard guard;
    DataDirGuard dd("c2pool_dash_unadopted_cap");
    const auto p = iso_params(36);
    const std::string sub = SharechainConfig::data_subdir(false);

    dash::ShareChain scratch;
    const auto gen = mine_v36(scratch, p, info(uint256(), 1, 0xa1, 36));
    scratch.add(new dash::DashV36Share(gen.share));
    const auto child = mine_v36(scratch, p, info(gen.share.m_hash, 2, 0xb1, 36));

    LiveNode n(p, sub);
    const NetService from{"127.0.0.1", 18998};
    const uint64_t before = n.node->unadopted_shares_freed();
    const std::int64_t live_before = dash::live_share_objects();
    {
        // The tracker is busy: every batch is deferred until the queue is full.
        std::unique_lock busy(n.node->tracker_mutex());
        for (int i = 0; i < 256; ++i) {
            dash::HandleSharesData empty;
            n.node->add_verified_shares(empty, from);
        }
        dash::HandleSharesData batch;
        batch.add(var_of(gen.share), {});
        batch.add(var_of(child.share), {});
        n.node->add_verified_shares(batch, from);   // queue full: dropped

        EXPECT_EQ(n.node->unadopted_shares_freed(), before + 2)
            << "a batch dropped at the cap must free its shares";
        EXPECT_TRUE(batch.m_items.empty());
        EXPECT_TRUE(batch.m_raw_items.empty());
        EXPECT_TRUE(batch.m_txs.empty());
    }
    EXPECT_EQ(dash::live_share_objects(), live_before)
        << "a batch dropped at the cap must leave no share object behind";
    auto g = n.node->read_tracker();
    ASSERT_TRUE(g);
    EXPECT_FALSE(g->chain.contains(gen.share.m_hash));
    EXPECT_FALSE(g->chain.contains(child.share.m_hash));
}

TEST(DashUnadoptedShares, NodeShareReplyWithNoPendingRequestFreesItsShares)
{
    IdentityGuard guard;
    DataDirGuard dd("c2pool_dash_unadopted_reply");
    const auto p = iso_params(36);
    const std::string sub = SharechainConfig::data_subdir(false);

    dash::ShareChain scratch;
    const auto gen = mine_v36(scratch, p, info(uint256(), 1, 0xa2, 36));
    scratch.add(new dash::DashV36Share(gen.share));
    const auto child = mine_v36(scratch, p, info(gen.share.m_hash, 2, 0xb2, 36));

    LiveNode n(p, sub);
    const uint64_t before = n.node->unadopted_shares_freed();
    const std::int64_t live_before = dash::live_share_objects();

    dash::ShareReplyData reply;
    reply.m_items.push_back(var_of(gen.share));
    reply.m_items.push_back(var_of(child.share));
    n.node->got_share_reply(id_of(0x5a), std::move(reply));   // no such request

    EXPECT_EQ(n.node->unadopted_shares_freed(), before + 2)
        << "a sharereply that reaches no request must free its shares";
    EXPECT_EQ(dash::live_share_objects(), live_before)
        << "a sharereply that reaches no request must leave no share object behind";
    auto g = n.node->read_tracker();
    ASSERT_TRUE(g);
    EXPECT_FALSE(g->chain.contains(gen.share.m_hash));
}

TEST(DashUnadoptedShares, NodeAdoptedShareIsNotFreedAndStaysReadable)
{
    IdentityGuard guard;
    DataDirGuard dd("c2pool_dash_unadopted_adopted");
    const auto p = iso_params(36);
    const std::string sub = SharechainConfig::data_subdir(false);

    dash::ShareChain scratch;
    const auto gen = mine_v36(scratch, p, info(uint256(), 1, 0xa3, 36));
    const uint256 hg = gen.share.m_hash;
    const Bytes wg = wire_of(gen.share);

    LiveNode n(p, sub);
    const uint64_t before = n.node->unadopted_shares_freed();

    n.receive({{36, wg}});
    ASSERT_TRUE(n.pump_until([&](dash::ShareTracker& t) { return t.chain.contains(hg); }))
        << "the share must be adopted by the node receive path";
    EXPECT_EQ(n.node->unadopted_shares_freed(), before)
        << "an adopted share must not be freed";
    for (int i = 0; i < 20; ++i) { n.ioc.restart(); n.ioc.run_for(std::chrono::milliseconds(20)); }
    const std::int64_t live_adopted = dash::live_share_objects();

    // A duplicate is freed by the duplicate rule; the chain's copy is untouched.
    n.receive({{36, wg}});
    for (int i = 0; i < 20; ++i) { n.ioc.restart(); n.ioc.run_for(std::chrono::milliseconds(20)); }
    EXPECT_EQ(n.node->unadopted_shares_freed(), before);
    EXPECT_EQ(dash::live_share_objects(), live_adopted)
        << "a duplicate must leave no share object behind";

    auto& t = n.quiesce();
    ASSERT_TRUE(t.chain.contains(hg));
    auto held = t.chain.get_share(hg);
    EXPECT_EQ(wire_of_variant(held), wg) << "the adopted share must stay readable";
    n.node->shutdown_persistence();
}
