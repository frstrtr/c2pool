// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The share gate (core/share_gate.hpp; rides core_test): a node that is still
// downloading shares takes no miners. The rule on plain values, the record of
// what the node still asks for, the refusal through a real core::StratumServer
// on 127.0.0.1 and on core::MiningInterface, and the legs every lane has, on a
// small model of a node.
// ---------------------------------------------------------------------------

#include <core/coin/node_iface.hpp>
#include <core/coin/work_view.hpp>
#include <core/netaddress.hpp>
#include <core/share_gate.hpp>
#include <core/stratum_server.hpp>
#include <core/stratum_work_source.hpp>
#include <core/uint256.hpp>
#include <core/web_server.hpp>
#include <impl/dgb/stratum_work_gate.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/write.hpp>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

namespace sg = core::share_gate;
using Record = sg::ShareRecord<NetService>;

const std::string kNoPeers = "p2pool is not connected to any peers";
const std::string kDownloading = "p2pool is downloading shares";
constexpr int kLimit = ::pool::download::MAX_EMPTY_RETRIES;

uint256 H(uint32_t n)
{
    uint256 h;
    h.begin()[0] = n;                  // 32-bit words
    h.begin()[7] = 0x5a000000;
    return h;
}

const NetService A("10.0.0.1", 9000);
const NetService B("10.0.0.2", 9000);

using Desired = std::vector<std::pair<NetService, uint256>>;
const auto kNothingStored = [](const uint256&) { return false; };

auto stored(std::set<uint256> have)
{
    return [have = std::move(have)](const uint256& h) { return have.count(h) > 0; };
}

// A node reduced to what the gate sees: a store of shares, the verified ones,
// the best share, and the hooks a lane calls. A share verifies once its whole
// ancestry down to a first share is stored.
struct ModelNode {
    Record rec;
    std::map<uint256, uint256> store;   // hash -> previous share
    std::set<uint256> verified;
    uint256 best;
    std::set<NetService> peers;
    bool share_chain = true;
    bool may_start = true;
    int asks = 0;                       // requests the gate's ticks made
    int shares_minted = 0;
    int blocks_submitted = 0;

    auto in_store() const
    {
        return [this](const uint256& h) { return store.count(h) > 0; };
    }
    sg::Inputs inputs() const
    {
        return sg::read_inputs(rec, share_chain, may_start, peers.size(), [this] { return best.IsNull(); });
    }
    std::string gate() const { return sg::decide(inputs()).reason; }

    void connect(const NetService& p, const uint256& names)
    {
        peers.insert(p);
        rec.named(p, names);
    }
    void disconnect(const NetService& p)
    {
        peers.erase(p);
        rec.left(p);
    }
    void think()
    {
        Desired desired;
        for (const auto& [h, prev] : store) {
            if (verified.count(h))
                continue;
            uint256 at = h;
            while (store.count(at))
                at = store.at(at);
            if (at.IsNull()) {
                for (uint256 v = h; !v.IsNull(); v = store.at(v))
                    verified.insert(v);
                best = h;
            } else {
                desired.push_back({A, at});
            }
        }
        rec.examined(desired, /*complete=*/true, in_store());
    }
    // The answer to a request for `asked` at `p`: the shares it carries.
    void reply(const NetService& p, const uint256& asked, const std::map<uint256, uint256>& shares)
    {
        for (const auto& [h, prev] : shares)
            store[h] = prev;
        if (!shares.empty())
            rec.delivered(p, in_store());
        if (!store.count(asked))
            rec.request_failed(p, asked);
        if (!shares.empty())
            think();
    }
    // One gate tick with a hold: everything still asked for is asked once
    // more, and nobody has it.
    void tick_nobody_has_it()
    {
        for (const auto& a : rec.to_ask()) {
            ++asks;
            reply(a.peer.value_or(A), a.hash, {});
        }
    }
    // A solve, block first, as every lane's submit path.
    void solve(bool job_prev_null, bool is_block)
    {
        if (is_block)
            ++blocks_submitted;
        if (sg::solve_makes_share(job_prev_null, inputs())) {
            ++shares_minted;
            const uint256 h = H(9000 + shares_minted);
            store[h] = best;
            verified.insert(h);
            best = h;
        }
    }
};

} // namespace

// ── The rule ────────────────────────────────────────────────────────────────

TEST(ShareGateRule, EveryCombinationOfTheInputs)
{
    for (int bits = 0; bits < 32; ++bits)
        for (std::size_t peers : {std::size_t{0}, std::size_t{1}, std::size_t{7}}) {
            sg::Inputs in;
            in.has_share_chain = bits & 1;
            in.best_share_null = bits & 2;
            in.may_start_chain = bits & 4;
            in.unverified_shares = bits & 8;
            in.peer_claims_best = bits & 16;
            in.peers = peers;
            SCOPED_TRACE("bits=" + std::to_string(bits) + " peers=" + std::to_string(peers));
            const bool want = in.has_share_chain && in.best_share_null &&
                              (!in.may_start_chain || in.unverified_shares || in.peer_claims_best);
            const auto d = sg::decide(in);
            EXPECT_EQ(d.hold(), want);
            EXPECT_EQ(std::string(d.reason), !want ? "" : peers == 0 ? kNoPeers : kDownloading);
        }
}

TEST(ShareGateRule, TheWordsAndTheTimeAreTheDgbWorkGates)
{
    dgb::WorkGateInputs in;
    in.require_peers = true;
    in.best_share_null = true;
    in.sharechain_peers = 0;
    EXPECT_EQ(dgb::work_gate_reason(in), sg::kNoPeersReason);
    in.sharechain_peers = 2;
    EXPECT_EQ(dgb::work_gate_reason(in), sg::kDownloadingReason);
    EXPECT_EQ(dgb::kDropHeldSessionsAfterSec, sg::kDropHeldSessionsAfterSec);
}

TEST(ShareGateRule, ASolveStartsAChainOnlyWhileTheGateServesAndThereIsNoBestShare)
{
    sg::Inputs in;
    in.has_share_chain = true;
    in.best_share_null = true;
    EXPECT_TRUE(sg::solve_makes_share(true, in)) << "the first share of a chain";
    in.peer_claims_best = true;
    EXPECT_FALSE(sg::solve_makes_share(true, in)) << "held";
    EXPECT_TRUE(sg::solve_makes_share(false, in)) << "it builds on a share, it starts no chain";
    in.best_share_null = false;
    EXPECT_FALSE(sg::solve_makes_share(true, in)) << "there is a share to build on now";
    in.has_share_chain = false;
    EXPECT_TRUE(sg::solve_makes_share(true, in)) << "no share chain: not this gate's question";
}

// The compute thread publishes a best share, then ends the waits: read the
// other way round, a reader could find neither.
TEST(ShareGateRule, TheRecordIsReadBeforeTheBestShare)
{
    std::string order;
    struct FakeRecord {
        std::string& order;
        Record::Waits waits() const
        {
            order += "waits ";
            return {/*peer_claims_best=*/true, /*unverified_shares=*/false};
        }
    };
    const FakeRecord rec{order};
    const auto in = sg::read_inputs(rec, /*has_share_chain=*/true, /*may_start_chain=*/false, /*peers=*/4, [&] {
        order += "best";
        return true;
    });
    EXPECT_EQ(order, "waits best");
    EXPECT_TRUE(in.peer_claims_best);
    EXPECT_FALSE(in.unverified_shares);
    EXPECT_TRUE(in.has_share_chain);
    EXPECT_FALSE(in.may_start_chain);
    EXPECT_EQ(in.peers, 4u);
    EXPECT_TRUE(in.best_share_null);
}

// ── The legs ────────────────────────────────────────────────────────────────

TEST(ShareGateLegs, APeerWithABestShareAndAnEmptyStoreRefusesMiners)
{
    ModelNode n;
    n.connect(A, H(3));
    EXPECT_EQ(n.gate(), kDownloading);
}

TEST(ShareGateLegs, TwoEmptyNodesAreServedAndAChainStarts)
{
    ModelNode n;
    n.connect(A, uint256());
    EXPECT_EQ(n.gate(), "") << "the peer names no best share: nothing to download";
    n.solve(/*job_prev_null=*/true, /*is_block=*/false);
    EXPECT_EQ(n.shares_minted, 1);
    EXPECT_FALSE(n.best.IsNull());
    EXPECT_EQ(n.gate(), "");
}

TEST(ShareGateLegs, WithoutAShareChainWorkIsServed)
{
    ModelNode n;
    n.share_chain = false;
    n.may_start = false;
    n.connect(A, H(3));
    EXPECT_EQ(n.gate(), "");
}

TEST(ShareGateLegs, WaitModeHoldsOnANullBestShareAlone)
{
    ModelNode n;
    n.may_start = false;
    EXPECT_EQ(n.gate(), kNoPeers);
    n.connect(A, uint256());
    EXPECT_EQ(n.gate(), kDownloading);
    n.may_start = true;   // the startup checks are done
    EXPECT_EQ(n.gate(), "");
}

TEST(ShareGateLegs, ARestartWithVerifiedStoredSharesHoldsNothing)
{
    ModelNode n;
    n.store = {{H(1), uint256()}, {H(2), H(1)}};
    n.verified = {H(1), H(2)};
    n.best = H(2);
    n.rec.loaded();
    EXPECT_EQ(n.gate(), "");
    n.connect(A, H(5));
    EXPECT_EQ(n.gate(), "");
}

TEST(ShareGateLegs, TheGateOpensByItselfAfterTheFirstVerifiedShare)
{
    ModelNode n;
    n.connect(A, H(3));
    n.reply(A, H(3), {{H(3), H(2)}});
    EXPECT_EQ(n.gate(), kDownloading) << "stored, not verified: its parent is asked for";
    n.reply(A, H(2), {{H(2), H(1)}, {H(1), uint256()}});
    EXPECT_FALSE(n.best.IsNull());
    EXPECT_EQ(n.gate(), "");
}

TEST(ShareGateLegs, ANamedShareNeverDeliveredOpensTheGateAfterTheLimit)
{
    ModelNode n;
    n.connect(A, H(3));
    for (int i = 0; i < kLimit; ++i) {
        EXPECT_EQ(n.gate(), kDownloading) << i << " requests failed";
        n.tick_nobody_has_it();
    }
    EXPECT_EQ(n.gate(), "");
    EXPECT_EQ(n.asks, kLimit);
    EXPECT_TRUE(n.rec.to_ask().empty()) << "asked for after its end";
}

TEST(ShareGateLegs, AnswersThatDoNotCarryTheNamedShareEndTheClaimToo)
{
    ModelNode n;
    n.connect(A, H(3));
    for (int i = 0; i < kLimit; ++i) {
        EXPECT_EQ(n.gate(), kDownloading) << i;
        // Another share comes instead, a first one that does not verify and is
        // removed again.
        n.store[H(50)] = uint256();
        n.rec.delivered(A, n.in_store());
        n.rec.request_failed(A, H(3));
        n.store.clear();
        n.think();
    }
    EXPECT_EQ(n.gate(), "");
}

TEST(ShareGateLegs, TheGateOpensWhenTheOnlyPeerThatNamesABestShareLeaves)
{
    ModelNode n;
    n.connect(A, H(3));
    n.connect(B, uint256());
    EXPECT_EQ(n.gate(), kDownloading);
    n.disconnect(A);
    EXPECT_EQ(n.gate(), "");
}

TEST(ShareGateLegs, AVerifiedShareOpensTheGateHoweverOftenAnotherPeerReconnects)
{
    ModelNode n;
    // A names a share it never sends, and connects again each time: new tries.
    const auto reconnect = [&n](uint32_t name, int failed) {
        n.disconnect(A);
        n.connect(A, H(name));
        for (int i = 0; i < failed; ++i)
            n.reply(A, H(name), {});
    };
    for (uint32_t i = 0; i < 20; ++i) {
        reconnect(100 + i, kLimit - 1);
        EXPECT_EQ(n.gate(), kDownloading) << i;
    }
    reconnect(200, kLimit);
    EXPECT_EQ(n.gate(), "") << "its tries of this connection are used up";
    // B names a share and sends it, with its parents, while A goes on.
    reconnect(201, 0);
    n.connect(B, H(3));
    n.reply(B, H(3), {{H(3), H(2)}});
    reconnect(202, kLimit - 1);
    EXPECT_EQ(n.gate(), kDownloading) << "B's share is stored, not verified";
    n.reply(B, H(2), {{H(2), H(1)}, {H(1), uint256()}});
    EXPECT_FALSE(n.best.IsNull());
    EXPECT_EQ(n.gate(), "");
    for (uint32_t i = 0; i < 20; ++i) {
        reconnect(300 + i, static_cast<int>(i) % (kLimit + 1));
        EXPECT_EQ(n.gate(), "") << i;
    }
    EXPECT_EQ(n.rec.tracked_peers(), 2u);
}

TEST(ShareGateLegs, SharesWhoseParentNeverArrivesOpenTheGateAfterTheLimit)
{
    ModelNode n;
    n.connect(A, H(3));
    n.reply(A, H(3), {{H(3), H(2)}});
    for (int i = 0; i < kLimit; ++i) {
        EXPECT_EQ(n.gate(), kDownloading) << i << " requests failed";
        n.tick_nobody_has_it();
        n.think();   // think() keeps wanting it: the count is the gate's own
    }
    EXPECT_EQ(n.store.size(), 1u) << "the shares themselves stay";
    EXPECT_EQ(n.gate(), "");
    EXPECT_EQ(n.asks, kLimit);
    n.think();
    EXPECT_EQ(n.gate(), "") << "a parent given up is not counted again while it is wanted";
}

TEST(ShareGateLegs, AParentThatArrivesKeepsTheGateHeldForTheNextOne)
{
    ModelNode n;
    n.connect(A, H(9));
    n.reply(A, H(9), {{H(9), H(8)}});
    for (uint32_t parent = 8; parent > 1; --parent) {
        // All but the last request the limit allows fail, then it arrives.
        for (int i = 0; i < kLimit - 1; ++i)
            n.tick_nobody_has_it();
        EXPECT_EQ(n.gate(), kDownloading) << parent;
        n.reply(A, H(parent), {{H(parent), H(parent - 1)}});
        EXPECT_EQ(n.gate(), kDownloading) << "the next parent is counted from zero, " << parent - 1;
    }
    n.reply(A, H(1), {{H(1), uint256()}});
    EXPECT_FALSE(n.best.IsNull());
    EXPECT_EQ(n.gate(), "");
}

TEST(ShareGateLegs, ASolveOnAnOldJobDuringAHoldMakesNoShareAndABlockIsSubmitted)
{
    ModelNode n;
    ASSERT_EQ(n.gate(), "");            // a job on no share is handed out
    n.connect(A, H(3));
    ASSERT_EQ(n.gate(), kDownloading);
    n.solve(/*job_prev_null=*/true, /*is_block=*/false);
    EXPECT_EQ(n.shares_minted, 0);
    EXPECT_EQ(n.blocks_submitted, 0);
    n.solve(/*job_prev_null=*/true, /*is_block=*/true);
    EXPECT_EQ(n.shares_minted, 0);
    EXPECT_EQ(n.blocks_submitted, 1) << "a block is submitted whatever the gate says";
    EXPECT_TRUE(n.best.IsNull());
    // The download is done: the old job still starts no chain, a job on the
    // best share makes a share.
    n.reply(A, H(3), {{H(3), uint256()}});
    ASSERT_EQ(n.gate(), "");
    n.solve(/*job_prev_null=*/true, /*is_block=*/false);
    EXPECT_EQ(n.shares_minted, 0);
    n.solve(/*job_prev_null=*/false, /*is_block=*/false);
    EXPECT_EQ(n.shares_minted, 1);
}

// ── The record: claims ──────────────────────────────────────────────────────

TEST(ShareGateRecord, OnlyFailuresOfTheNamedShareAtThatPeerCount)
{
    Record r;
    r.named(A, H(3));
    for (int i = 0; i < 4 * kLimit; ++i) {
        r.request_failed(B, H(3));   // another peer has not got it
        r.request_failed(A, H(4));   // another share
    }
    EXPECT_TRUE(r.waits().peer_claims_best);
    for (int i = 0; i < kLimit - 1; ++i)
        r.request_failed(A, H(3));
    EXPECT_TRUE(r.waits().peer_claims_best);
    r.request_failed(A, H(3));
    EXPECT_FALSE(r.waits().peer_claims_best);
}

TEST(ShareGateRecord, AClaimThatEndedMayComeBackOnlyAfterADelivery)
{
    Record r;
    r.named(A, H(3));
    for (int i = 0; i < kLimit; ++i)
        r.request_failed(A, H(3));
    r.named(A, H(3));
    EXPECT_FALSE(r.waits().peer_claims_best);
    r.named(A, H(5));
    EXPECT_FALSE(r.waits().peer_claims_best) << "a new name alone is no delivery";
    r.delivered(B, kNothingStored);
    r.named(A, H(5));
    EXPECT_FALSE(r.waits().peer_claims_best) << "another peer's delivery is not this peer's";
    r.delivered(A, stored({H(6)}));
    EXPECT_FALSE(r.waits().peer_claims_best) << "the old name does not come back by itself";
    r.named(A, H(5));
    EXPECT_TRUE(r.waits().peer_claims_best);
    for (int i = 0; i < kLimit - 1; ++i)
        r.request_failed(A, H(5));
    EXPECT_TRUE(r.waits().peer_claims_best) << "counted from zero";
    r.request_failed(A, H(5));
    EXPECT_FALSE(r.waits().peer_claims_best);
}

TEST(ShareGateRecord, ANewNameKeepsTheCountAndOtherSharesDoNotRestartIt)
{
    Record r;
    r.named(A, H(3));
    r.request_failed(A, H(3));
    r.named(A, H(4));   // a new best share later
    ASSERT_EQ(r.to_ask().size(), 1u);
    EXPECT_EQ(r.to_ask()[0].hash, H(4));
    EXPECT_EQ(r.to_ask()[0].peer, A);
    r.request_failed(A, H(3));   // the older request: not the named share any more
    r.request_failed(A, H(4));
    EXPECT_TRUE(r.waits().peer_claims_best);
    r.delivered(A, stored({H(7)}));   // some other share of the same peer
    EXPECT_TRUE(r.waits().peer_claims_best);
    for (int i = 0; i < kLimit - 2; ++i)
        r.request_failed(A, H(4));
    EXPECT_FALSE(r.waits().peer_claims_best);
}

TEST(ShareGateRecord, AClaimEndsWhenItsShareIsStoredWhoeverSentIt)
{
    Record r;
    r.named(A, H(3));
    r.delivered(B, stored({H(3)}));
    EXPECT_FALSE(r.waits().peer_claims_best);
    EXPECT_TRUE(r.waits().unverified_shares) << "stored, and not looked at yet";
    r.examined(Desired{}, true, stored({H(3)}));
    EXPECT_FALSE(r.waits().unverified_shares);
    // A share the node holds already: ended at the next look at the store.
    r.named(B, H(3));
    EXPECT_TRUE(r.waits().peer_claims_best);
    r.examined(Desired{}, true, stored({H(3)}));
    EXPECT_FALSE(r.waits().peer_claims_best);
}

TEST(ShareGateRecord, APeerNamingNoShareClaimsNothing)
{
    Record r;
    r.named(A, uint256());
    EXPECT_FALSE(r.waits().peer_claims_best);
    EXPECT_EQ(r.tracked_peers(), 0u);
    r.named(A, H(3));
    r.named(A, uint256());
    EXPECT_FALSE(r.waits().peer_claims_best);
    EXPECT_TRUE(r.to_ask().empty());
}

TEST(ShareGateRecord, APeerThatLeavesTakesItsClaimAndComesBackFresh)
{
    Record r;
    r.named(A, H(3));
    r.named(B, H(3));
    r.left(A);
    EXPECT_TRUE(r.waits().peer_claims_best) << "B still names it";
    for (int i = 0; i < kLimit; ++i)
        r.request_failed(B, H(3));
    EXPECT_FALSE(r.waits().peer_claims_best);
    r.left(B);
    EXPECT_EQ(r.tracked_peers(), 0u);
    r.request_failed(B, H(3));   // its last request, ended by the closed link
    EXPECT_EQ(r.tracked_peers(), 0u);
    r.named(B, H(3));
    EXPECT_TRUE(r.waits().peer_claims_best);
    r.request_failed(B, H(3));
    EXPECT_TRUE(r.waits().peer_claims_best) << "counted from zero on the new link";
    for (uint32_t i = 0; i < 1000; ++i) {
        const NetService p("10.1.0.1", static_cast<uint16_t>(20000 + i));
        r.named(p, H(i + 10));
        r.left(p);
    }
    EXPECT_EQ(r.tracked_peers(), 1u);
}

// ── The record: parents ─────────────────────────────────────────────────────

TEST(ShareGateRecord, AParentIsCountedAcrossPeersAndForgottenWhenNoLongerWanted)
{
    Record r;
    r.examined(Desired{{A, H(2)}, {B, H(7)}, {A, uint256()}}, true, kNothingStored);
    EXPECT_EQ(r.tracked_parents(), 2u);
    EXPECT_FALSE(r.waits().peer_claims_best);
    for (int i = 0; i < kLimit; ++i)
        r.request_failed(i % 2 ? A : B, H(2));
    EXPECT_TRUE(r.waits().unverified_shares) << "the other parent is still asked for";
    ASSERT_EQ(r.to_ask().size(), 1u);
    EXPECT_EQ(r.to_ask()[0].hash, H(7));
    EXPECT_FALSE(r.to_ask()[0].peer.has_value()) << "any peer may have a parent";
    // The shares above H(7) are gone from the store: nothing wants it.
    r.examined(Desired{{A, H(2)}}, true, kNothingStored);
    EXPECT_FALSE(r.waits().unverified_shares);
    EXPECT_EQ(r.tracked_parents(), 1u);
}

TEST(ShareGateRecord, SharesThatCameInCountUntilTheStoreIsLookedAt)
{
    Record r;
    r.loaded();
    EXPECT_TRUE(r.waits().unverified_shares);
    r.examined(Desired{}, true, kNothingStored);
    EXPECT_FALSE(r.waits().unverified_shares) << "nothing missing is asked for: nothing to wait for";
    r.delivered(A, stored({H(3)}));
    EXPECT_TRUE(r.waits().unverified_shares);
    r.examined(Desired{{A, H(2)}}, true, stored({H(3)}));
    for (int i = 0; i < kLimit; ++i)
        r.request_failed(A, H(2));
    ASSERT_FALSE(r.waits().unverified_shares);
    // One more share above the same missing parent changes nothing.
    r.delivered(A, stored({H(3), H(4)}));
    EXPECT_FALSE(r.waits().unverified_shares);
    // The parent itself, late, does.
    r.delivered(B, stored({H(2), H(3), H(4)}));
    EXPECT_TRUE(r.waits().unverified_shares);
    EXPECT_EQ(r.tracked_parents(), 0u) << "it is wanted no more";
    r.examined(Desired{{A, H(1)}}, true, stored({H(2), H(3), H(4)}));
    EXPECT_TRUE(r.waits().unverified_shares);
}

TEST(ShareGateRecord, ANamedShareThatComesInIsLookedAtThoughAnotherParentWasGivenUp)
{
    Record r;
    r.examined(Desired{{A, H(2)}}, true, stored({H(3)}));
    for (int i = 0; i < kLimit; ++i)
        r.request_failed(A, H(2));
    ASSERT_FALSE(r.waits().unverified_shares);
    r.named(B, H(9));
    r.delivered(B, stored({H(3), H(9)}));
    EXPECT_FALSE(r.waits().peer_claims_best);
    EXPECT_TRUE(r.waits().unverified_shares) << "until think() has looked at it";
    r.examined(Desired{{A, H(2)}, {B, H(8)}}, true, stored({H(3), H(9)}));
    EXPECT_TRUE(r.waits().unverified_shares) << "its parent is asked for";
    ASSERT_EQ(r.to_ask().size(), 1u);
    EXPECT_EQ(r.to_ask()[0].hash, H(8));
}

TEST(ShareGateRecord, APassOfThinkThatStoppedAtItsBudgetEndsNoWait)
{
    Record r;
    r.delivered(A, stored({H(3)}));
    r.examined(Desired{}, /*complete=*/false, stored({H(3)}));
    EXPECT_TRUE(r.waits().unverified_shares) << "the next pass goes on";
    r.examined(Desired{{A, H(2)}}, false, stored({H(3)}));
    for (int i = 0; i < kLimit; ++i)
        r.request_failed(A, H(2));
    r.examined(Desired{}, false, stored({H(3)}));
    EXPECT_EQ(r.tracked_parents(), 1u) << "a parent this pass did not reach stays";
    EXPECT_TRUE(r.waits().unverified_shares);
    r.examined(Desired{{A, H(2)}}, true, stored({H(3)}));
    EXPECT_FALSE(r.waits().unverified_shares) << "with its count";
    r.named(B, H(3));
    r.examined(Desired{}, false, stored({H(3)}));
    EXPECT_TRUE(r.waits().peer_claims_best);
}

// The IO thread delivers one parent after another, the compute thread looks at
// the store and wants the next: no reader ever finds the gate open before the
// best share is there.
TEST(ShareGateRecord, NoReaderFindsAGapBetweenTwoParents)
{
    constexpr uint32_t kShares = 4000;
    Record rec;
    std::mutex tracker;
    std::set<uint256> store;                // under tracker
    std::atomic<bool> best_null{true};
    std::atomic<uint32_t> delivered{kShares + 1};
    std::atomic<uint32_t> looked_at{kShares + 1};
    std::atomic<bool> done{false};
    std::atomic<uint64_t> reads{0}, open_too_early{0};
    const auto in_store = [&store](const uint256& h) { return store.count(h) > 0; };

    rec.named(A, H(kShares));

    std::vector<std::thread> readers;
    for (int i = 0; i < 2; ++i)
        readers.emplace_back([&] {
            while (!done.load()) {
                const auto in = sg::read_inputs(rec, true, true, 1, [&] { return best_null.load(); });
                if (in.best_share_null && !sg::decide(in).hold())
                    ++open_too_early;
                ++reads;
            }
        });
    std::thread other_peer([&] {
        while (!done.load()) {
            rec.named(B, uint256());
            rec.request_failed(B, H(kShares + 7));
            (void)rec.to_ask();
            rec.left(B);
        }
    });
    std::thread compute([&] {
        for (uint32_t n = kShares; n >= 1; --n) {
            while (delivered.load() != n)
                std::this_thread::yield();
            std::lock_guard<std::mutex> lk(tracker);
            Desired desired;
            if (n > 1)
                desired.push_back({A, H(n - 1)});
            else
                best_null = false;          // published before examined()
            rec.examined(desired, true, in_store);
            looked_at = n;
        }
    });
    for (uint32_t n = kShares; n >= 1; --n) {
        while (looked_at.load() != n + 1)
            std::this_thread::yield();
        std::lock_guard<std::mutex> lk(tracker);
        store.insert(H(n));
        rec.delivered(A, in_store);
        delivered = n;
    }
    compute.join();
    done = true;
    other_peer.join();
    for (auto& t : readers)
        t.join();
    EXPECT_EQ(open_too_early.load(), 0u) << "of " << reads.load() << " reads";
    EXPECT_FALSE(rec.waits().unverified_shares);
    EXPECT_FALSE(rec.waits().peer_claims_best);
    EXPECT_EQ(rec.tracked_parents(), 0u);
}

// ── The refusal ─────────────────────────────────────────────────────────────

namespace {

struct FakeWs {
    std::string hold;
    void set_work_hold(const std::string& r) { hold = r; }
};
struct FakeSrv {
    std::size_t sessions = 3;
    int closes = 0;
    std::size_t get_session_count() const { return sessions; }
    std::size_t drop_sessions(std::size_t n)
    {
        ++closes;
        const std::size_t k = std::min(n, sessions);
        sessions -= k;
        return k;
    }
};

// A lane's work source: its hold is a WorkHold, answered at the three places
// the header names.
struct GatedSource : core::stratum::IWorkSource {
    core::stratum::StratumConfig cfg;
    sg::WorkHold hold{"TEST"};

    void set_work_hold(const std::string& r) { hold.set(r); }
    std::string authorize_refusal(const std::string&) const override { return hold.reason(); }
    nlohmann::json get_current_work_template() const override
    {
        if (hold.held())
            return nlohmann::json::object();
        return {{"bits", "207fffff"}, {"previousblockhash", std::string(64, '1')}, {"version", 0x20000000},
                {"curtime", 1793210000}, {"height", 100}};
    }

    const core::stratum::StratumConfig& get_stratum_config() const override { return cfg; }
    std::function<uint256()> get_best_share_hash_fn() const override { return [] { return uint256(); }; }
    std::string get_current_gbt_prevhash() const override { return std::string(64, '1'); }
    uint64_t get_work_generation() const override { return 1; }
    bool has_merged_chain(uint32_t) const override { return false; }
    void register_stratum_worker(const std::string&, const core::stratum::WorkerInfo&) override {}
    void unregister_stratum_worker(const std::string&) override {}
    void update_stratum_worker(const std::string&, double, double, double, uint64_t, uint64_t, uint64_t) override {}
    std::vector<std::string> get_stratum_merkle_branches() const override { return {}; }
    std::pair<std::string, std::string> get_coinbase_parts() const override { return {"01000000", "00000000"}; }
    core::stratum::CoinbaseResult build_connection_coinbase(
        const uint256&, const std::string&, const std::vector<unsigned char>&,
        const std::vector<std::pair<uint32_t, std::vector<unsigned char>>>&) const override
    {
        core::stratum::CoinbaseResult r;
        r.coinb1 = "01000000";
        r.coinb2 = "00000000";
        return r;
    }
    nlohmann::json mining_submit(const std::string&, const std::string&, const std::string&, const std::string&,
                                 const std::string&, const std::string&, const std::string&,
                                 const std::map<uint32_t, std::vector<unsigned char>>&,
                                 const core::stratum::JobSnapshot*) override
    {
        return nlohmann::json(true);
    }
    uint32_t get_share_bits() const override { return 0x207fffff; }
    uint32_t get_share_max_bits() const override { return 0x207fffff; }
    double compute_share_difficulty(const std::string&, const std::string&, const std::string&, const std::string&,
                                    const std::string&, const std::string&, uint32_t, const std::string&,
                                    const std::string&, const std::vector<std::string>&) const override
    {
        return 0.0;
    }
};

struct GateClient {
    boost::asio::io_context io;
    boost::asio::ip::tcp::socket sock{io};
    std::string buf;
    int notifies = 0;
    bool closed = false;

    explicit GateClient(uint16_t port)
    {
        sock.connect({boost::asio::ip::make_address("127.0.0.1"), port});
        sock.non_blocking(true);
    }
    void send(const nlohmann::json& j)
    {
        boost::system::error_code ec;
        const std::string line = j.dump() + "\n";
        boost::asio::write(sock, boost::asio::buffer(line), ec);
    }
    // The response to request `id` (0: none), and the notifies and the close
    // seen until `ms` have passed.
    std::optional<nlohmann::json> wait(int id, int ms)
    {
        const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        while (!closed && std::chrono::steady_clock::now() < until) {
            for (std::size_t nl; (nl = buf.find('\n')) != std::string::npos;) {
                const auto j = nlohmann::json::parse(buf.substr(0, nl), nullptr, false);
                buf.erase(0, nl + 1);
                if (j.is_discarded())
                    continue;
                if (j.contains("method") && j["method"] == "mining.notify")
                    ++notifies;
                if (id != 0 && j.contains("id") && j["id"] == id)
                    return j;
            }
            char tmp[8192];
            boost::system::error_code ec;
            const std::size_t n = sock.read_some(boost::asio::buffer(tmp), ec);
            if (!ec)
                buf.append(tmp, n);
            else if (ec == boost::asio::error::would_block || ec == boost::asio::error::try_again)
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            else
                closed = true;
        }
        return std::nullopt;
    }
    nlohmann::json login()
    {
        send({{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array()}});
        wait(1, 5000);
        send({{"id", 2}, {"method", "mining.authorize"}, {"params", {"1BoatSLRHtKNngkdXEeobR76b53LETtpyT", "x"}}});
        return wait(2, 5000).value_or(nlohmann::json());
    }
};

struct GateRig {
    std::shared_ptr<GatedSource> ws = std::make_shared<GatedSource>();
    boost::asio::io_context ioc;
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type> guard{ioc.get_executor()};
    uint16_t port = 0;
    std::unique_ptr<core::StratumServer> srv;
    std::thread io;
    sg::HoldWatch watch;

    bool start()
    {
        {
            boost::asio::ip::tcp::acceptor a(ioc, {boost::asio::ip::make_address("127.0.0.1"), 0});
            port = a.local_endpoint().port();
        }
        srv = std::make_unique<core::StratumServer>(ioc, "127.0.0.1", port, ws);
        if (!srv->start())
            return false;
        io = std::thread([this] { ioc.run(); });
        return true;
    }
    template <typename Fn>
    void on_io(Fn fn)
    {
        std::promise<void> done;
        boost::asio::post(ioc, [&] { fn(); done.set_value(); });
        done.get_future().wait();
    }
    void tick(const sg::Decision& d, std::int64_t now_sec)
    {
        on_io([&] { sg::gate_tick(watch, d, now_sec, *ws, *srv); });
    }
    ~GateRig()
    {
        if (!io.joinable())
            return;
        on_io([&] { srv->stop(); });
        guard.reset();
        ioc.stop();
        io.join();
    }
};

bool accepted(const nlohmann::json& r) { return r.contains("result") && r["result"] == true; }

} // namespace

TEST(ShareGateRefusal, SessionsAreClosedOncePerHoldAfter15Seconds)
{
    sg::HoldWatch w;
    FakeWs ws;
    FakeSrv srv;
    const sg::Decision held{sg::kDownloadingReason};
    sg::gate_tick(w, {}, 0, ws, srv);
    EXPECT_EQ(ws.hold, "");
    sg::gate_tick(w, held, 100, ws, srv);
    EXPECT_EQ(ws.hold, kDownloading) << "held at once";
    sg::gate_tick(w, held, 114, ws, srv);
    EXPECT_EQ(srv.closes, 0);
    sg::gate_tick(w, held, 115, ws, srv);
    EXPECT_EQ(srv.closes, 1);
    EXPECT_EQ(srv.sessions, 0u);
    srv.sessions = 2;
    sg::gate_tick(w, {sg::kNoPeersReason}, 500, ws, srv);
    EXPECT_EQ(ws.hold, kNoPeers);
    EXPECT_EQ(srv.closes, 1) << "the same hold, another reason: closed already";
    // A short hold closes nothing, a new long one closes again.
    sg::gate_tick(w, {}, 501, ws, srv);
    EXPECT_EQ(ws.hold, "");
    sg::gate_tick(w, held, 600, ws, srv);
    sg::gate_tick(w, {}, 610, ws, srv);
    sg::gate_tick(w, held, 611, ws, srv);
    sg::gate_tick(w, held, 625, ws, srv);
    EXPECT_EQ(srv.closes, 1);
    sg::gate_tick(w, held, 626, ws, srv);
    EXPECT_EQ(srv.closes, 2);
}

TEST(ShareGateRefusal, AHeldServerRefusesTheLoginSendsNoJobAndClosesTheSessions)
{
    GateRig rig;
    ASSERT_TRUE(rig.start());
    rig.tick({}, 100);
    GateClient before(rig.port);
    ASSERT_TRUE(accepted(before.login()));
    before.wait(0, 300);
    EXPECT_GE(before.notifies, 1) << "served";

    ModelNode node;
    node.connect(A, H(3));
    const auto held = sg::decide(node.inputs());
    ASSERT_TRUE(held.hold());
    rig.tick(held, 200);
    const int jobs = before.notifies;
    rig.on_io([&] { rig.srv->notify_all(true); });
    before.wait(0, 300);
    EXPECT_EQ(before.notifies, jobs) << "no job while held";

    GateClient during(rig.port);
    const auto r = during.login();
    EXPECT_FALSE(accepted(r));
    ASSERT_TRUE(r.contains("error") && r["error"].is_array()) << r.dump();
    EXPECT_EQ(r["error"][0].get<int>(), 24);
    EXPECT_NE(r["error"][1].get<std::string>().find(kDownloading), std::string::npos) << r.dump();
    EXPECT_EQ(during.notifies, 0);

    rig.tick(held, 214);
    before.wait(0, 200);
    EXPECT_FALSE(before.closed) << "before 15 s";
    rig.tick(held, 215);
    before.wait(0, 3000);
    during.wait(0, 3000);
    EXPECT_TRUE(before.closed);
    EXPECT_TRUE(during.closed);

    rig.tick({}, 216);
    GateClient after(rig.port);
    EXPECT_TRUE(accepted(after.login()));
    after.wait(0, 300);
    EXPECT_GE(after.notifies, 1) << "served again";
}

namespace {

struct MockCoinNode : core::coin::ICoinNode {
    core::coin::WorkView get_work_view() override
    {
        core::coin::WorkView v;
        v.m_data = {{"previousblockhash", std::string(62, '0') + "ab"}, {"version", 0x20000000},
                    {"height", 100}, {"bits", "207fffff"}, {"curtime", 1600000000},
                    {"coinbasevalue", 5000000000LL}, {"transactions", nlohmann::json::array()},
                    {"rules", nlohmann::json::array({"csv", "!segwit", "taproot"})}};
        return v;
    }
    bool submit_block_hex(const std::string&, bool) override { return true; }
    bool is_embedded() const override { return false; }
    bool has_rpc() const override { return true; }
};

// core::MiningInterface with the same hold at the same three places.
struct GatedMiningInterface : core::MiningInterface {
    sg::WorkHold hold{"TEST"};
    GatedMiningInterface() : core::MiningInterface(/*testnet=*/true) {}
    void set_work_hold(const std::string& r) { hold.set(r); }
    std::string authorize_refusal(const std::string&) const override { return hold.reason(); }
    nlohmann::json get_current_work_template() const override
    {
        return hold.held() ? nlohmann::json::object() : core::MiningInterface::get_current_work_template();
    }
};

} // namespace

TEST(ShareGateRefusal, TheHoldFitsAMiningInterfaceToo)
{
    MockCoinNode coin;
    GatedMiningInterface mi;
    mi.set_coin_node(&coin);
    mi.refresh_work();
    core::stratum::IWorkSource& ws = mi;
    ASSERT_FALSE(ws.get_current_work_template().empty());
    ASSERT_EQ(ws.authorize_refusal("x"), "");
    FakeSrv srv;
    sg::HoldWatch w;
    sg::gate_tick(w, {sg::kDownloadingReason}, 1, mi, srv);
    EXPECT_TRUE(ws.get_current_work_template().empty());
    EXPECT_EQ(ws.authorize_refusal("x"), kDownloading);
    sg::gate_tick(w, {}, 2, mi, srv);
    EXPECT_FALSE(ws.get_current_work_template().empty());
    EXPECT_EQ(ws.authorize_refusal("x"), "");
}
