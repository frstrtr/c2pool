// SPDX-License-Identifier: AGPL-3.0-or-later
// The partial coin set (UtxoLane, accrual mode): it connects every block, in
// order. A coin that a missing block spent would stay in it.

#include "dash_utxo_full_fixture.hpp"

#include <impl/dash/coin/block_producer.hpp>
#include <impl/dash/coin/mempool.hpp>
#include <impl/dash/coin/utxo_status.hpp>

#include <boost/asio/io_context.hpp>

#include <fstream>
#include <sstream>
#if defined(__GLIBC__) && __GLIBC_PREREQ(2, 33)
#include <malloc.h>
#endif

using namespace dash_utxo_full;
using dash::coin::DASH_MIN_BLOCKS_TO_KEEP;
using dash::coin::DASH_MINING_GATE_DEPTH;
using dash::coin::Mempool;
using dash::coin::UtxoLane;

namespace {

constexpr uint32_t KEEP = DASH_MIN_BLOCKS_TO_KEEP;   // 288
constexpr uint32_t FUND = 450, SPENT = 501, TIP = 1000;

/// A chain of 1000 blocks. Block 450 makes a coin, block 501 spends it.
struct Rig
{
    boost::asio::io_context ioc;           // first: it outlives the lane's timer
    TempDir tmp{"partial"};
    Chain   chain;
    std::map<uint32_t, BlockType> blocks;
    MutableTransaction fund, use;
    Mempool mp;
    std::unique_ptr<UtxoLane> lane;
    std::vector<uint32_t> asked;
    std::vector<uint256>  asked_by_hash;
    std::map<uint256, BlockType> made;    // every block ever made
    UtxoLane::Clock::time_point now = UtxoLane::Clock::time_point{} + std::chrono::hours(1);
    std::optional<uint32_t> replay_next;

    Rig()
    {
        uint256 prev = fake_hash(1);
        for (uint32_t h = 1; h <= TIP; ++h) {
            std::vector<MutableTransaction> txs{coinbase(1000 + h, h)};
            if (h == FUND) {
                fund = spend({Outpoint(fake_hash(77), 0)}, {out(100'000, p2pkh(9))}, 77);
                txs.push_back(fund);
            }
            if (h == SPENT) {
                use = spend({coin()}, {out(90'000, p2pkh(8))}, 78);
                txs.push_back(use);
            }
            prev = put(h, prev, std::move(txs), h);
        }
        open();
    }
    /// The header chain's block at `h` from now on.
    uint256 put(uint32_t h, const uint256& prev, std::vector<MutableTransaction> txs, uint32_t salt)
    {
        blocks[h] = block(prev, std::move(txs), salt);
        std::vector<uint256> ids;
        for (const auto& tx : blocks[h].m_txs) ids.push_back(dash_txid(tx));
        blocks[h].m_merkle_root = dash::coin::compute_merkle_root(ids);
        const uint256 hash = chain.hashes[h] = hash_of(blocks[h]);
        made[hash] = blocks[h];
        return hash;
    }
    Outpoint coin() const { return Outpoint(dash_txid(fund), 0); }

    void open()
    {
        lane.reset();
        lane = std::make_unique<UtxoLane>();
        ASSERT_TRUE(lane->open(tmp.sub("utxo")));
        lane->attach(mp);
        lane->set_clock_fn([this] { return now; });
        lane->set_request_block_fn([this](uint32_t h) { asked.push_back(h); return true; });
        lane->set_hash_at_fn(chain.fn());
        lane->set_replay_next_fn([this] { return replay_next; });
        lane->set_request_hash_fn([this](const uint256& h) { asked_by_hash.push_back(h); return true; });
        lane->set_parent_of_fn([this](const uint256& h) -> std::optional<uint256> {
            const auto it = made.find(h);
            if (it == made.end()) return std::nullopt;
            return it->second.m_previous_block;
        });
        asked.clear();
        asked_by_hash.clear();
    }
    void give(uint32_t h) { lane->on_block_connected(blocks.at(h), h); }
    /// The network answers everything asked for.
    void answer()
    {
        while (!asked.empty() || !asked_by_hash.empty()) {
            const auto a = std::exchange(asked, {});
            for (const uint32_t h : a) give(h);
            answer_check();
        }
    }
    /// One round of the blocks the check asked for. No other part of the node
    /// sees them.
    void answer_check()
    {
        const auto a = std::exchange(asked_by_hash, {});
        for (const auto& h : a) EXPECT_TRUE(lane->on_body(h, made.at(h)) || lane->start_overs() != 0);
    }
    uint256 id(uint32_t h) const { return chain.hashes.at(h); }
    /// The set as an earlier version leaves it: blocks up to `best` connected
    /// without their hash in the undo record, `skipped` missed, one coin of a
    /// replaced block left over, and no sync record.
    Outpoint leftover{fake_hash(55), 0};
    void make_old(uint32_t best_h, uint32_t skipped)
    {
        auto& c = *lane->cache();
        for (uint32_t h = best() + 1; h <= best_h; ++h) {
            if (h == skipped) continue;
            const auto u = c.connect_block(blocks[h], h, [](const MutableTransaction& tx) { return dash_txid(tx); });
            ASSERT_TRUE(lane->db()->put_block_undo(h, u));
            ASSERT_TRUE(c.flush(chain.hashes[h], h));
        }
        c.add_coin(leftover, Coin(7, script(p2pkh(3)), 480, false));
        ASSERT_TRUE(c.flush(chain.hashes[best_h], best_h));
        ASSERT_TRUE(lane->db()->put_sync_state({}));
        open();
    }
    /// More rows in the set, as an earlier version left them.
    void add_rows(const std::vector<std::pair<Outpoint, uint32_t>>& rows)
    {
        for (const auto& [op, h] : rows) lane->cache()->add_coin(op, Coin(7, script(p2pkh(3)), h, false));
        ASSERT_TRUE(lane->cache()->flush(lane->cache()->get_best_block(), best()));
        open();
    }
    /// The check reads all it can, except for the block `last`, whose answer is lost.
    void check_all_but(uint32_t last)
    {
        lane->on_header_tip(best());
        while (std::count(asked_by_hash.begin(), asked_by_hash.end(), id(last)) == 0) {
            ASSERT_FALSE(asked_by_hash.empty());
            answer_check();
        }
        std::erase(asked_by_hash, id(last));
        answer_check();
        ASSERT_EQ(lane->check_left(), 1u);
    }
    Outpoint first_coin(uint32_t h) const { return Outpoint(dash_txid(blocks.at(h).m_txs[0]), 0); }
    bool marked() const { return lane->db()->get_sync_state().ordered != 0; }
    void start_at(uint32_t h) { give(h); answer(); ASSERT_EQ(best(), h); }
    uint32_t best() const { return lane->cache()->get_best_height(); }
    bool     holds(const Outpoint& op) { return lane->cache()->have_coin(op); }
};

} // namespace

TEST(DashUtxoPartial, BeginsBelowTheFirstBlockAndThenGoesBlockByBlock)
{
    Rig r;
    r.give(500);
    EXPECT_EQ(r.lane->first_height(), 500 - KEEP);
    EXPECT_EQ(r.asked.front(), 500 - KEEP);
    EXPECT_EQ(r.best(), 0u);
    r.answer();
    EXPECT_EQ(r.best(), 500u);
    EXPECT_TRUE(r.holds(r.coin()));
    r.give(501);
    EXPECT_EQ(r.best(), 501u);
    EXPECT_FALSE(r.holds(r.coin()));
    EXPECT_TRUE(r.asked.empty());
    r.give(500);   // seen already
    EXPECT_EQ(r.best(), 501u);
}

// Block 501 is missing when 503 arrives. The pool holds the transaction of 501.
TEST(DashUtxoPartial, AMissingBlockIsFetchedBeforeALaterOneConnects)
{
    Rig r;
    r.start_at(500);
    ASSERT_TRUE(r.mp.add_tx(r.use));
    r.give(503);
    EXPECT_EQ(r.best(), 500u);
    EXPECT_EQ(r.asked, (std::vector<uint32_t>{501, 502}));
    EXPECT_FALSE(r.lane->utxo_current_at(r.chain.hashes[503]))
        << "no pool transaction goes into a template before the gap is closed";
    r.answer();
    EXPECT_EQ(r.best(), 503u);
    EXPECT_TRUE(r.lane->utxo_current_at(r.chain.hashes[503]));
    EXPECT_FALSE(r.holds(r.coin()));
    EXPECT_FALSE(r.mp.contains(dash_txid(r.use))) << "block 501 confirmed it";
    EXPECT_EQ(r.lane->start_overs(), 0u);
}

TEST(DashUtxoPartial, ALargeGapIsFilledToo)
{
    Rig r;
    r.start_at(500);
    ASSERT_TRUE(r.mp.add_tx(r.use));
    r.give(TIP);
    EXPECT_EQ(r.asked.size(), size_t(UtxoLane::BootstrapState::WINDOW_SIZE));
    EXPECT_EQ(r.asked.front(), 501u);
    r.answer();
    EXPECT_EQ(r.best(), TIP);
    EXPECT_FALSE(r.holds(r.coin()));
    EXPECT_FALSE(r.mp.contains(dash_txid(r.use)));
    EXPECT_EQ(r.lane->start_overs(), 0u);
    EXPECT_EQ(r.lane->first_height(), 500 - KEEP);
}

// A version with a later start checkpoint holds no header for the next blocks.
TEST(DashUtxoPartial, WithoutAHeaderForTheNextBlockItStartsOverAtTheTip)
{
    for (const bool by_timer : {false, true}) {
        SCOPED_TRACE(by_timer);
        Rig r;
        auto& ioc = r.ioc;
        r.lane->arm_stall_timer(ioc, std::chrono::milliseconds(2));
        const auto pass = [&](int seconds) {
            r.now += std::chrono::seconds(seconds);
            if (by_timer) ioc.run_for(std::chrono::milliseconds(20));
            else          r.lane->on_block_connected(r.blocks[950], 950);
        };
        r.start_at(500);
        ASSERT_TRUE(r.mp.add_tx(r.use));
        for (uint32_t h = 1; h < 600; ++h) r.chain.hashes.erase(h);
        r.lane->on_header_tip(990);
        r.give(950);
        pass(0);
        pass(UtxoLane::HEADERLESS_WAIT_SEC - 1);
        EXPECT_EQ(r.lane->start_overs(), 0u);
        pass(1);
        ASSERT_EQ(r.lane->start_overs(), 1u);
        EXPECT_EQ(r.lane->first_height(), 990 - KEEP) << "at the header tip, not at the last body";
        EXPECT_FALSE(r.holds(r.coin())) << "no row of the old window stays";
        r.answer();
        EXPECT_EQ(r.best(), 990u);
        EXPECT_TRUE(r.mp.get_sorted_txs_with_fees(1u << 20).first.empty())
            << "its input was spent in a block the set never saw";
    }
}

// The next block does not exist yet: that is no missing header.
TEST(DashUtxoPartial, ATipThatMovedDownIsNotWaitedAbove)
{
    Rig r;
    auto& ioc = r.ioc;
    r.lane->arm_stall_timer(ioc, std::chrono::milliseconds(2));
    r.start_at(500);
    r.lane->on_header_tip(503);
    r.give(502);
    r.give(503);
    r.put(501, r.id(500), {coinbase(5, 5501)}, 5501);
    r.chain.hashes.erase(502);
    r.chain.hashes.erase(503);
    r.asked.clear();
    r.lane->on_header_tip(501);
    EXPECT_EQ(r.asked, (std::vector<uint32_t>{501})) << "the other branch's block, at once";
    r.answer();
    ASSERT_EQ(r.best(), 501u);
    EXPECT_EQ(dash::coin::utxo_status_json(*r.lane)["state"], "serving");
    r.now += std::chrono::hours(1);
    ioc.run_for(std::chrono::milliseconds(20));
    r.lane->on_header_tip(501);
    r.give(501);
    EXPECT_EQ(r.lane->start_overs(), 0u);
    EXPECT_TRUE(r.asked.empty());
}

TEST(DashUtxoPartial, HeadersThatArriveInTimeKeepTheSet)
{
    Rig r;
    r.start_at(500);
    const auto all = r.chain.hashes;
    for (uint32_t h = 501; h < 600; ++h) r.chain.hashes.erase(h);
    auto& ioc = r.ioc;
    r.lane->arm_stall_timer(ioc, std::chrono::milliseconds(2));
    r.give(950);
    ioc.run_for(std::chrono::milliseconds(10));
    r.chain.hashes = all;
    r.now += std::chrono::seconds(UtxoLane::HEADERLESS_WAIT_SEC);
    ioc.run_for(std::chrono::milliseconds(10));
    r.answer();
    EXPECT_EQ(r.best(), 950u);
    EXPECT_EQ(r.lane->start_overs(), 0u);
}

// Each block without a header has its own wait.
TEST(DashUtxoPartial, TheWaitForAHeaderBeginsAgainForALaterBlock)
{
    Rig r;
    auto& ioc = r.ioc;
    r.lane->arm_stall_timer(ioc, std::chrono::milliseconds(2));
    r.start_at(500);
    const auto all = r.chain.hashes;
    const auto held_up_to = [&](uint32_t last) {
        r.chain.hashes = all;
        for (uint32_t h = last + 1; h < 950; ++h) r.chain.hashes.erase(h);
    };
    held_up_to(500);
    r.lane->on_header_tip(950);
    r.give(950);
    r.now += std::chrono::seconds(UtxoLane::HEADERLESS_WAIT_SEC - 1);
    ioc.run_for(std::chrono::milliseconds(20));
    held_up_to(700);
    ioc.run_for(std::chrono::milliseconds(20));
    while (r.best() < 700) {
        const auto a = std::exchange(r.asked, {});
        for (const uint32_t h : a) if (h <= 700) r.give(h);
        ASSERT_FALSE(a.empty());
    }
    r.now += std::chrono::seconds(UtxoLane::HEADERLESS_WAIT_SEC - 1);
    ioc.run_for(std::chrono::milliseconds(20));
    EXPECT_EQ(r.lane->start_overs(), 0u);
}

// A first start: the set begins with the replay and follows it. The tip arrives
// in the middle.
TEST(DashUtxoPartial, AnEmptySetFollowsTheReplayFromItsFirstBlock)
{
    Rig r;
    r.lane->on_header_tip(900);
    r.replay_next = 400;
    r.give(402);
    EXPECT_EQ(r.lane->first_height(), 400u);
    r.give(900);
    for (uint32_t h = 400; h <= 900; ++h) {
        r.give(h);
        r.replay_next = h + 1;
        ASSERT_GE(r.best(), h);
    }
    EXPECT_EQ(r.best(), 900u);
    EXPECT_TRUE(r.asked.empty()) << "nothing is fetched twice";
    EXPECT_FALSE(r.holds(r.coin()));
}

TEST(DashUtxoPartial, AReplayTooCloseToTheTipDoesNotShortenTheWindow)
{
    Rig r;
    r.lane->on_header_tip(900);
    r.replay_next = 900 - KEEP + 1;
    r.give(900);
    EXPECT_EQ(r.lane->first_height(), 900 - KEEP);
}

TEST(DashUtxoPartial, AReplayFarBelowDoesNotSlowTheFill)
{
    Rig r;
    r.start_at(900);
    r.replay_next = 901 - KEEP - 1;
    r.give(903);
    EXPECT_EQ(r.asked, (std::vector<uint32_t>{901, 902}));
}

TEST(DashUtxoPartial, AReplayThatEndsEarlyLeavesTheRestToTheFill)
{
    Rig r;
    r.start_at(400);
    r.replay_next = 401;
    r.give(900);
    for (uint32_t h = 401; h <= 450; ++h) { r.give(h); r.replay_next = h + 1; }
    EXPECT_TRUE(r.asked.empty());
    r.replay_next.reset();
    r.give(901);
    r.now += std::chrono::seconds(UtxoLane::BootstrapState::STALL_TIMEOUT_SEC);
    r.lane->service_bootstrap();               // the timer does that
    EXPECT_EQ(r.asked.front(), 451u);
    r.answer();
    EXPECT_EQ(r.best(), 901u);
    EXPECT_EQ(r.lane->start_overs(), 0u);
}

// The bodies a replay asked for arrive in any order.
TEST(DashUtxoPartial, ABlockTheReplayBringsIsAskedForOnlyWhenItStaysAway)
{
    Rig r;
    r.start_at(500);
    r.replay_next = 501;
    r.give(503);
    r.give(502);
    EXPECT_EQ(r.best(), 500u);
    EXPECT_TRUE(r.asked.empty());
    r.now += std::chrono::seconds(UtxoLane::BootstrapState::STALL_TIMEOUT_SEC);
    r.lane->service_bootstrap();
    EXPECT_EQ(r.asked, (std::vector<uint32_t>{501}));
    r.answer();
    EXPECT_EQ(r.best(), 503u);
}

// A restart near the tip: the replay begins with old blocks, then the tip comes.
TEST(DashUtxoPartial, OldBlocksOfAReplayDoNotHideAGapBelowTheTip)
{
    Rig r;
    r.start_at(500);
    r.replay_next = 300;
    r.give(300);
    r.give(301);
    r.replay_next = 302;
    r.give(503);
    r.now += std::chrono::seconds(UtxoLane::BootstrapState::STALL_TIMEOUT_SEC);
    r.lane->service_bootstrap();
    r.answer();
    EXPECT_EQ(r.best(), 503u);
    EXPECT_FALSE(r.holds(r.coin()));
    EXPECT_EQ(r.lane->start_overs(), 0u);
}

TEST(DashUtxoPartial, ABestBlockThatLeftTheChainIsTakenBack)
{
    for (const bool header_first : {true, false}) {
        SCOPED_TRACE(header_first);
        Rig r;
        r.start_at(501);
        const auto made = Outpoint(dash_txid(r.use), 0);
        ASSERT_TRUE(r.holds(made));
        r.put(501, r.id(500), {coinbase(5, 5501)}, 5501);   // does not spend the coin
        if (header_first) {
            r.lane->on_header_tip(501);
            EXPECT_EQ(r.best(), 500u);
            EXPECT_EQ(r.asked, (std::vector<uint32_t>{501})) << "without waiting for a later block";
            r.answer();
        } else {
            r.give(501);
        }
        EXPECT_EQ(r.best(), 501u);
        EXPECT_EQ(r.lane->cache()->get_best_block(), r.id(501));
        EXPECT_TRUE(r.holds(r.coin()));
        EXPECT_FALSE(r.holds(made));
        EXPECT_EQ(r.lane->start_overs(), 0u);
    }
}

TEST(DashUtxoPartial, TwoReplacedBlocksAreTakenBackAndTheirWaitingBodiesDropped)
{
    Rig r;
    r.start_at(502);
    r.give(504);                               // waits for 503
    ASSERT_EQ(r.asked, (std::vector<uint32_t>{503}));
    r.asked.clear();
    uint256 prev = r.id(500);
    for (uint32_t h = 501; h <= 505; ++h) prev = r.put(h, prev, {coinbase(5, 7000 + h)}, 7000 + h);
    r.lane->on_header_tip(505);
    EXPECT_EQ(r.best(), 500u);
    r.answer();
    EXPECT_EQ(r.best(), 505u);
    EXPECT_EQ(r.lane->cache()->get_best_block(), prev);
    EXPECT_TRUE(r.holds(r.coin()));
    EXPECT_EQ(r.lane->start_overs(), 0u);
}

// A waiting body's height went to its sibling.
TEST(DashUtxoPartial, AWaitingBodyIsJudgedAgainWhenItsTurnComes)
{
    Rig r;
    r.start_at(500);
    r.give(502);
    r.asked.clear();
    r.put(502, r.id(501), {coinbase(5, 5502)}, 5502);   // same parent
    r.give(501);
    EXPECT_EQ(r.best(), 501u);
    EXPECT_EQ(r.asked, (std::vector<uint32_t>{502}));
    r.answer();
    EXPECT_EQ(r.best(), 502u);
    EXPECT_EQ(r.lane->cache()->get_best_block(), r.id(502));
}

// The header chain's index begins right above best, and best is not on the chain.
TEST(DashUtxoPartial, ABestBlockTheHeaderChainCannotPlaceIsNotBuiltOnBlindly)
{
    Rig r;
    r.start_at(500);
    uint256 prev = fake_hash(9);
    r.chain.hashes.clear();
    for (uint32_t h = 501; h <= 900; ++h) prev = r.put(h, prev, {coinbase(5, 9000 + h)}, 9000 + h);
    r.lane->on_header_tip(900);
    r.give(502);
    EXPECT_EQ(r.asked, (std::vector<uint32_t>{501}));
    r.answer();
    EXPECT_EQ(r.lane->start_overs(), 1u);
    EXPECT_EQ(r.lane->first_height(), 900 - KEEP);
    EXPECT_EQ(r.best(), 900u);
    EXPECT_FALSE(r.holds(r.coin()));
}

// The header chain steps down to a lower tip and drops the heights above it.
TEST(DashUtxoPartial, ABodyWithoutAHeaderIsNotConnected)
{
    Rig r;
    r.start_at(500);
    r.give(502);
    r.give(503);
    r.put(501, r.id(500), {coinbase(5, 5501)}, 5501);
    r.chain.hashes.erase(502);
    r.chain.hashes.erase(503);
    r.give(501);
    EXPECT_EQ(r.best(), 501u) << "502 and 503 belong to the chain that is gone";
    EXPECT_EQ(r.lane->cache()->get_best_block(), r.id(501));
}

TEST(DashUtxoPartial, WithoutAnUndoRecordTheSetStartsOver)
{
    for (const bool header_first : {true, false}) {
        SCOPED_TRACE(header_first);
        Rig r;
        r.start_at(501);
        ASSERT_TRUE(r.lane->db()->remove_block_undo(501));
        r.put(501, r.id(500), {coinbase(5, 5501)}, 5501);
        if (header_first) r.lane->on_header_tip(501);   // no new block needed
        else              r.give(501);
        EXPECT_EQ(r.lane->start_overs(), 1u);
        EXPECT_EQ(r.lane->first_height(), 501 - KEEP);
        r.answer();
        EXPECT_EQ(r.best(), 501u);
        EXPECT_TRUE(r.holds(r.coin()));
        EXPECT_TRUE(r.lane->mining_utxo_ready());
    }
}

TEST(DashUtxoPartial, OnlyTheHeaderChainsBlockCountsAndOpensAFill)
{
    Rig r;
    r.start_at(500);
    r.lane->on_block_connected(block(fake_hash(3), {coinbase(5, 99)}, 99), 503);
    r.lane->on_block_connected(block(r.id(500), {coinbase(5, 98)}, 98), 501);
    EXPECT_TRUE(r.asked.empty());
    EXPECT_EQ(r.best(), 500u);
    const uint256 h502 = r.chain.hashes[502];
    r.chain.hashes.erase(502);                 // its header is not held yet
    r.give(502);
    EXPECT_TRUE(r.asked.empty());
    r.chain.hashes[502] = h502;
    r.give(502);
    r.answer();
    EXPECT_EQ(r.best(), 502u);
}

TEST(DashUtxoPartial, ItsOwnSetGoesOnAfterARestart)
{
    Rig r;
    r.start_at(500);
    const auto st = r.lane->db()->get_sync_state();
    EXPECT_EQ(st.anchor_height, 500 - KEEP);
    EXPECT_TRUE(st.ordered);
    EXPECT_FALSE(st.strict);
    r.open();
    EXPECT_EQ(r.best(), 500u);
    EXPECT_EQ(r.lane->first_height(), 500 - KEEP);
    EXPECT_EQ(r.lane->check_left(), 0u);
    r.give(501);
    EXPECT_TRUE(r.asked.empty());
    EXPECT_TRUE(r.marked());
}

// Block 501 spent the coin, and an earlier version missed that block.
TEST(DashUtxoPartial, ASetOfAnEarlierVersionIsCheckedWhileItServes)
{
    Rig r;
    r.start_at(500);
    r.make_old(600, /*skipped=*/SPENT);
    ASSERT_TRUE(r.holds(r.coin()));
    ASSERT_TRUE(r.holds(r.leftover));
    const uint32_t first = 500 - KEEP;
    EXPECT_EQ(r.lane->check_left(), 600 - first + 1);

    r.give(601);
    EXPECT_EQ(r.best(), 601u) << "new blocks connect as always";
    EXPECT_TRUE(r.lane->utxo_current_at(r.id(601)));
    EXPECT_TRUE(r.lane->mining_utxo_ready());
    EXPECT_EQ(dash::coin::utxo_status_json(*r.lane)["state"], "checking");
    EXPECT_TRUE(r.asked.empty()) << "its blocks do not go to the rest of the node";
    ASSERT_EQ(r.asked_by_hash.size(), 8u);
    EXPECT_EQ(r.asked_by_hash.front(), r.id(first));
    EXPECT_FALSE(r.lane->on_body(r.id(601), r.blocks[601])) << "not asked for by the check";
    EXPECT_FALSE(r.marked());

    r.answer();
    EXPECT_EQ(r.lane->check_left(), 0u);
    EXPECT_EQ(r.lane->check_dropped(), 2u);
    EXPECT_FALSE(r.holds(r.coin()));
    EXPECT_FALSE(r.holds(r.leftover));
    EXPECT_TRUE(r.holds(Outpoint(dash_txid(r.blocks[400].m_txs[0]), 0))) << "unspent coins stay";
    EXPECT_TRUE(r.marked());
    EXPECT_EQ(r.best(), 601u);
    EXPECT_EQ(r.lane->start_overs(), 0u);
    EXPECT_EQ(dash::coin::utxo_status_json(*r.lane)["state"], "serving");
    EXPECT_FALSE(r.lane->on_body(r.id(first), r.blocks[first]));
}

TEST(DashUtxoPartial, ACheckThatWasCutShortBeginsAgain)
{
    Rig r;
    r.start_at(500);
    r.make_old(600, SPENT);
    r.give(601);
    for (int i = 0; i < 6; ++i) r.answer_check();
    ASSERT_GT(r.lane->check_left(), 0u);
    EXPECT_FALSE(r.marked()) << "the flag comes at the end only";
    r.open();
    EXPECT_EQ(r.lane->check_left(), 601 - (500 - KEEP) + 1);
    r.give(602);
    r.answer();
    EXPECT_FALSE(r.holds(r.coin()));
    EXPECT_TRUE(r.marked());
}

// The coin's row names a block that was replaced; another block made it again.
TEST(DashUtxoPartial, ACoinThatABlockOfTheChainMadeStaysWhateverItsRowSays)
{
    Rig r;
    r.start_at(500);
    const Outpoint cb(dash_txid(r.blocks[599].m_txs[0]), 0);
    r.make_old(600, SPENT);
    ASSERT_TRUE(r.lane->cache()->spend_coin(cb));
    r.lane->cache()->add_coin(cb, Coin(7, script(p2pkh(3)), 598, true));   // says 598, made in 599
    ASSERT_TRUE(r.lane->cache()->flush(r.id(600), 600));
    r.open();
    r.give(601);
    r.answer();
    EXPECT_TRUE(r.marked());
    EXPECT_TRUE(r.holds(cb));
    EXPECT_FALSE(r.holds(r.leftover));
}

// The best block is replaced during the check, and the next block makes one of
// its coins again.
TEST(DashUtxoPartial, AReplacedBlockDuringTheCheckLosesNoCoin)
{
    Rig r;
    r.start_at(500);
    const auto tx = spend({Outpoint(fake_hash(91), 0)}, {out(50'000, p2pkh(4))}, 91);
    r.put(600, r.id(599), {coinbase(1600, 600), tx}, 600);
    r.make_old(600, SPENT);
    r.put(600, r.id(599), {coinbase(5, 6600)}, 6600);
    r.put(601, r.id(600), {coinbase(5, 6601), tx}, 6601);
    r.lane->on_header_tip(601);
    r.answer();
    EXPECT_EQ(r.best(), 601u);
    EXPECT_TRUE(r.marked());
    EXPECT_EQ(r.lane->start_overs(), 0u);
    EXPECT_TRUE(r.holds(Outpoint(dash_txid(tx), 0)));
    EXPECT_FALSE(r.holds(r.coin()));
}

// The leftover's own transaction is mined in the block that replaces the best
// one, after the check has read the old one.
TEST(DashUtxoPartial, ALeftoverThatIsMinedDuringTheCheckStays)
{
    Rig r;
    r.start_at(500);
    const auto tx = spend({Outpoint(fake_hash(91), 0)}, {out(50'000, p2pkh(4))}, 91);
    r.leftover = Outpoint(dash_txid(tx), 0);
    for (uint32_t h = 1; h < 300; ++h) r.chain.hashes.erase(h);   // the end takes longer
    r.make_old(600, SPENT);
    r.lane->on_header_tip(600);
    while (r.lane->check_left() > 80) r.answer_check();           // 600 is read
    r.put(600, r.id(599), {coinbase(5, 6600), tx}, 6600);
    r.give(600);
    r.answer();
    EXPECT_TRUE(r.marked());
    EXPECT_EQ(r.lane->start_overs(), 0u);
    EXPECT_TRUE(r.holds(r.leftover));
}

// The rows are counted by the height they name. Where the count is not zero in the
// end, a row is judged by its whole outpoint.
TEST(DashUtxoPartial, ALeftoverIsToldFromTheCoinsItSharesAHeightWith)
{
    Rig r;
    r.start_at(500);
    r.make_old(600, SPENT);
    Outpoint below = r.first_coin(450), above = below;   // all but one byte of the txid is the same
    below.txid.data()[31] = 0x00;
    above.txid.data()[31] = 0xff;
    ASSERT_TRUE(below.txid != r.first_coin(450).txid && above.txid != r.first_coin(450).txid);
    const std::vector<std::pair<Outpoint, uint32_t>> leftovers{
        {below, 450}, {above, 450},
        {Outpoint(r.first_coin(451).txid, 1), 451}, {Outpoint(r.first_coin(451).txid, 65536), 451},
        {Outpoint(fake_hash(56), 0), 598}, {Outpoint(fake_hash(57), 0), 700}};
    r.add_rows(leftovers);
    r.add_rows({{r.first_coin(599), 598}, {r.first_coin(598), 650}});   // coins under another height
    r.give(601);
    r.answer();
    EXPECT_TRUE(r.marked());
    EXPECT_EQ(r.lane->start_overs(), 0u);
    for (const auto& [op, h] : leftovers) EXPECT_FALSE(r.holds(op)) << h << " index " << op.index;
    EXPECT_FALSE(r.holds(r.leftover));
    EXPECT_EQ(r.lane->check_dropped(), leftovers.size() + 2) << "and the spent coin";
    for (uint32_t h = 500 - KEEP; h <= 601; ++h)
        if (h != SPENT) EXPECT_TRUE(r.holds(r.first_coin(h))) << h;
}

// A transaction of a block the check has read is mined again, in a block it still
// has to read. Counted twice, it would hide the leftover of the same height.
TEST(DashUtxoPartial, AReadBlockThatIsReplacedMakesTheCheckBeginAgain)
{
    Rig r;
    r.start_at(500);
    const auto tx = spend({Outpoint(fake_hash(91), 0)}, {out(50'000, p2pkh(4))}, 91);
    r.put(600, r.id(599), {coinbase(1600, 600), tx}, 600);
    r.put(601, r.id(600), {coinbase(1601, 601)}, 601);
    r.make_old(599, SPENT);
    const Outpoint at_600(fake_hash(56), 0);
    r.add_rows({{at_600, 600}});
    r.give(600);
    r.give(601);
    r.open();
    r.check_all_but(601);
    r.put(600, r.id(599), {coinbase(5, 6600)}, 6600);
    r.put(601, r.id(600), {coinbase(5, 6601), tx}, 6601);
    const Outpoint unwritten(fake_hash(58), 0);   // not in the store yet when the chain changes
    r.lane->cache()->add_coin(unwritten, Coin(7, script(p2pkh(3)), 470, false));
    r.lane->on_header_tip(601);
    EXPECT_EQ(r.lane->check_left(), 599 - (500 - KEEP) + 1);
    r.answer();
    EXPECT_EQ(r.best(), 601u);
    EXPECT_TRUE(r.marked());
    EXPECT_EQ(r.lane->start_overs(), 0u);
    EXPECT_FALSE(r.holds(at_600));
    EXPECT_FALSE(r.holds(unwritten));
    EXPECT_TRUE(r.holds(Outpoint(dash_txid(tx), 0)));
    EXPECT_EQ(r.lane->check_dropped(), 4u) << "the three leftovers, and the spent coin the first time";
}

// No chain does this. If one did, the counts would not hold.
TEST(DashUtxoPartial, ATransactionInTwoBlocksMakesTheCheckedSetStartOver)
{
    Rig r;
    const auto tx = spend({Outpoint(fake_hash(91), 0)}, {out(50'000, p2pkh(4))}, 91);
    r.put(600, r.id(599), {coinbase(1600, 600), tx}, 600);
    r.put(601, r.id(600), {coinbase(1601, 601), tx}, 601);
    r.start_at(500);
    r.make_old(601, SPENT);
    r.lane->on_header_tip(601);
    r.answer();
    EXPECT_EQ(r.lane->start_overs(), 1u);
    EXPECT_EQ(r.best(), 601u);
    EXPECT_TRUE(r.marked());
    EXPECT_FALSE(r.holds(r.leftover));
}

TEST(DashUtxoPartial, ANewBlockThatIsReplacedDoesNotDisturbTheCheck)
{
    Rig r;
    r.start_at(500);
    r.make_old(600, SPENT);
    r.give(601);
    for (int i = 0; i < 6; ++i) r.answer_check();
    const uint32_t left = r.lane->check_left();
    r.put(601, r.id(600), {coinbase(5, 6601)}, 6601);
    r.lane->on_header_tip(601);
    EXPECT_EQ(r.lane->check_left(), left);
    r.answer();
    EXPECT_EQ(r.best(), 601u);
    EXPECT_TRUE(r.marked());
    EXPECT_FALSE(r.holds(r.leftover));
}

// The clock moves a millisecond with every look at it.
TEST(DashUtxoPartial, TheLastPassOverTheRowsLeavesRoomForTheOtherWork)
{
    for (const bool cut : {false, true}) {
        SCOPED_TRACE(cut);
        Rig r;
        r.start_at(500);
        r.make_old(600, SPENT);
        r.check_all_but(600);
        r.lane->arm_stall_timer(r.ioc, std::chrono::hours(1));
        r.lane->set_clock_fn([&r] { return r.now += std::chrono::milliseconds(1); });
        EXPECT_TRUE(r.lane->on_body(r.id(600), r.blocks[600]));
        EXPECT_FALSE(r.marked());
        EXPECT_EQ(dash::coin::utxo_status_json(*r.lane)["state"], "checking");
        r.give(601);
        EXPECT_EQ(r.best(), 601u);
        EXPECT_FALSE(r.marked());
        if (cut) {
            r.open();
            EXPECT_EQ(r.lane->check_left(), 601 - (500 - KEEP) + 1);
            r.give(602);
            r.answer();
        } else {
            r.ioc.run_for(std::chrono::seconds(20));   // it returns as soon as the pass is over
        }
        EXPECT_TRUE(r.marked());
        EXPECT_EQ(r.lane->check_left(), 0u);
        EXPECT_FALSE(r.holds(r.leftover));
        EXPECT_FALSE(r.holds(r.coin()));
        EXPECT_TRUE(r.holds(r.first_coin(400)));
    }
}

TEST(DashUtxoPartial, ASlowDiskDoesNotStopTheLastPass)
{
    Rig r;
    r.start_at(500);
    r.make_old(600, SPENT);
    r.check_all_but(600);
    r.lane->set_clock_fn([&r] { return r.now += std::chrono::seconds(1); });
    EXPECT_TRUE(r.lane->on_body(r.id(600), r.blocks[600]));
    for (int i = 0; i < 1000 && !r.marked(); ++i) r.lane->on_header_tip(600);
    EXPECT_TRUE(r.marked());
    EXPECT_FALSE(r.holds(r.leftover));
}

// One coin's row names another height than the block that made it.
TEST(DashUtxoPartial, ASetWithoutLeftoversNeedsNoLastPass)
{
    Rig r;
    r.start_at(500);
    r.make_old(600, SPENT);
    ASSERT_TRUE(r.lane->cache()->spend_coin(r.leftover));
    r.add_rows({{r.first_coin(599), 598}});
    r.check_all_but(600);
    r.lane->set_clock_fn([&r] { return r.now += std::chrono::seconds(1); });
    EXPECT_TRUE(r.lane->on_body(r.id(600), r.blocks[600]));
    EXPECT_TRUE(r.marked());
    EXPECT_EQ(r.lane->check_dropped(), 1u) << "the spent coin";
}

TEST(DashUtxoPartial, ACheckWhoseRowsCannotBeReadStartsOver)
{
    for (const bool last_pass : {false, true}) {
        SCOPED_TRACE(last_pass);
        Rig r;
        r.start_at(500);
        r.make_old(600, SPENT);
        if (last_pass) {
            r.check_all_but(600);
            r.lane->set_clock_fn([&r] { return r.now += std::chrono::milliseconds(1); });
            EXPECT_TRUE(r.lane->on_body(r.id(600), r.blocks[600]));
            r.lane->set_clock_fn([&r] { return r.now; });
        } else {
            r.lane->on_header_tip(600);
            r.answer_check();
            ASSERT_GT(r.lane->check_left(), 100u);
        }
        ASSERT_EQ(r.lane->start_overs(), 0u);
        r.lane->db()->close();                 // the rows at the opening are gone
        ASSERT_TRUE(r.lane->db()->open());
        if (last_pass) {
            r.lane->on_header_tip(600);
        } else {
            const uint256 h = r.asked_by_hash.front();
            EXPECT_TRUE(r.lane->on_body(h, r.made.at(h)));
        }
        EXPECT_EQ(r.lane->start_overs(), 1u) << "at the first row, not at the end of the check";
        EXPECT_EQ(r.lane->check_left(), 0u);
        EXPECT_FALSE(r.holds(r.leftover));
        r.answer();
        EXPECT_EQ(r.best(), 600u);
        EXPECT_TRUE(r.marked());
    }
}

// One leftover: the only transaction of block 480 has to be remembered.
TEST(DashUtxoPartial, ACheckWithTooMuchToRememberStartsOver)
{
    for (const size_t room : {1, 0}) {
        SCOPED_TRACE(room);
        Rig r;
        r.start_at(500);
        r.make_old(600, SPENT);
        r.lane->set_check_txs_max(room);
        r.lane->on_header_tip(600);
        r.answer();                            // what a check that is over had asked for comes too
        EXPECT_EQ(r.lane->start_overs(), room ? 0u : 1u);
        EXPECT_FALSE(r.holds(r.leftover));
        EXPECT_EQ(r.best(), 600u);
        EXPECT_TRUE(r.marked());
    }
}

// A mainnet set had 25 million coins at the end of 2026.
TEST(DashUtxoPartial, TheMemoryOfTheCheckDoesNotGrowWithTheSet)
{
#if defined(__GLIBC__) && __GLIBC_PREREQ(2, 33)
    const auto used = [] { const auto m = mallinfo2(); return m.uordblks + m.hblkhd; };
    {
        const size_t before = used();
        const std::vector<char> some(10'000'000);
        if (used() < before + some.size()) GTEST_SKIP() << "the allocator does not count";
    }
    Rig r;
    r.start_at(500);
    r.make_old(600, SPENT);
    constexpr uint32_t COINS = 300'000;
    std::vector<std::pair<Outpoint, uint32_t>> rows;
    for (uint32_t i = 0; i < COINS; ++i) rows.push_back({Outpoint(fake_hash(1000 + i), 0), 480});
    r.add_rows(rows);
    const auto opened = [&](bool ordered) {
        auto st = r.lane->db()->get_sync_state();
        st.ordered = ordered;
        st.anchor_height = ordered ? 500 - KEEP : 0;
        EXPECT_TRUE(r.lane->db()->put_sync_state(st));
        r.open();
        EXPECT_EQ(r.lane->check_left() == 0, ordered);
        return used();
    };
    const size_t without = opened(true), with = opened(false);
    EXPECT_LT(with, without + 1'000'000) << COINS << " coins";
    r.check_all_but(600);
    EXPECT_LT(used(), without + 1'000'000);
    r.lane->on_block_connected(r.blocks[600], 600);
    EXPECT_TRUE(r.marked());
    EXPECT_EQ(r.lane->check_dropped(), COINS + 2);
#else
    GTEST_SKIP() << "no count of the allocator's";
#endif
}

TEST(DashUtxoPartial, ALostBlockThatWasReplacedIsNotWaitedFor)
{
    Rig r;
    auto& ioc = r.ioc;
    r.start_at(500);
    r.make_old(600, SPENT);
    r.lane->arm_stall_timer(ioc, std::chrono::milliseconds(2));
    r.lane->on_header_tip(600);
    while (std::count(r.asked_by_hash.begin(), r.asked_by_hash.end(), r.id(600)) == 0) r.answer_check();
    std::erase(r.asked_by_hash, r.id(600));    // its answer is lost
    r.answer_check();
    ASSERT_EQ(r.lane->check_left(), 1u);
    r.put(600, r.id(599), {coinbase(5, 6600)}, 6600);
    r.give(600);
    r.now += std::chrono::seconds(UtxoLane::BootstrapState::STALL_TIMEOUT_SEC);
    ioc.run_for(std::chrono::milliseconds(20));
    EXPECT_EQ(r.asked_by_hash, (std::vector<uint256>{r.id(600)}));
    r.answer();
    EXPECT_TRUE(r.marked());
}

TEST(DashUtxoPartial, ABlockTheReplayAlsoWaitsForIsPassedOn)
{
    Rig r;
    r.start_at(500);
    r.make_old(600, SPENT);
    r.lane->on_header_tip(600);
    const uint256 h = r.asked_by_hash.front();
    const uint32_t left = r.lane->check_left();
    r.replay_next = 500 - KEEP;
    EXPECT_FALSE(r.lane->on_body(h, r.made.at(h)));
    EXPECT_EQ(r.lane->check_left(), left - 1) << "read all the same";
}

TEST(DashUtxoPartial, TheCheckTakesOnlyTheHeaderChainsBlocks)
{
    Rig r;
    r.start_at(500);
    r.make_old(600, SPENT);
    r.give(601);
    const uint32_t first = 500 - KEEP, left = r.lane->check_left();
    const auto unspent = Outpoint(dash_txid(r.blocks[400].m_txs[0]), 0);
    const auto use = spend({unspent}, {out(1, p2pkh(1))}, 9);
    // Another block, and the right header with another body.
    EXPECT_FALSE(r.lane->on_body(fake_hash(5), block(r.id(first - 1), {coinbase(1, 9), use}, 999)));
    r.lane->on_block_connected(block(r.id(first - 1), {coinbase(1, 9), use}, 999), first);
    auto changed = r.blocks[first];
    changed.m_txs.push_back(use);
    EXPECT_TRUE(r.lane->on_body(r.id(first), changed));
    EXPECT_EQ(r.lane->check_left(), left);
    EXPECT_TRUE(r.holds(unspent));
    r.answer();
    EXPECT_TRUE(r.marked());
    EXPECT_TRUE(r.holds(unspent));
}

TEST(DashUtxoPartial, TheCheckKeepsToTheSetsQuietTimes)
{
    Rig r;
    r.start_at(500);
    r.make_old(600, SPENT);
    const auto all = r.chain.hashes;
    r.chain.hashes.erase(600);                 // the headers are not there yet
    r.lane->on_header_tip(599);
    EXPECT_TRUE(r.asked_by_hash.empty());
    r.chain.hashes = all;
    r.replay_next = 550;                       // a replay runs: its blocks count as read
    const uint32_t left = r.lane->check_left();
    r.give(550);
    r.give(550);
    EXPECT_EQ(r.lane->check_left(), left - 1);
    EXPECT_TRUE(r.asked_by_hash.empty());
    r.replay_next.reset();
    r.give(603);                               // a fill runs
    EXPECT_TRUE(r.asked_by_hash.empty());
    EXPECT_EQ(r.asked, (std::vector<uint32_t>{601, 602}));
    EXPECT_EQ(dash::coin::utxo_status_json(*r.lane)["state"], "catching-up");
    r.give(601);
    EXPECT_TRUE(r.asked_by_hash.empty());
    r.give(602);
    EXPECT_EQ(r.asked_by_hash.size(), 8u);
    r.asked.clear();
    r.answer();
    EXPECT_TRUE(r.marked());
}

// The height index of the header chain begins at the start checkpoint.
TEST(DashUtxoPartial, BlocksBelowTheHeaderIndexAreReadByTheHashTheirChildNames)
{
    for (const bool backfill : {false, true}) {
        SCOPED_TRACE(backfill);
        Rig r;
        r.start_at(500);
        const auto all = r.chain.hashes;
        for (uint32_t h = 1; h < 460; ++h) r.chain.hashes.erase(h);   // the coin was made in 450
        r.make_old(600, SPENT);
        const uint32_t first = 500 - KEEP;
        r.give(601);
        EXPECT_EQ(r.asked_by_hash.front(), r.id(460));
        if (backfill) r.chain.hashes = all;    // the headers arrive after they were passed over
        uint32_t below = 0;
        while (r.lane->check_left() != 0) {
            ASSERT_FALSE(r.asked_by_hash.empty());
            for (const auto& h : r.asked_by_hash) below += h == all.at(459 - below);
            r.answer_check();
        }
        EXPECT_EQ(below, 460 - first) << "one at a time, downwards";
        EXPECT_TRUE(r.marked());
        EXPECT_EQ(r.lane->check_dropped(), 2u);
    }
}

TEST(DashUtxoPartial, ALostBlockOfTheCheckIsAskedForAgain)
{
    Rig r;
    auto& ioc = r.ioc;
    r.start_at(500);
    for (uint32_t h = 1; h < 460; ++h) r.chain.hashes.erase(h);
    r.make_old(600, SPENT);
    r.lane->arm_stall_timer(ioc, std::chrono::milliseconds(2));
    r.give(602);
    r.give(601);                               // the fill ends, its timer goes on for the check
    r.answer_check();                          // asks for 459, below the index
    auto lost = std::exchange(r.asked_by_hash, {});
    ASSERT_FALSE(lost.empty());
    ASSERT_NE(std::find(lost.begin(), lost.end(), hash_of(r.blocks[459])), lost.end());
    ioc.run_for(std::chrono::milliseconds(20));
    EXPECT_TRUE(r.asked_by_hash.empty()) << "not before its time";
    r.now += std::chrono::seconds(10);
    ioc.run_for(std::chrono::milliseconds(20));
    std::sort(lost.begin(), lost.end());
    std::sort(r.asked_by_hash.begin(), r.asked_by_hash.end());
    EXPECT_EQ(r.asked_by_hash, lost);
}

// One peer of eight never answers. Its blocks are asked for again while those of
// the others arrive.
TEST(DashUtxoPartial, ALostBlockDoesNotHoldUpTheOthers)
{
    Rig r;
    r.start_at(500);
    r.make_old(600, SPENT);
    r.lane->on_header_tip(600);
    size_t n = 0, seconds = 0;
    while (!r.marked() && ++seconds < 1000) {
        for (const auto& h : std::exchange(r.asked_by_hash, {}))
            if (++n % 8 != 0) EXPECT_TRUE(r.lane->on_body(h, r.made.at(h)));
        r.now += std::chrono::seconds(1);
        if (r.asked_by_hash.empty()) r.lane->on_header_tip(600);   // the timer
    }
    EXPECT_LT(seconds, 160u) << "389 blocks";
    EXPECT_EQ(r.lane->check_dropped(), 2u);
}

TEST(DashUtxoPartial, AReplacedBlockAfterTheCheckGivesItsCoinBack)
{
    Rig r;
    r.start_at(500);
    r.make_old(501, /*skipped=*/0);            // its undo record names no block
    r.give(502);
    r.answer();
    ASSERT_TRUE(r.marked());
    ASSERT_FALSE(r.holds(r.coin()));
    r.put(501, r.id(500), {coinbase(5, 5501)}, 5501);
    r.put(502, r.id(501), {coinbase(5, 5502)}, 5502);
    r.lane->on_header_tip(502);
    r.answer();
    EXPECT_EQ(r.best(), 502u);
    EXPECT_TRUE(r.holds(r.coin()));
    EXPECT_EQ(r.lane->start_overs(), 0u);
}

// Only the record of the best block at the opening is known to be the best
// block's. The ones below it may be another branch's.
TEST(DashUtxoPartial, AnOlderRecordWithoutANameIsNotTrusted)
{
    Rig r;
    r.start_at(499);
    r.make_old(501, 0);
    r.give(502);
    r.answer();
    uint256 prev = r.id(499);
    for (uint32_t h = 500; h <= 503; ++h) prev = r.put(h, prev, {coinbase(5, 8000 + h)}, 8000 + h);
    r.lane->on_header_tip(503);
    EXPECT_EQ(r.lane->start_overs(), 1u);
    r.answer();
    EXPECT_EQ(r.best(), 503u);
    EXPECT_TRUE(r.holds(r.coin()));
}

// Coins, raw blocks and undo records go one after the other. The clock moves on
// with every look at it, so each stretch is one of them.
TEST(DashUtxoPartial, ASetThatStartsOverDropsItsRowsBesideTheOtherWork)
{
    enum How { TIMER, TIPS, BLOCKS, RESTART };
    for (const How how : {TIMER, TIPS, BLOCKS, RESTART}) {
        SCOPED_TRACE(int(how));
        Rig r;
        r.start_at(501);
        r.lane->arm_stall_timer(r.ioc, std::chrono::hours(1));
        const Outpoint unspent = r.first_coin(400);
        ASSERT_TRUE(r.holds(unspent));
        ASSERT_TRUE(r.lane->db()->remove_block_undo(501));
        r.put(501, r.id(500), {coinbase(5, 5501)}, 5501);   // the best block leaves the chain
        r.put(502, r.id(501), {coinbase(5, 5502)}, 5502);
        r.asked.clear();
        r.lane->set_clock_fn([&r] { return r.now += std::chrono::seconds(1); });
        r.lane->on_header_tip(502);
        EXPECT_EQ(r.lane->start_overs(), 1u);
        EXPECT_EQ(dash::coin::utxo_status_json(*r.lane)["state"], "starting-over");
        EXPECT_TRUE(r.asked.empty()) << "no block is taken yet";
        EXPECT_FALSE(r.holds(unspent)) << "but no coin is found any more";
        EXPECT_FALSE(r.lane->mining_utxo_ready());
        EXPECT_FALSE(r.lane->utxo_current_at(r.id(502)));
        EXPECT_FALSE(r.lane->db()->put_raw_block(502, {1, 2, 3})) << "the explorer's body has to wait";
        EXPECT_TRUE(r.lane->dropping()) << "and does not drop the rest in one go";
        switch (how) {
        case TIMER:
            while (r.asked.empty() && r.ioc.run_one_for(std::chrono::seconds(5))) {}
            break;
        case TIPS:
            for (int i = 0; i < 10 && r.asked.empty(); ++i) r.lane->on_header_tip(502);
            break;
        case BLOCKS:
            r.give(502);
            EXPECT_TRUE(r.lane->dropping()) << "one stretch, not the rest in one go";
            EXPECT_TRUE(r.asked.empty());
            for (int i = 0; i < 10 && r.asked.empty(); ++i) r.give(502);
            break;
        case RESTART:
            r.open();
            r.lane->on_header_tip(502);
            r.give(502);
            break;
        }
        ASSERT_FALSE(r.asked.empty());
        EXPECT_EQ(r.asked.front(), 502 - KEEP);
        r.lane->set_clock_fn([&r] { return r.now; });
        r.answer();
        EXPECT_EQ(r.best(), 502u);
        EXPECT_TRUE(r.marked());
        EXPECT_TRUE(r.holds(unspent));
        EXPECT_FALSE(r.holds(Outpoint(dash_txid(r.use), 0))) << "made in the block that left the chain";
        EXPECT_EQ(r.lane->start_overs(), how == RESTART ? 0u : 1u);
    }
}

TEST(DashUtxoPartial, ASetWithoutReadableCoinsStartsOver)
{
    Rig r;
    ASSERT_TRUE(r.lane->cache()->flush(r.id(500), 500));   // a best block, no coin, no record
    ASSERT_TRUE(r.lane->db()->put_sync_state({}));
    r.open();
    EXPECT_EQ(r.lane->start_overs(), 1u);
    r.lane->on_header_tip(505);
    r.answer();
    EXPECT_EQ(r.best(), 505u);

    // Rows without a best block: not an empty set.
    r.lane->cache()->add_coin(r.leftover, Coin(7, script(p2pkh(3)), 480, false));
    ASSERT_TRUE(r.lane->cache()->flush(uint256(), 0));
    ASSERT_TRUE(r.lane->db()->put_sync_state({}));
    r.open();
    EXPECT_FALSE(r.holds(r.leftover));
    EXPECT_EQ(r.best(), 0u);
}

// An earlier version that ran in between does not know the flag and drops it.
TEST(DashUtxoPartial, ASetAnotherVersionWroteToIsCheckedAgain)
{
    Rig r;
    r.start_at(500);
    auto st = r.lane->db()->get_sync_state();
    st.ordered = 0;
    ASSERT_TRUE(r.lane->db()->put_sync_state(st));
    r.open();
    EXPECT_GT(r.lane->check_left(), 0u);
    r.give(501);
    r.answer();
    EXPECT_TRUE(r.marked());

    ::core::coin::SyncState back;
    st.ordered = 1;
    ASSERT_TRUE(back.deserialize(st.serialize()));
    EXPECT_TRUE(back.ordered);
    EXPECT_FALSE(back.strict || back.synced);
}

TEST(DashUtxoPartial, TheDepthGateCountsFromTheFirstHeight)
{
    Rig r;
    r.give(500);
    r.asked.clear();
    const uint32_t first = 500 - KEEP;
    for (uint32_t h = first; h < first + DASH_MINING_GATE_DEPTH - 1; ++h) r.give(h);
    r.open();                                  // stopped in the middle of the window
    ASSERT_EQ(r.best(), first + DASH_MINING_GATE_DEPTH - 2);
    EXPECT_FALSE(r.lane->mining_utxo_ready());
    r.give(first + DASH_MINING_GATE_DEPTH - 1);
    EXPECT_TRUE(r.lane->mining_utxo_ready());
}

TEST(DashUtxoPartial, ADiskErrorStopsTheSetAndTheAlertSaysSo)
{
    enum Where { CONNECT, RESET, CHECK };
    for (const Where where : {CONNECT, RESET, CHECK}) {
        SCOPED_TRACE(int(where));
        const bool reset = where == RESET;
        Rig r;
        r.start_at(501);
        if (where == CHECK) {
            r.make_old(502, 0);
            r.lane->on_header_tip(502);
            while (!r.asked_by_hash.empty()
                   && !std::count(r.asked_by_hash.begin(), r.asked_by_hash.end(), r.id(SPENT)))
                r.answer_check();
            ASSERT_FALSE(r.asked_by_hash.empty());
            r.lane->cache()->add_coin(r.coin(), Coin(100'000, script(p2pkh(9)), FUND, false));
        }
        if (reset) {
            ASSERT_TRUE(r.lane->db()->remove_block_undo(501));
            r.put(501, r.id(500), {coinbase(5, 5501)}, 5501);
            r.put(502, r.id(501), {coinbase(5, 5502)}, 5502);
        }
        r.lane->db()->close();                 // every write fails from here on
        if (where == CHECK) r.lane->on_body(r.id(SPENT), r.blocks[SPENT]);
        r.give(502);
        EXPECT_TRUE(r.lane->withheld());
        EXPECT_EQ(r.lane->check_left(), 0u) << "the check and its snapshot are gone";
        EXPECT_EQ(r.lane->cache()->cache_size(), 0u);
        EXPECT_FALSE(r.lane->utxo_current_at(r.lane->cache()->get_best_block()));
        EXPECT_EQ(dash::coin::utxo_status_json(*r.lane)["state"], "withheld");
        std::string event;                     // connected after the fact
        r.lane->set_alert_fn([&](const std::string& e, const std::string&) { event = e; });
        EXPECT_EQ(event, reset ? "utxo-reset-failed" : "utxo-flush-failed");
        const auto best = r.best();
        r.give(503);
        r.lane->on_header_tip(503);
        EXPECT_EQ(r.best(), best);
        EXPECT_TRUE(r.asked.empty());
    }
}

TEST(DashUtxoPartial, MainDashConnectsTheHeaderChainAndTheReplay)
{
    std::ifstream in(DASH_MAIN_SRC);
    ASSERT_TRUE(in.good()) << "cannot open " << DASH_MAIN_SRC;
    std::string code;
    for (std::string line; std::getline(in, line);) {
        const auto c = line.find("//");
        for (const char ch : c == std::string::npos ? line : line.substr(0, c))
            if (ch != ' ') code += ch;
    }
    const auto armed = code.find("utxo_lane.arm_stall_timer(ioc);");
    ASSERT_NE(armed, std::string::npos);
    const std::string part = code.substr(armed, 2000);
    EXPECT_EQ(part.rfind("utxo_lane.arm_stall_timer(ioc);utxo_lane.set_hash_at_fn(", 0), 0u)
        << "for the partial set too";
    EXPECT_NE(part.find("utxo_lane.set_alert_fn("), std::string::npos);
    EXPECT_NE(part.find("if(!mn_ckpt_lane||!mn_ckpt_lane->bridging_active()||mn_ckpt_lane->cursor_height()==0)"
                        "returnstd::nullopt;returnmn_ckpt_lane->cursor_height()+1;"), std::string::npos);
    EXPECT_NE(part.find("utxo_lane.set_request_hash_fn("), std::string::npos);
    EXPECT_NE(part.find("utxo_lane.set_parent_of_fn("), std::string::npos);
    EXPECT_NE(part.find("coin_p2p->add_block_body_claim([&utxo_lane](constuint256&hash,constdash::coin::BlockType&b)"
                        "{returnutxo_lane.on_body(hash,b);});"), std::string::npos);
}
