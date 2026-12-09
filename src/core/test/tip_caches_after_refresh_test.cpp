// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The tip caches of a work refresh run after it, as their own handler on the
// main loop (rides core_test).
//
// A best-share change refreshes the work (template + notify_all) and the tip
// caches: the window cache, the per-tip PPLNS snapshot, the SSE delta and the
// SSE push. All of it ran inside the caller, a node's IO phase on the main
// loop, so stratum submits and share batches queued behind it waited out
// seconds of dashboard work after every best change. The oracle keeps no
// such work on its new-work path (p2pool work.py:1099 -> stratum.py:463).
//
// Driven on a REAL WebServer + MiningInterface over a recording coin node
// (its template build is the refresh) and recording tip / delta / payouts /
// window feeds. Callers: c2pool-ltc (its best-share callback, and its
// embedded LTC / DOGE header, block, UTXO and aux-work handlers) and DASH's
// fire_share_tip_refresh reach execute_debounced_work_refresh through
// trigger_work_refresh_debounced; no other coin calls it. The payouts feed
// here is DASH's direct seam (set_current_payouts_fn, #939).
//   (i)   the refresh runs inside the call, the caches only after it, when
//         the loop runs: RED before, the caches ran before the call returned;
//   (ii)  two events whose caches had not run yet: one pass, the latest
//         event's (the pass snapshots the live tip). RED without the rule:
//         two passes, both for the last tip;
//   (iii) HTTP readers see the previous complete state until the handler runs,
//         and a window body built for the new tip before its PPLNS snapshot
//         is dropped after it: RED before, a read between the window drop and
//         the snapshot cached a body with no PPLNS for good;
//   (iv)  a pass that finds the sharechain busy (the feeds answer the way
//         the LTC / DASH ones do on a tracker try-lock miss: a tip without a
//         hash, {} from the others) asks no feed, keeps every cache and runs
//         again after LatestEventPass::kRetryInterval. RED without the rule:
//         the delta cache holds the busy {} and the tip never gets its PPLNS
//         snapshot;
//   (v)   a sharechain that turns busy inside the pass: the pass runs again.
//         RED without the rule: the busy answers stay;
//   a handler still queued when the server goes away runs nothing.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <nlohmann/json.hpp>

#include <core/uint256.hpp>
#include <core/web_server.hpp>
#include <core/coin/node_iface.hpp>
#include <core/coin/work_view.hpp>

namespace {

using std::chrono::milliseconds;

// A coin node whose template builds are logged ("R").
struct RecordingCoinNode : public core::coin::ICoinNode {
    std::vector<std::string>* log = nullptr;
    core::coin::WorkView get_work_view() override
    {
        log->push_back("R");
        core::coin::WorkView v;
        v.m_data = {
            {"previousblockhash", std::string(62, '0') + "ab"},
            {"version", 0x20000000},
            {"height", 100},
            {"bits", "207fffff"},
            {"curtime", 1600000000},
            {"coinbasevalue", 5000000000LL},
            {"transactions", nlohmann::json::array()},
            {"rules", nlohmann::json::array({"segwit"})},
            {"mweb", ""},
        };
        return v;
    }
    bool submit_block_hex(const std::string&, bool) override { return true; }
    bool is_embedded() const override { return true; }
    bool has_rpc() const override { return false; }
};

std::string tip_hex(char c) { return std::string(64, c); }
std::string short16(const std::string& h) { return h.substr(0, 16); }

// The feeds read `tip` (the live best share). The delta feed logs
// "C:<since>" (one per delta precompute), the payouts feed "P:<tip>"
// (one per PPLNS snapshot); the window body says whether the PPLNS snapshot
// of its tip was cached when it was built.
struct Rig {
    boost::asio::io_context ioc;
    std::unique_ptr<core::WebServer> ws;
    core::MiningInterface* mi = nullptr;
    RecordingCoinNode node;
    std::vector<std::string> log;
    std::string tip;
    bool read_window_in_snapshot = false;   // an HTTP read inside the PPLNS snapshot
    // The tracker try-lock misses: the tip feed answers a tip without a hash,
    // the delta / payouts / window feeds answer {} (main_ltc, main_dash).
    bool busy = false;
    bool busy_from_snapshot = false;        // a think() cycle starts inside the pass

    explicit Rig(bool start_server = true)
    {
        ws = std::make_unique<core::WebServer>(ioc, "127.0.0.1", 0, /*testnet=*/true);
        ws->set_stratum_port(0);
        mi = ws->get_mining_interface();
        node.log = &log;
        mi->set_coin_node(&node);
        mi->set_best_share_hash_fn([this] {
            uint256 u;
            if (!tip.empty())
                u.SetHex(tip);
            return u;
        });
        mi->set_sharechain_tip_fn([this]() -> std::optional<core::SharechainTip> {
            if (tip.empty())
                return std::nullopt;
            if (busy)
                return core::SharechainTip{"", 1, 1};
            return core::SharechainTip{short16(tip), 1, 1};
        });
        mi->set_sharechain_delta_fn([this](const std::string& since) {
            log.push_back("C:" + since);
            if (busy)
                return nlohmann::json::object();
            return nlohmann::json::object({{"since", since}});
        });
        mi->set_current_payouts_fn([this] {
            log.push_back("P:" + short16(tip));
            if (busy_from_snapshot)
                busy = true;
            if (busy)
                return nlohmann::json::object();
            if (read_window_in_snapshot)
                (void)mi->get_cached_window_response();
            return nlohmann::json::object({{"addr_" + short16(tip), 1.0}});
        });
        mi->set_sharechain_window_fn([this] {
            if (busy)
                return nlohmann::json::object();
            const auto p = mi->get_pplns_for_tip(short16(tip));
            return nlohmann::json::object({
                {"best_hash", short16(tip)},
                {"pplns", p.is_object() && !p.empty()},
            });
        });
        if (start_server)
            EXPECT_TRUE(ws->start());
    }

    ~Rig()
    {
        ws.reset();
    }

    std::size_t run_queued()
    {
        ioc.restart();
        return ioc.poll();
    }
    // Past LatestEventPass::kRetryInterval: a waiting retry is due.
    std::size_t run_retry()
    {
        std::this_thread::sleep_for(core::LatestEventPass::kRetryInterval + milliseconds(50));
        return run_queued();
    }
    std::size_t snapshots() const
    {
        return static_cast<std::size_t>(std::count_if(log.begin(), log.end(),
            [](const std::string& e) { return e.rfind("P:", 0) == 0; }));
    }

    std::vector<std::string> deltas() const
    {
        std::vector<std::string> out;
        for (const auto& e : log)
            if (e.rfind("C:", 0) == 0)
                out.push_back(e.substr(2));
        return out;
    }
    std::ptrdiff_t first(const std::string& prefix) const
    {
        for (std::size_t i = 0; i < log.size(); ++i)
            if (log[i].rfind(prefix, 0) == 0)
                return static_cast<std::ptrdiff_t>(i);
        return -1;
    }
    nlohmann::json window()
    {
        return nlohmann::json::parse(mi->get_cached_window_response().first);
    }
    bool snapshot_cached(const std::string& t) const
    {
        const auto p = mi->get_pplns_for_tip(short16(t));
        return p.is_object() && !p.empty();
    }
};

// Past the 300 ms debounce window: the next call is a leading edge again.
void past_debounce_window() { std::this_thread::sleep_for(milliseconds(350)); }

} // namespace

// (i) The refresh runs inside the call; the caches only when the loop runs.
TEST(TipCachesAfterRefresh, TheCachesRunAfterTheRefreshAsTheirOwnHandler)
{
    Rig r;
    r.tip = tip_hex('a');

    r.ws->trigger_work_refresh_debounced();
    EXPECT_GE(r.first("R"), 0) << "the refresh runs inside the call";
    EXPECT_TRUE(r.deltas().empty())
        << "the delta precompute ran inside the refresh call (it must wait for the loop)";
    EXPECT_FALSE(r.snapshot_cached(r.tip))
        << "the PPLNS snapshot ran inside the refresh call (it must wait for the loop)";

    r.run_queued();
    ASSERT_EQ(r.deltas(), std::vector<std::string>{short16(r.tip)});
    EXPECT_LT(r.first("R"), r.first("C:")) << "the refresh comes before the caches";
    EXPECT_TRUE(r.snapshot_cached(r.tip));
    EXPECT_EQ(r.mi->rest_current_merged_payouts().count("addr_" + short16(r.tip)), 1u);
}

// (ii) Two events before either handler ran: one cache pass, the latest
// event's. The first event's handler runs nothing.
TEST(TipCachesAfterRefresh, TwoQueuedEventsRunOnePassForTheLatest)
{
    Rig r;
    r.tip = tip_hex('a');
    r.ws->trigger_work_refresh_debounced();
    past_debounce_window();
    r.tip = tip_hex('b');
    r.ws->trigger_work_refresh_debounced();
    EXPECT_TRUE(r.deltas().empty()) << "no cache pass inside either call";

    r.run_queued();
    EXPECT_EQ(r.deltas(), std::vector<std::string>{short16(tip_hex('b'))})
        << "one delta precompute, the latest event's";
    EXPECT_EQ(r.snapshots(), 1u) << "the live tip's PPLNS snapshot is computed once";
    EXPECT_TRUE(r.snapshot_cached(tip_hex('b')));
    const auto merged = r.mi->rest_current_merged_payouts();
    EXPECT_EQ(merged.count("addr_" + short16(tip_hex('b'))), 1u) << merged.dump();
    EXPECT_EQ(merged.size(), 1u) << merged.dump();
}

// (iii) Until the handler runs the readers get the previous complete state;
// a window body built for the new tip before its PPLNS snapshot (an HTTP read
// right after the refresh, or inside the snapshot) is dropped after it.
TEST(TipCachesAfterRefresh, AWindowBuiltBeforeTheSnapshotIsDroppedAfterIt)
{
    Rig r;
    r.tip = tip_hex('a');
    r.ws->trigger_work_refresh_debounced();
    r.run_queued();
    ASSERT_TRUE(r.window()["pplns"].get<bool>());

    past_debounce_window();
    r.tip = tip_hex('b');
    r.ws->trigger_work_refresh_debounced();
    // Between the refresh and the handler: previous complete PPLNS state.
    const auto merged = r.mi->rest_current_merged_payouts();
    EXPECT_EQ(merged.count("addr_" + short16(tip_hex('a'))), 1u) << merged.dump();
    // A reader rebuilds the window for the live tip; no snapshot for it yet.
    const auto early = r.window();
    EXPECT_EQ(early["best_hash"], short16(tip_hex('b')));
    EXPECT_FALSE(early["pplns"].get<bool>());

    r.read_window_in_snapshot = true;   // and one more read inside the snapshot
    r.run_queued();
    r.read_window_in_snapshot = false;
    ASSERT_TRUE(r.snapshot_cached(tip_hex('b')));
    const auto later = r.window();
    EXPECT_EQ(later["best_hash"], short16(tip_hex('b')));
    EXPECT_TRUE(later["pplns"].get<bool>())
        << "a window body built before the tip's PPLNS snapshot outlived the cache pass";
}

// (iv) The pass finds the sharechain busy (a think() cycle took the tracker
// lock between the refresh and the handler): no feed is asked, every cache
// keeps its last complete state, and the pass runs again once the retry
// interval is over.
TEST(TipCachesAfterRefresh, ABusySharechainKeepsTheCachesAndThePassRunsAgain)
{
    Rig r;
    r.tip = tip_hex('a');
    r.ws->trigger_work_refresh_debounced();
    r.run_queued();
    ASSERT_TRUE(r.snapshot_cached(tip_hex('a')));
    ASSERT_EQ(r.deltas(), std::vector<std::string>{short16(tip_hex('a'))});

    past_debounce_window();
    r.tip = tip_hex('b');
    r.ws->trigger_work_refresh_debounced();   // the refresh: the lock is free
    const auto snapshots_before = r.snapshots();
    r.busy = true;                            // a think() cycle holds it
    r.run_queued();
    EXPECT_EQ(r.deltas().size(), 1u) << "the delta feed was asked on a busy sharechain";
    EXPECT_EQ(r.snapshots(), snapshots_before) << "the payouts feed was asked on a busy sharechain";
    const auto merged = r.mi->rest_current_merged_payouts();
    EXPECT_EQ(merged.count("addr_" + short16(tip_hex('a'))), 1u)
        << "the previous complete PPLNS state stays: " << merged.dump();

    r.run_retry();                            // still busy: the pass waits again
    EXPECT_EQ(r.deltas().size(), 1u);
    EXPECT_FALSE(r.snapshot_cached(tip_hex('b')));

    r.busy = false;                           // the cycle is over
    r.run_retry();
    ASSERT_TRUE(r.snapshot_cached(tip_hex('b')))
        << "the tip's PPLNS snapshot was never taken after a busy pass";
    EXPECT_EQ(r.deltas(), (std::vector<std::string>{short16(tip_hex('a')), short16(tip_hex('b'))}));
    EXPECT_EQ(r.mi->rest_sharechain_delta(short16(tip_hex('b'))).value("since", std::string{}),
              short16(tip_hex('b')))
        << "the delta cache holds a busy feed's answer";
    const auto w = r.window();
    EXPECT_EQ(w["best_hash"], short16(tip_hex('b')));
    EXPECT_TRUE(w["pplns"].get<bool>());

    const auto passes = r.snapshots();
    r.run_retry();
    EXPECT_EQ(r.snapshots(), passes) << "a completed pass ran again";
}

// (v) The sharechain turns busy inside the pass (the cycle takes the lock
// between two feeds): the answers of that pass may be busy ones, so it runs
// again and replaces them.
TEST(TipCachesAfterRefresh, ASharechainBusyInsideThePassRunsItAgain)
{
    Rig r;
    r.tip = tip_hex('a');
    r.ws->trigger_work_refresh_debounced();
    r.busy_from_snapshot = true;
    r.run_queued();
    r.busy_from_snapshot = false;
    ASSERT_TRUE(r.busy);

    r.busy = false;
    r.run_retry();
    EXPECT_TRUE(r.snapshot_cached(tip_hex('a')))
        << "a pass that met a busy feed was not run again";
    EXPECT_EQ(r.mi->rest_sharechain_delta(short16(tip_hex('a'))).value("since", std::string{}),
              short16(tip_hex('a')))
        << "the delta cache holds a busy feed's answer";
}

// A later event while a busy pass waits: the waiting pass runs nothing, the
// later event's does the work once.
TEST(TipCachesAfterRefresh, AWaitingRetryOfAnEarlierEventRunsNothing)
{
    Rig r;
    r.tip = tip_hex('a');
    r.ws->trigger_work_refresh_debounced();
    r.busy = true;
    r.run_queued();                           // a's pass waits to retry
    r.busy = false;

    past_debounce_window();                   // a's retry is due
    r.tip = tip_hex('b');
    r.ws->trigger_work_refresh_debounced();
    r.run_queued();
    r.run_retry();
    EXPECT_EQ(r.deltas(), std::vector<std::string>{short16(tip_hex('b'))});
    EXPECT_EQ(r.snapshots(), 1u);
    EXPECT_TRUE(r.snapshot_cached(tip_hex('b')));
}

// A handler still queued when the server goes away runs nothing. The server
// is not started: the only handler left on the loop is the tip-cache pass.
TEST(TipCachesAfterRefresh, AQueuedHandlerOfAServerThatIsGoneRunsNothing)
{
    Rig r(/*start_server=*/false);
    r.tip = tip_hex('a');
    r.ws->trigger_work_refresh_debounced();
    r.ws.reset();
    EXPECT_GE(r.run_queued(), 1u) << "no tip-cache handler was queued: nothing was tested";
    EXPECT_TRUE(r.deltas().empty());
    EXPECT_EQ(r.snapshots(), 0u);
}

// The same for a busy pass waiting to retry.
TEST(TipCachesAfterRefresh, AWaitingRetryOfAServerThatIsGoneRunsNothing)
{
    Rig r(/*start_server=*/false);
    r.tip = tip_hex('a');
    r.ws->trigger_work_refresh_debounced();
    r.busy = true;
    EXPECT_GE(r.run_queued(), 1u);            // the pass waits to retry
    r.busy = false;
    r.ws.reset();
    r.run_retry();
    EXPECT_TRUE(r.deltas().empty());
    EXPECT_EQ(r.snapshots(), 0u);
}
