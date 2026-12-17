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
//   (vi)  the busy probe reads the tip feed past the HTTP tip cache: while
//         the sharechain is busy /sharechain/tip keeps the last tip with a
//         hash. RED without the rule: every probe stores the hashless tip;
//   (vii) a refresh made on a busy sharechain reads a hashless tip. The
//         completed pass pushes the SSE event of the live tip and stores it
//         for /sharechain/tip. RED without the rule: {"hash":""} is pushed;
//   (viii) a think() cycle between the opening probe and the PPLNS
//         snapshot's tip read: that read stores a hashless tip for
//         /sharechain/tip and the closing probe finds the lock free. The
//         completed pass stores the live tip there. RED without the store:
//         the hashless tip stays;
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
    // A think() cycle that covers only the n-th read of the tip feed (1-based,
    // as counted in tip_reads): it starts after the read before and ends
    // before the read after.
    int busy_tip_read = 0;
    int tip_reads = 0;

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
            ++tip_reads;
            if (tip.empty())
                return std::nullopt;
            if (busy || tip_reads == busy_tip_read)
                return core::SharechainTip{"", 1, 1};
            return core::SharechainTip{short16(tip), 1, 1};
        });
        // Tip-driven as in production: the periodic cache pump never stores
        // the tip on its own (a stall would let it store a busy answer).
        mi->mark_last_cache_tip_driven();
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
    // HTTP-thread reads get the caches, main-thread reads the feeds: what
    // main_ltc / main_dash set at web-server standup.
    void http_reads_the_caches() { mi->set_io_context(&ioc); }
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

// What an HTTP thread reads on /sharechain/tip: the tip cache, not the feed
// (the mining interface needs its main loop set: Rig::http_reads_the_caches).
nlohmann::json http_tip(Rig& r)
{
    nlohmann::json out;
    std::thread reader([&] { out = r.mi->rest_sharechain_tip(); });
    reader.join();
    return out;
}

// An SSE subscriber: a connected loopback pair, the served end registered
// with the mining interface.
struct SseSubscriber {
    boost::asio::ip::tcp::acceptor acceptor;
    boost::asio::ip::tcp::socket client;

    explicit SseSubscriber(Rig& r)
        : acceptor(r.ioc, boost::asio::ip::tcp::endpoint(
                              boost::asio::ip::make_address("127.0.0.1"), 0))
        , client(r.ioc)
    {
        client.connect(acceptor.local_endpoint());
        auto served = std::make_shared<boost::asio::ip::tcp::socket>(r.ioc);
        acceptor.accept(*served);
        r.mi->sse_register(served);
        client.non_blocking(true);
    }

    // Everything pushed so far; waits up to `wait` for the first byte.
    std::string received(Rig& r, milliseconds wait)
    {
        std::string out;
        const auto deadline = std::chrono::steady_clock::now() + wait;
        for (;;) {
            r.run_queued();
            char buf[1024];
            boost::system::error_code ec;
            const std::size_t n = client.read_some(boost::asio::buffer(buf), ec);
            if (!ec && n > 0) {
                out.append(buf, n);
                continue;
            }
            if (!out.empty() || std::chrono::steady_clock::now() >= deadline)
                return out;
            std::this_thread::sleep_for(milliseconds(5));
        }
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
// between two feeds, and holds it at the probe after the pass): the answers
// of that pass may be busy ones, so it runs again.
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

// (vi) The busy probe stores nothing: /sharechain/tip keeps the last tip with
// a hash for as long as the pass waits.
TEST(TipCachesAfterRefresh, ABusyProbeLeavesTheHttpTipCacheAlone)
{
    Rig r;
    r.http_reads_the_caches();
    r.tip = tip_hex('a');
    r.ws->trigger_work_refresh_debounced();   // the lock is free: the tip cache holds a
    ASSERT_EQ(http_tip(r).value("hash", std::string{"?"}), short16(tip_hex('a')));

    r.busy = true;
    r.run_queued();                           // the probe before the pass
    r.run_retry();                            // and the retry's
    EXPECT_EQ(http_tip(r).value("hash", std::string{"?"}), short16(tip_hex('a')))
        << "a busy probe stored its hashless tip for /sharechain/tip";
    EXPECT_EQ(r.snapshots(), 0u);
}

// (vii) A refresh made on a busy sharechain (a header, aux-work or UTXO
// caller, the trailing debounce timer) reads a hashless tip. Nothing is
// pushed while the pass waits; the completed pass pushes the live tip and
// stores it for /sharechain/tip.
TEST(TipCachesAfterRefresh, ARefreshOnABusySharechainPushesTheLiveTipOnceFree)
{
    Rig r;
    r.http_reads_the_caches();
    SseSubscriber sse(r);
    r.tip = tip_hex('a');
    r.busy = true;
    r.ws->trigger_work_refresh_debounced();
    r.run_queued();
    EXPECT_EQ(sse.received(r, milliseconds(50)), "") << "an SSE event was pushed by a busy pass";

    r.busy = false;
    r.run_retry();
    const std::string event = sse.received(r, milliseconds(1000));
    EXPECT_NE(event.find("\"hash\":\"" + short16(tip_hex('a')) + "\""), std::string::npos)
        << "the SSE event of a refresh made on a busy sharechain: " << event;
    EXPECT_EQ(event.find("\"hash\":\"\""), std::string::npos) << event;
    EXPECT_EQ(http_tip(r).value("hash", std::string{"?"}), short16(tip_hex('a')))
        << "/sharechain/tip kept the hashless tip of the refresh after a completed pass";
}

// (viii) A think() cycle that starts after the opening probe and ends before
// the closing one: the PPLNS snapshot's tip read stores a hashless tip for
// /sharechain/tip and the snapshot is skipped; the closing probe finds the
// lock free. The completed pass stores the live tip there.
TEST(TipCachesAfterRefresh, ACycleInsideACompletedPassLeavesTheLiveTipForHttp)
{
    Rig r;
    r.http_reads_the_caches();
    SseSubscriber sse(r);
    r.tip = tip_hex('a');
    r.ws->trigger_work_refresh_debounced();
    r.busy_tip_read = r.tip_reads + 2;        // the opening probe, then the snapshot's read
    r.run_queued();
    const std::string event = sse.received(r, milliseconds(1000));
    ASSERT_NE(event.find("\"hash\":\"" + short16(tip_hex('a')) + "\""), std::string::npos)
        << "the pass did not complete: the busy read was not inside it: " << event;
    ASSERT_EQ(r.snapshots(), 0u) << "the busy read was not the PPLNS snapshot's";
    EXPECT_EQ(http_tip(r).value("hash", std::string{"?"}), short16(tip_hex('a')))
        << "/sharechain/tip kept the hashless tip read inside a completed pass";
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
