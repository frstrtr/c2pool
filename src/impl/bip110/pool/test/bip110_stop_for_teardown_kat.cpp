// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// bip110::pool::NodeImpl::stop_for_teardown(deadline): the stop's first step,
// taken while everything the node calls into still exists; and main_bip110's
// stop order around it.
//
// On a REAL bip110::pool::Node (its LevelDB store open in a fresh directory;
// this thread stands in for the io thread):
//   [S1] the order, read on the log as one sequence: a think cycle runs
//        under the tracker lock when the stop begins; it ends, and a verify
//        task running then ends; then "[Pool] compute pools joined" (once);
//        then the store's flush (shutdown()); then the node is freed. A task
//        queued behind the cycle never runs.
//   [S2] then every callback into main is empty: the tracker's merged-block
//        and share-difficulty hooks, the best-share refresh, the
//        bestblock hook, the local rate / rate stats / miner scripts / PPLNS
//        readers and the block-depth function.
//   [S3] the flush timer's and the think watchdog's waits are cancelled (both
//        complete, aborted, on the next run of the io_context) and the
//        watchdog's deadline is cleared.
//   [S4] a second call returns the first call's result at once.
// On a bare NodeImpl (no store):
//   [S5] a cycle that outlives the deadline: false, no joined line, nothing
//        cleared; a second call is false at once. The node is never freed:
//        its joiner is left running, as in the process that exits on false.
//   [S7] (in S1's run) the verify pool's four threads all busy and a task
//        queued behind them: that task never runs (the pool is stopped
//        before it is joined).
//   [S6] the node can be freed right after the stop: a cycle that writes a
//        node member until the stop has begun, and once more after a pause,
//        has ended (under the sanitizers a cycle still running there is a
//        use-after-free).
// main_bip110.cpp (its source, // and /* */ comments and whitespace removed):
//   [M1] the signal handler captures ioc only and does two things: a log line
//        and ioc.stop().
//   [M2] after the one ioc.run(), in this order and each once: the watch
//        starts; stop_for_teardown(COMPUTE_DEADLINE), and on false the round
//        stores' close, then _Exit(1); the found-block hook comes off; the
//        won-block drain over the hook's posts, settled over coin_node's
//        link, coin_pool and coin_broadcaster, with the wait lines of all
//        three on false; stores_closing(); the sharechain flush; the round
//        stores' close (records, then accumulator). The close is called on
//        those two paths only.
//   [M3] the bounds: COMPUTE_DEADLINE 10 s + WON_BLOCK_DRAIN_LIMIT 5 s +
//        STOP_STEPS_MARGIN 2 s = STOPPING_LIMIT, static_assert below 30 s
//        (the shortest service manager stop timeout known); the
//        StoresClosedMark is declared right before ioc.
//
// Rides bip110_peer_info_snapshot_kat (node.cpp + protocol_actual.cpp; in the
// CI sanitizer job's target list); its main() calls
// run_bip110_stop_for_teardown_checks().
// ---------------------------------------------------------------------------

#include "../node.hpp"

#include <core/filesystem.hpp>
#include <core/log.hpp>
#include <core/uint256.hpp>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>
#include <boost/log/expressions.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/make_shared.hpp>
#include <boost/shared_ptr.hpp>

#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#ifndef BIP110_MAIN_SRC
#error "BIP110_MAIN_SRC must be defined to the path of src/c2pool/main_bip110.cpp"
#endif

namespace {

namespace bp = bip110::pool;
using namespace std::chrono_literals;

int g_sfail = 0;
void sexpect(const char* name, bool ok)
{
    std::printf("  [%s] %s\n", ok ? "ok" : "FAIL", name);
    if (!ok) ++g_sfail;
}

// Every log line from construction on, in order (logging on meanwhile).
class LogCapture
{
public:
    LogCapture() : m_was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(true);
        auto backend = boost::make_shared<boost::log::sinks::text_ostream_backend>();
        backend->add_stream(m_os);
        backend->auto_flush(true);
        m_sink = boost::make_shared<Sink>(backend);
        m_sink->set_formatter(boost::log::expressions::stream << boost::log::expressions::smessage);
        boost::log::core::get()->add_sink(m_sink);
    }
    ~LogCapture()
    {
        boost::log::core::get()->remove_sink(m_sink);
        boost::log::core::get()->set_logging_enabled(m_was);
    }
    std::string text()
    {
        auto backend = m_sink->locked_backend();
        return m_os->str();
    }

private:
    using Sink = boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>;
    bool m_was;
    boost::shared_ptr<std::ostringstream> m_os = boost::make_shared<std::ostringstream>();
    boost::shared_ptr<Sink> m_sink;
};

// Wait (bounded) until `pred` holds.
template <typename Pred>
bool wait_until(Pred pred, std::chrono::milliseconds cap = 30s)
{
    const auto until = std::chrono::steady_clock::now() + cap;
    while (!pred()) {
        if (std::chrono::steady_clock::now() > until)
            return false;
        std::this_thread::sleep_for(1ms);
    }
    return true;
}

// A REAL node. Node has a VIRTUAL NodeImpl base: the most-derived class
// constructs it. Its destructor posts nothing: the pools are stopped.
struct TeardownNode : public bp::Node
{
    TeardownNode(boost::asio::io_context* ctx, bp::Config* cfg)
        : bp::NodeImpl(ctx, cfg), bp::Node(ctx, cfg) {}

    using bp::NodeImpl::m_think_pool;
    using bp::NodeImpl::m_verify_pool;
    using bp::NodeImpl::m_tracker;
    using bp::NodeImpl::m_on_bestblock;
    using bp::NodeImpl::m_on_best_share_changed;
    using bp::NodeImpl::m_local_hashrate_fn;
    using bp::NodeImpl::m_local_rate_stats_fn;
    using bp::NodeImpl::m_current_pplns_fn;
    using bp::NodeImpl::m_local_miner_scripts_fn;
    using bp::NodeImpl::m_block_rel_height_fn;
    using bp::NodeImpl::m_think_deadline_ns;
    using bp::NodeImpl::arm_think_watchdog;
};

// A bare NodeImpl: no store, no io_context.
struct BareNode : public bp::NodeImpl
{
    BareNode() : bp::NodeImpl() { m_chain = &m_tracker.chain; }
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using bp::NodeImpl::m_think_pool;
    using bp::NodeImpl::m_tracker;
    using bp::NodeImpl::m_on_bestblock;
    using bp::NodeImpl::m_on_best_share_changed;
    using bp::NodeImpl::m_local_hashrate_fn;
    using bp::NodeImpl::m_local_rate_stats_fn;
    using bp::NodeImpl::m_current_pplns_fn;
    using bp::NodeImpl::m_local_miner_scripts_fn;
    using bp::NodeImpl::m_block_rel_height_fn;
};

constexpr int kCallbacks = 9;   // the found-block hook is the relay's (unbind)

template <typename N>
void set_every_callback(N& n)
{
    n.m_tracker.m_on_merged_block_check = [](const uint256&, const uint256&) {};
    n.m_tracker.m_on_share_difficulty = [](double, const std::string&) {};
    n.set_on_best_share_changed([] {});
    n.set_on_bestblock([](const uint256&) {});
    n.set_local_hashrate_fn([] { return 0.0; });
    n.set_local_rate_stats_fn([] { return bp::NodeImpl::LocalRateStats{}; });
    n.set_current_pplns_fn([] { return std::vector<std::pair<std::string, uint64_t>>{}; });
    n.set_local_miner_scripts_fn([] { return std::vector<std::string>{}; });
    n.set_block_rel_height_fn([](uint256) { return int32_t(0); });
}

template <typename N>
int callbacks_set(const N& n)
{
    return int(bool(n.m_tracker.m_on_merged_block_check))
         + int(bool(n.m_tracker.m_on_share_difficulty)) + int(bool(n.m_on_best_share_changed))
         + int(bool(n.m_on_bestblock)) + int(bool(n.m_local_hashrate_fn))
         + int(bool(n.m_local_rate_stats_fn)) + int(bool(n.m_current_pplns_fn))
         + int(bool(n.m_local_miner_scripts_fn)) + int(bool(n.m_block_rel_height_fn));
}

// The node's LevelDB and addr store live in a fresh directory.
class PrivateDataDir
{
public:
    PrivateDataDir()
    {
        m_prev = core::filesystem::data_dir_override();
        static int seq = 0;
        m_dir = std::filesystem::temp_directory_path()
              / ("c2pool-bip110-stop-kat-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
        std::error_code ec;
        std::filesystem::remove_all(m_dir, ec);
        std::filesystem::create_directories(m_dir, ec);
        core::filesystem::set_data_dir(m_dir);
    }
    ~PrivateDataDir()
    {
        core::filesystem::set_data_dir(m_prev);
        std::error_code ec;
        std::filesystem::remove_all(m_dir, ec);
    }

private:
    std::filesystem::path m_prev;
    std::filesystem::path m_dir;
};

// ── the node ────────────────────────────────────────────────────────────────

void check_order_on_a_real_node()
{
    PrivateDataDir dir;                 // outlives the node (declared first)
    boost::asio::io_context ioc;        // outlives the node
    bp::Config cfg;
    cfg.pool()->m_bootstrap_addrs.clear();
    LogCapture log;
    auto node = std::make_unique<TeardownNode>(&ioc, &cfg);
    TeardownNode* raw = node.get();
    set_every_callback(*node);
    sexpect("[S2] before the stop: every callback is set", callbacks_set(*node) == kCallbacks);

    // A think cycle under the exclusive tracker lock, and a verify task: both
    // run on until the stop has begun, and a while after.
    std::atomic<bool> stopping{false};
    std::atomic<bool> think_ended{false}, verify_ended{false}, queued_ran{false};
    std::promise<void> think_started, verify_started;
    auto think_go = think_started.get_future();
    auto verify_go = verify_started.get_future();
    boost::asio::post(raw->m_think_pool, [raw, &think_started, &stopping, &think_ended] {
        std::unique_lock<std::shared_mutex> lk(raw->tracker_mutex());
        LOG_INFO << "[test] think cycle running";
        think_started.set_value();
        (void)wait_until([&stopping] { return stopping.load(); });
        std::this_thread::sleep_for(150ms);   // the stop waits on the join by then
        think_ended = true;
        LOG_INFO << "[test] think cycle ended";
    });
    boost::asio::post(raw->m_verify_pool, [&verify_started, &stopping, &verify_ended] {
        verify_started.set_value();
        (void)wait_until([&stopping] { return stopping.load(); });
        std::this_thread::sleep_for(250ms);
        verify_ended = true;
        LOG_INFO << "[test] verify task ended";
    });
    boost::asio::post(raw->m_think_pool, [&queued_ran] { queued_ran = true; });
    // [S7] the verify pool's other three threads (4 in all, node.hpp) busy
    // too, and a task queued behind the four.
    std::atomic<int> verify_busy{0};
    std::atomic<bool> verify_queued_ran{false};
    for (int i = 0; i < 3; ++i)
        boost::asio::post(raw->m_verify_pool, [&verify_busy, &stopping] {
            ++verify_busy;
            (void)wait_until([&stopping] { return stopping.load(); });
            std::this_thread::sleep_for(100ms);   // the pool is stopped by then
        });
    boost::asio::post(raw->m_verify_pool, [&verify_queued_ran] { verify_queued_ran = true; });
    const bool both_running = think_go.wait_for(5s) == std::future_status::ready
                           && verify_go.wait_for(5s) == std::future_status::ready;
    sexpect("[S1] a think cycle and a verify task are running", both_running);
    sexpect("[S7] the verify pool's four threads are busy",
            wait_until([&verify_busy] { return verify_busy.load() == 3; }, 5s) && !verify_queued_ran.load());

    // The flush timer and the think watchdog wait on ioc; nothing is ready.
    ioc.restart();
    ioc.poll();
    raw->arm_flush_timer();
    raw->arm_think_watchdog();
    ioc.restart();
    const std::size_t ready_before = ioc.poll();
    sexpect("[S3] before the stop: the flush and watchdog waits are pending, none ready",
            ready_before == 0 && raw->m_think_deadline_ns.load() != 0);

    LOG_INFO << "[test] stop begins";
    stopping = true;
    const auto t0 = std::chrono::steady_clock::now();
    const bool ok = node->stop_for_teardown(10s);
    const auto took = std::chrono::steady_clock::now() - t0;

    sexpect("[S1] stop_for_teardown: true", ok);
    sexpect("[S1] it returned after the cycle and the task ended (not before)",
            think_ended.load() && verify_ended.load() && took >= 200ms);
    sexpect("[S1] the task queued behind the cycle never ran", !queued_ran.load());
    sexpect("[S7] the verify task queued behind the four never ran", !verify_queued_ran.load());
    sexpect("[S2] after it: every callback into main is empty", callbacks_set(*node) == 0);

    ioc.restart();
    const std::size_t aborted = ioc.poll();
    sexpect("[S3] the flush and watchdog waits complete as cancelled; the deadline is cleared",
            aborted >= 2 && raw->m_think_deadline_ns.load() == 0);

    const auto t1 = std::chrono::steady_clock::now();
    const bool again = node->stop_for_teardown(10s);
    sexpect("[S4] a second call: the first result, at once",
            again && std::chrono::steady_clock::now() - t1 < 1s);

    node->shutdown();   // main_bip110's next step: the store's flush
    node.reset();
    LOG_INFO << "[test] node freed";

    const std::string text = log.text();
    const char* sequence[] = {"[test] think cycle running", "[test] stop begins",
                              "[test] think cycle ended",   "[Pool] compute pools joined",
                              "[Pool] NodeImpl shutdown: flushing", "[test] node freed"};
    std::size_t at = 0;
    bool in_order = true;
    for (const char* line : sequence) {
        const auto pos = text.find(line, at);
        if (pos == std::string::npos) {
            std::printf("  [info] not found in order: %s\n", line);
            in_order = false;
            break;
        }
        at = pos + std::strlen(line);
    }
    sexpect("[S1] the log: cycle running, stop begins, cycle ended, pools joined, "
            "store flush, node freed (in this order)", in_order);
    const auto verify_end = text.find("[test] verify task ended");
    const auto joined = text.find("[Pool] compute pools joined");
    sexpect("[S1] the verify task ended before the joined line",
            verify_end != std::string::npos && joined != std::string::npos && verify_end < joined);
    sexpect("[S1][S4] the joined line appears once",
            joined != std::string::npos
                && text.find("[Pool] compute pools joined", joined + 1) == std::string::npos);
    if (!in_order)
        std::printf("%s\n", text.c_str());
}

void check_deadline_passed()
{
    // The joiner is left running and uses the node: never freed (reachable
    // from this static pointer), as in the process that exits on this answer.
    static BareNode* node = new BareNode();
    set_every_callback(*node);

    // The cycle uses only statics: it may outlive this case if a check fails.
    static std::atomic<bool> release{false};
    static std::atomic<bool> ended{false};
    static std::promise<void> started;
    auto go = started.get_future();
    boost::asio::post(node->m_think_pool, [] {
        started.set_value();
        (void)wait_until([] { return release.load(); });
        ended = true;
    });
    sexpect("[S5] a cycle is running", go.wait_for(5s) == std::future_status::ready);

    LogCapture log;
    const bool ok = node->stop_for_teardown(100ms);
    sexpect("[S5] a cycle past the deadline: false", !ok && !ended.load());
    sexpect("[S5] nothing is cleared under a running cycle", callbacks_set(*node) == kCallbacks);
    const auto t0 = std::chrono::steady_clock::now();
    sexpect("[S5] a second call: false, at once",
            !node->stop_for_teardown(10s) && std::chrono::steady_clock::now() - t0 < 1s);
    sexpect("[S5] no joined line without a join",
            log.text().find("[Pool] compute pools joined") == std::string::npos);

    release = true;
    sexpect("[S5] the cycle ends once let go", wait_until([] { return ended.load(); }, 5s));
}

void check_free_right_after()
{
    auto node = std::make_unique<BareNode>();
    BareNode* raw = node.get();
    std::promise<void> started;
    auto go = started.get_future();
    std::atomic<bool> stopping{false};
    std::atomic<bool> ended{false};
    // The shape of a verify that ends late: it writes a node member until the
    // stop has begun, and once more after a pause.
    boost::asio::post(raw->m_think_pool, [raw, &started, &stopping, &ended] {
        started.set_value();
        while (!stopping.load())
            raw->m_on_bestblock = [](const uint256&) {};
        std::this_thread::sleep_for(100ms);
        raw->m_on_bestblock = [](const uint256&) {};
        ended = true;
    });
    sexpect("[S6] a cycle is running", go.wait_for(5s) == std::future_status::ready);
    stopping = true;
    const bool ok = node->stop_for_teardown(10s);
    sexpect("[S6] the stop returns once the cycle that writes the node has ended", ok && ended.load());
    node.reset();   // nothing of the cycle may run after this
}

// ── main_bip110.cpp ─────────────────────────────────────────────────────────

// The source without // and /* */ comments and without whitespace.
std::string flat_main()
{
    std::ifstream in(BIP110_MAIN_SRC);
    std::stringstream ss;
    ss << in.rdbuf();
    const std::string s = ss.str();
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '/' && i + 1 < s.size() && s[i + 1] == '/') {
            while (i < s.size() && s[i] != '\n') ++i;
            continue;
        }
        if (s[i] == '/' && i + 1 < s.size() && s[i + 1] == '*') {
            const auto end = s.find("*/", i + 2);
            i = end == std::string::npos ? s.size() : end + 1;
            continue;
        }
        if (!std::isspace(static_cast<unsigned char>(s[i])))
            out.push_back(s[i]);
    }
    return out;
}

std::size_t count_in(const std::string& hay, const std::string& needle)
{
    std::size_t n = 0;
    for (auto at = hay.find(needle); at != std::string::npos; at = hay.find(needle, at + needle.size()))
        ++n;
    return n;
}

void check_main_order()
{
    const std::string flat = flat_main();
    sexpect("[M] main_bip110.cpp read", !flat.empty());

    // [M1] the handler.
    const std::string open = "signals.async_wait(";
    const auto h = flat.find(open);
    const auto h_end = h == std::string::npos ? h : flat.find("});", h);
    const std::string handler = h_end == std::string::npos ? std::string()
                              : flat.substr(h + open.size(), h_end - h - open.size());
    sexpect("[M1] one signal handler", count_in(flat, open) == 1 && !handler.empty());
    sexpect("[M1] it captures ioc only", handler.rfind("[&ioc](", 0) == 0);
    const std::string stop_call = "ioc.stop();";
    sexpect("[M1] it logs and calls ioc.stop(), nothing else",
            count_in(handler, ";") == 2 && handler.find("{LOG_INFO<<") != std::string::npos
                && handler.size() >= stop_call.size()
                && handler.compare(handler.size() - stop_call.size(), stop_call.size(), stop_call) == 0);

    // [M2] the order after the run loop.
    sexpect("[M2] one ioc.run()", count_in(flat, "ioc.run();") == 1);
    const char* steps[] = {
        "ioc.run();",
        "g_shutdown_watch.start({STOPPING_LIMIT,TEARDOWN_LIMIT});",
        "if(sharechain_node&&!sharechain_node->stop_for_teardown(COMPUTE_DEADLINE)){",
        "bip110::stratum::close_round_stores(round_queue.get(),round_split.get());std::_Exit(1);}",
        "if(sharechain_node)bip110::stratum::unbind_found_block_relay(*sharechain_node);",
        "constautowon_blocks_settled=[&](){auto*primary=coin_node.p2p();"
        "return(!primary||!primary->won_block_waiting())"
        "&&(!coin_pool||coin_pool->won_blocks_settled())"
        "&&(!coin_broadcaster||coin_broadcaster->won_blocks_settled());};",
        "if(!core::coin::drain_won_block_posts(ioc,won_blocks->posts,won_blocks_settled,WON_BLOCK_DRAIN_LIMIT)){",
        "won_blocks->posts.pending()",
        "primary->won_block_wait_text()",
        "coin_pool->won_block_wait_texts()",
        "coin_broadcaster->won_block_wait_texts()",
        "g_shutdown_watch.stores_closing();",
        "sharechain_node->shutdown();",
        "bip110::stratum::close_round_stores(round_queue.get(),round_split.get());",
        "return0;",
    };
    std::size_t at = 0;
    bool in_order = true;
    for (const char* step : steps) {
        const auto pos = flat.find(step, at);
        if (pos == std::string::npos) {
            std::printf("  [info] not found in order: %s\n", step);
            in_order = false;
            break;
        }
        at = pos + std::strlen(step);
    }
    sexpect("[M2] run, watch start, stop_for_teardown (_Exit(1) on false), the hook off, drain "
            "over the hook's posts, the primary link, the pool and the fan-out (their lines on "
            "false), stores_closing, shutdown, the round stores' close",
            in_order);
    bool once = true;
    for (const char* step : {"g_shutdown_watch.start(", "stop_for_teardown(", "drain_won_block_posts(",
                             "unbind_found_block_relay(",
                             "g_shutdown_watch.stores_closing();", "sharechain_node->shutdown();",
                             "std::_Exit(1);"})
        if (count_in(flat, step) != 1) {
            std::printf("  [info] not once: %s\n", step);
            once = false;
        }
    sexpect("[M2] each step once in the file (none left in the handler)", once);
    sexpect("[M2] the round stores close on the two paths only, and nothing else drains or flushes them",
            count_in(flat, "close_round_stores(") == 2 && count_in(flat, "round_queue->drain_now()") == 0
                && count_in(flat, "round_split->flush()") == 0);

    // [M3] the bounds and the mark.
    sexpect("[M3] COMPUTE_DEADLINE 10 s, WON_BLOCK_DRAIN_LIMIT 5 s, STOP_STEPS_MARGIN 2 s, "
            "STOPPING_LIMIT their sum",
            flat.find("staticconstexprautoCOMPUTE_DEADLINE=std::chrono::seconds(10);") != std::string::npos
                && flat.find("staticconstexprautoWON_BLOCK_DRAIN_LIMIT=std::chrono::seconds(5);")
                       != std::string::npos
                && flat.find("staticconstexprautoSTOP_STEPS_MARGIN=std::chrono::seconds(2);")
                       != std::string::npos
                && flat.find("staticconstexprstd::chrono::millisecondsSTOPPING_LIMIT="
                             "COMPUTE_DEADLINE+WON_BLOCK_DRAIN_LIMIT+STOP_STEPS_MARGIN;") != std::string::npos);
    sexpect("[M3] static_assert: STOPPING_LIMIT below 30 s",
            flat.find("static_assert(STOPPING_LIMIT<std::chrono::seconds(30));") != std::string::npos);
    sexpect("[M3] the StoresClosedMark is declared right before ioc",
            flat.find("~StoresClosedMark(){g_shutdown_watch.stores_closed();}}stores_closed_mark;"
                      "io::io_contextioc;") != std::string::npos);
}

} // namespace

int run_bip110_stop_for_teardown_checks()
{
    std::printf("bip110 stop_for_teardown: compute joined before the store closes and before "
                "the node is freed; main_bip110's stop order\n");
    check_order_on_a_real_node();
    check_deadline_passed();
    check_free_right_after();
    check_main_order();
    return g_sfail;
}
