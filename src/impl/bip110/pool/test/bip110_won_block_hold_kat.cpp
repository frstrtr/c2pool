// ---------------------------------------------------------------------------
// The found-block hook's relay and the stop's drain
// (stratum/found_block_relay.hpp post_won_block, core/coin/won_block_drain.hpp).
//
// Proves:
//   [P1] a block posted from another thread after the run loop has ended (a
//        think that solved it just before the join) is relayed before the
//        drain returns, and no hold is left; no line says it was dropped.
//   [P2] a relay task dropped unrun (the io context destroyed first) names
//        its block in an error line, and its hold is gone.
//   [P3] a record-only post (no complete block, as for a block of another
//        node whose header commits transactions) is held too: it is
//        recorded before the drain returns, relays nothing, no hold left.
//   [P4] a block the miner's own path relayed already: the task runs,
//        relays nothing more, and leaves no hold.
//   [P5] a relay that reached no coin peer names its block in an error
//        line once the drain has run it.
//
// Rides bip110_peer_info_snapshot_kat (in the CI sanitizer job's target
// list); its main() calls run_bip110_won_block_hold_checks().
// ---------------------------------------------------------------------------

#include "../../stratum/found_block_relay.hpp"

#include <core/coin/won_block_drain.hpp>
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
#include <chrono>
#include <cstdio>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

namespace bs = bip110::stratum;
using namespace std::chrono_literals;

int g_hfail = 0;
void hexpect(const char* name, bool ok)
{
    std::printf("  [%s] %s\n", ok ? "ok" : "FAIL", name);
    if (!ok) ++g_hfail;
}

// Every log line from construction on (logging on meanwhile).
class HoldLogCapture
{
public:
    HoldLogCapture() : m_was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(true);
        auto backend = boost::make_shared<boost::log::sinks::text_ostream_backend>();
        backend->add_stream(m_os);
        backend->auto_flush(true);
        m_sink = boost::make_shared<Sink>(backend);
        m_sink->set_formatter(boost::log::expressions::stream << boost::log::expressions::smessage);
        boost::log::core::get()->add_sink(m_sink);
    }
    ~HoldLogCapture()
    {
        boost::log::core::get()->remove_sink(m_sink);
        boost::log::core::get()->set_logging_enabled(m_was);
    }
    std::string text()
    {
        std::lock_guard<std::mutex> lock(m_mu);
        return m_os->str();
    }

private:
    using Sink = boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>;
    bool m_was;
    boost::shared_ptr<std::ostringstream> m_os = boost::make_shared<std::ostringstream>();
    boost::shared_ptr<Sink> m_sink;
    std::mutex m_mu;
};

bs::WonBlock make_won(const char* hex, bool complete)
{
    bs::WonBlock won;
    won.hash = uint256S(hex);
    won.height = 7;
    won.bytes = {0x01, 0x02, 0x03};
    won.complete = complete;
    return won;
}

const char* const H1_HASH = "00000000000000000000000000000000000000000000000000000000000a11a1";
const char* const H2_HASH = "00000000000000000000000000000000000000000000000000000000000b22b2";
const char* const H3_HASH = "00000000000000000000000000000000000000000000000000000000000c33c3";
const char* const H4_HASH = "00000000000000000000000000000000000000000000000000000000000d44d4";
const char* const H5_HASH = "00000000000000000000000000000000000000000000000000000000000e55e5";

void check_posted_before_join_is_sent()
{
    HoldLogCapture log;
    boost::asio::io_context ioc;
    ioc.stop();   // the run loop has ended
    auto sinks = std::make_shared<bs::WonBlockSinks>();
    std::atomic<int> relays{0};
    sinks->relay = [&relays](const std::vector<unsigned char>&) {
        ++relays;
        return true;
    };
    std::thread think([&] { bs::post_won_block(ioc, sinks, make_won(H1_HASH, true)); });
    think.join();   // the compute thread is joined
    hexpect("[P1] the post holds the drain: one hold, nothing relayed yet",
            sinks->posts.pending() == 1 && relays.load() == 0);
    const bool drained = core::coin::drain_won_block_posts(ioc, sinks->posts, {}, 2000ms);
    hexpect("[P1] the drain runs it: relayed once before the drain returns, no hold left",
            drained && relays.load() == 1 && sinks->posts.pending() == 0);
    hexpect("[P1] no line says it was dropped",
            log.text().find("dropped without running") == std::string::npos);
}

void check_dropped_names_the_block()
{
    HoldLogCapture log;
    auto sinks = std::make_shared<bs::WonBlockSinks>();
    std::atomic<int> relays{0};
    sinks->relay = [&relays](const std::vector<unsigned char>&) {
        ++relays;
        return true;
    };
    int held = 0;
    {
        boost::asio::io_context ioc;
        ioc.stop();
        bs::post_won_block(ioc, sinks, make_won(H2_HASH, true));
        held = sinks->posts.pending();
    }   // ~io_context destroys the task unrun
    const std::string text = log.text();
    hexpect("[P2] a task dropped unrun: held while queued, gone after",
            held == 1 && sinks->posts.pending() == 0 && relays.load() == 0);
    hexpect("[P2] its error line names the block",
            text.find("won-block relay of block " + uint256S(H2_HASH).GetHex() + " dropped without running")
                != std::string::npos);
}

void check_record_only_is_held()
{
    HoldLogCapture log;
    boost::asio::io_context ioc;
    ioc.stop();
    auto sinks = std::make_shared<bs::WonBlockSinks>();
    std::atomic<int> relays{0};
    std::atomic<int> records{0};
    sinks->relay = [&relays](const std::vector<unsigned char>&) {
        ++relays;
        return true;
    };
    sinks->record = [&records](const std::vector<unsigned char>&, uint32_t, bool) { ++records; };
    std::thread think([&] { bs::post_won_block(ioc, sinks, make_won(H3_HASH, false)); });
    think.join();
    hexpect("[P3] a record-only post holds the drain: one hold, nothing recorded yet",
            sinks->posts.pending() == 1 && records.load() == 0);
    const bool drained = core::coin::drain_won_block_posts(ioc, sinks->posts, {}, 2000ms);
    hexpect("[P3] recorded before the drain returns, nothing relayed, no hold left",
            drained && records.load() == 1 && relays.load() == 0 && sinks->posts.pending() == 0);
    hexpect("[P3] no line judges it (no dropped line, no no-peer line)",
            log.text().find("dropped without running") == std::string::npos
                && log.text().find("no coin peer took the block") == std::string::npos);
}

void check_relayed_already_leaves_no_hold()
{
    HoldLogCapture log;
    boost::asio::io_context ioc;
    ioc.stop();
    auto sinks = std::make_shared<bs::WonBlockSinks>();
    std::atomic<int> relays{0};
    sinks->relay = [&relays](const std::vector<unsigned char>&) {
        ++relays;
        return true;
    };
    sinks->marks.mark_relayed(uint256S(H4_HASH), 7);   // the miner's own path sent it (make_won's height)
    bs::post_won_block(ioc, sinks, make_won(H4_HASH, true));
    const bool drained = core::coin::drain_won_block_posts(ioc, sinks->posts, {}, 2000ms);
    hexpect("[P4] relayed already: the task runs, sends nothing more, no hold left",
            drained && relays.load() == 0 && sinks->posts.pending() == 0);
    hexpect("[P4] and no line says it was dropped",
            log.text().find("dropped without running") == std::string::npos);
}

void check_no_peer_names_the_block()
{
    HoldLogCapture log;
    boost::asio::io_context ioc;
    ioc.stop();
    auto sinks = std::make_shared<bs::WonBlockSinks>();
    std::atomic<int> relays{0};
    sinks->relay = [&relays](const std::vector<unsigned char>&) {
        ++relays;
        return false;   // no coin peer took it
    };
    bs::post_won_block(ioc, sinks, make_won(H5_HASH, true));
    const bool drained = core::coin::drain_won_block_posts(ioc, sinks->posts, {}, 2000ms);
    hexpect("[P5] the relay ran once, no hold left", drained && relays.load() == 1 && sinks->posts.pending() == 0);
    hexpect("[P5] its error line names the block",
            log.text().find("won-block relay of block " + uint256S(H5_HASH).GetHex()
                            + " ran, but no coin peer took the block")
                != std::string::npos);
}

} // namespace

int run_bip110_won_block_hold_checks()
{
    std::printf("bip110 won-block hold: a relay the found-block hook posts is sent before "
                "the stop's drain ends, or named when dropped\n");
    check_posted_before_join_is_sent();
    check_dropped_names_the_block();
    check_record_only_is_held();
    check_relayed_already_leaves_no_hold();
    check_no_peer_names_the_block();
    return g_hfail;
}
