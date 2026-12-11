// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The BCH think/clean cycles tell the miners about every best-share change,
// once. Port of src/impl/ltc/test/think_best_change_notify_test.cpp (LTC
// #2266) to the bch test tree.
//
// Driven on a REAL bch::NodeImpl (through bch::Legacy) with its real compute
// thread (m_think_pool) and a test-owned io_context standing in for the io
// thread: run_think() and clean_tracker() post their compute phase to the
// compute thread, which posts the IO-phase epilogue to the io_context; the
// test runs that io_context until the pipeline is idle. The sharechain is a
// hand-built verified trunk, so the REAL ShareTracker::think() elects its tip.
//
//   [1] clean_tracker() runs think() twice. Step 1 set the best share silently
//       and Step 4 compared its own result against Step 1's, so a best share
//       Step 1 moved never reached m_on_best_share_changed. Now it fires once,
//       and a clean that moves nothing fires nothing. The first election of a
//       node (null -> tip) made by a clean is a change too.
//   [2] A clean best change is re-advertised to a connected peer (a real
//       loopback socket), as a think's is.
//   [3] A run_think() that finds a cycle in flight was dropped. Three requests
//       made while a cycle holds the slot are served by exactly one think
//       posted from the cycle's epilogue.
//   [4] The window: the compute thread has elected and released the tracker
//       lock, the epilogue has not run. A share minted then (its
//       notify_local_share -> run_think is skipped) is elected by the
//       re-posted think. The same when the cycle that holds the slot is a
//       clean.
//   [5] A best-share handler that throws in the clean IO phase (std::exception
//       or not) still releases the think slot and the clean flag: the next
//       run_think() runs. One that throws in the run_think IO phase still
//       serves a skipped request.
//   [6] The think path itself: one notification per change, none without one,
//       and the re-advert (controls: they hold before and after).
//
// The window needs no hook in the node: the test thread is the io thread, so
// the slot stays held until the test runs the io_context. The compute phase is
// over once the test reads the elected best under the shared tracker lock.
// LTC's HTTP-thread cases are not ported: BCH has no posted think kick,
// notify_local_share calls run_think() inline on its caller.
//
// HARNESS: plain int main()/CHECK; runs from the already-allowlisted
// bch_embedded_block_broadcast_test executable
// (run_think_best_change_notify_checks()).
// ---------------------------------------------------------------------------

#include <impl/bch/node.hpp>
#include <impl/bch/share.hpp>

#include <core/filesystem.hpp>
#include <core/netaddress.hpp>
#include <core/socket.hpp>
#include <core/uint256.hpp>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <exception>
#include <filesystem>
#include <initializer_list>
#include <iostream>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <source_location>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#include "think_pipeline_settle.hpp"

namespace {

using bch_test::settle;
using boost::asio::ip::tcp;

int g_failures = 0;
int g_case_failures = 0;

#define CHECK(cond, what) do { if (!(cond)) { \
    std::cerr << "  FAIL: " #cond " @ line " << __LINE__ << ": " << what << "\n"; \
    ++g_case_failures; } } while (0)
#define REQUIRE(cond, what) do { if (!(cond)) { \
    std::cerr << "  FAIL: " #cond " @ line " << __LINE__ << ": " << what << "\n"; \
    ++g_case_failures; return; } } while (0)

uint256 H(uint64_t n) { return uint256(0x100000 + n); }

std::string hex16(const uint256& h) { return h.GetHex().substr(48); }

constexpr uint32_t kBits = 0x1e0fffff;   // uniform per-share work

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

// A private data dir per case, as the other NodeImpl KATs on this target.
class PrivateDataDir
{
public:
    PrivateDataDir()
    {
        m_prev = core::filesystem::data_dir_override();
        static int seq = 0;
        m_dir = std::filesystem::temp_directory_path()
              / ("c2pool-bch-thinknotify-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
        std::filesystem::remove_all(m_dir);
        std::filesystem::create_directories(m_dir);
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

// The real NodeImpl (through bch::Legacy, default-constructible: no LevelDB,
// no timers). The io_context is the test's, so the cycles' epilogues run when
// the test says.
class ThinkNode : public bch::Legacy
{
public:
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    explicit ThinkNode(boost::asio::io_context& ioc)
    {
        this->m_chain = &this->m_tracker.chain;
        this->m_context = &ioc;
    }

    bool think_running() const { return this->m_think_running.load(); }
    bool clean_running() const { return this->m_clean_running.load(); }
    /// run_think() cycles dispatched so far (the watchdog generation; BCH
    /// clean_tracker does not arm the watchdog, so it counts thinks only).
    uint64_t think_cycles() const { return this->m_think_generation.load(); }

    void set_best(const uint256& h) { this->m_best_share_hash = h; }
    void add_peer(uint64_t nonce, bch::NodeImpl::peer_ptr peer) { this->m_peers[nonce] = std::move(peer); }

    /// A verified share on `prev` (the caller holds the tracker lock, or no
    /// cycle is running).
    void add_verified(const uint256& h, const uint256& prev)
    {
        auto* sh = new bch::MergedMiningShare();
        sh->m_hash = h;
        sh->m_prev_hash = prev;
        sh->m_desired_version = 36;
        sh->m_bits = kBits;
        sh->m_max_bits = kBits;
        sh->m_timestamp = static_cast<uint32_t>(std::time(nullptr));
        // The plain fields BaseShare leaves unset; the re-advert packs them.
        sh->m_nonce = 0;
        sh->m_subsidy = 0;
        sh->m_donation = 0;
        sh->m_absheight = 0;
        sh->m_last_txout_nonce = 0;
        bch::ShareType st;
        st = sh;
        this->m_tracker.add(st);
        this->m_tracker.verified.add(this->m_tracker.chain.get_share(h));
    }

    /// A rooted verified trunk H(1)..H(n); returns its tip.
    uint256 build_trunk(int n)
    {
        uint256 prev;
        for (int i = 1; i <= n; ++i) {
            add_verified(H(static_cast<uint64_t>(i)), prev);
            prev = H(static_cast<uint64_t>(i));
        }
        return prev;
    }

    uint256 best_locked()
    {
        std::shared_lock<std::shared_mutex> lk(this->tracker_mutex());
        return this->m_best_share_hash;
    }
};

// Wait (bounded) until `pred` holds, without running the io_context.
template <typename Pred>
bool wait_for(Pred pred)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (!pred()) {
        if (std::chrono::steady_clock::now() > deadline)
            return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return true;
}

struct Fixture {
    QuietLog quiet;
    PrivateDataDir dir;
    boost::asio::io_context ioc;        // outlives the node (declared first)
    std::unique_ptr<ThinkNode> node = std::make_unique<ThinkNode>(ioc);
    std::atomic<int> notified{0};
    Fixture()
    {
        node->set_on_best_share_changed([this] { notified.fetch_add(1); });
    }
    // Join the compute thread before the node goes (a case may leave early).
    ~Fixture() { node->stop_for_teardown(); }
};

// -- [1] clean_tracker: a best share moved by Step 1 is notified --

// The node's best share is H(11); H(12) has joined the chain on top of it and
// no think has elected it yet. The periodic clean's Step 1 think() elects
// H(12), Step 4 re-elects H(12). The miners must hear about H(12) once.
void CleanStep1MoveNotifiesOnce()
{
    Fixture f;
    const uint256 tip = f.node->build_trunk(12);
    f.node->set_best(H(11));

    f.node->clean_tracker();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");

    CHECK(f.node->best_locked() == tip, "clean's think() elects the new tip, best " << hex16(f.node->best_locked()));
    CHECK(f.notified.load() == 1,
          "a best share moved by clean_tracker Step 1 fires the slot exactly once, fired "
          << f.notified.load() << " (0: Step 4 compared against Step 1's own result)");

    // A clean that moves nothing notifies nothing.
    f.node->clean_tracker();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(f.node->best_locked() == tip, "the best share stays");
    CHECK(f.notified.load() == 1, "no change, no work refresh, fired " << f.notified.load());
    CHECK(f.node->think_cycles() == 0u,
          "no run_think() cycle ran: nothing was skipped, and BCH clean arms no think watchdog");
}

// The first election of a node (null -> tip) made by a clean is a change too.
void CleanFirstElectionNotifiesOnce()
{
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);

    f.node->clean_tracker();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");

    CHECK(f.node->best_locked() == tip, "the clean elects the tip");
    CHECK(f.notified.load() == 1, "the first election fires the slot once, fired " << f.notified.load());
}

// -- [5] a throwing best-share handler does not wedge the pipeline --

// A throwing work refresh in the clean epilogue must not leave the think slot
// or the clean flag held: the next run_think() and the next clean still run.
void CleanEpilogueThrowReleasesBothFlags()
{
    for (const bool std_exception : {true, false})
    {
        const char* kind = std_exception ? "std::exception" : "non-std throw";
        Fixture f;
        std::atomic<int> threw{0};
        f.node->set_on_best_share_changed([&threw, std_exception] {
            threw.fetch_add(1);
            if (std_exception)
                throw std::runtime_error("work refresh failed");
            throw 7;
        });
        const uint256 tip = f.node->build_trunk(10);

        f.node->clean_tracker();
        REQUIRE(settle(*f.node, f.ioc), kind << ": the slot stayed held after the epilogue threw");
        CHECK(threw.load() == 1, kind << ": the handler ran once, ran " << threw.load());
        CHECK(!f.node->think_running(), kind << ": the think slot is released");
        CHECK(!f.node->clean_running(), kind << ": the clean flag is released");

        const auto cycles = f.node->think_cycles();
        f.node->run_think();
        REQUIRE(settle(*f.node, f.ioc), kind << ": the pipeline did not go idle");
        CHECK(f.node->think_cycles() == cycles + 1, kind << ": run_think() ran after the throw");

        // The clean flag is free too: a share on the tip is elected by the next clean.
        {
            std::unique_lock<std::shared_mutex> lk(f.node->tracker_mutex());
            f.node->add_verified(H(11), tip);
        }
        f.node->clean_tracker();
        REQUIRE(settle(*f.node, f.ioc), kind << ": the pipeline did not go idle");
        CHECK(f.node->best_locked() == H(11), kind << ": the next clean ran");
        CHECK(threw.load() == 2, kind << ": and fired the slot for its change, ran " << threw.load());
        CHECK(!f.node->think_running() && !f.node->clean_running(), kind << ": both released again");
    }
}

// A throwing work refresh in the run_think epilogue releases the slot and
// still serves a run_think() skipped during the cycle.
void RunThinkEpilogueThrowStillServesTheSkippedRequest()
{
    for (const bool std_exception : {true, false})
    {
        const char* kind = std_exception ? "std::exception" : "non-std throw";
        Fixture f;
        std::atomic<int> threw{0};
        f.node->set_on_best_share_changed([&threw, std_exception] {
            threw.fetch_add(1);
            if (std_exception)
                throw std::runtime_error("work refresh failed");
            throw 7;
        });
        f.node->build_trunk(10);
        const auto cycles = f.node->think_cycles();

        f.node->run_think();                 // owns the slot until its epilogue runs
        REQUIRE(f.node->think_running(), kind << ": the cycle holds the slot");
        f.node->run_think();                 // skipped
        REQUIRE(settle(*f.node, f.ioc), kind << ": the slot stayed held after the epilogue threw");

        CHECK(threw.load() == 1, kind << ": the handler ran once, ran " << threw.load());
        CHECK(f.node->think_cycles() == cycles + 2,
              kind << ": the skipped run_think() is served after the throw, cycles "
              << (f.node->think_cycles() - cycles));
        CHECK(!f.node->think_running(), kind << ": the think slot is released");
    }
}

// -- [6] the think path: one notification per change --

void RunThinkMoveNotifiesOnceAndNoChangeNotifiesNothing()
{
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);

    f.node->run_think();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(f.node->best_locked() == tip, "the think elects the tip");
    CHECK(f.notified.load() == 1, "one notification, fired " << f.notified.load());

    f.node->run_think();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(f.notified.load() == 1, "an unchanged best share is not re-notified, fired " << f.notified.load());

    // A new share on the tip, then a think: one more notification.
    {
        std::unique_lock<std::shared_mutex> lk(f.node->tracker_mutex());
        f.node->add_verified(H(11), tip);
    }
    f.node->run_think();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(f.node->best_locked() == H(11), "the new share is elected");
    CHECK(f.notified.load() == 2, "one more notification, fired " << f.notified.load());
}

// -- [3] a run_think() skipped while a cycle is in flight runs once afterwards --

// Three requests land while the first cycle holds the slot: exactly one more
// think runs for all of them (think() is a full re-election), not zero, not
// three.
void SkippedRunThinkRunsExactlyOnceAfterTheCycle()
{
    Fixture f;
    f.node->build_trunk(10);
    const auto cycles = f.node->think_cycles();

    f.node->run_think();                 // owns the slot until its epilogue runs
    REQUIRE(f.node->think_running(), "the cycle holds the slot");
    f.node->run_think();                 // skipped
    f.node->run_think();                 // skipped
    f.node->run_think();                 // skipped
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");

    CHECK(f.node->think_cycles() == cycles + 2,
          "the skipped run_think() requests are served by exactly one more think, cycles "
          << (f.node->think_cycles() - cycles) << " (1: they were dropped)");
    CHECK(!f.node->think_running(), "the slot is free");

    // Nothing is owed any more: an idle node runs nothing on its own.
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(f.node->think_cycles() == cycles + 2, "an idle node runs no think");
}

// -- [4] a share minted in the window is elected --

// A local mint in the window, made the way the stratum path makes it: on the
// io thread (here the test thread), notify_local_share -> run_think inline.
// The caller has seen the cycle's elected best under the shared lock, so the
// compute phase has released the tracker lock; the io_context has not run, so
// the cycle's epilogue has not run and the slot is held. Settles the pipeline.
void mint_in_the_window(ThinkNode& node, boost::asio::io_context& ioc, const uint256& tip)
{
    {
        std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
        node.add_verified(H(11), tip);
    }
    REQUIRE(node.think_running(), "the epilogue must not have run yet: the window was not hit");
    node.notify_local_share(H(11));   // the mint path's tail; its run_think() is skipped
    REQUIRE(node.think_running(), "the slot is still the cycle's");
    REQUIRE(settle(node, ioc), "the pipeline did not go idle");
}

// The production window: the compute thread has elected and released the
// tracker lock, the epilogue has not run yet, and a local share is minted on
// the new tip; its run_think() is skipped (the slot is held). The minted
// share must become the best share and the miners must hear about it.
void ShareMintedBetweenLockReleaseAndEpilogueIsElected()
{
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);
    const auto cycles = f.node->think_cycles();

    f.node->run_think();
    REQUIRE(wait_for([&] { return f.node->best_locked() == tip; }), "cycle 1 never elected the tip");
    mint_in_the_window(*f.node, f.ioc, tip);
    REQUIRE(g_case_failures == 0, "the window");

    CHECK(f.node->best_locked() == H(11),
          "the share minted in the window is elected, best " << hex16(f.node->best_locked())
          << " (its run_think was dropped)");
    CHECK(f.notified.load() == 2, "null -> H(10), then H(10) -> H(11), fired " << f.notified.load());
    CHECK(f.node->think_cycles() == cycles + 2, "one re-posted think, cycles " << (f.node->think_cycles() - cycles));
}

// A clean cycle holds the think slot too: a run_think() skipped during it is
// served when the clean releases.
void RunThinkSkippedDuringCleanRunsAfterIt()
{
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);
    const auto cycles = f.node->think_cycles();

    f.node->clean_tracker();
    // The clean holds the lock from Step 1 to Step 4: the best is readable
    // under the shared lock only once its compute phase is over.
    REQUIRE(wait_for([&] { return f.node->best_locked() == tip; }), "the clean never elected the tip");
    REQUIRE(f.node->clean_running(), "the clean's epilogue must not have run yet");
    mint_in_the_window(*f.node, f.ioc, tip);
    REQUIRE(g_case_failures == 0, "the window");

    CHECK(f.node->best_locked() == H(11),
          "the share minted during the clean is elected, best " << hex16(f.node->best_locked()));
    CHECK(f.notified.load() == 2, "null -> H(10) by the clean, then H(10) -> H(11), fired " << f.notified.load());
    CHECK(f.node->think_cycles() == cycles + 1, "one think posted by the clean's epilogue, cycles "
          << (f.node->think_cycles() - cycles));
    CHECK(!f.node->think_running() && !f.node->clean_running(), "both released");
}

// -- [2] a clean best change re-advertises the head, as a think's does --

const std::vector<std::byte>& test_prefix()
{
    static const std::vector<std::byte> prefix{
        std::byte{0xe3}, std::byte{0xe1}, std::byte{0xf3}, std::byte{0xe8}};
    return prefix;
}

struct StubCommunicator : public core::ICommunicator
{
    void error(const message_error_type&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void error(const boost::system::error_code&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    const std::vector<std::byte>& get_prefix() const override { return test_prefix(); }
};

// One connected peer on a real loopback socket (on the node's io_context);
// `theirs` is the far end, read to see what the node pushed.
struct PeerFixture {
    QuietLog quiet;
    PrivateDataDir dir;
    boost::asio::io_context ioc;
    StubCommunicator stub;
    std::unique_ptr<tcp::socket> theirs;
    std::unique_ptr<ThinkNode> node;      // destroyed first
    std::atomic<int> notified{0};

    PeerFixture()
    {
        tcp::acceptor acceptor(ioc, tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
        acceptor.listen();
        auto ours = std::make_unique<tcp::socket>(ioc);
        ours->connect(acceptor.local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor.accept());
        theirs->non_blocking(true);

        node = std::make_unique<ThinkNode>(ioc);
        node->set_on_best_share_changed([this] { notified.fetch_add(1); });
        auto sock = std::make_shared<core::Socket>(
            std::move(ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        auto peer = std::make_shared<bch::NodeImpl::peer_t>(sock);
        peer->m_nonce = 0x5151;
        node->add_peer(0x5151, peer);
    }
    ~PeerFixture() { node->stop_for_teardown(); }

    // Everything the node wrote to the peer since the last call.
    std::string wire()
    {
        std::string out;
        char buf[65536];
        for (;;) {
            boost::system::error_code ec;
            const std::size_t n = theirs->read_some(boost::asio::buffer(buf), ec);
            if (ec || n == 0)
                break;
            out.append(buf, n);
        }
        return out;
    }
};

bool carries_shares(const std::string& wire) { return wire.find("shares") != std::string::npos; }

void CleanStep1MoveReadvertisesTheNewBest()
{
    PeerFixture f;
    const uint256 tip = f.node->build_trunk(12);
    f.node->set_best(H(11));

    f.node->clean_tracker();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(f.node->best_locked() == tip, "clean's think() elects the new tip");
    CHECK(f.notified.load() == 1, "the slot fires once, fired " << f.notified.load());
    CHECK(carries_shares(f.wire()),
          "a best share moved by clean_tracker is re-advertised to the peers, "
          "as run_think's IO phase does (nothing reached the peer)");

    // No change, no re-advertisement.
    f.node->clean_tracker();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(f.notified.load() == 1, "no change, fired " << f.notified.load());
    CHECK(f.wire().empty(), "no change, nothing re-advertised");
}

// The re-advert does not depend on a best-share handler being set.
void CleanReadvertisesWithNoHandlerSet()
{
    PeerFixture f;
    f.node->set_on_best_share_changed(nullptr);
    const uint256 tip = f.node->build_trunk(12);
    f.node->set_best(H(11));

    f.node->clean_tracker();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(f.node->best_locked() == tip, "clean's think() elects the new tip");
    CHECK(carries_shares(f.wire()), "re-advertised with no best-share handler set");
}

// The think path it mirrors (holds before and after).
void RunThinkMoveReadvertisesTheNewBest()
{
    PeerFixture f;
    const uint256 tip = f.node->build_trunk(12);
    f.node->set_best(H(11));

    f.node->run_think();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(f.node->best_locked() == tip, "the think elects the new tip");
    CHECK(f.notified.load() == 1, "the slot fires once, fired " << f.notified.load());
    CHECK(carries_shares(f.wire()), "run_think's IO phase re-advertises the new best");
}

void run_case(const char* name, void (*fn)())
{
    g_case_failures = 0;
    try {
        fn();
    } catch (const std::exception& e) {
        std::cerr << "  FAIL: threw: " << e.what() << "\n";
        ++g_case_failures;
    } catch (...) {
        std::cerr << "  FAIL: threw a non-std exception\n";
        ++g_case_failures;
    }
    std::cout << "[" << (g_case_failures == 0 ? "PASS" : "FAIL") << "] BchThinkBestChangeNotify."
              << name << "\n";
    g_failures += g_case_failures;
}

} // namespace

int run_think_best_change_notify_checks()
{
    g_failures = 0;
    run_case("CleanStep1MoveNotifiesOnce", CleanStep1MoveNotifiesOnce);
    run_case("CleanFirstElectionNotifiesOnce", CleanFirstElectionNotifiesOnce);
    run_case("CleanEpilogueThrowReleasesBothFlags", CleanEpilogueThrowReleasesBothFlags);
    run_case("RunThinkEpilogueThrowStillServesTheSkippedRequest",
             RunThinkEpilogueThrowStillServesTheSkippedRequest);
    run_case("RunThinkMoveNotifiesOnceAndNoChangeNotifiesNothing",
             RunThinkMoveNotifiesOnceAndNoChangeNotifiesNothing);
    run_case("SkippedRunThinkRunsExactlyOnceAfterTheCycle", SkippedRunThinkRunsExactlyOnceAfterTheCycle);
    run_case("ShareMintedBetweenLockReleaseAndEpilogueIsElected",
             ShareMintedBetweenLockReleaseAndEpilogueIsElected);
    run_case("RunThinkSkippedDuringCleanRunsAfterIt", RunThinkSkippedDuringCleanRunsAfterIt);
    run_case("CleanStep1MoveReadvertisesTheNewBest", CleanStep1MoveReadvertisesTheNewBest);
    run_case("CleanReadvertisesWithNoHandlerSet", CleanReadvertisesWithNoHandlerSet);
    run_case("RunThinkMoveReadvertisesTheNewBest", RunThinkMoveReadvertisesTheNewBest);
    return g_failures;
}
