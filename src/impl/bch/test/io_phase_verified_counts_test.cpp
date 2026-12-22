// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// run_think()'s IO phase reads the verified chain only through the counts its
// compute phase took under the tracker lock (port of the LTC rule).
//
// The IO phase runs on the IO thread with no tracker lock held. The tracker
// can change under the exclusive lock in that window (another compute cycle,
// a mint), so the phase must not read the live tracker. The cases:
//   [1] a share verified after the compute phase released the lock and
//       before the IO phase runs is seen by the next cycle: the IO phase acts
//       on the counts it was handed (the first re-advert is not scheduled
//       yet), and the next cycle schedules it;
//   [2] a mint on another thread while the IO phase runs, 20 rounds: races
//       nothing (a ThreadSanitizer case; CI has no TSan job, so in CI it is a
//       smoke test);
//   [3] source pin: the IO phase names no tracker member and reads
//       verified_counts.
//
// HARNESS: plain main()/CHECK; run_io_phase_verified_counts_checks() rides
// the already-allowlisted bch_embedded_block_broadcast_test executable,
// which compiles the real node.cpp.
// ---------------------------------------------------------------------------
#include <impl/bch/node.hpp>
#include <impl/bch/share.hpp>
#include <core/filesystem.hpp>
#include <core/uint256.hpp>
#include <boost/asio.hpp>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <exception>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <unistd.h>

#ifndef BCH_NODE_SRC
#error "BCH_NODE_SRC must be defined (path of impl/bch/node.cpp)"
#endif

namespace {

int g_failures = 0;
int g_case_failures = 0;

#define CHECK(cond, what) do { if (!(cond)) { \
    std::cerr << "  FAIL: " #cond " @ line " << __LINE__ << ": " << what << "\n"; \
    ++g_case_failures; } } while (0)
#define REQUIRE(cond, what) do { if (!(cond)) { \
    std::cerr << "  FAIL: " #cond " @ line " << __LINE__ << ": " << what << "\n"; \
    ++g_case_failures; return; } } while (0)

uint256 H(uint64_t n) { return uint256(0x300000 + n); }

constexpr uint32_t kBits      = 0x1e0fffff;
constexpr uint32_t kBlockBits = 0x1b0fffff;

// The real NodeImpl (through bch::Legacy, default-constructible: no LevelDB,
// no timers of its own). The io_context is the test's, so a cycle's IO phase
// runs when the test polls it.
class CountsNode : public bch::Legacy
{
public:
    using bch::Legacy::handle;
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    explicit CountsNode(boost::asio::io_context& ioc)
    {
        this->m_chain = &this->m_tracker.chain;
        this->m_context = &ioc;
    }

    /// A verified share on `prev`, as a mint adds it (caller holds the lock).
    void add_verified(const uint256& h, const uint256& prev)
    {
        const auto now = static_cast<uint32_t>(std::time(nullptr));
        auto* sh = new bch::MergedMiningShare();
        sh->m_hash = h;
        sh->m_prev_hash = prev;
        sh->m_desired_version = 36;
        sh->m_bits = kBits;
        sh->m_max_bits = kBits;
        sh->m_timestamp = now;
        sh->m_min_header.m_bits = kBlockBits;
        sh->m_min_header.m_timestamp = now;
        bch::ShareType st;
        st = sh;
        this->m_tracker.add(st);
        this->m_tracker.chain.get_index(h)->time_seen = now;
        this->m_tracker.verified.add(this->m_tracker.chain.get_share(h));
    }
    void drop_verified(const uint256& h)
    {
        this->m_tracker.verified.remove(h, /*owns_data=*/false);   // the chain owns it
        this->m_tracker.chain.remove(h);
    }

    /// The compute thread has finished the cycle (its IO phase is posted):
    /// m_think_pool is one thread, so a marker posted after it runs after it.
    bool compute_done()
    {
        std::promise<void> done;
        auto f = done.get_future();
        boost::asio::post(this->m_think_pool, [&done] { done.set_value(); });
        return f.wait_for(std::chrono::seconds(30)) == std::future_status::ready;
    }
    bool think_running() const { return this->m_think_running.load(); }
    bool verified_was_empty() const { return this->m_verified_was_empty; }
    bool readvert_scheduled() const { return this->m_readvert_timer != nullptr; }
};

// Runs the io_context's ready handlers until the cycle's IO phase clears the
// think flag (bounded). Pending timers (the watchdog, the re-advert) never
// block: poll() runs only what is ready.
bool settle(CountsNode& node, boost::asio::io_context& ioc)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (node.think_running()) {
        if (std::chrono::steady_clock::now() > deadline)
            return false;
        ioc.restart();
        ioc.poll();
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    ioc.restart();
    ioc.poll();   // the watchdog's cancelled wait, if any
    return true;
}

// A private data dir per case, as the other NodeImpl KATs on this target.
class PrivateDataDir
{
public:
    PrivateDataDir()
    {
        m_prev = core::filesystem::data_dir_override();
        static int seq = 0;
        m_dir = std::filesystem::temp_directory_path()
              / ("c2pool-bch-iocounts-kat-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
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

// [1]
void TheIoPhaseActsOnTheCountsTakenUnderTheLock()
{
    PrivateDataDir dir;
    boost::asio::io_context ioc;
    CountsNode node(ioc);
    REQUIRE(node.verified_was_empty(), "a fresh node starts with an empty verified chain");

    node.run_think();
    REQUIRE(node.compute_done(), "cycle 1: the compute phase never finished");
    {
        // A mint after the lock was released, before the IO phase runs.
        std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
        node.add_verified(H(1), uint256());
    }
    REQUIRE(node.think_running(), "the IO phase must not have run yet");
    REQUIRE(settle(node, ioc), "cycle 1: the IO phase never finished");
    CHECK(node.verified_was_empty(),
          "the IO phase read the live tracker, not the counts its compute phase took");
    CHECK(!node.readvert_scheduled(), "no re-advert from a share the counts did not see");

    node.run_think();
    REQUIRE(node.compute_done(), "cycle 2: the compute phase never finished");
    REQUIRE(settle(node, ioc), "cycle 2: the IO phase never finished");
    CHECK(!node.verified_was_empty(), "the next cycle sees the minted share");
    CHECK(node.readvert_scheduled(), "the next cycle schedules the first re-advert");
}

// [2]
void AMintWhileTheIoPhaseRunsRacesNothing()
{
    PrivateDataDir dir;
    boost::asio::io_context ioc;
    CountsNode node(ioc);
    for (int round = 0; round < 20; ++round) {
        node.run_think();
        REQUIRE(node.compute_done(), "round " << round << ": the compute phase never finished");
        std::thread mint([&node, round] {
            std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
            node.add_verified(H(100 + round), uint256());
            node.drop_verified(H(100 + round));
        });
        const bool settled = settle(node, ioc);   // the IO phase, against the mint
        mint.join();
        REQUIRE(settled, "round " << round << ": the IO phase never finished");
    }
    CHECK(node.verified_was_empty(), "every mint was removed in the same hold");
}

// [3]
std::string read_file(const char* path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

void TheIoPhaseReadsNoTrackerMember()
{
    const std::string src = read_file(BCH_NODE_SRC);
    REQUIRE(!src.empty(), "node.cpp read");
    const std::string from = "boost::asio::post(*m_context, [this, result = std::move(result),";
    const auto a = src.find(from);
    REQUIRE(a != std::string::npos, "run_think's IO phase found");
    const auto b = src.find("\n      });", a);
    REQUIRE(b != std::string::npos, "the IO phase's end found");
    const std::string io_phase = src.substr(a, b - a);
    CHECK(io_phase.find("verified_counts") != std::string::npos, "the IO phase reads verified_counts");
    CHECK(io_phase.find("m_tracker") == std::string::npos, "the IO phase names a tracker member");
}

void run_case(const char* name, void (*fn)())
{
    g_case_failures = 0;
    try {
        fn();
    } catch (const std::exception& e) {
        std::cerr << "  FAIL: exception: " << e.what() << "\n";
        ++g_case_failures;
    }
    std::cout << (g_case_failures ? "[FAIL] " : "[OK] ") << name << "\n";
    g_failures += g_case_failures;
}

} // namespace

int run_io_phase_verified_counts_checks()
{
    g_failures = 0;
    run_case("TheIoPhaseActsOnTheCountsTakenUnderTheLock", TheIoPhaseActsOnTheCountsTakenUnderTheLock);
    run_case("AMintWhileTheIoPhaseRunsRacesNothing", AMintWhileTheIoPhaseRunsRacesNothing);
    run_case("TheIoPhaseReadsNoTrackerMember", TheIoPhaseReadsNoTrackerMember);
    std::cout << "io_phase_verified_counts: " << (g_failures ? "FAIL" : "ALL PASS") << "\n";
    return g_failures;
}
