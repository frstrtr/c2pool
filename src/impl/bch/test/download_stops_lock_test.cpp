// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The IO thread's share-download reads of the tracker run under a shared
// try-lock of m_tracker_mutex (port of the LTC stops-build rule; DASH has the
// same).
//
// think() and clean_tracker() erase chain heads and shares under the
// EXCLUSIVE tracker lock on the compute thread. The IO thread read the chain
// with no lock in three places: download_shares' stops list (heads and their
// 10th parents), handle_version's "do we have the peer's best share?" and the
// share-reply continuation's "do we have the oldest share's parent?". Now:
//   - download_shares builds its stops with pool::download::build_stops under
//     a shared try-lock; busy, the step is deferred: counted
//     (download_busy_deferrals) and the hash queued for the next IO phase of
//     think() / clean_tracker() (clean ticks every 5 s), which asks again
//     for every queued hash not in the chain;
//   - the queue holds at most 256 hashes in the order they were first
//     parked (a hash parked again keeps its slot); at the cap the OLDEST is
//     dropped and counted (download_retry_dropped) and the new one kept, and
//     think's desired list asks again for a dropped one;
//   - both contains() reads go through chain_contains_try(): a shared
//     try-lock, nullopt while busy; the callers treat busy as unknown, so
//     download_shares' own try-lock decides.
//
//   [1] chain_contains_try: lock free, true / false; held exclusively by
//       another thread, nullopt;
//   [2] download_shares with the lock held exclusively by another thread
//       defers: not left in the downloading set, counted once per call, the
//       hash queued once, no request built;
//   [3] pool::download::build_stops on the bch chain: every head is a stop
//       and every stop is in the chain;
//   [4] no starvation (real node, loopback peer): 200 busy retry cycles keep
//       the hash queued and count each cycle; the first free cycle requests
//       it (a share request in flight, the queue empty);
//   [4b] a share already held is not requested (it leaves the downloading
//       set); once it is gone, it is requested;
//   [5] the queue is bounded: busy, 300 hashes give 256 queued and 44
//       dropped; no peers keeps the queue;
//   [5b] at the cap the oldest is dropped: 300 hashes parked in an order
//       that is not their sorted order leave the last 256 parked, oldest
//       first (a drop by hash value, or of the new hash, leaves another
//       set); a hash parked again keeps its slot and drops nothing;
//   [6] source pins: download_shares builds its stops after the try-lock with
//       the shared helper and never walks the heads itself; neither it (with
//       its reply callback) nor handle_version reads m_chain->contains();
//       the IO phases of think() and clean_tracker() both ask again.
//
// HARNESS: plain main()/CHECK; run_download_stops_lock_checks() rides the
// already-allowlisted bch_embedded_block_broadcast_test executable, which
// compiles the real node.cpp.
// ---------------------------------------------------------------------------
#include <impl/bch/node.hpp>
#include <impl/bch/config.hpp>
#include <impl/bch/share.hpp>
#include <core/filesystem.hpp>
#include <core/socket.hpp>
#include <core/uint256.hpp>
#include <boost/asio.hpp>
#include <memory>
#include <atomic>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <iterator>
#include <set>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <vector>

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

uint256 H(uint64_t n) { return uint256(n); }

// The real NodeImpl (through bch::Legacy, default-constructible); the
// network side is never used.
class DlNode : public bch::Legacy
{
public:
    using bch::Legacy::handle;
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    DlNode() { this->m_chain = &this->m_tracker.chain; }
    /// The full node (its share requester writes to the peer's socket).
    DlNode(boost::asio::io_context* ctx, bch::Config* cfg) : bch::NodeImpl(ctx, cfg) {}

    /// A share on `prev`, in the raw chain.
    void add(const uint256& hash, const uint256& prev)
    {
        auto* sh = new bch::MergedMiningShare();
        sh->m_hash = hash;
        sh->m_prev_hash = prev;
        sh->m_desired_version = 36;
        sh->m_bits = 0x1e0fffff;
        sh->m_max_bits = 0x1e0fffff;
        bch::ShareType st;
        st = sh;
        this->m_tracker.add(st);
    }
    /// An IO-thread peer entry: never dereferenced on the paths tested here.
    void remove(const uint256& hash) { this->m_tracker.chain.remove(hash); }
    void add_null_peer(uint64_t nonce) { this->m_peers[nonce] = nullptr; }
    void drop_peers() { this->m_peers.clear(); }

    void add_peer(uint64_t nonce, peer_ptr peer) { this->m_peers[nonce] = std::move(peer); }
    bool downloading(const uint256& h) const { return this->m_downloading_shares.count(h) != 0; }
    std::size_t requests_in_flight() const { return this->m_pending_share_reqs.size(); }
    bool pending_requests() const { return !this->m_pending_share_reqs.empty(); }
    std::vector<uint256> stops() { return pool::download::build_stops(this->m_tracker.chain); }
    bool in_chain(const uint256& h) { return this->m_tracker.chain.contains(h); }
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
              / ("c2pool-bch-dlstops-kat-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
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

struct StubCommunicator : public core::ICommunicator
{
    void error(const message_error_type&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void error(const boost::system::error_code&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    const std::vector<std::byte>& get_prefix() const override
    {
        static const std::vector<std::byte> p{
            std::byte{0xe3}, std::byte{0xe1}, std::byte{0xf3}, std::byte{0xe8}};
        return p;
    }
};

// A real pool peer on a loopback socket (its io_context never runs).
struct SocketPeer
{
    boost::asio::io_context ioc;
    std::unique_ptr<boost::asio::ip::tcp::acceptor> acceptor;
    std::unique_ptr<boost::asio::ip::tcp::socket> theirs;
    StubCommunicator stub;
    bch::NodeImpl::peer_ptr peer;

    SocketPeer()
    {
        using boost::asio::ip::tcp;
        acceptor = std::make_unique<tcp::acceptor>(
            ioc, tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
        acceptor->listen();
        auto ours = std::make_unique<tcp::socket>(ioc);
        ours->connect(acceptor->local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor->accept());
        auto sock = std::make_shared<core::Socket>(
            std::move(ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        peer = std::make_shared<bch::NodeImpl::peer_t>(sock);
    }
};

std::unique_ptr<bch::Config> make_config()
{
    auto c = std::make_unique<bch::Config>("bch_dlstops_test");
    c->m_testnet = false;
    c->pool()->m_bootstrap_addrs.clear();
    return c;
}

// Holds the tracker lock exclusively on another thread (think() / clean)
// from construction until destruction.
class ExclusiveHolder
{
public:
    explicit ExclusiveHolder(DlNode& node)
        : m_thread([this, &node] {
              std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
              m_holding = true;
              while (!m_release.load())
                  std::this_thread::yield();
          })
    {
        while (!m_holding.load())
            std::this_thread::yield();
    }
    ~ExclusiveHolder()
    {
        m_release = true;
        if (m_thread.joinable())
            m_thread.join();
    }
private:
    std::atomic<bool> m_holding{false};
    std::atomic<bool> m_release{false};
    std::thread m_thread;
};

// [1]
void ContainsTryReadsUnderTheLock()
{
    PrivateDataDir dir;
    DlNode node;
    node.add(H(1), uint256());
    node.add(H(2), H(1));
    {
        auto known = node.chain_contains_try(H(2));
        auto unknown = node.chain_contains_try(H(9));
        CHECK(known.has_value() && *known, "lock free: a known share is in the chain");
        CHECK(unknown.has_value() && !*unknown, "lock free: an unknown share is not");
    }
    {
        ExclusiveHolder hold(node);
        CHECK(!node.chain_contains_try(H(2)).has_value(), "held exclusively: no answer (nullopt)");
        CHECK(!node.chain_contains_try(H(9)).has_value(), "held exclusively: no answer (nullopt)");
    }
    CHECK(node.chain_contains_try(H(2)).value_or(false), "lock free again: known");
}

// [2]
void BusyStopsBuildDefers()
{
    PrivateDataDir dir;
    DlNode node;
    for (uint64_t i = 1; i <= 3; ++i)
        node.add(H(i), i == 1 ? uint256() : H(i - 1));
    node.add_null_peer(7);
    {
        ExclusiveHolder hold(node);
        node.download_shares(nullptr, H(99));
        CHECK(!node.downloading(H(99)), "a deferred step must leave the downloading set");
        CHECK(node.download_busy_deferrals() == 1, "deferred once: count " << node.download_busy_deferrals());
        CHECK(node.download_retry_pending() == 1, "the hash is queued");
        CHECK(!node.pending_requests(), "no request may be built while the tracker is busy");
        node.download_shares(nullptr, H(99));
        CHECK(node.download_busy_deferrals() == 2, "deferred twice: count " << node.download_busy_deferrals());
        CHECK(node.download_retry_pending() == 1, "queued once: " << node.download_retry_pending());
    }
    node.drop_peers();
}

// [3]
void SharedStopsHelperOnTheBchChain()
{
    PrivateDataDir dir;
    DlNode node;
    for (uint64_t i = 1; i <= 15; ++i)
        node.add(H(i), i == 1 ? uint256() : H(i - 1));
    node.add(H(100), H(5));   // a second head
    const auto stops = node.stops();
    const std::set<uint256> set(stops.begin(), stops.end());
    CHECK(set.count(H(15)) && set.count(H(100)), "both heads are stops");
    CHECK(stops.size() > 2 && stops.size() <= 100, "heads plus parents, capped: " << stops.size());
    for (const auto& s : stops)
        CHECK(node.in_chain(s), "a stop outside the chain: " << s.GetHex());
}

// [4]
void NoStarvationAfterBusyCycles()
{
    PrivateDataDir dir;
    boost::asio::io_context ctx;   // never run: the request's timeout timer only arms
    auto cfg = make_config();
    DlNode node(&ctx, cfg.get());
    for (uint64_t i = 1; i <= 3; ++i)
        node.add(H(i), i == 1 ? uint256() : H(i - 1));
    SocketPeer sp;
    node.add_peer(7, sp.peer);
    {
        ExclusiveHolder hold(node);
        node.download_shares(nullptr, H(99));
        REQUIRE(node.download_retry_pending() == 1, "busy: the hash is queued");
        for (int cycle = 0; cycle < 200; ++cycle)
            node.run_download_retries();   // think / clean IO phases while still busy
        CHECK(node.download_busy_deferrals() == 201,
              "every busy cycle is counted: " << node.download_busy_deferrals());
        CHECK(node.download_retry_pending() == 1, "busy cycles keep the hash queued");
        CHECK(node.requests_in_flight() == 0, "no request while busy");
    }
    node.run_download_retries();   // the first free cycle
    CHECK(node.download_retry_pending() == 0, "the free cycle takes the queue");
    CHECK(node.downloading(H(99)), "the free cycle asks for the hash");
    CHECK(node.requests_in_flight() == 1, "one share request in flight: " << node.requests_in_flight());
    node.drop_peers();
}

// [4b] A share already held is not requested; once it is gone, it is.
void HeldShareIsNotRequested()
{
    PrivateDataDir dir;
    boost::asio::io_context ctx;   // never run
    auto cfg = make_config();
    DlNode node(&ctx, cfg.get());
    node.add(H(1), uint256());
    node.add(H(2), H(1));
    SocketPeer sp;
    node.add_peer(7, sp.peer);
    node.download_shares(nullptr, H(2));
    CHECK(node.requests_in_flight() == 0, "a held share was requested");
    CHECK(!node.downloading(H(2)), "a held share must leave the downloading set");
    node.remove(H(2));
    node.download_shares(nullptr, H(2));
    CHECK(node.requests_in_flight() == 1, "once gone, the share is requested: " << node.requests_in_flight());
    CHECK(node.downloading(H(2)), "once gone, the share is downloading");
    node.drop_peers();
}

// [5]
void RetryQueueIsBounded()
{
    PrivateDataDir dir;
    DlNode node;
    node.add(H(1), uint256());
    node.add_null_peer(7);
    {
        ExclusiveHolder hold(node);
        for (uint64_t i = 0; i < 300; ++i)
            node.download_shares(nullptr, H(1000 + i));
        CHECK(node.download_busy_deferrals() == 300, "each deferral counted: " << node.download_busy_deferrals());
        CHECK(node.download_retry_pending() == 256, "the queue holds 256: " << node.download_retry_pending());
        CHECK(node.download_retry_dropped() == 44, "the rest dropped and counted: " << node.download_retry_dropped());
    }
    node.drop_peers();
    node.run_download_retries();
    CHECK(node.download_retry_pending() == 256, "no peers: the queue is kept");
}

// [5b] The arrival order is a permutation of the hash values (113 is prime
// to 300), checked to differ from the sorted order at both ends.
void RetryQueueDropsItsOldest()
{
    PrivateDataDir dir;
    DlNode node;
    node.add(H(1), uint256());
    node.add_null_peer(7);
    std::vector<uint256> arrival;
    for (uint64_t i = 0; i < 300; ++i)
        arrival.push_back(H(5000 + (i * 113) % 300));
    const std::set<uint256> sorted(arrival.begin(), arrival.end());
    REQUIRE(sorted.size() == 300, "300 distinct hashes");
    const std::set<uint256> first44(arrival.begin(), arrival.begin() + 44);
    REQUIRE(first44 != std::set<uint256>(sorted.begin(), std::next(sorted.begin(), 44)),
            "the 44 oldest are not the 44 smallest");
    REQUIRE(first44 != std::set<uint256>(std::prev(sorted.end(), 44), sorted.end()),
            "the 44 oldest are not the 44 largest");
    {
        ExclusiveHolder hold(node);
        for (const auto& h : arrival)
            node.download_shares(nullptr, h);
        CHECK(node.download_retry_dropped() == 44, "44 dropped: " << node.download_retry_dropped());
        const std::vector<uint256> kept(arrival.begin() + 44, arrival.end());
        CHECK(node.download_retry_queue() == kept,
              "the last 256 parked are kept, oldest first (the 44 oldest dropped)");

        // A hash parked again keeps its slot and drops nothing.
        node.download_shares(nullptr, arrival[50]);
        CHECK(node.download_retry_dropped() == 44, "a re-park drops nothing: " << node.download_retry_dropped());
        CHECK(node.download_retry_queue() == kept, "a re-park keeps its slot");

        // One new hash: the oldest (arrival 44) goes, the re-parked one stays put.
        node.download_shares(nullptr, H(9000));
        CHECK(node.download_retry_dropped() == 45, "the new hash drops one: " << node.download_retry_dropped());
        std::vector<uint256> next(arrival.begin() + 45, arrival.end());
        next.push_back(H(9000));
        CHECK(node.download_retry_queue() == next,
              "the oldest is dropped and the new hash kept at the back");
    }
    node.drop_peers();
}

// [6] Source pins.
std::string read_file(const char* path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// From the definition's line to the next line that is just "}".
std::string function_body(const std::string& src, const std::string& head)
{
    const auto b = src.find(head);
    if (b == std::string::npos)
        return {};
    const auto e = src.find("\n}\n", b);
    return src.substr(b, e == std::string::npos ? std::string::npos : e - b);
}

void DownloadReadsAreLocked()
{
    const auto src = read_file(BCH_NODE_SRC);
    const auto dl = function_body(src, "void NodeImpl::download_shares(");
    REQUIRE(!dl.empty(), "download_shares found");
    const auto lock = dl.find("std::try_to_lock");
    const auto build = dl.find("stops = pool::download::build_stops(m_tracker.chain);");
    CHECK(lock != std::string::npos && build != std::string::npos && lock < build,
          "download_shares builds its stops with the shared helper after its try-lock");
    CHECK(dl.find("get_heads()") == std::string::npos, "download_shares walks the heads itself");
    CHECK(dl.find("m_chain->contains(") == std::string::npos,
          "download_shares (or its reply callback) reads the chain without the lock");
    CHECK(dl.find("chain_contains_try(oldest_parent)") != std::string::npos,
          "the reply continuation asks chain_contains_try");

    const auto ver = function_body(src, "NodeImpl::handle_version(");
    REQUIRE(!ver.empty(), "handle_version found");
    CHECK(ver.find("m_chain->contains(") == std::string::npos,
          "handle_version reads the chain without the lock");
    CHECK(ver.find("chain_contains_try(msg->m_best_share)") != std::string::npos,
          "handle_version asks chain_contains_try");

    CHECK(dl.find("defer_tracker_busy(target_hash);") != std::string::npos,
          "download_shares defers (counts and queues) when busy");
    std::size_t retries = 0;
    for (auto p = src.find("run_download_retries();"); p != std::string::npos;
         p = src.find("run_download_retries();", p + 1))
        ++retries;
    CHECK(retries == 2, "the IO phases of think() and clean_tracker() ask again: " << retries);
    const auto think = function_body(src, "void NodeImpl::run_think()");
    const auto clean = function_body(src, "void NodeImpl::clean_tracker()");
    CHECK(think.find("run_download_retries();") != std::string::npos, "run_think's IO phase asks again");
    CHECK(clean.find("run_download_retries();") != std::string::npos, "clean_tracker's IO phase asks again");

    const auto ct = function_body(src, "std::optional<bool> NodeImpl::chain_contains_try(");
    CHECK(ct.find("std::try_to_lock") != std::string::npos && ct.find("std::nullopt") != std::string::npos,
          "chain_contains_try: a shared try-lock, nullopt while busy");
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

int run_download_stops_lock_checks()
{
    g_failures = 0;
    run_case("ContainsTryReadsUnderTheLock", ContainsTryReadsUnderTheLock);
    run_case("BusyStopsBuildDefers", BusyStopsBuildDefers);
    run_case("SharedStopsHelperOnTheBchChain", SharedStopsHelperOnTheBchChain);
    run_case("NoStarvationAfterBusyCycles", NoStarvationAfterBusyCycles);
    run_case("HeldShareIsNotRequested", HeldShareIsNotRequested);
    run_case("RetryQueueIsBounded", RetryQueueIsBounded);
    run_case("RetryQueueDropsItsOldest", RetryQueueDropsItsOldest);
    run_case("DownloadReadsAreLocked", DownloadReadsAreLocked);
    std::cout << "download_stops_lock: " << (g_failures ? "FAIL" : "ALL PASS") << "\n";
    return g_failures;
}
