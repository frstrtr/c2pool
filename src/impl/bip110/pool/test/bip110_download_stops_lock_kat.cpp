// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The share downloader reads the tracker under its reader discipline.
//
// download_shares builds its stops list (the chain heads and their 10th
// parents, pool::download::build_stops) and the downloader's in-chain tests
// (handle_version, the reply continuation, schedule_download_retry,
// run_download_retries) read the share chain. On the IO thread each read
// takes m_tracker_mutex shared with try_lock, never a wait; the compute
// thread reads directly. While the lock is busy the hash goes to the retry
// set (at most 256 hashes) and the 1 s retry timer re-issues it; each busy
// deferral is counted.
//
//   [1] tracker busy: download_shares sends no request, the hash is not left
//       in flight and waits in the retry set;
//   [2] tracker free: download_shares sends the request;
//   [3] chain_contains: nullopt while busy; the chain's answer when free;
//   [4] tracker busy: schedule_download_retry queues the hash and
//       run_download_retries keeps it queued and sends nothing;
//   [5] a writer thread adds shares under the exclusive lock while this
//       thread runs the downloader paths (run under TSan: 0 races);
//   [6] source: each downloader path reads the chain only under the lock;
//   [7] 200 busy retry cycles: the hash stays queued, each cycle is counted,
//       and the first free cycle requests it;
//   [8] tracker busy: the retry set holds at most 256 hashes; the rest are
//       dropped and counted.
//
// Rides bip110_peer_info_snapshot_kat (BIP110_POOL_NODE_SRC); its main() calls
// run_bip110_download_stops_lock_checks().
// ---------------------------------------------------------------------------

#include "../node.hpp"
#include "../peer.hpp"
#include "../share.hpp"

#include <core/filesystem.hpp>
#include <core/socket.hpp>
#include <core/uint256.hpp>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <vector>
#include <unistd.h>

#ifndef BIP110_POOL_NODE_SRC
#error "BIP110_POOL_NODE_SRC must be defined to the path of src/impl/bip110/pool/node.cpp"
#endif

namespace {

int g_dfail = 0;
void dexpect(const char* name, bool ok)
{
    std::printf("  [%s] %s\n", ok ? "ok" : "FAIL", name);
    if (!ok) ++g_dfail;
}

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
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
            std::byte{0xfc}, std::byte{0xc1}, std::byte{0xb7}, std::byte{0xdc}};
        return p;
    }
};

// A peer over a loopback socket pair whose io_context never runs.
struct SocketPeer
{
    boost::asio::io_context ioc;
    std::unique_ptr<boost::asio::ip::tcp::acceptor> acceptor;
    std::unique_ptr<boost::asio::ip::tcp::socket> theirs;
    StubCommunicator stub;
    bip110::pool::NodeImpl::peer_ptr peer;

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
        peer = std::make_shared<bip110::pool::NodeImpl::peer_t>(sock);
    }
};

struct DlNode : public bip110::pool::Node
{
    DlNode(boost::asio::io_context* ctx, bip110::pool::Config* cfg)
        : bip110::pool::NodeImpl(ctx, cfg), bip110::pool::Node(ctx, cfg) {}

    using bip110::pool::NodeImpl::chain_contains;
    using bip110::pool::NodeImpl::download_shares;
    using bip110::pool::NodeImpl::run_download_retries;
    using bip110::pool::NodeImpl::schedule_download_retry;

    void add_peer(uint64_t nonce, peer_ptr p) { m_peers[nonce] = std::move(p); }
    void drop_peers() { m_peers.clear(); }
    // Caller holds m_tracker_mutex exclusively.
    void add_share_locked(const uint256& hash, const uint256& prev)
    {
        m_tracker.chain.add(new bip110::pool::MergedMiningShare(hash, prev));
    }
    std::size_t requests() const { return m_pending_share_reqs.size(); }
    bool in_flight(const uint256& h) const { return m_downloading_shares.contains(h); }
    bool queued(const uint256& h) const { return m_download_retry_pending.contains(h); }
    std::size_t queued_count() const { return m_download_retry_pending.size(); }
    static constexpr std::size_t kCap = bip110::pool::NodeImpl::kDownloadRetryPendingCap;
    void clear_download_state()
    {
        m_downloading_shares.clear();
        m_download_retry_pending.clear();
        m_download_fail_count.clear();
    }
};

// Holds the tracker lock exclusively on another thread until release().
class Holder
{
public:
    explicit Holder(std::shared_mutex& m)
        : m_thread([this, &m] {
              std::unique_lock<std::shared_mutex> lock(m);
              {
                  std::lock_guard<std::mutex> g(m_mu);
                  m_held = true;
              }
              m_cv.notify_all();
              std::unique_lock<std::mutex> g(m_mu);
              m_cv.wait(g, [this] { return m_release; });
          })
    {
        std::unique_lock<std::mutex> g(m_mu);
        m_cv.wait(g, [this] { return m_held; });
    }
    ~Holder()
    {
        {
            std::lock_guard<std::mutex> g(m_mu);
            m_release = true;
        }
        m_cv.notify_all();
        m_thread.join();
    }

private:
    std::mutex m_mu;
    std::condition_variable m_cv;
    bool m_held = false;
    bool m_release = false;
    std::thread m_thread;
};

std::string read_text(const std::string& path)
{
    std::ifstream in(path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// The text from `head` up to the next top-level function end, // comments
// stripped.
std::string code_of(const std::string& src, const std::string& head)
{
    const auto a = src.find(head);
    if (a == std::string::npos)
        return "";
    auto b = src.find("\n}\n", a);
    if (b == std::string::npos)
        b = src.size();
    std::istringstream lines(src.substr(a, b - a));
    std::string line, code;
    while (std::getline(lines, line))
        code += line.substr(0, line.find("//")) + "\n";
    return code;
}

std::size_t count_of(const std::string& hay, const std::string& needle)
{
    std::size_t n = 0;
    for (auto at = hay.find(needle); at != std::string::npos; at = hay.find(needle, at + needle.size()))
        ++n;
    return n;
}

} // namespace

int run_bip110_download_stops_lock_checks()
{
    std::printf("bip110 download stops: the downloader reads the tracker under its lock\n");
    {
        QuietLog quiet;
        auto dir = std::filesystem::temp_directory_path()
                 / ("bip110_dlstops_kat_" + std::to_string(::getpid()));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
        core::filesystem::set_data_dir(dir);

        SocketPeer sp;                      // outlives the node (the node owns the peer)
        boost::asio::io_context ioc;        // never runs: this thread is the IO thread
        bip110::pool::Config cfg;
        auto node = std::make_shared<DlNode>(&ioc, &cfg);
        node->add_peer(1, sp.peer);

        const uint256 head(11);
        {
            std::unique_lock<std::shared_mutex> lock(node->tracker_mutex());
            node->add_share_locked(head, uint256());
        }

        // [1] + [3] + [4] while another thread holds the lock exclusively.
        {
            Holder busy(node->tracker_mutex());
            const uint256 target(1001);
            const uint64_t before = node->download_busy_deferrals();
            node->download_shares(nullptr, target);
            dexpect("[1] tracker busy: no request sent", node->requests() == 0);
            dexpect("[1] tracker busy: the deferral is counted once", node->download_busy_deferrals() == before + 1);
            dexpect("[1] tracker busy: the hash is not left in flight", !node->in_flight(target));
            dexpect("[1] tracker busy: the hash waits in the retry set", node->queued(target));

            dexpect("[3] tracker busy: chain_contains is nullopt", !node->chain_contains(head).has_value());

            node->clear_download_state();
            const uint256 later(1002);
            node->schedule_download_retry(later);
            dexpect("[4] tracker busy: schedule_download_retry queues the hash", node->queued(later));
            node->run_download_retries();
            dexpect("[4] tracker busy: run_download_retries keeps it queued", node->queued(later));
            dexpect("[4] tracker busy: run_download_retries sends nothing", node->requests() == 0);
        }

        // [2] + [3] with the lock free.
        {
            node->clear_download_state();
            const uint256 target(2001);
            node->download_shares(nullptr, target);
            dexpect("[2] tracker free: the request is sent", node->requests() == 1);
            dexpect("[2] tracker free: the hash is in flight", node->in_flight(target));
            const auto have = node->chain_contains(head);
            const auto miss = node->chain_contains(uint256(9999));
            dexpect("[3] tracker free: chain_contains finds the head", have.has_value() && *have);
            dexpect("[3] tracker free: chain_contains misses an unknown hash", miss.has_value() && !*miss);
        }

        // [7] A long run of busy retry cycles, then the lock frees.
        {
            node->clear_download_state();
            const std::size_t sent_before = node->requests();
            const uint256 target(3001);
            const uint64_t before = node->download_busy_deferrals();
            {
                Holder busy(node->tracker_mutex());
                node->download_shares(nullptr, target);
                bool kept = true;
                for (int i = 0; i < 200; ++i) {
                    node->run_download_retries();
                    kept = kept && node->queued(target) && node->requests() == sent_before;
                }
                dexpect("[7] 200 busy retry cycles: the hash stays queued and nothing is sent", kept);
                dexpect("[7] each busy step is counted (1 + 200)", node->download_busy_deferrals() == before + 201);
            }
            node->run_download_retries();
            dexpect("[7] the first free cycle requests the hash",
                    node->requests() == sent_before + 1 && node->in_flight(target) && !node->queued(target));
        }

        // [8] The retry set is bounded while the tracker is busy.
        {
            node->clear_download_state();
            const uint64_t dropped = node->download_retry_dropped();
            const uint64_t before = node->download_busy_deferrals();
            {
                Holder busy(node->tracker_mutex());
                for (std::size_t i = 0; i < 2 * DlNode::kCap; ++i)
                    node->download_shares(nullptr, uint256(7'000'000 + i));
            }
            dexpect("[8] the retry set holds at most 256 hashes", node->queued_count() == DlNode::kCap);
            dexpect("[8] the hashes past the bound are dropped and counted",
                    node->download_retry_dropped() == dropped + DlNode::kCap);
            dexpect("[8] every busy deferral is counted", node->download_busy_deferrals() == before + 2 * DlNode::kCap);
            dexpect("[8] the first queued hashes are kept", node->queued(uint256(7'000'000)));
        }

        // [5] A writer adds shares under the exclusive lock while this thread
        // runs the downloader paths.
        {
            std::atomic<bool> stop{false};
            std::thread writer([&] {
                uint256 prev = head;
                for (uint64_t i = 0; !stop.load(); ++i) {
                    const uint256 h(100'000 + i);
                    {
                        std::unique_lock<std::shared_mutex> lock(node->tracker_mutex());
                        node->add_share_locked(h, (i % 3 == 0) ? uint256() : prev);
                    }
                    prev = h;
                    std::this_thread::yield();
                }
            });
            for (uint64_t i = 0; i < 1500; ++i) {
                node->clear_download_state();
                const uint256 t(5'000'000 + i);
                node->download_shares(nullptr, t);
                node->schedule_download_retry(uint256(6'000'000 + i));
                node->run_download_retries();
                (void)node->chain_contains(t);
            }
            stop = true;
            writer.join();
            dexpect("[5] concurrent writer: the downloader paths ran to the end (run under TSan as well)", true);
        }
        node->drop_peers();
        node.reset();
        std::filesystem::remove_all(dir, ec);
    }
    {
        const std::string src = read_text(BIP110_POOL_NODE_SRC);
        const std::string try_take = "std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::defer_lock);";
        const std::string try_lock = "if (!is_compute_thread() && !lock.try_lock())";

        const std::string dl = code_of(src, "void NodeImpl::download_shares(");
        dexpect("[6] download_shares builds the stops under the shared try-lock",
                dl.find(try_take) != std::string::npos && dl.find(try_lock) != std::string::npos
                    && dl.find("stops = pool::download::build_stops(m_tracker.chain);") != std::string::npos
                    && dl.find(try_lock) < dl.find("build_stops("));
        dexpect("[6] download_shares reads the chain only in build_stops (one m_tracker.chain, no m_chain->)",
                !dl.empty() && count_of(dl, "m_tracker.chain") == 1 && count_of(dl, "m_chain->") == 0);
        dexpect("[6] the reply continuation tests the parent with chain_contains",
                dl.find("chain_contains(oldest_parent)") != std::string::npos);

        const std::string cc = code_of(src, "std::optional<bool> NodeImpl::chain_contains(");
        dexpect("[6] chain_contains takes the shared try-lock before the chain read",
                cc.find(try_take) != std::string::npos && cc.find(try_lock) != std::string::npos
                    && cc.find(try_lock) < cc.find("m_chain->contains("));

        const std::string sched = code_of(src, "void NodeImpl::schedule_download_retry(");
        dexpect("[6] schedule_download_retry reads the chain through chain_contains",
                !sched.empty() && sched.find("chain_contains(") != std::string::npos
                    && count_of(sched, "m_chain->") == 0);

        const std::string runr = code_of(src, "void NodeImpl::run_download_retries(");
        dexpect("[6] run_download_retries plans under the shared try-lock and unlocks before downloading",
                runr.find(try_take) != std::string::npos && runr.find(try_lock) != std::string::npos
                    && runr.find(try_lock) < runr.find("plan_download_retries(")
                    && runr.find("lock.unlock();") < runr.find("download_shares(")
                    && runr.find("plan_download_retries(") < runr.find("lock.unlock();"));

        const std::string ver = code_of(src, "NodeImpl::handle_version(");
        dexpect("[6] handle_version tests the peer's best share with chain_contains",
                ver.find("chain_contains(msg->m_best_share)") != std::string::npos
                    && ver.find("m_chain->contains(msg->m_best_share)") == std::string::npos);
    }
    return g_dfail;
}
