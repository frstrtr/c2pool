// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// ingest_lock_discipline_test.cpp -- the DGB node reads and changes its share
// tracker on the IO thread only under the tracker lock (rides dgb_share_test).
//
// Once think() is posted to the compute thread it can take the exclusive
// tracker lock at any moment, and clean_tracker() frees chain entries under
// it. Pinned on the real dgb::NodeImpl, with a second thread standing in for
// the compute thread:
//   (1) processing_shares_phase2 adds a batch under the lock it took: the
//       other thread, whenever it holds the lock, sees none of the batch or
//       all of it, never part of it;
//   (2) download_shares builds its stops and sends the request while the
//       tracker is free; while it is held it builds none: the request is
//       abandoned (and counted), none is sent;
//   (3) advertised_best_share reads no head off a held tracker: it advertises
//       the head it last read under the lock;
//   (4) the reply walk (a downloaded batch's oldest parent) reads the chain
//       only under the guard: free, it asks for the unknown parent; held, it
//       stops there, with no download attempted;
//   (5) handle_version reads the chain for the peer's best share only under
//       the guard: free, an unknown share is asked for at once and a known
//       one is not; held, nothing is read or asked for, and the check runs
//       again on the IO thread until the tracker frees (the request then
//       goes out), at most VERSION_BEST_MAX_RETRIES times;
//   (6) the same under a thread that keeps changing the chain under the
//       exclusive lock: no handshake reads it unguarded (a ThreadSanitizer
//       build reports the race otherwise) and none is dropped;
//   (7) download_shares asks for no share the chain already holds;
//   (8) run_think()'s IO phase reads the verified chain only through the
//       counts its compute phase took under the lock: a share minted after
//       the unlock is seen by the next cycle, a mint while the IO phase runs
//       races nothing, and the IO phase names no tracker member.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/dgb/node.hpp>
#include <impl/dgb/messages.hpp>
#include <impl/dgb/share.hpp>
#include <core/netaddress.hpp>
#include <core/socket.hpp>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <ctime>
#include <fstream>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

using boost::asio::ip::tcp;

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

uint256 H(uint64_t n) { return uint256(n); }

// An io_context that is never run, outliving every node: the share getter
// arms its request timeout on it, which never fires.
boost::asio::io_context& idle_context()
{
    static boost::asio::io_context ioc;
    return ioc;
}

// The default dgb::NodeImpl ctor takes no io_context, opens no LevelDB and
// starts no timers. processing_shares_phase2 ends with run_think() when it
// added shares; the already-running flag makes run_think return at once, as it
// does on a live node whose compute thread is busy. A request the share getter
// is given goes nowhere (its request function is the default ctor's no-op).
struct TestNode : public dgb::NodeImpl
{
    TestNode() : dgb::NodeImpl()
    {
        m_chain = &m_tracker.chain;
        m_nonce = 0x5e1f'5e1f'5e1f'5e1full;   // the rig-free ctor sets none
        m_think_running.store(true);
        // Phase 2 of a downloaded batch is posted here and never runs.
        m_context = &idle_context();
        m_share_getter.m_context = &idle_context();
        m_share_getter.m_req = [this](uint256, peer_ptr, std::vector<uint256> hashes, uint64_t,
                                      std::vector<uint256> stops) {
            sent_hashes.push_back(hashes);
            sent_stops.push_back(stops);
        };
    }

    // What each request the share getter was given asked for, in order.
    std::vector<std::vector<uint256>> sent_hashes;
    std::vector<std::vector<uint256>> sent_stops;

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using dgb::NodeImpl::processing_shares_phase2;
    using dgb::NodeImpl::download_shares;
    using dgb::NodeImpl::m_pending_adds;
    using dgb::NodeImpl::m_tracker;
    using dgb::NodeImpl::m_tracker_mutex;
    using dgb::NodeImpl::m_peers;
    using dgb::NodeImpl::m_downloading_shares;
    using dgb::NodeImpl::m_pending_share_reqs;
    using dgb::NodeImpl::m_stops_lock_busy;
    using dgb::NodeImpl::m_share_getter;
    using dgb::NodeImpl::m_context;
    using dgb::NodeImpl::m_version_best_lock_busy;
    using dgb::NodeImpl::m_version_best_retry_gave_up;
    using dgb::NodeImpl::VERSION_BEST_MAX_RETRIES;
    using dgb::NodeImpl::VERSION_BEST_RETRY_STEP;
    using dgb::NodeImpl::m_download_target_held;
    using dgb::NodeImpl::m_think_pool;
    using dgb::NodeImpl::m_think_running;
    using dgb::NodeImpl::m_verified_was_empty;
    using dgb::NodeImpl::m_readvert_timer;
};

dgb::PaddingBugfixShare* mk(const uint256& hash, const uint256& prev, uint32_t height)
{
    auto* s = new dgb::PaddingBugfixShare(hash, prev);
    s->m_bits = 0x1e0fffff;
    s->m_max_bits = 0x1e0fffff;
    s->m_absheight = height;
    return s;
}

dgb::ShareType var(dgb::PaddingBugfixShare* s)
{
    dgb::ShareType v;
    v = s;
    return v;
}

// A thread holding the exclusive tracker lock (the compute thread's think()),
// after running `under_lock` with it held, until release().
class Holder {
public:
    Holder(TestNode& node, std::function<void()> under_lock = {})
        : t_([this, &node, under_lock] {
              std::unique_lock<std::shared_mutex> l(node.m_tracker_mutex);
              if (under_lock)
                  under_lock();
              {
                  std::lock_guard<std::mutex> g(m_);
                  held_ = true;
              }
              cv_.notify_all();
              std::unique_lock<std::mutex> g(m_);
              cv_.wait(g, [this] { return release_; });
          })
    {
        std::unique_lock<std::mutex> g(m_);
        cv_.wait(g, [this] { return held_; });
    }
    void release()
    {
        {
            std::lock_guard<std::mutex> g(m_);
            release_ = true;
        }
        cv_.notify_all();
        if (t_.joinable())
            t_.join();
    }
    ~Holder() { release(); }

private:
    std::mutex m_;
    std::condition_variable cv_;
    bool held_ = false;
    bool release_ = false;
    std::thread t_;
};

const std::vector<std::byte>& test_prefix()
{
    static const std::vector<std::byte> prefix{
        std::byte{0xfa}, std::byte{0xc3}, std::byte{0xb6}, std::byte{0xda}};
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

// A peer on a real 127.0.0.1 TCP pair.
struct SocketPeer
{
    boost::asio::io_context ioc;
    tcp::acceptor acceptor{ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0)};
    std::unique_ptr<tcp::socket> theirs;
    StubCommunicator stub;
    dgb::NodeImpl::peer_ptr peer;

    SocketPeer()
    {
        acceptor.listen();
        auto ours = std::make_unique<tcp::socket>(ioc);
        ours->connect(acceptor.local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor.accept());
        auto sock = std::make_shared<core::Socket>(
            std::move(ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        peer = std::make_shared<dgb::NodeImpl::peer_t>(sock);
    }
};

// A version message from a peer whose best share is `best`.
std::unique_ptr<RawMessage> version_naming(const uint256& best, uint64_t nonce)
{
    return dgb::message_version::make_raw(
        dgb::PoolConfig::ADVERTISED_PROTOCOL_VERSION, 1,
        addr_t{1, NetService{"0.0.0.0", 0}},
        addr_t{1, NetService{"0.0.0.0", dgb::PoolConfig::P2P_PORT}},
        nonce, std::string("/c2pool:test/"), 1, best);
}

// The handshake of `sp`'s peer, naming `best`.
void handshake(TestNode& node, SocketPeer& sp, const uint256& best, uint64_t nonce)
{
    const auto verdict = node.handle_version(version_naming(best, nonce), sp.peer);
    ASSERT_TRUE(verdict.has_value()) << "the handshake was refused";
}

// Runs `ioc` (the node's IO thread: the retry timers) until `done()` or `limit`.
template <typename Done>
bool run_until(boost::asio::io_context& ioc, Done done, std::chrono::milliseconds limit)
{
    const auto end = std::chrono::steady_clock::now() + limit;
    while (!done() && std::chrono::steady_clock::now() < end) {
        ioc.run_for(std::chrono::milliseconds(5));
        if (ioc.stopped()) {
            ioc.restart();
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
    return done();
}

// Waits until every task posted to the compute thread before this call has
// run (it is one thread): the cycle's compute phase is done and its IO phase
// posted.
void drain_compute(TestNode& node)
{
    std::promise<void> done;
    auto ran = done.get_future();
    boost::asio::post(node.m_think_pool, [&done] { done.set_value(); });
    ran.wait();
}

// A verified share on `prev`, as a mint adds it (the caller holds the lock).
void add_verified(TestNode& node, const uint256& h, const uint256& prev)
{
    const auto now = static_cast<uint32_t>(std::time(nullptr));
    auto* s = new dgb::MergedMiningShare();
    s->m_hash = h;
    s->m_prev_hash = prev;
    s->m_desired_version = 36;
    s->m_bits = 0x1e0fffff;
    s->m_max_bits = 0x1e0fffff;
    s->m_timestamp = now;
    s->m_min_header.m_bits = 0x1b0404cb;
    s->m_absheight = 100000;
    dgb::ShareType st;
    st = s;
    node.m_tracker.add(st);
    node.m_tracker.verified.add(node.m_tracker.chain.get_share(h));
}

void drop_verified(TestNode& node, const uint256& h)
{
    node.m_tracker.verified.remove(h, /*owns_data=*/false);   // the chain owns it
    node.m_tracker.chain.remove(h);
}

std::string slurp(const char* path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// `src` without comments, string literals or whitespace.
std::string code_only(const std::string& src)
{
    std::string out;
    for (size_t i = 0; i < src.size(); ++i) {
        if (src.compare(i, 2, "//") == 0) {
            i = src.find('\n', i);
            if (i == std::string::npos) break;
        } else if (src.compare(i, 2, "/*") == 0) {
            i = src.find("*/", i + 2);
            if (i == std::string::npos) break;
            ++i;
        } else if (src[i] == '"') {
            for (++i; i < src.size() && src[i] != '"'; ++i)
                if (src[i] == '\\') ++i;
            out += "\"\"";
        } else if (src[i] == '\'' && (i == 0 || !std::isalnum(static_cast<unsigned char>(src[i - 1])))) {
            // a character literal, not a digit separator
            for (++i; i < src.size() && src[i] != '\''; ++i)
                if (src[i] == '\\') ++i;
            out += "''";
        } else if (!std::isspace(static_cast<unsigned char>(src[i]))) {
            out += src[i];
        }
    }
    return out;
}

// From `code` at `open` (a '{'), the index of its matching '}', or npos.
size_t match_brace(const std::string& code, size_t open)
{
    int depth = 0;
    for (size_t i = open; i < code.size(); ++i) {
        if (code[i] == '{') ++depth;
        else if (code[i] == '}' && --depth == 0) return i;
    }
    return std::string::npos;
}

// The body of the function whose definition starts with `head`, or "".
std::string body_of(const std::string& code, const std::string& head)
{
    const size_t at = code.find(head);
    if (at == std::string::npos) return {};
    const size_t open = code.find('{', at);
    const size_t close = open == std::string::npos ? open : match_brace(code, open);
    if (close == std::string::npos) return {};
    return code.substr(open, close - open + 1);
}

size_t count_of(const std::string& s, const std::string& what)
{
    size_t n = 0;
    for (size_t at = s.find(what); at != std::string::npos; at = s.find(what, at + 1))
        ++n;
    return n;
}

} // namespace

// (1) A batch is added whole under the lock phase 2 took: a thread that takes
// the exclusive lock meanwhile (think(), clean_tracker()) finds none of the
// batch in the chain or all of it.
TEST(DgbIngestLockDiscipline, ABatchIsAddedWholeUnderTheTrackerLock)
{
    QuietLog quiet;
    TestNode node;
    constexpr size_t N = 3000;
    dgb::HandleSharesData batch;
    for (size_t i = 1; i <= N; ++i)
        batch.add(var(mk(H(i), i == 1 ? uint256() : H(i - 1), static_cast<uint32_t>(i))), {});

    std::atomic<bool> done{false};
    std::vector<size_t> seen;
    std::thread compute([&] {
        while (!done.load()) {
            {
                std::unique_lock<std::shared_mutex> l(node.m_tracker_mutex, std::try_to_lock);
                if (l.owns_lock())
                    seen.push_back(node.m_tracker.chain.size());
            }
            std::this_thread::yield();
        }
    });
    // Phase 2 on this thread (the IO thread); a batch deferred because the
    // other thread held the lock at that instant is taken back and retried.
    for (int tries = 0; tries < 10000; ++tries) {
        node.processing_shares_phase2(batch, NetService{});
        if (node.m_pending_adds.empty())
            break;
        batch = std::move(*node.m_pending_adds.back().data);
        node.m_pending_adds.pop_back();
    }
    done.store(true);
    compute.join();

    ASSERT_TRUE(node.m_pending_adds.empty()) << "the batch was never admitted";
    ASSERT_EQ(node.m_tracker.chain.size(), N);
    ASSERT_FALSE(seen.empty());
    size_t partial = 0, example = 0;
    for (size_t n : seen)
        if (n != 0 && n != N) {
            ++partial;
            example = n;
        }
    EXPECT_EQ(partial, 0u) << "the other thread held the tracker lock with " << example << " of the "
                           << N << " shares added (" << partial << " of " << seen.size() << " holds)";
}

// (2) With the tracker free, download_shares builds its stops and sends the
// request; while another thread holds the tracker it builds no stops off it:
// the request is abandoned and counted, none is sent, and it returns false
// (the handshake check retries on that).
TEST(DgbIngestLockDiscipline, ADownloadIsSentWhenFreeAndAbandonedWhileTheTrackerIsHeld)
{
    QuietLog quiet;
    SocketPeer sp;   // outlives the node: its socket lives on sp's io_context
    TestNode node;
    node.m_tracker.add(var(mk(H(1), uint256(), 1)));
    node.m_tracker.add(var(mk(H(2), H(1), 2)));
    node.m_peers[1] = sp.peer;

    // Free: the stops are built (the head H(2) among them) and the request is sent.
    const uint256 free_want = H(0xabc);
    EXPECT_TRUE(node.download_shares(sp.peer, free_want));
    ASSERT_EQ(node.sent_hashes.size(), 1u) << "no request with the tracker free";
    EXPECT_EQ(node.sent_hashes[0], std::vector<uint256>{free_want});
    EXPECT_NE(std::find(node.sent_stops[0].begin(), node.sent_stops[0].end(), H(2)), node.sent_stops[0].end())
        << "the stops do not hold the chain's head";
    EXPECT_EQ(node.m_pending_share_reqs.size(), 1u);
    EXPECT_EQ(node.m_downloading_shares.count(free_want), 1u);
    EXPECT_EQ(node.m_stops_lock_busy.load(), 0u);

    // Held: abandoned and counted, nothing sent.
    const uint256 want = H(0xabd);
    {
        Holder hold(node);
        EXPECT_FALSE(node.download_shares(sp.peer, want)) << "an abandoned request reported as handled";
        hold.release();
    }
    EXPECT_EQ(node.sent_hashes.size(), 1u) << "a request was sent with stops read off a held tracker";
    EXPECT_EQ(node.m_pending_share_reqs.size(), 1u);
    EXPECT_EQ(node.m_downloading_shares.count(want), 0u) << "the abandoned request still marks the share as being fetched";
    EXPECT_EQ(node.m_stops_lock_busy.load(), 1u);
    node.m_peers.clear();
}

// (3) The advertised head is not read off a held tracker. The other thread
// grows the chain under its lock: until it releases, the head read last under
// the lock is advertised; afterwards the new one.
TEST(DgbIngestLockDiscipline, TheAdvertisedHeadIsNotReadOffAHeldTracker)
{
    QuietLog quiet;
    TestNode node;
    node.m_tracker.add(var(mk(H(1), uint256(), 1)));
    node.m_tracker.add(var(mk(H(2), H(1), 2)));
    node.m_tracker.add(var(mk(H(3), H(2), 3)));
    ASSERT_EQ(node.advertised_best_share(), H(3)) << "the tallest raw head (no verified chain)";
    {
        Holder hold(node, [&] { node.m_tracker.add(var(mk(H(4), H(3), 4))); });
        EXPECT_EQ(node.advertised_best_share(), H(3)) << "the head was read while another thread held the tracker";
        hold.release();
    }
    EXPECT_EQ(node.advertised_best_share(), H(4));
}

// (4) The reply walk: a downloaded batch whose oldest share's parent is not in
// the chain. With the tracker free the walk asks for that parent; while
// another thread holds the tracker the walk stops, with no download attempted
// (nothing sent, nothing abandoned).
TEST(DgbIngestLockDiscipline, TheReplyWalkReadsTheChainOnlyUnderTheGuard)
{
    QuietLog quiet;
    SocketPeer sp;   // outlives the node: its socket lives on sp's io_context
    TestNode node;
    node.m_tracker.add(var(mk(H(1), uint256(), 1)));
    node.m_tracker.add(var(mk(H(2), H(1), 2)));
    node.m_peers[1] = sp.peer;

    auto reply_for = [](const uint256& hash, const uint256& prev) {
        dgb::ShareReplyData r;
        r.m_items.push_back(var(mk(hash, prev, 10)));
        return r;
    };
    auto only_req = [&]() {
        EXPECT_EQ(node.m_pending_share_reqs.size(), 1u);
        return node.m_pending_share_reqs.begin()->first;
    };

    // Free.
    node.download_shares(sp.peer, H(0x10));
    ASSERT_EQ(node.sent_hashes.size(), 1u);
    node.m_share_getter.got_response(only_req(), reply_for(H(0x10), H(0x0f)));
    ASSERT_EQ(node.sent_hashes.size(), 2u) << "the walk did not ask for the unknown parent";
    EXPECT_EQ(node.sent_hashes[1], std::vector<uint256>{H(0x0f)});
    // Answer it with an empty reply (a timeout's), clearing the request.
    node.m_share_getter.got_response(only_req(), dgb::ShareReplyData{});
    EXPECT_TRUE(node.m_pending_share_reqs.empty());

    // Held.
    node.download_shares(sp.peer, H(0x20));
    ASSERT_EQ(node.sent_hashes.size(), 3u);
    const uint256 req = only_req();
    const uint64_t busy_before = node.m_stops_lock_busy.load();
    {
        Holder hold(node);
        node.m_share_getter.got_response(req, reply_for(H(0x20), H(0x1f)));
        hold.release();
    }
    EXPECT_EQ(node.sent_hashes.size(), 3u) << "the walk asked for a parent read off a held tracker";
    EXPECT_EQ(node.m_downloading_shares.count(H(0x1f)), 0u);
    EXPECT_EQ(node.m_stops_lock_busy.load(), busy_before)
        << "the walk read the chain off a held tracker and tried to download";
    node.m_peers.clear();
}

// (5) The handshake's best share, tracker free: an unknown share is asked for
// at once (no retry is scheduled); a known one is not asked for.
TEST(DgbIngestLockDiscipline, AHandshakeBestShareIsCheckedAtOnceWhenTheTrackerIsFree)
{
    QuietLog quiet;
    SocketPeer unknown_sp, known_sp;   // outlive the node
    boost::asio::io_context ioc;       // the node's IO thread; outlives it
    TestNode node;
    node.m_context = &ioc;
    node.m_tracker.add(var(mk(H(1), uint256(), 1)));
    node.m_tracker.add(var(mk(H(2), H(1), 2)));

    const uint256 unknown = H(0x5001);
    handshake(node, unknown_sp, unknown, 0x1001);
    ASSERT_EQ(node.sent_hashes.size(), 1u) << "the unknown best share was not asked for";
    EXPECT_EQ(node.sent_hashes[0], std::vector<uint256>{unknown});

    handshake(node, known_sp, H(2), 0x1002);
    EXPECT_EQ(node.sent_hashes.size(), 1u) << "a known best share was asked for";
    EXPECT_EQ(node.m_downloading_shares.count(H(2)), 0u);

    EXPECT_EQ(node.m_version_best_lock_busy.load(), 0u);
    EXPECT_EQ(node.m_stops_lock_busy.load(), 0u);
    EXPECT_EQ(ioc.run_for(std::chrono::milliseconds(200)), 0u) << "a retry was scheduled with the tracker free";
    EXPECT_EQ(node.sent_hashes.size(), 1u);
    node.m_peers.clear();
}

// (5) Tracker held by another thread: handle_version reads nothing off it (no
// download is attempted, so no stops build is abandoned either) and asks for
// nothing; the check runs again on the IO thread, and once the tracker frees
// the request goes out.
TEST(DgbIngestLockDiscipline, AHandshakeBestShareIsFetchedOnceAHeldTrackerFrees)
{
    QuietLog quiet;
    SocketPeer sp;                     // outlives the node
    boost::asio::io_context ioc;       // the node's IO thread; outlives it
    TestNode node;
    node.m_context = &ioc;
    node.m_tracker.add(var(mk(H(1), uint256(), 1)));
    node.m_tracker.add(var(mk(H(2), H(1), 2)));

    const uint256 best = H(0x5101);
    {
        Holder hold(node);
        handshake(node, sp, best, 0x1101);
        EXPECT_EQ(node.m_stops_lock_busy.load(), 0u)
            << "the chain was read off a held tracker: the share was taken as unknown and a download tried";
        EXPECT_EQ(node.m_version_best_lock_busy.load(), 1u) << "the busy tracker was not counted";
        EXPECT_TRUE(node.sent_hashes.empty()) << "a request went out with the tracker held";

        // Still held for a few retry steps: each one counted, nothing read or sent.
        const auto step = TestNode::VERSION_BEST_RETRY_STEP;
        run_until(ioc, [&] { return node.m_version_best_lock_busy.load() >= 3; }, 40 * step);
        EXPECT_GE(node.m_version_best_lock_busy.load(), 3u) << "the check did not run again while held";
        EXPECT_EQ(node.m_stops_lock_busy.load(), 0u);
        EXPECT_TRUE(node.sent_hashes.empty());
        hold.release();
    }
    ASSERT_TRUE(run_until(ioc, [&] { return !node.sent_hashes.empty(); }, std::chrono::seconds(5)))
        << "the handshake's best share was dropped: never asked for after the tracker freed";
    ASSERT_EQ(node.sent_hashes.size(), 1u);
    EXPECT_EQ(node.sent_hashes[0], std::vector<uint256>{best});
    EXPECT_EQ(node.m_version_best_retry_gave_up.load(), 0u);
    EXPECT_EQ(node.m_stops_lock_busy.load(), 0u);
    node.m_peers.clear();
}

// (5) A tracker held for longer than the retries last: the check gives up after
// VERSION_BEST_MAX_RETRIES re-runs, VERSION_BEST_RETRY_STEP apart, counted
// once in m_version_best_retry_gave_up; nothing is asked for and nothing is
// left scheduled.
TEST(DgbIngestLockDiscipline, TheHandshakeRetryGivesUpAtItsBound)
{
    QuietLog quiet;
    SocketPeer sp;                     // outlives the node
    boost::asio::io_context ioc;       // the node's IO thread; outlives it
    TestNode node;
    node.m_context = &ioc;

    const auto max_retries = static_cast<uint64_t>(TestNode::VERSION_BEST_MAX_RETRIES);
    const auto step = TestNode::VERSION_BEST_RETRY_STEP;
    std::chrono::steady_clock::duration took{};
    {
        Holder hold(node);
        const auto t0 = std::chrono::steady_clock::now();
        handshake(node, sp, H(0x5201), 0x1201);
        run_until(ioc, [&] { return node.m_version_best_retry_gave_up.load() > 0; },
                  std::chrono::seconds(10) + static_cast<long>(max_retries) * step * 4);
        took = std::chrono::steady_clock::now() - t0;
        // A few steps more, still held: no further try.
        run_until(ioc, [] { return false; }, 4 * step);
        hold.release();
    }
    EXPECT_EQ(node.m_version_best_retry_gave_up.load(), 1u) << "the retries never gave up";
    EXPECT_EQ(node.m_version_best_lock_busy.load(), max_retries + 1)
        << "the first try and each re-run, all busy";
    EXPECT_GE(took, static_cast<long>(max_retries) * step) << "the re-runs were not a step apart";
    EXPECT_TRUE(node.sent_hashes.empty());
    EXPECT_EQ(ioc.run_for(std::chrono::milliseconds(200)), 0u) << "a retry is still scheduled after giving up";
    EXPECT_TRUE(node.sent_hashes.empty()) << "a given-up check still asked for the share";
    node.m_peers.clear();
}

// (6) Handshakes while another thread keeps adding to the chain under the
// exclusive lock, as think() and clean_tracker() change it. No handshake
// reads the chain unguarded (a ThreadSanitizer build of this target reports
// the race on the unguarded read), and none is dropped: once the writer stops,
// every best share has been asked for or its check counted as given up.
TEST(DgbIngestLockDiscipline, HandshakesReadNoChainAWriterIsChanging)
{
    QuietLog quiet;
    constexpr int N = 32;
    std::vector<std::unique_ptr<SocketPeer>> peers;   // outlive the node
    for (int i = 0; i < N; ++i)
        peers.push_back(std::make_unique<SocketPeer>());
    boost::asio::io_context ioc;                      // the node's IO thread; outlives it
    TestNode node;
    node.m_context = &ioc;
    node.m_tracker.add(var(mk(H(1), uint256(), 1)));

    std::atomic<bool> stop{false};
    std::atomic<uint64_t> added{0};
    std::thread writer([&] {
        uint64_t next = 2;
        while (!stop.load()) {
            {
                std::unique_lock<std::shared_mutex> l(node.m_tracker_mutex);
                for (int k = 0; k < 16 && next < 20000; ++k, ++next)
                    node.m_tracker.add(var(mk(H(next), H(next - 1), static_cast<uint32_t>(next))));
            }
            added.store(next);
            std::this_thread::yield();
        }
    });
    while (added.load() < 64)
        std::this_thread::yield();
    for (int i = 0; i < N; ++i)
        handshake(node, *peers[i], H(0x60000 + i), 0x2000 + i);
    stop.store(true);
    writer.join();

    const auto settled = [&] {
        return node.sent_hashes.size() + node.m_version_best_retry_gave_up.load() == static_cast<size_t>(N);
    };
    EXPECT_TRUE(run_until(ioc, settled, std::chrono::seconds(10)))
        << node.sent_hashes.size() << " asked for, " << node.m_version_best_retry_gave_up.load()
        << " given up, of " << N << " handshakes";
    for (size_t i = 0; i < node.sent_hashes.size(); ++i)
        EXPECT_EQ(node.sent_hashes[i].size(), 1u);
    node.m_peers.clear();
}

// (5) Source: handle_version reads no chain itself; the handshake check reads
// it only inside the scope of a read_tracker() guard, after the guard is
// tested, and calls download_shares and run_think only after that scope ends
// (download_shares takes the same lock itself), using download_shares'
// result. Comments, string literals and whitespace are ignored.
TEST(DgbIngestLockDiscipline, TheHandshakeCheckReadsTheChainOnlyInsideTheGuard)
{
    const std::string code = code_only(slurp(DGB_NODE_SRC));
    ASSERT_FALSE(code.empty()) << "cannot read " << DGB_NODE_SRC;

    const std::string hv = body_of(code, "NodeImpl::handle_version(");
    ASSERT_FALSE(hv.empty()) << "handle_version not found";
    EXPECT_EQ(count_of(hv, "m_chain->"), 0u) << "handle_version reads the chain itself";
    EXPECT_EQ(count_of(hv, "check_version_best_share("), 1u) << "handle_version does not hand the best share on";

    const std::string fn = body_of(code, "voidNodeImpl::check_version_best_share(");
    ASSERT_FALSE(fn.empty()) << "check_version_best_share not found";
    ASSERT_EQ(count_of(fn, "m_chain->"), 1u) << "one chain read expected";

    const size_t take = fn.find("=read_tracker();");
    ASSERT_NE(take, std::string::npos) << "no read_tracker() guard";
    // The guard's name and the block it lives in.
    const size_t name_end = take;
    size_t name_begin = name_end;
    while (name_begin > 0 && (std::isalnum(static_cast<unsigned char>(fn[name_begin - 1])) || fn[name_begin - 1] == '_'))
        --name_begin;
    std::string guard = fn.substr(name_begin, name_end - name_begin);
    if (guard.rfind("auto", 0) == 0)
        guard = guard.substr(4);
    ASSERT_FALSE(guard.empty());
    size_t open = std::string::npos;
    for (size_t i = take, depth = 0; i-- > 0;) {
        if (fn[i] == '}') ++depth;
        else if (fn[i] == '{') {
            if (depth == 0) { open = i; break; }
            --depth;
        }
    }
    ASSERT_NE(open, std::string::npos);
    const size_t close = match_brace(fn, open);
    ASSERT_NE(close, std::string::npos);
    ASSERT_NE(open, 0u) << "the guard lives for the whole function";

    const size_t read = fn.find("m_chain->");
    EXPECT_TRUE(read > take && read < close) << "the chain is read outside the guard's scope";
    const size_t tested = std::min(fn.find("if(" + guard + ")", take), fn.find("if(!" + guard + ")", take));
    EXPECT_TRUE(tested < read) << "the chain is read before the guard (" << guard << ") is tested";
    for (const char* call : {"download_shares(", "run_think("}) {
        const size_t at = fn.find(call);
        EXPECT_NE(at, std::string::npos) << call << " not called";
        EXPECT_GT(at, close) << call << " is called with the guard still held";
    }
    // download_shares returns false when its own stops build found the
    // tracker busy; the check must act on that, not drop it.
    const size_t dl = fn.find("download_shares(");
    ASSERT_NE(dl, std::string::npos);
    EXPECT_EQ(std::string(";{}").find(fn[dl - 1]), std::string::npos)
        << "download_shares' result is not used: a request abandoned on a busy tracker is dropped";
}

// (7) A share the chain already holds is never requested, and the hash is not
// left marked in flight; once the share is gone it is requested.
TEST(DgbIngestLockDiscipline, ADownloadOfAShareAlreadyHeldIsNotRequested)
{
    QuietLog quiet;
    SocketPeer sp;   // outlives the node
    TestNode node;
    node.m_tracker.add(var(mk(H(1), uint256(), 1)));
    node.m_tracker.add(var(mk(H(2), H(1), 2)));
    node.m_peers[1] = sp.peer;

    EXPECT_TRUE(node.download_shares(sp.peer, H(2)));
    EXPECT_TRUE(node.sent_hashes.empty()) << "a share the chain holds was requested";
    EXPECT_EQ(node.m_downloading_shares.count(H(2)), 0u) << "the hash stayed marked in flight";
    EXPECT_EQ(node.m_download_target_held.load(), 1u);

    node.m_tracker.chain.remove(H(2));
    EXPECT_TRUE(node.download_shares(sp.peer, H(2)));
    ASSERT_EQ(node.sent_hashes.size(), 1u) << "a missing share was not requested";
    EXPECT_EQ(node.sent_hashes[0], std::vector<uint256>{H(2)});
    EXPECT_EQ(node.m_download_target_held.load(), 1u);
    node.m_peers.clear();
}

// (8) The verified chain is empty when the compute phase counts it; a share is
// minted on another thread after the lock is released and before the IO phase
// runs. The IO phase acts on the empty count (no re-advert yet); the next cycle
// sees the share and schedules the re-advert.
TEST(DgbIngestLockDiscipline, TheThinkEpilogueActsOnTheCountsTakenUnderTheLock)
{
    QuietLog quiet;
    boost::asio::io_context ioc;   // the node's IO thread; outlives it
    TestNode node;
    node.m_context = &ioc;
    node.m_think_running.store(false);
    const auto cycle_done = [&] { return !node.m_think_running.load(); };

    node.run_think();
    drain_compute(node);   // counted under the lock, IO phase posted, not run
    std::thread mint([&] {
        std::unique_lock<std::shared_mutex> l(node.m_tracker_mutex);
        add_verified(node, H(0x7001), uint256());
    });
    mint.join();
    ASSERT_TRUE(node.m_think_running.load()) << "the IO phase must not have run yet";
    ASSERT_TRUE(run_until(ioc, cycle_done, std::chrono::seconds(10)));
    EXPECT_TRUE(node.m_verified_was_empty)
        << "the IO phase read the live tracker, not the counts its compute phase took";
    EXPECT_EQ(node.m_readvert_timer, nullptr);

    node.run_think();
    drain_compute(node);
    ASSERT_TRUE(run_until(ioc, cycle_done, std::chrono::seconds(10)));
    EXPECT_FALSE(node.m_verified_was_empty) << "the next cycle does not see the minted share";
    EXPECT_NE(node.m_readvert_timer, nullptr) << "the re-advert is not scheduled";
}

// (8) Each round a thread adds and removes a verified share under the
// exclusive lock while this thread runs the cycle's IO phase (an empty chain
// at the count, so the IO phase takes its no-best path). Nothing orders the
// two, so a read of the live tracker there is a race a ThreadSanitizer build
// reports. Logging stays on: the no-best warning's operands are evaluated only
// when the record is written.
TEST(DgbIngestLockDiscipline, AMintWhileTheThinkEpilogueRunsRacesNothing)
{
    boost::asio::io_context ioc;   // the node's IO thread; outlives it
    TestNode node;
    node.m_context = &ioc;
    node.m_think_running.store(false);

    for (int round = 0; round < 20; ++round) {
        node.run_think();
        drain_compute(node);
        std::atomic<bool> stop{false};
        std::thread mint([&] {
            for (int k = 0; k < 200 && !stop.load(); ++k) {
                std::unique_lock<std::shared_mutex> l(node.m_tracker_mutex);
                add_verified(node, H(0x8000 + k), uint256());
                drop_verified(node, H(0x8000 + k));
            }
        });
        const bool done = run_until(ioc, [&] { return !node.m_think_running.load(); },
                                    std::chrono::seconds(10));
        stop.store(true);
        mint.join();
        ASSERT_TRUE(done) << "round " << round;
    }
    EXPECT_TRUE(node.m_verified_was_empty) << "every mint was removed in the same hold";
    EXPECT_EQ(node.m_readvert_timer, nullptr);
}

// (8) Source: the IO phase run_think() posts to the io_context names no tracker
// member; what it knows of the verified chain arrives in verified_counts.
// Comments, string literals and whitespace are ignored.
TEST(DgbIngestLockDiscipline, TheThinkEpilogueReadsNoTrackerMember)
{
    const std::string code = code_only(slurp(DGB_NODE_SRC));
    ASSERT_FALSE(code.empty()) << "cannot read " << DGB_NODE_SRC;
    const std::string think = body_of(code, "voidNodeImpl::run_think(");
    ASSERT_FALSE(think.empty()) << "run_think not found";
    const size_t post = think.find("boost::asio::post(*m_context,[this,result=std::move(result)");
    ASSERT_NE(post, std::string::npos) << "the IO phase post not found";
    const size_t open = think.find('{', post);
    ASSERT_NE(open, std::string::npos);
    const size_t close = match_brace(think, open);
    ASSERT_NE(close, std::string::npos);
    const std::string captures = think.substr(post, open - post);
    const std::string io_phase = think.substr(open, close - open + 1);
    EXPECT_NE(captures.find("verified_counts"), std::string::npos) << "the counts are not handed to the IO phase";
    EXPECT_NE(io_phase.find("verified_counts"), std::string::npos) << "the IO phase does not use the counts";
    EXPECT_EQ(io_phase.find("m_tracker"), std::string::npos)
        << "the IO phase reads the tracker: " << io_phase.substr(io_phase.find("m_tracker"), 80);
    const size_t taken = think.find("verified_counts=");
    EXPECT_TRUE(taken != std::string::npos && taken < post) << "the counts are not taken before the IO phase";
}
