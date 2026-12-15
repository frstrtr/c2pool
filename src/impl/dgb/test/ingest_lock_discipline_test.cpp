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
//       one is not; held, nothing is read or asked for and the check is
//       parked, keyed by hash (two peers naming one share park one entry).
//       The IO phase of think() and of clean_tracker() runs the parked
//       checks again: a share the chain holds by then is not asked for, a
//       request whose stops build finds the tracker busy is parked again,
//       and a busy drain keeps every entry, as does a drain with no peers.
//       An entry waits on a live peer that named it: a later namer leaving
//       does not end it. Its age is its last naming; a re-park from the
//       drain keeps it. At kDownloadRetryPendingCap entries those whose peer
//       has gone go first, then the oldest; the drain drops an entry whose
//       peer has gone; all of it is counted;
//   (6) the same under a thread that keeps changing the chain under the
//       exclusive lock: no handshake reads it unguarded (a ThreadSanitizer
//       build reports the race otherwise) and none is dropped;
//   (7) download_shares asks for no share the chain already holds;
//   (8) run_think()'s IO phase reads the verified chain only through the
//       counts its compute phase took under the lock: a share minted after
//       the unlock is seen by the next cycle, a mint while the IO phase runs
//       races nothing, and neither IO phase (think(), clean_tracker()) names
//       the tracker or the chain;
//   (9) a downloaded reply hands its shares to the batch once: the reply
//       frees none of them, phase 2 adopts the new one (the same object)
//       and the batch frees only the duplicate.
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
            if (on_send)
                on_send();
        };
    }

    // What each request the share getter was given asked for, in order.
    std::vector<std::vector<uint256>> sent_hashes;
    std::vector<std::vector<uint256>> sent_stops;
    // Run after each request is recorded (download_shares has released the
    // tracker lock by then).
    std::function<void()> on_send;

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
    using dgb::NodeImpl::m_download_retry_pending;
    using dgb::NodeImpl::kDownloadRetryPendingCap;
    using dgb::NodeImpl::m_download_busy_deferrals;
    using dgb::NodeImpl::m_download_retry_dropped;
    using dgb::NodeImpl::m_download_retry_peer_gone;
    using dgb::NodeImpl::m_download_target_held;
    using dgb::NodeImpl::m_think_pool;
    using dgb::NodeImpl::m_think_running;
    using dgb::NodeImpl::m_clean_running;
    using dgb::NodeImpl::clean_tracker;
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

// Runs `ioc` (the node's IO thread) until `done()` or `limit`.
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

// One think() cycle with `ioc` as the node's IO thread: the compute phase on
// the compute thread, then its IO phase here. False if it did not end.
bool think_cycle(TestNode& node, boost::asio::io_context& ioc)
{
    node.m_context = &ioc;
    node.m_think_running.store(false);
    node.run_think();
    drain_compute(node);
    const bool ended = run_until(ioc, [&] { return !node.m_think_running.load(); }, std::chrono::seconds(10));
    node.m_think_running.store(true);   // the fixture's state: no further cycle
    return ended;
}

// One clean_tracker() cycle, as think_cycle.
bool clean_cycle(TestNode& node, boost::asio::io_context& ioc)
{
    node.m_context = &ioc;
    node.m_think_running.store(false);
    node.m_clean_running.store(false);
    node.clean_tracker();
    drain_compute(node);
    const bool ended = run_until(ioc, [&] { return !node.m_clean_running.load(); }, std::chrono::seconds(10));
    node.m_think_running.store(true);
    return ended;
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

// The body of the lambda posted by `post` inside the function `head`, or "".
std::string io_phase_of(const std::string& code, const std::string& head, const std::string& post)
{
    const std::string fn = body_of(code, head);
    const size_t at = fn.find(post);
    if (at == std::string::npos) return {};
    const size_t open = fn.find('{', at);
    const size_t close = open == std::string::npos ? open : match_brace(fn, open);
    if (close == std::string::npos) return {};
    return fn.substr(open, close - open + 1);
}

// Where `s` names the tracker or the chain (m_tracker, m_chain, a tracker()
// call that is not part of a longer name), or npos.
size_t names_tracker(const std::string& s)
{
    size_t first = std::min(s.find("m_tracker"), s.find("m_chain"));
    for (size_t at = s.find("tracker()"); at != std::string::npos; at = s.find("tracker()", at + 1)) {
        const char before = at == 0 ? ' ' : s[at - 1];
        if (!std::isalnum(static_cast<unsigned char>(before)) && before != '_') {
            first = std::min(first, at);
            break;
        }
    }
    return first;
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
    std::atomic<size_t> holds{0};  // times the other thread held the lock
    std::atomic<size_t> missed{0}; // times it found the lock held (by phase 2)
    std::vector<size_t> seen;      // the chain size at each hold (read after join)
    std::thread compute([&] {
        while (!done.load()) {
            {
                std::unique_lock<std::shared_mutex> l(node.m_tracker_mutex, std::try_to_lock);
                if (l.owns_lock()) {
                    seen.push_back(node.m_tracker.chain.size());
                    holds.fetch_add(1);
                } else {
                    missed.fetch_add(1);
                }
            }
            std::this_thread::yield();
        }
    });
    // Waits until the other thread has held the lock once more than `n`
    // times; false after 10 s.
    const auto held_after = [&](size_t n) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (holds.load() <= n) {
            if (std::chrono::steady_clock::now() > deadline)
                return false;
            std::this_thread::yield();
        }
        return true;
    };
    // The other thread is running and has held the lock before the batch
    // starts. It keeps trying while the batch is added, unless the host does
    // not schedule it then: such a run checks no instant inside the batch
    // (`missed` in the message below says how often it found phase 2 holding).
    const bool started = held_after(0);
    // Phase 2 on this thread (the IO thread); a batch deferred because the
    // other thread held the lock at that instant is taken back and retried.
    for (int tries = 0; started && tries < 10000; ++tries) {
        node.processing_shares_phase2(batch, NetService{});
        if (node.m_pending_adds.empty())
            break;
        batch = std::move(*node.m_pending_adds.back().data);
        node.m_pending_adds.pop_back();
    }
    // And it holds the lock once after the batch.
    const bool after = started && held_after(holds.load());
    done.store(true);
    compute.join();
    ASSERT_TRUE(started) << "the other thread never took the tracker lock";
    ASSERT_TRUE(after) << "the other thread did not take the tracker lock after the batch";

    ASSERT_TRUE(node.m_pending_adds.empty()) << "the batch was never admitted";
    ASSERT_EQ(node.m_tracker.chain.size(), N);
    ASSERT_FALSE(seen.empty());
    EXPECT_EQ(seen.front(), 0u) << "the first hold was not before the batch";
    EXPECT_EQ(seen.back(), N) << "the last hold was not after the batch";
    size_t partial = 0, example = 0;
    for (size_t n : seen)
        if (n != 0 && n != N) {
            ++partial;
            example = n;
        }
    EXPECT_EQ(partial, 0u) << "the other thread held the tracker lock with " << example << " of the "
                           << N << " shares added (" << partial << " of " << seen.size()
                           << " holds; found it held " << missed.load() << " times)";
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
        r.owned().m_items.push_back(var(mk(hash, prev, 10)));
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

// (9) The download callback moves the reply's shares into the batch and
// clears the reply: the reply frees none of them, phase 2 adopts the new
// share (the same object) and the batch frees only the duplicate.
TEST(DgbIngestLockDiscipline, AReplyHandsItsSharesToTheBatchOnce)
{
    QuietLog quiet;
    SocketPeer sp;   // outlives the node
    TestNode node;
    boost::asio::io_context ioc;
    auto* original = mk(H(0x30), uint256(), 1);
    node.m_tracker.add(var(original));
    node.m_peers[1] = sp.peer;
    node.download_shares(sp.peer, H(0x31));
    ASSERT_EQ(node.m_pending_share_reqs.size(), 1u);
    const uint256 req = node.m_pending_share_reqs.begin()->first;

    const auto destroyed = [] {
        return dgb::orphan_share_destroy_counter().load(std::memory_order_relaxed);
    };
    const uint64_t before = destroyed();
    auto* fresh = mk(H(0x31), H(0x30), 2);
    node.m_context = &ioc;   // phase 2 runs here
    {
        dgb::ShareReplyData r;
        r.owned().m_items.push_back(var(fresh));
        r.owned().m_items.push_back(var(mk(H(0x30), uint256(), 1)));   // a duplicate, oldest
        node.m_share_getter.got_response(req, r);
    }
    EXPECT_EQ(destroyed() - before, 0u) << "the reply freed shares it had handed to the batch";

    const bool done = run_until(ioc, [&] { return destroyed() - before >= 1; }, std::chrono::seconds(10));
    EXPECT_TRUE(done) << "phase 2 did not run";
    EXPECT_EQ(destroyed() - before, 1u) << "only the duplicate is the batch's to free";
    ASSERT_TRUE(node.m_tracker.chain.contains(H(0x31)));
    EXPECT_EQ(dgb::share_ptr_id(node.m_tracker.chain.get_share(H(0x31))), static_cast<const void*>(fresh));
    EXPECT_EQ(node.m_tracker.chain.get_share(H(0x31)).prev_hash(), H(0x30));
    EXPECT_EQ(dgb::share_ptr_id(node.m_tracker.chain.get_share(H(0x30))), static_cast<const void*>(original));
    node.m_context = &idle_context();
    node.m_peers.clear();
}

// (5) The handshake's best share, tracker free: an unknown share is asked for
// at once and nothing is parked; a known one is not asked for.
TEST(DgbIngestLockDiscipline, AHandshakeBestShareIsCheckedAtOnceWhenTheTrackerIsFree)
{
    QuietLog quiet;
    SocketPeer unknown_sp, known_sp;   // outlive the node
    TestNode node;
    node.m_tracker.add(var(mk(H(1), uint256(), 1)));
    node.m_tracker.add(var(mk(H(2), H(1), 2)));

    const uint256 unknown = H(0x5001);
    handshake(node, unknown_sp, unknown, 0x1001);
    ASSERT_EQ(node.sent_hashes.size(), 1u) << "the unknown best share was not asked for";
    EXPECT_EQ(node.sent_hashes[0], std::vector<uint256>{unknown});

    handshake(node, known_sp, H(2), 0x1002);
    EXPECT_EQ(node.sent_hashes.size(), 1u) << "a known best share was asked for";
    EXPECT_EQ(node.m_downloading_shares.count(H(2)), 0u);

    EXPECT_TRUE(node.m_download_retry_pending.empty()) << "a check was parked with the tracker free";
    EXPECT_EQ(node.m_download_busy_deferrals.load(), 0u);
    EXPECT_EQ(node.m_stops_lock_busy.load(), 0u);
    node.m_peers.clear();
}

// (5) Tracker held by another thread at the handshake: nothing is read (no
// download is tried, so no stops build is abandoned either) or asked for; the
// check is parked and counted. The next think() IO phase asks for the share
// and empties the queue.
TEST(DgbIngestLockDiscipline, ABusyHandshakeIsParkedAndAskedForInTheNextThinkIOPhase)
{
    QuietLog quiet;
    SocketPeer sp;                     // outlives the node
    boost::asio::io_context ioc;       // the node's IO thread; outlives it
    TestNode node;

    const uint256 best = H(0x5101);
    {
        Holder hold(node);
        handshake(node, sp, best, 0x1101);
        hold.release();
    }
    EXPECT_EQ(node.m_stops_lock_busy.load(), 0u)
        << "the chain was read off a held tracker: the share was taken as unknown and a download tried";
    EXPECT_EQ(node.m_download_busy_deferrals.load(), 1u) << "the busy tracker was not counted";
    EXPECT_TRUE(node.sent_hashes.empty()) << "a request went out with the tracker held";
    ASSERT_EQ(node.m_download_retry_pending.count(best), 1u) << "the check was dropped, not parked";

    ASSERT_TRUE(think_cycle(node, ioc));
    ASSERT_EQ(node.sent_hashes.size(), 1u) << "think()'s IO phase did not ask for the parked share";
    EXPECT_EQ(node.sent_hashes[0], std::vector<uint256>{best});
    EXPECT_TRUE(node.m_download_retry_pending.empty());
    EXPECT_EQ(node.m_download_retry_dropped.load(), 0u);
    EXPECT_EQ(node.m_download_retry_peer_gone.load(), 0u);
    node.m_peers.clear();
}

// (5) The same through clean_tracker(): its IO phase, every clean tick, asks
// for a parked share even when no think() cycle runs.
TEST(DgbIngestLockDiscipline, ABusyHandshakeIsAskedForInTheNextCleanIOPhase)
{
    QuietLog quiet;
    SocketPeer sp;                     // outlives the node
    boost::asio::io_context ioc;       // the node's IO thread; outlives it
    TestNode node;

    const uint256 best = H(0x5201);
    {
        Holder hold(node);
        handshake(node, sp, best, 0x1201);
        hold.release();
    }
    ASSERT_EQ(node.m_download_retry_pending.count(best), 1u) << "the check was dropped, not parked";
    EXPECT_TRUE(node.sent_hashes.empty());

    ASSERT_TRUE(clean_cycle(node, ioc));
    ASSERT_EQ(node.sent_hashes.size(), 1u) << "clean_tracker()'s IO phase did not ask for the parked share";
    EXPECT_EQ(node.sent_hashes[0], std::vector<uint256>{best});
    EXPECT_TRUE(node.m_download_retry_pending.empty());
    node.m_peers.clear();
}

// (5) Two peers name the same best share while the tracker is held: one entry
// (both parks counted) and one request at the drain.
TEST(DgbIngestLockDiscipline, TwoPeersNamingOneBestShareParkOneEntry)
{
    QuietLog quiet;
    SocketPeer a, b;                   // outlive the node
    boost::asio::io_context ioc;       // the node's IO thread; outlives it
    TestNode node;

    const uint256 best = H(0x5301);
    {
        Holder hold(node);
        handshake(node, a, best, 0x1301);
        handshake(node, b, best, 0x1302);
        hold.release();
    }
    EXPECT_EQ(node.m_download_busy_deferrals.load(), 2u);
    ASSERT_EQ(node.m_download_retry_pending.size(), 1u) << "one share parked twice";

    ASSERT_TRUE(think_cycle(node, ioc));
    ASSERT_EQ(node.sent_hashes.size(), 1u);
    EXPECT_EQ(node.sent_hashes[0], std::vector<uint256>{best});
    EXPECT_TRUE(node.m_download_retry_pending.empty());
    node.m_peers.clear();
}

// (5) The queue is bounded, and its age is the park order, not the hash order:
// with the tracker held, kDownloadRetryPendingCap checks are parked in
// descending hash order, the first one is named again (it becomes the newest),
// and 3 more are parked. The 3 oldest that were not named again are dropped
// and counted; the one named again is kept, and only the kept ones are asked
// for at the drain.
TEST(DgbIngestLockDiscipline, TheParkedQueueDropsItsOldestAtTheCap)
{
    QuietLog quiet;
    SocketPeer sp;                     // outlives the node
    boost::asio::io_context ioc;       // the node's IO thread; outlives it
    TestNode node;
    node.m_peers[1] = sp.peer;

    const size_t cap = TestNode::kDownloadRetryPendingCap;
    ASSERT_EQ(cap, 256u);
    const auto nth = [](size_t i) { return H(0x90000 - i); };   // park order i: descending hashes
    {
        Holder hold(node);
        for (size_t i = 0; i < cap; ++i)
            node.check_version_best_share(sp.peer, nth(i));
        node.check_version_best_share(sp.peer, nth(0));   // named again: now the newest
        for (size_t i = cap; i < cap + 3; ++i)
            node.check_version_best_share(sp.peer, nth(i));
        hold.release();
    }
    EXPECT_EQ(node.m_download_busy_deferrals.load(), cap + 4);
    EXPECT_EQ(node.m_download_retry_dropped.load(), 3u) << "the drops at the cap were not counted";
    EXPECT_EQ(node.m_download_retry_peer_gone.load(), 0u);
    ASSERT_EQ(node.m_download_retry_pending.size(), cap) << "the queue grew past its cap";
    EXPECT_EQ(node.m_download_retry_pending.count(nth(0)), 1u)
        << "the entry named again was dropped: naming it again did not make it the newest";
    for (size_t i = 1; i < 4; ++i)
        EXPECT_EQ(node.m_download_retry_pending.count(nth(i)), 0u) << "entry " << i << " (one of the oldest) kept";
    for (size_t i = 4; i < cap + 3; ++i)
        EXPECT_EQ(node.m_download_retry_pending.count(nth(i)), 1u) << "entry " << i << " dropped, not the oldest";

    ASSERT_TRUE(think_cycle(node, ioc));
    EXPECT_EQ(node.sent_hashes.size(), cap);
    for (const auto& sent : node.sent_hashes)
        for (size_t i = 1; i < 4; ++i)
            EXPECT_NE(sent, std::vector<uint256>{nth(i)}) << "a dropped entry was asked for";
    EXPECT_TRUE(node.m_download_retry_pending.empty());
    node.m_peers.clear();
}

// (5) At the cap, room comes first from entries whose peer has gone: one such
// entry, parked last (the newest), is dropped and counted as gone, and the
// oldest live entry is kept.
TEST(DgbIngestLockDiscipline, AnExpiredEntryIsEvictedBeforeALiveOlderOne)
{
    QuietLog quiet;
    SocketPeer stays;                  // outlives the node
    auto leaves = std::make_unique<SocketPeer>();
    TestNode node;
    node.m_peers[1] = stays.peer;

    const size_t cap = TestNode::kDownloadRetryPendingCap;
    const auto nth = [](size_t i) { return H(0xa0000 - i); };
    const uint256 gone_hash = H(0xb0001);
    const uint256 next_hash = H(0xb0002);
    {
        Holder hold(node);
        for (size_t i = 0; i + 1 < cap; ++i)
            node.check_version_best_share(stays.peer, nth(i));
        node.check_version_best_share(leaves->peer, gone_hash);
        ASSERT_EQ(node.m_download_retry_pending.size(), cap);
        leaves.reset();
        node.check_version_best_share(stays.peer, next_hash);
        hold.release();
    }
    EXPECT_EQ(node.m_download_retry_pending.count(gone_hash), 0u) << "the entry whose peer had gone was kept";
    EXPECT_EQ(node.m_download_retry_peer_gone.load(), 1u) << "the entry whose peer had gone was not counted as such";
    EXPECT_EQ(node.m_download_retry_dropped.load(), 0u) << "a live entry was dropped while one whose peer had gone was there";
    EXPECT_EQ(node.m_download_retry_pending.count(nth(0)), 1u) << "the oldest live entry was dropped";
    EXPECT_EQ(node.m_download_retry_pending.count(next_hash), 1u);
    EXPECT_EQ(node.m_download_retry_pending.size(), cap);
    node.m_peers.clear();
}

// (5) Two peers name one share; the later one leaves. The entry keeps waiting
// on the earlier, still connected peer and is asked for at the drain. An entry
// whose peer has gone is taken over by the next peer naming it.
TEST(DgbIngestLockDiscipline, AnEarlierNamerSurvivesTheLaterNamerLeaving)
{
    QuietLog quiet;
    SocketPeer first;                  // outlives the node
    auto later = std::make_unique<SocketPeer>();
    auto gone = std::make_unique<SocketPeer>();
    TestNode node;
    node.m_peers[1] = first.peer;

    const uint256 x = H(0x5701), y = H(0x5702);
    {
        Holder hold(node);
        node.check_version_best_share(first.peer, x);
        node.check_version_best_share(later->peer, x);
        node.check_version_best_share(gone->peer, y);
        gone.reset();
        node.check_version_best_share(first.peer, y);   // y's peer has gone: first takes it over
        hold.release();
    }
    later.reset();
    ASSERT_EQ(node.m_download_retry_pending.size(), 2u);

    node.run_download_retries();
    EXPECT_EQ(node.m_download_retry_peer_gone.load(), 0u)
        << "a check was dropped as gone while a peer naming it is still connected";
    ASSERT_EQ(node.sent_hashes.size(), 2u);
    EXPECT_NE(std::find(node.sent_hashes.begin(), node.sent_hashes.end(), std::vector<uint256>{x}),
              node.sent_hashes.end()) << "the share the earlier peer named was not asked for";
    EXPECT_NE(std::find(node.sent_hashes.begin(), node.sent_hashes.end(), std::vector<uint256>{y}),
              node.sent_hashes.end()) << "the entry was not taken over by the next peer naming it";
    EXPECT_TRUE(node.m_download_retry_pending.empty());
    node.m_peers.clear();
}

// (5) A drain whose request finds the tracker busy at the stops build parks
// the share again with the age it had: after the first request goes out,
// another thread takes the lock, and the second share's stops build is
// abandoned. Its entry comes back with its old seq, not a new one.
TEST(DgbIngestLockDiscipline, ADrainReParkKeepsItsAge)
{
    QuietLog quiet;
    SocketPeer sp;   // outlives the node
    TestNode node;
    node.m_peers[1] = sp.peer;

    const uint256 x = H(0x5801), y = H(0x5802);
    {
        Holder hold(node);
        node.check_version_best_share(sp.peer, x);
        node.check_version_best_share(sp.peer, y);
        hold.release();
    }
    const uint64_t seq_x = node.m_download_retry_pending.find(x)->second.seq;
    const uint64_t seq_y = node.m_download_retry_pending.find(y)->second.seq;
    ASSERT_NE(seq_x, seq_y);

    std::unique_ptr<Holder> late;   // takes the lock once the first request is out
    node.on_send = [&] {
        if (!late)
            late = std::make_unique<Holder>(node);
    };
    node.run_download_retries();
    node.on_send = nullptr;
    late.reset();

    ASSERT_EQ(node.sent_hashes.size(), 1u);
    const uint256 sent = node.sent_hashes[0][0];
    const uint256 reparked = sent == x ? y : x;
    ASSERT_EQ(node.m_download_retry_pending.size(), 1u) << "the abandoned request was not parked again";
    ASSERT_EQ(node.m_download_retry_pending.count(reparked), 1u);
    EXPECT_EQ(node.m_download_retry_pending.find(reparked)->second.seq, reparked == x ? seq_x : seq_y)
        << "the re-park took a new age: a check that keeps meeting a busy tracker would never be the oldest";
    EXPECT_EQ(node.m_stops_lock_busy.load(), 1u);
    EXPECT_EQ(node.m_download_busy_deferrals.load(), 3u) << "two parks and the re-park";
    node.m_peers.clear();
}

// (5) A parked check whose peer has gone by the drain is dropped there and
// counted, not asked for, even when the drain finds the tracker busy (the
// live entry is kept then); another peer's parked check is asked for once the
// tracker is free.
TEST(DgbIngestLockDiscipline, AParkedCheckWhosePeerLeftIsDroppedAtTheDrain)
{
    QuietLog quiet;
    SocketPeer stays;                  // outlives the node
    auto leaves = std::make_unique<SocketPeer>();
    boost::asio::io_context ioc;       // the node's IO thread; outlives it
    TestNode node;
    node.m_peers[1] = stays.peer;

    const std::weak_ptr<dgb::NodeImpl::peer_t> gone = leaves->peer;
    {
        Holder hold(node);
        node.check_version_best_share(leaves->peer, H(0x5401));
        node.check_version_best_share(stays.peer, H(0x5402));
        leaves.reset();
        ASSERT_TRUE(gone.expired()) << "the leaving peer is still held elsewhere";
        node.run_download_retries();   // busy
        hold.release();
    }
    EXPECT_EQ(node.m_download_retry_peer_gone.load(), 1u) << "the busy drain did not drop the check whose peer had gone";
    ASSERT_EQ(node.m_download_retry_pending.size(), 1u);
    EXPECT_EQ(node.m_download_retry_pending.count(H(0x5402)), 1u) << "the busy drain dropped the live check";
    EXPECT_TRUE(node.sent_hashes.empty());

    ASSERT_TRUE(think_cycle(node, ioc));
    ASSERT_EQ(node.sent_hashes.size(), 1u) << "a check whose peer had gone was asked for";
    EXPECT_EQ(node.sent_hashes[0], std::vector<uint256>{H(0x5402)});
    EXPECT_EQ(node.m_download_retry_peer_gone.load(), 1u);
    EXPECT_TRUE(node.m_download_retry_pending.empty());
    node.m_peers.clear();
}

// (5) A drain with no peers keeps the queue as it is: no entry dropped, no
// counter moved, nothing sent.
TEST(DgbIngestLockDiscipline, ADrainWithNoPeersKeepsTheQueue)
{
    QuietLog quiet;
    SocketPeer sp;   // outlives the node; never one of the node's peers
    TestNode node;

    {
        Holder hold(node);
        node.check_version_best_share(sp.peer, H(0x5901));
        node.check_version_best_share(sp.peer, H(0x5902));
        hold.release();
    }
    ASSERT_TRUE(node.m_peers.empty());
    ASSERT_EQ(node.m_download_retry_pending.size(), 2u);
    const uint64_t busy = node.m_download_busy_deferrals.load();

    node.run_download_retries();
    EXPECT_EQ(node.m_download_retry_pending.size(), 2u) << "a drain with no peers dropped parked checks";
    EXPECT_EQ(node.m_download_busy_deferrals.load(), busy);
    EXPECT_EQ(node.m_download_retry_dropped.load(), 0u);
    EXPECT_EQ(node.m_download_retry_peer_gone.load(), 0u);
    EXPECT_EQ(node.m_stops_lock_busy.load(), 0u);
    EXPECT_TRUE(node.sent_hashes.empty());
}

// (5) The tracker is free when the check reads it and held when the stops are
// built (another thread took it between the two): download_shares returns
// false, request_or_park parks the share, and the next IO phase asks for it.
TEST(DgbIngestLockDiscipline, AStopsBuildFoundBusyParksTheShareForTheDrain)
{
    QuietLog quiet;
    SocketPeer sp;                     // outlives the node
    boost::asio::io_context ioc;       // the node's IO thread; outlives it
    TestNode node;
    node.m_peers[1] = sp.peer;

    const uint256 best = H(0x5501);
    {
        Holder hold(node);
        node.request_or_park(sp.peer, best);
        hold.release();
    }
    EXPECT_EQ(node.m_stops_lock_busy.load(), 1u) << "the stops build was not tried";
    EXPECT_TRUE(node.sent_hashes.empty());
    ASSERT_EQ(node.m_download_retry_pending.count(best), 1u)
        << "the request abandoned on a busy tracker was dropped, not parked";
    EXPECT_EQ(node.m_download_busy_deferrals.load(), 1u);

    ASSERT_TRUE(think_cycle(node, ioc));
    ASSERT_EQ(node.sent_hashes.size(), 1u);
    EXPECT_EQ(node.sent_hashes[0], std::vector<uint256>{best});
    EXPECT_TRUE(node.m_download_retry_pending.empty());
    node.m_peers.clear();
}

// (5) A drain that finds the tracker busy keeps every entry and counts the
// cycle; a free drain does not ask for a share the chain has come to hold.
TEST(DgbIngestLockDiscipline, ABusyDrainKeepsTheQueueAndAHeldShareIsNotAskedFor)
{
    QuietLog quiet;
    SocketPeer sp;   // outlives the node
    TestNode node;
    node.m_peers[1] = sp.peer;

    {
        Holder hold(node);
        node.check_version_best_share(sp.peer, H(0x5601));
        node.check_version_best_share(sp.peer, H(0x5602));
        node.run_download_retries();
        hold.release();
    }
    EXPECT_EQ(node.m_download_retry_pending.size(), 2u) << "a busy drain dropped parked checks";
    EXPECT_EQ(node.m_download_busy_deferrals.load(), 3u) << "two parks and one busy drain";
    EXPECT_TRUE(node.sent_hashes.empty()) << "a busy drain asked for a share";

    node.m_tracker.add(var(mk(H(0x5601), uint256(), 1)));
    node.run_download_retries();
    ASSERT_EQ(node.sent_hashes.size(), 1u);
    EXPECT_EQ(node.sent_hashes[0], std::vector<uint256>{H(0x5602)}) << "a share the chain holds was asked for";
    EXPECT_EQ(node.m_download_target_held.load(), 0u) << "the held share reached download_shares";
    EXPECT_TRUE(node.m_download_retry_pending.empty());
    node.m_peers.clear();
}

// (6) Handshakes, each followed by a drain, while another thread keeps adding
// to the chain under the exclusive lock, as think() and clean_tracker() change
// it. Neither reads the chain unguarded (a ThreadSanitizer build of this
// target reports the race on an unguarded read), and no check is dropped:
// each best share is asked for at once or parked, and a drain once the writer
// stops asks for every parked one.
TEST(DgbIngestLockDiscipline, HandshakesReadNoChainAWriterIsChanging)
{
    QuietLog quiet;
    constexpr int N = 32;
    std::vector<std::unique_ptr<SocketPeer>> peers;   // outlive the node
    for (int i = 0; i < N; ++i)
        peers.push_back(std::make_unique<SocketPeer>());
    TestNode node;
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
    for (int i = 0; i < N; ++i) {
        handshake(node, *peers[i], H(0x60000 + i), 0x2000 + i);
        node.run_download_retries();
    }
    stop.store(true);
    writer.join();

    EXPECT_EQ(node.sent_hashes.size() + node.m_download_retry_pending.size(), static_cast<size_t>(N))
        << node.sent_hashes.size() << " asked for, " << node.m_download_retry_pending.size()
        << " parked, of " << N << " handshakes";
    node.run_download_retries();
    EXPECT_EQ(node.sent_hashes.size(), static_cast<size_t>(N)) << "a parked check was not asked for";
    EXPECT_TRUE(node.m_download_retry_pending.empty());
    for (size_t i = 0; i < node.sent_hashes.size(); ++i)
        EXPECT_EQ(node.sent_hashes[i].size(), 1u);
    node.m_peers.clear();
}

// (5) Source: handle_version reads no chain itself. The handshake check and
// the drain read it only inside the scope of a read_tracker() guard, after the
// guard is tested, and act only after that scope ends (download_shares takes
// the same lock itself). Neither calls download_shares directly: they go
// through request_or_park, which parks on its false. A busy check parks.
// Comments, string literals and whitespace are ignored.
TEST(DgbIngestLockDiscipline, TheHandshakeCheckReadsTheChainOnlyInsideTheGuard)
{
    const std::string code = code_only(slurp(DGB_NODE_SRC));
    ASSERT_FALSE(code.empty()) << "cannot read " << DGB_NODE_SRC;

    const std::string hv = body_of(code, "NodeImpl::handle_version(");
    ASSERT_FALSE(hv.empty()) << "handle_version not found";
    EXPECT_EQ(count_of(hv, "m_chain"), 0u) << "handle_version reads the chain itself";
    EXPECT_EQ(count_of(hv, "check_version_best_share("), 1u) << "handle_version does not hand the best share on";

    struct Fn { const char* head; std::vector<const char*> after; };
    for (const Fn& f : {Fn{"voidNodeImpl::check_version_best_share(", {"defer_tracker_busy(", "request_or_park(", "run_think("}},
                        Fn{"voidNodeImpl::run_download_retries(", {"request_or_park("}}}) {
        SCOPED_TRACE(f.head);
        const std::string fn = body_of(code, f.head);
        ASSERT_FALSE(fn.empty()) << "not found";
        ASSERT_EQ(count_of(fn, "m_chain"), 1u) << "one chain read expected";
        EXPECT_EQ(count_of(fn, "download_shares("), 0u) << "download_shares called directly: its false is not parked";

        const size_t take = fn.find("=read_tracker();");
        ASSERT_NE(take, std::string::npos) << "no read_tracker() guard";
        // The guard's name and the block it lives in.
        size_t name_begin = take;
        while (name_begin > 0 && (std::isalnum(static_cast<unsigned char>(fn[name_begin - 1])) || fn[name_begin - 1] == '_'))
            --name_begin;
        std::string guard = fn.substr(name_begin, take - name_begin);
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

        const size_t read = fn.find("m_chain");
        EXPECT_TRUE(read > take && read < close) << "the chain is read outside the guard's scope";
        const size_t tested = std::min(fn.find("if(" + guard + ")", take), fn.find("if(!" + guard + ")", take));
        EXPECT_TRUE(tested < read) << "the chain is read before the guard (" << guard << ") is tested";
        for (const char* call : f.after) {
            const size_t at = fn.find(call);
            EXPECT_NE(at, std::string::npos) << call << " not called";
            EXPECT_GT(at, close) << call << " is called with the guard still held";
        }
    }

    // request_or_park acts on download_shares' false: it parks the share.
    const std::string rp = body_of(code, "voidNodeImpl::request_or_park(");
    ASSERT_FALSE(rp.empty()) << "request_or_park not found";
    const size_t dl = rp.find("if(!download_shares(");
    ASSERT_NE(dl, std::string::npos) << "download_shares' result is not tested";
    EXPECT_NE(rp.find("defer_tracker_busy(", dl), std::string::npos)
        << "a request abandoned on a busy tracker is not parked";
}

// (5) Source: the IO phases of both run_think() and clean_tracker() run the
// parked checks again. Comments, string literals and whitespace are ignored.
TEST(DgbIngestLockDiscipline, TheParkedChecksAreDrainedInBothIOPhases)
{
    const std::string code = code_only(slurp(DGB_NODE_SRC));
    ASSERT_FALSE(code.empty()) << "cannot read " << DGB_NODE_SRC;
    const std::string think = io_phase_of(code, "voidNodeImpl::run_think(",
                                          "boost::asio::post(*m_context,[this,result=std::move(result)");
    const std::string clean = io_phase_of(code, "voidNodeImpl::clean_tracker(",
                                          "boost::asio::post(*m_context,[this,clean_best_changed");
    ASSERT_FALSE(think.empty()) << "run_think()'s IO phase not found";
    ASSERT_FALSE(clean.empty()) << "clean_tracker()'s IO phase not found";
    EXPECT_EQ(count_of(think, "run_download_retries();"), 1u) << "think()'s IO phase does not drain";
    EXPECT_EQ(count_of(clean, "run_download_retries();"), 1u) << "clean_tracker()'s IO phase does not drain";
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

// (8) Source: the IO phase run_think() posts to the io_context names neither
// the tracker nor the chain (m_tracker, m_chain, tracker()); what it knows of
// the verified chain arrives in verified_counts. clean_tracker()'s IO phase
// names neither either. Comments, string literals and whitespace are ignored.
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
    const size_t named = names_tracker(io_phase);
    EXPECT_EQ(named, std::string::npos)
        << "the IO phase reads the tracker: " << (named == std::string::npos ? "" : io_phase.substr(named, 80));
    const size_t taken = think.find("verified_counts=");
    EXPECT_TRUE(taken != std::string::npos && taken < post) << "the counts are not taken before the IO phase";

    const std::string clean = io_phase_of(code, "voidNodeImpl::clean_tracker(",
                                          "boost::asio::post(*m_context,[this,clean_best_changed");
    ASSERT_FALSE(clean.empty()) << "clean_tracker()'s IO phase not found";
    const size_t clean_named = names_tracker(clean);
    EXPECT_EQ(clean_named, std::string::npos)
        << "clean_tracker()'s IO phase reads the tracker: "
        << (clean_named == std::string::npos ? "" : clean.substr(clean_named, 80));
}
