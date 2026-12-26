// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The m_known_txs cap on the BTC sharechain node's live clean pass.
// NodeImpl::evict_known_txs_io_phase() applies m_max_known_txs (oldest-first,
// btc::enforce_known_txs_cap) once per clean_tracker() cycle, from its
// IO-phase post: remember_tx inserts into m_known_txs on the IO thread.
//
//   [1] a share stream with a periodic pass stays at the cap, the recency
//       sidecar in step, the newest txs kept;
//   [2] under the cap a pass evicts nothing;
//   [3] control: the same stream without a pass grows past the cap;
//   [4] node.cpp: clean_tracker() calls evict_known_txs_io_phase() inside its
//       IO-phase post (after `boost::asio::post(*m_context`, before the
//       post's drain_pending_adds());
//   [5] node.cpp: evict_known_txs_io_phase() applies m_max_known_txs to
//       m_known_txs / m_known_txs_order, with the template window;
//   [6] node.cpp: prune_shares() holds no evictor;
//   [7] the template window's txs (retain_template_txs) count toward neither
//       the cap nor the eviction, a peer-sent tx the window also holds
//       included;
//   [8] main_btc.cpp / node.cpp: every reader and writer of the cache runs on
//       the one io_context thread;
//   [9] the recency list stays within 2 x the cache + 1024 while the window
//       rotates learned txs out behind an old learned tx;
//  [10] a NodeImpl's evictor caps the cache while another thread holds the
//       tracker lock: the pass has no skip path.
//
// [3] and [8] pass without the fix too: [3] is the control, [8] a guard
// against a writer moving to another thread.
//
// Folded into btc_share_test (BTC_NODE_SRC names src/impl/btc/node.cpp,
// BTC_MAIN_SRC src/c2pool/main_btc.cpp).
// ---------------------------------------------------------------------------

#include <impl/btc/known_txs_retention.hpp>

#include <core/uint256.hpp>

#include <gtest/gtest.h>

#include <impl/btc/node.hpp>
#include <core/p2p_message_stats.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <future>
#include <mutex>
#include <shared_mutex>
#include <thread>
#include <deque>
#include <fstream>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <string>

#ifndef BTC_MAIN_SRC
#error "BTC_MAIN_SRC must be defined to the path of src/c2pool/main_btc.cpp"
#endif
#ifndef BTC_NODE_SRC
#error "BTC_NODE_SRC must be defined to the path of src/impl/btc/node.cpp"
#endif

namespace {

uint256 tx_hash(uint64_t i) { return uint256(i); }

// remember_tx-style learn: a new hash goes into the map and onto the sidecar.
void learn(std::map<uint256, int>& known, std::deque<uint256>& order, uint64_t i)
{
    const auto h = tx_hash(i);
    if (!known.contains(h)) {
        known.emplace(h, 1);
        order.push_back(h);
    }
}

constexpr std::size_t kCap            = 64;
constexpr int         kShares         = 2000;
constexpr int         kTxsPerShare    = 7;
constexpr int         kSharesPerClean = 25;

std::string function_body(const std::string& src, const std::string& sig)
{
    const auto start = src.find(sig);
    if (start == std::string::npos)
        return "";
    auto end = src.find("\n}\n", start);
    if (end == std::string::npos)
        end = src.size();
    return src.substr(start, end - start);
}

std::string read_src(const char* path)
{
    std::ifstream in(path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::string node_src() { return read_src(BTC_NODE_SRC); }

// A file beside node.cpp, named relative to src/impl/btc.
std::string lane_src(const std::string& rel)
{
    const std::string node = BTC_NODE_SRC;
    return read_src((node.substr(0, node.rfind('/') + 1) + rel).c_str());
}

// `src` without its // comments (a "//" inside a string literal cuts the line
// too; the counts below only look for calls).
std::string code_only(const std::string& src)
{
    std::string out;
    std::istringstream in(src);
    for (std::string line; std::getline(in, line);) {
        const auto c = line.find("//");
        out += (c == std::string::npos ? line : line.substr(0, c)) + "\n";
    }
    return out;
}

std::size_t count_of(const std::string& s, const std::string& what)
{
    std::size_t n = 0;
    for (auto at = s.find(what); at != std::string::npos; at = s.find(what, at + 1))
        ++n;
    return n;
}

} // namespace

TEST(BtcKnownTxsCap, APeriodicPassKeepsTheCacheAtTheCap)
{
    std::map<uint256, int> known;
    std::deque<uint256> order;
    uint64_t next = 1;
    std::size_t evicted = 0;
    bool bounded = true;
    for (int share = 1; share <= kShares; ++share) {
        for (int k = 0; k < kTxsPerShare; ++k)
            learn(known, order, next++);
        if (share % kSharesPerClean == 0) {
            evicted += btc::enforce_known_txs_cap(known, order, kCap);
            bounded = bounded && known.size() <= kCap && order.size() == known.size();
        }
    }
    EXPECT_TRUE(bounded) << "[1] the cache and its sidecar stay at the cap after each pass";
    EXPECT_EQ(known.size(), kCap);
    EXPECT_EQ(evicted, (next - 1) - kCap);
    for (uint64_t i = next - kCap; i < next; ++i)
        EXPECT_TRUE(known.contains(tx_hash(i))) << "[1] newest kept: " << i;
    EXPECT_FALSE(known.contains(tx_hash(next - kCap - 1))) << "[1] the oldest evicted";
}

TEST(BtcKnownTxsCap, UnderTheCapAPassEvictsNothing)
{
    std::map<uint256, int> known;
    std::deque<uint256> order;
    for (uint64_t i = 1; i <= kCap; ++i)
        learn(known, order, i);
    EXPECT_EQ(btc::enforce_known_txs_cap(known, order, kCap), 0u);
    EXPECT_EQ(known.size(), kCap);
    EXPECT_EQ(order.size(), kCap);
}

TEST(BtcKnownTxsCap, ControlWithoutAPassTheCacheGrows)
{
    std::map<uint256, int> known;
    std::deque<uint256> order;
    uint64_t next = 1;
    for (int share = 1; share <= kShares; ++share)
        for (int k = 0; k < kTxsPerShare; ++k)
            learn(known, order, next++);
    EXPECT_EQ(known.size(), static_cast<std::size_t>(kShares) * kTxsPerShare);
}

TEST(BtcKnownTxsCap, TheLiveCleanPassCallsTheEvictor)
{
    const std::string src = code_only(node_src());   // code lines only, no comments
    ASSERT_FALSE(src.empty()) << "node.cpp readable";
    {
        const std::string body = function_body(src, "void NodeImpl::clean_tracker()");
        const auto io_post = body.find("boost::asio::post(*m_context");
        const auto call = body.find("evict_known_txs_io_phase();");
        const auto drain = body.find("drain_pending_adds();", io_post);
        EXPECT_FALSE(body.empty());
        EXPECT_NE(io_post, std::string::npos);
        EXPECT_NE(call, std::string::npos);
        EXPECT_NE(drain, std::string::npos);
        EXPECT_GT(call, io_post) << "[4] the evictor runs inside clean_tracker's IO-phase post";
        EXPECT_LT(call, drain) << "[4] ahead of the post's drain_pending_adds()";
        EXPECT_EQ(body.find("evict_known_txs_io_phase();", call + 1), std::string::npos);
    }
    {
        const std::string body = function_body(src, "void NodeImpl::evict_known_txs_io_phase()");
        const auto cap = body.find("btc::enforce_known_txs_cap(m_known_txs, m_known_txs_order, m_max_known_txs,");
        EXPECT_NE(cap, std::string::npos) << "[5] the evictor applies m_max_known_txs to the node's containers";
        EXPECT_NE(body.find("m_template_recent_sets);", cap), std::string::npos)
            << "[5] with the template window";
        EXPECT_EQ(body.find("m_tracker_mutex"), std::string::npos)
            << "[5] the evictor takes no tracker lock, so a held lock cannot skip a cycle";
        EXPECT_EQ(body.find("try_to_lock"), std::string::npos)
            << "[5] the evictor has no skip path";
        // [10] runs the evictor while another thread holds the lock.
    }
    {
        const std::string body = function_body(src, "void NodeImpl::prune_shares(");
        EXPECT_FALSE(body.empty());
        EXPECT_EQ(body.find("evict_known_txs_to_cap"), std::string::npos) << "[6] prune_shares holds no evictor";
        EXPECT_EQ(body.find("enforce_known_txs_cap"), std::string::npos) << "[6] prune_shares holds no evictor";
    }
}

// [7] Three templates of 40 txs in the window, which retain_template_txs puts
// in the map without a recency entry. 50 peer-learned txs (under the cap): a
// pass evicts nothing. 200 (over it): the newest 64 learned stay, and every
// window tx.
TEST(BtcKnownTxsCap, TheTemplateWindowIsLeftToTheWindow)
{
    for (const uint64_t n_learned : {uint64_t{50}, uint64_t{200}}) {
        std::map<uint256, int> known;
        std::deque<uint256> order;
        std::deque<std::set<uint256>> window(3);
        for (uint64_t t = 0; t < 3; ++t)
            for (uint64_t i = 0; i < 40; ++i) {
                const auto h = tx_hash(1000000 + t * 100 + i);
                window[t].insert(h);
                known.emplace(h, 2);
            }
        for (uint64_t i = 1; i <= n_learned; ++i)
            learn(known, order, i);
        const std::size_t want_evicted = n_learned > kCap ? n_learned - kCap : 0;
        EXPECT_EQ(btc::enforce_known_txs_cap(known, order, kCap, window), want_evicted) << n_learned;
        EXPECT_EQ(known.size(), 120 + std::min<std::size_t>(n_learned, kCap)) << n_learned;
        for (const auto& s : window)
            for (const auto& h : s)
                EXPECT_TRUE(known.contains(h)) << "window tx kept, " << n_learned;
        for (uint64_t i = n_learned - std::min<uint64_t>(n_learned, kCap) + 1; i <= n_learned; ++i)
            EXPECT_TRUE(known.contains(tx_hash(i))) << "newest learned kept: " << i;
        EXPECT_EQ(order.size(), std::min<std::size_t>(n_learned, kCap)) << n_learned;
    }
}

// [7] Peers sent txs 1..100; txs 1 and 2 then landed in our own template. The
// pass cuts the other 98 learned to 64: 3..36 go, 1 and 2 stay with the window.
TEST(BtcKnownTxsCap, ALearnedTxTheWindowHoldsIsKept)
{
    std::map<uint256, int> known;
    std::deque<uint256> order;
    for (uint64_t i = 1; i <= 100; ++i)
        learn(known, order, i);
    std::deque<std::set<uint256>> window{{tx_hash(1), tx_hash(2)}};
    EXPECT_EQ(btc::enforce_known_txs_cap(known, order, kCap, window), 34u);
    EXPECT_EQ(known.size(), 2 + kCap);
    EXPECT_TRUE(known.contains(tx_hash(1)));
    EXPECT_TRUE(known.contains(tx_hash(2)));
    for (uint64_t i = 3; i <= 36; ++i)
        EXPECT_FALSE(known.contains(tx_hash(i))) << i;
    for (uint64_t i = 37; i <= 100; ++i)
        EXPECT_TRUE(known.contains(tx_hash(i))) << i;
}

// The cache has one thread. Every write (remember_tx, register_template_txs,
// the cap pass) and every read of m_known_txs, m_known_txs_order and
// m_template_recent_sets runs on main_btc's io_context thread. Pinned:
// - the node and the stratum server are built on `ioc`, and only the main
//   loop runs `ioc`;
// - the stratum server accepts on that io_context and starts no thread, and
//   the work source calls the create-share callback inline (no thread, no
//   post), so a mint runs in the stratum session's handler on `ioc`;
// - the mint (deferred_mint_btc.hpp) runs on `ioc`, from that callback or from
//   the queue behind a taken lock (core/share_mints.hpp: the io thread's own
//   timer and IO phases); it calls register_template_txs once, then
//   broadcast_share (register before broadcast); no cache function is called
//   from main_btc, so the HTTP server's own thread never reaches it;
// - the verify and think pools never touch the cache.
TEST(BtcKnownTxsCap, TheCacheLivesOnTheIoThread)
{
    const std::string main_code = code_only(read_src(BTC_MAIN_SRC));
    EXPECT_TRUE(std::regex_search(main_code, std::regex(R"(std::make_shared<btc::Node>\(\s*&ioc\s*,)")))
        << "the sharechain node (remember_tx) runs on ioc";
    EXPECT_TRUE(std::regex_search(main_code, std::regex(R"(std::make_unique<core::StratumServer>\(\s*ioc\s*,)")))
        << "the stratum server (mining_submit) runs on ioc";
    EXPECT_EQ(count_of(main_code, "ioc.run_for("), 1u) << "one loop runs ioc";
    for (const char* other : {"ioc.run(", "ioc.run_one(", "ioc.poll(", "ioc.poll_one(", "ioc.run_until("})
        EXPECT_EQ(count_of(main_code, other), 0u) << other;
    EXPECT_EQ(count_of(main_code, "set_create_share_fn("), 1u);
    EXPECT_NE(main_code.find("work_source->set_create_share_fn("), std::string::npos)
        << "the create-share callback is the stratum work source's";
    EXPECT_EQ(count_of(main_code, "share_mints->bind_owner_thread();"), 1u) << "the queue's thread runs ioc";
    const std::string mint_code = code_only(read_src(BTC_MINT_SRC));
    const auto call = mint_code.find("register_template_txs(");
    ASSERT_NE(call, std::string::npos);
    EXPECT_EQ(count_of(mint_code, "register_template_txs("), 1u);
    const auto bcast = mint_code.find("broadcast_share(", call);
    ASSERT_NE(bcast, std::string::npos) << "the share is broadcast after its template txs are registered";
    EXPECT_EQ(count_of(mint_code, "broadcast_share("), 1u);
    for (const char* other : {"send_shares(", "readvertise_best_share(", "advertise_known_txs(",
                              "evict_known_txs_io_phase(", "m_known_txs", "m_template_recent_sets"}) {
        EXPECT_EQ(count_of(mint_code, other), 0u) << "the mint reaches " << other;
        EXPECT_EQ(count_of(main_code, other), 0u) << "main_btc reaches " << other;
    }
    for (const char* mints : {"register_template_txs(", "broadcast_share("})
        EXPECT_EQ(count_of(main_code, mints), 0u) << "main_btc reaches " << mints;

    const std::string stratum_code = code_only(lane_src("../../core/stratum_server.cpp"));
    const std::string work_code = code_only(lane_src("stratum/work_source.cpp"));
    ASSERT_FALSE(stratum_code.empty());
    ASSERT_FALSE(work_code.empty());
    EXPECT_EQ(count_of(stratum_code, "acceptor_(ioc)"), 1u) << "the stratum server accepts on the io_context it is given";
    EXPECT_EQ(count_of(work_code, "create_fn("), 1u) << "one inline call of the create-share callback";
    for (const char* hop : {"std::thread", "thread_pool", "std::async", "post(", "dispatch(", "defer(", "co_spawn", "strand"}) {
        EXPECT_EQ(count_of(stratum_code, hop), 0u) << "stratum_server.cpp: " << hop;
        EXPECT_EQ(count_of(work_code, hop), 0u) << "work_source.cpp: " << hop;
    }

    const std::string node_code = code_only(node_src());
    for (const char* pool : {"boost::asio::post(m_verify_pool", "boost::asio::post(m_think_pool"}) {
        std::size_t posts = 0;
        for (auto at = node_code.find(pool); at != std::string::npos; at = node_code.find(pool, at + 1)) {
            ++posts;
            // To the next hop back to the IO thread, or the end of the function.
            auto end = std::min(node_code.find("boost::asio::post(*m_context", at),
                                node_code.find("\n}\n", at));
            if (end == std::string::npos)
                end = node_code.size();
            EXPECT_EQ(node_code.substr(at, end - at).find("m_known_txs"), std::string::npos)
                << pool << " #" << posts;
        }
        EXPECT_GT(posts, 0u) << pool;
    }
}

// [9] An old learned tx sits at the front of the recency list; 20,000 later
// learned txs pass through a template and leave the map with the window's
// rotation (retain_template_txs). The front never leaves below the cap, so
// without the compaction their entries would pile up behind it.
TEST(BtcKnownTxsCap, TheRecencyListStaysBoundedBelowTheCap)
{
    std::map<uint256, int> known;
    std::deque<uint256> order;
    learn(known, order, 1);
    std::size_t max_order = 0;
    for (uint64_t i = 2; i <= 20'001; ++i) {
        learn(known, order, i);
        known.erase(tx_hash(i));   // the window rotated it out
        btc::enforce_known_txs_cap(known, order, kCap);
        max_order = std::max(max_order, order.size());
    }
    EXPECT_EQ(known.size(), 1u);
    EXPECT_LE(max_order, 2 * known.size() + 1024 + 1) << "[9] the recency list stays within 2 x the cache + 1024";
    ASSERT_FALSE(order.empty());
    EXPECT_EQ(order.front(), tx_hash(1)) << "[9] the old learned tx keeps its place";
}

namespace {

struct CapNode : public btc::NodeImpl
{
    CapNode() : btc::NodeImpl() { m_chain = &m_tracker.chain; }
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using btc::NodeImpl::m_known_txs;
    using btc::NodeImpl::m_known_txs_order;

    void learn_n(uint64_t n)
    {
        for (uint64_t i = 1; i <= n; ++i) {
            m_known_txs.emplace(tx_hash(i), btc::coin::Transaction(btc::coin::MutableTransaction{}));
            m_known_txs_order.push_back(tx_hash(i));
        }
    }
};

} // namespace

// [10] The evictor on a NodeImpl: with another thread holding the tracker lock
// for the whole pass, the cache is still cut to the cap, newest kept. A pass
// that skipped on a held lock could be starved by whatever keeps that lock
// busy.
TEST(BtcKnownTxsCap, TheEvictorCapsWhileAnotherThreadHoldsTheTrackerLock)
{
    CapNode node;
    node.set_cache_limits(1000, kCap, 1000);
    node.learn_n(200);
    {
        std::promise<void> held, release;
        auto released = release.get_future().share();
        std::thread holder([&] {
            std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
            held.set_value();
            released.wait();
        });
        held.get_future().wait();
        node.evict_known_txs_io_phase();
        EXPECT_EQ(node.m_known_txs.size(), kCap) << "[10] a held tracker lock: the cache is still cut to the cap";
        EXPECT_EQ(node.m_known_txs_order.size(), kCap);
        release.set_value();
        holder.join();
    }
    for (uint64_t i = 200 - kCap + 1; i <= 200; ++i)
        EXPECT_TRUE(node.m_known_txs.contains(tx_hash(i))) << "newest kept: " << i;
    EXPECT_GT(core::obs::p2p_stats().known_txs_updated_at.load(std::memory_order_relaxed), 0)
        << "[10] the pass published its gauges";
}
