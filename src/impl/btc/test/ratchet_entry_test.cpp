// The share-version ratchet's stepping entry (impl/btc/ratchet_entry.hpp) on a
// real btc::NodeImpl: its tracker guard and its best_share_hash(guard).
//
// The reference steps the ratchet only at the node's current best share
// (p2pool work.py: the best-change tick, the new-work prewarm, get_work), and
// counts ACTIVATED heights with this rule (data.py, the AutoRatchet class):
//
//     if last_seen > 0 and height > last_seen: confirm += height - last_seen
//     last_seen = height
//
// where height is the share chain's depth at the best when the call is made.
// The suite feeds a model of that rule the (best, depth-at-call) samples the
// node takes, and checks that the ratchet behind the entry reaches CONFIRMED at
// the same sample, for every count still owed. A job built on an older share,
// on a branch the best has left, or a submit never feeds the ratchet; a sample
// skipped on a busy tracker is taken later; a failed guard steps nothing; the
// dashboard reads step nothing. Source checks pin the wiring in main_btc.cpp,
// the node's sample points in node.cpp and the job's frozen pair.

#include <gtest/gtest.h>

#include <boost/log/core.hpp>

#include <core/uint256.hpp>
#include <impl/btc/auto_ratchet.hpp>
#include <impl/btc/config_pool.hpp>
#include <impl/btc/node.hpp>
#include <impl/btc/ratchet_entry.hpp>
#include <impl/btc/share.hpp>
#include <impl/btc/coin/header_chain.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <impl/btc/stratum/work_source.hpp>
#include <core/stratum_types.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <map>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <unistd.h>

#ifndef BTC_NODE_SRC
#error "BTC_NODE_SRC must be defined to the path of src/impl/btc/node.cpp"
#endif
#ifndef BTC_MAIN_SRC
#error "BTC_MAIN_SRC must be defined to the path of src/c2pool/main_btc.cpp"
#endif

namespace {

constexpr uint32_t kBits = 0x1d00ffffu;

uint256 H(uint64_t n) { return uint256(n); }

struct RNode : public btc::NodeImpl
{
    RNode() : btc::NodeImpl() { m_chain = &m_tracker.chain; }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using btc::NodeImpl::m_tracker;
    using btc::NodeImpl::m_best_share_hash;
    using btc::NodeImpl::publish_best_decision;

    /// A verified V36-format share on `prev`, voting `vote`.
    void add(const uint256& hash, const uint256& prev, uint64_t vote = 36)
    {
        auto* s = new btc::MergedMiningShare(hash, prev);
        s->m_bits = kBits;
        s->m_max_bits = kBits;
        s->m_min_header.m_bits = kBits;
        s->m_donation = 655;
        s->m_desired_version = vote;
        // Two origins vote (#920): odd ids came from a peer after this
        // process started, even ids were minted here (all of them with
        // minted_here_only).
        s->m_timestamp = static_cast<uint32_t>(std::time(nullptr) + 3600) + static_cast<uint32_t>(hash.GetLow64() & 0xffff);
        if (!minted_here_only && (hash.GetLow64() & 1))
            s->peer_addr = NetService{"10.0.0.1", 9333};
        s->m_pubkey_hash.SetNull();
        s->m_pubkey_type = 0;
        m_tracker.chain.add(s);
        m_tracker.verified.add(m_tracker.chain.get_share(hash));
    }

    /// `count` shares with ids first..first+count-1 on `prev`; the last one.
    uint256 grow(uint256 prev, uint64_t first, uint64_t count, uint64_t vote = 36)
    {
        for (uint64_t i = 0; i < count; ++i) {
            add(H(first + i), prev, vote);
            prev = H(first + i);
        }
        return prev;
    }

    /// Every share added is one minted here (no peer origin).
    bool minted_here_only = false;

    /// The best share becomes `h` (think() elected it).
    void best(const uint256& h) { m_best_share_hash = h; }

    /// clean's drop-tails step: the lowest share of the chain goes.
    void drop(const uint256& lowest)
    {
        if (m_tracker.verified.contains(lowest))
            m_tracker.verified.remove(lowest, /*owns_data=*/false);
        m_tracker.chain.remove(lowest);
    }

    /// The share chain's depth at the best, what the reference samples.
    int32_t depth() { return m_tracker.chain.get_height(m_best_share_hash); }
};

using Entry = btc::RatchetEntry<RNode>;
using Pair = Entry::Pair;

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

int32_t confirmation_window()
{
    return static_cast<int32_t>(btc::PoolConfig::chain_length()) * btc::AutoRatchet::CONFIRMATION_MULTIPLIER;
}

std::string temp_path(const std::string& name)
{
    static std::atomic<int> seq{0};
    const char* dir_env = std::getenv("TMPDIR");
    return std::string(dir_env ? dir_env : "/tmp") + "/btc_ratchet_entry_" + name + "_" +
           std::to_string(::getpid()) + "_" + std::to_string(seq.fetch_add(1)) + ".json";
}

bool file_exists(const std::string& path)
{
    std::ifstream f(path);
    return f.good();
}

/// An ACTIVATED ratchet with `confirm_count` heights counted, loaded from its
/// state file; the file is removed after the load, so a file at the end means
/// the ratchet saved (it saves at a transition only).
std::shared_ptr<btc::AutoRatchet> activated(const std::string& path, int32_t confirm_count)
{
    {
        std::ofstream f(path);
        f << "{\"state\":\"activated\",\"activated_height\":1,\"min_distinct_origins\":2,\"confirm_count\":"
          << confirm_count << "}";
    }
    auto r = std::make_shared<btc::AutoRatchet>(path);
    std::remove(path.c_str());
    return r;
}

/// The deferred retries of the entry (main_btc: a short timer).
struct Deferred {
    std::mutex mu;
    std::vector<std::function<void()>> q;
    Entry::Defer fn()
    {
        return [this](std::function<void()> f) {
            std::lock_guard<std::mutex> lk(mu);
            q.push_back(std::move(f));
        };
    }
    size_t size()
    {
        std::lock_guard<std::mutex> lk(mu);
        return q.size();
    }
    void run_all()
    {
        std::vector<std::function<void()>> v;
        {
            std::lock_guard<std::mutex> lk(mu);
            v.swap(q);
        }
        for (auto& f : v) f();
    }
};

/// Another thread holds the tracker lock exclusively (think or clean on the
/// compute thread), running `while_held` first, until release().
class Busy
{
public:
    explicit Busy(RNode& n, std::function<void()> while_held = {})
    {
        t_ = std::thread([&n, this, f = std::move(while_held)] {
            std::unique_lock<std::shared_mutex> lk(n.tracker_mutex());
            if (f) f();
            held_.store(true);
            while (!release_.load())
                std::this_thread::yield();
        });
        while (!held_.load())
            std::this_thread::yield();
    }
    void release()
    {
        if (t_.joinable()) {
            release_.store(true);
            t_.join();
        }
    }
    ~Busy() { release(); }

private:
    std::thread t_;
    std::atomic<bool> held_{false}, release_{false};
};

/// A job build's ratchet call, as main_btc's job sites make it: the job's
/// previous share is the job's own (its payouts); the entry takes the guard
/// only. Were the entry to take a share, the job's previous share would reach
/// it here, and the stale-job cases below would count it.
template <class E, class G>
Pair job_step(E& e, G& g, const uint256& job_prev)
{
    if constexpr (requires { e.step(g, job_prev); })
        return e.step(g, job_prev);
    else
        return e.step(g);
}

/// The reference rule (data.py), fed the depth at the best at each call.
struct Reference {
    int32_t last = 0;
    int64_t count = 0;
    void sample(int32_t height)
    {
        if (last > 0 && height > last)
            count += height - last;
        last = height;
    }
};

/// One run of a scenario: a node, a ratchet preloaded ACTIVATED, the entry,
/// and the reference fed the same samples.
struct Sim {
    std::unique_ptr<RNode> node = std::make_unique<RNode>();
    std::string path;
    std::shared_ptr<btc::AutoRatchet> ratchet;
    Deferred deferred;
    std::shared_ptr<Entry> entry;
    Reference ref;
    std::vector<btc::RatchetState> states;   // after each sample
    std::vector<int64_t> ref_counts;         // after each sample

    explicit Sim(int32_t preload)
        : path(temp_path("run")), ratchet(activated(path, preload))
    {
        entry = std::make_shared<Entry>(*node, ratchet, deferred.fn());
    }
    ~Sim() { std::remove(path.c_str()); }

    void mark()
    {
        states.push_back(ratchet->state());
        ref_counts.push_back(ref.count);
    }
    /// The node's share-chain sample (the best changed, or tails dropped).
    void tick()
    {
        EXPECT_TRUE(entry->tick());
        ref.sample(node->depth());
        mark();
    }
    /// A job build on `prev` (any share; the best one or older).
    void job(const uint256& prev)
    {
        auto g = node->read_tracker();
        ASSERT_TRUE(static_cast<bool>(g));
        job_step(*entry, g, prev);
        ref.sample(node->depth());
        mark();
    }
};

using Scenario = std::function<void(Sim&)>;

/// For every count still owed (1 .. the reference's final count + 1), the
/// ratchet reaches CONFIRMED at the sample where the reference's count reaches
/// it, and never where the reference does not. A run that never confirms
/// saved nothing.
void expect_follows_the_reference(const Scenario& s)
{
    int64_t final_count = 0;
    {
        Sim dry(1);
        s(dry);
        final_count = dry.ref_counts.empty() ? 0 : dry.ref_counts.back();
    }
    for (int64_t owed = 1; owed <= final_count + 1; ++owed) {
        Sim r(confirmation_window() - static_cast<int32_t>(owed));
        s(r);
        int at = -1, ref_at = -1;
        for (size_t i = 0; i < r.states.size(); ++i)
            if (at < 0 && r.states[i] == btc::RatchetState::CONFIRMED) at = static_cast<int>(i);
        for (size_t i = 0; i < r.ref_counts.size(); ++i)
            if (ref_at < 0 && r.ref_counts[i] >= owed) ref_at = static_cast<int>(i);
        EXPECT_EQ(at, ref_at) << "owed " << owed << " (reference final count " << final_count << ")";
        if (at < 0)
            EXPECT_FALSE(file_exists(r.path)) << "owed " << owed << ": saved with no transition";
    }
}

std::string read_src(const std::string& path)
{
    std::ifstream in(path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

size_t count_of(const std::string& s, const std::string& needle)
{
    size_t n = 0;
    for (size_t at = s.find(needle); at != std::string::npos; at = s.find(needle, at + 1))
        ++n;
    return n;
}

std::string squash_spaces(const std::string& s)
{
    std::string out;
    bool space = false;
    for (char c : s) {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            space = true;
            continue;
        }
        if (space && !out.empty()) out.push_back(' ');
        space = false;
        out.push_back(c);
    }
    return out;
}

/// The argument lists of every `name(` call in `src`.
std::vector<std::string> call_args(const std::string& src, const std::string& name)
{
    std::vector<std::string> out;
    const std::string open = name + "(";
    for (size_t at = src.find(open); at != std::string::npos; at = src.find(open, at + 1)) {
        size_t i = at + open.size(), j = i;
        int depth = 1;
        while (j < src.size() && depth > 0) {
            if (src[j] == '(') ++depth;
            else if (src[j] == ')') --depth;
            ++j;
        }
        out.push_back(src.substr(i, j - i - 1));
    }
    return out;
}

std::string impl_btc_dir()
{
    return std::filesystem::path(BTC_NODE_SRC).parent_path().string();
}

} // namespace

// ── The count follows the reference ─────────────────────────────────────────

// 1. Rising depth, then a prune plateau: each share raises the depth by one,
// each dropped tail lowers it by one; the node samples on both. The count is
// the reference's at every sample.
TEST(BtcRatchetEntry, TipOnlySequenceMatchesTheOracle)
{
    QuietLog quiet;
    expect_follows_the_reference([](Sim& r) {
        uint256 tip = r.node->grow(uint256(), 1, 10);
        r.node->best(tip);
        r.tick();
        for (uint64_t i = 11; i <= 16; ++i) {           // rising
            r.node->add(H(i), tip);
            tip = H(i);
            r.node->best(tip);
            r.tick();
            r.job(tip);
        }
        uint64_t lowest = 1;
        for (uint64_t i = 17; i <= 24; ++i) {           // plateau: a share, then a drop
            r.node->add(H(i), tip);
            tip = H(i);
            r.node->best(tip);
            r.tick();
            r.node->drop(H(lowest++));
            r.tick();
        }
    });
}

// 2. Tip at h, a job on its ancestor at h-5, then the child at h+1: +1.
TEST(BtcRatchetEntry, AStaleJobPrevCountsOnce)
{
    QuietLog quiet;
    expect_follows_the_reference([](Sim& r) {
        const uint256 tip = r.node->grow(uint256(), 1, 12);
        r.node->best(tip);
        r.tick();
        r.job(H(7));                                     // h - 5
        r.node->add(H(13), tip);
        r.node->best(H(13));
        r.tick();
        r.job(H(8));
    });
    Sim r(confirmation_window() - 2);
    const uint256 tip = r.node->grow(uint256(), 1, 12);
    r.node->best(tip);
    r.tick();
    r.job(H(7));
    r.node->add(H(13), tip);
    r.node->best(H(13));
    r.tick();
    EXPECT_EQ(r.ref.count, 1);
    EXPECT_EQ(r.ratchet->state(), btc::RatchetState::ACTIVATED) << "the stale job's share was counted";
}

// 3. At 2*CL+11, the same tip pruned to 2*CL+10, then a child at 2*CL+11:
// each new share adds one (jobs build on every best).
TEST(BtcRatchetEntry, APrunedPlateauStillAdvances)
{
    QuietLog quiet;
    const uint64_t cl = btc::PoolConfig::chain_length();
    const int cycles = 4;
    Sim r(confirmation_window() - cycles);
    uint256 tip = r.node->grow(uint256(), 1, 2 * cl + 11);
    r.node->best(tip);
    r.tick();
    r.job(tip);
    uint64_t lowest = 1, next = 2 * cl + 12;
    for (int c = 1; c <= cycles; ++c) {
        r.node->drop(H(lowest++));                       // 2*CL+10, same tip
        r.tick();
        r.job(tip);
        ASSERT_EQ(r.node->depth(), static_cast<int32_t>(2 * cl + 10));
        r.node->add(H(next), tip);                       // 2*CL+11
        tip = H(next++);
        r.node->best(tip);
        r.tick();
        r.job(tip);
        EXPECT_EQ(r.ref.count, c);
        EXPECT_EQ(r.ratchet->state(), c < cycles ? btc::RatchetState::ACTIVATED : btc::RatchetState::CONFIRMED)
            << "after " << c << " new shares on the plateau";
    }
}

// 4. A job on a stale share whose own window votes below the deactivation
// threshold: the entry never reads that share, so no ACTIVATED -> VOTING and
// no save.
TEST(BtcRatchetEntry, AStaleCallStepsNothing)
{
    QuietLog quiet;
    const uint64_t cl = btc::PoolConfig::chain_length();
    Sim r(1);
    const uint256 old_top = r.node->grow(uint256(), 1, cl, /*vote=*/35);   // a full window voting 35
    const uint256 tip = r.node->grow(old_top, cl + 1, cl, /*vote=*/36);   // the best's window votes 36
    r.node->best(tip);
    r.tick();
    r.job(old_top);
    r.job(old_top);
    r.tick();
    EXPECT_EQ(r.ratchet->state(), btc::RatchetState::ACTIVATED);
    EXPECT_FALSE(file_exists(r.path)) << "the stale share's window was read";
}

// 5. The best moves to a deeper branch, then to a shallower one, then grows.
TEST(BtcRatchetEntry, ABestOnAnotherBranchFollowsTheOracle)
{
    QuietLog quiet;
    expect_follows_the_reference([](Sim& r) {
        const uint256 base = r.node->grow(uint256(), 1, 10);
        const uint256 a = r.node->grow(base, 100, 3);    // depth 13
        const uint256 b = r.node->grow(base, 200, 5);    // depth 15
        const uint256 c = r.node->grow(base, 300, 2);    // depth 12
        r.node->best(a);
        r.tick();
        r.node->best(b);
        r.tick();
        r.job(a);
        r.node->best(c);
        r.tick();
        const uint256 c2 = r.node->grow(c, 310, 4);      // depth 16
        r.node->best(c2);
        r.tick();
        r.job(b);
    });
}

// 6. A node that builds no jobs: the ticks alone count.
TEST(BtcRatchetEntry, ANonMiningNodeStepsOnBestChange)
{
    QuietLog quiet;
    expect_follows_the_reference([](Sim& r) {
        uint256 tip = r.node->grow(uint256(), 1, 10);
        r.node->best(tip);
        r.tick();
        for (uint64_t i = 11; i <= 20; ++i) {
            r.node->add(H(i), tip);
            tip = H(i);
            r.node->best(tip);
            r.tick();
        }
    });
}

// 7. The best leaves branch X for branch Y; a job still on X; the next share.
// The count and state follow the best alone; no save.
TEST(BtcRatchetEntry, AStaleJobOnAnAbandonedForkStepsNothing)
{
    QuietLog quiet;
    expect_follows_the_reference([](Sim& r) {
        const uint256 base = r.node->grow(uint256(), 1, 10);
        const uint256 x = r.node->grow(base, 100, 3);    // depth 13
        const uint256 y = r.node->grow(base, 200, 4);    // depth 14
        r.node->best(x);
        r.tick();
        r.node->best(y);
        r.tick();
        r.job(x);
        r.job(H(101));
        r.node->add(H(204), y);                          // depth 15
        r.node->best(H(204));
        r.tick();
    });
}

// 8. Ticks only, the depth held at 2*CL+10/11 by prunes: CONFIRMED at the
// reference's sample.
TEST(BtcRatchetEntry, ANonMiningNodeOnThePrunePlateauStillConfirms)
{
    QuietLog quiet;
    const uint64_t cl = btc::PoolConfig::chain_length();
    const int cycles = 5;
    Sim r(confirmation_window() - cycles);
    uint256 tip = r.node->grow(uint256(), 1, 2 * cl + 10);
    r.node->best(tip);
    r.tick();
    uint64_t lowest = 1, next = 2 * cl + 11;
    for (int c = 1; c <= cycles; ++c) {
        r.node->add(H(next), tip);                       // a share: 2*CL+11
        tip = H(next++);
        r.node->best(tip);
        r.tick();
        EXPECT_EQ(r.ref.count, c);
        EXPECT_EQ(r.ratchet->state(), c < cycles ? btc::RatchetState::ACTIVATED : btc::RatchetState::CONFIRMED)
            << "after " << c << " shares";
        r.node->drop(H(lowest++));                       // clean drops a tail: 2*CL+10
        r.tick();
        ASSERT_EQ(r.node->depth(), static_cast<int32_t>(2 * cl + 10));
    }
}

// 9. A sibling at the same height adds nothing; its child adds one.
TEST(BtcRatchetEntry, ASiblingAtTheSameHeightAddsNothing)
{
    QuietLog quiet;
    expect_follows_the_reference([](Sim& r) {
        const uint256 base = r.node->grow(uint256(), 1, 10);
        const uint256 x = r.node->grow(base, 100, 2);
        const uint256 y = r.node->grow(base, 200, 2);
        r.node->best(x);
        r.tick();
        r.node->best(y);
        r.tick();
        r.job(x);
        r.node->best(x);
        r.tick();
        r.node->add(H(102), x);
        r.node->best(H(102));
        r.tick();
    });
}

// 10. A restart loads the saved count (saved at the activation, not since)
// and its first call counts nothing, as the reference's.
TEST(BtcRatchetEntry, ARestartKeepsTheSavedCountAndCountsNothingOnItsFirstCall)
{
    QuietLog quiet;
    const std::string path = temp_path("restart");
    {
        std::ofstream f(path);
        f << "{\"state\":\"activated\",\"activated_height\":1,\"min_distinct_origins\":2,\"confirm_count\":"
          << confirmation_window() - 2 << "}";
    }
    RNode node;
    uint256 tip = node.grow(uint256(), 1, 10);
    node.best(tip);
    {
        auto ratchet = std::make_shared<btc::AutoRatchet>(path);
        auto entry = std::make_shared<Entry>(node, ratchet);
        EXPECT_TRUE(entry->tick());                      // first call: nothing
        node.add(H(11), tip);
        tip = H(11);
        node.best(tip);
        EXPECT_TRUE(entry->tick());                      // +1, not saved
        EXPECT_EQ(ratchet->state(), btc::RatchetState::ACTIVATED);
    }
    auto ratchet = std::make_shared<btc::AutoRatchet>(path);   // restart
    auto entry = std::make_shared<Entry>(node, ratchet);
    EXPECT_TRUE(entry->tick());                          // first call after the load: nothing
    node.add(H(12), tip);
    tip = H(12);
    node.best(tip);
    EXPECT_TRUE(entry->tick());                          // +1 on the saved count
    EXPECT_EQ(ratchet->state(), btc::RatchetState::ACTIVATED) << "the count since the last save survived the restart";
    node.add(H(13), tip);
    node.best(H(13));
    EXPECT_TRUE(entry->tick());
    EXPECT_EQ(ratchet->state(), btc::RatchetState::CONFIRMED);
    std::remove(path.c_str());
}

// 11. The best reverts to its parent, then a new child: +1, as the reference.
TEST(BtcRatchetEntry, TheBestRevertsToItsParentThenAChild)
{
    QuietLog quiet;
    expect_follows_the_reference([](Sim& r) {
        const uint256 parent = r.node->grow(uint256(), 1, 10);
        r.node->add(H(11), parent);
        r.node->best(H(11));
        r.tick();
        r.node->best(parent);                            // reverts
        r.tick();
        r.job(H(11));
        r.node->add(H(111), parent);                     // a new child
        r.node->best(H(111));
        r.tick();
    });
}

// 12. The ratchet moves VOTING -> ACTIVATED after a job was built: the job
// keeps the pair it got at build time, which its submit mints with (main_btc
// takes it from the job's frozen_ref; pinned below), while the entry answers
// the new pair.
TEST(BtcRatchetEntry, SubmitUsesTheJobsFrozenPair)
{
    QuietLog quiet;
    const uint64_t cl = btc::PoolConfig::chain_length();
    RNode node;
    const uint256 tip = node.grow(uint256(), 1, cl - 1);
    node.best(tip);
    const std::string path = temp_path("frozen");
    auto ratchet = std::make_shared<btc::AutoRatchet>(path);
    ASSERT_EQ(ratchet->state(), btc::RatchetState::VOTING);
    auto entry = std::make_shared<Entry>(node, ratchet);

    Pair job_pair;
    {
        auto g = node.read_tracker();
        ASSERT_TRUE(static_cast<bool>(g));
        job_pair = job_step(*entry, g, tip);             // frozen on the job
    }
    EXPECT_EQ(job_pair, Pair(35, 36));

    node.add(H(cl), tip);                                // a full window voting 36
    node.best(H(cl));
    EXPECT_TRUE(entry->tick());
    EXPECT_EQ(ratchet->state(), btc::RatchetState::ACTIVATED);
    EXPECT_EQ(entry->read(), Pair(36, 36));
    EXPECT_EQ(job_pair, Pair(35, 36)) << "the job's pair";
    std::remove(path.c_str());
}

// #920 through the entry: a full window voting V36, every share minted
// here, stays VOTING under ticks and job steps; once a peer's YES-votes
// (stamped after the start) enter the window, the next step activates.
TEST(BtcRatchetEntry, AWindowMintedHereAloneStaysVotingUntilASecondOrigin)
{
    QuietLog quiet;
    const uint64_t cl = btc::PoolConfig::chain_length();
    RNode node;
    node.minted_here_only = true;
    uint256 tip = node.grow(uint256(), 1, cl + 5);
    node.best(tip);
    auto ratchet = std::make_shared<btc::AutoRatchet>();   // no state file: VOTING
    auto entry = std::make_shared<Entry>(node, ratchet);
    uint64_t next = cl + 6;
    for (int k = 0; k < 4; ++k) {
        EXPECT_TRUE(entry->tick());
        {
            auto g = node.read_tracker();
            ASSERT_TRUE(static_cast<bool>(g));
            EXPECT_EQ(job_step(*entry, g, tip), Pair(35, 36)) << "a job step, round " << k;
        }
        EXPECT_EQ(ratchet->state(), btc::RatchetState::VOTING) << "round " << k;
        tip = node.grow(tip, next, 1);                     // one more share minted here
        ++next;
        node.best(tip);
    }
    EXPECT_EQ(entry->read(), Pair(35, 36));

    node.minted_here_only = false;                         // odd ids now come from a peer
    tip = node.grow(tip, next, 4);
    node.best(tip);
    EXPECT_TRUE(entry->tick());
    EXPECT_EQ(ratchet->state(), btc::RatchetState::ACTIVATED);
    EXPECT_EQ(entry->read(), Pair(36, 36));
}

// ── A busy tracker, a failed guard, the readers ─────────────────────────────

// A tick on a busy tracker owes the sample; the deferred retry takes it once
// the tracker is free.
TEST(BtcRatchetEntry, ASkippedTickIsTakenOnTheNextOpportunity)
{
    QuietLog quiet;
    Sim r(confirmation_window() - 1);
    uint256 tip = r.node->grow(uint256(), 1, 10);
    r.node->best(tip);
    r.tick();
    {
        Busy busy(*r.node, [&] {                          // think adds a share and elects it
            r.node->add(H(11), tip);
            r.node->best(H(11));
        });
        EXPECT_FALSE(r.entry->tick());
        EXPECT_TRUE(r.entry->pending());
        EXPECT_EQ(r.deferred.size(), 1u);
        EXPECT_FALSE(r.entry->tick()) << "a second skipped tick";
        EXPECT_EQ(r.deferred.size(), 1u) << "one retry owed, not two";
    }
    EXPECT_EQ(r.ratchet->state(), btc::RatchetState::ACTIVATED);
    r.deferred.run_all();
    EXPECT_FALSE(r.entry->pending());
    EXPECT_EQ(r.ratchet->state(), btc::RatchetState::CONFIRMED) << "the skipped sample was never taken";
}

// The retry finds the tracker still busy: it arms again, and steps once free.
TEST(BtcRatchetEntry, ABusyRetryArmsAgainUntilTheTrackerIsFree)
{
    QuietLog quiet;
    Sim r(confirmation_window() - 1);
    uint256 tip = r.node->grow(uint256(), 1, 10);
    r.node->best(tip);
    r.tick();
    Busy busy(*r.node, [&] {
        r.node->add(H(11), tip);
        r.node->best(H(11));
    });
    EXPECT_FALSE(r.entry->tick());
    for (int i = 0; i < 3; ++i) {
        r.deferred.run_all();                            // still busy
        EXPECT_TRUE(r.entry->pending());
        EXPECT_EQ(r.deferred.size(), 1u);
    }
    busy.release();
    r.deferred.run_all();
    EXPECT_FALSE(r.entry->pending());
    EXPECT_EQ(r.deferred.size(), 0u);
    EXPECT_EQ(r.ratchet->state(), btc::RatchetState::CONFIRMED);
}

// The sample after a drop, skipped on a busy tracker, is still taken: else the
// next share returns to the depth already seen and the plateau counts nothing.
TEST(BtcRatchetEntry, ASkippedPostPruneSampleIsNotLost)
{
    QuietLog quiet;
    Sim r(confirmation_window() - 1);
    uint256 tip = r.node->grow(uint256(), 1, 12);
    r.node->best(tip);
    r.tick();                                            // depth 12
    {
        Busy busy(*r.node, [&] { r.node->drop(H(1)); }); // clean drops a tail: 11
        EXPECT_FALSE(r.entry->tick());
    }
    r.deferred.run_all();                                // samples 11
    r.node->add(H(13), tip);                             // 12 again
    r.node->best(H(13));
    EXPECT_TRUE(r.entry->tick());
    EXPECT_EQ(r.ratchet->state(), btc::RatchetState::CONFIRMED);
}

// A job's step takes the owed sample: the retry then steps nothing more.
TEST(BtcRatchetEntry, AJobStepTakesTheOwedSample)
{
    QuietLog quiet;
    Sim r(confirmation_window() - 1);
    uint256 tip = r.node->grow(uint256(), 1, 10);
    r.node->best(tip);
    r.tick();
    {
        Busy busy(*r.node, [&] {
            r.node->add(H(11), tip);
            r.node->best(H(11));
        });
        EXPECT_FALSE(r.entry->tick());
    }
    r.job(H(11));
    EXPECT_FALSE(r.entry->pending());
    EXPECT_EQ(r.ratchet->state(), btc::RatchetState::CONFIRMED);
    r.deferred.run_all();
    EXPECT_EQ(r.deferred.size(), 0u);
}

// A failed guard steps nothing and gets the last pair, though the node's
// published best (what best_share_hash answers a failed guard) moved.
TEST(BtcRatchetEntry, AFailedGuardStepsNothing)
{
    QuietLog quiet;
    Sim r(confirmation_window() - 1);
    uint256 tip = r.node->grow(uint256(), 1, 10);
    r.node->best(tip);
    r.tick();
    const Pair before = r.entry->read();
    Busy busy(*r.node, [&] {
        r.node->add(H(11), tip);
        r.node->best(H(11));
        r.node->publish_best_decision();                 // published best: 11
    });
    auto g = r.node->read_tracker();
    ASSERT_FALSE(static_cast<bool>(g));
    ASSERT_EQ(r.node->best_share_hash(g), H(11));
    EXPECT_EQ(r.entry->step(g), before);
    busy.release();
    EXPECT_EQ(r.ratchet->state(), btc::RatchetState::ACTIVATED) << "a failed guard stepped the ratchet";
}

// The dashboard reads step nothing; before any step they answer what the
// loaded state mints.
TEST(BtcRatchetEntry, TheDashboardReadsStepNothing)
{
    QuietLog quiet;
    Sim r(confirmation_window() - 1);
    EXPECT_EQ(r.entry->read(), Pair(36, 36)) << "ACTIVATED mints the target";
    uint256 tip = r.node->grow(uint256(), 1, 10);
    r.node->best(tip);
    r.tick();
    r.node->add(H(11), tip);
    r.node->best(H(11));
    for (int i = 0; i < 5; ++i)
        EXPECT_EQ(r.entry->read(), Pair(36, 36));
    EXPECT_EQ(r.ratchet->state(), btc::RatchetState::ACTIVATED);
    r.tick();
    EXPECT_EQ(r.ratchet->state(), btc::RatchetState::CONFIRMED);
}

// ── Threads: two job builders, the tick, a dashboard reader ────────────────

// The compute thread adds N shares under the exclusive lock; two job threads
// step under the shared lock, the IO thread ticks (and retries), a reader
// reads the pair and its change count. The best only rises, so the count is
// the depth gained: exactly N, however the calls interleave. (The callers
// pause between calls, as job builds do: back-to-back shared locks on three
// threads would keep the writer out.)
TEST(BtcRatchetEntry, TwoJobThreadsAndTheTickCountEachHeightOnce)
{
    QuietLog quiet;
    constexpr uint64_t kShares = 200;
    for (const int32_t extra : {0, 1}) {
        Sim r(confirmation_window() - static_cast<int32_t>(kShares) - extra);
        uint256 tip = r.node->grow(uint256(), 1, 10);
        r.node->best(tip);
        r.tick();

        std::atomic<bool> done{false};
        std::thread compute([&] {
            uint256 t = tip;
            for (uint64_t i = 11; i < 11 + kShares; ++i) {
                {
                    std::unique_lock<std::shared_mutex> lk(r.node->tracker_mutex());
                    r.node->add(H(i), t);
                    r.node->best(H(i));
                }
                t = H(i);
                std::this_thread::yield();
            }
            done.store(true);
        });
        const auto pause = [] { std::this_thread::sleep_for(std::chrono::microseconds(50)); };
        auto jobs = [&](uint64_t salt) {
            while (!done.load()) {
                {
                    auto g = r.node->read_tracker();
                    if (g) job_step(*r.entry, g, H(1 + salt));
                }
                pause();
            }
        };
        std::thread job1(jobs, 0), job2(jobs, 3);
        std::thread reader([&] {
            while (!done.load()) {
                (void)r.entry->read();
                (void)r.entry->pair_changes();
                pause();
            }
        });
        std::thread io([&] {
            while (!done.load()) {
                r.entry->tick();
                r.deferred.run_all();
                pause();
            }
        });
        compute.join();
        job1.join();
        job2.join();
        reader.join();
        io.join();
        EXPECT_TRUE(r.entry->tick());
        r.deferred.run_all();
        EXPECT_EQ(r.ratchet->state(), extra == 0 ? btc::RatchetState::CONFIRMED : btc::RatchetState::ACTIVATED)
            << "count owed " << kShares + extra << " after " << kShares << " shares";
    }
}

// ── A job whose steps straddle a transition ────────────────────────────────

namespace {

std::vector<uint256> mine(btc::coin::HeaderChain& chain, uint32_t n)
{
    std::vector<uint256> hashes;
    const auto now = static_cast<uint32_t>(std::time(nullptr));
    uint256 prev = chain.tip()->block_hash;
    for (uint32_t i = 0; i < n; ++i) {
        btc::coin::BlockHeaderType h;
        h.m_version = 0x20000000;
        h.m_previous_block = prev;
        h.m_merkle_root.SetHex("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b");
        h.m_timestamp = now - 60 - (n - 1 - i) * 600;
        h.m_bits = 0x207fffff;   // regtest powLimit
        h.m_nonce = 0;
        const uint256 limit = btc::coin::target_from_bits(h.m_bits);
        while (!(btc::coin::block_hash(h) <= limit))
            ++h.m_nonce;
        EXPECT_TRUE(chain.add_header(h)) << "header " << i + 1;
        prev = btc::coin::block_hash(h);
        hashes.push_back(prev);
    }
    return hashes;
}

std::vector<unsigned char> p2pkh(unsigned char fill)
{
    std::vector<unsigned char> s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, fill);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

} // namespace

// The job's PPLNS map step answers V35 (VOTING); a share arrives and the best
// changes before its share-fields step, which makes the VOTING -> ACTIVATED
// transition and answers V36. The entry's change count moved during the build,
// so the work source holds the job. The next build, at one best, is issued
// with the V36 pair.
TEST(BtcRatchetEntry, ABestChangeWithATransitionBetweenTwoSitesHoldsTheJob)
{
    QuietLog quiet;
    const uint64_t cl = btc::PoolConfig::chain_length();
    RNode node;
    const uint256 tip = node.grow(uint256(), 1, cl - 1);   // one share short of a full window voting 36
    node.best(tip);
    const std::string path = temp_path("held");
    auto ratchet = std::make_shared<btc::AutoRatchet>(path);
    ASSERT_EQ(ratchet->state(), btc::RatchetState::VOTING);
    auto entry = std::make_shared<Entry>(node, ratchet);

    btc::coin::HeaderChain chain(btc::coin::BTCChainParams::regtest());
    ASSERT_TRUE(chain.init());
    mine(chain, 20);
    btc::coin::Mempool pool;
    btc::stratum::BTCWorkSource ws(chain, pool, /*is_testnet=*/false,
                                   [](const std::vector<unsigned char>&, uint32_t) { return true; });
    ws.set_donation_script(p2pkh(0xd0));

    std::vector<Pair> pplns_pairs, ref_pairs;
    bool share_arrives = true;
    ws.set_pplns_fn([&](const uint256&, const uint256&, uint64_t subsidy, const std::vector<unsigned char>&) {
        auto g = node.read_tracker();
        pplns_pairs.push_back(entry->step(g));             // main_btc's PPLNS site
        return std::map<std::vector<unsigned char>, double>{{p2pkh(0x01), static_cast<double>(subsidy)}};
    });
    ws.set_ref_hash_fn([&](const uint256&, const std::vector<unsigned char>&, const std::vector<unsigned char>&,
                           uint64_t, uint32_t, uint32_t, bool, const std::vector<uint256>&, const uint256&,
                           const std::vector<unsigned char>&, const btc::stratum::BTCWorkSource::MergedScripts&) {
        if (share_arrives) {                               // between the two sites
            node.add(H(cl), tip);
            node.best(H(cl));
            share_arrives = false;
        }
        auto g = node.read_tracker();
        const Pair p = entry->step(g);                     // main_btc's share-fields site
        ref_pairs.push_back(p);
        core::stratum::RefHashResult r;
        r.ref_hash.SetHex("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff");
        r.share_version = p.first;
        r.desired_version = static_cast<uint64_t>(p.second);
        return r;
    });
    ws.set_share_version_epoch_fn([&] { return entry->pair_changes(); });
    ASSERT_FALSE(ws.get_current_work_template().empty());

    const auto held = ws.build_connection_coinbase(uint256(), "00000000", p2pkh(0x02), {});
    ASSERT_EQ(pplns_pairs.size(), 1u);
    ASSERT_EQ(ref_pairs.size(), 1u);
    EXPECT_EQ(pplns_pairs[0], Pair(35, 36));
    EXPECT_EQ(ref_pairs[0], Pair(36, 36));
    EXPECT_EQ(ratchet->state(), btc::RatchetState::ACTIVATED);
    EXPECT_TRUE(held.held) << "a job built across the transition was issued";
    EXPECT_EQ(held.held_reason, "the share version changed while the job was built");

    const auto next = ws.build_connection_coinbase(uint256(), "00000000", p2pkh(0x02), {});
    EXPECT_FALSE(next.held) << next.held_reason;
    EXPECT_EQ(next.snapshot.frozen_ref.share_version, 36);
    EXPECT_EQ(pplns_pairs.back(), Pair(36, 36));
    std::remove(path.c_str());
}

// ── Source pins ─────────────────────────────────────────────────────────────

// The entry is the one stepping call: every other get_share_version call
// passes no share (uint256::ZERO, the start-up reads), and the impl/btc
// sources call it nowhere else.
TEST(BtcRatchetEntry, OnlyTheEntryStepsAtAShare)
{
    const std::string main = read_src(BTC_MAIN_SRC);
    ASSERT_FALSE(main.empty());
    const auto main_calls = call_args(main, "get_share_version");
    EXPECT_EQ(main_calls.size(), 2u);
    for (const auto& a : main_calls)
        EXPECT_NE(a.find("uint256::ZERO"), std::string::npos) << "main_btc.cpp: get_share_version(" << a << ")";

    namespace fs = std::filesystem;
    for (const auto& e : fs::recursive_directory_iterator(impl_btc_dir())) {
        if (!e.is_regular_file()) continue;
        const auto p = e.path();
        if (p.extension() != ".cpp" && p.extension() != ".hpp") continue;
        if (p.parent_path().filename() == "test") continue;
        const auto name = p.filename().string();
        if (name == "auto_ratchet.hpp" || name == "ratchet_entry.hpp") continue;
        EXPECT_EQ(call_args(read_src(p.string()), "get_share_version").size(), 0u) << p;
    }

    const std::string entry = read_src(impl_btc_dir() + "/ratchet_entry.hpp");
    const auto entry_calls = call_args(entry, "get_share_version");
    ASSERT_EQ(entry_calls.size(), 1u);
    EXPECT_EQ(squash_spaces(entry_calls[0]), "*guard, best");
    const auto sq = squash_spaces(entry);
    const auto refuse = sq.find("if (!guard) return read();");
    const auto read_best = sq.find("const uint256 best = node_.best_share_hash(guard);");
    const auto call = sq.find("ratchet_->get_share_version(*guard, best)");
    ASSERT_NE(refuse, std::string::npos) << "step() must refuse a failed guard";
    ASSERT_NE(read_best, std::string::npos);
    ASSERT_NE(call, std::string::npos);
    EXPECT_LT(refuse, read_best);
    EXPECT_LT(read_best, call);
}

// main_btc's job sites step through the entry with their guard, the dashboard
// sites read, and the node's sample hook ticks.
TEST(BtcRatchetEntry, MainWiresTheJobSitesTheReadersAndTheTick)
{
    const std::string main = read_src(BTC_MAIN_SRC);
    ASSERT_FALSE(main.empty());
    EXPECT_EQ(count_of(main, "ratchet_entry->step(guard)"), 3u) << "PPLNS map, V35 outputs, share fields";
    EXPECT_EQ(count_of(main, "ratchet_entry->step("), 3u);
    EXPECT_EQ(count_of(main, "ratchet_entry->read()"), 3u) << "web PPLNS, dashboard payouts, stats";
    EXPECT_EQ(count_of(main, "set_on_share_chain_sample([ratchet_entry]() { ratchet_entry->tick(); });"), 1u);
    EXPECT_EQ(count_of(main, "set_on_share_chain_sample(nullptr)"), 1u);
    EXPECT_EQ(count_of(main, "work_source->set_share_version_epoch_fn([ratchet_entry]() { return ratchet_entry->pair_changes(); });"), 1u)
        << "a job whose ratchet answer moved during its build is held";
}

// The submit mints with the pair frozen on the job at build time: the mint
// (deferred_mint_btc.hpp) and its callback in main_btc ask no ratchet, and the work source freezes the
// share-fields callback's pair on the job.
TEST(BtcRatchetEntry, SubmitMintsWithTheJobsFrozenPair)
{
    const std::string main = read_src(BTC_MAIN_SRC);
    const auto begin = main.find("work_source->set_create_share_fn(");
    ASSERT_NE(begin, std::string::npos);
    auto end = main.find("work_source->set_", begin + 10);
    if (end == std::string::npos) end = main.size();
    const std::string mint = read_src(BTC_MINT_SRC);
    EXPECT_NE(mint.find("= job.frozen_ref.share_version;"), std::string::npos);
    EXPECT_NE(mint.find("= job.frozen_ref.desired_version;"), std::string::npos);
    const std::string create = main.substr(begin, end - begin) + mint;
    EXPECT_EQ(create.find("get_share_version"), std::string::npos);
    EXPECT_EQ(create.find("ratchet_entry"), std::string::npos);
    EXPECT_EQ(create.find("auto_ratchet"), std::string::npos);

    const std::string ws = squash_spaces(read_src(impl_btc_dir() + "/stratum/work_source.cpp"));
    EXPECT_NE(ws.find("snap.frozen_ref.share_version = rh_result.share_version;"), std::string::npos);
    EXPECT_NE(ws.find("snap.frozen_ref.desired_version = rh_result.desired_version;"), std::string::npos);
}

// The node samples the ratchet on the IO thread when the best changed (think,
// clean) and when clean's drop-tails step removed shares, after the lock is
// released.
TEST(BtcRatchetEntry, TheNodeSamplesOnBestChangeAndAfterDroppedTails)
{
    const std::string node = squash_spaces(read_src(BTC_NODE_SRC));
    ASSERT_FALSE(node.empty());
    const auto think_refresh = node.find("if (m_on_best_share_changed) m_on_best_share_changed(); "
                                         "if (m_on_share_chain_sample) m_on_share_chain_sample();");
    EXPECT_NE(think_refresh, std::string::npos) << "run_think's IO phase, on a best change";
    const auto dropped = node.find("clean_dropped_tails = total_dropped > 0;");
    const auto post = node.find("boost::asio::post(*m_context, [this, clean_best_changed, clean_dropped_tails]()");
    const auto fire = node.find("if ((clean_best_changed || clean_dropped_tails) && m_on_share_chain_sample) "
                                "m_on_share_chain_sample();");
    ASSERT_NE(dropped, std::string::npos);
    ASSERT_NE(post, std::string::npos);
    ASSERT_NE(fire, std::string::npos);
    EXPECT_LT(dropped, post);
    EXPECT_LT(post, fire);
    EXPECT_EQ(count_of(node, "m_on_share_chain_sample()"), 2u);
}
