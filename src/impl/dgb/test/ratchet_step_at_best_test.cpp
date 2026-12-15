// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The share-version ratchet steps only at the node's best (rides
// dgb_share_test).
//
// While ACTIVATED, AutoRatchet adds each rise of the chain depth between two
// calls and follows the depth down (p2pool-merged-v36 data.py:3267-3270), and
// every p2pool call passes the node's best (work.py:1122, :2893, :2983).
// c2pool-dgb stepped it at each job's own prev: a prev behind the best, or on
// a fork the best had left, moved the last depth back, and the next call
// counted the same heights again (CONFIRMED early). A node that built no jobs
// never stepped it.
//
// dgb::DgbVersionPolicy::step_at_best is the one stepping entry: the node's
// best, read under the tracker guard its caller holds. Its samples: each job
// build, each best change, each clean pass that dropped tails, and a sample a
// busy tracker skipped (taken at the next step or clean pass). The KATs drive
// a scripted chain through dgb::chain_ratchet_samples and the entry, feed a
// reference of data.py's count the (best, depth at the call) samples, and
// compare the count, the state and the state file.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/dgb/auto_ratchet_wire.hpp>
#include <impl/dgb/config_pool.hpp>
#include <impl/dgb/node.hpp>
#include <impl/dgb/params.hpp>
#include <impl/dgb/run_loop_mint.hpp>   // mint_local_share_at_frozen_version (the mint main_dgb binds)
#include <impl/dgb/share.hpp>
#include <impl/dgb/share_tracker.hpp>
#include <impl/dgb/coin/block.hpp>

#include <core/netaddress.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include "ratchet_test_node.hpp"

#include <boost/log/core.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <span>
#include <sstream>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>
#include <unistd.h>

#ifndef DGB_MAIN_SRC
#error "DGB_MAIN_SRC (path of src/c2pool/main_dgb.cpp) is not defined"
#endif
#ifndef DGB_NODE_SRC
#error "DGB_NODE_SRC (path of src/impl/dgb/node.cpp) is not defined"
#endif

namespace {

using dgb::RatchetState;
using Pair = std::pair<int64_t, int64_t>;

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

// The testnet window (CHAIN_LENGTH 400), so a confirmation (2*CL) fits a KAT.
struct TestnetScope {
    bool was = dgb::PoolConfig::is_testnet;
    TestnetScope() { dgb::PoolConfig::is_testnet = true; }
    ~TestnetScope() { dgb::PoolConfig::is_testnet = was; }
};

constexpr int kCl = 400;

// Reference: p2pool-merged-v36 3c96a793 data.py AutoRatchet on (depth of the
// best at the call) samples, for a chain whose every share is V36 and votes
// 36 (vote and share 100%, the tail guard passes) and whose YES-votes come
// from two origins (Sim::add), so the #920 origin gate passes at the same
// sample:
//   VOTING, full window (depth >= CL): ACTIVATED, count = max(0, depth - CL),
//     last_seen = depth; CONFIRMED at once when count >= 2*CL; saved.
//   ACTIVATED: if last_seen is set and depth > last_seen: count += depth -
//     last_seen; last_seen = depth (:3267-3270); CONFIRMED (saved) when count
//     >= 2*CL.
//   A restart loads the saved count; last_seen is not saved.
struct OracleCount {
    RatchetState state = RatchetState::VOTING;
    int count = 0;
    int saved_count = 0;
    std::optional<int> last_seen;
    int samples = 0;

    void sample(int depth)
    {
        ++samples;
        if (depth < 1)
            return;
        if (state == RatchetState::VOTING) {
            if (depth >= kCl) {
                state = RatchetState::ACTIVATED;
                count = std::max(0, depth - kCl);
                last_seen = depth;
                if (count >= 2 * kCl)
                    state = RatchetState::CONFIRMED;
                saved_count = count;
            }
            return;
        }
        if (state != RatchetState::ACTIVATED)
            return;
        if (last_seen && depth > *last_seen)
            count += depth - *last_seen;
        last_seen = depth;
        if (count >= 2 * kCl) {
            state = RatchetState::CONFIRMED;
            saved_count = count;
        }
    }
    void restart()
    {
        count = saved_count;
        last_seen.reset();
    }
};

// A policy with a hash-taking stepping call (master's select, or a hash
// argument on the entry). The policy must have none; if one comes back, the
// job build below uses it with the job's prev, as master's main_dgb did, so
// the stale-prev KATs see it.
template <class P, class = void>
struct HasSelect : std::false_type {};
template <class P>
struct HasSelect<P, std::void_t<decltype(std::declval<P&>().select(std::declval<dgb::ShareTracker&>(),
                                                                   std::declval<const uint256&>()))>>
    : std::true_type {};
template <class P, class N, class G, class = void>
struct EntryTakesAHash : std::false_type {};
template <class P, class N, class G>
struct EntryTakesAHash<P, N, G, std::void_t<decltype(std::declval<P&>().step_at_best(
                                    std::declval<N&>(), std::declval<G&>(), std::declval<const uint256&>()))>>
    : std::true_type {};

// The ratchet step of main_dgb's job build (its producer), under the job's
// own guard, for a job built on `job_prev`.
template <class P, class N, class G>
Pair job_step(P& policy, N& node, G& guard, const uint256& job_prev)
{
    if constexpr (HasSelect<P>::value)
        return policy.select(*guard, job_prev);
    else if constexpr (EntryTakesAHash<P, N, G>::value)
        return policy.step_at_best(node, guard, job_prev);
    else
        return policy.step_at_best(node, guard);
}

std::string state_path(const char* tag)
{
    return std::string("/tmp/dgb_ratchet_step_") + tag + "_" + std::to_string(::getpid()) + ".json";
}

// A node with --v36-ratchet over a scripted sharechain.
struct Sim {
    TestnetScope net;
    QuietLog quiet;
    // Two origins (#920, auto_ratchet_origin.hpp): every other share came
    // from `peer`, stamped after this run's start (live_since); the rest were
    // minted here. A window of two or more shares holds both.
    const NetService peer{"203.0.113.7", 5024};
    const uint32_t live = static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count() + 3600);
    std::string path;
    dgb::ShareTracker tracker;
    dgb_test::RatchetTestNode node{tracker};
    std::shared_ptr<dgb::DgbVersionPolicy> policy;
    std::function<void()> on_best;   // the best-change hook, as wire_best_share gets it
    OracleCount ref;
    std::vector<uint256> line;       // the best's branch, oldest retained share first
    uint64_t next_id = 1;

    explicit Sim(const char* tag) : path(state_path(tag))
    {
        std::remove(path.c_str());
        start();
    }
    ~Sim() { std::remove(path.c_str()); }

    // The policy from its state file and the samples bound, as main_dgb does
    // at startup.
    void start()
    {
        policy = std::make_shared<dgb::DgbVersionPolicy>(true, path);
        on_best = dgb::chain_ratchet_samples(node, policy, {});
    }

    // A share on `prev`, added under the exclusive lock (think()).
    uint256 add(const uint256& prev, uint64_t vote = 36, bool v36 = true)
    {
        const uint256 h(next_id++);
        dgb::ShareType st;
        auto fill = [&](auto* s) {
            s->m_desired_version = vote;
            s->m_bits = 0x1e0fffff;
            s->m_max_bits = 0x1e0fffff;
            s->m_timestamp = 1790000000u + 15u * static_cast<uint32_t>(next_id);
            s->m_absheight = static_cast<uint32_t>(next_id);
            if (next_id % 2) {
                s->peer_addr = peer;
                s->m_timestamp = live + 15u * static_cast<uint32_t>(next_id);
            }
        };
        if (v36) {
            auto* s = new dgb::MergedMiningShare(h, prev);
            fill(s);
            st = s;
        } else {
            auto* s = new dgb::PaddingBugfixShare(h, prev);
            fill(s);
            st = s;
        }
        auto l = node.write_lock();
        tracker.add(st);
        return h;
    }

    int depth(const uint256& h)
    {
        std::shared_lock<std::shared_mutex> l(node.mu);
        return tracker.chain.contains(h) ? tracker.chain.get_height(h) : 0;
    }
    uint256 best()
    {
        std::shared_lock<std::shared_mutex> l(node.mu);
        return node.best;
    }
    int best_depth() { return depth(best()); }
    dgb::DgbVersionPolicy::Progress progress() { return policy->progress(); }

    // think() sets a new best; its IO phase runs the hook, which ticks the
    // ratchet and then refreshes the jobs' best-share cell. p2pool samples
    // there too (work.py:1122).
    void best_change(const uint256& h, bool busy = false)
    {
        node.set_best(h);
        ref.sample(depth(h));
        node.busy = busy;
        on_best();
        node.busy = false;
        node.publish(h);
    }

    // A new share on the best's branch becomes the best.
    uint256 grow(uint64_t vote = 36, bool v36 = true, bool busy = false)
    {
        const uint256 h = add(line.empty() ? uint256() : line.back(), vote, v36);
        line.push_back(h);
        best_change(h, busy);
        return h;
    }

    // A clean pass that drops the `n` oldest shares of the best's branch; the
    // best does not change. Its IO phase calls the clean-pass hook.
    void prune(int n, bool busy = false)
    {
        {
            auto l = node.write_lock();
            for (int i = 0; i < n; ++i) {
                tracker.chain.remove(line.front());
                line.erase(line.begin());
            }
        }
        ref.sample(best_depth());
        node.busy = busy;
        ASSERT_TRUE(node.on_clean_pass);
        node.on_clean_pass(true);
        node.busy = false;
    }

    // A clean pass that drops nothing.
    void clean()
    {
        ASSERT_TRUE(node.on_clean_pass);
        node.on_clean_pass(false);
    }

    // main_dgb's job build on `prev` (the prev it read from the best-share
    // cell): a busy tracker holds the job (no step); else one step under the
    // job's guard. p2pool builds every job on its best and samples there.
    std::optional<Pair> job(const uint256& prev)
    {
        const int d = best_depth();
        node.publish(prev);
        auto g = node.read_tracker();
        if (!g)
            return std::nullopt;
        ref.sample(d);
        return job_step(*policy, node, g, prev);
    }

    // Shares added with no sample (a node loading its chain).
    void add_silent(int n)
    {
        for (int i = 0; i < n; ++i)
            line.push_back(add(line.empty() ? uint256() : line.back()));
    }

    // A branch of `n` new shares on line[keep - 1]; the best's branch becomes
    // line[0, keep) + the new shares (not yet the best).
    std::vector<uint256> fork(size_t keep, int n, uint64_t vote = 36)
    {
        std::vector<uint256> nl(line.begin(), line.begin() + static_cast<std::ptrdiff_t>(keep));
        for (int i = 0; i < n; ++i)
            nl.push_back(add(nl.back(), vote));
        return nl;
    }

    bool file_exists() const { return std::filesystem::exists(path); }

    void expect_matches(const std::string& where)
    {
        const auto p = progress();
        EXPECT_EQ(p.state, ref.state) << where;
        EXPECT_EQ(p.confirm_count, ref.count) << where;
    }
};

// The minted share's version, as mint_follows_autoratchet_test reads it.
struct MintInputs {
    std::vector<unsigned char> header_bytes;
    std::vector<unsigned char> coinbase_bytes;
    uint64_t                   subsidy = 0;
    uint256                    prev_share;
    std::vector<uint256>       merkle_branches;
    std::vector<unsigned char> payout_script;
    bool                       segwit_active = false;
    int64_t                    share_version = 36;
    uint64_t                   desired_version = 36;
};

std::vector<unsigned char> header80()
{
    dgb::coin::BlockHeaderType hdr;
    hdr.m_version   = 0x20000002u;
    hdr.m_previous_block = uint256S("00000000000000000000000000000000000000000000000000000000deadbeef");
    hdr.m_merkle_root = uint256S("00000000000000000000000000000000000000000000000000000000cafef00d");
    hdr.m_timestamp = 1718700000u;
    hdr.m_bits      = 0x1e0ffff0u;
    hdr.m_nonce     = 0x12345678u;
    PackStream packed = pack<dgb::coin::BlockHeaderType>(hdr);
    return {reinterpret_cast<unsigned char*>(packed.data()),
            reinterpret_cast<unsigned char*>(packed.data()) + packed.size()};
}

std::string read_text(const std::string& path)
{
    std::ifstream in(path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// Comments blanked (strings kept), so a pin sees code only.
std::string strip_comments(const std::string& s)
{
    std::string out = s;
    enum { kCode, kLine, kBlock, kStr, kChr } st = kCode;
    for (size_t i = 0; i < out.size(); ++i) {
        const char c = out[i];
        const char n = (i + 1 < out.size()) ? out[i + 1] : '\0';
        switch (st) {
        case kCode:
            if (c == '/' && n == '/') { st = kLine;  out[i] = ' '; out[i + 1] = ' '; ++i; }
            else if (c == '/' && n == '*') { st = kBlock; out[i] = ' '; out[i + 1] = ' '; ++i; }
            else if (c == '"')  st = kStr;
            else if (c == '\'') st = kChr;
            break;
        case kLine:
            if (c == '\n') st = kCode; else out[i] = ' ';
            break;
        case kBlock:
            if (c == '*' && n == '/') { out[i] = ' '; out[i + 1] = ' '; ++i; st = kCode; }
            else if (c != '\n') out[i] = ' ';
            break;
        case kStr:
            if (c == '\\') ++i; else if (c == '"') st = kCode;
            break;
        case kChr:
            if (c == '\\') ++i; else if (c == '\'') st = kCode;
            break;
        }
    }
    return out;
}

size_t count_of(const std::string& hay, const std::string& needle)
{
    size_t n = 0, pos = 0;
    while ((pos = hay.find(needle, pos)) != std::string::npos) { ++n; pos += needle.size(); }
    return n;
}

std::string section(const std::string& s, const std::string& from, const std::string& to)
{
    const auto a = s.find(from);
    if (a == std::string::npos)
        return {};
    const auto b = s.find(to, a);
    return s.substr(a, b == std::string::npos ? std::string::npos : b - a);
}

} // namespace

// 1. Shares arrive one by one, a job is built at each best, then the depth
// holds at 2*CL+10/11 by prunes: the count equals the reference at every
// sample and CONFIRMED comes at the reference's sample.
TEST(DgbRatchetStepAtBest, TipOnlySequenceMatchesTheOracle)
{
    Sim s("tip");
    while (s.best_depth() < 2 * kCl + 11) {
        s.grow();
        ASSERT_TRUE(s.job(s.best()));
        s.expect_matches("rising, depth " + std::to_string(s.best_depth()));
    }
    ASSERT_EQ(s.ref.state, RatchetState::ACTIVATED);
    for (int i = 0; i < 2 * kCl && s.ref.state != RatchetState::CONFIRMED; ++i) {
        s.prune(1);
        s.expect_matches("pruned, round " + std::to_string(i));
        s.grow();
        ASSERT_TRUE(s.job(s.best()));
        s.expect_matches("plateau, round " + std::to_string(i));
    }
    EXPECT_EQ(s.ref.state, RatchetState::CONFIRMED);
    EXPECT_EQ(s.progress().state, RatchetState::CONFIRMED);
}

// 2. Tip A at h, a job on an ancestor at h-5, then the child at h+1: +1.
TEST(DgbRatchetStepAtBest, AStaleJobPrevCountsOnce)
{
    Sim s("stale");
    for (int i = 0; i < kCl + 50; ++i)
        s.grow();
    ASSERT_EQ(s.progress().state, RatchetState::ACTIVATED);
    const int before = s.progress().confirm_count;
    const uint256 stale = s.line[s.line.size() - 1 - 5];
    ASSERT_EQ(s.depth(stale), s.best_depth() - 5);
    const auto pair = s.job(stale);
    ASSERT_TRUE(pair);
    EXPECT_EQ(*pair, Pair(36, 36)) << "the job takes the pair of the step at the best";
    EXPECT_EQ(s.progress().confirm_count, before);
    s.grow();
    EXPECT_EQ(s.progress().confirm_count, before + 1) << "the stale prev's heights were counted again";
    s.expect_matches("after the child");
}

// 3. On the prune plateau (2*CL+11, pruned to 2*CL+10, a child at 2*CL+11)
// each new share adds +1. Ticks only.
TEST(DgbRatchetStepAtBest, APrunedPlateauStillAdvances)
{
    Sim s("plateau");
    while (s.best_depth() < 2 * kCl + 11)
        s.grow();
    ASSERT_EQ(s.progress().state, RatchetState::ACTIVATED);
    for (int i = 0; i < 5; ++i) {
        const int before = s.progress().confirm_count;
        s.prune(1);
        ASSERT_EQ(s.best_depth(), 2 * kCl + 10);
        s.grow();
        ASSERT_EQ(s.best_depth(), 2 * kCl + 11);
        EXPECT_EQ(s.progress().confirm_count, before + 1) << "round " << i;
        s.expect_matches("round " + std::to_string(i));
    }
}

// 4. A stale prev is never fed: a job on an ancestor whose own window votes
// below 50% (full window) causes no ACTIVATED -> VOTING and no save.
TEST(DgbRatchetStepAtBest, AStalePrevIsNeverFed)
{
    Sim s("never-fed");
    for (int i = 0; i < kCl; ++i)
        s.grow(/*vote=*/35, /*v36=*/false);
    for (int i = 0; i < kCl && s.progress().state != RatchetState::ACTIVATED; ++i)
        s.grow();
    ASSERT_EQ(s.progress().state, RatchetState::ACTIVATED);
    for (int i = 0; i < 10; ++i)
        s.grow();
    // Depth 450: 50 of its 400 window shares vote 36 (12%).
    const uint256 stale = s.line[449];
    ASSERT_EQ(s.depth(stale), 450);
    std::remove(s.path.c_str());
    const auto before = s.progress();
    const auto pair = s.job(stale);
    ASSERT_TRUE(pair);
    EXPECT_EQ(pair->first, 36);
    EXPECT_EQ(s.progress().state, RatchetState::ACTIVATED) << "the stale prev's window was fed";
    EXPECT_EQ(s.progress().confirm_count, before.confirm_count);
    EXPECT_EQ(s.progress().last_seen_height, before.last_seen_height);
    EXPECT_FALSE(s.file_exists()) << "the ratchet saved its state on a stale prev";
}

// 5. Reorgs to a shorter branch and to a longer sibling branch: the count
// follows the reference at every sample.
TEST(DgbRatchetStepAtBest, AReorgToASiblingFollowsTheOracle)
{
    Sim s("reorg");
    for (int i = 0; i < kCl + 30; ++i) {
        s.grow();
        ASSERT_TRUE(s.job(s.best()));
    }
    s.expect_matches("before");
    // A shorter branch from depth 425: its tip at 427.
    s.line = s.fork(425, 2);
    s.best_change(s.line.back());
    ASSERT_EQ(s.best_depth(), 427);
    s.expect_matches("shorter branch");
    for (int i = 0; i < 6; ++i) {
        s.grow();
        ASSERT_TRUE(s.job(s.best()));
        s.expect_matches("on the shorter branch " + std::to_string(i));
    }
    // A longer sibling branch from depth 430: its tip at 437.
    s.line = s.fork(430, 7);
    s.best_change(s.line.back());
    ASSERT_EQ(s.best_depth(), 437);
    s.expect_matches("longer branch");
    s.grow();
    s.expect_matches("on the longer branch");
}

// 6. A node that builds no jobs: the best-change tick alone steps the ratchet.
TEST(DgbRatchetStepAtBest, ANonMiningNodeStepsOnBestChange)
{
    Sim s("non-mining");
    for (int i = 0; i < kCl + 30; ++i)
        s.grow();
    EXPECT_EQ(s.policy->steps(), static_cast<uint64_t>(kCl + 30));
    EXPECT_EQ(s.progress().state, RatchetState::ACTIVATED);
    EXPECT_EQ(s.progress().confirm_count, 30);
    s.expect_matches("ticks only");
}

// 7. Best X on a fork, the best back to Y on the other branch, a job still on
// X, then a child of Y: the job steps nothing (count, state, no save).
TEST(DgbRatchetStepAtBest, AStaleJobOnAnAbandonedForkStepsNothing)
{
    Sim s("abandoned");
    for (int i = 0; i < kCl + 40; ++i)
        s.grow();
    const std::vector<uint256> main_line = s.line;
    const uint256 y = main_line.back();               // depth 440
    const std::vector<uint256> fork = s.fork(430, 13); // X at depth 443
    const uint256 x = fork.back();
    s.line = fork;
    s.best_change(x);
    ASSERT_EQ(s.best_depth(), 443);
    s.line = main_line;
    s.best_change(y);
    ASSERT_EQ(s.best_depth(), 440);
    s.expect_matches("back on Y");
    std::remove(s.path.c_str());
    const auto before = s.progress();
    ASSERT_TRUE(s.job(x));
    EXPECT_EQ(s.progress().state, before.state);
    EXPECT_EQ(s.progress().confirm_count, before.confirm_count) << "the job on X stepped the ratchet";
    EXPECT_EQ(s.progress().last_seen_height, before.last_seen_height);
    EXPECT_FALSE(s.file_exists()) << "the job on X saved the state";
    s.grow();
    EXPECT_EQ(s.progress().confirm_count, before.confirm_count + 1);
    s.expect_matches("child of Y");
}

// 8. Ticks only, the depth held at 2*CL+10/11 by prunes: CONFIRMED, at the
// reference's sample (the post-prune tick is what lets it count).
TEST(DgbRatchetStepAtBest, ANonMiningNodeOnThePrunePlateauStillConfirms)
{
    Sim s("plateau-confirms");
    while (s.best_depth() < 2 * kCl + 11)
        s.grow();
    int rounds = 0;
    for (; rounds < 2 * kCl && s.ref.state != RatchetState::CONFIRMED; ++rounds) {
        s.prune(1);
        s.grow();
        s.expect_matches("round " + std::to_string(rounds));
    }
    EXPECT_EQ(s.ref.state, RatchetState::CONFIRMED);
    EXPECT_EQ(s.progress().state, RatchetState::CONFIRMED) << "after " << rounds << " plateau shares";
    EXPECT_GT(rounds, 0);
}

// A sample skipped on a busy tracker only counts less, never more. Same
// plateau, some ticks busy: the count never passes the reference, and
// CONFIRMED never comes before the reference's.
TEST(DgbRatchetStepAtBest, ABusySampleOnlyCountsLess)
{
    Sim s("busy");
    int i = 0;
    while (s.best_depth() < 2 * kCl + 11) {
        s.grow(36, true, /*busy=*/(++i % 7) == 0);
        EXPECT_LE(s.progress().confirm_count, s.ref.count);
    }
    for (int round = 0; round < 3 * kCl && s.ref.state != RatchetState::CONFIRMED; ++round) {
        s.prune(1, /*busy=*/round % 5 == 0);
        EXPECT_LE(s.progress().confirm_count, s.ref.count) << "round " << round;
        if (round % 3 == 0)
            s.clean();
        s.grow(36, true, /*busy=*/round % 4 == 0);
        EXPECT_LE(s.progress().confirm_count, s.ref.count) << "round " << round;
        if (s.progress().state == RatchetState::CONFIRMED)
            EXPECT_EQ(s.ref.state, RatchetState::CONFIRMED) << "CONFIRMED before the reference";
    }
    EXPECT_GT(s.policy->samples_skipped(), 0u);
}

// A post-prune sample skipped on a busy tracker is pending, and the next clean
// pass (or the next job build) takes it: the next share still adds +1.
TEST(DgbRatchetStepAtBest, ASkippedPostPruneTickIsTakenNextTime)
{
    Sim s("pending");
    while (s.best_depth() < 2 * kCl + 11)
        s.grow();
    const int c0 = s.progress().confirm_count;

    s.prune(1, /*busy=*/true);
    EXPECT_EQ(s.policy->samples_skipped(), 1u);
    EXPECT_TRUE(s.policy->sample_pending());
    s.clean();
    EXPECT_FALSE(s.policy->sample_pending()) << "the next clean pass did not take the sample";
    EXPECT_EQ(s.progress().last_seen_height, 2 * kCl + 10);
    s.grow();
    EXPECT_EQ(s.progress().confirm_count, c0 + 1);
    s.expect_matches("taken at the clean pass");

    s.prune(1, /*busy=*/true);
    EXPECT_TRUE(s.policy->sample_pending());
    ASSERT_TRUE(s.job(s.best()));
    EXPECT_FALSE(s.policy->sample_pending()) << "the job build did not take the sample";
    s.grow();
    EXPECT_EQ(s.progress().confirm_count, c0 + 2);
    s.expect_matches("taken at the job build");
}

// The entry refuses a failed guard: no step, the last pair, even though the
// node's best and the jobs' cell are a share deeper.
TEST(DgbRatchetStepAtBest, AFailedGuardStepsNothing)
{
    Sim s("failed-guard");
    for (int i = 0; i < kCl + 20; ++i)
        s.grow();
    const auto before = s.progress();
    const Pair last = s.policy->last_pair();
    const uint64_t steps = s.policy->steps();
    const uint256 n = s.add(s.line.back());
    s.line.push_back(n);
    s.node.set_best(n);
    s.node.publish(n);
    s.node.busy = true;
    auto g = s.node.read_tracker();
    ASSERT_FALSE(g);
    EXPECT_EQ(s.policy->step_at_best(s.node, g), last);
    s.node.busy = false;
    EXPECT_EQ(s.policy->steps(), steps);
    EXPECT_EQ(s.policy->refused(), 1u);
    EXPECT_EQ(s.progress().confirm_count, before.confirm_count) << "a failed guard stepped the ratchet";
    EXPECT_EQ(s.progress().last_seen_height, before.last_seen_height);
}

// 9. A sibling at the same height becomes the best: +0; its child: +1.
TEST(DgbRatchetStepAtBest, ASiblingAtTheSameHeightAddsNothing)
{
    Sim s("sibling");
    for (int i = 0; i < kCl + 20; ++i)
        s.grow();
    const int before = s.progress().confirm_count;
    s.line = s.fork(s.line.size() - 1, 1);
    s.best_change(s.line.back());
    ASSERT_EQ(s.best_depth(), kCl + 20);
    EXPECT_EQ(s.progress().confirm_count, before);
    EXPECT_EQ(s.progress().last_seen_height, kCl + 20);
    s.grow();
    EXPECT_EQ(s.progress().confirm_count, before + 1);
    s.expect_matches("sibling's child");
}

// 10. A restart loads the count saved at the last transition; its first call
// counts nothing; the next share +1.
TEST(DgbRatchetStepAtBest, ARestartKeepsTheSavedCountAndCountsNothingOnItsFirstCall)
{
    Sim s("restart");
    s.add_silent(kCl + 50);
    s.best_change(s.line.back());   // activates at depth 450: 50 saved
    ASSERT_EQ(s.progress().state, RatchetState::ACTIVATED);
    ASSERT_EQ(s.progress().confirm_count, 50);
    for (int i = 0; i < 20; ++i)
        s.grow();
    ASSERT_EQ(s.progress().confirm_count, 70);
    s.expect_matches("before the restart");

    s.start();
    s.ref.restart();
    EXPECT_EQ(s.progress().state, RatchetState::ACTIVATED);
    EXPECT_EQ(s.progress().confirm_count, 50);
    EXPECT_EQ(s.progress().last_seen_height, 0);
    ASSERT_TRUE(s.job(s.best()));
    EXPECT_EQ(s.progress().confirm_count, 50) << "the first call after the restart counted";
    EXPECT_EQ(s.progress().last_seen_height, kCl + 70);
    s.expect_matches("first call");
    s.grow();
    EXPECT_EQ(s.progress().confirm_count, 51);
    s.expect_matches("next share");
}

// 11. The best reverts to its parent, then a new child: +1 in all.
TEST(DgbRatchetStepAtBest, TheBestRevertsToItsParentThenAChild)
{
    Sim s("revert");
    for (int i = 0; i < kCl + 20; ++i)
        s.grow();
    const int before = s.progress().confirm_count;
    s.line.pop_back();
    s.best_change(s.line.back());
    ASSERT_EQ(s.best_depth(), kCl + 19);
    s.grow();
    ASSERT_EQ(s.best_depth(), kCl + 20);
    EXPECT_EQ(s.progress().confirm_count, before + 1);
    s.expect_matches("the new child");
}

// 12. The ratchet moves VOTING -> ACTIVATED between a job's build and its
// submit: the share carries the job's version and the submit steps nothing.
TEST(DgbRatchetStepAtBest, SubmitUsesTheJobsFrozenPair)
{
    std::shared_ptr<dgb::DgbVersionPolicy> policy;
    std::optional<Pair> job;
    uint64_t steps = 0;
    dgb::DgbVersionPolicy::Progress before;
    {
        Sim s("submit");
        for (int i = 0; i < kCl - 1; ++i)
            s.grow();
        job = s.job(s.best());
        ASSERT_TRUE(job);
        ASSERT_EQ(s.progress().state, RatchetState::VOTING);
        ASSERT_EQ(*job, Pair(35, 36));
        s.grow();
        ASSERT_EQ(s.progress().state, RatchetState::ACTIVATED);
        ASSERT_EQ(s.policy->last_pair(), Pair(36, 36)) << "a step now mints 36";
        policy = s.policy;
        steps = policy->steps();
        before = policy->progress();
    }
    // The mint main_dgb binds, with the pair frozen on the job (mainnet
    // params, as mint_follows_autoratchet_test).
    auto params = dgb::make_coin_params(/*testnet=*/false);
    params.pow_func = [](std::span<const unsigned char>) { return uint256(); };
    MintInputs in;
    in.header_bytes    = header80();
    in.coinbase_bytes  = {0x03, 0x01, 0x02, 0x03, 0x2f, 0x63, 0x32, 0x2f};
    in.subsidy         = 72000000000ULL;
    in.payout_script   = {0x76, 0xa9, 0x14};
    for (int i = 0; i < 20; ++i) in.payout_script.push_back(static_cast<unsigned char>(0x10 + i));
    in.payout_script.push_back(0x88);
    in.payout_script.push_back(0xac);
    in.share_version   = job->first;
    in.desired_version = static_cast<uint64_t>(job->second);
    const auto hdr = dgb::parse_min_header_80(in.header_bytes);
    ASSERT_TRUE(hdr);
    dgb::ShareTracker minted_into;
    const uint256 h = dgb::mint_local_share_at_frozen_version(in, *hdr, minted_into, params, /*donation=*/66);
    ASSERT_FALSE(h.IsNull());
    int64_t version = -1;
    minted_into.chain.get(h).share.invoke(
        [&](auto* sh) { version = static_cast<int64_t>(std::remove_pointer_t<decltype(sh)>::version); });
    EXPECT_EQ(version, 35) << "the share is not the job's version";
    EXPECT_EQ(policy->steps(), steps) << "the submit stepped the ratchet";
    EXPECT_EQ(policy->progress().state, before.state);
    EXPECT_EQ(policy->progress().confirm_count, before.confirm_count);
    EXPECT_EQ(policy->last_pair(), Pair(36, 36));

    // No stepping call takes a hash, and main_dgb's only step is the job
    // build's, at the best under the job's guard; its mint asks no ratchet.
    EXPECT_FALSE(HasSelect<dgb::DgbVersionPolicy>::value) << "a stepping call takes a hash again";
    EXPECT_FALSE((EntryTakesAHash<dgb::DgbVersionPolicy, dgb_test::RatchetTestNode,
                                  dgb_test::RatchetTestNode::Guard>::value))
        << "the entry takes a hash";
    const std::string code = strip_comments(read_text(DGB_MAIN_SRC));
    ASSERT_FALSE(code.empty());
    EXPECT_EQ(count_of(code, "step_at_best("), 1u);
    EXPECT_EQ(count_of(code, "dgb_versions->step_at_best(p2p_node, guard)"), 1u);
    const std::string producer = section(code, "work_source->set_pplns_inputs_fn(", "work_source->set_mint_share_fn(");
    EXPECT_NE(producer.find("auto guard = p2p_node.read_tracker();"), std::string::npos);
    EXPECT_NE(producer.find("dgb_versions->step_at_best(p2p_node, guard)"), std::string::npos)
        << "the job build does not step at the best under its guard";
    for (const char* stepper : {"get_share_version(", "dgb_select_mint_versions(", "->select(", ".select("})
        EXPECT_EQ(count_of(code, stepper), 0u) << stepper;
    const std::string mint = section(code, "work_source->set_mint_share_fn(", "sharechain mint seam BOUND");
    ASSERT_FALSE(mint.empty());
    EXPECT_NE(mint.find("dgb::mint_local_share_at_frozen_version("), std::string::npos);
    for (const char* asks : {"dgb_versions", "step_at_best", "get_share_version", "tick(", "ratchet"})
        EXPECT_EQ(mint.find(asks), std::string::npos) << "the mint asks the ratchet: " << asks;
}

// The entry is the only stepping caller of get_share_version in production
// code (src/impl/dgb outside test/, and main_dgb.cpp). The bare pass-through
// dgb_select_mint_versions is reached only from the test-only adapter
// mint_local_share_with_ratchet, which no production file calls.
TEST(DgbRatchetStepAtBest, TheEntryIsTheOnlyStepperInProductionCode)
{
    namespace fs = std::filesystem;
    const fs::path dgb_dir = fs::canonical(fs::path(DGB_NODE_SRC)).parent_path();
    std::map<std::string, std::string> code;
    for (const auto& e : fs::recursive_directory_iterator(dgb_dir)) {
        if (!e.is_regular_file())
            continue;
        const std::string p = e.path().string();
        const auto ext = e.path().extension().string();
        if (ext != ".hpp" && ext != ".cpp" && ext != ".h")
            continue;
        if (p.find("/test/") != std::string::npos)
            continue;
        code[fs::relative(e.path(), dgb_dir).string()] = strip_comments(read_text(p));
    }
    code["main_dgb.cpp"] = strip_comments(read_text(DGB_MAIN_SRC));
    ASSERT_GT(code.size(), 20u);
    ASSERT_FALSE(code["main_dgb.cpp"].empty());

    const std::map<std::string, std::map<std::string, size_t>> expected = {
        {"get_share_version(", {{"auto_ratchet.hpp", 1}, {"auto_ratchet_wire.hpp", 2}}},
        {"dgb_select_mint_versions(", {{"auto_ratchet_wire.hpp", 1}, {"run_loop_mint.hpp", 1}}},
        {"mint_local_share_with_ratchet(", {{"run_loop_mint.hpp", 1}}},
        {"step_at_best(", {{"auto_ratchet_wire.hpp", 2}, {"main_dgb.cpp", 1}}},
    };
    for (const auto& [needle, where] : expected) {
        for (const auto& [file, text] : code) {
            const auto it = where.find(file);
            EXPECT_EQ(count_of(text, needle), it == where.end() ? 0u : it->second) << needle << " in " << file;
        }
    }
    // In the wire header: the definition of get_share_version's pass-through,
    // and the entry's own call, at the best it read under the guard.
    const std::string& wire = code["auto_ratchet_wire.hpp"];
    EXPECT_NE(wire.find("std::pair<int64_t, int64_t> step_at_best(NodeT& node, GuardT& held)"), std::string::npos);
    EXPECT_NE(wire.find("const uint256 best = node.best_share_hash(held);"), std::string::npos);
    EXPECT_NE(wire.find("ratchet_->get_share_version(tracker, best);"), std::string::npos);
    EXPECT_NE(wire.find("return ratchet.get_share_version(tracker, best_share_hash);"), std::string::npos);
}

// The samples are wired: the node's clean pass reports dropped tails to its
// clean-pass hook, main_dgb chains the tick into the best-change hook after
// the DOGE dirty mark, and the guarded best reads nothing without the guard.
TEST(DgbRatchetStepAtBest, TheSamplesAreWiredInTheNode)
{
    const std::string node = strip_comments(read_text(DGB_NODE_SRC));
    ASSERT_FALSE(node.empty());
    const std::string clean = section(node, "void NodeImpl::clean_tracker()", "\n}\n");
    ASSERT_FALSE(clean.empty());
    EXPECT_NE(clean.find("clean_tails_dropped = total_dropped > 0;"), std::string::npos);
    const auto io = clean.find("boost::asio::post(*m_context, [this, clean_best_changed, clean_tails_dropped]()");
    ASSERT_NE(io, std::string::npos) << "the clean IO phase does not get the dropped tails";
    const auto hook = clean.find("m_on_clean_pass(clean_tails_dropped);", io);
    ASSERT_NE(hook, std::string::npos) << "the clean IO phase does not call the clean-pass hook";
    EXPECT_LT(hook, clean.find("drain_pending_adds();", io)) << "the sample comes after the drain";
    const std::string guarded = section(node, "uint256 NodeImpl::best_share_hash(const TrackerReadGuard& held)", "\n}\n");
    ASSERT_FALSE(guarded.empty());
    EXPECT_NE(guarded.find("if (!held.guards(m_tracker))\n        return uint256::ZERO;"), std::string::npos);

    const std::string main = strip_comments(read_text(DGB_MAIN_SRC));
    const auto chained = main.find("also_on_best = dgb::chain_ratchet_samples(p2p_node, dgb_versions, std::move(also_on_best));");
    const auto wired = main.find("dgb::wire_best_share(p2p_node, stratum_best_share, work_source.get(), ioc,");
    const auto dirty = main.find("also_on_best = [mm]() { mm->mark_pplns_dirty(); };");
    ASSERT_NE(chained, std::string::npos) << "no ratchet tick on a best change";
    ASSERT_NE(wired, std::string::npos);
    ASSERT_NE(dirty, std::string::npos);
    EXPECT_LT(dirty, chained) << "the DOGE dirty mark is not in the chain";
    EXPECT_LT(chained, wired);
    EXPECT_EQ(main.find("set_on_clean_pass("), std::string::npos) << "a second binder of the clean-pass hook";
}

// dgb::NodeImpl::best_share_hash(guard): think()'s best when verified, else
// the best verified head by work; ZERO for a failed guard or a guard over
// another tracker.
namespace {
struct GuardedBestNode : public dgb::NodeImpl
{
    GuardedBestNode() : dgb::NodeImpl() { m_chain = &m_tracker.chain; }
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    using dgb::NodeImpl::m_best_share_hash;
    using dgb::NodeImpl::m_tracker;
    using dgb::NodeImpl::m_tracker_mutex;
};
} // namespace

TEST(DgbRatchetStepAtBest, TheNodesGuardedBestNeedsTheGuard)
{
    QuietLog quiet;
    GuardedBestNode n;
    uint256 prev;
    for (uint64_t i = 1; i <= 3; ++i) {
        auto* s = new dgb::PaddingBugfixShare(uint256(i), prev);
        s->m_bits = 0x1e0fffff;
        s->m_max_bits = 0x1e0fffff;
        s->m_desired_version = 35;
        dgb::ShareType st;
        st = s;
        n.m_tracker.add(st);
        n.m_tracker.verified.add(n.m_tracker.chain.get_share(uint256(i)));
        prev = uint256(i);
    }
    const uint256 tip(3);
    {
        n.m_best_share_hash = tip;
        auto g = n.read_tracker();
        ASSERT_TRUE(g);
        EXPECT_EQ(n.best_share_hash(g), tip);
        n.m_best_share_hash = uint256(99);   // not verified
        EXPECT_EQ(n.best_share_hash(g), tip) << "not the best verified head";
        n.m_best_share_hash = tip;
    }
    {
        std::mutex m;
        std::condition_variable cv;
        bool held = false, release = false;
        std::thread holder([&]() {
            std::unique_lock<std::shared_mutex> lk(n.m_tracker_mutex);
            std::unique_lock<std::mutex> l(m);
            held = true;
            cv.notify_all();
            cv.wait(l, [&]() { return release; });
        });
        {
            std::unique_lock<std::mutex> l(m);
            cv.wait(l, [&]() { return held; });
        }
        auto g = n.read_tracker();
        EXPECT_FALSE(g);
        EXPECT_EQ(n.best_share_hash(g), uint256::ZERO) << "a failed guard read the best";
        {
            std::lock_guard<std::mutex> l(m);
            release = true;
        }
        cv.notify_all();
        holder.join();
    }
    {
        dgb::ShareTracker other;
        std::shared_mutex other_mu;
        dgb::NodeImpl::TrackerReadGuard g(other_mu, other, /*on_compute=*/false);
        ASSERT_TRUE(g);
        EXPECT_EQ(n.best_share_hash(g), uint256::ZERO) << "a guard over another tracker read the best";
    }
}

// Two threads build jobs (from the jobs' cell, which lags the best) while
// think adds shares, prunes and ticks: the count equals the reference fed the
// best-change and post-prune samples. Run under TSan, clean.
TEST(DgbRatchetStepAtBest, TwoJobThreadsAndTheTickCountAsTheOracle)
{
    Sim s("threads");
    std::atomic<bool> done{false};
    std::atomic<uint64_t> jobs{0};
    auto build = [&]() {
        while (!done.load()) {
            const uint256 prev = s.node.best_share_hash();   // the cell
            {
                auto g = s.node.read_tracker();
                if (g) {
                    const Pair p = job_step(*s.policy, s.node, g, prev);
                    EXPECT_TRUE(p.first == 35 || p.first == 36);
                    jobs.fetch_add(1);
                }
            }
            (void)s.policy->mint_version_peek();
            std::this_thread::sleep_for(std::chrono::microseconds(50));
        }
    };
    std::thread a(build), b(build);
    while (s.best_depth() < 2 * kCl + 11)
        s.grow();
    for (int i = 0; i < 150; ++i) {
        s.prune(1);
        s.grow();
    }
    done.store(true);
    a.join();
    b.join();
    EXPECT_GT(jobs.load(), 0u);
    EXPECT_EQ(s.policy->samples_skipped(), 0u);
    s.expect_matches("after the run");
    EXPECT_EQ(s.progress().state, RatchetState::ACTIVATED);
}
