// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The inbound share path holds what the sharechain holds, on a real
// btc::NodeImpl (default ctor: no io_context, no LevelDB, no timers).
//
// btc::ShareType holds a raw pointer with manual lifetime: load_share
// news the object, and only destroy() frees it. The sharechain frees the
// shares it owns; everything else on the ingest path must free what it holds.
//
// Share objects. Oracle: btc::live_share_count(), the number of btc share
// objects alive. Each test reads it before the node is built and again once
// the batch's owners and the node are gone, and expects the two equal; around
// the bad, duplicate or failed ingest itself it expects the count unchanged,
// or up by exactly the shares the chain adopted. Next to it,
// btc::orphan_share_destroy_counter() counts the frees (one per object a
// container frees because nothing adopted it):
//   O1 a batch dropped at the pending_adds cap frees its shares; the batches
//      queued before it (moved into the queue) free nothing;
//   O2 a duplicate is freed and the chain's own copy survives;
//   O3 a share that failed phase-1 verification is freed;
//   O4 an ADOPTED share is handed to the chain and NOT freed by the batch;
//   O5 a sharereply whose request already ended is freed;
//   O6 a mixed batch leaves exactly the chain's members alive;
//   O7 a queued batch drained later hands its share to the chain.
//
// Wire bytes (m_raw_share_pending: adopted, not verified yet;
// m_raw_share_cache: verified):
//   R1 an adopted share's bytes wait in pending, not in the cache;
//   R2 the share verifies: its bytes move to the cache;
//   R3 the share fails verification: its pending bytes go;
//   R4 adopted, never verified, then removed by the chain: no bytes left;
//   R5 verified, then removed by the chain: no bytes left;
//   R6 a duplicate leaves no bytes;
//   R7 a share the chain dropped, received again: the cache does not grow;
//   R8 a phase-1 failure leaves no bytes;
//   R9 enforce_raw_share_caps() clears a map past m_max_raw_shares and
//      publishes the /p2p_stats ingest gauges;
//   R10 without that pass, phase 2's adopted shares hold pending bytes past
//      the cap; the pass brings the map within it.
// Source pins (code lines only: comments are stripped before the search):
//   S1 attempt_verify's failure path calls m_on_share_verify_failed;
//      clean_tracker() calls enforce_raw_share_caps(); phase 2 writes no
//      m_raw_share_cache entry (only the verified hook does).
//
// Folded into btc_share_test (in the ASan+UBSan job's target list).
// BTC_NODE_SRC / BTC_SHARE_TRACKER_SRC name src/impl/btc/node.cpp and
// share_tracker.hpp.
// ---------------------------------------------------------------------------
#include <gtest/gtest.h>

#include <core/p2p_message_stats.hpp>
#include <core/uint256.hpp>
#include <impl/btc/node.hpp>
#include <impl/btc/share.hpp>

#include <algorithm>
#include <cstdint>
#include <fstream>
#include <future>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifndef BTC_NODE_SRC
#error "BTC_NODE_SRC must be defined to the path of src/impl/btc/node.cpp"
#endif
#ifndef BTC_SHARE_TRACKER_SRC
#error "BTC_SHARE_TRACKER_SRC must be defined to the path of src/impl/btc/share_tracker.hpp"
#endif

namespace {

uint256 H(uint64_t n) { return uint256(0x7100000 + n); }

std::uint64_t destroyed()
{
    return btc::orphan_share_destroy_counter().load(std::memory_order_relaxed);
}

std::int64_t live()
{
    return btc::live_share_count().load(std::memory_order_relaxed);
}

struct IngestNode : public btc::NodeImpl
{
    IngestNode() : btc::NodeImpl()
    {
        m_chain = &m_tracker.chain;
        // Phase 2 ends with run_think() when it admitted new shares; the held
        // think slot makes run_think() return at once, as it does on a live
        // node whose compute thread is busy (the default ctor has no
        // io_context to post to).
        m_think_running.store(true);
    }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using btc::NodeImpl::processing_shares_phase2;
    using btc::NodeImpl::drain_pending_adds;
    using btc::NodeImpl::m_pending_adds;
    using btc::NodeImpl::m_tracker;
    using btc::NodeImpl::m_raw_share_pending;
    using btc::NodeImpl::m_raw_share_cache;
    using btc::NodeImpl::m_max_raw_shares;
    using btc::NodeImpl::m_think_running;
    using btc::NodeImpl::enforce_raw_share_caps;
    using btc::NodeImpl::find_raw_share;
};

btc::MergedMiningShare* mk(const uint256& hash, const uint256& prev)
{
    auto* s = new btc::MergedMiningShare(hash, prev);
    s->m_bits = 0x1d00ffff;   // phase 2 logs the difficulty
    s->m_absheight = 1;
    return s;
}

btc::ShareType var(btc::MergedMiningShare* s)
{
    btc::ShareType v;
    v = s;
    return v;
}

chain::RawShare raw_of(std::size_t n, unsigned char fill = 0xab)
{
    return chain::RawShare(btc::MergedMiningShare::version,
                           BaseScript(std::vector<unsigned char>(n, fill)));
}

btc::HandleSharesData batch_of(btc::MergedMiningShare* s, std::size_t raw_bytes = 0)
{
    btc::HandleSharesData d;
    if (raw_bytes)
        d.add(var(s), {}, raw_of(raw_bytes));
    else
        d.add(var(s), {});
    return d;
}

// Another thread holds the tracker lock exclusively until release() — the
// shape of a think()/clean cycle in flight — so phase 2's try-lock fails.
struct LockHolder
{
    std::promise<void> held_p;      // members: both outlive the thread (joined below)
    std::promise<void> release_p;
    std::thread t;
    explicit LockHolder(std::shared_mutex& m)
    {
        auto held = held_p.get_future();
        auto rel = release_p.get_future();
        t = std::thread([&m, this, rel = std::move(rel)]() mutable {
            std::unique_lock<std::shared_mutex> lk(m);
            held_p.set_value();
            rel.wait();
        });
        held.wait();
    }
    void release()
    {
        if (t.joinable()) { release_p.set_value(); t.join(); }
    }
    ~LockHolder() { release(); }
};

std::string read_file(const char* path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// `text` without its comments (// to the end of the line, /* ... */), so a
// source check reads code lines only. String and character literals are copied
// whole and never read as a comment.
std::string code_only(const std::string& text)
{
    std::string out;
    out.reserve(text.size());
    std::size_t i = 0;
    while (i < text.size()) {
        const char c = text[i];
        if (c == '"' || c == '\'') {
            const std::size_t start = i++;
            while (i < text.size() && text[i] != c)
                i += (text[i] == '\\') ? 2 : 1;
            i = std::min(i + 1, text.size());
            out.append(text, start, i - start);
        } else if (text.compare(i, 2, "//") == 0) {
            const auto nl = text.find('\n', i);
            i = (nl == std::string::npos) ? text.size() : nl;
        } else if (text.compare(i, 2, "/*") == 0) {
            const auto end = text.find("*/", i + 2);
            i = (end == std::string::npos) ? text.size() : end + 2;
        } else {
            out += c;
            ++i;
        }
    }
    return out;
}

// The text of the function whose signature starts at `sig` (first brace to its
// match).
std::string function_body(const std::string& src, const std::string& sig)
{
    const auto at = src.find(sig);
    if (at == std::string::npos) return {};
    const auto open = src.find('{', at);
    if (open == std::string::npos) return {};
    int depth = 0;
    for (std::size_t i = open; i < src.size(); ++i) {
        if (src[i] == '{') ++depth;
        else if (src[i] == '}' && --depth == 0) return src.substr(open, i - open + 1);
    }
    return {};
}

} // namespace

// ── O1: the batch the pending_adds cap drops ───────────────────────────────
TEST(BtcIngestOwnership, DroppedBatchAtThePendingCapFreesItsShares)
{
    const std::int64_t live0 = live();
    {
        IngestNode node;
        const std::uint64_t before = destroyed();
        LockHolder hold(node.tracker_mutex());

        for (int i = 1; i <= 257; ++i) {
            auto d = batch_of(mk(H(i), H(i - 1)));
            node.processing_shares_phase2(d, NetService{});
        }

        EXPECT_EQ(node.m_pending_adds.size(), 256u);
        EXPECT_EQ(destroyed() - before, 1u)
            << "the dropped batch frees its share; the 256 queued batches (moved into "
               "the queue) free nothing";
        EXPECT_EQ(live() - live0, 256) << "alive: the 256 queued shares, not the dropped one";

        hold.release();
        node.m_pending_adds.clear();   // a queue torn down undrained frees what it holds
        EXPECT_EQ(destroyed() - before, 257u);
        EXPECT_EQ(live(), live0) << "the queue torn down: none of the 257 is alive";
    }
    EXPECT_EQ(live(), live0) << "the batches and the node gone: no share left alive";
}

// ── O2: duplicate in phase 2 ───────────────────────────────────────────────
TEST(BtcIngestOwnership, DuplicateIsFreedWhileTheChainCopySurvives)
{
    const std::int64_t live0 = live();
    {
        IngestNode node;
        auto* original = mk(H(1), uint256::ZERO);
        node.m_tracker.chain.add(original);
        ASSERT_TRUE(node.m_tracker.chain.contains(H(1)));

        const std::uint64_t before = destroyed();
        const std::int64_t live_before = live();
        {
            auto d = batch_of(mk(H(1), uint256::ZERO));   // same hash, new allocation
            node.processing_shares_phase2(d, NetService{});
        }
        EXPECT_EQ(destroyed() - before, 1u) << "the duplicate phase 2 skips is freed";
        EXPECT_EQ(live(), live_before) << "the duplicate is not alive after its batch";

        ASSERT_TRUE(node.m_tracker.chain.contains(H(1)));
        EXPECT_EQ(btc::share_ptr_id(node.m_tracker.chain.get_share(H(1))),
                  static_cast<const void*>(original)) << "the chain keeps its own object";
        EXPECT_EQ(node.m_tracker.chain.get_share(H(1)).hash(), H(1));
    }
    EXPECT_EQ(live(), live0) << "the batch and the node gone: no share left alive";
}

// ── O3: phase-1 verification failure ───────────────────────────────────────
TEST(BtcIngestOwnership, ShareThatFailedPhaseOneIsFreed)
{
    const std::int64_t live0 = live();
    {
        IngestNode node;
        const std::uint64_t before = destroyed();
        const std::int64_t live_before = live();
        {
            auto* s = new btc::MergedMiningShare();   // null hash == phase 1 threw
            ASSERT_TRUE(s->m_hash.IsNull());
            auto d = batch_of(s);
            node.processing_shares_phase2(d, NetService{});
        }
        EXPECT_EQ(destroyed() - before, 1u);
        EXPECT_EQ(live(), live_before) << "the failed share is not alive after its batch";
        EXPECT_EQ(node.m_tracker.chain.size(), 0u);
    }
    EXPECT_EQ(live(), live0) << "the batch and the node gone: no share left alive";
}

// ── O4: an ADOPTED share is not freed ──────────────────────────────────────
// The other half of the ownership rule, and what keeps the fix from freeing
// memory the sharechain still owns: the batch hands the adopted object over
// (pointer identity) and frees nothing; the chain's object stays readable after
// the batch is gone.
TEST(BtcIngestOwnership, AdoptedShareIsHandedToTheChainAndNotFreedByTheBatch)
{
    const std::int64_t live0 = live();
    {
        IngestNode node;
        auto* s = mk(H(5), uint256::ZERO);
        const std::uint64_t before = destroyed();
        const std::int64_t live_before = live();
        const std::uint64_t adopted_before = btc::adopted_share_counter().load();
        {
            auto d = batch_of(s);
            node.processing_shares_phase2(d, NetService{});
            ASSERT_EQ(d.m_items.size(), 1u);
            EXPECT_EQ(btc::share_ptr_id(d.m_items[0]), nullptr)
                << "the batch slot of the adopted share is released";
        }   // ~HandleSharesData runs here
        EXPECT_EQ(destroyed() - before, 0u) << "the batch must not free a share the sharechain adopted";
        EXPECT_EQ(live(), live_before) << "the adopted share is still alive, and nothing else is";
        EXPECT_EQ(btc::adopted_share_counter().load() - adopted_before, 1u);

        ASSERT_TRUE(node.m_tracker.chain.contains(H(5)));
        EXPECT_EQ(btc::share_ptr_id(node.m_tracker.chain.get_share(H(5))), static_cast<const void*>(s))
            << "the chain holds the very object the batch carried";
        EXPECT_EQ(node.m_tracker.chain.get_share(H(5)).prev_hash(), uint256::ZERO)
            << "and it is alive and intact after the batch is gone";
        EXPECT_EQ(s->m_bits, 0x1d00ffffu);
    }
    EXPECT_EQ(live(), live0) << "the node gone: the chain freed the share it adopted";
}

// ── O5: a sharereply that lost its request ─────────────────────────────────
TEST(BtcIngestOwnership, ShareReplyForAnEndedRequestIsFreed)
{
    const std::int64_t live0 = live();
    {
        IngestNode node;
        const std::uint64_t before = destroyed();
        const std::int64_t live_before = live();
        {
            btc::ShareReplyData reply;
            auto& owned = reply.owned();
            owned.m_items.push_back(var(mk(H(7), H(6))));
            owned.m_items.push_back(var(mk(H(8), H(7))));
            ASSERT_EQ(reply.size(), 2u);
            // The matcher throws std::invalid_argument for an id it no longer
            // holds (timed out, or cancelled on disconnect); got_share_reply
            // swallows it.
            node.got_share_reply(H(4242), reply);
            EXPECT_EQ(destroyed() - before, 0u) << "copies of the reply share one payload";
        }
        EXPECT_EQ(destroyed() - before, 2u) << "a reply whose request already ended frees its shares";
        EXPECT_EQ(live(), live_before) << "neither reply share is alive after the reply";
    }
    EXPECT_EQ(live(), live0) << "the reply and the node gone: no share left alive";
}

// ── O6: a mixed batch ──────────────────────────────────────────────────────
TEST(BtcIngestOwnership, MixedBatchLeavesOnlyChainMembersAlive)
{
    const std::int64_t live0 = live();
    {
        IngestNode node;
        node.m_tracker.chain.add(mk(H(10), uint256::ZERO));   // already held

        const std::uint64_t before = destroyed();
        const std::int64_t live_before = live();
        {
            btc::HandleSharesData d;
            d.add(var(mk(H(10), uint256::ZERO)), {});        // duplicate  -> freed
            d.add(var(new btc::MergedMiningShare()), {});    // phase 1 failed -> freed
            d.add(var(mk(H(11), H(10))), {});                // new        -> adopted
            node.processing_shares_phase2(d, NetService{});
        }
        EXPECT_EQ(destroyed() - before, 2u);
        EXPECT_EQ(live() - live_before, 1) << "of the three, only the adopted share is alive";
        EXPECT_EQ(node.m_tracker.chain.size(), 2u);
        EXPECT_TRUE(node.m_tracker.chain.contains(H(11)));
    }
    EXPECT_EQ(live(), live0) << "the batch and the node gone: no share left alive";
}

// ── O7: a queued batch, drained once the lock is free ──────────────────────
TEST(BtcIngestOwnership, QueuedBatchDrainedLaterHandsItsShareToTheChain)
{
    const std::int64_t live0 = live();
    {
        IngestNode node;
        auto* s = mk(H(20), uint256::ZERO);
        const std::uint64_t before = destroyed();
        const std::int64_t live_before = live();
        {
            LockHolder hold(node.tracker_mutex());
            auto d = batch_of(s, 64);
            node.processing_shares_phase2(d, NetService{});
            ASSERT_EQ(node.m_pending_adds.size(), 1u);
        }
        node.drain_pending_adds();
        EXPECT_EQ(destroyed() - before, 0u);
        EXPECT_EQ(live(), live_before) << "the queued share is alive in the chain, and nothing else is";
        ASSERT_TRUE(node.m_tracker.chain.contains(H(20)));
        EXPECT_EQ(btc::share_ptr_id(node.m_tracker.chain.get_share(H(20))), static_cast<const void*>(s));
        EXPECT_EQ(node.m_raw_share_pending.count(H(20)), 1u) << "its bytes travelled with the queued batch";
    }
    EXPECT_EQ(live(), live0) << "the node gone: the chain freed the share it adopted";
}

// ── R1: adopted, not verified: the bytes wait in pending ───────────────────
TEST(BtcRawShareBytes, AdoptedShareBytesWaitInPendingNotInTheCache)
{
    IngestNode node;
    auto d = batch_of(mk(H(30), uint256::ZERO), 100);
    node.processing_shares_phase2(d, NetService{});
    ASSERT_TRUE(node.m_tracker.chain.contains(H(30)));
    EXPECT_EQ(node.m_raw_share_pending.count(H(30)), 1u);
    EXPECT_EQ(node.m_raw_share_cache.count(H(30)), 0u)
        << "no cache entry before the share passes attempt_verify (share-difficulty check)";
    ASSERT_NE(node.find_raw_share(H(30)), nullptr);
    EXPECT_EQ(node.find_raw_share(H(30))->contents.m_data.size(), 100u);
}

// ── R2: the share verifies: bytes move to the cache ────────────────────────
TEST(BtcRawShareBytes, VerifiedShareMovesItsBytesToTheCache)
{
    IngestNode node;
    auto d = batch_of(mk(H(31), uint256::ZERO), 100);
    node.processing_shares_phase2(d, NetService{});
    ASSERT_TRUE(node.m_tracker.m_on_share_verified);
    node.m_tracker.m_on_share_verified(H(31));   // what attempt_verify calls on success
    EXPECT_EQ(node.m_raw_share_pending.count(H(31)), 0u);
    ASSERT_EQ(node.m_raw_share_cache.count(H(31)), 1u);
    EXPECT_EQ(node.m_raw_share_cache.at(H(31)).contents.m_data.size(), 100u);
}

// ── R3: the share fails verification: pending bytes go ─────────────────────
TEST(BtcRawShareBytes, FailedVerificationDropsThePendingBytes)
{
    IngestNode node;
    auto d = batch_of(mk(H(32), uint256::ZERO), 100);
    node.processing_shares_phase2(d, NetService{});
    ASSERT_EQ(node.m_raw_share_pending.count(H(32)), 1u);
    ASSERT_TRUE(node.m_tracker.m_on_share_verify_failed);
    node.m_tracker.m_on_share_verify_failed(H(32));   // what attempt_verify calls on a throw
    EXPECT_EQ(node.m_raw_share_pending.count(H(32)), 0u);
    EXPECT_EQ(node.m_raw_share_cache.count(H(32)), 0u);
}

// ── R4: adopted, never verified, removed by the chain ──────────────────────
// Bad-share removal, a prune before verification, a share that never connects:
// each ends in chain.remove(), and the bytes go with the share.
TEST(BtcRawShareBytes, AdoptedNeverVerifiedThenRemovedLeavesNoBytes)
{
    IngestNode node;
    auto d = batch_of(mk(H(33), uint256::ZERO), 100);
    node.processing_shares_phase2(d, NetService{});
    ASSERT_EQ(node.m_raw_share_pending.count(H(33)), 1u);
    ASSERT_TRUE(node.m_tracker.chain.remove(H(33)));
    EXPECT_EQ(node.m_raw_share_pending.count(H(33)), 0u);
    EXPECT_EQ(node.m_raw_share_cache.count(H(33)), 0u);
    EXPECT_EQ(node.find_raw_share(H(33)), nullptr);
}

// ── R5: verified, removed by the chain ─────────────────────────────────────
TEST(BtcRawShareBytes, VerifiedShareRemovedByTheChainLeavesNoBytes)
{
    IngestNode node;
    auto d = batch_of(mk(H(34), uint256::ZERO), 100);
    node.processing_shares_phase2(d, NetService{});
    node.m_tracker.m_on_share_verified(H(34));
    ASSERT_EQ(node.m_raw_share_cache.count(H(34)), 1u);
    ASSERT_TRUE(node.m_tracker.chain.remove(H(34)));
    EXPECT_EQ(node.m_raw_share_cache.count(H(34)), 0u);
    EXPECT_EQ(node.m_raw_share_pending.count(H(34)), 0u);
}

// ── R6: a duplicate leaves no bytes ────────────────────────────────────────
TEST(BtcRawShareBytes, DuplicateLeavesNoBytes)
{
    IngestNode node;
    node.m_tracker.chain.add(mk(H(35), uint256::ZERO));   // held, no wire bytes (a mint, a load)
    auto d = batch_of(mk(H(35), uint256::ZERO), 100);
    node.processing_shares_phase2(d, NetService{});
    EXPECT_EQ(node.m_raw_share_pending.size(), 0u);
    EXPECT_EQ(node.m_raw_share_cache.size(), 0u);
}

// ── R7: a share the chain dropped, received again ──────────────────────────
TEST(BtcRawShareBytes, ShareTheChainDroppedReceivedAgainDoesNotGrowTheCache)
{
    IngestNode node;
    {
        auto d = batch_of(mk(H(36), uint256::ZERO), 100);
        node.processing_shares_phase2(d, NetService{});
    }
    node.m_tracker.m_on_share_verified(H(36));
    ASSERT_EQ(node.m_raw_share_cache.size(), 1u);
    ASSERT_TRUE(node.m_tracker.chain.remove(H(36)));   // pruned
    ASSERT_EQ(node.m_raw_share_cache.size(), 0u);

    const std::uint64_t before = destroyed();
    {
        auto d = batch_of(mk(H(36), uint256::ZERO), 100);   // the same share again
        node.processing_shares_phase2(d, NetService{});
    }
    EXPECT_EQ(node.m_raw_share_cache.size(), 0u) << "the cache holds verified shares only";
    EXPECT_EQ(node.m_raw_share_pending.size(), 1u) << "pending follows the chain, which took it again";
    ASSERT_TRUE(node.m_tracker.chain.remove(H(36)));   // pruned again
    EXPECT_EQ(node.m_raw_share_pending.size(), 0u);
    EXPECT_EQ(destroyed() - before, 0u);
}

// ── R8: a phase-1 failure leaves no bytes ──────────────────────────────────
TEST(BtcRawShareBytes, PhaseOneFailureLeavesNoBytes)
{
    IngestNode node;
    btc::HandleSharesData d;
    d.add(var(new btc::MergedMiningShare()), {}, raw_of(100));
    node.processing_shares_phase2(d, NetService{});
    EXPECT_EQ(node.m_raw_share_pending.size(), 0u);
    EXPECT_EQ(node.m_raw_share_cache.size(), 0u);
}

// ── R9: the size ceiling and the gauges ────────────────────────────────────
TEST(BtcRawShareBytes, CapsClearAMapPastTheLimitAndPublishTheGauges)
{
    IngestNode node;
    node.m_max_raw_shares = 4;
    for (uint64_t i = 0; i < 5; ++i) {
        node.m_raw_share_pending[H(100 + i)] = raw_of(10);
        node.m_raw_share_cache[H(200 + i)] = raw_of(10);
    }
    node.m_raw_share_cache.erase(H(204));   // the cache at the cap: kept
    node.enforce_raw_share_caps();
    EXPECT_EQ(node.m_raw_share_pending.size(), 0u) << "past the cap: cleared";
    EXPECT_EQ(node.m_raw_share_cache.size(), 4u) << "at the cap: kept";

    const auto& st = core::obs::p2p_stats();
    EXPECT_EQ(st.raw_share_pending_entries.load(), 0);
    EXPECT_EQ(st.raw_share_pending_bytes.load(), 0);
    EXPECT_EQ(st.raw_share_cache_entries.load(), 4);
    EXPECT_EQ(st.raw_share_cache_bytes.load(), 40);
    EXPECT_EQ(st.ingest_shares_freed.load(),
              static_cast<std::int64_t>(btc::orphan_share_destroy_counter().load()));
    EXPECT_EQ(st.ingest_shares_adopted.load(),
              static_cast<std::int64_t>(btc::adopted_share_counter().load()));
    EXPECT_GT(st.ingest_updated_at.load(), 0);
}

// ── R10: no pass, pending past the cap; the pass brings it within ─────────
// R9's no-pass control, through the live insert path: phase 2 adopts five
// shares and their bytes wait in pending, past a cap of 4, until the pass runs
// (clean_tracker() calls it: S1).
TEST(BtcRawShareBytes, WithoutThePassPendingGrowsPastTheCapAndThePassCutsIt)
{
    IngestNode node;
    node.m_max_raw_shares = 4;
    for (uint64_t i = 0; i < 5; ++i) {
        auto d = batch_of(mk(H(300 + i), uint256::ZERO), 10);
        node.processing_shares_phase2(d, NetService{});
    }
    ASSERT_EQ(node.m_tracker.chain.size(), 5u);
    EXPECT_EQ(node.m_raw_share_pending.size(), 5u) << "no pass: past the cap";
    node.enforce_raw_share_caps();
    EXPECT_LE(node.m_raw_share_pending.size(), node.m_max_raw_shares) << "after the pass: within the cap";
    EXPECT_EQ(node.m_raw_share_pending.size(), 0u);
}

// ── S1: the wiring in the sources ──────────────────────────────────────────
TEST(BtcRawShareBytes, TheHooksAndTheCeilingAreWired)
{
    const std::string tracker = code_only(read_file(BTC_SHARE_TRACKER_SRC));
    const std::string node = code_only(read_file(BTC_NODE_SRC));
    ASSERT_FALSE(tracker.empty());
    ASSERT_FALSE(node.empty());

    const std::string verify = function_body(tracker, "bool attempt_verify(const uint256& share_hash)");
    ASSERT_FALSE(verify.empty());
    const auto katch = verify.find("catch (const std::exception& e)");
    ASSERT_NE(katch, std::string::npos);
    EXPECT_NE(verify.find("m_on_share_verify_failed(share_hash);", katch), std::string::npos)
        << "attempt_verify's failure path tells the node";

    const std::string clean = function_body(node, "void NodeImpl::clean_tracker()");
    ASSERT_FALSE(clean.empty());
    EXPECT_NE(clean.find("enforce_raw_share_caps();"), std::string::npos)
        << "clean_tracker applies the ceiling";

    const std::string phase2 = function_body(node, "void NodeImpl::processing_shares_phase2(");
    ASSERT_FALSE(phase2.empty());
    EXPECT_EQ(phase2.find("m_raw_share_cache["), std::string::npos)
        << "phase 2 writes no cache entry; only the verified hook does";
}
