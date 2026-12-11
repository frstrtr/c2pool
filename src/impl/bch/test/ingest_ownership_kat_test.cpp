// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Inbound share ownership (port of the LTC ingest-ownership rule).
//
// bch::ShareType is a variant of raw pointers: load() news the object, and only
// the sharechain frees what it holds (ShareChain::remove / ~ShareChain). A
// share no owner adopted used to stay on the heap. Now HandleSharesData and
// OwnedShares (node.hpp) own what they hold and free it at destruction; phase 2
// share_release()s exactly the slots the chain adopted, by POINTER identity.
//
// ORACLE: bch::live_share_count(), the number of bch share objects alive
// (share.hpp LiveShareTally: every construction adds one, every destruction
// takes it back). Each case reads it before it makes its shares, again once
// the batch's owners are gone (only the chain's shares may remain), and again
// after the node is gone (back where it started). Next to it,
// bch::orphan_share_destroy_counter(), bumped once per share freed
// unadopted. The sanitizer CI job runs with detect_leaks=0, so the counter, not
// LeakSanitizer, sees a leak here; a double free still trips the sanitizer.
//
// Cases (a real default-constructed bch::NodeImpl through bch::Legacy: no
// io_context, no LevelDB; the think slot is held so run_think() returns):
//   [1] a batch the pending_adds cap drops frees its share
//   [2] a duplicate is freed; the chain's copy survives, same allocation
//   [3] a share whose phase-1 verification failed is freed
//   [4] an ADOPTED share is NOT freed: the chain holds that allocation intact
//   [5] two objects with one hash in a batch: one adopted, the other freed
//   [6] a sharereply whose request is gone frees its shares
//   [7] a deferred batch drained later: adopted kept, the rest freed once
//   [8] a moved-from batch holds nothing; the moved-to one frees once
//   [9] a mixed batch leaves only chain members alive
//   [10] the download callback hands each share over with one owner: the
//       batch's vectors are reserved first, and the reply releases a share
//       just before the batch takes it (pin)

#include <impl/bch/node.hpp>
#include <impl/bch/share.hpp>
#include <core/uint256.hpp>

#include <atomic>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <thread>
#include <utility>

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

uint256 H(uint64_t n) { return uint256(0x600000 + n); }

std::uint64_t destroyed()
{
    return bch::orphan_share_destroy_counter().load(std::memory_order_relaxed);
}

std::int64_t live()
{
    return bch::live_share_count().load(std::memory_order_relaxed);
}

class OwnNode : public bch::Legacy
{
public:
    using bch::Legacy::handle;
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    OwnNode()
    {
        this->m_chain = &this->m_tracker.chain;
        // processing_shares_phase2 ends with run_think() when it admitted new
        // shares; with the slot held it returns at once (no io_context here).
        this->m_think_running.store(true);
    }

    void ingest(bch::HandleSharesData& d) { this->processing_shares_phase2(d, NetService{}); }
    void drain() { this->drain_pending_adds(); }
    std::size_t pending_batches() const { return this->m_pending_adds.size(); }
    std::shared_mutex& lock_of() { return this->m_tracker_mutex; }
    bch::ShareChain& chain() { return this->m_tracker.chain; }
    const void* chain_ptr(const uint256& h) { return bch::share_ptr_id(this->m_tracker.chain.get_share(h)); }
};

// Holds the tracker lock exclusively on another thread (a think() / clean
// cycle) from construction until release() or destruction.
class ExclusiveHolder
{
public:
    explicit ExclusiveHolder(OwnNode& node)
        : m_thread([this, &node] {
              std::unique_lock<std::shared_mutex> lk(node.lock_of());
              m_holding = true;
              while (!m_release.load())
                  std::this_thread::yield();
          })
    {
        while (!m_holding.load())
            std::this_thread::yield();
    }
    void release()
    {
        m_release = true;
        if (m_thread.joinable())
            m_thread.join();
    }
    ~ExclusiveHolder() { release(); }
private:
    std::atomic<bool> m_holding{false};
    std::atomic<bool> m_release{false};
    std::thread m_thread;
};

bch::MergedMiningShare* mk(const uint256& hash, const uint256& prev)
{
    auto* s = new bch::MergedMiningShare(hash, prev);
    s->m_desired_version = 36;
    s->m_bits = 0x1e0fffff;
    s->m_max_bits = 0x1e0fffff;
    s->m_absheight = 1;
    return s;
}

bch::ShareType var(bch::MergedMiningShare* s)
{
    bch::ShareType v;
    v = s;
    return v;
}

// [1]
void DroppedBatchFreesItsShare()
{
    const auto live0 = live();
    {
        OwnNode node;
        const auto before = destroyed();
        {
            ExclusiveHolder hold(node);   // phase 2's try_to_lock fails: the deferred path
            for (int i = 1; i <= 257; ++i)
            {
                bch::HandleSharesData d;
                d.add(var(mk(H(i), H(i - 1))), {});
                node.ingest(d);
            }
            CHECK(node.pending_batches() == 256, "the cap holds 256 batches");
            CHECK(destroyed() - before == 1, "the one dropped batch freed its share");
        }
        CHECK(live() - live0 == 256, "alive: only the 256 queued batches' shares");
    }
    CHECK(live() == live0, "the queued batches are freed with the node");
}

// [2]
void DuplicateIsFreedTheChainCopySurvives()
{
    const auto live0 = live();
    {
        OwnNode node;
        auto* original = mk(H(20), H(0));
        node.chain().add(original);
        const auto before = destroyed();
        {
            bch::HandleSharesData d;
            d.add(var(mk(H(20), H(0))), {});   // same hash, another allocation
            node.ingest(d);
        }
        CHECK(destroyed() - before == 1, "the duplicate is freed");
        CHECK(live() - live0 == 1, "alive: only the chain's copy");
        REQUIRE(node.chain().contains(H(20)), "the chain keeps the share");
        CHECK(node.chain_ptr(H(20)) == static_cast<const void*>(original),
              "the chain still holds the ORIGINAL allocation");
        CHECK(node.chain().get_share(H(20)).hash() == H(20), "and it reads intact");
    }
    CHECK(live() == live0, "nothing outlives its owners");
}

// [3]
void PhaseOneFailureIsFreed()
{
    const auto live0 = live();
    {
        OwnNode node;
        const auto before = destroyed();
        {
            bch::HandleSharesData d;
            auto* s = new bch::MergedMiningShare();   // null hash: phase 1 threw
            d.add(var(s), {});
            CHECK(s->m_hash.IsNull(), "a default share has a null hash");
            node.ingest(d);
        }
        CHECK(destroyed() - before == 1, "a share phase 2 skips is freed");
        CHECK(live() == live0, "alive: nothing");
    }
    CHECK(live() == live0, "nothing outlives its owners");
}

// [4]
void AdoptedShareIsNotFreed()
{
    const auto live0 = live();
    {
        OwnNode node;
        auto* s = mk(H(40), H(0));
        const auto before = destroyed();
        {
            bch::HandleSharesData d;
            d.add(var(s), {});
            node.ingest(d);
        }
        CHECK(destroyed() - before == 0, "the batch must not free a share the chain adopted");
        CHECK(live() - live0 == 1, "alive: the adopted share");
        REQUIRE(node.chain().contains(H(40)), "adopted");
        CHECK(node.chain_ptr(H(40)) == static_cast<const void*>(s), "the chain holds that allocation");
        CHECK(node.chain().get_share(H(40)).prev_hash() == H(0), "alive and intact");
    }
    CHECK(live() == live0, "the chain frees it with the node");
}

// [5]
void SameHashPairInOneBatch()
{
    const auto live0 = live();
    {
        OwnNode node;
        auto* a = mk(H(50), H(0));
        auto* b = mk(H(50), H(0));
        const auto before = destroyed();
        {
            bch::HandleSharesData d;
            d.add(var(a), {});
            d.add(var(b), {});
            node.ingest(d);
        }
        CHECK(destroyed() - before == 1, "exactly the copy the chain did not take is freed");
        CHECK(live() - live0 == 1, "alive: the adopted copy only");
        REQUIRE(node.chain().contains(H(50)), "one copy adopted");
        const void* kept = node.chain_ptr(H(50));
        CHECK(kept == static_cast<const void*>(a) || kept == static_cast<const void*>(b),
              "the chain holds one of the two allocations");
        CHECK(node.chain().get_share(H(50)).hash() == H(50), "and it reads intact");
    }
    CHECK(live() == live0, "nothing outlives its owners");
}

// [6]
void ReplyForAGoneRequestIsFreed()
{
    const auto live0 = live();
    OwnNode node;
    const auto before = destroyed();
    {
        bch::ShareReplyData reply;
        auto& owned = reply.owned();
        owned.m_items.push_back(var(mk(H(61), H(60))));
        owned.m_items.push_back(var(mk(H(62), H(61))));
        REQUIRE(reply.size() == 2, "two shares in the reply");
        // The matcher throws std::invalid_argument for an id it no longer holds
        // (timed out, or cancelled on disconnect); got_share_reply swallows it.
        node.got_share_reply(H(4242), reply);
    }
    CHECK(destroyed() - before == 2, "a reply whose request is gone frees its shares");
    CHECK(live() == live0, "alive: nothing");
}

// [7]
void DeferredBatchDrainedLater()
{
    const auto live0 = live();
    {
        OwnNode node;
        auto* pre = mk(H(70), H(0));
        node.chain().add(pre);
        auto* fresh = mk(H(71), H(70));
        const auto before = destroyed();
        {
            ExclusiveHolder hold(node);
            bch::HandleSharesData d;
            d.add(var(mk(H(70), H(0))), {});   // duplicate
            d.add(var(fresh), {});             // new
            node.ingest(d);
            CHECK(node.pending_batches() == 1, "queued while the lock is held");
            CHECK(d.m_items.empty(), "the queued batch took the shares (moved-from is empty)");
            hold.release();
            node.drain();
        }
        CHECK(node.pending_batches() == 0, "drained");
        CHECK(destroyed() - before == 1, "the duplicate is freed once, the adopted share not at all");
        CHECK(live() - live0 == 2, "alive: the chain's two shares");
        REQUIRE(node.chain().contains(H(71)), "the new share is adopted");
        CHECK(node.chain_ptr(H(71)) == static_cast<const void*>(fresh), "same allocation");
        CHECK(node.chain_ptr(H(70)) == static_cast<const void*>(pre), "the chain's copy survives");
    }
    CHECK(live() == live0, "nothing outlives its owners");
}

// [8]
void MovedFromBatchHoldsNothing()
{
    const auto live0 = live();
    const auto before = destroyed();
    {
        bch::HandleSharesData a;
        a.add(var(mk(H(80), H(0))), {});
        bch::HandleSharesData b(std::move(a));
        CHECK(a.m_items.empty() && b.m_items.size() == 1, "move constructor hands the share over");
        bch::HandleSharesData c;
        c.add(var(mk(H(81), H(0))), {});
        c = std::move(b);   // frees c's own share, takes b's
        CHECK(destroyed() - before == 1, "move assignment frees what the target held");
        CHECK(live() - live0 == 1, "alive: the one share c holds");
        CHECK(b.m_items.empty() && c.m_items.size() == 1, "move assignment hands the share over");
    }
    CHECK(destroyed() - before == 2, "each share freed exactly once");
    CHECK(live() == live0, "nothing outlives its owners");
}

// [9]
void MixedBatchLeavesOnlyChainMembers()
{
    const auto live0 = live();
    {
        OwnNode node;
        node.chain().add(mk(H(90), H(0)));
        const auto before = destroyed();
        {
            bch::HandleSharesData d;
            d.add(var(mk(H(90), H(0))), {});           // duplicate  -> freed
            d.add(var(new bch::MergedMiningShare()), {}); // phase-1 failure -> freed
            d.add(var(mk(H(91), H(90))), {});          // new -> adopted
            d.add(var(mk(H(92), H(91))), {});          // new -> adopted
            d.add(var(mk(H(92), H(91))), {});          // same hash again -> freed
            node.ingest(d);
        }
        CHECK(destroyed() - before == 3, "three unadopted shares freed");
        CHECK(live() - live0 == 3, "alive: the chain's three shares only");
        CHECK(node.chain().size() == 3, "the chain holds 90, 91, 92");
        CHECK(node.chain().contains(H(91)) && node.chain().contains(H(92)), "both new shares adopted");
    }
    CHECK(live() == live0, "nothing outlives its owners");
}

std::string read_file(const char* path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// [10]
void DownloadCallbackHandsEachShareOverOnce()
{
    const auto cpp = read_file(BCH_NODE_SRC);
    REQUIRE(!cpp.empty(), "node.cpp found");
    const auto cb = cpp.find("auto& owned = *reply.m_owned;");
    REQUIRE(cb != std::string::npos, "the download callback takes the reply's payload");
    const auto feed = cpp.find("processing_shares(data, peer_addr_for_log);", cb);
    REQUIRE(feed != std::string::npos, "the feed found");
    const auto back = cpp.find("owned.m_items.back()", cb);
    const auto res1 = cpp.find("data.m_items.reserve(owned.m_items.size());", cb);
    const auto res2 = cpp.find("data.m_raw_items.reserve(owned.m_items.size());", cb);
    const auto loop = cpp.find("for (size_t idx = 0; idx < owned.m_items.size(); ++idx)", cb);
    const auto rel = cpp.find("share_release(owned.m_items[idx]);", cb);
    const auto add = cpp.find("data.add(share", cb);
    CHECK(back < res1, "the oldest parent is read before the hand-over");
    CHECK(res1 < loop && res2 < loop, "both batch vectors are reserved before the loop");
    CHECK(loop < rel && rel < add && add < feed,
          "in the loop the reply releases a share, then the batch takes it");
    CHECK(cpp.find("data.add(owned.m_items[idx]", cb) > feed,
          "no hand-over leaves the reply holding the pointer");
}

int run_case(const char* name, void (*fn)())
{
    g_case_failures = 0;
    fn();
    std::cout << "  " << (g_case_failures == 0 ? "PASS" : "FAIL") << "  " << name << "\n";
    g_failures += g_case_failures;
    return g_case_failures;
}

} // namespace

int run_ingest_ownership_checks()
{
    g_failures = 0;
    run_case("[1] a batch the pending_adds cap drops frees its share", DroppedBatchFreesItsShare);
    run_case("[2] a duplicate is freed, the chain copy survives", DuplicateIsFreedTheChainCopySurvives);
    run_case("[3] a phase-1 failure is freed", PhaseOneFailureIsFreed);
    run_case("[4] an adopted share is NOT freed", AdoptedShareIsNotFreed);
    run_case("[5] one hash twice in a batch: one adopted, one freed", SameHashPairInOneBatch);
    run_case("[6] a reply whose request is gone is freed", ReplyForAGoneRequestIsFreed);
    run_case("[7] a deferred batch drained later", DeferredBatchDrainedLater);
    run_case("[8] a moved-from batch holds nothing", MovedFromBatchHoldsNothing);
    run_case("[9] a mixed batch leaves only chain members", MixedBatchLeavesOnlyChainMembers);
    run_case("[10] the download callback hands each share over with one owner",
             DownloadCallbackHandsEachShareOverOnce);
    std::cout << "ingest_ownership: " << (g_failures == 0 ? "ALL PASS" : "FAILURES") << "\n";
    return g_failures;
}
